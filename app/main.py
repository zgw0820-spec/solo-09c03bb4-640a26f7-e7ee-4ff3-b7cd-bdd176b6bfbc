"""VXLAN/EVPN MAC-mobility drill page, with ECN (RFC 3168) verification.

One app instance simulates one VTEP:
  * control plane: REST endpoints stand in for BGP EVPN Type-2 updates
    (advertise / withdraw with mobility sequence numbers);
  * data plane: a real VXLAN UDP listener (default port 4789) decapsulates
    inbound frames, and queued test frames are released as real VXLAN
    datagrams towards the then-effective owner VTEP (or dropped with a
    reason when there is no effective owner).

Test frames come in two flavours:
  * text frames -- the original raw UTF-8 payload, forwarded unchanged;
  * IPv4 frames -- a real inner IPv4/UDP packet with a chosen inner ECN.
    The outer ECN normally copies the inner one; a forced outer CE
    simulates underlay congestion. On receipt the actual outer IPv4 ECN
    (read via IP_RECVTOS) drives the RFC 3168 decapsulation rules:
    outer CE + inner Not-ECT drops the frame, outer CE + ECT marks the
    inner packet CE (with a recomputed IPv4 checksum), otherwise the
    inner ECN is preserved.
"""

from __future__ import annotations

import asyncio
import os
import socket
import time
from collections import deque
from contextlib import asynccontextmanager
from itertools import count
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field

from evpn import MacTable
from overlay import OverlaySender
from vxlan import (
    ETHERTYPE_IPV4,
    ECN_CE,
    ECN_ECT0,
    ECN_NAMES,
    ECN_NOT_ECT,
    VxlanReceiver,
    build_frame,
    build_ipv4_packet,
    build_udp_segment,
    build_vxlan_packet,
    decap_ecn_policy,
    ecn_name,
    normalize_ecn,
    normalize_mac,
    parse_ipv4_packet,
    set_ipv4_ecn,
    split_vtep,
)

VTEP_NAME = os.environ.get("VTEP_NAME", socket.gethostname())
VTEP_IP = os.environ.get("VTEP_IP", "127.0.0.1")
VXLAN_PORT = int(os.environ.get("VXLAN_PORT", "4789"))

STATIC_FILE = Path(__file__).parent / "static" / "index.html"

FRAME_TEXT = "text"
FRAME_IPV4 = "ipv4"
OUTER_COPY = "copy"
OUTER_FORCE_CE = "force-ce"

table = MacTable()
frame_queue: deque[dict] = deque(maxlen=100)
events: deque[dict] = deque(maxlen=300)
received: deque[dict] = deque(maxlen=300)
_frame_ids = count(1)
_receiver: VxlanReceiver | None = None
_sender: OverlaySender | None = None


def _ts() -> str:
    return time.strftime("%H:%M:%S")


def log_event(kind: str, message: str) -> None:
    events.appendleft({"ts": _ts(), "kind": kind, "message": message})


# ---------------------------------------------------------------------- #
# VXLAN data plane
# ---------------------------------------------------------------------- #
def on_vxlan_frame(meta: dict, addr: tuple, outer_ecn: int | None) -> None:
    kind = meta["inner_kind"]
    record = {
        "ts": _ts(),
        "vni": meta["vni"],
        "dst_mac": meta["dst_mac"],
        "src_mac": meta["src_mac"],
        "ethertype": meta["ethertype"],
        "from": f"{addr[0]}:{addr[1]}",
        "inner_kind": kind,
        "outer_ecn": outer_ecn,
        "outer_ecn_name": ecn_name(outer_ecn),
        "inner_ecn": meta["inner_ecn"],
        "inner_ecn_name": ecn_name(meta["inner_ecn"]),
        "inner_ecn_final": meta["inner_ecn_final"],
        "inner_ecn_final_name": ecn_name(meta["inner_ecn_final"]),
        "inner_src_ip": meta["inner_src_ip"],
        "inner_dst_ip": meta["inner_dst_ip"],
        "checksum_ok": meta["inner_checksum_ok"],
        "action": "deliver",
        "reason": "",
    }

    if kind == FRAME_IPV4:
        action, final_ecn, reason = decap_ecn_policy(outer_ecn, meta["inner_ecn"])
        original = meta["payload"]
        if action == "drop":
            record["action"] = "drop"
            record["reason"] = reason
            record["payload"] = ""
            log_event(
                "drop",
                f"RX DROP vni={meta['vni']} dst={meta['dst_mac']} "
                f"outer-ECN={ecn_name(outer_ecn)} inner-ECN={ecn_name(meta['inner_ecn'])} "
                f"from {addr[0]}:{addr[1]}: {reason}",
            )
            received.appendleft(record)
            return
        if action == "mark-ce":
            marked = set_ipv4_ecn(original, ECN_CE)
            check = parse_ipv4_packet(marked)
            record["inner_ecn_final"] = ECN_CE
            record["inner_ecn_final_name"] = ECN_NAMES[ECN_CE]
            record["checksum_ok"] = check["checksum_ok"]
            record["payload"] = check["udp_payload"].decode(
                "utf-8", errors="replace"
            ) if "udp_payload" in check else ""
            log_event(
                "rx",
                f"RX CE-MARK vni={meta['vni']} dst={meta['dst_mac']} "
                f"outer-ECN=CE inner {ecn_name(meta['inner_ecn'])}->CE "
                f"checksum={'ok' if check['checksum_ok'] else 'BAD'} "
                f"from {addr[0]}:{addr[1]}",
            )
        else:  # keep
            record["payload"] = (
                meta["inner_ip"].get("udp_payload", b"")
                .decode("utf-8", errors="replace")
            )
            log_event(
                "rx",
                f"RX KEEP vni={meta['vni']} dst={meta['dst_mac']} "
                f"outer-ECN={ecn_name(outer_ecn)} inner-ECN="
                f"{ecn_name(meta['inner_ecn'])} (unchanged) from {addr[0]}:{addr[1]}",
            )
    else:
        record["payload"] = meta["payload"].decode("utf-8", errors="replace")
        log_event(
            "rx",
            f"RX vni={meta['vni']} dst={meta['dst_mac']} src={meta['src_mac']} "
            f"outer-ECN={ecn_name(outer_ecn)} payload={record['payload']!r} "
            f"from {addr[0]}:{addr[1]}",
        )

    received.appendleft(record)


def on_vxlan_error(error: str, addr: tuple) -> None:
    log_event("drop", f"malformed VXLAN packet from {addr[0]}:{addr[1]}: {error}")


@asynccontextmanager
async def lifespan(app: FastAPI):
    global _receiver, _sender
    loop = asyncio.get_running_loop()
    # Create and bind the real socket ourselves:
    #  * the TX fallback (IP_TOS mode) needs a genuine socket.sendto;
    #  * the RX path needs recvmsg for the outer TOS ancillary data, which
    #    the asyncio datagram transport's TransportSocket does not expose.
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.setblocking(False)
    sock.bind(("0.0.0.0", VXLAN_PORT))
    _receiver = VxlanReceiver(
        sock=sock, on_frame=on_vxlan_frame, on_error=on_vxlan_error
    )
    _receiver.start(loop)
    _sender = OverlaySender(udp_sock=sock, local_port=VXLAN_PORT)
    log_event(
        "info",
        f"VXLAN data plane listening on 0.0.0.0:{VXLAN_PORT}/udp; "
        f"outer transport mode={_sender.mode} ({_sender.mode_reason}); "
        f"outer-ECN via recvmsg={'yes' if _receiver.recvmsg_available else 'no'}",
    )
    yield
    _sender.close()
    _receiver.close()
    sock.close()


app = FastAPI(title="EVPN/VXLAN MAC-mobility + ECN drill", lifespan=lifespan)


# ---------------------------------------------------------------------- #
# schemas
# ---------------------------------------------------------------------- #
class EvpnUpdate(BaseModel):
    vni: int = Field(ge=1, le=16777215)
    mac: str
    vtep: str = Field(min_length=1)
    seq: int = Field(ge=0, le=4294967295)


class FrameIn(BaseModel):
    vni: int = Field(ge=1, le=16777215)
    dst_mac: str
    src_mac: str = "02:00:00:00:00:01"
    payload: str = ""
    frame_type: str = FRAME_TEXT
    inner_ecn: int = Field(default=ECN_ECT0, ge=0, le=3)
    outer_ecn_mode: str = OUTER_COPY
    inner_src_ip: str = "10.10.0.10"
    inner_dst_ip: str = "10.10.0.20"
    inner_src_port: int = Field(default=49152, ge=1, le=65535)
    inner_dst_port: int = Field(default=8080, ge=1, le=65535)


def _norm_mac(mac: str) -> str:
    try:
        return normalize_mac(mac)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))


def _norm_ip(ip: str, field: str) -> str:
    try:
        return socket.inet_ntoa(socket.inet_aton(ip.strip()))
    except OSError:
        raise HTTPException(status_code=422, detail=f"invalid IPv4 address for {field}: {ip!r}")


# ---------------------------------------------------------------------- #
# control plane (stands in for BGP EVPN)
# ---------------------------------------------------------------------- #
@app.post("/api/evpn/advertise")
def evpn_advertise(body: EvpnUpdate):
    mac = _norm_mac(body.mac)
    vtep = _norm_vtep(body.vtep)
    d = table.advertise(body.vni, mac, vtep, body.seq)
    verdict = "ACCEPT" if d.accepted else "IGNORE"
    log_event(
        "evpn",
        f"ADV vni={body.vni} mac={mac} vtep={vtep} seq={body.seq} -> {verdict}: {d.reason}",
    )
    return {"accepted": d.accepted, "reason": d.reason}


@app.post("/api/evpn/withdraw")
def evpn_withdraw(body: EvpnUpdate):
    mac = _norm_mac(body.mac)
    vtep = _norm_vtep(body.vtep)
    d = table.withdraw(body.vni, mac, vtep, body.seq)
    verdict = "ACCEPT" if d.accepted else "IGNORE"
    log_event(
        "evpn",
        f"WD  vni={body.vni} mac={mac} vtep={vtep} seq={body.seq} -> {verdict}: {d.reason}",
    )
    return {"accepted": d.accepted, "reason": d.reason}


def _norm_vtep(vtep: str) -> str:
    try:
        host, port = split_vtep(vtep)
    except (ValueError, TypeError) as exc:
        raise HTTPException(status_code=422, detail=f"invalid VTEP: {exc}")
    return f"{host}:{port}" if ":" in vtep.strip() else host


# ---------------------------------------------------------------------- #
# test-frame queue
# ---------------------------------------------------------------------- #
@app.post("/api/queue")
def queue_frame(body: FrameIn):
    if body.frame_type not in (FRAME_TEXT, FRAME_IPV4):
        raise HTTPException(status_code=422, detail="frame_type must be 'text' or 'ipv4'")
    if body.outer_ecn_mode not in (OUTER_COPY, OUTER_FORCE_CE):
        raise HTTPException(
            status_code=422, detail="outer_ecn_mode must be 'copy' or 'force-ce'"
        )
    try:
        inner_ecn = normalize_ecn(body.inner_ecn)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))

    item = {
        "id": next(_frame_ids),
        "vni": body.vni,
        "dst_mac": _norm_mac(body.dst_mac),
        "src_mac": _norm_mac(body.src_mac),
        "payload": body.payload,
        "frame_type": body.frame_type,
        "inner_ecn": inner_ecn,
        "inner_ecn_name": ECN_NAMES[inner_ecn],
        "outer_ecn_mode": body.outer_ecn_mode,
        "queued_at": _ts(),
    }
    if body.frame_type == FRAME_IPV4:
        item["inner_src_ip"] = _norm_ip(body.inner_src_ip, "inner_src_ip")
        item["inner_dst_ip"] = _norm_ip(body.inner_dst_ip, "inner_dst_ip")
        item["inner_src_port"] = body.inner_src_port
        item["inner_dst_port"] = body.inner_dst_port
    frame_queue.append(item)
    log_event(
        "info",
        f"queued frame#{item['id']} type={item['frame_type']} vni={item['vni']} "
        f"dst={item['dst_mac']}"
        + (
            f" inner-ECN={ECN_NAMES[inner_ecn]} outer={'copy' if body.outer_ecn_mode == OUTER_COPY else 'force-CE'}"
            if body.frame_type == FRAME_IPV4
            else f" payload={item['payload']!r}"
        ),
    )
    return item


@app.post("/api/queue/clear")
def clear_queue():
    n = len(frame_queue)
    frame_queue.clear()
    log_event("info", f"queue cleared ({n} frame(s) discarded without sending)")
    return {"cleared": n}


def _build_ethernet_frame(f: dict) -> tuple[bytes, int]:
    """Return (inner Ethernet frame, outer ECN codepoint to put on the wire)."""
    if f["frame_type"] == FRAME_TEXT:
        return (
            build_frame(f["dst_mac"], f["src_mac"], f["payload"].encode("utf-8")),
            ECN_NOT_ECT,
        )
    udp = build_udp_segment(
        f["inner_src_port"], f["inner_dst_port"], f["payload"].encode("utf-8")
    )
    ip_packet = build_ipv4_packet(
        src_ip=f["inner_src_ip"],
        dst_ip=f["inner_dst_ip"],
        protocol=17,
        payload=udp,
        ecn=f["inner_ecn"],
        identification=f["id"] & 0xFFFF,
    )
    frame = build_frame(
        f["dst_mac"], f["src_mac"], ip_packet, ethertype=ETHERTYPE_IPV4
    )
    if f["outer_ecn_mode"] == OUTER_FORCE_CE:
        outer_ecn = ECN_CE
    else:
        outer_ecn = f["inner_ecn"]  # outer ECN copies inner ECN
    return frame, outer_ecn


@app.post("/api/release")
async def release_queue():
    """Release every queued frame against the *current* effective owner."""
    results = []
    while frame_queue:
        f = frame_queue.popleft()
        owner = table.effective_owner(f["vni"], f["dst_mac"])
        if owner is None:
            reason = table.drop_reason(f["vni"], f["dst_mac"])
            log_event(
                "drop",
                f"frame#{f['id']} vni={f['vni']} dst={f['dst_mac']} DROP: {reason}",
            )
            results.append({"id": f["id"], "action": "drop", "reason": reason})
            continue
        try:
            host, port = split_vtep(owner.vtep)
            inner_frame, outer_ecn = _build_ethernet_frame(f)
            packet = build_vxlan_packet(f["vni"], inner_frame)
            assert _sender is not None
            _sender.send(host, port, packet, outer_ecn)
        except Exception as exc:  # e.g. unresolvable VTEP hostname / bad packet
            log_event(
                "drop",
                f"frame#{f['id']} vni={f['vni']} dst={f['dst_mac']} "
                f"TX to {owner.vtep} failed: {exc}",
            )
            results.append(
                {"id": f["id"], "action": "error", "reason": str(exc)}
            )
            continue
        log_event(
            "tx",
            f"frame#{f['id']} type={f['frame_type']} vni={f['vni']} "
            f"dst={f['dst_mac']} -> {owner.vtep} (seq={owner.seq}) "
            f"outer-ECN={ecn_name(outer_ecn)}"
            + (f" inner-ECN={ecn_name(f['inner_ecn'])}" if f["frame_type"] == FRAME_IPV4 else ""),
        )
        results.append(
            {
                "id": f["id"],
                "action": "tx",
                "vtep": owner.vtep,
                "seq": owner.seq,
                "outer_ecn": outer_ecn,
                "outer_ecn_name": ECN_NAMES[outer_ecn],
            }
        )
    return {"released": len(results), "results": results}


# ---------------------------------------------------------------------- #
# state / page
# ---------------------------------------------------------------------- #
@app.get("/api/health")
def health():
    return {"ok": True}


@app.get("/api/state")
def state():
    return {
        "self": {
            "name": VTEP_NAME,
            "vtep_ip": VTEP_IP,
            "vxlan_port": VXLAN_PORT,
            "overlay_mode": _sender.mode if _sender else "starting",
            "overlay_mode_reason": _sender.mode_reason if _sender else "",
        },
        "routes": table.as_list(),
        "queue": list(frame_queue),
        "events": list(events)[:100],
        "received": list(received)[:100],
    }


@app.get("/")
def index():
    return FileResponse(STATIC_FILE)
