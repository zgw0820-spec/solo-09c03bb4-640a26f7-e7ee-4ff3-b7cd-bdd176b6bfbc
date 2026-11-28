"""VXLAN/EVPN MAC-mobility drill page.

One app instance simulates one VTEP:
  * control plane: REST endpoints stand in for BGP EVPN Type-2 updates
    (advertise / withdraw with mobility sequence numbers);
  * data plane: a real VXLAN UDP listener (default port 4789) decapsulates
    inbound frames, and queued test frames are released as real VXLAN
    datagrams towards the then-effective owner VTEP (or dropped with a
    reason when there is no effective owner).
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
from vxlan import (
    VxlanProtocol,
    build_frame,
    build_vxlan_packet,
    normalize_mac,
    split_vtep,
)

VTEP_NAME = os.environ.get("VTEP_NAME", socket.gethostname())
VTEP_IP = os.environ.get("VTEP_IP", "127.0.0.1")
VXLAN_PORT = int(os.environ.get("VXLAN_PORT", "4789"))

STATIC_FILE = Path(__file__).parent / "static" / "index.html"

table = MacTable()
frame_queue: deque[dict] = deque(maxlen=100)
events: deque[dict] = deque(maxlen=300)
received: deque[dict] = deque(maxlen=300)
_frame_ids = count(1)
vxlan_transport: asyncio.DatagramTransport | None = None


def _ts() -> str:
    return time.strftime("%H:%M:%S")


def log_event(kind: str, message: str) -> None:
    events.appendleft({"ts": _ts(), "kind": kind, "message": message})


# ---------------------------------------------------------------------- #
# VXLAN data plane
# ---------------------------------------------------------------------- #
def on_vxlan_frame(meta: dict, addr: tuple) -> None:
    payload_text = meta["payload"].decode("utf-8", errors="replace")
    received.appendleft(
        {
            "ts": _ts(),
            "vni": meta["vni"],
            "dst_mac": meta["dst_mac"],
            "src_mac": meta["src_mac"],
            "ethertype": meta["ethertype"],
            "payload": payload_text,
            "from": f"{addr[0]}:{addr[1]}",
        }
    )
    log_event(
        "rx",
        f"RX vni={meta['vni']} dst={meta['dst_mac']} src={meta['src_mac']} "
        f"payload={payload_text!r} from {addr[0]}:{addr[1]}",
    )


def on_vxlan_error(error: str, addr: tuple) -> None:
    log_event("drop", f"malformed VXLAN packet from {addr[0]}:{addr[1]}: {error}")


@asynccontextmanager
async def lifespan(app: FastAPI):
    global vxlan_transport
    loop = asyncio.get_running_loop()
    transport, _ = await loop.create_datagram_endpoint(
        lambda: VxlanProtocol(on_frame=on_vxlan_frame, on_error=on_vxlan_error),
        local_addr=("0.0.0.0", VXLAN_PORT),
    )
    vxlan_transport = transport
    log_event("info", f"VXLAN data plane listening on 0.0.0.0:{VXLAN_PORT}/udp")
    yield
    transport.close()


app = FastAPI(title="EVPN/VXLAN MAC-mobility drill", lifespan=lifespan)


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


def _norm_mac(mac: str) -> str:
    try:
        return normalize_mac(mac)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))


def _norm_vtep(vtep: str) -> str:
    try:
        host, port = split_vtep(vtep)
    except (ValueError, TypeError) as exc:
        raise HTTPException(status_code=422, detail=f"invalid VTEP: {exc}")
    return f"{host}:{port}" if ":" in vtep.strip() else host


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


# ---------------------------------------------------------------------- #
# test-frame queue
# ---------------------------------------------------------------------- #
@app.post("/api/queue")
def queue_frame(body: FrameIn):
    item = {
        "id": next(_frame_ids),
        "vni": body.vni,
        "dst_mac": _norm_mac(body.dst_mac),
        "src_mac": _norm_mac(body.src_mac),
        "payload": body.payload,
        "queued_at": _ts(),
    }
    frame_queue.append(item)
    log_event(
        "info",
        f"queued frame#{item['id']} vni={item['vni']} dst={item['dst_mac']} "
        f"payload={item['payload']!r}",
    )
    return item


@app.post("/api/queue/clear")
def clear_queue():
    n = len(frame_queue)
    frame_queue.clear()
    log_event("info", f"queue cleared ({n} frame(s) discarded without sending)")
    return {"cleared": n}


@app.post("/api/release")
def release_queue():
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
            packet = build_vxlan_packet(
                f["vni"],
                build_frame(f["dst_mac"], f["src_mac"], f["payload"].encode("utf-8")),
            )
            vxlan_transport.sendto(packet, (host, port))
        except Exception as exc:  # e.g. unresolvable VTEP hostname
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
            f"frame#{f['id']} vni={f['vni']} dst={f['dst_mac']} "
            f"-> {owner.vtep} (seq={owner.seq})",
        )
        results.append(
            {"id": f["id"], "action": "tx", "vtep": owner.vtep, "seq": owner.seq}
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
        },
        "routes": table.as_list(),
        "queue": list(frame_queue),
        "events": list(events)[:100],
        "received": list(received)[:100],
    }


@app.get("/")
def index():
    return FileResponse(STATIC_FILE)
