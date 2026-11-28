"""Minimal VXLAN (RFC 7348) data plane with ECN (RFC 3168) support.

The drill sends real VXLAN UDP datagrams: 8-byte VXLAN header (I flag set,
24-bit VNI) followed by a synthetic inner Ethernet frame
(dst MAC | src MAC | ethertype | payload).

Two kinds of inner frames are supported:

* text frames -- the raw UTF-8 payload used by the original drill;
* IPv4 frames -- a real inner IPv4/UDP packet whose ECN bits are chosen on
  the drill page. The outer IPv4 header normally copies the inner ECN; a
  forced outer CE simulates congestion on the underlay.

On decapsulation the *actual* ECN bits of the outer IPv4 header (delivered
via IP_RECVTOS ancillary data) are authoritative:

* outer CE + inner Not-ECT -> the frame is dropped, with a reason;
* outer CE + any ECT-capable inner frame -> inner ECN is rewritten to CE
  and the inner IPv4 header checksum is recomputed;
* outer not CE -> the inner ECN value is preserved unchanged.
"""

from __future__ import annotations

import asyncio
import socket
from typing import Callable

DEFAULT_VXLAN_PORT = 4789
VXLAN_I_FLAG = 0x08
ETHERTYPE_IPV4 = 0x0800
MAX_VNI = 0xFFFFFF  # 24-bit VNI

IPPROTO_UDP = 17

# ECN codepoints (low two bits of the IPv4 TOS byte), RFC 3168
ECN_NOT_ECT = 0  # 00 Non-ECT
ECN_ECT1 = 1     # 01 ECT(1)
ECN_ECT0 = 2     # 10 ECT(0)
ECN_CE = 3       # 11 Congestion Experienced

ECN_NAMES = {
    ECN_NOT_ECT: "Not-ECT",
    ECN_ECT1: "ECT(1)",
    ECN_ECT0: "ECT(0)",
    ECN_CE: "CE",
}

_HEX = set("0123456789abcdef")


def ecn_name(code: int | None) -> str:
    if code is None:
        return "unknown"
    return ECN_NAMES[code]


def normalize_ecn(value: int | str) -> int:
    """Accept 0..3 or the canonical names (case-insensitive)."""
    if isinstance(value, int):
        if 0 <= value <= 3:
            return value
        raise ValueError(f"invalid ECN codepoint: {value!r}")
    s = str(value).strip().lower().replace("_", "-").replace(" ", "")
    for code, name in ECN_NAMES.items():
        if s == name.lower():
            return code
    raise ValueError(f"invalid ECN codepoint: {value!r}")


# ---------------------------------------------------------------------- #
# MAC helpers
# ---------------------------------------------------------------------- #
def normalize_mac(mac: str) -> str:
    """Accept aa:bb:cc:dd:ee:ff / aa-bb-... / aabbccddeeff / aabb.ccdd.eeff
    and return canonical colon-separated lowercase form."""
    s = mac.strip().lower().replace("-", ":")
    if "." in s:  # cisco dotted form
        s = s.replace(".", "")
    if ":" in s:
        parts = s.split(":")
        if len(parts) != 6:
            raise ValueError(f"invalid MAC address: {mac!r}")
    else:
        if len(s) != 12:
            raise ValueError(f"invalid MAC address: {mac!r}")
        parts = [s[i : i + 2] for i in range(0, 12, 2)]
    for p in parts:
        if len(p) != 2 or any(c not in _HEX for c in p):
            raise ValueError(f"invalid MAC address: {mac!r}")
    return ":".join(parts)


def mac_to_bytes(mac: str) -> bytes:
    return bytes(int(p, 16) for p in normalize_mac(mac).split(":"))


def build_frame(
    dst_mac: str, src_mac: str, payload: bytes, ethertype: int = ETHERTYPE_IPV4
) -> bytes:
    return (
        mac_to_bytes(dst_mac)
        + mac_to_bytes(src_mac)
        + ethertype.to_bytes(2, "big")
        + payload
    )


# ---------------------------------------------------------------------- #
# IPv4 / UDP / ECN
# ---------------------------------------------------------------------- #
def ipv4_checksum(header: bytes) -> int:
    """Standard IPv4 header checksum (RFC 791). Input is the header bytes
    with the checksum field zeroed."""
    if len(header) % 2:
        header = header + b"\x00"
    total = 0
    for i in range(0, len(header), 2):
        total += (header[i] << 8) | header[i + 1]
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def build_ipv4_packet(
    src_ip: str,
    dst_ip: str,
    protocol: int,
    payload: bytes,
    ecn: int,
    identification: int,
    dscp: int = 0,
    ttl: int = 64,
) -> bytes:
    """Build a 20-byte (no options) IPv4 packet with a correct header
    checksum. The TOS byte is (dscp << 2) | ecn."""
    if not 0 <= ecn <= 3:
        raise ValueError(f"invalid ECN codepoint: {ecn}")
    if not 0 <= dscp <= 63:
        raise ValueError(f"invalid DSCP: {dscp}")
    src = socket.inet_aton(src_ip)
    dst = socket.inet_aton(dst_ip)
    total_len = 20 + len(payload)
    if total_len > 65535:
        raise ValueError("IPv4 packet too large")
    tos = ((dscp & 0x3F) << 2) | (ecn & 0x3)
    header = bytearray(20)
    header[0] = 0x45  # version 4, IHL 5
    header[1] = tos
    header[2:4] = (total_len & 0xFFFF).to_bytes(2, "big")
    header[4:6] = (identification & 0xFFFF).to_bytes(2, "big")
    header[6:8] = (0).to_bytes(2, "big")  # no flags, no fragmentation
    header[8] = ttl
    header[9] = protocol
    # checksum field [10:12] stays zero while computing
    header[12:16] = src
    header[16:20] = dst
    checksum = ipv4_checksum(bytes(header))
    header[10:12] = checksum.to_bytes(2, "big")
    return bytes(header) + payload


def build_udp_segment(src_port: int, dst_port: int, payload: bytes) -> bytes:
    """IPv4 UDP segment with checksum 0 (optional for IPv4 UDP, RFC 768)."""
    if not 1 <= src_port <= 65535 or not 1 <= dst_port <= 65535:
        raise ValueError("UDP port out of range")
    length = 8 + len(payload)
    return (
        src_port.to_bytes(2, "big")
        + dst_port.to_bytes(2, "big")
        + length.to_bytes(2, "big")
        + b"\x00\x00"  # checksum 0 = not computed
        + payload
    )


def parse_ipv4_packet(packet: bytes) -> dict:
    """Parse an IPv4 packet (no options needed) and verify its header
    checksum. Raises ValueError on malformed input."""
    if len(packet) < 20:
        raise ValueError(f"IPv4 packet too short ({len(packet)} bytes)")
    version = packet[0] >> 4
    ihl = packet[0] & 0x0F
    if version != 4:
        raise ValueError(f"not an IPv4 packet (version={version})")
    if ihl < 5:
        raise ValueError(f"invalid IPv4 IHL={ihl}")
    header_len = ihl * 4
    if len(packet) < header_len:
        raise ValueError("truncated IPv4 header")
    header = bytearray(packet[:header_len])
    got_checksum = int.from_bytes(header[10:12], "big")
    header[10:12] = b"\x00\x00"
    checksum_ok = ipv4_checksum(bytes(header)) == got_checksum
    total_len = int.from_bytes(packet[2:4], "big")
    tos = packet[1]
    info = {
        "ecn": tos & 0x03,
        "dscp": tos >> 2,
        "protocol": packet[9],
        "ttl": packet[8],
        "identification": int.from_bytes(packet[4:6], "big"),
        "src_ip": socket.inet_ntoa(packet[12:16]),
        "dst_ip": socket.inet_ntoa(packet[16:20]),
        "header_len": header_len,
        "total_len": total_len,
        "checksum_ok": checksum_ok,
        "payload": packet[header_len:],
    }
    if info["protocol"] == IPPROTO_UDP and len(info["payload"]) >= 8:
        udp = info["payload"]
        info["udp_src_port"] = int.from_bytes(udp[0:2], "big")
        info["udp_dst_port"] = int.from_bytes(udp[2:4], "big")
        info["udp_payload"] = udp[8:]
    return info


def set_ipv4_ecn(packet: bytes, ecn: int) -> bytes:
    """Return a copy of the IPv4 packet with its ECN bits rewritten and
    the header checksum recomputed over the modified header."""
    if len(packet) < 20 or (packet[0] >> 4) != 4:
        raise ValueError("not an IPv4 packet")
    out = bytearray(packet)
    out[1] = (out[1] & 0xFC) | (ecn & 0x03)
    out[10:12] = b"\x00\x00"
    header_len = (out[0] & 0x0F) * 4
    checksum = ipv4_checksum(bytes(out[:header_len]))
    out[10:12] = checksum.to_bytes(2, "big")
    return bytes(out)


def decap_ecn_policy(outer_ecn: int | None, inner_ecn: int) -> tuple[str, int, str]:
    """Apply the decapsulation ECN rules.

    Returns (action, final_inner_ecn, reason):
      * ("keep",   inner_ecn, "") -- outer header not CE;
      * ("mark-ce", CE, "")       -- outer CE on an ECT-capable inner frame;
      * ("drop",   inner_ecn, reason) -- outer CE on a Not-ECT inner frame.
    When the platform cannot deliver the outer TOS (outer_ecn is None),
    the inner value is preserved rather than guessed.
    """
    if outer_ecn is None:
        return "keep", inner_ecn, ""
    if outer_ecn == ECN_CE:
        if inner_ecn == ECN_NOT_ECT:
            return (
                "drop",
                inner_ecn,
                "outer header is CE but inner packet is Not-ECT: "
                "non-ECT-capable packet cannot carry congestion, frame dropped",
            )
        return "mark-ce", ECN_CE, ""
    return "keep", inner_ecn, ""


# ---------------------------------------------------------------------- #
# VXLAN
# ---------------------------------------------------------------------- #
def build_vxlan_packet(vni: int, frame: bytes) -> bytes:
    if not 0 <= vni <= MAX_VNI:
        raise ValueError(f"VNI out of range: {vni}")
    # flags(I=1) + 3 reserved + 3-byte VNI + 1 reserved
    return bytes([VXLAN_I_FLAG, 0, 0, 0]) + vni.to_bytes(3, "big") + b"\x00" + frame


def parse_vxlan_packet(data: bytes) -> dict:
    if len(data) < 8 + 14:
        raise ValueError(f"packet too short ({len(data)} bytes)")
    if not data[0] & VXLAN_I_FLAG:
        raise ValueError("VXLAN I flag not set")
    vni = int.from_bytes(data[4:7], "big")
    frame = data[8:]
    dst = ":".join(f"{b:02x}" for b in frame[0:6])
    src = ":".join(f"{b:02x}" for b in frame[6:12])
    ethertype = int.from_bytes(frame[12:14], "big")
    inner_payload = frame[14:]
    meta = {
        "vni": vni,
        "dst_mac": dst,
        "src_mac": src,
        "ethertype": f"0x{ethertype:04x}",
        "payload": inner_payload,
        "inner_kind": "raw",
        "inner_ecn": None,
        "inner_ecn_final": None,
        "inner_src_ip": None,
        "inner_dst_ip": None,
        "inner_checksum_ok": None,
    }
    if ethertype == ETHERTYPE_IPV4 and len(inner_payload) >= 20:
        try:
            ip = parse_ipv4_packet(inner_payload)
        except ValueError:
            return meta  # malformed inner IP: treat as raw payload
        meta["inner_kind"] = "ipv4"
        meta["inner_ecn"] = ip["ecn"]
        meta["inner_ecn_final"] = ip["ecn"]
        meta["inner_src_ip"] = ip["src_ip"]
        meta["inner_dst_ip"] = ip["dst_ip"]
        meta["inner_checksum_ok"] = ip["checksum_ok"]
        meta["inner_ip"] = ip
    return meta


def split_vtep(vtep: str) -> tuple[str, int]:
    """'host' -> (host, 4789); 'host:port' -> (host, port).

    The ':port' suffix is a drill convenience so two instances can be
    tested on one machine; real VXLAN always uses UDP 4789."""
    s = vtep.strip()
    if not s:
        raise ValueError("empty VTEP address")
    if ":" in s:
        host, _, port_s = s.rpartition(":")
        if not host:
            raise ValueError(f"invalid VTEP address: {vtep!r}")
        port = int(port_s)
        if not 1 <= port <= 65535:
            raise ValueError(f"invalid VTEP port: {port}")
        return host, port
    return s, DEFAULT_VXLAN_PORT


class VxlanReceiver:
    """Decapsulates inbound VXLAN datagrams off a real UDP socket.

    The stdlib asyncio datagram transport wraps the socket in a
    ``TransportSocket`` without ``recvmsg`` and therefore never delivers
    ancillary data. This receiver registers the *real* socket with the
    event loop itself and calls ``recvmsg`` so the actual outer IPv4 TOS
    byte (hence the outer ECN bits) arrives per datagram via IP_RECVTOS.
    On platforms without recvmsg it falls back to plain recvfrom and
    reports ``outer_ecn=None``.
    """

    def __init__(
        self,
        sock: socket.socket,
        on_frame: Callable[[dict, tuple, int | None], None],
        on_error: Callable[[str, tuple], None],
    ) -> None:
        self._sock = sock
        self._on_frame = on_frame
        self._on_error = on_error
        self._loop: asyncio.AbstractEventLoop | None = None
        self.recvmsg_available = hasattr(sock, "recvmsg")
        if hasattr(socket, "IP_RECVTOS"):
            try:
                sock.setsockopt(socket.IPPROTO_IP, socket.IP_RECVTOS, 1)
            except OSError:
                self.recvmsg_available = False

    def start(self, loop: asyncio.AbstractEventLoop | None = None) -> None:
        self._loop = loop or asyncio.get_running_loop()
        self._loop.add_reader(self._sock.fileno(), self._readable)

    def close(self) -> None:
        if self._loop is not None:
            self._loop.remove_reader(self._sock.fileno())
            self._loop = None

    def _readable(self) -> None:
        # Drain everything the kernel has queued right now.
        while True:
            try:
                if self.recvmsg_available:
                    data, ancdata, _flags, addr = self._sock.recvmsg(65535, 128)
                    outer_ecn = None
                    for cmsg_level, cmsg_type, cmsg_data in ancdata:
                        if cmsg_level == socket.IPPROTO_IP and cmsg_type == socket.IP_TOS:
                            outer_ecn = cmsg_data[0] & 0x03
                else:
                    data, addr = self._sock.recvfrom(65535)
                    outer_ecn = None
            except BlockingIOError:
                return
            except OSError as exc:
                self._on_error(f"recv failed: {exc}", ("?", 0))
                return
            try:
                meta = parse_vxlan_packet(data)
            except ValueError as exc:
                self._on_error(str(exc), addr)
                continue
            self._on_frame(meta, addr, outer_ecn)
