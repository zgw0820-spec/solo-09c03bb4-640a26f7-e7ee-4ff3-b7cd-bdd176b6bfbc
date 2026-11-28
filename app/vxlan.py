"""Minimal VXLAN (RFC 7348) data plane: encap/decap + asyncio UDP protocol.

The drill sends real VXLAN UDP datagrams: 8-byte VXLAN header (I flag set,
24-bit VNI) followed by a synthetic inner Ethernet frame
(dst MAC | src MAC | ethertype | payload).
"""

from __future__ import annotations

import asyncio
from typing import Callable

DEFAULT_VXLAN_PORT = 4789
VXLAN_I_FLAG = 0x08
ETHERTYPE_IPV4 = 0x0800
MAX_VNI = 0xFFFFFF  # 24-bit VNI

_HEX = set("0123456789abcdef")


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
    return {
        "vni": vni,
        "dst_mac": dst,
        "src_mac": src,
        "ethertype": f"0x{ethertype:04x}",
        "payload": frame[14:],
    }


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


class VxlanProtocol(asyncio.DatagramProtocol):
    """Decapsulates inbound VXLAN datagrams and reports frames/errors."""

    def __init__(
        self,
        on_frame: Callable[[dict, tuple], None],
        on_error: Callable[[str, tuple], None],
    ) -> None:
        self._on_frame = on_frame
        self._on_error = on_error

    def datagram_received(self, data: bytes, addr: tuple) -> None:
        try:
            meta = parse_vxlan_packet(data)
        except ValueError as exc:
            self._on_error(str(exc), addr)
            return
        self._on_frame(meta, addr)
