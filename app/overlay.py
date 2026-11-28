"""Outer IP/UDP send path for VXLAN, with per-packet ECN marking.

Two transport modes, selected automatically at startup:

* ``raw`` (preferred, needs CAP_NET_RAW as granted in docker-compose):
  an ``IPPROTO_RAW`` socket sends a fully hand-built outer IPv4/UDP packet.
  Every datagram carries its own TOS byte (outer ECN), its own IP
  identification and a correct IPv4 header checksum; the UDP source port
  is the VTEP's own VXLAN port, so every test frame shares one source port
  even when frames with different outer marks are interleaved.

* ``tos`` (fallback, e.g. an unprivileged local self-test): the bound VXLAN
  UDP socket sets ``IP_TOS`` immediately before each ``sendto``. The kernel
  builds the outer IP header and keeps the bound source port; per-packet
  ECN still differs frame by frame.

In both modes the receive side is the regular VXLAN UDP socket, which asks
for ``IP_RECVTOS`` so decapsulation always keys off the *actual* outer IPv4
ECN bits seen on the wire, not the marking the sender intended.
"""

from __future__ import annotations

import os
import socket

from vxlan import IPPROTO_UDP, ipv4_checksum

VXLAN_UDP_PORT = 4789
DEFAULT_TTL = 64

MODE_RAW = "raw"
MODE_TOS = "tos"


class OverlaySender:
    """Sends VXLAN datagrams with an explicit outer ECN per datagram."""

    def __init__(self, udp_sock: socket.socket, local_port: int) -> None:
        self._udp_sock = udp_sock
        self._local_port = local_port
        self._raw_sock: socket.socket | None = None
        self._ident = 0
        self._src_cache: dict[str, str] = {}
        forced = os.environ.get("VXLAN_RAW", "").strip().lower()
        if forced in ("0", "no", "false"):
            self.mode = MODE_TOS
            self.mode_reason = "disabled via VXLAN_RAW env; using IP_TOS UDP socket"
        else:
            try:
                self._raw_sock = socket.socket(
                    socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW
                )
                self._raw_sock.setblocking(False)
                self.mode = MODE_RAW
                self.mode_reason = "hand-built outer IPv4 header via IPPROTO_RAW"
            except PermissionError as exc:
                self.mode = MODE_TOS
                self.mode_reason = (
                    f"raw socket unavailable ({exc}); fallback to IP_TOS UDP socket"
                )

    @property
    def local_port(self) -> int:
        return self._local_port

    def close(self) -> None:
        if self._raw_sock is not None:
            self._raw_sock.close()
            self._raw_sock = None

    # ------------------------------------------------------------------ #
    def _next_ident(self) -> int:
        self._ident = (self._ident + 1) & 0xFFFF
        return self._ident

    def _source_ip_for(self, dst_ip: str) -> str:
        """Pick the source IP the kernel would use towards dst_ip, so the
        hand-built outer header matches the underlay route."""
        cached = self._src_cache.get(dst_ip)
        if cached is not None:
            return cached
        probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            probe.connect((dst_ip, VXLAN_UDP_PORT))
            src_ip = probe.getsockname()[0]
        finally:
            probe.close()
        self._src_cache[dst_ip] = src_ip
        return src_ip

    def _build_outer_packet(
        self, src_ip: str, dst_ip: str, src_port: int, dst_port: int,
        ecn: int, payload: bytes,
    ) -> bytes:
        udp_len = 8 + len(payload)
        udp_header = (
            src_port.to_bytes(2, "big")
            + dst_port.to_bytes(2, "big")
            + udp_len.to_bytes(2, "big")
            + b"\x00\x00"  # IPv4 UDP checksum 0 = not computed (RFC 768)
        )
        total_len = 20 + len(udp_header) + len(payload)
        header = bytearray(20)
        header[0] = 0x45
        header[1] = ecn & 0x03  # DSCP 0, ECN in low two bits
        header[2:4] = total_len.to_bytes(2, "big")
        header[4:6] = self._next_ident().to_bytes(2, "big")
        header[6:8] = b"\x00\x00"  # no fragmentation
        header[8] = DEFAULT_TTL
        header[9] = IPPROTO_UDP
        header[12:16] = socket.inet_aton(src_ip)
        header[16:20] = socket.inet_aton(dst_ip)
        header[10:12] = ipv4_checksum(bytes(header)).to_bytes(2, "big")
        return bytes(header) + udp_header + payload

    def _send_raw(self, host: str, port: int, packet: bytes, ecn: int) -> None:
        dst_ip = socket.gethostbyname(host)
        src_ip = self._source_ip_for(dst_ip)
        outer = self._build_outer_packet(
            src_ip, dst_ip, self._local_port, port, ecn, packet
        )
        sock = self._raw_sock
        assert sock is not None
        # Non-blocking datagram send: a local underlay send effectively
        # never queues; spin briefly only if the kernel buffer is transiently full.
        for _ in range(100):
            try:
                sock.sendto(outer, (dst_ip, port))
                return
            except BlockingIOError:
                continue
        raise OSError("raw VXLAN send blocked repeatedly (kernel buffer full)")

    def _send_tos(self, host: str, port: int, packet: bytes, ecn: int) -> None:
        # Single shared socket: IP_TOS is per-socket, but the event loop is
        # single-threaded, so setting it right before each sendto gives each
        # interleaved frame its own outer ECN.
        self._udp_sock.setsockopt(socket.IPPROTO_IP, socket.IP_TOS, ecn & 0x03)
        for _ in range(100):
            try:
                self._udp_sock.sendto(packet, (host, port))
                return
            except BlockingIOError:
                continue
        raise OSError("VXLAN send blocked repeatedly (kernel buffer full)")

    def send(self, host: str, port: int, vxlan_packet: bytes, outer_ecn: int) -> None:
        """Send one VXLAN datagram. ``outer_ecn`` is the 2-bit ECN codepoint
        that must appear in the outer IPv4 header on the wire."""
        if not 0 <= outer_ecn <= 3:
            raise ValueError(f"invalid outer ECN: {outer_ecn}")
        if self.mode == MODE_RAW:
            self._send_raw(host, port, vxlan_packet, outer_ecn)
        else:
            self._send_tos(host, port, vxlan_packet, outer_ecn)
