"""EVPN Type-2 (MAC/IP advertisement) route state machine.

Drill scope: single-homed access only. One best route per (VNI, MAC).
MAC-mobility sequence numbers (RFC 7432 style) decide which advertisement
wins:

* A new advertisement is installed only when its sequence number is greater
  than the current best (each migration must use a larger sequence number).
* A withdraw leaves a tombstone carrying the highest sequence number seen,
  so late advertisements/withdraws with smaller (or equal) sequence numbers
  cannot change routing or resurrect the old location.
* After the current advertisement is withdrawn, forwarding stays suspended
  until an advertisement with a strictly larger sequence number arrives.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field

ACTIVE = "active"
WITHDRAWN = "withdrawn"


def _now() -> str:
    return time.strftime("%H:%M:%S")


@dataclass
class Route:
    vni: int
    mac: str
    vtep: str
    seq: int
    state: str = ACTIVE
    updated_at: str = field(default_factory=_now)

    def as_dict(self) -> dict:
        return {
            "vni": self.vni,
            "mac": self.mac,
            "vtep": self.vtep,
            "seq": self.seq,
            "state": self.state,
            "updated_at": self.updated_at,
        }


@dataclass
class Decision:
    accepted: bool
    reason: str


class MacTable:
    """Best-route table keyed by (vni, mac). Not thread-safe by design:
    the app mutates it only from the asyncio event loop."""

    def __init__(self) -> None:
        self._routes: dict[tuple[int, str], Route] = {}

    # ------------------------------------------------------------------ #
    # control plane
    # ------------------------------------------------------------------ #
    def advertise(self, vni: int, mac: str, vtep: str, seq: int) -> Decision:
        key = (vni, mac)
        cur = self._routes.get(key)

        if cur is None:
            self._routes[key] = Route(vni, mac, vtep, seq)
            return Decision(True, f"installed new route vtep={vtep} seq={seq}")

        if seq > cur.seq:
            prev = f"{cur.vtep} seq={cur.seq} ({cur.state})"
            self._routes[key] = Route(vni, mac, vtep, seq)
            if cur.state == WITHDRAWN:
                return Decision(True, f"forwarding resumed: {prev} -> {vtep} seq={seq}")
            return Decision(True, f"mobility update: {prev} -> {vtep} seq={seq}")

        if seq == cur.seq and cur.state == ACTIVE and cur.vtep == vtep:
            cur.updated_at = _now()
            return Decision(True, "refresh of current route, no change")

        # ---- stale / late advertisement: must not change routing -------
        if cur.state == WITHDRAWN:
            return Decision(
                False,
                f"stale: route was withdrawn at seq={cur.seq}; "
                f"need seq>{cur.seq} to resume forwarding",
            )
        if seq < cur.seq:
            return Decision(
                False,
                f"stale: current best is vtep={cur.vtep} seq={cur.seq}; "
                f"late advertisement seq={seq} ignored",
            )
        return Decision(
            False,
            f"stale: same seq={seq} from different vtep ignored "
            f"(current vtep={cur.vtep}; single-homed, first wins)",
        )

    def withdraw(self, vni: int, mac: str, vtep: str, seq: int) -> Decision:
        key = (vni, mac)
        cur = self._routes.get(key)

        if cur is None:
            return Decision(False, "no such route; nothing to withdraw")

        if cur.state == ACTIVE:
            if cur.vtep != vtep:
                return Decision(
                    False,
                    f"late withdraw: targets vtep={vtep} but current owner is "
                    f"{cur.vtep} seq={cur.seq}; ignored",
                )
            if seq < cur.seq:
                return Decision(
                    False,
                    f"stale withdraw: seq={seq} < current seq={cur.seq}; ignored",
                )
            cur.state = WITHDRAWN
            cur.seq = max(cur.seq, seq)
            cur.updated_at = _now()
            return Decision(
                True,
                f"route withdrawn at seq={cur.seq}; forwarding suspended "
                f"until advertisement with seq>{cur.seq}",
            )

        # already withdrawn: only a higher sequence number advances the tombstone
        if seq > cur.seq:
            cur.seq = seq
            cur.updated_at = _now()
            return Decision(True, f"tombstone sequence advanced to seq={seq}")
        return Decision(
            False, f"duplicate/stale withdraw: tombstone already at seq={cur.seq}"
        )

    # ------------------------------------------------------------------ #
    # data plane helpers
    # ------------------------------------------------------------------ #
    def effective_owner(self, vni: int, mac: str) -> Route | None:
        cur = self._routes.get((vni, mac))
        if cur is not None and cur.state == ACTIVE:
            return cur
        return None

    def drop_reason(self, vni: int, mac: str) -> str:
        cur = self._routes.get((vni, mac))
        if cur is None:
            return "no EVPN route for (vni, mac)"
        if cur.state == WITHDRAWN:
            return (
                f"route withdrawn at seq={cur.seq}; "
                f"waiting for advertisement with seq>{cur.seq}"
            )
        return ""

    def as_list(self) -> list[dict]:
        return [
            r.as_dict()
            for r in sorted(self._routes.values(), key=lambda r: (r.vni, r.mac))
        ]
