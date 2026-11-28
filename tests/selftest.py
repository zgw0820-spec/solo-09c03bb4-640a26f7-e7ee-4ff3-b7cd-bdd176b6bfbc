#!/usr/bin/env python3
"""End-to-end drill self-test (stdlib only, needs fastapi+uvicorn at runtime).

Spawns two app instances (A and B) on localhost with distinct HTTP and VXLAN
ports, then drives the REST API exactly like the web page would:

  MAC-mobility scenarios (original drill):
  1. advertise MAC -> B seq=1, release queued frame      -> B receives it
  2. advertise MAC -> A seq=2 (migration, larger seq)    -> A receives it
  3. late old advertisement (B, seq=1)                   -> ignored, path unchanged
  4. late old withdraw (B, seq=1)                        -> ignored, path unchanged
  5. withdraw current advertisement (A, seq=2)           -> frames dropped
  6. advertisement with seq<=2                           -> ignored (tombstone)
  7. advertisement with seq=3                            -> forwarding resumes

  ECN (RFC 3168) scenarios, added on top of the active MAC->B route:
  8. interleaved IPv4 frames over one shared VTEP UDP source port, each
     carrying its own outer ECN (copy-inner vs forced CE) -> the receiver
     reports the *actual* outer ECN seen on the wire;
  9. outer CE + inner ECT(0)/(1) -> inner rewritten to CE with a valid
     IPv4 header checksum; outer not-CE -> inner ECN preserved;
 10. outer CE + inner Not-ECT -> frame dropped with an explicit reason;
 11. plain text frames still flow unchanged (outer Not-ECT).

Run with an interpreter that has fastapi+uvicorn installed, e.g.:
  python3 -m venv /tmp/venv && /tmp/venv/bin/pip install -r app/requirements.txt
  /tmp/venv/bin/python tests/selftest.py
"""

import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
APP_DIR = os.path.join(ROOT, "app")
sys.path.insert(0, APP_DIR)

A_HTTP, B_HTTP = 18001, 18002
A_VXLAN, B_VXLAN = 14789, 14790
A_VTEP = f"127.0.0.1:{A_VXLAN}"
B_VTEP = f"127.0.0.1:{B_VXLAN}"
VNI = 100
MAC = "00:11:22:33:44:55"

failures: list[str] = []


def check(name: str, cond: bool, detail: str = "") -> None:
    print(f"{'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail and not cond else ""))
    if not cond:
        failures.append(name)


def api(port: int, method: str, path: str, body: dict | None = None) -> dict:
    url = f"http://127.0.0.1:{port}{path}"
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(
        url, data=data, method=method, headers={"Content-Type": "application/json"}
    )
    with urllib.request.urlopen(req, timeout=5) as resp:
        return json.loads(resp.read())


def state(port: int) -> dict:
    return api(port, "GET", "/api/state")


def wait_payload(port: int, payload: str, timeout: float = 5.0) -> dict | None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        for r in state(port)["received"]:
            if r["payload"] == payload:
                return r
        time.sleep(0.15)
    return None


def wait_until(port: int, predicate, timeout: float = 6.0) -> dict | None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        st = state(port)
        got = predicate(st)
        if got:
            return got
        time.sleep(0.15)
    return None


def payloads(port: int) -> list[str]:
    return [r["payload"] for r in state(port)["received"]]


def adv(port: int, vtep: str, seq: int) -> dict:
    return api(port, "POST", "/api/evpn/advertise",
               {"vni": VNI, "mac": MAC, "vtep": vtep, "seq": seq})


def wd(port: int, vtep: str, seq: int) -> dict:
    return api(port, "POST", "/api/evpn/withdraw",
               {"vni": VNI, "mac": MAC, "vtep": vtep, "seq": seq})


def send_frame(port: int, payload: str) -> dict:
    api(port, "POST", "/api/queue",
        {"vni": VNI, "dst_mac": MAC, "src_mac": "02:00:00:00:00:01", "payload": payload})
    return api(port, "POST", "/api/release")


def queue_ipv4(port: int, payload: str, inner_ecn: int, outer_mode: str) -> dict:
    return api(port, "POST", "/api/queue", {
        "vni": VNI, "dst_mac": MAC, "src_mac": "02:00:00:00:00:01",
        "payload": payload, "frame_type": "ipv4",
        "inner_ecn": inner_ecn, "outer_ecn_mode": outer_mode,
    })


def spawn(name: str, http_port: int, vxlan_port: int) -> subprocess.Popen:
    env = dict(
        os.environ,
        VTEP_NAME=name,
        VTEP_IP="127.0.0.1",
        VXLAN_PORT=str(vxlan_port),
    )
    proc = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "main:app", "--loop", "asyncio",
         "--host", "127.0.0.1", "--port", str(http_port)],
        cwd=APP_DIR, env=env,
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    deadline = time.time() + 20
    while time.time() < deadline:
        try:
            if api(http_port, "GET", "/api/health").get("ok"):
                return proc
        except (urllib.error.URLError, ConnectionError, OSError):
            time.sleep(0.3)
    proc.kill()
    raise RuntimeError(f"instance {name} failed to start")


def run_mobility_scenarios() -> None:
    # 1. initial advertisement: MAC lives behind B
    r = adv(A_HTTP, B_VTEP, 1)
    check("1. advertise MAC->B seq=1 accepted", r["accepted"], r["reason"])
    send_frame(A_HTTP, "f1")
    got = wait_payload(B_HTTP, "f1")
    check("1. B received f1 via VXLAN", got is not None and got["vni"] == VNI)

    # 2. migration to A with a larger sequence number
    r = adv(A_HTTP, A_VTEP, 2)
    check("2. mobility update MAC->A seq=2 accepted", r["accepted"], r["reason"])
    send_frame(A_HTTP, "f2")
    check("2. A (new location) received f2", wait_payload(A_HTTP, "f2") is not None)

    # 3. late old advertisement must not change routing
    r = adv(A_HTTP, B_VTEP, 1)
    check("3. late advertisement seq=1 ignored", not r["accepted"], r["reason"])
    send_frame(A_HTTP, "f3")
    check("3. frames still go to A (f3 received by A)",
          wait_payload(A_HTTP, "f3") is not None)
    time.sleep(0.6)
    check("3. B did NOT receive f3", "f3" not in payloads(B_HTTP))

    # 4. late old withdraw must not change routing
    r = wd(A_HTTP, B_VTEP, 1)
    check("4. late withdraw (old vtep, seq=1) ignored", not r["accepted"], r["reason"])
    send_frame(A_HTTP, "f4")
    check("4. frames still go to A (f4 received by A)",
          wait_payload(A_HTTP, "f4") is not None)
    time.sleep(0.6)
    check("4. B did NOT receive f4", "f4" not in payloads(B_HTTP))

    # 5. withdraw the current advertisement -> forwarding suspended
    r = wd(A_HTTP, A_VTEP, 2)
    check("5. withdraw current (A, seq=2) accepted", r["accepted"], r["reason"])
    res = send_frame(A_HTTP, "f5")
    drops = [x for x in res["results"] if x["action"] == "drop"]
    check("5. f5 dropped (no effective owner)",
          len(drops) == 1 and "withdrawn" in drops[0]["reason"],
          json.dumps(res))
    time.sleep(0.6)
    check("5. f5 not received anywhere",
          "f5" not in payloads(A_HTTP) and "f5" not in payloads(B_HTTP))

    # 6. seq not greater than the tombstone must not resume forwarding
    r = adv(A_HTTP, B_VTEP, 2)
    check("6. advertisement seq=2 (== tombstone) ignored", not r["accepted"], r["reason"])

    # 7. larger sequence number resumes forwarding
    r = adv(A_HTTP, B_VTEP, 3)
    check("7. advertisement seq=3 accepted (resume)", r["accepted"], r["reason"])
    send_frame(A_HTTP, "f6")
    check("7. B received f6 after resume", wait_payload(B_HTTP, "f6") is not None)


def run_ecn_scenarios() -> None:
    # After step 7 the active route on A is MAC -> B (seq=3).
    mode = state(A_HTTP)["self"]["overlay_mode"]
    check("8. overlay sender reports a transport mode",
          mode in ("raw", "tos"), json.dumps(state(A_HTTP)["self"]))
    print(f"    (outer transport mode on this host: {mode})")

    # 8. interleaved IPv4 frames: distinct marks, one shared source port.
    plan = [
        # payload, inner ECN, outer mode, expected outer ECN, expected final inner ECN
        ("ecn-e1-ect0-copy", 2, "copy", 2, 2),       # ECT(0), outer copies inner
        ("ecn-e2-ect0-ce",   2, "force-ce", 3, 3),   # forced outer CE -> inner CE
        ("ecn-e3-ect1-copy", 1, "copy", 1, 1),       # ECT(1) preserved
        ("ecn-e4-notect-ce", 0, "force-ce", 3, 0),   # Not-ECT + outer CE -> dropped
    ]
    drops_before = sum(1 for r in state(B_HTTP)["received"] if r["action"] == "drop")
    for payload, inner_ecn, outer_mode, _, _ in plan:
        queue_ipv4(A_HTTP, payload, inner_ecn, outer_mode)
    q = state(A_HTTP)["queue"]
    check("8. four IPv4 frames queued interleaved", len(q) == 4, json.dumps(q))

    release = api(A_HTTP, "POST", "/api/release")
    tx = [x for x in release["results"] if x["action"] == "tx"]
    check("8. all queued frames transmitted (receiver-side CE drop comes later)",
          len(tx) == 4, json.dumps(release))
    want_outer = {p[0]: p[3] for p in plan}
    got_outer = {x["id"]: x.get("outer_ecn") for x in tx}
    # map ids back via queue order is gone after release; compare the set of marks
    check("8. release results carry per-frame outer ECN marks",
          sorted(got_outer.values()) == sorted(want_outer.values()),
          json.dumps(release))

    def all_ecn_frames_seen(st):
        delivered = {r["payload"] for r in st["received"]
                     if r["inner_kind"] == "ipv4" and r["action"] == "deliver"}
        drops = [r for r in st["received"] if r["action"] == "drop"]
        if {"ecn-e1-ect0-copy", "ecn-e2-ect0-ce", "ecn-e3-ect1-copy"} <= delivered \
                and len(drops) > drops_before:
            return st
        return None

    st = wait_until(B_HTTP, all_ecn_frames_seen)
    check("8. B received all three deliverable IPv4 frames plus one CE drop",
          st is not None)
    if st is None:
        return

    by_payload = {r["payload"]: r for r in st["received"] if r["inner_kind"] == "ipv4"}
    # 8a. actual outer ECN seen on the wire matches each frame's intent
    for payload, _, _, exp_outer, _ in plan[:3]:
        rec = by_payload.get(payload)
        check(f"8. actual outer ECN on wire for {payload} == {exp_outer}",
              rec is not None and rec["outer_ecn"] == exp_outer,
              json.dumps(rec))
    # 8b. every frame shares the sender VTEP's own UDP source port
    src_ports = {r["from"].rsplit(":", 1)[1]
                 for r in st["received"]
                 if r["inner_kind"] == "ipv4" and r["payload"].startswith("ecn-")}
    check("8. all interleaved frames share one VTEP UDP source port (4789-equivalent)",
          src_ports == {str(A_VXLAN)}, str(src_ports))

    # 9. CE marking / preservation rules on the inner IPv4 header
    r1 = by_payload["ecn-e1-ect0-copy"]
    check("9. outer ECT(0): inner ECN preserved at ECT(0)",
          r1["inner_ecn_final"] == 2 and r1["inner_ecn"] == 2, json.dumps(r1))
    check("9. preserved frame inner IPv4 checksum valid",
          r1["checksum_ok"] is True, json.dumps(r1))
    r3 = by_payload["ecn-e3-ect1-copy"]
    check("9. outer ECT(1): inner ECN preserved at ECT(1)",
          r3["inner_ecn_final"] == 1, json.dumps(r3))
    r2 = by_payload["ecn-e2-ect0-ce"]
    check("9. outer CE + inner ECT(0): inner rewritten to CE",
          r2["inner_ecn"] == 2 and r2["inner_ecn_final"] == 3, json.dumps(r2))
    check("9. CE-rewritten inner IPv4 header checksum recomputed and valid",
          r2["checksum_ok"] is True, json.dumps(r2))

    # 10. outer CE + inner Not-ECT -> dropped with explicit reason
    drop_recs = [r for r in st["received"] if r["action"] == "drop"]
    notect = [r for r in drop_recs if r.get("inner_ecn") == 0 and r.get("outer_ecn") == 3]
    check("10. outer CE + inner Not-ECT frame dropped",
          len(notect) >= 1, json.dumps(drop_recs))
    if notect:
        check("10. drop reason explains non-ECT congestion handling",
              "Not-ECT" in notect[0]["reason"] and "dropped" in notect[0]["reason"],
              notect[0]["reason"])

    # 11. plain text frames still flow as before (outer Not-ECT, raw payload)
    send_frame(A_HTTP, "text-still-works")
    rec = wait_payload(B_HTTP, "text-still-works")
    check("11. text frame delivered unchanged",
          rec is not None and rec["inner_kind"] == "raw" and rec["payload"] == "text-still-works",
          json.dumps(rec))
    if rec is not None:
        check("11. text frame outer ECN is Not-ECT on the wire",
              rec["outer_ecn"] == 0, json.dumps(rec))


def run_raw_builder_unit_check() -> None:
    """The hand-built outer header (raw mode) must itself be a valid IPv4/UDP
    datagram with the requested ECN, even on hosts where sending raw packets
    is not permitted."""
    from vxlan import parse_ipv4_packet, build_vxlan_packet, build_frame
    from overlay import OverlaySender

    class DummySock:
        def setsockopt(self, *a):
            return None

    sender = OverlaySender(DummySock(), local_port=4789)
    try:
        vxlan = build_vxlan_packet(
            100, build_frame(MAC, "02:00:00:00:00:01", b"x"))
        for ecn in range(4):
            outer = sender._build_outer_packet(
                "192.0.2.1", "192.0.2.2", 4789, 4789, ecn, vxlan)
            info = parse_ipv4_packet(outer)
            ok = (
                info["checksum_ok"] and info["ecn"] == ecn
                and info["protocol"] == 17
                and info["udp_src_port"] == 4789 and info["udp_dst_port"] == 4789
                and info["udp_payload"] == vxlan
            )
            detail = {
                k: v for k, v in info.items()
                if not isinstance(v, (bytes, bytearray))
            }
            check(f"12. raw outer header valid for ECN={ecn} (checksum/ports/ECN)", ok,
                  json.dumps(detail))
    finally:
        sender.close()


def main() -> int:
    print(f"spawning A (http:{A_HTTP} vxlan:{A_VXLAN}) and B (http:{B_HTTP} vxlan:{B_VXLAN})")
    pa = spawn("drill-a", A_HTTP, A_VXLAN)
    pb = spawn("drill-b", B_HTTP, B_VXLAN)
    try:
        run_mobility_scenarios()
        run_ecn_scenarios()
        run_raw_builder_unit_check()
    finally:
        pa.terminate()
        pb.terminate()
        pa.wait(timeout=5)
        pb.wait(timeout=5)

    print()
    if failures:
        print(f"{len(failures)} check(s) FAILED")
        return 1
    print("all checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
