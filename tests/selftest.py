#!/usr/bin/env python3
"""End-to-end drill self-test (stdlib only).

Spawns two app instances (A and B) on localhost with distinct HTTP and VXLAN
ports, then drives the REST API exactly like the web page would:

  1. advertise MAC -> B seq=1, release queued frame      -> B receives it
  2. advertise MAC -> A seq=2 (migration, larger seq)    -> A receives it
  3. late old advertisement (B, seq=1)                   -> ignored, path unchanged
  4. late old withdraw (B, seq=1)                        -> ignored, path unchanged
  5. withdraw current advertisement (A, seq=2)           -> frames dropped
  6. advertisement with seq<=2                           -> ignored (tombstone)
  7. advertisement with seq=3                            -> forwarding resumes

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


def spawn(name: str, http_port: int, vxlan_port: int) -> subprocess.Popen:
    env = dict(
        os.environ,
        VTEP_NAME=name,
        VTEP_IP="127.0.0.1",
        VXLAN_PORT=str(vxlan_port),
    )
    proc = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "main:app",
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


def main() -> int:
    print(f"spawning A (http:{A_HTTP} vxlan:{A_VXLAN}) and B (http:{B_HTTP} vxlan:{B_VXLAN})")
    pa = spawn("drill-a", A_HTTP, A_VXLAN)
    pb = spawn("drill-b", B_HTTP, B_VXLAN)
    try:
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
