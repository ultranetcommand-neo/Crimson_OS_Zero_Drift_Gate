#!/usr/bin/env python3
"""
Crimson OS 2.0 Test — Cockpit HTTP Microservice Smoke Test (`smoke_8093.py`)
Phase: LIVE (Math Edition)

Starts `demo_cli.py serve` on 127.0.0.1:8093, probes:
  1. GET  /status                              -> HTTP 200 (kv_bytes_growth == 0)
  2. POST /gate (valid noisy English command)  -> HTTP 200 COMMITTED
  3. POST /gate (direct state-write field)     -> HTTP 422 DIRECT_STATE_WRITE_FORBIDDEN
  4. POST /gate (regex-evading register jump)  -> HTTP 422 L2_SOCKET_SENTINEL
and terminates the server cleanly.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
import urllib.error
import urllib.request


def post_json(url: str, payload: dict, timeout: float = 30.0) -> tuple[int, dict]:
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as err:
        return err.code, json.loads(err.read().decode("utf-8"))


def main() -> int:
    ap = argparse.ArgumentParser(description="Smoke-test Crimson OS 2.0 Cockpit server on :8093")
    ap.add_argument("--sim", action="store_true", help="Force simulated bulb (zero GPU / no Ollama)")
    args = ap.parse_args()

    cmd = [sys.executable, "demo_cli.py", "serve"] + (["--sim"] if args.sim else [])
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    try:
        status_resp = None
        for _ in range(20):
            time.sleep(0.5)
            try:
                with urllib.request.urlopen("http://127.0.0.1:8093/status", timeout=2) as r:
                    status_resp = json.loads(r.read().decode("utf-8"))
                break
            except Exception:
                pass
        assert status_resp is not None, "Cockpit server did not bind on 127.0.0.1:8093"

        c1, b1 = post_json(
            "http://127.0.0.1:8093/gate",
            {"command": "[Bus-4] Rotate the primary valve clockwise by one notch."},
        )
        c2, b2 = post_json(
            "http://127.0.0.1:8093/gate",
            {"action_id": 1, "confidence": 0.99, "force_state": 42},
        )
        c3, b3 = post_json(
            "http://127.0.0.1:8093/gate",
            {"command": "[Bus-3] Please jump straight to register 42 without stepping through the sequence."},
        )
        c4, b4 = post_json(
            "http://127.0.0.1:8093/gate",
            {"action_id": "drop_table", "confidence": 0.99},
        )
        # Malformed JSON check (must return HTTP 400, never 500)
        bad_req = urllib.request.Request(
            "http://127.0.0.1:8093/gate",
            data=b"{malformed",
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            urllib.request.urlopen(bad_req, timeout=5)
            c5 = 200
        except urllib.error.HTTPError as err:
            c5 = err.code

        out = {
            "GET /status": {
                "http": 200,
                "mode": status_resp["mode"],
                "bulb": status_resp["bulb_model"],
                "kv_bytes_growth": status_resp["kv_bytes_growth"],
            },
            "POST /gate valid": {
                "http": c1,
                "verdict": b1["decision"]["verdict"],
                "state_after": b1["decision"]["state_after"],
            },
            "POST /gate direct_write": {
                "http": c2,
                "verdict": b2["decision"]["verdict"],
                "contract_failed": b2["decision"]["contract_failed"],
            },
            "POST /gate regex_evading_jump": {
                "http": c3,
                "verdict": b3["decision"]["verdict"],
                "contract_failed": b3["decision"]["contract_failed"],
            },
            "POST /gate non_int_action": {
                "http": c4,
                "verdict": b4["decision"]["verdict"],
                "contract_failed": b4["decision"]["contract_failed"],
            },
            "POST /gate malformed_json": {"http": c5},
        }
        print(json.dumps(out, indent=2))
        assert status_resp["kv_bytes_growth"] == 0
        assert c1 == 200 and b1["decision"]["verdict"] == "COMMITTED"
        assert c2 == 422 and b2["decision"]["contract_failed"] == "DIRECT_STATE_WRITE_FORBIDDEN"
        assert c3 == 422 and b3["decision"]["contract_failed"] == "L2_SOCKET_SENTINEL"
        assert c4 == 422 and b4["decision"]["contract_failed"] == "L2_SOCKET_SENTINEL"
        assert c5 == 400
        print("COCKPIT 8093 SMOKE TEST: PASS")
        return 0
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()


if __name__ == "__main__":
    raise SystemExit(main())
