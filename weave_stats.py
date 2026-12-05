#!/usr/bin/env python3
"""
Crimson OS 2.0 Test — Weaver Telemetry + Hardened Cockpit HTTP Server (`weave_stats.py`)
Phase: LIVE (Math Edition)

Hardened Guarantees (Carbon-High Pass):
  - Atomic snapshots guarded by `gate.lock` (`threading.RLock()`).
  - Bounded HTTP request body (`MAX_BODY_BYTES = 65_536`, HTTP 413 on oversize,
    HTTP 400 on malformed JSON/headers — zero unhandled 500 tracebacks).
  - Raw uncoerced field pass-through so non-integer `action_id` or non-numeric
    `confidence` payloads fail closed cleanly inside `SovereignGate` (`HTTP 422`).
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from bulb_client import OllamaStatelessBulb, SimulatedBulb, check_ollama_available
from config import CrimsonConfig
from gatekeeper_api import CalibratedToken, SovereignGate

MAX_BODY_BYTES = 65_536
KNOWN_GATE_KEYS = frozenset(
    {"command", "action_id", "confidence", "model_provenance", "raw_command", "kv_cache_bytes", "reason", "timestamp_utc", "token_id"}
)


def build_telemetry_snapshot(gate: SovereignGate, *, bulb_model: str, mode: str) -> dict[str, Any]:
    with gate.lock:
        return {
            "phase": "LIVE (Math Edition)",
            "updated_utc": datetime.now(timezone.utc).isoformat(),
            "mode": mode,
            "bulb_model": bulb_model,
            "lut_socket": gate.socket.lut_filename,
            "lut_sha256": gate.socket.lut_sha256,
            "lut_bytes": int(gate.socket.lut.nbytes),
            "state_click": gate.socket.state_click,
            "group_label": gate.socket.group_label,
            "kv_bytes_growth": 0,
            "lut_ns_median": gate.socket.median_ns,
            "total_committed": gate.total_committed,
            "ig_halts": gate.total_halts,
            "escalation_queue_depth": gate.blackbox.escalation_depth(),
            "blackbox_seq": gate.blackbox.seq,
            "blackbox_head_hash": gate.blackbox.head_hash,
        }


def write_telemetry(path: Path, snapshot: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="\n") as f:
        f.write(json.dumps(snapshot, indent=2) + "\n")


def serve_cockpit_api(cfg: CrimsonConfig, gate: SovereignGate, *, use_live_ollama: bool = True) -> None:
    models = check_ollama_available(cfg.ollama_base_url) if use_live_ollama else []
    if models:
        model_name = cfg.ollama_model if cfg.ollama_model in models else models[0]
        bulb: Any = OllamaStatelessBulb(cfg.ollama_base_url, model_name)
        mode = "live_ollama"
    else:
        model_name = "sim:stateless_bulb_v2"
        bulb = SimulatedBulb()
        mode = "simulated"

    class CockpitHandler(BaseHTTPRequestHandler):
        def _send_json(self, code: int, payload: dict[str, Any]) -> None:
            raw = json.dumps(payload, indent=2).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:  # noqa: N802
            if self.path in ("/", "/status"):
                snap = build_telemetry_snapshot(gate, bulb_model=model_name, mode=mode)
                write_telemetry(cfg.telemetry_path, snap)
                self._send_json(200, snap)
                return
            self._send_json(404, {"error": f"Unknown route: {self.path}"})

        def do_POST(self) -> None:  # noqa: N802
            if self.path not in ("/gate", "/build"):
                self._send_json(404, {"error": f"Unknown route: {self.path}"})
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                self._send_json(400, {"error": "Invalid Content-Length header"})
                return
            if length < 0:
                self._send_json(400, {"error": "Negative Content-Length header"})
                return
            if length > MAX_BODY_BYTES:
                self._send_json(413, {"error": f"Payload exceeds {MAX_BODY_BYTES} bytes"})
                return
            try:
                body = json.loads(self.rfile.read(length).decode("utf-8")) if length > 0 else {}
            except Exception as exc:
                self._send_json(400, {"error": f"Malformed JSON body: {exc}"})
                return
            if not isinstance(body, dict):
                self._send_json(400, {"error": "JSON body must be an object"})
                return

            extra_fields = {k: v for k, v in body.items() if k not in KNOWN_GATE_KEYS}

            if "command" in body:
                if not isinstance(body["command"], str):
                    self._send_json(400, {"error": "'command' must be a string"})
                    return
                tok = bulb.unpack(body["command"])
                if extra_fields:
                    tok = CalibratedToken(**{**tok.to_dict(), "extra_fields": extra_fields})
            elif "action_id" in body:
                tok_kwargs: dict[str, Any] = {
                    "action_id": body["action_id"],
                    "confidence": body.get("confidence", 0.0),
                    "model_provenance": str(body.get("model_provenance", "http:direct")),
                    "raw_command": str(body.get("raw_command", "")),
                    "kv_cache_bytes": body.get("kv_cache_bytes", 0),
                    "calibration_source": "http_direct_token",
                    "reason": str(body.get("reason", "direct_token")),
                    "extra_fields": extra_fields,
                }
                if "timestamp_utc" in body:
                    tok_kwargs["timestamp_utc"] = str(body["timestamp_utc"])
                if "token_id" in body:
                    tok_kwargs["token_id"] = body["token_id"]
                tok = CalibratedToken(**tok_kwargs)
            else:
                self._send_json(400, {"error": "Provide either 'command' (English text) or 'action_id' + 'confidence'."})
                return

            with gate.lock:
                dec = gate.evaluate_and_commit(tok)
                snap = build_telemetry_snapshot(gate, bulb_model=model_name, mode=mode)
                write_telemetry(cfg.telemetry_path, snap)

            self._send_json(
                200 if dec.committed else 422,
                {
                    "decision": dec.__dict__,
                    "telemetry": snap,
                },
            )

        def log_message(self, fmt: str, *args: Any) -> None:
            print(f"[cockpit:{cfg.cockpit_port}] {fmt % args}", flush=True)

    server = ThreadingHTTPServer((cfg.cockpit_host, cfg.cockpit_port), CockpitHandler)
    print(
        f"Crimson OS 2.0 Cockpit Telemetry Server (Math Edition · LIVE)\n"
        f"  Listening : http://{cfg.cockpit_host}:{cfg.cockpit_port} (GET /status, POST /gate)\n"
        f"  Bulb      : {model_name} ({mode})\n"
        f"  LUT Socket: {gate.socket.lut_filename} (sha256:{gate.socket.lut_sha256[:16]}...)\n"
        f"  Black Box : {cfg.blackbox_path}\n",
        flush=True,
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nCockpit server stopped cleanly.")
    finally:
        server.server_close()
