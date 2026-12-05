#!/usr/bin/env python3
"""
Crimson OS 2.0 Test — Fail-Closed Repository Verifier (`verify_repo.py`)
Phase: LIVE (Math Edition)

Single-command (< 2s, CPU-only, zero GPU/Ollama required) verification of:
  1. Top-level SHA256SUMS.txt integrity across every tracked file in the repo.
  2. artifacts/SHA256SUMS.txt + 75,936 B uint16[6328][6] LUT sentinel halts.
  3. Offline replay of `examples/verified_qwen35_4b/Node_0_BlackBox.md`
     (SHA-256 chain + L2 LUT state reproduction + operator_review provenance).
  4. Cross-restart replay-ID rejection and strict non-abelian Q-lockout unit checks.
"""

from __future__ import annotations

import sys
import tempfile
from pathlib import Path

from agent_bridge_blackbox import AgentBridgeBlackBox
from gatekeeper_api import CalibratedToken, SovereignGate
from socket_l2 import EXPECTED_LUT_BYTES, L2Socket, SENTINEL, sha256_file

ROOT = Path(__file__).resolve().parent


def main() -> int:
    errors: list[str] = []

    # 1. Verify top-level SHA256SUMS.txt
    sums_path = ROOT / "SHA256SUMS.txt"
    if not sums_path.exists():
        errors.append("Missing top-level SHA256SUMS.txt")
    else:
        count = 0
        for line in sums_path.read_text(encoding="utf-8-sig").splitlines():
            line = line.strip()
            if not line:
                continue
            expected, rel = line.split(None, 1)
            target = ROOT / rel.strip()
            if not target.exists():
                errors.append(f"Missing tracked file: {rel}")
                continue
            actual = sha256_file(target)
            if actual != expected.lower():
                errors.append(f"SHA256 mismatch on {rel}: expected {expected}, got {actual}")
            else:
                count += 1
        print(f"OK TOP-LEVEL MANIFEST : {count} tracked files matched SHA256SUMS.txt")

    # 2. Verify binary LUTs & poison sentinels
    for lut_name, active in [("a5_60.lut", 60), ("s3_6.lut", 6)]:
        sock = L2Socket(ROOT / "artifacts", lut_filename=lut_name, verify_sha=True)
        if sock.lut_path.stat().st_size != EXPECTED_LUT_BYTES:
            errors.append(f"{lut_name} unexpected size")
        if int(sock.lut[active, 0]) != SENTINEL:
            errors.append(f"{lut_name} poison slot {active} != {SENTINEL}")
        print(f"OK BINARY LUT         : {lut_name} (75,936 B, active={active}, poison_halt=True)")

    # 3. Verify frozen reference Black Box offline
    ex_bb = ROOT / "examples" / "verified_qwen35_4b" / "Node_0_BlackBox.md"
    rep = AgentBridgeBlackBox.replay_and_verify(ex_bb, ROOT / "artifacts", lut_filename="a5_60.lut")
    if not rep.ok:
        errors.append(f"Frozen example Black Box replay failed: {rep.error}")
    else:
        print(
            f"OK FROZEN BLACK BOX   : {rep.frames_verified} frames verified "
            f"({rep.committed_crystal_steps} COMMITTED + {rep.poison_halts} POISON_HALT + "
            f"{rep.operator_resolved} RESOLVED + {rep.operator_denied} DENIED)"
        )

    # 4. Unit-verify cross-restart replay-ID persistence & strict Q lockout
    with tempfile.TemporaryDirectory() as td:
        tdir = Path(td)
        sock1 = L2Socket(ROOT / "artifacts", lut_filename="a5_60.lut", verify_sha=False)
        bb1 = AgentBridgeBlackBox(tdir / "bb.md", tdir / "q.jsonl", sock1.lut_sha256, "a5_60.lut")
        g1 = SovereignGate(sock1, bb1, halt_on_pending_q=True)
        tok = CalibratedToken(action_id=1, confidence=0.99, model_provenance="test", raw_command="cw", token_id="tok_fixed_1")
        d1 = g1.evaluate_and_commit(tok)
        if not d1.committed:
            errors.append("Expected initial token to commit")

        # Simulate process restart -> new SovereignGate over same Black Box must reject replayed token_id
        sock2 = L2Socket(ROOT / "artifacts", lut_filename="a5_60.lut", verify_sha=False)
        sock2.state_click = bb1.current_state_from_blackbox()
        bb2 = AgentBridgeBlackBox(tdir / "bb.md", tdir / "q.jsonl", sock2.lut_sha256, "a5_60.lut")
        g2 = SovereignGate(sock2, bb2, halt_on_pending_q=True)
        d_rep = g2.evaluate_and_commit(tok)
        if d_rep.committed or d_rep.contract_failed != "REPLAY_ID":
            errors.append(f"Cross-restart replay-ID guard failed: got {d_rep}")
        # Now g2 has 1 pending item in Q (from d_rep) -> strict lockout must block next valid token until cleared!
        tok2 = CalibratedToken(action_id=2, confidence=0.99, model_provenance="test", raw_command="ccw", token_id="tok_fixed_2")
        d_lock = g2.evaluate_and_commit(tok2)
        if d_lock.committed or d_lock.contract_failed != "PENDING_Q_LOCKOUT":
            errors.append(f"Strict pending-Q lockout failed: got {d_lock}")
        print("OK SECURITY INVARIANTS: cross-restart REPLAY_ID + strict PENDING_Q_LOCKOUT verified")

    if errors:
        for e in errors:
            print(f"VERIFY FAIL: {e}", file=sys.stderr)
        return 1

    print("\nALL REPOSITORY VERIFICATION CHECKS PASSED.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
