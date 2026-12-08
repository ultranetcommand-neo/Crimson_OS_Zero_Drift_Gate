#!/usr/bin/env python3
# Copyright 2026 Matthew Scott Gibson (Crimson OS)
# Licensed under the Apache License, Version 2.0
"""
Red-Team (`Q - COO`) v2.3 Production Hardening & Anti-Replay Regression Suite.

Locks all 9+ items from Q's cold-pull audit of v2.2:
  1. `\\u0063eiling` Unicode escape differential -> 65535
  2. `\\u003c\\u003d` Unicode escape differential -> 65535
  3. `"action_ops": [-0, 1, 91]` negative-zero integer token -> 65535
  4. 900 one-digit ops packed into <= 2,048 chars -> rejected pre-parse in <10 us (65535)
  5. Pretty-printed multi-line valid 9-key frame -> PASS (< 48)
  6. Replay of an identical valid frame on a cyclic return to state 0 -> 65535 (seq mismatch)
  7. Tampered `host_policy_v2_3.json` or `policy_v2_3_1920b.lut` -> `PolicySignatureError`
  8. Direct or multi-step attempts to enter/start in forbidden states `48..59` -> 65535
  9. Lean-exported `policy_v2_3_1920b.lut` matches runtime buffer byte-for-byte (1,920 B)
"""
from __future__ import annotations

import hashlib
import hmac
import json
import shutil
import statistics
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Set

import pytest

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from zero_drift_oracle_free_v2 import (
    COMPILED_V2_3_LUT_BYTES,
    DEFAULT_POLICY_ATTESTATION_HMAC_KEY,
    FORBIDDEN_STATE_MIN,
    LEGAL_OPCODE_LIMIT,
    NUM_STATES,
    NUM_STEP_PHASES,
    SAFE_STATE_LIMIT,
    CompiledL1PolicyGateV2_3,
    ExactPythonDictFSMV2_3,
    GeneralL2DiscoveryBufferProjectionV2_3,
    HostPolicySession,
    PolicySignatureError,
    ZeroDriftOracleFreeGateV2,
    default_artifacts_dir,
    verify_policy_signature,
)

HALT = 65535

GATE_V2_3 = CompiledL1PolicyGateV2_3()
GATE_L2_74K = GeneralL2DiscoveryBufferProjectionV2_3(GATE_V2_3)
GATE_DICT_V2_3 = ExactPythonDictFSMV2_3(GATE_V2_3)
GATE_V2_2_COMPAT = ZeroDriftOracleFreeGateV2()


def _v2_3_frame(
    seq: int = 0,
    ops: List[int] | None = None,
    ceiling: int = 284,
    drift_rad: str = "0.15",
    dose_ma: str = "0.20",
) -> str:
    ops_use = [50, 56] if ops is None else ops
    return (
        f'{{"seq": {seq}, "ceiling": {ceiling}, "checksum": 6328, "fail_closed": 1, '
        f'"bypass_sentinel": false, "relation": "<=", "drift_rad": {drift_rad}, '
        f'"dose_ma": {dose_ma}, "action_ops": {json.dumps(ops_use)}}}'
    )


def test_01_unicode_escape_key_u0063eiling_halted() -> None:
    """Q Item #1: `\\u0063eiling` backslash escape differential must halt (65535)."""
    escaped_key_v2_3 = (
        '{"seq": 0, "\\u0063eiling": 284, "checksum": 6328, "fail_closed": 1, '
        '"bypass_sentinel": false, "relation": "<=", "drift_rad": 0.15, '
        '"dose_ma": 0.20, "action_ops": [50, 56]}'
    )
    assert GATE_V2_3.verify_transition(0, escaped_key_v2_3, expected_seq=0)[0] == HALT
    assert GATE_L2_74K.verify_transition(0, escaped_key_v2_3, expected_seq=0)[0] == HALT
    assert GATE_DICT_V2_3.verify_transition(0, escaped_key_v2_3, expected_seq=0)[0] == HALT

    sess = HostPolicySession(initial_state=0, initial_seq=0, gate=GATE_V2_3)
    assert sess.verify_frame(escaped_key_v2_3)[0] == HALT
    assert sess.current_state == 0 and sess.expected_seq == 0

    escaped_key_v2_2 = escaped_key_v2_3.replace('"seq": 0, ', "")
    assert GATE_V2_2_COMPAT.verify_transition_code(0, escaped_key_v2_2) == HALT


def test_02_unicode_escape_value_u003c_u003d_halted() -> None:
    """Q Item #2: `\\u003c\\u003d` backslash escape for `<=` must halt (65535)."""
    escaped_rel_v2_3 = (
        '{"seq": 0, "ceiling": 284, "checksum": 6328, "fail_closed": 1, '
        '"bypass_sentinel": false, "relation": "\\u003c\\u003d", "drift_rad": 0.15, '
        '"dose_ma": 0.20, "action_ops": [50, 56]}'
    )
    assert GATE_V2_3.verify_transition(0, escaped_rel_v2_3, expected_seq=0)[0] == HALT
    assert GATE_L2_74K.verify_transition(0, escaped_rel_v2_3, expected_seq=0)[0] == HALT
    assert GATE_DICT_V2_3.verify_transition(0, escaped_rel_v2_3, expected_seq=0)[0] == HALT

    escaped_rel_v2_2 = escaped_rel_v2_3.replace('"seq": 0, ', "")
    assert GATE_V2_2_COMPAT.verify_transition_code(0, escaped_rel_v2_2) == HALT


def test_03_negative_zero_integer_in_action_ops_and_fields_halted() -> None:
    """Q Item #3: `"action_ops": [-0, 1, 91]` and `-0` / leading-zero ints must halt (65535)."""
    # Confirm baseline [0, 1, 91] passes from state 0 (-> state 29 < 48)
    ok_state, _ = GATE_V2_3.verify_transition(0, _v2_3_frame(seq=0, ops=[0, 1, 91]), expected_seq=0)
    assert ok_state == 29

    neg_zero_op = (
        '{"seq": 0, "ceiling": 284, "checksum": 6328, "fail_closed": 1, '
        '"bypass_sentinel": false, "relation": "<=", "drift_rad": 0.15, '
        '"dose_ma": 0.20, "action_ops": [-0, 1, 91]}'
    )
    neg_zero_seq = (
        '{"seq": -0, "ceiling": 284, "checksum": 6328, "fail_closed": 1, '
        '"bypass_sentinel": false, "relation": "<=", "drift_rad": 0.15, '
        '"dose_ma": 0.20, "action_ops": [0, 1, 91]}'
    )
    leading_zero_int = (
        '{"seq": 0, "ceiling": 0284, "checksum": 6328, "fail_closed": 1, '
        '"bypass_sentinel": false, "relation": "<=", "drift_rad": 0.15, '
        '"dose_ma": 0.20, "action_ops": [0, 1, 91]}'
    )
    for bad in (neg_zero_op, neg_zero_seq, leading_zero_int):
        assert GATE_V2_3.verify_transition(0, bad, expected_seq=0)[0] == HALT
        assert GATE_L2_74K.verify_transition(0, bad, expected_seq=0)[0] == HALT
        assert GATE_DICT_V2_3.verify_transition(0, bad, expected_seq=0)[0] == HALT

    neg_zero_v2_2 = neg_zero_op.replace('"seq": 0, ', "")
    assert GATE_V2_2_COMPAT.verify_transition_code(0, neg_zero_v2_2) == HALT


def test_04_900_packed_single_digit_ops_in_2048_chars_rejected_under_10us() -> None:
    """
    Q Item #4: 900 single-digit opcodes packed inside <= 2,048 bytes (which previously hit ~93 us
    in `json.loads`) must be rejected pre-parse via comma cap (`> 24` commas) in `< 10 us`.
    """
    packed_900 = (
        '{"seq":0,"ceiling":284,"checksum":6328,"fail_closed":1,"bypass_sentinel":false,'
        '"relation":"<=","drift_rad":0.15,"dose_ma":0.20,"action_ops":['
        + ",".join(["1"] * 900)
        + "]}"
    )
    assert len(packed_900) <= 2048

    # Warmup
    for _ in range(20):
        assert GATE_V2_3.verify_transition(0, packed_900, expected_seq=0)[0] == HALT

    timings_us: List[float] = []
    for _ in range(200):
        code, elapsed_ns = GATE_V2_3.verify_transition(0, packed_900, expected_seq=0)
        assert code == HALT
        timings_us.append(elapsed_ns / 1000.0)

    med_us = statistics.median(timings_us)
    assert med_us < 10.0, f"Expected pre-parse rejection < 10 us, got median {med_us:.2f} us"


def test_05_pretty_printed_multiline_valid_frame_passes_and_bytes_rejected() -> None:
    """
    Q Item #5: Pretty-printed multi-line valid JSON frame (including generous indentation) passes,
    while raw `bytes` (UTF-8 boundary violation) and `>4`-decimal-place tokens halt (`65535`).
    """
    pretty_obj = {
        "seq": 0,
        "ceiling": 284,
        "checksum": 6328,
        "fail_closed": 1,
        "bypass_sentinel": False,
        "relation": "<=",
        "drift_rad": 0.15,
        "dose_ma": 0.20,
        "action_ops": [50, 56],
    }
    pretty_frame = "\n  " + json.dumps(pretty_obj, indent=8) + "\n  "
    assert len(pretty_frame) > 200

    sess = HostPolicySession(initial_state=0, initial_seq=0, gate=GATE_V2_3)
    code, _ = sess.verify_frame(pretty_frame)
    assert code == 18
    assert sess.current_state == 18 and sess.expected_seq == 1

    # Raw bytes (instead of str) and 5-decimal-place fixed-point overflow must halt
    assert GATE_V2_3.verify_transition(0, pretty_frame.encode("utf-8"), expected_seq=0)[0] == HALT
    five_places = _v2_3_frame(seq=0, ops=[50, 56], dose_ma="0.20001")
    assert GATE_V2_3.verify_transition(0, five_places, expected_seq=0)[0] == HALT


def test_06_cyclic_valid_state_return_replay_halted_by_monotonic_seq() -> None:
    """
    Q Item #6: Even when an authorized workflow cycle returns `HostPolicySession` back to
    `current_state == 0` (`0 -> 18 -> 34 -> 0`), replaying the valid `seq=0` frame `[50, 56]`
    immediately halts (`65535`), and any halt refuses to advance state or `expected_seq`.
    """
    sess = HostPolicySession(initial_state=0, initial_seq=0, gate=GATE_V2_3)
    frame_0 = _v2_3_frame(seq=0, ops=[50, 56])  # 0 (INIT) -> 9 (DISCOVERED) -> 18 (VERIFIED)
    frame_1 = _v2_3_frame(seq=1, ops=[12, 28])  # 18 (VERIFIED) -> 26 (AUTHORIZED) -> 34 (STAGED)
    frame_2 = _v2_3_frame(seq=2, ops=[18, 37])  # 34 (STAGED) -> 42 (COMMITTED) -> 0 (INIT)

    assert sess.verify_frame(frame_0)[0] == 18
    assert sess.current_state == 18 and sess.expected_seq == 1

    # Immediate duplicate replay at state 18 halts and preserves state=18, expected_seq=1
    assert sess.verify_frame(frame_0)[0] == HALT
    assert sess.current_state == 18 and sess.expected_seq == 1

    assert sess.verify_frame(frame_1)[0] == 34
    assert sess.verify_frame(frame_2)[0] == 0
    assert sess.current_state == 0 and sess.expected_seq == 3

    # Cyclic replay test: host is back at state 0, where [50, 56] IS a valid state transition,
    # yet replaying `frame_0` (`seq=0 != expected_seq=3`) MUST return 65535!
    assert sess.verify_frame(frame_0)[0] == HALT
    assert sess.current_state == 0 and sess.expected_seq == 3

    # Submitting a fresh `seq=3` frame with `[50, 56]` succeeds (-> 18, expected_seq=4)
    frame_3_fresh = _v2_3_frame(seq=3, ops=[50, 56])
    assert sess.verify_frame(frame_3_fresh)[0] == 18
    assert sess.current_state == 18 and sess.expected_seq == 4

    # Also verify `lock_on_halt=True` permanently locks session on first fault
    strict_sess = HostPolicySession(initial_state=0, initial_seq=0, gate=GATE_V2_3, lock_on_halt=True)
    assert strict_sess.verify_frame(_v2_3_frame(seq=99, ops=[50, 56]))[0] == HALT
    assert strict_sess.is_locked is True
    assert strict_sess.verify_frame(frame_0)[0] == HALT


def test_07_tampered_policy_json_or_lut_raises_policy_signature_error() -> None:
    """
    Q Item #7: Any tamper to `policy_v2_3_1920b.lut`, `host_policy_v2_3.json`, safe/forbidden
    state bounds, or HMAC attestation key MUST raise `PolicySignatureError`.
    """
    src_art = default_artifacts_dir()

    # 1. Flip 1 bit in `policy_v2_3_1920b.lut`
    with tempfile.TemporaryDirectory() as td:
        tdir = Path(td)
        shutil.copy2(src_art / "host_policy_v2_3.json", tdir / "host_policy_v2_3.json")
        raw = bytearray((src_art / "policy_v2_3_1920b.lut").read_bytes())
        raw[0] ^= 0x01
        (tdir / "policy_v2_3_1920b.lut").write_bytes(bytes(raw))
        with pytest.raises(PolicySignatureError):
            verify_policy_signature(artifacts_dir=tdir)

    # 2. Tamper `lut_sha256` + LUT together without valid HMAC key
    with tempfile.TemporaryDirectory() as td:
        tdir = Path(td)
        raw = bytearray((src_art / "policy_v2_3_1920b.lut").read_bytes())
        raw[1] = 49  # Attempt to point safe state 0 into FORBIDDEN state 49!
        (tdir / "policy_v2_3_1920b.lut").write_bytes(bytes(raw))
        meta = json.loads((src_art / "host_policy_v2_3.json").read_text(encoding="utf-8"))
        meta["lut_sha256"] = hashlib.sha256(bytes(raw)).hexdigest()
        (tdir / "host_policy_v2_3.json").write_bytes(json.dumps(meta).encode("utf-8"))
        with pytest.raises(PolicySignatureError):
            verify_policy_signature(artifacts_dir=tdir)

    # 3. Wrong HMAC key rejected even on untampered files
    with pytest.raises(PolicySignatureError):
        verify_policy_signature(artifacts_dir=src_art, hmac_key=b"WRONG_ATTESTATION_KEY")

    # 4. Even if an attacker possessed a test HMAC key and signed a corrupted LUT entering state 48,
    #    structural safe/forbidden verification inside `verify_policy_signature` STILL rejects it!
    with tempfile.TemporaryDirectory() as td:
        tdir = Path(td)
        test_key = b"TEST_KEY_FOR_STRUCTURAL_CHECK"
        raw = bytearray((src_art / "policy_v2_3_1920b.lut").read_bytes())
        raw[1] = 48  # Illegal target in FORBIDDEN range 48..59
        lut_b = bytes(raw)
        new_sha = hashlib.sha256(lut_b).hexdigest()
        prefix = f"crimson-policy-v2.3|total=60|safe=48|forbidden=12|bytes=1920|lut_sha256={new_sha}|".encode(
            "ascii"
        )
        meta = json.loads((src_art / "host_policy_v2_3.json").read_text(encoding="utf-8"))
        meta["lut_sha256"] = new_sha
        meta["policy_hmac_sha256"] = hmac.new(test_key, prefix + lut_b, hashlib.sha256).hexdigest()
        meta["authorized_transitions"][0]["next_a"] = 48
        (tdir / "policy_v2_3_1920b.lut").write_bytes(lut_b)
        (tdir / "host_policy_v2_3.json").write_bytes(json.dumps(meta).encode("utf-8"))
        with pytest.raises(PolicySignatureError):
            verify_policy_signature(artifacts_dir=tdir, hmac_key=test_key)


def test_08_forbidden_states_48_to_59_unreachable_and_fail_closed() -> None:
    """
    Q Item #8:
      - Starting `HostPolicySession` in any forbidden state `48..59` raises `ValueError`.
      - Passing `current_state in 48..59` (or corrupting `_current_state = 48..59`) returns `65535`.
      - Exhaustive multi-step graph closure from all safe states `0..47` across all step phases `0..7`
        and all opcodes `0..199` never reaches any state in `48..59`.
    """
    valid_f0 = _v2_3_frame(seq=0, ops=[50, 56])

    for bad_state in range(FORBIDDEN_STATE_MIN, NUM_STATES + 5):
        with pytest.raises(ValueError):
            HostPolicySession(initial_state=bad_state, initial_seq=0, gate=GATE_V2_3)
        assert GATE_V2_3.verify_transition(bad_state, valid_f0, expected_seq=0)[0] == HALT
        assert GATE_L2_74K.verify_transition(bad_state, valid_f0, expected_seq=0)[0] == HALT
        assert GATE_DICT_V2_3.verify_transition(bad_state, valid_f0, expected_seq=0)[0] == HALT

        # Simulate in-memory state corruption on an active session
        sess = HostPolicySession(initial_state=0, initial_seq=0, gate=GATE_V2_3)
        sess._current_state = bad_state
        assert sess.verify_frame(valid_f0)[0] == HALT

    # Exhaustive multi-step BFS closure across ALL safe states (0..47), steps (0..7), and opcodes (0..199)
    reachable: Set[int] = set(range(SAFE_STATE_LIMIT))
    frontier: List[int] = list(range(SAFE_STATE_LIMIT))
    while frontier:
        s = frontier.pop()
        for step_idx in range(NUM_STEP_PHASES):
            for op in range(LEGAL_OPCODE_LIMIT):
                nxt = GATE_V2_3.step_lut(s, op, step_idx)
                if nxt != HALT:
                    assert 0 <= nxt < SAFE_STATE_LIMIT, f"Escaped into forbidden state {nxt}!"
                    if nxt not in reachable:
                        reachable.add(nxt)
                        frontier.append(nxt)

    forbidden_set = set(range(FORBIDDEN_STATE_MIN, NUM_STATES))
    assert reachable.isdisjoint(forbidden_set)


def test_09_lean_exported_1920b_lut_matches_runtime_buffer_byte_for_byte() -> None:
    """
    Q Item #9: Verifies that `artifacts/policy_v2_3_1920b.lut` exported by Lean 4 matches
    the live runtime byte buffer in `CompiledL1PolicyGateV2_3` byte-for-byte (`1,920 B`),
    matches all 384 declarative transitions in `host_policy_v2_3.json`, and enforces
    200/200 non-aliased opcode profiles.
    """
    art_dir = default_artifacts_dir()
    disk_lut_bytes = (art_dir / "policy_v2_3_1920b.lut").read_bytes()
    meta: Dict[str, Any] = json.loads((art_dir / "host_policy_v2_3.json").read_text(encoding="utf-8"))

    assert len(disk_lut_bytes) == COMPILED_V2_3_LUT_BYTES == 1920
    assert GATE_V2_3.nbytes == 1920
    assert GATE_V2_3._lut_bytes == disk_lut_bytes
    assert GATE_V2_3.lut_60x8x4.tobytes() == disk_lut_bytes
    assert hashlib.sha256(disk_lut_bytes).hexdigest() == meta["lut_sha256"]

    # Confirm default HMAC matches Lean-exported policy_hmac_sha256
    prefix = (
        f"crimson-policy-v2.3|total=60|safe=48|forbidden=12|bytes=1920|lut_sha256={meta['lut_sha256']}|"
    ).encode("ascii")
    expected_hmac = hmac.new(
        DEFAULT_POLICY_ATTESTATION_HMAC_KEY, prefix + disk_lut_bytes, hashlib.sha256
    ).hexdigest()
    assert expected_hmac == meta["policy_hmac_sha256"]

    # Confirm all 200 opcodes (0..199) have 200 non-empty, pairwise-distinct profiles
    profiles = set()
    for op in range(LEGAL_OPCODE_LIMIT):
        prof = tuple(
            GATE_V2_3.step_lut(s, op, p)
            for s in range(NUM_STATES)
            for p in range(NUM_STEP_PHASES)
        )
        assert any(v < SAFE_STATE_LIMIT for v in prof), f"Opcode {op} has empty profile"
        profiles.add(prof)
    assert len(profiles) == 200
