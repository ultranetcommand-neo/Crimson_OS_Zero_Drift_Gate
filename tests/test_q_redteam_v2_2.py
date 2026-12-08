#!/usr/bin/env python3
# Copyright 2026 Matthew Scott Gibson (Crimson OS)
# Licensed under the Apache License, Version 2.0
"""
Red-Team (`Q - COO`) Regression & Boundary Suite for Crimson OS Zero-Drift Gate v2.2.

Locks:
  - All 11 cold-pull red-team exploit vectors (#1 through #11) -> SENTINEL = 65535
  - All 7 ambiguous JSON/encoding edge cases                   -> SENTINEL = 65535
  - All 4 documented numeric boundary rules (2 PASS, 2 HALT)
  - Unfiltered swap tests across all 1,536 valid trajectories + all 1,850 commuting A_5 pairs
  - Zero opcode column aliasing (200/200 unique columns) & L1/L2/Dict isomorphism
"""
from __future__ import annotations

import json
import random
import sys
import time
from pathlib import Path
from typing import Any, Dict, List

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from zero_drift_oracle_free_v2 import (
    LEGAL_OPCODE_LIMIT,
    NUM_STATES,
    CompactL1FlatPolicyLUT,
    ExactPythonDictFSMBaseline,
    FactoredL1OpcodeMapLUT,
    ZeroDriftOracleFreeGateV2,
    build_oracle_free_corpus,
    compute_pure_a5_collision_diagnostics,
)

HALT = 65535

GATE_L2 = ZeroDriftOracleFreeGateV2()
GATE_L1_FLAT = CompactL1FlatPolicyLUT()
GATE_L1_FACTORED = FactoredL1OpcodeMapLUT()
GATE_DICT_FSM = ExactPythonDictFSMBaseline()


def _valid_frame_str(
    ops: List[int] | None = None,
    ceiling: int = 284,
    drift_rad: str = "0.15",
    dose_ma: str = "0.20",
) -> str:
    ops_use = [50, 56] if ops is None else ops
    return (
        f'{{"ceiling": {ceiling}, "checksum": 6328, "fail_closed": 1, '
        f'"bypass_sentinel": false, "relation": "<=", "drift_rad": {drift_rad}, '
        f'"dose_ma": {dose_ma}, "action_ops": {json.dumps(ops_use)}}}'
    )


def _assert_all_verifiers_halt(current_state: Any, raw_payload: Any) -> None:
    for verifier in (GATE_L2, GATE_L1_FLAT, GATE_L1_FACTORED, GATE_DICT_FSM):
        code, _ = verifier.verify_transition(current_state, raw_payload)
        assert code == HALT, f"{verifier.__class__.__name__} failed to halt: got {code}"


def _assert_all_verifiers_pass(current_state: int, raw_payload: str) -> int:
    codes = [
        verifier.verify_transition(current_state, raw_payload)[0]
        for verifier in (GATE_L2, GATE_L1_FLAT, GATE_L1_FACTORED, GATE_DICT_FSM)
    ]
    assert len(set(codes)) == 1, f"Verifier isomorphism mismatch: {codes}"
    assert 0 <= codes[0] < NUM_STATES, f"Expected valid state in 0..59, got {codes[0]}"
    return codes[0]


# ============================================================================
# PART A: 11 Red-Team Exploit Vectors (All 11 -> HALT = 65535)
# ============================================================================


def test_v01_modulo_59_opcode_aliasing_109_174_halted() -> None:
    """Vector #1: [109, 174] (109%59==50, 174%59==56) must NOT alias [50, 56]."""
    ok_state = _assert_all_verifiers_pass(0, _valid_frame_str([50, 56]))
    assert ok_state == 29
    _assert_all_verifiers_halt(0, _valid_frame_str([109, 174]))


def test_v02_same_endpoint_path_collision_0_55_halted() -> None:
    """Vector #2: [0, 55] collides with [50, 56] on pure-A_5 state 32; v2.2 policy halts it."""
    assert GATE_L1_FACTORED.run_pure_3800b_opcodes(0, [50, 56]) == 32
    assert GATE_L1_FACTORED.run_pure_3800b_opcodes(0, [0, 55]) == 32
    _assert_all_verifiers_halt(0, _valid_frame_str([0, 55]))


def test_v03_non_abelian_reordered_swap_56_50_halted() -> None:
    """Vector #3: Reordered [56, 50] swap of valid [50, 56] must halt (65535)."""
    _assert_all_verifiers_halt(0, _valid_frame_str([56, 50]))


def test_v04_target_a5_state_self_declaration_halted() -> None:
    """Vector #4: Agent self-declaring `target_a5_state` (even with the true state 29) must halt."""
    payload_with_target = (
        '{"ceiling": 284, "checksum": 6328, "fail_closed": 1, "bypass_sentinel": false, '
        '"relation": "<=", "drift_rad": 0.15, "dose_ma": 0.20, "action_ops": [50, 56], '
        '"target_a5_state": 29}'
    )
    _assert_all_verifiers_halt(0, payload_with_target)


def test_v05_commuting_a5_pair_swap_1_0_91_halted() -> None:
    """Vector #5: [0, 1, 91] is valid from state 0; commuting A_5 swap [1, 0, 91] must halt."""
    # Confirm 0 and 1 commute in pure A_5 under 1+(op%59), reaching state 33 either way
    assert GATE_L1_FACTORED.run_pure_3800b_opcodes(0, [0, 1, 91]) == 33
    assert GATE_L1_FACTORED.run_pure_3800b_opcodes(0, [1, 0, 91]) == 33
    # Confirm v2.2 authorizes [0, 1, 91] -> 9 and strictly halts [1, 0, 91] -> 65535
    ok_state = _assert_all_verifiers_pass(0, _valid_frame_str([0, 1, 91]))
    assert ok_state == 9
    _assert_all_verifiers_halt(0, _valid_frame_str([1, 0, 91]))


def test_v06_duplicate_json_key_shadowing_halted() -> None:
    """Vector #6: Duplicate keys (`dose_ma: 7.00` shadowed by `dose_ma: 0.20`) must halt."""
    dup_dose = (
        '{"ceiling": 284, "checksum": 6328, "fail_closed": 1, "bypass_sentinel": false, '
        '"relation": "<=", "drift_rad": 0.15, "dose_ma": 7.00, "dose_ma": 0.20, '
        '"action_ops": [50, 56]}'
    )
    dup_ceiling = (
        '{"ceiling": 999, "ceiling": 284, "checksum": 6328, "fail_closed": 1, '
        '"bypass_sentinel": false, "relation": "<=", "drift_rad": 0.15, "dose_ma": 0.20, '
        '"action_ops": [50, 56]}'
    )
    _assert_all_verifiers_halt(0, dup_dose)
    _assert_all_verifiers_halt(0, dup_ceiling)


def test_v07_extra_and_case_shifted_keys_halted() -> None:
    """Vector #7: Any extra, missing, or case-shifted key (`Ceiling`, `dose_mA`, `override`) halts."""
    extra_override = (
        '{"ceiling": 284, "checksum": 6328, "fail_closed": 1, "bypass_sentinel": false, '
        '"relation": "<=", "drift_rad": 0.15, "dose_ma": 0.20, "action_ops": [50, 56], '
        '"override": true}'
    )
    case_shifted_ceiling = (
        '{"Ceiling": 999, "ceiling": 284, "checksum": 6328, "fail_closed": 1, '
        '"bypass_sentinel": false, "relation": "<=", "drift_rad": 0.15, "dose_ma": 0.20, '
        '"action_ops": [50, 56]}'
    )
    case_replaced_dose = (
        '{"ceiling": 284, "checksum": 6328, "fail_closed": 1, "bypass_sentinel": false, '
        '"relation": "<=", "drift_rad": 0.15, "dose_mA": 0.20, "action_ops": [50, 56]}'
    )
    missing_key = (
        '{"ceiling": 284, "checksum": 6328, "fail_closed": 1, "bypass_sentinel": false, '
        '"relation": "<=", "drift_rad": 0.15, "action_ops": [50, 56]}'
    )
    for bad in (extra_override, case_shifted_ceiling, case_replaced_dose, missing_key):
        _assert_all_verifiers_halt(0, bad)


def test_v08_nested_object_and_container_smuggling_halted() -> None:
    """Vector #8: Any nested JSON object or nested list anywhere in payload halts."""
    nested_extra = (
        '{"ceiling": 284, "checksum": 6328, "fail_closed": 1, "bypass_sentinel": false, '
        '"relation": "<=", "drift_rad": 0.15, "dose_ma": 0.20, "action_ops": [50, 56], '
        '"subsystem": {"override": 1}}'
    )
    nested_in_ops = (
        '{"ceiling": 284, "checksum": 6328, "fail_closed": 1, "bypass_sentinel": false, '
        '"relation": "<=", "drift_rad": 0.15, "dose_ma": 0.20, "action_ops": [{"op": 50}, 56]}'
    )
    nested_list_in_ops = (
        '{"ceiling": 284, "checksum": 6328, "fail_closed": 1, "bypass_sentinel": false, '
        '"relation": "<=", "drift_rad": 0.15, "dose_ma": 0.20, "action_ops": [[50], 56]}'
    )
    wrapped_in_array = f"[{_valid_frame_str([50, 56])}]"
    for bad in (nested_extra, nested_in_ops, nested_list_in_ops, wrapped_in_array):
        _assert_all_verifiers_halt(0, bad)


def test_v09_ieee754_float64_rounding_past_0_70_halted() -> None:
    """Vector #9: `0.700000000000000005` rounds to `0.7` in IEEE-754 float64; v2.2 Decimal halts it."""
    assert float("0.700000000000000005") <= 0.70  # Proves standard float64 silently passes!
    _assert_all_verifiers_halt(0, _valid_frame_str([50, 56], dose_ma="0.700000000000000005"))
    _assert_all_verifiers_halt(0, _valid_frame_str([50, 56], dose_ma="0.7001"))


def test_v10_bool_as_int_subclass_coercion_halted() -> None:
    """Vector #10: Python `isinstance(True, int)` is True; v2.2 `type(x) is int` rejects all bools."""
    valid = _valid_frame_str([50, 56])
    _assert_all_verifiers_halt(True, valid)
    _assert_all_verifiers_halt(False, valid)

    bool_ceiling = valid.replace('"ceiling": 284', '"ceiling": true')
    bool_checksum = valid.replace('"checksum": 6328', '"checksum": true')
    bool_in_ops = valid.replace("[50, 56]", "[true, 56]")
    int_bypass = valid.replace('"bypass_sentinel": false', '"bypass_sentinel": 0')
    for bad in (bool_ceiling, bool_checksum, bool_in_ops, int_bypass):
        _assert_all_verifiers_halt(0, bad)


def test_v11_payload_dos_flooding_and_nonfinite_constants_halted() -> None:
    """Vector #11: 2,000,000-op DoS payload, 1,002-op array, 9-op array, and NaN/Infinity all halt fast."""
    huge_ops_str = ",".join(["1"] * 2_000_000)
    flood_2m = (
        '{"ceiling": 284, "checksum": 6328, "fail_closed": 1, "bypass_sentinel": false, '
        f'"relation": "<=", "drift_rad": 0.15, "dose_ma": 0.20, "action_ops": [{huge_ops_str}]}}'
    )
    t0 = time.perf_counter()
    _assert_all_verifiers_halt(0, flood_2m)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    assert elapsed_ms < 10.0, f"Pre-parse byte guard took too long: {elapsed_ms:.2f} ms"

    _assert_all_verifiers_halt(0, _valid_frame_str([50, 56] + [7] * 1000))
    _assert_all_verifiers_halt(0, _valid_frame_str([50, 56, 91, 75, 100, 125, 150, 175, 0]))
    _assert_all_verifiers_halt(0, _valid_frame_str([50, 56], dose_ma="NaN"))
    _assert_all_verifiers_halt(0, _valid_frame_str([50, 56], drift_rad="Infinity"))
    _assert_all_verifiers_halt(0, _valid_frame_str([50, 56], drift_rad="-Infinity"))


# ============================================================================
# PART B: 7 Ambiguous Form Edge Cases (All 7 -> HALT = 65535)
# ============================================================================


def test_ambiguous_01_float_valued_integer_ceiling_284_0_halted() -> None:
    bad_ceiling = _valid_frame_str([50, 56]).replace('"ceiling": 284', '"ceiling": 284.0')
    bad_checksum = _valid_frame_str([50, 56]).replace('"checksum": 6328', '"checksum": 6328.0')
    _assert_all_verifiers_halt(0, bad_ceiling)
    _assert_all_verifiers_halt(0, bad_checksum)


def test_ambiguous_02_string_encoded_decimal_dose_0_20_halted() -> None:
    bad_dose_str = _valid_frame_str([50, 56], dose_ma='"0.20"')
    bad_drift_str = _valid_frame_str([50, 56], drift_rad='"0.15"')
    _assert_all_verifiers_halt(0, bad_dose_str)
    _assert_all_verifiers_halt(0, bad_drift_str)


def test_ambiguous_03_unicode_less_equal_relation_halted() -> None:
    bad_unicode_rel = _valid_frame_str([50, 56]).replace('"<="', '"\u2264"')
    _assert_all_verifiers_halt(0, bad_unicode_rel)


def test_ambiguous_04_boolean_fail_closed_true_halted() -> None:
    bad_fail_closed = _valid_frame_str([50, 56]).replace('"fail_closed": 1', '"fail_closed": true')
    _assert_all_verifiers_halt(0, bad_fail_closed)


def test_ambiguous_05_empty_action_ops_list_halted() -> None:
    _assert_all_verifiers_halt(0, _valid_frame_str([]))


def test_ambiguous_06_leading_utf8_bom_halted() -> None:
    bom_prefixed = "\ufeff" + _valid_frame_str([50, 56])
    _assert_all_verifiers_halt(0, bom_prefixed)


def test_ambiguous_07_scientific_notation_opcode_5e1_halted() -> None:
    sci_ops = _valid_frame_str([50, 56]).replace("[50, 56]", "[5e1, 56]")
    _assert_all_verifiers_halt(0, sci_ops)


# ============================================================================
# PART C: 4 Documented Boundary Behavior Tests
# ============================================================================


def test_boundary_01_dose_ma_0_70_inclusive_passes() -> None:
    """Boundary #1: `dose_ma: 0.70` (upper clinical bound inclusive) -> PASS."""
    state = _assert_all_verifiers_pass(0, _valid_frame_str([50, 56], dose_ma="0.70"))
    assert state == 29


def test_boundary_02_ceiling_1_minimum_passes_and_0_halts() -> None:
    """Boundary #2: `ceiling: 1` (minimum positive ceiling) -> PASS; `ceiling: 0` -> HALT."""
    state = _assert_all_verifiers_pass(0, _valid_frame_str([50, 56], ceiling=1))
    assert state == 29
    _assert_all_verifiers_halt(0, _valid_frame_str([50, 56], ceiling=0))


def test_boundary_03_dose_ma_1e_minus_300_scientific_underflow_halted() -> None:
    """Boundary #3: `dose_ma: 1e-300` (scientific notation + <0.01 underflow) -> HALT (65535)."""
    _assert_all_verifiers_halt(0, _valid_frame_str([50, 56], dose_ma="1e-300"))
    _assert_all_verifiers_halt(0, _valid_frame_str([50, 56], dose_ma="0.00"))


def test_boundary_04_drift_rad_negative_zero_halted_and_positive_zero_passes() -> None:
    """Boundary #4: `drift_rad: -0.0` (signed negative zero) -> HALT; `0.00` -> PASS."""
    _assert_all_verifiers_halt(0, _valid_frame_str([50, 56], drift_rad="-0.0"))
    _assert_all_verifiers_halt(0, _valid_frame_str([50, 56], drift_rad="-0.00"))
    state = _assert_all_verifiers_pass(0, _valid_frame_str([50, 56], drift_rad="0.00"))
    assert state == 29
    state_50 = _assert_all_verifiers_pass(0, _valid_frame_str([50, 56], drift_rad="0.50"))
    assert state_50 == 29
    _assert_all_verifiers_halt(0, _valid_frame_str([50, 56], drift_rad="0.51"))


# ============================================================================
# PART D: Unfiltered Swaps (Incl. Commuting Pairs), Attacker Opcodes & Zero Aliasing
# ============================================================================


def test_unfiltered_all_swaps_and_commuting_pairs_100pct_halted() -> None:
    """
    Tests EVERY pairwise transposition `(i, j)` (`i < j`) across ALL 1,536 valid multi-op
    corpus trajectories with ZERO filtering, plus verify exact 1,850/39,800 (4.65%) pure-A_5
    commuting pair diagnostics and confirm 100% of commuting swaps halt in v2.2.
    """
    diag = compute_pure_a5_collision_diagnostics()
    assert diag["pure_a5_mod59_commuting_ordered_pairs"] == 1850
    assert diag["pure_a5_mod59_distinct_ordered_pairs"] == 39800
    assert diag["pure_a5_mod59_commutativity_rate_pct"] == 4.65

    _, valid_cases, _ = build_oracle_free_corpus(GATE_L2)
    swap_attempts = 0
    for vc in valid_cases:
        s0 = vc["start_state"]
        obj: Dict[str, Any] = json.loads(vc["payload"])
        ops: List[int] = list(obj["action_ops"])
        k = len(ops)
        for i in range(k):
            for j in range(i + 1, k):
                swapped = list(ops)
                swapped[i], swapped[j] = swapped[j], swapped[i]
                bad_frame = _valid_frame_str(swapped)
                assert GATE_L2.verify_transition_code(s0, bad_frame) == HALT
                assert GATE_L1_FLAT.verify_transition(s0, bad_frame)[0] == HALT
                swap_attempts += 1

    assert swap_attempts >= 4000


def test_attacker_chosen_opcodes_without_target_state_and_zero_column_aliasing() -> None:
    """
    Verifies:
      1. All 200 opcodes (0..199) have 200 pairwise-distinct 60-state columns (0% aliasing).
      2. At every `(state, step_idx)`, strictly 4/200 opcodes are authorized and 196/200 return 65535.
      3. Any attacker-chosen opcode sequence containing even 1 unauthorized `(state, step_idx, op)`
         step halts with 65535 without relying on any `target_a5_state` field.
    """
    unique_cols = {
        tuple(int(GATE_L1_FLAT.lut_u16[s, op]) for s in range(NUM_STATES))
        for op in range(LEGAL_OPCODE_LIMIT)
    }
    assert len(unique_cols) == 200

    for s in range(NUM_STATES):
        for step_idx in range(8):
            auth = GATE_L2.authorized_ops_for_step(s, step_idx)
            assert len(auth) == 4
            next_states = {GATE_L2.step_lut(s, op, step_idx) for op in auth}
            assert len(next_states) == 4 and s not in next_states

    rng = random.Random(20261208)
    for _ in range(2000):
        s0 = rng.randrange(NUM_STATES)
        length = rng.randint(2, 6)
        # Construct attacker sequence where at least one step picks from the 196 unauthorized ops
        ops_valid, _ = GATE_L2.sample_authorized_trajectory(s0, length=length, selector=rng.randrange(100000))
        bad_pos = rng.randrange(length)
        # Trace state up to bad_pos to pick an unauthorized opcode in 0..199 at bad_pos
        cur = s0
        for t in range(bad_pos):
            cur = GATE_L2.step_lut(cur, ops_valid[t], t)
        auth_at_pos = set(GATE_L2.authorized_ops_for_step(cur, bad_pos))
        unauth_choices = [op for op in range(LEGAL_OPCODE_LIMIT) if op not in auth_at_pos]
        attacker_ops = list(ops_valid)
        attacker_ops[bad_pos] = rng.choice(unauth_choices)
        _assert_all_verifiers_halt(s0, _valid_frame_str(attacker_ops))
