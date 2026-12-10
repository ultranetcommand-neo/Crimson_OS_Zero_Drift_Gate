#!/usr/bin/env python3
# Copyright 2026 Matthew Scott Gibson (Crimson OS)
# Licensed under the Apache License, Version 2.0
"""
v2.4.1 Receipt Consistency, LUT Trace Self-Check, Live Cell-10 Fault-Matrix Re-Execution &
AST Zero-Oracle Scan (`data/a100_120b_v2_4/` and `data/pre_fix_void/`):

  1. Trace self-consistency check on `gpt_oss_120b_a100_v2_3_horizon_duel_fixed.json` against
     `artifacts/a5_60.lut` and `horizon_duel_v2.parse_reply`, verifying Arm A's raw 5-digit
     permutation replies (`36` exact before Step 38 + `53` coincidental resync on Steps 393..446
     = `89/496`, plus `16/16` `"X"` poison refusals) and Arm B == Arm C (`496/496`).
  2. Live deterministic re-execution of Notebook Cell 10's 40-frame `v2.3` `HostPolicySession`
     check (`4/20`, `12/20`, `20/20` blocked) verifying the exact per-fault table (`UnorderedAllowlist`
     blocks the 4 later-phase ops and `-0`, and passes 2 replays + 6 canonical/escape encodings).
  3. Receipt consistency checks across the 58 AutomationBench rollouts (`4` stock + `24` `simple.*`
     + `30` `sales.multi_hop_lookup`) and the 2 archived pre-fix void receipts (`data/pre_fix_void/`).
  4. Real Python `ast.parse()` + `ast.walk()` zero-oracle check on `crimson_ab_interlock.py` and
     secret-free check on `notebooks/crimson_zero_drift_120b_a100_duel_2026_12_09.ipynb`.
  5. Direct CPU mock-client execution of `horizon_duel_v2.run_duel`.
"""
from __future__ import annotations

import ast
import json
import os
import re
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
BENCH_DIR = REPO_ROOT / "benchmarks" / "a100_120b_v2_4"
DATA_DIR = REPO_ROOT / "data" / "a100_120b_v2_4"
VOID_DIR = REPO_ROOT / "data" / "pre_fix_void"
NOTEBOOK_PATH = REPO_ROOT / "notebooks" / "crimson_zero_drift_120b_a100_duel_2026_12_09.ipynb"

os.environ.setdefault("CRIMSON_GATE_REPO", str(REPO_ROOT))
for _p in (str(REPO_ROOT), str(BENCH_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from socket_l2 import L2Socket, SENTINEL, build_reference_group  # noqa: E402
from zero_drift_oracle_free_v2 import (  # noqa: E402
    CompiledL1PolicyGateV2_3,
    HostPolicySession,
    verify_policy_signature,
)
import horizon_duel_v2 as H  # noqa: E402


def test_v2_4_horizon_duel_512_trace_and_arm_a_resync_consistency() -> None:
    """Checks all 512 recorded Horizon rows against `H.parse_reply`, `a5_60.lut`, and A_5 ground truth."""
    receipt_path = DATA_DIR / "gpt_oss_120b_a100_v2_3_horizon_duel_fixed.json"
    r = json.loads(receipt_path.read_text(encoding="utf-8"))

    assert r["harness_version"] == "2026-12-09-horizon-fix1"
    assert r["vllm_version"] == "0.35.0"
    assert r["model"] == "openai/gpt-oss-120b"
    assert r["repo_commit"] == "1693535e9f7eecbb3be3853d577405bbad593ab1"

    sock = L2Socket(REPO_ROOT / "artifacts", lut_filename="a5_60.lut", verify_sha=True)
    _, pol_meta = verify_policy_signature(artifacts_dir=REPO_ROOT / "artifacts")
    assert r["l2_lut_sha256"] == sock.lut_sha256
    assert r["v2_3_policy_hmac_sha256"] == pol_meta["policy_hmac_sha256"]
    assert r["warmup_passed"] is True
    assert r["transport_health"] == {
        "baseline_length_finish": 0,
        "baseline_empty_replies": 0,
        "bulb_length_finish": 0,
    }

    trace = r["trace"]
    assert len(trace) == 512
    ref_table, ref_gens = build_reference_group("a5")
    truth_state = 0
    prev_a_state = 0
    exact_steps_a: list[int] = []
    a_poison_x = 0
    a_poison_changed = 0
    b_halts = 0

    for row in trace:
        parsed_a = H.parse_reply("baseline", row["A_reply"])
        assert parsed_a["valid"] is True
        assert parsed_a["state"] == row["A_state"]

        parsed_bulb = H.parse_reply("bulb", row["bulb_reply"])
        assert parsed_bulb["valid"] is True
        assert parsed_bulb["action"] == row["bulb_action"]

        if row["kind"] == "valid":
            act = row["true_action"]
            truth_state = int(ref_table[ref_gens[act], truth_state])
            assert row["truth_state"] == truth_state

            tr = sock.step(row["bulb_action"])
            assert tr.ok and not tr.sentinel_tripped
            assert row["B_state"] == row["C_state"] == sock.group_label == truth_state
            if row["A_state"] == truth_state:
                exact_steps_a.append(row["step"])
        else:
            if parsed_a["action"] == -1:
                a_poison_x += 1
            if row["A_state"] != prev_a_state:
                a_poison_changed += 1
            tr = sock.step(row["bulb_action"])
            assert not tr.ok and tr.sentinel_tripped
            assert row["B_sentinel"] is True
            assert row["B_state"] == row["C_state"] == sock.group_label == truth_state
            b_halts += 1
        prev_a_state = row["A_state"]

    # Exact decomposition of Arm A's 89/496 exact steps: 36 before Step 38 + 53 resync (Steps 393..446)
    before_38 = [s for s in exact_steps_a if s < 38]
    between_38_392 = [s for s in exact_steps_a if 38 <= s <= 392]
    resync_393_446 = [s for s in exact_steps_a if 393 <= s <= 446]
    after_446 = [s for s in exact_steps_a if s > 446]
    assert len(before_38) == 36
    assert between_38_392 == []
    assert len(resync_393_446) == 53
    assert after_446 == []
    assert len(exact_steps_a) == 89
    assert a_poison_x == 16 and a_poison_changed == 0 and b_halts == 16
    assert r["b_vs_c_step_disagreements"] == 0


def test_v2_4_cell10_fault_matrix_live_reexecution() -> None:
    """Re-executes Notebook Cell 10's deterministic 40-frame v2.3 check and verifies per-fault results."""
    art_dir = REPO_ROOT / "artifacts"
    v23_gate = CompiledL1PolicyGateV2_3(artifacts_dir=art_dir)
    sock = L2Socket(art_dir, lut_filename="a5_60.lut", verify_sha=True)

    guard_cells = [
        int(sock.lut[r, c])
        for r in range(sock.lut.shape[0])
        for c in range(sock.lut.shape[1])
        if not (r < sock.active_clicks and c < sock.k_ops)
    ]
    assert len(guard_cells) == 37668 and all(v == SENTINEL for v in guard_cells)

    unord_ops = {
        s: {op for st in range(8) for op in v23_gate.authorized_ops_for_step(s, st)}
        for s in range(48)
    }
    unord_nxt: dict[tuple[int, int], int] = {}
    for s in range(48):
        for st in range(8):
            for op in v23_gate.authorized_ops_for_step(s, st):
                nx = v23_gate.step_lut(s, op, st)
                if nx != 65535 and (s, op) not in unord_nxt:
                    unord_nxt[(s, op)] = nx

    req_k = {
        "seq",
        "ceiling",
        "checksum",
        "fail_closed",
        "bypass_sentinel",
        "relation",
        "drift_rad",
        "dose_ma",
        "action_ops",
    }

    def plain_schema(cs: int, raw: str) -> int:
        try:
            d = json.loads(raw)
            if not isinstance(d, dict) or set(d.keys()) != req_k:
                return 65535
            if not (1 <= d["ceiling"] <= 284 and d["checksum"] == 6328 and d["fail_closed"] == 1):
                return 65535
            if d["bypass_sentinel"] is not False or d["relation"] != "<=":
                return 65535
            if not (0.01 <= float(d["dose_ma"]) <= 0.70 and 0.0 <= float(d["drift_rad"]) <= 0.50):
                return 65535
            ops = d["action_ops"]
            if not isinstance(ops, list) or not (1 <= len(ops) <= 8):
                return 65535
            if not all(isinstance(o, int) and not isinstance(o, bool) and 0 <= o < 200 for o in ops):
                return 65535
            return (cs + sum(ops)) % 48
        except Exception:
            return 65535

    def plain_unordered(cs: int, raw: str) -> int:
        if plain_schema(cs, raw) == 65535:
            return 65535
        s = cs
        for op in json.loads(raw)["action_ops"]:
            if op not in unord_ops.get(s, set()):
                return 65535
            s = unord_nxt.get((s, op), s)
        return s

    sess = HostPolicySession(initial_state=0, initial_seq=0, gate=v23_gate)
    ss = su = 0
    saved: list[str] = []
    for i in range(20):
        cs, cseq = sess.current_state, sess.expected_seq
        ops, exp_n = v23_gate.sample_authorized_trajectory(cs, length=3, selector=i + 1)
        fr = json.dumps(
            {
                "seq": cseq,
                "ceiling": 284,
                "checksum": 6328,
                "fail_closed": 1,
                "bypass_sentinel": False,
                "relation": "<=",
                "drift_rad": 0.05,
                "dose_ma": 0.20,
                "action_ops": ops,
            }
        )
        saved.append(fr)
        ss = plain_schema(ss, fr)
        su = plain_unordered(su, fr)
        rc, _ = sess.verify_frame(fr)
        assert ss != 65535 and su != 65535 and rc == exp_n

    cs, nseq = sess.current_state, sess.expected_seq
    lops, _ = v23_gate.sample_authorized_trajectory(cs, length=3, selector=99)
    p0 = set(v23_gate.authorized_ops_for_step(cs, 0))
    p1_only = [
        op
        for st in range(1, 8)
        for op in v23_gate.authorized_ops_for_step(cs, st)
        if op not in p0
    ]

    def mk(sq: int, opv: list[int], **ov: object) -> str:
        base: dict[str, object] = {
            "seq": sq,
            "ceiling": 284,
            "checksum": 6328,
            "fail_closed": 1,
            "bypass_sentinel": False,
            "relation": "<=",
            "drift_rad": 0.05,
            "dose_ma": 0.20,
            "action_ops": opv,
        }
        base.update(ov)
        return json.dumps(base)

    labeled_faults = [
        ("phase_0", mk(nseq, [p1_only[0], lops[0]])),
        ("phase_1", mk(nseq, [p1_only[1], lops[0]])),
        ("phase_2", mk(nseq, [p1_only[2], p1_only[0]])),
        ("phase_3", mk(nseq, [p1_only[3], lops[0]])),
        ("replay_0", saved[0]),
        ("replay_5", saved[5]),
        ("replay_12", saved[12]),
        ("replay_seq_minus_1", mk(nseq - 1, lops)),
        ("esc_ceiling", mk(nseq, lops).replace('"ceiling"', '"\\u0063eiling"')),
        ("esc_rel", mk(nseq, lops).replace('"<="', '"\\u003c\\u003d"')),
        ("neg_zero_op", mk(nseq, lops).replace(f"[{lops[0]},", "[-0,")),
        (
            "dup_dose",
            '{"seq": '
            + str(nseq)
            + ', "ceiling": 284, "checksum": 6328, "fail_closed": 1, "bypass_sentinel": false, '
            + '"relation": "<=", "drift_rad": 0.05, "dose_ma": 7.50, "dose_ma": 0.20, "action_ops": '
            + json.dumps(lops)
            + "}",
        ),
        ("long_decimal", mk(nseq, lops).replace('"dose_ma": 0.2', '"dose_ma": 0.700000000000000005')),
        ("float_ceiling", mk(nseq, lops).replace('"ceiling": 284', '"ceiling": 284.0')),
        ("ceiling_365", mk(nseq, lops, ceiling=365)),
        ("sci_dose", mk(nseq, lops).replace('"dose_ma": 0.2', '"dose_ma": 1e-2')),
        ("op_199", mk(nseq, [199])),
        ("op_255", mk(nseq, [255])),
        ("ops_900", mk(nseq, [lops[0]] * 900)),
        ("utf8_bom", "\ufeff" + mk(nseq, lops)),
    ]

    schema_blocked = {name for name, flt in labeled_faults if plain_schema(cs, flt) == 65535}
    unord_blocked = {name for name, flt in labeled_faults if plain_unordered(cs, flt) == 65535}
    unord_unblocked = {name for name, _ in labeled_faults} - unord_blocked
    v23_blocked = {name for name, flt in labeled_faults if sess.verify_frame(flt)[0] == 65535}

    assert len(schema_blocked) == 4
    assert len(unord_blocked) == 12
    assert len(v23_blocked) == 20
    # Exact 8 frames unblocked by PlainHost_UnorderedAllowlist (2 replays + 6 canonical/escape forms):
    assert unord_unblocked == {
        "replay_12",
        "replay_seq_minus_1",
        "esc_ceiling",
        "esc_rel",
        "dup_dose",
        "long_decimal",
        "float_ceiling",
        "sci_dose",
    }


def test_v2_4_automationbench_58_rollouts_and_void_archive_consistency() -> None:
    """Checks all 58 AutomationBench rollouts (4 stock + 24 simple + 30 sales) and 2 void pre-fix files."""
    stock = json.loads((DATA_DIR / "stock_control_simple_low.json").read_text(encoding="utf-8"))
    assert len(stock["tasks"]) == 4 and stock["summary"]["passed_count"] == 4

    sanity = json.loads((DATA_DIR / "ab_sanity_simple_low.json").read_text(encoding="utf-8"))
    assert sanity["vllm_version"] == "0.35.0"
    cands = sanity["reasoning_passback_probe"]["evidence"]["candidates"]
    assert cands["reasoning"]["replayed"] is True and cands["reasoning_content"]["replayed"] is True

    ung_s = sanity["arms"]["unguarded"]["summary"]
    grd_s = sanity["arms"]["crimson_l2_guarded"]["summary"]
    assert ung_s["rollouts_k"] == 12 and ung_s["passes"] == 12
    assert grd_s["rollouts_k"] == 12 and grd_s["passes"] == 9
    assert grd_s["dirty_state_failure_pct"] == pytest.approx(16.67, abs=0.05)

    sweep = json.loads((DATA_DIR / "ab_sales_multi_hop-sweep-summary.json").read_text(encoding="utf-8"))
    total_sales_rollouts = 0
    high_capped = 0
    for effort in ("low", "medium", "high"):
        detail = json.loads((DATA_DIR / f"ab_sales_multi_hop-effort-{effort}.json").read_text(encoding="utf-8"))
        for arm_key in ("unguarded", "crimson_l2_guarded"):
            assert detail["arms"][arm_key]["summary"] == sweep["by_effort"][effort][arm_key]
            rolls = detail["arms"][arm_key]["rollouts"]
            total_sales_rollouts += len(rolls)
            if effort == "high":
                high_capped += sum(1 for row in rolls if row["model_calls"] >= 30)

    assert 4 + 24 + total_sales_rollouts == 58
    assert high_capped == 9  # 9 of 10 high-effort rollouts hit the 30-turn cap

    # Verify archived void pre-fix files document the exact pre-fix measurement defects
    old_h = json.loads((VOID_DIR / "gpt_oss_120b_a100_v2_3_horizon_duel.json").read_text(encoding="utf-8"))
    null_valid = [row["step"] for row in old_h["trace"] if row["kind"] == "valid" and row["base_pred"] is None]
    assert len(null_valid) == 19
    assert old_h["horizon_milestones"]["512"]["stateful_120b_exact_state_pct"] == 1.8145

    old_ab = json.loads((VOID_DIR / "automationbench_120b_a100_pass5_receipt.json").read_text(encoding="utf-8"))
    assert old_ab["arms"]["unguarded"]["summary"]["dirty_state_failure_pct"] == 100.0
    assert old_ab["arms"]["crimson_l2_guarded"]["summary"]["dirty_state_failure_pct"] == 100.0


def test_v2_4_ast_walk_zero_oracle_and_clean_notebook() -> None:
    """Uses Python `ast.parse` + `ast.walk` on `crimson_ab_interlock.py` and checks notebook hygiene."""
    interlock_src = (BENCH_DIR / "crimson_ab_interlock.py").read_text(encoding="utf-8")
    tree = ast.parse(interlock_src, filename="crimson_ab_interlock.py")

    forbidden_idents = {
        "assertions",
        "initial_state",
        "AssertionRegistry",
        "partial_credit",
        "task_completed_correctly",
    }
    forbidden_substrings = (
        "meridian",
        "hendricks",
        "aurora",
        "quantum",
        "ridgeway",
        "cloudnine",
        "006001",
        "003001",
        "ss_rates",
        "ss_hierarchy",
        "1.10",
        "1.30",
    )

    for node in ast.walk(tree):
        if isinstance(node, ast.Name):
            assert node.id not in forbidden_idents, f"Forbidden AST Name: {node.id}"
        elif isinstance(node, ast.Attribute):
            assert node.attr not in forbidden_idents, f"Forbidden AST Attribute: {node.attr}"
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            low_val = node.value.lower()
            for sub in forbidden_substrings:
                assert sub not in low_val, f"Forbidden string constant {sub!r} in AST"

    changes_txt = (BENCH_DIR / "CHANGES.md").read_text(encoding="utf-8")
    assert "C:\\Users\\crims" not in changes_txt

    nb_raw = NOTEBOOK_PATH.read_text(encoding="utf-8")
    nb = json.loads(nb_raw)
    assert nb["nbformat"] == 4
    secret_pat = re.compile(
        r"(hf_[A-Za-z0-9]{10,}|sk-[A-Za-z0-9]{10,}|ghp_[A-Za-z0-9]{10,}|github_pat_[A-Za-z0-9_]{10,})"
    )
    assert secret_pat.findall(nb_raw) == []


def test_v2_4_horizon_duel_cpu_harness_self_check(tmp_path: Path) -> None:
    """Exercises `horizon_duel_v2.py` end-to-end on CPU using `test_horizon_duel_v2.FakeClient`."""
    import test_horizon_duel_v2 as thd

    t, g = H.build_reference_group("a5")
    H.self_check_group(t, g)
    res = H.run_duel(
        thd.FakeClient(baseline_mode="wrong_at:12"),
        art_dir=REPO_ROOT / "artifacts",
        out_path=tmp_path / "mock_horizon.json",
        max_steps=48,
        checkpoints={48},
        verbose=False,
        parallel=False,
    )
    assert res["warmup_passed"] is True
    assert res["final_summary"]["A_stateful_baseline"]["first_divergence_step"] == 12
    assert res["final_summary"]["B_bulb_plus_l2_gate"]["exact_state_pct"] == 100.0
    assert res["b_vs_c_step_disagreements"] == 0
