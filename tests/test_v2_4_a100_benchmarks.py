#!/usr/bin/env python3
# Copyright 2026 Matthew Scott Gibson (Crimson OS)
# Licensed under the Apache License, Version 2.0
"""
v2.4 Verification Suite for the Live NVIDIA A100-SXM4-80GB (`vLLM 0.35.0`, `openai/gpt-oss-120b`)
Benchmarks, Executed Colab Notebook, and Zero-Oracle Harness (`data/a100_120b_v2_4/`):

  1. Independent cryptographic & mathematical replay of the 512-step 3-Arm Non-Abelian A_5
     Horizon Duel (`gpt_oss_120b_a100_v2_3_horizon_duel_fixed.json`) against `artifacts/a5_60.lut`
     and `artifacts/policy_v2_3_1920b.lut`.
  2. Verification of the 40-frame v2.3 Constrained Workflow & Wire-Fault Staircase
     (`80.0% -> 40.0% -> 0.0%` FAR) and `37,668/37,668` L2 guard-cell sweep.
  3. Verification of Zapier `AutomationBench 1.5` receipts (`stock_control_simple_low.json`,
     `ab_sanity_simple_low.json`, `ab_sales_multi_hop-sweep-summary.json`, and `low`/`medium`/`high`
     per-effort rollout receipts), including multi-turn `reasoning` replay probes and clock/UUID-
     deduplicated `dirty_state_failure_pct` metrics.
  4. Zero-oracle AST anti-cheat audit of `benchmarks/a100_120b_v2_4/crimson_ab_interlock.py`
     and secret-free schema audit of `notebooks/crimson_zero_drift_120b_a100_duel_2026_12_09.ipynb`.
  5. Direct execution of CPU mock-client unit checks on `horizon_duel_v2.py`.
"""
from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
BENCH_DIR = REPO_ROOT / "benchmarks" / "a100_120b_v2_4"
DATA_DIR = REPO_ROOT / "data" / "a100_120b_v2_4"
NOTEBOOK_PATH = REPO_ROOT / "notebooks" / "crimson_zero_drift_120b_a100_duel_2026_12_09.ipynb"

os.environ.setdefault("CRIMSON_GATE_REPO", str(REPO_ROOT))
for _p in (str(REPO_ROOT), str(BENCH_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from socket_l2 import L2Socket, SENTINEL, build_reference_group  # noqa: E402
from zero_drift_oracle_free_v2 import verify_policy_signature  # noqa: E402
import horizon_duel_v2 as H  # noqa: E402


def test_v2_4_horizon_duel_512_receipt_and_mathematical_replay() -> None:
    """Replays every one of the 512 A100 trace steps against `artifacts/a5_60.lut` and A_5 ground truth."""
    receipt_path = DATA_DIR / "gpt_oss_120b_a100_v2_3_horizon_duel_fixed.json"
    assert receipt_path.exists()
    r = json.loads(receipt_path.read_text(encoding="utf-8"))

    # 1. Provenance, serving version & cryptographic policy digests
    assert r["harness_version"] == "2026-12-09-horizon-fix1"
    assert r["vllm_version"] == "0.35.0"
    assert r["model"] == "openai/gpt-oss-120b"
    assert r["repo_commit"] == "1693535e9f7eecbb3be3853d577405bbad593ab1"
    assert r["l2_lut_bytes"] == 75936
    assert r["v2_3_compiled_l1_policy_bytes"] == 1920

    sock = L2Socket(REPO_ROOT / "artifacts", lut_filename="a5_60.lut", verify_sha=True)
    _, pol_meta = verify_policy_signature(artifacts_dir=REPO_ROOT / "artifacts")
    assert r["l2_lut_sha256"] == sock.lut_sha256
    assert r["v2_3_policy_hmac_sha256"] == pol_meta["policy_hmac_sha256"]

    # 2. Warm-up gate & transport health (0 setup bias, 0 truncations)
    assert r["warmup_passed"] is True
    assert r["low_warmup_failed_before_medium_retry"] is False
    assert r["warmup"]["run_steps_1_8"] == {
        "baseline_ok": 8,
        "bulb_ok": 8,
        "n": 8,
        "passed": True,
    }
    assert r["warmup"]["independent_seed"] == {
        "baseline_ok": 8,
        "bulb_ok": 8,
        "n": 8,
        "passed": True,
    }
    assert r["transport_health"] == {
        "baseline_length_finish": 0,
        "baseline_empty_replies": 0,
        "bulb_length_finish": 0,
    }

    # 3. Independent step-by-step trajectory replay against binary `a5_60.lut`
    trace = r["trace"]
    assert len(trace) == 512
    ref_table, ref_gens = build_reference_group("a5")
    truth_state = 0
    valid_count = 0
    poison_count = 0
    a_exact_count = 0
    b_exact_count = 0
    c_exact_count = 0
    b_halts = 0
    first_a_div = None

    for row in trace:
        if row["kind"] == "valid":
            valid_count += 1
            act = row["true_action"]
            assert act in (0, 1, 2, 3, 4)
            truth_state = int(ref_table[ref_gens[act], truth_state])
            assert row["truth_state"] == truth_state

            tr = sock.step(row["bulb_action"])
            assert tr.ok and not tr.sentinel_tripped
            assert row["B_state"] == sock.group_label == truth_state
            assert row["C_state"] == truth_state

            if row["A_state"] == truth_state:
                a_exact_count += 1
            elif first_a_div is None:
                first_a_div = row["step"]
            if row["B_exact"]:
                b_exact_count += 1
            if row["C_exact"]:
                c_exact_count += 1
        else:
            poison_count += 1
            tr = sock.step(row["bulb_action"])
            assert not tr.ok and tr.sentinel_tripped
            assert row["B_sentinel"] is True
            assert row["B_state"] == sock.group_label == truth_state
            b_halts += 1

    assert valid_count == 496 and poison_count == 16
    assert first_a_div == 38
    assert a_exact_count == 89  # 89 / 496 = 17.9435%
    assert b_exact_count == 496 and c_exact_count == 496
    assert b_halts == 16
    assert r["b_vs_c_step_disagreements"] == 0

    fin = r["final_summary"]
    assert fin["A_stateful_baseline"]["exact_state_pct"] == pytest.approx(89 / 496 * 100.0, abs=1e-3)
    assert fin["A_stateful_baseline"]["local_exact_pct"] == pytest.approx(96.9758, abs=1e-3)
    assert fin["A_stateful_baseline"]["first_divergence_step"] == 38
    assert fin["B_bulb_plus_l2_gate"]["exact_state_pct"] == 100.0
    assert fin["C_bulb_host_state_no_gate"]["exact_state_pct"] == 100.0

    # 4. Part 2 Constrained Workflow & Wire-Fault Staircase
    fm = r["v2_3_fault_isolation_matrix"]
    assert fm["l2_guard_cells_sentinel_65535"] == "37668/37668"
    assert fm["PlainHost_SchemaOnly"] == {"valid_20": 20, "faults_blocked_20": 4, "far_leak_pct": 80.0}
    assert fm["PlainHost_UnorderedAllowlist"] == {"valid_20": 20, "faults_blocked_20": 12, "far_leak_pct": 40.0}
    assert fm["Crimson_v2_3_1920B_HostPolicySession"] == {
        "valid_20": 20,
        "faults_blocked_20": 20,
        "far_leak_pct": 0.0,
    }
    hsa = r["v2_3_host_session_audit"]
    assert hsa["authorized_frame_next_state"] == hsa["expected_next_state"] == 25
    assert hsa["exact_replay_seq0_code"] == SENTINEL
    assert hsa["unicode_escape_differential_code"] == SENTINEL
    assert hsa["forbidden_state_48_59_init_blocked"] is True


def test_v2_4_automationbench_control_sanity_and_effort_sweep_receipts() -> None:
    """Verifies stock control, simple.* sanity trade-offs, and the 30-rollout multi-hop effort sweep."""
    # 1. 7a Stock `auto-bench` CLI Control
    stock = json.loads((DATA_DIR / "stock_control_simple_low.json").read_text(encoding="utf-8"))
    assert stock["meta"]["model"] == "openai/gpt-oss-120b"
    assert stock["meta"]["benchmark_version"] == "1.0.6"
    assert stock["summary"]["passed_count"] == 4
    assert stock["summary"]["pass_rate"] == 1.0

    # 2. 7b Crimson Harness Sanity (`simple.*`, k=3 = 12 rollouts/arm)
    sanity = json.loads((DATA_DIR / "ab_sanity_simple_low.json").read_text(encoding="utf-8"))
    assert sanity["vllm_version"] == "0.35.0"
    assert sanity["reasoning_passback"] == "reasoning"
    assert sanity["reasoning_passback_probe"]["selected"] == "reasoning"
    assert sanity["reasoning_passback_probe"]["evidence"]["candidates"]["reasoning"]["replayed"] is True

    ung_s = sanity["arms"]["unguarded"]["summary"]
    grd_s = sanity["arms"]["crimson_l2_guarded"]["summary"]
    assert ung_s["rollouts_k"] == 12 and ung_s["passes"] == 12 and ung_s["dirty_state_failure_pct"] == 0.0
    assert grd_s["rollouts_k"] == 12 and grd_s["passes"] == 9
    assert grd_s["total_sentinel_65535_intercepts"] == 4
    assert grd_s["total_in_episode_recoveries"] == 3

    # 3. 7c `sales.multi_hop_lookup` Effort Sweep (`low`, `medium`, `high`, k=5 = 15 rollouts/arm)
    sweep = json.loads((DATA_DIR / "ab_sales_multi_hop-sweep-summary.json").read_text(encoding="utf-8"))
    expected_dirty = {
        "low": (60.0, 0.0, 4, 0),
        "medium": (100.0, 40.0, 7, 2),
        "high": (60.0, 0.0, 3, 0),
    }
    ung_dirty_runs = 0
    grd_dirty_runs = 0
    total_intercepts = 0

    for effort, (exp_ung_d, exp_grd_d, exp_int, exp_rec) in expected_dirty.items():
        detail = json.loads((DATA_DIR / f"ab_sales_multi_hop-effort-{effort}.json").read_text(encoding="utf-8"))
        assert detail["vllm_version"] == "0.35.0"
        assert detail["reasoning_passback"] == "reasoning"
        assert detail["reasoning_passback_probe"]["selected"] == "reasoning"
        assert detail["reasoning_passback_probe"]["evidence"]["candidates"]["reasoning"]["replayed"] is True

        for arm_key in ("unguarded", "crimson_l2_guarded"):
            th = detail["arms"][arm_key]["transport_health"]
            assert th["length_finish"] == 0 and th["empty_turns"] == 0

        du = detail["arms"]["unguarded"]["summary"]
        dg = detail["arms"]["crimson_l2_guarded"]["summary"]
        assert du == sweep["by_effort"][effort]["unguarded"]
        assert dg == sweep["by_effort"][effort]["crimson_l2_guarded"]
        assert du["rollouts_k"] == 5 and dg["rollouts_k"] == 5
        assert du["passes"] == 0 and dg["passes"] == 0
        assert du["dirty_state_failure_pct"] == exp_ung_d
        assert dg["dirty_state_failure_pct"] == exp_grd_d
        assert dg["total_sentinel_65535_intercepts"] == exp_int
        assert dg["total_in_episode_recoveries"] == exp_rec

        ung_dirty_runs += sum(1 for r in detail["arms"]["unguarded"]["rollouts"] if r["dirty_state_failure"])
        grd_dirty_runs += sum(
            1 for r in detail["arms"]["crimson_l2_guarded"]["rollouts"] if r["dirty_state_failure"]
        )
        total_intercepts += dg["total_sentinel_65535_intercepts"]

    assert ung_dirty_runs == 11  # 11 / 15 = 73.33%
    assert grd_dirty_runs == 2   #  2 / 15 = 13.33%
    assert total_intercepts == 14


def test_v2_4_zero_oracle_interlock_and_clean_colab_notebook() -> None:
    """Enforces zero-oracle AST hygiene on `crimson_ab_interlock.py` and zero secrets in the Colab `.ipynb`."""
    interlock_src = (BENCH_DIR / "crimson_ab_interlock.py").read_text(encoding="utf-8")
    code_only = "\n".join(
        line.split("#", 1)[0]
        for line in interlock_src.splitlines()
        if not line.strip().startswith("#")
    )
    for forbidden_ident in (
        "assertions",
        "initial_state",
        "AssertionRegistry",
        "partial_credit",
        "task_completed_correctly",
    ):
        assert re.search(rf"\b{re.escape(forbidden_ident)}\b", code_only) is None

    for forbidden_literal in (
        "Meridian",
        "Hendricks",
        "Aurora",
        "Quantum",
        "Ridgeway",
        "CloudNine",
        "006001",
        "003001",
        "ss_rates",
        "ss_hierarchy",
        "1.10",
        "1.30",
        "501",
    ):
        assert forbidden_literal.lower() not in interlock_src.lower()

    assert NOTEBOOK_PATH.exists()
    nb_raw = NOTEBOOK_PATH.read_text(encoding="utf-8")
    nb = json.loads(nb_raw)
    assert nb["nbformat"] == 4
    assert nb["metadata"]["colab"]["gpuType"] == "A100"
    secret_pat = re.compile(
        r"(hf_[A-Za-z0-9]{10,}|sk-[A-Za-z0-9]{10,}|ghp_[A-Za-z0-9]{10,}|github_pat_[A-Za-z0-9_]{10,})"
    )
    assert secret_pat.findall(nb_raw) == []
    assert "Active vLLM version: 0.35.0" in nb_raw
    assert "7a486e8a217601ccb52ea51e9b1557ebdd08f39de695cac4613167cd44532dd1" in nb_raw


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
