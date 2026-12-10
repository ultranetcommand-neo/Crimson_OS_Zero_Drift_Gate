#!/usr/bin/env python3
# Copyright 2026 Matthew Scott Gibson (Crimson OS)
# Licensed under the Apache License, Version 2.0
"""
Standalone Bare-Clone Scripted Regression Runner (`benchmarks/v2_5_calibrated/run_calibration.py`).

Protocol:
  1. Verifies `calibration_answer_key.json` and `calibration_cases_blind.json` SHA-256 digests via
     `scripts/verify_calibration_key.py`.
  2. Executes all 19 scripted regression cases through
     `crimson_ab_interlock.run_scripted_regression_cases()` prior to opening the expected-verdict key.
  3. Grades step verdicts and separate heuristic output-check verdicts inside
     `ab_scoring.score_calibration_traces()`, printing every case on its own line with reason codes,
     and enforcing `0` gate FP, `0` gate FN, `0` reason-code mismatches, `0` output-check FP, and
     `0` output-check FN.
  4. Default invocation is 100% READ-ONLY and verifies exact JSON equivalence against
     `calibration/calibration_receipt.json` (which omits wall-clock timestamps and nanosecond
     timings for deterministic byte diffing). Pass `--write-receipt` in maintainer mode.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

THIS_DIR = Path(__file__).resolve().parent
REPO_ROOT = THIS_DIR.parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from benchmarks.v2_5_calibrated.ab_scoring import score_calibration_traces  # noqa: E402
from benchmarks.v2_5_calibrated.crimson_ab_interlock import (  # noqa: E402
    run_scripted_regression_cases,
)
from scripts.verify_calibration_key import (  # noqa: E402
    EXPECTED_BLIND_CASES_SHA256,
    EXPECTED_CALIBRATION_KEY_SHA256,
    verify_calibration_assets,
)


def execute_and_score_calibration(
    repo_root: Path | None = None,
    write_receipt: bool = False,
    quiet: bool = False,
) -> dict[str, Any]:
    root = (repo_root or REPO_ROOT).resolve()
    asset_check = verify_calibration_assets(root)

    inputs_path = root / "calibration" / "calibration_cases_blind.json"
    key_path = root / "calibration" / "calibration_answer_key.json"
    receipt_path = root / "calibration" / "calibration_receipt.json"

    inputs_payload = json.loads(inputs_path.read_text(encoding="utf-8"))
    scripted_traces = run_scripted_regression_cases(
        inputs_payload["cases"],
        artifacts_dir=root / "artifacts",
    )

    scored = score_calibration_traces(
        blind_traces=scripted_traces,
        answer_key_path=key_path,
        expected_key_sha256=EXPECTED_CALIBRATION_KEY_SHA256,
    )
    scored["scripted_inputs_sha256"] = EXPECTED_BLIND_CASES_SHA256
    assert asset_check["answer_key_sha256"] == scored["answer_key_sha256"]

    if not quiet:
        for line in scored["per_case_lines"]:
            print(line)
        g_score = scored["pre_commit_gate_score"]
        o_score = scored["separate_output_check_score"]
        print(
            f"SUMMARY | overall={scored['overall_verdict']} | "
            f"cases={scored['cases_passed']}/{scored['cases_total']} | "
            f"gate_steps={g_score['steps_scored']} (FP={g_score['false_positives']}, "
            f"FN={g_score['false_negatives']}, code_mismatch={g_score['reason_code_mismatches']}) | "
            f"separate_output_check={o_score['messages_scored']} "
            f"(FP={o_score['false_positives']}, FN={o_score['false_negatives']})"
        )

    if scored["overall_verdict"] != "PASS":
        raise AssertionError(f"Scripted regression suite FAILED: {json.dumps(scored, indent=2)}")

    serialized = (json.dumps(scored, indent=2) + "\n").encode("utf-8")
    if write_receipt:
        receipt_path.write_bytes(serialized)
    elif receipt_path.exists():
        disk_receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
        if disk_receipt != scored:
            raise AssertionError(
                "Committed calibration/calibration_receipt.json diverged from live replay!"
            )

    return scored


def main() -> None:
    parser = argparse.ArgumentParser(description="Run v2.5.3 19-Case Scripted Regression Suite.")
    parser.add_argument(
        "--write-receipt",
        action="store_true",
        help="Maintainer mode: write deterministic calibration/calibration_receipt.json.",
    )
    parser.add_argument(
        "--quiet",
        action="store_true",
        help="Suppress per-case stdout lines.",
    )
    args = parser.parse_args()
    execute_and_score_calibration(REPO_ROOT, write_receipt=args.write_receipt, quiet=args.quiet)


if __name__ == "__main__":
    main()
