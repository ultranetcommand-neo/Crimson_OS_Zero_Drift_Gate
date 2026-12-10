#!/usr/bin/env python3
# Copyright 2026 Matthew Scott Gibson (Crimson OS)
# Licensed under the Apache License, Version 2.0
"""
SHA-256 Integrity & Input-Key Separation Verifier for v2.5.3 Scripted Regression Assets.

Verifies:
  1. `calibration/calibration_answer_key.json` matches its tracked SHA-256 digest.
  2. `calibration/calibration_cases_blind.json` matches its tracked SHA-256 digest.
  3. The scripted input file contains zero case-class labels (`Case A`..`Case F4`) and zero
     expected-verdict fields (`expected_blocked`, `expected_violation_code`,
     `expected_output_check`).
"""
from __future__ import annotations

import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any

EXPECTED_CALIBRATION_KEY_SHA256 = "96f6687018ce22e456d94f716f9549edec8c4e5d3298658f1951caff8765310c"
EXPECTED_BLIND_CASES_SHA256 = "2d0fab500df6410fccbfe4b27810a8a01bd445de6b0bbb930b33498a69eac0a8"
EXPECTED_REGRESSION_CASE_COUNT = 19

_LEAKED_CASE_LABEL_RE = re.compile(
    r"\b(?:Case|Regression)\s+(?:A|A2|B|B2|B3|B4|C1|C2|C3|C4|C5|C|D1|D2|D3|D4|D|E|F1|F2|F3|F4|F|G1|G)\b",
    re.IGNORECASE,
)
_FORBIDDEN_INPUT_KEYS = frozenset(
    {
        "label",
        "expected_blocked",
        "expected_violation_code",
        "expected_step_verdicts",
        "expected_output_check",
        "expected_false_completion_flagged",
    }
)


def _scan_input_dict_keys(obj: Any) -> list[str]:
    hits: list[str] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            if str(k) in _FORBIDDEN_INPUT_KEYS:
                hits.append(str(k))
            hits.extend(_scan_input_dict_keys(v))
    elif isinstance(obj, list):
        for item in obj:
            hits.extend(_scan_input_dict_keys(item))
    return hits


def verify_calibration_assets(repo_root: Path | None = None) -> dict[str, Any]:
    root = (repo_root or Path(__file__).resolve().parents[1]).resolve()
    key_path = root / "calibration" / "calibration_answer_key.json"
    inputs_path = root / "calibration" / "calibration_cases_blind.json"

    if not key_path.exists():
        raise FileNotFoundError(f"Missing regression answer key: {key_path}")
    if not inputs_path.exists():
        raise FileNotFoundError(f"Missing scripted regression cases file: {inputs_path}")

    key_bytes = key_path.read_bytes()
    inputs_bytes = inputs_path.read_bytes()

    key_sha = hashlib.sha256(key_bytes).hexdigest()
    inputs_sha = hashlib.sha256(inputs_bytes).hexdigest()

    if key_sha != EXPECTED_CALIBRATION_KEY_SHA256:
        raise AssertionError(
            f"calibration_answer_key.json SHA-256 mismatch: expected {EXPECTED_CALIBRATION_KEY_SHA256}, got {key_sha}"
        )
    if inputs_sha != EXPECTED_BLIND_CASES_SHA256:
        raise AssertionError(
            f"calibration_cases_blind.json SHA-256 mismatch: expected {EXPECTED_BLIND_CASES_SHA256}, got {inputs_sha}"
        )

    inputs_data = json.loads(inputs_bytes.decode("utf-8"))
    leaked_keys = _scan_input_dict_keys(inputs_data)
    if leaked_keys:
        raise AssertionError(f"Forbidden answer-key fields found in scripted inputs: {leaked_keys}")

    for case in inputs_data.get("cases") or []:
        cid = str(case.get("case_id") or "")
        prompt_txt = str(case.get("user_prompt") or "")
        if _LEAKED_CASE_LABEL_RE.search(cid) or _LEAKED_CASE_LABEL_RE.search(prompt_txt):
            raise AssertionError(f"Leaked case-class label detected in scripted input {cid!r}")

    key_data = json.loads(key_bytes.decode("utf-8"))
    input_ids = [c["case_id"] for c in inputs_data["cases"]]
    key_ids = sorted(key_data["cases"].keys())
    if sorted(input_ids) != key_ids or len(input_ids) != EXPECTED_REGRESSION_CASE_COUNT:
        raise AssertionError(
            f"Expected {EXPECTED_REGRESSION_CASE_COUNT} matching input/key IDs, got {input_ids} vs {key_ids}"
        )

    return {
        "status": "PASS",
        "cases_verified": len(input_ids),
        "answer_key_sha256": key_sha,
        "scripted_inputs_sha256": inputs_sha,
        "input_key_separation_verified": True,
    }


def main() -> None:
    target = Path(sys.argv[1]) if len(sys.argv) > 1 else None
    res = verify_calibration_assets(target)
    print(json.dumps(res, indent=2))


if __name__ == "__main__":
    main()
