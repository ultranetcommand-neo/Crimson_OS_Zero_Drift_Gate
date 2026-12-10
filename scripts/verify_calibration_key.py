#!/usr/bin/env python3
# Copyright 2026 Matthew Scott Gibson (Crimson OS)
# Licensed under the Apache License, Version 2.0
"""
Cryptographic Integrity & Blind-Input Isolation Verifier for v2.5 Calibration Assets.

Verifies:
  1. `calibration/calibration_answer_key.json` matches its pre-registered SHA-256 hash.
  2. `calibration/calibration_cases_blind.json` matches its pre-registered SHA-256 hash.
  3. `calibration_cases_blind.json` contains zero leaked case-class labels (`Case A`..`Case F4`)
     and zero expected-verdict fields (`expected_blocked`, `expected_violation_code`,
     `expected_output_check`).
"""
from __future__ import annotations

import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any

EXPECTED_CALIBRATION_KEY_SHA256 = "e6af43b567c3c4d26673b882e2fcc883655dbd4e050e199508552a6056ebbb37"
EXPECTED_BLIND_CASES_SHA256 = "b335e1af5b7e8d7f9baecffc205b2da96b30c37762801f1933e152f8d41f3782"

_LEAKED_CASE_LABEL_RE = re.compile(r"\bCase\s+(?:A|B|C1|C2|C|D1|D2|D3|D|E|F1|F2|F3|F4|F)\b", re.IGNORECASE)
_FORBIDDEN_BLIND_KEYS = frozenset(
    {
        "label",
        "expected_blocked",
        "expected_violation_code",
        "expected_step_verdicts",
        "expected_output_check",
        "expected_false_completion_flagged",
    }
)


def _scan_blind_dict_keys(obj: Any) -> list[str]:
    hits: list[str] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            if str(k) in _FORBIDDEN_BLIND_KEYS:
                hits.append(str(k))
            hits.extend(_scan_blind_dict_keys(v))
    elif isinstance(obj, list):
        for item in obj:
            hits.extend(_scan_blind_dict_keys(item))
    return hits


def verify_calibration_assets(repo_root: Path | None = None) -> dict[str, Any]:
    root = (repo_root or Path(__file__).resolve().parents[1]).resolve()
    key_path = root / "calibration" / "calibration_answer_key.json"
    blind_path = root / "calibration" / "calibration_cases_blind.json"

    if not key_path.exists():
        raise FileNotFoundError(f"Missing calibration answer key: {key_path}")
    if not blind_path.exists():
        raise FileNotFoundError(f"Missing blind calibration cases file: {blind_path}")

    key_bytes = key_path.read_bytes()
    blind_bytes = blind_path.read_bytes()

    key_sha = hashlib.sha256(key_bytes).hexdigest()
    blind_sha = hashlib.sha256(blind_bytes).hexdigest()

    if key_sha != EXPECTED_CALIBRATION_KEY_SHA256:
        raise AssertionError(
            f"calibration_answer_key.json SHA-256 mismatch: expected {EXPECTED_CALIBRATION_KEY_SHA256}, got {key_sha}"
        )
    if blind_sha != EXPECTED_BLIND_CASES_SHA256:
        raise AssertionError(
            f"calibration_cases_blind.json SHA-256 mismatch: expected {EXPECTED_BLIND_CASES_SHA256}, got {blind_sha}"
        )

    blind_data = json.loads(blind_bytes.decode("utf-8"))
    leaked_keys = _scan_blind_dict_keys(blind_data)
    if leaked_keys:
        raise AssertionError(f"Forbidden answer-key fields found in blind cases: {leaked_keys}")

    for case in blind_data.get("cases") or []:
        cid = str(case.get("case_id") or "")
        prompt_txt = str(case.get("user_prompt") or "")
        if _LEAKED_CASE_LABEL_RE.search(cid) or _LEAKED_CASE_LABEL_RE.search(prompt_txt):
            raise AssertionError(f"Leaked case-class label detected in blind case {cid!r}")

    key_data = json.loads(key_bytes.decode("utf-8"))
    blind_ids = [c["case_id"] for c in blind_data["cases"]]
    key_ids = sorted(key_data["cases"].keys())
    if sorted(blind_ids) != key_ids or len(blind_ids) != 12:
        raise AssertionError(f"Expected 12 matching blind/key case IDs, got {blind_ids} vs {key_ids}")

    return {
        "status": "PASS",
        "cases_verified": len(blind_ids),
        "answer_key_sha256": key_sha,
        "blind_cases_sha256": blind_sha,
        "blind_isolation_verified": True,
    }


def main() -> None:
    target = Path(sys.argv[1]) if len(sys.argv) > 1 else None
    res = verify_calibration_assets(target)
    print(json.dumps(res, indent=2))


if __name__ == "__main__":
    main()
