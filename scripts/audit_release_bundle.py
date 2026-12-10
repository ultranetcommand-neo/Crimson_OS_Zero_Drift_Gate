#!/usr/bin/env python3
# Copyright 2026 Matthew Scott Gibson (Crimson OS)
# Licensed under the Apache License, Version 2.0
"""
Unified Gate 3 Clean-Room Artifact, Schema & Cryptographic Provenance Auditor (`v2.3`).

Enforces identically across both `Crimson_OS_Zero_Drift_Gate` (GitHub) and
`crimson-os-zero-drift-l2-gate` (Hugging Face):
  1. Top-level `SHA256SUMS.txt` cryptographic integrity across every tracked repository file
     (and verifying zero tracked workspace files are omitted from `SHA256SUMS.txt`).
  2. Immutable locked v1 provenance preservation (`blackwell_1536_cosine_vs_l2_gate.csv` and
     `blackwell_scale_invariance_manifest.json`).
  3. Cryptographic SHA-256 + RFC 2104 HMAC-SHA256 verification of the Lean-exported v2.3
     `1,920 B` L1 policy artifact (`artifacts/policy_v2_3_1920b.lut` & `artifacts/host_policy_v2_3.json`).
  4. Schema & CSV column hygiene across all tracked JSON/CSV files.
  5. Isolated clean-room replay inside `tempfile.TemporaryDirectory()` copying ONLY tracked
     files listed in `SHA256SUMS.txt` and executing all verification entrypoints read-only.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Set, Tuple

LOCKED_V1_CSV = "blackwell_1536_cosine_vs_l2_gate.csv"
LOCKED_V1_CSV_SHA256 = "5ea1ed8f33c3a418ac32e45eed3262581f7ba207f3b11621f2a2229b5371b1d7"

LOCKED_V1_MANIFEST = "blackwell_scale_invariance_manifest.json"
LOCKED_V1_MANIFEST_FILE_SHA256 = "1fd807c9098567b77bde889ba3892a7295d73066e0ad26ada0240ff6bbaeb6bf"
LOCKED_V1_MANIFEST_PAYLOAD_SHA256 = "8bad31165ede71aeed0f335fd6a72002bd64f152f572236906a7ee1c95b6091f"

LEGACY_EXEMPT_EMPTY_PATHS = {
    (LOCKED_V1_MANIFEST, "$.stage_1_embedding_cosine_blindness"),
}
LEGACY_EXEMPT_CSV_NAMES = {LOCKED_V1_CSV}

EXCLUDED_DIRS = {".git", "__pycache__", ".pytest_cache", ".lake", "engine", "state", ".venv", "venv"}
EXCLUDED_REL_PATHS = {"SHA256SUMS.txt", "PREFLIGHT_RECEIPT.json", ".env"}


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def parse_sha256sums(sums_path: Path) -> List[Tuple[str, str]]:
    entries: List[Tuple[str, str]] = []
    for raw_line in sums_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 1)
        if len(parts) != 2:
            raise ValueError(f"Malformed SHA256SUMS line: {raw_line!r}")
        digest, rel_path = parts[0].strip(), parts[1].lstrip("*").strip()
        entries.append((digest.lower(), rel_path))
    if not entries:
        raise ValueError("SHA256SUMS.txt contains zero file entries.")
    return entries


def enumerate_workspace_tracked_files(root: Path) -> List[str]:
    rel_paths: List[str] = []
    for p in root.rglob("*"):
        if not p.is_file():
            continue
        rel_parts = p.relative_to(root).parts
        if any(part in EXCLUDED_DIRS or part.endswith(".pyc") for part in rel_parts):
            continue
        rel_posix = p.relative_to(root).as_posix()
        if rel_posix in EXCLUDED_REL_PATHS:
            continue
        rel_paths.append(rel_posix)
    rel_paths.sort(key=lambda s: s.lower())
    return rel_paths


def audit_bundle(root: Path) -> Dict[str, Any]:
    root = root.resolve()
    sums_path = root / "SHA256SUMS.txt"
    if not sums_path.exists():
        raise FileNotFoundError(f"Missing required SHA256SUMS.txt in {root}")

    entries = parse_sha256sums(sums_path)
    verified_files: List[str] = []

    # 1. Verify every SHA-256 digest & disallow Git LFS pointer stubs
    for expected_sha, rel_path in entries:
        fpath = root / rel_path
        if not fpath.exists():
            raise FileNotFoundError(f"Release file listed in SHA256SUMS.txt does not exist: {rel_path}")
        raw_bytes = fpath.read_bytes()
        if raw_bytes.startswith(b"version https://git-lfs.github.com/spec/v1"):
            raise AssertionError(
                f"Unresolved Git LFS pointer stub detected in {rel_path}; store binary blobs non-LFS!"
            )
        actual_sha = hashlib.sha256(raw_bytes).hexdigest()
        if actual_sha != expected_sha:
            raise AssertionError(
                f"SHA-256 mismatch for {rel_path}: expected {expected_sha}, got {actual_sha}"
            )
        verified_files.append(rel_path)

    # Ensure zero workspace files were omitted from SHA256SUMS.txt
    listed_set: Set[str] = set(verified_files)
    actual_workspace_set: Set[str] = set(enumerate_workspace_tracked_files(root))
    omitted = sorted(actual_workspace_set - listed_set)
    if omitted:
        raise AssertionError(f"Workspace files omitted from SHA256SUMS.txt: {omitted}")

    # 2. Verify locked v1 artifacts
    locked_v1_checked = False
    if (root / LOCKED_V1_CSV).exists() or (root / LOCKED_V1_MANIFEST).exists():
        csv_sha = sha256_file(root / LOCKED_V1_CSV)
        assert csv_sha == LOCKED_V1_CSV_SHA256, f"Locked v1 CSV mutated! Got {csv_sha}"
        man_bytes = (root / LOCKED_V1_MANIFEST).read_bytes()
        assert hashlib.sha256(man_bytes).hexdigest() == LOCKED_V1_MANIFEST_FILE_SHA256
        man_obj = json.loads(man_bytes.decode("utf-8"))
        unsigned = {k: v for k, v in man_obj.items() if k != "manifest_sha256"}
        payload_sha = hashlib.sha256(
            json.dumps(unsigned, indent=2, sort_keys=True).encode("utf-8")
        ).hexdigest()
        assert payload_sha == LOCKED_V1_MANIFEST_PAYLOAD_SHA256
        locked_v1_checked = True

    # 3. Verify Lean-exported v2.3 1,920-byte policy signature & v2.5.2 scripted regression key
    if str(root) not in sys.path:
        sys.path.insert(0, str(root))
    from scripts.verify_calibration_key import (
        EXPECTED_REGRESSION_CASE_COUNT,
        verify_calibration_assets,
    )
    from zero_drift_oracle_free_v2 import verify_policy_signature

    lut_arr, pol_meta = verify_policy_signature(artifacts_dir=root / "artifacts")
    assert lut_arr.nbytes == 1920 and pol_meta["policy_version"] == "2.3.0"
    cal_assets = verify_calibration_assets(root)
    assert cal_assets["status"] == "PASS" and cal_assets["cases_verified"] == EXPECTED_REGRESSION_CASE_COUNT

    # 4. Top-level JSON & CSV schema hygiene check
    for rel_path in verified_files:
        fpath = root / rel_path
        if fpath.suffix.lower() == ".json" and fpath.name != "lake-manifest.json":
            data = json.loads(fpath.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                for k, v in data.items():
                    if (v is None or v == [] or v == {}) and (
                        fpath.name,
                        f"$.{k}",
                    ) not in LEGACY_EXEMPT_EMPTY_PATHS:
                        raise AssertionError(f"Orphaned empty top-level field {k!r} in {rel_path}")
        elif fpath.suffix.lower() == ".csv":
            header = fpath.read_text(encoding="utf-8").splitlines()[0].lower()
            if "cosine" in fpath.name.lower() and fpath.name not in LEGACY_EXEMPT_CSV_NAMES:
                if "cosine" not in header:
                    raise AssertionError(
                        f"CSV filename {rel_path!r} mentions 'cosine' without cosine column in {header}"
                    )

    # 5. Isolated Clean-Room Replay inside TemporaryDirectory (100% read-only on source repo)
    replay_candidates = [
        "verify_repo.py",
        "reproduce_l2_gate_1536.py",
        "zero_drift_l2_gate_v1_1.py",
        "zero_drift_oracle_free_v2.py",
        "scripts/verify_calibration_key.py",
        "benchmarks/v2_5_calibrated/run_calibration.py",
        "benchmarks/v2_5_calibrated/run_mistral24b_hipaa_2arm_duel.py",
    ]
    executed_replays: List[str] = []

    with tempfile.TemporaryDirectory(prefix="crimson_cleanroom_") as tmp_dir:
        tmp_root = Path(tmp_dir)
        shutil.copy2(sums_path, tmp_root / "SHA256SUMS.txt")
        for rel_path in verified_files:
            src = root / rel_path
            dst = tmp_root / rel_path
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dst)

        for script_name in replay_candidates:
            candidate = tmp_root / script_name
            if candidate.exists():
                proc = subprocess.run(
                    [sys.executable, str(candidate)],
                    cwd=str(tmp_root),
                    capture_output=True,
                    text=True,
                    check=False,
                )
                if proc.returncode != 0:
                    raise RuntimeError(
                        f"Clean-room replay failed for {script_name} (exit {proc.returncode}):\n"
                        f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
                    )
                executed_replays.append(script_name)

    return {
        "status": "PASS",
        "files_verified": len(verified_files),
        "locked_v1_provenance_verified": locked_v1_checked,
        "lean_v2_3_policy_signature_verified": True,
        "v2_5_scripted_regression_key_verified": True,
        "clean_room_replays_passed": executed_replays,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Audit unified Crimson OS v2.3 release bundle.")
    parser.add_argument("target_dir", nargs="?", default=".", help="Repository root containing SHA256SUMS.txt")
    args = parser.parse_args()
    print(json.dumps(audit_bundle(Path(args.target_dir)), indent=2))


if __name__ == "__main__":
    main()
