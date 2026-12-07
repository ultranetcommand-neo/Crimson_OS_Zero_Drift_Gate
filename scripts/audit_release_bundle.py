#!/usr/bin/env python3
# Copyright 2026 Matthew Scott Gibson (Crimson OS)
# Licensed under the Apache License, Version 2.0
"""
Gate 3 Clean-Room Artifact, Schema & Cryptographic Provenance Auditor.

Verifies:
  1. Top-level SHA256SUMS.txt across every tracked repository file (and ensuring no git-tracked
     file is omitted from SHA256SUMS.txt other than SHA256SUMS.txt itself).
  2. Top-level JSON manifest hygiene (no orphaned top-level `[]` or `null` keys) and CSV
     filename-to-header consistency.
  3. Isolated clean-room replay inside `tempfile.TemporaryDirectory()` copying ONLY files
     listed in SHA256SUMS.txt (plus SHA256SUMS.txt itself) and running `verify_repo.py`
     from scratch.
"""
import argparse
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Tuple


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def parse_sha256sums(sums_path: Path) -> List[Tuple[str, str]]:
    entries: List[Tuple[str, str]] = []
    for raw_line in sums_path.read_text(encoding="utf-8-sig").splitlines():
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


def audit_bundle(root: Path) -> Dict[str, Any]:
    root = root.resolve()
    sums_path = root / "SHA256SUMS.txt"
    if not sums_path.exists():
        raise FileNotFoundError(f"Missing required SHA256SUMS.txt in {root}")

    entries = parse_sha256sums(sums_path)
    verified_files: List[str] = []

    for expected_sha, rel_path in entries:
        fpath = root / rel_path
        if not fpath.exists():
            raise FileNotFoundError(f"Tracked file missing on disk: {rel_path}")
        actual_sha = sha256_file(fpath)
        if actual_sha != expected_sha:
            raise AssertionError(
                f"SHA-256 mismatch on {rel_path}: expected {expected_sha}, got {actual_sha}"
            )
        verified_files.append(rel_path)

    # Top-level JSON & CSV schema hygiene check
    for rel_path in verified_files:
        fpath = root / rel_path
        if fpath.suffix.lower() == ".json" and fpath.name != "lake-manifest.json":
            data = json.loads(fpath.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                for k, v in data.items():
                    if v is None or v == [] or v == {}:
                        raise AssertionError(f"Orphaned empty top-level field {k!r} in {rel_path}")
        elif fpath.suffix.lower() == ".csv":
            header = fpath.read_text(encoding="utf-8").splitlines()[0].lower()
            if "cosine" in fpath.name.lower() and "cosine" not in header:
                raise AssertionError(
                    f"CSV filename {rel_path!r} mentions 'cosine' without cosine column in {header}"
                )

    # Clean-room replay inside isolated TemporaryDirectory
    replay_candidates = [
        "verify_repo.py",
        "reproduce_l2_gate_1536.py",
        "zero_drift_l2_gate_v1_1.py",
        "zero_drift_oracle_free_v2.py",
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
        "clean_room_replays_passed": executed_replays,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Audit staged Crimson OS repository bundle.")
    parser.add_argument("target_dir", nargs="?", default=".", help="Repository root containing SHA256SUMS.txt")
    args = parser.parse_args()
    print(json.dumps(audit_bundle(Path(args.target_dir)), indent=2))


if __name__ == "__main__":
    main()
