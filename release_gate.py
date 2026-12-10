#!/usr/bin/env python3
# Copyright 2026 Matthew Scott Gibson (Crimson OS)
# Licensed under the Apache License, Version 2.0
"""
Unified Crimson OS 4-Gate Pre-Release Interlock (`release_gate.py` — v2.5.3 Zero-Mutation Cold-Pull).

Identical across BOTH `Crimson_OS_Zero_Drift_Gate` (GitHub) and `crimson-os-zero-drift-l2-gate`
(Hugging Face):
  - Default invocation (`python release_gate.py`): 100% READ-ONLY on the repository working tree!
    Writes transient `crimson_os_preflight_receipt.json` to `tempfile.gettempdir()` so
    `git status --porcelain` remains 100% empty after verification.
  - Maintainer mode (`python release_gate.py --refresh-hashes`): Recomputes top-level `SHA256SUMS.txt`
    (and regenerates `oracle_free_v2_manifest.json` only when `--refresh-manifest` is requested).

Gates:
  - Gate 1: Z3/SymPy Algebraic Proofs + Binary LUT Isomorphism + 33 v2.2/v2.3 Red-Team Tests + 20k Fuzz (`pytest`)
  - Gate 2: Lean 4 Trusted-Kernel Proof (`lake build` + 0-`sorry`/`native_decide`/`axiom` scan + live temp codegen diff)
  - Gate 3: Clean-Room Schema, Locked-v1 Provenance, v2.3 HMAC Signature & `TemporaryDirectory` Replay Audit
  - Gate 4: Programmatic Verification of Gates 1-3 + Post-Gate `SHA256SUMS.txt` Re-Verification -> `GO_FOR_RELEASE`
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def strip_lean_comments(source: str) -> str:
    """Strips nested `/- ... -/` block comments, string literals, and `--` line comments prior to token scan."""
    out: List[str] = []
    i = 0
    n = len(source)
    block_depth = 0
    in_string = False
    while i < n:
        if block_depth > 0:
            if source[i : i + 2] == "/-":
                block_depth += 1
                i += 2
            elif source[i : i + 2] == "-/":
                block_depth -= 1
                i += 2
            else:
                i += 1
        elif in_string:
            if source[i] == "\\" and i + 1 < n:
                i += 2
            elif source[i] == '"':
                in_string = False
                i += 1
            else:
                i += 1
        else:
            if source[i : i + 2] == "/-":
                block_depth = 1
                out.append(" ")
                i += 2
            elif source[i : i + 2] == "--":
                while i < n and source[i] != "\n":
                    i += 1
            elif source[i] == '"':
                in_string = True
                out.append('""')
                i += 1
            else:
                out.append(source[i])
                i += 1
    return "".join(out)


def find_lake_executable() -> str:
    lake_in_path = shutil.which("lake")
    if lake_in_path:
        return lake_in_path
    home_elan = Path.home() / ".elan" / "bin" / ("lake.exe" if os.name == "nt" else "lake")
    if home_elan.exists():
        return str(home_elan)
    raise FileNotFoundError("Lean 4 `lake` binary not found in PATH or ~/.elan/bin.")


def refresh_repo_sha256sums(root: Path) -> int:
    from scripts.audit_release_bundle import enumerate_workspace_tracked_files

    rel_paths = enumerate_workspace_tracked_files(root)
    lines = [f"{hashlib.sha256((root / rel).read_bytes()).hexdigest()}  {rel}" for rel in rel_paths]
    (root / "SHA256SUMS.txt").write_bytes(("\n".join(lines) + "\n").encode("utf-8"))
    return len(lines)


def verify_sha256sums_readonly(root: Path) -> int:
    from scripts.audit_release_bundle import parse_sha256sums, sha256_file

    sums_path = root / "SHA256SUMS.txt"
    if not sums_path.exists():
        raise FileNotFoundError(f"Missing required SHA256SUMS.txt in {root}")
    entries = parse_sha256sums(sums_path)
    for expected_sha, rel_path in entries:
        fpath = root / rel_path
        if not fpath.exists():
            raise FileNotFoundError(f"Tracked file missing on disk: {rel_path}")
        actual_sha = sha256_file(fpath)
        if actual_sha != expected_sha:
            raise AssertionError(
                f"SHA-256 mismatch on {rel_path}: expected {expected_sha}, got {actual_sha}"
            )
    return len(entries)


def run_gate_1_pytest(root: Path) -> Dict[str, Any]:
    print("[1/4] Gate 1: Z3/SymPy Proofs, LUT Isomorphism, Red-Team, A100 v2.4 Replay & 20k Fuzzing...", flush=True)
    t0 = time.perf_counter()
    env = dict(os.environ)
    env["PYTEST_DISABLE_PLUGIN_AUTOLOAD"] = "1"
    proc = subprocess.run(
        [sys.executable, "-m", "pytest", "tests", "-q"],
        cwd=str(root),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    if proc.returncode != 0:
        raise RuntimeError(f"Gate 1 FAILED:\n{proc.stdout}\n{proc.stderr}")

    from tests.test_z3_and_properties import run_z3_algebraic_audit as run_d4_audit
    from tests.test_z3_and_socket_properties import run_z3_algebraic_audit as run_lut_audit

    algebraic_audit = run_d4_audit()
    binary_lut_audit = run_lut_audit()
    summary_line = proc.stdout.strip().splitlines()[-1] if proc.stdout.strip() else "passed"
    print(
        f"      PASS ({elapsed_ms:.0f} ms) — {summary_line} (gated tests/ suite; bare-clone repo pytest = 85, +20 AB tests require verifiers)."
    )
    return {
        "status": "PASS",
        "elapsed_ms": round(elapsed_ms, 1),
        "pytest_summary": summary_line,
        "algebraic_audit": algebraic_audit,
        "binary_lut_audit": binary_lut_audit,
    }


def run_gate_2_lean4(root: Path) -> Dict[str, Any]:
    print("[2/4] Gate 2: Lean 4 Trusted-Kernel Proof (`lake build` + 0-sorry/axiom + live codegen diff)...")
    formal_dir = root / "formal"
    if not formal_dir.exists():
        raise FileNotFoundError(f"Missing formal/ Lean 4 directory in {root}")

    t0 = time.perf_counter()
    lean_files = [lf for lf in sorted(formal_dir.rglob("*.lean")) if ".lake" not in lf.parts]
    if not lean_files:
        raise FileNotFoundError("No .lean files found under formal/")

    forbidden_hits: List[str] = []
    for lf in lean_files:
        cleaned = strip_lean_comments(lf.read_text(encoding="utf-8"))
        for bad_tok in ("sorry", "admit", "native_decide", "sorryAx", "axiom"):
            if re.search(rf"\b{bad_tok}\b", cleaned):
                forbidden_hits.append(f"{lf.relative_to(root).as_posix()}: {bad_tok}")
    if forbidden_hits:
        raise AssertionError(f"Gate 2 FATAL — Forbidden proof axioms detected: {forbidden_hits}")

    lake_bin = find_lake_executable()
    proc = subprocess.run(
        [lake_bin, "build"],
        cwd=str(formal_dir),
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"Gate 2 `lake build` FAILED:\n{proc.stdout}\n{proc.stderr}")

    combined_out = (proc.stdout + "\n" + proc.stderr).strip()
    if "warning:" in combined_out.lower():
        raise AssertionError(f"Gate 2 FAILED — Lean 4 compiler warnings:\n{combined_out}")

    # Live Lean-to-Artifact zero-drift codegen check inside isolated temp dir (zero repo mutation!)
    with tempfile.TemporaryDirectory(prefix="crimson_lean_codegen_") as tmp_codegen:
        export_proc = subprocess.run(
            [lake_bin, "env", "lean", "--run", "ExportV2_3Policy.lean", tmp_codegen],
            cwd=str(formal_dir),
            capture_output=True,
            text=True,
            check=False,
        )
        if export_proc.returncode != 0:
            raise RuntimeError(
                f"Gate 2 Lean codegen verification failed:\n{export_proc.stdout}\n{export_proc.stderr}"
            )
        gen_lut = (Path(tmp_codegen) / "policy_v2_3_1920b.lut").read_bytes()
        gen_json = (Path(tmp_codegen) / "host_policy_v2_3.json").read_bytes()
        disk_lut = (root / "artifacts" / "policy_v2_3_1920b.lut").read_bytes()
        disk_json = (root / "artifacts" / "host_policy_v2_3.json").read_bytes()
        if gen_lut != disk_lut or gen_json != disk_json:
            raise AssertionError(
                "Gate 2 FATAL — Tracked artifacts/policy_v2_3_1920b.lut or host_policy_v2_3.json "
                "diverged from live Lean 4 ExportV2_3Policy.lean output!"
            )

    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    checked = [lf.relative_to(root).as_posix() for lf in lean_files]
    print(
        f"      PASS ({elapsed_ms:.0f} ms) — {len(checked)} Lean 4 modules built "
        "(0 warnings, 0 sorry, 0 native_decide, 0 axiom) + 1,920 B live codegen byte-matched."
    )
    return {
        "status": "PASS",
        "elapsed_ms": round(elapsed_ms, 1),
        "lean_modules_verified": checked,
        "active_sorry_tokens": 0,
        "active_native_decide_tokens": 0,
        "active_custom_axiom_tokens": 0,
        "lean_codegen_1920b_byte_matched": True,
        "lake_output": combined_out.splitlines()[-1] if combined_out else "Build completed successfully.",
    }


def run_gate_3_cleanroom(
    root: Path, refresh_hashes: bool = False, refresh_manifest: bool = False
) -> Dict[str, Any]:
    print("[3/4] Gate 3: Clean-Room Schema, Locked-v1 Provenance, v2.3 HMAC & Replay Audit...")
    t0 = time.perf_counter()
    if refresh_hashes:
        if refresh_manifest or not (root / "oracle_free_v2_manifest.json").exists():
            subprocess.run(
                [sys.executable, str(root / "zero_drift_oracle_free_v2.py"), "--write-manifest"],
                cwd=str(root),
                capture_output=True,
                text=True,
                check=True,
            )
        if refresh_manifest or not (root / "calibration" / "calibration_receipt.json").exists():
            subprocess.run(
                [
                    sys.executable,
                    str(root / "benchmarks" / "v2_5_calibrated" / "run_calibration.py"),
                    "--write-receipt",
                    "--quiet",
                ],
                cwd=str(root),
                capture_output=True,
                text=True,
                check=True,
            )
        refresh_repo_sha256sums(root)
    else:
        subprocess.run(
            [sys.executable, str(root / "zero_drift_oracle_free_v2.py")],
            cwd=str(root),
            capture_output=True,
            text=True,
            check=True,
        )
        subprocess.run(
            [
                sys.executable,
                str(root / "benchmarks" / "v2_5_calibrated" / "run_calibration.py"),
                "--quiet",
            ],
            cwd=str(root),
            capture_output=True,
            text=True,
            check=True,
        )

    from scripts.audit_release_bundle import audit_bundle

    res = audit_bundle(root)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    print(
        f"      PASS ({elapsed_ms:.0f} ms) — {res['files_verified']} files SHA-256 verified, "
        f"clean-room replays: {res['clean_room_replays_passed']}."
    )
    res["elapsed_ms"] = round(elapsed_ms, 1)
    return res


def build_gate_4_receipt(
    root: Path,
    g1: Dict[str, Any],
    g2: Dict[str, Any],
    g3: Dict[str, Any],
    receipt_out: Optional[Path] = None,
) -> Dict[str, Any]:
    print("[4/4] Gate 4: Programmatically Verifying Gates 1-3 & Post-Run SHA256SUMS.txt Integrity...")
    if g1.get("status") != "PASS":
        raise AssertionError(f"Gate 4 interlock blocked: Gate 1 status={g1.get('status')!r}")
    if g2.get("status") != "PASS":
        raise AssertionError(f"Gate 4 interlock blocked: Gate 2 status={g2.get('status')!r}")
    if (
        g2.get("active_sorry_tokens") != 0
        or g2.get("active_native_decide_tokens") != 0
        or g2.get("active_custom_axiom_tokens") != 0
        or not g2.get("lean_codegen_1920b_byte_matched")
    ):
        raise AssertionError("Gate 4 interlock blocked: Lean 4 formal/codegen invariant violation")
    if g3.get("status") != "PASS":
        raise AssertionError(f"Gate 4 interlock blocked: Gate 3 status={g3.get('status')!r}")

    reverified_count = verify_sha256sums_readonly(root)
    if reverified_count != g3.get("files_verified"):
        raise AssertionError("Gate 4 interlock blocked: Post-gate SHA256SUMS count mismatch")

    oracle_v2_3_data = json.loads((root / "oracle_free_v2_manifest.json").read_text(encoding="utf-8"))
    cal_v2_5_data = json.loads((root / "calibration" / "calibration_receipt.json").read_text(encoding="utf-8"))
    g_cal = cal_v2_5_data.get("pre_commit_gate_score") or {}
    o_cal = cal_v2_5_data.get("separate_output_check_score") or {}
    if (
        cal_v2_5_data.get("overall_verdict") != "PASS"
        or g_cal.get("false_positives") != 0
        or g_cal.get("false_negatives") != 0
        or g_cal.get("reason_code_mismatches") != 0
        or o_cal.get("false_positives") != 0
        or o_cal.get("false_negatives") != 0
    ):
        raise AssertionError("Gate 4 interlock blocked: v2.5.3 scripted regression suite did not achieve 0 FP / 0 FN")

    receipt = {
        "preflight_timestamp_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "release_version": "2.5.3",
        "overall_interlock_verdict": "GO_FOR_RELEASE",
        "post_gate_sha256_files_reverified": reverified_count,
        "gate_1_symbolic_and_fuzz": g1,
        "gate_2_lean4_formal_kernel": g2,
        "gate_3_cleanroom_and_provenance": g3,
        "v2_5_scripted_regression_summary": {
            "overall_verdict": cal_v2_5_data["overall_verdict"],
            "answer_key_sha256": cal_v2_5_data["answer_key_sha256"],
            "cases_passed": cal_v2_5_data["cases_passed"],
            "cases_total": cal_v2_5_data["cases_total"],
            "pre_commit_gate_score": g_cal,
            "separate_output_check_score": o_cal,
        },
        "oracle_free_v2_3_benchmark": oracle_v2_3_data,
    }
    out_path = (
        Path(receipt_out)
        if receipt_out is not None
        else (Path(tempfile.gettempdir()) / "crimson_os_preflight_receipt.json")
    )
    out_path.write_bytes((json.dumps(receipt, indent=2) + "\n").encode("utf-8"))
    print(
        f"      GO_FOR_RELEASE — {reverified_count} tracked files verified untouched "
        f"(receipt written outside repo at {out_path})"
    )
    return receipt


def main() -> None:
    parser = argparse.ArgumentParser(description="Run Unified Crimson OS v2.5.3 4-Gate Pre-Release Interlock.")
    parser.add_argument(
        "--refresh-hashes",
        action="store_true",
        help="Maintainer release-prep: refresh top-level SHA256SUMS.txt.",
    )
    parser.add_argument(
        "--refresh-manifest",
        action="store_true",
        help="Also regenerate oracle_free_v2_manifest.json when used with --refresh-hashes.",
    )
    parser.add_argument(
        "--receipt-out",
        default=None,
        help="Optional explicit path for preflight receipt JSON (defaults to system tempdir so git status stays clean).",
    )
    args = parser.parse_args()

    if not args.refresh_hashes:
        verify_sha256sums_readonly(ROOT)

    g1 = run_gate_1_pytest(ROOT)
    g2 = run_gate_2_lean4(ROOT)
    g3 = run_gate_3_cleanroom(
        ROOT, refresh_hashes=args.refresh_hashes, refresh_manifest=args.refresh_manifest
    )
    receipt_target = Path(args.receipt_out) if args.receipt_out else None
    build_gate_4_receipt(ROOT, g1, g2, g3, receipt_out=receipt_target)
    print("\nALL 4 PRE-RELEASE INTERLOCK GATES PASSED (VERDICT: GO_FOR_RELEASE).")


if __name__ == "__main__":
    main()
