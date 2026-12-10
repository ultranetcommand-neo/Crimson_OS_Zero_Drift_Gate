#!/usr/bin/env python3
# Copyright 2026 Matthew Scott Gibson (Crimson OS)
# Licensed under the Apache License, Version 2.0
"""
Cryptographically verified pure-Git publisher for the unified Crimson OS Zero-Drift Gate v2.4.1
repository to Hugging Face Datasets.

Pushes the exact Git commit directly over HTTPS (without `HfApi.upload_folder` mutating
`.gitattributes` or converting small `.npy` arrays into Git LFS pointer stubs), preserving
100% file-for-file, byte-for-byte, and commit-hash parity with GitHub even on plain `git clone`
environments without `git-lfs`.

Authentication: Reads HF_TOKEN strictly from `os.environ["HF_TOKEN"]` (never CLI args or files).
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import subprocess
from pathlib import Path

from huggingface_hub import HfApi

EXPECTED_CSV_SHA256 = "5ea1ed8f33c3a418ac32e45eed3262581f7ba207f3b11621f2a2229b5371b1d7"
EXPECTED_MANIFEST_FILE_SHA256 = "1fd807c9098567b77bde889ba3892a7295d73066e0ad26ada0240ff6bbaeb6bf"
EXPECTED_MANIFEST_PAYLOAD_SHA256 = "8bad31165ede71aeed0f335fd6a72002bd64f152f572236906a7ee1c95b6091f"


def verify_bundle_and_locked_v1(root: Path) -> int:
    csv_bytes = (root / "blackwell_1536_cosine_vs_l2_gate.csv").read_bytes()
    assert hashlib.sha256(csv_bytes).hexdigest() == EXPECTED_CSV_SHA256, "Locked CSV SHA-256 mismatch!"

    man_bytes = (root / "blackwell_scale_invariance_manifest.json").read_bytes()
    assert hashlib.sha256(man_bytes).hexdigest() == EXPECTED_MANIFEST_FILE_SHA256, "Locked Manifest file SHA-256 mismatch!"
    man_obj = json.loads(man_bytes.decode("utf-8"))
    unsigned = {k: v for k, v in man_obj.items() if k != "manifest_sha256"}
    payload_sha = hashlib.sha256(json.dumps(unsigned, indent=2, sort_keys=True).encode("utf-8")).hexdigest()
    assert payload_sha == EXPECTED_MANIFEST_PAYLOAD_SHA256, "Locked Manifest inner payload SHA-256 mismatch!"

    sums_path = root / "SHA256SUMS.txt"
    count = 0
    for raw_line in sums_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        exp_sha, rel = line.split(None, 1)
        rel = rel.lstrip("*").strip()
        actual_sha = hashlib.sha256((root / rel).read_bytes()).hexdigest()
        assert actual_sha == exp_sha.lower(), f"SHA-256 mismatch on {rel}"
        count += 1
    return count


def main() -> None:
    parser = argparse.ArgumentParser(description="Publish unified Crimson OS Zero-Drift Gate v2.4.1 to Hugging Face.")
    parser.add_argument(
        "--repo-name",
        default="crimson-os-zero-drift-l2-gate",
        help="Dataset repo name (or full namespace/repo-name).",
    )
    parser.add_argument("--private", action="store_true", help="Create as private repo instead of public.")
    args = parser.parse_args()

    if "HF_TOKEN" not in os.environ or not os.environ["HF_TOKEN"].strip():
        raise RuntimeError("Missing required environment variable HF_TOKEN. Set $env:HF_TOKEN before publishing.")

    token = os.environ["HF_TOKEN"].strip()
    root = Path(__file__).resolve().parent
    verified_count = verify_bundle_and_locked_v1(root)

    api = HfApi(token=token)
    who = api.whoami()
    username = who["name"]
    repo_id = args.repo_name if "/" in args.repo_name else f"{username}/{args.repo_name}"
    url = api.create_repo(repo_id=repo_id, repo_type="dataset", private=args.private, exist_ok=True)
    print(f"Verified HF identity: {username} | Target dataset repo: {url} ({verified_count} hashed files)")

    basic_b64 = base64.b64encode(f"{username}:{token}".encode("ascii")).decode("ascii")
    remote_git_url = f"https://huggingface.co/datasets/{repo_id}.git"
    env = dict(os.environ)
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["GCM_INTERACTIVE"] = "never"

    subprocess.run(
        [
            "git",
            "-c",
            "credential.helper=",
            "-c",
            f"http.extraHeader=Authorization: Basic {basic_b64}",
            "push",
            remote_git_url,
            "HEAD:refs/heads/main",
            "--force",
        ],
        cwd=str(root),
        env=env,
        check=True,
    )
    head_sha = (
        subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=str(root), text=True).strip()
    )
    print(f"SUCCESS: Pushed exact Git commit {head_sha} to https://huggingface.co/datasets/{repo_id}")


if __name__ == "__main__":
    main()
