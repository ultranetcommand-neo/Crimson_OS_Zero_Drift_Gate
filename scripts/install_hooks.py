#!/usr/bin/env python3
# Copyright 2026 Matthew Scott Gibson (Crimson OS)
# Licensed under the Apache License, Version 2.0
"""
Installs the cross-platform Git `pre-push` interlock hook into `.git/hooks/pre-push`.
Executes `release_gate.py` in strict read-only cold-pull verification mode and blocks
`git push` automatically if any of the 4 Pre-Release Interlock Gates fail.
"""
import stat
from pathlib import Path

PRE_PUSH_HOOK = """#!/bin/sh
set -e
REPO_ROOT="$(git rev-parse --show-toplevel)"
echo "[Crimson OS Interlock] Running 4-Gate Pre-Release Interlock (read-only verification) before git push..."
if command -v python >/dev/null 2>&1 && python -c "import numpy, pytest" >/dev/null 2>&1; then
  python "$REPO_ROOT/release_gate.py"
elif command -v python3 >/dev/null 2>&1 && python3 -c "import numpy, pytest" >/dev/null 2>&1; then
  python3 "$REPO_ROOT/release_gate.py"
elif command -v py >/dev/null 2>&1 && py -3.12 -c "import numpy, pytest" >/dev/null 2>&1; then
  py -3.12 "$REPO_ROOT/release_gate.py"
else
  echo "FATAL: Python interpreter with numpy + pytest not found for release_gate.py" >&2
  exit 1
fi
"""


def install_pre_push_hook(repo_root: Path | None = None) -> Path:
    root = (repo_root or Path(__file__).resolve().parent.parent).resolve()
    hooks_dir = root / ".git" / "hooks"
    if not hooks_dir.exists():
        raise FileNotFoundError(f"Git hooks directory not found: {hooks_dir}")

    hook_path = hooks_dir / "pre-push"
    hook_path.write_bytes(PRE_PUSH_HOOK.encode("utf-8"))
    mode = hook_path.stat().st_mode
    hook_path.chmod(mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    print(f"Installed fail-closed pre-push hook: {hook_path}")
    return hook_path


if __name__ == "__main__":
    install_pre_push_hook()
