# Copyright 2026 Matthew Scott Gibson (Crimson OS)
# Licensed under the Apache License, Version 2.0
"""
Pytest configuration for `benchmarks/a100_120b_v2_4/`:
  - Resolves `CRIMSON_GATE_REPO` automatically to the repository root so
    `test_horizon_duel_v2.py` runs out-of-the-box on any cold clone without `/content/...`.
  - Runs the `AutomationBench` integration suites (`test_crimson_ab_interlock.py`,
    `test_harness_fixes.py`) automatically when `verifiers` and `automationbench` are
    installed in the active Python environment, and skips collection cleanly otherwise.
"""
from __future__ import annotations

import importlib.util
import os
import sys
from pathlib import Path

BENCH_DIR = Path(__file__).resolve().parent
REPO_ROOT = BENCH_DIR.parents[1]

os.environ.setdefault("CRIMSON_GATE_REPO", str(REPO_ROOT))
for _p in (str(BENCH_DIR), str(REPO_ROOT)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

_has_ab = (
    importlib.util.find_spec("verifiers") is not None
    and importlib.util.find_spec("automationbench") is not None
)
collect_ignore: list[str] = (
    [] if _has_ab else ["test_crimson_ab_interlock.py", "test_harness_fixes.py"]
)
