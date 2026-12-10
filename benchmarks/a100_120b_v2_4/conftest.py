# Copyright 2026 Matthew Scott Gibson (Crimson OS)
# Licensed under the Apache License, Version 2.0
"""
Pytest configuration for `benchmarks/a100_120b_v2_4/`:
  - Resolves `CRIMSON_GATE_REPO` automatically to the repository root so
    `test_horizon_duel_v2.py` (`29` CPU tests) runs out-of-the-box on any bare clone.
  - Collects the `20` `AutomationBench` integration tests (`test_crimson_ab_interlock.py`,
    `test_harness_fixes.py`) only when `verifiers`, `automationbench`, and the `asyncio`
    pytest plugin are active in the current interpreter, skipping them cleanly otherwise.
"""
from __future__ import annotations

import importlib.util
import os
import sys
from pathlib import Path
import pytest

BENCH_DIR = Path(__file__).resolve().parent
REPO_ROOT = BENCH_DIR.parents[1]

os.environ.setdefault("CRIMSON_GATE_REPO", str(REPO_ROOT))
for _p in (str(BENCH_DIR), str(REPO_ROOT)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

_HAS_AB_DEPS = (
    importlib.util.find_spec("verifiers") is not None
    and importlib.util.find_spec("automationbench") is not None
)
_AB_ONLY_FILES = {"test_crimson_ab_interlock.py", "test_harness_fixes.py"}


def pytest_ignore_collect(collection_path: Path, config: pytest.Config) -> bool:
    if collection_path.name in _AB_ONLY_FILES:
        has_asyncio_plugin = config.pluginmanager.hasplugin("asyncio")
        return not (_HAS_AB_DEPS and has_asyncio_plugin)
    return False
