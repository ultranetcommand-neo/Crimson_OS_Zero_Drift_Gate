#!/usr/bin/env python3
"""
Crimson OS 2.0 Test — Portable Configuration Loader
Phase: LIVE (Math Edition)

Loads optional `.env` overrides while defaulting to self-contained `./engine`
and `./state` directories so the demo runs out-of-the-box on any machine and
binds cleanly to dedicated Engine/State paths via environment variables.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent


def _load_dotenv(env_path: Path) -> None:
    if not env_path.exists():
        return
    for raw in env_path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        os.environ.setdefault(k.strip(), v.strip())


def _resolve_dir(raw: str) -> Path:
    p = Path(raw)
    return p if p.is_absolute() else (BASE_DIR / p).resolve()


@dataclass(frozen=True)
class CrimsonConfig:
    engine_dir: Path
    state_dir: Path
    artifacts_dir: Path
    default_lut: str
    ollama_base_url: str
    ollama_model: str
    confidence_threshold: float
    token_max_age_sec: float
    cockpit_host: str
    cockpit_port: int

    @property
    def bridge_dir(self) -> Path:
        return self.state_dir / "Agent_Bridge"

    @property
    def blackbox_path(self) -> Path:
        return self.bridge_dir / "Node_0_BlackBox.md"

    @property
    def escalation_queue_path(self) -> Path:
        return self.bridge_dir / "escalation_queue.jsonl"

    @property
    def telemetry_path(self) -> Path:
        return self.engine_dir / "weave_stats_latest.json"


def load_config() -> CrimsonConfig:
    _load_dotenv(BASE_DIR / ".env")
    cfg = CrimsonConfig(
        engine_dir=_resolve_dir(os.getenv("CRIMSON_ENGINE_DIR", "./engine")),
        state_dir=_resolve_dir(os.getenv("CRIMSON_STATE_DIR", "./state")),
        artifacts_dir=_resolve_dir(os.getenv("CRIMSON_ARTIFACTS_DIR", "./artifacts")),
        default_lut=os.getenv("CRIMSON_DEFAULT_LUT", "a5_60.lut"),
        ollama_base_url=os.getenv("OLLAMA_BASE_URL", "http://127.0.0.1:11434").rstrip("/"),
        ollama_model=os.getenv("OLLAMA_MODEL", "qwen3.5:4b"),
        confidence_threshold=float(os.getenv("CONFIDENCE_THRESHOLD", "0.95")),
        token_max_age_sec=float(os.getenv("TOKEN_MAX_AGE_SEC", "30.0")),
        cockpit_host=os.getenv("COCKPIT_HOST", "127.0.0.1"),
        cockpit_port=int(os.getenv("COCKPIT_PORT", "8093")),
    )
    cfg.engine_dir.mkdir(parents=True, exist_ok=True)
    cfg.bridge_dir.mkdir(parents=True, exist_ok=True)
    return cfg
