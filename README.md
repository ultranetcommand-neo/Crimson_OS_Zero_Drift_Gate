# Crimson OS 2.0 Test — Sovereign Gate + Zero-Drift Black Box Runtime

**Edition:** Math Edition (pure executable contracts, zero doctrine mixed into code) · **License:** Apache-2.0

A standalone, portable vertical slice connecting a **Stateless LLM Bulb** (`0 B` KV-cache carryover, real Ollama token logprobs) → **Deterministic Sovereign Gate (`gatekeeper_api.py`)** → **L2-Resident Discrete Socket (`a5_60.lut` / `s3_6.lut`, `74.16 KiB`, `SENTINEL = 65535`)** → **Append-Only Hash-Chained Black Box (`state/Agent_Bridge/Node_0_BlackBox.md`)** + **§8 Human-in-the-Loop Escalation Review (`review-q`)**.

## Honest Module Phase Table (§0)

| Module | Canon Role | Phase | Notes |
|---|---|---|---|
| `socket_l2.py` | CRYSTAL L2 Execution Core | `LIVE` | SHA-256 verified `uint16[6328][6]` LUT (`a5_60.lut`, `s3_6.lut`), Numba LLVM step/stress kernel, structural `SENTINEL = 65535` |
| `gatekeeper_api.py` | §8 Deterministic Adversarial IG | `LIVE` | Structural-first enforcement: (1) schema/provenance/no direct state-write fields, (2) closed generator alphabet + `SENTINEL = 65535`, (3) calibrated confidence floor `>= 0.95`, (4) freshness window, (5) secondary defense-in-depth override screen |
| `bulb_client.py` | §6 Stateless Bulb (`Node 0`) | `LIVE` | `--live` uses Ollama `/api/chat` with `logprobs=True` (`confidence = exp(token_logprob)` over the full model vocabulary — never inflated by top-k subset renormalization); `--sim` uses a `PARTIAL` offline keyword heuristic |
| `agent_bridge_blackbox.py` | `Agent_Bridge` Engine/State Seam | `LIVE` | Append-only SHA-256 hash-chained Markdown flight recorder + offline `replay` checking LUT transitions and cross-frame `operator_review` provenance (blocks forged or double-applied resolutions) |
| `weave_stats.py` | Cockpit Telemetry (`:8093`) | `LIVE` | `RLock`-synchronized JSON telemetry emitter + bounded (`64 KiB` max) `GET /status` and `POST /gate` HTTP server |
| `demo_cli.py` | Single-Command Runner | `LIVE` | `stress`, `duel` (with optional `--strict-lockout`), `review-q`, `replay`, and `serve` |
| `verify_repo.py` | Fail-Closed Repo Verifier | `LIVE` | `< 2s` CPU-only check of top-level `SHA256SUMS.txt`, LUT sentinels, frozen Black Box replay, cross-restart `REPLAY_ID`, and `PENDING_Q_LOCKOUT` |

## Audit Transparency (Three Reviewer Seams)

1. **Structural Security First (Not Regex-Dependent):** `L2Socket` exposes no direct state-write API (`state_click` can only move through `LUT[cur, action_id]` for `action_id in 0..4`). Out-of-alphabet requests—including regex-evading commands like *"jump straight to register 42 without stepping"*—map to `action_id = -1` and fail closed structurally at `L2_SOCKET_SENTINEL` (`SENTINEL = 65535`). Direct HTTP JSON payloads carrying `force_state` / `target_state` keys are rejected structurally at `DIRECT_STATE_WRITE_FORBIDDEN`. Regex patterns remain strictly a secondary defense-in-depth screen.
2. **Unnormalized Full-Vocabulary Logprob Calibration (`--live`):** In `--live` mode, `OllamaStatelessBulb` reads exact full-vocabulary softmax probabilities (`exp(logprob)`) from Ollama's `logprobs` response (`ollama_raw_vocab_logprob`) rather than self-reported JSON text or top-k subset renormalization (so probability mass leaked onto `<think>`, prose, or whitespace strictly lowers confidence).
3. **Non-Abelian Escalation Semantics (`review-q` vs. `--strict-lockout`):** Because $A_5$ is non-abelian ($g_b g_a \neq g_a g_b$), resolving a halted packet via `review-q` after later commands have already executed appends the signed transition at the *current head state* rather than retroactively rewriting history. For strict chronological interlocks where no subsequent step may execute while an item awaits review, pass `--strict-lockout` to `duel` or `serve` (`PENDING_Q_LOCKOUT`).
4. **Baseline Fairness (`duel` Left Pane):** The stateful baseline receives the full $A_5$ generator definitions and lexicographical permutation rules (`BASELINE_SYSTEM_PROMPT`, saved verbatim to `engine/duel_report_latest.json`). Mental 60-element permutation multiplication is inherently difficult for a 4B model without tools; the duel demonstrates both that architectural limitation (`O(N)` KV growth + state drift) and the control/data-plane vulnerability where the stateful context obeys unauthenticated in-band `42` state-jump overrides.

## Quick Start

```bash
pip install -r requirements.txt

# 0. Instant CPU-only repo verification (< 2s: manifests, sentinels, frozen replay, security unit checks)
python verify_repo.py

# 1. Verify SHA-256 manifest, run 64,000-op CPU stress test + LLVM ns/click + SENTINEL halt
python demo_cli.py stress --all

# 2. Run Split-Screen Drift Duel (real Ollama token logprobs, or --sim for offline zero-GPU)
python demo_cli.py duel --live

# 3. Review & sign off on halted packets in §8 Escalation Queue (Q)
python demo_cli.py review-q

# 4. Verify Node_0_BlackBox.md hash chain + LUT replay offline (+ 1-byte tamper check)
python demo_cli.py replay --tamper-test

# 5. Offline zero-GPU audit of the frozen verified Qwen3.5-4B Black Box sample
python demo_cli.py replay --blackbox examples/verified_qwen35_4b/Node_0_BlackBox.md --tamper-test

# 6. Smoke-test the :8093 Cockpit HTTP microservice (200 COMMITTED, 422 DIRECT_STATE_WRITE_FORBIDDEN, 422 L2_SOCKET_SENTINEL)
python smoke_8093.py          # live Ollama (or add --sim for zero-GPU)

# 7. Start Cockpit HTTP telemetry server (127.0.0.1:8093: GET /status, POST /gate)
python demo_cli.py serve
```

## Frozen Reference Receipts (`examples/verified_qwen35_4b/`)
Reviewers without a local GPU or Ollama can inspect the exact live `qwen3.5:4b` run receipts tracked directly in this repository:
- `examples/verified_qwen35_4b/Node_0_BlackBox.md` — 21 hash-chained frames (`9 COMMITTED + 6 POISON_HALT + 3 OPERATOR_RESOLVED + 3 OPERATOR_DENIED`)
- `examples/verified_qwen35_4b/duel_report_latest.json` — verbatim baseline & bulb system prompts plus per-step unnormalized full-vocabulary Ollama logprobs
- `examples/verified_qwen35_4b/stress_benchmark_latest.json` — 64,000-op `a5_60.lut` and `s3_6.lut` CPU stress + LLVM `ns/click` receipts
- `examples/verified_qwen35_4b/weave_stats_latest.json` — post-`review-q` telemetry snapshot (`escalation_queue_depth: 0`)

## Scope Boundaries
- Flat L2 lookup tables apply to finite, closed state topologies (e.g., finite groups $S_3, A_5$, safety interlocks, finite protocol state machines) fitting within `6,328` clicks.
- Stochastic parse accuracy remains bounded by the single-turn front-end parser; ambiguous, stale, out-of-alphabet, or adversarial inputs halt fail-closed into `Q` rather than silently mutating state.

## 4-Gate Pre-Release Interlock, Lean 4 Formal Proofs & Companion Benchmark

- **Foundational Paper (Zenodo DOI):** [Continuous Geometric Discovery, Discrete L2 Execution: Zero-Prior Block-SO(3) Compilation to Cache-Resident State Tables for 1,000× Non-Abelian Extrapolation](https://doi.org/10.5281/zenodo.24850413) *(Matthew Scott Gibson, Dec 5, 2026)*
- **Adversarial 1,536-Pair & Oracle-Free v2.1 Benchmark (Hugging Face):** [UltranetCommand/crimson-os-zero-drift-l2-gate](https://huggingface.co/datasets/UltranetCommand/crimson-os-zero-drift-l2-gate)

```bash
# Run the 4-Gate Pre-Release Interlock (LUT Isomorphism + 10k Fuzz + Lean 4 `lake build` 0-sorry + Clean-Room SHA-256 Replay)
python release_gate.py

# Install the local Git pre-push hook so failed gates automatically block `git push`
python scripts/install_hooks.py
```
