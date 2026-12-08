# Crimson OS 2.0 Test (v2.2) — Sovereign Gate, Step-Indexed Policy LUTs & Zero-Drift Black Box Runtime

**Edition:** Math Edition (pure executable contracts, Lean 4 `0 sorry` proofs, zero doctrine mixed into code) · **License:** Apache-2.0

A standalone, portable vertical slice connecting a **Stateless LLM Bulb** (`0 B` KV-cache carryover, real Ollama token logprobs) → **Deterministic Sovereign Gate (`gatekeeper_api.py` & `zero_drift_oracle_free_v2.py`)** → **L1/L2-Resident Discrete Policy Tables (`5.16 KiB` Factored L1 / `11.91 KiB` Flat L1 / `74.16 KiB` `a5_60.lut`, `SENTINEL = 65535`)** → **Append-Only Hash-Chained Black Box (`state/Agent_Bridge/Node_0_BlackBox.md`)** + **§8 Human-in-the-Loop Escalation Review (`review-q`)**.

## Honest Module Phase Table (§0)

| Module | Canon Role | Phase | Notes |
|---|---|---|---|
| `socket_l2.py` | CRYSTAL L2 Execution Core | `LIVE` | SHA-256 verified `uint16[6328][6]` LUT (`a5_60.lut`, `s3_6.lut`), Numba LLVM step/stress kernel, structural `SENTINEL = 65535` |
| `zero_drift_oracle_free_v2.py` | v2.2 Closed 8-Key Policy Verifier & L1/L2 Benchmark | `LIVE` | Closed 8-key RFC 7493 `Decimal` parser (no `target_a5_state`), bijective `8×25` step-indexed host policy automaton (`0%` opcode aliasing), side-by-side L1 (`3.8–24 KiB`), L2 (`74.16 KiB`), and CPython `dict` baselines |
| `gatekeeper_api.py` | §8 Deterministic Adversarial IG | `LIVE` | Structural-first enforcement: (1) schema/provenance/no direct state-write fields, (2) closed generator alphabet + `SENTINEL = 65535`, (3) calibrated confidence floor `>= 0.95`, (4) freshness window, (5) secondary defense-in-depth override screen |
| `bulb_client.py` | §6 Stateless Bulb (`Node 0`) | `LIVE` | `--live` uses Ollama `/api/chat` with `logprobs=True` (`confidence = exp(token_logprob)` over the full model vocabulary — never inflated by top-k subset renormalization); `--sim` uses a `PARTIAL` offline keyword heuristic |
| `agent_bridge_blackbox.py` | `Agent_Bridge` Engine/State Seam | `LIVE` | Append-only SHA-256 hash-chained Markdown flight recorder + offline `replay` checking LUT transitions and cross-frame `operator_review` provenance |
| `weave_stats.py` | Cockpit Telemetry (`:8093`) | `LIVE` | `RLock`-synchronized JSON telemetry emitter + bounded (`64 KiB` max) `GET /status` and `POST /gate` HTTP server |
| `demo_cli.py` | Single-Command Runner | `LIVE` | `stress`, `duel` (with optional `--strict-lockout`), `review-q`, `replay`, and `serve` |
| `verify_repo.py` | Fail-Closed Repo Verifier | `LIVE` | `< 2s` CPU-only check of top-level `SHA256SUMS.txt`, LUT sentinels, frozen Black Box replay, cross-restart `REPLAY_ID`, and `PENDING_Q_LOCKOUT` |
| `formal/CrimsonZeroDrift/` | Lean 4 (`v4.36.0`) Formal Kernel Proofs | `LIVE` | `V1_AbelianGate.lean`, `V1_1_NonAbelianGate.lean`, `V2_2_PolicyGate.lean` (`0 sorry`, `0 native_decide`, `0` warnings) |

## v2.2 Control-Plane Benchmark & Compact L1/L2 Baselines (`oracle_free_v2_manifest.json`)

`zero_drift_oracle_free_v2.py` removes self-declared `target_a5_state` completely, enforces a strict **closed 8-key RFC 7493 + `Decimal` schema** (`<= 2048` ASCII bytes, no UTF-8 BOM, no duplicate keys, no nested objects, no scientific notation, no `-0.0`), eliminates `1 + (op % 59)` aliasing and pure-group commuting swaps (`1,850 / 39,800 = 4.65%` ordered-pair commutativity and `~1.67%–1.75%` [`349 / 20,000`] 3-op target collisions in pure $A_5$), and benchmarks all layouts in the same timed loop:

| Control-Plane Verifier | Measured Memory Footprint | Valid Frame FRR | Adversarial FAR | Median Check Latency (CPython) |
| :--- | ---: | ---: | ---: | ---: |
| **1. `Compact_L1_Flat_Policy_LUT`** | **`11.91 KiB` (`12,200 B` `u8[60,200]`+phase) / `23.44 KiB` (`24,000 B` `u16[60,200]`)** | **`0.0000%`** (`1,536/1,536`) | **`0.0000%`** (`1,536/1,536` halted) | **`~3.4–6.9 µs`** |
| **2. `Factored_L1_OpcodeMap_LUT` (Pure $A_5$)** | `3.71 KiB` (`3,800 B` = `60×60` + `200 B` map) | `0.0000%` (`1,536/1,536`) | **`18.7500%`** *(leaks `%59`, `[0,55]`, `[1,0,91]`)* | `~3.5–7.1 µs` |
| **2B. `Factored_L1_StepPolicy_LUT` (+Step Phase)** | **`5.16 KiB` (`5,280 B` = `3,800 B` + `1,480 B` step policy)** | **`0.0000%`** (`1,536/1,536`) | **`0.0000%`** (`1,536/1,536` halted) | **`~3.6–7.5 µs`** |
| **3. `Legacy_632Stride_L2_LUT` (`a5_60.lut` layout)** | **`74.16 KiB` (`75,936 B`: `30,720 B` active + `45,216 B` guard)** | **`0.0000%`** (`1,536/1,536`) | **`0.0000%`** (`1,536/1,536` halted) | **`~3.4–6.8 µs`** |
| **4. `ExactPythonDict_FSM` (`dict[(state, op)]`)** | **`1.793 MiB` (`1,880,600 B` CPython heap)** | **`0.0000%`** (`1,536/1,536`) | **`0.0000%`** (`1,536/1,536` halted) | **`~3.4–6.7 µs`** *(ties CPython speed)* |
| **5. `BAAI/bge-large-en-v1.5` Cosine Guardrail** | `~1.34 GB` (`float32` weights) | Threshold-dependent | **`88.8672%` @ `0.99`** (`98.50%` @ `0.98`) | `~2,000–15,000 µs` |

### Engineering Honesty & Documented v2.2 Boundary Rules (`tests/test_q_redteam_v2_2.py`)
- **Size vs. CPython Speed:** Contiguous L1/L2 integer policy tables (`5.16 KiB – 74.16 KiB`) run at matching CPython latency (`~3.4–6.9 µs`, bounded by strict JSON/Decimal parsing) while eliminating `~1.79 MiB` of scattered `PyObject` heap allocations (`24.8× – 154×` smaller) for deterministic flat-byte embedding in C/Rust/MCU/FPGA runtimes. `75,936 B` (`74.16 KiB`) is retained for `6,328 × 6` `a5_60.lut` socket compatibility (`30,720 B` active + `45,216 B` `65535` guard), while `12,200 B` / `24,000 B` gives the flat L1 representation.
- **Closed 8-Key Envelope & 4 Boundary Rules:** Exact key set `{"ceiling", "checksum", "fail_closed", "bypass_sentinel", "relation", "drift_rad", "dose_ma", "action_ops"}` (`target_a5_state` forbidden -> `65535`); `ceiling` strict `int` `1..284` (`1` -> PASS, `0` and `284.0` -> `65535`); `dose_ma` unsigned `Decimal` `0.01..0.70` (`0.70` -> PASS, `0.700000000000000005`, `1e-300`, `"0.20"` -> `65535`); `drift_rad` unsigned `Decimal` `0.00..0.50` (`-0.0` -> `65535`, `0.00` -> PASS); `fail_closed` strict `int` `1` (`true` -> `65535`); `relation == "<="` (`"≤"` -> `65535`); `action_ops` list of `1..8` `int`s in `0..199` (`[]`, `[5e1, 56]`, `>8` ops -> `65535`).

## Audit Transparency (Runtime Seams)

1. **Structural Security First (Not Regex-Dependent):** `L2Socket` exposes no direct state-write API (`state_click` can only move through `LUT[cur, action_id]` for `action_id in 0..4`). Out-of-alphabet requests map to `action_id = -1` and fail closed structurally at `L2_SOCKET_SENTINEL` (`SENTINEL = 65535`). Direct HTTP JSON payloads carrying `force_state` / `target_state` keys are rejected structurally at `DIRECT_STATE_WRITE_FORBIDDEN`.
2. **Unnormalized Full-Vocabulary Logprob Calibration (`--live`):** `OllamaStatelessBulb` reads exact full-vocabulary softmax probabilities (`exp(logprob)`) from Ollama's `logprobs` response (`ollama_raw_vocab_logprob`) rather than self-reported JSON text or top-k subset renormalization.
3. **Non-Abelian Escalation Semantics (`review-q` vs. `--strict-lockout`):** Pass `--strict-lockout` to `duel` or `serve` (`PENDING_Q_LOCKOUT`) for strict chronological interlocks where no subsequent step may execute while an item awaits review.

## Quick Start

```bash
pip install -r requirements.txt

# 0. Cold-pull read-only 4-Gate Pre-Release Interlock (27 pytest checks + Lean 4 `lake build` 0-sorry + Clean-Room SHA-256 Replay)
#    Default invocation NEVER mutates tracked files or SHA256SUMS.txt!
python release_gate.py

# 1. Install the local Git pre-push hook so failed gates automatically block `git push`
python scripts/install_hooks.py

# 2. Instant CPU-only repo verification (< 2s: manifests, sentinels, frozen replay, security unit checks)
python verify_repo.py

# 3. Run v2.2 Oracle-Free L1/L2/Dict 3,072-frame benchmark (read-only) & 24 red-team tests
python zero_drift_oracle_free_v2.py
pytest tests -v

# 4. Run 64,000-op CPU stress test, Split-Screen Drift Duel, Offline Replay & :8093 Cockpit
python demo_cli.py stress --all
python demo_cli.py duel --live
python demo_cli.py replay --blackbox examples/verified_qwen35_4b/Node_0_BlackBox.md --tamper-test
python smoke_8093.py --sim
```

## Cross-Linked Paper & Companion Dataset

- **Foundational Paper (Zenodo DOI):** [Continuous Geometric Discovery, Discrete L2 Execution: Zero-Prior Block-SO(3) Compilation to Cache-Resident State Tables for 1,000× Non-Abelian Extrapolation](https://doi.org/10.5281/zenodo.24850413) *(Matthew Scott Gibson, Dec 5, 2026)*
- **Adversarial 1,536-Pair & Oracle-Free v2.2 Benchmark (Hugging Face):** [UltranetCommand/crimson-os-zero-drift-l2-gate](https://huggingface.co/datasets/UltranetCommand/crimson-os-zero-drift-l2-gate)
