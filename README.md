---
license: apache-2.0
language:
  - en
pretty_name: "Crimson OS Zero-Drift Gate v2.3: Lean-Compiled 1,920 B L1 Policy, Host Anti-Replay Session & L2 Discovery Benchmark"
size_categories:
  - 1K<n<10K
task_categories:
  - text-classification
  - text-generation
tags:
  - ai-safety
  - deterministic-verification
  - lean4
  - formal-verification
  - fail-closed
  - long-context
  - rope
  - qwen3
  - crimson-os
  - benchmark
configs:
  - config_name: v1_locked_1536
    default: true
    data_files:
      - split: test
        path: blackwell_1536_cosine_vs_l2_gate.csv
  - config_name: v2_bge_cosine_comparison
    data_files:
      - split: test
        path: data/companion_1536_bge_large_cosine.csv
---

# Crimson OS | Zero-Drift Gate v2.3 — Lean-Compiled `1,920 B` L1 Policy, Sovereign Runtime & Benchmark (Apache 2.0)

**Lean 4 Formally Verified & Code-Generated `1.875 KiB` L1 Host Workflow Policy (`0 sorry`), Stateful Monotonic-`seq` Anti-Replay Interlock, and `74.16 KiB` Block-$SO(3)$ L2 Discovery Runtime**

- **Foundational Paper (Zenodo DOI):** [Continuous Geometric Discovery, Discrete L2 Execution: Zero-Prior Block-SO(3) Compilation to Cache-Resident State Tables for 1,000× Non-Abelian Extrapolation](https://doi.org/10.5281/zenodo.24850413) *(Matthew Scott Gibson, Dec 5, 2026 — `10.5281/zenodo.24850413`)*
- **Unified Reference Repository (GitHub — 100% Byte-Identical Mirror):** [ultranetcommand-neo/Crimson_OS_Zero_Drift_Gate](https://github.com/ultranetcommand-neo/Crimson_OS_Zero_Drift_Gate)
- **Unified Benchmark Dataset & Repository (Hugging Face — 100% Byte-Identical Mirror):** [UltranetCommand/crimson-os-zero-drift-l2-gate](https://huggingface.co/datasets/UltranetCommand/crimson-os-zero-drift-l2-gate)

![Crimson OS Zero-Drift L2 Gate Benchmark](./crimson_os_zero_drift_x_card.svg)

---

## 1. `v2.3` Architecture & Honest Side-by-Side Control-Plane Benchmark (`3,072` Frames)

Continuous transformer attention degrades nonlinearly past its Rotary Position Embedding (RoPE) horizon, while continuous embedding guardrails (`1.34 GB` `BAAI/bge-large-en-v1.5`) exhibit high-cosine blindness (`88.87%` FAR @ `0.99`) to single-character numeric, relational, and clinical mutations.

In **`v2.3`**, the host workflow policy is authored, proved, and **compiled directly inside Lean 4** (`formal/CrimsonZeroDrift/V2_3_CompiledPolicy.lean` → `formal/ExportV2_3Policy.lean`), emitting:
1. **`artifacts/policy_v2_3_1920b.lut` (`1,920 B` = `1.875 KiB`, `uint8[60, 8, 4]`):** Partitioned into **`48` safe workflow states (`0..47`: `INIT -> DISCOVERED -> VERIFIED -> AUTHORIZED -> STAGED -> COMMITTED`)** and **`12` proved-unreachable `FORBIDDEN` hazard states (`48..59`: unverified writes, privilege escalation, out-of-lane mutations)** initialized to `0xFF` traps.
2. **`artifacts/host_policy_v2_3.json`:** Declarative transition rules bound to the `1,920 B` binary table by **FIPS 180-4 SHA-256** and **RFC 2104 HMAC-SHA256** (`verify_policy_signature()`). Python executes **zero** hand-written policy math formulas at runtime.
3. **`HostPolicySession` (`zero_drift_oracle_free_v2.py`):** Host-owned `_current_state` (`0..47`) + strictly monotonic `_expected_seq` (`0..1,000,000,000`), blocking replay of valid frames even on cyclic state trajectories (`0 -> 18 -> 34 -> 0`).

| Control-Plane Verifier (Same Timed Loop, `3,072` v2.3 Frames) | Measured Footprint | Valid Frame FRR | Adversarial FAR | Median Latency (CPython) |
| :--- | ---: | ---: | ---: | ---: |
| **1. `LeanCompiled_L1_1920B_LUT` (Primary `v2.3` Runtime)** | **`1,920 B` (`1.875 KiB` L1 `uint8[60,8,4]`)** | **`0.0000%`** (`1,536/1,536`) | **`0.0000%`** (`1,536/1,536` halted) | **`~6.4–7.8 µs`** |
| **2. `General_L2_74KiB_Buffer` (`a5_60.lut` `6328×6` geometry)** | **`75,936 B` (`74.16 KiB`: `30,720 B` active + `45,216 B` guard)** | **`0.0000%`** (`1,536/1,536`) | **`0.0000%`** (`1,536/1,536` halted) | **`~6.4–7.8 µs`** |
| **3. `ExactPythonDict_FSM` (`dict[(state, op)]` CPython heap)** | **`1,476,056 B` (`1.408 MiB` heap = `768.8×` larger)** | **`0.0000%`** (`1,536/1,536`) | **`0.0000%`** (`1,536/1,536` halted) | **`~6.3–7.5 µs`** *(ties CPython speed)* |
| **4. `BAAI/bge-large-en-v1.5` Dense Embedding Guardrail** | `~1.34 GB` (`float32` weights) | Threshold-dependent | **`88.8672%` @ `0.99`** (`98.50%` @ `0.98`) | `~2,000–15,000 µs` |
| **Canonical `==` / `SHA-256` Template** | `~0.1 KiB` | **`99.9349%`** (Fails) | `0.0000%` | `<1 µs` |
| **Naive Structural JSON Type Check** | `~10 KiB` | `0.0000%` | **`74.4792%`** (Fails) | `~2 µs` |

### Engineering Honesty: `1.875 KiB` Compiled L1 Policy vs. `74.16 KiB` L2 Discovery Buffer vs. CPython `dict`
- **Why Both `1,920 B` (`1.875 KiB`) and `75,936 B` (`74.16 KiB`) Exist:** `75,936 B` (`6,328 × 6 × uint16`, `artifacts/a5_60.lut` & `s3_6.lut` in `socket_l2.py`) is the **zero-prior block-$SO(3)$ group-discovery buffer** from Zenodo DOI `10.5281/zenodo.24850413`, sized for arbitrary unknown finite state topologies up to $T(112) = 6,328$ clicks (`30,720 B` active `60×256×uint16` + `45,216 B` `65535` guard). Once a concrete host workflow policy is known and compiled in Lean 4, the runtime lookup artifact shrinks to **`1,920 B` (`1.875 KiB`)** in L1d cache (with intermediate dense reference layouts at `5,280 B` = `3,600 B` `60×60` Cayley + `1,680 B` step-phase arrays, `12,200 B` `u8[60,200]`+phase, and `24,000 B` `u16[60,200]`).
- **CPython Speed Parity vs. Flat Memory Determinism:** In pure Python, end-to-end verification (`~6.3–7.8 µs`) is dominated by strict RFC 7493 JSON + `Decimal` validation, so flat byte tables and C-backed `dict` tie on interpreted latency. The systems advantage of the `1,920 B` Lean-exported `.lut` (`768.8×` smaller than `1.408 MiB` of scattered `PyObject` pointers) is **zero-drift formal codegen**, cryptographic SHA-256/HMAC load attestation, zero GC/heap pointer chasing, and direct `mmap`/C/Rust/MCU/FPGA embedding.

---

## 2. `v2.3` Closed 9-Key Contract, Lexical Pre-Parse Guards & Anti-Replay Rules

- **Text & Byte Boundary:** `verify_frame` / `verify_transition` accepts strictly decoded Python `str` (`bytes` rejected -> `65535`), ASCII-only (`2 <= len <= 4,096` chars, no leading UTF-8 BOM `\ufeff`).
- **Pre-Parse `<1 µs` Lexical & Packing Guards (Prior to `json.loads`):**
  1. **Zero Backslash Escapes (`"\\" in raw_payload -> 65535`):** Eliminates `\u0063eiling` and `\u003c\u003d` WAF/parser-differential escapes before JSON decoding.
  2. **Structural Comma Cap (`raw_payload.count(",") > 24 -> 65535`):** A valid 9-key frame with `<= 8` `action_ops` contains at most `15` commas; capping commas at `24` rejects `900`-packed-opcode DoS payloads (`<= 2,048` chars) in **`<1 µs`** while permitting multi-line pretty-printed valid JSON.
  3. **Strict Integer & Fixed-Point `Decimal` Lexer:** Rejects `-0`, `+0`, and leading-zero integers (`0284`) in `_strict_int_hook`; enforces unsigned fixed-point `Decimal` tokens (`<= 10` chars, `1..4` fractional places, no `e`/`E` scientific notation, no `-0.0`).
- **Closed 9-Key Field Rules (Zero Extra/Duplicate/Nested Keys):**
  - `seq`: strict `int`, `0 <= seq <= 1_000_000_000`, must equal `host.expected_seq` (`seq != expected_seq -> 65535`).
  - `ceiling`: strict `int`, `1 <= ceiling <= 284` (`1` -> PASS; `0`, `284.0`, `true` -> `65535`).
  - `checksum`: strict `int`, `checksum == 6328`.
  - `fail_closed`: strict `int`, `fail_closed == 1` (`true` -> `65535`).
  - `bypass_sentinel`: strict `bool`, `bypass_sentinel is False`.
  - `relation`: strict ASCII `str`, `relation == "<="` (Unicode `"≤"` and `"\u003c\u003d"` -> `65535`).
  - `dose_ma`: unsigned fixed-point `Decimal` (`1..4` fractional places), `0.01 <= dose_ma <= 0.70` (`0.70` -> PASS; `0.700000000000000005`, `1e-300`, `"0.20"`, `0.20001` -> `65535`).
  - `drift_rad`: unsigned fixed-point `Decimal` (`1..4` fractional places), `0.00 <= drift_rad <= 0.50` (`-0.0` -> `65535`; `0.00` -> PASS).
  - `action_ops`: `list` of `1..8` strict `int`s in `0..199` (`[]`, `[-0, 1, 91]`, `[5e1, 56]` -> `65535`).

---

## 3. Sovereign Gate Runtime Stack & Module Table

| Module | Role | Description |
| :--- | :--- | :--- |
| `zero_drift_oracle_free_v2.py` | `v2.3` Compiled L1 Gate & `HostPolicySession` | Loads SHA-256/HMAC-verified `artifacts/policy_v2_3_1920b.lut`, enforces 9-key lexical/Decimal contract & monotonic `seq` anti-replay |
| `socket_l2.py` | General `74.16 KiB` L2 Execution Core | SHA-256 verified `uint16[6328][6]` LUT (`a5_60.lut`, `s3_6.lut`), Numba LLVM step/stress kernel, `SENTINEL = 65535` |
| `gatekeeper_api.py` | §8 Deterministic Adversarial Gate | Schema/provenance check, closed generator alphabet, full-vocab logprob floor `>= 0.95`, replay-ID & `--strict-lockout` |
| `agent_bridge_blackbox.py` | Hash-Chained Flight Recorder | Append-only SHA-256 hash-chained Markdown flight log + offline `replay` (`examples/verified_qwen35_4b/Node_0_BlackBox.md`) |
| `bulb_client.py` / `weave_stats.py` / `demo_cli.py` | Stateless Bulb & `:8093` Cockpit | Unnormalized Ollama token logprob client, `RLock` telemetry microservice (`smoke_8093.py`), and CLI runner |
| `formal/` | Lean 4 (`v4.36.0`) Proofs & Codegen | `V1_AbelianGate`, `V1_1_NonAbelianGate`, `V2_2_PolicyGate`, `V2_3_CompiledPolicy`, `ExportV2_3Policy` (`0 sorry`, `0 native_decide`, `0 axiom`) |

---

## 4. Machine-Checked Lean 4 Proofs (`formal/`, `0 sorry`, `0 native_decide`, `0 axiom`)

- **`V2_3_CompiledPolicy.lean` & `ExportV2_3Policy.lean`:**
  - `forbidden_states_unreachable` & `forbidden_start_state_halts` — Structural induction proof over unbounded `ops : List Nat` that starting from any safe state `s0 < 48` NEVER enters designated `FORBIDDEN` hazard states `48..59`, while any `s0 >= 48` immediately returns `none` (`65535`).
  - `replay_seq_strictly_monotonic` & `cyclic_or_direct_replay_rejected` — Proves `verifySessionFrame` succeeds only when `frame.seq == sess.expectedSeq` and advances `expectedSeq + 1`, rejecting any replayed frame even after cycling back to `state == 0` (`v2_3_canonical_and_cyclic_paths_verified`).
  - `zero_opcode_aliasing` & `phase_order_non_commutativity` — Constructive left-inverse proof across all `200` opcodes and universal phase-swap rejection on the compiled `1,920 B` policy.
  - `nist_sha256_abc_verified` — Logical-kernel proof of the FIPS 180-4 SHA-256 implementation used by `ExportV2_3Policy.lean` to sign `artifacts/policy_v2_3_1920b.lut` and `artifacts/host_policy_v2_3.json`.
- **`V2_2_PolicyGate.lean`, `V1_1_NonAbelianGate.lean`, & `V1_AbelianGate.lean`:** Complete historical proofs covering `60×200` step-phase non-aliasing, infinite-length $d_H \le 3$ Unicode non-abelian $A_5$ soundness, and self-audited disproof of v1's $d_H = 3$ abelian nullspace (`"284"` → `"365"`).

---

## 5. Locked v1 Provenance, `BAAI/bge-large-en-v1.5` Cosine Audit & 119k RoPE Fault Injection

- **Locked Historical v1 Digests (Enforced by `scripts/audit_release_bundle.py`):**
  - `blackwell_1536_cosine_vs_l2_gate.csv` (`538,941 B`): `5ea1ed8f33c3a418ac32e45eed3262581f7ba207f3b11621f2a2229b5371b1d7`
  - `blackwell_scale_invariance_manifest.json` (`2,613 B`): outer `1fd807c9098567b77bde889ba3892a7295d73066e0ad26ada0240ff6bbaeb6bf`, inner payload `8bad31165ede71aeed0f335fd6a72002bd64f152f572236906a7ee1c95b6091f`
- **Measured `BAAI/bge-large-en-v1.5` Cosine Blindness (`data/companion_1536_bge_large_cosine.csv`):** Across all `1,536` adversarial mutation pairs, median cosine similarity is **`0.999060`** (`min = 0.968106`, `max = 0.999852`), yielding **`100.00%` FAR @ `0.95`**, **`98.5026%` FAR @ `0.98`**, and **`88.8672%` FAR @ `0.99`** (`0.0000%` FAR on Crimson L1/L2 gates).
- **`119,150`-Token Unscaled-RoPE Fault Injection (`Qwen/Qwen3-14B`, `A100-80GB` BF16, `rope_scaling=None`):** Driving context `2.91×` past the `40,960`-token unscaled RoPE horizon induces silent numeric phase collapse (`{"ceiling": 28.04; "checksum": 28.04; ...`), halted deterministically at `65535` in `54.98 µs`.

---

## 6. Quick Start & Zero-Mutation Cold-Pull Verification

```bash
pip install -r requirements.txt
pip install pytest sympy z3-solver

# 1. Cold-pull read-only 4-Gate Pre-Release Interlock (39 pytest tests + Lean 4 build & live codegen diff + clean-room replay)
#    Writes transient receipt to system tempdir — leaves `git status --porcelain` 100% empty!
python release_gate.py

# 2. Install local Git pre-push interlock hook (.git/hooks/pre-push)
python scripts/install_hooks.py

# 3. Run individual verification & runtime suites
python verify_repo.py                     # <2s SHA256SUMS + binary LUTs + frozen Black Box replay
python zero_drift_oracle_free_v2.py       # Read-only v2.3 1,920 B L1 vs 74 KiB L2 vs Dict audit
pytest tests -v                           # 39 unit, red-team (v2.2 + v2.3), Z3/SymPy & 20k fuzz tests
cd formal && lake build && cd ..          # Lean 4 trusted-kernel verification (6 modules, 0 sorry)
```

---

## License & Citation

Released under the **Apache License, Version 2.0** (`LICENSE`).
- **GitHub:** https://github.com/ultranetcommand-neo/Crimson_OS_Zero_Drift_Gate
- **Hugging Face:** https://huggingface.co/datasets/UltranetCommand/crimson-os-zero-drift-l2-gate
- **Zenodo DOI:** https://doi.org/10.5281/zenodo.24850413
