# Colab Session Provenance & Cell Guide (`notebooks/`)

`crimson_zero_drift_120b_a100_duel_2026_12_09.ipynb` (`342,621 B`, SHA-256 `58b6e0a1747c7d27...`) is preserved **byte-for-byte unmodified** as exported from the `NVIDIA A100-SXM4-80GB` Google Colab session on 2026-12-09 so its cryptographic digest matches the raw session snapshot.

> **IMPORTANT — CELLS 0–8 ARE SUPERSEDED (DO NOT CITE CELLS 3 OR 7):**
> Because the post-fix benchmark cells (`9–13`) were appended to the same warm Colab `A100` session to avoid re-downloading 60 GB of model weights, **Cells `0–8` still display stale pre-fix outputs** from before the measurement repairs in `benchmarks/a100_120b_v2_4/CHANGES.md`.
> - **Cell 3 (`execution_count` 12)** prints the void `1.81%` (`1st_drift=1`) horizon baseline and void `16` poison count (`data/pre_fix_void/gpt_oss_120b_a100_v2_3_horizon_duel.json`). **Superseded by Cell 10 (`execution_count` 26).**
> - **Cell 7 (`execution_count` 22)** prints the void `dirty_state_failure_pct: 100.0` (both arms) and blank-trace AutomationBench run (`data/pre_fix_void/automationbench_120b_a100_pass5_receipt.json`). **Superseded by Cells 11–12 (`execution_count` 27–28).**

## Complete 14-Cell Map (`0`-Indexed)

| Cell Index | `execution_count` | Status | Server Config | Description & Output Artifact |
| ---: | ---: | :--- | :--- | :--- |
| `0` | `7` | Environment check | Existing vLLM (`74,196 MiB`) | `!nvidia-smi` (`NVIDIA A100-SXM4-80GB`, CUDA 13.0, Driver `580.82.07`) |
| `1` | `8` | Repo verification | — | Clones `Crimson_OS_Zero_Drift_Gate` at `1693535e9f7eecbb3be3853d577405bbad593ab1`; runs `verify_repo.py` (`56` tracked files verified) |
| `2` | `9` | Pre-existing server | `16K` ctx (`vLLM` already warm) | Checks `/v1/models` readiness on port `8000` (`openai/gpt-oss-120b`) |
| `3` | `12` | **VOID / SUPERSEDED** | `16K` ctx | Pre-fix 512-step horizon run (`max_tokens=512`, undefined state-rank prompt -> `1.81%`). Saved to `data/pre_fix_void/gpt_oss_120b_a100_v2_3_horizon_duel.json` |
| `4` | `13` | Download helper | — | Downloads void Cell 3 JSON |
| `5` | `20` | Server restart (tools) | `16K` ctx (`--max-model-len 16384 --enforce-eager --tool-call-parser openai`, GPU util `0.92`) | Kills first vLLM worker and launches tool-enabled `vLLM 0.35.0` |
| `6` | `21` | **SUPERSEDED (v1 zip)** | — | Clones `zapier/AutomationBench` (`4a8e1061...`), installs Python `3.13` venv, extracts pre-fix `crimson_ab_a100_bundle.zip` (`e9fa3035...`) |
| `7` | `22` | **VOID / SUPERSEDED** | `16K` ctx | Pre-fix `sales.multi_hop_lookup` run (`100.0%` false-positive dirty-state bug, blank `tool_trace`). Saved to `data/pre_fix_void/automationbench_120b_a100_pass5_receipt.json` |
| `8` | `23` | Download helper | — | Downloads void Cell 7 JSON |
| **`9`** | **`25`** | **POST-FIX SETUP** | `vLLM 0.35.0` | Records `vLLM 0.35.0`, wipes `/content/crimson_ab_harness`, extracts `crimson_ab_a100_bundle_v2.zip` (`48,614 B`, SHA-256 `7a486e8a...32dd1`), confirms clean `AutomationBench` tree + **`49 passed` CPU tests** |
| **`10`** | **`26`** | **POST-FIX RE-RUN** | `16K` ctx (tool server from Cell 5) | Fixed 3-arm 512-step $A_5$ Horizon Duel (`16/16` warm-up PASS) + deterministic 40-frame `v2.3` fault check -> `data/a100_120b_v2_4/gpt_oss_120b_a100_v2_3_horizon_duel_fixed.json` |
| **`11`** | **`27`** | **POST-FIX RE-RUN** | `16K` ctx, `max_tokens=4096` | `7a` Stock `auto-bench` control (`4/4` pass -> `stock_control_simple_low.json`) + `7b` harness `simple.*` (`k=3`: `12/12` unguarded vs `9/12` guarded -> `ab_sanity_simple_low.json`) |
| **`12`** | **`28`** | **POST-FIX RE-RUN** | Restarted at **`32K` ctx** (`--max-model-len 32768`, GPU util `0.93`), `max_tokens=8192`, `max_turns=30` | `7c` `sales.multi_hop_lookup` effort sweep (`low`, `medium`, `high`, `k=5` = `30` rollouts -> `ab_sales_multi_hop-effort-*.json` + `ab_sales_multi_hop-sweep-summary.json`) |
| **`13`** | **`29`** | Download helper | — | Downloads all 7 `data/a100_120b_v2_4/*.json` receipts |
