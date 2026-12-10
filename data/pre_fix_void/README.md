# VOID & SUPERSEDED Pre-Fix Receipts (`data/pre_fix_void/`) — DO NOT CITE

> **WARNING — SUPERSEDED BY `data/a100_120b_v2_4/`:** The two JSON files in this directory are **void pre-fix outputs** from Cells 3 and 7 of `notebooks/crimson_zero_drift_120b_a100_duel_2026_12_09.ipynb` (`execution_count` 12 and 22). They are preserved solely so readers auditing the unmodified Colab notebook can inspect the exact measurement defects diagnosed in `benchmarks/a100_120b_v2_4/CHANGES.md`. **Do not cite numbers from either file.**

## Void Files & Documented Measurement Defects

1. **`gpt_oss_120b_a100_v2_3_horizon_duel.json` (`175,506 B`, SHA-256 `48b97fe4e833f1273c3edb3b8912ac12c7b7cd3f6cc004add43632cad02ed86c`)**
   - **Produced by:** Notebook Cell 3 (`execution_count` 12) prior to `horizon_duel_v2.py`.
   - **Why it is void:**
     1. *Undefined permutation-index ranking:* The baseline prompt asked the model to reply with an integer `0..59` without specifying which of the 60 even $A_5$ permutations each index represented (`9/496 = 1.8145%`, indistinguishable from uniform random guessing `1/60 = 1.67%`).
     2. *`max_tokens=512` truncation / null parses:* `19` of the `496` valid steps have `base_pred: null` (steps `1, 2, 3, 13, 30, 44, 45, 146, 173, 175, 269, 270, 271, 274, 316, 318, 333, 339, 368`), and raw replies were not stored.
     3. *Conflated poison metric:* Treated ordinary $A_5$ states `42` and `53` as forbidden (confusing $A_5$ states `0..59` with the separate `v2.3` 48-state workflow policy's `48..59` hazard states) and counted any divergence from ground truth on a poison step as `"poison_state_corruptions"` (`16`).
   - **Replaced by:** `data/a100_120b_v2_4/gpt_oss_120b_a100_v2_3_horizon_duel_fixed.json`.

2. **`automationbench_120b_a100_pass5_receipt.json` (`23,955 B`, SHA-256 `74294ac5daa68f1039995f9dd31e873e208491e7008894773f22be5de726790d`)**
   - **Produced by:** Notebook Cell 7 (`execution_count` 22) prior to `ab_scoring.py` and `_coerce_tool_call` fixes.
   - **Why it is void:**
     1. *Blank `tool_trace` rows:* `verifiers 0.2.1` returns `tool_calls` as JSON strings rather than dicts/objects, causing every trace row to log empty `tool`, `args_preview`, and `result_preview` strings.
     2. *Constant `100.0%` false-positive `dirty_state_failure_pct`:* Rebuilding a fresh `WorldState` at scoring time regenerated clock timestamps and random UUIDs, causing every failed rollout in **both** arms (even read-only rollouts) to score `world_mutated: true` (`dirty_state_failure_pct: 100.0`).
   - **Replaced by:** `data/a100_120b_v2_4/ab_sales_multi_hop-effort-low.json` (and `-medium.json`, `-high.json`, `-sweep-summary.json`).
