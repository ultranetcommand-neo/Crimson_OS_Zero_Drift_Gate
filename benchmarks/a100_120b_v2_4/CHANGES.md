# Crimson OS gate benchmarks: harness fixes (2026-12-09 — Historical Pre-Run Plan)

> **HISTORICAL PRE-RUN PLAN NOTE:** This document was authored *before* executing the 2026-12-09 `vLLM 0.35.0` GPU re-run (`notebooks/crimson_zero_drift_120b_a100_duel_2026_12_09.ipynb` Cells `9–13`, receipts in `data/a100_120b_v2_4/`). Pre-run disclaimers below have been annotated with `[Post-run note]` markers so they are not misread as current status, and local machine paths have been generalized. See the top-level `README.md` (§1) and `notebooks/README.md` for the post-run findings and limitations.

Scope: your Colab A100 notebook (9 cells), the AutomationBench receipt from `sales.multi_hop_lookup`, and the harness zip
(`crimson_ab_a100_bundle.zip`, sha256 `e9fa3035...baa5`, identical to what you uploaded to Colab).
Gate repo at `1693535e9f7eecbb3be3853d577405bbad593ab1`. AutomationBench was cloned at `4a8e1061254004d9dac807054eed33fad7d1ff14` (the Colab receipt does not record which commit it used). verifiers 0.2.1 (same as the Colab install log).

**[Pre-run status when authored]:** Nothing here had been run on a GPU or against the real `gpt-oss-120b` when this plan was written; everything was checked on CPU with a fake model (49 tests). **[Post-run note]:** Subsequently executed on `NVIDIA A100-SXM4-80GB` (`vLLM 0.35.0`, `openai/gpt-oss-120b`); outputs are in `data/a100_120b_v2_4/` and void pre-fix outputs are archived in `data/pre_fix_void/`. The fixes below remove measurement problems; they do not by themselves establish gate performance lift.

---

## What was wrong, what changed

### 1. AutomationBench `tool_trace` was empty for every call

1. **Cause (reproduced on CPU with the real verifiers 0.2.1 + AutomationBench).** verifiers returns each assistant message's `tool_calls`
   as JSON strings, e.g. `'{"id": "call_0", "name": "api_search", "arguments": "{...}"}'`. `_extract_compact_tool_trace` only understood dicts or objects,
   so a string became `{}` and `tool`, `args_preview` were empty. It also looked up results by `tool_call_id`, which was `""`, so `result_preview` was empty too.
   The entry was still appended, which is why you got one blank row per call.
2. **Fix (`run_colab_a100_ab_duel.py`).** `_coerce_tool_call` accepts JSON strings, dicts, nested OpenAI-style dicts and pydantic objects. Each trace entry now has
   `tool`, `tool_call_id`, `args` (parsed), `args_json_valid`, `args_preview`, `result_preview`, `gate_blocked`, `gate_violation`, `gate_block_reason`,
   `gate_op_kind`, `gate_service`, plus the model's text and reasoning size for that turn. The old keys (`sentinel_65535_blocked`, ...) are kept.
   The receipt also gets `final_message_preview` (what the model said when it stopped).
3. **Fix (`crimson_ab_interlock.py`).** The gate now keeps a per-call log (`call_log`: tool, service, handler, op kind, args, blocked or not, violation code, reason, result preview).
   It is exported in `_crimson_telemetry` and merged into the trace. Block decisions come from this log, with the result text as a cross-check.
   The anti-cheat audit test still passes (no oracle identifiers added).
4. **Before/after** on the same scripted mock run: `verification/before_after_mock.txt`.
5. What the old receipt already told you: its 3 `intercept_events` were all `hubspot / deals_update / PRECONDITION_ENTITY_DISCOVERY_REQUIRED`. The model tried to PATCH a HubSpot deal in a task whose seeded tools are Salesforce, Gmail and Sheets. The gate blocked a wrong-system write. It was not a recovery (`in_episode_recoveries` = 0 in all 5 guarded trials).

### 2. AutomationBench unguarded baseline: 0/5, 0 partial credit, 100% dirty state

1. **"100% dirty state" is a measurement bug, not model behavior (reproduced).** `analyze_rollout_output` rebuilt a fresh `WorldState` at scoring time and compared it
   with the end state. `WorldState` fills `created_date`, `last_modified_date`, Gmail `internal_date`/`date`, random ids and uuids from the clock when it is built,
   so the two never match. A rollout that only searched and made one failed call was flagged `world_mutated=True`.
   Fix (`ab_scoring.py`): build the same seed world three times, find which paths change between builds (that is the auto-generated set, so no hand-picked field names), and drop those paths before comparing.
   A real change (stage name, amount, a new Gmail message) is still detected. Both cases are tested. All earlier `dirty_state_failure_pct` numbers (here and in older receipts made with this scorer) should be discarded.
2. **Harness causes checked for the 0/5 itself:**
   - *Reasoning dropped between tool calls (likely contributor, not proven for your run).* `HarmonyCleanChatClient` removed all reasoning from every earlier assistant turn.
     Even the stock verifiers path would not help: it sends reasoning as `reasoning_content`, and vLLM's gpt-oss chat-input code on current main reads only `reasoning`
     (`parse_chat_input_to_harmony_message`), so the field is ignored. Result: the model forgets its plan after each tool result. The receipt's console log shows the pattern: repeated near-duplicate `api_search` calls
     ("Meridian Corp Platform Deal", "opportunity Meridian Corp Platform", ...) and then a final text after 4 to 5 calls. I could not confirm the vLLM version you ran (the notebook does not print it), so this is a hypothesis to test, not a verdict.
     Fix: `--reasoning-passback {auto,none,reasoning,reasoning_content,both}`. `auto` runs a probe: it makes the model think and call a tool, then compares `prompt_tokens` for the follow-up request with reasoning dropped vs sent under each field name.
     A field counts as working only if prompt tokens go up by about the reasoning length. If nothing works it falls back to `none` and prints a warning. Only reasoning from the current tool chain is replayed (Harmony drops older chains). The receipt records the choice, the probe numbers and the vLLM version.
   - *Token limits.* In the receipt each turn used 49 to 223 output tokens against a 4096 cap, so the cap did not bind at `low`. At `medium`/`high` it could. Default `--max-tokens` is now 8192, vLLM for the tool run is started with `--max-model-len 32768`
     (go back to 16384 and `--max-tokens 4096` if vLLM will not start), and each arm reports `transport_health`: turns that hit `finish_reason=length`, empty replies, max prompt tokens.
   - *Tool schema / call parsing.* The 2-turn probe passed and every logged call had a valid name and JSON, but the old trace was empty, so tool arguments and results were never visible. The new trace answers this (`args_json_valid`, `result_preview`). Not determinable from the old receipt.
   - *Task difficulty.* This is a 6-assertion workflow (read routing policy, read two sheets, convert FX, close the opportunity, email the right teams with the right amount). AutomationBench's README puts the best models on the full public set around 50% at their highest effort,
     and says the `simple` domain exists to check basic tool use. The 3 negative assertions are excluded from scoring when nothing is sent, so 0.0 means all 3 positive assertions failed. A 0 on this one task at `low` effort is not by itself evidence of a broken harness.
3. **Added options (`run_colab_a100_ab_duel.py`):** `--list-tasks` (prints AutomationBench's own names for `--domains`), `--tasks '*' --max-tasks N`, `--sweep-efforts low,medium,high` (one receipt per effort + `-sweep-summary`), `--max-tokens`, `--reasoning-passback`, `--trace-chars`.
   Unknown task names now raise instead of silently matching nothing.
4. **Sanity tasks (all from AutomationBench's `simple` domain, one or two tool steps):** `simple.sf_opp_closed_won`, `simple.sf_create_followup_task`, `simple.sf_create_case`, `simple.email_sf_contact_phone_update`.
   They are the README's stated basic-tool-use check. `[Pre-run note: untested on GPU when authored; post-run outcome in stock_control_simple_low.json and ab_sanity_simple_low.json: stock 4/4, unguarded 12/12, guarded 9/12.]`
5. **Control that does not use your harness:** stock `auto-bench` against the same vLLM on the same tasks (cell 7a). If the stock runner also scores 0 on the easy tasks, the problem is model or serving, not your harness code. It shares verifiers' reasoning handling, so it cannot test fix 2.2 on its own.
6. **Gate behavior seen while testing (not changed):** on `simple.sf_opp_closed_won` the prompt gives the opportunity id `006001`. The gate's id pattern needs 9 or more characters after the `006` prefix, so the id is not treated as prompt-provided.
   A correct one-step `PATCH` with no earlier read is blocked with `PRECONDITION_ENTITY_DISCOVERY_REQUIRED` (reproduced with the mock). The model has to read first and retry. Expect some guarded-arm misses on easy tasks from this rule; the new trace shows each one with its reason. Whether to loosen the rule is your call.

### 3. Horizon duel: baseline "first drift at step 1", about 2% exact

1. **Evidence it is setup, not drift.** 9 correct of 496 valid steps is 1.81%. Guessing uniformly among 60 states gives 1.67%. The baseline was at chance from step 1 and never above it.
2. **Cause in the original cell.** The baseline had to reply with a state number 0..59, but nothing in the prompt says which permutation each number means.
   The numbers are positions in the sorted list of the 60 even permutations. From the start state the correct answers are 0, 16, 48, 13, 15 for the five moves (checked against `build_reference_group`). The model had to rank permutations in a list it was never shown,
   at `low` effort, with `max_tokens=512` covering reasoning plus answer (truncation to an empty reply would be scored as wrong; the old trace did not keep raw replies, so I cannot tell how often that happened).
   Scoring was also not the same across arms: the baseline was scored on every valid step against ground truth, while the Crimson arm's "committed exact" counted only steps the socket committed and compared the socket with a table the host advanced from the same action (so it mostly tests the lookup table; whether the model named the right action was a separate "parse" number). That parse number was measured on 10 distinct sentences repeated, so it says little.
   The poison metric treated baseline state numbers 42/53 as forbidden. Those are ordinary A_5 state numbers, unrelated to the v2.3 forbidden states 48..59 (a different state space).
3. **New cell 3 (`horizon_duel_v2.py`, written to `/content` by cell 3a, run by 3b).** Same 512-step schedule, seed and sentences (tested identical to the original loop).
   - **Few-shot baseline prompt.** The state is written as the permutation itself (`01234`), with the exact rule `new[x] = move[current[x]]`, the five moves, a worked 8-turn practice session generated from the real group (so it cannot be wrong), the ambiguous/override rule, and a one-line answer format `ACTION=<0-4|X> STATE=<5 digits>`. The host converts the permutation to a state number for scoring, so the model never has to rank anything. The original prompt is still importable but unused.
   - **One parser and one scorer for all arms.** `parse_reply` (last match of a closed grammar, otherwise invalid and scored wrong) and one `Scorer` class: exact state vs host ground truth after every valid step, same denominator, same poison rule (state must not change). Extra columns: first divergence step, `local_exact` (did it apply the right move to its own previous state, which separates arithmetic errors from carried-over drift), unparseable count, action named correctly.
   - **Warm-up gate.** Before the 512 steps, the baseline must get 8/8 states on steps 1 to 8 of the real schedule and 8/8 on an independent 8-step session, and the bulb must name 8/8 actions. If not, the cell stops with the raw replies printed (`WarmupFailed`). Setting `baseline_effort="medium"` is allowed after a recorded failure; report the setting with the result.
   - **Third arm C.** The same bulb reply feeds both arm B (L2 socket holds state) and arm C (a plain Python table holds state, no gate). One call per step serves both, so B vs C is paired. The receipt reports `b_vs_c_step_disagreements`.
   - **Raw data kept:** each step stores the baseline's raw reply, finish reason, prompt/reasoning tokens. The receipt checks that every transition in `a5_60.lut` matches the table used for scoring.
   - Baseline max tokens 2048, baseline and bulb calls run in parallel threads, Part 2 (v2.3 host-session audit) kept as a function with the same checks.
4. **What arm C can and cannot show (read before quoting results).** On this schedule the gate's only extra effect over a host-held table is refusing symbols outside `{0..4}` (the `X` cases). If the model never emits a symbol outside that set, B and C are identical by construction.
   So a B-vs-C difference means a bug in the LUT, and no difference means the lift over arm A comes from host-held state, not from the gate. To measure the gate itself you need fault injection (corrupt a fraction of the model's symbols, out-of-range or wrong-but-valid) with a defined naive host. I did not add that, because the naive host's behavior would be my invention. Say so in any write-up.
5. **Not determined:** whether the old baseline failed from empty/truncated replies or from wrong guesses. The old run did not save raw replies. The new run does.

---

## Files in this folder

| File | What it is |
|---|---|
| `run_colab_a100_ab_duel.py` | Patched AutomationBench A/B harness (items 1, 2). |
| `ab_scoring.py` | Patched scorer (dirty-state fix, passes the gate call log through). |
| `crimson_ab_interlock.py` | Gate with per-call decision log; blocking rules untouched. |
| `horizon_duel_v2.py` | New horizon duel module (item 3). Embedded verbatim in notebook cell 3a. |
| `crimson_gate_benchmarks_fixed.ipynb` | Replacement notebook, 19 cells (original 9 reworked plus the plan cells). |
| `crimson_ab_a100_bundle_v2.zip` | What cell 6 asks you to upload: the 4 modules above, 3 test files, `mock_vllm.py`. |
| `test_harness_fixes.py`, `test_horizon_duel_v2.py`, `mock_vllm.py` | CPU tests and the fake OpenAI-style server they use. `test_crimson_ab_interlock.py` is your original, unchanged. |
| `verification/` | `pytest_cpu.txt` (49 passed), `before_after_mock.txt`. |

## Exact rerun steps

1. Put `crimson_ab_a100_bundle_v2.zip` where you can find it (from `<local-bundle-dir>/`). Open `crimson_gate_benchmarks_fixed.ipynb` in Colab, runtime type A100.
2. Run cell 1 (`nvidia-smi`), then the install cell. Note the vLLM version it prints, and keep it with the results.
3. Run the vLLM (no tools) cell, then **3a** (writes the module) and **3b** (the duel). Watch the `[WARM-UP ...]` lines first. If a warm-up line says FAIL, the cell stops. Read the printed replies and do not use the 512-step numbers from a failed warm-up. Download the horizon JSON (cell 4).
4. Run the vLLM (tools) cell (it kills the first server and restarts with `--max-model-len 32768`). If it dies at startup, edit it back to 16384 and use `--max-tokens 4096` in cells 7b/7c.
5. Run cell 6 (clone AutomationBench, upload the v2 zip, 49 CPU tests). All three test files must pass before going on. `git status --porcelain` should list no modified files in AutomationBench.
6. **7a** control: list the `simple` tasks, then stock `auto-bench` on the four sanity tasks. Note the pass count.
7. **7b** sanity with your harness (`--k 3`, both arms). In the output look for: `[PROBE] reasoning passback -> ...`, `transport_health` (any `length_finish` or `empty_turns`), and the `gate BLOCKED ...` lines.
8. Go to **7c** (effort sweep on `sales.multi_hop_lookup`, `--k 5`, 3 efforts, both arms) only if the unguarded arm passed something in 7a or 7b. If it passed nothing on the easy tasks, stop and read the traces and `final_message_preview` first. A baseline at 0 cannot show lift. Rough cost: 3 efforts x 2 arms x 5 trials; high effort turns are slower than the ~40 s per trial you saw at low.
9. **7d** (Responses API transport) only if 7c chose `reasoning_passback: none`.
10. Run the last cell to download every `ab_*.json`, `stock_control_*.json` and the horizon JSON. When you report results, include: vLLM version, `reasoning_passback` choice, effort, `k`, pass counts for both arms, and the 7a control.

## Things I could not check (at pre-run authoring time)

> **[Post-run resolution]:** The `vLLM 0.35.0` A100 re-run (`data/a100_120b_v2_4/`) resolved the items below: `vLLM 0.35.0` replayed *both* `reasoning` and `reasoning_content` with identical token gains (`+21` to `+301` tokens), and the archived pre-fix horizon receipt (`data/pre_fix_void/gpt_oss_120b_a100_v2_3_horizon_duel.json`) confirmed `19/496` null parses alongside `9/496` exact guesses.

- Real model behavior of any kind (prior to the A100 re-run): the passback probe had been tested only against a fake server that mimics both field conventions.
- The vLLM version of the initial pre-fix run, and whether it ignored `reasoning_content` (settled on `vLLM 0.35.0`: neither field was ignored).
- The raw replies of the old horizon run (not in the files I was given), so the failure mode of the old baseline is inferred from the 1.81% vs 1.67% match and from the prompt.
- The `unzipped sources` folder on Crimson; I worked from the zip only.
- `VLLM_USE_V1=0` in the tools cell is probably ignored by current vLLM; I left it.
