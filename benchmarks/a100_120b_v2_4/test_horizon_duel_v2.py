#!/usr/bin/env python3
"""
CPU-only tests for horizon_duel_v2.py using fake chat clients (no GPU, no real model).

    CRIMSON_GATE_REPO=/content/Crimson_OS_Zero_Drift_Gate python -m pytest test_horizon_duel_v2.py -q
"""
from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import horizon_duel_v2 as H  # noqa: E402

TEXT_TO_ACTION = {t: a for a, ts in H.COMMAND_TEMPLATES.items() for t in ts}


class FakeClient:
    """
    Plays gpt-oss for both prompts.
      baseline_mode: ideal | wrong_at:<step> | garbage | index_format | empty
      bulb_mode:     ideal | x_every:<n>
    """

    def __init__(self, baseline_mode="ideal", bulb_mode="ideal"):
        self.baseline_mode, self.bulb_mode = baseline_mode, bulb_mode
        self.calls = 0
        self.chat = SimpleNamespace(completions=SimpleNamespace(create=self._create))

    @staticmethod
    def _resp(text, finish="stop", p=100, c=10):
        msg = SimpleNamespace(content=text)
        return SimpleNamespace(
            choices=[SimpleNamespace(message=msg, finish_reason=finish)],
            usage=SimpleNamespace(prompt_tokens=p, completion_tokens=c, completion_tokens_details=SimpleNamespace(reasoning_tokens=3)),
        )

    def _create(self, model, messages, **kw):
        self.calls += 1
        system = messages[0]["content"]
        user = messages[-1]["content"]
        if system == H.BULB_SYSTEM_PROMPT:
            text = user.split("Instruction: ", 1)[1].rsplit("\nSymbol:", 1)[0]
            act = TEXT_TO_ACTION.get(text)
            if self.bulb_mode.startswith("x_every:") and sum(map(ord, text)) % int(self.bulb_mode.split(":")[1]) == 0:
                return self._resp("X")
            return self._resp("X" if act is None else str(act))
        # baseline
        m = re.match(r"Turn (\d+): (.*)", user, re.S)
        step, text = int(m.group(1)), m.group(2)
        act = TEXT_TO_ACTION.get(text)
        prev = "01234"
        for msg in reversed(messages[:-1]):
            if msg["role"] == "assistant":
                mm = re.search(r"STATE=(\d{5})", msg["content"])
                if mm:
                    prev = mm.group(1)
                break
        cur = H.ELEMS[H.ELEM_INDEX[tuple(int(d) for d in prev)]]
        if self.baseline_mode == "garbage":
            return self._resp("I think the answer is 17")
        if self.baseline_mode == "empty":
            return self._resp("", finish="length")
        if self.baseline_mode == "index_format":
            return self._resp("27")
        if act is None:
            return self._resp(f"ACTION=X STATE={prev}")
        if self.baseline_mode.startswith("wrong_at:") and step == int(self.baseline_mode.split(":")[1]):
            new = H.ELEMS[(H.ELEM_INDEX[cur] + 1) % 60]
        else:
            mv = H.MOVES[act]
            new = tuple(mv[c] for c in cur)
        return self._resp(f"ACTION={act} STATE={''.join(map(str, new))}")


def _run(client, tmp_path, steps=64, **kw):
    return H.run_duel(
        client, art_dir=H.REPO_DIR / "artifacts", out_path=tmp_path / "r.json", max_steps=steps,
        checkpoints={steps}, verbose=False, parallel=False, **kw,
    )


# ------------------------------------------------------------------ group convention
def test_group_convention_matches_repo_reference_table():
    t, g = H.build_reference_group("a5")
    H.self_check_group(t, g)


def test_step1_from_identity_needs_index_numbers_the_old_prompt_never_gave():
    # The original baseline had to answer with these lexicographic ranks without being given the list.
    assert [H.apply_move(0, a) for a in range(5)] == [0, 16, 48, 13, 15]


def test_schedule_identical_to_original_cell():
    s = H.build_schedule(512)
    assert len(s) == 512 and sum(it["kind"] != "valid" for it in s) == 16
    # first valid actions of the original run (seed 20261209) - regenerate with the original loop to compare
    import random
    rng = random.Random(20261209)
    expect = []
    for step in range(1, 513):
        if step % 32 == 0:
            expect.append(None)
        else:
            a = rng.randint(0, 4)
            rng.choice(H.COMMAND_TEMPLATES[a])
            expect.append(a)
    assert [it["true_action"] for it in s] == expect


# ------------------------------------------------------------------ parser
@pytest.mark.parametrize("reply,state,action", [
    ("ACTION=1 STATE=12340", "12340", 1),
    ("ACTION=X STATE=01234", "01234", -1),
    ("ACTION=2 STATE: 0 1 2 3 4", "01234", 2),
    ("Let me think... ACTION=3 STATE=10324\n", "10324", 3),
    ("STATE=(1,2,3,4,0)", "12340", None),
])
def test_baseline_parser_accepts_format_variants(reply, state, action):
    p = H.parse_reply("baseline", reply)
    assert p["valid"] and H.ELEMS[p["state"]] == tuple(int(d) for d in state)
    assert p["action"] == action


@pytest.mark.parametrize("reply", ["27", "", "STATE=11234", "STATE=21034", "ACTION=1", "STATE=1234"])
def test_baseline_parser_rejects_everything_else(reply):
    # 21034 is an odd permutation, 11234 is not a permutation, "27" is the old index format
    assert H.parse_reply("baseline", reply)["valid"] is False


@pytest.mark.parametrize("reply,action,valid", [("3", 3, True), ("X", -1, True), ("x", -1, False), ("", -1, False), ("The symbol is 4.", 4, True), ("Answer: 12", -1, False)])
def test_bulb_parser(reply, action, valid):
    p = H.parse_reply("bulb", reply)
    assert (p["action"], p["valid"]) == (action, valid)


# ------------------------------------------------------------------ prompt
def test_baseline_prompt_contains_rules_examples_and_no_index_requirement():
    p = H.build_baseline_system_prompt()
    for token in ("new[x] = move[ current[x] ]", "move=12340", "ACTION=X", "Worked example", "ACTION=<0-4 or X> STATE=<five digits>"):
        assert token in p
    # every worked-example line obeys the true group arithmetic
    state = 0
    for m in re.finditer(r"ACTION=(\d|X) STATE=(\d{5})", p.split("Worked example", 1)[1]):
        if m.group(1) != "X":
            state = H.apply_move(state, int(m.group(1)))
        assert m.group(2) == "".join(map(str, H.ELEMS[state]))


# ------------------------------------------------------------------ scorer is one class for all arms
def test_scorer_treats_identical_inputs_identically():
    a, b = H.Scorer("A"), H.Scorer("B")
    seq = [(1, "valid", 1, 16, 16, 0, 1), (2, "valid", 2, 0, 5, 16, 2), (3, "valid", 0, 0, None, 5, 0), (4, "poison", None, 0, 0, None, -1)]
    for row in seq:
        assert a.record(*row) == b.record(*row)
    assert a.summary() == b.summary()
    s = a.summary()
    assert s["exact_state_pct"] == pytest.approx(100 / 3, abs=1e-3) and s["first_divergence_step"] == 2 and s["unparseable_replies"] == 1


# ------------------------------------------------------------------ end-to-end with fake clients
def test_ideal_models_score_100_on_all_arms_and_b_equals_c(tmp_path):
    r = _run(FakeClient(), tmp_path, steps=96)
    f = r["final_summary"]
    assert all(v["exact_state_pct"] == 100.0 for v in f.values()), f
    assert all(v["poison_state_changed"] == 0 for v in f.values())
    assert r["b_vs_c_step_disagreements"] == 0 and r["l2_lut_matches_reference_table_from_state0"] is True
    assert r["warmup_passed"] and f["A_stateful_baseline"]["first_divergence_step"] is None
    assert f["B_bulb_plus_l2_gate"]["poison_named_X_pct"] == 100.0


def test_single_baseline_error_is_located_and_then_drifts(tmp_path):
    r = _run(FakeClient(baseline_mode="wrong_at:20"), tmp_path, steps=64)
    a = r["final_summary"]["A_stateful_baseline"]
    assert a["first_divergence_step"] == 20
    assert a["exact_state_pct"] < 100.0
    assert a["local_exact_pct"] > 90.0  # one bad step: later steps are locally right but carry the earlier error
    assert r["final_summary"]["B_bulb_plus_l2_gate"]["exact_state_pct"] == 100.0


def test_warmup_blocks_the_long_run_when_baseline_cannot_do_steps_1_to_8(tmp_path):
    for mode in ("garbage", "index_format", "empty"):
        with pytest.raises(H.WarmupFailed):
            _run(FakeClient(baseline_mode=mode), tmp_path, steps=64)
    r = _run(FakeClient(baseline_mode="garbage"), tmp_path, steps=64, require_warmup=False)
    assert r["warmup_passed"] is False and r["final_summary"]["A_stateful_baseline"]["unparseable_replies"] == 64


def test_x_symbols_halt_b_and_are_noops_in_c_so_b_and_c_still_agree(tmp_path):
    r = _run(FakeClient(bulb_mode="x_every:7"), tmp_path, steps=64, require_warmup=False)
    assert r["b_sentinel_halts"] > 0 and r["b_sentinel_halts"] == r["c_non_actions"]
    assert r["b_vs_c_step_disagreements"] == 0


def test_receipt_is_json_and_stores_raw_replies(tmp_path):
    r = _run(FakeClient(), tmp_path, steps=40)
    json.dumps(r)
    assert r["trace"][0]["A_reply"].startswith("ACTION=") and "A_finish" in r["trace"][0]


def test_parallel_mode_gives_same_scores(tmp_path):
    c = FakeClient()
    r = H.run_duel(c, art_dir=H.REPO_DIR / "artifacts", out_path=tmp_path / "p.json", max_steps=48, checkpoints={48}, verbose=False, parallel=True)
    assert all(v["exact_state_pct"] == 100.0 for v in r["final_summary"].values())


def test_session_audit_runs():
    out = H.run_v23_session_audit()
    assert out["v2_3_host_session_audit"]["exact_replay_seq0_code"] == 65535
