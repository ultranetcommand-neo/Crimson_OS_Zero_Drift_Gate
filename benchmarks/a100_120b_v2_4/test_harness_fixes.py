#!/usr/bin/env python3
"""
CPU-only checks for the Crimson AutomationBench harness fixes. No GPU, no real model: a mock
OpenAI-compatible server (mock_vllm.py) plays the model. Run from the AutomationBench venv:

    cd /content/AutomationBench && uv run pytest /content/crimson_ab_harness/test_harness_fixes.py -q
"""
from __future__ import annotations

import asyncio
import json
import os
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
os.environ.setdefault("VLLM_API_KEY", "EMPTY")

import run_colab_a100_ab_duel as R  # noqa: E402
from mock_vllm import make_server  # noqa: E402

from automationbench.domains import get_combined_dataset  # noqa: E402

CHAT_SA = {"max_tokens": 512, "extra_body": {"reasoning_effort": "low"}}


def _ds(domain: str, task: str):
    ds, _ = R._select_dataset([domain], task, None)
    return ds


def _run(plan, domain, task, guarded, passback="none", **srv_kw):
    srv, st = make_server(plan, **srv_kw)
    try:
        out = asyncio.run(
            R.run_arm(
                arm_label="T",
                guarded=guarded,
                dataset=_ds(domain, task),
                model="mock",
                base_url=f"http://127.0.0.1:{srv.server_address[1]}/v1",
                api_key_var="VLLM_API_KEY",
                transport_mode="chat_completions",
                sampling_args=dict(CHAT_SA),
                toolset="api",
                rollouts_k=1,
                max_turns=10,
                on_trial_saved=lambda d: None,
                passback=passback,
            )
        )
    finally:
        srv.shutdown()
    return out, st


HUBSPOT_PATCH = (
    "tool",
    "api_fetch",
    {"method": "PATCH", "url": "https://api.hubapi.com/crm/v3/objects/deals/123",
     "body": json.dumps({"properties": {"dealstage": "closedwon"}})},
)
SEARCH = ("tool", "api_search", {"query": "salesforce opportunity", "top_k": 3})


# ---------------------------------------------------------------- 1. tool trace
def test_coerce_tool_call_handles_json_string_dict_and_object():
    raw = {"id": "c1", "name": "api_fetch", "arguments": '{"method": "GET"}'}
    assert R._coerce_tool_call(json.dumps(raw)) == raw  # verifiers 0.2.1 shape
    assert R._coerce_tool_call(raw) == raw
    nested = {"id": "c2", "type": "function", "function": {"name": "x", "arguments": "{}"}}
    assert R._coerce_tool_call(nested) == {"id": "c2", "name": "x", "arguments": "{}"}

    class Obj:
        def model_dump(self):
            return raw

    assert R._coerce_tool_call(Obj()) == raw
    assert R._coerce_tool_call("not json")["name"] == ""  # never raises


def test_trace_from_verifiers_shaped_completion():
    ro = {
        "completion": [
            {"role": "assistant", "content": "", "tool_calls": [json.dumps({"id": "a", "name": "api_search", "arguments": '{"query": "q"}'})]},
            {"role": "tool", "tool_call_id": "a", "content": '{"results": []}'},
            {"role": "assistant", "content": "", "tool_calls": [json.dumps({"id": "b", "name": "api_fetch", "arguments": "{bad json"})]},
            {"role": "tool", "tool_call_id": "b", "content": json.dumps({"error": {"code": 409, "status": "CRIMSON_L2_PRECONDITION_LOCKED", "violation": "V1", "message": "because"}})},
            {"role": "assistant", "content": "done"},
        ]
    }
    tr = R._extract_compact_tool_trace(ro)
    assert [e["tool"] for e in tr] == ["api_search", "api_fetch"]
    assert tr[0]["args"] == {"query": "q"} and tr[0]["result_preview"] == '{"results": []}'
    assert tr[0]["gate_blocked"] is False
    assert tr[1]["gate_blocked"] is True and tr[1]["gate_violation"] == "V1" and tr[1]["gate_block_reason"] == "because"
    assert tr[1]["args_json_valid"] is False and tr[1]["args_preview"] == "{bad json"
    assert R._final_assistant_text(ro) == "done"


def test_guarded_run_records_tool_args_result_and_block_reason():
    plan = [SEARCH, HUBSPOT_PATCH, ("final", "done")]
    out, _ = _run(plan, "sales", "sales.multi_hop_lookup", guarded=True)
    r = out["rollouts"][0]
    tr = r["tool_trace"]
    assert [e["tool"] for e in tr] == ["api_search", "api_fetch"]
    assert tr[0]["args"] == {"query": "salesforce opportunity", "top_k": 3}
    assert "results" in tr[0]["result_preview"] and tr[0]["gate_blocked"] is False
    blocked = tr[1]
    assert blocked["gate_blocked"] is True
    assert blocked["gate_violation"] == "PRECONDITION_ENTITY_DISCOVERY_REQUIRED"
    assert "hubspot" in blocked["gate_block_reason"]
    assert blocked["args"]["method"] == "PATCH" and "hubapi" in blocked["args"]["url"]
    assert "CRIMSON_L2_PRECONDITION_LOCKED" in blocked["result_preview"]
    # trace agrees with the gate's own counters
    assert r["sentinel_65535_intercepts"] == sum(e["gate_blocked"] for e in tr) == 1
    assert r["final_message_preview"] == "done"
    assert "gate_call_log" not in r  # merged into tool_trace, not duplicated


def test_unguarded_run_records_tool_names_and_result_but_never_blocks():
    out, _ = _run([SEARCH, HUBSPOT_PATCH, ("final", "done")], "sales", "sales.multi_hop_lookup", guarded=False)
    tr = out["rollouts"][0]["tool_trace"]
    assert [e["tool"] for e in tr] == ["api_search", "api_fetch"]
    assert tr[1]["result_preview"] and not any(e["gate_blocked"] for e in tr)


# ---------------------------------------------------------------- 2. dirty-state metric
def test_noop_rollout_is_not_counted_as_mutated():
    # search + a call that errors ("no hubspot account connected") + final answer: nothing changes
    out, _ = _run([SEARCH, HUBSPOT_PATCH, ("final", "done")], "sales", "sales.multi_hop_lookup", guarded=False)
    r = out["rollouts"][0]
    assert r["world_mutated"] is False, "wall-clock default fields must not count as mutation"
    assert r["dirty_state_failure"] is False
    assert r["passed"] is False  # task itself is still failed


def test_real_mutation_is_still_detected():
    patch = (
        "tool",
        "api_fetch",
        {"method": "PATCH",
         "url": "https://instance.salesforce.com/services/data/v61.0/sobjects/Opportunity/006001",
         "body": json.dumps({"StageName": "Closed Won"})},
    )
    out, _ = _run([patch, ("final", "done")], "simple", "simple.sf_opp_closed_won", guarded=False)
    r = out["rollouts"][0]
    assert r["world_mutated"] is True
    assert r["passed"] is True  # AutomationBench's own assertion agrees the opportunity was closed won


def test_volatile_paths_found_and_business_fields_not_masked():
    ds = _ds("sales", "sales.multi_hop_lookup")
    info = ds[0]["info"]
    info = json.loads(info) if isinstance(info, str) else info
    from ab_scoring import _drop_paths, volatile_world_paths
    from automationbench.runner import strip_none_values
    from automationbench.schema.world import WorldState

    init = strip_none_values(info["initial_state"])
    paths = volatile_world_paths(init)
    assert "/salesforce/opportunities[*]/last_modified_date" in paths
    assert not any(p.endswith("/stage_name") or p.endswith("/amount") for p in paths)
    # a business-field change must survive the filter; a pure timestamp change must not
    a = WorldState(**init).model_dump(mode="json")
    b = json.loads(json.dumps(a))
    b["salesforce"]["opportunities"][0]["stage_name"] = "Closed Won"
    assert _drop_paths(a, paths) != _drop_paths(b, paths)
    c = json.loads(json.dumps(a))
    c["salesforce"]["opportunities"][0]["last_modified_date"] = "2099-01-01T00:00:00Z"
    assert _drop_paths(a, paths) == _drop_paths(c, paths)


# ---------------------------------------------------------------- 3. reasoning passback
def _msgs():
    return [
        {"role": "user", "content": "u"},
        {"role": "assistant", "content": "", "tool_calls": [{"id": "1"}], "reasoning_content": "old chain"},
        {"role": "tool", "tool_call_id": "1", "content": "r"},
        {"role": "assistant", "content": "final answer", "reasoning_content": "chain before final"},
        {"role": "user", "content": "next"},
        {"role": "assistant", "content": "", "tool_calls": [{"id": "2"}], "reasoning_content": "current chain"},
        {"role": "tool", "tool_call_id": "2", "content": "r"},
    ]


@pytest.mark.parametrize("mode,keys", [("none", set()), ("reasoning", {"reasoning"}), ("reasoning_content", {"reasoning_content"}), ("both", {"reasoning", "reasoning_content"})])
def test_apply_passback_keeps_only_current_chain(mode, keys):
    m = _msgs()
    n = R.apply_reasoning_passback(m, mode)
    carried = [x for x in m if x.get("role") == "assistant" and ({"reasoning", "reasoning_content"} & set(x))]
    if mode == "none":
        assert n == 0 and not carried
    else:
        assert n == 1 and len(carried) == 1  # only the message after the last final answer
        assert set(carried[0]) & {"reasoning", "reasoning_content"} == keys
        assert carried[0].get("reasoning", carried[0].get("reasoning_content")) == "current chain"


def _second_request_assistant(st):
    # request #2 = first request after a tool result
    req = next(r for r in st.requests if any(m.get("role") == "tool" for m in r["messages"]))
    return next(m for m in req["messages"] if m.get("role") == "assistant")


def test_client_sends_reasoning_only_when_enabled():
    plan = [SEARCH, ("final", "done")]
    _, st_none = _run(plan, "sales", "sales.multi_hop_lookup", guarded=False, passback="none")
    a = _second_request_assistant(st_none)
    assert "reasoning" not in a and "reasoning_content" not in a
    _, st_r = _run(plan, "sales", "sales.multi_hop_lookup", guarded=False, passback="reasoning")
    a = _second_request_assistant(st_r)
    assert a.get("reasoning") and "reasoning_content" not in a


@pytest.mark.parametrize("replay_field,expected", [("reasoning", "reasoning"), ("reasoning_content", "reasoning_content"), (None, "none")])
def test_probe_selects_the_field_the_server_actually_uses(replay_field, expected):
    srv, st = make_server([("tool", "ping_probe", {"code": "391"}), ("final", "ok")], replay_field=replay_field)
    try:
        res = asyncio.run(
            R.probe_reasoning_passback(
                base_url=f"http://127.0.0.1:{srv.server_address[1]}/v1",
                api_key_var="VLLM_API_KEY", model="mock", reasoning_effort="low",
            )
        )
    finally:
        srv.shutdown()
    assert res["selected"] == expected, res


# ---------------------------------------------------------------- 4. CLI/task selection
def test_select_dataset_uses_automationbench_names_and_rejects_invented_ones():
    ds, names = R._select_dataset(["simple"], "simple.sf_opp_closed_won,simple.sf_create_case", None)
    assert names == ["simple.sf_opp_closed_won", "simple.sf_create_case"] or set(names) == {"simple.sf_opp_closed_won", "simple.sf_create_case"}
    with pytest.raises(ValueError):
        R._select_dataset(["simple"], "simple.not_a_real_task", None)
    ds, names = R._select_dataset(["simple"], "*", 3)
    assert len(names) == 3


def test_list_tasks_prints_names(capsys):
    asyncio.run(R.async_main(["--domains", "simple", "--list-tasks"]))
    out = capsys.readouterr().out.split()
    assert len(out) == 200 and "simple.sf_opp_closed_won" in out
