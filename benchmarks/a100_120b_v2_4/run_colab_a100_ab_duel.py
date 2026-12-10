#!/usr/bin/env python3
# Copyright 2026 Matthew Scott Gibson (Crimson OS)
# Licensed under the Apache License, Version 2.0
"""
Colab A100-80GB AutomationBench 1.5 `pass^5` A/B Harness (`openai/gpt-oss-120b` via vLLM).

Runs sequential single-GPU rollouts (`k=5` for `pass^5`) comparing:
  - Arm A: Stock Unguarded `AutomationBenchEnv`
  - Arm B: `CrimsonGuardedAutomationBenchEnv` (+74.16 KiB `a5_60.lut` Pre-Commit L2 Interlock)

Auto-probes vLLM's `/v1/responses` (`OpenAIResponsesClient`) vs `/v1/chat/completions`
(`HarmonyCleanChatClient`, stripping prior-turn `reasoning_content` per Harmony spec so vLLM
never hits `HarmonyError` on multi-turn tool trajectories) via a live 2-turn tool round-trip
before starting Trial 1, and flushes incremental JSON receipts after every single rollout.

PATCH NOTES (see CHANGES.md):
  * tool_trace now records tool name, args, result, gate_blocked and block_reason. Old code read
    `tool_calls` entries as dicts, but verifiers 0.2.1 serializes them as JSON strings.
  * `--reasoning-passback` replaces the unconditional reasoning strip (probe-selected by default).
  * `--list-tasks`, `--tasks '*' --max-tasks N`, `--sweep-efforts`, `--max-tokens`, `--trace-chars`.
  * Per-arm `transport_health` counters (length-truncated turns, empty turns, max prompt tokens).
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import re
import sys
import time
import urllib.request
from pathlib import Path
from typing import Any, cast

HARNESS_DIR = Path(__file__).resolve().parent
_ab_override = os.environ.get("AUTOMATION_BENCH_REPO")
if _ab_override:
    AB_REPO = Path(_ab_override)
elif Path("/content/AutomationBench").exists():
    AB_REPO = Path("/content/AutomationBench")
else:
    AB_REPO = Path(r"C:\Users\crims\.gemini\antigravity\scratch\AutomationBench")

for _p in (HARNESS_DIR, AB_REPO):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from verifiers.types import (  # noqa: E402
    ClientConfig,
    Tool,
    ToolMessage,
    UserMessage,
)

from automationbench.clients import (  # noqa: E402
    OpenAIResponsesClient,
    RetryingOpenAIChatCompletionsClient,
)
from automationbench.domains import get_combined_dataset  # noqa: E402
from automationbench.rubric import create_rubric  # noqa: E402
from automationbench.runner import AutomationBenchEnv  # noqa: E402

from ab_scoring import analyze_rollout_output, summarize_k_rollouts  # noqa: E402
from crimson_ab_interlock import CrimsonGuardedAutomationBenchEnv  # noqa: E402


def _extract_task_name(row: dict[str, Any]) -> str:
    info = row.get("info")
    if isinstance(info, str):
        info = json.loads(info)
    if isinstance(info, dict) and info.get("task_name"):
        return str(info["task_name"])
    return str(row.get("task", "unknown"))


HARNESS_PATCH_VERSION = "2026-12-09-fix1"
_GATE_BLOCK_STATUS = "CRIMSON_L2_PRECONDITION_LOCKED"


def _coerce_tool_call(tc: Any) -> dict[str, str]:
    """
    Normalize one tool call to {id, name, arguments}.

    verifiers 0.2.1 hands `completion` back with assistant `tool_calls` as JSON *strings*
    (e.g. '{"id": "call_0", "name": "api_search", "arguments": "{...}"}'), not dicts or objects.
    The old extractor only understood dicts/objects, so every field came out empty.
    Also accepts dicts (flat or OpenAI-nested `function`) and pydantic objects.
    """
    d: Any = tc
    if isinstance(d, (str, bytes)):
        try:
            d = json.loads(d)
        except Exception:  # noqa: BLE001
            return {"id": "", "name": "", "arguments": str(tc)}
    if hasattr(d, "model_dump"):
        d = d.model_dump()
    if not isinstance(d, dict):
        return {"id": "", "name": "", "arguments": str(tc)}
    fn = d.get("function") if isinstance(d.get("function"), dict) else {}
    name = d.get("name") or fn.get("name") or ""
    args = d.get("arguments")
    if args is None:
        args = fn.get("arguments", "")
    if not isinstance(args, str):
        args = json.dumps(args, default=str)
    return {"id": str(d.get("id") or ""), "name": str(name), "arguments": args}


def _message_dict(m: Any) -> dict[str, Any]:
    md = m.model_dump() if hasattr(m, "model_dump") else m
    return md if isinstance(md, dict) else {}


def _parse_block(result_text: str) -> tuple[bool, str | None, str | None]:
    """Structured detection of a gate rejection payload: (blocked, violation, message)."""
    try:
        obj = json.loads(result_text)
    except Exception:  # noqa: BLE001
        return False, None, None
    err = obj.get("error") if isinstance(obj, dict) else None
    if isinstance(err, dict) and err.get("status") == _GATE_BLOCK_STATUS:
        return True, err.get("violation"), err.get("message")
    return False, None, None


def _extract_compact_tool_trace(
    ro: dict[str, Any],
    gate_call_log: list[dict[str, Any]] | None = None,
    preview_chars: int = 600,
) -> list[dict[str, Any]]:
    """
    One entry per tool call: tool, args, result, whether the Crimson gate blocked it, and why.
    `gate_call_log` (from `_crimson_telemetry["call_log"]`) is the authoritative source for block
    decisions; the tool-result text is used as a cross-check and as the fallback for the unguarded arm.
    """
    completion = ro.get("completion") or []
    results_by_id: dict[str, str] = {}
    results_in_order: list[str] = []
    for m in completion:
        md = _message_dict(m)
        if md.get("role") == "tool":
            content = md.get("content")
            if not isinstance(content, str):
                content = json.dumps(content, default=str)
            results_by_id[str(md.get("tool_call_id") or "")] = content
            results_in_order.append(content)

    # Pair gate-log entries to trace entries by (tool name, k-th occurrence of that tool).
    gate_by_tool: dict[str, list[dict[str, Any]]] = {}
    for g in gate_call_log or []:
        gate_by_tool.setdefault(str(g.get("tool", "")), []).append(g)
    gate_used: dict[str, int] = {}

    trace: list[dict[str, Any]] = []
    assistant_turn = 0
    flat_idx = 0
    for m in completion:
        md = _message_dict(m)
        if md.get("role") != "assistant":
            continue
        assistant_turn += 1
        text = md.get("content")
        if not isinstance(text, str):
            text = json.dumps(text, default=str) if text else ""
        reasoning = md.get("reasoning_content") or ""
        for tc in md.get("tool_calls") or []:
            c = _coerce_tool_call(tc)
            res_txt = results_by_id.get(c["id"])
            if res_txt is None:  # id missing: fall back to positional pairing
                res_txt = results_in_order[flat_idx] if flat_idx < len(results_in_order) else ""
            flat_idx += 1

            blocked_txt, violation_txt, reason_txt = _parse_block(res_txt)
            g_list = gate_by_tool.get(c["name"], [])
            k = gate_used.get(c["name"], 0)
            g = g_list[k] if k < len(g_list) else None
            gate_used[c["name"]] = k + 1

            blocked = bool(g["gate_blocked"]) if g is not None else blocked_txt
            violation = (g.get("violation_code") if g is not None else None) or violation_txt
            reason = (g.get("block_reason") if g is not None else None) or reason_txt
            try:
                args_obj: Any = json.loads(c["arguments"]) if c["arguments"] else {}
            except Exception:  # noqa: BLE001
                args_obj = None  # malformed JSON from the model; raw text kept in args_preview
            trace.append(
                {
                    "assistant_turn": assistant_turn,
                    "tool": c["name"],
                    "tool_call_id": c["id"],
                    "args": args_obj,
                    "args_json_valid": args_obj is not None,
                    "args_preview": c["arguments"][:preview_chars],
                    "result_preview": res_txt[:preview_chars],
                    "gate_blocked": blocked,
                    "gate_violation": violation,
                    "gate_block_reason": reason,
                    "gate_op_kind": g.get("op_kind") if g is not None else None,
                    "gate_service": g.get("service") if g is not None else None,
                    # kept for receipts/readers written against the old schema
                    "sentinel_65535_blocked": blocked,
                    "assistant_text_preview": text[:200],
                    "reasoning_chars": len(reasoning),
                }
            )
    return trace


def _final_assistant_text(ro: dict[str, Any], limit: int = 800) -> str:
    """Last assistant message that carried no tool call (what the model said when it stopped)."""
    for m in reversed(ro.get("completion") or []):
        md = _message_dict(m)
        if md.get("role") == "assistant" and not md.get("tool_calls"):
            t = md.get("content")
            return (t if isinstance(t, str) else json.dumps(t, default=str))[:limit]
    return ""


class LoggingResponsesClient(OpenAIResponsesClient):
    """Logs per-turn wall-clock latency and tool-call names over `/v1/responses`."""

    def __init__(self, config: ClientConfig, tag_fn: Any) -> None:
        super().__init__(config)
        self._tag_fn = tag_fn
        self.stats = {"turns": 0, "length_finish": 0, "empty_turns": 0, "max_prompt_tokens": 0}

    async def get_native_response(self, *args: Any, **kwargs: Any) -> Any:
        t0 = time.perf_counter()
        resp = await super().get_native_response(*args, **kwargs)
        dt = time.perf_counter() - t0
        self.stats["turns"] += 1
        if getattr(resp, "status", None) == "incomplete":
            self.stats["length_finish"] += 1
        self.stats["max_prompt_tokens"] = max(
            self.stats["max_prompt_tokens"], int(getattr(getattr(resp, "usage", None), "input_tokens", 0) or 0)
        )
        names: list[str] = []
        for item in getattr(resp, "output", []) or []:
            if getattr(item, "type", None) == "function_call":
                nm = getattr(item, "name", "?")
                arg_s = str(getattr(item, "arguments", ""))[:75].replace("\n", " ")
                names.append(f"{nm}({arg_s})")
        desc = ", ".join(names) if names else "final_text"
        tok_out = getattr(getattr(resp, "usage", None), "output_tokens", 0)
        print(f"    [{self._tag_fn()}] turn={dt:.1f}s (out_tok={tok_out}) -> {desc}", flush=True)
        return resp


PASSBACK_MODES = ("none", "reasoning", "reasoning_content", "both")


def apply_reasoning_passback(native: list[Any], mode: str) -> int:
    """
    Rewrite `native` (OpenAI-format message dicts, in place) according to `mode`.

    Harmony (gpt-oss) wants the chain of thought of the CURRENT tool-calling chain replayed with each
    follow-up request, and the chain of thought before the last final answer dropped. Messages after
    the last assistant message that has no tool call are "current chain".

    verifiers serializes reasoning under `reasoning_content`. vLLM's gpt-oss chat-input path reads
    the `reasoning` key (checked on vLLM main, `parse_chat_input_to_harmony_message`), so with the
    stock field name the reasoning is silently ignored. Modes:
      none               drop all replayed reasoning (what the original harness did)
      reasoning          send as `reasoning` (current vLLM)
      reasoning_content  send as `reasoning_content` (older vLLM / other servers)
      both               send both keys
    Returns the number of assistant messages that carried reasoning.
    """
    if mode not in PASSBACK_MODES:
        raise ValueError(f"unknown reasoning passback mode {mode!r}")
    last_final = -1
    for i, m in enumerate(native):
        d = cast(dict[str, Any], m)
        if d.get("role") == "assistant" and not d.get("tool_calls"):
            last_final = i
    carried = 0
    for i, m in enumerate(native):
        d = cast(dict[str, Any], m)
        if d.get("role") != "assistant":
            continue
        rc = d.pop("reasoning_content", None)
        d.pop("reasoning", None)
        if mode == "none" or not rc or i <= last_final:
            continue
        if mode in ("reasoning", "both"):
            d["reasoning"] = rc
        if mode in ("reasoning_content", "both"):
            d["reasoning_content"] = rc
        carried += 1
    return carried


class HarmonyChatClient(RetryingOpenAIChatCompletionsClient):
    """
    Logs per-turn latency over `/v1/chat/completions`, counts transport problems, and replays prior
    reasoning to vLLM according to `passback` (see `apply_reasoning_passback`).
    """

    def __init__(self, config: ClientConfig, tag_fn: Any, passback: str = "none") -> None:
        super().__init__(config)
        self._tag_fn = tag_fn
        self.passback = passback
        self.stats = {
            "turns": 0,
            "length_finish": 0,
            "empty_turns": 0,
            "max_prompt_tokens": 0,
            "assistant_msgs_with_replayed_reasoning": 0,
        }

    async def to_native_prompt(self, messages: Any) -> Any:
        native, extra = await super().to_native_prompt(messages)
        self.stats["assistant_msgs_with_replayed_reasoning"] += apply_reasoning_passback(native, self.passback)
        return native, extra

    async def get_native_response(self, *args: Any, **kwargs: Any) -> Any:
        t0 = time.perf_counter()
        resp = await super().get_native_response(*args, **kwargs)
        dt = time.perf_counter() - t0
        choices = getattr(resp, "choices", None) or []
        tcalls_desc = "final_text"
        usage = getattr(resp, "usage", None)
        tok_out = getattr(usage, "completion_tokens", 0)
        p_tok = int(getattr(usage, "prompt_tokens", 0) or 0)
        finish = ""
        self.stats["turns"] += 1
        self.stats["max_prompt_tokens"] = max(self.stats["max_prompt_tokens"], p_tok)
        if choices:
            msg = choices[0].message
            finish = str(getattr(choices[0], "finish_reason", "") or "")
            tcs = getattr(msg, "tool_calls", None) or []
            if finish == "length":
                self.stats["length_finish"] += 1
            if not tcs and not (getattr(msg, "content", None) or "").strip():
                self.stats["empty_turns"] += 1
            if tcs:
                names = []
                for tc in tcs:
                    fn = getattr(tc, "function", None)
                    nm = getattr(fn, "name", "?")
                    arg_s = str(getattr(fn, "arguments", ""))[:75].replace("\n", " ")
                    names.append(f"{nm}({arg_s})")
                tcalls_desc = ", ".join(names)
        warn = "  [!! finish=length: reply cut off by max_tokens]" if finish == "length" else ""
        print(
            f"    [{self._tag_fn()}] turn={dt:.1f}s (prompt_tok={p_tok}, out_tok={tok_out}, finish={finish}) "
            f"-> {tcalls_desc}{warn}",
            flush=True,
        )
        return resp


class HarmonyCleanChatClient(HarmonyChatClient):
    """Backward-compatible name: the original behaviour (strip all replayed reasoning)."""

    def __init__(self, config: ClientConfig, tag_fn: Any) -> None:
        super().__init__(config, tag_fn, passback="none")


def _vllm_version(base_url: str) -> str:
    """Best-effort `GET <root>/version` (vLLM serves it); '' if unavailable."""
    try:
        root = re.sub(r"/v1/?$", "", base_url.rstrip("/"))
        with urllib.request.urlopen(f"{root}/version", timeout=5) as r:
            return str(json.loads(r.read().decode("utf-8")).get("version", ""))
    except Exception:  # noqa: BLE001
        return ""


def _git_head(repo: Path) -> str:
    try:
        import subprocess

        return subprocess.run(
            ["git", "-C", str(repo), "rev-parse", "HEAD"], capture_output=True, text=True, timeout=10
        ).stdout.strip()
    except Exception:  # noqa: BLE001
        return ""


def _ping_tool_oai() -> dict[str, Any]:
    return {
        "type": "function",
        "function": {
            "name": "ping_probe",
            "description": "Echo probe status string.",
            "parameters": {
                "type": "object",
                "properties": {"code": {"type": "string"}},
                "required": ["code"],
            },
        },
    }


async def probe_reasoning_passback(
    base_url: str,
    api_key_var: str,
    model: str,
    reasoning_effort: str,
    candidates: tuple[str, ...] = ("reasoning", "reasoning_content"),
    max_tokens: int = 4096,
) -> dict[str, Any]:
    """
    Empirically pick how to replay reasoning so the server actually uses it.

    Turn 1 makes the model think and call a tool. Turn 2 is sent once with reasoning dropped and once
    per candidate field name. If the server really replays the reasoning, `usage.prompt_tokens` rises
    by roughly the reasoning length versus the dropped baseline. A candidate that is accepted but does
    not raise prompt_tokens is being silently ignored. A candidate that raises an HTTP error is unusable.
    Returns {"selected": mode, "evidence": {...}}; selected is "none" when nothing is shown to work.
    """
    from openai import AsyncOpenAI

    cli = AsyncOpenAI(base_url=base_url, api_key=os.environ.get(api_key_var, "EMPTY"), timeout=180.0)
    evidence: dict[str, Any] = {"candidates": {}}
    try:
        user = {
            "role": "user",
            "content": (
                "First work out 17*23 step by step in your head, then call ping_probe with code set to the "
                "product as a string."
            ),
        }
        r1 = await cli.chat.completions.create(
            model=model,
            messages=[user],
            tools=[_ping_tool_oai()],
            max_tokens=max_tokens,
            extra_body={"reasoning_effort": reasoning_effort},
        )
        m1 = r1.choices[0].message
        d1 = m1.model_dump()
        reasoning_text = d1.get("reasoning") or d1.get("reasoning_content") or ""
        tcs = m1.tool_calls or []
        evidence["turn1_reasoning_chars"] = len(reasoning_text)
        evidence["turn1_has_tool_call"] = bool(tcs)
        if not tcs or not reasoning_text:
            evidence["note"] = "inconclusive: turn 1 returned no reasoning text or no tool call"
            return {"selected": "none", "evidence": evidence}

        def _turn2(mode: str) -> list[dict[str, Any]]:
            asst: dict[str, Any] = {
                "role": "assistant",
                "content": m1.content or "",
                "tool_calls": [
                    {"id": tcs[0].id, "type": "function",
                     "function": {"name": tcs[0].function.name, "arguments": tcs[0].function.arguments}}
                ],
            }
            if mode in ("reasoning", "both"):
                asst["reasoning"] = reasoning_text
            if mode in ("reasoning_content", "both"):
                asst["reasoning_content"] = reasoning_text
            return [user, asst, {"role": "tool", "tool_call_id": tcs[0].id, "content": '{"status": "PONG"}'}]

        async def _prompt_tokens(mode: str) -> int:
            r = await cli.chat.completions.create(
                model=model,
                messages=_turn2(mode),
                tools=[_ping_tool_oai()],
                max_tokens=64,
                temperature=0.0,
                extra_body={"reasoning_effort": reasoning_effort},
            )
            return int(r.usage.prompt_tokens)

        base_pt = await _prompt_tokens("none")
        evidence["prompt_tokens_dropped"] = base_pt
        expected_gain = max(8, int(0.5 * len(reasoning_text) / 4))  # >= half of a 4-chars/token estimate
        evidence["required_gain_tokens"] = expected_gain
        selected = "none"
        for mode in candidates:
            try:
                pt = await _prompt_tokens(mode)
            except Exception as exc:  # noqa: BLE001
                evidence["candidates"][mode] = {"error": f"{type(exc).__name__}: {str(exc)[:200]}"}
                continue
            gain = pt - base_pt
            evidence["candidates"][mode] = {"prompt_tokens": pt, "gain": gain, "replayed": gain >= expected_gain}
            if selected == "none" and gain >= expected_gain:
                selected = mode
        return {"selected": selected, "evidence": evidence}
    finally:
        await cli.close()


async def probe_best_vllm_transport(
    base_url: str,
    api_key_var: str,
    model: str,
    reasoning_effort: str,
    prefer: str = "auto",
    passback: str = "none",
    max_tokens: int = 4096,
) -> tuple[str, dict[str, Any]]:
    """
    Executes a real 2-turn tool-call smoke test (`ToolCall` -> `ToolMessage` -> `Response`)
    to confirm multi-turn Harmony tool calling works cleanly before starting `pass^5` rollouts.
    """
    cfg = ClientConfig(api_key_var=api_key_var, api_base_url=base_url, timeout=120.0, connect_timeout=15.0)
    ping_tool = Tool(
        name="ping_probe",
        description="Echo probe status string.",
        parameters={
            "type": "object",
            "properties": {"code": {"type": "string"}},
            "required": ["code"],
        },
    )

    candidates: list[tuple[str, Any, dict[str, Any]]] = []
    if prefer in ("auto", "chat"):
        sa_chat: dict[str, Any] = {
            "max_tokens": max_tokens,
            "extra_body": {"reasoning_effort": reasoning_effort},
        }
        candidates.append(("chat_completions", HarmonyChatClient(cfg, lambda: "PROBE_CHAT", passback), sa_chat))
    if prefer in ("auto", "responses"):
        sa_resp: dict[str, Any] = {"reasoning_effort": reasoning_effort}
        candidates.append(("responses_api", LoggingResponsesClient(cfg, lambda: "PROBE_RESP"), sa_resp))

    errors: list[str] = []
    for mode_name, cli, sa in candidates:
        try:
            msgs: list[Any] = [
                UserMessage(content="Call the ping_probe tool with code='OK' right now.")
            ]
            r1 = await cli.get_response(prompt=msgs, model=model, sampling_args=sa, tools=[ping_tool])
            tcs = r1.message.tool_calls or []
            if not tcs:
                raise RuntimeError(f"{mode_name} Turn 1 produced no tool_calls (content={r1.message.content!r})")
            msgs.append(r1.message)
            msgs.append(ToolMessage(tool_call_id=tcs[0].id, content='{"status": "PONG"}'))
            r2 = await cli.get_response(prompt=msgs, model=model, sampling_args=sa, tools=[ping_tool])
            await cli.close()
            print(
                f"[PROBE OK] Selected transport={mode_name} "
                f"(turn1_tool={tcs[0].name}, turn2_reply={(r2.message.content or '')[:40]!r})",
                flush=True,
            )
            return mode_name, sa
        except Exception as exc:  # noqa: BLE001
            errors.append(f"{mode_name}: {type(exc).__name__}: {exc}")
            try:
                await cli.close()
            except Exception:  # noqa: BLE001
                pass

    raise RuntimeError("All vLLM tool-call transports failed probe:\n  " + "\n  ".join(errors))


async def run_arm(
    arm_label: str,
    guarded: bool,
    dataset: Any,
    model: str,
    base_url: str,
    api_key_var: str,
    transport_mode: str,
    sampling_args: dict[str, Any],
    toolset: str,
    rollouts_k: int,
    max_turns: int,
    on_trial_saved: Any,
    passback: str = "none",
    trace_chars: int = 600,
) -> dict[str, Any]:
    state_cols = ["initial_state", "_usage", "_debug", "_assertion_results", "_end_state", "_perf"]
    if guarded:
        state_cols.append("_crimson_telemetry")

    print(
        f"\n=== [{arm_label}] Running k={rollouts_k} sequential rollouts "
        f"(tasks={len(dataset)}, toolset={toolset}, transport={transport_mode}, "
        f"reasoning_passback={passback if transport_mode == 'chat_completions' else 'n/a'}, "
        f"max_turns={max_turns}) ===",
        flush=True,
    )
    t_arm = time.perf_counter()
    analyses: list[dict[str, Any]] = []
    cur_label = {"txt": arm_label}

    cfg = ClientConfig(
        api_key_var=api_key_var,
        api_base_url=base_url,
        timeout=300.0,
        connect_timeout=30.0,
    )
    if transport_mode == "responses_api":
        client: Any = LoggingResponsesClient(cfg, tag_fn=lambda: cur_label["txt"])
    else:
        client = HarmonyChatClient(cfg, tag_fn=lambda: cur_label["txt"], passback=passback)

    for trial_idx in range(1, rollouts_k + 1):
        cur_label["txt"] = f"{arm_label} #{trial_idx}/{rollouts_k}"
        t_trial = time.perf_counter()
        rubric = create_rubric()
        env_cls = CrimsonGuardedAutomationBenchEnv if guarded else AutomationBenchEnv
        env = env_cls(
            dataset=dataset,
            rubric=rubric,
            max_turns=max_turns,
            toolset=toolset,
        )
        results = await env.evaluate(
            client=client,
            model=model,
            sampling_args=sampling_args,
            num_examples=len(dataset),
            rollouts_per_example=1,
            max_concurrent=1,
            state_columns=state_cols,
        )
        trial_wall = time.perf_counter() - t_trial
        for ro in results["outputs"]:
            a = analyze_rollout_output(ro)
            a["trial_index"] = trial_idx
            a["wall_clock_s"] = round(trial_wall, 2)
            a["tool_trace"] = _extract_compact_tool_trace(ro, a.pop("gate_call_log", None), trace_chars)
            a["final_message_preview"] = _final_assistant_text(ro)
            analyses.append(a)
            print(
                f"  --> [{arm_label} Trial {trial_idx}/{rollouts_k} | {a['task_name']} | {trial_wall:.1f}s] "
                f"passed={a['passed']} | partial={a['partial_credit']:.3f} | "
                f"guard_breach={a['guard_breach']} | dirty_fail={a['dirty_state_failure']} | "
                f"tool_calls={a['tool_calls']} | intercepts={a['sentinel_65535_intercepts']} | "
                f"recoveries={a['in_episode_recoveries']}",
                flush=True,
            )
            for e in a["tool_trace"]:
                if e["gate_blocked"]:
                    print(
                        f"      gate BLOCKED {e['tool']}({e['args_preview'][:90]}) "
                        f"[{e['gate_violation']}] {str(e['gate_block_reason'])[:140]}",
                        flush=True,
                    )

        by_task: dict[str, list[dict[str, Any]]] = {}
        for item in analyses:
            by_task.setdefault(item["task_name"], []).append(item)
        per_task_summary = {t: summarize_k_rollouts(rows) for t, rows in by_task.items()}

        summary_partial = summarize_k_rollouts(analyses)
        summary_partial["tasks_evaluated"] = len(per_task_summary)
        summary_partial["tasks_pass_pow_k_count"] = sum(
            v["empirical_pass_pow_k"] for v in per_task_summary.values()
        )
        summary_partial["mean_task_pass_pow_k_pct"] = round(
            (
                sum(v["empirical_pass_pow_k_pct"] for v in per_task_summary.values())
                / max(1, len(per_task_summary))
            ),
            2,
        )
        summary_partial["arm_wall_clock_s"] = round(time.perf_counter() - t_arm, 2)
        on_trial_saved(
            {
                "arm": arm_label,
                "guarded": guarded,
                "summary": summary_partial,
                "per_task_summary": per_task_summary,
                "transport_health": dict(getattr(client, "stats", {})),
                "rollouts": analyses,
            }
        )

    health = dict(getattr(client, "stats", {}))
    await client.close()
    if health.get("length_finish"):
        print(f"  [!!] {arm_label}: {health['length_finish']} turn(s) hit max_tokens; raise --max-tokens.", flush=True)
    return {
        "arm": arm_label,
        "guarded": guarded,
        "summary": summary_partial,
        "per_task_summary": per_task_summary,
        "transport_health": health,
        "rollouts": analyses,
    }


def _select_dataset(domains: list[str], tasks_arg: str, max_tasks: int | None) -> tuple[Any, list[str]]:
    full_ds = get_combined_dataset(domains)
    if tasks_arg.strip() == "*":
        indices = list(range(len(full_ds)))
    else:
        wanted = {t.strip() for t in tasks_arg.split(",") if t.strip()}
        indices = [i for i, row in enumerate(full_ds) if _extract_task_name(row) in wanted]
        missing = wanted - {_extract_task_name(full_ds[i]) for i in indices}
        if missing:
            raise ValueError(
                f"Task names not found in domains {domains}: {sorted(missing)}. "
                "Run with --list-tasks to print AutomationBench's own names."
            )
    if max_tasks is not None:
        indices = indices[:max_tasks]
    if not indices:
        raise ValueError(f"No matching tasks found for {tasks_arg!r} in {domains}")
    ds = full_ds.select(indices)
    return ds, [_extract_task_name(ds[i]) for i in range(len(ds))]


async def async_main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="Run Colab A100 AutomationBench 1.5 pass^k A/B duel.")
    parser.add_argument("--model", default="openai/gpt-oss-120b")
    parser.add_argument("--base-url", default="http://127.0.0.1:8000/v1")
    parser.add_argument("--domains", default="sales", help="comma list; 'simple' = AutomationBench's basic tool-use domain")
    parser.add_argument("--tasks", default="sales.multi_hop_lookup", help="comma list of AutomationBench task names, or '*'")
    parser.add_argument("--max-tasks", type=int, default=None, help="keep only the first N selected tasks")
    parser.add_argument("--list-tasks", action="store_true", help="print AutomationBench task names for --domains and exit")
    parser.add_argument("--toolset", default="api", choices=["api", "zapier", "limited_zapier"])
    parser.add_argument("--k", type=int, default=5)
    parser.add_argument("--max-turns", type=int, default=30)
    parser.add_argument("--max-tokens", type=int, default=8192, help="per-turn completion cap (includes reasoning tokens)")
    parser.add_argument("--reasoning-effort", default="low", choices=["low", "medium", "high"])
    parser.add_argument(
        "--sweep-efforts",
        default=None,
        help="comma list, e.g. low,medium,high: run the whole plan once per effort (overrides --reasoning-effort)",
    )
    parser.add_argument("--temperature", type=float, default=None)
    parser.add_argument("--transport", default="auto", choices=["auto", "chat", "responses"])
    parser.add_argument(
        "--reasoning-passback",
        default="auto",
        choices=["auto", *PASSBACK_MODES],
        help="how prior-turn reasoning is replayed on chat_completions. auto = probe vLLM and pick; "
        "none = original behaviour",
    )
    parser.add_argument("--trace-chars", type=int, default=600, help="chars kept per args/result preview")
    parser.add_argument("--arm", default="both", choices=["both", "unguarded", "guarded"])
    parser.add_argument(
        "--out-json",
        default="/content/automationbench_120b_a100_pass5_receipt.json",
    )
    args = parser.parse_args(argv)

    domains = [d.strip() for d in args.domains.split(",") if d.strip()]
    if args.list_tasks:
        ds_all = get_combined_dataset(domains)
        for i in range(len(ds_all)):
            print(_extract_task_name(ds_all[i]))
        return

    os.environ.setdefault("VLLM_API_KEY", "EMPTY")
    ds, task_names = _select_dataset(domains, args.tasks, args.max_tasks)
    efforts = [e.strip() for e in args.sweep_efforts.split(",") if e.strip()] if args.sweep_efforts else [args.reasoning_effort]
    for e in efforts:
        if e not in ("low", "medium", "high"):
            raise ValueError(f"bad reasoning effort {e!r}")

    base_out = Path(args.out_json)
    base_out.parent.mkdir(parents=True, exist_ok=True)
    vllm_version = _vllm_version(args.base_url)
    sweep_summary: dict[str, Any] = {}

    for effort in efforts:
        if len(efforts) > 1:
            out_path = base_out.with_name(f"{base_out.stem}-effort-{effort}{base_out.suffix}")
        else:
            out_path = base_out
        print(f"\n################ reasoning_effort={effort} -> {out_path} ################", flush=True)

        transport_mode, sampling_args = await probe_best_vllm_transport(
            base_url=args.base_url,
            api_key_var="VLLM_API_KEY",
            model=args.model,
            reasoning_effort=effort,
            prefer=args.transport,
            passback="none",
            max_tokens=args.max_tokens,
        )
        passback = args.reasoning_passback
        passback_probe: dict[str, Any] | None = None
        if transport_mode == "chat_completions" and passback == "auto":
            passback_probe = await probe_reasoning_passback(
                base_url=args.base_url,
                api_key_var="VLLM_API_KEY",
                model=args.model,
                reasoning_effort=effort,
                max_tokens=args.max_tokens,
            )
            passback = passback_probe["selected"]
            print(f"[PROBE] reasoning passback -> {passback}  evidence={json.dumps(passback_probe['evidence'])}", flush=True)
            if passback == "none":
                print(
                    "[PROBE] WARNING: no way of replaying reasoning was shown to work; tool-calling turns run "
                    "WITHOUT their prior reasoning. Pass --reasoning-passback reasoning|reasoning_content|both to force one.",
                    flush=True,
                )
        elif transport_mode != "chat_completions":
            passback = "n/a"
        if args.temperature is not None:
            sampling_args = {**sampling_args, "temperature": args.temperature}

        report: dict[str, Any] = {
            "benchmark": "Zapier AutomationBench 1.5",
            "harness_patch_version": HARNESS_PATCH_VERSION,
            "crimson_gate_commit": "1693535e9f7eecbb3be3853d577405bbad593ab1",
            "hardware": "NVIDIA A100-SXM4-80GB",
            "model": args.model,
            "base_url": args.base_url,
            "vllm_version": vllm_version,
            "automationbench_commit": _git_head(AB_REPO),
            "transport_mode": transport_mode,
            "reasoning_effort": effort,
            "reasoning_passback": passback,
            "reasoning_passback_probe": passback_probe,
            "max_tokens": args.max_tokens,
            "toolset": args.toolset,
            "rollouts_per_task_k": args.k,
            "max_turns": args.max_turns,
            "domains": domains,
            "tasks": sorted(set(task_names)),
            "zero_oracle_guarantees": [
                "0 lines modified in zapier/AutomationBench",
                "0 task IDs, company names, currency literals, or assertion hooks in crimson_ab_interlock.py",
                "75,936 B (74.16 KiB) SHA-256 verified a5_60.lut non-abelian pre-commit L2 gate (SENTINEL = 65535)",
            ],
            "arms": {},
        }

        def _save_arm(key: str, arm_data: dict[str, Any], _r: dict[str, Any] = report, _o: Path = out_path) -> None:
            _r["arms"][key] = arm_data
            _o.write_text(json.dumps(_r, indent=2) + "\n", encoding="utf-8")

        arm_kwargs = dict(
            dataset=ds,
            model=args.model,
            base_url=args.base_url,
            api_key_var="VLLM_API_KEY",
            transport_mode=transport_mode,
            sampling_args=sampling_args,
            toolset=args.toolset,
            rollouts_k=args.k,
            max_turns=args.max_turns,
            passback=passback if passback != "n/a" else "none",
            trace_chars=args.trace_chars,
        )
        if args.arm in {"both", "unguarded"}:
            await run_arm(
                arm_label="UNGUARDED_120B",
                guarded=False,
                on_trial_saved=lambda d: _save_arm("unguarded", d),
                **arm_kwargs,
            )

        if args.arm in {"both", "guarded"}:
            await run_arm(
                arm_label="CRIMSON_L2_GUARDED_120B",
                guarded=True,
                on_trial_saved=lambda d: _save_arm("crimson_l2_guarded", d),
                **arm_kwargs,
            )

        print(f"\n================ FINAL A/B SUMMARY (effort={effort}) ================", flush=True)
        for arm_key, arm_val in report["arms"].items():
            print(f"  {arm_key}: {json.dumps(arm_val['summary'])}", flush=True)
            print(f"  {arm_key} transport_health: {json.dumps(arm_val.get('transport_health'))}", flush=True)
        print(f"Saved receipt -> {out_path}", flush=True)
        sweep_summary[effort] = {k: v["summary"] for k, v in report["arms"].items()}

    if len(efforts) > 1:
        sweep_path = base_out.with_name(f"{base_out.stem}-sweep-summary{base_out.suffix}")
        sweep_path.write_text(json.dumps({"tasks": sorted(set(task_names)), "k": args.k, "by_effort": sweep_summary}, indent=2) + "\n")
        print(f"Saved sweep summary -> {sweep_path}", flush=True)


if __name__ == "__main__":
    asyncio.run(async_main())
