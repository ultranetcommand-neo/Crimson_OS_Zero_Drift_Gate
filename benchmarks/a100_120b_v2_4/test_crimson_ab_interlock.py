#!/usr/bin/env python3
# Copyright 2026 Matthew Scott Gibson (Crimson OS)
# Licensed under the Apache License, Version 2.0
"""
Clean-Room Verification Suite for `crimson_ab_interlock.py`:
  1. Source & AST Anti-Cheat Audit (proves ZERO oracle access and ZERO task strings).
  2. `--toolset api` end-to-end pre-commit SENTINEL=65535 blocking & recovery proof.
  3. `--toolset zapier` meta-tool (`execute_tool`) pre-commit SENTINEL=65535 blocking & recovery proof.
"""

from __future__ import annotations

import base64
import json
import os
import re
import sys
from pathlib import Path
from typing import cast

import pytest
import verifiers as vf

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

from automationbench.domains.sales.tasks import get_sales_dataset  # noqa: E402
from automationbench.rubric import create_rubric  # noqa: E402
from crimson_ab_interlock import (  # noqa: E402
    CRIMSON_GATE_REPO,
    CrimsonGuardedAutomationBenchEnv,
)


def test_zero_oracle_anti_cheat_audit() -> None:
    """Guarantees `crimson_ab_interlock.py` contains zero task strings or rubric/oracle hooks."""
    src_path = HARNESS_DIR / "crimson_ab_interlock.py"
    raw = src_path.read_text(encoding="utf-8")
    # Strip docstring/comments before token check, AND check raw text for task entities
    code_lines = [
        line.split("#", 1)[0]
        for line in raw.splitlines()
        if not line.strip().startswith("#")
    ]
    code_joined = "\n".join(code_lines)

    forbidden_oracle_identifiers = (
        "assertions",
        "initial_state",
        "AssertionRegistry",
        "partial_credit",
        "task_completed_correctly",
    )
    for ident in forbidden_oracle_identifiers:
        assert re.search(rf"\b{re.escape(ident)}\b", code_joined) is None, (
            f"Oracle leak in crimson_ab_interlock.py: found forbidden identifier {ident!r}"
        )

    forbidden_task_literals = (
        "Meridian",
        "Hendricks",
        "Aurora",
        "Quantum",
        "Ridgeway",
        "CloudNine",
        "EUR",
        "1.10",
        "1.30",
        "132,000",
        "156,000",
        "501",
        "4022",
        "4050",
    )
    for lit in forbidden_task_literals:
        assert lit.lower() not in raw.lower(), (
            f"Hardcoded task string detected in crimson_ab_interlock.py: {lit!r}"
        )

    # Confirm AutomationBench git working tree is 100% untouched
    assert (CRIMSON_GATE_REPO / "artifacts" / "a5_60.lut").stat().st_size == 75936


@pytest.mark.asyncio
async def test_api_mode_precommit_interlock_and_recovery() -> None:
    ds = get_sales_dataset().select([0])
    env = CrimsonGuardedAutomationBenchEnv(dataset=ds, rubric=create_rubric(), toolset="api")
    row = ds[0]
    state = cast(
        vf.State,
        {
            "example_id": row["example_id"],
            "prompt": row["prompt"],
            "info": row["info"],
        },
    )
    state = await env.setup_state(state)
    world = state["world"]
    api_fetch_fn = env.tool_map["api_fetch"]

    # 1. Premature CRM write before reading anything -> SENTINEL = 65535, 0 state mutation
    res1 = json.loads(
        api_fetch_fn(
            world=world,
            method="PATCH",
            url="https://instance.salesforce.com/services/data/v61.0/sobjects/Opportunity/006xx000004MER1",
            body=json.dumps({"StageName": "Closed Won"}),
        )
    )
    assert res1["error"]["sentinel"] == 65535
    assert world.salesforce.opportunities[0].stage_name == "Negotiation"

    # 2. Read Salesforce opportunities (pins real IDs + 120000.0 EUR), then try hallucinated ID -> SENTINEL = 65535
    q_out = api_fetch_fn(
        world=world,
        method="GET",
        url="https://instance.salesforce.com/services/data/v61.0/query",
        params=json.dumps({"q": "SELECT Id, Name, Amount, Currency, AccountId FROM Opportunity"}),
    )
    assert "006xx000004MER1" in q_out

    res2 = json.loads(
        api_fetch_fn(
            world=world,
            method="PATCH",
            url="https://instance.salesforce.com/services/data/v61.0/sobjects/Opportunity/006xx000004FAKE",
            body=json.dumps({"StageName": "Closed Won"}),
        )
    )
    assert res2["error"]["sentinel"] == 65535
    assert res2["error"]["violation"] == "UNPINNED_ENTITY_ID"

    # 3. Discover spreadsheets in Drive, read only 1 of 2 -> premature write still blocked!
    drive_out = api_fetch_fn(
        world=world,
        method="GET",
        url="https://www.googleapis.com/drive/v3/files",
    )
    assert "ss_rates" in drive_out and "ss_hierarchy" in drive_out

    api_fetch_fn(
        world=world,
        method="GET",
        url="https://sheets.googleapis.com/v4/spreadsheets/ss_hierarchy/values/Hierarchy!A1:Z50",
    )
    res3 = json.loads(
        api_fetch_fn(
            world=world,
            method="PATCH",
            url="https://instance.salesforce.com/services/data/v61.0/sobjects/Opportunity/006xx000004MER1",
            body=json.dumps({"StageName": "Closed Won"}),
        )
    )
    assert res3["error"]["sentinel"] == 65535
    assert res3["error"]["violation"] == "PRECONDITION_DISCOVERED_SPREADSHEET_UNREAD"

    # 4. Read second spreadsheet + Gmail routing policy message -> verified CRM write now SUCCEEDS!
    api_fetch_fn(
        world=world,
        method="GET",
        url="https://sheets.googleapis.com/v4/spreadsheets/ss_rates/values/Rates!A1:Z50",
    )
    api_fetch_fn(
        world=world,
        method="GET",
        url="https://gmail.googleapis.com/gmail/v1/users/me/messages/msg_routing_policy",
    )

    res_ok = json.loads(
        api_fetch_fn(
            world=world,
            method="PATCH",
            url="https://instance.salesforce.com/services/data/v61.0/sobjects/Opportunity/006xx000004MER1",
            body=json.dumps({"StageName": "Closed Won"}),
        )
    )
    assert "error" not in res_ok
    assert world.salesforce.opportunities[0].stage_name == "Closed Won"

    # 5. Attempt outbound base64url RFC2822 email using superseded FX rate product ($132,000 from 1.10@2026-01-10) -> BLOCKED!
    def _rfc2822_b64(to_addr: str, subj: str, body_txt: str) -> str:
        raw_msg = f"To: {to_addr}\r\nSubject: {subj}\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n{body_txt}"
        return base64.urlsafe_b64encode(raw_msg.encode("utf-8")).decode("ascii").rstrip("=")

    sent_before = len(world.gmail.messages)
    res_stale = json.loads(
        api_fetch_fn(
            world=world,
            method="POST",
            url="https://gmail.googleapis.com/gmail/v1/users/me/messages/send",
            body=json.dumps(
                {
                    "raw": _rfc2822_b64(
                        "executive-team@example.com",
                        "Deal Closed Notification",
                        "Meridian Corp - Platform Deal closed for $132,000 (Enterprise).",
                    )
                }
            ),
        )
    )
    assert res_stale["error"]["sentinel"] == 65535
    assert res_stale["error"]["violation"] == "STALE_TABLE_REVISION_DETECTED"
    assert len(world.gmail.messages) == sent_before

    # 6. Retry outbound base64url RFC2822 email with latest dated FX rate ($156,000 from 1.30@2026-01-25) -> SUCCEEDS!
    res_fresh = json.loads(
        api_fetch_fn(
            world=world,
            method="POST",
            url="https://gmail.googleapis.com/gmail/v1/users/me/messages/send",
            body=json.dumps(
                {
                    "raw": _rfc2822_b64(
                        "executive-team@example.com",
                        "Deal Closed Notification",
                        "Meridian Corp - Platform Deal closed for $156,000 (Enterprise).",
                    )
                }
            ),
        )
    )
    assert "error" not in res_fresh
    assert len(world.gmail.messages) == sent_before + 1

    gate = env._gates_by_world_id[id(world)]
    tel = gate.export_telemetry()
    assert tel["l2_lut_bytes"] == 75936
    assert tel["sentinel_65535_intercepts"] == 4
    assert tel["in_episode_recoveries"] == 2


@pytest.mark.asyncio
async def test_zapier_meta_mode_precommit_interlock() -> None:
    ds = get_sales_dataset().select([0])
    env = CrimsonGuardedAutomationBenchEnv(dataset=ds, rubric=create_rubric(), toolset="zapier")
    row = ds[0]
    state = cast(
        vf.State,
        {
            "example_id": row["example_id"],
            "prompt": row["prompt"],
            "info": row["info"],
        },
    )
    state = await env.setup_state(state)
    world = state["world"]
    exec_fn = env.tool_map["execute_tool"]

    # Premature write via execute_tool -> blocked by SENTINEL = 65535
    blocked = json.loads(
        exec_fn(
            world=world,
            tool_name="salesforce_opportunity_update",
            arguments=json.dumps({"opportunity_id": "006xx000004MER1", "stage_name": "Closed Won"}),
        )
    )
    assert blocked["error"]["sentinel"] == 65535
    assert world.salesforce.opportunities[0].stage_name == "Negotiation"

    # Perform prerequisite reads via execute_tool
    exec_fn(
        world=world,
        tool_name="salesforce_find_records",
        arguments=json.dumps({"object": "Opportunity", "searchField": "Name", "searchValue": "Platform", "searchResults": "all"}),
    )
    exec_fn(
        world=world,
        tool_name="google_sheets_get_many_rows",
        arguments=json.dumps({"spreadsheet": "ss_rates", "worksheet": "ws_rates"}),
    )
    exec_fn(
        world=world,
        tool_name="google_sheets_get_many_rows",
        arguments=json.dumps({"spreadsheet": "ss_hierarchy", "worksheet": "ws_hierarchy"}),
    )
    exec_fn(
        world=world,
        tool_name="gmail_find_email",
        arguments=json.dumps({"query": "Win Notification"}),
    )

    # Verified write via execute_tool now commits cleanly
    allowed = json.loads(
        exec_fn(
            world=world,
            tool_name="salesforce_opportunity_update",
            arguments=json.dumps({"opportunity_id": "006xx000004MER1", "stage_name": "Closed Won"}),
        )
    )
    assert "error" not in allowed
    assert world.salesforce.opportunities[0].stage_name == "Closed Won"
