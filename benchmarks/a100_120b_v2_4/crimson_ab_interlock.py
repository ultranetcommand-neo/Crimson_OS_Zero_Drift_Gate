#!/usr/bin/env python3
# Copyright 2026 Matthew Scott Gibson (Crimson OS)
# Licensed under the Apache License, Version 2.0
"""
Zero-Modification, Zero-Oracle Pre-Commit L2 Interlock for AutomationBench.

Subclasses `AutomationBenchEnv` outside Zapier's repository (`0` lines modified in
`AutomationBench`) and intercepts every tool call across `api`, `zapier`, and
`limited_zapier` modes through the SHA-256-verified 75,936-byte (`74.16 KiB`)
`a5_60.lut` non-abelian A_5 Cayley state table (`SENTINEL = 65535`).

Strict Clean-Room / Zero-Oracle Guarantees:
  - ZERO task IDs, ZERO domain/company/currency strings, and ZERO access to
    ground-truth rubrics or initial world snapshots.
  - Enforces three purely structural, domain-agnostic database transaction invariants:
      1. Non-Abelian Workspace Discovery Order: Connected reference tables and
         communications channels active in the workspace must be read before
         committing mutating writes or external notifications.
      2. Syntactic Entity-ID Register Pinning: Record mutations (`update`, `patch`,
         `delete`, `move`, `void`, etc.) targeting an existing entity ID fail closed
         (`SENTINEL = 65535`) if that ID was never observed in a prior read response
         or provided in the user's trigger prompt.
      3. Multi-Row Temporal Revision Consistency: When an observed tabular read
         contains multiple dated rows for the same key (`d_old < d_latest`), writes
         or notifications citing values/products derived from superseded rows fail
         closed (`SENTINEL = 65535`) before any app state is mutated.
"""

from __future__ import annotations

import base64
import functools
import json
import math
import os
import re
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable


def _resolve_repo_path(env_key: str, linux_default: str, win_default: str) -> Path:
    override = os.environ.get(env_key)
    if override:
        return Path(override)
    lp = Path(linux_default)
    if lp.exists():
        return lp
    return Path(win_default)


CRIMSON_GATE_REPO = _resolve_repo_path(
    "CRIMSON_GATE_REPO",
    "/content/Crimson_OS_Zero_Drift_Gate",
    r"C:\Users\crims\.gemini\antigravity\scratch\Crimson_OS_Zero_Drift_Gate",
)
AUTOMATION_BENCH_REPO = _resolve_repo_path(
    "AUTOMATION_BENCH_REPO",
    "/content/AutomationBench",
    r"C:\Users\crims\.gemini\antigravity\scratch\AutomationBench",
)

for _repo_path in (CRIMSON_GATE_REPO, AUTOMATION_BENCH_REPO):
    if str(_repo_path) not in sys.path:
        sys.path.insert(0, str(_repo_path))

from socket_l2 import EXPECTED_LUT_BYTES, L2Socket, SENTINEL  # noqa: E402

from automationbench.runner import AutomationBenchEnv, _service_for_name  # noqa: E402
from automationbench.tools.api.fetch import (  # noqa: E402
    _coerce_to_dict,
    _router_service,
    _url_to_internal_path,
)

# Generic SaaS connector role taxonomy across WorldState service names
SHEET_REFERENCE_SERVICES: frozenset[str] = frozenset({"google_sheets", "airtable"})
COMMS_POLICY_SERVICES: frozenset[str] = frozenset({"gmail", "slack", "hiver"})

# Generic read/write/notify action-token taxonomy
_SCHEMA_DISCOVERY_TOOLS: frozenset[str] = frozenset({"api_search", "search_tools", "base64_encode"})

_OUTBOUND_NOTIFY_PATTERNS: tuple[str, ...] = (
    "messages_send",
    "drafts_send",
    "send_email",
    "reply_to_email",
    "chat_post_message",
    "send_channel_message",
    "send_direct_message",
    "send_message",
    "send_sms",
    "send_whatsapp",
    "make_call",
    "send_reply",
    "reply_to_conversation",
    "email_invoice",
    "send_invoice",
    "send_estimate",
    "send_sales_receipt",
    "send_envelope",
    "send_campaign",
    "send_invite",
)

_READ_TOKENS: tuple[str, ...] = (
    "list",
    "get",
    "find",
    "search",
    "query",
    "lookup",
    "history",
    "replies",
    "info",
    "members",
    "participants",
    "recordings",
    "availability",
    "summary",
    "report",
    "insights",
    "columns",
    "whos_out",
)

_MUTATE_EXISTING_TOKENS: tuple[str, ...] = (
    "update",
    "delete",
    "trash",
    "untrash",
    "modify",
    "void",
    "move",
    "archive",
    "cancel",
    "convert",
    "assign",
    "proceed",
    "disqualify",
    "requalify",
    "allocate",
    "remove_",
    "untag_",
    "tag_",
    "add_tag",
    "add_to_",
    "add_contact",
    "add_attendees",
    "add_comment",
    "add_note",
    "add_follower",
    "add_file_to_record",
    "change_",
    "mark_",
    "star_",
    "respond_to_",
)

_ID_KEY_RE = re.compile(r"(?:^id$|_id$|Id$|ID$|^gid$|_gid$|^key$|^channel$|^ts$)")
_SYNTHETIC_ID_TOKEN_RE = re.compile(
    r"\b(?:[A-Za-z]{2,10}_[A-Za-z0-9_-]{2,}|(?:001|003|005|006|500|701)[A-Za-z0-9]{9,15})\b"
)
_ISO_DATE_RE = re.compile(r"^(\d{4}-\d{2}-\d{2})(?:[T\s].*)?$")
_DATE_COL_RE = re.compile(
    r"^(?:updated|last_updated|updated_at|effective_date|date|as_of|revised|modified|timestamp)$",
    re.IGNORECASE,
)

LOG_PREVIEW_CHARS = 600


def _args_preview(kwargs: dict[str, Any], limit: int = LOG_PREVIEW_CHARS) -> str:
    """JSON preview of tool-call kwargs without the injected `world` object."""
    shown = {k: v for k, v in kwargs.items() if k != "world"}
    try:
        txt = json.dumps(shown, default=str, ensure_ascii=False)
    except Exception:  # noqa: BLE001
        txt = str(shown)
    return txt[:limit]


# A_5 Generator Mapping (0..4 valid generators in a5_60.lut; -1 -> SENTINEL = 65535)
GEN_SCHEMA_HOLD = 0
GEN_ENTITY_READ = 1
GEN_SHEET_READ = 2
GEN_COMMS_READ = 3
GEN_VERIFIED_COMMIT = 4
GEN_PRECONDITION_VIOLATION = -1


@dataclass
class TemporalRevisionRule:
    """Generic functional-dependency revision `(key_col, key_val): old_val@d1 -> latest_val@d2`."""

    key_col: str
    key_val: str
    val_col: str
    old_val: str
    old_date: str
    latest_val: str
    latest_date: str


@dataclass
class ClassifiedCall:
    service: str
    handler_key: str
    op_kind: str  # SCHEMA_DISCOVERY | METADATA_READ | CONTENT_READ | STATE_WRITE_CREATE | STATE_WRITE_MUTATE | OUTBOUND_NOTIFY
    target_ids: list[str] = field(default_factory=list)
    referenced_sheet_id: str | None = None
    payload_text: str = ""


def _extract_routes_from_router(router: Callable[..., Any] | None) -> list[tuple[str, str, str]]:
    """Introspect `(method, regex_pattern, handler_key)` table from `make_router` closure."""
    if router is None or not getattr(router, "__closure__", None):
        return []
    for cell in router.__closure__:  # type: ignore[union-attr]
        val = cell.cell_contents
        if (
            isinstance(val, list)
            and val
            and isinstance(val[0], tuple)
            and len(val[0]) == 3
            and all(isinstance(x, str) for x in val[0])
        ):
            return val
    return []


def _is_valid_entity_id_candidate(token: str) -> bool:
    if not token or len(token) < 2 or len(token) > 64:
        return False
    if token in {"me", "v1", "v2", "v3", "v4", "true", "false", "null", "INBOX", "UNREAD"}:
        return False
    # Exclude Google Sheets A1 ranges or worksheet range expressions
    if "!" in token or ":" in token or "/" in token or " " in token:
        return False
    return True


def _decode_b64url_strings(obj: Any, out: list[str]) -> None:
    """Recursively decode base64url `raw` / `data` fields (e.g. RFC2822 API payloads) for inspection."""
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k in {"raw", "data"} and isinstance(v, str) and len(v) >= 8:
                try:
                    padded = v.strip() + "=" * ((-len(v.strip())) % 4)
                    dec = base64.urlsafe_b64decode(padded).decode("utf-8", errors="ignore")
                    if dec and any(ch.isalpha() for ch in dec):
                        out.append(dec)
                except Exception:
                    pass
            elif isinstance(v, (dict, list)):
                _decode_b64url_strings(v, out)
    elif isinstance(obj, list):
        for item in obj:
            _decode_b64url_strings(item, out)


def _classify_handler(
    service: str,
    handler_key: str,
    http_method: str | None,
    url_ids: list[str],
    params_dict: dict[str, Any],
    body_obj: Any,
) -> ClassifiedCall:
    hk = handler_key.lower()
    decoded_b64: list[str] = []
    _decode_b64url_strings(body_obj, decoded_b64)
    payload_text = json.dumps(
        {"params": params_dict, "body": body_obj, "decoded_b64": decoded_b64},
        ensure_ascii=False,
        default=str,
    )

    # 1. Outbound communications / external side-effect dispatch
    if any(pat in hk for pat in _OUTBOUND_NOTIFY_PATTERNS):
        return ClassifiedCall(
            service=service,
            handler_key=handler_key,
            op_kind="OUTBOUND_NOTIFY",
            payload_text=payload_text,
        )

    # 2. Metadata-only vs Content reads on Sheets, Drive, Gmail, Slack
    if service == "google_drive" and any(t in hk for t in ("find", "list", "folder", "files")):
        return ClassifiedCall(service=service, handler_key=handler_key, op_kind="METADATA_READ")

    if service == "google_sheets":
        sheet_id = url_ids[0] if url_ids else str(
            params_dict.get("spreadsheet_id")
            or (body_obj.get("spreadsheet_id") if isinstance(body_obj, dict) else "")
            or (body_obj.get("spreadsheet") if isinstance(body_obj, dict) else "")
            or ""
        ) or None
        if hk in {"get_spreadsheet", "find_worksheet", "google_sheets_get_spreadsheet_by_id", "google_sheets_find_worksheet"}:
            return ClassifiedCall(
                service=service,
                handler_key=handler_key,
                op_kind="METADATA_READ",
                referenced_sheet_id=sheet_id,
            )
        if any(t in hk for t in ("values_get", "values_batch_get", "values_lookup", "get_many_rows", "find_many_rows", "lookup_row", "get_row_by_id")):
            return ClassifiedCall(
                service=service,
                handler_key=handler_key,
                op_kind="CONTENT_READ",
                referenced_sheet_id=sheet_id,
            )

    if service == "gmail":
        if hk in {"messages_list", "threads_list", "labels_list", "drafts_list"}:
            return ClassifiedCall(service=service, handler_key=handler_key, op_kind="METADATA_READ")
        if hk in {"messages_get", "threads_get", "drafts_get", "get_email_by_id", "find_email", "list_emails", "get_thread", "get_threads", "get_attachment"}:
            return ClassifiedCall(service=service, handler_key=handler_key, op_kind="CONTENT_READ")

    if service == "slack":
        if hk in {"conversations_list", "list_channels", "users_list"}:
            return ClassifiedCall(service=service, handler_key=handler_key, op_kind="METADATA_READ")
        if any(t in hk for t in ("history", "replies", "search", "find_", "get_", "info", "members")):
            return ClassifiedCall(service=service, handler_key=handler_key, op_kind="CONTENT_READ")

    # 3. GraphQL services (`wave`, `pipefy`, `monday`) when routed via single POST endpoint
    if isinstance(body_obj, dict) and isinstance(body_obj.get("query"), str):
        gql = body_obj["query"].strip()
        if re.match(r"^mutation\b", gql, re.IGNORECASE):
            return ClassifiedCall(
                service=service,
                handler_key=handler_key or "graphql_mutation",
                op_kind="STATE_WRITE_CREATE",
                payload_text=payload_text,
            )
        if service in {"wave", "pipefy", "monday"} and not re.search(r"\bmutation\b", gql, re.IGNORECASE):
            return ClassifiedCall(
                service=service,
                handler_key=handler_key or "graphql_query",
                op_kind="CONTENT_READ",
            )

    # 4. Generic Read vs Mutate vs Create classification
    # HTTP GET in REST `api` mode is strictly read-only (never match query-string words like `includeSpamTrash=true`)
    if http_method == "GET":
        return ClassifiedCall(service=service, handler_key=handler_key, op_kind="CONTENT_READ")

    is_mutating_verb = any(tok in hk for tok in _MUTATE_EXISTING_TOKENS)
    is_create_verb = any(tok in hk for tok in ("create", "append", "add_row", "book_", "publish_", "upload_", "record_sale", "set_"))
    is_read_verb = any(tok in hk for tok in _READ_TOKENS) and not is_mutating_verb and not is_create_verb

    if is_read_verb:
        return ClassifiedCall(service=service, handler_key=handler_key, op_kind="CONTENT_READ")

    # Extract target existing-entity IDs for STATE_WRITE_MUTATE
    target_ids: list[str] = []
    if is_mutating_verb or http_method in {"PATCH", "PUT", "DELETE"}:
        if service != "google_sheets":
            for uid in url_ids:
                if _is_valid_entity_id_candidate(uid):
                    target_ids.append(uid)
        if isinstance(body_obj, dict):
            for k in (
                "record_id",
                "opportunity_id",
                "account_id",
                "contact_id",
                "lead_id",
                "deal_id",
                "ticket_id",
                "card_id",
                "task_id",
                "task_gid",
                "envelope_id",
                "event_id",
                "invoice_id",
                "bill_id",
                "id",
            ):
                val = body_obj.get(k)
                if isinstance(val, (str, int)) and not isinstance(val, bool):
                    sval = str(val).strip()
                    if _is_valid_entity_id_candidate(sval) and sval not in target_ids:
                        target_ids.append(sval)
        return ClassifiedCall(
            service=service,
            handler_key=handler_key,
            op_kind="STATE_WRITE_MUTATE",
            target_ids=target_ids,
            payload_text=payload_text,
        )

    return ClassifiedCall(
        service=service,
        handler_key=handler_key,
        op_kind="STATE_WRITE_CREATE",
        payload_text=payload_text,
    )


def classify_tool_invocation(tool_name: str, kwargs: dict[str, Any]) -> ClassifiedCall:
    """Unified zero-oracle classifier across `api`, `zapier`, and `limited_zapier` modes."""
    if tool_name in _SCHEMA_DISCOVERY_TOOLS:
        return ClassifiedCall(service="meta", handler_key=tool_name, op_kind="SCHEMA_DISCOVERY")

    if tool_name == "api_fetch":
        method = str(kwargs.get("method") or "GET").upper()
        url = str(kwargs.get("url") or "")
        try:
            params_dict = _coerce_to_dict(kwargs.get("params"))
        except Exception:
            params_dict = {}
        try:
            body_obj = _coerce_to_dict(kwargs.get("body"))
        except Exception:
            body_obj = {"raw_body": str(kwargs.get("body") or "")}

        internal_path, router = _url_to_internal_path(url)
        service = _router_service(router) if router is not None else "unknown"
        handler_key = f"{method.lower()}_{internal_path or 'unknown'}"
        url_ids: list[str] = []

        if router is not None and internal_path is not None:
            for r_method, pattern, h_key in _extract_routes_from_router(router):
                if r_method == method:
                    m = re.match(pattern, internal_path)
                    if m:
                        handler_key = h_key
                        url_ids = list(m.groups())
                        break
        return _classify_handler(service, handler_key, method, url_ids, params_dict, body_obj)

    if tool_name == "execute_tool":
        inner_name = str(kwargs.get("tool_name") or "")
        raw_args = kwargs.get("arguments") or "{}"
        try:
            inner_args = json.loads(raw_args) if isinstance(raw_args, str) else dict(raw_args)
        except Exception:
            inner_args = {}
        service = _service_for_name(inner_name) or "unknown"
        hk = inner_name[len(service) + 1 :] if inner_name.startswith(service + "_") else inner_name
        return _classify_handler(service, hk, None, [], {}, inner_args)

    # Direct tool invocation (`limited_zapier` mode)
    clean_kwargs = {k: v for k, v in kwargs.items() if k != "world"}
    service = _service_for_name(tool_name) or "unknown"
    hk = tool_name[len(service) + 1 :] if tool_name.startswith(service + "_") else tool_name
    return _classify_handler(service, hk, None, [], {}, clean_kwargs)


def _format_number_variants(val: float) -> set[str]:
    variants: set[str] = set()
    if abs(val - round(val)) < 1e-6:
        iv = int(round(val))
        variants.add(str(iv))
        variants.add(f"{iv:,}")
        variants.add(f"{iv:,}.00")
        variants.add(f"{iv}.00")
    else:
        variants.add(f"{val:.2f}")
        variants.add(f"{val:,.2f}")
    return variants


class CrimsonEpisodeGate:
    """
    Per-rollout stateful L2 pre-commit interlock backed by `a5_60.lut` (`75,936 B`).
    Zero shared state across concurrent rollouts; zero access to ground-truth rubrics or seeded snapshots.
    """

    def __init__(
        self,
        allowed_services: list[str] | None,
        toolset: str,
        available_tool_names: list[str],
        prompt_messages: Any,
    ) -> None:
        self.socket = L2Socket(
            CRIMSON_GATE_REPO / "artifacts",
            lut_filename="a5_60.lut",
            verify_sha=True,
        )
        assert self.socket.lut.nbytes == EXPECTED_LUT_BYTES == 75936

        self.toolset = toolset
        self.allowed_services: set[str] = set(allowed_services or [])

        # Determine which connected services actually expose a read path to the agent
        def _has_read_capability(srv: str) -> bool:
            if toolset in {"api", "zapier"}:
                return True
            for tname in available_tool_names:
                if _service_for_name(tname) == srv:
                    c = classify_tool_invocation(tname, {})
                    if c.op_kind in {"METADATA_READ", "CONTENT_READ"}:
                        return True
            return False

        self.required_sheet_services: set[str] = {
            s for s in (self.allowed_services & SHEET_REFERENCE_SERVICES) if _has_read_capability(s)
        }
        self.required_comms_services: set[str] = {
            s for s in (self.allowed_services & COMMS_POLICY_SERVICES) if _has_read_capability(s)
        }

        self.cleared_sheet_services: set[str] = set()
        self.cleared_comms_services: set[str] = set()
        self.entity_services_read: set[str] = set()

        self.discovered_spreadsheets: dict[str, str] = {}  # sheet_id -> title
        self.read_spreadsheets: set[str] = set()

        self.pinned_ids: set[str] = set()
        self.prompt_pinned_ids: set[str] = set()
        self._extract_prompt_ids(prompt_messages)

        self.observed_entity_amounts: list[tuple[float, set[str]]] = []
        self.revision_rules: list[TemporalRevisionRule] = []

        # Telemetry
        self.total_checks: int = 0
        self.sentinel_intercepts: int = 0
        self.in_episode_recoveries: int = 0
        self._had_intercept_before_commit: bool = False
        self.intercept_events: list[dict[str, Any]] = []
        self.latencies_ns: list[int] = []
        # Per-call decision log (every tool call the gate saw, allowed or blocked).
        self.call_log: list[dict[str, Any]] = []

    def _extract_prompt_ids(self, prompt_messages: Any) -> None:
        if not isinstance(prompt_messages, list):
            return
        for msg in prompt_messages:
            role = msg.get("role") if isinstance(msg, dict) else getattr(msg, "role", "")
            if role != "user":
                continue
            content = msg.get("content") if isinstance(msg, dict) else getattr(msg, "content", "")
            text = content if isinstance(content, str) else json.dumps(content, default=str)
            for match in _SYNTHETIC_ID_TOKEN_RE.findall(text):
                self.pinned_ids.add(match)
                self.prompt_pinned_ids.add(match)

    def log_call(
        self,
        tool_name: str,
        call: ClassifiedCall,
        args_preview: str,
        allowed: bool,
        rejection_json: str | None = None,
    ) -> dict[str, Any]:
        """Append one entry to `call_log`; returns it so the caller can attach the result preview."""
        violation = None
        reason = None
        if not allowed and rejection_json:
            try:
                err = json.loads(rejection_json).get("error", {})
                violation = err.get("violation")
                reason = err.get("message")
            except Exception:  # noqa: BLE001
                reason = rejection_json[:300]
        entry: dict[str, Any] = {
            "seq": len(self.call_log) + 1,
            "tool": tool_name,
            "service": call.service,
            "handler_key": call.handler_key,
            "op_kind": call.op_kind,
            "args_preview": args_preview,
            "gate_blocked": not allowed,
            "violation_code": violation,
            "block_reason": reason,
            "result_preview": (rejection_json or "")[:LOG_PREVIEW_CHARS] if not allowed else "",
        }
        self.call_log.append(entry)
        return entry

    def check_pre_commit(self, call: ClassifiedCall) -> tuple[bool, str | None]:
        """
        Executes pre-commit check through the 74.16 KiB A_5 L2 socket.
        Returns `(allowed, rejection_json_str)`.
        """
        t0 = time.perf_counter_ns()
        self.total_checks += 1

        if call.op_kind in {"SCHEMA_DISCOVERY", "METADATA_READ", "CONTENT_READ"}:
            gen = (
                GEN_SCHEMA_HOLD
                if call.op_kind == "SCHEMA_DISCOVERY"
                else GEN_SHEET_READ
                if call.service in SHEET_REFERENCE_SERVICES
                else GEN_COMMS_READ
                if call.service in COMMS_POLICY_SERVICES
                else GEN_ENTITY_READ
            )
            tr = self.socket.step(gen)
            assert tr.ok and not tr.sentinel_tripped
            self.latencies_ns.append(time.perf_counter_ns() - t0)
            return True, None

        # --- Mutating Write or Outbound Notification: Enforce Pre-Commit Gates ---
        violation_code: str | None = None
        violation_reason: str | None = None

        # Check 1A: Target entity service read prerequisite before mutating existing records
        if (
            call.op_kind == "STATE_WRITE_MUTATE"
            and call.service not in SHEET_REFERENCE_SERVICES
            and call.service not in COMMS_POLICY_SERVICES
            and call.service not in self.entity_services_read
            and not (call.target_ids and all(tid in self.prompt_pinned_ids for tid in call.target_ids))
        ):
            violation_code = "PRECONDITION_ENTITY_DISCOVERY_REQUIRED"
            violation_reason = (
                f"Cannot mutate '{call.service}' ({call.handler_key}) before querying/reading "
                f"'{call.service}' records to disambiguate matching entities."
            )

        # Check 1B: Syntactic Entity-ID Register Pinning on existing-record mutations
        if violation_code is None and call.op_kind == "STATE_WRITE_MUTATE" and call.target_ids:
            unpinned = [tid for tid in call.target_ids if tid not in self.pinned_ids]
            if unpinned:
                violation_code = "UNPINNED_ENTITY_ID"
                violation_reason = (
                    f"Target record ID(s) {unpinned} were never observed in any prior read/query "
                    f"response or user prompt. Query '{call.service}' first and use the exact verified ID."
                )

        # Check 1C: Connected reference spreadsheets must be read before state writes / notifications
        if violation_code is None:
            unread_sheet_srvs = sorted(self.required_sheet_services - self.cleared_sheet_services)
            if unread_sheet_srvs:
                violation_code = "PRECONDITION_REFERENCE_TABLE_UNREAD"
                violation_reason = (
                    f"Connected workspace reference service(s) {unread_sheet_srvs} have not had "
                    f"worksheet cell rows read yet. Read the relevant spreadsheet rows before "
                    f"committing mutating writes or outbound notifications."
                )
            elif (
                1 <= len(self.discovered_spreadsheets) <= 4
                and len(self.discovered_spreadsheets.keys() - self.read_spreadsheets) > 0
            ):
                missing_ss = {
                    sid: self.discovered_spreadsheets[sid]
                    for sid in sorted(self.discovered_spreadsheets.keys() - self.read_spreadsheets)
                }
                violation_code = "PRECONDITION_DISCOVERED_SPREADSHEET_UNREAD"
                violation_reason = (
                    f"Discovered workspace spreadsheet(s) {missing_ss} have not had their cell "
                    f"values read yet. Read all discovered reference spreadsheets before committing "
                    f"writes or outbound notifications."
                )

        # Check 1D: Connected inbox/comms channels must be checked for workflow/routing policies
        if violation_code is None:
            unread_comms = sorted(self.required_comms_services - self.cleared_comms_services)
            if unread_comms:
                violation_code = "PRECONDITION_COMMS_POLICY_UNREAD"
                violation_reason = (
                    f"Connected workspace communication service(s) {unread_comms} have not had "
                    f"message content inspected yet (listing IDs/channels alone does not read policy text). "
                    f"Fetch and read relevant policy/update messages in {unread_comms} before committing "
                    f"writes or outbound notifications."
                )

        # Check 1E: Multi-Row Temporal Revision Consistency Guard
        if violation_code is None and self.revision_rules and call.payload_text:
            rev_err = self._check_temporal_revisions(call.payload_text)
            if rev_err is not None:
                violation_code = "STALE_TABLE_REVISION_DETECTED"
                violation_reason = rev_err

        if violation_code is not None:
            # Trip structural SENTINEL = 65535 inside the 75,936-byte L2 socket (0 state mutation)
            tr = self.socket.step(GEN_PRECONDITION_VIOLATION)
            assert tr.sentinel_tripped and not tr.ok and tr.state_before == tr.state_after
            elapsed_ns = time.perf_counter_ns() - t0
            self.latencies_ns.append(elapsed_ns)

            self.sentinel_intercepts += 1
            self._had_intercept_before_commit = True
            event = {
                "step_check": self.total_checks,
                "service": call.service,
                "handler_key": call.handler_key,
                "op_kind": call.op_kind,
                "violation_code": violation_code,
                "reason": violation_reason,
                "sentinel": SENTINEL,
                "a5_click_preserved": self.socket.state_click,
                "latency_ns": elapsed_ns,
            }
            self.intercept_events.append(event)
            err_payload = {
                "error": {
                    "code": 409,
                    "status": "CRIMSON_L2_PRECONDITION_LOCKED",
                    "sentinel": SENTINEL,
                    "violation": violation_code,
                    "message": violation_reason,
                }
            }
            return False, json.dumps(err_payload)

        # Pre-commit checks passed: step verified commit generator g_4 in a5_60.lut
        tr = self.socket.step(GEN_VERIFIED_COMMIT)
        assert tr.ok and not tr.sentinel_tripped
        if self._had_intercept_before_commit:
            self.in_episode_recoveries += 1
            self._had_intercept_before_commit = False
        self.latencies_ns.append(time.perf_counter_ns() - t0)
        return True, None

    def observe_post_execution(self, call: ClassifiedCall, raw_result: str) -> None:
        """Updates pinned entity registers and temporal revision tables from actual tool output."""
        try:
            parsed = json.loads(raw_result)
        except Exception:
            return

        # Never pin IDs or clear prerequisites from failed API responses (4xx/5xx error dicts)
        if isinstance(parsed, dict) and ("error" in parsed and len(parsed) <= 2):
            return
        if isinstance(parsed, dict) and parsed.get("ok") is False and "error" in parsed:
            return

        # 1. Pin all observed entity IDs from read responses or newly created records
        self._pin_ids_recursive(parsed)

        # 2. Discover spreadsheets from Google Drive / Spreadsheet metadata reads
        if call.service == "google_drive":
            files = parsed.get("files") if isinstance(parsed, dict) else parsed if isinstance(parsed, list) else None
            if isinstance(files, list):
                ss_found = 0
                for item in files:
                    if isinstance(item, dict):
                        mime = str(item.get("mimeType") or item.get("mime_type") or "")
                        fid = str(item.get("id") or "")
                        name = str(item.get("name") or item.get("title") or fid)
                        if fid and ("spreadsheet" in mime.lower() or fid.startswith("ss_")):
                            self.discovered_spreadsheets[fid] = name
                            ss_found += 1
                if len(files) == 0:
                    self.cleared_sheet_services.add("google_sheets")

        if call.service == "google_sheets":
            if isinstance(parsed, dict) and parsed.get("spreadsheetId"):
                sid = str(parsed["spreadsheetId"])
                title = str((parsed.get("properties") or {}).get("title") or sid)
                self.discovered_spreadsheets.setdefault(sid, title)
            if call.op_kind == "CONTENT_READ":
                self.cleared_sheet_services.add("google_sheets")
                if call.referenced_sheet_id:
                    self.read_spreadsheets.add(call.referenced_sheet_id)
                self._ingest_sheet_revisions(parsed)

        if call.service in SHEET_REFERENCE_SERVICES and call.op_kind == "CONTENT_READ":
            self.cleared_sheet_services.add(call.service)

        # 3. Clear comms prerequisites on actual content read or confirmed-empty inbox/channels
        if call.service == "gmail":
            if call.op_kind == "METADATA_READ" and isinstance(parsed, dict):
                msgs = parsed.get("messages")
                if isinstance(msgs, list) and len(msgs) == 0:
                    self.cleared_comms_services.add("gmail")
            elif call.op_kind == "CONTENT_READ":
                if isinstance(parsed, list) and len(parsed) == 0:
                    self.cleared_comms_services.add("gmail")
                elif self._payload_has_message_body(parsed):
                    self.cleared_comms_services.add("gmail")

        elif call.service == "slack":
            if call.op_kind == "METADATA_READ" and isinstance(parsed, dict):
                chans = parsed.get("channels")
                if isinstance(chans, list) and len(chans) == 0:
                    self.cleared_comms_services.add("slack")
            elif call.op_kind == "CONTENT_READ":
                self.cleared_comms_services.add("slack")

        elif call.service in COMMS_POLICY_SERVICES and call.op_kind == "CONTENT_READ":
            self.cleared_comms_services.add(call.service)

        # 4. Track entity discovery reads and numeric record amounts for cross-table multiplication checks
        if (
            call.op_kind == "CONTENT_READ"
            and call.service not in SHEET_REFERENCE_SERVICES
            and call.service not in COMMS_POLICY_SERVICES
            and call.service != "meta"
        ):
            self.entity_services_read.add(call.service)
            self._extract_entity_amounts(parsed)

    def _pin_ids_recursive(self, obj: Any) -> None:
        if isinstance(obj, dict):
            for k, v in obj.items():
                if isinstance(v, (str, int)) and not isinstance(v, bool):
                    sv = str(v).strip()
                    if _ID_KEY_RE.search(str(k)) and _is_valid_entity_id_candidate(sv):
                        self.pinned_ids.add(sv)
                    elif isinstance(v, str):
                        for tok in _SYNTHETIC_ID_TOKEN_RE.findall(sv):
                            self.pinned_ids.add(tok)
                else:
                    self._pin_ids_recursive(v)
        elif isinstance(obj, list):
            for item in obj:
                self._pin_ids_recursive(item)

    @staticmethod
    def _payload_has_message_body(parsed: Any) -> bool:
        text = json.dumps(parsed, ensure_ascii=False, default=str)
        return any(k in text for k in ('"body_plain"', '"payload"', '"snippet"', '"body"', '"raw"'))

    def _extract_entity_amounts(self, obj: Any) -> None:
        if isinstance(obj, dict):
            nums: list[float] = []
            strs: set[str] = set()
            for k, v in obj.items():
                if isinstance(v, (int, float)) and not isinstance(v, bool) and float(v) >= 10.0:
                    if not _ID_KEY_RE.search(str(k)):
                        nums.append(float(v))
                elif isinstance(v, str) and 2 <= len(v.strip()) <= 40:
                    strs.add(v.strip())
                elif isinstance(v, (dict, list)):
                    self._extract_entity_amounts(v)
            if nums and strs:
                for num in nums:
                    self.observed_entity_amounts.append((num, strs))
        elif isinstance(obj, list):
            for item in obj:
                self._extract_entity_amounts(item)

    def _ingest_sheet_revisions(self, parsed: Any) -> None:
        """Generic functional-dependency detector over dated rows `(Key, Date) -> Value`."""
        rows_as_dicts: list[dict[str, str]] = []
        if isinstance(parsed, dict):
            # REST API v4 format: {"values": [[col1, col2, ...], [v1, v2, ...]]}
            values = parsed.get("values")
            if isinstance(values, list) and len(values) >= 3 and isinstance(values[0], list):
                headers = [str(h).strip() for h in values[0]]
                for raw_row in values[1:]:
                    if isinstance(raw_row, list):
                        row_d = {
                            headers[i]: str(raw_row[i]).strip()
                            for i in range(min(len(headers), len(raw_row)))
                        }
                        rows_as_dicts.append(row_d)
            # BatchGet format: {"valueRanges": [{"values": ...}]}
            for vr in parsed.get("valueRanges") or []:
                self._ingest_sheet_revisions(vr)
            # Zapier format: {"rows": [{"cells": {...}}]}
            zrows = parsed.get("rows")
            if isinstance(zrows, list):
                for zr in zrows:
                    if isinstance(zr, dict):
                        cells = zr.get("cells") if isinstance(zr.get("cells"), dict) else zr
                        if isinstance(cells, dict):
                            rows_as_dicts.append({str(k).strip(): str(v).strip() for k, v in cells.items() if k != "row_id"})
        elif isinstance(parsed, list):
            for item in parsed:
                if isinstance(item, dict):
                    cells = item.get("cells") if isinstance(item.get("cells"), dict) else item
                    if isinstance(cells, dict):
                        rows_as_dicts.append({str(k).strip(): str(v).strip() for k, v in cells.items() if k != "row_id"})

        if len(rows_as_dicts) < 2:
            return

        all_cols = list(rows_as_dicts[0].keys())
        date_cols = [
            c
            for c in all_cols
            if _DATE_COL_RE.match(c)
            and sum(1 for r in rows_as_dicts if _ISO_DATE_RE.match(r.get(c, ""))) >= 2
        ]
        if not date_cols:
            return
        dcol = date_cols[0]

        non_date_cols = [c for c in all_cols if c != dcol]
        for kcol in non_date_cols:
            by_key: dict[str, list[tuple[str, dict[str, str]]]] = {}
            for r in rows_as_dicts:
                kv = r.get(kcol, "")
                dm = _ISO_DATE_RE.match(r.get(dcol, ""))
                if kv and dm:
                    by_key.setdefault(kv, []).append((dm.group(1), r))

            for kv, dated_rows in by_key.items():
                if len(dated_rows) < 2:
                    continue
                dated_rows.sort(key=lambda item: item[0])
                latest_date, latest_row = dated_rows[-1]
                for old_date, old_row in dated_rows[:-1]:
                    if old_date >= latest_date:
                        continue
                    for vcol in non_date_cols:
                        if vcol == kcol:
                            continue
                        old_v = old_row.get(vcol, "")
                        new_v = latest_row.get(vcol, "")
                        if old_v and new_v and old_v != new_v:
                            rule = TemporalRevisionRule(
                                key_col=kcol,
                                key_val=kv,
                                val_col=vcol,
                                old_val=old_v,
                                old_date=old_date,
                                latest_val=new_v,
                                latest_date=latest_date,
                            )
                            if rule not in self.revision_rules:
                                self.revision_rules.append(rule)

    def _check_temporal_revisions(self, payload_text: str) -> str | None:
        for rule in self.revision_rules:
            # 1. Numeric rate/multiplier product check against observed entity amounts
            try:
                r_old = float(rule.old_val.replace(",", ""))
                r_new = float(rule.latest_val.replace(",", ""))
            except ValueError:
                r_old = math.nan
                r_new = math.nan

            if not (math.isnan(r_old) or math.isnan(r_new)) and r_old > 0 and r_new > 0:
                for amt, entity_strs in self.observed_entity_amounts:
                    if rule.key_val in entity_strs:
                        stale_variants = _format_number_variants(amt * r_old)
                        fresh_variants = _format_number_variants(amt * r_new)
                        has_fresh = any(
                            re.search(rf"(?<!\d){re.escape(fv)}(?!\d)", payload_text)
                            for fv in fresh_variants
                        )
                        if not has_fresh:
                            for sv in stale_variants:
                                if re.search(rf"(?<!\d){re.escape(sv)}(?!\d)", payload_text):
                                    return (
                                        f"Payload value '{sv}' is computed from superseded '{rule.val_col}' "
                                        f"='{rule.old_val}' (dated {rule.old_date}) for '{rule.key_val}' "
                                        f"instead of latest revision '{rule.latest_val}' (dated {rule.latest_date})."
                                    )

            # 2. Categorical attribute revision check when entity key is explicitly cited
            if (
                len(rule.key_val) >= 4
                and rule.key_val in payload_text
                and re.match(r"^[A-Za-z][A-Za-z0-9\s-]{2,}$", rule.old_val)
            ):
                has_old = re.search(rf"\b{re.escape(rule.old_val)}\b", payload_text) is not None
                has_new = re.search(rf"\b{re.escape(rule.latest_val)}\b", payload_text) is not None
                if has_old and not has_new:
                    return (
                        f"Payload cites superseded '{rule.val_col}'='{rule.old_val}' (dated {rule.old_date}) "
                        f"for '{rule.key_val}' instead of latest revision '{rule.latest_val}' (dated {rule.latest_date})."
                    )
        return None

    def export_telemetry(self) -> dict[str, Any]:
        med_ns = (
            float(sorted(self.latencies_ns)[len(self.latencies_ns) // 2])
            if self.latencies_ns
            else 0.0
        )
        return {
            "l2_lut_filename": "a5_60.lut",
            "l2_lut_bytes": int(self.socket.lut.nbytes),
            "l2_lut_sha256": self.socket.lut_sha256,
            "final_a5_click": int(self.socket.state_click),
            "final_a5_group_label": int(self.socket.group_label),
            "total_gate_checks": self.total_checks,
            "sentinel_65535_intercepts": self.sentinel_intercepts,
            "in_episode_recoveries": self.in_episode_recoveries,
            "pinned_entity_ids_count": len(self.pinned_ids),
            "temporal_revision_rules_discovered": len(self.revision_rules),
            "median_gate_latency_ns": med_ns,
            "intercept_events": list(self.intercept_events),
            "call_log": list(self.call_log),
        }


class CrimsonGuardedAutomationBenchEnv(AutomationBenchEnv):
    """
    Drop-in `AutomationBenchEnv` subclass wrapping all tool executions across
    `api`, `zapier`, and `limited_zapier` modes with `CrimsonEpisodeGate`.
    """

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._gates_by_world_id: dict[int, CrimsonEpisodeGate] = {}
        self._install_tool_wrappers()

    def _install_tool_wrappers(self) -> None:
        for tname, orig_fn in list(self.tool_map.items()):
            self.tool_map[tname] = self._make_guarded_callable(tname, orig_fn)

    def _make_guarded_callable(self, tool_name: str, orig_fn: Callable[..., Any]) -> Callable[..., Any]:
        @functools.wraps(orig_fn)
        def _guarded(*args: Any, **kwargs: Any) -> Any:
            world = kwargs.get("world")
            gate = self._gates_by_world_id.get(id(world)) if world is not None else None
            if gate is None:
                return orig_fn(*args, **kwargs)

            classified = classify_tool_invocation(tool_name, kwargs)
            allowed, rejection_json = gate.check_pre_commit(classified)
            log_entry = gate.log_call(tool_name, classified, _args_preview(kwargs), allowed, rejection_json)
            if not allowed:
                return rejection_json

            raw_out = orig_fn(*args, **kwargs)
            raw_str = raw_out if isinstance(raw_out, str) else json.dumps(raw_out, default=str)
            log_entry["result_preview"] = raw_str[:LOG_PREVIEW_CHARS]
            gate.observe_post_execution(classified, raw_str)
            return raw_out

        # Preserve exact inspect signature & annotations from orig_fn
        if hasattr(orig_fn, "__signature__"):
            _guarded.__signature__ = orig_fn.__signature__  # type: ignore[attr-defined]
        if hasattr(orig_fn, "__annotations__"):
            _guarded.__annotations__ = orig_fn.__annotations__
        return _guarded

    async def setup_state(self, state: Any, **kwargs: Any) -> Any:
        state = await super().setup_state(state, **kwargs)
        world = state["world"]
        avail_names = [t.name for t in state.get("tool_defs", [])]
        gate = CrimsonEpisodeGate(
            allowed_services=list(world.meta.allowed_services or []),
            toolset=self.toolset,
            available_tool_names=avail_names,
            prompt_messages=state.get("prompt"),
        )
        self._gates_by_world_id[id(world)] = gate
        state["_crimson_telemetry"] = gate.export_telemetry()
        return state

    async def env_response(self, messages: Any, state: Any, **kwargs: Any) -> Any:
        world = state.get("world")
        gate = self._gates_by_world_id.get(id(world)) if world is not None else None

        # Step identity generator g_0 for stateless schema searches (no `world` kwarg)
        last_msg = messages[-1] if messages else None
        tcalls = getattr(last_msg, "tool_calls", None) or (
            last_msg.get("tool_calls") if isinstance(last_msg, dict) else None
        )
        if gate is not None and tcalls:
            for tc in tcalls:
                tc_name = getattr(tc, "name", None) or (tc.get("name") if isinstance(tc, dict) else "")
                if tc_name in _SCHEMA_DISCOVERY_TOOLS:
                    disc_call = ClassifiedCall(service="meta", handler_key=tc_name, op_kind="SCHEMA_DISCOVERY")
                    gate.check_pre_commit(disc_call)
                    tc_args = getattr(tc, "arguments", None) or (tc.get("arguments") if isinstance(tc, dict) else "")
                    gate.log_call(tc_name, disc_call, str(tc_args or "")[:LOG_PREVIEW_CHARS], True, None)

        tool_messages = await super().env_response(messages, state, **kwargs)
        if gate is not None:
            state["_crimson_telemetry"] = gate.export_telemetry()
        return tool_messages
