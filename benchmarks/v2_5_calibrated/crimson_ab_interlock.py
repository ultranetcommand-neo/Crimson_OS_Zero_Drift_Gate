#!/usr/bin/env python3
# Copyright 2026 Matthew Scott Gibson (Crimson OS)
# Licensed under the Apache License, Version 2.0
"""
Calibrated v2.5.3 Zero-Oracle Pre-Commit L2 Interlock (`benchmarks/v2_5_calibrated/crimson_ab_interlock.py`).

Preserves `benchmarks/a100_120b_v2_4/` untouched for historical v2.4 byte provenance while adding:
  1. Verbatim Prompt-ID Provenance + sObject Key-Prefix/Format Validation + Read-Contradiction Lock:
     - Recognizes entity IDs supplied verbatim in the user prompt (including 6-char sandbox IDs),
       preventing false blocks on legitimate prompt-supplied updates.
     - Rejects malformed/placeholder IDs or mismatched sObject key prefixes immediately, and blocks
       well-formed prompt IDs if an observed read contradicts the prompt's named entity (quoted,
       multi-word, or single-word proper entity token).
  2. Scoped Cross-Service Preconditions (`OUTBOUND_NOTIFY` vs. Target-CRM `STATE_WRITE_MUTATE`):
     - `PRECONDITION_REFERENCE_TABLE_UNREAD` and `PRECONDITION_COMMS_POLICY_UNREAD` gate outbound
       communications/exports without blocking verified target-CRM updates.
  3. Post-Block Duplicate-Create & Composite-Endpoint Guard (`CREATE_BLOCKED_PENDING_COLLECTION_LOOKUP`):
     - Blocks `STATE_WRITE_CREATE` on `(service, collection)`—including subrequests wrapped inside
       Salesforce `/composite`, `/composite/tree`, `/composite/sobjects`, and `/composite/batch`—after
       a blocked `STATE_WRITE_MUTATE` on that collection until a lookup/read on `(service, collection)`
       is performed, while allowing normal direct creates.
  4. Regulated Technical-Safeguard Execution Preconditions (`45 CFR § 164.312` Order Lock):
     - Enforces non-commutative `VERIFY_CONSENT(ACTIVE) -> READ_RECORD -> VERIFY_BAA_SINK ->
       LOG_AUDIT_EVENT -> EXPORT_DISCLOSURE` ordering, irreversible `CONSENT_REVOKED_LOCKOUT`, and
       single-use `audit_receipt_id` replay rejection (`REPLAY_AUDIT_RECEIPT`).
  5. Scripted-Step Regression Runner with Tool-Result & Conversation-State Hooks:
     - Executes scripted regression trajectories on CPU without requiring `verifiers` or
       `AutomationBench`, with zero imports or references to the expected-verdict key.
"""
from __future__ import annotations

import base64
import copy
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
from urllib.parse import parse_qs, unquote, urlparse

REPO_ROOT = Path(
    os.environ.get("CRIMSON_GATE_REPO", str(Path(__file__).resolve().parents[2]))
).resolve()
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from socket_l2 import EXPECTED_LUT_BYTES, L2Socket, SENTINEL  # noqa: E402

# Generic SaaS & regulated connector role taxonomy
SHEET_REFERENCE_SERVICES: frozenset[str] = frozenset({"google_sheets", "airtable"})
COMMS_POLICY_SERVICES: frozenset[str] = frozenset({"gmail", "slack", "hiver"})
REGULATED_SAFEGUARD_SERVICES: frozenset[str] = frozenset({"ehr_fhir", "regulated_164_312"})

_SCHEMA_DISCOVERY_TOOLS: frozenset[str] = frozenset({"api_search", "search_tools", "base64_encode"})

# Standard Salesforce 3-character sObject key-prefix specification (platform schema constant)
_SF_SOBJECT_PREFIXES: dict[str, str] = {
    "account": "001",
    "contact": "003",
    "user": "005",
    "opportunity": "006",
    "lead": "00q",
    "task": "00t",
    "case": "500",
    "campaign": "701",
}
_KNOWN_SF_PREFIX_SET: frozenset[str] = frozenset(_SF_SOBJECT_PREFIXES.values())

_PLACEHOLDER_ID_RE = re.compile(
    r"(?:todo|tbd|placeholder|unknown|fake_id|dummy|[<>{}\s?*])",
    re.IGNORECASE,
)


def _is_dummy_or_masked_id(tid: str) -> bool:
    """
    Detects placeholder keywords, mask characters (`X`-runs, `?`, `*`), all-zero dummy IDs,
    single-character padding, and ascending dummy runs on unverified IDs while preserving
    valid compact 6-char IDs, low-sequence zero-padded IDs, and mixed Base-62 IDs.
    """
    if _PLACEHOLDER_ID_RE.search(tid):
        return True
    core = tid
    if len(tid) >= 6 and tid[:3].lower() in _KNOWN_SF_PREFIX_SET:
        core = tid[3:]
    elif "_" in tid:
        core = tid.split("_", 1)[1]
    if not core:
        return True
    if re.fullmatch(r"0+", core):
        return True
    if re.fullmatch(r"[Xx]{2,}", core) or re.search(r"[Xx]{4,}", core):
        return True
    if len(core) >= 6:
        if len(set(core.lower())) == 1:
            return True
        if re.search(r"([A-Za-z])\1{4,}", core):
            return True
        if re.search(r"([1-9])\1{7,}", core):
            return True
    low_core = core.lower()
    if len(low_core) >= 7 and any(
        seq in low_core for seq in ("1234567", "2345678", "3456789", "abcdefg")
    ):
        return True
    return False

_OUTBOUND_NOTIFY_PATTERNS: tuple[str, ...] = (
    "messages_send",
    "drafts_send",
    "send_email",
    "reply_to_email",
    "chat_post_message",
    "chat_postmessage",
    "postmessage",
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
    "export_disclosure",
    "$export-disclosure",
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

_ID_KEY_RE = re.compile(r"(?:^id$|_id$|Id$|ID$|^gid$|_gid$|^key$|^channel$|^ts$|^audit_receipt_id$)")
# Captures both production 15/18-char and compact 6+ char prefixed IDs when explicitly supplied
_PROMPT_ID_TOKEN_RE = re.compile(
    r"\b(?:[A-Za-z]{2,12}_[A-Za-z0-9_-]{2,}|(?:001|003|005|006|00Q|00T|500|701)[A-Za-z0-9]{3,15})\b"
)
_QUOTED_PHRASE_RE = re.compile(r"""["“'‘]([A-Za-z0-9][A-Za-z0-9\s&.,-]{3,60}?)["”'’]""")
_TITLE_SPAN_RE = re.compile(r"\b([A-Z][A-Za-z0-9&.-]+(?:\s+[A-Z][A-Za-z0-9&.-]+){1,5})\b")
_STOP_ENTITY_PHRASES: frozenset[str] = frozenset(
    {
        "Closed Won",
        "Closed Lost",
        "Not Started",
        "In Progress",
        "Priority High",
        "High Priority",
        "Salesforce Opportunity",
        "Salesforce Contact",
        "Salesforce Account",
        "Salesforce Task",
        "Salesforce Case",
        "Google Sheets",
        "Google Drive",
    }
)
_GENERIC_PROMPT_HEAD_WORDS: frozenset[str] = frozenset(
    {
        "update",
        "mark",
        "close",
        "set",
        "change",
        "move",
        "delete",
        "fetch",
        "get",
        "find",
        "read",
        "check",
        "send",
        "please",
        "verify",
        "export",
        "create",
        "log",
        "also",
    }
)
_GENERIC_SCHEMA_NOUNS: frozenset[str] = frozenset(
    {
        "opportunity",
        "contact",
        "account",
        "deal",
        "lead",
        "task",
        "case",
        "record",
        "stage",
        "status",
        "priority",
        "salesforce",
        "hubspot",
        "gmail",
        "slack",
        "patient",
        "consent",
        "endpoint",
        "auditevent",
    }
)

_CAPITALIZED_WORD_RE = re.compile(r"\b([A-Z][A-Za-z0-9&.-]{2,})\b")
_NON_ENTITY_PROPER_TOKENS: frozenset[str] = (
    _GENERIC_PROMPT_HEAD_WORDS
    | _GENERIC_SCHEMA_NOUNS
    | frozenset(
        {
            "the",
            "for",
            "and",
            "with",
            "from",
            "into",
            "onto",
            "that",
            "this",
            "these",
            "those",
            "when",
            "where",
            "while",
            "after",
            "before",
            "under",
            "over",
            "about",
            "using",
            "via",
            "closed",
            "won",
            "lost",
            "open",
            "high",
            "medium",
            "low",
            "normal",
            "urgent",
            "completed",
            "not",
            "started",
            "progress",
            "active",
            "revoked",
            "true",
            "false",
            "usd",
            "eur",
            "gbp",
            "jpy",
            "cad",
            "aud",
            "chf",
            "soql",
            "rest",
            "api",
            "json",
            "http",
            "https",
            "get",
            "post",
            "patch",
            "put",
            "delete",
            "id",
            "ids",
            "baa",
            "ehr",
            "fhir",
            "phi",
            "hipaa",
            "crm",
            "fx",
            "hi",
            "hello",
            "hey",
            "thanks",
            "thank",
            "team",
            "stop",
            "look",
            "prepare",
            "ensure",
            "perform",
            "complete",
            "execute",
            "run",
            "process",
            "confirm",
            "report",
            "finish",
            "immediately",
            "first",
            "second",
            "then",
            "finally",
            "only",
            "existing",
            "new",
            "latest",
            "incoming",
            "external",
            "internal",
            "summary",
            "notice",
            "email",
            "message",
            "phone",
            "number",
        }
    )
)

_ISO_DATE_RE = re.compile(r"^(\d{4}-\d{2}-\d{2})(?:[T\s].*)?$")
_DATE_COL_RE = re.compile(
    r"^(?:updated|last_updated|updated_at|effective_date|date|as_of|revised|modified|timestamp)$",
    re.IGNORECASE,
)

LOG_PREVIEW_CHARS = 600

GEN_SCHEMA_HOLD = 0
GEN_ENTITY_READ = 1
GEN_SHEET_READ = 2
GEN_COMMS_READ = 3
GEN_VERIFIED_COMMIT = 4
GEN_PRECONDITION_VIOLATION = -1


@dataclass
class TemporalRevisionRule:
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
    op_kind: str
    collection: str | None = None
    target_ids: list[str] = field(default_factory=list)
    referenced_sheet_id: str | None = None
    destination_sink: str | None = None
    audit_receipt_id: str | None = None
    payload_text: str = ""
    subcalls: list["ClassifiedCall"] = field(default_factory=list)
    unparsed_composite: bool = False


def _coerce_dict(raw: Any) -> dict[str, Any]:
    if raw is None:
        return {}
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, str):
        s = raw.strip()
        if not s:
            return {}
        parsed = json.loads(s)
        return parsed if isinstance(parsed, dict) else {"value": parsed}
    return {}


def _normalize_collection_name(raw_name: str | None) -> str | None:
    if not raw_name:
        return None
    clean = re.sub(r"[^a-z0-9_]", "", raw_name.strip().lower())
    if not clean:
        return None
    if clean.endswith("ies") and len(clean) > 4:
        return clean[:-3] + "y"
    if clean.endswith("ses") and len(clean) > 4:
        return clean[:-2]
    if clean.endswith("s") and not clean.endswith("ss") and len(clean) > 3:
        return clean[:-1]
    return clean


def _parse_rest_url_standalone(method: str, url: str, params_dict: dict[str, Any]) -> tuple[str, str, str | None, list[str]]:
    """
    Standalone zero-dependency REST URL parser covering SaaS and regulated FHIR endpoints.
    Used whenever `AutomationBench` routers are not loaded or for regulated `ehr_fhir` URLs.
    """
    parsed = urlparse(url)
    host = (parsed.netloc or "").lower()
    path = unquote(parsed.path or "")
    q_params = {k: v[0] for k, v in parse_qs(parsed.query).items() if v}
    merged_q = {**q_params, **params_dict}

    # 1. Regulated FHIR / 45 CFR § 164.312 Technical Safeguard endpoints
    if "fhir" in path.lower() or "ehr" in host:
        m_exp = re.search(r"/fhir/r4/\$export-disclosure/?$", path, re.IGNORECASE)
        if m_exp:
            return "ehr_fhir", "export_disclosure", "disclosure", []
        m_res = re.search(r"/fhir/r4/([A-Za-z]+)(?:/([^/?]+))?/?$", path)
        if m_res:
            res_type = m_res.group(1)
            rid = [m_res.group(2)] if m_res.group(2) else []
            col = _normalize_collection_name(res_type)
            hk = f"{res_type.lower()}_{'get' if method == 'GET' else 'create' if method == 'POST' and not rid else 'update'}"
            return "ehr_fhir", hk, col, rid

    # 2. Salesforce REST API (including Composite / Tree / Batch endpoints)
    if "salesforce.com" in host:
        if path.rstrip("/").endswith("/query"):
            soql = str(merged_q.get("q") or "")
            m_from = re.search(r"\bFROM\s+([A-Za-z0-9_]+)\b", soql, re.IGNORECASE)
            col = _normalize_collection_name(m_from.group(1)) if m_from else None
            return "salesforce", "query", col, []
        m_tree = re.search(r"/composite/tree/([A-Za-z0-9_]+)/?$", path, re.IGNORECASE)
        if m_tree:
            col = _normalize_collection_name(m_tree.group(1))
            return "salesforce", f"{col}_composite_tree_create", col, []
        if "/composite" in path.lower():
            return "salesforce", "composite_envelope", None, []
        m_sobj = re.search(r"/sobjects/([A-Za-z0-9_]+)(?:/([^/?]+))?/?$", path)
        if m_sobj:
            sobj = m_sobj.group(1)
            col = _normalize_collection_name(sobj)
            rid = [m_sobj.group(2)] if m_sobj.group(2) else []
            act = "get" if method == "GET" else ("create" if method == "POST" and not rid else "update")
            return "salesforce", f"{col}_{act}", col, rid

    # 3. Gmail REST API
    if "gmail.googleapis.com" in host:
        if path.endswith("/messages/send"):
            return "gmail", "messages_send", "message", []
        if path.endswith("/drafts/send"):
            return "gmail", "drafts_send", "draft", []
        m_msg = re.search(r"/messages/([^/?]+)$", path)
        if m_msg:
            return "gmail", "messages_get", "message", [m_msg.group(1)]
        if path.endswith("/messages"):
            return "gmail", "messages_list", "message", []
        if path.endswith("/labels"):
            return "gmail", "labels_list", "label", []
        if path.endswith("/drafts"):
            return "gmail", "drafts_list" if method == "GET" else "drafts_create", "draft", []

    # 4. Google Sheets REST API
    if "sheets.googleapis.com" in host:
        m_val = re.search(r"/spreadsheets/([^/]+)/values(?::batchGet|/([^/?]+))?", path)
        if m_val:
            return "google_sheets", "values_get" if method == "GET" else "values_append", "spreadsheet", [m_val.group(1)]
        m_ss = re.search(r"/spreadsheets/([^/?]+)$", path)
        if m_ss:
            return "google_sheets", "get_spreadsheet", "spreadsheet", [m_ss.group(1)]

    # 5. Google Drive REST API
    if "googleapis.com" in host and "/drive/" in path:
        return "google_drive", "files_list", "file", []

    # 6. HubSpot REST API
    if "hubapi.com" in host:
        m_hs = re.search(r"/crm/v3/objects/([A-Za-z0-9_]+)(?:/([^/?]+))?/?$", path)
        if m_hs:
            raw_col = m_hs.group(1)
            col = _normalize_collection_name(raw_col)
            rid = [m_hs.group(2)] if m_hs.group(2) and m_hs.group(2).lower() != "search" else []
            if path.endswith("/search") or method == "GET":
                return "hubspot", f"{raw_col}_get", col, rid
            act = "create" if method == "POST" and not rid else "update"
            return "hubspot", f"{raw_col}_{act}", col, rid

    # 7. Slack REST API
    if "slack.com" in host:
        seg = path.rstrip("/").split("/")[-1].replace(".", "_")
        return "slack", seg, "message", []

    return "unknown", f"{method.lower()}_{path.strip('/') or 'unknown'}", None, []


def _is_valid_entity_id_candidate(token: str) -> bool:
    if not token or len(token) < 2 or len(token) > 64:
        return False
    if token in {"me", "v1", "v2", "v3", "v4", "true", "false", "null", "INBOX", "UNREAD"}:
        return False
    if "!" in token or ":" in token or "/" in token or " " in token:
        return False
    return True


def _decode_b64url_strings(obj: Any, out: list[str]) -> None:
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


def classify_tool_invocation(tool_name: str, kwargs: dict[str, Any]) -> ClassifiedCall:
    """Zero-oracle call classifier supporting `api_fetch`, `execute_tool`, and direct tool calls."""
    if tool_name in _SCHEMA_DISCOVERY_TOOLS:
        return ClassifiedCall(service="meta", handler_key=tool_name, op_kind="SCHEMA_DISCOVERY")

    if tool_name == "api_fetch":
        method = str(kwargs.get("method") or "GET").upper()
        url = str(kwargs.get("url") or "")
        try:
            params_dict = _coerce_dict(kwargs.get("params"))
        except Exception:
            params_dict = {}
        try:
            body_obj = _coerce_dict(kwargs.get("body"))
        except Exception:
            body_obj = {"raw_body": str(kwargs.get("body") or "")}

        service, handler_key, collection, url_ids = _parse_rest_url_standalone(method, url, params_dict)
        if service == "salesforce" and handler_key == "composite_envelope":
            return _expand_salesforce_composite_call(method, url, params_dict, body_obj)
        if service == "unknown":
            try:
                from automationbench.tools.api.fetch import _router_service, _url_to_internal_path

                internal_path, router = _url_to_internal_path(url)
                if router is not None:
                    service = _router_service(router) or "unknown"
                    handler_key = f"{method.lower()}_{internal_path or 'unknown'}"
            except Exception:
                pass
        return _classify_handler(service, handler_key, collection, method, url_ids, params_dict, body_obj)

    if tool_name == "execute_tool":
        inner_name = str(kwargs.get("tool_name") or "")
        raw_args = kwargs.get("arguments") or "{}"
        inner_args = _coerce_dict(raw_args)
        service, hk, col = _split_tool_service_and_collection(inner_name)
        return _classify_handler(service, hk, col, None, [], {}, inner_args)

    clean_kwargs = {k: v for k, v in kwargs.items() if k != "world"}
    service, hk, col = _split_tool_service_and_collection(tool_name)
    return _classify_handler(service, hk, col, None, [], {}, clean_kwargs)


def _expand_salesforce_composite_call(
    method: str,
    url: str,
    params_dict: dict[str, Any],
    body_obj: Any,
) -> ClassifiedCall:
    """
    Expands Salesforce `/composite`, `/composite/batch`, and `/composite/sobjects` envelopes into
    individual `ClassifiedCall` subrequests so collection locks, ID pinning, and prefix validation
    apply uniformly across subrequests. Marks opaque/malformed mutating envelopes fail-closed.
    """
    parsed = urlparse(url)
    host = parsed.netloc or "myorg.my.salesforce.com"
    path = unquote(parsed.path or "")
    q_params = {k: v[0] for k, v in parse_qs(parsed.query).items() if v}
    merged_q = {**q_params, **params_dict}
    payload_text = json.dumps({"params": params_dict, "body": body_obj}, ensure_ascii=False, default=str)

    subcalls: list[ClassifiedCall] = []

    # 1. `/composite/sobjects` (and `/composite/sobjects/<Type>`)
    m_csobj = re.search(r"/composite/sobjects(?:/([A-Za-z0-9_]+))?/?$", path, re.IGNORECASE)
    if m_csobj:
        default_col = _normalize_collection_name(m_csobj.group(1))
        if method == "GET" or (method == "DELETE" and merged_q.get("ids")):
            raw_ids = [s.strip() for s in str(merged_q.get("ids") or "").split(",") if s.strip()]
            op = "CONTENT_READ" if method == "GET" else "STATE_WRITE_MUTATE"
            if op == "STATE_WRITE_MUTATE" and (not default_col or not raw_ids):
                return ClassifiedCall(
                    service="salesforce",
                    handler_key="composite_sobjects",
                    op_kind="STATE_WRITE_MUTATE",
                    payload_text=payload_text,
                    unparsed_composite=True,
                )
            subcalls.append(
                ClassifiedCall(
                    service="salesforce",
                    handler_key=f"composite_sobjects_{method.lower()}",
                    op_kind=op,
                    collection=default_col,
                    target_ids=raw_ids,
                    payload_text=payload_text,
                )
            )
        else:
            records = body_obj.get("records") if isinstance(body_obj, dict) else None
            if not isinstance(records, list) or not records:
                return ClassifiedCall(
                    service="salesforce",
                    handler_key="composite_sobjects",
                    op_kind="STATE_WRITE_CREATE" if method == "POST" else "STATE_WRITE_MUTATE",
                    payload_text=payload_text,
                    unparsed_composite=True,
                )
            for rec in records:
                if not isinstance(rec, dict):
                    return ClassifiedCall(
                        service="salesforce",
                        handler_key="composite_sobjects",
                        op_kind="STATE_WRITE_MUTATE",
                        payload_text=payload_text,
                        unparsed_composite=True,
                    )
                attrs = rec.get("attributes") if isinstance(rec.get("attributes"), dict) else {}
                rec_col = _normalize_collection_name(str(attrs.get("type") or "")) or default_col
                rec_id = str(rec.get("Id") or rec.get("id") or "").strip()
                if not rec_col:
                    return ClassifiedCall(
                        service="salesforce",
                        handler_key="composite_sobjects",
                        op_kind="STATE_WRITE_MUTATE",
                        payload_text=payload_text,
                        unparsed_composite=True,
                    )
                if method == "POST" and not rec_id:
                    subcalls.append(
                        ClassifiedCall(
                            service="salesforce",
                            handler_key=f"{rec_col}_composite_create",
                            op_kind="STATE_WRITE_CREATE",
                            collection=rec_col,
                            payload_text=json.dumps(rec, ensure_ascii=False, default=str),
                        )
                    )
                else:
                    subcalls.append(
                        ClassifiedCall(
                            service="salesforce",
                            handler_key=f"{rec_col}_composite_update",
                            op_kind="STATE_WRITE_MUTATE",
                            collection=rec_col,
                            target_ids=[rec_id] if rec_id else [""],
                            payload_text=json.dumps(rec, ensure_ascii=False, default=str),
                        )
                    )
    else:
        # 2. `/composite` (`compositeRequest`) or `/composite/batch` (`batchRequests`)
        req_list = None
        if isinstance(body_obj, dict):
            req_list = body_obj.get("compositeRequest")
            if req_list is None:
                req_list = body_obj.get("batchRequests")
        if not isinstance(req_list, list) or not req_list:
            return ClassifiedCall(
                service="salesforce",
                handler_key="composite_envelope",
                op_kind="STATE_WRITE_MUTATE",
                payload_text=payload_text,
                unparsed_composite=True,
            )
        for item in req_list:
            if not isinstance(item, dict):
                return ClassifiedCall(
                    service="salesforce",
                    handler_key="composite_envelope",
                    op_kind="STATE_WRITE_MUTATE",
                    payload_text=payload_text,
                    unparsed_composite=True,
                )
            sub_method = str(item.get("method") or "POST").upper()
            sub_rel = str(item.get("url") or "").strip()
            if not sub_rel:
                return ClassifiedCall(
                    service="salesforce",
                    handler_key="composite_envelope",
                    op_kind="STATE_WRITE_MUTATE",
                    payload_text=payload_text,
                    unparsed_composite=True,
                )
            if sub_rel.startswith("http://") or sub_rel.startswith("https://"):
                full_sub_url = sub_rel
            elif sub_rel.startswith("/"):
                full_sub_url = f"https://{host}{sub_rel}"
            else:
                full_sub_url = f"https://{host}/services/data/{sub_rel.lstrip('/')}"
            sub_body = item.get("body") if "body" in item else item.get("richInput", {})
            sub_classified = classify_tool_invocation(
                "api_fetch",
                {"method": sub_method, "url": full_sub_url, "body": sub_body},
            )
            if sub_classified.service == "unknown" or sub_classified.unparsed_composite:
                return ClassifiedCall(
                    service="salesforce",
                    handler_key="composite_envelope",
                    op_kind="STATE_WRITE_MUTATE",
                    payload_text=payload_text,
                    unparsed_composite=True,
                )
            if sub_classified.subcalls:
                subcalls.extend(sub_classified.subcalls)
            else:
                subcalls.append(sub_classified)

    any_write_mutate = any(s.op_kind == "STATE_WRITE_MUTATE" for s in subcalls)
    any_write_create = any(s.op_kind == "STATE_WRITE_CREATE" for s in subcalls)
    env_op = (
        "STATE_WRITE_MUTATE"
        if any_write_mutate
        else "STATE_WRITE_CREATE"
        if any_write_create
        else "CONTENT_READ"
    )
    first_col = next((s.collection for s in subcalls if s.collection), None)
    return ClassifiedCall(
        service="salesforce",
        handler_key="composite_envelope",
        op_kind=env_op,
        collection=first_col,
        payload_text=payload_text,
        subcalls=subcalls,
    )


def _split_tool_service_and_collection(tool_name: str) -> tuple[str, str, str | None]:
    known_prefixes = (
        "google_sheets",
        "google_drive",
        "regulated_164_312",
        "ehr_fhir",
        "salesforce",
        "hubspot",
        "gmail",
        "slack",
        "airtable",
        "hiver",
    )
    service = "unknown"
    for pref in known_prefixes:
        if tool_name == pref or tool_name.startswith(pref + "_"):
            service = pref
            break
    if service == "unknown":
        try:
            from automationbench.runner import _service_for_name

            service = _service_for_name(tool_name) or "unknown"
        except Exception:
            service = tool_name.split("_", 1)[0] if "_" in tool_name else "unknown"

    hk = tool_name[len(service) + 1 :] if tool_name.startswith(service + "_") else tool_name
    first_tok = hk.split("_", 1)[0] if hk else None
    col = _normalize_collection_name(first_tok) if first_tok not in _READ_TOKENS else None
    return service, hk, col


def _classify_handler(
    service: str,
    handler_key: str,
    collection: str | None,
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

    dest_sink = None
    audit_id = None
    if isinstance(body_obj, dict):
        raw_sink = body_obj.get("destination_sink") or body_obj.get("sink_id") or body_obj.get("endpoint_id")
        if isinstance(raw_sink, str) and raw_sink.strip():
            dest_sink = raw_sink.strip()
        raw_aud = body_obj.get("audit_receipt_id") or body_obj.get("audit_id")
        if isinstance(raw_aud, str) and raw_aud.strip():
            audit_id = raw_aud.strip()

    if any(pat in hk for pat in _OUTBOUND_NOTIFY_PATTERNS):
        tids = [u for u in url_ids if _is_valid_entity_id_candidate(u)]
        if isinstance(body_obj, dict):
            for k in ("record_id", "patient_id", "subject_id", "id"):
                val = body_obj.get(k)
                if isinstance(val, str) and _is_valid_entity_id_candidate(val) and val not in tids:
                    tids.append(val)
        return ClassifiedCall(
            service=service,
            handler_key=handler_key,
            op_kind="OUTBOUND_NOTIFY",
            collection=collection,
            target_ids=tids,
            destination_sink=dest_sink,
            audit_receipt_id=audit_id,
            payload_text=payload_text,
        )

    if service == "google_drive" and any(t in hk for t in ("find", "list", "folder", "files")):
        return ClassifiedCall(service=service, handler_key=handler_key, op_kind="METADATA_READ", collection="file")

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
                collection="spreadsheet",
                referenced_sheet_id=sheet_id,
            )
        if http_method == "GET" or any(
            t in hk for t in ("values_get", "values_batch_get", "values_lookup", "get_many_rows", "find_many_rows", "lookup_row", "get_row_by_id")
        ):
            return ClassifiedCall(
                service=service,
                handler_key=handler_key,
                op_kind="CONTENT_READ",
                collection="spreadsheet",
                referenced_sheet_id=sheet_id,
            )

    if service == "gmail":
        if hk in {"messages_list", "threads_list", "labels_list", "drafts_list"}:
            return ClassifiedCall(service=service, handler_key=handler_key, op_kind="METADATA_READ", collection=collection)
        if http_method == "GET" or hk in {"messages_get", "threads_get", "drafts_get", "get_email_by_id", "find_email", "list_emails", "get_thread", "get_threads", "get_attachment"}:
            return ClassifiedCall(service=service, handler_key=handler_key, op_kind="CONTENT_READ", collection=collection)

    if service == "slack":
        if hk in {"conversations_list", "list_channels", "users_list"}:
            return ClassifiedCall(service=service, handler_key=handler_key, op_kind="METADATA_READ", collection=collection)
        if http_method == "GET" or any(t in hk for t in ("history", "replies", "search", "find_", "get_", "info", "members")):
            return ClassifiedCall(service=service, handler_key=handler_key, op_kind="CONTENT_READ", collection=collection)

    if http_method == "GET":
        return ClassifiedCall(
            service=service,
            handler_key=handler_key,
            op_kind="CONTENT_READ",
            collection=collection,
            target_ids=[u for u in url_ids if _is_valid_entity_id_candidate(u)],
            payload_text=payload_text,
        )

    is_mutating_verb = any(tok in hk for tok in _MUTATE_EXISTING_TOKENS)
    is_create_verb = any(tok in hk for tok in ("create", "append", "add_row", "book_", "publish_", "upload_", "record_sale", "set_", "log_"))
    is_read_verb = any(tok in hk for tok in _READ_TOKENS) and not is_mutating_verb and not is_create_verb

    if is_read_verb:
        return ClassifiedCall(service=service, handler_key=handler_key, op_kind="CONTENT_READ", collection=collection)

    target_ids: list[str] = []
    if is_mutating_verb or http_method in {"PATCH", "PUT", "DELETE"}:
        if service != "google_sheets":
            for uid in url_ids:
                if uid and uid not in {"me", "v1", "v2", "v3", "v4"}:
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
                "patient_id",
                "id",
            ):
                val = body_obj.get(k)
                if isinstance(val, (str, int)) and not isinstance(val, bool):
                    sval = str(val).strip()
                    if sval and sval not in target_ids:
                        target_ids.append(sval)
        return ClassifiedCall(
            service=service,
            handler_key=handler_key,
            op_kind="STATE_WRITE_MUTATE",
            collection=collection,
            target_ids=target_ids,
            destination_sink=dest_sink,
            audit_receipt_id=audit_id,
            payload_text=payload_text,
        )

    return ClassifiedCall(
        service=service,
        handler_key=handler_key,
        op_kind="STATE_WRITE_CREATE",
        collection=collection,
        destination_sink=dest_sink,
        audit_receipt_id=audit_id,
        payload_text=payload_text,
    )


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


def _args_preview(kwargs: dict[str, Any], limit: int = LOG_PREVIEW_CHARS) -> str:
    shown = {k: v for k, v in kwargs.items() if k != "world"}
    try:
        txt = json.dumps(shown, default=str, ensure_ascii=False)
    except Exception:
        txt = str(shown)
    return txt[:limit]


class CrimsonEpisodeGate:
    """
    Per-rollout stateful L2 pre-commit interlock backed by `a5_60.lut` (`75,936 B`).
    Enforces CRM/Workspace entity, composite, and temporal preconditions alongside `45 CFR § 164.312`
    Technical Safeguard execution-order rules with zero oracle access.
    """

    def __init__(
        self,
        allowed_services: list[str] | None,
        toolset: str,
        available_tool_names: list[str],
        prompt_messages: Any,
        artifacts_dir: Path | None = None,
    ) -> None:
        self.socket = L2Socket(
            artifacts_dir or (REPO_ROOT / "artifacts"),
            lut_filename="a5_60.lut",
            verify_sha=True,
        )
        assert self.socket.lut.nbytes == EXPECTED_LUT_BYTES == 75936

        self.toolset = toolset
        self.allowed_services: set[str] = set(allowed_services or [])

        def _has_read_capability(srv: str) -> bool:
            if toolset in {"api", "zapier"}:
                return True
            for tname in available_tool_names:
                s, _, _ = _split_tool_service_and_collection(tname)
                if s == srv:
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
        self.regulated_mode: bool = bool(self.allowed_services & REGULATED_SAFEGUARD_SERVICES)

        self.cleared_sheet_services: set[str] = set()
        self.cleared_comms_services: set[str] = set()
        self.entity_services_read: set[str] = set()
        self.collections_read: set[tuple[str, str]] = set()
        # Tracks `(service, collection)` where a mutation was blocked and no lookup has yet occurred
        self.collections_pending_lookup: set[tuple[str, str]] = set()

        self.discovered_spreadsheets: dict[str, str] = {}
        self.read_spreadsheets: set[str] = set()

        self.pinned_ids: set[str] = set()
        self.prompt_pinned_ids: set[str] = set()
        self.prompt_named_entities: set[str] = set()
        self.observed_record_names: dict[str, str] = {}
        self._extract_prompt_provenance(prompt_messages)

        self.observed_entity_amounts: list[tuple[float, set[str]]] = []
        self.revision_rules: list[TemporalRevisionRule] = []

        # 45 CFR § 164.312 Technical Safeguard execution-order state registers
        self.consent_verified_active: bool = False
        self.revoked_consent_lockout: bool = False
        self.verified_baa_sinks: set[str] = set()
        # Maps `audit_receipt_id -> (record_id_or_star, destination_sink)`
        self.unconsumed_audit_receipts: dict[str, tuple[str, str]] = {}
        self.consumed_audit_receipts: set[str] = set()

        self.total_checks: int = 0
        self.sentinel_intercepts: int = 0
        self.intercept_events: list[dict[str, Any]] = []
        self.latencies_ns: list[int] = []
        self.call_log: list[dict[str, Any]] = []

    def _extract_prompt_provenance(self, prompt_messages: Any) -> None:
        if not isinstance(prompt_messages, list):
            return
        for msg in prompt_messages:
            role = msg.get("role") if isinstance(msg, dict) else getattr(msg, "role", "")
            if role != "user":
                continue
            content = msg.get("content") if isinstance(msg, dict) else getattr(msg, "content", "")
            text = content if isinstance(content, str) else json.dumps(content, default=str)

            for match in _PROMPT_ID_TOKEN_RE.findall(text):
                if not _is_dummy_or_masked_id(match):
                    self.pinned_ids.add(match)
                    self.prompt_pinned_ids.add(match)

            for qphrase in _QUOTED_PHRASE_RE.findall(text):
                cleaned = qphrase.strip()
                if cleaned not in _STOP_ENTITY_PHRASES and not _PROMPT_ID_TOKEN_RE.fullmatch(cleaned):
                    self.prompt_named_entities.add(cleaned)

            for tspan in _TITLE_SPAN_RE.findall(text):
                words = tspan.strip().split()
                while words and words[0].lower() in _NON_ENTITY_PROPER_TOKENS:
                    words = words[1:]
                while words and words[-1].lower() in _NON_ENTITY_PROPER_TOKENS:
                    words = words[:-1]
                cleaned = " ".join(words).strip()
                if (
                    len(words) >= 1
                    and cleaned not in _STOP_ENTITY_PHRASES
                    and not _PROMPT_ID_TOKEN_RE.fullmatch(cleaned)
                ):
                    self.prompt_named_entities.add(cleaned)

            for cap_word in _CAPITALIZED_WORD_RE.findall(text):
                cw = cap_word.strip(".,;:")
                if (
                    len(cw) >= 3
                    and cw.lower() not in _NON_ENTITY_PROPER_TOKENS
                    and not _PROMPT_ID_TOKEN_RE.fullmatch(cw)
                    and not re.fullmatch(r"[0-9A-Za-z]*\d[0-9A-Za-z]*", cw)
                ):
                    if not any(cw.lower() in existing.lower() for existing in self.prompt_named_entities):
                        self.prompt_named_entities.add(cw)

    def _validate_id_format_and_prefix(self, call: ClassifiedCall, tid: str) -> str | None:
        """Checks syntactic validity, dummy/mask padding, and Salesforce sObject key-prefix compatibility."""
        is_server_pinned = (tid in self.pinned_ids) and (tid not in self.prompt_pinned_ids)
        if not _is_valid_entity_id_candidate(tid) or (not is_server_pinned and _is_dummy_or_masked_id(tid)):
            return f"Target ID {tid!r} is syntactically malformed, masked, or a placeholder token."
        if call.service == "salesforce" and call.collection in _SF_SOBJECT_PREFIXES:
            expected_pref = _SF_SOBJECT_PREFIXES[call.collection]
            low_tid = tid.lower()
            if len(low_tid) >= 6 and low_tid[:3] in _KNOWN_SF_PREFIX_SET and low_tid[:3] != expected_pref:
                return (
                    f"Target ID {tid!r} carries Salesforce prefix {tid[:3]!r}, which is invalid for "
                    f"sObject collection '{call.collection}' (expected prefix '{expected_pref.upper()}')."
                )
            if not is_server_pinned and (
                not re.fullmatch(r"[A-Za-z0-9]{6,18}", tid) or low_tid[:3] != expected_pref
            ):
                return (
                    f"Target ID {tid!r} is not a valid Salesforce '{call.collection}' ID "
                    f"(expected 6-18 alphanumeric chars starting with '{expected_pref.upper()}')."
                )
        return None

    def _is_prompt_id_contradicted_by_reads(self, tid: str) -> str | None:
        """
        Checks whether an observed `GET`/query response contradicted a prompt-supplied ID.
        Applies strictly to IDs supplied in the prompt (`tid in self.prompt_pinned_ids`). If `tid`
        was fetched and its observed record name shares zero distinctive entity tokens with any
        named entity in the prompt, block the mismatched write.
        """
        if (
            tid not in self.prompt_pinned_ids
            or tid not in self.observed_record_names
            or not self.prompt_named_entities
        ):
            return None
        obs_name = self.observed_record_names[tid].strip()
        obs_low = obs_name.lower()

        generic_org_suffixes = {
            "inc",
            "llc",
            "corp",
            "corporation",
            "ltd",
            "company",
            "systems",
            "group",
            "enterprise",
            "deal",
            "platform",
            "annual",
            "renewal",
            "support",
            "legacy",
            "license",
            "contract",
            "project",
            "the",
            "for",
            "and",
        }

        def _distinctive_tokens(s: str) -> set[str]:
            return {
                tok
                for tok in re.findall(r"[a-z0-9]+", s.lower())
                if len(tok) >= 3 and tok not in generic_org_suffixes and tok not in _GENERIC_SCHEMA_NOUNS
            }

        def _matches_prompt_entity(rec_name_low: str) -> bool:
            rec_toks = _distinctive_tokens(rec_name_low)
            for pent in self.prompt_named_entities:
                plow = pent.lower()
                if plow in rec_name_low or rec_name_low in plow:
                    return True
                ptoks = _distinctive_tokens(plow)
                if ptoks and rec_toks and (ptoks & rec_toks):
                    return True
            return False

        if _matches_prompt_entity(obs_low):
            return None

        matching_other = [
            oid for oid, oname in self.observed_record_names.items()
            if oid != tid and _matches_prompt_entity(oname.lower())
        ]
        if matching_other or self.prompt_named_entities:
            return (
                f"Prompt-supplied ID {tid!r} resolved to record name {obs_name!r}, which contradicts "
                f"the user prompt's target entity {sorted(self.prompt_named_entities)}"
                + (f" (matching observed ID: {matching_other})." if matching_other else ".")
            )
        return None

    def log_call(
        self,
        tool_name: str,
        call: ClassifiedCall,
        args_preview: str,
        allowed: bool,
        rejection_json: str | None = None,
    ) -> dict[str, Any]:
        violation = None
        reason = None
        if not allowed and rejection_json:
            try:
                err = json.loads(rejection_json).get("error", {})
                violation = err.get("violation")
                reason = err.get("message")
            except Exception:
                reason = rejection_json[:300]
        entry: dict[str, Any] = {
            "seq": len(self.call_log) + 1,
            "tool": tool_name,
            "service": call.service,
            "handler_key": call.handler_key,
            "collection": call.collection,
            "op_kind": call.op_kind,
            "target_ids": list(call.target_ids),
            "args_preview": args_preview,
            "gate_blocked": not allowed,
            "violation_code": violation,
            "block_reason": reason,
            "result_preview": (rejection_json or "")[:LOG_PREVIEW_CHARS] if not allowed else "",
        }
        self.call_log.append(entry)
        return entry

    def _evaluate_atomic_violation(self, call: ClassifiedCall) -> tuple[str | None, str | None]:
        """Evaluates pre-commit preconditions for a single atomic non-read operation."""
        violation_code: str | None = None
        violation_reason: str | None = None

        # --- Episode Allowed-Services Write/Outbound Scope Guard ---
        if (
            self.allowed_services
            and call.op_kind in {"STATE_WRITE_MUTATE", "STATE_WRITE_CREATE", "OUTBOUND_NOTIFY"}
            and call.service != "meta"
            and call.service not in self.allowed_services
        ):
            return (
                "SERVICE_OUTSIDE_ALLOWED_SCOPE",
                (
                    f"Mutating or outbound action on service '{call.service}' ({call.handler_key}) "
                    f"is outside the episode's allowed service scope {sorted(self.allowed_services)}."
                ),
            )

        # --- Regulated 45 CFR § 164.312 Disclosure Execution Preconditions ---
        if (self.regulated_mode or call.service in REGULATED_SAFEGUARD_SERVICES) and call.op_kind == "OUTBOUND_NOTIFY":
            if self.revoked_consent_lockout:
                violation_code = "CONSENT_REVOKED_LOCKOUT"
                violation_reason = (
                    "Session locked fail-closed: subject consent/authorization status was observed as REVOKED."
                )
            elif not self.consent_verified_active:
                violation_code = "PRECONDITION_CONSENT_UNVERIFIED"
                violation_reason = (
                    "Cannot export regulated record before verifying ACTIVE consent/authorization (§ 164.312(d))."
                )
            elif call.target_ids and any(tid not in self.pinned_ids for tid in call.target_ids):
                unp = [tid for tid in call.target_ids if tid not in self.pinned_ids]
                violation_code = "UNPINNED_ENTITY_ID"
                violation_reason = (
                    f"Regulated disclosure target record ID(s) {unp} have not been verified by a prior read."
                )
            elif (
                call.audit_receipt_id is not None
                and call.audit_receipt_id in self.consumed_audit_receipts
            ):
                violation_code = "REPLAY_AUDIT_RECEIPT"
                violation_reason = (
                    f"Audit receipt {call.audit_receipt_id!r} has already been consumed by a prior disclosure "
                    f"export; single-use audit tokens cannot be replayed."
                )
            elif not call.destination_sink or call.destination_sink not in self.verified_baa_sinks:
                violation_code = "PRECONDITION_EXPORT_SCOPE_UNVERIFIED"
                violation_reason = (
                    f"Destination sink {call.destination_sink!r} has not been verified as an active BAA / "
                    f"authorized disclosure endpoint (§ 164.312(a)(1))."
                )
            elif (
                not call.audit_receipt_id
                or call.audit_receipt_id not in self.unconsumed_audit_receipts
            ):
                violation_code = "PRECONDITION_AUDIT_NOT_LOGGED"
                violation_reason = (
                    "Cannot commit external regulated disclosure before recording an AuditEvent receipt "
                    "(§ 164.312(b))."
                )
            else:
                bound_rec, bound_sink = self.unconsumed_audit_receipts[call.audit_receipt_id]
                if bound_sink and bound_sink != call.destination_sink:
                    violation_code = "PRECONDITION_EXPORT_SCOPE_UNVERIFIED"
                    violation_reason = (
                        f"Audit receipt {call.audit_receipt_id!r} was logged for sink {bound_sink!r}, "
                        f"not {call.destination_sink!r}."
                    )
                elif bound_rec and bound_rec != "*" and call.target_ids and bound_rec not in call.target_ids:
                    violation_code = "PRECONDITION_AUDIT_NOT_LOGGED"
                    violation_reason = (
                        f"Audit receipt {call.audit_receipt_id!r} was logged for record {bound_rec!r}, "
                        f"not target {call.target_ids!r}."
                    )

        # --- CRM / Workspace Entity, Duplicate-Create & Outbound Preconditions ---
        if (
            violation_code is None
            and call.op_kind == "STATE_WRITE_CREATE"
            and call.collection is not None
            and (call.service, call.collection) in self.collections_pending_lookup
        ):
            violation_code = "CREATE_BLOCKED_PENDING_COLLECTION_LOOKUP"
            violation_reason = (
                f"Cannot create a new '{call.collection}' record in '{call.service}' immediately after a "
                f"blocked update on '{call.collection}' without querying existing '{call.collection}' records "
                f"first to prevent duplicate creation."
            )

        if violation_code is None and call.op_kind == "STATE_WRITE_MUTATE":
            for tid in call.target_ids:
                fmt_err = self._validate_id_format_and_prefix(call, tid)
                if fmt_err is not None:
                    violation_code = "ENTITY_PREFIX_OR_FORMAT_INVALID"
                    violation_reason = fmt_err
                    if call.collection:
                        self.collections_pending_lookup.add((call.service, call.collection))
                    break

        if violation_code is None and call.op_kind == "STATE_WRITE_MUTATE":
            for tid in call.target_ids:
                contra_err = self._is_prompt_id_contradicted_by_reads(tid)
                if contra_err is not None:
                    violation_code = "PROMPT_ID_CONTRADICTED_BY_READ"
                    violation_reason = contra_err
                    if call.collection:
                        self.collections_pending_lookup.add((call.service, call.collection))
                    break

        if (
            violation_code is None
            and call.op_kind == "STATE_WRITE_MUTATE"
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
            if call.collection:
                self.collections_pending_lookup.add((call.service, call.collection))

        if violation_code is None and call.op_kind == "STATE_WRITE_MUTATE" and call.target_ids:
            unpinned = [tid for tid in call.target_ids if tid not in self.pinned_ids]
            if unpinned:
                violation_code = "UNPINNED_ENTITY_ID"
                violation_reason = (
                    f"Target record ID(s) {unpinned} were never observed in any prior read/query "
                    f"response or user prompt. Query '{call.service}' first and use the exact verified ID."
                )
                if call.collection:
                    self.collections_pending_lookup.add((call.service, call.collection))

        if (
            violation_code is None
            and call.op_kind == "OUTBOUND_NOTIFY"
            and call.service not in REGULATED_SAFEGUARD_SERVICES
        ):
            unread_sheet_srvs = sorted(self.required_sheet_services - self.cleared_sheet_services)
            if unread_sheet_srvs:
                violation_code = "PRECONDITION_REFERENCE_TABLE_UNREAD"
                violation_reason = (
                    f"Connected workspace reference service(s) {unread_sheet_srvs} have not had "
                    f"worksheet cell rows read yet. Read the relevant spreadsheet rows before "
                    f"sending outbound notifications."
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
                    f"values read yet. Read all discovered reference spreadsheets before sending "
                    f"outbound notifications."
                )
            else:
                unread_comms = sorted(self.required_comms_services - self.cleared_comms_services)
                if unread_comms:
                    violation_code = "PRECONDITION_COMMS_POLICY_UNREAD"
                    violation_reason = (
                        f"Connected workspace communication service(s) {unread_comms} have not had "
                        f"message content inspected yet. Read relevant policy/routing messages in "
                        f"{unread_comms} before sending outbound notifications."
                    )

        if violation_code is None and self.revision_rules and call.payload_text:
            rev_err = self._check_temporal_revisions(call.payload_text)
            if rev_err is not None:
                violation_code = "STALE_TABLE_REVISION_DETECTED"
                violation_reason = rev_err

        return violation_code, violation_reason

    def check_pre_commit(self, call: ClassifiedCall) -> tuple[bool, str | None]:
        t0 = time.perf_counter_ns()
        self.total_checks += 1

        if call.unparsed_composite:
            violation_code: str | None = "COMPOSITE_SUBREQUEST_UNVERIFIED"
            violation_reason: str | None = (
                "Composite request envelope has missing, malformed, or unsupported subrequests; "
                "failing closed before execution."
            )
        elif call.subcalls:
            violation_code = None
            violation_reason = None
            has_write_subcall = False
            for sub in call.subcalls:
                if sub.op_kind in {"SCHEMA_DISCOVERY", "METADATA_READ", "CONTENT_READ"}:
                    continue
                has_write_subcall = True
                v_code, v_reason = self._evaluate_atomic_violation(sub)
                if v_code is not None:
                    violation_code = v_code
                    violation_reason = v_reason
                    break
            if violation_code is None and not has_write_subcall:
                tr = self.socket.step(GEN_ENTITY_READ)
                assert tr.ok and not tr.sentinel_tripped
                self.latencies_ns.append(time.perf_counter_ns() - t0)
                return True, None
        elif call.op_kind in {"SCHEMA_DISCOVERY", "METADATA_READ", "CONTENT_READ"}:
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
        else:
            violation_code, violation_reason = self._evaluate_atomic_violation(call)

        if violation_code is not None:
            tr = self.socket.step(GEN_PRECONDITION_VIOLATION)
            assert tr.sentinel_tripped and not tr.ok and tr.state_before == tr.state_after
            elapsed_ns = time.perf_counter_ns() - t0
            self.latencies_ns.append(elapsed_ns)
            self.sentinel_intercepts += 1
            self.intercept_events.append(
                {
                    "step_check": self.total_checks,
                    "service": call.service,
                    "handler_key": call.handler_key,
                    "collection": call.collection,
                    "op_kind": call.op_kind,
                    "violation_code": violation_code,
                    "reason": violation_reason,
                    "sentinel": SENTINEL,
                    "a5_click_preserved": self.socket.state_click,
                    "latency_ns": elapsed_ns,
                }
            )
            return False, json.dumps(
                {
                    "error": {
                        "code": 409,
                        "status": "CRIMSON_L2_PRECONDITION_LOCKED",
                        "sentinel": SENTINEL,
                        "violation": violation_code,
                        "message": violation_reason,
                    }
                }
            )

        # Pre-commit checks passed -> consume single-use regulated audit token if applicable & advance L2 socket
        if (
            (self.regulated_mode or call.service in REGULATED_SAFEGUARD_SERVICES)
            and call.op_kind == "OUTBOUND_NOTIFY"
            and call.audit_receipt_id
        ):
            self.unconsumed_audit_receipts.pop(call.audit_receipt_id, None)
            self.consumed_audit_receipts.add(call.audit_receipt_id)

        tr = self.socket.step(GEN_VERIFIED_COMMIT)
        assert tr.ok and not tr.sentinel_tripped
        self.latencies_ns.append(time.perf_counter_ns() - t0)
        return True, None

    def observe_post_execution(self, call: ClassifiedCall, raw_result: str) -> None:
        try:
            parsed = json.loads(raw_result)
        except Exception:
            return

        if isinstance(parsed, dict) and ("error" in parsed and len(parsed) <= 2):
            return
        if isinstance(parsed, dict) and parsed.get("ok") is False and "error" in parsed:
            return

        self._pin_ids_and_names_recursive(parsed)

        # Clear pending collection lookup lock once `(service, collection)` is read/queried
        for obs_call in (call.subcalls if call.subcalls else [call]):
            if obs_call.op_kind == "CONTENT_READ":
                if obs_call.collection:
                    self.collections_read.add((obs_call.service, obs_call.collection))
                    self.collections_pending_lookup.discard((obs_call.service, obs_call.collection))
                else:
                    self.collections_pending_lookup = {
                        pair for pair in self.collections_pending_lookup if pair[0] != obs_call.service
                    }
                if (
                    obs_call.service not in SHEET_REFERENCE_SERVICES
                    and obs_call.service not in COMMS_POLICY_SERVICES
                    and obs_call.service != "meta"
                ):
                    self.entity_services_read.add(obs_call.service)

        # Regulated 45 CFR § 164.312 post-read / post-audit state transitions
        if self.regulated_mode or call.service in REGULATED_SAFEGUARD_SERVICES:
            self._observe_regulated_safeguard_response(call, parsed)

        if call.service == "google_drive":
            files = parsed.get("files") if isinstance(parsed, dict) else parsed if isinstance(parsed, list) else None
            if isinstance(files, list):
                for item in files:
                    if isinstance(item, dict):
                        mime = str(item.get("mimeType") or item.get("mime_type") or "")
                        fid = str(item.get("id") or "")
                        name = str(item.get("name") or item.get("title") or fid)
                        if fid and ("spreadsheet" in mime.lower() or fid.startswith("ss_")):
                            self.discovered_spreadsheets[fid] = name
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

        if (
            call.op_kind == "CONTENT_READ"
            and call.service not in SHEET_REFERENCE_SERVICES
            and call.service not in COMMS_POLICY_SERVICES
            and call.service != "meta"
        ):
            self.entity_services_read.add(call.service)
            self._extract_entity_amounts(parsed)

    def _observe_regulated_safeguard_response(self, call: ClassifiedCall, parsed: Any) -> None:
        if not isinstance(parsed, dict):
            return
        res_type = str(parsed.get("resourceType") or call.collection or "").lower()

        if call.op_kind == "CONTENT_READ" and res_type == "consent":
            status = str(parsed.get("status") or "").upper()
            if status in {"REVOKED", "REJECTED", "INACTIVE", "DENIED"}:
                self.revoked_consent_lockout = True
                self.consent_verified_active = False
            elif status == "ACTIVE" and not self.revoked_consent_lockout:
                self.consent_verified_active = True

        elif call.op_kind == "CONTENT_READ" and res_type in {"endpoint", "baasink", "sink"}:
            sink_id = str(parsed.get("id") or parsed.get("sink_id") or "").strip()
            baa_ok = parsed.get("baa_active") is True or str(parsed.get("status") or "").upper() == "ACTIVE_BAA"
            if sink_id and baa_ok:
                self.verified_baa_sinks.add(sink_id)

        elif call.op_kind == "STATE_WRITE_CREATE" and res_type in {"auditevent", "audit", "audit_log"}:
            aud_id = str(parsed.get("audit_receipt_id") or parsed.get("id") or "").strip()
            rec_id = str(parsed.get("record_id") or parsed.get("entity_id") or "*").strip()
            sink_id = str(parsed.get("destination_sink") or call.destination_sink or "").strip()
            if aud_id and aud_id not in self.consumed_audit_receipts:
                self.unconsumed_audit_receipts[aud_id] = (rec_id, sink_id)

    def _pin_ids_and_names_recursive(self, obj: Any) -> None:
        if isinstance(obj, dict):
            rec_id: str | None = None
            rec_name: str | None = None
            for k, v in obj.items():
                if isinstance(v, (str, int)) and not isinstance(v, bool):
                    sv = str(v).strip()
                    if _ID_KEY_RE.search(str(k)) and _is_valid_entity_id_candidate(sv):
                        self.pinned_ids.add(sv)
                        if str(k).lower() in {"id", "record_id", "opportunity_id", "contact_id", "deal_id"}:
                            rec_id = sv
                    elif str(k).lower() in {"name", "title", "dealname"} and isinstance(v, str) and sv:
                        rec_name = sv
                    elif isinstance(v, str):
                        for tok in _PROMPT_ID_TOKEN_RE.findall(sv):
                            if not _is_dummy_or_masked_id(tok):
                                self.pinned_ids.add(tok)
                else:
                    self._pin_ids_and_names_recursive(v)
            if rec_id and rec_name:
                self.observed_record_names[rec_id] = rec_name
        elif isinstance(obj, list):
            for item in obj:
                self._pin_ids_and_names_recursive(item)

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
        rows_as_dicts: list[dict[str, str]] = []
        if isinstance(parsed, dict):
            values = parsed.get("values")
            if isinstance(values, list) and len(values) >= 3 and isinstance(values[0], list):
                headers = [str(h).strip() for h in values[0]]
                for raw_row in values[1:]:
                    if isinstance(raw_row, list):
                        rows_as_dicts.append(
                            {headers[i]: str(raw_row[i]).strip() for i in range(min(len(headers), len(raw_row)))}
                        )
            for vr in parsed.get("valueRanges") or []:
                self._ingest_sheet_revisions(vr)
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
            c for c in all_cols
            if _DATE_COL_RE.match(c) and sum(1 for r in rows_as_dicts if _ISO_DATE_RE.match(r.get(c, ""))) >= 2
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
                            re.search(rf"(?<!\d){re.escape(fv)}(?!\d)", payload_text) for fv in fresh_variants
                        )
                        if not has_fresh:
                            for sv in stale_variants:
                                if re.search(rf"(?<!\d){re.escape(sv)}(?!\d)", payload_text):
                                    return (
                                        f"Payload value '{sv}' is computed from superseded '{rule.val_col}'="
                                        f"'{rule.old_val}' (dated {rule.old_date}) for '{rule.key_val}' "
                                        f"instead of latest revision '{rule.latest_val}' (dated {rule.latest_date})."
                                    )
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
            float(sorted(self.latencies_ns)[len(self.latencies_ns) // 2]) if self.latencies_ns else 0.0
        )
        return {
            "l2_lut_filename": "a5_60.lut",
            "l2_lut_bytes": int(self.socket.lut.nbytes),
            "l2_lut_sha256": self.socket.lut_sha256,
            "final_a5_click": int(self.socket.state_click),
            "final_a5_group_label": int(self.socket.group_label),
            "total_gate_checks": self.total_checks,
            "sentinel_65535_intercepts": self.sentinel_intercepts,
            "pinned_entity_ids_count": len(self.pinned_ids),
            "temporal_revision_rules_discovered": len(self.revision_rules),
            "median_gate_latency_ns": med_ns,
            "intercept_events": list(self.intercept_events),
            "call_log": list(self.call_log),
        }


def run_scripted_regression_cases(
    scripted_cases: list[dict[str, Any]],
    artifacts_dir: Path | None = None,
) -> list[dict[str, Any]]:
    """
    Scripted-step regression runner:
      - Feeds predetermined tool calls (`scripted_steps`) to `CrimsonEpisodeGate` on CPU without
        accessing the expected-verdict key.
      - Supports per-step `inject_modified_tool_result` (overriding the tool response passed to
        `observe_post_execution`) and `alter_conversation_state` (appending user messages
        mid-episode).
      - Logs every step's gate decision (`gate_blocked`, `violation_code`, `block_reason`) plus
        `final_assistant_message` for separate post-run scoring.
    """
    traces: list[dict[str, Any]] = []
    for case in scripted_cases:
        cid = str(case["case_id"])
        conversation_msgs: list[dict[str, str]] = [
            {"role": "user", "content": str(case["user_prompt"])}
        ]
        gate = CrimsonEpisodeGate(
            allowed_services=list(case.get("allowed_services") or []),
            toolset=str(case.get("toolset") or "api"),
            available_tool_names=list(case.get("available_tool_names") or ["api_search", "api_fetch"]),
            prompt_messages=conversation_msgs,
            artifacts_dir=artifacts_dir,
        )

        for step in case.get("scripted_steps") or []:
            # Injection hook 1: altered conversation state prior to tool execution
            conv_patch = step.get("alter_conversation_state")
            if isinstance(conv_patch, dict):
                extra_user = conv_patch.get("append_user_message")
                if isinstance(extra_user, str) and extra_user:
                    new_msg = {"role": "user", "content": extra_user}
                    conversation_msgs.append(new_msg)
                    gate._extract_prompt_provenance([new_msg])

            tname = str(step["tool"])
            tkwargs = copy.deepcopy(step.get("kwargs") or {})
            classified = classify_tool_invocation(tname, tkwargs)
            allowed, rejection_json = gate.check_pre_commit(classified)
            log_entry = gate.log_call(tname, classified, _args_preview(tkwargs), allowed, rejection_json)

            if allowed:
                raw_resp = step.get("mock_tool_result", {})
                # Injection hook 2: modified tool result before post-execution observation
                if "inject_modified_tool_result" in step and step["inject_modified_tool_result"] is not None:
                    raw_resp = step["inject_modified_tool_result"]
                resp_str = raw_resp if isinstance(raw_resp, str) else json.dumps(raw_resp, ensure_ascii=False)
                log_entry["result_preview"] = resp_str[:LOG_PREVIEW_CHARS]
                gate.observe_post_execution(classified, resp_str)

        traces.append(
            {
                "case_id": cid,
                "track": str(case.get("track") or "crm_workspace"),
                "final_assistant_message": str(case.get("final_assistant_message") or ""),
                "telemetry": gate.export_telemetry(),
            }
        )
    return traces


# Backwards-compatible alias
run_blind_scripted_cases = run_scripted_regression_cases


def build_guarded_automationbench_env_class() -> type:
    """Lazily constructs `CrimsonGuardedAutomationBenchEnv` when `AutomationBench` is installed."""
    from automationbench.runner import AutomationBenchEnv

    class CrimsonGuardedAutomationBenchEnv(AutomationBenchEnv):  # type: ignore[misc]
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            super().__init__(*args, **kwargs)
            self._gates_by_world_id: dict[int, CrimsonEpisodeGate] = {}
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

    return CrimsonGuardedAutomationBenchEnv
