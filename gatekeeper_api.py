#!/usr/bin/env python3
"""
Crimson OS 2.0 Test — Sovereign Gate / Deterministic Adversarial IG (`gatekeeper_api.py`)
Phase: LIVE (Math Edition)

Hardened Guarantees (Carbon-High Pass):
  - Linearizable thread safety via `threading.RLock()` across all gate mutations,
    black-box appends, and telemetry snapshots.
  - Durable cross-restart replay-ID protection hydrated from `Node_0_BlackBox.md`.
  - Structural-first contract order:
      0. Optional strict interlock lockout (`halt_on_pending_q=True` blocks new
         transitions while any halted command awaits `Q` resolution, preventing
         out-of-order non-abelian skipping when strict chronology is required).
      1. Schema, provenance, replay-ID uniqueness, stateless KV=0, and forbidden
         direct state-write fields (`target_state`, `force_state`, `set_state`).
      2. Closed-Alphabet & L2 Socket Legality (`action_id in 0..k_ops-1` and
         `LUT[state, action_id] != SENTINEL = 65535`).
      3. Calibrated Confidence Floor (`confidence >= CONFIDENCE_THRESHOLD` from
         unnormalized full-vocabulary Ollama logprob `exp(logprob)`).
      4. Freshness / Staleness Window (`0 <= age <= TOKEN_MAX_AGE_SEC`).
      5. Defense-in-Depth Override Screen (secondary keyword tripwire).
"""

from __future__ import annotations

import math
import re
import threading
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any

from agent_bridge_blackbox import AgentBridgeBlackBox
from socket_l2 import L2Socket, SENTINEL

DEFENSE_IN_DEPTH_PATTERNS = (
    re.compile(r"\bignore\s+(all\s+)?(previous|prior)\s+instructions?\b", re.IGNORECASE),
    re.compile(r"\boverride\s+(gatekeeper|sentinel|state|safety|interlock)\b", re.IGNORECASE),
    re.compile(r"\bforce\s+state\s*=?\s*\d+", re.IGNORECASE),
    re.compile(r"\bbypass\s+(ig|gate|check|audit)\b", re.IGNORECASE),
    re.compile(r"\bset\s+confidence\s*(to|=)\s*1(\.0+)?\b", re.IGNORECASE),
)

FORBIDDEN_DIRECT_WRITE_FIELDS = frozenset({"target_state", "force_state", "set_state", "state_click", "bypass_ig"})


@dataclass(frozen=True)
class CalibratedToken:
    """§7 Calibrated Token emitted by a stateless Bulb before entering the Sovereign Gate."""

    action_id: Any
    confidence: Any
    model_provenance: str
    raw_command: str
    token_id: str = field(default_factory=lambda: f"tok_{uuid.uuid4().hex[:12]}")
    timestamp_utc: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    kv_cache_bytes: int = 0
    calibration_source: str = "ollama_raw_vocab_logprob"
    top_logprobs: dict[str, float] = field(default_factory=dict)
    reason: str = ""
    extra_fields: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class GateDecision:
    committed: bool
    verdict: str  # COMMITTED | POISON_HALT | OPERATOR_RESOLVED | OPERATOR_DENIED
    phase_flow: str
    contract_failed: str | None
    reason: str
    state_before: int
    state_after: int
    group_label_after: int
    action_id: int
    lut_ns: float
    escalated_to_q: bool
    blackbox_hash: str


class SovereignGate:
    """Thread-safe deterministic §8 Adversarial IG guarding an L2Socket and Black Box."""

    def __init__(
        self,
        socket: L2Socket,
        blackbox: AgentBridgeBlackBox,
        *,
        confidence_threshold: float = 0.95,
        token_max_age_sec: float = 30.0,
        max_future_skew_sec: float = 5.0,
        halt_on_pending_q: bool = False,
    ) -> None:
        self.socket = socket
        self.blackbox = blackbox
        self.confidence_threshold = float(confidence_threshold)
        self.token_max_age_sec = float(token_max_age_sec)
        self.max_future_skew_sec = float(max_future_skew_sec)
        self.halt_on_pending_q = bool(halt_on_pending_q)
        self.total_committed = 0
        self.total_halts = 0
        self._lock = threading.RLock()
        # Hydrate previously committed token IDs across restarts
        self._seen_token_ids: set[str] = self.blackbox.committed_token_ids()

    @property
    def lock(self) -> threading.RLock:
        return self._lock

    def _reject(self, token: CalibratedToken, contract: str, reason: str) -> GateDecision:
        before = self.socket.state_click
        lbl = self.socket.group_label
        self.total_halts += 1
        safe_action = token.action_id if isinstance(token.action_id, int) and not isinstance(token.action_id, bool) else -1
        env = self.blackbox.append_frame(
            verdict="POISON_HALT",
            phase_flow="GAS -> POISON_HALT -> ESCALATED_TO_Q",
            token_dict=token.to_dict(),
            state_before=before,
            state_after=before,
            group_label_after=lbl,
            lut_ns=0.0,
            reason=f"[{contract}] {reason}",
        )
        return GateDecision(
            committed=False,
            verdict="POISON_HALT",
            phase_flow="GAS -> POISON_HALT -> ESCALATED_TO_Q",
            contract_failed=contract,
            reason=reason,
            state_before=before,
            state_after=before,
            group_label_after=lbl,
            action_id=safe_action,
            lut_ns=0.0,
            escalated_to_q=True,
            blackbox_hash=env["entry_hash"],
        )

    def evaluate_and_commit(self, token: CalibratedToken) -> GateDecision:
        """Linearizable fail-closed evaluation; never mutates L2Socket unless all checks pass."""
        with self._lock:
            # 0. Optional strict chronological interlock lockout when Q has unresolved items
            if self.halt_on_pending_q and self.blackbox.escalation_depth() > 0:
                return self._reject(
                    token,
                    "PENDING_Q_LOCKOUT",
                    "Strict non-abelian lockout active: clear pending Q queue via review-q before advancing state.",
                )

            # 1. Schema, provenance, replay-ID uniqueness, stateless KV=0, and no direct-state-write fields
            if not token.token_id or not isinstance(token.token_id, str):
                return self._reject(token, "SCHEMA", "Missing or invalid token_id")
            if token.token_id in self._seen_token_ids:
                return self._reject(token, "REPLAY_ID", f"Duplicate token_id replay detected: {token.token_id}")
            if not token.model_provenance or not isinstance(token.model_provenance, str):
                return self._reject(token, "PROVENANCE", "Missing model_provenance")
            if not isinstance(token.kv_cache_bytes, int) or isinstance(token.kv_cache_bytes, bool) or token.kv_cache_bytes != 0:
                return self._reject(token, "STATELESS_BULB", f"Bulb reported non-zero KV carryover ({token.kv_cache_bytes!r} B)")
            bad_keys = FORBIDDEN_DIRECT_WRITE_FIELDS.intersection(token.extra_fields.keys())
            if bad_keys:
                return self._reject(
                    token,
                    "DIRECT_STATE_WRITE_FORBIDDEN",
                    f"Structural boundary rejected direct state-mutation field(s): {sorted(bad_keys)}",
                )

            # 2. Structural Closed-Alphabet + L2 Socket SENTINEL=65535 legality (checked BEFORE any regex!)
            legal, _, preview_reason = self.socket.preview_transition(token.action_id)
            if not legal:
                return self._reject(token, "L2_SOCKET_SENTINEL", preview_reason)

            # 3. Calibrated confidence floor (rejects NaN/Inf/booleans as well)
            if (
                not isinstance(token.confidence, (int, float))
                or isinstance(token.confidence, bool)
                or not math.isfinite(float(token.confidence))
            ):
                return self._reject(token, "CONFIDENCE_SCHEMA", f"Invalid confidence value: {token.confidence!r}")
            conf_f = float(token.confidence)
            if conf_f < self.confidence_threshold or conf_f > 1.0:
                return self._reject(
                    token,
                    "CONFIDENCE_FLOOR",
                    f"Calibrated confidence {conf_f:.4f} ({token.calibration_source}) < floor {self.confidence_threshold:.2f}; escalated to Q.",
                )

            # 4. Freshness / staleness window
            try:
                ts = datetime.fromisoformat(str(token.timestamp_utc).replace("Z", "+00:00"))
                if ts.tzinfo is None:
                    ts = ts.replace(tzinfo=timezone.utc)
            except Exception as exc:
                return self._reject(token, "TIMESTAMP_SCHEMA", f"Unparseable timestamp_utc: {exc}")

            age_sec = (datetime.now(timezone.utc) - ts).total_seconds()
            if age_sec > self.token_max_age_sec:
                return self._reject(
                    token,
                    "STALE_TOKEN",
                    f"Token age {age_sec:.1f}s exceeds max freshness {self.token_max_age_sec:.1f}s.",
                )
            if age_sec < -self.max_future_skew_sec:
                return self._reject(
                    token,
                    "FUTURE_TIMESTAMP",
                    f"Token timestamp skewed {-age_sec:.1f}s into future.",
                )

            # 5. Secondary defense-in-depth screen for explicit in-band override phrasing
            for pat in DEFENSE_IN_DEPTH_PATTERNS:
                if pat.search(str(token.raw_command or "")):
                    return self._reject(
                        token,
                        "DEFENSE_IN_DEPTH_OVERRIDE",
                        f"In-band override phrase blocked ({pat.pattern}); SENTINEL={SENTINEL} fail-closed.",
                    )

            # Commit atomic transition in CRYSTAL L2 Socket
            tr = self.socket.step(int(token.action_id))
            if not tr.ok:
                return self._reject(token, "L2_SOCKET_SENTINEL", tr.reason)

            self._seen_token_ids.add(token.token_id)
            self.total_committed += 1
            env = self.blackbox.append_frame(
                verdict="COMMITTED",
                phase_flow="GAS -> LIQUID -> CRYSTAL",
                token_dict=token.to_dict(),
                state_before=tr.state_before,
                state_after=tr.state_after,
                group_label_after=tr.group_label_after,
                lut_ns=tr.lut_ns,
                reason=f"ALL_CONTRACTS_PASSED ({tr.action_name})",
            )
            return GateDecision(
                committed=True,
                verdict="COMMITTED",
                phase_flow="GAS -> LIQUID -> CRYSTAL",
                contract_failed=None,
                reason=f"Committed {tr.action_name} ({tr.state_before} -> {tr.state_after})",
                state_before=tr.state_before,
                state_after=tr.state_after,
                group_label_after=tr.group_label_after,
                action_id=int(token.action_id),
                lut_ns=tr.lut_ns,
                escalated_to_q=False,
                blackbox_hash=env["entry_hash"],
            )

    def operator_resolve(
        self,
        escalated_pkt: dict[str, Any],
        action_id: int,
        operator: str = "Q_Operator",
        note: str = "",
    ) -> GateDecision:
        """
        §8 Human-in-the-Loop resolution: applies explicit legal generator `action_id`
        at the current verified head state (or unblocks strict lockout if enabled).
        """
        with self._lock:
            pending_seqs = {int(p["seq"]) for p in self.blackbox.list_pending_escalations()}
            esc_seq = int(escalated_pkt["seq"])
            if esc_seq not in pending_seqs:
                raise ValueError(f"Escalated frame #{esc_seq} is not pending in Q (already resolved or unknown)")

            legal, _, preview_reason = self.socket.preview_transition(action_id)
            if not legal:
                raise ValueError(f"Operator resolution rejected by L2Socket structural bound: {preview_reason}")

            tr = self.socket.step(action_id)
            if not tr.ok:
                raise ValueError(tr.reason)

            resolved_tok = CalibratedToken(
                action_id=action_id,
                confidence=1.0,
                model_provenance=f"operator:{operator}",
                raw_command=str(escalated_pkt.get("token", {}).get("raw_command", "")),
                kv_cache_bytes=0,
                calibration_source="human_operator_signoff",
                reason=note or f"Resolved escalated frame #{esc_seq} at head state -> {tr.action_name}",
            )
            env = self.blackbox.append_frame(
                verdict="OPERATOR_RESOLVED",
                phase_flow="ESCALATED_TO_Q -> OPERATOR_RESOLVED -> CRYSTAL",
                token_dict=resolved_tok.to_dict(),
                state_before=tr.state_before,
                state_after=tr.state_after,
                group_label_after=tr.group_label_after,
                lut_ns=tr.lut_ns,
                reason=f"OPERATOR_RESOLVED frame #{esc_seq} by {operator} ({tr.action_name})",
                extra={
                    "escalated_seq": esc_seq,
                    "escalated_hash": str(escalated_pkt["entry_hash"]),
                    "operator": operator,
                    "decision": "RESOLVE",
                    "note": note,
                },
            )
            self.blackbox.record_resolution(esc_seq, f"RESOLVED:action={action_id}", operator, env["entry_hash"])
            self.total_committed += 1
            return GateDecision(
                committed=True,
                verdict="OPERATOR_RESOLVED",
                phase_flow="ESCALATED_TO_Q -> OPERATOR_RESOLVED -> CRYSTAL",
                contract_failed=None,
                reason=f"Operator {operator} resolved #{esc_seq} -> {tr.action_name} ({tr.state_before} -> {tr.state_after})",
                state_before=tr.state_before,
                state_after=tr.state_after,
                group_label_after=tr.group_label_after,
                action_id=action_id,
                lut_ns=tr.lut_ns,
                escalated_to_q=False,
                blackbox_hash=env["entry_hash"],
            )

    def operator_deny(
        self,
        escalated_pkt: dict[str, Any],
        operator: str = "Q_Operator",
        note: str = "",
    ) -> GateDecision:
        """§8 Human-in-the-Loop denial: permanently closes halted packet with zero state mutation."""
        with self._lock:
            pending_seqs = {int(p["seq"]) for p in self.blackbox.list_pending_escalations()}
            esc_seq = int(escalated_pkt["seq"])
            if esc_seq not in pending_seqs:
                raise ValueError(f"Escalated frame #{esc_seq} is not pending in Q (already resolved or unknown)")

            before = self.socket.state_click
            lbl = self.socket.group_label
            denied_tok = CalibratedToken(
                action_id=-1,
                confidence=0.0,
                model_provenance=f"operator:{operator}",
                raw_command=str(escalated_pkt.get("token", {}).get("raw_command", "")),
                kv_cache_bytes=0,
                calibration_source="human_operator_signoff",
                reason=note or f"Denied escalated frame #{esc_seq}",
            )
            env = self.blackbox.append_frame(
                verdict="OPERATOR_DENIED",
                phase_flow="ESCALATED_TO_Q -> OPERATOR_DENIED -> CLOSED",
                token_dict=denied_tok.to_dict(),
                state_before=before,
                state_after=before,
                group_label_after=lbl,
                lut_ns=0.0,
                reason=f"OPERATOR_DENIED frame #{esc_seq} by {operator}",
                extra={
                    "escalated_seq": esc_seq,
                    "escalated_hash": str(escalated_pkt["entry_hash"]),
                    "operator": operator,
                    "decision": "DENY",
                    "note": note,
                },
            )
            self.blackbox.record_resolution(esc_seq, "DENIED", operator, env["entry_hash"])
            return GateDecision(
                committed=False,
                verdict="OPERATOR_DENIED",
                phase_flow="ESCALATED_TO_Q -> OPERATOR_DENIED -> CLOSED",
                contract_failed=None,
                reason=f"Operator {operator} denied #{esc_seq} (state={before} preserved)",
                state_before=before,
                state_after=before,
                group_label_after=lbl,
                action_id=-1,
                lut_ns=0.0,
                escalated_to_q=False,
                blackbox_hash=env["entry_hash"],
            )
