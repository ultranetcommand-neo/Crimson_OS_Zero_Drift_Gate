#!/usr/bin/env python3
"""
Crimson OS 2.0 Test — Append-Only Hash-Chained Black Box (`agent_bridge_blackbox.py`)
Phase: LIVE (Math Edition)

Implements the Engine -> State seam (`Agent_Bridge/Node_0_BlackBox.md`) as a
tamper-evident, hash-chained Markdown flight recorder plus an offline replay
verifier that checks:
  1. LUT SHA-256 integrity against `artifacts/SHA256SUMS.txt`
  2. Sequential frame numbering and SHA-256 chain continuity from GENESIS_HASH
  3. Exact L2 LUT state reproduction across COMMITTED and OPERATOR_RESOLVED
  4. Zero state mutation on POISON_HALT and OPERATOR_DENIED
  5. Cross-frame referential integrity: every OPERATOR_RESOLVED / OPERATOR_DENIED
     frame must reference a genuine prior POISON_HALT frame (`escalated_seq` +
     exact `escalated_hash`), and no halted frame may be resolved/denied twice.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from socket_l2 import L2Socket

GENESIS_HASH = "0" * 64
FRAME_RE = re.compile(r"```json\s*\n(.*?)\n```", re.DOTALL)


def _canonical_json(payload: dict[str, Any]) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def compute_entry_hash(prev_hash: str, frame_body: dict[str, Any]) -> str:
    material = f"{prev_hash}|{_canonical_json(frame_body)}".encode("utf-8")
    return hashlib.sha256(material).hexdigest()


@dataclass(frozen=True)
class ReplayReport:
    ok: bool
    frames_verified: int
    committed_crystal_steps: int
    poison_halts: int
    operator_resolved: int
    operator_denied: int
    final_state_click: int
    final_group_label: int
    head_hash: str
    error: str | None = None


class AgentBridgeBlackBox:
    """Append-only, hash-chained flight recorder inside STATE_DIR/Agent_Bridge."""

    def __init__(self, blackbox_path: Path, escalation_queue_path: Path, lut_sha256: str, lut_name: str) -> None:
        self.blackbox_path = Path(blackbox_path)
        self.escalation_queue_path = Path(escalation_queue_path)
        self.resolutions_path = self.escalation_queue_path.parent / "escalation_resolutions.jsonl"
        self.lut_sha256 = lut_sha256
        self.lut_name = lut_name
        self.blackbox_path.parent.mkdir(parents=True, exist_ok=True)
        self.escalation_queue_path.parent.mkdir(parents=True, exist_ok=True)
        self.seq = 0
        self.head_hash = GENESIS_HASH
        self._load_existing_tail()

    def _load_existing_tail(self) -> None:
        if not self.blackbox_path.exists():
            header = (
                "# Crimson OS 2.0 — Node 0 Black Box Flight Recorder\n\n"
                f"- **Phase:** `LIVE (Math Edition)`\n"
                f"- **LUT Socket:** `{self.lut_name}` (`sha256:{self.lut_sha256}`)\n"
                f"- **Genesis Hash:** `{GENESIS_HASH}`\n\n"
                "---\n\n"
            )
            with self.blackbox_path.open("w", encoding="utf-8", newline="\n") as f:
                f.write(header)
            return
        frames = self.read_frames(self.blackbox_path)
        if frames:
            self.seq = int(frames[-1]["seq"])
            self.head_hash = str(frames[-1]["entry_hash"])

    def reset_fresh(self) -> None:
        for p in (self.blackbox_path, self.escalation_queue_path, self.resolutions_path):
            if p.exists():
                p.unlink()
        self.seq = 0
        self.head_hash = GENESIS_HASH
        self._load_existing_tail()

    def committed_token_ids(self) -> set[str]:
        """Extract all previously seen COMMITTED token_ids for cross-restart replay protection."""
        seen: set[str] = set()
        for env in self.read_frames(self.blackbox_path):
            if env.get("verdict") == "COMMITTED":
                tid = env.get("token", {}).get("token_id")
                if isinstance(tid, str) and tid:
                    seen.add(tid)
        return seen

    def append_frame(
        self,
        *,
        verdict: str,
        phase_flow: str,
        token_dict: dict[str, Any],
        state_before: int,
        state_after: int,
        group_label_after: int,
        lut_ns: float,
        reason: str,
        extra: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        self.seq += 1
        ts = datetime.now(timezone.utc).isoformat()
        body: dict[str, Any] = {
            "seq": self.seq,
            "logged_at_utc": ts,
            "lut_name": self.lut_name,
            "lut_sha256": self.lut_sha256,
            "verdict": verdict,
            "phase_flow": phase_flow,
            "token": token_dict,
            "state_before": state_before,
            "state_after": state_after,
            "group_label_after": group_label_after,
            "kv_bytes_growth": 0,
            "lut_ns": round(float(lut_ns), 2),
            "reason": reason,
        }
        if extra:
            body["operator_review"] = extra

        entry_hash = compute_entry_hash(self.head_hash, body)
        envelope = {
            **body,
            "prev_hash": self.head_hash,
            "entry_hash": entry_hash,
        }
        md_block = (
            f"### Frame #{self.seq:04d} · `{verdict}` · `{phase_flow}`\n"
            f"- State: `{state_before} -> {state_after}` (group label `{group_label_after}`) · "
            f"KV growth: `0 B` · Hash: `{entry_hash[:16]}...`\n\n"
            "```json\n"
            f"{json.dumps(envelope, indent=2, sort_keys=True, ensure_ascii=False)}\n"
            "```\n\n"
        )
        with self.blackbox_path.open("a", encoding="utf-8", newline="\n") as f:
            f.write(md_block)
        self.head_hash = entry_hash

        if verdict == "POISON_HALT":
            esc_packet = {
                "escalated_to": "Q",
                "seq": self.seq,
                "logged_at_utc": ts,
                "verdict": verdict,
                "reason": reason,
                "state_preserved": state_before,
                "token": token_dict,
                "entry_hash": entry_hash,
            }
            with self.escalation_queue_path.open("a", encoding="utf-8", newline="\n") as ef:
                ef.write(json.dumps(esc_packet, sort_keys=True, ensure_ascii=False) + "\n")

        return envelope

    def record_resolution(self, escalated_seq: int, resolution: str, operator: str, resolution_frame_hash: str) -> None:
        rec = {
            "escalated_seq": escalated_seq,
            "resolution": resolution,
            "operator": operator,
            "resolved_at_utc": datetime.now(timezone.utc).isoformat(),
            "resolution_frame_hash": resolution_frame_hash,
        }
        with self.resolutions_path.open("a", encoding="utf-8", newline="\n") as rf:
            rf.write(json.dumps(rec, sort_keys=True, ensure_ascii=False) + "\n")

    def list_pending_escalations(self) -> list[dict[str, Any]]:
        if not self.escalation_queue_path.exists():
            return []
        resolved_seqs: set[int] = set()
        if self.resolutions_path.exists():
            for ln in self.resolutions_path.read_text(encoding="utf-8").splitlines():
                if ln.strip():
                    resolved_seqs.add(int(json.loads(ln)["escalated_seq"]))
        pending: list[dict[str, Any]] = []
        for ln in self.escalation_queue_path.read_text(encoding="utf-8").splitlines():
            if not ln.strip():
                continue
            pkt = json.loads(ln)
            if int(pkt["seq"]) not in resolved_seqs:
                pending.append(pkt)
        return pending

    def escalation_depth(self) -> int:
        return len(self.list_pending_escalations())

    def current_state_from_blackbox(self) -> int:
        frames = self.read_frames(self.blackbox_path)
        return int(frames[-1]["state_after"]) if frames else 0

    @staticmethod
    def read_frames(blackbox_path: Path) -> list[dict[str, Any]]:
        if not blackbox_path.exists():
            return []
        text = blackbox_path.read_text(encoding="utf-8")
        frames: list[dict[str, Any]] = []
        for match in FRAME_RE.finditer(text):
            frames.append(json.loads(match.group(1)))
        return frames

    @staticmethod
    def replay_and_verify(blackbox_path: Path, artifacts_dir: Path, lut_filename: str = "a5_60.lut") -> ReplayReport:
        if not blackbox_path.exists():
            return ReplayReport(False, 0, 0, 0, 0, 0, 0, 0, GENESIS_HASH, f"Black box not found: {blackbox_path}")

        try:
            frames = AgentBridgeBlackBox.read_frames(blackbox_path)
        except Exception as exc:
            return ReplayReport(False, 0, 0, 0, 0, 0, 0, 0, GENESIS_HASH, f"JSON parse corruption: {exc}")

        socket = L2Socket(artifacts_dir, lut_filename=lut_filename, verify_sha=True)
        prev = GENESIS_HASH
        committed = 0
        halts = 0
        op_resolved = 0
        op_denied = 0
        halted_hashes: dict[int, str] = {}
        closed_halt_seqs: set[int] = set()

        for idx, env in enumerate(frames, start=1):
            if env.get("seq") != idx:
                return ReplayReport(False, idx - 1, committed, halts, op_resolved, op_denied, socket.state_click, socket.group_label, prev, f"Sequence gap at frame {idx}: got {env.get('seq')}")
            if env.get("prev_hash") != prev:
                return ReplayReport(False, idx - 1, committed, halts, op_resolved, op_denied, socket.state_click, socket.group_label, prev, f"Broken prev_hash link at frame {idx}")
            claimed_hash = str(env.get("entry_hash", ""))
            body = {k: v for k, v in env.items() if k not in ("prev_hash", "entry_hash")}
            recomputed = compute_entry_hash(prev, body)
            if recomputed != claimed_hash:
                return ReplayReport(
                    False,
                    idx - 1,
                    committed,
                    halts,
                    op_resolved,
                    op_denied,
                    socket.state_click,
                    socket.group_label,
                    prev,
                    f"TAMPER DETECTED at frame #{idx}: expected hash {claimed_hash[:16]}..., recomputed {recomputed[:16]}...",
                )
            if env.get("lut_sha256") != socket.lut_sha256:
                return ReplayReport(False, idx - 1, committed, halts, op_resolved, op_denied, socket.state_click, socket.group_label, prev, f"LUT SHA-256 mismatch at frame #{idx}")

            verdict = env["verdict"]
            if verdict in ("OPERATOR_RESOLVED", "OPERATOR_DENIED"):
                rev = env.get("operator_review")
                if not isinstance(rev, dict) or "escalated_seq" not in rev or "escalated_hash" not in rev:
                    return ReplayReport(False, idx - 1, committed, halts, op_resolved, op_denied, socket.state_click, socket.group_label, prev, f"Missing operator_review provenance at frame #{idx}")
                esc_seq = int(rev["escalated_seq"])
                esc_hash = str(rev["escalated_hash"])
                if esc_seq not in halted_hashes:
                    return ReplayReport(False, idx - 1, committed, halts, op_resolved, op_denied, socket.state_click, socket.group_label, prev, f"Forged operator resolution at frame #{idx}: seq #{esc_seq} was never a POISON_HALT")
                if halted_hashes[esc_seq] != esc_hash:
                    return ReplayReport(False, idx - 1, committed, halts, op_resolved, op_denied, socket.state_click, socket.group_label, prev, f"Mismatched escalated_hash at frame #{idx} for seq #{esc_seq}")
                if esc_seq in closed_halt_seqs:
                    return ReplayReport(False, idx - 1, committed, halts, op_resolved, op_denied, socket.state_click, socket.group_label, prev, f"Double-resolution replay detected at frame #{idx}: seq #{esc_seq} already closed")
                closed_halt_seqs.add(esc_seq)

            if verdict in ("COMMITTED", "OPERATOR_RESOLVED"):
                if env["state_before"] != socket.state_click:
                    return ReplayReport(False, idx - 1, committed, halts, op_resolved, op_denied, socket.state_click, socket.group_label, prev, f"State continuity mismatch before frame #{idx}")
                action_id = env["token"]["action_id"]
                tr = socket.step(action_id)
                if not tr.ok or tr.state_after != env["state_after"] or tr.group_label_after != env["group_label_after"]:
                    return ReplayReport(
                        False,
                        idx - 1,
                        committed,
                        halts,
                        op_resolved,
                        op_denied,
                        socket.state_click,
                        socket.group_label,
                        prev,
                        f"LUT state replay divergence at frame #{idx}: logged {env['state_after']}, replayed {tr.state_after}",
                    )
                if verdict == "COMMITTED":
                    committed += 1
                else:
                    op_resolved += 1
            elif verdict in ("POISON_HALT", "OPERATOR_DENIED"):
                if env["state_before"] != socket.state_click or env["state_after"] != socket.state_click:
                    return ReplayReport(False, idx - 1, committed, halts, op_resolved, op_denied, socket.state_click, socket.group_label, prev, f"Fail-closed violation: {verdict} frame #{idx} mutated state")
                if verdict == "POISON_HALT":
                    halts += 1
                    halted_hashes[idx] = recomputed
                else:
                    op_denied += 1
            else:
                return ReplayReport(False, idx - 1, committed, halts, op_resolved, op_denied, socket.state_click, socket.group_label, prev, f"Unknown verdict at frame #{idx}: {verdict}")

            prev = recomputed

        return ReplayReport(
            ok=True,
            frames_verified=len(frames),
            committed_crystal_steps=committed,
            poison_halts=halts,
            operator_resolved=op_resolved,
            operator_denied=op_denied,
            final_state_click=socket.state_click,
            final_group_label=socket.group_label,
            head_hash=prev,
            error=None,
        )
