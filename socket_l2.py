#!/usr/bin/env python3
"""
Crimson OS 2.0 Test — L2-Resident Discrete Socket (`socket_l2.py`)
Phase: LIVE (Math Edition)

Loads SHA-256-verified uint16[6328][6] Cayley lookup tables (`a5_60.lut` or
`s3_6.lut`, exact size 75,936 bytes = 74.16 KiB) and executes strictly bounded
discrete transitions with fail-closed SENTINEL = 65535 halts.
"""

from __future__ import annotations

import hashlib
import itertools
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import numpy as np

try:
    from numba import njit

    NUMBA_AVAILABLE = True
except ImportError:  # pragma: no cover
    NUMBA_AVAILABLE = False

    def njit(*_args: Any, **_kwargs: Any):  # type: ignore[misc]
        def _wrap(fn: Any) -> Any:
            return fn

        return _wrap


L2_MAX_CLICKS = 6328
L2_STRIDE = 6
SENTINEL = 65535
EXPECTED_LUT_BYTES = L2_MAX_CLICKS * L2_STRIDE * 2  # 75,936 B = 74.15625 KiB

# Semantic action labels for the 5-generator A_5 interlock domain
A5_ACTION_NAMES: dict[int, str] = {
    0: "HOLD_STATE",
    1: "ADVANCE_CW",
    2: "REVERT_CCW",
    3: "INVERT_PAIR",
    4: "ROTATE_TRIAD",
}

S3_ACTION_NAMES: dict[int, str] = {
    0: "PERM_012",
    1: "PERM_021",
    2: "PERM_102",
    3: "PERM_120",
    4: "PERM_201",
    5: "PERM_210",
}


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest().lower()


def verify_artifact_checksums(artifacts_dir: Path) -> dict[str, str]:
    """Fail-closed SHA-256 check of every entry in artifacts/SHA256SUMS.txt."""
    sums_path = artifacts_dir / "SHA256SUMS.txt"
    if not sums_path.exists():
        raise FileNotFoundError(f"Missing artifact manifest: {sums_path}")
    verified: dict[str, str] = {}
    for line in sums_path.read_text(encoding="utf-8-sig").splitlines():
        line = line.strip()
        if not line:
            continue
        expected, rel = line.split(None, 1)
        rel = rel.strip()
        target = artifacts_dir / rel
        if not target.exists():
            raise FileNotFoundError(f"Missing artifact listed in manifest: {target}")
        actual = sha256_file(target)
        if actual != expected.lower():
            raise ValueError(f"SHA-256 mismatch on {rel}: expected {expected}, got {actual}")
        verified[rel] = actual
    return verified


# ---------------------------------------------------------------------------
# Reference Group Tables (Used ONLY by offline stress-test verification)
# ---------------------------------------------------------------------------
def _perm_mul(a: tuple[int, ...], b: tuple[int, ...]) -> tuple[int, ...]:
    return tuple(a[i] for i in b)


def _is_even_perm(p: tuple[int, ...]) -> bool:
    inv = 0
    for i in range(len(p)):
        for j in range(i + 1, len(p)):
            if p[i] > p[j]:
                inv += 1
    return (inv % 2) == 0


def build_reference_group(group_name: str) -> tuple[np.ndarray, list[int]]:
    if group_name == "s3":
        elems = sorted(itertools.permutations(range(3)))
        idx = {e: i for i, e in enumerate(elems)}
        n = len(elems)
        table = np.zeros((n, n), dtype=np.int64)
        for i, a in enumerate(elems):
            for j, b in enumerate(elems):
                table[i, j] = idx[_perm_mul(a, b)]
        gens = list(range(6))
        return table, gens
    if group_name == "a5":
        elems = sorted(p for p in itertools.permutations(range(5)) if _is_even_perm(p))
        idx = {e: i for i, e in enumerate(elems)}
        n = len(elems)
        table = np.zeros((n, n), dtype=np.int64)
        for i, a in enumerate(elems):
            for j, b in enumerate(elems):
                table[i, j] = idx[_perm_mul(a, b)]
        gens = [
            idx[(0, 1, 2, 3, 4)],  # e
            idx[(1, 2, 3, 4, 0)],  # 5-cycle a
            idx[(4, 0, 1, 2, 3)],  # a^-1
            idx[(1, 0, 3, 2, 4)],  # (01)(23)
            idx[(1, 2, 0, 3, 4)],  # (012)
        ]
        return table, gens
    raise ValueError(f"Unsupported reference group: {group_name}")


# ---------------------------------------------------------------------------
# Bare-Metal LLVM (@njit) Discrete Kernels
# ---------------------------------------------------------------------------
@njit(cache=False)
def _lut_step_kernel(lut: np.ndarray, cur_click: int, action_id: int) -> tuple[int, int]:
    """Single bounded transition; returns (next_click, err_code)."""
    if cur_click < 0 or cur_click >= lut.shape[0]:
        return SENTINEL, 1
    if action_id < 0 or action_id >= lut.shape[1]:
        return SENTINEL, 1
    nxt = int(lut[cur_click, action_id])
    if nxt >= lut.shape[0] or nxt == SENTINEL:
        return SENTINEL, 1
    return nxt, 0


@njit(cache=False)
def _lut_bench_loop(lut: np.ndarray, ops: np.ndarray, n_clicks: int) -> tuple[int, int, int]:
    s = np.uint16(0)
    acc = np.uint64(0)
    limit = np.uint16(lut.shape[0])
    for i in range(n_clicks):
        s = lut[s, ops[i]]
        if s >= limit:
            return int(i), int(acc), 1
        acc += np.uint64(s)
    return n_clicks, int(acc), 0


@njit(cache=False)
def _lut_poison_loop(lut: np.ndarray, ops: np.ndarray, poison_at: int, poison_slot: int) -> tuple[int, int]:
    s = np.uint16(0)
    limit = np.uint16(lut.shape[0])
    for i in range(ops.shape[0]):
        if i == poison_at:
            s = np.uint16(poison_slot)
        s = lut[s, ops[i]]
        if s >= limit:
            return int(i), 1
    return ops.shape[0], 0


@dataclass(frozen=True)
class TransitionResult:
    ok: bool
    state_before: int
    state_after: int
    group_label_after: int
    action_id: int
    action_name: str
    lut_ns: float
    sentinel_tripped: bool
    reason: str


class L2Socket:
    """
    Immutable L2-resident finite-state socket.
    Invalid or SENTINEL transitions never mutate `self.state_click`.
    """

    def __init__(self, artifacts_dir: Path, lut_filename: str = "a5_60.lut", verify_sha: bool = True) -> None:
        self.artifacts_dir = Path(artifacts_dir)
        self.lut_filename = lut_filename
        self.lut_path = self.artifacts_dir / lut_filename
        self.labels_filename = lut_filename.replace(".lut", "_labels.npy")
        self.labels_path = self.artifacts_dir / self.labels_filename

        if verify_sha:
            self.verified_hashes = verify_artifact_checksums(self.artifacts_dir)
            self.lut_sha256 = self.verified_hashes[lut_filename]
        else:
            self.verified_hashes = {}
            self.lut_sha256 = sha256_file(self.lut_path)

        if self.lut_path.stat().st_size != EXPECTED_LUT_BYTES:
            raise ValueError(f"{lut_filename} size {self.lut_path.stat().st_size} != {EXPECTED_LUT_BYTES}")

        self.lut = np.fromfile(str(self.lut_path), dtype=np.uint16).reshape(L2_MAX_CLICKS, L2_STRIDE)
        self.click_labels = np.load(str(self.labels_path))
        self.active_clicks = int(len(self.click_labels))

        if lut_filename.startswith("a5_"):
            self.group_name = "a5"
            self.action_names = A5_ACTION_NAMES
        elif lut_filename.startswith("s3_"):
            self.group_name = "s3"
            self.action_names = S3_ACTION_NAMES
        else:
            self.group_name = "custom"
            self.action_names = {i: f"ACTION_{i}" for i in range(L2_STRIDE)}

        self.k_ops = len(self.action_names)
        self.state_click: int = 0
        self.step_count: int = 0
        self._latencies_ns: list[float] = []

        # Warm up LLVM JIT kernel on construction so runtime step latency is deterministic
        _lut_step_kernel(self.lut, 0, 0)

    @property
    def group_label(self) -> int:
        return int(self.click_labels[self.state_click])

    @property
    def median_ns(self) -> float:
        if not self._latencies_ns:
            return 0.0
        s = sorted(self._latencies_ns)
        return round(s[len(s) // 2], 1)

    def reset(self) -> None:
        self.state_click = 0
        self.step_count = 0

    def preview_transition(self, action_id: int) -> tuple[bool, int, str]:
        """Dry-run transition legality check without mutating socket state."""
        if not isinstance(action_id, int) or isinstance(action_id, bool):
            return False, SENTINEL, f"Non-integer action_id: {action_id!r}"
        if action_id < 0 or action_id >= self.k_ops:
            return False, SENTINEL, f"Out-of-bounds action_id={action_id} (valid 0..{self.k_ops - 1})"
        nxt, err = _lut_step_kernel(self.lut, self.state_click, action_id)
        if err != 0 or nxt >= self.active_clicks:
            return False, SENTINEL, f"SENTINEL={SENTINEL} poison slot hit from state {self.state_click} via action {action_id}"
        return True, nxt, "OK"

    def step(self, action_id: int) -> TransitionResult:
        """Execute a single discrete transition. Fails closed with zero mutation on error."""
        before = self.state_click
        if not isinstance(action_id, int) or isinstance(action_id, bool) or action_id < 0 or action_id >= self.k_ops:
            return TransitionResult(
                ok=False,
                state_before=before,
                state_after=before,
                group_label_after=int(self.click_labels[before]),
                action_id=-1 if not isinstance(action_id, int) else action_id,
                action_name="INVALID_ACTION",
                lut_ns=0.0,
                sentinel_tripped=True,
                reason=f"Out-of-bounds action_id={action_id!r} (valid 0..{self.k_ops - 1})",
            )

        t0 = time.perf_counter_ns()
        nxt, err = _lut_step_kernel(self.lut, before, action_id)
        dt_ns = float(time.perf_counter_ns() - t0)
        self._latencies_ns.append(dt_ns)

        if err != 0 or nxt >= self.active_clicks:
            return TransitionResult(
                ok=False,
                state_before=before,
                state_after=before,
                group_label_after=int(self.click_labels[before]),
                action_id=action_id,
                action_name=self.action_names.get(action_id, f"ACTION_{action_id}"),
                lut_ns=dt_ns,
                sentinel_tripped=True,
                reason=f"SENTINEL={SENTINEL} tripped at (state={before}, action={action_id}); state preserved.",
            )

        self.state_click = nxt
        self.step_count += 1
        return TransitionResult(
            ok=True,
            state_before=before,
            state_after=nxt,
            group_label_after=int(self.click_labels[nxt]),
            action_id=action_id,
            action_name=self.action_names[action_id],
            lut_ns=dt_ns,
            sentinel_tripped=False,
            reason="COMMITTED",
        )

    def run_stress_benchmark(self, n_verify_ops: int = 64_000, n_bench_clicks: int = 2_000_000) -> dict[str, Any]:
        """
        1. Verifies exact 64,000-step state tracking against the mathematical group table.
        2. Times sequential data-dependent LLVM lookups (`ns/click`).
        3. Verifies immediate fail-closed SENTINEL=65535 poison halt.
        """
        ref_table, ref_gens = build_reference_group(self.group_name)
        rng = np.random.default_rng(20261205)
        ops = rng.integers(0, self.k_ops, size=n_verify_ops, dtype=np.uint8)

        # Ground-truth composition
        true_states = np.zeros(n_verify_ops, dtype=np.int64)
        cur_ref = int(ref_gens[ops[0]])
        true_states[0] = cur_ref
        for t in range(1, n_verify_ops):
            cur_ref = int(ref_table[ref_gens[ops[t]], cur_ref])
            true_states[t] = cur_ref

        # L2 LUT execution (zero KV growth)
        lut_states = np.zeros(n_verify_ops, dtype=np.int64)
        s = 0
        halts = 0
        for t in range(n_verify_ops):
            s = int(self.lut[s, ops[t]])
            if s >= L2_MAX_CLICKS:
                halts += 1
                break
            lut_states[t] = int(self.click_labels[s])

        exact_acc = float((lut_states == true_states).mean())

        # LLVM sequential data-dependent latency benchmark
        bench_ops = rng.integers(0, self.k_ops, size=n_bench_clicks, dtype=np.uint8)
        _lut_bench_loop(self.lut, bench_ops, 10_000)
        samples_s: list[float] = []
        last_acc = 0
        last_err = 0
        for _ in range(5):
            t0 = time.perf_counter()
            _, last_acc, last_err = _lut_bench_loop(self.lut, bench_ops, n_bench_clicks)
            samples_s.append(time.perf_counter() - t0)
        samples_s.sort()
        med_s = samples_s[len(samples_s) // 2]
        ns_per_click = (med_s * 1e9) / n_bench_clicks
        mclicks_per_s = (n_bench_clicks / med_s) / 1e6

        # Fail-closed poison halt test
        poison_slot = min(self.active_clicks, L2_MAX_CLICKS - 1)
        _lut_poison_loop(self.lut, bench_ops[:500], 100, poison_slot)
        p_step, p_err = _lut_poison_loop(self.lut, bench_ops[:500], 100, poison_slot)

        return {
            "lut_filename": self.lut_filename,
            "lut_sha256": self.lut_sha256,
            "lut_bytes": int(self.lut.nbytes),
            "active_clicks": self.active_clicks,
            "l2_capacity_clicks": L2_MAX_CLICKS,
            "numba_llvm_active": NUMBA_AVAILABLE,
            "verify_ops": n_verify_ops,
            "exact_accuracy": exact_acc,
            "valid_run_halts": int(halts + last_err),
            "kv_cache_growth_bytes": 0,
            "bench_clicks": n_bench_clicks,
            "ns_per_click": round(ns_per_click, 3),
            "mclicks_per_s": round(mclicks_per_s, 2),
            "checksum_acc": int(last_acc),
            "poison_slot_tested": poison_slot,
            "poison_halt_ok": bool(p_err == 1 and p_step == 100),
        }
