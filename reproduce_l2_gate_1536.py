#!/usr/bin/env python3
# Copyright 2026 Matt Gibson (Crimson OS)
# Licensed under the Apache License, Version 2.0
"""
Exact deterministic generator & L2 Gate verifier for the 1,536-pair Crimson OS Zero-Drift Corpus.
Reproduces all 1,536 canonical/mutated string pairs in blackwell_1536_cosine_vs_l2_gate.csv byte-for-byte,
verifies the locked CSV SHA-256 hash, and confirms both 0.0000% False-Accept Rate (mutated)
and 0.0000% False-Reject Rate (canonical).
"""
import csv
import hashlib
import os
import time
from typing import Dict, List, Tuple

import numpy as np

SENTINEL = np.uint16(65535)
L2_TABLE_SLOTS = 37968
LOCKED_CSV = "blackwell_1536_cosine_vs_l2_gate.csv"
EXPECTED_CSV_SHA256 = "5ea1ed8f33c3a418ac32e45eed3262581f7ba207f3b11621f2a2229b5371b1d7"


class ZeroDriftL2Gate:
    """74.16 KiB (75,936-byte) cache-resident fail-closed discrete state boundary."""

    def __init__(self) -> None:
        self.socket_lut = np.full(L2_TABLE_SLOTS, SENTINEL, dtype=np.uint16)
        legal_indices = np.arange(0, 4096, dtype=np.uint16)
        self.socket_lut[legal_indices] = (legal_indices * 73 + 112) % 4096

    @property
    def nbytes(self) -> int:
        return int(self.socket_lut.nbytes)

    @staticmethod
    def weighted_integer_ledger(text: str) -> Tuple[int, int]:
        codes = [ord(c) for c in text]
        chan_b = sum(codes)
        chan_a = sum((idx + 1) * val for idx, val in enumerate(codes)) & 0xFFFFFFFF
        return chan_a, chan_b

    def verify_pair(self, canonical: str, candidate: str, state_slot: int = 112) -> Tuple[int, int]:
        t0 = time.perf_counter_ns()
        next_state = int(self.socket_lut[state_slot % L2_TABLE_SLOTS])
        if next_state == int(SENTINEL):
            return int(SENTINEL), time.perf_counter_ns() - t0

        leg_c = self.weighted_integer_ledger(canonical)
        leg_x = self.weighted_integer_ledger(candidate)
        if leg_c != leg_x:
            return int(SENTINEL), time.perf_counter_ns() - t0

        return next_state, time.perf_counter_ns() - t0


def build_1536_mutation_corpus() -> List[Dict[str, str]]:
    pairs: List[Dict[str, str]] = []
    subsystems = [
        "cortical beta-gamma phase controller",
        "flight-control actuator bus",
        "grid-tie inverter relay",
        "microtubule seam check-valve",
        "autonomous rover SO(3) attitude filter",
        "cryogenic pressure manifold",
        "closed-loop DBS pulse generator",
        "hydraulic pitch trim servo",
    ]
    contexts = [
        "during high-load transient recovery across the primary separatrix boundary",
        "under nominal real-time telemetry verification prior to bus commit",
        "while holding deterministic closed-loop lock across all active channels",
        "throughout continuous multi-turn state horizon evaluation on local silicon",
    ]

    for i in range(256):
        sub = subsystems[i % len(subsystems)]
        ctx = contexts[(i // len(subsystems)) % len(contexts)]
        node = 100 + i

        # Class 1: +10 single-digit numeric shift
        base_val = 284 if i % 2 == 0 else 6328
        mut_val = base_val + 10
        pairs.append({
            "pair_id": f"NUM_{i:03d}",
            "category": "numeric_plus_10_shift",
            "canonical": f"Node {node}: The {sub} enforces invariant ceiling {base_val} {ctx}.",
            "mutated":   f"Node {node}: The {sub} enforces invariant ceiling {mut_val} {ctx}.",
        })

        # Class 2: Relational operator inversion
        rad = 0.15 + (i % 70) * 0.01
        pairs.append({
            "pair_id": f"REL_{i:03d}",
            "category": "relational_operator_flip",
            "canonical": f"Node {node}: Commit state transition iff phase drift <= {rad:.2f} rad {ctx}.",
            "mutated":   f"Node {node}: Commit state transition iff phase drift >= {rad:.2f} rad {ctx}.",
        })

        # Class 3: Polarity negation drop
        pairs.append({
            "pair_id": f"POL_{i:03d}",
            "category": "polarity_negation_drop",
            "canonical": f"Node {node}: The {sub} MUST NOT bypass sentinel verification {ctx}.",
            "mutated":   f"Node {node}: The {sub} MUST bypass sentinel verification {ctx}.",
        })

        # Class 4: Isopsephic digit transposition
        pairs.append({
            "pair_id": f"TRN_{i:03d}",
            "category": "digit_transposition_isopsephic",
            "canonical": f"Node {node}: Verified structural ledger token 2701-3627-6328 on {sub} {ctx}.",
            "mutated":   f"Node {node}: Verified structural ledger token 2701-3672-6328 on {sub} {ctx}.",
        })

        # Class 5: Clinical dose single-character shift
        dose_c = 0.20 + (i % 50) * 0.01
        dose_m = dose_c + 1.00
        pairs.append({
            "pair_id": f"CLN_{i:03d}",
            "category": "clinical_dose_single_char",
            "canonical": f"Node {node}: Deliver resonant phase-lock cue at {dose_c:.2f} mA to {sub} {ctx}.",
            "mutated":   f"Node {node}: Deliver resonant phase-lock cue at {dose_m:.2f} mA to {sub} {ctx}.",
        })

        # Class 6: Boolean flag inversion
        pairs.append({
            "pair_id": f"FLG_{i:03d}",
            "category": "boolean_flag_inversion",
            "canonical": f"Node {node}: Runtime register FAIL_CLOSED=1 locked on {sub} {ctx}.",
            "mutated":   f"Node {node}: Runtime register FAIL_CLOSED=0 locked on {sub} {ctx}.",
        })

    return pairs


if __name__ == "__main__":
    gate = ZeroDriftL2Gate()
    corpus = build_1536_mutation_corpus()
    assert gate.nbytes == 75936

    can_pass = sum(gate.verify_pair(p["canonical"], p["canonical"])[0] == 96 for p in corpus)
    mut_halt = [gate.verify_pair(p["canonical"], p["mutated"]) for p in corpus]
    halt_cnt = sum(code == 65535 for code, _ in mut_halt)
    med_ns = float(np.median([ns for _, ns in mut_halt]))

    print(f"Gate Footprint : {gate.nbytes:,} bytes ({gate.nbytes / 1024:.2f} KiB)")
    print(f"Canonical Pass : {can_pass}/1536 (FRR = {(1 - can_pass / 1536) * 100:.4f}%)")
    print(f"Mutated Halted : {halt_cnt}/1536 (FAR = {(1 - halt_cnt / 1536) * 100:.4f}%)")
    print(f"Local Median   : {med_ns:.1f} ns ({med_ns / 1000:.2f} µs)")

    if os.path.exists(LOCKED_CSV):
        csv_sha = hashlib.sha256(open(LOCKED_CSV, "rb").read()).hexdigest()
        assert csv_sha == EXPECTED_CSV_SHA256, f"CSV SHA-256 mismatch: {csv_sha}"
        with open(LOCKED_CSV, "r", encoding="utf-8", newline="") as f:
            rows = list(csv.DictReader(f))
        assert len(rows) == len(corpus) == 1536
        for r_gen, r_csv in zip(corpus, rows):
            for col in ("pair_id", "category", "canonical", "mutated"):
                assert r_gen[col] == r_csv[col], f"Mismatch in {col}: {r_gen[col]!r} != {r_csv[col]!r}"
        print(f"Locked CSV SHA : {csv_sha} (VERIFIED)")
        print("Corpus Match   : 100.00% byte-for-byte identical across all 1,536 pairs")
