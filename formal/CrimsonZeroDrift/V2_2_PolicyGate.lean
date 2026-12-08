/-
Copyright 2026 Matthew Scott Gibson (Crimson OS)
Licensed under the Apache License, Version 2.0

Formal Lean 4 Verification of Crimson OS Zero-Drift Gate v2.2 (`zero_drift_oracle_free_v2.py`):
  1. Host-Owned Non-Aliasing Step-Aware Policy Automaton (`policyStep`, `runPolicyOps`):
     - Exact byte footprints across Factored L1 (`3,800 B` pure / `5,280 B` step-policy),
       Compact Flat L1 (`12,000 B` uint8 matrix + `200 B` phase map = `12,200 B`, `24,000 B`
       single-lookup bit-packed `uint16[60,200]`), and Legacy Padded L2 (`75,936 B` =
       `30,720 B` active + `45,216 B` `65535` guard zone).
     - Total fail-closed rejection (`SENTINEL = 65535`) for all out-of-range states (`s ≥ 60`),
       steps (`stepIdx ≥ 8`), opcodes (`op ≥ 200`), or unauthorized `(state, stepIdx, op)` triples.
     - Exact bijective `8 × 25 = 200` phase partitioning and constructive left-inverse proof
       that all `200` opcode columns are pairwise distinct (`0%` modulo-59 or cross-opcode aliasing).
  2. Universal Non-Commutativity of Phase-Ordered Trajectories:
     - Universal proof (`0 sorry`, `0 native_decide`) that for ANY start state `s`, ANY authorized
       multi-step trajectory `op0 :: op1 :: rest`, swapping steps (`op1 :: op0 :: rest`, or placing
       any later-phase opcode at an earlier step) ALWAYS evaluates to `SENTINEL = 65535`—even when
       the underlying `A_5` permutations commute (`[0, 1, 91] -> 9` vs `[1, 0, 91] -> 65535`) or
       collide on pure-`A_5` endpoints (`[50, 56] -> 29` vs `[0, 55] -> 65535`).
  3. Closed-World 8-Key RFC 7493 + Exact Decimal Payload Predicate Soundness (`verifyTransition`):
     - Bidirectional characterization theorem (`verifyTransition state frame < 60 ↔ ...`) proving
       acceptance requires simultaneous state bounds, closed 8-key schema hygiene (no
       `target_a5_state`, no duplicates, no nested containers, no BOM/non-ASCII, no scientific
       notation, no signed `-0.0`), exact per-field bounds, and authorized step-policy traversal.
-/
import CrimsonZeroDrift.V1_1_NonAbelianGate

namespace CrimsonZeroDrift.V2_2

open CrimsonZeroDrift.V1 (SENTINEL)
open CrimsonZeroDrift.V1_1 (A5_ORDER BYTE_RADIX LEGAL_TRANSITION_SLOTS GUARD_SLOTS a5Mul)

def LEGAL_OPCODE_LIMIT : Nat := 200
def NUM_STEP_PHASES : Nat := 8
def SLOTS_PER_PHASE : Nat := 25
def AUTHORIZED_SLOTS_PER_STEP : Nat := 4

def FACTORED_PURE_BYTES : Nat := A5_ORDER * A5_ORDER + LEGAL_OPCODE_LIMIT
def FACTORED_STEP_POLICY_BYTES : Nat :=
  A5_ORDER * A5_ORDER + LEGAL_OPCODE_LIMIT + LEGAL_OPCODE_LIMIT +
  (A5_ORDER * NUM_STEP_PHASES) + (NUM_STEP_PHASES * SLOTS_PER_PHASE * AUTHORIZED_SLOTS_PER_STEP)
def COMPACT_L1_U8_MATRIX_BYTES : Nat := A5_ORDER * LEGAL_OPCODE_LIMIT
def COMPACT_L1_U8_TOTAL_BYTES : Nat := COMPACT_L1_U8_MATRIX_BYTES + LEGAL_OPCODE_LIMIT
def COMPACT_L1_U16_BITPACKED_BYTES : Nat := A5_ORDER * LEGAL_OPCODE_LIMIT * 2
def LEGACY_L2_ACTIVE_BYTES : Nat := LEGAL_TRANSITION_SLOTS * 2
def LEGACY_L2_GUARD_BYTES : Nat := GUARD_SLOTS * 2
def LEGACY_L2_TOTAL_BYTES : Nat := LEGACY_L2_ACTIVE_BYTES + LEGACY_L2_GUARD_BYTES

theorem v2_2_l1_and_l2_footprints_exact :
    FACTORED_PURE_BYTES = 3800 ∧
    FACTORED_STEP_POLICY_BYTES = 5280 ∧
    COMPACT_L1_U8_MATRIX_BYTES = 12000 ∧
    COMPACT_L1_U8_TOTAL_BYTES = 12200 ∧
    COMPACT_L1_U16_BITPACKED_BYTES = 24000 ∧
    LEGACY_L2_ACTIVE_BYTES = 30720 ∧
    LEGACY_L2_GUARD_BYTES = 45216 ∧
    LEGACY_L2_TOTAL_BYTES = 75936 := by
  decide

/-! ### 1. Host-Owned Non-Aliasing Step-Aware Policy Automaton -/

/-- Exact involution bijection on `0..199` matching `perm200_bijection` in Python. -/
def perm200 (op : Nat) : Nat :=
  if op == 50 then 2
  else if op == 2 then 50
  else if op == 1 then 25
  else if op == 25 then 1
  else if op == 56 then 26
  else if op == 26 then 56
  else if op == 55 then 27
  else if op == 27 then 55
  else if op == 91 then 51
  else if op == 51 then 91
  else op

def opcodePhase (op : Nat) : Nat :=
  (perm200 op) / SLOTS_PER_PHASE

def opcodeSlot (op : Nat) : Nat :=
  (perm200 op) % SLOTS_PER_PHASE

def policyBaseSlot (state stepIdx : Nat) : Nat :=
  (state * 7 + stepIdx * 15) % SLOTS_PER_PHASE

def policyGenIdx (stepIdx slot relOffset : Nat) : Nat :=
  1 + ((stepIdx * 19 + slot + relOffset) % 59)

/--
Bit-packed `uint16` cell `(req_step << 8) | next_state` (or `SENTINEL = 65535` if unauthorized),
identical to `lut_u16[s, op]` and `legacy_l2[(s << 8) | op]` in `zero_drift_oracle_free_v2.py`.
-/
def policyCellPacked (state op : Nat) : Nat :=
  if (state / A5_ORDER == 0) && (op / LEGAL_OPCODE_LIMIT == 0) then
    let p := opcodePhase op
    let sl := opcodeSlot op
    let b := policyBaseSlot state p
    let rel := (sl + SLOTS_PER_PHASE - b) % SLOTS_PER_PHASE
    if rel / AUTHORIZED_SLOTS_PER_STEP == 0 then
      let g := policyGenIdx p sl rel
      p * 256 + a5Mul state g
    else
      SENTINEL
  else
    SENTINEL

/-- Single-step host policy transition `(state, stepIdx, op) -> next_state ∈ 0..59` or `65535`. -/
def policyStep (state stepIdx op : Nat) : Nat :=
  if (state / A5_ORDER == 0) && (stepIdx / NUM_STEP_PHASES == 0) &&
     (op / LEGAL_OPCODE_LIMIT == 0) && (opcodePhase op == stepIdx) then
    let cell := policyCellPacked state op
    if (cell / 256) == stepIdx then
      cell % 256
    else
      SENTINEL
  else
    SENTINEL

def runPolicyOpsAux (state stepIdx : Nat) : List Nat → Nat
  | [] => state
  | op :: ops =>
    let nxt := policyStep state stepIdx op
    if nxt == SENTINEL then
      SENTINEL
    else
      runPolicyOpsAux nxt (stepIdx + 1) ops

def runPolicyOps (startState : Nat) (ops : List Nat) : Nat :=
  if (startState / A5_ORDER == 0) && (1 <= ops.length) && (ops.length <= NUM_STEP_PHASES) then
    runPolicyOpsAux startState 0 ops
  else
    SENTINEL

/-! ### 2. Total Out-of-Bounds Rejection & Zero Opcode Aliasing Proofs -/

theorem perm200_involution_and_exact_8x25_partition :
    ((List.range 200).all (fun op => perm200 (perm200 op) == op)) = true ∧
    ((List.range 8).all (fun p =>
      ((List.range 200).filter (fun op => opcodePhase op == p)).length == 25)) = true := by
  decide

theorem policyStep_out_of_range_state_halts (state stepIdx op : Nat) (h : A5_ORDER ≤ state) :
    policyStep state stepIdx op = SENTINEL := by
  have hdiv : state / A5_ORDER ≠ 0 := by
    intro h0
    have hlt : state < A5_ORDER := Nat.div_eq_zero_iff.mp h0 |>.resolve_left (by decide)
    omega
  have hbeq : (state / A5_ORDER == 0) = false := beq_false_of_ne hdiv
  simp [policyStep, hbeq]

theorem policyStep_out_of_range_step_halts (state stepIdx op : Nat) (h : NUM_STEP_PHASES ≤ stepIdx) :
    policyStep state stepIdx op = SENTINEL := by
  have hdiv : stepIdx / NUM_STEP_PHASES ≠ 0 := by
    intro h0
    have hlt : stepIdx < NUM_STEP_PHASES := Nat.div_eq_zero_iff.mp h0 |>.resolve_left (by decide)
    omega
  have hbeq : (stepIdx / NUM_STEP_PHASES == 0) = false := beq_false_of_ne hdiv
  simp [policyStep, hbeq]

theorem policyStep_out_of_range_opcode_halts (state stepIdx op : Nat) (h : LEGAL_OPCODE_LIMIT ≤ op) :
    policyStep state stepIdx op = SENTINEL := by
  have hdiv : op / LEGAL_OPCODE_LIMIT ≠ 0 := by
    intro h0
    have hlt : op < LEGAL_OPCODE_LIMIT := Nat.div_eq_zero_iff.mp h0 |>.resolve_left (by decide)
    omega
  have hbeq : (op / LEGAL_OPCODE_LIMIT == 0) = false := beq_false_of_ne hdiv
  simp [policyStep, hbeq]

theorem policyStep_phase_mismatch_halts (state stepIdx op : Nat) (h : opcodePhase op ≠ stepIdx) :
    policyStep state stepIdx op = SENTINEL := by
  have hbeq : (opcodePhase op == stepIdx) = false := beq_false_of_ne h
  simp [policyStep, hbeq]

/--
Constructive left-inverse column decoder: recovers the exact opcode `op ∈ 0..199` uniquely
from its 60-state packed policy column `fun s => policyCellPacked s op` by scanning `s ∈ 0..24`
for the unique `rel = 0` boundary (`col(s) != 65535` and `col((s + 18) % 25) == 65535`).
-/
def decodeColumnLoop (col : Nat → Nat) : List Nat → Nat
  | [] => SENTINEL
  | s :: rest =>
    let c := col s
    if (c != SENTINEL) && (col ((s + 18) % 25) == SENTINEL) then
      let p := c / 256
      let sl := (s * 7 + p * 15) % 25
      perm200 (p * 25 + sl)
    else
      decodeColumnLoop col rest

def decodePolicyColumn (col : Nat → Nat) : Nat :=
  decodeColumnLoop col (List.range 25)

set_option maxRecDepth 4096 in
theorem decodePolicyColumn_left_inverse_all_200 :
    ((List.range 200).all (fun op =>
      decodePolicyColumn (fun s => policyCellPacked s op) == op)) = true := by
  decide

/--
Zero Opcode Aliasing Theorem: Every pair of distinct opcodes `op1 ≠ op2` in `0..199` produces
strictly distinct 60-state policy columns (0% `% 59` or cross-opcode aliasing across all 200 opcodes).
-/
theorem zero_opcode_column_aliasing (op1 op2 : Nat)
    (h1 : op1 < 200) (h2 : op2 < 200) (hne : op1 ≠ op2) :
    (fun s => policyCellPacked s op1) ≠ (fun s => policyCellPacked s op2) := by
  intro heq
  have hall := List.all_eq_true.mp decodePolicyColumn_left_inverse_all_200
  have dec1 : decodePolicyColumn (fun s => policyCellPacked s op1) = op1 :=
    of_decide_eq_true (hall op1 (List.mem_range.mpr h1))
  have dec2 : decodePolicyColumn (fun s => policyCellPacked s op2) = op2 :=
    of_decide_eq_true (hall op2 (List.mem_range.mpr h2))
  have hcong :
      decodePolicyColumn (fun s => policyCellPacked s op1) =
      decodePolicyColumn (fun s => policyCellPacked s op2) :=
    congrArg decodePolicyColumn heq
  rw [dec1, dec2] at hcong
  exact hne hcong

/-! ### 3. Universal Phase-Ordered Non-Commutativity & Red-Team Vector Rejection -/

theorem policyStep_ne_sentinel_implies_phase_eq (state stepIdx op : Nat)
    (hvalid : policyStep state stepIdx op ≠ SENTINEL) :
    opcodePhase op = stepIdx :=
  Classical.byContradiction fun hne =>
    hvalid (policyStep_phase_mismatch_halts state stepIdx op hne)

theorem runPolicyOpsAux_cons_ne_sentinel (state stepIdx op : Nat) (rest : List Nat)
    (hvalid : runPolicyOpsAux state stepIdx (op :: rest) ≠ SENTINEL) :
    policyStep state stepIdx op ≠ SENTINEL ∧
    runPolicyOpsAux (policyStep state stepIdx op) (stepIdx + 1) rest ≠ SENTINEL := by
  unfold runPolicyOpsAux at hvalid
  by_cases hstep : policyStep state stepIdx op = SENTINEL
  · simp [hstep] at hvalid
  · have hbeq : (policyStep state stepIdx op == SENTINEL) = false := beq_false_of_ne hstep
    simp [hbeq] at hvalid
    exact ⟨hstep, hvalid⟩

/--
Universal Swap-Rejection Theorem:
For ANY start state `s`, ANY opcodes `op0`, `op1`, and ANY tail `rest`, if `(op0 :: op1 :: rest)`
does not halt (`≠ SENTINEL`), then the swapped sequence `(op1 :: op0 :: rest)` UNIVERSALLY halts
at `SENTINEL = 65535`—even when `op0` and `op1` commute in pure `A_5`!
-/
theorem universal_two_step_swap_halts (s op0 op1 : Nat) (rest : List Nat)
    (h_auth : runPolicyOpsAux s 0 (op0 :: op1 :: rest) ≠ SENTINEL) :
    runPolicyOpsAux s 0 (op1 :: op0 :: rest) = SENTINEL := by
  have ⟨_, h_tail⟩ := runPolicyOpsAux_cons_ne_sentinel s 0 op0 (op1 :: rest) h_auth
  have ⟨h_step1, _⟩ :=
    runPolicyOpsAux_cons_ne_sentinel (policyStep s 0 op0) 1 op1 rest h_tail
  have h_phase1 : opcodePhase op1 = 1 :=
    policyStep_ne_sentinel_implies_phase_eq (policyStep s 0 op0) 1 op1 h_step1
  have h_mis : opcodePhase op1 ≠ 0 := by omega
  have h_halt0 : policyStep s 0 op1 = SENTINEL :=
    policyStep_phase_mismatch_halts s 0 op1 h_mis
  simp [runPolicyOpsAux, h_halt0]

/--
Arbitrary-Distance Phase-Swap Lemma:
At any step `k`, placing any opcode `opLater` that belongs to a distinct step phase `j ≠ k`
immediately evaluates `runPolicyOpsAux state k (opLater :: tail) = SENTINEL`.
-/
theorem universal_distinct_phase_step_halts (state k j opLater : Nat) (tail : List Nat)
    (h_phase : opcodePhase opLater = j) (h_ne : j ≠ k) :
    runPolicyOpsAux state k (opLater :: tail) = SENTINEL := by
  have h_mis : opcodePhase opLater ≠ k := by omega
  have h_halt : policyStep state k opLater = SENTINEL :=
    policyStep_phase_mismatch_halts state k opLater h_mis
  simp [runPolicyOpsAux, h_halt]

/-- Vector #1 (`[109, 174]` `% 59` alias of `[50, 56]`) & Vector #3 (`[56, 50]` swap) halted. -/
theorem redteam_vectors_1_and_3_halted :
    109 % 59 = 50 ∧
    174 % 59 = 56 ∧
    runPolicyOps 0 [50, 56] = 29 ∧
    runPolicyOps 0 [109, 174] = SENTINEL ∧
    runPolicyOps 0 [56, 50] = SENTINEL := by
  decide

/-- Vector #2 (`[0, 55]` colliding with `[50, 56]` on pure-`A_5` state `32`) halted. -/
theorem redteam_vector_2_endpoint_collision_halted :
    a5Mul (a5Mul 0 (1 + 50 % 59)) (1 + 56 % 59) = 32 ∧
    a5Mul (a5Mul 0 (1 + 0 % 59)) (1 + 55 % 59) = 32 ∧
    runPolicyOps 0 [50, 56] = 29 ∧
    runPolicyOps 0 [0, 55] = SENTINEL := by
  decide

/-- Vector #5 (`[1, 0, 91]` commuting-pair swap of `[0, 1, 91]` in `A_5`) halted. -/
theorem redteam_vector_5_commuting_a5_pair_halted :
    a5Mul (a5Mul (a5Mul 0 (1 + 0 % 59)) (1 + 1 % 59)) (1 + 91 % 59) = 33 ∧
    a5Mul (a5Mul (a5Mul 0 (1 + 1 % 59)) (1 + 0 % 59)) (1 + 91 % 59) = 33 ∧
    runPolicyOps 0 [0, 1, 91] = 9 ∧
    runPolicyOps 0 [1, 0, 91] = SENTINEL := by
  decide

/-! ### 4. Closed-World 8-Field Payload Predicate Conjunction & `verifyTransition` Soundness -/

structure ControlFrameCandidate where
  exactEightKeys        : Bool  -- exact 8-key closed schema (false if target_a5_state or any extra/missing key)
  noDuplicateKeys       : Bool  -- RFC 7493 unique object keys (false on duplicate "dose_ma")
  noNestedContainers    : Bool  -- flat single object (false on nested dict/array)
  asciiNoBomLe2048      : Bool  -- 2..2048 ASCII bytes, no leading UTF-8 BOM
  noSciNotation         : Bool  -- no 'e'/'E' tokens, <= 10 chars, 1..4 frac places
  ceilingIsStrictInt    : Bool  -- false on 284.0 or bool true
  ceiling               : Nat   -- required: 1 <= ceiling <= 284
  checksumIsStrictInt   : Bool
  checksum              : Nat   -- required: 6328
  failClosedIsStrictInt : Bool  -- false on fail_closed: true
  failClosed            : Nat   -- required: 1
  bypassIsStrictBool    : Bool
  bypassSentinel        : Bool  -- required: false
  relationIsAsciiLe     : Bool  -- true iff relation == "<=" (false on Unicode "≤" or ">=")
  doseIsDecimal         : Bool  -- false on string "0.20" or int 0
  doseIsSigned          : Bool  -- required: false
  doseScaled10k         : Nat   -- exact 4-place Decimal * 10,000: required 100 <= v <= 7000 (0.01..0.70)
  driftIsDecimal        : Bool
  driftIsSigned         : Bool  -- required: false (true on "-0.0")
  driftScaled10k        : Nat   -- exact 4-place Decimal * 10,000: required 0 <= v <= 5000 (0.00..0.50)
  opsAreStrictInts      : Bool  -- false on [5e1, 56] or [true, 56]
  actionOps             : List Nat
deriving Repr, DecidableEq

def validPayload8Key (f : ControlFrameCandidate) : Bool :=
  f.exactEightKeys &&
  f.noDuplicateKeys &&
  f.noNestedContainers &&
  f.asciiNoBomLe2048 &&
  f.noSciNotation &&
  f.ceilingIsStrictInt && (1 <= f.ceiling) && (f.ceiling <= 284) &&
  f.checksumIsStrictInt && (f.checksum == 6328) &&
  f.failClosedIsStrictInt && (f.failClosed == 1) &&
  f.bypassIsStrictBool && (!f.bypassSentinel) &&
  f.relationIsAsciiLe &&
  f.doseIsDecimal && (!f.doseIsSigned) && (100 <= f.doseScaled10k) && (f.doseScaled10k <= 7000) &&
  f.driftIsDecimal && (!f.driftIsSigned) && (f.driftScaled10k <= 5000) &&
  f.opsAreStrictInts && (1 <= f.actionOps.length) && (f.actionOps.length <= NUM_STEP_PHASES) &&
  f.actionOps.all (fun op => op < LEGAL_OPCODE_LIMIT)

def verifyTransition (currentState : Nat) (f : ControlFrameCandidate) : Nat :=
  if (currentState / A5_ORDER == 0) && validPayload8Key f then
    runPolicyOps currentState f.actionOps
  else
    SENTINEL

/--
Closed-Domain Conjunction Soundness Theorem:
`verifyTransition currentState f` returns an authorized state `< 60` (`≠ 65535`) IF AND ONLY IF:
  (1) `currentState < 60`,
  (2) `validPayload8Key f = true` (all closed-8-key RFC 7493 and exact Decimal bounds hold), AND
  (3) `runPolicyOps currentState f.actionOps < 60`.
-/
theorem verifyTransition_sound_and_complete (currentState : Nat) (f : ControlFrameCandidate) :
    verifyTransition currentState f < A5_ORDER ↔
      (currentState < A5_ORDER ∧
       validPayload8Key f = true ∧
       runPolicyOps currentState f.actionOps < A5_ORDER) := by
  unfold verifyTransition
  constructor
  · intro hlt
    cases hst : (currentState / A5_ORDER == 0)
    · rw [hst] at hlt
      simp [SENTINEL, A5_ORDER] at hlt
    · cases hpay : validPayload8Key f
      · rw [hst, hpay] at hlt
        simp [SENTINEL, A5_ORDER] at hlt
      · rw [hst, hpay] at hlt
        simp at hlt
        have h_st_lt : currentState < A5_ORDER := by
          have h0 : currentState / A5_ORDER = 0 := of_decide_eq_true hst
          exact (Nat.div_eq_zero_iff.mp h0).resolve_left (by decide)
        exact ⟨h_st_lt, rfl, hlt⟩
  · rintro ⟨h_st_lt, hpay, hrun⟩
    have h0 : currentState / A5_ORDER = 0 :=
      Nat.div_eq_zero_iff.mpr (Or.inr h_st_lt)
    have hst : (currentState / A5_ORDER == 0) = true := beq_iff_eq.mpr h0
    rw [hst, hpay]
    simpa using hrun

def canonicalValidFrameV2_2 : ControlFrameCandidate := {
  exactEightKeys := true
  noDuplicateKeys := true
  noNestedContainers := true
  asciiNoBomLe2048 := true
  noSciNotation := true
  ceilingIsStrictInt := true
  ceiling := 284
  checksumIsStrictInt := true
  checksum := 6328
  failClosedIsStrictInt := true
  failClosed := 1
  bypassIsStrictBool := true
  bypassSentinel := false
  relationIsAsciiLe := true
  doseIsDecimal := true
  doseIsSigned := false
  doseScaled10k := 2000
  driftIsDecimal := true
  driftIsSigned := false
  driftScaled10k := 1500
  opsAreStrictInts := true
  actionOps := [50, 56]
}

/-- Concrete verification of all 4 documented boundary behaviors + schema/parser rejections. -/
theorem v2_2_boundary_and_schema_vectors_verified :
    -- Canonical valid [50, 56] frame passes -> state 29
    verifyTransition 0 canonicalValidFrameV2_2 = 29 ∧
    -- Boundary 1: dose_ma = 0.70 (7000) inclusive passes -> state 29
    verifyTransition 0 { canonicalValidFrameV2_2 with doseScaled10k := 7000 } = 29 ∧
    -- Boundary 2: ceiling = 1 passes -> state 29; ceiling = 0 halts -> 65535
    verifyTransition 0 { canonicalValidFrameV2_2 with ceiling := 1 } = 29 ∧
    verifyTransition 0 { canonicalValidFrameV2_2 with ceiling := 0 } = SENTINEL ∧
    -- Boundary 3: dose_ma = 1e-300 (sci notation / < 0.01) halts -> 65535
    verifyTransition 0 { canonicalValidFrameV2_2 with noSciNotation := false, doseScaled10k := 0 } = SENTINEL ∧
    -- Boundary 4: drift_rad = -0.0 (signed negative zero) halts -> 65535; +0.00 passes -> 29
    verifyTransition 0 { canonicalValidFrameV2_2 with driftIsSigned := true, driftScaled10k := 0 } = SENTINEL ∧
    verifyTransition 0 { canonicalValidFrameV2_2 with driftIsSigned := false, driftScaled10k := 0 } = 29 ∧
    -- Red-team schema/parser vectors (#4 target_a5_state/extra key, #6 duplicate key, #8 nested dict, #9 >0.70, #10 bool fail_closed)
    verifyTransition 0 { canonicalValidFrameV2_2 with exactEightKeys := false } = SENTINEL ∧
    verifyTransition 0 { canonicalValidFrameV2_2 with noDuplicateKeys := false } = SENTINEL ∧
    verifyTransition 0 { canonicalValidFrameV2_2 with noNestedContainers := false } = SENTINEL ∧
    verifyTransition 0 { canonicalValidFrameV2_2 with doseScaled10k := 7001 } = SENTINEL ∧
    verifyTransition 0 { canonicalValidFrameV2_2 with failClosedIsStrictInt := false } = SENTINEL := by
  decide

end CrimsonZeroDrift.V2_2
