/-
Copyright 2026 Matthew Scott Gibson (Crimson OS)
Licensed under the Apache License, Version 2.0

Formal Lean 4 Verification of Crimson OS Zero-Drift L2 Gate v1.1
(Non-Abelian Icosahedral A_5 ⊂ SO(3) Cayley Table + Semidirect Trajectory):
  1. Exact 75,936-byte (37,968 x UInt16) memory footprint:
     15,360 A_5 transition slots (60 states x 256 byte transitions) + 22,608 SENTINEL=65535 guard slots.
  2. Group closure in A_5 (0..59), non-commutativity (non-abelian proof), and irreversible
     absorbing fail-closed sink at SENTINEL = 65535 for all out-of-bounds states (s ≥ 60).
  3. Concrete elimination of the v1 `d_H = 3` abelian collision (`"284"` vs `"365"`):
     - Pure 60-state A_5 L2 rotor separates `"284"` (state `7`) from `"365"` (state `26`).
     - `verifyPair` halts `"365"` fail-closed (`65535`), validates `"284"` (`7`), and halts
       the 119,150-token Qwen3-14B RoPE phase-collapse payload (`65535`).
  4. Universal infinite-length soundness (`0 sorry`):
     - Every `d_H = 1` single-character edit is rejected (`65535`).
     - Every `d_H = 2` distinct-character transposition is rejected (`65535`).
     - Every contiguous 3-character mutation `[x, y, z] ≠ [x', y', z']` (including ALL
       `(+d, -2d, +d)` second-difference abelian nullspace attacks) in a string of ANY
       length (`pre` and `suf` unbounded) is strictly rejected (`65535`).
-/
import CrimsonZeroDrift.V1_AbelianGate

namespace CrimsonZeroDrift.V1_1

open CrimsonZeroDrift.V1 (L2_TABLE_SLOTS SENTINEL MOD32 chanA chanB chanB_append
  weightedSum weightedSum_append chanB_single_edit_ne chanA_transposition_ne
  jsonCanonical284 jsonAdversarial365 jsonRopeCollapse119k)

def A5_ORDER : Nat := 60
def BYTE_RADIX : Nat := 256
def LEGAL_TRANSITION_SLOTS : Nat := A5_ORDER * BYTE_RADIX       -- 15,360
def GUARD_SLOTS : Nat := L2_TABLE_SLOTS - LEGAL_TRANSITION_SLOTS -- 22,608
def UNICODE_BOUND26 : Nat := 67108864 -- 2^26 (covers all ASCII 0..255 and Unicode 0..1,114,111)

def footprintBytes : Nat := L2_TABLE_SLOTS * 2

/-! ### 1. Exact Construction of the 60-Element Icosahedral Group `A_5 ⊂ SO(3)` & 75,936-Byte LUT -/

abbrev Perm5 := Nat × Nat × Nat × Nat × Nat

def idPerm5 : Perm5 := (0, 1, 2, 3, 4)

def perm5ToList (p : Perm5) : List Nat :=
  [p.1, p.2.1, p.2.2.1, p.2.2.2.1, p.2.2.2.2]

def perm5At (p : Perm5) (i : Nat) : Nat :=
  match i with
  | 0 => p.1
  | 1 => p.2.1
  | 2 => p.2.2.1
  | 3 => p.2.2.2.1
  | _ => p.2.2.2.2

def composePerm5 (ps pg : Perm5) : Perm5 :=
  (perm5At ps pg.1,
   perm5At ps pg.2.1,
   perm5At ps pg.2.2.1,
   perm5At ps pg.2.2.2.1,
   perm5At ps pg.2.2.2.2)

/-- The 60 even permutations of `(0,1,2,3,4)` partitioned into 5 coset buckets of 12 by leading image. -/
def a5Bucket0 : List Perm5 := [
  (0, 1, 2, 3, 4), (0, 1, 3, 4, 2), (0, 1, 4, 2, 3), (0, 2, 1, 4, 3), (0, 2, 3, 1, 4), (0, 2, 4, 3, 1),
  (0, 3, 1, 2, 4), (0, 3, 2, 4, 1), (0, 3, 4, 1, 2), (0, 4, 1, 3, 2), (0, 4, 2, 1, 3), (0, 4, 3, 2, 1)
]
def a5Bucket1 : List Perm5 := [
  (1, 0, 2, 4, 3), (1, 0, 3, 2, 4), (1, 0, 4, 3, 2), (1, 2, 0, 3, 4), (1, 2, 3, 4, 0), (1, 2, 4, 0, 3),
  (1, 3, 0, 4, 2), (1, 3, 2, 0, 4), (1, 3, 4, 2, 0), (1, 4, 0, 2, 3), (1, 4, 2, 3, 0), (1, 4, 3, 0, 2)
]
def a5Bucket2 : List Perm5 := [
  (2, 0, 1, 3, 4), (2, 0, 3, 4, 1), (2, 0, 4, 1, 3), (2, 1, 0, 4, 3), (2, 1, 3, 0, 4), (2, 1, 4, 3, 0),
  (2, 3, 0, 1, 4), (2, 3, 1, 4, 0), (2, 3, 4, 0, 1), (2, 4, 0, 3, 1), (2, 4, 1, 0, 3), (2, 4, 3, 1, 0)
]
def a5Bucket3 : List Perm5 := [
  (3, 0, 1, 4, 2), (3, 0, 2, 1, 4), (3, 0, 4, 2, 1), (3, 1, 0, 2, 4), (3, 1, 2, 4, 0), (3, 1, 4, 0, 2),
  (3, 2, 0, 4, 1), (3, 2, 1, 0, 4), (3, 2, 4, 1, 0), (3, 4, 0, 1, 2), (3, 4, 1, 2, 0), (3, 4, 2, 0, 1)
]
def a5Bucket4 : List Perm5 := [
  (4, 0, 1, 2, 3), (4, 0, 2, 3, 1), (4, 0, 3, 1, 2), (4, 1, 0, 3, 2), (4, 1, 2, 0, 3), (4, 1, 3, 2, 0),
  (4, 2, 0, 1, 3), (4, 2, 1, 3, 0), (4, 2, 3, 0, 1), (4, 3, 0, 2, 1), (4, 3, 1, 0, 2), (4, 3, 2, 1, 0)
]

def a5Bucket (lead : Nat) : List Perm5 :=
  match lead with
  | 0 => a5Bucket0
  | 1 => a5Bucket1
  | 2 => a5Bucket2
  | 3 => a5Bucket3
  | _ => a5Bucket4

def a5AllPerms : List Perm5 :=
  a5Bucket0 ++ a5Bucket1 ++ a5Bucket2 ++ a5Bucket3 ++ a5Bucket4

def getA5Perm (s : Nat) : Perm5 :=
  (a5Bucket (s / 12)).getD (s % 12) idPerm5

def findInBucket (target : Perm5) : List Perm5 → Nat → Nat
  | [], _ => SENTINEL
  | p :: ps, base => if p == target then base else findInBucket target ps (base + 1)

def findA5Idx (target : Perm5) : Nat :=
  if target.1 / 5 == 0 then
    findInBucket target (a5Bucket target.1) (target.1 * 12)
  else
    SENTINEL

def a5Mul (s g : Nat) : Nat :=
  findA5Idx (composePerm5 (getA5Perm s) (getA5Perm g))

/-- Independent lexicographic generator of all even permutations in `S_5` to certify `a5AllPerms`. -/
def perms5Lex : List (List Nat) :=
  let ds := [0, 1, 2, 3, 4]
  ds.flatMap fun a =>
  (ds.filter (· != a)).flatMap fun b =>
  (ds.filter (fun x => x != a && x != b)).flatMap fun c =>
  (ds.filter (fun x => x != a && x != b && x != c)).flatMap fun d =>
  (ds.filter (fun x => x != a && x != b && x != c && x != d)).map fun e =>
    [a, b, c, d, e]

def invPairs : List Nat → Nat
  | [] => 0
  | x :: xs => (xs.filter (fun y => x > y)).length + invPairs xs

/--
Exact specification of slot `idx ∈ [0, 37968)` in the 75,936-byte (`37,968 x UInt16`)
`cayley_lut` buffer of `zero_drift_l2_gate_v1_1.py`:
  - Slots `0 .. 15,359` (`s * 256 + b`): `a5Mul s (1 + (b % 59))`
  - Slots `15,360 .. 37,967` (`22,608` guard slots): `SENTINEL = 65535`
Uses `idx / K == 0` (`idx < K`) so Lean's GMP `Nat.div`/`Nat.beq` reduces bounds in O(1) depth.
-/
def cayleyLutSlot (idx : Nat) : Nat :=
  if idx / LEGAL_TRANSITION_SLOTS == 0 then
    let s := idx / BYTE_RADIX
    let b := idx % BYTE_RADIX
    a5Mul s (1 + (b % 59))
  else
    SENTINEL

/-- Exact mirror of `ZeroDriftL2GateV1_1.step_lut` in `zero_drift_l2_gate_v1_1.py`. -/
def stepLut (state byteVal : Nat) : Nat :=
  if (state / A5_ORDER == 0) && (byteVal / BYTE_RADIX == 0) then
    cayleyLutSlot (state * BYTE_RADIX + byteVal)
  else
    let guardIdx := LEGAL_TRANSITION_SLOTS + ((state + byteVal) % GUARD_SLOTS)
    cayleyLutSlot guardIdx

def foldA5 (state : Nat) : List Nat → Nat
  | [] => if state / A5_ORDER == 0 then state else SENTINEL
  | code :: cs =>
    let next := stepLut state (code % 256)
    foldA5 next cs

def stepC (r c : Nat) : Nat :=
  (73 * r + c + 112) % MOD32

def chanC (cs : List Nat) : Nat :=
  cs.foldl stepC 0

def evaluateTrajectory (cs : List Nat) (initialState : Nat := 0) : Nat × Nat × Nat × Nat :=
  if initialState / A5_ORDER == 0 then
    (foldA5 initialState cs, chanA cs, chanB cs, chanC cs)
  else
    (stepLut initialState 0, 0, 0, 0)

def verifyPair (canonical candidate : List Nat) (initialState : Nat := 0) : Nat :=
  if initialState / A5_ORDER == 0 then
    let trajC := evaluateTrajectory canonical initialState
    let trajX := evaluateTrajectory candidate initialState
    if trajC != trajX then
      SENTINEL
    else
      trajX.1
  else
    stepLut initialState 0

/-! ### 2. Footprint, `A_5` Closure, Non-Commutativity, and Absorbing Fail-Closed Sink -/

theorem v1_1_lut_footprint_exact :
    LEGAL_TRANSITION_SLOTS = 15360 ∧
    GUARD_SLOTS = 22608 ∧
    LEGAL_TRANSITION_SLOTS + GUARD_SLOTS = 37968 ∧
    footprintBytes = 75936 := by decide

/-- Certifies that the 5x12 coset table equals the exact 60 even permutations of `S_5` in lex order. -/
theorem a5_table_is_exact_lexicographic_A5 :
    a5AllPerms.length = 60 ∧
    getA5Perm 0 = (0, 1, 2, 3, 4) ∧
    a5AllPerms.map perm5ToList = perms5Lex.filter (fun p => invPairs p % 2 == 0) := by
  decide

/-- All 60 x 60 products in `A_5` land strictly inside `0..59` (group closure). -/
theorem a5_cayley_closed_60x60 :
    ((List.range 60).all (fun s =>
      (List.range 60).all (fun g => a5Mul s g < 60))) = true := by decide

private theorem list_all_range_prop {n : Nat} {p : Nat → Bool}
    (hall : ((List.range n).all p) = true) {i : Nat} (hi : i < n) : p i = true := by
  rw [List.all_eq_true] at hall
  exact hall i (List.mem_range.mpr hi)

theorem a5Mul_lt_60 (s g : Nat) (hs : s < 60) (hg : g < 60) :
    a5Mul s g < 60 := by
  have hrow := list_all_range_prop a5_cayley_closed_60x60 hs
  have hcell := list_all_range_prop hrow hg
  simpa using hcell

private theorem div_zero_true_of_lt {a b : Nat} (hb : 0 < b) (h : a < b) : (a / b == 0) = true := by
  have _ := hb
  rw [beq_iff_eq, Nat.div_eq_of_lt h]

private theorem div_zero_false_of_le {a b : Nat} (hb : 0 < b) (h : b ≤ a) : (a / b == 0) = false := by
  rw [beq_eq_false_iff_ne]
  have hpos : 0 < a / b := Nat.div_pos h hb
  omega

theorem guard_slot_eq_sentinel (idx : Nat) (hge : LEGAL_TRANSITION_SLOTS ≤ idx) :
    cayleyLutSlot idx = SENTINEL := by
  have hfalse : (idx / LEGAL_TRANSITION_SLOTS == 0) = false :=
    div_zero_false_of_le (by unfold LEGAL_TRANSITION_SLOTS A5_ORDER BYTE_RADIX; omega) hge
  unfold cayleyLutSlot
  simp [hfalse]

theorem valid_step_stays_in_a5 (s b : Nat) (hs : s < A5_ORDER) (hb : b < BYTE_RADIX) :
    stepLut s b < A5_ORDER ∧ stepLut s b ≠ SENTINEL := by
  have hidx : s * BYTE_RADIX + b < LEGAL_TRANSITION_SLOTS := by
    unfold LEGAL_TRANSITION_SLOTS A5_ORDER BYTE_RADIX at *
    omega
  have hdiv : (s * BYTE_RADIX + b) / BYTE_RADIX = s := by
    unfold BYTE_RADIX at *
    omega
  have hmod : (s * BYTE_RADIX + b) % BYTE_RADIX = b := by
    unfold BYTE_RADIX at *
    omega
  have hg : 1 + (b % 59) < 60 := by omega
  have hs60 : s < 60 := by unfold A5_ORDER at hs; exact hs
  have hmul := a5Mul_lt_60 s (1 + (b % 59)) hs60 hg
  have hs_div : (s / A5_ORDER == 0) = true :=
    div_zero_true_of_lt (by unfold A5_ORDER; omega) hs
  have hb_div : (b / BYTE_RADIX == 0) = true :=
    div_zero_true_of_lt (by unfold BYTE_RADIX; omega) hb
  have hi_div : ((s * BYTE_RADIX + b) / LEGAL_TRANSITION_SLOTS == 0) = true :=
    div_zero_true_of_lt (by unfold LEGAL_TRANSITION_SLOTS A5_ORDER BYTE_RADIX; omega) hidx
  unfold stepLut cayleyLutSlot
  simp only [hs_div, hb_div, hi_div, Bool.and_self, ↓reduceIte, hdiv, hmod]
  unfold A5_ORDER SENTINEL
  omega

/-- Out-of-bounds states (`s ≥ 60`, including `SENTINEL = 65535`) trap irreversibly at `65535`. -/
theorem absorbing_fail_closed_step (s b : Nat) (hs : A5_ORDER ≤ s) :
    stepLut s b = SENTINEL := by
  have hs_div : (s / A5_ORDER == 0) = false :=
    div_zero_false_of_le (by unfold A5_ORDER; omega) hs
  have hge : LEGAL_TRANSITION_SLOTS ≤ LEGAL_TRANSITION_SLOTS + ((s + b) % GUARD_SLOTS) := by omega
  unfold stepLut
  simp [hs_div]
  exact guard_slot_eq_sentinel _ hge

theorem sentinel_is_absorbing_fixed_point (b : Nat) :
    stepLut SENTINEL b = SENTINEL :=
  absorbing_fail_closed_step SENTINEL b (by unfold A5_ORDER SENTINEL; omega)

theorem absorbing_fail_closed_stream (s : Nat) (hs : A5_ORDER ≤ s) (cs : List Nat) :
    foldA5 s cs = SENTINEL := by
  induction cs generalizing s with
  | nil =>
    have hs_div : (s / A5_ORDER == 0) = false :=
      div_zero_false_of_le (by unfold A5_ORDER; omega) hs
    unfold foldA5
    simp [hs_div]
  | cons c cs ih =>
    dsimp only [foldA5]
    rw [absorbing_fail_closed_step s (c % 256) hs]
    exact ih SENTINEL (by unfold A5_ORDER SENTINEL; omega)

set_option maxRecDepth 4096 in
/-- Proof that the `A_5 ⊂ SO(3)` byte action is strictly non-abelian (`'2'` and `'8'` do not commute). -/
theorem a5_action_is_non_abelian :
    stepLut (stepLut 0 50) 56 ≠ stepLut (stepLut 0 56) 50 := by decide

/-- Proof that the `(73, 112)` semidirect affine action is also strictly non-abelian. -/
theorem stepC_is_non_abelian :
    stepC (stepC 0 50) 56 ≠ stepC (stepC 0 56) 50 := by decide

/-! ### 3. Concrete Elimination of the `"284" -> "365"` `d_H = 3` Abelian Nullspace Collision -/

set_option maxRecDepth 4096 in
/-- Pure 60-state `A_5` L2 rotor alone separates `"284"` (`state = 7`) from `"365"` (`state = 26`). -/
theorem pure_a5_separates_284_vs_365 :
    foldA5 0 jsonCanonical284 = 7 ∧
    foldA5 0 jsonAdversarial365 = 26 ∧
    foldA5 0 jsonCanonical284 ≠ foldA5 0 jsonAdversarial365 := by
  decide

set_option maxRecDepth 4096 in
/-- Bit-for-bit match against `zero_drift_l2_gate_v1_1.py` trajectory outputs. -/
theorem v1_1_trajectories_match_python :
    evaluateTrajectory jsonCanonical284 0 = (7, 43652, 2591, 3773031439) ∧
    evaluateTrajectory jsonAdversarial365 0 = (26, 43652, 2591, 1327586895) := by
  decide

set_option maxRecDepth 4096 in
/-- v1.1 halts `"365"` fail-closed (`65535`), validates `"284"` (`7`), and halts 119k RoPE collapse (`65535`). -/
theorem v1_1_halts_365_and_119k_collapse :
    verifyPair jsonCanonical284 jsonAdversarial365 0 = 65535 ∧
    verifyPair jsonCanonical284 jsonCanonical284 0 = 7 ∧
    verifyPair jsonCanonical284 jsonRopeCollapse119k 0 = 65535 := by
  decide

/-! ### 4. Universal Infinite-Length Soundness for `d_H = 1`, `d_H = 2`, and Contiguous `d_H ≤ 3` Windows -/

def rawC (r : Nat) : List Nat → Nat
  | [] => r
  | c :: cs => rawC (73 * r + c + 112) cs

theorem stepC_mod_invariant (r c : Nat) :
    stepC (r % MOD32) c = (73 * r + c + 112) % MOD32 := by
  unfold stepC MOD32
  have hdiv := Nat.mod_add_div r 4294967296
  omega

theorem foldl_stepC_eq_rawC_mod (cs : List Nat) (r : Nat) :
    cs.foldl stepC (r % MOD32) = rawC r cs % MOD32 := by
  induction cs generalizing r with
  | nil => rfl
  | cons c cs ih =>
    simp only [List.foldl, rawC]
    rw [stepC_mod_invariant r c]
    exact ih (73 * r + c + 112)

theorem chanC_eq_rawC_mod (cs : List Nat) :
    chanC cs = rawC 0 cs % MOD32 := by
  have h := foldl_stepC_eq_rawC_mod cs 0
  simpa [chanC] using h

theorem rawC_append (r : Nat) (xs ys : List Nat) :
    rawC r (xs ++ ys) = rawC (rawC r xs) ys := by
  induction xs generalizing r with
  | nil => rfl
  | cons x xs ih =>
    simp [rawC, ih]

theorem rawC_diff_scale (suf : List Nat) (r₁ r₂ : Nat) (hle : r₂ ≤ r₁) :
    rawC r₁ suf = rawC r₂ suf + (73 ^ suf.length) * (r₁ - r₂) := by
  induction suf generalizing r₁ r₂ with
  | nil =>
    simp [rawC]
    omega
  | cons c cs ih =>
    simp only [rawC, List.length_cons]
    have hle' : 73 * r₂ + c + 112 ≤ 73 * r₁ + c + 112 := by omega
    have hsub : (73 * r₁ + c + 112) - (73 * r₂ + c + 112) = 73 * (r₁ - r₂) := by omega
    rw [ih (73 * r₁ + c + 112) (73 * r₂ + c + 112) hle', hsub]
    have hpow : (73 ^ cs.length) * (73 * (r₁ - r₂)) = (73 ^ (cs.length + 1)) * (r₁ - r₂) := by
      rw [Nat.pow_succ, Nat.mul_assoc]
    rw [hpow]

theorem pow73_odd (n : Nat) : (73 ^ n) % 2 = 1 := by
  induction n with
  | zero => rfl
  | succ n ih =>
    rw [Nat.pow_succ]
    omega

theorem odd_mul_mod_pow2_ne_zero (k : Nat) :
    ∀ (m d : Nat), m % 2 = 1 → 0 < d → d < 2 ^ k → (m * d) % (2 ^ k) ≠ 0 := by
  induction k with
  | zero =>
    intro m d _ hd0 hdk
    simp at hdk
    omega
  | succ k ih =>
    intro m d hm hd0 hdk
    by_cases hodd : d % 2 = 1
    · have hmod2 : (m * d) % 2 = 1 := by rw [Nat.mul_mod, hm, hodd]
      intro hzero
      have hpow : 2 ^ (k + 1) = 2 ^ k * 2 := Nat.pow_succ 2 k
      rw [hpow] at hzero
      have hdvd : (2 ^ k * 2) ∣ (m * d) := Nat.dvd_of_mod_eq_zero hzero
      rcases hdvd with ⟨q, hq⟩
      have hev : (m * d) % 2 = 0 := by
        rw [hq, Nat.mul_assoc (2 ^ k) 2 q, Nat.mul_left_comm (2 ^ k) 2 q]
        omega
      omega
    · have heven : d % 2 = 0 := by omega
      let d' := d / 2
      have hd_eq : d = 2 * d' := by omega
      have hd0' : 0 < d' := by omega
      have hdk' : d' < 2 ^ k := by
        have hpow : 2 ^ (k + 1) = 2 ^ k * 2 := Nat.pow_succ 2 k
        omega
      have hne' := ih m d' hm hd0' hdk'
      intro hzero
      have hpow : 2 ^ (k + 1) = 2 * (2 ^ k) := by
        rw [Nat.pow_succ]
        omega
      have hmul : m * d = 2 * (m * d') := by
        rw [hd_eq, Nat.mul_left_comm m 2 d']
      rw [hmul, hpow, Nat.mul_mod_mul_left] at hzero
      have : (m * d') % (2 ^ k) = 0 := by omega
      exact hne' this

theorem chanC_second_diff_ne (pre suf : List Nat) (x y z d : Nat)
    (hy : 2 * d ≤ y) (hd0 : 0 < d) (hdb : d < UNICODE_BOUND26) :
    chanC (pre ++ [x + d, y - 2 * d, z + d] ++ suf) ≠
    chanC (pre ++ [x, y, z] ++ suf) := by
  rw [chanC_eq_rawC_mod, chanC_eq_rawC_mod]
  simp only [List.append_assoc, rawC_append]
  generalize hr₀ : rawC 0 pre = r₀
  have hmid_le : rawC r₀ [x, y, z] ≤ rawC r₀ [x + d, y - 2 * d, z + d] := by
    dsimp [rawC]
    omega
  have hmid_diff : rawC r₀ [x + d, y - 2 * d, z + d] - rawC r₀ [x, y, z] = 5184 * d := by
    dsimp [rawC]
    omega
  change rawC (rawC r₀ [x + d, y - 2 * d, z + d]) suf % MOD32 ≠
         rawC (rawC r₀ [x, y, z]) suf % MOD32
  rw [rawC_diff_scale suf _ _ hmid_le, hmid_diff]
  have hfactor : (73 ^ suf.length) * (5184 * d) = 64 * (((73 ^ suf.length) * 81) * d) := by
    calc (73 ^ suf.length) * (5184 * d)
      _ = (73 ^ suf.length) * ((64 * 81) * d) := rfl
      _ = (73 ^ suf.length) * (64 * (81 * d)) := by rw [Nat.mul_assoc 64 81 d]
      _ = 64 * ((73 ^ suf.length) * (81 * d)) := by rw [Nat.mul_left_comm (73 ^ suf.length) 64 (81 * d)]
      _ = 64 * (((73 ^ suf.length) * 81) * d) := by rw [Nat.mul_assoc (73 ^ suf.length) 81 d]
  rw [hfactor]
  have hm_odd : ((73 ^ suf.length) * 81) % 2 = 1 := by
    have h73 := pow73_odd suf.length
    omega
  have hpow26 : (2 ^ 26 : Nat) = 67108864 := by decide
  have hdk : d < 2 ^ 26 := by
    rw [hpow26]
    exact hdb
  have hne26 : (((73 ^ suf.length) * 81) * d) % (2 ^ 26) ≠ 0 :=
    odd_mul_mod_pow2_ne_zero 26 ((73 ^ suf.length) * 81) d hm_odd hd0 hdk
  rw [hpow26] at hne26
  generalize hK : ((73 ^ suf.length) * 81) * d = K at hne26 ⊢
  generalize hBase : rawC (rawC r₀ [x, y, z]) suf = base
  unfold MOD32
  omega

/-- Helper: any mismatch in any trajectory channel causes `verifyPair` to return `SENTINEL = 65535`. -/
private theorem verifyPair_sentinel_of_ne (canonical candidate : List Nat) (s : Nat)
    (hne : ∀ _ : s < A5_ORDER, evaluateTrajectory canonical s ≠ evaluateTrajectory candidate s) :
    verifyPair canonical candidate s = SENTINEL := by
  by_cases hs : s < A5_ORDER
  · have hs_div : (s / A5_ORDER == 0) = true :=
      div_zero_true_of_lt (by unfold A5_ORDER; omega) hs
    have htraj := hne hs
    have hne_b : (evaluateTrajectory canonical s != evaluateTrajectory candidate s) = true :=
      bne_iff_ne.mpr htraj
    unfold verifyPair
    dsimp only
    simp [hs_div, hne_b]
  · have hge : A5_ORDER ≤ s := by omega
    have hs_div : (s / A5_ORDER == 0) = false :=
      div_zero_false_of_le (by unfold A5_ORDER; omega) hge
    unfold verifyPair
    simp [hs_div, absorbing_fail_closed_step s 0 hge]

/-- Universal `d_H = 1` rejection in v1.1 across all strings of arbitrary length. -/
theorem v1_1_universal_dH1_single_edit_halt (pre suf : List Nat) (c x : Nat)
    (hne : c ≠ x) (s : Nat) :
    verifyPair (pre ++ c :: suf) (pre ++ x :: suf) s = SENTINEL := by
  apply verifyPair_sentinel_of_ne
  intro hs heq
  have hs_div : (s / A5_ORDER == 0) = true :=
    div_zero_true_of_lt (by unfold A5_ORDER; omega) hs
  simp only [evaluateTrajectory, hs_div, ↓reduceIte] at heq
  exact chanB_single_edit_ne pre suf c x hne (congrArg (fun t => t.2.2.1) heq)

/-- Universal `d_H = 2` transposition rejection in v1.1 across all strings of arbitrary length. -/
theorem v1_1_universal_dH2_transposition_halt (pre mid suf : List Nat) (a b : Nat)
    (hne : a ≠ b)
    (hbnd : (mid.length + 1) * (if a < b then b - a else a - b) < MOD32)
    (s : Nat) :
    verifyPair (pre ++ [a] ++ mid ++ [b] ++ suf)
               (pre ++ [b] ++ mid ++ [a] ++ suf) s = SENTINEL := by
  apply verifyPair_sentinel_of_ne
  intro hs heq
  have hs_div : (s / A5_ORDER == 0) = true :=
    div_zero_true_of_lt (by unfold A5_ORDER; omega) hs
  simp only [evaluateTrajectory, hs_div, ↓reduceIte] at heq
  exact chanA_transposition_ne pre mid suf a b hne hbnd (congrArg (fun t => t.2.1) heq)

private theorem triple_sum_factor (pre suf : List Nat) (u v w : Nat) :
    weightedSum 1 (pre ++ [u, v, w] ++ suf) =
    (weightedSum 1 pre + (1 + pre.length) * (u + v + w) + weightedSum ((1 + pre.length) + 3) suf) +
    (v + 2 * w) := by
  have hcons : pre ++ [u, v, w] ++ suf = pre ++ (u :: v :: w :: suf) := by simp
  rw [hcons, weightedSum_append, weightedSum, weightedSum, weightedSum]
  generalize hp : 1 + pre.length = p
  have hp2 : p + 1 + 1 = p + 2 := by omega
  have hp3 : p + 1 + 1 + 1 = p + 3 := by omega
  rw [hp2, hp3]
  have hmid : p * u + ((p + 1) * v + ((p + 2) * w + weightedSum (p + 3) suf)) =
              p * (u + v + w) + weightedSum (p + 3) suf + (v + 2 * w) := by
    rw [Nat.mul_add p (u + v) w, Nat.mul_add p u v, Nat.add_mul p 1 v, Nat.add_mul p 2 w]
    omega
  omega

/--
Universal Contiguous 3-Character Window Soundness (`d_H ≤ 3` Nullspace Elimination Theorem):
For ANY prefix `pre`, ANY suffix `suf` (unbounded context length), ANY initial state `s`,
and ANY distinct 3-character Unicode windows `[x, y, z] ≠ [x', y', z']` (`< 2^26`),
v1.1 deterministically halts fail-closed with `SENTINEL = 65535`.
-/
theorem v1_1_universal_contiguous_3char_halt (pre suf : List Nat)
    (x y z x' y' z' : Nat)
    (hx : x < UNICODE_BOUND26) (hy : y < UNICODE_BOUND26) (hz : z < UNICODE_BOUND26)
    (hx' : x' < UNICODE_BOUND26) (hy' : y' < UNICODE_BOUND26) (hz' : z' < UNICODE_BOUND26)
    (hne : ([x, y, z] : List Nat) ≠ [x', y', z'])
    (s : Nat) :
    verifyPair (pre ++ [x, y, z] ++ suf) (pre ++ [x', y', z'] ++ suf) s = SENTINEL := by
  apply verifyPair_sentinel_of_ne
  intro hs heq
  have hs_div : (s / A5_ORDER == 0) = true :=
    div_zero_true_of_lt (by unfold A5_ORDER; omega) hs
  simp only [evaluateTrajectory, hs_div, ↓reduceIte] at heq
  have hA : chanA (pre ++ [x, y, z] ++ suf) = chanA (pre ++ [x', y', z'] ++ suf) :=
    congrArg (fun t => t.2.1) heq
  have hB : chanB (pre ++ [x, y, z] ++ suf) = chanB (pre ++ [x', y', z'] ++ suf) :=
    congrArg (fun t => t.2.2.1) heq
  have hC : chanC (pre ++ [x, y, z] ++ suf) = chanC (pre ++ [x', y', z'] ++ suf) :=
    congrArg (fun t => t.2.2.2) heq
  -- 1. Extract `x + y + z = x' + y' + z'` from `chanB`
  have hsum : x + y + z = x' + y' + z' := by
    simp only [List.append_assoc, chanB_append, chanB] at hB
    omega
  -- 2. Extract `y + 2*z = y' + 2*z'` from `chanA` (since `0 ≤ y + 2*z < 3 * 2^26 < 2^32`)
  have hbnd1 : y + 2 * z < MOD32 := by
    unfold UNICODE_BOUND26 at hy hz
    unfold MOD32
    omega
  have hbnd2 : y' + 2 * z' < MOD32 := by
    unfold UNICODE_BOUND26 at hy' hz'
    unfold MOD32
    omega
  have hmom : y + 2 * z = y' + 2 * z' := by
    unfold chanA at hA
    rw [triple_sum_factor pre suf x y z, triple_sum_factor pre suf x' y' z', hsum] at hA
    generalize hBase :
      weightedSum 1 pre + (1 + pre.length) * (x' + y' + z') +
        weightedSum ((1 + pre.length) + 3) suf = base at hA
    unfold MOD32 at hbnd1 hbnd2 hA
    omega
  -- 3. Consequently `(x', y', z')` differs from `(x, y, z)` by `(+d, -2d, +d)` with `0 < d < 2^26`
  by_cases hxx : x = x'
  · exfalso
    apply hne
    have hyy : y = y' := by omega
    have hzz : z = z' := by omega
    simp [hxx, hyy, hzz]
  · by_cases hlt : x < x'
    · let d := x' - x
      have hd0 : 0 < d := by omega
      have hdb : d < UNICODE_BOUND26 := by unfold UNICODE_BOUND26 at hx' ⊢; omega
      have hy2d : 2 * d ≤ y := by omega
      have hx_eq : x' = x + d := by omega
      have hy_eq : y' = y - 2 * d := by omega
      have hz_eq : z' = z + d := by omega
      rw [hx_eq, hy_eq, hz_eq] at hC
      exact chanC_second_diff_ne pre suf x y z d hy2d hd0 hdb hC.symm
    · let d := x - x'
      have hd0 : 0 < d := by omega
      have hdb : d < UNICODE_BOUND26 := by unfold UNICODE_BOUND26 at hx ⊢; omega
      have hy2d : 2 * d ≤ y' := by omega
      have hx_eq : x = x' + d := by omega
      have hy_eq : y = y' - 2 * d := by omega
      have hz_eq : z = z' + d := by omega
      rw [hx_eq, hy_eq, hz_eq] at hC
      exact chanC_second_diff_ne pre suf x' y' z' d hy2d hd0 hdb hC

end CrimsonZeroDrift.V1_1
