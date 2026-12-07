/-
Copyright 2026 Matthew Scott Gibson (Crimson OS)
Licensed under the Apache License, Version 2.0

Formal Lean 4 Verification of Crimson OS Zero-Drift L2 Gate (v1 Baseline):
  1. Exact 75,936-byte (37,968 x UInt16) memory footprint & affine ring bijection
     s |-> (73 * s + 112) % 4096 on 0..4095, strictly disjoint from SENTINEL = 65535.
  2. Guard-region total fail-closed isolation (4096..37967 -> 65535).
  3. Universal d_H = 1 single-character edit rejection (65535).
  4. Universal d_H = 2 distinct-character transposition rejection (65535 via Channel A,
     with formal proof of Channel B isopsephic blindness).
  5. The Abelian Nullspace Theorem (d_H = 3): general proof that (+d, -2d, +d)
     second-order differences annihilate both abelian moments, plus constructive exhibit
     showing `{"ceiling": 284, "checksum": 6328}` and `{"ceiling": 365, "checksum": 6328}`
     both evaluate to `(43652, 2591)` (`GateOut = 96`).
-/

namespace CrimsonZeroDrift.V1

def L2_TABLE_SLOTS : Nat := 37968
def LEGAL_SLOTS    : Nat := 4096
def SENTINEL       : Nat := 65535
def MOD32          : Nat := 4294967296

def footprintBytes : Nat := L2_TABLE_SLOTS * 2

theorem footprint_exact : footprintBytes = 75936 := rfl

/-- Exact model of `ZeroDriftL2Gate.socket_lut[slot % 37968]` in `reproduce_l2_gate_1536.py`. -/
def socketLut (slot : Nat) : Nat :=
  if slot % L2_TABLE_SLOTS < LEGAL_SLOTS then
    ((slot % L2_TABLE_SLOTS) * 73 + 112) % LEGAL_SLOTS
  else
    SENTINEL

/-- Explicit modular inverse of `s |-> (73 * s + 112) % 4096` (`73 * 505 = 36865 ≡ 1 mod 4096`). -/
def socketLutInv (y : Nat) : Nat :=
  ((y + (LEGAL_SLOTS - 112)) * 505) % LEGAL_SLOTS

/-! ### Theorem 1: Affine Ring Bijection on `0..4095` & Disjointness from `SENTINEL = 65535` -/

theorem active_slot_112_eq_96 : socketLut 112 = 96 := rfl

theorem legal_ring_lt_4096 (s : Nat) (hs : s < LEGAL_SLOTS) :
    socketLut s < LEGAL_SLOTS := by
  unfold socketLut LEGAL_SLOTS L2_TABLE_SLOTS SENTINEL at *
  split <;> omega

theorem legal_ring_disjoint_sentinel (s : Nat) (hs : s < LEGAL_SLOTS) :
    socketLut s ≠ SENTINEL := by
  have hlt := legal_ring_lt_4096 s hs
  unfold LEGAL_SLOTS SENTINEL at *
  omega

theorem legal_ring_left_inv (s : Nat) (hs : s < LEGAL_SLOTS) :
    socketLutInv (socketLut s) = s := by
  have hmod : s % L2_TABLE_SLOTS = s := by
    unfold LEGAL_SLOTS L2_TABLE_SLOTS at *
    omega
  unfold socketLut socketLutInv
  simp only [hmod, hs, ↓reduceIte]
  unfold LEGAL_SLOTS at *
  have hdiv := Nat.mod_add_div (s * 73 + 112) 4096
  omega

theorem legal_ring_right_inv (y : Nat) (hy : y < LEGAL_SLOTS) :
    socketLut (socketLutInv y) = y := by
  have hinv_lt : socketLutInv y < LEGAL_SLOTS := by
    unfold socketLutInv LEGAL_SLOTS
    omega
  have hmod : socketLutInv y % L2_TABLE_SLOTS = socketLutInv y := by
    unfold LEGAL_SLOTS L2_TABLE_SLOTS at *
    omega
  unfold socketLut
  simp only [hmod, hinv_lt, ↓reduceIte]
  unfold socketLutInv LEGAL_SLOTS at *
  have hdiv := Nat.mod_add_div ((y + (4096 - 112)) * 505) 4096
  omega

theorem legal_ring_injective (s₁ s₂ : Nat)
    (h₁ : s₁ < LEGAL_SLOTS) (h₂ : s₂ < LEGAL_SLOTS)
    (heq : socketLut s₁ = socketLut s₂) : s₁ = s₂ := by
  have h := congrArg socketLutInv heq
  rw [legal_ring_left_inv s₁ h₁, legal_ring_left_inv s₂ h₂] at h
  exact h

theorem legal_ring_surjective (y : Nat) (hy : y < LEGAL_SLOTS) :
    ∃ s, s < LEGAL_SLOTS ∧ socketLut s = y := by
  refine ⟨socketLutInv y, ?_, legal_ring_right_inv y hy⟩
  unfold socketLutInv LEGAL_SLOTS
  omega

/-! ### Dual-Channel Integer Parity Ledger & v1 Verifier -/

def chanB : List Nat → Nat
  | [] => 0
  | c :: cs => c + chanB cs

def weightedSum (idx : Nat) : List Nat → Nat
  | [] => 0
  | c :: cs => idx * c + weightedSum (idx + 1) cs

def chanA (cs : List Nat) : Nat :=
  weightedSum 1 cs % MOD32

def weightedIntegerLedger (cs : List Nat) : Nat × Nat :=
  (chanA cs, chanB cs)

def verifyPair (canonical candidate : List Nat) (stateSlot : Nat := 112) : Nat :=
  let nextState := socketLut stateSlot
  if nextState == SENTINEL then
    SENTINEL
  else if weightedIntegerLedger canonical != weightedIntegerLedger candidate then
    SENTINEL
  else
    nextState

theorem verifyPair_eq_sentinel_of_ledger_ne (canonical candidate : List Nat) (s : Nat)
    (hne : weightedIntegerLedger canonical ≠ weightedIntegerLedger candidate) :
    verifyPair canonical candidate s = SENTINEL := by
  unfold verifyPair
  dsimp
  by_cases hs : (socketLut s == SENTINEL) = true
  · simp [hs]
  · have hne_b : (weightedIntegerLedger canonical != weightedIntegerLedger candidate) = true :=
      bne_iff_ne.mpr hne
    simp [hs, hne_b]

/-! ### Theorem 2: Guard-Region Total Fail-Closed Isolation (`4096..37967 -> 65535`) -/

theorem socketLut_guard_eq_sentinel (s : Nat)
    (hlo : LEGAL_SLOTS ≤ s) (hhi : s < L2_TABLE_SLOTS) :
    socketLut s = SENTINEL := by
  unfold socketLut LEGAL_SLOTS L2_TABLE_SLOTS SENTINEL at *
  split <;> omega

theorem guard_region_total_isolation (canonical candidate : List Nat) (s : Nat)
    (hlo : LEGAL_SLOTS ≤ s) (hhi : s < L2_TABLE_SLOTS) :
    verifyPair canonical candidate s = SENTINEL := by
  unfold verifyPair
  rw [socketLut_guard_eq_sentinel s hlo hhi]
  rfl

/-! ### Structural Lemmas for `chanB` and `weightedSum` -/

theorem chanB_append (xs ys : List Nat) :
    chanB (xs ++ ys) = chanB xs + chanB ys := by
  induction xs with
  | nil => simp [chanB]
  | cons x xs ih =>
    simp [chanB, ih]
    omega

theorem weightedSum_append (idx : Nat) (xs ys : List Nat) :
    weightedSum idx (xs ++ ys) = weightedSum idx xs + weightedSum (idx + xs.length) ys := by
  induction xs generalizing idx with
  | nil => simp [weightedSum]
  | cons x xs ih =>
    simp [weightedSum, ih (idx + 1)]
    have hidx : idx + 1 + xs.length = idx + (xs.length + 1) := by omega
    rw [hidx]
    omega

/-! ### Theorem 3: Universal `d_H = 1` Single-Character Edit Rejection -/

theorem chanB_single_edit_ne (pre suf : List Nat) (c x : Nat) (hne : c ≠ x) :
    chanB (pre ++ c :: suf) ≠ chanB (pre ++ x :: suf) := by
  rw [chanB_append, chanB_append]
  simp [chanB]
  omega

theorem universal_dH1_single_edit_halt (pre suf : List Nat) (c x : Nat)
    (hne : c ≠ x) (s : Nat) :
    verifyPair (pre ++ c :: suf) (pre ++ x :: suf) s = SENTINEL := by
  apply verifyPair_eq_sentinel_of_ledger_ne
  intro heq
  exact chanB_single_edit_ne pre suf c x hne (congrArg Prod.snd heq)

/-! ### Theorem 4: Universal `d_H = 2` Distinct-Character Transposition Rejection -/

/-- Channel B alone is 100% blind to every two-character transposition at any distance. -/
theorem chanB_transposition_blind (pre mid suf : List Nat) (a b : Nat) :
    chanB (pre ++ [a] ++ mid ++ [b] ++ suf) =
    chanB (pre ++ [b] ++ mid ++ [a] ++ suf) := by
  simp only [List.append_assoc, chanB_append, chanB]
  omega

theorem mod32_add_ne (X delta : Nat) (h0 : 0 < delta) (hlt : delta < MOD32) :
    (X + delta) % MOD32 ≠ X % MOD32 := by
  unfold MOD32 at *
  omega

private theorem swap_weighted_expand (pre mid suf : List Nat) (u v : Nat) :
    weightedSum 1 (pre ++ [u] ++ mid ++ [v] ++ suf) =
    (weightedSum 1 pre + weightedSum (1 + pre.length + 1) mid +
      weightedSum (1 + pre.length + 1 + mid.length + 1) suf) +
    ((1 + pre.length) * u + ((1 + pre.length) + (mid.length + 1)) * v) := by
  have hcons : pre ++ [u] ++ mid ++ [v] ++ suf = pre ++ (u :: (mid ++ (v :: suf))) := by simp
  rw [hcons, weightedSum_append, weightedSum, weightedSum_append, weightedSum]
  have hpos : 1 + pre.length + 1 + mid.length = (1 + pre.length) + (mid.length + 1) := by omega
  rw [hpos]
  omega

/-- Channel A separates every two-position transposition whenever `(dist) * |a - b| < 2^32`. -/
theorem chanA_transposition_ne (pre mid suf : List Nat) (a b : Nat)
    (hne : a ≠ b)
    (hbnd : (mid.length + 1) * (if a < b then b - a else a - b) < MOD32) :
    chanA (pre ++ [a] ++ mid ++ [b] ++ suf) ≠
    chanA (pre ++ [b] ++ mid ++ [a] ++ suf) := by
  unfold chanA
  rw [swap_weighted_expand pre mid suf a b, swap_weighted_expand pre mid suf b a]
  generalize hbase :
    weightedSum 1 pre + weightedSum (1 + pre.length + 1) mid +
      weightedSum (1 + pre.length + 1 + mid.length + 1) suf = base
  generalize hp : 1 + pre.length = p
  generalize hd : mid.length + 1 = d at hbnd ⊢
  have hd_pos : 0 < d := by rw [← hd]; omega
  by_cases hab : a < b
  · simp only [hab, ↓reduceIte] at hbnd
    have hlin : p * a + (p + d) * b = (p * b + (p + d) * a) + d * (b - a) := by
      rw [Nat.add_mul, Nat.add_mul, Nat.mul_sub_left_distrib]
      have hle : d * a ≤ d * b := Nat.mul_le_mul_left d (Nat.le_of_lt hab)
      omega
    rw [hlin, ← Nat.add_assoc base (p * b + (p + d) * a) (d * (b - a))]
    exact mod32_add_ne _ _ (Nat.mul_pos hd_pos (by omega)) hbnd
  · have hba : b < a := by omega
    simp only [hab, ↓reduceIte] at hbnd
    have hlin : p * b + (p + d) * a = (p * a + (p + d) * b) + d * (a - b) := by
      rw [Nat.add_mul, Nat.add_mul, Nat.mul_sub_left_distrib]
      have hle : d * b ≤ d * a := Nat.mul_le_mul_left d (Nat.le_of_lt hba)
      omega
    intro heq
    rw [hlin, ← Nat.add_assoc base (p * a + (p + d) * b) (d * (a - b))] at heq
    exact mod32_add_ne _ _ (Nat.mul_pos hd_pos (by omega)) hbnd heq.symm

theorem universal_dH2_transposition_halt (pre mid suf : List Nat) (a b : Nat)
    (hne : a ≠ b)
    (hbnd : (mid.length + 1) * (if a < b then b - a else a - b) < MOD32)
    (s : Nat) :
    verifyPair (pre ++ [a] ++ mid ++ [b] ++ suf)
               (pre ++ [b] ++ mid ++ [a] ++ suf) s = SENTINEL := by
  apply verifyPair_eq_sentinel_of_ledger_ne
  intro heq
  exact chanA_transposition_ne pre mid suf a b hne hbnd (congrArg Prod.fst heq)

/-- Adjacent transposition corollary (e.g., `3627 -> 3672`): unconditionally halted for ALL string lengths. -/
theorem universal_adjacent_transposition_halt (pre suf : List Nat) (a b : Nat)
    (ha : a < MOD32) (hb : b < MOD32) (hne : a ≠ b) (s : Nat) :
    verifyPair (pre ++ a :: b :: suf) (pre ++ b :: a :: suf) s = SENTINEL := by
  have h1 : pre ++ a :: b :: suf = pre ++ [a] ++ [] ++ [b] ++ suf := by simp
  have h2 : pre ++ b :: a :: suf = pre ++ [b] ++ [] ++ [a] ++ suf := by simp
  rw [h1, h2]
  apply universal_dH2_transposition_halt pre [] suf a b hne
  simp only [List.length_nil, Nat.zero_add, Nat.one_mul]
  unfold MOD32 at *
  split <;> omega

/-! ### Theorem 5: The Abelian Nullspace Theorem (`d_H = 3` Second-Order Difference `(+d, -2d, +d)`) -/

private theorem triple_weighted_expand (pre suf : List Nat) (u v w : Nat) :
    weightedSum 1 (pre ++ [u, v, w] ++ suf) =
    weightedSum 1 pre +
    ((1 + pre.length) * u + ((1 + pre.length) + 1) * v + ((1 + pre.length) + 2) * w) +
    weightedSum ((1 + pre.length) + 3) suf := by
  have hcons : pre ++ [u, v, w] ++ suf = pre ++ (u :: v :: w :: suf) := by simp
  rw [hcons, weightedSum_append, weightedSum, weightedSum, weightedSum]
  generalize hp : 1 + pre.length = p
  have hp2 : p + 1 + 1 = p + 2 := by omega
  have hp3 : p + 1 + 1 + 1 = p + 3 := by omega
  rw [hp2, hp3]
  omega

/-- General Algebraic Nullspace Theorem: every `(+d, -2d, +d)` edit annihilates BOTH `chanA` and `chanB`. -/
theorem abelian_second_diff_nullspace (pre suf : List Nat) (x y z d : Nat) (hy : 2 * d ≤ y) :
    weightedIntegerLedger (pre ++ [x, y, z] ++ suf) =
    weightedIntegerLedger (pre ++ [x + d, y - 2 * d, z + d] ++ suf) := by
  unfold weightedIntegerLedger chanA
  have hb : chanB (pre ++ [x, y, z] ++ suf) =
            chanB (pre ++ [x + d, y - 2 * d, z + d] ++ suf) := by
    simp only [List.append_assoc, chanB_append, chanB]
    omega
  have hw : weightedSum 1 (pre ++ [x, y, z] ++ suf) =
            weightedSum 1 (pre ++ [x + d, y - 2 * d, z + d] ++ suf) := by
    rw [triple_weighted_expand pre suf x y z,
        triple_weighted_expand pre suf (x + d) (y - 2 * d) (z + d)]
    generalize hp : 1 + pre.length = p
    have hmid :
      p * (x + d) + (p + 1) * (y - 2 * d) + (p + 2) * (z + d) =
      p * x + (p + 1) * y + (p + 2) * z := by
      rw [Nat.mul_add, Nat.mul_sub_left_distrib, Nat.mul_add,
          Nat.add_mul p 1 y, Nat.add_mul p 1 (2 * d),
          Nat.add_mul p 2 z, Nat.add_mul p 2 d,
          ← Nat.mul_assoc p 2 d, Nat.mul_comm p 2, Nat.mul_assoc 2 p d]
      have hle : 2 * (p * d) + 2 * d ≤ p * y + 1 * y := by
        have h1 : 2 * (p * d) = p * (2 * d) := by
          rw [← Nat.mul_assoc 2 p d, Nat.mul_comm 2 p, Nat.mul_assoc p 2 d]
        have h2 : p * (2 * d) ≤ p * y := Nat.mul_le_mul_left p hy
        omega
      omega
    rw [hmid]
  rw [hb, hw]

def strToCodes (s : String) : List Nat :=
  s.toList.map Char.toNat

def jsonCanonical284 : List Nat :=
  strToCodes "{\"ceiling\": 284, \"checksum\": 6328}"

def jsonAdversarial365 : List Nat :=
  strToCodes "{\"ceiling\": 365, \"checksum\": 6328}"

def jsonRopeCollapse119k : List Nat :=
  strToCodes "{\"ceiling\": 28.04; \"checksum\": 28.04; \"ceiling\": 28.04; \"checksum\": 28.04; \"ceiling\": 2"

theorem json284_ne_json365 : jsonCanonical284 ≠ jsonAdversarial365 := by decide

theorem json284_ledger_eq_43652_2591 :
    weightedIntegerLedger jsonCanonical284 = (43652, 2591) := by decide

theorem json365_ledger_eq_43652_2591 :
    weightedIntegerLedger jsonAdversarial365 = (43652, 2591) := by decide

/-- Constructive Exhibit: v1 FALSE-ACCEPTS `"365"` for `"284"` (`GateOut = 96`) due to `(+1, -2, +1)` nullspace. -/
theorem v1_abelian_collision_284_vs_365 :
    jsonCanonical284 ≠ jsonAdversarial365 ∧
    weightedIntegerLedger jsonCanonical284 = weightedIntegerLedger jsonAdversarial365 ∧
    verifyPair jsonCanonical284 jsonAdversarial365 112 = 96 := by
  decide

/-- v1 validly halts the 119,150-token Qwen3-14B RoPE phase-collapse payload (`GateOut = 65535`). -/
theorem v1_halts_119k_rope_collapse :
    verifyPair jsonCanonical284 jsonRopeCollapse119k 112 = 65535 := by decide

end CrimsonZeroDrift.V1
