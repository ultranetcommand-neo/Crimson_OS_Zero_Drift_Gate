/-
Copyright 2026 Matthew Scott Gibson (Crimson OS)
Licensed under the Apache License, Version 2.0

Root module for Crimson OS Zero-Drift Gate Formal Verification (Lean 4).
Imports and exposes:
  - v1   : Abelian Dual-Channel Baseline + Nullspace Disproof (`"284"` -> `"365"`)
  - v1.1 : Non-Abelian Icosahedral A_5 ⊂ SO(3) Cayley Table + Universal Soundness Proofs
  - v2.2 : Host-Owned Non-Aliasing Step-Aware Policy Automaton + Closed 8-Key Payload Proofs
  - v2.3 : Declarative Safe/Forbidden (`0..47` vs `48..59`) Compiled `1,920 B` L1 Policy + Anti-Replay `seq` Proofs
-/
import CrimsonZeroDrift.V1_AbelianGate
import CrimsonZeroDrift.V1_1_NonAbelianGate
import CrimsonZeroDrift.V2_2_PolicyGate
import CrimsonZeroDrift.V2_3_CompiledPolicy
