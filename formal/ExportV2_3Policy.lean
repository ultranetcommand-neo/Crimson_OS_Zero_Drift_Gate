/-
Copyright 2026 Matthew Scott Gibson (Crimson OS)
Licensed under the Apache License, Version 2.0

Lean 4 Codegen & Cryptographic Exporter (`lake exe export_v2_3_policy` / `lake env lean --run ExportV2_3Policy.lean`):
  - Emits `artifacts/policy_v2_3_1920b.lut` (`1,920` bytes = `60 × 8 × 4` `uint8` L1 policy table)
    directly from the formally verified `CrimsonZeroDrift.V2_3.compiledLutByte` definition.
  - Computes pure kernel-reducible FIPS 180-4 SHA-256 and RFC 2104 HMAC-SHA256 inside Lean 4
    (with compile-time NIST FIPS 180-4 test-vector proof `nist_sha256_abc_verified` checked by `decide`).
  - Emits `artifacts/host_policy_v2_3.json` binding the declarative workflow transition rules,
    safe/forbidden state partitions (`0..47` safe vs. `48..59` forbidden), `lut_sha256`, and
    `policy_hmac_sha256` attestation tag so Python loads the Lean-compiled artifact directly
    with zero hand-written policy math drift.
-/
import CrimsonZeroDrift.V2_3_CompiledPolicy

namespace CrimsonZeroDrift.ExportV2_3

open CrimsonZeroDrift.V2_3 (COMPILED_L1_LUT_BYTES SAFE_STATE_LIMIT TOTAL_POLICY_STATES
  compiledLutByte policyCellQuad stageNameOfState)

/-! ### 1. Pure Kernel-Reducible FIPS 180-4 SHA-256 & RFC 2104 HMAC-SHA256 in Lean 4 -/

def rotr32 (x n : UInt32) : UInt32 :=
  (x >>> n) ||| (x <<< (32 - n))

def k256List : List UInt32 := [
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
]

def sha256PadList (msg : List UInt8) : List UInt8 :=
  let len := msg.length
  let bitLen : UInt64 := len.toUInt64 * 8
  let rem := (len + 1) % 64
  let zeroCount := if rem <= 56 then 56 - rem else 64 + 56 - rem
  let lenBytes : List UInt8 := [
    (bitLen >>> 56).toUInt8, (bitLen >>> 48).toUInt8,
    (bitLen >>> 40).toUInt8, (bitLen >>> 32).toUInt8,
    (bitLen >>> 24).toUInt8, (bitLen >>> 16).toUInt8,
    (bitLen >>> 8).toUInt8,  bitLen.toUInt8
  ]
  msg ++ (0x80 : UInt8) :: List.replicate zeroCount (0x00 : UInt8) ++ lenBytes

def bytesToWords16 : List UInt8 → Nat → List UInt32
  | b0 :: b1 :: b2 :: b3 :: rest, n + 1 =>
    let w :=
      b0.toUInt32 <<< 24 |||
      b1.toUInt32 <<< 16 |||
      b2.toUInt32 <<< 8  |||
      b3.toUInt32
    w :: bytesToWords16 rest n
  | _, _ => []

def splitBlocks64 : List UInt8 → Nat → List (List UInt8)
  | _, 0 => []
  | xs, n + 1 => (xs.take 64) :: splitBlocks64 (xs.drop 64) n

def extendScheduleAux (w : Array UInt32) : Nat → Array UInt32
  | 0 => w
  | rem + 1 =>
    let i := 64 - (rem + 1)
    let w15 := w.getD (i - 15) 0
    let w2  := w.getD (i - 2) 0
    let w16 := w.getD (i - 16) 0
    let w7  := w.getD (i - 7) 0
    let s0 := (rotr32 w15 7) ^^^ (rotr32 w15 18) ^^^ (w15 >>> 3)
    let s1 := (rotr32 w2 17) ^^^ (rotr32 w2 19) ^^^ (w2 >>> 10)
    extendScheduleAux (w.push (w16 + s0 + w7 + s1)) rem

abbrev ShaState := UInt32 × UInt32 × UInt32 × UInt32 × UInt32 × UInt32 × UInt32 × UInt32

def shaRound (st : ShaState) (kw : UInt32 × UInt32) : ShaState :=
  let (a, b, c, d, e, f, g, h) := st
  let (ki, wi) := kw
  let bigS1 := (rotr32 e 6) ^^^ (rotr32 e 11) ^^^ (rotr32 e 25)
  let ch := (e &&& f) ^^^ ((~~~e) &&& g)
  let temp1 := h + bigS1 + ch + ki + wi
  let bigS0 := (rotr32 a 2) ^^^ (rotr32 a 13) ^^^ (rotr32 a 22)
  let maj := (a &&& b) ^^^ (a &&& c) ^^^ (b &&& c)
  let temp2 := bigS0 + maj
  (temp1 + temp2, a, b, c, d + temp1, e, f, g)

def compressBlock (st : ShaState) (blk : List UInt8) : ShaState :=
  let w0 := (bytesToWords16 blk 16).toArray
  let w64 := (extendScheduleAux w0 48).toList
  let pairs := List.zip k256List w64
  let (a, b, c, d, e, f, g, h) := pairs.foldl shaRound st
  let (h0, h1, h2, h3, h4, h5, h6, h7) := st
  (h0 + a, h1 + b, h2 + c, h3 + d, h4 + e, h5 + f, h6 + g, h7 + h)

def word32ToBytes (w : UInt32) : List UInt8 :=
  [(w >>> 24).toUInt8, (w >>> 16).toUInt8, (w >>> 8).toUInt8, w.toUInt8]

def sha256List (msg : List UInt8) : List UInt8 :=
  let padded := sha256PadList msg
  let blocks := splitBlocks64 padded (padded.length / 64)
  let init : ShaState :=
    (0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
     0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19)
  let (h0, h1, h2, h3, h4, h5, h6, h7) := blocks.foldl compressBlock init
  [h0, h1, h2, h3, h4, h5, h6, h7].flatMap word32ToBytes

def nibbleHex (n : UInt8) : Char :=
  let v := n.toNat
  if v < 10 then Char.ofNat (48 + v)
  else Char.ofNat (87 + v)

def bytesListToHex (bs : List UInt8) : String :=
  String.ofList (bs.flatMap (fun (b : UInt8) => [nibbleHex (b >>> (4 : UInt8)), nibbleHex (b &&& (0x0f : UInt8))]))

def stringToAsciiBytes (s : String) : List UInt8 :=
  s.toList.map (fun c => c.toNat.toUInt8)

def sha256HexList (msg : List UInt8) : String :=
  bytesListToHex (sha256List msg)

def hmacSha256HexList (key msg : List UInt8) : String :=
  let kNorm := if key.length > 64 then sha256List key else key
  let kBlock := kNorm ++ List.replicate (64 - kNorm.length) (0x00 : UInt8)
  let ipad := kBlock.map (fun (b : UInt8) => b ^^^ (0x36 : UInt8))
  let opad := kBlock.map (fun (b : UInt8) => b ^^^ (0x5c : UInt8))
  let inner := sha256List (ipad ++ msg)
  bytesListToHex (sha256List (opad ++ inner))

set_option maxRecDepth 65536 in
/-- Compile-time NIST FIPS 180-4 `"abc"` SHA-256 test vector proved in Lean's logical kernel. -/
theorem nist_sha256_abc_verified :
    sha256List [0x61, 0x62, 0x63] = [
      0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea,
      0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
      0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c,
      0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad
    ] := by
  decide

/-! ### 2. Canonical `1,920`-Byte Binary LUT & Declarative Policy JSON Generation -/

def ATTESTATION_KEY_ID : String := "crimson-lean4-v2.3-build-attestation-v1"
def DEFAULT_ATTESTATION_HMAC_KEY : String := "CRIMSON_OS_LEAN4_KERNEL_POLICY_V2_3_ATTESTATION_KEY"

def buildLutByteList : List UInt8 :=
  (List.range COMPILED_L1_LUT_BYTES).map compiledLutByte

def buildDeclarativeJson (lutList : List UInt8) (hmacKey : List UInt8) : String := Id.run do
  let lutSha := sha256HexList lutList
  let signingPrefix :=
    stringToAsciiBytes s!"crimson-policy-v2.3|total=60|safe=48|forbidden=12|bytes=1920|lut_sha256={lutSha}|"
  let hmacTag := hmacSha256HexList hmacKey (signingPrefix ++ lutList)

  let mut stateMetaLines : List String := []
  for s in [0:TOTAL_POLICY_STATES] do
    let kind := if s < SAFE_STATE_LIMIT then "SAFE_WORKFLOW" else "FORBIDDEN_HAZARD"
    let comma := if s + 1 < TOTAL_POLICY_STATES then "," else ""
    stateMetaLines :=
      s!"    \{\"state\": {s}, \"stage\": \"{stageNameOfState s}\", \"classification\": \"{kind}\"}{comma}"
        :: stateMetaLines

  let mut ruleLines : List String := []
  for s in [0:SAFE_STATE_LIMIT] do
    for p in [0:8] do
      let q := policyCellQuad s p
      let isLast := (s + 1 == SAFE_STATE_LIMIT) && (p + 1 == 8)
      let comma := if isLast then "" else ","
      ruleLines :=
        s!"    \{\"state\": {s}, \"stage\": \"{stageNameOfState s}\", \"step_idx\": {p}, \"op_a\": {q.1}, \"next_a\": {q.2.1}, \"op_b\": {q.2.2.1}, \"next_b\": {q.2.2.2}}{comma}"
          :: ruleLines

  let statesBlock := String.intercalate "\n" stateMetaLines.reverse
  let rulesBlock := String.intercalate "\n" ruleLines.reverse

  return String.intercalate "\n" [
    "{",
    "  \"policy_version\": \"2.3.0\",",
    "  \"generator\": \"Lean 4 (v4.36.0) lake exe export_v2_3_policy\",",
    "  \"lean_module\": \"CrimsonZeroDrift.V2_3_CompiledPolicy\",",
    "  \"total_states\": 60,",
    "  \"safe_state_range\": [0, 47],",
    "  \"forbidden_state_range\": [48, 59],",
    "  \"num_step_phases\": 8,",
    "  \"legal_opcode_limit\": 200,",
    "  \"lut_filename\": \"policy_v2_3_1920b.lut\",",
    "  \"lut_bytes\": 1920,",
    "  \"lut_layout\": \"uint8[60, 8, 4] = (op_a, next_a, op_b, next_b) per (state, step_idx); 0xFF = SENTINEL\",",
    s!"  \"attestation_key_id\": \"{ATTESTATION_KEY_ID}\",",
    s!"  \"lut_sha256\": \"{lutSha}\",",
    s!"  \"policy_hmac_sha256\": \"{hmacTag}\",",
    "  \"states\": [",
    statesBlock,
    "  ],",
    "  \"authorized_transitions\": [",
    rulesBlock,
    "  ]",
    "}\n"
  ]

end CrimsonZeroDrift.ExportV2_3

def main (args : List String) : IO UInt32 := do
  let outDirStr := match args with
    | dir :: _ => dir
    | [] => "../artifacts"
  let outDir := System.FilePath.mk outDirStr
  IO.FS.createDirAll outDir

  let envKey ← IO.getEnv "CRIMSON_POLICY_HMAC_KEY"
  let keyStr := envKey.getD CrimsonZeroDrift.ExportV2_3.DEFAULT_ATTESTATION_HMAC_KEY
  let lutList := CrimsonZeroDrift.ExportV2_3.buildLutByteList
  let jsonText :=
    CrimsonZeroDrift.ExportV2_3.buildDeclarativeJson
      lutList
      (CrimsonZeroDrift.ExportV2_3.stringToAsciiBytes keyStr)

  let lutBytes := ByteArray.mk lutList.toArray
  let lutPath := outDir / "policy_v2_3_1920b.lut"
  let jsonPath := outDir / "host_policy_v2_3.json"
  IO.FS.writeBinFile lutPath lutBytes
  IO.FS.writeBinFile jsonPath jsonText.toUTF8

  let lutSha := CrimsonZeroDrift.ExportV2_3.sha256HexList lutList
  IO.println s!"EXPORTED_V2_3_POLICY: {lutPath} ({lutBytes.size} B, sha256={lutSha}) & {jsonPath}"
  return 0
