import LPCovercrypt.Output
import LPCovercrypt.Runtime
import LPCovercrypt.Wire

/- External adapter for complete encoded compiler outputs. Candidate decoding is
followed by a proved byte/right binding check. Metadata resolution, JSON and the
identity of the external snapshot remain outside the kernel proof boundary. -/
namespace LPCovercrypt.OutputRuntime
open Lean Runtime

def readId : Nat → Nat → Nat → List Nat → Except String (Nat × List Nat)
  | 0, _, _, _ => .error "attribute id exceeds 64 bits"
  | _ + 1, _, _, [] => .error "truncated attribute id"
  | fuel + 1, shift, acc, b :: bs => do
    ensure (b ≤ 255) "non-byte right encoding"
    ensure (shift < 63 || b ≤ 1) "attribute id exceeds 64 bits"
    let value := acc + (b % 128) * 2 ^ shift
    if b < 128 then
      ensure (shift == 0 || b > 0) "noncanonical attribute id"
      return (value, bs)
    else readId fuel (shift + 7) value bs

def decodeIds : Nat → List Nat → Except String (List Nat)
  | _, [] => .ok []
  | 0, _ => .error "right encoding exceeds budget"
  | fuel + 1, bs => do
    let (i, rest) ← readId 10 0 0 bs
    return i :: (← decodeIds fuel rest)

def values (ds : Dimensions) (d : Fin ds.size) : List Value :=
  [.bottom] ++ ((List.range ds[d].2).map fun v => .concrete (v + 1)) ++ [.maximum]

def wireEntries (ds : Dimensions) (ids : Array (Array Nat)) : List (Wire.Entry ds.size) :=
  (List.finRange ds.size).flatMap fun d =>
    (List.range ids[d.val]!.size).map fun v =>
      (ids[d.val]![v]!, (d, if v == ds[d].2 then .maximum else .concrete (v + 1)))

def decodeRight (ds : Dimensions) (ids : Array (Array Nat)) (j : Json) :
    Except String (access ds).Right := do
  let bytes ← j.getArr? >>= fun xs => xs.mapM Json.getNat?
  ensure (bytes.size ≤ 10 * ds.size) "oversized encoded right"
  let decoded ← decodeIds bytes.size bytes.toList
  ensure (decoded == decoded.mergeSort (· ≤ ·) && decoded.eraseDups == decoded)
    "duplicate or unordered attribute ids"
  let mut coords := Array.replicate ds.size Value.bottom
  for id in decoded do
    let mut found := false
    for d in [:ds.size] do
      let names := ids[d]!
      for v in [:names.size] do
        if names[v]! == id then
          ensure (!found && coords[d]! == .bottom) "multiple attributes in one dimension"
          found := true
          coords := coords.set! d (if v == ds[d]!.2 then .maximum else .concrete (v + 1))
    ensure found "unknown attribute id"
  let candidate := fun (d : Fin ds.size) => coords[d.val]!
  ensure (Wire.check (wireEntries ds ids) bytes.toList candidate)
    "encoded bytes do not match the proposed right"
  return candidate

def check (j : Json) : Except String Json := do
  ensure ((← j.getObjValAs? String "schema") == "lp-compiled-output-1") "wrong output schema"
  let role ← j.getObjValAs? String "role"
  ensure (role == "key" || role == "ciphertext") "unknown compiler role"
  let dimensions ← (← j.getObjVal? "dimensions").getArr?
  let ds ← dimensions.mapM fun d => do
    let h ← d.getObjValAs? Bool "hierarchy"
    let n ← d.getObjValAs? Nat "attributes"
    ensure (n > 0 && n ≤ 8) "unsupported attribute count"
    return (h, n)
  ensure (ds.size > 0 && ds.size ≤ 5) "unsupported dimension count"
  let cardinality := ds.foldl (fun total d => total * (d.2 + 2)) 1
  ensure (cardinality ≤ 4096) "registered universe exceeds checker budget"
  let ids ← dimensions.mapM fun d => do
    (← (← d.getObjVal? "attribute_ids").getArr?).mapM Json.getNat?
  for d in [:ds.size] do
    ensure (ids[d]!.size == ds[d]!.2 + 1) "incomplete attribute-id map"
  let flat := (ids.toList.flatMap Array.toList)
  ensure (flat.eraseDups == flat && flat.all (· < 2^64)) "invalid attribute-id map"
  let expression ← parseExpr ds 128 (← j.getObjVal? "policy")
  ensure (clauseBudget expression ≤ 64) "source exceeds branch budget"
  let encoded ← (← j.getObjVal? "encoded_rights").getArr?
  ensure (encoded.size ≤ cardinality) "output exceeds registered universe"
  let output ← encoded.mapM (decodeRight ds ids)
  let f := finite (fun d : Fin ds.size => ds[d].1)
  for i in [:output.size] do
    for k in [:i] do
      ensure (!(f.equalB (output[i]?.getD (fun _ => .bottom))
        (output[k]?.getD (fun _ => .bottom)))) "duplicate decoded right"
  let accepted := f.checkRegisteredOutput (role == "key") (values ds) output.toList expression
  return Json.mkObj [("schema", toJson "lp-compiled-output-result-1"),
    ("request_id", toJson ((j.getObjValAs? String "request_id").toOption.getD "")),
    ("accepted", toJson accepted), ("role", toJson role),
    ("checked_rights", toJson encoded.size), ("universe_rights", toJson cardinality)]
end LPCovercrypt.OutputRuntime
