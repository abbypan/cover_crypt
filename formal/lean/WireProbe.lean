import LPCovercrypt.OutputRuntime

/- Test-only adapter for the same checked byte/right binding used by the output
checker. Its JSON and coordinate conversion are not part of the proof. -/
open Lean LPCovercrypt

def probe (j : Json) : Except String Json := do
  let dimensions ← (← j.getObjVal? "dimensions").getArr?
  let ds : Runtime.Dimensions ← dimensions.mapM fun d => do
    return ((← d.getObjValAs? Bool "hierarchy"), (← d.getObjValAs? Nat "attributes"))
  Runtime.ensure (ds.size ≤ 5) "test dimension bound"
  let ids ← dimensions.mapM fun d => do
    (← (← d.getObjVal? "attribute_ids").getArr?).mapM Json.getNat?
  for d in [:ds.size] do
    Runtime.ensure (ids[d]!.size == ds[d]!.2 + 1) "incomplete test registry"
  let coords ← (← (← j.getObjVal? "coordinates").getArr?).mapM Json.getNat?
  Runtime.ensure (coords.size == ds.size) "incomplete candidate"
  let candidate := fun (d : Fin ds.size) =>
    if coords[d.val]! == 0 then Runtime.Value.bottom
    else if coords[d.val]! == ds[d].2 + 1 then .maximum
    else .concrete coords[d.val]!
  let entries := OutputRuntime.wireEntries ds ids
  let bytes ← (← (← j.getObjVal? "bytes").getArr?).mapM Json.getNat?
  let canonical := Wire.encode entries candidate
  return Json.mkObj [
    ("accepted", toJson (Wire.check entries bytes.toList candidate)),
    ("registry_ok", toJson (Wire.registryOK entries)),
    ("canonical", toJson canonical),
    ("read_ids", toJson (Wire.readIds ds.size canonical))]

def main : IO UInt32 := do
  let input ← (← IO.getStdin).readToEnd
  let result := Json.parse input |>.bind fun j => do
    let batch ← j.getArr?
    Runtime.ensure (batch.size ≤ 512) "test batch bound"
    batch.mapM probe
  match result with
  | .ok rows => (← IO.getStdout).putStrLn (toJson rows).compress; return 0
  | .error message => (← IO.getStderr).putStrLn message; return 2
