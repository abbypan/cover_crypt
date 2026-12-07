import LPCovercrypt.Runtime

/- Test-only batch adapter; the validity and authorization functions it invokes
are proved in Executable. JSON/name resolution remains outside that proof. -/
open Lean LPCovercrypt

def probePolicies (j : Json) : Except String Json := do
  let ds : Runtime.Dimensions := #[(true, 2), (false, 2)]
  let f := Runtime.finite (fun d : Fin ds.size => ds[d].1)
  let probes ← (← (← j.getObjVal? "probes").getArr?).mapM (Runtime.parseExpr ds 128)
  Runtime.ensure (probes.size == 16 && probes.all f.valid) "invalid probe basis"
  let expressions ← (← (← j.getObjVal? "policies").getArr?).mapM (Runtime.parseExpr ds 128)
  Runtime.ensure (expressions.size ≤ 128 && expressions.all
    (fun e => Runtime.clauseBudget e ≤ 64)) "batch exceeds test bounds"
  return toJson (expressions.map fun e => Json.mkObj [
    ("valid", toJson (f.valid e)),
    ("key", toJson (probes.map fun p => f.auth p e)),
    ("ciphertext", toJson (probes.map fun k => f.auth e k))])

def main : IO UInt32 := do
  let input ← (← IO.getStdin).readToEnd
  match Json.parse input |>.bind probePolicies with
  | .ok result => (← IO.getStdout).putStrLn result.compress; return 0
  | .error message => (← IO.getStderr).putStrLn message; return 2
