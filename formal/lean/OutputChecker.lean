import LPCovercrypt.OutputRuntime

def main : IO UInt32 := do
  let input ← (← IO.getStdin).readToEnd
  let result := Lean.Json.parse input |>.bind fun j => do
    let batch ← j.getArr?
    LPCovercrypt.Runtime.ensure (batch.size > 0 && batch.size ≤ 128) "invalid output batch size"
    batch.mapM LPCovercrypt.OutputRuntime.check
  match result with
  | .ok output => (← IO.getStdout).putStrLn (Lean.toJson output).compress; return 0
  | .error message => (← IO.getStderr).putStrLn s!"output check refused: {message}"; return 2
