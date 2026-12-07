import LPCovercrypt.Runtime

def main : IO UInt32 := do
  let input ← (← IO.getStdin).readToEnd
  let result := Lean.Json.parse input |>.bind LPCovercrypt.Runtime.check
  match result with
  | .ok output =>
    (← IO.getStdout).putStrLn output.compress
    return 0
  | .error message =>
    (← IO.getStderr).putStrLn s!"authorization check refused: {message}"
    return 2
