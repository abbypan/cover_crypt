import LPCovercrypt.Executable
import Lean

/- Runtime bridge for resolved migration policies. JSON decoding and binding to
external files are outside the proof boundary. The order instance below and the
validity/authorization checker it instantiates are kernel checked. -/
namespace LPCovercrypt.Runtime

inductive Value where
  | bottom
  | concrete (rank : Nat)
  | maximum
  deriving DecidableEq, Inhabited

def le (hierarchical : Bool) : Value → Value → Prop
  | .bottom, _ => True
  | _, .maximum => True
  | .concrete a, .concrete b => if hierarchical then a ≤ b else a = b
  | _, _ => False

instance (h : Bool) (a b : Value) : Decidable (le h a b) := by
  cases a <;> cases b <;> simp only [le] <;> infer_instance

def domain {n : Nat} (hierarchy : Fin n → Bool) : Domain (Fin n) where
  Val := fun _ => Value
  le := fun d => le (hierarchy d)
  refl := by
    intro d a
    cases a <;> simp [le]
  trans := by
    intro d a b c hab hbc
    cases a <;> cases b <;> cases c <;> simp_all [le]
    split at hab <;> split at hbc <;> simp_all
    · exact Nat.le_trans hab hbc
  antisymm := by
    intro d a b hab hba
    cases a <;> cases b <;> simp_all [le]
    split at hab <;> split at hba <;> simp_all
    exact Nat.le_antisymm hab hba
  bot := fun _ => .bottom
  top := fun _ => .maximum
  bot_le := by intro d a; cases a <;> trivial
  le_top := by intro d a; cases a <;> trivial

def finite {n : Nat} (hierarchy : Fin n → Bool) : FiniteDomain (domain hierarchy) where
  dimensions := List.finRange n
  complete := List.mem_finRange
  leB := fun d a b => decide (le (hierarchy d) a b)
  leB_correct := by
    intro d a b
    change decide (le (hierarchy d) a b) = true ↔ le (hierarchy d) a b
    simp

abbrev Dimensions := Array (Bool × Nat)
def access (ds : Dimensions) := domain (fun d : Fin ds.size => ds[d].1)

open Lean

def ensure (condition : Bool) (message : String) : Except String Unit :=
  if condition then .ok () else .error message

def parseExpr (ds : Dimensions) : Nat → Json → Except String (access ds).Expr
  | 0, _ => .error "expression depth exceeded"
  | fuel + 1, j => do
    let op ← j.getObjValAs? String "op"
    match op with
    | "broadcast" => return .broadcast
    | "atom" =>
      let d ← j.getObjValAs? Nat "dimension"
      let v ← j.getObjValAs? Nat "value"
      if h : d < ds.size then
        let i : Fin ds.size := ⟨d, h⟩
        let count := ds[i].2
        ensure (v > 0 && v ≤ count + 1) "unresolved attribute value"
        return .atom i (if v == count + 1 then .maximum else .concrete v)
      else throw "unresolved dimension"
    | "and" =>
      let left ← parseExpr ds fuel (← j.getObjVal? "left")
      let right ← parseExpr ds fuel (← j.getObjVal? "right")
      return .conj left right
    | "or" =>
      let left ← parseExpr ds fuel (← j.getObjVal? "left")
      let right ← parseExpr ds fuel (← j.getObjVal? "right")
      return .disj left right
    | _ => throw "unknown expression operator"

structure User (ds : Dimensions) where
  id : String
  issued : Bool
  policy : (access ds).Expr

structure Object (ds : Dimensions) where
  id : String
  policy : (access ds).Expr

def clauseBudget {ds : Dimensions} : (access ds).Expr → Nat
  | .atom _ _ | .broadcast => 1
  | .disj a b => min 65 (clauseBudget a + clauseBudget b)
  | .conj a b => min 65 (clauseBudget a * clauseBudget b)

def parseMatrix (j : Json) (users objects : Nat) : Except String (Array (Array Bool)) := do
  let rows ← j.getArr?
  ensure (rows.size == users) "incomplete user matrix"
  rows.mapM fun row => do
    let entries ← row.getArr?
    ensure (entries.size == objects) "incomplete object matrix"
    entries.mapM Json.getBool?

def uniqueIds (ids : List String) : Bool :=
  ids.all (fun s => !s.isEmpty) && ids.eraseDups.length == ids.length

def check (j : Json) : Except String Json := do
  ensure ((← j.getObjValAs? String "schema") == "lp-lean-authorization-input-1")
    "unsupported checker schema"
  let binding ← j.getObjValAs? String "binding_sha3_256"
  let stage ← j.getObjValAs? String "stage_sha3_256"
  ensure (binding.length == 64 && stage.length == 64) "missing material binding"
  let ds ← (← (← j.getObjVal? "dimensions").getArr?).mapM fun d => do
    let h ← d.getObjValAs? Bool "hierarchy"
    let n ← d.getObjValAs? Nat "attributes"
    ensure (n > 0 && n ≤ 8) "unsupported attribute count"
    return (h, n)
  ensure (ds.size > 0 && ds.size ≤ 5) "unsupported dimension count"
  let users ← (← (← j.getObjVal? "users").getArr?).mapM fun u => do
    let id ← u.getObjValAs? String "id"
    let issued ← u.getObjValAs? Bool "issued"
    let policy ← parseExpr ds 128 (← u.getObjVal? "policy")
    return User.mk id issued policy
  let objects ← (← (← j.getObjVal? "objects").getArr?).mapM fun o => do
    let id ← o.getObjValAs? String "id"
    let policy ← parseExpr ds 128 (← o.getObjVal? "policy")
    return Object.mk id policy
  ensure (users.size > 0 && users.size ≤ 64 && objects.size > 0 && objects.size ≤ 64)
    "unsupported inventory size"
  ensure (uniqueIds (users.toList.map User.id) && uniqueIds (objects.toList.map Object.id))
    "empty or duplicate inventory identifiers"
  ensure (users.all (fun u => clauseBudget u.policy ≤ 64) &&
    objects.all (fun o => clauseBudget o.policy ≤ 64)) "policy exceeds branch budget"
  let target ← parseMatrix (← j.getObjVal? "target") users.size objects.size
  let observed ← parseMatrix (← j.getObjVal? "observed") users.size objects.size
  let old ← parseMatrix (← j.getObjVal? "old") users.size objects.size
  let relation ← j.getObjValAs? String "relation"
  ensure (relation == "preserve" || relation == "reduce") "unknown target relation"
  let inventory : Migration.Inventory (Fin users.size) (Fin objects.size) := {
    users := List.finRange users.size, objects := List.finRange objects.size
    users_complete := List.mem_finRange, objects_complete := List.mem_finRange }
  let plan : Migration.ExecutablePlan (access ds) (Fin users.size) (Fin objects.size) Unit := {
    issued := fun u => users[u].issued
    keyPolicy := fun u => users[u].policy
    ctPolicy := fun o => objects[o].policy
    plaintext := fun _ => () }
  -- Only authorization is bridged: plaintext equality remains checked by the
  -- cryptographic verifier. Unit here must not be advertised as a payload proof.
  let targetAt := fun (u : Fin users.size) (o : Fin objects.size) =>
    (target[u.val]!).getD o.val false
  ensure (Migration.checkPlan (finite (fun d : Fin ds.size => ds[d].1)) inventory
    targetAt (fun _ => ()) plan) "source contract does not match approved target"
  for u in [:users.size] do
    for o in [:objects.size] do
      let expected := (target[u]!).getD o false
      ensure ((observed[u]!).getD o false == expected) "decryption differs from target"
      let previous := (old[u]!).getD o false
      ensure (!expected || previous) "target adds unapproved authority"
      ensure (relation != "preserve" || expected == previous) "preservation loses authority"
  return Json.mkObj [
    ("schema", toJson "lp-lean-authorization-result-1"), ("accepted", toJson true),
    ("binding_sha3_256", toJson binding), ("stage_sha3_256", toJson stage),
    ("checked_pairs", toJson (users.size * objects.size))]

end LPCovercrypt.Runtime
