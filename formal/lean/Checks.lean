import LPCovercrypt

/- Small executable witnesses accompany the generic proofs. The assertions
below are checked by kernel reduction; runtime evaluations exercise those same
Boolean algorithms. The theorems themselves are not bounded by this fixture. -/
namespace LPCovercrypt.Checks
open Migration

abbrev flat : Domain (Fin 2) where
  Val := fun _ => Fin 4
  le := fun _ a b => a = 0 ∨ b = 3 ∨ a = b
  refl := fun _ _ => Or.inr (Or.inr rfl)
  trans := by
    intro _ a b c hab hbc
    rcases hab with ha | hb | hab
    · exact Or.inl ha
    · rcases hbc with hb' | hc | hbc
      · have h : (3 : Fin 4) = 0 := hb.symm.trans hb'; contradiction
      · exact Or.inr (Or.inl hc)
      · exact Or.inr (Or.inl (hbc.symm.trans hb))
    · simpa [hab] using hbc
  antisymm := by
    intro _ a b hab hba
    rcases hab with ha | hb | hab <;> rcases hba with hb' | ha' | hba <;> simp_all
  bot := fun _ => 0
  top := fun _ => 3
  bot_le := fun _ _ => Or.inl rfl
  le_top := fun _ _ => Or.inr (Or.inl rfl)

def finite : FiniteDomain flat where
  dimensions := [0, 1]
  complete := by intro d; have h := d.isLt; simp only [List.mem_cons]; omega
  leB := fun _ a b => a == 0 || b == 3 || a == b
  leB_correct := by intro d a b; simp [flat, Bool.or_eq_true, or_assoc]

def partialGrant : flat.Expr := .atom 0 1
def extraRequirement : flat.Expr := .atom 1 1
def conflict : flat.Expr := .conj (.atom 0 1) (.atom 0 2)
def maskedConflict : flat.Expr := .conj conflict (.atom 0 3)
def broadened : flat.Expr := .conj partialGrant (.atom 1 3)

example : finite.valid partialGrant = true := by decide
example : finite.valid conflict = false := by decide
example : finite.valid maskedConflict = false := by decide
example : finite.auth partialGrant partialGrant = true := by decide
example : finite.auth extraRequirement partialGrant = false := by decide
example : finite.auth extraRequirement (finite.translate partialGrant) = true := by decide
example : finite.translateChecked maskedConflict = none := by rfl
example : finite.auth (.atom 1 2) broadened = true := by decide
example : finite.auth (.atom 0 2) broadened = false := by decide
example : finite.auth extraRequirement (.disj partialGrant .broadcast) = false := by decide
example : finite.auth (.disj extraRequirement .broadcast) partialGrant = true := by decide

def inventory : Inventory (Fin 2) (Fin 2) where
  users := [0, 1]
  objects := [0, 1]
  users_complete := by intro u; have h := u.isLt; simp only [List.mem_cons]; omega
  objects_complete := by intro o; have h := o.isLt; simp only [List.mem_cons]; omega

def original (o : Fin 2) : Nat := o.val + 10
def target (u o : Fin 2) : Bool := u == 0 && o == 0

def reviewed : Context (Fin 2) (Fin 2) Nat where
  oldAuth := fun _ _ => True
  target := fun u o => target u o = true
  original := original
  noExpansion := fun _ _ _ => True.intro
  rollbackApproved := True

def plan : ExecutablePlan flat (Fin 2) (Fin 2) Nat where
  issued := fun u => u == 0
  keyPolicy := fun _ => partialGrant
  ctPolicy := fun o => if o = 0 then partialGrant else extraRequirement
  plaintext := original

def check (p : ExecutablePlan flat (Fin 2) (Fin 2) Nat) : Bool :=
  checkPlan finite inventory target original p

example : check plan = true := by decide
example : check { plan with keyPolicy := fun _ => broadened } = false := by decide
example : check { plan with keyPolicy := fun _ => maskedConflict } = false := by decide
example : check { plan with ctPolicy := fun _ => conflict } = false := by decide
example : check { plan with plaintext := fun _ => 0 } = false := by decide
example : check { plan with issued := fun _ => false } = false := by decide
example : checkPlan finite inventory (fun _ _ => false) original plan = false := by decide
example : checkPlan finite inventory (fun _ _ => false) original
    { plan with issued := fun _ => false } = true := by decide

theorem executable_verified_plan : PlanOK flat reviewed plan.model :=
  (checkPlan_correct finite inventory reviewed target (fun _ _ => Iff.rfl) plan).mp (by decide)

theorem executable_strict_activation : Reachable flat reviewed (.active .strict plan.model) :=
  checked_activation finite inventory reviewed target (fun _ _ => Iff.rfl) plan .strict (by decide)

theorem validator_nonvacuous (accept : flat.Expr → Bool) :
    ¬ (∀ p, flat.Valid p →
      (flat.ValidatedAuth accept p partialGrant ↔ flat.SpecAuth p partialGrant)) := by
  have hg : flat.Valid partialGrant := (finite.valid_correct _).mp (by decide)
  have hb : flat.Valid extraRequirement := (finite.valid_correct _).mp (by decide)
  have intended : flat.SpecAuth partialGrant partialGrant :=
    (finite.auth_spec _ _ hg hg).mp (by decide)
  have extra : flat.UniversalAuth extraRequirement partialGrant :=
    (finite.translate_authorization _ _).mp ((finite.auth_correct _ _).mp (by decide))
  have unintended : ¬ flat.SpecAuth extraRequirement partialGrant := by
    intro h
    have hf : finite.auth extraRequirement partialGrant = false := by decide
    have ht := (finite.auth_spec _ _ hb hg).mpr h
    rw [hf] at ht
    contradiction
  exact flat.validator_cannot_be_exact accept partialGrant partialGrant extraRequirement
    hg hb intended extra unintended

theorem strictness_nonvacuous :
    (∀ r, flat.Key partialGrant r → flat.UniversalKey partialGrant r) ∧
      ∃ r, flat.UniversalKey partialGrant r ∧ ¬ flat.Key partialGrant r := by
  apply flat.expression_strictness partialGrant (flat.AtomRaw 0 1)
    (by simp [partialGrant, Domain.dnf]) 1 1
  · simp [Domain.normalize, Domain.AtomRaw, Domain.greatest]
  · decide
  · intro b hb hn
    have he : b = flat.AtomRaw 0 1 := by simpa [partialGrant, Domain.dnf] using hb
    exact False.elim (hn he)

def executableChecks : List (String × Bool) :=
  [("valid_plan", check plan),
   ("reject_extra_authority", !check { plan with keyPolicy := fun _ => broadened }),
   ("reject_masked_conflict", !check { plan with keyPolicy := fun _ => maskedConflict }),
   ("reject_invalid_ciphertext", !check { plan with ctPolicy := fun _ => conflict }),
   ("reject_changed_plaintext", !check { plan with plaintext := fun _ => 0 }),
   ("reject_unissued_target_row", !check { plan with issued := fun _ => false }),
   ("reject_changed_target", !checkPlan finite inventory (fun _ _ => false) original plan),
   ("accept_empty_target", checkPlan finite inventory (fun _ _ => false) original
      { plan with issued := fun _ => false }),
   ("translation_exposes_omitted_authority", finite.auth extraRequirement (finite.translate partialGrant)),
   ("maximum_stays_dimension_local", !finite.auth (.atom 0 2) broadened),
   ("broadcast_key_does_not_expand", !finite.auth extraRequirement (.disj partialGrant .broadcast))]

example : executableChecks.all (fun c => c.2) = true := by decide
#eval executableChecks

namespace BoundBytes
open Runtime

def hierarchy : Fin 1 → Bool := fun _ => false
def values : Fin 1 → List Value := fun _ => [.bottom, .concrete 1, .maximum]
def entries : List (Wire.Entry 1) := [(0, (0, .concrete 1)), (127, (0, .maximum))]
def grant : (domain hierarchy).Expr := .atom 0 (.concrete 1)
def bottom : Wire.Right 1 := fun _ => .bottom
def concrete : Wire.Right 1 := fun _ => .concrete 1
def keys : List (List Nat × Wire.Right 1) := [([], bottom), ([0], concrete)]
def ciphertexts : List (List Nat × Wire.Right 1) := [([0], concrete)]

def cases : List (String × Bool) :=
  [("composed_key_accept", BoundOutput.check hierarchy true values entries keys grant),
   ("composed_ciphertext_accept", BoundOutput.check hierarchy false values entries ciphertexts grant),
   ("composed_reject_alias", !BoundOutput.check hierarchy false values entries [([0], bottom)] grant),
   ("composed_reject_missing", !BoundOutput.check hierarchy true values entries [([], bottom)] grant),
   ("composed_reject_nonminimal", !BoundOutput.check hierarchy false values entries ciphertexts
      (.disj grant .broadcast))]

example : cases.all (fun c => c.2) = true := by decide +kernel

theorem composed_nonvacuous : (domain hierarchy).SpecAuth grant grant := by
  apply (BoundOutput.checked_authorization hierarchy values entries keys ciphertexts
    grant grant (by decide) (by simp [Domain.RegisteredSource, grant, values])
    (by decide +kernel) (by decide +kernel)).mp
  exact ⟨[0], by decide, by decide⟩

#eval cases
end BoundBytes

end LPCovercrypt.Checks
