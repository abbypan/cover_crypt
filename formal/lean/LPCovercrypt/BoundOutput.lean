import LPCovercrypt.Output
import LPCovercrypt.Wire

/- Compose complete-output validation with the concrete byte/right gate.
The caller binds resolved sources and registered values to one authentic snapshot
and passes the accepted bytes unchanged. This is not a proof of external I/O. -/
namespace LPCovercrypt

namespace Domain
variable {D : Type} (A : Domain D)

def RegisteredSource (values : (d : D) → List (A.Val d)) : A.Expr → Prop
  | .atom d v => v ∈ values d
  | .broadcast => True
  | .disj p q | .conj p q => RegisteredSource values p ∧ RegisteredSource values q

theorem branch_registered (values : (d : D) → List (A.Val d))
    {e : A.Expr} {c : A.RawClause} (hc : A.Branch e c) :
    A.RegisteredSource values e → ∀ d v, v ∈ c d → v ∈ values d := by
  induction hc with
  | atom d v =>
    intro he k w hw
    by_cases h : k = d
    · subst k
      have hwv : w = v := by simpa [AtomRaw] using hw
      simpa [hwv] using he
    · simp [AtomRaw, h] at hw
  | broadcast =>
    intro _ d v hv
    simp [EmptyRaw] at hv
  | left _ ih => exact fun he => ih he.1
  | right _ ih => exact fun he => ih he.2
  | both _ _ ihp ihq =>
    intro he d v hv
    rcases List.mem_append.mp hv with hp | hq
    · exact ihp he.1 d v hp
    · exact ihq he.2 d v hq

theorem source_requirement_registered (values : (d : D) → List (A.Val d))
    (hb : ∀ d, A.bot d ∈ values d) (p : A.Expr)
    (hp : A.RegisteredSource values p) (r : A.Right) (hr : A.SourceX0 p r) :
    ∀ d, r d ∈ values d := by
  rcases hr with ⟨c, hc, hreq⟩
  intro d
  rcases hreq d with hbot | hvalue
  · simpa [hbot.2] using hb d
  · exact A.branch_registered values hc hp d (r d) hvalue.1
end Domain

namespace BoundOutput
open Runtime

/- The conjunction of the per-proposal gate and the output decision used by the
runtime. The candidate producer and decoder need not be correct for acceptance
safety. In particular this function does not invoke the Rust compiler. -/
def check (hierarchy : Fin n → Bool) (key : Bool)
    (values : Fin n → List Value) (entries : List (Wire.Entry n))
    (candidates : List (List Nat × Wire.Right n))
    (e : (domain hierarchy).Expr) : Bool :=
  candidates.all (fun p => Wire.check entries p.1 p.2) &&
    (finite hierarchy).checkRegisteredOutput key values (candidates.map Prod.snd) e

theorem checked_authorization (hierarchy : Fin n → Bool)
    (values : Fin n → List Value) (entries : List (Wire.Entry n))
    (keys ciphertexts : List (List Nat × Wire.Right n))
    (p e : (domain hierarchy).Expr)
    (hb : ∀ d, Value.bottom ∈ values d)
    (hp : (domain hierarchy).RegisteredSource values p)
    (hk : check hierarchy true values entries keys e = true)
    (hc : check hierarchy false values entries ciphertexts p = true) :
    (∃ bytes, bytes ∈ keys.map Prod.fst ∧ bytes ∈ ciphertexts.map Prod.fst) ↔
      (domain hierarchy).SpecAuth p e := by
  simp only [check, Bool.and_eq_true] at hk hc
  rcases hk with ⟨hkw, hko⟩
  rcases hc with ⟨hcw, hco⟩
  have kw := List.all_eq_true.mp hkw
  have cw := List.all_eq_true.mp hcw
  have keyResult := ((finite hierarchy).checkRegisteredOutput_correct true values
    (keys.map Prod.snd) e).mp hko
  have ctResult := ((finite hierarchy).checkRegisteredOutput_correct false values
    (ciphertexts.map Prod.snd) p).mp hco
  rw [Wire.checked_intersection entries keys ciphertexts kw cw]
  constructor
  · rintro ⟨r, hkr, hcr⟩
    have registered := keyResult.2.1 r hkr
    have keyMeaning : (domain hierarchy).SourceKey e r := by
      simpa using (keyResult.2.2 r registered).mp hkr
    have ctMeaning : (domain hierarchy).SourceX p r := by
      simpa using (ctResult.2.2 r registered).mp hcr
    exact ((domain hierarchy).specification_minimization p e ctResult.1 keyResult.1).mpr
      ⟨r, ctMeaning, keyMeaning⟩
  · intro hs
    rcases ((domain hierarchy).specification_minimization p e ctResult.1 keyResult.1).mp hs
      with ⟨r, hcr, hkr⟩
    have registered := (domain hierarchy).source_requirement_registered values hb p hp r hcr.1
    refine ⟨r, (keyResult.2.2 r registered).mpr ?_, (ctResult.2.2 r registered).mpr ?_⟩
    · simpa using hkr
    · simpa using hcr

end BoundOutput
end LPCovercrypt
