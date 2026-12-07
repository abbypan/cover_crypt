import LPCovercrypt.Executable

/- Translation validation of a supplied output, rather than execution of the
compiler. The finite universe is independently enumerated from registered values.
The byte decoder and the connection to the cryptographic call are external. -/
namespace LPCovercrypt

namespace Domain
variable {D : Type} (A : Domain D) [DecidableEq D]

def replace (r : A.Right) (d : D) (v : A.Val d) : A.Right :=
  fun k => if h : k = d then h.symm ▸ v else r k

def enumerateRights (values : (d : D) → List (A.Val d)) : List D → List A.Right
  | [] => [A.Bottom]
  | d :: ds => (values d).flatMap fun v =>
      (enumerateRights values ds).map fun r => A.replace r d v

theorem enumerate_sound (values : (d : D) → List (A.Val d))
    (ds : List D) {r : A.Right} (hr : r ∈ A.enumerateRights values ds) :
    ∀ d ∈ ds, r d ∈ values d := by
  induction ds generalizing r with
  | nil => simp
  | cons d ds ih =>
    rcases List.mem_flatMap.mp hr with ⟨v, hv, h⟩
    rcases List.mem_map.mp h with ⟨q, hq, h⟩
    subst r
    intro k hk
    by_cases hd : k = d
    · subst k; simpa [replace] using hv
    · have hk' : k ∈ ds := by simpa [hd] using hk
      simpa [replace, hd] using ih hq k hk'

theorem enumerate_witness (values : (d : D) → List (A.Val d))
    (ds : List D) (r : A.Right) (hr : ∀ d ∈ ds, r d ∈ values d) :
    ∃ q ∈ A.enumerateRights values ds,
      ∀ d, q d = if d ∈ ds then r d else A.bot d := by
  induction ds with
  | nil => exact ⟨A.Bottom, by simp [enumerateRights], by simp [Bottom]⟩
  | cons d ds ih =>
    rcases ih (fun k hk => hr k (by simp [hk])) with ⟨q, hq, he⟩
    refine ⟨A.replace q d (r d), ?_, ?_⟩
    · apply List.mem_flatMap.mpr
      exact ⟨r d, hr d (by simp), List.mem_map.mpr ⟨q, hq, rfl⟩⟩
    · intro k
      by_cases hd : k = d
      · subst k; simp [replace]
      · simpa [replace, hd] using he k

theorem enumerate_complete (values : (d : D) → List (A.Val d))
    (ds : List D) (complete : ∀ d, d ∈ ds) (r : A.Right) :
    r ∈ A.enumerateRights values ds ↔ ∀ d, r d ∈ values d := by
  constructor
  · intro h d; exact A.enumerate_sound values ds h d (complete d)
  · intro h
    rcases A.enumerate_witness values ds r (fun d _ => h d) with ⟨q, hq, he⟩
    have eq : q = r := funext (fun d => by simpa [complete d] using he d)
    simpa [eq] using hq
end Domain

namespace FiniteDomain
variable {D : Type} {A : Domain D} (F : FiniteDomain A) [DecidableEq D]

def belowB (r s : A.Right) : Bool := F.dimensions.all fun d => F.leB d (r d) (s d)

omit [DecidableEq D] in
theorem belowB_correct (r s : A.Right) : F.belowB r s = true ↔ A.Below r s := by
  simp only [belowB, List.all_eq_true, F.leB_correct]
  exact ⟨fun h d => h d (F.complete d), fun h d _ => h d⟩

def equalB (r s : A.Right) : Bool := F.belowB r s && F.belowB s r

omit [DecidableEq D] in
theorem equalB_correct (r s : A.Right) : F.equalB r s = true ↔ r = s := by
  simp only [equalB, Bool.and_eq_true, F.belowB_correct]
  exact ⟨fun ⟨h, k⟩ => funext (fun d => A.antisymm d (h d) (k d)),
    fun h => by subst s; exact ⟨fun d => A.refl d _, fun d => A.refl d _⟩⟩

def memberB (rs : List A.Right) (r : A.Right) : Bool := rs.any fun q => F.equalB q r

omit [DecidableEq D] in
theorem memberB_correct (rs : List A.Right) (r : A.Right) :
    F.memberB rs r = true ↔ r ∈ rs := by
  simp [memberB, List.any_eq_true, F.equalB_correct]

def generators (e : A.Expr) : List A.Right :=
  (branches e).map fun c => fun d => (F.normalize c d).getD (A.bot d)

theorem generators_correct (e : A.Expr) : F.generators e = A.rawX e := by
  simp only [generators, branches_correct, F.normalize_correct, Domain.rawX]
  congr 1

def keyMember (e : A.Expr) (r : A.Right) : Bool :=
  (F.generators e).any fun g => F.belowB r g

theorem keyMember_correct (e : A.Expr) (he : A.Valid e) (r : A.Right) :
    F.keyMember e r = true ↔ A.SourceKey e r := by
  rw [← A.key_adequacy e he]
  simp only [keyMember, List.any_eq_true, F.belowB_correct, F.generators_correct,
    Domain.rawX, List.mem_map]
  constructor
  · rintro ⟨g, ⟨c, hc, hcg⟩, h⟩
    subst g
    exact ⟨c, hc, (A.clauseKey_iff_below _ _).mpr h⟩
  · rintro ⟨c, hc, h⟩
    exact ⟨_, ⟨c, hc, rfl⟩, (A.clauseKey_iff_below _ _).mp h⟩

def ciphertextMember (p : A.Expr) (r : A.Right) : Bool :=
  F.memberB (F.generators p) r && (F.generators p).all fun q =>
    !(F.belowB q r) || F.belowB r q

theorem ciphertextMember_correct (p : A.Expr) (hp : A.Valid p) (r : A.Right) :
    F.ciphertextMember p r = true ↔ A.SourceX p r := by
  rw [← A.ciphertext_adequacy p hp]
  simp only [ciphertextMember, Bool.and_eq_true, F.memberB_correct,
    List.all_eq_true, Bool.or_eq_true, F.generators_correct,
    Domain.X, mem_minimal]
  constructor
  · rintro ⟨hr, h⟩
    refine ⟨hr, fun q hq hqr => ?_⟩
    rcases h q hq with hn | hy
    · have ht := (F.belowB_correct q r).mpr hqr
      simp [ht] at hn
    · exact (F.belowB_correct r q).mp hy
  · rintro ⟨hr, h⟩
    refine ⟨hr, fun q hq => ?_⟩
    cases hb : F.belowB q r with
    | false => exact Or.inl rfl
    | true => exact Or.inr ((F.belowB_correct r q).mpr (h q hq ((F.belowB_correct q r).mp hb)))

def checkExact (points output : List A.Right) (expected : A.Right → Bool) : Bool :=
  output.all (F.memberB points) &&
    points.all fun r => F.memberB output r == expected r

omit [DecidableEq D] in
theorem checkExact_correct (points output : List A.Right) (expected : A.Right → Bool) :
    F.checkExact points output expected = true ↔
      (∀ r ∈ output, r ∈ points) ∧
      (∀ r ∈ points, r ∈ output ↔ expected r = true) := by
  simp only [checkExact, Bool.and_eq_true, List.all_eq_true, beq_iff_eq]
  constructor
  · rintro ⟨ho, he⟩
    refine ⟨fun r hr => (F.memberB_correct points r).mp (ho r hr), ?_⟩
    intro r hr
    rw [← F.memberB_correct, he r hr]
  · rintro ⟨ho, he⟩
    refine ⟨fun r hr => (F.memberB_correct points r).mpr (ho r hr), ?_⟩
    intro r hr
    apply Bool.eq_iff_iff.mpr
    exact (F.memberB_correct output r).trans (he r hr)

def checkOutput (key : Bool) (points output : List A.Right) (e : A.Expr) : Bool :=
  F.valid e && F.checkExact points output
    (if key then F.keyMember e else F.ciphertextMember e)

theorem checkOutput_correct (key : Bool) (points output : List A.Right) (e : A.Expr) :
    F.checkOutput key points output e = true ↔ A.Valid e ∧
      (∀ r ∈ output, r ∈ points) ∧
      (∀ r ∈ points, r ∈ output ↔
        if key then A.SourceKey e r else A.SourceX e r) := by
  simp only [checkOutput, Bool.and_eq_true, F.valid_correct, F.checkExact_correct]
  constructor
  · rintro ⟨hv, ho, he⟩
    refine ⟨hv, ho, fun r hr => ?_⟩
    cases key <;> simpa [F.keyMember_correct e hv, F.ciphertextMember_correct e hv] using he r hr
  · rintro ⟨hv, ho, he⟩
    refine ⟨hv, ho, fun r hr => ?_⟩
    cases key <;> simpa [F.keyMember_correct e hv, F.ciphertextMember_correct e hv] using he r hr

def checkRegisteredOutput (key : Bool) (values : (d : D) → List (A.Val d))
    (output : List A.Right) (e : A.Expr) : Bool :=
  F.checkOutput key (A.enumerateRights values F.dimensions) output e

theorem checkRegisteredOutput_correct (key : Bool) (values : (d : D) → List (A.Val d))
    (output : List A.Right) (e : A.Expr) :
    F.checkRegisteredOutput key values output e = true ↔ A.Valid e ∧
      (∀ r ∈ output, ∀ d, r d ∈ values d) ∧
      (∀ r, (∀ d, r d ∈ values d) → (r ∈ output ↔
        if key then A.SourceKey e r else A.SourceX e r)) := by
  simp only [checkRegisteredOutput, F.checkOutput_correct,
    A.enumerate_complete values F.dimensions F.complete]
end FiniteDomain
end LPCovercrypt
