import LPCovercrypt.Static

/- Expression-level preservation, explicit expansion, and pure validation.
All comparisons here use the ideal shared-domain unrestricted compiler. -/
namespace LPCovercrypt.Domain
variable {D : Type} (A : LPCovercrypt.Domain D)

theorem clauseKey_iff_below (c : A.Clause) (r : A.Right) :
    A.ClauseKey c r ↔ A.Below r (A.Complete c) := by
  constructor <;> intro h d
  · have hd := h d
    cases he : c d with
    | none =>
      have hr : r d = A.bot d := by simpa [he] using hd
      simpa [Complete, he, hr] using A.refl d (A.bot d)
    | some v => simpa [Complete, he] using hd
  · have hd := h d
    cases he : c d with
    | none =>
      exact A.antisymm d (by simpa [Complete, he] using hd) (A.bot_le d _)
    | some v => simpa [Complete, he] using hd

theorem clause_monotone (c c' : A.Clause)
    (raised : A.Below (A.Complete c) (A.Complete c')) (r : A.Right) :
    A.ClauseKey c r → A.ClauseKey c' r := by
  intro h
  apply (A.clauseKey_iff_below c' r).mpr
  exact fun d => A.trans d ((A.clauseKey_iff_below c r).mp h d) (raised d)

theorem key_branch_expansion (e e' : A.Expr)
    (matchBranches : ∀ c ∈ A.dnf e, ∃ c' ∈ A.dnf e',
      A.Below (A.Complete (A.normalize c)) (A.Complete (A.normalize c')))
    (r : A.Right) : A.Key e r → A.Key e' r := by
  rintro ⟨c, hc, hr⟩
  rcases matchBranches c hc with ⟨c', hc', hle⟩
  exact ⟨c', hc', A.clause_monotone _ _ hle r hr⟩

theorem key_disjunction_monotone (e q : A.Expr) (r : A.Right) :
    A.Key e r → A.Key (.disj e q) r :=
  fun h => (A.key_disjunction e q r).mpr (Or.inl h)

theorem complete_policy_preservation (e : A.Expr)
    (complete : ∀ c ∈ A.dnf e, ∀ d, A.normalize c d ≠ none) (r : A.Right) :
    A.Key e r ↔ A.UniversalKey e r := by
  constructor
  · exact fun h => A.default_minimal_subset e h
  · rintro ⟨c, hc, hr⟩
    refine ⟨c, hc, ?_⟩
    intro d
    have hd := hr d
    cases he : A.normalize c d with
    | none => exact False.elim (complete c hc d he)
    | some v => simpa [he] using hd

section DimensionEdits
variable [DecidableEq D]

def raiseAt (c : A.Clause) (d : D) (v : A.Val d) : A.Clause :=
  fun k => if h : k = d then some (h.symm ▸ v) else c k

theorem raiseAt_monotone (c : A.Clause) (d : D) (v : A.Val d)
    (raised : A.le d (A.Complete c d) v) (r : A.Right) :
    A.ClauseKey c r → A.ClauseKey (A.raiseAt c d v) r := by
  apply A.clause_monotone
  intro k
  by_cases h : k = d
  · subst k; simpa [raiseAt, Complete] using raised
  · simpa [raiseAt, Complete, h] using A.refl k (A.Complete c k)

theorem raiseAt_local (c : A.Clause) (d : D) (v : A.Val d) (r : A.Right)
    (hr : A.ClauseKey (A.raiseAt c d v) r) (k : D) (other : k ≠ d) :
    A.le k (r k) (A.Complete c k) := by
  have h := (A.clauseKey_iff_below _ r).mp hr k
  simpa [raiseAt, Complete, other] using h

theorem maximum_monotone (c : A.Clause) (d : D) (r : A.Right) :
    A.ClauseKey c r → A.ClauseKey (A.raiseAt c d (A.top d)) r :=
  A.raiseAt_monotone c d (A.top d) (A.le_top d _) r

omit [DecidableEq D] in
theorem occurrence_le_complete (c : A.RawClause) (hc : A.Good c)
    (d : D) (v : A.Val d) (hv : v ∈ c d) :
    A.le d v (A.Complete (A.normalize c) d) := by
  cases hg : A.greatest d (c d) with
  | none =>
    have hn := (A.greatest_none d _).mp hg
    rw [hn] at hv
    simp at hv
  | some w =>
    simpa [Complete, normalize, hg] using A.greatest_upper d _ (hc d) hg v hv

omit [DecidableEq D] in
theorem greatest_append_dominating (d : D) (xs : List (A.Val d)) (v : A.Val d)
    (dominates : ∀ x ∈ xs, A.le d x v) :
    A.greatest d (xs ++ [v]) = some v := by
  induction xs with
  | nil => simp [greatest]
  | cons x xs ih =>
    have ht : ∀ y ∈ xs, A.le d y v := fun y hy => dominates y (by simp [hy])
    simp [greatest, ih ht, dominates x (by simp)]

theorem normalize_add_attribute (c : A.RawClause) (hc : A.Good c)
    (d : D) (v : A.Val d) (raised : A.le d (A.Complete (A.normalize c) d) v) :
    A.normalize (A.JoinRaw c (A.AtomRaw d v)) = A.raiseAt (A.normalize c) d v := by
  funext k
  by_cases h : k = d
  · subst k
    have hdom : ∀ x ∈ c d, A.le d x v :=
      fun x hx => A.trans d (A.occurrence_le_complete c hc d x hx) raised
    simpa [normalize, JoinRaw, AtomRaw, raiseAt] using
      A.greatest_append_dominating d (c d) v hdom
  · simp [normalize, JoinRaw, AtomRaw, raiseAt, h]

theorem good_add_attribute (c : A.RawClause) (hc : A.Good c)
    (d : D) (v : A.Val d) (raised : A.le d (A.Complete (A.normalize c) d) v) :
    A.Good (A.JoinRaw c (A.AtomRaw d v)) := by
  intro k x hx y hy
  by_cases h : k = d
  · subst k
    have hdom : ∀ z ∈ c d, A.le d z v :=
      fun z hz => A.trans d (A.occurrence_le_complete c hc d z hz) raised
    simp [JoinRaw, AtomRaw] at hx hy
    rcases hx with hx | hx <;> rcases hy with hy | hy
    · exact hc d x hx y hy
    · subst y; exact Or.inl (hdom x hx)
    · subst x; exact Or.inr (hdom y hy)
    · subst x; subst y; exact Or.inl (A.refl d v)
  · have hx' : x ∈ c k := by simpa [JoinRaw, AtomRaw, h] using hx
    have hy' : y ∈ c k := by simpa [JoinRaw, AtomRaw, h] using hy
    exact hc k x hx' y hy'

/- Appending a sufficiently high explicit atom is a concrete AST edit. It
raises that coordinate in each branch, and keeps all other branch coordinates. -/
theorem explicit_raise_valid (e : A.Expr) (he : A.Valid e) (d : D) (v : A.Val d)
    (raised : ∀ c ∈ A.dnf e, A.le d (A.Complete (A.normalize c) d) v) :
    A.Valid (.conj e (.atom d v)) := by
  intro c hc
  cases hc with
  | both hb ha =>
    cases ha
    exact A.good_add_attribute _ (he _ hb) d v (raised _ ((A.dnf_correct e _).mpr hb))

theorem explicit_raise_key (e : A.Expr) (he : A.Valid e) (d : D) (v : A.Val d)
    (raised : ∀ c ∈ A.dnf e, A.le d (A.Complete (A.normalize c) d) v) (r : A.Right) :
    A.Key (.conj e (.atom d v)) r ↔
      ∃ c ∈ A.dnf e, A.ClauseKey (A.raiseAt (A.normalize c) d v) r := by
  constructor
  · rintro ⟨b, hb, hr⟩
    have hbranch := (A.dnf_correct _ _).mp hb
    cases hbranch with
    | both hc ha =>
      cases ha
      have hm := (A.dnf_correct e _).mpr hc
      have hn := A.normalize_add_attribute _ (he _ hc) d v (raised _ hm)
      exact ⟨_, hm, by simpa only [hn] using hr⟩
  · rintro ⟨c, hc, hr⟩
    have hb := (A.dnf_correct e c).mp hc
    refine ⟨A.JoinRaw c (A.AtomRaw d v),
      (A.dnf_correct _ _).mpr (Branch.both hb (Branch.atom d v)), ?_⟩
    simpa only [A.normalize_add_attribute c (he c hb) d v (raised c hc)] using hr

theorem explicit_raise_monotone (e : A.Expr) (he : A.Valid e) (d : D) (v : A.Val d)
    (raised : ∀ c ∈ A.dnf e, A.le d (A.Complete (A.normalize c) d) v) (r : A.Right) :
    A.Key e r → A.Key (.conj e (.atom d v)) r := by
  rintro ⟨c, hc, hr⟩
  exact (A.explicit_raise_key e he d v raised r).mpr
    ⟨c, hc, A.raiseAt_monotone _ d v (raised c hc) r hr⟩

theorem explicit_raise_local (e : A.Expr) (he : A.Valid e) (d : D) (v : A.Val d)
    (raised : ∀ c ∈ A.dnf e, A.le d (A.Complete (A.normalize c) d) v) (r : A.Right)
    (hr : A.Key (.conj e (.atom d v)) r) :
    ∃ s, A.Key e s ∧ ∀ k, k ≠ d → s k = r k := by
  rcases (A.explicit_raise_key e he d v raised r).mp hr with ⟨c, hc, hk⟩
  let s : A.Right := fun k => if k = d then A.bot k else r k
  refine ⟨s, ⟨c, hc, (A.clauseKey_iff_below _ s).mpr ?_⟩, ?_⟩
  · intro k
    by_cases h : k = d
    · simp only [s, if_pos h]; exact A.bot_le k _
    · simpa only [s, if_neg h] using A.raiseAt_local _ d v r hk k h
  · intro k h; simp [s, h]

theorem explicit_maximum_expansion (e : A.Expr) (he : A.Valid e) (d : D) :
    A.Valid (.conj e (.atom d (A.top d))) ∧
    (∀ r, A.Key e r → A.Key (.conj e (.atom d (A.top d))) r) ∧
    (∀ r, A.Key (.conj e (.atom d (A.top d))) r →
      ∃ s, A.Key e s ∧ ∀ k, k ≠ d → s k = r k) := by
  have h : ∀ c ∈ A.dnf e, A.le d (A.Complete (A.normalize c) d) (A.top d) :=
    fun _ _ => A.le_top d _
  exact ⟨A.explicit_raise_valid e he d _ h,
    A.explicit_raise_monotone e he d _ h, A.explicit_raise_local e he d _ h⟩

def omissionWitness (d : D) (v : A.Val d) : A.Right :=
  fun k => if h : k = d then h.symm ▸ v else A.bot k

theorem omission_witness (c : A.Clause) (d : D) (v : A.Val d)
    (omitted : c d = none) (nonbottom : v ≠ A.bot d) :
    A.UniversalClause c (A.omissionWitness d v) ∧
      ¬ A.ClauseKey c (A.omissionWitness d v) := by
  constructor
  · intro k
    by_cases h : k = d
    · subst k; simp [omitted]
    · cases he : c k <;> simp [omissionWitness, h, A.bot_le]
  · intro hk
    have hd := hk d
    exact nonbottom (by simpa [omissionWitness, omitted] using hd)

theorem expression_strictness (e : A.Expr) (c : A.RawClause) (hc : c ∈ A.dnf e)
    (d : D) (v : A.Val d) (omitted : A.normalize c d = none)
    (nonbottom : v ≠ A.bot d)
    (uncovered : ∀ b ∈ A.dnf e, b ≠ c →
      ¬ A.ClauseKey (A.normalize b) (A.omissionWitness d v)) :
    (∀ r, A.Key e r → A.UniversalKey e r) ∧
      ∃ r, A.UniversalKey e r ∧ ¬ A.Key e r := by
  refine ⟨fun _ h => A.default_minimal_subset e h, A.omissionWitness d v,
    ⟨c, hc, (A.omission_witness _ d v omitted nonbottom).1⟩, ?_⟩
  rintro ⟨b, hb, hr⟩
  by_cases he : b = c
  · subst b; exact (A.omission_witness _ d v omitted nonbottom).2 hr
  · exact uncovered b hb he hr
end DimensionEdits

/- A pass/reject front end leaves every accepted key's underlying completion
unchanged. Rewriting, annotations, right selection, and per-read enforcement
are deliberately not represented by this restricted interface. -/
noncomputable def UniversalAuth (p e : A.Expr) : Prop :=
  ∃ r, r ∈ A.X p ∧ A.UniversalKey e r

noncomputable def ValidatedAuth (accept : A.Expr → Bool) (p e : A.Expr) : Prop :=
  accept e = true ∧ A.UniversalAuth p e

theorem validator_dilemma (accept : A.Expr → Bool) (e good bad : A.Expr)
    (extra : A.UniversalAuth bad e) :
    A.ValidatedAuth accept bad e ∨ ¬ A.ValidatedAuth accept good e := by
  by_cases h : accept e = true
  · exact Or.inl ⟨h, extra⟩
  · exact Or.inr (fun x => h x.1)

theorem validator_cannot_be_exact (accept : A.Expr → Bool) (e good bad : A.Expr)
    (goodValid : A.Valid good) (badValid : A.Valid bad)
    (intended : A.SpecAuth good e) (extra : A.UniversalAuth bad e)
    (unintended : ¬ A.SpecAuth bad e) :
    ¬ (∀ p, A.Valid p → (A.ValidatedAuth accept p e ↔ A.SpecAuth p e)) := by
  intro exactPolicy
  rcases A.validator_dilemma accept e good bad extra with hb | hg
  · exact unintended ((exactPolicy bad badValid).mp hb)
  · exact hg ((exactPolicy good goodValid).mpr intended)

end LPCovercrypt.Domain
