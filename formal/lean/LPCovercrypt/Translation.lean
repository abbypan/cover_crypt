import LPCovercrypt.Executable

/- A finite, source-producing maximum translation for whole Boolean policies.
Every normalized DNF branch is quoted using an explicit atom per dimension;
only omitted coordinates are replaced by maxima. The checked interface rejects
invalid inputs BEFORE normalization/translation. -/
namespace LPCovercrypt.FiniteDomain
variable {D : Type} {A : Domain D} [DecidableEq D]

def quote (ds : List D) (r : A.Right) : A.Expr :=
  match ds with
  | [] => .broadcast
  | d :: ds => .conj (.atom d (r d)) (quote ds r)

def quoteRaw (ds : List D) (r : A.Right) : A.RawClause :=
  match ds with
  | [] => A.EmptyRaw
  | d :: ds => A.JoinRaw (atom d (r d)) (quoteRaw ds r)

theorem dnf_quote (ds : List D) (r : A.Right) :
    A.dnf (quote ds r) = [quoteRaw ds r] := by
  induction ds with
  | nil => rfl
  | cons d ds ih => simp [quote, Domain.dnf, ih, quoteRaw, atom_correct]

theorem quoteRaw_mem (ds : List D) (r : A.Right) (d : D) (v : A.Val d) :
    v ∈ quoteRaw ds r d ↔ d ∈ ds ∧ v = r d := by
  induction ds with
  | nil => simp [quoteRaw, Domain.EmptyRaw]
  | cons k ds ih =>
    by_cases h : d = k
    · subst k; simp [quoteRaw, Domain.JoinRaw, atom, ih]
    · simp [quoteRaw, Domain.JoinRaw, atom, h, ih]

theorem quoteRaw_good (ds : List D) (r : A.Right) : A.Good (quoteRaw ds r) := by
  intro d x hx y hy
  have hx' := ((quoteRaw_mem ds r d x).mp hx).2
  have hy' := ((quoteRaw_mem ds r d y).mp hy).2
  subst x; subst y
  exact Or.inl (A.refl d _)

theorem quote_valid (ds : List D) (r : A.Right) : A.Valid (quote ds r) := by
  intro c hc
  have hd := (A.dnf_correct (quote ds r) c).mpr hc
  rw [dnf_quote] at hd
  have he : c = quoteRaw ds r := by simpa using hd
  subst c
  exact quoteRaw_good ds r

theorem normalize_quote (ds : List D) (complete : ∀ d, d ∈ ds) (r : A.Right) :
    A.normalize (quoteRaw ds r) = fun d => some (r d) := by
  funext d
  change A.greatest d (quoteRaw ds r d) = some (r d)
  cases hg : A.greatest d (quoteRaw ds r d) with
  | none =>
    have hm := (quoteRaw_mem ds r d (r d)).mpr ⟨complete d, rfl⟩
    have hn := (A.greatest_none d _).mp hg
    rw [hn] at hm
    simp at hm
  | some v =>
    have hv := ((quoteRaw_mem ds r d v).mp (A.greatest_mem d _ hg)).2
    rw [hv]

theorem quote_key (ds : List D) (complete : ∀ d, d ∈ ds) (r s : A.Right) :
    A.Key (quote ds r) s ↔ A.Below s r := by
  simp only [Domain.Key, dnf_quote, List.mem_singleton, exists_eq_left,
    normalize_quote ds complete r]
  rfl

omit [DecidableEq D] in
theorem key_fold_disj (es : List A.Expr) (base : A.Expr) (r : A.Right) :
    A.Key (es.foldl Domain.Expr.disj base) r ↔
      A.Key base r ∨ ∃ e ∈ es, A.Key e r := by
  induction es generalizing base with
  | nil => simp
  | cons e es ih =>
    simp only [List.foldl_cons, ih, A.key_disjunction, List.mem_cons]
    constructor
    · rintro ((h | h) | ⟨q, hq, hr⟩)
      · exact Or.inl h
      · exact Or.inr ⟨e, Or.inl rfl, h⟩
      · exact Or.inr ⟨q, Or.inr hq, hr⟩
    · rintro (h | ⟨q, hq | hq, hr⟩)
      · exact Or.inl (Or.inl h)
      · subst q; exact Or.inl (Or.inr hr)
      · exact Or.inr ⟨q, hq, hr⟩

omit [DecidableEq D] in
theorem valid_fold_disj (es : List A.Expr) (base : A.Expr)
    (hb : A.Valid base) (hs : ∀ e ∈ es, A.Valid e) :
    A.Valid (es.foldl Domain.Expr.disj base) := by
  induction es generalizing base with
  | nil => exact hb
  | cons e es ih =>
    apply ih
    · intro c hc
      cases hc with
      | left h => exact hb c h
      | right h => exact hs e (by simp) c h
    · intro q hq; exact hs q (List.mem_cons_of_mem e hq)

variable (F : FiniteDomain A)

def fullClause (c : A.RawClause) : A.Expr :=
  quote F.dimensions (fun d => (F.normalize c d).getD (A.top d))

theorem fullClause_key (c : A.RawClause) (r : A.Right) :
    A.Key (F.fullClause c) r ↔ A.UniversalClause (A.normalize c) r := by
  rw [fullClause, quote_key F.dimensions F.complete]
  rw [← A.explicit_completion (A.normalize c) r, A.clauseKey_iff_below]
  simp only [F.normalize_correct]
  rfl

def translate (e : A.Expr) : A.Expr :=
  match branches e with
  | [] => .broadcast
  | c :: cs => (cs.map F.fullClause).foldl Domain.Expr.disj (F.fullClause c)

theorem translate_valid (e : A.Expr) : A.Valid (F.translate e) := by
  unfold translate
  cases hc : branches e with
  | nil => exact A.valid_broadcast
  | cons c cs =>
    apply valid_fold_disj
    · exact quote_valid _ _
    · intro q hq
      rcases List.mem_map.mp hq with ⟨c', _, he⟩
      subst q
      exact quote_valid _ _

theorem translate_key (e : A.Expr) (r : A.Right) :
    A.Key (F.translate e) r ↔ A.UniversalKey e r := by
  unfold translate
  cases hc : branches e with
  | nil =>
    rcases A.branch_exists e with ⟨c, hb⟩
    have hm := (A.dnf_correct e c).mpr hb
    rw [← branches_correct e, hc] at hm
    simp at hm
  | cons c cs =>
    rw [key_fold_disj]
    simp only [F.fullClause_key, List.mem_map]
    unfold Domain.UniversalKey
    rw [← branches_correct e, hc]
    constructor
    · rintro (h | ⟨q, ⟨c', hm, he⟩, hq⟩)
      · exact ⟨c, by simp, h⟩
      · subst q
        exact ⟨c', List.mem_cons_of_mem c hm, (F.fullClause_key c' r).mp hq⟩
    · rintro ⟨c', hm, hr⟩
      rcases List.mem_cons.mp hm with he | hm
      · subst c'; exact Or.inl hr
      · exact Or.inr ⟨F.fullClause c', ⟨c', hm, rfl⟩, (F.fullClause_key c' r).mpr hr⟩

def translateChecked (e : A.Expr) : Option A.Expr :=
  if F.valid e then some (F.translate e) else none

theorem translate_authorization (p e : A.Expr) :
    A.Auth p (F.translate e) ↔ A.UniversalAuth p e := by
  simp only [Domain.Auth, Domain.UniversalAuth, F.translate_key]

theorem checked_translation (e e' : A.Expr) :
    F.translateChecked e = some e' ↔ A.Valid e ∧ e' = F.translate e := by
  simp only [translateChecked]
  by_cases h : F.valid e = true
  · simp [h, (F.valid_correct e).mp h, eq_comm]
  · have hn : ¬ A.Valid e := fun he => h ((F.valid_correct e).mpr he)
    simp [h, hn]

theorem checked_translation_preserves (e e' : A.Expr)
    (accepted : F.translateChecked e = some e') :
    A.Valid e ∧ A.Valid e' ∧ ∀ r, A.Key e' r ↔ A.UniversalKey e r := by
  rcases (F.checked_translation e e').mp accepted with ⟨he, he'⟩
  subst e'
  exact ⟨he, F.translate_valid e, F.translate_key e⟩

end LPCovercrypt.FiniteDomain
