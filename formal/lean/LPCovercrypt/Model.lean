import Std

/-!
The mathematical model starts after parsing and name resolution. Values are
dimension-typed. Orders, bottom and top are explicit parameters, not axioms.
No finiteness bound is imposed on dimensions or values; each source expression
has finitely many branches and occurrences. Executable Rust is not extracted.
-/
namespace LPCovercrypt

attribute [local instance] Classical.propDecidable

structure Domain (D : Type) where
  Val : D → Type
  le : (d : D) → Val d → Val d → Prop
  refl : ∀ d a, le d a a
  trans : ∀ d {a b c}, le d a b → le d b c → le d a c
  antisymm : ∀ d {a b}, le d a b → le d b a → a = b
  bot : (d : D) → Val d
  top : (d : D) → Val d
  bot_le : ∀ d a, le d (bot d) a
  le_top : ∀ d a, le d a (top d)

namespace Domain
variable {D : Type} (A : Domain D)

abbrev Right := (d : D) → A.Val d
abbrev RawClause := (d : D) → List (A.Val d)
abbrev Clause := (d : D) → Option (A.Val d)
abbrev Rights := A.Right → Prop

def Below (r s : A.Right) : Prop := ∀ d, A.le d (r d) (s d)
def Bottom : A.Right := A.bot
def EmptyRaw : A.RawClause := fun _ => []
def JoinRaw (c e : A.RawClause) : A.RawClause := fun d => c d ++ e d

inductive Expr where
  | atom (d : D) (v : A.Val d)
  | broadcast
  | disj (p q : Expr)
  | conj (p q : Expr)

noncomputable def AtomRaw (d : D) (v : A.Val d) : A.RawClause := by
  classical
  exact fun e => if h : e = d then [h.symm ▸ v] else []

/- A source branch is a derivation, independent of the list-producing DNF code. -/
inductive Branch : A.Expr → A.RawClause → Prop where
  | atom (d v) : Branch (.atom d v) (A.AtomRaw d v)
  | broadcast : Branch .broadcast A.EmptyRaw
  | left {p q c} : Branch p c → Branch (.disj p q) c
  | right {p q c} : Branch q c → Branch (.disj p q) c
  | both {p q c e} : Branch p c → Branch q e → Branch (.conj p q) (A.JoinRaw c e)

noncomputable def dnf : A.Expr → List A.RawClause
  | .atom d v => [A.AtomRaw d v]
  | .broadcast => [A.EmptyRaw]
  | .disj p q => dnf p ++ dnf q
  | .conj p q => (dnf p).flatMap (fun c => (dnf q).map (A.JoinRaw c))

theorem dnf_correct (p : A.Expr) (c : A.RawClause) :
    c ∈ A.dnf p ↔ A.Branch p c := by
  induction p generalizing c with
  | atom d v =>
    constructor
    · intro h
      have hc : c = A.AtomRaw d v := by simpa [dnf] using h
      subst c
      exact Branch.atom d v
    · intro h
      cases h
      simp [dnf]
  | broadcast =>
    constructor
    · intro h
      have hc : c = A.EmptyRaw := by simpa [dnf] using h
      subst c
      exact Branch.broadcast
    · intro h
      cases h
      simp [dnf]
  | disj p q ihp ihq =>
    constructor
    · intro h
      rcases List.mem_append.mp h with hp | hq
      · exact Branch.left ((ihp c).mp hp)
      · exact Branch.right ((ihq c).mp hq)
    · intro h
      cases h with
      | left hp => exact List.mem_append_left _ ((ihp c).mpr hp)
      | right hq => exact List.mem_append_right _ ((ihq c).mpr hq)
  | conj p q ihp ihq =>
    constructor
    · intro h
      rcases List.mem_flatMap.mp h with ⟨a, ha, hmapped⟩
      rcases List.mem_map.mp hmapped with ⟨b, hb, he⟩
      subst c
      exact Branch.both ((ihp a).mp ha) ((ihq b).mp hb)
    · intro h
      cases h with
      | both ha hb =>
        exact List.mem_flatMap.mpr ⟨_, (ihp _).mpr ha,
          List.mem_map.mpr ⟨_, (ihq _).mpr hb, rfl⟩⟩

def Comparable (d : D) (xs : List (A.Val d)) : Prop :=
  ∀ a ∈ xs, ∀ b ∈ xs, A.le d a b ∨ A.le d b a

def Good (c : A.RawClause) : Prop := ∀ d, A.Comparable d (c d)
def Valid (p : A.Expr) : Prop := ∀ c, A.Branch p c → A.Good c

/- Validate all pairs before reducing: a maximum cannot hide two incomparable
concrete values in an anarchic coordinate. -/
noncomputable def greatest (d : D) : List (A.Val d) → Option (A.Val d)
  | [] => none
  | a :: xs => match greatest d xs with
    | none => some a
    | some b => if A.le d a b then some b else some a

theorem greatest_none (d : D) (xs : List (A.Val d)) :
    A.greatest d xs = none ↔ xs = [] := by
  cases xs with
  | nil => simp [greatest]
  | cons a xs =>
    cases hg : A.greatest d xs with
    | none => simp [greatest, hg]
    | some b =>
      by_cases h : A.le d a b <;> simp [greatest, hg, h]

theorem greatest_mem (d : D) (xs : List (A.Val d)) {v : A.Val d}
    (h : A.greatest d xs = some v) : v ∈ xs := by
  induction xs generalizing v with
  | nil => simp [greatest] at h
  | cons a xs ih =>
    simp only [greatest] at h
    cases hg : A.greatest d xs with
    | none => simp [hg] at h; subst v; simp
    | some b =>
      simp only [hg] at h
      split at h
      · cases h; exact List.mem_cons_of_mem a (ih hg)
      · cases h; simp

theorem greatest_upper (d : D) (xs : List (A.Val d))
    (hc : A.Comparable d xs) {v : A.Val d}
    (hg : A.greatest d xs = some v) : ∀ w ∈ xs, A.le d w v := by
  induction xs generalizing v with
  | nil => simp
  | cons a xs ih =>
    have ht : A.Comparable d xs := fun x hx y hy =>
      hc x (List.mem_cons_of_mem _ hx) y (List.mem_cons_of_mem _ hy)
    cases he : A.greatest d xs with
    | none =>
      have hx := (A.greatest_none d xs).mp he
      subst xs
      simp [greatest] at hg
      subst v
      intro w hw
      have : w = a := by simpa using hw
      subst w
      exact A.refl d a
    | some b =>
      by_cases hab : A.le d a b
      · have hv : b = v := by simpa [greatest, he, hab] using hg
        subst v
        intro w hw
        rcases List.mem_cons.mp hw with hw | hw
        · subst w; exact hab
        · exact ih ht he w hw
      · have hv : a = v := by simpa [greatest, he, hab] using hg
        subst v
        have hba : A.le d b a :=
          (hc a (by simp) b (List.mem_cons_of_mem _ (A.greatest_mem d xs he))).resolve_left hab
        intro w hw
        rcases List.mem_cons.mp hw with hw | hw
        · subst w; exact A.refl d a
        · exact A.trans d (ih ht he w hw) hba

noncomputable def normalize (c : A.RawClause) : A.Clause :=
  fun d => A.greatest d (c d)

noncomputable def checkedClauses (p : A.Expr) : Option (List A.Clause) := by
  classical
  exact if ∀ c ∈ A.dnf p, A.Good c then some ((A.dnf p).map A.normalize) else none

theorem rejection_correct (p : A.Expr) :
    A.checkedClauses p = none ↔ ¬ A.Valid p := by
  classical
  have h : (∀ c ∈ A.dnf p, A.Good c) ↔ A.Valid p := by
    constructor
    · exact fun hv c hc => hv c ((A.dnf_correct p c).mpr hc)
    · exact fun hv c hc => hv c ((A.dnf_correct p c).mp hc)
  simp [checkedClauses, h]

theorem checked_valid (p : A.Expr) (h : A.Valid p) :
    A.checkedClauses p = some ((A.dnf p).map A.normalize) := by
  classical
  have hc : ∀ c ∈ A.dnf p, A.Good c := fun c hc => h c ((A.dnf_correct p c).mp hc)
  simp only [checkedClauses, if_pos hc]

/- Independent occurrence-level meaning: a present coordinate has a greatest
explicit occurrence. Omission has bottom only. -/
def RawKey (c : A.RawClause) (r : A.Right) : Prop := ∀ d,
  (c d = [] ∧ r d = A.bot d) ∨
  ∃ v ∈ c d, (∀ w ∈ c d, A.le d w v) ∧ A.le d (r d) v

def RawRequirement (c : A.RawClause) (r : A.Right) : Prop := ∀ d,
  (c d = [] ∧ r d = A.bot d) ∨
  (r d ∈ c d ∧ ∀ w ∈ c d, A.le d w (r d))

def ClauseKey (c : A.Clause) (r : A.Right) : Prop := ∀ d,
  match c d with
  | none => r d = A.bot d
  | some v => A.le d (r d) v

def Complete (c : A.Clause) : A.Right := fun d => (c d).getD (A.bot d)

theorem normalize_key (c : A.RawClause) (hc : A.Good c) (r : A.Right) :
    A.ClauseKey (A.normalize c) r ↔ A.RawKey c r := by
  constructor
  · intro h d
    have hd := h d
    change (match A.greatest d (c d) with | none => _ | some v => _) at hd
    cases hg : A.greatest d (c d) with
    | none => exact Or.inl ⟨(A.greatest_none d (c d)).mp hg, by simpa [hg] using hd⟩
    | some v =>
      exact Or.inr ⟨v, A.greatest_mem d (c d) hg,
        A.greatest_upper d (c d) (hc d) hg, by simpa [hg] using hd⟩
  · intro h d
    change match A.greatest d (c d) with | none => _ | some v => _
    cases hg : A.greatest d (c d) with
    | none =>
      rcases h d with ⟨_, hr⟩ | ⟨v, hv, _⟩
      · exact hr
      · have he := (A.greatest_none d (c d)).mp hg
        simp [he] at hv
    | some v =>
      rcases h d with ⟨he, _⟩ | ⟨w, hw, _, hr⟩
      · simp [he, greatest] at hg
      · exact A.trans d hr (A.greatest_upper d (c d) (hc d) hg w hw)

theorem normalize_requirement (c : A.RawClause) (hc : A.Good c) (r : A.Right) :
    r = A.Complete (A.normalize c) ↔ A.RawRequirement c r := by
  constructor
  · intro he
    subst r
    intro d
    cases hg : A.greatest d (c d) with
    | none => exact Or.inl ⟨(A.greatest_none d (c d)).mp hg, by simp [Complete, normalize, hg]⟩
    | some v =>
      right
      simpa [Complete, normalize, hg] using
        And.intro (A.greatest_mem d (c d) hg) (A.greatest_upper d (c d) (hc d) hg)
  · intro h
    funext d
    cases hg : A.greatest d (c d) with
    | none =>
      rcases h d with ⟨_, hr⟩ | ⟨hr, _⟩
      · simpa [Complete, normalize, hg] using hr
      · have he := (A.greatest_none d (c d)).mp hg
        simp [he] at hr
    | some v =>
      rcases h d with ⟨he, _⟩ | ⟨hr, hu⟩
      · simp [he, greatest] at hg
      · have he := A.antisymm d (A.greatest_upper d (c d) (hc d) hg _ hr)
          (hu v (A.greatest_mem d (c d) hg))
        simpa [Complete, normalize, hg] using he

end Domain
end LPCovercrypt
