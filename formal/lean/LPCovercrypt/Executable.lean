import LPCovercrypt.Migration
import LPCovercrypt.Properties

/- Executable finite-inventory checks. There is no classical decision oracle
in the executable definitions: finite dimension lists and a Boolean order test
are supplied explicitly and proved complete/correct. -/
namespace LPCovercrypt

structure FiniteDomain {D : Type} (A : Domain D) where
  dimensions : List D
  complete : ∀ d, d ∈ dimensions
  leB : (d : D) → A.Val d → A.Val d → Bool
  leB_correct : ∀ d x y, leB d x y = true ↔ A.le d x y

namespace FiniteDomain
variable {D : Type} {A : Domain D} (F : FiniteDomain A) [DecidableEq D]

def atom (d : D) (v : A.Val d) : A.RawClause :=
  fun k => if h : k = d then [h.symm ▸ v] else []

theorem atom_correct (d : D) (v : A.Val d) : atom d v = A.AtomRaw d v := by
  funext k
  by_cases h : k = d
  · subst k; simp [atom, Domain.AtomRaw]
  · simp [atom, Domain.AtomRaw, h]

def branches : A.Expr → List A.RawClause
  | .atom d v => [atom d v]
  | .broadcast => [A.EmptyRaw]
  | .disj p q => branches p ++ branches q
  | .conj p q => (branches p).flatMap (fun c => (branches q).map (A.JoinRaw c))

theorem branches_correct (e : A.Expr) : branches e = A.dnf e := by
  induction e with
  | atom d v => simp only [branches, Domain.dnf, atom_correct]
  | broadcast => rfl
  | disj p q hp hq => simp [branches, Domain.dnf, hp, hq]
  | conj p q hp hq => simp [branches, Domain.dnf, hp, hq]

def greatest (d : D) : List (A.Val d) → Option (A.Val d)
  | [] => none
  | a :: xs => match greatest d xs with
    | none => some a
    | some b => if F.leB d a b then some b else some a

omit [DecidableEq D] in
theorem greatest_correct (d : D) (xs : List (A.Val d)) :
    F.greatest d xs = A.greatest d xs := by
  induction xs with
  | nil => rfl
  | cons a xs ih =>
    simp only [greatest, Domain.greatest, ih]
    cases A.greatest d xs with
    | none => rfl
    | some b =>
      by_cases h : A.le d a b
      · simp [h, (F.leB_correct d a b).mpr h]
      · have hb : F.leB d a b ≠ true := fun hb => h ((F.leB_correct d a b).mp hb)
        simp [h, hb]

def normalize (c : A.RawClause) : A.Clause := fun d => F.greatest d (c d)

omit [DecidableEq D] in
theorem normalize_correct (c : A.RawClause) : F.normalize c = A.normalize c := by
  funext d
  exact F.greatest_correct d (c d)

def good (c : A.RawClause) : Bool :=
  F.dimensions.all fun d => (c d).all fun x => (c d).all fun y =>
    F.leB d x y || F.leB d y x

omit [DecidableEq D] in
theorem good_correct (c : A.RawClause) : F.good c = true ↔ A.Good c := by
  simp only [good, List.all_eq_true, Bool.or_eq_true, F.leB_correct]
  constructor
  · intro h d x hx y hy; exact h d (F.complete d) x hx y hy
  · intro h d _ x hx y hy; exact h d x hx y hy

def valid (e : A.Expr) : Bool := (branches e).all F.good

theorem valid_correct (e : A.Expr) : F.valid e = true ↔ A.Valid e := by
  simp only [valid, List.all_eq_true, F.good_correct, branches_correct]
  constructor
  · intro h c hc; exact h c ((A.dnf_correct e c).mpr hc)
  · intro h c hc; exact h c ((A.dnf_correct e c).mp hc)

def clauseMatch (p e : A.RawClause) : Bool :=
  F.dimensions.all fun d =>
    F.leB d ((F.normalize p d).getD (A.bot d))
      ((F.normalize e d).getD (A.bot d))

omit [DecidableEq D] in
theorem clauseMatch_correct (p e : A.RawClause) : F.clauseMatch p e = true ↔
    A.ClauseKey (A.normalize e) (A.Complete (A.normalize p)) := by
  rw [A.clauseKey_iff_below]
  simp only [clauseMatch, List.all_eq_true, F.leB_correct, F.normalize_correct]
  constructor
  · intro h d; exact h d (F.complete d)
  · intro h d _; exact h d

def auth (p e : A.Expr) : Bool :=
  (branches p).any fun cp => (branches e).any fun ce => F.clauseMatch cp ce

theorem auth_correct (p e : A.Expr) : F.auth p e = true ↔ A.Auth p e := by
  rw [A.ciphertext_subsumption]
  simp only [auth, List.any_eq_true, F.clauseMatch_correct, branches_correct]
  constructor
  · rintro ⟨cp, hp, ce, he, hm⟩
    exact ⟨_, List.mem_map.mpr ⟨cp, hp, rfl⟩, ce, he, hm⟩
  · rintro ⟨r, hr, ce, he, hm⟩
    rcases List.mem_map.mp hr with ⟨cp, hp, hcp⟩
    subst r
    exact ⟨cp, hp, ce, he, hm⟩

theorem auth_spec (p e : A.Expr) (hp : A.Valid p) (he : A.Valid e) :
    F.auth p e = true ↔ A.SpecAuth p e :=
  (F.auth_correct p e).trans (A.authorization_correct p e hp he)

end FiniteDomain

namespace Migration
variable {D U O M : Type} {A : Domain D}

structure Inventory (U O : Type) where
  users : List U
  objects : List O
  users_complete : ∀ u, u ∈ users
  objects_complete : ∀ o, o ∈ objects

structure ExecutablePlan (A : Domain D) (U O M : Type) where
  issued : U → Bool
  keyPolicy : U → A.Expr
  ctPolicy : O → A.Expr
  plaintext : O → M

def ExecutablePlan.model (p : ExecutablePlan A U O M) : Plan A U O M where
  issued := fun u => p.issued u = true
  keyPolicy := p.keyPolicy
  ctPolicy := p.ctPolicy
  plaintext := p.plaintext

variable [DecidableEq D] [DecidableEq M]

def checkPlan (F : FiniteDomain A) (I : Inventory U O) (target : U → O → Bool)
    (original : O → M) (p : ExecutablePlan A U O M) : Bool :=
  (I.objects.all fun o => F.valid (p.ctPolicy o)) &&
  (I.users.all fun u => !p.issued u || F.valid (p.keyPolicy u)) &&
  (I.users.all fun u => I.objects.all fun o =>
    (p.issued u && F.auth (p.ctPolicy o) (p.keyPolicy u)) == target u o) &&
  (I.objects.all fun o => decide (p.plaintext o = original o))

theorem checkPlan_correct (F : FiniteDomain A) (I : Inventory U O)
    (C : Context U O M) (target : U → O → Bool)
    (targetCorrect : ∀ u o, target u o = true ↔ C.target u o)
    (p : ExecutablePlan A U O M) :
    checkPlan F I target C.original p = true ↔ PlanOK A C p.model := by
  simp only [checkPlan, Bool.and_eq_true, List.all_eq_true, Bool.or_eq_true,
    beq_iff_eq, decide_eq_true_eq]
  constructor
  · rintro ⟨⟨⟨hct, hkey⟩, hauth⟩, hplain⟩
    have hp : ∀ o, A.Valid (p.ctPolicy o) :=
      fun o => (F.valid_correct _).mp (hct o (I.objects_complete o))
    have he : ∀ u, p.issued u = true → A.Valid (p.keyPolicy u) := by
      intro u hi
      rcases hkey u (I.users_complete u) with hf | hv
      · simp [hi] at hf
      · exact (F.valid_correct _).mp hv
    refine ⟨hp, he, ?_, fun o => hplain o (I.objects_complete o)⟩
    intro u o
    have hh := hauth u (I.users_complete u) o (I.objects_complete o)
    change (p.issued u = true ∧ A.SpecAuth (p.ctPolicy o) (p.keyPolicy u)) ↔ _
    constructor
    · rintro ⟨hi, hs⟩
      apply (targetCorrect u o).mp
      rw [← hh, Bool.and_eq_true]
      exact ⟨hi, (F.auth_spec _ _ (hp o) (he u hi)).mpr hs⟩
    · intro ht
      have hb : (p.issued u && F.auth (p.ctPolicy o) (p.keyPolicy u)) = true :=
        hh.trans ((targetCorrect u o).mpr ht)
      have hb' : p.issued u = true ∧ F.auth (p.ctPolicy o) (p.keyPolicy u) = true :=
        by simpa only [Bool.and_eq_true] using hb
      rcases hb' with ⟨hi, ha⟩
      exact ⟨hi, (F.auth_spec _ _ (hp o) (he u hi)).mp ha⟩
  · rintro ⟨hp, he, ha, hm⟩
    refine ⟨⟨⟨?_, ?_⟩, ?_⟩, ?_⟩
    · intro o _; exact (F.valid_correct _).mpr (hp o)
    · intro u _
      cases hi : p.issued u with
      | false => exact Or.inl rfl
      | true => exact Or.inr ((F.valid_correct _).mpr (he u hi))
    · intro u _ o _
      apply Bool.eq_iff_iff.mpr
      rw [Bool.and_eq_true, targetCorrect]
      change (p.issued u = true ∧ _) ↔ _
      constructor
      · rintro ⟨hi, hx⟩
        exact (ha u o).mp ⟨hi, (F.auth_spec _ _ (hp o) (he u hi)).mp hx⟩
      · intro ht
        rcases (ha u o).mpr ht with ⟨hi, hx⟩
        exact ⟨hi, (F.auth_spec _ _ (hp o) (he u hi)).mpr hx⟩
    · intro o _; exact hm o

theorem checked_activation (F : FiniteDomain A) (I : Inventory U O)
    (C : Context U O M) (target : U → O → Bool)
    (targetCorrect : ∀ u o, target u o = true ↔ C.target u o)
    (p : ExecutablePlan A U O M) (mode : Mode)
    (accepted : checkPlan F I target C.original p = true) :
    Reachable A C (.active mode p.model) :=
  approved_activation_reachable A C p.model mode
    ((checkPlan_correct F I C target targetCorrect p).mp accepted)

theorem checked_verify (F : FiniteDomain A) (I : Inventory U O)
    (C : Context U O M) (target : U → O → Bool)
    (targetCorrect : ∀ u o, target u o = true ↔ C.target u o)
    (p : ExecutablePlan A U O M)
    (accepted : checkPlan F I target C.original p = true) :
    Step A C (.prepared p.model) (.verified p.model) :=
  Step.verify p.model ((checkPlan_correct F I C target targetCorrect p).mp accepted)

theorem checked_compiled_target (F : FiniteDomain A) (I : Inventory U O)
    (C : Context U O M) (target : U → O → Bool)
    (targetCorrect : ∀ u o, target u o = true ↔ C.target u o)
    (p : ExecutablePlan A U O M)
    (accepted : checkPlan F I target C.original p = true) (u : U) (o : O) :
    NewAccess A p.model u o ↔ C.target u o :=
  compiled_target A C p.model ((checkPlan_correct F I C target targetCorrect p).mp accepted) u o

end Migration
end LPCovercrypt
