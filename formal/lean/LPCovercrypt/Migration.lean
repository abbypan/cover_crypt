import LPCovercrypt.Static

/-!
Abstract offline migration, sharing Static.SpecAuth and Static.Auth. A fixed
context represents the frozen reviewed inventory. Prepare may produce ANY plan;
verification is a guarded action, not an assumption that every plan is safe.
Trusted domain binding, an atomic activation step, and genuine verification
results are model assumptions. This is not a filesystem, delivery, erasure,
cryptographic, crash-recovery, or Rust implementation proof.
-/
namespace LPCovercrypt.Migration

open LPCovercrypt

inductive Mode where
  | compatibility
  | strict
  deriving DecidableEq

inductive Tag where
  | legacy
  | lp
  deriving DecidableEq

variable {D U O M : Type} (A : Domain D)

structure Context (U O M : Type) where
  oldAuth : U → O → Prop
  target : U → O → Prop
  original : O → M
  noExpansion : ∀ u o, target u o → oldAuth u o
  rollbackApproved : Prop

structure Plan (U O M : Type) where
  issued : U → Prop
  keyPolicy : U → A.Expr
  ctPolicy : O → A.Expr
  plaintext : O → M

variable (C : Context U O M)

def PlanOK (p : Plan A U O M) : Prop :=
  (∀ o, A.Valid (p.ctPolicy o)) ∧
  (∀ u, p.issued u → A.Valid (p.keyPolicy u)) ∧
  (∀ u o, (p.issued u ∧ A.SpecAuth (p.ctPolicy o) (p.keyPolicy u)) ↔ C.target u o) ∧
  (∀ o, p.plaintext o = C.original o)

noncomputable def NewAccess (p : Plan A U O M) (u : U) (o : O) : Prop :=
  p.issued u ∧ A.Auth (p.ctPolicy o) (p.keyPolicy u)

theorem compiled_target (p : Plan A U O M) (ok : PlanOK A C p) (u : U) (o : O) :
    NewAccess A p u o ↔ C.target u o := by
  rcases ok with ⟨hp, he, ht, _⟩
  constructor
  · rintro ⟨hi, ha⟩
    exact (ht u o).mp ⟨hi,
      (A.authorization_correct _ _ (hp o) (he u hi)).mp ha⟩
  · intro h
    rcases (ht u o).mpr h with ⟨hi, hs⟩
    exact ⟨hi, (A.authorization_correct _ _ (hp o) (he u hi)).mpr hs⟩

inductive State where
  | legacy
  | audited
  | prepared (p : Plan A U O M)
  | verified (p : Plan A U O M)
  | active (mode : Mode) (p : Plan A U O M)

/- Rechecking after replacement and the absence of a prepared -> active action
are essential. A failure discards unpublished candidates, never partially
publishes them. Rollback is explicitly approved and restores the old domain. -/
inductive Step : State A (U := U) (O := O) (M := M) →
    State A (U := U) (O := O) (M := M) → Prop where
  | audit : Step .legacy .audited
  | prepare (p) : Step .audited (.prepared p)
  | verify (p) : PlanOK A C p → Step (.prepared p) (.verified p)
  | replace (p q) : Step (.verified p) (.prepared q)
  | activate (p mode) : Step (.verified p) (.active mode p)
  | reject (p) : Step (.prepared p) .audited
  | failPrepared (p) : Step (.prepared p) .audited
  | failVerified (p) : Step (.verified p) .audited
  | rollback (p mode) : C.rollbackApproved → Step (.active mode p) .legacy
  | idle (s) : Step s s

inductive Reachable : State A (U := U) (O := O) (M := M) → Prop where
  | init : Reachable .legacy
  | next {s t} : Reachable s → Step A C s t → Reachable t

def Invariant : State A (U := U) (O := O) (M := M) → Prop
  | .verified p => PlanOK A C p
  | .active _ p => PlanOK A C p
  | _ => True

theorem invariant_step {s t : State A (U := U) (O := O) (M := M)}
    (hs : Invariant A C s) (st : Step A C s t) : Invariant A C t := by
  cases st <;> simp_all [Invariant]

theorem reachable_invariant {s : State A (U := U) (O := O) (M := M)}
    (h : Reachable A C s) : Invariant A C s := by
  induction h with
  | init => trivial
  | next _ st ih => exact invariant_step A C ih st

def LegacyOpen : State A (U := U) (O := O) (M := M) → Prop
  | .active .strict _ => False
  | _ => True

noncomputable def LPAccess : State A (U := U) (O := O) (M := M) → U → O → Prop
  | .active _ p, u, o => NewAccess A p u o
  | _, _, _ => False

/- Domain labels are assumed correctly bound to authentic material. Their
equality is enforced by the abstract reader; no alternate-domain retry exists. -/
noncomputable def Read (s : State A (U := U) (O := O) (M := M))
    (requested keyTag objectTag : Tag) (u : U) (o : O) : Prop :=
  requested = keyTag ∧ requested = objectTag ∧
  match requested with
  | .legacy => LegacyOpen A s ∧ C.oldAuth u o
  | .lp => LPAccess A s u o

theorem active_target (mode : Mode) (p : Plan A U O M)
    (h : Reachable A C (.active mode p)) (u : U) (o : O) :
    LPAccess A (.active mode p) u o ↔ C.target u o :=
  compiled_target A C p (reachable_invariant A C h) u o

theorem active_plaintext (mode : Mode) (p : Plan A U O M)
    (h : Reachable A C (.active mode p)) (o : O) : p.plaintext o = C.original o :=
  (reachable_invariant A C h).2.2.2 o

theorem no_cross_domain (s : State A (U := U) (O := O) (M := M))
    (requested keyTag objectTag : Tag) (u : U) (o : O)
    (mismatch : requested ≠ keyTag ∨ requested ≠ objectTag) :
    ¬ Read A C s requested keyTag objectTag u o := by
  rintro ⟨hk, ho, _⟩
  rcases mismatch with h | h
  · exact h hk
  · exact h ho

theorem no_legacy_fallback (s : State A (U := U) (O := O) (M := M)) (u : U) (o : O)
    (denied : ¬ LPAccess A s u o) : ¬ Read A C s .lp .lp .lp u o := by
  rintro ⟨_, _, h⟩
  exact denied h

theorem strict_closes_legacy (p : Plan A U O M) (u : U) (o : O) :
    ¬ Read A C (.active .strict p) .legacy .legacy .legacy u o := by
  rintro ⟨_, _, h, _⟩
  exact h

theorem compatibility_retains_legacy (p : Plan A U O M) (u : U) (o : O) :
    Read A C (.active .compatibility p) .legacy .legacy .legacy u o ↔ C.oldAuth u o := by
  simp [Read, LegacyOpen]

theorem no_added_service_authority {s : State A (U := U) (O := O) (M := M)}
    (h : Reachable A C s) (requested keyTag objectTag : Tag) (u : U) (o : O)
    (hr : Read A C s requested keyTag objectTag u o) : C.oldAuth u o := by
  rcases hr with ⟨_, _, ha⟩
  cases requested with
  | legacy => exact ha.2
  | lp =>
    cases s with
    | active mode p => exact C.noExpansion u o ((active_target A C mode p h u o).mp ha)
    | legacy => exact False.elim ha
    | audited => exact False.elim ha
    | prepared p => exact False.elim ha
    | verified p => exact False.elim ha

theorem invalid_plan_never_active (p : Plan A U O M) (mode : Mode)
    (invalid : ¬ PlanOK A C p) : ¬ Reachable A C (.active mode p) := by
  intro h
  exact invalid (reachable_invariant A C h)

theorem unreissued_denied (p : Plan A U O M) (mode : Mode) (u : U) (o : O)
    (noKey : ¬ p.issued u) : ¬ LPAccess A (.active mode p) u o := by
  rintro ⟨hi, _⟩
  exact noKey hi

/- A non-vacuity witness: every plan satisfying the review/verification gate has
a concrete audit -> prepare -> verify -> activate path, in either mode. -/
theorem approved_activation_reachable (p : Plan A U O M) (mode : Mode)
    (ok : PlanOK A C p) : Reachable A C (.active mode p) := by
  exact Reachable.next
    (Reachable.next
      (Reachable.next (Reachable.next Reachable.init Step.audit) (Step.prepare p))
      (Step.verify p ok))
    (Step.activate p mode)

/- The old offline authority is deliberately unchanged by the service model. -/
def RetainedCopiesAccess (_s : State A (U := U) (O := O) (M := M)) : U → O → Prop := C.oldAuth

theorem retained_copies_unchanged (s t : State A (U := U) (O := O) (M := M)) :
    RetainedCopiesAccess A C s = RetainedCopiesAccess A C t := rfl

end LPCovercrypt.Migration
