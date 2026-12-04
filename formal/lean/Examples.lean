import LPCovercrypt

namespace LPCovercrypt.Examples
open Migration

variable {D U O M : Type} (A : Domain D) (original : O → M)

def broadcastContext : Context U O M where
  oldAuth := fun _ _ => True
  target := fun _ _ => True
  original := original
  noExpansion := fun _ _ _ => True.intro
  rollbackApproved := True

def broadcastPlan : Plan A U O M where
  issued := fun _ => True
  keyPolicy := fun _ => .broadcast
  ctPolicy := fun _ => .broadcast
  plaintext := original

theorem broadcast_plan_verified :
    PlanOK A (broadcastContext (U := U) original) (broadcastPlan A original) := by
  refine ⟨fun _ => A.valid_broadcast, fun _ _ => A.valid_broadcast, ?_, fun _ => rfl⟩
  intro u o
  constructor
  · intro _; trivial
  · intro _
    exact ⟨True.intro, (A.authorization_correct .broadcast .broadcast
      A.valid_broadcast A.valid_broadcast).mp (A.broadcast_reaches_current_keys .broadcast)⟩

theorem nonvacuous_strict_activation :
    Reachable A (broadcastContext (U := U) original) (.active .strict (broadcastPlan A original)) :=
  approved_activation_reachable A (broadcastContext original) (broadcastPlan A original)
    .strict (broadcast_plan_verified A original)

theorem nonvacuous_compatibility_activation :
    Reachable A (broadcastContext (U := U) original) (.active .compatibility (broadcastPlan A original)) :=
  approved_activation_reachable A (broadcastContext original) (broadcastPlan A original)
    .compatibility (broadcast_plan_verified A original)

def reducedContext : Context U O M where
  oldAuth := fun _ _ => True
  target := fun _ _ => False
  original := original
  noExpansion := fun _ _ h => False.elim h
  rollbackApproved := True

def reducedPlan : Plan A U O M where
  issued := fun _ => False
  keyPolicy := fun _ => .broadcast
  ctPolicy := fun _ => .broadcast
  plaintext := original

theorem reduced_plan_verified :
    PlanOK A (reducedContext (U := U) original) (reducedPlan A original) := by
  refine ⟨fun _ => A.valid_broadcast, fun _ _ => A.valid_broadcast, ?_, fun _ => rfl⟩
  intro u o
  constructor
  · exact fun h => h.1
  · exact fun h => False.elim h

theorem nonvacuous_reducing_activation :
    Reachable A (reducedContext (U := U) original) (.active .strict (reducedPlan A original)) :=
  approved_activation_reachable A (reducedContext original) (reducedPlan A original)
    .strict (reduced_plan_verified A original)

-- A reduction does not imply revocation of the old domain or target-relative
-- monotonicity across rollback: an approved rollback restores the old read.
theorem rollback_restores_removed_service_access (u : U) (o : O) :
    ¬ Read A (reducedContext original) (.active .strict (reducedPlan A original))
        .lp .lp .lp u o ∧
    Reachable A (reducedContext (U := U) original) .legacy ∧
    Read A (reducedContext original) .legacy .legacy .legacy .legacy u o := by
  refine ⟨?_, ?_, ?_⟩
  · rintro ⟨_, _, hi, _⟩
    exact hi
  · exact Reachable.next (nonvacuous_reducing_activation A original)
      (Step.rollback _ .strict True.intro)
  · exact ⟨rfl, rfl, True.intro, True.intro⟩

def twoValueDomain : Domain Unit where
  Val := fun _ => Fin 2
  le := fun _ a b => a.val ≤ b.val
  refl := fun _ a => Nat.le_refl a.val
  trans := by intro _ a b c hab hbc; exact Nat.le_trans hab hbc
  antisymm := by intro _ a b hab hba; exact Fin.ext (Nat.le_antisymm hab hba)
  bot := fun _ => 0
  top := fun _ => 1
  bot_le := fun _ a => Nat.zero_le a.val
  le_top := by intro _ a; have h := a.isLt; change a.val ≤ 1; omega

-- Explicit nonempty inventory: one user, one object, and a two-value dimension.
example : Reachable twoValueDomain (reducedContext (U := Unit) (fun _ : Unit => ()))
    (.active .strict (reducedPlan twoValueDomain (fun _ : Unit => ()))) :=
  nonvacuous_reducing_activation twoValueDomain (fun _ : Unit => ())

end LPCovercrypt.Examples
