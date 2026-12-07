import LPCovercrypt.Properties

/- Role-specific rewriting of already validated branch generators. These
criteria preserve authority, not merely an observed finite decision matrix. -/
namespace LPCovercrypt.Domain
variable {D : Type} (A : LPCovercrypt.Domain D)

def Down (xs : List A.Right) (r : A.Right) : Prop :=
  ∃ x ∈ xs, A.Below r x

def Up (xs : List A.Right) (r : A.Right) : Prop :=
  ∃ x ∈ xs, A.Below x r

def UpperCover (xs ys : List A.Right) : Prop :=
  ∀ x ∈ xs, ∃ y ∈ ys, A.Below x y

def LowerCover (xs ys : List A.Right) : Prop :=
  ∀ x ∈ xs, ∃ y ∈ ys, A.Below y x

theorem down_inclusion_iff (xs ys : List A.Right) :
    (∀ r, A.Down xs r → A.Down ys r) ↔ A.UpperCover xs ys := by
  constructor
  · intro h x hx
    exact h x ⟨x, hx, fun d => A.refl d (x d)⟩
  · intro h r hr
    rcases hr with ⟨x, hx, hrx⟩
    rcases h x hx with ⟨y, hy, hxy⟩
    exact ⟨y, hy, fun d => A.trans d (hrx d) (hxy d)⟩

theorem up_inclusion_iff (xs ys : List A.Right) :
    (∀ r, A.Up xs r → A.Up ys r) ↔ A.LowerCover xs ys := by
  constructor
  · intro h x hx
    exact h x ⟨x, hx, fun d => A.refl d (x d)⟩
  · intro h r hr
    rcases hr with ⟨x, hx, hxr⟩
    rcases h x hx with ⟨y, hy, hyx⟩
    exact ⟨y, hy, fun d => A.trans d (hyx d) (hxr d)⟩

theorem key_rewrite_criterion (xs ys : List A.Right) :
    (∀ r, A.Down xs r ↔ A.Down ys r) ↔
      A.UpperCover xs ys ∧ A.UpperCover ys xs := by
  constructor
  · intro h
    exact ⟨(A.down_inclusion_iff xs ys).mp (fun r => (h r).mp),
      (A.down_inclusion_iff ys xs).mp (fun r => (h r).mpr)⟩
  · rintro ⟨hxy, hyx⟩ r
    exact ⟨(A.down_inclusion_iff xs ys).mpr hxy r,
      (A.down_inclusion_iff ys xs).mpr hyx r⟩

theorem ciphertext_rewrite_criterion (xs ys : List A.Right) :
    (∀ r, A.Up xs r ↔ A.Up ys r) ↔
      A.LowerCover xs ys ∧ A.LowerCover ys xs := by
  constructor
  · intro h
    exact ⟨(A.up_inclusion_iff xs ys).mp (fun r => (h r).mp),
      (A.up_inclusion_iff ys xs).mp (fun r => (h r).mpr)⟩
  · rintro ⟨hxy, hyx⟩ r
    exact ⟨(A.up_inclusion_iff xs ys).mpr hxy r,
      (A.up_inclusion_iff ys xs).mpr hyx r⟩

theorem key_generators (e : A.Expr) (r : A.Right) :
    A.Key e r ↔ A.Down (A.rawX e) r := by
  constructor
  · rintro ⟨c, hc, hk⟩
    exact ⟨_, List.mem_map.mpr ⟨c, hc, rfl⟩,
      (A.clauseKey_iff_below _ _).mp hk⟩
  · rintro ⟨x, hx, hr⟩
    rcases List.mem_map.mp hx with ⟨c, hc, he⟩
    subst x
    exact ⟨c, hc, (A.clauseKey_iff_below _ _).mpr hr⟩

theorem key_policy_rewrite (e f : A.Expr) :
    (∀ r, A.Key e r ↔ A.Key f r) ↔
      A.UpperCover (A.rawX e) (A.rawX f) ∧
      A.UpperCover (A.rawX f) (A.rawX e) := by
  simp only [A.key_generators]
  exact A.key_rewrite_criterion _ _

theorem ciphertext_policy_rewrite (p q e : A.Expr)
    (forward : A.LowerCover (A.rawX p) (A.rawX q))
    (backward : A.LowerCover (A.rawX q) (A.rawX p)) :
    A.Auth p e ↔ A.Auth q e := by
  rw [A.ciphertext_subsumption, A.ciphertext_subsumption]
  constructor
  · rintro ⟨x, hx, hk⟩
    rcases forward x hx with ⟨y, hy, hyx⟩
    exact ⟨y, hy, A.key_downward e hk hyx⟩
  · rintro ⟨x, hx, hk⟩
    rcases backward x hx with ⟨y, hy, hyx⟩
    exact ⟨y, hy, A.key_downward e hk hyx⟩

theorem source_key_rewrite (e f : A.Expr) (he : A.Valid e) (hf : A.Valid f) :
    (∀ r, A.SourceKey e r ↔ A.SourceKey f r) ↔
      A.UpperCover (A.rawX e) (A.rawX f) ∧
      A.UpperCover (A.rawX f) (A.rawX e) := by
  simp only [← A.key_adequacy e he, ← A.key_adequacy f hf]
  exact A.key_policy_rewrite e f

noncomputable def maximal (xs : List A.Right) : List A.Right :=
  LPCovercrypt.minimal (fun x y => A.Below y x) xs

theorem maximal_above (xs : List A.Right) {x : A.Right} (hx : x ∈ xs) :
    ∃ y ∈ A.maximal xs, A.Below x y := by
  exact LPCovercrypt.minimal_below (fun x y => A.Below y x)
    (fun r d => A.refl d (r d))
    (fun h₁ h₂ d => A.trans d (h₂ d) (h₁ d)) xs hx

theorem key_maximal_pruning (xs : List A.Right) (r : A.Right) :
    A.Down (A.maximal xs) r ↔ A.Down xs r := by
  constructor
  · rintro ⟨x, hx, hr⟩
    exact ⟨x, ((LPCovercrypt.mem_minimal _ xs x).mp hx).1, hr⟩
  · rintro ⟨x, hx, hr⟩
    rcases A.maximal_above xs hx with ⟨y, hy, hxy⟩
    exact ⟨y, hy, fun d => A.trans d (hr d) (hxy d)⟩

theorem ciphertext_minimal_pruning (xs : List A.Right) (r : A.Right) :
    A.Up (LPCovercrypt.minimal A.Below xs) r ↔ A.Up xs r := by
  constructor
  · rintro ⟨x, hx, hr⟩
    exact ⟨x, ((LPCovercrypt.mem_minimal _ xs x).mp hx).1, hr⟩
  · rintro ⟨x, hx, hr⟩
    rcases LPCovercrypt.minimal_below A.Below (fun r d => A.refl d (r d))
      (fun h₁ h₂ d => A.trans d (h₁ d) (h₂ d)) xs hx with ⟨y, hy, hyx⟩
    exact ⟨y, hy, fun d => A.trans d (hyx d) (hr d)⟩

theorem pruned_key_adequacy (e : A.Expr) (he : A.Valid e) (r : A.Right) :
    A.Down (A.maximal (A.rawX e)) r ↔ A.SourceKey e r := by
  rw [A.key_maximal_pruning, ← A.key_generators]
  exact A.key_adequacy e he r

end LPCovercrypt.Domain
