import LPCovercrypt.Model

namespace LPCovercrypt

/- Finite-list minimization for an arbitrary preorder. No bound on list length
or on the ambient right universe is used. Duplicates are irrelevant to membership. -/
section Minimization
variable {R : Type} (le : R → R → Prop)
  (refl : ∀ x, le x x) (trans : ∀ {x y z}, le x y → le y z → le x z)

noncomputable def minimal (xs : List R) : List R := by
  classical
  exact xs.filter (fun x => decide (∀ y ∈ xs, le y x → le x y))

theorem mem_minimal (xs : List R) (x : R) :
    x ∈ minimal le xs ↔ x ∈ xs ∧ ∀ y ∈ xs, le y x → le x y := by
  classical
  simp [minimal]

include refl trans

theorem minimal_below (xs : List R) {x : R} (hx : x ∈ xs) :
    ∃ y ∈ minimal le xs, le y x := by
  induction xs generalizing x with
  | nil => simp at hx
  | cons a xs ih =>
    by_cases ht : ∃ z ∈ xs, le z x
    · rcases ht with ⟨z, hz, hzx⟩
      rcases ih hz with ⟨m, hm, hmz⟩
      rcases (mem_minimal le xs m).mp hm with ⟨hm, hmin⟩
      have hmx := trans hmz hzx
      by_cases ham : le a m
      · refine ⟨a, (mem_minimal le (a :: xs) a).mpr ⟨by simp, ?_⟩, trans ham hmx⟩
        intro w hw hwa
        rcases List.mem_cons.mp hw with he | hw
        · subst w; exact refl a
        · exact trans ham (hmin w hw (trans hwa ham))
      · refine ⟨m, (mem_minimal le (a :: xs) m).mpr
          ⟨List.mem_cons_of_mem a hm, ?_⟩, hmx⟩
        intro w hw hwm
        rcases List.mem_cons.mp hw with he | hw
        · subst w; exact False.elim (ham hwm)
        · exact hmin w hw hwm
    · have he : x = a := by
        rcases List.mem_cons.mp hx with he | hx
        · exact he
        · exact False.elim (ht ⟨x, hx, refl x⟩)
      subst x
      refine ⟨a, (mem_minimal le (a :: xs) a).mpr ⟨by simp, ?_⟩, refl a⟩
      intro w hw hwa
      rcases List.mem_cons.mp hw with he | hw
      · subst w; exact refl a
      · exact False.elim (ht ⟨w, hw, hwa⟩)

theorem minimization_preserves (xs : List R) (K : R → Prop)
    (closed : ∀ {r s}, K r → le s r → K s) :
    (∃ r, r ∈ minimal le xs ∧ K r) ↔ ∃ r, r ∈ xs ∧ K r := by
  constructor
  · rintro ⟨r, hr, hk⟩
    exact ⟨r, ((mem_minimal le xs r).mp hr).1, hk⟩
  · rintro ⟨r, hr, hk⟩
    rcases minimal_below le refl trans xs hr with ⟨s, hs, hsr⟩
    exact ⟨s, hs, closed hk hsr⟩
end Minimization

namespace Domain
variable {D : Type} (A : Domain D)

noncomputable def Key (e : A.Expr) : A.Rights :=
  fun r => ∃ c ∈ A.dnf e, A.ClauseKey (A.normalize c) r

def SourceKey (e : A.Expr) : A.Rights :=
  fun r => ∃ c, A.Branch e c ∧ A.RawKey c r

noncomputable def rawX (p : A.Expr) : List A.Right :=
  (A.dnf p).map (fun c => A.Complete (A.normalize c))

noncomputable def X (p : A.Expr) : List A.Right := minimal A.Below (A.rawX p)

def SourceX0 (p : A.Expr) : A.Rights :=
  fun r => ∃ c, A.Branch p c ∧ A.RawRequirement c r

def SourceX (p : A.Expr) : A.Rights := fun r =>
  A.SourceX0 p r ∧ ∀ q, A.SourceX0 p q → A.Below q r → A.Below r q

noncomputable def Auth (p e : A.Expr) : Prop := ∃ r, r ∈ A.X p ∧ A.Key e r

/- The contract compares one raw requirement branch with one raw grant branch.
It neither enumerates compiled rights nor minimizes ciphertext requirements. -/
def SpecAuth (p e : A.Expr) : Prop :=
  ∃ cp ce r, A.Branch p cp ∧ A.Branch e ce ∧
    A.RawRequirement cp r ∧ A.RawKey ce r

theorem key_adequacy (e : A.Expr) (he : A.Valid e) (r : A.Right) :
    A.Key e r ↔ A.SourceKey e r := by
  constructor
  · rintro ⟨c, hc, hr⟩
    have hb := (A.dnf_correct e c).mp hc
    exact ⟨c, hb, (A.normalize_key c (he c hb) r).mp hr⟩
  · rintro ⟨c, hc, hr⟩
    exact ⟨c, (A.dnf_correct e c).mpr hc, (A.normalize_key c (he c hc) r).mpr hr⟩

theorem raw_ciphertext_adequacy (p : A.Expr) (hp : A.Valid p) (r : A.Right) :
    r ∈ A.rawX p ↔ A.SourceX0 p r := by
  constructor
  · intro h
    rcases List.mem_map.mp h with ⟨c, hc, hr⟩
    have hb := (A.dnf_correct p c).mp hc
    exact ⟨c, hb, (A.normalize_requirement c (hp c hb) r).mp hr.symm⟩
  · rintro ⟨c, hc, hr⟩
    exact List.mem_map.mpr ⟨c, (A.dnf_correct p c).mpr hc,
      ((A.normalize_requirement c (hp c hc) r).mpr hr).symm⟩

theorem ciphertext_adequacy (p : A.Expr) (hp : A.Valid p) (r : A.Right) :
    r ∈ A.X p ↔ A.SourceX p r := by
  change r ∈ minimal A.Below (A.rawX p) ↔ _
  rw [mem_minimal]
  simp only [A.raw_ciphertext_adequacy p hp]
  rfl

theorem key_downward (e : A.Expr) {r s : A.Right}
    (hr : A.Key e r) (hs : A.Below s r) : A.Key e s := by
  rcases hr with ⟨c, hc, hk⟩
  refine ⟨c, hc, ?_⟩
  intro d
  have hd := hk d
  cases hcd : A.normalize c d with
  | none =>
    have he : r d = A.bot d := by simpa [hcd] using hd
    exact A.antisymm d (by simpa [he] using hs d) (A.bot_le d (s d))
  | some v =>
    exact A.trans d (hs d) (by simpa [hcd] using hd)

theorem ciphertext_subsumption (p e : A.Expr) :
    A.Auth p e ↔ ∃ r, r ∈ A.rawX p ∧ A.Key e r := by
  exact minimization_preserves A.Below (fun r d => A.refl d (r d))
    (fun h₁ h₂ d => A.trans d (h₁ d) (h₂ d)) (A.rawX p) (A.Key e)
    (A.key_downward e)

theorem authorization_correct (p e : A.Expr) (hp : A.Valid p) (he : A.Valid e) :
    A.Auth p e ↔ A.SpecAuth p e := by
  rw [A.ciphertext_subsumption]
  constructor
  · rintro ⟨r, hr, hk⟩
    rcases (A.raw_ciphertext_adequacy p hp r).mp hr with ⟨cp, hcp, hreq⟩
    rcases (A.key_adequacy e he r).mp hk with ⟨ce, hce, hgrant⟩
    exact ⟨cp, ce, r, hcp, hce, hreq, hgrant⟩
  · rintro ⟨cp, ce, r, hcp, hce, hreq, hgrant⟩
    exact ⟨r, (A.raw_ciphertext_adequacy p hp r).mpr ⟨cp, hcp, hreq⟩,
      (A.key_adequacy e he r).mpr ⟨ce, hce, hgrant⟩⟩

/- Equivalence to the former minimal-requirement presentation: changing the
specification interface does not change the decisions in existing experiments. -/
theorem specification_minimization (p e : A.Expr) (hp : A.Valid p) (he : A.Valid e) :
    A.SpecAuth p e ↔ ∃ r, A.SourceX p r ∧ A.SourceKey e r := by
  rw [← A.authorization_correct p e hp he]
  unfold Auth
  simp only [A.ciphertext_adequacy p hp, A.key_adequacy e he]

def UniversalClause (c : A.Clause) (r : A.Right) : Prop := ∀ d,
  match c d with | none => True | some v => A.le d (r d) v

noncomputable def UniversalKey (e : A.Expr) : A.Rights := fun r =>
  ∃ c ∈ A.dnf e, A.UniversalClause (A.normalize c) r

theorem default_minimal_subset (e : A.Expr) {r : A.Right}
    (h : A.Key e r) : A.UniversalKey e r := by
  rcases h with ⟨c, hc, hr⟩
  refine ⟨c, hc, ?_⟩
  intro d
  have hd := hr d
  cases he : A.normalize c d <;> simp_all

def FillMax (c : A.Clause) : A.Clause := fun d => some ((c d).getD (A.top d))

theorem explicit_completion (c : A.Clause) (r : A.Right) :
    A.ClauseKey (A.FillMax c) r ↔ A.UniversalClause c r := by
  constructor <;> intro h d
  · have hd := h d
    cases he : c d <;> simp_all [ClauseKey, FillMax]
  · change A.le d (r d) ((c d).getD (A.top d))
    cases he : c d with
    | none => simpa [he] using A.le_top d (r d)
    | some v => simpa [he] using h d

theorem maximum_coordinate (d : D) (v : A.Val d) : A.le d v (A.top d) := A.le_top d v

theorem no_cross_dimension (e : A.Expr) (d : D)
    (omitted : ∀ c, A.Branch e c → c d = []) {r : A.Right}
    (hr : A.Key e r) : r d = A.bot d := by
  rcases hr with ⟨c, hc, hk⟩
  have he := omitted c ((A.dnf_correct e c).mp hc)
  have hd := hk d
  simpa [normalize, he, greatest] using hd

theorem branch_exists (e : A.Expr) : ∃ c, A.Branch e c := by
  induction e with
  | atom d v => exact ⟨_, Branch.atom d v⟩
  | broadcast => exact ⟨_, Branch.broadcast⟩
  | disj p q ihp _ => rcases ihp with ⟨c, hc⟩; exact ⟨c, Branch.left hc⟩
  | conj p q ihp ihq =>
    rcases ihp with ⟨c, hc⟩
    rcases ihq with ⟨e, he⟩
    exact ⟨_, Branch.both hc he⟩

theorem bottom_in_every_key (e : A.Expr) : A.Key e A.Bottom := by
  rcases A.branch_exists e with ⟨c, hc⟩
  refine ⟨c, (A.dnf_correct e c).mpr hc, ?_⟩
  intro d
  cases he : A.normalize c d with
  | none => simp [Bottom]
  | some v => simpa [he, Bottom] using A.bot_le d v

theorem broadcast_key (r : A.Right) : A.Key .broadcast r ↔ r = A.Bottom := by
  constructor
  · rintro ⟨c, hc, hk⟩
    have he : c = A.EmptyRaw := by simpa [dnf] using hc
    subst c
    funext d
    have hd := hk d
    simpa [normalize, EmptyRaw, greatest, Bottom] using hd
  · intro h
    subst r
    exact A.bottom_in_every_key .broadcast

theorem broadcast_ciphertext (r : A.Right) : r ∈ A.X .broadcast ↔ r = A.Bottom := by
  rw [X, mem_minimal]
  have he : A.rawX .broadcast = [A.Bottom] := by rfl
  rw [he]
  simp only [List.mem_singleton]
  constructor
  · exact fun h => h.1
  · intro h
    refine ⟨h, ?_⟩
    intro y hy _
    subst y
    subst r
    exact fun d => A.refl d _

theorem broadcast_reaches_current_keys (e : A.Expr) : A.Auth .broadcast e := by
  exact ⟨A.Bottom, (A.broadcast_ciphertext A.Bottom).mpr rfl, A.bottom_in_every_key e⟩

theorem broadcast_only_isolation (p : A.Expr) :
    A.Auth p .broadcast ↔ A.Bottom ∈ A.X p := by
  constructor
  · rintro ⟨r, hr, hk⟩
    have he := (A.broadcast_key r).mp hk
    simpa [he] using hr
  · intro h
    exact ⟨A.Bottom, h, (A.broadcast_key A.Bottom).mpr rfl⟩

theorem valid_broadcast : A.Valid .broadcast := by
  intro c hc
  cases hc
  intro d x hx
  simp [EmptyRaw] at hx

theorem key_disjunction (p q : A.Expr) (r : A.Right) :
    A.Key (.disj p q) r ↔ A.Key p r ∨ A.Key q r := by
  constructor
  · rintro ⟨c, hc, hk⟩
    rcases List.mem_append.mp hc with hp | hq
    · exact Or.inl ⟨c, hp, hk⟩
    · exact Or.inr ⟨c, hq, hk⟩
  · rintro (⟨c, hc, hk⟩ | ⟨c, hc, hk⟩)
    · exact ⟨c, List.mem_append_left _ hc, hk⟩
    · exact ⟨c, List.mem_append_right _ hc, hk⟩

theorem mixed_broadcast_key (e : A.Expr) (r : A.Right) :
    A.Key (.disj e .broadcast) r ↔ A.Key e r := by
  rw [key_disjunction]
  constructor
  · rintro (h | h)
    · exact h
    · have he := (A.broadcast_key r).mp h
      subst r
      exact A.bottom_in_every_key e
  · exact Or.inl

theorem mixed_broadcast_ciphertext (p e : A.Expr) : A.Auth (.disj p .broadcast) e := by
  apply (A.ciphertext_subsumption (.disj p .broadcast) e).mpr
  refine ⟨A.Bottom, ?_, A.bottom_in_every_key e⟩
  exact List.mem_map.mpr ⟨A.EmptyRaw,
    List.mem_append_right _ (by simp [dnf]), rfl⟩

def Encoded {W : Type} (enc : A.Right → W) (S : A.Rights) (w : W) : Prop :=
  ∃ r, S r ∧ enc r = w

theorem encoding_preserves_intersection {W : Type} (enc : A.Right → W)
    (injective : ∀ {r s}, enc r = enc s → r = s) (X Y : A.Rights) :
    (∃ w, A.Encoded enc X w ∧ A.Encoded enc Y w) ↔ ∃ r, X r ∧ Y r := by
  constructor
  · rintro ⟨w, ⟨r, hr, he⟩, ⟨s, hs, hf⟩⟩
    have h := injective (he.trans hf.symm)
    subst s
    exact ⟨r, hr, hs⟩
  · rintro ⟨r, hx, hy⟩
    exact ⟨enc r, ⟨r, hx, rfl⟩, ⟨r, hy, rfl⟩⟩

end Domain
end LPCovercrypt
