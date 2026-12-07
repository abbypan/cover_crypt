import LPCovercrypt.Runtime

/- A checked byte-to-right binding. An unverified parser may propose a right,
but acceptance uses the canonical encoder below and a validated registry.
JSON extraction and the identity of the external snapshot remain separate. -/
namespace LPCovercrypt.Wire
open Runtime

def encodeId : Nat → Nat → List Nat
  | 0, _ => []
  | fuel + 1, n =>
      if n < 128 then [n]
      else (n % 128 + 128) :: encodeId fuel (n / 128)

def readPrefix : Nat → List Nat → Option (Nat × List Nat)
  | 0, _ => none
  | _ + 1, [] => none
  | fuel + 1, b :: bs =>
      if b < 128 then some (b, bs)
      else if b < 256 then
        (readPrefix fuel bs).map fun (n, rest) => (b % 128 + 128 * n, rest)
      else none

theorem readPrefix_encode (fuel n : Nat) (hf : 0 < fuel)
    (h : n < 128 ^ fuel) (tail : List Nat) :
    readPrefix fuel (encodeId fuel n ++ tail) = some (n, tail) := by
  induction fuel generalizing n with
  | zero => omega
  | succ fuel ih =>
    by_cases hn : n < 128
    · simp [encodeId, readPrefix, hn]
    · have hdiv : n / 128 < 128 ^ fuel := by
        rw [Nat.pow_succ] at h
        omega
      have hf' : 0 < fuel := by
        cases fuel with
        | zero => simp at h; omega
        | succ => omega
      have hmod : n % 128 < 128 := Nat.mod_lt _ (by decide)
      have hbyte : ¬n % 128 + 128 < 128 := by omega
      have hbyte' : n % 128 + 128 < 256 := by omega
      have hrem : (n % 128 + 128) % 128 = n % 128 := by omega
      have heq : n % 128 + 128 * (n / 128) = n := by omega
      simp [encodeId, hn, readPrefix, hbyte, hbyte', ih _ hf' hdiv, hrem, heq]

def encodeIds (ids : List Nat) : List Nat := ids.flatMap (encodeId 10)

def readIds : Nat → List Nat → Option (List Nat)
  | _, [] => some []
  | 0, _ :: _ => none
  | fuel + 1, bs => do
      let (n, rest) ← readPrefix 10 bs
      return n :: (← readIds fuel rest)

theorem encodeId_ne_nil (n : Nat) : encodeId 10 n ≠ [] := by
  simp only [encodeId]
  split <;> simp

theorem readIds_encode (fuel : Nat) (ids : List Nat)
    (hlen : ids.length ≤ fuel) (hids : ∀ n ∈ ids, n < 2 ^ 64) :
    readIds fuel (encodeIds ids) = some ids := by
  induction ids generalizing fuel with
  | nil => simp [encodeIds, readIds]
  | cons n ns ih =>
    cases fuel with
    | zero => simp at hlen
    | succ fuel =>
      have hn : n < 128 ^ 10 := by have := hids n (by simp); omega
      have hp := readPrefix_encode 10 n (by decide) hn (encodeIds ns)
      have ht := ih fuel (by simpa using hlen) (fun v hv => hids v (by simp [hv]))
      have hne : encodeId 10 n ++ encodeIds ns ≠ [] := by
        simp [encodeId_ne_nil]
      simp only [encodeIds, List.flatMap_cons] at hp hne ⊢
      cases he : encodeId 10 n ++ ns.flatMap (encodeId 10) with
      | nil => exact False.elim (hne he)
      | cons b bs =>
        simp only [readIds]
        rw [← he, hp]
        change ((readIds fuel (encodeIds ns)).bind fun xs => some (n :: xs)) = _
        rw [ht]
        rfl

theorem encodeIds_injective (xs ys : List Nat)
    (hx : ∀ n ∈ xs, n < 2 ^ 64) (hy : ∀ n ∈ ys, n < 2 ^ 64)
    (h : encodeIds xs = encodeIds ys) : xs = ys := by
  have a := readIds_encode (xs.length + ys.length) xs (by omega) hx
  have b := readIds_encode (xs.length + ys.length) ys (by omega) hy
  rw [h, b] at a
  exact Option.some.inj a.symm

abbrev Entry (n : Nat) := Nat × (Fin n × Value)
abbrev Right (n : Nat) := Fin n → Value

def owner (entries : List (Entry n)) (id : Nat) : Option (Fin n × Value) :=
  ((entries.find? fun e => e.1 == id).map Prod.snd)

def registryOK (entries : List (Entry n)) : Bool :=
  entries.all fun e => e.1 < 2 ^ 64 && e.2.2 != .bottom && owner entries e.1 == some e.2

def validRight (entries : List (Entry n)) (r : Right n) : Bool :=
  (List.finRange n).all fun d => r d == .bottom || entries.any fun e => e.2 == (d, r d)

def rightIds (entries : List (Entry n)) (r : Right n) : List Nat :=
  ((entries.filter fun e => e.2.2 == r e.2.1).map Prod.fst).mergeSort (· ≤ ·)

def encode (entries : List (Entry n)) (r : Right n) : List Nat :=
  encodeIds (rightIds entries r)

def check (entries : List (Entry n)) (bytes : List Nat) (r : Right n) : Bool :=
  registryOK entries && validRight entries r && encode entries r == bytes

theorem check_correct (entries : List (Entry n)) (bytes : List Nat) (r : Right n) :
    check entries bytes r = true ↔ registryOK entries = true ∧
      validRight entries r = true ∧ encode entries r = bytes := by
  simp [check, Bool.and_eq_true, and_assoc]

theorem check_roundtrip (entries : List (Entry n)) (r : Right n)
    (he : registryOK entries = true) (hr : validRight entries r = true) :
    check entries (encode entries r) r = true :=
  (check_correct entries _ r).mpr ⟨he, hr, rfl⟩

theorem registry_facts (entries : List (Entry n)) (h : registryOK entries = true)
    (e : Entry n) (he : e ∈ entries) :
    e.1 < 2 ^ 64 ∧ e.2.2 ≠ .bottom ∧ owner entries e.1 = some e.2 := by
  simpa [registryOK, List.all_eq_true, Bool.and_eq_true, and_assoc] using
    (List.all_eq_true.mp h e he)

theorem mem_rightIds (entries : List (Entry n)) (r : Right n) (id : Nat) :
    id ∈ rightIds entries r ↔ ∃ e ∈ entries, e.2.2 = r e.2.1 ∧ e.1 = id := by
  simp [rightIds, List.mem_mergeSort, List.mem_map, List.mem_filter, and_assoc]

theorem rightIds_bounded (entries : List (Entry n)) (r : Right n)
    (h : registryOK entries = true) : ∀ id ∈ rightIds entries r, id < 2 ^ 64 := by
  intro id hi
  rcases (mem_rightIds entries r id).mp hi with ⟨e, he, _, hid⟩
  simpa [hid] using (registry_facts entries h e he).1

theorem nonbottom_witness (entries : List (Entry n)) (r : Right n)
    (h : validRight entries r = true) (d : Fin n) (hn : r d ≠ .bottom) :
    ∃ e ∈ entries, e.2 = (d, r d) := by
  have hd := List.all_eq_true.mp h d (List.mem_finRange d)
  simpa [hn, List.any_eq_true] using hd

theorem nonbottom_agreement (entries : List (Entry n)) (r s : Right n)
    (he : registryOK entries = true) (hr : validRight entries r = true)
    (hids : rightIds entries r = rightIds entries s) (d : Fin n)
    (hn : r d ≠ .bottom) : r d = s d := by
  rcases nonbottom_witness entries r hr d hn with ⟨e, hem, heq⟩
  have hi : e.1 ∈ rightIds entries r :=
    (mem_rightIds entries r e.1).mpr ⟨e, hem, by rw [heq], rfl⟩
  rw [hids] at hi
  rcases (mem_rightIds entries s e.1).mp hi with ⟨f, hfm, hfv, hfi⟩
  have a := (registry_facts entries he e hem).2.2
  have b := (registry_facts entries he f hfm).2.2
  rw [hfi, a] at b
  have eq : f.2 = e.2 := (Option.some.inj b).symm
  rw [eq, heq] at hfv
  exact hfv

theorem encode_injective (entries : List (Entry n)) (r s : Right n)
    (he : registryOK entries = true) (hr : validRight entries r = true)
    (hs : validRight entries s = true) (h : encode entries r = encode entries s) : r = s := by
  have ids := encodeIds_injective _ _ (rightIds_bounded entries r he)
    (rightIds_bounded entries s he) h
  funext d
  by_cases hrd : r d = .bottom
  · by_cases hsd : s d = .bottom
    · exact hrd.trans hsd.symm
    · exact (nonbottom_agreement entries s r he hs ids.symm d hsd).symm
  · exact nonbottom_agreement entries r s he hr ids d hrd

theorem accepted_unique (entries : List (Entry n)) (bytes : List Nat) (r s : Right n)
    (hr : check entries bytes r = true) (hs : check entries bytes s = true) : r = s := by
  rcases (check_correct entries bytes r).mp hr with ⟨he, hvr, hbr⟩
  rcases (check_correct entries bytes s).mp hs with ⟨_, hvs, hbs⟩
  exact encode_injective entries r s he hvr hvs (hbr.trans hbs.symm)

theorem bottom_valid (entries : List (Entry n)) :
    validRight entries (fun _ => .bottom) = true := by
  simp [validRight]

theorem bottom_encode (entries : List (Entry n)) (he : registryOK entries = true) :
    encode entries (fun _ => .bottom) = [] := by
  have hf : entries.filter (fun e => e.2.2 == Value.bottom) = [] := by
    apply List.filter_eq_nil_iff.mpr
    intro e hem
    simpa using (registry_facts entries he e hem).2.1
  simp [encode, rightIds, hf, encodeIds]

theorem broadcast_iff (entries : List (Entry n)) (r : Right n)
    (he : registryOK entries = true) :
    check entries [] r = true ↔ r = (fun _ => .bottom) := by
  have hb := check_roundtrip entries (fun _ => .bottom) he (bottom_valid entries)
  rw [bottom_encode entries he] at hb
  constructor
  · intro h; exact accepted_unique entries [] r _ h hb
  · intro h; simpa [h] using hb

theorem checked_intersection (entries : List (Entry n))
    (keys ciphertexts : List (List Nat × Right n))
    (hk : ∀ p ∈ keys, check entries p.1 p.2 = true)
    (hc : ∀ p ∈ ciphertexts, check entries p.1 p.2 = true) :
    (∃ bytes, bytes ∈ keys.map Prod.fst ∧ bytes ∈ ciphertexts.map Prod.fst) ↔
    (∃ r, r ∈ keys.map Prod.snd ∧ r ∈ ciphertexts.map Prod.snd) := by
  constructor
  · rintro ⟨bytes, hkb, hcb⟩
    rcases List.mem_map.mp hkb with ⟨k, hkm, hke⟩
    rcases List.mem_map.mp hcb with ⟨c, hcm, hce⟩
    have hkr := hk k hkm
    have hcr := hc c hcm
    rw [hke] at hkr
    rw [hce] at hcr
    have eq := accepted_unique entries bytes k.2 c.2 hkr hcr
    exact ⟨k.2, List.mem_map.mpr ⟨k, hkm, rfl⟩,
      List.mem_map.mpr ⟨c, hcm, eq.symm⟩⟩
  · rintro ⟨r, hkr, hcr⟩
    rcases List.mem_map.mp hkr with ⟨k, hkm, hke⟩
    rcases List.mem_map.mp hcr with ⟨c, hcm, hce⟩
    have a := ((check_correct entries k.1 k.2).mp (hk k hkm)).2.2
    have b := ((check_correct entries c.1 c.2).mp (hc c hcm)).2.2
    rw [hke] at a
    rw [hce] at b
    exact ⟨k.1, List.mem_map.mpr ⟨k, hkm, rfl⟩,
      List.mem_map.mpr ⟨c, hcm, b.symm.trans a⟩⟩

end LPCovercrypt.Wire
