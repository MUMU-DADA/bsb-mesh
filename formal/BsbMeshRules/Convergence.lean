/-
  BSB-Mesh — the same records give the same result, in whatever order they arrive.

  Nodes receive records in different orders (directly, from different peers, in batches). The
  rules promise that what a node serves is a function of the set of records it holds and the
  list of anchor nodes, not of the order (docs/ANCHORS.md §1; docs/PROTOCOL.md §1).

  Wherever several records compete, the rules pick "the newest" by a fixed order with a unique
  last key: a voter's votes by `(rev, created_at, event_id)`, an author's statements about a
  subject by `(created_at, event_id)`. This file proves that such a choice does not depend on
  the order of arrival, for any number of records, and then checks the whole path from votes to
  "is the segment served" on a bounded range.

  Sources: src/db/repo.rs (`materialize_one_segment`: `winners`), src/trust.rs
  (`reduce_author_rules`).
-/
import BsbMeshRules.Tally
namespace BsbMesh

/-! ### Picking the newest of a list does not depend on its order (proved in general) -/

section Newest
variable {α : Type} (newer : α → α → Bool)

/-- What a node does as records arrive: keep the one it has unless the new one is newer. -/
def keepNewest (acc : α) : List α → α
  | [] => acc
  | x :: xs => keepNewest (if newer x acc then x else acc) xs

/-- "Newer" is a strict order in which any two different records are comparable. -/
structure StrictTotal : Prop where
  irrefl : ∀ a, newer a a = false
  trans : ∀ a b c, newer a b = true → newer b c = true → newer a c = true
  total : ∀ a b, a ≠ b → newer a b = true ∨ newer b a = true

variable {newer}

theorem keepNewest_mem (acc : α) (xs : List α) :
    keepNewest newer acc xs = acc ∨ keepNewest newer acc xs ∈ xs := by
  induction xs generalizing acc with
  | nil => exact Or.inl rfl
  | cons x xs ih =>
    simp only [keepNewest]
    by_cases hx : newer x acc = true
    · simp only [hx, ite_true]
      rcases ih x with h | h
      · exact Or.inr (by rw [h]; exact List.mem_cons_self)
      · exact Or.inr (List.mem_cons_of_mem _ h)
    · have hx' : newer x acc = false := by cases hn : newer x acc <;> simp_all
      simp only [hx', Bool.false_eq_true, ite_false]
      rcases ih acc with h | h
      · exact Or.inl h
      · exact Or.inr (List.mem_cons_of_mem _ h)

/-- Nothing in the list, and not the record held before, is newer than what is kept. -/
theorem keepNewest_max (h : StrictTotal newer) (acc : α) (xs : List α) :
    newer acc (keepNewest newer acc xs) = false ∧
    ∀ y ∈ xs, newer y (keepNewest newer acc xs) = false := by
  induction xs generalizing acc with
  | nil => exact ⟨h.irrefl acc, by intro y hy; cases hy⟩
  | cons x xs ih =>
    simp only [keepNewest]
    by_cases hx : newer x acc = true
    · simp only [hx, ite_true]
      obtain ⟨h1, h2⟩ := ih x
      refine ⟨?_, ?_⟩
      · cases hacc : newer acc (keepNewest newer x xs) with
        | false => rfl
        | true => rw [h.trans x acc _ hx hacc] at h1; cases h1
      · intro y hy
        rcases List.mem_cons.mp hy with rfl | hy
        · exact h1
        · exact h2 y hy
    · have hx' : newer x acc = false := by cases hn : newer x acc <;> simp_all
      simp only [hx', Bool.false_eq_true, ite_false]
      obtain ⟨h1, h2⟩ := ih acc
      refine ⟨h1, ?_⟩
      intro y hy
      rcases List.mem_cons.mp hy with rfl | hy
      · cases hy' : newer y (keepNewest newer acc xs) with
        | false => rfl
        | true =>
          by_cases he : y = acc
          · subst he; rw [hy'] at h1; cases h1
          · rcases h.total y acc he with hya | hay
            · rw [hya] at hx'; cases hx'
            · rw [h.trans acc y _ hay hy'] at h1; cases h1
      · exact h2 y hy

/-- THE RESULT: two nodes that hold the same records (each list contains every record of the
    other) keep the same newest record, whatever order the records came in and however often a
    record was received. -/
theorem newest_is_order_free (h : StrictTotal newer) (a : α) (xs : List α) (b : α) (ys : List α)
    (hxy : ∀ z, z ∈ a :: xs → z ∈ b :: ys) (hyx : ∀ z, z ∈ b :: ys → z ∈ a :: xs) :
    keepNewest newer a xs = keepNewest newer b ys := by
  have mem1 : keepNewest newer a xs ∈ a :: xs := by
    rcases keepNewest_mem (newer := newer) a xs with e | e
    · rw [e]; exact List.mem_cons_self
    · exact List.mem_cons_of_mem _ e
  have mem2 : keepNewest newer b ys ∈ b :: ys := by
    rcases keepNewest_mem (newer := newer) b ys with e | e
    · rw [e]; exact List.mem_cons_self
    · exact List.mem_cons_of_mem _ e
  have max1 : ∀ z ∈ a :: xs, newer z (keepNewest newer a xs) = false := by
    intro z hz
    rcases List.mem_cons.mp hz with rfl | hz
    · exact (keepNewest_max h _ xs).1
    · exact (keepNewest_max h a xs).2 z hz
  have max2 : ∀ z ∈ b :: ys, newer z (keepNewest newer b ys) = false := by
    intro z hz
    rcases List.mem_cons.mp hz with rfl | hz
    · exact (keepNewest_max h _ ys).1
    · exact (keepNewest_max h b ys).2 z hz
  by_cases he : keepNewest newer a xs = keepNewest newer b ys
  · exact he
  · rcases h.total _ _ he with h12 | h21
    · rw [max2 _ (hxy _ mem1)] at h12; cases h12
    · rw [max1 _ (hyx _ mem2)] at h21; cases h21

end Newest

/-! ### The orders the rules use are of that kind -/

/-- The key of a vote: revision, date, event id (no two records share an event id). -/
structure VKey where
  rev : Nat
  time : Nat
  id : Nat
deriving DecidableEq, Repr

/-- `(rev, created_at, event_id)`, compared from the left (src/db/repo.rs, `winners`). -/
def VKey.newer (a b : VKey) : Bool :=
  decide (a.rev > b.rev ∨ (a.rev = b.rev ∧ (a.time > b.time ∨ (a.time = b.time ∧ a.id > b.id))))

theorem vkey_strict_total : StrictTotal VKey.newer where
  irrefl := by intro a; simp [VKey.newer]
  trans := by
    intro a b c hab hbc
    simp only [VKey.newer, decide_eq_true_eq] at *
    omega
  total := by
    intro a b hne
    simp only [VKey.newer, decide_eq_true_eq]
    have : a.rev ≠ b.rev ∨ a.time ≠ b.time ∨ a.id ≠ b.id := by
      cases a; cases b; simp only [ne_eq, VKey.mk.injEq] at hne ⊢; omega
    omega

/-- A voter's standing vote does not depend on the order in which their votes arrived. -/
theorem standing_vote_is_order_free (a : VKey) (xs : List VKey) (b : VKey) (ys : List VKey)
    (hxy : ∀ z, z ∈ a :: xs → z ∈ b :: ys) (hyx : ∀ z, z ∈ b :: ys → z ∈ a :: xs) :
    keepNewest VKey.newer a xs = keepNewest VKey.newer b ys :=
  newest_is_order_free vkey_strict_total a xs b ys hxy hyx

/-! ### From the votes to "is it served", every order (bounded) -/

/-- One vote record: who, at which unit, which way, and its key. -/
structure VRec where
  voter : Nat
  unit : Nat
  dir : Int
  key : VKey
deriving DecidableEq, Repr

/-- What a node holds after the records arrived in this order: per voter and unit the vote with
    the newest key (a small table, updated record by record as the code does). -/
def standing (recs : List VRec) : List VRec :=
  recs.foldl (fun table r =>
    match table.find? (fun t => t.voter == r.voter && t.unit == r.unit) with
    | none => r :: table
    | some t => if VKey.newer r.key t.key then r :: table.filter (· != t) else table) []

def servedAfter (n : Nat) (recs : List VRec) : Bool :=
  let st := standing recs
  served { n := n, cc := 1000, base := 0,
           units := (List.range n).map (fun u => sumL ((st.filter (·.unit == u)).map (fun r => 1000 * r.dir))),
           crowdNative := 0, crowdBridges := [], locked := false, selfRemoved := false }

def insertEverywhere (x : VRec) : List VRec → List (List VRec)
  | [] => [[x]]
  | y :: ys => (x :: y :: ys) :: (insertEverywhere x ys).map (y :: ·)

def orders : List VRec → List (List VRec)
  | [] => [[]]
  | x :: xs => (orders xs).flatMap (insertEverywhere x)

/-- Sets of 4 vote records of two voters at two of three units: each record down or up, with
    revision 1 or 2 and date 0 or 1 (so equal revisions and equal dates occur); ids differ. -/
def recordSets : List (List VRec) :=
  (List.range (2 ^ 4 * 2 ^ 4 * 2 ^ 4 * 2 ^ 4)).map fun code =>
    (List.range 4).map fun i =>
      let c := (code / 16 ^ i) % 16
      { voter := i % 2, unit := c % 2, dir := if (c / 2) % 2 == 0 then -1 else 1,
        key := { rev := 1 + (c / 4) % 2, time := (c / 8) % 2, id := i } }

#eval recordSets.length

/-- For every one of these sets, all 24 orders of arrival end in the same answer. -/
theorem served_is_order_free :
    recordSets.all (fun s => (orders s).all (fun o => servedAfter 3 o == servedAfter 3 s)) = true := by
  native_decide

end BsbMesh
