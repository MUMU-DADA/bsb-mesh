/-
  BSB-Mesh rule set 8 — layers 2 and 5: what anchor nodes decide by statement, units,
  and the arithmetic of changing the anchor list.

  Sources (repository at v0.1.7):
    docs/ANCHORS.md §3.3 (quorum, resignation), §3.7 (authority is judged "now"),
                    §4.1 (statements), §4.2 (units)
    src/trust.rs:181-312 (`compile`: newest statement per author and subject, more than half,
                          units), src/council.rs:195 (`need`)
-/
import BsbMeshRules.Thresholds
namespace BsbMesh

/-! ### Units (ANCHORS §4.2) -/

/-- What the records say about one key that may be a bridge. -/
structure KeyView where
  anchorTrusts : Nat → Bool   -- the newest statement of anchor node a about this key is `trust`
  keyTrusts : Nat → Bool      -- the newest statement of this key about anchor node a is `trust`
  banned : Bool               -- more than half of the anchor nodes ban this key

/-- The key belongs to the unit of anchor node `a` (the limit of 16 keys per unit left aside). -/
def inUnitOf (anchors : List Nat) (b : KeyView) (a : Nat) : Bool :=
  anchors.contains a && b.anchorTrusts a && b.keyTrusts a
    && anchors.all (fun a' => a' == a || !b.keyTrusts a') && !b.banned

/-- A key is in at most one unit: no anchor node can count somebody else's bridge as its own. -/
theorem unit_unique (anchors : List Nat) (b : KeyView) (a a' : Nat)
    (h : inUnitOf anchors b a = true) (h' : inUnitOf anchors b a' = true) : a = a' := by
  simp only [inUnitOf, Bool.and_eq_true, List.all_eq_true, Bool.or_eq_true, beq_iff_eq,
    Bool.not_eq_true', List.contains_iff_mem] at h h'
  obtain ⟨⟨⟨⟨_, _⟩, _⟩, hall⟩, _⟩ := h
  obtain ⟨⟨⟨⟨hmem', _⟩, hk'⟩, _⟩, _⟩ := h'
  cases hall a' hmem' with
  | inl e => exact e.symm
  | inr e => rw [hk'] at e; cases e

/-- Neither side can make a unit alone, and a banned key is in none. -/
theorem unit_needs_both (anchors : List Nat) (b : KeyView) (a : Nat)
    (h : inUnitOf anchors b a = true) :
    b.anchorTrusts a = true ∧ b.keyTrusts a = true ∧ b.banned = false := by
  simp only [inUnitOf, Bool.and_eq_true, Bool.not_eq_true'] at h
  exact ⟨h.1.1.1.2, h.1.1.2, h.2⟩

/-! ### Statements (ANCHORS §4.1) and a changing list (§3.7) -/

/-- A hide, lock or ban that `s` of the current `n` anchor nodes stand behind is in force. -/
def inForce (n s : Nat) : Bool := decide (majority n ≤ s)

/-- Two opposite outcomes cannot both have more than half behind them
    (each anchor node has one newest statement per subject). -/
theorem not_both (n s t : Nat) (hst : s + t ≤ n) : ¬ (inForce n s = true ∧ inForce n t = true) := by
  simp only [inForce, decide_eq_true_eq]
  have := majority_overlap n
  omega

-- What happens to a decision that exactly "more than half" signed when the list changes and
-- nobody signs or revokes anything. (n before, signatures, in force before, n after, in force after)
#eval ([(2, 2, 3), (3, 2, 4), (4, 3, 5), (5, 3, 6), (6, 4, 7)] : List (Nat × Nat × Nat)).map
  fun (n, s, n') => (n, s, inForce n s, n', inForce n' s)

-- And the other way: one signature short, then an anchor node that did not sign leaves.
#eval ([(4, 2, 3), (6, 3, 5), (8, 4, 7)] : List (Nat × Nat × Nat)).map
  fun (n, s, n') => (n, s, inForce n s, n', inForce n' s)

/-! ### Whom the anchor nodes cannot reach by statement (ANCHORS §4.1), and the size of a unit -/

/-- A ban is counted only when its subject is neither an anchor node nor a genesis key. -/
def banInForce (n signers : Nat) (subjectIsAnchor subjectIsGenesisKey : Bool) : Bool :=
  !subjectIsAnchor && !subjectIsGenesisKey && inForce n signers

/-- Anchor nodes cannot ban one of their own, however many sign: an anchor node leaves by a
    change of the list (a resolution with its notice period, or an appointment), not otherwise. -/
theorem anchors_cannot_ban_an_anchor (n signers : Nat) (g : Bool) :
    banInForce n signers true g = false := by
  simp [banInForce]

/-- Nor a genesis key: the key that can replace the anchor nodes stays out of their reach, so
    they cannot keep its appointments from being accepted. -/
theorem anchors_cannot_ban_the_genesis_key (n signers : Nat) (a : Bool) :
    banInForce n signers a true = false := by
  simp [banInForce]

/-- A unit holds at most 16 keys besides the anchor node: of the keys the anchor node signed
    for (in key order, banned ones left out) only the first 16 are considered. -/
theorem unit_holds_at_most_16 (signedFor : List Nat) : (signedFor.take 16).length ≤ 16 :=
  List.length_take_le _ _

/-! ### Only the newest statement of an author counts, whatever order records arrive in -/

structure Stmt where
  time : Nat
  id : Nat        -- event id: no two records share one
  hide : Bool     -- true = hide, false = revoke
deriving DecidableEq, Repr

def newer (a b : Stmt) : Bool := a.time > b.time || (a.time == b.time && a.id > b.id)

def newest : List Stmt → Option Stmt
  | [] => none
  | x :: xs => some (xs.foldl (fun best y => if newer y best then y else best) x)

def insertAll (x : Stmt) : List Stmt → List (List Stmt)
  | [] => [[x]]
  | y :: ys => (x :: y :: ys) :: (insertAll x ys).map (y :: ·)

def perms : List Stmt → List (List Stmt)
  | [] => [[]]
  | x :: xs => (perms xs).flatMap (insertAll x)

/-- All sets of up to 4 statements of one author about one subject, with times 0..2 (so equal
    times occur) and different ids. -/
def stmtSets : List (List Stmt) :=
  (List.range 5).flatMap fun len =>
    (List.range (3 ^ len * 2 ^ len)).map fun code =>
      (List.range len).map fun i =>
        { time := (code / 3 ^ i) % 3, id := i, hide := (code / (3 ^ len * 2 ^ i)) % 2 == 1 }

/-- For each of them, every order of arrival gives the same newest statement. -/
theorem newest_order_free :
    stmtSets.all (fun s => (perms s).all (fun p => newest p == newest s)) = true := by
  native_decide

/-! ### Changing the list (ANCHORS §3.3): who can, before and after somebody leaves -/

-- (n, c, more than two thirds of the rest?): a group of c members cannot change a list of n,
-- and can once ONE member outside the group has left (a resignation needs nobody's consent).
#eval (List.range 11).flatMap fun i =>
  let n := i + 2
  (List.range n).filterMap fun c =>
    if c < need n ∧ need (n - 1) ≤ c ∧ c ≤ n - 1 then some (n, c, decide (2 * (n - 1) < 3 * c)) else none

/-- The only such case in which the group is NOT strictly more than two thirds of those who
    remain is 2 of the 3 left after a list of 4 lost a member. -/
theorem resignation_hands_over :
    ∀ n : Fin 33, ∀ c : Fin 33, 2 ≤ n.val → c.val ≤ n.val - 1 →
      c.val < need n.val → need (n.val - 1) ≤ c.val → ¬ (2 * (n.val - 1) < 3 * c.val) →
      n.val = 4 ∧ c.val = 2 := by
  decide

end BsbMesh
