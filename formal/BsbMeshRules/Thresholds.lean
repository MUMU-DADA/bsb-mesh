/-
  BSB-Mesh rule set 8 — layer 1: the numbers everything else rests on.

  Sources (bsb-mesh v0.1.7):
    docs/ANCHORS.md §3.3 (council quorum), §4 (more than half), §4.3 (units, caps, categories)
    src/council.rs:195  `need`
    src/trust.rs:173    `units_needed`, :318 `unit_cap_milli`, :329 `crowd_cap_milli`,
                        :348 `original_category_milli`, :362 `crowd_category_cap_milli`, :371 `majority`

  Everything here is plain arithmetic on the number of anchor nodes `n`.
  "∀ n" statements are proved for every n; statements marked "n ≤ 32" are checked for every
  list size the protocol allows (a list holds 1 to 32 anchor nodes).
-/
namespace BsbMesh

/-- "More than half" of n anchor nodes: hide, lock, ban (ANCHORS §4). -/
def majority (n : Nat) : Nat := n / 2 + 1

/-- Approvals a change of the anchor list needs (ANCHORS §3.3, src/council.rs `need`). -/
def need (n : Nat) : Nat := if n = 0 then 1 else if n = 3 then 2 else 2 * n / 3 + 1

/-- Units that have to agree before votes move a segment across the service line: `k(n)`. -/
def unitsNeeded (n : Nat) : Nat := if n ≤ 1 then 1 else max 2 ((n + 2) / 3)

/-- The most one unit's votes together move a segment, in thousandths (for n ≥ 2): `U`. -/
def unitCap (n : Nat) : Nat := (2000 + unitsNeeded n - 1) / unitsNeeded n

/-- The most the whole crowd moves a segment (for n ≥ 2), given the configured cap. -/
def crowdCap (n cc : Nat) : Nat := min cc (unitCap n / 2)

/-- The most the whole crowd adds to one category (for n ≥ 2). -/
def crowdCatCap (n cc : Nat) : Nat := min cc ((unitCap n - 1) / 2)

/-- The score the original category starts from (for n ≥ 2). -/
def originalCat (n : Nat) : Nat := (unitsNeeded n - 1) * unitCap n + (unitCap n - 1) / 2

/-! ### 1. No two opposite decisions at once -/

/-- Two groups that are each "more than half" always share an anchor node. -/
theorem majority_overlap (n : Nat) : n < 2 * majority n := by
  unfold majority; omega

/-- Two groups that each reach the council quorum always share a member. -/
theorem need_overlap (n : Nat) : n < 2 * need n := by
  unfold need
  split
  · omega
  · split <;> omega

/-- A quorum never asks for more members than there are. -/
theorem need_le (n : Nat) (h : 1 ≤ n) : need n ≤ n := by
  unfold need
  split
  · omega
  · split <;> omega

/-- Changing the list is never easier than hiding or banning. -/
theorem majority_le_need (n : Nat) (h : 1 ≤ n) : majority n ≤ need n := by
  unfold need majority
  split
  · omega
  · split <;> omega

/-! ### 2. "Strictly more than two thirds" and its one exception -/

/-- For every allowed list size except 3 the quorum is strictly more than two thirds;
    with 3 anchor nodes it is exactly two thirds (2 of 3). -/
theorem need_two_thirds :
    ∀ n : Fin 33, 1 ≤ n.val → (2 * n.val < 3 * need n.val ↔ n.val ≠ 3) := by decide

/-! ### 3. Units -/

theorem unitsNeeded_ge_two (n : Nat) (h : 2 ≤ n) : 2 ≤ unitsNeeded n := by
  unfold unitsNeeded; split <;> omega

/-- There are always enough units to act: k(n) ≤ n. -/
theorem unitsNeeded_le (n : Nat) (h : 2 ≤ n) : unitsNeeded n ≤ n := by
  unfold unitsNeeded; split <;> omega

/-- k units at their cap reach the service line (2000 thousandths). -/
theorem k_units_reach : ∀ n : Fin 33, 2 ≤ n.val → 2000 ≤ unitsNeeded n.val * unitCap n.val := by
  decide

/-- k − 1 units at their cap plus the whole crowd stay short of the line,
    whatever crowd cap the network configured. -/
theorem k_minus_one_and_crowd_short :
    ∀ n : Fin 33, 2 ≤ n.val →
      (unitsNeeded n.val - 1) * unitCap n.val + unitCap n.val / 2 < 2000 := by decide

theorem crowdCap_le (n cc : Nat) : crowdCap n cc ≤ unitCap n / 2 := by
  unfold crowdCap; omega

/-! ### 4. Categories (ANCHORS §4.3 "Category") -/

/-- k − 1 units and the whole crowd reach a tie with the original category at best. -/
theorem category_tie_at_best (n cc : Nat) :
    (unitsNeeded n - 1) * unitCap n + crowdCatCap n cc ≤ originalCat n := by
  unfold originalCat crowdCatCap; omega

/-- k units that back the same new category win even if the whole crowd backs the original. -/
theorem category_k_units_win :
    ∀ n : Fin 33, 2 ≤ n.val →
      originalCat n.val + (unitCap n.val - 1) / 2 < unitsNeeded n.val * unitCap n.val := by
  decide

/-- One unit that backs the original category stops k units that want another one. -/
theorem category_one_unit_blocks :
    ∀ n : Fin 33, 2 ≤ n.val →
      unitsNeeded n.val * unitCap n.val ≤ originalCat n.val + unitCap n.val := by decide

/-! ### 5. What a change of the list does to standing decisions

  ANCHORS §3.7: who is an anchor node is always judged "now", and every result is recomputed
  when the list changes. So a decision that s anchor nodes signed is in force exactly when
  `majority n ≤ s` for the CURRENT n. The two facts below say when that flips without anybody
  signing or revoking anything. -/

/-- A decision carried by exactly "more than half" stops being in force when one anchor node is
    added, exactly when the old number of anchor nodes is odd (3 → 4, 5 → 6, ...). -/
theorem decision_lapses_on_growth (n : Nat) :
    (majority n < majority (n + 1)) ↔ n % 2 = 1 := by
  unfold majority; omega

/-- A decision that fell one signature short comes into force when an anchor node that did not
    sign leaves, exactly when the old number is even (4 → 3, 6 → 5, ...). -/
theorem decision_arises_on_shrink (n : Nat) (h : 1 ≤ n) :
    (majority (n - 1) < majority n) ↔ n % 2 = 0 := by
  unfold majority; omega

/-- The same for votes: segments that exactly k units took out of service come back when the
    list grows across one of these sizes (k goes up by one: 6 → 7, 9 → 10, ...). -/
theorem units_needed_steps :
    ∀ n : Fin 32, 2 ≤ n.val →
      (unitsNeeded n.val < unitsNeeded (n.val + 1) ↔ (n.val % 3 = 0 ∧ 6 ≤ n.val)) := by decide

/-! ### 6. Tables (computed, for the report) -/

/-- n, more than half, council quorum, units needed, unit cap, and how many anchor nodes may be
    silent before nothing can be decided any more (for bans/hides, for list changes). -/
def table : List (Nat × Nat × Nat × Nat × Nat × Nat × Nat) :=
  (List.range 12).map fun i =>
    let n := i + 1
    (n, majority n, need n, unitsNeeded n, if n ≤ 1 then 0 else unitCap n, n - majority n, n - need n)

#eval table

-- List sizes at which fewer units than "more than half" can take a segment out of service by
-- votes (a hide by statement needs more than half).
#eval (List.range 31).map (· + 2) |>.filter fun n => unitsNeeded n < majority n

end BsbMesh
