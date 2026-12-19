/-
  BSB-Mesh rule set 8 — layer 3: from votes to "is this segment served".

  Sources (repository at v0.1.7):
    docs/ANCHORS.md §4.3 (votes, the service line)
    src/db/repo.rs:1617-1789 (`materialize_one_segment`: unit sums, crowd, the line, self-removal),
                   :1874 (the stored whole number of votes)

  The model follows the code step by step, in thousandths of a vote (Int).
-/
import BsbMeshRules.Thresholds
namespace BsbMesh

/-- A segment is out of service at this score or lower. -/
def OUT : Int := -2000

def clamp (x lo hi : Int) : Int := max lo (min x hi)

/-- The service line (repo.rs:1762-1778): `basePart` is the genesis votes in thousandths, `t0`
    that plus the units' limited sums. Votes cross the line only with k units behind them. -/
def lineStep (basePart t0 : Int) (against pro k : Nat) : Int :=
  if basePart > OUT ∧ t0 ≤ OUT ∧ against < k then OUT + 1
  else if basePart ≤ OUT ∧ t0 > OUT ∧ pro < k then OUT
  else t0

/-- The crowd (repo.rs:1779-1787): it may push further down what is out of service, and pull
    what is in service down to the line but not across. -/
def crowdStep (t crowd : Int) : Int :=
  if t ≤ OUT then t + min crowd 0 else t + max crowd (OUT + 1 - t)

/-- From the genesis votes `base`, the sum `tn` of the units' limited sums, the number of units
    against and for, the number of units needed `k`, and the crowd's limited sum, to the score.
    A locked segment ignores a crowd against it and its submitter's withdrawal (repo.rs:1752). -/
def finalScore (base tn : Int) (against pro k : Nat) (crowd : Int) (locked selfRemoved : Bool) : Int :=
  if selfRemoved = true ∧ locked = false then
    min (crowdStep (lineStep (base * 1000) (base * 1000 + tn) against pro k) crowd) (-2000)
  else
    crowdStep (lineStep (base * 1000) (base * 1000 + tn) against pro k)
      (if locked = true then max crowd 0 else crowd)

/-- The whole number of votes that is stored and shown (repo.rs:1874): to the nearest vote above
    zero, toward zero below it. -/
def votesInt (s : Int) : Int := if s ≥ 0 then (s + 500) / 1000 else -((-s) / 1000)

/-! ### What is proved for every possible input -/

theorem lineStep_stays_in (basePart t0 : Int) (against pro k : Nat)
    (hb : basePart > OUT) (hk : against < k) : lineStep basePart t0 against pro k > OUT := by
  unfold lineStep OUT at *
  split
  · omega
  · split <;> omega

theorem lineStep_stays_out (basePart t0 : Int) (against pro k : Nat)
    (hb : basePart ≤ OUT) (hk : pro < k) : lineStep basePart t0 against pro k ≤ OUT := by
  unfold lineStep OUT at *
  split
  · omega
  · split <;> omega

/-- The crowd never decides the side of the line. -/
theorem crowdStep_side (t crowd : Int) : crowdStep t crowd > OUT ↔ t > OUT := by
  unfold crowdStep OUT
  split <;> omega

/-- With fewer than k units against it, a segment the genesis data left in service stays in
    service, whatever the other units and the crowd do (its submitter's own withdrawal aside). -/
theorem few_units_cannot_take_out (base tn : Int) (against pro k : Nat) (crowd : Int) (locked : Bool)
    (hb : base * 1000 > OUT) (hk : against < k) :
    finalScore base tn against pro k crowd locked false > OUT := by
  unfold finalScore
  simp only [Bool.false_eq_true, false_and, ite_false]
  exact (crowdStep_side _ _).mpr (lineStep_stays_in _ _ _ _ _ hb hk)

/-- With fewer than k units for it, a segment the genesis data left out of service stays out. -/
theorem few_units_cannot_bring_back (base tn : Int) (against pro k : Nat) (crowd : Int)
    (locked sr : Bool) (hb : base * 1000 ≤ OUT) (hk : pro < k) :
    finalScore base tn against pro k crowd locked sr ≤ OUT := by
  have h := lineStep_stays_out (base * 1000) (base * 1000 + tn) against pro k hb hk
  unfold finalScore
  split
  · unfold OUT; omega
  · have := crowdStep_side (lineStep (base * 1000) (base * 1000 + tn) against pro k)
      (if locked = true then max crowd 0 else crowd)
    omega

/-- Two crowds, however different, give the same answer to "is it served". -/
theorem crowd_never_crosses (base tn : Int) (against pro k : Nat) (c1 c2 : Int) (locked sr : Bool) :
    (finalScore base tn against pro k c1 locked sr > OUT) ↔
    (finalScore base tn against pro k c2 locked sr > OUT) := by
  unfold finalScore
  split
  · unfold OUT; omega
  · rw [crowdStep_side, crowdStep_side]

/-- The crowd pulls a segment that is in service down to -1999 and no further. -/
theorem crowd_floor (base tn : Int) (against pro k : Nat) (crowd : Int) (locked : Bool)
    (h : finalScore base tn against pro k 0 locked false > OUT) :
    finalScore base tn against pro k crowd locked false ≥ OUT + 1 := by
  have := (crowd_never_crosses base tn against pro k 0 crowd locked false).mp h
  omega

/-- A submitter's own withdrawal takes an unlocked segment out of service. -/
theorem self_removal (base tn : Int) (against pro k : Nat) (crowd : Int) :
    finalScore base tn against pro k crowd false true ≤ OUT := by
  unfold finalScore OUT
  simp only [and_self, ite_true]
  omega

/-- On a locked segment the submitter's withdrawal changes nothing. -/
theorem locked_ignores_self_removal (base tn : Int) (against pro k : Nat) (crowd : Int) :
    finalScore base tn against pro k crowd true true = finalScore base tn against pro k crowd true false := by
  unfold finalScore
  simp

/-- ANCHORS §4.3: "`votes <= -2` holds exactly when the score is `-2000` or lower". -/
theorem votesInt_line (s : Int) : votesInt s ≤ -2 ↔ s ≤ -2000 := by
  unfold votesInt
  split <;> omega

/-! ### The whole computation, from the list of units -/

/-- "No limit" for a single anchor node (src/trust.rs `NO_CAP_MILLI`, any large number does). -/
def NOCAP : Int := 1000000000000

def sumL (xs : List Int) : Int := xs.foldl (· + ·) 0
def countNeg (xs : List Int) : Nat := (xs.filter (· < 0)).length
def countPos (xs : List Int) : Nat := (xs.filter (· > 0)).length

structure Inp where
  n : Nat                  -- anchor nodes
  cc : Int                 -- [network] crowd_cap_milli
  base : Int               -- votes in the genesis data
  units : List Int         -- per unit: the sum of its full votes, before the limit
  crowdNative : Int        -- sum of the votes of keys that belong to no unit
  crowdBridges : List Int  -- per bridge outside any unit: the sum of its users' votes
  locked : Bool
  selfRemoved : Bool

def unitCapI (n : Nat) : Int := if n ≤ 1 then NOCAP else (unitCap n : Int)

def score (i : Inp) : Int :=
  let U := unitCapI i.n
  let us := i.units.map (fun x => clamp x (-U) U)
  let cap : Int := if i.n = 0 then i.cc else min i.cc (U / 2)
  let crowd := clamp (i.crowdNative + sumL (i.crowdBridges.map (fun b => clamp b (-1000) 1000))) (-cap) cap
  finalScore i.base (sumL us) (countNeg us) (countPos us) (unitsNeeded i.n) crowd i.locked i.selfRemoved

def served (i : Inp) : Bool := decide (score i > OUT)

theorem unitCapI_pos (n : Nat) : 0 < unitCapI n := by
  unfold unitCapI NOCAP
  split
  · omega
  · have : 0 < unitCap n := by
      unfold unitCap unitsNeeded
      split
      · omega
      · have h : max 2 ((n + 2) / 3) ≤ 2000 + max 2 ((n + 2) / 3) - 1 := by omega
        exact Nat.div_pos h (by omega)
    omega

/-- Limiting a unit's sum does not change which side of zero it is on. -/
theorem countNeg_clamp (U : Int) (hU : 0 < U) (xs : List Int) :
    countNeg (xs.map (fun x => clamp x (-U) U)) = countNeg xs := by
  unfold countNeg
  induction xs with
  | nil => rfl
  | cons x xs ih =>
    simp only [List.map_cons, List.filter_cons]
    have hx : (decide (clamp x (-U) U < 0)) = (decide (x < 0)) := by
      unfold clamp; simp only [decide_eq_decide]; omega
    rw [hx]
    split <;> simp_all

/-- THE GUARANTEE OF ANCHORS §1: with several anchor nodes, as long as fewer than k(n) units
    have a negative sum, a segment the genesis data left in service is served. One anchor node,
    its bridges and all their users are one unit, so no single anchor node takes a segment out. -/
theorem fewer_than_k_units_cannot_take_out (i : Inp)
    (hbase : i.base * 1000 > OUT) (hself : i.selfRemoved = false)
    (hunits : countNeg i.units < unitsNeeded i.n) :
    score i > OUT := by
  unfold score
  rw [hself]
  apply few_units_cannot_take_out
  · exact hbase
  · rw [countNeg_clamp _ (unitCapI_pos i.n)]; exact hunits

/-! ### Checked by trying every case in a bounded range

  Not proofs for all inputs: every combination below is computed and compared. -/

def vecs (vals : List Int) : Nat → List (List Int)
  | 0 => [[]]
  | m + 1 => (vecs vals m).flatMap fun v => vals.map fun x => x :: v

def bump (xs : List Int) (idx : Nat) (d : Int) : List Int :=
  (xs.zipIdx).map fun (x, j) => if j = idx then x + d else x

/-- Every input with n anchor nodes: genesis votes -4..2, each unit's sum in {-2,-1,0,1,2} votes,
    a native crowd of -3..3 half votes, locked or not. -/
def inputs (n : Nat) : List Inp :=
  ([-4, -3, -2, -1, 0, 1, 2] : List Int).flatMap fun base =>
  (vecs [-2000, -1000, 0, 1000, 2000] n).flatMap fun us =>
  ([-1500, -500, 0, 500, 1500] : List Int).flatMap fun cr =>
  [false, true].map fun lk =>
    { n := n, cc := 1000, base := base, units := us, crowdNative := cr, crowdBridges := [],
      locked := lk, selfRemoved := false }

/-- One more vote against (in any unit or in the crowd) never puts a segment back into service,
    and one more vote for never takes it out. Returns the inputs for which that fails. -/
def notMonotone (n : Nat) : List (Inp × String) :=
  (inputs n).flatMap fun i =>
    let downs := (List.range n).map (fun j => ({ i with units := bump i.units j (-1000) }, s!"unit {j} -1"))
                 ++ [({ i with crowdNative := i.crowdNative - 500 }, "crowd -0.5")]
    let ups := (List.range n).map (fun j => ({ i with units := bump i.units j 1000 }, s!"unit {j} +1"))
               ++ [({ i with crowdNative := i.crowdNative + 500 }, "crowd +0.5")]
    (downs.filter (fun (j, _) => !served i && served j)).map (fun (_, w) => (i, "came back after " ++ w))
    ++ (ups.filter (fun (j, _) => served i && !served j)).map (fun (_, w) => (i, "fell out after " ++ w))

def show_ (x : Inp × String) : String :=
  s!"n={x.1.n} genesis={x.1.base} units={x.1.units} crowd={x.1.crowdNative} locked={x.1.locked}: {x.2}"

-- How many inputs that is for 2, 3 and 4 anchor nodes:
#eval (inputs 2).length + (inputs 3).length + (inputs 4).length

/-- For 2, 3 and 4 anchor nodes there is no input in that range for which it fails. -/
theorem votes_push_one_way :
    ((notMonotone 2) ++ (notMonotone 3) ++ (notMonotone 4)).length = 0 := by
  native_decide

-- (Should it ever fail, this prints the inputs:)
#eval ((notMonotone 2) ++ (notMonotone 3) ++ (notMonotone 4)).take 12 |>.map show_

end BsbMesh
