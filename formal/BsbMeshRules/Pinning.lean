/-
  BSB-Mesh — when a node calls a decided step final: the count.

  A step a node decided is not final at once. The node reports it with a COUNT: the highest `n`
  for which more than half of its pinned peers report the same resolution for that step, each
  with a count of at least `n - 1` (a peer that holds it as final counts as arbitrarily deep).
  The step is final at a count of 8, once it has stood for the grace period
  (docs/ANCHORS.md §3.4 d). This file models the count alone, in rounds: in each round every
  node recomputes its count from what its pinned peers reported in the round before. Time (the
  notice and grace periods) is left out; it only delays.

  Source: src/council.rs (`PeerView::backing`, `settle_what_is_not_final`).
-/
namespace BsbMesh

def FINAL_COUNT : Nat := 8

/-- A node's report about one step: it has not decided this resolution (`none`), or its count;
    `isFinal` stands for "final". -/
def isFinal : Nat := 1000

def insertDesc (x : Nat) : List Nat → List Nat
  | [] => [x]
  | y :: ys => if x ≥ y then x :: y :: ys else y :: insertDesc x ys

def sortDesc (l : List Nat) : List Nat := l.foldr insertDesc []

/-- `levels`: the counts of the pinned peers that report the same resolution; `pinned`: how many
    peers are pinned in all, answering or not. -/
def backing (levels : List Nat) (pinned : Nat) : Nat :=
  if pinned = 0 then 0
  else
    match (sortDesc levels)[pinned / 2]? with
    | none => 0
    | some v => min (v + 1) FINAL_COUNT

/-- One round for the whole network. `pins[i]` lists the nodes that node `i` pins. -/
def round (pins : List (List Nat)) (st : List (Option Nat)) : List (Option Nat) :=
  (List.range st.length).map fun i =>
    match st[i]? with
    | some (some c) =>
        if c ≥ isFinal then some isFinal
        else
          let ps := pins[i]?.getD []
          let levels := ps.filterMap fun j => st[j]?.getD none
          let b := backing levels ps.length
          some (if b ≥ FINAL_COUNT then isFinal else b)
    | _ => none

def rounds (pins : List (List Nat)) : Nat → List (Option Nat) → List (Option Nat)
  | 0, st => st
  | k + 1, st => rounds pins k (round pins st)

/-! ### Nodes that back each other are final after eight rounds -/

/-- Two nodes that pin each other. -/
example : rounds [[1], [0]] 8 [some 0, some 0] = [some isFinal, some isFinal] := by decide

/-- Three nodes that each pin the other two. -/
example : rounds [[1, 2], [0, 2], [0, 1]] 8 [some 0, some 0, some 0] =
    [some isFinal, some isFinal, some isFinal] := by decide

/-- A ring of four: each pins the next. -/
example : rounds [[1], [2], [3], [0]] 8 [some 0, some 0, some 0, some 0] =
    [some isFinal, some isFinal, some isFinal, some isFinal] := by decide

/-- A node that pins a peer which holds the step as final is final in one round. -/
example : rounds [[1], []] 1 [some 0, some isFinal] = [some isFinal, some isFinal] := by decide

/-! ### What does not become final -/

/-- A node that hangs on a peer whose own decision nobody backs stays one above that peer,
    however long it waits. -/
example : rounds [[1], [2], []] 50 [some 0, some 0, none] = [some 1, some 0, none] := by decide

/-- One of three pinned peers is not more than half: even holding the step as final, it moves
    nobody. -/
example : rounds [[1, 2, 3], [], [], []] 50 [some 0, some isFinal, none, none] =
    [some 0, some isFinal, none, none] := by decide

/-- Two of three are. -/
example : rounds [[1, 2, 3], [], [], []] 1 [some 0, some isFinal, some isFinal, none] =
    [some isFinal, some isFinal, some isFinal, none] := by decide

/-- A peer that decided ANOTHER resolution for the step backs nothing (it is `none` here): two
    nodes that pin each other and disagree never make anything final. -/
example : rounds [[1], [0]] 50 [some 0, none] = [some 0, none] := by decide

/-- PROPERTY. The count measures depth, not agreement in a circle: a chain of nodes that each
    pin only the one before it reaches 8 at its ninth node, although nothing at its far end
    backs the decision. (Nobody is harmed who chose their pinned peers: more than half of a
    node's pinned peers is whom it trusts with a step in progress in any case, docs/ANCHORS.md
    §3.8 limit 4. A node should pin several peers run by different people.) -/
theorem a_long_chain_is_final_at_its_ninth_node :
    (rounds [[1], [2], [3], [4], [5], [6], [7], [8], [9], []] 9
      [some 0, some 0, some 0, some 0, some 0, some 0, some 0, some 0, some 0, none])[0]? =
      some (some isFinal) := by decide

end BsbMesh
