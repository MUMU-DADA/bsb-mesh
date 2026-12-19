/-
  BSB-Mesh — who counts as how many voters (rule set 8, and the change made in rule set 9).

  Sources:
    docs/ANCHORS.md §4.2 (units), §4.3 ("One legacy user counts once per unit")
    src/db/repo.rs (`materialize_one_segment`: one vote per voter; under rule set 8 the same
                    legacy user at two bridges of ONE unit is one voter, at two anchor nodes two)

  A legacy user (an extension user without a key) shows who they are only to the bridge they talk
  to. This file asks: can ONE such person, with no anchor node helping, take a segment out of
  service?

  Under rule set 8 the answer was yes: by voting at two anchor nodes the same person stood behind
  two units. The search below finds that by itself. Rule set 9 counts a legacy user once across
  all anchor nodes (their newest vote, in the unit that received it), and the same search then
  finds nothing. The last part states exactly what that change costs.
-/
import BsbMeshRules.Tally
namespace BsbMesh

/-- A vote that came in through a bridge of the unit of anchor node `unit`, in the name of the
    legacy user `person`. `dir` is -1 (down), 1 (up) or 0 (taken back). -/
structure LVote where
  person : Nat
  unit : Nat
  dir : Int
  time : Nat
  vip : Bool := false
deriving Repr

inductive Rule where
  | rules8   -- once per unit: the newest vote of a person inside each unit counts
  | rules9   -- once in all: the newest vote of a person counts, in the unit that received it
deriving Repr, DecidableEq

def weight (v : LVote) : Int := (if v.vip then 2000 else 1000) * v.dir

/-- Does `v` survive: is there no newer vote of the same person in the same slot? -/
def survives (r : Rule) (vs : List LVote) (v : LVote) : Bool :=
  vs.all fun w =>
    !(w.person == v.person && (r == Rule.rules9 || w.unit == v.unit) && w.time > v.time)

/-- The sum of full votes of each unit 0..n-1. -/
def unitSums (r : Rule) (n : Nat) (vs : List LVote) : List Int :=
  (List.range n).map fun u =>
    sumL ((vs.filter fun v => v.unit == u && survives r vs v).map weight)

/-- Is a segment with 0 genesis votes, not locked, served when exactly these votes exist? -/
def servedWith (r : Rule) (n : Nat) (vs : List LVote) : Bool :=
  served { n := n, cc := 1000, base := 0, units := unitSums r n vs, crowdNative := 0,
           crowdBridges := [], locked := false, selfRemoved := false }

/-- Every way ONE person can vote: at each of the n anchor nodes nothing, down or up, and in
    either order of time. -/
def soloScenarios (n : Nat) (vip : Bool) : List (List LVote) :=
  (vecs [0, -1, 1] n).flatMap fun choice =>
    [true, false].map fun forward =>
      ((choice.zipIdx).filter (fun (d, _) => d != 0)).map fun (d, u) =>
        { person := 0, unit := u, dir := d, time := if forward then u + 1 else n - u, vip := vip }

/-- The scenarios in which that one person alone takes the segment out of service. -/
def soloTakesOut (r : Rule) (n : Nat) (vip : Bool) : List (List LVote) :=
  (soloScenarios n vip).filter fun vs => !servedWith r n vs

def describe (vs : List LVote) : String :=
  String.intercalate ", " (vs.map fun v =>
    s!"anchor {v.unit}: {if v.dir < 0 then "down" else "up"} (time {v.time})")

/-! ### Rule set 8 -/

-- (anchor nodes, scenarios of one person, of which the segment ends up out of service):
#eval [2, 3, 4].map fun n => (n, (soloScenarios n false).length, (soloTakesOut Rule.rules8 n false).length)
-- The smallest ones the search finds:
#eval (soloTakesOut Rule.rules8 3 false).take 3 |>.map describe

/-- Under rule set 8, one person voting down at two of three anchor nodes took a segment out of
    service. -/
theorem solo_takes_out_rules8 :
    servedWith Rule.rules8 3
      [{ person := 0, unit := 0, dir := -1, time := 1 }, { person := 0, unit := 1, dir := -1, time := 2 }] = false := by
  native_decide

/-! ### Rule set 9: one vote per legacy user across all anchor nodes -/

/-- With the change, one person alone never takes a segment out of service: checked for every
    scenario with 2, 3 and 4 anchor nodes, for an ordinary user and for a VIP. -/
theorem solo_cannot_take_out_rules9 :
    ∀ n ∈ [2, 3, 4], ∀ vip ∈ [false, true], soloTakesOut Rule.rules9 n vip = [] := by
  native_decide

/-- Two different people, one at each of two anchor nodes, still can: that is intended. -/
example : servedWith Rule.rules9 3
    [{ person := 0, unit := 0, dir := -1, time := 1 }, { person := 1, unit := 1, dir := -1, time := 2 }] = false := by
  native_decide

/-- Under rule set 9 a person who moved to another node can take their vote back there;
    under rule set 8 the old vote at the first node stays. -/
example :
    unitSums Rule.rules9 3 [{ person := 0, unit := 0, dir := -1, time := 1 }, { person := 0, unit := 1, dir := 0, time := 2 }] = [0, 0, 0]
    ∧ unitSums Rule.rules8 3 [{ person := 0, unit := 0, dir := -1, time := 1 }, { person := 0, unit := 1, dir := 0, time := 2 }] = [-1000, 0, 0] := by
  native_decide

/-! ### What rule set 9 gives up

  Rule set 8 counted per unit so that no anchor node could replace a vote that came in through
  another one. A bridge speaks for its users, so an anchor node that misbehaves can sign a later
  vote in the name of somebody else's user. The search below takes one such anchor node (number 1)
  and every honest situation of two users at the other two, and lists the situations in which
  that anchor node reaches an outcome under rule set 9 that it cannot reach under rule set 8. -/

/-- Honest votes: person 0 at anchor 0 and person 1 at anchor 2, each down, up or nothing. -/
def honest : List (List LVote) :=
  ([-1, 0, 1] : List Int).flatMap fun a => ([-1, 0, 1] : List Int).map fun c =>
    (if a != 0 then [{ person := 0, unit := 0, dir := a, time := 1 : LVote }] else []) ++
    (if c != 0 then [{ person := 1, unit := 2, dir := c, time := 2 : LVote }] else [])

/-- What anchor node 1 can add under either rule: any votes of invented users in its own unit
    (the sum of its unit is whatever it likes), and, only under rule set 9, a later vote in the
    name of person 0 or person 1. -/
def badAnchorMoves : List (List LVote) :=
  ([-1, 0, 1] : List Int).flatMap fun own =>
  ([-1, 0, 1, 9] : List Int).flatMap fun f0 =>        -- 9 = no forged vote for person 0
  ([-1, 0, 1, 9] : List Int).map fun f1 =>
    (if own != 0 then [{ person := 7, unit := 1, dir := own, time := 5 : LVote }] else []) ++
    (if f0 != 9 then [{ person := 0, unit := 1, dir := f0, time := 6 : LVote }] else []) ++
    (if f1 != 9 then [{ person := 1, unit := 1, dir := f1, time := 7 : LVote }] else [])

/-- Outcomes the bad anchor node can reach from an honest situation. -/
def reachable (r : Rule) (h : List LVote) : List Bool :=
  (badAnchorMoves.map fun m => servedWith r 3 (h ++ m)).eraseDups

-- Honest situations where rule set 9 lets one bad anchor node reach an outcome it cannot reach
-- under rule set 8 (true = served, false = out of service):
#eval (honest.filter fun h => (reachable Rule.rules9 h).any fun o => !(reachable Rule.rules8 h).contains o).map
  fun h => (describe h, "rules 8 can reach", reachable Rule.rules8 h, "rules 9 can reach", reachable Rule.rules9 h)

end BsbMesh
