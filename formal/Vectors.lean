/-
  Prints the cases with which the node is checked against this model
  (`tests/vectors/formal_rules.txt`, read by `tests/suite/formal_vectors.rs`):

      lake env lean Vectors.lean > ../tests/vectors/formal_rules.txt

  Not part of `lake build`. One case per line; the last number is what the model expects.

    T8 base locked a b c crowd votes        rule set 8: the tally (Tally.lean)
    T9 kind a b c down up crowd votes       rule set 9: community votes (Rules9.lean)
    C9 rS rA rB prot lock category          rule set 9: the community's category (Rules9.lean)
    L  rule vip n (unit dir time)* votes    one legacy user at several anchor nodes (Identity.lean)

  All with 3 anchor nodes, each with a bridge in its unit, and `crowd_cap_milli = 1000`.
-/
import BsbMeshRules

open BsbMesh

/-- Unit A: 0 its key votes down, 1 nothing, 2 up, 3..5 down and 1..3 of its bridge's users up. -/
def aNet8 : Nat → Int | 0 => -2000 | 1 => 0 | 2 => 2000 | 3 => -1000 | 4 => 0 | _ => 1000
/-- Units B and C: 0 down, 1 nothing, 2 up. -/
def bNet8 : Nat → Int | 0 => -2000 | 1 => 0 | _ => 2000
/-- The crowd: (keys of nobody in particular, users of a bridge no anchor node answers for). -/
def crowds8 : List (Int × Int) := [(0, 0), (-2, 0), (1, -4)]

def t8 : List String :=
  ([-3, -2, -1, 0, 1] : List Int).flatMap fun base =>
  [false, true].flatMap fun lk =>
  (List.range 6).flatMap fun a =>
  (List.range 3).flatMap fun b =>
  (List.range 3).flatMap fun c =>
  (List.range 3).map fun k =>
    let (nat, br) := crowds8[k]!
    let i : Inp := { n := 3, cc := 1000, base := base, units := [aNet8 a, bNet8 b, bNet8 c],
                     crowdNative := nat * 1000, crowdBridges := if br = 0 then [] else [br * 300],
                     locked := lk, selfRemoved := false }
    s!"T8 {base} {if lk then 1 else 0} {a} {b} {c} {k} {votesInt (score i)}"

/-- Kinds of segment: 0 genesis with 0 votes, 1 the same and locked, 2 genesis with -1 vote,
    3 submitted with a key of nobody in particular, 4 submitted by anchor node C with its key. -/
def t9 : List String :=
  (List.range 5).flatMap fun kind =>
  (List.range 2).flatMap fun a =>            -- unit A: 0 nothing, 1 down
  (List.range 3).flatMap fun b =>            -- unit B: 0 nothing, 1 down, 2 up
  (List.range (if kind = 4 then 1 else 2)).flatMap fun c =>   -- anchor node C: 0 nothing, 1 up itself
  ([0, 2, 3, 5] : List Nat).flatMap fun d =>
  ([0, 1, 3] : List Nat).flatMap fun u =>
  ([0, -2] : List Int).map fun crowd =>
    let un : Nat → Int := fun x => if x = 1 then -2000 else if x = 2 then 2000 else 0
    let i : Inp9 :=
      { base := { n := 3, cc := 1000, base := if kind = 2 then -1 else 0,
                  units := [un a, un b, if c = 1 then 2000 else 0],
                  crowdNative := crowd * 1000, crowdBridges := [], locked := kind = 1,
                  selfRemoved := false },
        -- (an anchor node that votes for the segment with its own key also protects it)
        regDown := d, regUp := u, fullUp := c = 1 || b = 2, trustedAuthor := kind = 4 }
    s!"T9 {kind} {a} {b} {c} {d} {u} {crowd} {votesInt (score9 i)}"

/-- prot: 0 none, 1 anchor node C itself voted on the category. lock: 0 none, 1 the category the
    segment has, 2 category A, 3 category B. Result: 0 stays, 1 category A, 2 category B. -/
def c9 : List String :=
  (List.range 4).flatMap fun rS =>
  ([0, 2, 3, 4, 5] : List Nat).flatMap fun rA =>
  ([0, 3, 4] : List Nat).flatMap fun rB =>
  (List.range 2).flatMap fun prot =>
  (List.range 4).map fun lock =>
    let v : CatVotes := { rS := rS, rA := rA, rB := rB, prot := prot = 1,
                          lockS := lock = 1, lockA := lock = 2, lockB := lock = 3 }
    let out := match communityCategory v with | .S => 0 | .A => 1 | .B => 2
    s!"C9 {rS} {rA} {rB} {prot} {lock} {out}"

def legacy : List String :=
  [Rule.rules8, Rule.rules9].flatMap fun rule =>
  [false, true].flatMap fun vip =>
  (soloScenarios 3 vip).map fun vs =>
    let i : Inp := { n := 3, cc := 1000, base := 0, units := unitSums rule 3 vs, crowdNative := 0,
                     crowdBridges := [], locked := false, selfRemoved := false }
    let votes := String.intercalate " " (vs.map fun v => s!"{v.unit} {v.dir} {v.time}")
    s!"L {if rule == Rule.rules8 then 8 else 9} {if vip then 1 else 0} {vs.length} {votes} {votesInt (score i)}"

#eval IO.println (String.intercalate "\n" (t8 ++ t9 ++ c9 ++ legacy))
