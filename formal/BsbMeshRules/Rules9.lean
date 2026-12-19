/-
  BSB-Mesh — rule set 9 (in preparation): community votes.

  Rule set 8 knows two kinds of votes: full votes (anchor nodes, the keys of their units, and
  the legacy users behind their bridges) and the crowd (everybody else), and the crowd never
  moves a segment across the service line. Rule set 9 adds a third kind between them:

    * A key is REGULAR when more than half of the anchor nodes say so in their newest statement
      about it (`trust.attest`, action `regular`), and it is not banned. Anchor nodes sign and
      revoke this automatically from a key's record; the statement is all the rule looks at.
    * The votes of regular keys are no longer part of the crowd. They are counted as COMMUNITY
      votes, one each: `d` regular keys whose standing vote is "down", `u` whose standing vote is
      "up". The community's sum against a segment is `d - min(u, 2)`: votes for a segment offset
      at most two votes against it.
    * A segment is out of service when rule set 8 says so, OR when the community's sum against
      it is 3 or more and the segment is not protected.
    * A segment is PROTECTED from community votes when it is locked, when it was submitted by an
      anchor node or by a key of a unit, or when an anchor node or a key of a unit itself voted
      for it. (A legacy user's vote through a bridge does not protect: it is the bridge's word.)
    * Community votes never bring back a segment that is out of service.
    * Categories work the same way: a regular key's vote "this is category c" counts one for c.
      The community moves a segment to category c when the votes for c, minus at most two votes
      for the category it has, reach 3; among several such categories the one with most votes,
      then the smaller name. Not when the segment is protected (as above, a full vote on its
      category counting as protection), and never out of or into a category that is locked for
      the video.
    * A key has ONE standing vote on a segment (its newest: up, down, undo or a category), so
      nobody is counted twice above.

  This file states those rules and checks what they are meant to guarantee.
-/
import BsbMeshRules.Tally
import BsbMeshRules.Statements
namespace BsbMesh

/-- Votes for a segment offset at most this many votes against it. -/
def OFFSET_CAP : Nat := 2

/-- The community's sum against a segment takes it out of service at this value. -/
def COMMUNITY_LINE : Int := 3

structure Inp9 where
  base : Inp            -- all that rule set 8 looks at (regular keys' votes are no longer in its crowd)
  regDown : Nat         -- regular keys whose standing vote is "down"
  regUp : Nat           -- regular keys whose standing vote is "up"
  fullUp : Bool         -- an anchor node, or a key of a unit, itself voted for the segment
  trustedAuthor : Bool  -- the segment was submitted by an anchor node or by a key of a unit

def communityAgainst (d u : Nat) : Int := (d : Int) - ((min u OFFSET_CAP : Nat) : Int)

def isProtected (i : Inp9) : Bool := i.base.locked || i.trustedAuthor || i.fullUp

def communityRemoves (i : Inp9) : Bool :=
  !isProtected i && decide (communityAgainst i.regDown i.regUp ≥ COMMUNITY_LINE)

def served9 (i : Inp9) : Bool := served i.base && !communityRemoves i

/-- The score under rule set 9: the community only ever takes a segment out of service. -/
def score9 (i : Inp9) : Int := if communityRemoves i then min (score i.base) OUT else score i.base

/-- The score and "is it served" agree. -/
theorem served9_iff_score9 (i : Inp9) : served9 i = true ↔ score9 i > OUT := by
  unfold served9 score9 served
  cases h : communityRemoves i <;> simp [OUT] <;> omega

/-! ### What the community can and cannot do -/

/-- Two regular keys, or one, never take a segment out of service, whoever else votes how. -/
theorem two_regulars_are_not_enough (i : Inp9) (h : i.regDown ≤ 2) : communityRemoves i = false := by
  unfold communityRemoves communityAgainst COMMUNITY_LINE OFFSET_CAP
  have : ¬ ((i.regDown : Int) - ((min i.regUp 2 : Nat) : Int) ≥ 3) := by omega
  simp [this]

/-- Three regular keys against a segment nobody of the community voted for take it out,
    if it is not protected. (Three is the smallest group that can.) -/
theorem three_regulars_suffice (i : Inp9) (hp : isProtected i = false) (hd : i.regDown = 3)
    (hu : i.regUp = 0) : communityRemoves i = true := by
  unfold communityRemoves communityAgainst COMMUNITY_LINE OFFSET_CAP
  simp [hp, hd, hu]

/-- Five regular keys against an unprotected segment always take it out, however many regular
    keys vote for it: accounts that were built up to shield a bad segment offset two votes at
    most. -/
theorem five_regulars_always_suffice (i : Inp9) (hp : isProtected i = false) (hd : 5 ≤ i.regDown) :
    communityRemoves i = true := by
  unfold communityRemoves communityAgainst COMMUNITY_LINE OFFSET_CAP
  have : ((i.regDown : Int) - ((min i.regUp 2 : Nat) : Int) ≥ 3) := by omega
  simp [hp, this]

/-- A protected segment is never taken out by the community, however many vote against it. -/
theorem protected_is_safe (i : Inp9) (hp : isProtected i = true) : communityRemoves i = false := by
  unfold communityRemoves
  simp [hp]

/-- An anchor node (or a key of a unit) can protect any segment by voting for it itself. -/
theorem a_full_vote_protects (i : Inp9) (h : i.fullUp = true) : communityRemoves i = false := by
  apply protected_is_safe
  unfold isProtected
  simp [h]

/-- The community never brings a segment back: what rule set 8 has out of service stays out. -/
theorem community_never_restores (i : Inp9) (h : served i.base = false) : served9 i = false := by
  unfold served9
  simp [h]

/-- Without community votes against it, rule set 9 serves exactly what rule set 8 serves. -/
theorem same_as_rules8_without_community (i : Inp9) (h : i.regDown = 0) :
    served9 i = served i.base := by
  unfold served9
  rw [two_regulars_are_not_enough i (by omega)]
  simp

/-- One more regular vote against never brings a segment back. -/
theorem more_against_never_helps (i : Inp9) (h : served9 i = false) :
    served9 { i with regDown := i.regDown + 1 } = false := by
  unfold served9 communityRemoves isProtected communityAgainst COMMUNITY_LINE OFFSET_CAP at *
  simp only [Bool.and_eq_false_iff, Bool.not_eq_false', Bool.and_eq_true, Bool.not_eq_true',
    Bool.or_eq_false_iff, decide_eq_true_eq] at *
  rcases h with h | ⟨hp, hc⟩
  · exact Or.inl h
  · exact Or.inr ⟨hp, by omega⟩

/-- One more regular vote for never takes a segment out. -/
theorem more_for_never_hurts (i : Inp9) (h : served9 i = true) :
    served9 { i with regUp := i.regUp + 1 } = true := by
  unfold served9 communityRemoves isProtected communityAgainst COMMUNITY_LINE OFFSET_CAP at *
  simp only [Bool.and_eq_true, Bool.not_eq_true', Bool.and_eq_false_iff, Bool.not_eq_false',
    Bool.or_eq_true, decide_eq_false_iff_not] at *
  obtain ⟨hs, h⟩ := h
  refine ⟨hs, ?_⟩
  rcases h with h | h
  · exact Or.inl h
  · exact Or.inr (by omega)

/-! ### A regular key that loses its standing takes its votes with it -/

/-- With exactly three regular keys against it, a segment comes back as soon as one of the three
    is no longer regular (revoked, banned, or the statements fell below "more than half"). -/
theorem revoking_one_of_three_restores (i : Inp9) (hs : served i.base = true)
    (_hd : i.regDown = 3) : served9 { i with regDown := 2 } = true := by
  unfold served9
  rw [two_regulars_are_not_enough { i with regDown := 2 } (by simp)]
  simp [hs]

/-- A key is regular exactly while more than half of the current anchor nodes say so. -/
def isRegular (n signers : Nat) (banned : Bool) : Bool := inForce n signers && !banned

/-- When every anchor node signed (they do so automatically), the standing survives the list
    growing by one, for every list of two or more. (A statement signed by exactly "more than
    half" does not: see `decision_lapses_on_growth`.) -/
theorem unanimous_survives_growth (n : Nat) (h : 2 ≤ n) : inForce (n + 1) n = true := by
  unfold inForce majority
  simp only [decide_eq_true_eq]
  omega

/-! ### Categories -/

/-- `S` is the category rule set 8 arrives at for the segment; `A` and `B` are two other
    categories, `A` the smaller name. -/
inductive Cat | S | A | B
deriving DecidableEq, Repr

structure CatVotes where
  rS : Nat      -- regular keys whose standing vote is "category S"
  rA : Nat      -- ... "category A"
  rB : Nat      -- ... "category B"
  prot : Bool   -- locked segment, submitted by an anchor node or a key of a unit, or such a key itself voted on its category
  lockS : Bool  -- the category is locked for this video
  lockA : Bool
  lockB : Bool

/-- Enough regular keys for a category: their number minus at most two for the present one is 3 or more. -/
def reaches (r rS : Nat) : Bool := decide (communityAgainst r rS ≥ COMMUNITY_LINE)

def communityCategory (v : CatVotes) : Cat :=
  if v.prot || v.lockS then Cat.S
  else if (!v.lockA && reaches v.rA v.rS) && !((!v.lockB && reaches v.rB v.rS) && decide (v.rB > v.rA)) then Cat.A
  else if !v.lockB && reaches v.rB v.rS then Cat.B
  else Cat.S

theorem reaches_iff (r rS : Nat) : reaches r rS = true ↔ 3 + min rS 2 ≤ r := by
  unfold reaches communityAgainst COMMUNITY_LINE OFFSET_CAP
  simp only [decide_eq_true_eq]
  omega

theorem not_reaches (r rS : Nat) (h : r ≤ 2) : reaches r rS = false := by
  cases hr : reaches r rS with
  | false => rfl
  | true => have := (reaches_iff _ _).mp hr; omega

/-- Two regular keys, or one, never change a category. -/
theorem two_regulars_do_not_recategorize (v : CatVotes) (ha : v.rA ≤ 2) (hb : v.rB ≤ 2) :
    communityCategory v = Cat.S := by
  unfold communityCategory
  simp [not_reaches _ v.rS ha, not_reaches _ v.rS hb]

/-- Three regular keys for another category move an unprotected segment there, when nobody of
    the community voted for the category it has and no other category has more. -/
theorem three_regulars_recategorize (v : CatVotes) (hp : v.prot = false) (hs : v.lockS = false)
    (hl : v.lockA = false) (ha : v.rA = 3) (h0 : v.rS = 0) (hb : v.rB ≤ 3) :
    communityCategory v = Cat.A := by
  have h1 : reaches v.rA v.rS = true := (reaches_iff _ _).mpr (by omega)
  have h3 : decide (v.rB > v.rA) = false := by simp; omega
  unfold communityCategory
  simp [hp, hs, hl, h1, h3]

/-- A protected segment keeps the category rule set 8 gives it, however many vote otherwise. -/
theorem protected_category_stands (v : CatVotes) (h : v.prot = true) : communityCategory v = Cat.S := by
  unfold communityCategory
  simp [h]

/-- The community moves nothing out of a category that is locked for the video. -/
theorem nothing_out_of_a_locked_category (v : CatVotes) (h : v.lockS = true) :
    communityCategory v = Cat.S := by
  unfold communityCategory
  simp [h]

/-- ... and nothing into one. -/
theorem nothing_into_a_locked_category (v : CatVotes) :
    (communityCategory v = Cat.A → v.lockA = false) ∧ (communityCategory v = Cat.B → v.lockB = false) := by
  unfold communityCategory
  cases v.prot <;> cases v.lockS <;> cases v.lockA <;> cases v.lockB <;>
    cases reaches v.rA v.rS <;> cases reaches v.rB v.rS <;> cases decide (v.rB > v.rA) <;> simp

theorem reaches_mono (r rS : Nat) (h : reaches r (rS + 1) = true) : reaches r rS = true :=
  (reaches_iff _ _).mpr (by have := (reaches_iff _ _).mp h; omega)

/-- One more regular vote for the category a segment has never moves it away. -/
theorem more_for_the_category_never_moves_it (v : CatVotes) (h : communityCategory v = Cat.S) :
    communityCategory { v with rS := v.rS + 1 } = Cat.S := by
  have ma := reaches_mono v.rA v.rS
  have mb := reaches_mono v.rB v.rS
  unfold communityCategory at *
  dsimp only at *
  revert h ma mb
  cases v.prot <;> cases v.lockS <;> cases v.lockA <;> cases v.lockB <;>
    cases reaches v.rA v.rS <;> cases reaches v.rB v.rS <;>
    cases reaches v.rA (v.rS + 1) <;> cases reaches v.rB (v.rS + 1) <;>
    cases decide (v.rB > v.rA) <;> simp

/-- Fewer than three regular keys, voting in any way at all, change nothing about a segment:
    neither whether it is served nor its category. -/
theorem fewer_than_three_regulars_change_nothing (i : Inp9) (v : CatVotes)
    (h : i.regDown + i.regUp + v.rS + v.rA + v.rB ≤ 2) :
    served9 i = served i.base ∧ communityCategory v = Cat.S := by
  refine ⟨?_, two_regulars_do_not_recategorize v (by omega) (by omega)⟩
  unfold served9
  rw [two_regulars_are_not_enough i (by omega)]
  simp

/-! ### What a group of regular keys can do in a day -/

/-- Every removal by the community uses up three votes against: if `ds` lists, segment by
    segment, how many regular keys stand against it, three times the number of segments at 3 or
    more is at most the sum. So `m` regular keys that are each held to `c` votes against a day
    take out at most `m * c / 3` segments a day, and only while they stay regular. -/
theorem removals_cost_votes (ds : List Nat) :
    3 * (ds.filter (fun d => decide (3 ≤ d))).length ≤ ds.sum := by
  induction ds with
  | nil => simp
  | cons d ds ih =>
    by_cases hd : 3 ≤ d
    · simp only [List.filter_cons, hd, decide_true, ite_true, List.length_cons, List.sum_cons]
      omega
    · simp only [List.filter_cons, hd, decide_false, Bool.false_eq_true, ite_false, List.sum_cons]
      omega

/-! ### Together with the units (checked by trying every case in a bounded range) -/

/-- Every case with 3 anchor nodes: genesis votes -1..1, each unit against, silent or for,
    0..6 regular keys against, 0..3 for, each kind of protection or none. -/
def inputs9 : List Inp9 :=
  ([-1, 0, 1] : List Int).flatMap fun base =>
  (vecs [-1000, 0, 1000] 3).flatMap fun us =>
  (List.range 7).flatMap fun d =>
  (List.range 4).flatMap fun u =>
  [(false, false, false), (true, false, false), (false, true, false), (false, false, true)].map
    fun (lk, ta, fu) =>
      { base := { n := 3, cc := 1000, base := base, units := us, crowdNative := 0,
                  crowdBridges := [], locked := lk, selfRemoved := false },
        regDown := d, regUp := u, fullUp := fu, trustedAuthor := ta }

#eval inputs9.length

/-- In all of them: a segment the genesis data left in service goes out of service only if two
    units are against it or three regular keys are; so one anchor node together with two regular
    keys still takes nothing out. -/
theorem out_needs_two_units_or_three_regulars :
    inputs9.all (fun i => served9 i || decide (2 ≤ countNeg i.base.units) || decide (3 ≤ i.regDown)) = true := by
  native_decide

end BsbMesh
