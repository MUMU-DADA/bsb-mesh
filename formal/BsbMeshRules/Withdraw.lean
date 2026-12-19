/-
  BSB-Mesh rule set 8 — layer 4b: who counts as "the submitter" of a segment.

  A submitter's own downvote withdraws their segment whatever the units say (Tally: `self_removal`).
  So the question "can one anchor node alone take a segment out of service" also depends on who
  can speak as the submitter.

  Sources (repository at v0.1.7):
    docs/ANCHORS.md §4.3 last paragraph, §4.5
    src/db/repo.rs:1282-1304 (`is_same_identity`)
-/
import BsbMeshRules.Tally
namespace BsbMesh

/-- Who a submission or a vote is from, as the records show it. -/
inductive Ident where
  | native (key : Nat)                    -- signed by the person's own key
  | bridged (bridge : Nat) (legacy : Nat) -- a bridge says: this is legacy user `legacy`
  | genesis (legacy : Nat)                -- a segment of the genesis data, by legacy user `legacy`
deriving DecidableEq, Repr

/-- `is_same_identity` of the code. `single` = the network has exactly one anchor node;
    `vouched b` = bridge b belongs to the unit of an anchor node. -/
def sameIdentity (single : Bool) (vouched : Nat → Bool) (submitter voter : Ident) : Bool :=
  match submitter, voter with
  | .native a, .native b => a == b
  | .bridged b1 l1, .bridged b2 l2 => l1 == l2 && (b1 == b2 || (single && vouched b1 && vouched b2))
  | .genesis l1, .bridged b2 l2 => l1 == l2 && single && vouched b2
  | _, _ => false

/-- What a bridge key can sign: a vote in the name of ANY legacy user, through itself.
    (It cannot sign as a native key that is not its own.) -/
def bridgeCanSpeakAs (bridge : Nat) (voter : Ident) : Bool :=
  match voter with
  | .bridged b _ => b == bridge
  | .native k => k == bridge
  | .genesis _ => false

/-- With several anchor nodes, nobody can speak as the submitter of a genesis segment:
    such a segment cannot be withdrawn at all, by anybody. -/
theorem genesis_segment_cannot_be_withdrawn (vouched : Nat → Bool) (l : Nat) (voter : Ident) :
    sameIdentity false vouched (.genesis l) voter = false := by
  cases voter <;> simp [sameIdentity]

/-- A segment submitted with a person's own key can be withdrawn with that key only. -/
theorem native_segment_only_own_key (single : Bool) (vouched : Nat → Bool) (k : Nat) (voter : Ident)
    (h : sameIdentity single vouched (.native k) voter = true) : voter = .native k := by
  cases voter <;> simp_all [sameIdentity]

/-- A bridge can never withdraw a segment that came in through ANOTHER bridge
    (with several anchor nodes). -/
theorem other_bridge_cannot_withdraw (vouched : Nat → Bool) (b1 l1 b2 : Nat) (voter : Ident)
    (hne : b1 ≠ b2) (hv : bridgeCanSpeakAs b2 voter = true) :
    sameIdentity false vouched (.bridged b1 l1) voter = false := by
  cases voter <;> simp_all [sameIdentity, bridgeCanSpeakAs]

/-- THE EXCEPTION to "no single anchor node takes a segment out of service":
    the bridge a segment came in through can speak as its submitter, so the anchor node that
    owns that bridge can withdraw the segment alone, however many units are for it. -/
theorem own_bridge_can_withdraw (single : Bool) (vouched : Nat → Bool) (b l : Nat) :
    bridgeCanSpeakAs b (.bridged b l) = true ∧
    sameIdentity single vouched (.bridged b l) (.bridged b l) = true := by
  simp [sameIdentity, bridgeCanSpeakAs]

/-- ... and the score then is out of service even with every unit voting for the segment
    (3 anchor nodes, all three units at their limit in favour, not locked). -/
example : served { n := 3, cc := 1000, base := 0, units := [2000, 2000, 2000], crowdNative := 1000,
                   crowdBridges := [], locked := false, selfRemoved := true } = false := by
  native_decide

end BsbMesh
