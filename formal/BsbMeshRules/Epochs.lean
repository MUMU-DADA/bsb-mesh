/-
  BSB-Mesh — epochs: appointments by the genesis key.

  An appointment (`council.appoint`) names the complete list of anchor nodes and starts an epoch
  (docs/ANCHORS.md §3.1, §3.2, §5). A parent appointment is signed by the genesis keys; where it
  names child keys, those can sign child appointments under it (`sub_epoch >= 1`). Which
  appointment is in force is a function of the records: the complete parent appointment with the
  highest epoch number, then the complete child appointment under it with the highest sub-epoch.

  Sources: src/council.rs (`epoch_start`, and the first part of `ChainState::advance`).
-/
import BsbMeshRules.Convergence
namespace BsbMesh

/-- A complete appointment (enough keys signed the same content). `list` stands for the anchor
    list it names and `rest` for the other fields the signers agree on (rules version, child
    keys, threshold): the code compares the list first and then the rest. -/
structure Appointment where
  epoch : Nat
  list : Nat
  rest : Nat
deriving DecidableEq, Repr

/-- The highest epoch number wins; inside one epoch number the smaller content. -/
def Appointment.wins (a b : Appointment) : Bool :=
  decide (a.epoch > b.epoch ∨ (a.epoch = b.epoch ∧ (a.list < b.list ∨ (a.list = b.list ∧ a.rest < b.rest))))

theorem appointment_strict_total : StrictTotal Appointment.wins where
  irrefl := by intro a; simp [Appointment.wins]
  trans := by
    intro a b c hab hbc
    simp only [Appointment.wins, decide_eq_true_eq] at *
    omega
  total := by
    intro a b hne
    simp only [Appointment.wins, decide_eq_true_eq]
    have : a.epoch ≠ b.epoch ∨ a.list ≠ b.list ∨ a.rest ≠ b.rest := by
      cases a; cases b; simp only [ne_eq, Appointment.mk.injEq] at hne ⊢; omega
    omega

/-- What the records name: the winner among the complete appointments a node holds. -/
def named (a : Appointment) (rest : List Appointment) : Appointment := keepNewest Appointment.wins a rest

/-- The appointment the records name does not depend on the order in which they arrived. -/
theorem named_is_order_free (a : Appointment) (xs : List Appointment) (b : Appointment) (ys : List Appointment)
    (hxy : ∀ z, z ∈ a :: xs → z ∈ b :: ys) (hyx : ∀ z, z ∈ b :: ys → z ∈ a :: xs) :
    named a xs = named b ys :=
  newest_is_order_free appointment_strict_total a xs b ys hxy hyx

/-- No appointment a node holds has a higher epoch number than the one in force. So one parent
    appointment with the next number overrides whatever was signed under the number before it:
    child appointments count only under the parent in force, however high their sub-epoch. -/
theorem highest_epoch_is_in_force (a : Appointment) (xs : List Appointment) :
    ∀ p, p ∈ a :: xs → p.epoch ≤ (named a xs).epoch := by
  intro p hp
  have hmax := keepNewest_max appointment_strict_total a xs
  have h : Appointment.wins p (named a xs) = false := by
    rcases List.mem_cons.mp hp with rfl | hp'
    · exact hmax.1
    · exact hmax.2 p hp'
  simp only [Appointment.wins, decide_eq_false_iff_not] at h
  omega

/-! ### Two appointments with the same epoch number -/

/-- Rule set 8, what a node does when the records name another appointment than the one it
    holds (src/council.rs, `advance`): it takes the other one when its epoch number is higher,
    or when the number is the same and its LIST is smaller. -/
def follow8 (held start : Appointment) : Appointment :=
  if start.epoch > held.epoch ∨ (start.epoch = held.epoch ∧ start ≠ held ∧ start.list < held.list)
  then start else held

/-- What the node does now (it came with rule set 9, and holds in every epoch): with the same
    number it takes the other one whenever the content is smaller, by the same comparison the
    records are judged by. -/
def follow9 (held start : Appointment) : Appointment :=
  if start.wins held then start else held

/-- A node that receives appointments one by one, starting from the network definition
    (epoch 0): after each arrival it compares what the records now name with what it holds. -/
def arrive (follow : Appointment → Appointment → Appointment) (held : Appointment)
    (seen : List Appointment) : List Appointment → Appointment
  | [] => held
  | x :: rest =>
      let start := named x seen
      arrive follow (follow held start) (x :: seen) rest

def definition0 : Appointment := { epoch := 0, list := 0, rest := 0 }

/-- The genesis key signs epoch 1 twice for the same list: once with the rules raised (or with
    child keys), once without. -/
def appA : Appointment := { epoch := 1, list := 5, rest := 9 }
def appB : Appointment := { epoch := 1, list := 5, rest := 8 }

/-- FINDING. Under rule set 8 the node that received A first keeps A; every other node holds B.
    They disagree for the rest of the epoch about the rules in force, and do not count each
    other's reports. (Seen with the node of v0.1.7. It takes the genesis key signing one epoch
    number twice with different content; nobody else can cause it.) -/
theorem same_number_twice_depends_on_arrival :
    arrive follow8 definition0 [] [appA, appB] = appA ∧
    arrive follow8 definition0 [] [appB, appA] = appB := by decide

def insertAt {α : Type} (x : α) : List α → List (List α)
  | [] => [[x]]
  | y :: ys => (x :: y :: ys) :: (insertAt x ys).map (y :: ·)

def allOrders {α : Type} : List α → List (List α)
  | [] => [[]]
  | x :: xs => (allOrders xs).flatMap (insertAt x)

/-- Every set of up to 4 different appointments with epoch numbers 1..2, lists 1..2 and two
    values of the rest. -/
def appointmentSets : List (List Appointment) :=
  let all : List Appointment :=
    [1, 2].flatMap fun e => [1, 2].flatMap fun l => [1, 2].map fun r => { epoch := e, list := l, rest := r }
  (List.range (2 ^ all.length)).filterMap fun code =>
    let s := (List.range all.length).filterMap fun i => if (code / 2 ^ i) % 2 == 1 then all[i]? else none
    if s.length ≥ 1 ∧ s.length ≤ 4 then some s else none

#eval appointmentSets.length

/-- With that, in every order of arrival of every one of these sets, the node ends with the
    appointment the records name. -/
theorem follow9_ends_with_what_the_records_name :
    appointmentSets.all (fun s =>
      match s with
      | [] => true
      | a :: rest => (allOrders s).all (fun o => arrive follow9 definition0 [] o == named a rest)) = true := by
  native_decide

/-- Under rule set 8 that fails for some of them. -/
theorem follow8_does_not :
    appointmentSets.any (fun s =>
      match s with
      | [] => false
      | a :: rest => (allOrders s).any (fun o => arrive follow8 definition0 [] o != named a rest)) = true := by
  native_decide

/-! ### The rules version of an appointment -/

/-- The rules version an appointment puts in force (src/council.rs `epoch_start`): the one it
    names, and the base version of the network definition when it names none. -/
def appointedVersion (base : Nat) (namedVersion : Option Nat) : Nat :=
  match namedVersion with
  | some v => max v base
  | none => base

/-- FINDING. An appointment starts the epoch from its own version, not from the version in force:
    after the anchor nodes raised the rules to 9 by resolution, an emergency appointment that does
    not name a version puts rule set 8 back in force. (Read in the code; the tool should fill in
    the version in force, and refuse a lower one unless told so.) -/
theorem appointment_without_version_resets_the_rules (inForce : Nat) (h : 8 < inForce) :
    appointedVersion 8 none < inForce := by
  unfold appointedVersion; omega

/-- A child appointment keeps or raises the version of its PARENT appointment (it is ignored
    otherwise); like a parent appointment it does not look at what resolutions enacted since. -/
def childVersion (parent : Nat) (namedVersion : Option Nat) : Option Nat :=
  match namedVersion with
  | some v => if v < parent then none else some v
  | none => some parent

theorem child_never_below_its_parent (parent : Nat) (nv : Option Nat) (v : Nat)
    (h : childVersion parent nv = some v) : parent ≤ v := by
  unfold childVersion at h
  split at h
  · split at h
    · cases h
    · cases h; omega
  · cases h; omega

end BsbMesh
