/-
  BSB-Mesh — resolutions of the anchor nodes: ballots, quorum, and what the records bear out.

  The list of anchor nodes changes through resolutions (`council.propose`) and ballots
  (`council.vote`), docs/ANCHORS.md §3.1 and §3.3. WHEN a resolution settles is decided by each
  node with its pinned peers and its own clock (§3.4) and is not a function of the records; this
  file models the part that is: which ballots count, when a resolution has its quorum, and when
  the records "bear out" a step that somebody else reports as decided.

  The first part follows the code of rule set 8 step by step (src/council.rs:
  `ResolutionIndex::new`, `live_ballot`, `is_complete_now`, `is_borne_out_historical`,
  `apply_delta`). The cases at the end of that part were also run against the node itself, with
  the same results. The second part is the change rule set 9 makes, and why.
-/
import BsbMeshRules.Thresholds
namespace BsbMesh

inductive Choice | approve | reject | abstain
deriving DecidableEq, Repr

/-- One `council.vote` record on a resolution. `id` stands for the event id (no two alike). -/
structure Ballot where
  voter : Nat
  rev : Nat
  time : Nat
  id : Nat
  choice : Choice
deriving DecidableEq, Repr

/-- What a `council.propose` record fixes for its ballots. -/
structure Resolution where
  proposer : Nat
  created : Nat
  deadline : Nat    -- created + voting_secs * 1000
deriving DecidableEq, Repr

/-! ### Which ballots of a voter count (rule set 8, as the code does it) -/

/-- The order `(rev, created_at, event_id)`. -/
def Ballot.before (a b : Ballot) : Bool :=
  decide (a.rev < b.rev ∨ (a.rev = b.rev ∧ (a.time < b.time ∨ (a.time = b.time ∧ a.id ≤ b.id))))

def insertB (b : Ballot) : List Ballot → List Ballot
  | [] => [b]
  | x :: xs => if b.before x then b :: x :: xs else x :: insertB b xs

def sortB (l : List Ballot) : List Ballot := l.foldr insertB []

/-- Of several ballots with the same `rev`, the last in that order stands. -/
def dedupRev : List Ballot → List Ballot
  | [] => []
  | [x] => [x]
  | x :: y :: rest => if x.rev = y.rev then dedupRev (y :: rest) else x :: dedupRev (y :: rest)

/-- A ballot dated before the one with the lower `rev` that stands (for the proposer: before the
    proposal) is dropped. -/
def keepMonotone (floor : Nat) : List Ballot → List Ballot
  | [] => []
  | v :: vs => if v.time < floor then keepMonotone floor vs else v :: keepMonotone v.time vs

def normalized (r : Resolution) (bs : List Ballot) (m : Nat) : List Ballot :=
  keepMonotone (if m = r.proposer then r.created else 0)
    (dedupRev (sortB (bs.filter (fun v => v.voter == m && decide (0 < v.rev)))))

def lastOf : List Ballot → Option Ballot
  | [] => none
  | [x] => some x
  | _ :: y :: rest => lastOf (y :: rest)

/-- An approval counts only when dated up to the deadline; a rejection or abstention at any time. -/
def timely (r : Resolution) (v : Ballot) : Bool := v.choice != .approve || decide (v.time ≤ r.deadline)

/-- A member's standing ballot: the last that counts; the proposer approves by proposing. -/
def standingBallot (r : Resolution) (bs : List Ballot) (m : Nat) : Option Choice :=
  match lastOf ((normalized r bs m).filter (timely r)) with
  | some v => some v.choice
  | none => if m = r.proposer then some .approve else none

def approvesNow (r : Resolution) (bs : List Ballot) (m : Nat) : Bool :=
  standingBallot r bs m == some .approve

/-- "Live-complete": enough members of the list hold a standing approval. -/
def completeNow (r : Resolution) (L : List Nat) (bs : List Ballot) : Bool :=
  decide (need L.length ≤ (L.filter (approvesNow r bs)).length)

/-- Replaying the ballots: does member `m` approve at moment `t`? -/
def approvesAt (r : Resolution) (bs : List Ballot) (t : Nat) (m : Nat) : Bool :=
  match lastOf ((normalized r bs m).filter (fun v => decide (v.time ≤ t))) with
  | some v => v.choice == .approve
  | none => m == r.proposer && decide (r.created ≤ t)

def candidateTimes (r : Resolution) (L : List Nat) (bs : List Ballot) : List Nat :=
  (if r.created ≤ r.deadline then [r.created] else []) ++
  L.flatMap (fun m =>
    ((normalized r bs m).filter (fun v => v.choice == .approve && decide (v.time ≤ r.deadline))).map (·.time))

/-- "Historically borne out" in rule set 8: at some moment up to the deadline, enough members
    approved at the same time. -/
def heldSimultaneously (r : Resolution) (L : List Nat) (bs : List Ballot) : Bool :=
  (candidateTimes r L bs).any (fun t => decide (need L.length ≤ (L.filter (approvesAt r bs t)).length))

/-! ### A resolution that passed: four anchor nodes a, b, c, d (0..3), a proposes, b and c approve -/

def r0 : Resolution := { proposer := 0, created := 0, deadline := 604800000 }
def L0 : List Nat := [0, 1, 2, 3]
def passed : List Ballot :=
  [ { voter := 1, rev := 1, time := 1000, id := 1, choice := .approve },
    { voter := 2, rev := 1, time := 2000, id := 2, choice := .approve } ]

example : completeNow r0 L0 passed = true := by decide
example : heldSimultaneously r0 L0 passed = true := by decide

/-- Weeks later c rejects (rev 2, dated then). The step is still borne out. -/
def lateHonest : Ballot := { voter := 2, rev := 2, time := 3456000000, id := 9, choice := .reject }
example : heldSimultaneously r0 L0 (passed ++ [lateHonest]) = true := by decide

/-- The same, dated the instant of c's own approval. -/
def lateSameInstant : Ballot := { voter := 2, rev := 2, time := 2000, id := 9, choice := .reject }
/-- The same `rev` as c's approval, dated 1 ms after it. -/
def lateSameRev : Ballot := { voter := 2, rev := 1, time := 2001, id := 9, choice := .reject }
/-- b rejects, dated between its own approval and the moment the quorum was reached. -/
def lateBetween : Ballot := { voter := 1, rev := 2, time := 1500, id := 9, choice := .reject }
/-- The proposer rejects, dated the instant of the proposal. -/
def lateProposer : Ballot := { voter := 0, rev := 1, time := 0, id := 9, choice := .reject }

/-- FINDING. Each of these four single ballots, signed at any time after the step is final,
    makes the records no longer bear the step out. (A node that already holds the step as final
    keeps it; a node that joins later, or restarts without its chain file, cannot take the step
    from anybody. Seen with the node of v0.1.7.) -/
theorem one_late_ballot_unbears_a_final_step :
    heldSimultaneously r0 L0 (passed ++ [lateSameInstant]) = false ∧
    heldSimultaneously r0 L0 (passed ++ [lateSameRev]) = false ∧
    heldSimultaneously r0 L0 (passed ++ [lateBetween]) = false ∧
    heldSimultaneously r0 L0 (passed ++ [lateProposer]) = false := by decide

/-- Two ballots that do nothing: a rejection dated before the voter's own approval, and one of
    a key that is not a member of the list. -/
example : heldSimultaneously r0 L0
    (passed ++ [{ voter := 2, rev := 2, time := 1500, id := 9, choice := .reject }]) = true := by decide
example : heldSimultaneously r0 L0
    (passed ++ [{ voter := 4, rev := 1, time := 1500, id := 9, choice := .reject }]) = true := by decide

/-- WHY NO REPLAY CAN FIX THIS. `passed ++ [lateBetween]` is, record for record, what an honest
    history leaves behind in which b approved, took the approval back, and c approved afterwards:
    a resolution that never had its quorum. So for ANY check that goes by the records alone: if
    it accepts every resolution that did hold its quorum, and later records can never take its
    acceptance away, then it also accepts a resolution that never held its quorum. One of the two
    promises has to go. -/
theorem no_check_keeps_both_promises (check : List Ballot → Bool)
    (accepts_what_passed : ∀ bs, heldSimultaneously r0 L0 bs = true → check bs = true)
    (later_records_cannot_undo : ∀ bs extra, check bs = true → check (bs ++ extra) = true) :
    ∃ bs, heldSimultaneously r0 L0 bs = false ∧ check bs = true :=
  ⟨passed ++ [lateBetween], by decide,
    later_records_cannot_undo passed [lateBetween] (accepts_what_passed passed (by decide))⟩

/-! ### An approval that comes back after the deadline (rule set 8) -/

def r1 : Resolution := { proposer := 0, created := 0, deadline := 259200000 }   -- 3 days
def day : Nat := 86400000

/-- b and c approve on day 2 (quorum, the notice period starts); on day 4, after the deadline,
    c takes its approval back. -/
def retracted : List Ballot :=
  [ { voter := 1, rev := 1, time := 2 * day, id := 1, choice := .approve },
    { voter := 2, rev := 1, time := 2 * day + 1000, id := 2, choice := .approve },
    { voter := 2, rev := 2, time := 4 * day, id := 3, choice := .reject } ]

/-- An hour later c signs an approval with the same `rev`. It is dated after the deadline, so it
    does not count itself; but it has already displaced the rejection. -/
def lateApproval : Ballot := { voter := 2, rev := 2, time := 4 * day + 3600000, id := 4, choice := .approve }

example : completeNow r1 L0 retracted = false := by decide

/-- FINDING. "New approvals are only accepted up to the deadline" does not hold in rule set 8:
    after it c's standing ballot is "approve" again and the resolution has its quorum back. (A
    node that saw the rejection first raises an alarm and does not restart the notice period; a
    node that receives both records together never notices and keeps the old notice period
    running. Seen with the node of v0.1.7.) -/
theorem an_approval_comes_back_after_the_deadline :
    standingBallot r1 (retracted ++ [lateApproval]) 2 = some .approve ∧
    completeNow r1 L0 (retracted ++ [lateApproval]) = true := by decide

/-! ### Rule set 9: ballots -/

/-- Rule set 9 drops an approval dated after the deadline BEFORE anything else, so it displaces
    nothing. -/
def normalized9 (r : Resolution) (bs : List Ballot) (m : Nat) : List Ballot :=
  normalized r (bs.filter (timely r)) m

def standingBallot9 (r : Resolution) (bs : List Ballot) (m : Nat) : Option Choice :=
  match lastOf (normalized9 r bs m) with
  | some v => some v.choice
  | none => if m = r.proposer then some .approve else none

def approvesNow9 (r : Resolution) (bs : List Ballot) (m : Nat) : Bool :=
  standingBallot9 r bs m == some .approve

def completeNow9 (r : Resolution) (L : List Nat) (bs : List Ballot) : Bool :=
  decide (need L.length ≤ (L.filter (approvesNow9 r bs)).length)

/-- An approval dated after the deadline changes no voter's ballots, wherever it arrives. -/
theorem late_approval_changes_nothing (r : Resolution) (bs₁ bs₂ : List Ballot) (v : Ballot) (m : Nat)
    (hc : v.choice = .approve) (ht : r.deadline < v.time) :
    normalized9 r (bs₁ ++ v :: bs₂) m = normalized9 r (bs₁ ++ bs₂) m := by
  have hv : timely r v = false := by
    unfold timely
    have : ¬ v.time ≤ r.deadline := by omega
    simp [hc, this]
  unfold normalized9
  simp [List.filter_append, hv]

example : standingBallot9 r1 (retracted ++ [lateApproval]) 2 = some .reject := by decide
example : completeNow9 r1 L0 (retracted ++ [lateApproval]) = false := by decide

/-! ### What bears out a step somebody else reports

  (The names end in `9` because this came with rule set 9. The node uses this test for every
  step, whichever rules were in force when the step was decided: see
  `what_was_complete_under_rules8_is_borne_out` below.) -/

/-- A member backed a resolution if it proposed it, or signed an approval of it dated up to the
    deadline, whatever it signed afterwards. -/
def everApproved (r : Resolution) (bs : List Ballot) (m : Nat) : Bool :=
  m == r.proposer ||
    bs.any (fun v => v.voter == m && v.choice == .approve && decide (v.time ≤ r.deadline) && decide (0 < v.rev))

/-- Rule set 9: the records bear out a step when enough members of the list at that step backed
    the resolution. (Whether it had its quorum at one moment, and for the whole notice period,
    was judged by the nodes that were there; the records can no longer tell, see above.) -/
def borneOut9 (r : Resolution) (L : List Nat) (bs : List Ballot) : Bool :=
  decide (need L.length ≤ (L.filter (everApproved r bs)).length)

theorem filter_length_mono {α : Type} (p q : α → Bool) (h : ∀ x, p x = true → q x = true) :
    ∀ l : List α, (l.filter p).length ≤ (l.filter q).length
  | [] => by simp
  | x :: xs => by
      have ih := filter_length_mono p q h xs
      cases hp : p x with
      | false =>
        cases hq : q x <;> simp [hp, hq] <;> omega
      | true =>
        have hq := h x hp
        simp [hp, hq]
        omega

theorem everApproved_mono (r : Resolution) (bs bs' : List Ballot) (m : Nat)
    (hsub : ∀ v, v ∈ bs → v ∈ bs') (h : everApproved r bs m = true) : everApproved r bs' m = true := by
  unfold everApproved at *
  simp only [Bool.or_eq_true, List.any_eq_true] at *
  rcases h with h | ⟨v, hv, hp⟩
  · exact Or.inl h
  · exact Or.inr ⟨v, hsub v hv, hp⟩

/-- THE RESULT. Under rule set 9 no record that arrives later, signed by whomever and dated
    however, takes away that a step is borne out. -/
theorem later_records_cannot_unbear (r : Resolution) (L : List Nat) (bs bs' : List Ballot)
    (hsub : ∀ v, v ∈ bs → v ∈ bs') (h : borneOut9 r L bs = true) : borneOut9 r L bs' = true := by
  unfold borneOut9 at *
  simp only [decide_eq_true_eq] at *
  have := filter_length_mono (everApproved r bs) (everApproved r bs')
    (fun m hm => everApproved_mono r bs bs' m hsub hm) L
  omega

theorem lastOf_mem : ∀ (l : List Ballot) (v : Ballot), lastOf l = some v → v ∈ l
  | [], v, h => by simp [lastOf] at h
  | [x], v, h => by
      simp only [lastOf, Option.some.injEq] at h
      simp [h]
  | x :: y :: rest, v, h => by
      simp only [lastOf] at h
      exact List.mem_cons_of_mem _ (lastOf_mem (y :: rest) v h)

theorem mem_dedupRev : ∀ (l : List Ballot) (v : Ballot), v ∈ dedupRev l → v ∈ l
  | [], v, h => by simp [dedupRev] at h
  | [x], v, h => by simpa [dedupRev] using h
  | x :: y :: rest, v, h => by
      simp only [dedupRev] at h
      split at h
      · exact List.mem_cons_of_mem _ (mem_dedupRev (y :: rest) v h)
      · rcases List.mem_cons.mp h with rfl | h'
        · exact List.mem_cons_self
        · exact List.mem_cons_of_mem _ (mem_dedupRev (y :: rest) v h')

theorem mem_keepMonotone : ∀ (l : List Ballot) (f : Nat) (v : Ballot), v ∈ keepMonotone f l → v ∈ l
  | [], f, v, h => by simp [keepMonotone] at h
  | x :: xs, f, v, h => by
      simp only [keepMonotone] at h
      split at h
      · exact List.mem_cons_of_mem _ (mem_keepMonotone xs f v h)
      · rcases List.mem_cons.mp h with rfl | h'
        · exact List.mem_cons_self
        · exact List.mem_cons_of_mem _ (mem_keepMonotone xs _ v h')

theorem mem_insertB (b x : Ballot) : ∀ (l : List Ballot), x ∈ insertB b l → x = b ∨ x ∈ l
  | [], h => by
      simp only [insertB, List.mem_singleton] at h
      exact Or.inl h
  | y :: ys, h => by
      simp only [insertB] at h
      split at h
      · rcases List.mem_cons.mp h with rfl | h'
        · exact Or.inl rfl
        · exact Or.inr h'
      · rcases List.mem_cons.mp h with rfl | h'
        · exact Or.inr List.mem_cons_self
        · rcases mem_insertB b x ys h' with e | e
          · exact Or.inl e
          · exact Or.inr (List.mem_cons_of_mem _ e)

theorem mem_sortB (x : Ballot) : ∀ (l : List Ballot), x ∈ sortB l → x ∈ l
  | [], h => by simp [sortB] at h
  | y :: ys, h => by
      have h' : x ∈ insertB y (sortB ys) := by simpa [sortB] using h
      rcases mem_insertB y x _ h' with rfl | e
      · exact List.mem_cons_self
      · exact List.mem_cons_of_mem _ (mem_sortB x ys e)

/-- Every ballot that counts for a voter is a record the node holds, signed by that voter. -/
theorem normalized_mem (r : Resolution) (bs : List Ballot) (m : Nat) (v : Ballot)
    (h : v ∈ normalized r bs m) : v ∈ bs ∧ v.voter = m ∧ 0 < v.rev := by
  unfold normalized at h
  have h3 := mem_sortB _ _ (mem_dedupRev _ _ (mem_keepMonotone _ _ _ h))
  simpa [List.mem_filter] using h3

theorem approves9_ever (r : Resolution) (bs : List Ballot) (m : Nat)
    (h : approvesNow9 r bs m = true) : everApproved r bs m = true := by
  unfold approvesNow9 standingBallot9 at h
  unfold everApproved
  simp only [Bool.or_eq_true, List.any_eq_true]
  cases hl : lastOf (normalized9 r bs m) with
  | none =>
    simp only [hl] at h
    by_cases hp : m = r.proposer
    · exact Or.inl (by simp [hp])
    · simp [hp] at h
  | some v =>
    simp only [hl] at h
    have hv := lastOf_mem _ _ hl
    unfold normalized9 at hv
    obtain ⟨hin, hvoter, hrev⟩ := normalized_mem _ _ _ _ hv
    obtain ⟨hbs, htimely⟩ := List.mem_filter.mp hin
    have hc : v.choice = Choice.approve := by simpa using h
    refine Or.inr ⟨v, hbs, ?_⟩
    unfold timely at htimely
    simp [hc] at htimely
    simp [hvoter, hc, hrev, htimely]

/-- Whatever a node decided because the resolution had its quorum is borne out, on every node
    that holds the same records or more, for good. -/
theorem what_was_complete_stays_borne_out (r : Resolution) (L : List Nat) (bs bs' : List Ballot)
    (hsub : ∀ v, v ∈ bs → v ∈ bs') (h : completeNow9 r L bs = true) : borneOut9 r L bs' = true := by
  apply later_records_cannot_unbear r L bs bs' hsub
  unfold completeNow9 at h
  unfold borneOut9
  simp only [decide_eq_true_eq] at *
  have := filter_length_mono (approvesNow9 r bs) (everApproved r bs) (approves9_ever r bs) L
  omega

theorem approves8_ever (r : Resolution) (bs : List Ballot) (m : Nat)
    (h : approvesNow r bs m = true) : everApproved r bs m = true := by
  unfold approvesNow standingBallot at h
  unfold everApproved
  simp only [Bool.or_eq_true, List.any_eq_true]
  cases hl : lastOf ((normalized r bs m).filter (timely r)) with
  | none =>
    simp only [hl] at h
    by_cases hp : m = r.proposer
    · exact Or.inl (by simp [hp])
    · simp [hp] at h
  | some v =>
    simp only [hl] at h
    obtain ⟨hn, htimely⟩ := List.mem_filter.mp (lastOf_mem _ _ hl)
    obtain ⟨hbs, hvoter, hrev⟩ := normalized_mem _ _ _ _ hn
    have hc : v.choice = Choice.approve := by simpa using h
    refine Or.inr ⟨v, hbs, ?_⟩
    unfold timely at htimely
    simp [hc] at htimely
    simp [hvoter, hc, hrev, htimely]

/-- The same holds for what was decided while rule set 8 was in force. So the new test can be
    used for every step of a history, whichever rules applied when the step was decided: a node
    that joins after the upgrade checks old steps and new ones alike. -/
theorem what_was_complete_under_rules8_is_borne_out (r : Resolution) (L : List Nat) (bs bs' : List Ballot)
    (hsub : ∀ v, v ∈ bs → v ∈ bs') (h : completeNow r L bs = true) : borneOut9 r L bs' = true := by
  apply later_records_cannot_unbear r L bs bs' hsub
  unfold completeNow at h
  unfold borneOut9
  simp only [decide_eq_true_eq] at *
  have := filter_length_mono (approvesNow r bs) (everApproved r bs) (approves8_ever r bs) L
  omega

/-- The four ballots of the finding do nothing under rule set 9. -/
example : borneOut9 r0 L0 (passed ++ [lateSameInstant]) = true ∧
    borneOut9 r0 L0 (passed ++ [lateSameRev]) = true ∧
    borneOut9 r0 L0 (passed ++ [lateBetween]) = true ∧
    borneOut9 r0 L0 (passed ++ [lateProposer]) = true := by decide

/-- What rule set 9 still refuses: a step fewer members ever backed than the quorum. Nobody,
    pinned peers included, can make a node take a list the members did not sign. -/
theorem not_borne_out_without_signatures (r : Resolution) (L : List Nat) (bs : List Ballot)
    (h : (L.filter (everApproved r bs)).length < need L.length) : borneOut9 r L bs = false := by
  unfold borneOut9
  simp only [decide_eq_false_iff_not]
  omega

/-! ### The list never becomes empty -/

/-- `apply_delta`: remove, then add; refused when nothing is left, when more than 32 are, or
    when nothing changes. -/
def applyDelta (L add remove : List Nat) : Option (List Nat) :=
  let next := (L.filter (fun k => !remove.contains k)) ++ add.filter (fun k => !L.contains k || remove.contains k)
  if next.isEmpty || decide (32 < next.length) || (next.all L.contains && L.all next.contains) then none
  else some next

theorem list_never_empty (L add remove next : List Nat) (h : applyDelta L add remove = some next) :
    next ≠ [] ∧ next.length ≤ 32 := by
  unfold applyDelta at h
  simp only at h
  split at h
  · cases h
  · rename_i hc
    simp only [Bool.or_eq_true, not_or, Bool.not_eq_true, decide_eq_false_iff_not, Nat.not_lt] at hc
    cases h
    refine ⟨?_, hc.1.2⟩
    intro he
    have h1 := hc.1.1
    rw [he] at h1
    simp at h1

/-- The only anchor node cannot resign. -/
example : applyDelta [7] [] [7] = none := by decide

/-- Two anchor nodes that both resign: whichever settles first, the other one's resignation no
    longer applies. -/
example : applyDelta [7, 8] [] [7] = some [8] ∧ applyDelta [8] [] [8] = none := by decide
example : applyDelta [7, 8] [] [8] = some [7] ∧ applyDelta [7] [] [7] = none := by decide

/-! ### Two outcomes for one step -/

/-- Pinned peers: two different outcomes cannot both be reported by more than half of them, so
    a node is never told two things by "more than half of its pinned peers". -/
theorem two_reports_share_a_peer (total a b : Nat) (ha : total < 2 * a) (hb : total < 2 * b) :
    total < a + b := by omega

/-- A resolution that has its quorum cannot be stopped by the others: fewer than
    `n - need n + 1` members rejecting leave the quorum reachable. And once that many reject,
    it is out of reach until one of them changes its ballot. -/
theorem rejection_threshold (n rejects : Nat) (hn : 1 ≤ n) (h : n - rejects < need n) :
    n - need n + 1 ≤ rejects := by
  have := need_le n hn
  omega

end BsbMesh
