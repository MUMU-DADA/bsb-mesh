/-
  BSB-Mesh — the other signed records: statistics, node census, display names, statements.

  None of these enters votes, the anchor list or bans. What the rules ask of them is that all
  nodes that hold the same records show the same thing, and that what one anchor node can claim
  is bounded.

  Each of them keeps, per key, the newest record by the same kind of order:

    record                         kept per                          newest by
    `SignedStatsRollup`            (site, day, node)                 (rev, updated_at, rollup_hash)
    `SignedNodeCensusRollup`       (day, anchor node)                (rev, updated_at, rollup_hash)
    `SignedDisplayProfile`         (subject, signer)                 (rev, updated_at, profile_hash)
    `SignedStatement`              (kind, signer)                    (rev, updated_at, hash)

  Sources: docs/PROTOCOL.md §4, §6, §7, §8; docs/ANCHORS.md §4.4.
-/
import BsbMeshRules.Convergence
namespace BsbMesh

/-- For all four: which record is kept does not depend on the order of arrival, nor on how
    often a record was received. (`VKey` is `(rev, time, id)`; the hash takes the place of the
    id.) -/
theorem kept_record_is_order_free (a : VKey) (xs : List VKey) (b : VKey) (ys : List VKey)
    (hxy : ∀ z, z ∈ a :: xs → z ∈ b :: ys) (hyx : ∀ z, z ∈ b :: ys → z ∈ a :: xs) :
    keepNewest VKey.newer a xs = keepNewest VKey.newer b ys :=
  standing_vote_is_order_free a xs b ys hxy hyx

/-- Receiving a record again, or an older one, changes nothing. -/
theorem replay_is_a_no_op (kept old : VKey) (h : VKey.newer old kept = false) :
    keepNewest VKey.newer kept [old] = kept := by
  simp [keepNewest, h]

/-! ### Statistics: what an anchor node can claim -/

/-- At most this many skips per anchor node, site and day; a report above it is refused whole. -/
def NODE_DAY_CAP : Nat := 500000

def counted (report : Nat) : Nat := if report ≤ NODE_DAY_CAP then report else 0

/-- The total of a day: the reports in force of the anchor nodes, one each. -/
def dayTotal (reports : List Nat) : Nat := (reports.map counted).sum

/-- A day's total is at most 500,000 per anchor node, whatever they report. -/
theorem day_total_bounded (reports : List Nat) : dayTotal reports ≤ NODE_DAY_CAP * reports.length := by
  induction reports with
  | nil => simp [dayTotal]
  | cons r rs ih =>
    simp only [dayTotal, List.map_cons, List.sum_cons, List.length_cons] at *
    have : counted r ≤ NODE_DAY_CAP := by
      unfold counted; split <;> simp_all [NODE_DAY_CAP]
    simp only [NODE_DAY_CAP] at *
    omega

/-- A node that stops being an anchor node takes exactly its own numbers with it. -/
theorem removal_takes_its_own_numbers (r : Nat) (others : List Nat) :
    dayTotal (r :: others) = counted r + dayTotal others := by
  simp [dayTotal]

/-- The days a report can be about: from 7 days before its own date to 1 day after, and never
    before 2025-01-01. Its own date is only bounded from above (the receiver's clock), so an
    anchor node can still sign for any day since 2025-01-01: the bound on what one anchor node
    can claim is 500,000 per site for each such day, and it all goes when the node is removed. -/
def dateAllowed (statDay updatedDay today firstDay : Nat) : Bool :=
  decide (firstDay ≤ statDay ∧ updatedDay ≤ statDay + 7 ∧ statDay ≤ updatedDay + 1 ∧
          updatedDay ≤ today ∧ statDay ≤ today + 1)

theorem any_past_day_can_still_be_signed (statDay today firstDay : Nat)
    (h1 : firstDay ≤ statDay) (h2 : statDay ≤ today) :
    dateAllowed statDay statDay today firstDay = true := by
  simp only [dateAllowed, decide_eq_true_eq]; omega

theorem no_day_before_the_first (statDay updatedDay today firstDay : Nat)
    (h : dateAllowed statDay updatedDay today firstDay = true) : firstDay ≤ statDay := by
  simp only [dateAllowed, decide_eq_true_eq] at h; omega

/-! ### Display names of legacy users: which row is shown -/

/-- A stored name for a legacy user, one per signer (a bridge). -/
structure NameRow where
  trusted : Bool   -- the signer is an anchor node's key or a bridge of a unit, and not banned
  key : VKey       -- (rev, updated_at, profile_hash)
  signer : Nat
deriving DecidableEq, Repr

/-- Rows are ranked by `(trusted, rev, updated_at, profile_hash, signer)`. -/
def NameRow.above (a b : NameRow) : Bool :=
  (a.trusted && !b.trusted) ||
    (a.trusted == b.trusted && (VKey.newer a.key b.key || (a.key == b.key && decide (a.signer > b.signer))))

/-- A name signed by a bridge no anchor node answers for is never shown in place of one signed
    by a bridge of a unit, whatever its revision. -/
theorem untrusted_never_above_trusted (a b : NameRow) (ha : a.trusted = false) (hb : b.trusted = true) :
    a.above b = false := by
  simp [NameRow.above, ha, hb]

/-- Among the bridges of units the highest `(rev, updated_at)` is shown: ANY one of them can set
    the name of any legacy user, and any other can set it back with a later date. (The documents
    say so: a legacy identity is proven to a bridge, not to the network. It is presentation
    only; a bridge that misuses it is banned by more than half of the anchor nodes, and its rows
    are ignored from then on.) -/
theorem one_trusted_bridge_sets_a_name (mine theirs : NameRow) (hm : mine.trusted = true)
    (hr : theirs.key.rev < mine.key.rev) : mine.above theirs = true := by
  simp only [NameRow.above, VKey.newer, hm]
  cases theirs.trusted <;> simp <;> omega

end BsbMesh
