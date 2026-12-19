/-
  BSB-Mesh — which records a node keeps: the order of the checks and what each one means.

  A record a node receives ends in one of four ways (docs/SIGNATURES.md §5, docs/PROTOCOL.md §1
  and §3): *invalid* (the record, as it was handed over, can never be right; a peer that serves
  one is held to account), *duplicate*, *declined* (not kept now, for a reason that lies with
  this node or this moment; never held against anybody), or stored.

  What the rules need from this: nodes that follow the rules must never hold each other to
  account, and what one of them stored must reach all the others.

  Source: src/state.rs (`verify_and_ingest_batch`), checks in the order of the code.
-/
namespace BsbMesh

inductive Outcome | invalid | duplicate | declined | stored
deriving DecidableEq, Repr

/-- What is true of a record as it is handed over, on whichever node it arrives. -/
structure Rec where
  shapeOk : Bool           -- version, ids, encodings and lengths
  tooLarge : Bool          -- canonical form above 4,096 bytes
  hashOk : Bool            -- the content hashes to `event_id`
  council : Bool           -- one of the three `council.*` kinds
  appoint : Bool           -- `council.appoint`
  payloadOk : Bool         -- the payload rules of the binary
  powBase : Bool           -- the network's proof of work
  powSurge : Bool          -- four more bits
  wrongKeyAttached : Bool  -- a key is attached that does not hash to `author`
  sigLenOk : Bool          -- signature length fits the key's suite
  ed25519Ok : Bool
  mldsaOk : Bool

/-- What depends on the node and the moment. -/
structure Local where
  direct : Bool            -- posted at this node's own door (not pulled from a peer)
  have_ : Bool             -- already stored here
  rulesSupported : Bool    -- this binary supports the rules version in force
  future : Bool            -- dated more than 5 minutes ahead of this node's clock
  banned : Bool            -- the author is banned
  switchedOff : Bool       -- the author switched this key off (and the kind is a segment kind)
  serviceHosted : Bool     -- this node hosts the site the record belongs to
  parentKnown : Bool       -- for a vote: the record it votes on is here
  surge : Bool             -- this node is under a surge
  keyKnown : Bool          -- the author's key is attached, in the batch, or stored here
  mldsaPanic : Bool        -- the ML-DSA library failed on it (a fault of the library)
  quotaLeft : Bool         -- the author's daily quota at this node

def firstHit : List (Bool × Outcome) → Outcome
  | [] => .stored
  | (c, o) :: rest => if c then o else firstHit rest

/-- The checks, in order; the first that applies decides. -/
def checks (r : Rec) (l : Local) : List (Bool × Outcome) :=
  [ (!r.shapeOk, .invalid),                               -- 1
    (l.have_, .duplicate),                                -- 2
    (r.tooLarge, .declined),                              -- 3
    (!r.hashOk, .invalid),
    (!l.rulesSupported && !r.council, .declined),         -- 4
    (l.future && !r.appoint, .declined),
    (l.direct && l.banned, .declined),
    (l.direct && l.switchedOff, .declined),
    (!r.payloadOk, .declined),
    (!l.serviceHosted, .declined),
    (l.direct && !l.parentKnown, .declined),
    (!r.powBase, .declined),                              -- 5
    (l.direct && l.surge && !r.powSurge, .declined),
    (r.wrongKeyAttached, .invalid),                       -- 6
    (!l.keyKnown, .declined),
    (!r.sigLenOk, .invalid),
    (!r.ed25519Ok, .invalid),                             -- 7
    (l.mldsaPanic, .declined),                            -- 8
    (!r.mldsaOk, .invalid),
    (l.direct && !l.quotaLeft, .declined) ]               -- 9

def classify (r : Rec) (l : Local) : Outcome := firstHit (checks r l)

/-- A record is sound when it is well-formed, hashes to its id, carries no wrong key and both
    halves of its signature verify. This is about the record alone. -/
def sound (r : Rec) : Bool :=
  r.shapeOk && r.hashOk && !r.wrongKeyAttached && r.sigLenOk && r.ed25519Ok && r.mldsaOk

/-! ### Three facts about "the first check that applies" -/

theorem firstHit_avoids (o : Outcome) (ho : o ≠ .stored) :
    ∀ l : List (Bool × Outcome), (∀ p ∈ l, p.2 = o → p.1 = false) → firstHit l ≠ o
  | [], _ => by
      simp only [firstHit]
      exact fun h => ho h.symm
  | (c, o') :: rest, h => by
      simp only [firstHit]
      cases hc : c with
      | true =>
        simp only [ite_true]
        intro heq
        have := h (c, o') List.mem_cons_self heq
        simp [hc] at this
      | false =>
        simp only [Bool.false_eq_true, ite_false]
        exact firstHit_avoids o ho rest (fun q hq => h q (List.mem_cons_of_mem _ hq))

theorem firstHit_stored_iff : ∀ l : List (Bool × Outcome), (∀ p ∈ l, p.2 ≠ .stored) →
    (firstHit l = .stored ↔ l.all (fun p => !p.1) = true)
  | [], _ => by simp [firstHit]
  | (c, o) :: rest, hne => by
      have ho : o ≠ .stored := hne (c, o) List.mem_cons_self
      have ih := firstHit_stored_iff rest (fun q hq => hne q (List.mem_cons_of_mem _ hq))
      cases c with
      | true => simp [firstHit, ho]
      | false => simp [firstHit, ih]

theorem firstHit_hit (o : Outcome) (ho : o ≠ .stored) :
    ∀ l : List (Bool × Outcome), firstHit l = o → ∃ p, p ∈ l ∧ p.1 = true ∧ p.2 = o
  | [], h => by
      simp only [firstHit] at h
      exact absurd h.symm ho
  | (c, o') :: rest, h => by
      simp only [firstHit] at h
      cases hc : c with
      | true =>
        simp only [hc, ite_true] at h
        exact ⟨(true, o'), List.mem_cons_self, rfl, h⟩
      | false =>
        simp only [hc, Bool.false_eq_true, ite_false] at h
        obtain ⟨p, hp, h1, h2⟩ := firstHit_hit o ho rest h
        exact ⟨p, List.mem_cons_of_mem _ hp, h1, h2⟩

theorem checks_never_say_stored (r : Rec) (l : Local) : ∀ p ∈ checks r l, p.2 ≠ .stored := by
  intro p hp
  simp only [checks, List.mem_cons, List.mem_nil_iff, or_false] at hp
  rcases hp with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl
    | rfl | rfl | rfl | rfl | rfl
  all_goals simp

/-- A record is stored exactly when none of the checks applies. -/
theorem stored_iff (r : Rec) (l : Local) :
    classify r l = .stored ↔ (checks r l).all (fun p => !p.1) = true :=
  firstHit_stored_iff _ (checks_never_say_stored r l)

/-! ### What follows -/

/-- A sound record is never called invalid, on any node, in any state, at any time. -/
theorem sound_is_never_invalid (r : Rec) (l : Local) (h : sound r = true) : classify r l ≠ .invalid := by
  simp only [sound, Bool.and_eq_true, Bool.not_eq_true'] at h
  obtain ⟨⟨⟨⟨⟨h1, h2⟩, h3⟩, h4⟩, h5⟩, h6⟩ := h
  unfold classify
  apply firstHit_avoids _ (by decide)
  intro p hp heq
  simp only [checks, List.mem_cons, List.mem_nil_iff, or_false] at hp
  rcases hp with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl
    | rfl | rfl | rfl | rfl | rfl
  all_goals first | (simp at heq; done) | simp [h1, h2, h3, h4, h5, h6]

/-- Whatever a node stored is sound, and meets the payload rules and the proof of work. -/
theorem stored_is_sound (r : Rec) (l : Local) (h : classify r l = .stored) :
    sound r = true ∧ r.payloadOk = true ∧ r.powBase = true ∧ r.tooLarge = false := by
  have h' := (stored_iff r l).mp h
  simp only [checks, List.all_cons, List.all_nil, Bool.and_true, Bool.and_eq_true,
    Bool.not_eq_true', Bool.not_eq_false'] at h'
  obtain ⟨a1, _, a3, a4, _, _, _, _, a9, _, _, a12, _, a14, _, a16, a17, _, a19, _⟩ := h'
  simp [sound, a1, a3, a4, a9, a12, a14, a16, a17, a19]

/-- THE RESULT: nodes that follow the rules never hold each other to account. What one node
    stored is, on any other node in any state, stored, a duplicate, or declined: never invalid. -/
theorem honest_nodes_never_blame_each_other (r : Rec) (l l' : Local) (h : classify r l = .stored) :
    classify r l' ≠ .invalid :=
  sound_is_never_invalid r l' (stored_is_sound r l h).1

/-- A node's own door only adds checks: what passes at the door would also have been taken from
    a peer by the same node in the same state. -/
theorem the_door_only_adds_checks (r : Rec) (l : Local) (h : classify r { l with direct := true } = .stored) :
    classify r { l with direct := false } = .stored := by
  have h' := (stored_iff r _).mp h
  apply (stored_iff r _).mpr
  simp only [checks, List.all_cons, List.all_nil, Bool.and_true, Bool.and_eq_true,
    Bool.not_eq_true', Bool.not_eq_false', Bool.true_and, Bool.false_and] at h' ⊢
  obtain ⟨a1, a2, a3, a4, a5, a6, _, _, a9, a10, _, a12, _, a14, a15, a16, a17, a18, a19, _⟩ := h'
  simp [a1, a2, a3, a4, a5, a6, a9, a10, a12, a14, a15, a16, a17, a18, a19]

/-- What one node stored, every other node takes from a peer as soon as: it supports the rules
    in force, its clock has caught up with the record's date, it hosts the site, the key comes
    with the record (a serving node always has it), and the verifier does not fail. No ban,
    quota, surge or switched-off key at the receiving node stands in the way. -/
theorem what_is_stored_spreads (r : Rec) (l l' : Local) (h : classify r l = .stored)
    (hd : l'.direct = false) (hh : l'.have_ = false) (hr : l'.rulesSupported = true)
    (hf : l'.future = false) (hs : l'.serviceHosted = true) (hk : l'.keyKnown = true)
    (hp : l'.mldsaPanic = false) : classify r l' = .stored := by
  obtain ⟨hsound, hpay, hpow, hlarge⟩ := stored_is_sound r l h
  simp only [sound, Bool.and_eq_true, Bool.not_eq_true'] at hsound
  obtain ⟨⟨⟨⟨⟨h1, h2⟩, h3⟩, h4⟩, h5⟩, h6⟩ := hsound
  simp [classify, checks, firstHit, h1, h2, h3, h4, h5, h6, hpay, hpow, hlarge, hd, hh, hr, hf, hs, hk, hp]

/-- A record is declined either for a reason every node sees the same way and that says nothing
    about its signature (too large, payload, proof of work), or for a reason that lies with this
    node: its rules version, clock, sites, a missing key, the library failing, or one of the
    checks of its own door. -/
theorem declined_is_local_or_plain (r : Rec) (l : Local) (h : classify r l = .declined) :
    r.tooLarge = true ∨ r.payloadOk = false ∨ r.powBase = false ∨
    l.rulesSupported = false ∨ l.future = true ∨ l.serviceHosted = false ∨ l.keyKnown = false ∨
    l.mldsaPanic = true ∨ l.direct = true := by
  obtain ⟨p, hp, hc, ho⟩ := firstHit_hit .declined (by decide) (checks r l) h
  simp only [checks, List.mem_cons, List.mem_nil_iff, or_false] at hp
  rcases hp with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl
    | rfl | rfl | rfl | rfl | rfl
  all_goals first | (simp at ho; done) | (simp at hc; simp [hc])

/-- An outdated node (its binary does not support the rules in force) keeps taking the three
    council kinds, so it still learns of appointments and resolutions; everything else waits
    (declined, to be fetched again after the upgrade). -/
theorem outdated_node_still_follows_the_council (r : Rec) (l : Local)
    (hr : l.rulesSupported = false) (hc : r.council = false) (h1 : r.shapeOk = true)
    (h2 : l.have_ = false) (h3 : r.tooLarge = false) (h4 : r.hashOk = true) :
    classify r l = .declined := by
  simp [classify, checks, firstHit, hr, hc, h1, h2, h3, h4]

/-- An appointment is not held back by its date: no clock can keep the genesis key out. -/
theorem appointment_ignores_the_clock (r : Rec) (l : Local) (ha : r.appoint = true) :
    classify r { l with future := true } = classify r { l with future := false } := by
  simp [classify, checks, firstHit, ha]

end BsbMesh
