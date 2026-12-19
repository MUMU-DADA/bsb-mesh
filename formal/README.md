# A formal model of the BSB-Mesh rules (Lean 4)

[中文](README.zh-CN.md)

This directory holds a model of the network's rules written in [Lean 4](https://lean-lang.org/),
a language in which statements about a definition are checked by the machine. The rules are
written down as precise definitions, the properties the rules are meant to have are written down
as theorems, and Lean accepts the build only if every one of them holds.

It is here for two reasons: so that anybody can check for themselves that the rules do what the
documents say, and so that a change of the rules can be tried against these properties before it
is written into the node.

**Reference:** rule sets 8 and 9 as the node implements them (rule set 9 from the version after
v0.1.7). Where the two differ, the file holds both versions side by side and the names end in
`8` and `9`. Each file names the sections of the documents and the places in `src/` it follows.

## What is modelled

| File | Rules | Sources |
|---|---|---|
| `Thresholds.lean` | Every threshold: "more than half", the council quorum, the units needed, the unit cap, the crowd cap, the starting score of a category | `docs/ANCHORS.md` §3.3, §4, §4.3; `src/council.rs`, `src/trust.rs` |
| `Tally.lean` | From the votes on a segment to "is it served": unit sums and their limit, the crowd, the service line, a submitter's withdrawal, locked segments, the stored whole number of votes | `docs/ANCHORS.md` §4.3; `src/db/repo.rs` (`materialize_one_segment`) |
| `Identity.lean` | How many voters one legacy user counts as when they vote at several anchor nodes (rule sets 8 and 9) | `docs/ANCHORS.md` §4.2, §4.3; `src/db/repo.rs` |
| `Withdraw.lean` | Who counts as "the submitter" of a segment | `docs/ANCHORS.md` §4.3, §4.5; `src/db/repo.rs` (`is_same_identity`) |
| `Statements.lean` | Statements of anchor nodes (more than half), whom they cannot reach, units and their size, what a change of the anchor list does to standing decisions, quorum and resignation | `docs/ANCHORS.md` §3.3, §3.7, §4.1, §4.2; `src/trust.rs` (`compile`) |
| `Convergence.lean` | The same records give the same result in whatever order they arrive | `docs/ANCHORS.md` §1; `src/db/repo.rs`, `src/trust.rs` |
| `Validity.lean` | Which records a node keeps: the checks in order, and what *invalid*, *declined* and *stored* mean between nodes | `docs/SIGNATURES.md` §5; `docs/PROTOCOL.md` §1, §3; `src/state.rs` (`verify_and_ingest_batch`) |
| `Council.lean` | Resolutions of the anchor nodes: which ballots count, quorum, what bears out a step another node reports (rule sets 8 and 9), the list never becoming empty | `docs/ANCHORS.md` §3.1, §3.3, §3.4; `src/council.rs` |
| `Epochs.lean` | Appointments by the genesis key: which one is in force, two with the same number (rule sets 8 and 9), the rules version of an appointment | `docs/ANCHORS.md` §3.2, §5; `src/council.rs` (`epoch_start`, `advance`) |
| `Pinning.lean` | When a decided step is final: the count that pinned peers back it with | `docs/ANCHORS.md` §3.4 d; `src/council.rs` (`backing`) |
| `Records.lean` | Statistics, node census, display names, signed statements: which record is kept, and what one anchor node can claim | `docs/PROTOCOL.md` §4, §6, §7, §8; `docs/ANCHORS.md` §4.4 |
| `Rules9.lean` | Rule set 9: votes of regular keys (the community), protected segments, categories | `docs/ANCHORS.md` §4.3, §4.6; `src/db/repo.rs` (`materialize_one_segment`), `src/trust.rs` |

All files are in `BsbMeshRules/`. `Vectors.lean`, next to this file, is not part of the build: it
prints the cases the node is tested against (below).

## What is established

Three kinds of result, marked on each line:

- **proved**: holds for every possible input;
- **all sizes**: computed for every size of the anchor list the protocol allows (1 to 32);
- **bounded**: every combination in a stated small range was computed (not a proof beyond it).

Lean vouches for the model. Where a line also says **run**, the same cases are given to the node
itself and it answers as the model does: `Vectors.lean` prints several thousand cases with the
answer the model expects (`tests/vectors/formal_rules.txt`), and the node's test suite builds
every one of them out of real signed records on a node with three anchor nodes and compares
what the node stores (`tests/suite/formal_vectors.rs`). The cases about resolutions and
appointments are unit tests of the node (`src/council.rs`).

### No two opposite decisions

- Two groups of anchor nodes that are each "more than half" share a member; so do two groups
  that each reach the council quorum. *(proved)*
- Changing the anchor list never takes fewer anchor nodes than hiding or banning. *(proved)*
- Two different outcomes of one step cannot both be reported by more than half of a node's
  pinned peers. *(proved)*

### The same records, the same result

- Wherever several records compete and "the newest" stands (a voter's votes, an anchor node's
  statements about a subject, statistics and census reports, display names, signed statements),
  the choice does not depend on the order of arrival, nor on how often a record was received.
  *(proved, for any strict order with a unique last key and any number of records)*
- From the votes to "is the segment served": every order of arrival ends in the same answer.
  *(bounded: 65,536 sets of four vote records, each in all 24 orders)*
- The appointment in force does not depend on the order in which appointments arrived.
  *(proved)*

### Which records a node keeps

- What one node stored is never called *invalid* by another node, in any state: at worst it is
  declined for a reason of that node's own (its clock, its rules version, its sites). So nodes
  that follow the rules never hold each other to account. *(proved)*
- What one node stored, every other node takes from a peer as soon as it supports the rules in
  force, its clock has caught up, it hosts the site and the key comes with the record. No ban,
  quota, surge or switched-off key at the receiving node stands in the way. *(proved)*
- A node's own door only adds checks to those it applies to records from peers. *(proved)*
- A node whose binary is too old for the rules in force still takes appointments, resolutions
  and ballots; everything else waits. An appointment is not held back by its date. *(proved)*

### Votes

- With fewer than `k(n)` units against it, a segment the genesis data left in service stays in
  service, whatever the other units and the crowd do and however large the sums inside one unit
  are (its submitter's own withdrawal aside). One anchor node, its bridges and all their users
  are one unit. *(proved)*
- With fewer than `k(n)` units for it, a segment the genesis data left out of service stays
  out. *(proved)*
- The crowd never decides which side of the service line a segment is on, and pulls a segment in
  service down to `-1999` at most. *(proved)*
- `k(n)` units at their limit reach the line; `k(n) - 1` units at their limit together with the
  whole crowd do not. *(all sizes)*
- "`votes <= -2` holds exactly when the score is `-2000` or lower". *(proved)*
- A submitter's own downvote takes an unlocked segment out of service and does nothing to a
  locked one. *(proved)*
- One more vote against never puts a segment back into service, and one more vote for never
  takes it out. *(bounded: 2, 3 and 4 anchor nodes, 54,250 inputs, each with every single
  added vote)*
- From the vote records to the whole number of votes a node stores, the model computes what
  the node computes. *(run: 1,620 cases with 3 anchor nodes: genesis votes from -3 to 1,
  locked or not, every way three units can stand including several voters inside one unit,
  three different crowds)*

### Categories

- `k(n) - 1` units and the whole crowd reach a tie with the original category at best.
  *(proved)*
- `k(n)` units that back the same new category win even if the whole crowd backs the original
  one, and a single unit that backs the original one stops them. *(all sizes)*

### Units, statements and the submitter

- A key belongs to at most one unit; neither an anchor node nor a bridge makes a unit alone; a
  banned key is in none; a unit holds at most 16 keys besides its anchor node. *(proved)*
- Anchor nodes cannot ban one of their own, nor a genesis key, however many of them sign.
  *(proved)*
- With several anchor nodes, nobody can speak as the submitter of a genesis segment; a segment
  submitted with a person's own key is withdrawn with that key only; a bridge cannot withdraw a
  segment that came in through another bridge. *(proved)*

### Resolutions and appointments

- The anchor list never becomes empty: the only anchor node cannot resign, and of two that
  resign at once the second resignation no longer applies. *(proved; the two cases computed)*
- No appointment a node holds has a higher epoch number than the one in force; a child
  appointment never puts a lower rules version in force than its parent appointment. *(proved)*
- Nodes that back each other (two that pin each other, three that all do, a ring of four) hold a
  decided step as final after eight rounds; a node that pins a peer which holds it as final,
  after one. A node that hangs on a peer whose decision nobody backs stays one above that peer;
  fewer than half of a node's pinned peers move nothing, even when they call the step final;
  peers that decided something else back nothing. *(computed for these networks)*

### Statistics

- A day's total is at most 500,000 skips per site and anchor node; a node that stops being an
  anchor node takes exactly its own numbers with it. *(proved)*

### Rule set 9 (in preparation)

- One legacy user alone never takes a segment out of service, at however many anchor nodes they
  vote. *(bounded: 2, 3 and 4 anchor nodes, every way one person can vote, for an ordinary user
  and for a VIP; run: all 108 ways with 3 anchor nodes, under both rule sets)*
- Regular keys (the community): two never take a segment out of service or change its category;
  three do when nobody of the community voted the other way; five always do, because votes the
  other way offset at most two. Fewer than three regular keys, voting in any way at all, change
  nothing. *(proved)*
- A segment is safe from community votes when it is locked, was submitted by an anchor node or
  by a key of a unit, or when such a key itself voted for it. The community never brings back
  what the units took out of service, and moves nothing out of or into a category that is locked
  for the video. *(proved)*
- One more regular vote against never brings a segment back, one more for never takes it out; a
  regular key that loses its standing takes its vote with it. *(proved)*
- Each removal by the community uses up three votes against: regular keys that are each held to
  `c` such votes a day take out at most `m * c / 3` segments a day between `m` of them.
  *(proved)*
- With 3 anchor nodes, a segment leaves service only when two units are against it or three
  regular keys are; one anchor node together with two regular keys takes nothing out.
  *(bounded: 9,072 cases)*
- From the records to what the node stores under rule set 9, the model computes what the node
  computes. *(run: 1,296 cases of community votes over five kinds of segment, with and without
  units and crowd voting too; 480 cases of the community's category, with locks and
  protection)*
- A statement every anchor node signed (regular status is signed by all of them, automatically)
  stays in force when the list grows by one. *(proved, for 2 anchor nodes or more)*
- Ballots: an approval dated after the deadline changes nothing, wherever it arrives. *(proved)*
- A step that was decided because the resolution had its quorum is borne out on every node that
  holds the same records or more, for good: no record that arrives later, signed by whomever
  and dated however, takes that away. A step fewer members ever backed than the quorum is not
  borne out, whoever reports it. *(proved)*
- The same test bears out every step that was decided while rule set 8 was in force, so it
  serves for the whole history of a network, before and after the upgrade. *(proved)*
- Two appointments with the same epoch number: every node ends with the same one, in every
  order of arrival. *(bounded: 162 sets of up to four appointments, every order)*

## Found with this model

Four defects of rule set 8 as v0.1.7 implemented it. Two are changed by rule set 9. The other
two concern how a node checks what others tell it; they are corrected in the node for every
step and every epoch, whichever rule set is in force.

- **One legacy user could stand behind two units.** Rule set 8 counted a legacy user once per
  unit, so the same person voting at two anchor nodes moved two units and could take a segment
  out of service alone (`solo_takes_out_rules8`: 8 of the 54 ways a person can vote with 3
  anchor nodes). Rule set 9 counts a legacy user once across all anchor nodes, their newest
  vote, and the same search finds none (`solo_cannot_take_out_rules9`). The price is stated in
  the last part of `Identity.lean`: a bridge speaks for its users, so an anchor node that
  misbehaves can now replace a vote that came in through another anchor node. Of the nine
  situations of two honest users it matters in two, those in which the two disagree.
- **One late ballot could keep new nodes out.** A node takes a step that others report as
  decided only when its own records bear the step out, and rule set 8 asked for that by
  replaying the ballots: enough members must have approved at the same moment. But a ballot
  carries the date its signer wrote. One member whose approval was needed could, at any time
  after the step was final, sign one more ballot dated back, and the replay no longer found
  the quorum (`one_late_ballot_unbears_a_final_step`, four ways; *run*). Nodes that held the
  step as final kept it; a node that joined later, or restarted without its chain file, could
  not take the step from anybody. No replay can repair this: the records of a step that passed
  plus one such ballot are exactly the records of a resolution that never had its quorum
  (`no_check_keeps_both_promises`). The node therefore asks the records for what they can
  still tell: that enough members of the list signed an approval of this resolution in time
  (`borneOut9`, `later_records_cannot_unbear`). Whether the quorum held at one moment, and for
  the whole notice period, is judged by the nodes that are there when it happens.
- **An approval could come back after the deadline.** A member who took its approval back after
  the deadline could sign an approval with the same revision and a later date. That ballot did
  not count, being late, but it had already displaced the rejection, and the earlier approval
  stood again (`an_approval_comes_back_after_the_deadline`; *run*). Rule set 9 drops a late
  approval before anything else (`late_approval_changes_nothing`).
- **The same epoch number signed twice.** When the genesis keys signed two appointments with one
  epoch number that name the same list but differ otherwise (rules version, child keys), a node
  that had received the other one first kept it, and nodes disagreed for the rest of the epoch
  (`same_number_twice_depends_on_arrival`; *run*). Every node now follows the
  comparison the records are judged by (`follow9_ends_with_what_the_records_name`). Only the
  holders of the genesis keys could cause it.

## Properties worth knowing

These are not defects; they follow from the rules, and the model states them exactly.

- **The exception to "no single anchor node takes a segment out of service".** The bridge a
  segment came in through can speak as its submitter, so the anchor node that owns that bridge
  can withdraw that segment alone (`own_bridge_can_withdraw`). It cannot do so for genesis
  segments, for segments submitted with a person's own key, or for segments that came in
  through another bridge.
- **A change of the anchor list can flip standing decisions.** Who is an anchor node is always
  judged "now" (`docs/ANCHORS.md` §3.7). A hide, lock or ban signed by exactly "more than half"
  stops being in force when an anchor node is added to an odd-sized list (3 → 4, 5 → 6), until
  one more anchor node signs; one that fell a signature short comes into force when an anchor
  node that did not sign leaves an even-sized list (`decision_lapses_on_growth`,
  `decision_arises_on_shrink`). The same holds for votes where `k(n)` steps up (6 → 7, 9 → 10).
- **The council quorum is strictly more than two thirds for every list size except 3**, where
  it is 2 of 3 (`need_two_thirds`). The one case in which a member leaving hands the list to a
  group that is not more than two thirds of those who remain is a list of 4 losing one member
  (`resignation_hands_over`).
- **From 4 anchor nodes on, fewer units than "more than half" take a segment out of service by
  votes** (2 units up to 6 anchor nodes), while a hide by statement needs more than half. One
  unit voting for the segment undoes it.
- **An appointment starts from its own rules version.** An appointment that names no version
  puts the base version of the network definition in force, also when resolutions had raised it
  since (`appointment_without_version_resets_the_rules`). Whoever signs an appointment has to
  name the version in force.
- **Any one bridge of a unit can set the display name of any legacy user**, and any other can
  set it back (`one_trusted_bridge_sets_a_name`): a legacy identity is proven to a bridge, not
  to the network. Display names are presentation only.
- **An anchor node can sign statistics for any day since 2025-01-01**
  (`any_past_day_can_still_be_signed`): a report's own date is bounded from above only. The
  bound is 500,000 per site and day, and all of it goes when the node is removed.
- **The count measures depth.** A chain of nodes that each pin only the one before it reaches a
  count of 8 at its ninth node, without anybody backing anybody in return
  (`a_long_chain_is_final_at_its_ninth_node`). A node should pin several peers run by different
  people.
- The table printed by `Thresholds.lean` lists, for 1 to 12 anchor nodes, each threshold and how
  many anchor nodes may be silent before nothing can be decided: none with 2 anchor nodes, one
  with 3.

## Not covered

- The notice period as a process among nodes with clocks and connections that fail
  (`docs/ANCHORS.md` §3.4, §3.5): that every node reaches the same step in the end. The model
  covers what the records decide, the count, and the "more than half" arithmetic of pinned
  peers; it does not model time.
- Encodings, hashes and the signature schemes themselves (`docs/SIGNATURES.md` §1 to §4): the
  model takes "the signature verifies" as a fact about a record.
- What a node does at its own door for its own protection (rate limits, quotas, surge, `[risk]`): these
  are not rules of the network, and the model shows they cannot change what nodes agree on.
  One setting is outside that statement: `[risk] sync_mode = "enforce"`. With it a node takes
  records of authors it does not know from peers its operator did not pin only up to a number
  a day, so "what a node stored is taken from it" (above) then holds for pinned peers and for
  known authors; the rest waits until a pinned peer has it. Nobody is blamed for such a record,
  and the default (`observe`) changes nothing.
- The Rust code as such. The model is written by hand, following the code step by step, and the
  two are kept in step by reading them side by side and by the comparison described above. A
  change of the rules should be made here first, and the cases printed again.

## Checking it yourself

Install Lean through [elan](https://github.com/leanprover/elan) (it reads the version from
`lean-toolchain`), then in this directory:

```
lake build
```

`Build completed successfully` means every theorem was accepted; a theorem that does not hold
fails the build. The `info:` lines are the tables and searches printed by the files. The whole
build takes about a minute and needs no library beyond Lean itself.

To print the cases the node is tested against again (after a change of the model):

```
lake env lean Vectors.lean > ../tests/vectors/formal_rules.txt
```
