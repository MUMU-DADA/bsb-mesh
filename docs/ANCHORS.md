# Who holds authority: the genesis key and the anchor nodes (rule set 5)

This document is the complete rule by which a bsb-mesh network decides whose word counts. It is
part of the network definition: every node of a network applies exactly this rule.

For a shorter introduction with pictures, in Chinese, see [GOVERNANCE.md](GOVERNANCE.md).

## 1. In short

- A network is identified by its **genesis data** and its **genesis key(s)**. Both are part of the
  network id. A deployment under another genesis key is another network that shares nothing with
  this one; anybody can start one (`bsb-mesh init --new-network`).
- The **anchor nodes** are the nodes whose word counts in a network. The network definition names
  the anchor nodes the network starts with. After that **the anchor nodes change their own list**:
  a change that more than two thirds of them signed takes effect once it has been public for the
  network's **notice period** (3 days by default) without a second complete proposal turning up.
  Each node decides that together with the nodes its operator chose to trust (its pinned peers)
  and writes the outcome down; what it has written down nobody can rewrite later.
- The **genesis key** can name the list outright, at once, overriding everything. That is all it
  can do, and it is meant for emergencies: anchor nodes that collude, a list that is deadlocked,
  keys that were stolen. In normal running it is not used and not needed. It does not vote, hide,
  ban, or report statistics, and no node needs it to run. Its private half belongs offline.
- Anchor nodes hold authority **together**: with more than one anchor node, no single one can hide
  a segment, ban a user or take a segment out of service with votes of its own.
- Everything a node computes FROM the list of anchor nodes (which segments are served, votes,
  bans, statistics) is a function of the list and the signed records in the shared log, and of
  nothing else. How a node arrives at the list is the one place where its own clock and memory
  enter (section 3.4); `GET /fed/v1/network-definition` and `GET /fed/v1/council` show a node's
  answer, and comparing two nodes' answers shows whether they agree.

Anchor nodes are not elected by users. Section 8 says why.

## 2. Network definition

The `[network]` section of the config file, identical on every node of a network:

| field | meaning | default |
|---|---|---|
| `genesis_hash` | fingerprint of the genesis data | (not pinned) |
| `genesis_keys` | public keys that can appoint anchor nodes, at most 16 | made by `init` |
| `genesis_keys_required` | how many of them have to sign the same appointment | 1 |
| `seed_keys` | node keys of the anchor nodes the network starts with, at most 32 | the node `init` ran on |
| `submit_pow_bits`, `vote_pow_bits` | proof-of-work every record carries | 18, 14 |
| `bridge_crowd_vote_milli`, `crowd_cap_milli` | weight and cap of the anonymous crowd | 300, 1000 |
| `council_notice_secs` | the notice period `T` for changes of the anchor list, 0 to 7776000 | 259200 (3 days) |

The network id is the SHA-256 of this text (one `key=value` per line, keys lowercase hex, sorted,
de-duplicated, comma separated):

```
bsb-mesh-network-v2
rules=6
genesis=<genesis fingerprint, or "none">
genesis_keys=<...>
genesis_keys_required=<u32>
seeds=<...>
submit_pow_bits=<u32>
vote_pow_bits=<u32>
bridge_crowd_vote_milli=<u32>
crowd_cap_milli=<u32>
council_notice_secs=<u64>
```

Nodes only exchange data with nodes of the same network id. A network without genesis keys is
allowed: nobody can override its anchor nodes. A network with neither genesis keys nor seeds has
no anchor nodes and every voter is part of the anonymous crowd.

## 3. The list of anchor nodes

### 3.1 The record

`council.appoint` is an ordinary signed event (`origin = native`, proof-of-work as for a
submission). Payload:

```json
{ "network": "<network id>", "epoch": 2, "seq": 0, "anchors": ["<node key>", "..."] }
```

- `network`: the id of the network the record is for. It is void in every other network.
- `anchors`: 1 to 32 node keys, lowercase hex, sorted, without duplicates. Always the complete
  list that results.
- `epoch`, `seq`: each `0 ..= 2^53 - 1`, not both 0.
  - `seq = 0`: a **genesis appointment**, numbered `epoch` (from 1). It counts when its author is
    a genesis key.
  - `seq >= 1`: an **anchor node's signature** under the proposal "after step `seq` of epoch
    `epoch` the anchor nodes are `anchors`". Epoch 0 is the time before any genesis appointment.

A record's `created_at` plays no part in any of this, and a node never turns a `council.appoint`
record away for its timestamp. Like every record it is stored and passed on by every node whether
or not it counts.

### 3.2 Epochs: what the genesis key says

Input: the network definition and the `council.appoint` records a node holds.

1. Only records with `seq = 0`, `epoch >= 1`, an author among `genesis_keys` and this network's id
   count here.
2. They are grouped by `(epoch, anchors)`. A group is **complete** when `genesis_keys_required`
   different genesis keys signed it.
3. The complete group with the highest `epoch` **starts the epoch** a node is in: its list is the
   list of anchor nodes, immediately, and whatever the anchor nodes did before is history. If
   genesis keys completed two lists under the same number, the one that sorts first counts (key by
   key; a list before a longer list it is the beginning of).
4. No complete group: epoch 0, which starts from `seed_keys`.

This is a function of the set of records, not of when or in what order they arrived. A node moves
to a higher epoch (or, under one number, to the list that sorts first) the moment it holds the
records, and never moves back. A second list under a used number therefore throws away what the
anchor nodes decided in that epoch; only the genesis key can do that, and `bsb-mesh appoint`
refuses to.

### 3.3 Steps: what the anchor nodes say

Inside an epoch the anchor nodes change the list in **steps**, numbered from 1. Let `L` be the
list before a step (at step 1: the list the epoch started with).

- A **proposal** for step `s` is a tuple `(network, epoch, s, anchors)`. Records with exactly
  these four values sign the same proposal. Its id is the SHA-256, in hex, of
  `"bsb-mesh:council:v1\n" + network + "\n" + epoch + "\n" + s + "\n" + anchors joined by ","`.
- Only signatures of members of `L` count, whenever they were made (a member's signature made
  before it became a member counts once it is one). Several records of one member under one
  proposal count once.
- A proposal is **complete** when at least `need(L) = floor(2 * |L| / 3) + 1` members of `L`
  signed it: "more than two thirds".

  | members | 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 | 9 |
  |---|---|---|---|---|---|---|---|---|---|
  | signatures needed | 1 | 2 | 3 | 3 | 4 | 5 | 5 | 6 | 7 |

- A proposal whose `anchors` equal `L` is a proposal like any other. Settling it changes nothing
  and uses the step's number up (section 6: `council close`, `council veto`).
- A step ends in one of two ways: it is **settled** with one proposal `P` (the list becomes
  `P.anchors`), or it is **void** (the list stays `L`). Either way the next step is `s + 1`, and
  no signature for step `s` is of any use afterwards.

### 3.4 When a step is decided: the notice period

Which complete proposal settles is NOT decided by the records alone. If it were, anybody who later
got hold of enough keys of an OLD list (stolen keys, members who were removed) could sign another
outcome for an old step and rewrite the list from there. Instead every node decides each step
once, with its pinned peers, by its own clock, and remembers.

Let `T` be `council_notice_secs` and `G = min(3600 s, T)` the **grace period**. A node keeps a
**chain**: the epoch it is in, the outcome of every step it has decided (and whether that is
final), and for the step in progress the moment it first held each complete proposal.

**Who a node decides with.** Its **pinned peers**: the peers its operator named in
`[federation] pinned_peers`. "More than half of the pinned peers" below always means more than
half of ALL of them, whether or not they answer. Peers a node merely discovered play no part in
any of this: nobody chose them. What a pinned peer says is its answer to `GET /fed/v1/council`
(PROTOCOL.md): whether it is established, its epoch and epoch start, the outcome of each step it
decided and whether that is final, and the proposal that is ripe for its step in progress. An
answer counts for 10 minutes, and only from a peer that is established, on this network, and in
the same epoch with the same epoch start as the node. An outcome a pinned peer reports is only
ever taken if the records the node itself holds **bear it out**: for "settled `P`", `P` is
complete with respect to the node's own list at that step; for "void", the node holds (or noted)
two complete proposals for the step.

For a node that is *established* (section 3.5) and has pinned peers:

a. **Pending.** When the node first holds a complete proposal `P` for the step in progress, it
   notes the time (its own clock; never earlier than the moment that step came into progress,
   whenever the signatures were made). `P` is pending. A pending proposal has no effect at all.
   Once `T` has passed since then, `P` is **ripe** on this node (if it is the only one pending).

b. **Taking a step from the pinned peers.** If more than half of the pinned peers report the
   same outcome for the step in progress (final or not), and it is borne out, the node decides
   the same: as final if more than half call it final, else not final. (If it is not borne out
   yet, the node waits for the records.)

c. **Deciding itself.** Otherwise:
   - **Void.** Two or more complete proposals for the step (held now, or noted earlier), and
     more than half of the pinned peers report this step as their step in progress or as
     decided but not final: the step is void. Not final yet (d).
   - **Settled.** Exactly one, `P`: the step settles with `P` when (1) `P` is ripe on this
     node; (2) the node has completed a pull that began after that moment and reached
     everything more than half of its pinned peers had to offer; (3) `P` is ripe or settled on
     more than half of (its pinned peers and itself). Not final yet (d).

d. **Until a decision is final** the node goes on listening to its pinned peers:
   - if more than half of them report an outcome for the step as final, and it is borne out,
     the node takes that outcome, final (also when it is the outcome the node has already);
   - else, if its own decision is "settled" and at least half of them report "void", and void
     is borne out, it changes to void. (Among decisions that are not final, void wins, also in
     an even division. A settled list wins only once it is final on more than half of them.)
   - Otherwise a decision becomes final when the pinned peers **back** it deep enough. A
     decision that is not final has a **count**, which the node reports with it: the highest
     number n for which more than half of the pinned peers back the decision, each with a
     count of at least n - 1 (no such n: 0). A void is backed by a pinned peer that reports
     void for the step; a settled decision by one that reports the step as decided, whatever
     the outcome. What a pinned peer reports as final counts as any number, and so does a void
     for a settled decision. A **void** is final when its count is 8. A **settled** decision
     is final when its count is 8 and it has stood for `G`.

   In plain words: a decision is final when it is backed eight levels deep. Nodes that back
   each other (a clique, a ring, two nodes that pin each other) raise each other's count by
   one with every exchange of answers and are there within minutes. A node that hangs on a
   peer whose own decision nobody backs stays one above that peer: it makes nothing final,
   and when that peer changes its decision, it follows. A decision the pinned peers do not
   back stays open; a void changes nothing, a settled list that is not final is not applied.

   No step is final before the steps in front of it. Whenever a step's outcome changes, what was
   decided after it is dropped and decided again. **A settled list takes effect when its decision
   is final**, not before, so no node applies a list and takes it back.

e. **A node cut off from its pinned peers** (not more than half of them answering) decides
   nothing, makes nothing final, and keeps the list it has. The same holds while the pinned
   peers answer but do not decide themselves.

f. **After that.** Once a step is final on a node, nothing that arrives later changes it there,
   whoever signed it, except a genesis appointment (3.2) or its operator (`council adopt`,
   `council import`). A signature for a final step is looked at when it arrives: if the proposal
   it belongs to is now complete with respect to that step's list, and is not the one the step
   settled with, it is ignored and raises an **alarm**: more than two thirds of that step's keys
   signed it, so some of them are in the wrong hands. At most 8 alarms are kept per step and 256
   in all; they are shown in the log, `/fed/v1/council`, `/fed/v1/network-definition`, telemetry
   and the dashboard, and cleared by the next genesis appointment.

**A node without pinned peers** has nobody whose word it could take, and no way to know whether
the records it holds are all there are. So:

- It decides **by itself** only where nobody else can have a say: when it **does not federate**
  (`[federation] enabled = false`: no record reaches it but through its own door), or when it is
  **the only anchor node** (the list its step in progress is measured against is its own node
  key and nothing else, so every complete proposal carries its own signature; the `council`
  commands sign through the signer's own node). It then goes by the records it holds and its own
  clock: two complete proposals void the step at once; a single one settles after `T` and is
  final, and takes effect, `G` later.
- **Any other node without pinned peers decides nothing about the list.** It notes what it sees
  and reports it (so the nodes that pin it can count it under c.3), keeps the list it has, and
  says so in its log, `/fed/v1/council`, `council status` and the dashboard. This is the
  creator of a network from the moment the list names a second anchor node, until its operator
  gives it pinned peers.

### 3.5 A node that does not know the history

A node that is new, or lost its chain, cannot tell from the records which of two complete
proposals for an old step came first. It is **not established**: it applies no list (there are
no anchor nodes as far as it is concerned), serves no segments or statistics (`503`, also from
`/api/ready`), and says so in `/fed/v1/council`.

- **Its pinned peers tell it.** It takes decided steps from more than half of its pinned peers
  as in 3.4 b, from step 1 on, and it is established once more than half of them (established
  themselves) report its step in progress as their own step in progress, or as decided but not
  final. A report the records do not bear out moves nobody: the node waits for the records. The
  same rules bring a node up to date that was away for a while.
- **Its operator tells it.** `bsb-mesh council adopt --from URL` takes from one named node the
  steps that are final there, in order, each checked against the node's own records (and asks
  before it replaces a step that is final here); the node is established afterwards. All of
  them or nothing: if the records do not bear one of them out (a node that has not finished
  pulling yet), the command changes nothing and names the step.
  `council import FILE` takes the final steps of an exported chain as they are. `council
  establish` declares that nothing has been decided in the current epoch (the node that starts
  a network without `init --new-network`, or leads the move to a new definition); the command
  refuses when the node holds a signature of a member for a step of this epoch: the list may
  have a history then, and that is not something a node can be told away.
- **A genesis appointment does not.** It applies at once on every node that is established. A
  node that is not cannot tell an appointment made a minute ago from one made a year ago with
  steps since; it takes the epoch and goes on asking its pinned peers.
- **The creator of a network** is established from the start: `init --new-network` writes its
  chain so, with a fingerprint of the genesis keys and starting anchor nodes it was made for.
  In a network with other genesis keys or other starting anchor nodes that file counts for
  nothing.
- **The chain is a file of its own** next to the database (for `bsb-mesh.db`:
  `bsb-mesh.council.json`; deleting `bsb-mesh.db*` to rebuild a database leaves it alone), so it
  survives the database being rebuilt; the node then applies its list before it holds a single
  record. A chain file that cannot be read stops a node that is starting; a running node goes on
  with the copy it holds in memory, writes the file again and says so. A chain made under
  another network id does not carry over: under a new definition the node starts as not
  established (section 7).

### 3.6 A network without notice period

With `council_notice_secs = 0` there is no chain to speak of. The list is a function of the
records alone: for each step in turn, no complete proposal ends the chain, exactly one settles,
two or more void the step. Every node is established, pinned peers play no part, and a second
complete proposal that turns up for an old step voids it and everything decided since. That is
right for tests and for a private network whose anchor keys are all in one hand, and for nothing
else.

### 3.7 What a change of the list changes

Who is an anchor node is asked **now**, for everything:

- everything a key ever signed counts with authority while that key is an anchor node, also what
  it signed before it joined the list;
- nothing a key signed counts with authority once it is no longer an anchor node: what it hid is
  served again (unless enough of the current anchor nodes say the same), the skip counts it
  reported leave every total, the bridge that belonged to it becomes part of the crowd.

So removing an anchor node that misbehaved also removes what it did. Each node recomputes what
depends on the list when its list changes.

### 3.8 What this gives, and what it does not

With `T > 0`, for honest nodes:

- **Final where it was decided.** Once a step is final on a node, no key and no number of keys
  changes that node's list again, except the genesis key (and the node's own operator). Keys of
  an old list that fall into the wrong hands later, and members that were removed, can sign what
  they like: an alarm, nothing more.
- **No list without the current members.** A list is only ever settled with signatures of more
  than two thirds of the list in force at that step, as the deciding node knows it. Fewer can at
  most make a step void (which takes members who sign two different proposals), never get a list
  of their choosing. Pinned peers cannot invent a list either: what they report counts only
  where the node's own records bear it out.
- **Fewer than half of a node's pinned peers, lying or silent, cannot make it take an
  outcome.** (With a second proposal at the last moment they can keep evenly divided honest
  nodes divided: limit 8.)
- **An ordinary change goes through by itself** on every node for which more than half of its
  pinned peers answer and are able to decide themselves, whatever the shape of the network.
- **A second proposal that arrives at the last moment** (before some nodes settled, after
  others) ends the same way on all nodes whose pinned peers are honest and answer: a node makes
  final only what its pinned peers back (3.4 d), and until then it goes with them.
- **The genesis key overrides**, at once, on every node that is established.
- **Nothing happens in the dark.** Every established node shows pending proposals and alarms,
  and a change is public for `T` before it settles on any node whose pinned peers do not rush it
  (limit 4).

Known limits. These are the fires the genesis key is for, or the operator's job.

1. More than two thirds of the current anchor nodes, acting together, get any list settled after
   the notice period, and at once on every node of which they are more than half of the pinned
   peers (limit 4). (More than half already own the daily decisions of section 4.) The notice
   period is the time everybody else has to see it and call on the genesis key holder; it is
   that only on nodes whose pinned peers are not mostly the colluding nodes.
2. A change takes `T + G` to take effect, also the removal of an anchor node that misbehaves. It
   has one voice among the anchor nodes meanwhile. Only the genesis key is faster.
3. Members who sign two proposals for one step can void that step, again and again. That blocks
   changes; it never makes one.
4. **A node trusts its pinned peers.** More than half of a node's pinned peers choose, among the
   outcomes the records allow, the outcome of every step that is not final on that node. For a
   NEW node that is every step, including a second proposal completed with stolen old keys. On
   an established node it is the step in progress: together with more than two thirds of the
   anchor keys they can make the node take a change BEFORE its own notice period is over, and
   they can keep a step void or stall the node by not answering. They cannot invent a list
   nobody signed, and they cannot change a step that is final on the node. Half of them (with an
   even number) can void a step that is not final. The answer of a pinned peer is not signed; it
   is as good as the connection to it (use `https`).
5. **Pinned peers have to answer, and to decide.** With not more than half of its pinned peers
   answering `/fed/v1/council`, a node decides nothing and makes nothing final: with one or two
   pinned peers it needs every one of them, with three two, with five three. Pinned peers that
   answer but cannot decide themselves (they are cut off in turn, or have no pinned peers) back
   nothing either. A node that pins too few, or peers that are often down, stops following
   changes of the list until they are back (it keeps the list it has). Two nodes that pin only
   each other plus one node that is gone wait for each other for good: `council adopt`.
6. **A node without pinned peers follows changes of the list only while it is the only anchor
   node** (or does not federate). The only anchor node decides from the records its own node
   holds: a signature made with its key through ANOTHER node (`--force`) while it is down, or
   `council establish` on a node that lost chain file AND database in a network whose list has
   a history (its records have not arrived yet, so the command cannot see it: use `council
   adopt` there), can leave it with another outcome than the nodes that pin it expect. So can a
   database or chain file of that node restored from an older backup (it can settle what it
   had voided), and federation switched off for a while on a node that is not really alone.
   From the moment the list names a second anchor node the creator of a network needs pinned
   peers; until it has them, it and the nodes that pin only it stop following changes: a
   network whose nodes all pin the creator stops at the creator's first admission until the
   creator pins somebody.
7. Nodes that pin only each other and were all away during a step agree with each other about
   it, not with the rest of the network. Whoever holds more than two thirds of the keys of the
   list at the step they missed can give such nodes any list after `T + G`.
8. If two complete proposals reach some nodes before they settle and others after, and a pinned
   peer lies, is silent or is down at that moment, nodes whose pinned peers are evenly divided
   can stay divided: some have the list final, the others a void that is never final. Each of
   them then shows that it differs from a pinned peer; `council adopt` or a genesis appointment
   brings them together.
9. After every node lost its chain: the genesis key names the list (a new epoch has no steps
   yet), the operators of the nodes the others pin run `council establish` (enough of them that
   every other node has more than half of its pinned peers established), the rest follow.
10. Clocks have to run at about the right speed. A node whose clock jumps forward by days counts
    a notice period as over that is not (the others' clocks hold it back, 3.4 c 3).
11. A stolen genesis key acts at once (section 5).

## 4. What anchor nodes decide

Let `n` be the number of anchor nodes and **more than half** mean `floor(n / 2) + 1`.

### 4.1 Statements (`trust.attest`)

For each author only the newest statement about a subject counts (by `created_at`, then
`event_id`); if that one has expired, the author has no say about the subject.

| statement | takes effect when |
|---|---|
| `hide` a segment | more than half of the anchor nodes say so |
| `lock` a `(video, category)` | more than half |
| `ban` a legacy user | more than half |
| `ban` a key that is not an anchor node | more than half |
| `trust` a key (its bridge) | see units below; one anchor node's own business |
| `revoke` | takes the author's own statement back |

An anchor node's statement about another anchor node's key is ignored (anchor nodes join and
leave by a change of the list, section 3, not by each other's statements), and so is a statement
about a genesis key (the key that can replace the anchor nodes is out of their reach; in
particular they cannot ban it and so keep its appointments from being accepted). Statements by keys that are not anchor nodes are
stored and ignored, except a bridge's `trust` for its anchor node (units, below); they are read
the moment their author becomes an anchor node.

A `segment.cid_migrate` moves segments once more than half of the anchor nodes signed the same
`(video, old cid, new cid)`.

### 4.2 Units

A legacy user (an extension user without a key) can only show who they are to the bridge they talk
to, so a bridge's word about its users is worth what the bridge is worth. A bridge key belongs to
an anchor node's **unit** when

- the anchor node signed `trust` for the bridge key, and
- the bridge key signed `trust` for that anchor node, and for no other anchor node, and
- the bridge key is not banned.

(An anchor node therefore cannot pull somebody else's bridge into its unit, and a bridge cannot
attach itself to an anchor node that did not ask for it.) A unit holds at most 16 keys besides
the anchor node: of the keys an anchor node signed for that are not banned, the first 16 in key
order are considered, and a key beyond them does not join, whoever else signed for it. An anchor
node signs for its own bridge by itself, at start and then hourly.

### 4.3 Votes

Weights, in thousandths of a vote:

- **full votes**: the key of an anchor node or of a bridge in a unit `2000`; a legacy user behind
  a bridge in a unit `1000`, or `2000` if the user is on the genesis VIP list. One legacy user
  counts once per unit (the newest of their votes there).
- **the crowd**: any other key `1000`; a legacy user behind any other bridge
  `bridge_crowd_vote_milli`, each such bridge limited to `±1000` in total.

Full votes are added up **per unit** and each unit's sum is limited to `±U`:

| anchor nodes `n` | units needed `k(n)` | `U = ceil(2000 / k)` |
|---|---|---|
| 1 | 1 | no limit |
| 2 to 6 | 2 | 1000 |
| 7 to 9 | 3 | 667 |
| 10 to 12 | 4 | 500 |
| in general | `max(2, ceil(n / 3))` | |

The crowd's sum is limited to `±min(crowd_cap_milli, U / 2)`.

**The service line.** A segment is out of service at a score of `-2000` or lower. The genesis
data puts a segment on one side of that line; votes move it to the other side only when enough
units are behind that:

- Votes take a segment out of service only when at least `k(n)` units are against it (a unit is
  against a segment when its limited sum is below zero, and for it when the sum is above zero).
  If the genesis score plus the full votes come to `-2000` or lower with fewer units against it,
  the result is held at `-1999`. (Without this, a segment the genesis data left at `-1` would
  fall to a single unit.)
- Votes bring a segment back that the genesis data left out of service only when at least `k(n)`
  units are for it. If the genesis score plus the full votes come to more than `-2000` with
  fewer units for it, the result is held at `-2000`.
- The crowd never takes a segment across the line. It can pull a segment in service down to
  `-1999` and no further, and it cannot raise a segment that is out of service.

So one unit of several, the crowd, or both together never move a segment across the line in
either direction; with a single anchor node, that node's unit does (`k(1) = 1`). A locked segment
can only be pulled down or re-categorised by full votes.

The stored integer `votes` is the score rounded to the nearest vote above zero and toward zero
below it, so `votes <= -2` holds exactly when the score is `-2000` or lower.

**Category.** Votes for a category are added up per category. A unit adds at most `U` to one
category. The whole crowd adds at most `C` to one category, where `C` is `min(crowd_cap_milli,
1000)` with a single anchor node (or none) and `min(crowd_cap_milli, floor((U - 1) / 2))` with
several. The category a segment was submitted with starts from a score of `1000` with a single
anchor node (or none) and of `(k(n) - 1) * U + floor((U - 1) / 2)` with several. The highest
score wins; the original category wins a tie, and among tied challengers the one that sorts
first.

The numbers are chosen so that the crowd never decides a category. Alone it reaches a tie at
best. With several anchor nodes, `k(n) - 1` units and the whole crowd reach a tie at best, and
`k(n)` units that back the same new category win even if the whole crowd backs the original
one. (A unit that backs the original category does count against a change, like a unit that
votes a segment up counts against taking it out of service.)

A submitter's own downvote withdraws their segment, and their own category vote wins, when it
comes through the same bridge key that filed the submission (a native key: the same key).

### 4.4 Statistics

Skip counts come from anonymous viewers and cannot be checked by anybody. Only the reports signed
by anchor nodes are counted, each within the fixed caps of PROTOCOL.md section 4. The first day
the statistics pages show numbers for is the earliest day a counted report is about; it goes away
with the anchor node that reported it. While no report counts, it is the current day
(Asia/Shanghai). Nothing about the node that answers enters into it.

### 4.5 A network with a single anchor node

With `n = 1` the anchor node is the whole authority and behaves like a stand-alone server: its
statements apply at once, its unit's votes are not limited, a legacy user is "the submitter"
through any of its bridges (also for genesis segments), and submissions by its own key pass a
locked category. None of this holds for an anchor node that is one of several.

## 5. The genesis key

**What it can do**: name the anchor nodes of its own network, at once (section 3.2). Nothing else.

**What it is for**: emergencies. The anchor nodes look after their own list; a network that needed
its genesis key for everyday changes would not be run by its community. The genesis key is the
way out when the anchor nodes cannot or will not put things right themselves: more than two
thirds of them collude, the list is deadlocked (too many members gone, or steps voided over and
over), keys were stolen, or nodes lost their chains. An appointment is taken at once by every
node that is established (section 3.5). Its holder watches (`/fed/v1/council` shows pending
changes and alarms on any established node) and otherwise does nothing.

**What follows from that**: it is the last word. Whoever holds it can replace every anchor node,
and with them everything anchor nodes decided. Everybody can see every use of it: appointments
are public records, and `/fed/v1/network-definition` shows the number in force and who signed it.

**Keeping it**: make it on a machine that is not a node (`bsb-mesh keygen --genesis --out genesis.key`) and
give `init --new-network --genesis-key` only its public half. (Without `--genesis-key`, `init`
makes one in `<data dir>/genesis.key` and says so: move it off the machine.) No node ever reads
it. Signing an appointment needs no network access (section 6).

**Several keys**: list several `genesis_keys` and set `genesis_keys_required` to make an
appointment need more than one holder (for example 2 of 3). This has to be decided when the
network is started, since it is part of the network id.

**If it is lost**: nothing changes in normal running. The anchor nodes go on changing their own
list; the network has lost its emergency exit.

**If it is stolen**: the thief can appoint. An appointment by the rightful holder with a higher
number undoes it, and the thief can do the same again; there is no way to revoke a genesis key
inside its network. The way out is a new network definition (section 7).

**Numbers only go up, and each is used once.** An appointment can only be replaced by one with a
higher number, and the highest possible number can never be replaced. Count up by one. A second
list under a number already used throws away what the anchor nodes decided since (3.2).
`bsb-mesh appoint` refuses a used number and warns about a skipped one where it can see the
records (with `--config` on a machine that holds the database), and says so where it cannot.
An appointment that was signed and never published stays valid until a higher number is in
force: destroy the file, or use the number.

**A genesis key cannot be handed over inside its network.** A record "from now on key B" could
always be answered by the old key with an earlier-numbered story of its own. A new holder means
a new network definition (section 7).

## 6. Operating

```bash
# A new network. The genesis key is made elsewhere and only its public half is given; this node
# becomes the first anchor node.
bsb-mesh keygen --genesis --out genesis.key             # on the machine that keeps the key
bsb-mesh init --new-network --genesis-key <public half> --config config.toml --data-dir ./data

# Joining a network: with its network file (or nothing at all for the main network).
bsb-mesh init --network-file their-network.toml --config config.toml --data-dir ./data
```

**Changing the list, as an anchor node.** The commands ask the running node (the one of
`--config`, at the address it listens on) which step is in progress, sign with the node's own key
and publish through that node, so that it holds everything its key signed. They refuse to sign
through another node without `--force`.

```bash
bsb-mesh council status                      # the list, the step in progress, proposals, time left,
                                             # alarms, agreement with the pinned peers
bsb-mesh council propose --add <node key>    # or --remove <node key>, or both
bsb-mesh council sign --proposal <id>        # the other anchor nodes sign the same proposal
```

Once more than two thirds have signed, the change is pending for the notice period and then takes
effect by itself on every node whose pinned peers answer (3.8, limits 5 and 6). During that time:

```bash
bsb-mesh council veto     # sign "the list stays as it is" for the same step: once more than two
                          # thirds have, there are two complete proposals and the step is void
```

- An anchor node signs **one** proposal per step. The commands refuse a second one (two complete
  proposals void the step), except as an explicit `veto`.
- While a complete proposal is in the last 12 hours of its notice period (half the period, if
  that is shorter), the commands sign nothing else for that step, `veto` included: a second
  proposal that completes this late can reach some nodes before the end of their period and
  others after (limit 8). Let the change settle and undo it with a new proposal.
- `bsb-mesh council close` signs "the list stays as it is" as a first signature: when it settles,
  the step's number is used up and so is every half-signed proposal that was left lying around
  for it. A proposal nobody will complete is otherwise a standing offer to whoever gets hold of
  the missing keys.
- A proposal names the complete list. If the list changes under it, it is a proposal for a step
  that is over; propose again.
- The commands refuse to sign through a node that is not established, that is on another
  network than `--config`, and (without `--force`) through a node that is not the signing key's
  own, or that decided a step differently from one of its pinned peers.
- `council propose` on the only anchor node of a network says that the node needs pinned peers
  once the proposed list is in force (3.4, the last paragraph).

**The genesis key, in an emergency.** On the machine that holds it; no network access needed.

```bash
bsb-mesh appoint --network-id <network id> --key /safe/place/genesis.key \
  --number 1 --anchors <node key>,<node key> --out appointment.json
curl -X POST https://any-node.example/fed/v1/events \
  -H 'Content-Type: application/json' -d @appointment.json
```

`--number` is one more than `appointment_seq` in `/fed/v1/network-definition`. With several
genesis keys each holder runs `appoint` with the same `--number` and `--anchors`.

**A node's own record of the list** (its chain, section 3.5):

```bash
bsb-mesh council export --out chain.json     # for a backup
bsb-mesh council import chain.json           # take a chain's final steps as they are (your word
                                             # that it is right)
bsb-mesh council adopt --from https://node.example   # take the steps that are final on one named
                                                     # node, checked against this node's records
bsb-mesh council establish --yes             # "nothing has been decided in this epoch": refused
                                             # where the node's records say otherwise
```

- **Pin at least three peers run by different people** (`[federation] pinned_peers`), over
  `https`, and pin nodes that follow the list themselves (the anchor nodes are the natural
  choice); a node needs answers from more than half of them. **The creator of a network pins
  the other anchor nodes as soon as the list names one**: without pinned peers a node follows
  changes of the list only while it is the only anchor node (3.8, limit 6).
- Keep `bsb-mesh.council.json` (next to the database) when you rebuild or move a node. It is small. A node that
  loses it takes the history back from its pinned peers by itself, or from a node that has it
  (`council adopt`), or from its backup (`council import`).
- `curl https://any-node.example/fed/v1/network-definition` shows `anchors`, `appointment_seq`,
  `council_steps` and under `council` the chain digest, pending changes, alarms and how the node
  compares with its pinned peers. `chain_digest` stands for the list a node applies and the
  final steps that led to it: two nodes with the same digest apply the same list.

A node that becomes an anchor node signs for its bridge within the hour (at once after a
restart).

## 7. Changing the network definition

Records are not bound to a network; `council.appoint` records are. Moving a network to a new
definition (new rules, another genesis key after a theft or for a new holder, other parameters)
means: the operators who agree put the new `[network]` section in place. They keep their
databases; the new definition's `seed_keys` name the anchor nodes to go on with, and earlier
appointments and list changes, made for the old network id, are void. Nodes that do not follow
stay on the old network and are no longer synced with.

This is the only way to replace a genesis key, and it needs the operators' agreement, not the old
key's.

Under a new definition every node's chain starts again, and with a notice period the nodes are
then not established. The way to start: the operators who switch at the start run
`bsb-mesh council establish --yes` after switching (nothing has been signed under the new id
yet, so the command goes through); it is enough that the nodes the others pin do so. A node
that switches later takes the history from its pinned peers like any new node.

A program version that brings a new rule set changes the network id as well. Before switching to
it, write the anchor nodes then in force into `seed_keys`. A node says so at start when its
database holds appointments made for another id.

## 8. Why the anchor nodes are not elected by the users

The aim remains a network whose anchor nodes arise from its users by a public rule. Two designs
for that were worked out and reviewed independently, and both failed:

1. **Seats by measured uptime** (terms, liveness records, nodes measuring each other). Being up
   can be manufactured: whoever starts enough always-up nodes first takes the seats. With the
   defaults then proposed, newcomers held half of the seats after 15 terms, a majority after 22,
   and the founder was out after 30.
2. **Seats by contribution to the genesis data** (contributors prove their old identity and back
   a node). Weight cannot be manufactured this way, but an election needs an order of records
   that cannot be rewritten later: a record withheld and published afterwards changed every
   council since. Two more problems had no fix inside the design: the node a user proves their
   identity through can take the identity, and whoever knows a private ID (the old service, every
   bridge the user ever used) owns the identity.

What an election needs is therefore known: voting weight that proves itself (signatures of the
users, not anything a server reports about itself), an order of records with finality, and
clients that hold keys. The last one comes with the rewritten client; the legacy extension has
none.

Until then the list is kept by those who are on it. A new anchor node needs more than two thirds
of the existing ones, in public, with a notice period; nobody gets on the list by starting
servers. Three other ways of making the anchor nodes' own changes final were worked out and
reviewed before this one:

- **The list as a pure function of the records** (what a network without notice period does). No
  step is ever final: one stolen key of a network that grew from one seed rewrites it.
- **The genesis key confirms every change.** Sound, and rejected: a network that needs its
  genesis key in everyday running is not run by its community.
- **One-time signing keys that are destroyed after each change.** Destruction cannot be checked,
  fails silently on servers with snapshots or backups, and locks honest members out after a
  crash.

The notice period makes a change final by time and memory instead: each node saw the change
arrive, waited, and wrote the outcome down. Its price is that a new node has to take the history
from somebody (section 3.5), and that is said openly (3.8).

A later rule set can replace this with an election. That is a new rule set and therefore a new
network definition (section 7), which the operators adopt or not.
