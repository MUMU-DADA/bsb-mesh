# Who holds authority: the genesis key and the anchor nodes (rule sets 8 and 9)

**English | [简体中文](ANCHORS.zh-CN.md)**

This document is the complete rule by which a bsb-mesh network decides whose word counts. It is
part of the network definition: every node of a network applies exactly this rule.

For a shorter introduction with diagrams, see [GOVERNANCE.md](GOVERNANCE.md) (English) or
[GOVERNANCE.zh-CN.md](GOVERNANCE.zh-CN.md) (简体中文).

## 1. In short

- A network is identified by its **genesis data** and its **genesis key(s)**. Both are part of the
  network id. A deployment under another genesis key is another network that shares nothing with
  this one; anybody can start one (`bsb-mesh init --new-network`).
- The **anchor nodes** are the nodes whose word counts in a network. The network definition names
  the anchor nodes the network starts with. After that **the anchor nodes change their own list**
  through **independent resolutions** (`council.propose` + `council.vote`): each proposal is a
  standalone event with its own voting deadline (7 days by default, customizable within bounds)
  and multiple resolutions can run in parallel without blocking or voiding each other. A resolution
  that receives `approve` ballots reaching the council quorum (`2/2` at `n = 2`, `2/3` at `n = 3`,
  and strictly more than two thirds `floor(2n/3) + 1` for `n >= 4`; or `1/1` for a pure unilateral
  self-resignation) before its deadline immediately enters the network's **notice period** (3 days
  by default) and takes effect once that notice period and grace confirmation complete without
  losing quorum.
  Each node decides that together with the nodes its operator chose to trust (its pinned peers)
  and writes the outcome down; what it has written down nobody can rewrite later.
- The **genesis key** (or an authorized **child delegate certificate** issued by the parent genesis
  key) can name the list outright or enact an in-network rule upgrade, at once, overriding
  everything, while the parent genesis key alone can authorize or revoke child delegate
  certificates. It is meant for emergencies: anchor nodes that collude, a list that is deadlocked,
  keys that were stolen. In normal running it is not used and not needed. It does not vote, hide,
  ban, or report statistics, and no node needs it to run. The parent genesis key's private half
  belongs offline in cold storage.
- Anchor nodes hold authority **together**: with more than one anchor node, no single one can hide
  a segment, ban a user or take a segment out of service with votes of its own.
- From **rule set 9** on, the **regular contributors** have a say next to the anchor nodes:
  three regular keys take a segment out of service or move it to another category, unless an
  anchor node protects it; and one legacy user is one voter, at however many anchor nodes they
  vote (sections 4.3 and 4.6). Rule set 9 is put in force inside a network, by a resolution of
  the anchor nodes or by an appointment; the network id stays what it is. This document says
  "from rule set 9 on" wherever the two rule sets differ.
- The rules are also written down as a formal model that a machine checks
  ([`formal/`](../formal/README.md)), and the node is tested against that model.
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
| `genesis_hashes` | optional per-site genesis fingerprints (`[network.genesis_hashes]`); unlisted built-in sites are pinned to `"none"` | (empty) |
| `genesis_keys` | public keys that can appoint anchor nodes (or enact in-network rule upgrades), at most 16 | made by `init` |
| `genesis_keys_required` | how many of them have to sign the same appointment | 1 |
| `seed_keys` | node keys of the anchor nodes the network starts with, at most 32 | the node `init` ran on |
| `submit_pow_bits`, `vote_pow_bits` | proof-of-work every record carries | 18, 14 |
| `bridge_crowd_vote_milli`, `crowd_cap_milli` | weight and cap of the anonymous crowd | 300, 1000 |
| `council_notice_secs` | the notice period `T` for changes of the anchor list, 0 to 7776000 | 259200 (3 days) |

The network id is the SHA-256 of this text (one `key=value` per line, keys lowercase hex, sorted,
de-duplicated, comma separated):

```
bsb-mesh-network-v2
rules=8
genesis=<genesis fingerprint, or "none">
[genesis_hashes=<sorted Site:hash pairs, omitted when empty>]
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

### 3.1 The records

Three signed event kinds (`origin = native`) govern the anchor list. All three carry `network` (the
network id) and are void in every other network, though like every record they are stored and
passed on by every node whether or not they count.

1. **`council.appoint`** (proof-of-work as for a submission; emergency parent/child genesis appointments and optional in-network rule upgrades):

   ```json
   {
     "network": "<network id>",
     "epoch": 2,
     "sub_epoch": 0,
     "seq": 0,
     "anchors": ["<node key>", "..."],
     "rules_version": 9,
     "delegate_keys": ["<child delegate key>", "..."],
     "delegates_required": 2
   }
   ```

   - `anchors`: 1 to 32 node keys, lowercase hex, sorted, without duplicates (always the complete
     list that starts the epoch or sub-epoch).
   - `epoch`: `1 ..= 2^53 - 1` (the parent root epoch number).
   - `sub_epoch`: optional `0 ..= 2^53 - 1` (default `0`, omitted when `0`).
     - `sub_epoch == 0` is a **parent (root) appointment** signed by `genesis_keys_required` keys
       from `[network] genesis_keys`. Only a parent appointment may set `delegate_keys` (`0 ..= 16`
       sorted unique 64-hex public keys, omitted when empty) and `delegates_required` (`1 ..= |delegate_keys|`,
       or `0` / omitted when `delegate_keys` is empty). Setting `delegate_keys = []` revokes all
       child delegate certificates for that epoch.
     - `sub_epoch >= 1` is a **child (delegate) appointment** under parent `epoch`, signed by
       `delegates_required` keys from that active parent epoch's `delegate_keys`. A child
       appointment **must not** carry `delegate_keys` or `delegates_required` (sub-delegation is
       rejected at wire validation).
   - `rules_version`: optional `u32` (`RULES_VERSION ..= 1000`) setting the epoch's active rule
     version in-place without changing `network_id` (a child appointment may keep or raise the
     parent epoch's `rules_version`, never downgrade it).
   - `seq` must be `0`.
   - Its `created_at` plays no part in epoch calculation, and a node never declines a
     `council.appoint` record for future timestamp skew.

2. **`council.propose`** (proof-of-work as for a submission; normal future-skew check applies):

   ```json
   {
     "network": "<network id>",
     "epoch": 0,
     "add": ["<node key>"],
     "remove": [],
     "rules_version": null,
     "reason": "admit community volunteer node",
     "voting_secs": 604800
   }
   ```

   - An independent resolution identified by `resolution_id = event_id`.
   - `epoch`: `0 ..= 2^53 - 1`, and optional `sub_epoch`: `0 ..= 2^53 - 1` (default `0`, omitted
     when `0`; `sub_epoch > 0` requires `epoch >= 1`), binding the resolution strictly to the exact
     `(epoch, sub_epoch)` pair so proposals from `(epoch, 0)` never replay into `(epoch, 1)`.
   - `add`, `remove`: disjoint sorted unique lists of 64-hex node keys (each at most 32 entries).
   - `rules_version`: optional `u32` (`RULES_VERSION + 1 ..= 1000`) proposing an in-network rule
     upgrade (must strictly exceed the current `active_rules_version`). At least one of `add`,
     `remove`, or `rules_version` must be present; applying the delta to `(L, active_rules_version)`
     is valid when the resulting roster has `1 ..= 32` keys and either the roster changes or
     `rules_version > active_rules_version`.
   - `reason`: optional human-readable motivation, at most 512 UTF-8 bytes.
   - `voting_secs`: voting duration in seconds. Default is **7 days** (`604800` s). Upper bound is
     **30 days** (`2592000` s). Lower bound is `min(council_notice_secs, 259200)` when
     `council_notice_secs > 0` (**3 days** on mainnet where `council_notice_secs = 259200`) and
     `1` s when `council_notice_secs == 0`.
   - Its voting deadline is `deadline_ms = created_at + voting_secs * 1000`.

3. **`council.vote`** (proof-of-work as for a vote; normal future-skew check applies):

   ```json
   {
     "network": "<network id>",
     "resolution_id": "<64-hex council.propose event_id>",
     "choice": "approve",
     "rev": 1,
     "reason": "verified uptime and HTTPS config"
   }
   ```

   - `choice`: `"approve"`, `"reject"`, or `"abstain"`.
   - `rev`: explicit monotonic revision `1 ..= 32` per `(author, resolution_id)`. Which ballots of
     a voter count: of several with the same `rev`, the last in the order `(rev, created_at,
     event_id)`; a ballot dated before the one with the next lower `rev` that counts (for the
     proposer: before the proposal) is left out; the last that remains is the voter's ballot.
     **From rule set 9 on**, an `approve` dated after `deadline_ms` is left out before all of
     that, so it displaces nothing. (Under rule set 8 it did not count either, but it had
     already displaced a `reject` with the same `rev`, and the approval before it stood again.)
   - `reason`: optional vote rationale, at most 256 UTF-8 bytes.
   - The resolution's proposer holds an **implicit `approve` (`rev = 0`, timestamp `propose.created_at`)**
     which they may override with an explicit `council.vote` (`rev >= 1`).

### 3.2 Epochs: parent genesis certificates & child delegate certificates

Input: the network definition and the `council.appoint` records a node holds.

1. **Stage 1 — Parent (Root) Epoch (`sub_epoch == 0`):**
   - Only records with `seq = 0`, `epoch >= 1`, `sub_epoch = 0`, an author among `genesis_keys`,
     and this network's id count here.
   - They are grouped by `(epoch, anchors, rules_version, delegate_keys, delegates_required)`. A
     group is **complete** when `genesis_keys_required` different genesis keys signed it.
   - The complete group with the highest `epoch` wins as the active parent appointment (ties under
     the same `epoch` break deterministically by lowest canonical tuple). A node that holds
     another complete group with that number switches to the winner, whichever of the two it
     received first.
   - An appointment starts its epoch under the `rules_version` it names, and under the base
     version of the network definition when it names none: what the anchor nodes raised by
     resolution since is not carried over. Whoever signs an appointment names the version in
     force (`bsb-mesh appoint` refuses to leave it out while a higher one is in force).
   - No complete parent group: `(epoch = 0, sub_epoch = 0)`, starting from `seed_keys` with no
     child delegate keys.
2. **Stage 2 — Child (Delegate) Sub-Epoch (`sub_epoch >= 1` under the winning parent `epoch`):**
   - If the winning parent appointment authorized non-empty `delegate_keys` (threshold
     `M = delegates_required`), records with `seq = 0`, `epoch == root.epoch`, `sub_epoch >= 1`,
     empty `delegate_keys`, an author among `root.delegate_keys`, and effective
     `rules_version >= root.rules_version` are grouped by `(sub_epoch, anchors, rules_version)`.
   - A child group is **complete** when `M` distinct keys from `root.delegate_keys` signed it.
   - If at least one child group is complete under `root.epoch`, the one with the highest
     `sub_epoch` starts `(root.epoch, sub_epoch)` (inheriting `root.delegate_keys` / `M`);
     otherwise `(root.epoch, 0)` applies directly.

Because epochs compare lexicographically by `(epoch, sub_epoch)`, a single offline parent
appointment at `(epoch + 1, 0)` **immediately overrides and revokes** any compromised child
delegate keys from `epoch` — even if an attacker pre-signed `(epoch, 2^53 - 1)`. Two-phase database
loading ensures nodes converge to the exact same `(epoch, sub_epoch)` regardless of whether the
parent or child record arrives first over federation.

### 3.3 Independent resolutions: what the anchor nodes say

Inside an epoch the anchor nodes change the list through **independent resolutions**
(`council.propose`), applied sequentially in finalized **steps** numbered from 1. Let `L` be the
current anchor list at the step in progress (at step 1: the list the epoch started with).

- **Parallel & non-blocking.** Multiple resolutions can be proposed and voted on simultaneously
  without blocking each other or colliding into a void step. A resolution is eligible against `L`
  when it belongs to the current epoch, was proposed by a member of `L`, has not already passed in
  an earlier step, has `voting_secs` within the network's allowed bounds, and `apply_delta(L, add,
  remove)` produces a valid non-empty change to `L`.
- **Full-roster supermajority & non-voters.** Only ballots of members of `L` count. A resolution is
  **live-complete** ("reaches quorum") against `L` when at least `need(|L|)` members of `L`
  currently hold an effective `approve` ballot whose timestamp is `<= deadline_ms`, where
  `need(3) = 2` (tolerating one offline founder in a 3-anchor launch council) and
  `need(n) = floor(2 * n / 3) + 1` for all other `n >= 1`:

  | members | 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 | 9 |
  |---|---|---|---|---|---|---|---|---|---|
  | approvals needed | 1 | 2 | 2 | 3 | 4 | 5 | 5 | 6 | 7 |

  Non-voters and `abstain` voters do **not** shrink the denominator `|L|`; in the tally their effect
  is identical to opposing (preventing DDoS or holiday takeovers).
- **Unilateral anchor self-resignation (with notice period & last-anchor floor).** A resolution
  with `add = []`, `rules_version = null`, and `remove = [proposer]` (where `proposer ∈ L`) is a
  **pure unilateral self-resignation** (published via `bsb-mesh council resign --yes` or
  `council propose --remove <self>`). It requires only the resigning anchor's own `approve` ballot
  (`1/1`) and enters the network's notice period immediately without waiting for other anchors to
  vote; other anchors cannot block or hijack it, and are neither required to vote nor penalized as
  `missed`. It remains subject to the **last-anchor floor** (`apply_delta` forbids emptying `L`, so
  when `|L| == 1` the sole remaining anchor cannot resign and any simultaneous resignation that
  would leave 0 anchors becomes `moot` after an earlier resignation settles in canonical order) and
  to the full **notice period + grace confirmation** (so the resigning anchor can still cancel via
  `council veto` before notice ends, and operators or the genesis key have the full notice window
  to react to a compromised key).
- **Early notice entry & notice-period retraction cutoff.** As soon as a resolution reaches
  `>= need(|L|)` approvals before `deadline_ms`, it immediately enters the notice period without
  waiting for `deadline_ms` to elapse. New `approve` ballots are only accepted with
  `created_at <= deadline_ms`. `reject` and `abstain` ballots (with higher `rev`) remain valid even
  past `deadline_ms` **during the voting and notice periods** so anchors can still change their vote
  and cancel passage before the notice period completes. **Once the notice period finishes and the
  step is decided (settling/grace), vote retractions are locked out** and cannot cancel passage.
- **What bears out a step somebody else reports.** A node takes a step that its pinned peers
  report (3.4), that its own database kept, or that its operator adopts, only when its own
  records **bear the step out**: at least `need(|L|)` members of that step's list `L` backed the
  resolution, that is, proposed it or signed an `approve` of it dated `<= deadline_ms`, whatever
  they signed afterwards (a self-resignation: its proposer is in `L`). The ballots are not
  replayed for this. A ballot carries the date its signer wrote, so a test that asks "did they
  all approve at one moment" can be defeated after the fact: a member whose approval was needed
  signs one more ballot, dated back, long after the step is final, and no node that joins later
  finds the quorum. No replay repairs that, because the records of a step that passed plus such
  a ballot are exactly the records of a resolution that never had its quorum. Whether the
  quorum held at one moment, and through the notice period, is judged by the nodes that are
  there when it happens (3.4); what the records show afterwards is that enough members signed,
  and no record that arrives later takes that away. (The replay is still what raises the
  `former_roster_quorum` alarm.)
- **Audit states & participation statistics.** Every resolution in the current epoch has a
  deterministic audit status (`voting`, `notice`, `settling`, `passed`, `rejected`, `expired`, or
  `moot`). A resolution is `rejected` as soon as `reject + abstain` makes reaching `need(L)`
  mathematically impossible (`|L| - (rejects + abstains) < need(L)`), `expired` when `now_ms >
  deadline_ms` without reaching quorum/finalizing, and `moot` if another passing resolution makes
  its delta invalid or a no-op. On every closed resolution (`passed`, `rejected`, `expired`),
  anchors who did not cast a ballot are tracked separately as **`missed`** ("timed out / absent"),
  distinct from explicit `reject` and `abstain`, and aggregated into per-anchor participation
  statistics (`GET /fed/v1/council?detail=1`, `bsb-mesh council stats`, `/dashboard`).

### 3.4 When a resolution is decided: the notice period

Which complete resolution settles at step `s` is NOT decided by the records alone. If it were,
anybody who later got hold of enough keys of an OLD list (stolen keys, members who were removed)
could sign another resolution for an old step and rewrite the list from there. Instead every node
decides each step once, with its pinned peers, by its own clock, and remembers.

Let `T` be `council_notice_secs` and `G = min(3600 s, T)` the **grace period**. A node keeps a
**chain**: the epoch it is in, the finalized or confirming `resolution_id` of every step it has
decided (and whether that is final), and a parallel `pending` map recording, for each open
resolution currently live-complete against the tip list, the moment this node first observed it
complete.

**Who a node decides with.** Its **pinned peers**: the peers its operator named in
`[federation] pinned_peers`. "More than half of the pinned peers" below always means more than
half of ALL of them, whether or not they answer. Peers a node merely discovered play no part in
any of this: nobody chose them. What a pinned peer says is its answer to `GET /fed/v1/council`
(PROTOCOL.md): whether it is established, its epoch and epoch start, the `resolution_id` it decided
for each step and whether that is final, and the set `ripe` of resolutions whose notice period has
elapsed on that peer for its step in progress. An answer counts for 10 minutes, and only from a
peer that is established, on this network, and in the same epoch with the same epoch start as the
node. A step a pinned peer reports is only ever taken if the records the node itself holds **bear it
out** (3.3): enough members of the node's own list at that step backed the resolution.

For a node that is *established* (section 3.5) and has pinned peers:

a. **Pending & retraction.** When the node first observes an eligible resolution `R` live-complete
   before its `deadline_ms`, it records `first_complete_at_ms` (its own clock; never earlier than
   the moment that step came into progress). `R` is pending and has no effect yet. If `R` loses
   live quorum before finalizing (because one or more anchors switched to `reject` or `abstain`), `R`
   is immediately removed from `pending` (regaining quorum before `deadline_ms` restarts its notice
   timer from zero). Once `T` has passed while `R` remains live-complete, `R` is in the node's
   **`ripe`** set. Multiple resolutions can be pending and ripe in parallel.

b. **Taking a step from the pinned peers.** If more than half of the pinned peers report the same
   `resolution_id` for the step in progress (final or not), and the records bear it out, the node
   decides the same: as final if more than half call it final, else not final. (If the records do
   not bear it out yet, the node waits for the records.)

c. **Deciding itself (canonical tie-breaker, no Void).** Otherwise, a resolution `R` is ready to
   settle at the step in progress when (1) `R` is `ripe` on this node; (2) the node has completed a
   pull that began after `R` became ripe and reached everything more than half of its pinned peers
   had to offer; (3) `R` is `ripe` or decided for this step on more than half of (its pinned peers
   and itself). If multiple resolutions are ready at the same moment, the node deterministically
   picks the one with the smallest `(propose.created_at, resolution_id)`. The step settles with `R`
   (not final yet, d); any other ready resolutions remain open and are evaluated against the updated
   list at the next step.

d. **Until a decision is final** the node goes on listening to its pinned peers:
   - if more than half of them report a `resolution_id` for the step as final, and it is
     borne out, the node takes that outcome as final (also when it is the outcome the
     node already holds);
   - else if `R` lost live quorum AND no pinned peer has finalized `R` AND this node is an unbacked
     minority (`<= 1/2` of pinned peers reporting `R` while peers are undecided or backing another
     resolution), the premature unfinalized decision is dropped so the node rejoins the undecided
     majority (otherwise, post-notice retractions are locked out once `R` has settled);
   - else if more than half of the pinned peers have converged on a different borne-out
     `resolution_id` for the step (or a different locally-ripe conflicting resolution with an
     earlier `(created_at, resolution_id)`), the node switches to it;
   - otherwise a settled decision `R` becomes final when the pinned peers **back** `R` deep enough
     and it has stood for `G`. A decision that is not final has a **count**, which the node reports
     with it: the highest number `n` for which more than half of the pinned peers report the
     **same** `resolution_id = R` for that step, each with a count of at least `n - 1` (or as
     `final`; no such `n`: 0). `R` becomes **final** when its count reaches 8, it has stood for `G`,
     and it is borne out.

   In plain words: a decision is final when peers back the exact same resolution eight levels deep.
   Nodes that back each other (a clique, a ring, two nodes that pin each other) raise each other's
   count by one with every exchange of answers and are there within minutes. A node that hangs on a
   peer whose own decision nobody backs stays one above that peer: it makes nothing final, and when
   that peer changes its decision, it follows.

   No step is final before the steps in front of it. Whenever a step's outcome changes, what was
   decided after it is dropped and decided again. **A settled resolution takes effect when its
   decision is final**, not before, so no node applies a list and takes it back.

e. **A node cut off from its pinned peers** (not more than half of them answering) decides
   nothing, makes nothing final, and keeps the list it has. The same holds while the pinned
   peers answer but do not decide themselves.

f. **After that.** Once a step is final on a node, nothing that arrives later changes it there,
   whoever signed it, except a genesis appointment (3.2) or its operator (`council adopt`,
   `council import`). Incoming resolutions and ballots are checked for two **alarm** conditions:
   - **`expired_backdated_quorum`**: an expired resolution that never passed yet accumulated
     `>= need(L)` timely approvals (with timestamps `<= deadline_ms`) against the current roster
     (indicating withheld/backdated approvals or clock tampering).
   - **`former_roster_quorum`**: a resolution that did not pass at an earlier finalized step yet
     accumulated `>= need(L_old)` timely approvals from that step's former roster (indicating stolen
     old keys or removed members attempting to rewrite history).
   - **`unsupported_rules_upgrade`**: the network's `active_rules_version` (enacted by a finalized
     council resolution or genesis appointment) exceeds this binary's `MAX_SUPPORTED_RULES_VERSION`.
     The node fails closed (`503`) until upgraded.
   At most 8 alarms are kept per step and 256 in all; they are persisted in the chain file (along
   with `recheck` timestamps so restart never drops active warnings), shown in the log,
   `/fed/v1/council`, `/fed/v1/network-definition`, telemetry and the dashboard, and cleared by the
   next genesis appointment.

**A node without pinned peers** has nobody whose word it could take, and no way to know whether
the records it holds are all there are. So:

- It decides **by itself** only where nobody else can have a say: when it **does not federate**
  (`[federation] enabled = false`: no record reaches it but through its own door), or when it is
  **the only anchor node** (the list its step in progress is measured against is its own node
  key and nothing else, so every complete resolution carries its own signature; the `council`
  commands sign through the signer's own node). It then goes by the records it holds and its own
  clock: a ripe resolution (earliest `(created_at, resolution_id)` if multiple) settles after `T`
  and becomes final `G` later if still live-complete.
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
  `bsb-mesh.council.json`; deleting `bsb-mesh.db*` to rebuild a database leaves it alone), and is
  also automatically mirrored to `meta.council_chain_json` inside the database (SQLite or
  PostgreSQL, leaving the four immutable genesis tables untouched). When `.council.json`
  is absent, the mirrored JSON is restored automatically only after `verify_mirrored_chain` verifies
  its `network_id`, `epoch_start`, and that every finalized step is borne out by the
  node's own signed event log (so a tampered database mirror cannot forge an anchor roster). A
  corrupted chain file that cannot be read stops a node that is starting; a running node goes on
  with the copy it holds in memory, writes the file again and says so. A chain made under another
  network id does not carry over: under a new definition the node starts as not established
  (section 7).

### 3.6 A network without notice period

With `council_notice_secs = 0` there is no chain to speak of. The list is a function of the
records alone: in each iteration, eligible live-complete resolutions against the current list `L`
are ordered by `(propose.created_at, resolution_id)`, the first one applies its delta to `L`, and
the process repeats until no eligible live-complete resolution remains (with `min_voting_secs = 1`
s). Every node is established, pinned peers play no part, and any later arrival or vote change
replays deterministically from the records. That is right for tests and for a private network whose
anchor keys are all in one hand, and for nothing else.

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
- **No list without the current members.** A resolution only settles with timely `approve` ballots
  meeting the required quorum (`need(|L|)`, section 3.3) of the entire list in force at that step,
  as the deciding node knows it. Fewer cannot pass a resolution (and non-voters never shrink the
  threshold). Pinned peers cannot invent a list either: what they report counts only where the
  node's own records bear it out.
- **A ballot signed later keeps nobody out.** What bears out a step is that enough members
  signed for it in time; a ballot dated back and signed after the step is final changes that
  on no node, old or new.
- **Fewer than half of a node's pinned peers, lying or silent, cannot make it take an
  outcome.**
- **An ordinary change goes through by itself** on every node for which more than half of its
  pinned peers answer and are able to decide themselves, whatever the shape of the network.
- **Parallel resolutions do not collide or stall each other.** Multiple independent proposals can
  be voted on at the same time; if two become ripe simultaneously, nodes apply the canonical
  `(created_at, resolution_id)` winner first and continue evaluating the other against the new
  roster.
- **The genesis key overrides**, at once, on every node that is established.
- **Nothing happens in the dark.** Every established node shows open resolutions, ballot tallies,
  per-anchor participation statistics, and alarms, and a change is public for `T` before it settles
  on any node whose pinned peers do not rush it (limit 4).

Known limits. These are the fires the genesis key is for, or the operator's job.

1. More than two thirds of the current anchor nodes, acting together, get any resolution settled
   after the notice period, and at once on every node of which they are more than half of the
   pinned peers (limit 4). (More than half already own the daily decisions of section 4.) The notice
   period is the time everybody else has to see it and call on the genesis key holder; it is
   that only on nodes whose pinned peers are not mostly the colluding nodes.
2. A change takes `T + G` after reaching quorum to take effect, also the removal of an anchor node
   that misbehaves. It has one voice among the anchor nodes meanwhile. Only the genesis key is
   faster.
3. A third or more of the current anchors going permanently offline (or refusing to vote) prevents
   new resolutions from reaching `> 2/3` approval. That blocks changes until the genesis key
   intervenes; it never passes a change.
4. **A node trusts its pinned peers.** More than half of a node's pinned peers choose, among the
   outcomes the records allow, the outcome of every step that is not final on that node. For a
   NEW node that is every step, including a resolution historically signed by stolen old keys. On
   an established node it is the step in progress: together with more than two thirds of the
   anchor keys they can make the node take a change BEFORE its own notice period is over, and
   they can stall the node by not answering. They cannot invent a list nobody signed, and they
   cannot change a step that is final on the node. (What the records bear out is that enough
   members signed for a resolution in time, not that they stood behind it at one moment: for a
   step a node takes from its pinned peers, that they did is the pinned peers' word.) The
   answer of a pinned peer is not signed; it is as good as the connection to it (use `https`).
5. **Pinned peers have to answer, and to decide.** With not more than half of its pinned peers
   answering `/fed/v1/council`, a node decides nothing and makes nothing final: with one or two
   pinned peers it needs every one of them, with three two, with five three. Pinned peers that
   answer but cannot decide themselves (they are cut off in turn, or have no pinned peers) back
   nothing either. A node that pins too few, or peers that are often down, stops following
   changes of the list until they are back (it keeps the list it has). Two nodes that pin only
   each other plus one node that is gone wait for each other for good: `council adopt`.
6. **A node without pinned peers follows changes of the list only while it is the only anchor
   node** (or does not federate). The only anchor node decides from the records its own node
   holds: a resolution signed with its key through ANOTHER node (`--force`) while it is down, or
   `council establish` on a node that lost chain file AND database in a network whose list has
   a history (its records have not arrived yet, so the command cannot see it: use `council
   adopt` there), can leave it with another outcome than the nodes that pin it expect. So can a
   database or chain file of that node restored from an older backup, and federation switched off
   for a while on a node that is not really alone.
   From the moment the list names a second anchor node the creator of a network needs pinned
   peers; until it has them, it and the nodes that pin only it stop following changes: a
   network whose nodes all pin the creator stops at the creator's first admission until the
   creator pins somebody.
7. Nodes that pin only each other and were all away during a step agree with each other about
   it, not with the rest of the network. Whoever holds more than two thirds of the keys of the
   list at the step they missed can give such nodes any list after `T + G`.
8. Post-notice vote retractions are locked out once a step is decided, preventing late retraction
   splits during the grace period. In the extreme boundary case where a retraction arrives moments
   before the notice period expires so a fast minority prematurely decides while the majority stays
   undecided, the unbacked minority automatically drops its unfinalized decision unless pinned peers
   are simultaneously broken/partitioned symmetrically; in any remaining split, affected nodes
   report `differ > 0` against their pinned peers so `council adopt` or a genesis appointment
   reconciles them.
9. After every node lost its chain: the genesis key names the list (a new epoch has no steps
   yet), the operators of the nodes the others pin run `council establish` (enough of them that
   every other node has more than half of its pinned peers established), the rest follow.
10. Clocks have to run at about the right speed. A node whose clock jumps forward by days counts
    a notice period as over that is not (the others' clocks hold it back, 3.4 c 3).
11. A stolen genesis key acts at once (section 5).

## 4. What anchor nodes decide (multi-site aware)

Active anchor nodes automatically host every built-in site (`Bilibili`, `YouTube`, ...). Site-scoped
rules (`video_category` locks and `segment.cid_migrate`) are strictly isolated by canonical
`service`; global rules (`segment` hides, `pubkey` / `legacy_user` bans, and bridge `trust` units)
apply network-wide (forbidding `service` on `trust.attest` for those subject types).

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
| `regular` a key (rule set 9) | more than half; signed by each anchor node's settlement (4.6) |
| `revoke` | takes the author's own statement back |

From rule set 9 on, a `regular` or `revoke` statement about a key can name up to 50 more keys in
`subject_ids` (lowercase key ids, strictly ascending, none of them `subject_id`); it is its
author's statement about each of them. Under rule set 8 a record with `regular` or `subject_ids`
counts for nothing, and in particular does not stand in the place of an older statement of its
author: a node whose binary predates rule set 9 declines such a record and never holds it.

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
  counts once per unit (the newest of their votes there). **From rule set 9 on: once in all**,
  the newest of their votes at any bridge of a unit, in the unit that received it. (Once per
  unit let one person stand behind two units by voting at two anchor nodes, and so take a
  segment out of service alone.)
- **the crowd**: any other key `1000` (from rule set 9 on: any other key that is not regular,
  see "The community" below); a legacy user behind any other bridge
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

**The community (rule set 9).** The votes of regular keys (4.1, 4.6) are not part of the crowd.
They are counted one each:

- A segment is out of service when the regular keys against it, less at most 2 of those for it,
  are 3 or more. Two are never enough; three are when nobody of the community voted for the
  segment; five always are. The community only takes out of service: it never brings back what
  the units or the genesis data left out.
- A segment moves to another category when the regular keys that ask for that category, less
  at most 2 of those who ask for the category it has by the rules above, are 3 or more; among
  several such categories the one with most votes, then the one that sorts first.
- Not when the segment is **protected**: it is locked; or it was submitted by an anchor node or
  a key of a unit with that key itself (not by a legacy user through a bridge); or such a key
  itself voted for it (for the category: voted on its category). So any one anchor node keeps a
  segment in service against the community by voting for it. And the community moves nothing
  out of or into a category that is locked for the video.
- A key has one vote on a segment, its newest (`up`, `down`, `undo` or a category), and a
  submitter's own votes are the submitter's (above), so nobody is counted twice. When a key
  stops being regular its votes are the crowd's again, at once.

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

### 4.6 Regular keys and the settlement (rule set 9)

A key is **regular** while more than half of the anchor nodes say so in their newest statement
about it (`regular`), and it is neither banned nor a key that carries authority itself. Like
every statement it is asked now.

Nobody signs these statements by hand. Once a day (after 05:00 Asia/Shanghai, and soon after
rule set 9 comes into force) each anchor node goes through the records it holds, signs for the
keys that qualify, and takes its statement back (`revoke`) for those that no longer do. This is
what an anchor node does, not something every node computes: each anchor node judges by its own
records, clock and settings (`[settlement]`), and more than half of them decide. With the
default settings a key qualifies when

- it has at least 5 segments of its own in service that the anchor node received at least 7
  days ago (the day a record ARRIVED: the date in a record is written by its author);
- on no day of the last 30 the anchor node received more than 100 votes signed by it, or more
  than 20 votes against segments (downvotes and votes for another category). A node's door
  holds its own users to limits; somebody who runs a node of their own is behind no door, and
  is held to them here;
- it is not banned and not a key of a unit, and this anchor node's own newest statement about
  it is not a ban (a ban one anchor node signed is not in force yet, but that node does not
  call the key regular in the meantime).

An anchor node that has 20 statements or more does not take back more than half of them in one
settlement: that is what a node with half its records missing would do.

A statement an operator signs by hand (`bsb-mesh sign-attest --action regular`) is a statement
like the others: the next settlement takes it back if the key does not qualify by that anchor
node's own records. An operator who wants to decide by hand switches the settlement off
(`[settlement] enabled = false`).

A legacy user (no key) is not regular in this sense: their votes are part of the unit of the
bridge they vote through, or of the crowd (4.3). A bridge that belongs to a unit asks at its own
door whether a user is a regular contributor before it takes a vote against a segment
(PROTOCOL.md section 1).

## 5. The genesis key (parent & child certificates)

**What it can do**: name the anchor nodes of its own network and optionally raise the in-place
`rules_version`, at once (section 3.2); in addition, the root **parent genesis key(s)** can
authorize, rotate, or revoke day-to-day **child delegate certificates** (`delegate_keys`). It does
not vote, hide, ban, or report statistics.

**What it is for**: emergencies. The anchor nodes look after their own list; a network that needed
its genesis key for everyday changes would not be run by its community. The genesis key is the
way out when the anchor nodes cannot or will not put things right themselves: more than two
thirds of them collude, the list is deadlocked (too many members gone to reach quorum), keys were
stolen, or nodes lost their chains. An appointment is taken at once by every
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
list (and any previously authorized child delegate keys remain active in the current parent epoch,
though they can no longer be rotated or revoked if the parent keys are lost).

**If it is stolen**: if a **child delegate key** is stolen, the offline **parent genesis key(s)**
simply sign parent epoch `epoch + 1` with `--revoke-delegates` (or new `--delegate-keys`),
revoking the compromised child key and overriding all of its appointments in-network without
changing `network_id`. If the root **parent genesis key(s)** listed in `[network] genesis_keys`
are stolen up to `genesis_keys_required`, there is no way to revoke a root parent genesis key
inside its network; the way out is a new network definition (section 7).

**Numbers only go up, and each is used once.** An appointment can only be replaced by one with a
higher number, and the highest possible number can never be replaced. Count up by one. A second
list under a number already used throws away what the anchor nodes decided since (3.2).
`bsb-mesh appoint` refuses a used number and warns about a skipped one where it can see the
records (with `--config` on a machine that holds the database), and says so where it cannot.
An appointment that was signed and never published stays valid until a higher number is in
force: destroy the file, or use the number.

**Parent & child certificates (delegation and revocation inside the network).** While the root
`genesis_keys` listed in `[network]` are immutable (part of `network_id`), operators can keep the
parent root key(s) in deep offline cold storage (for example 2-of-3 paper/hardware shards) and use
a parent appointment (`--sub-number 0 --delegate-keys <child1>,<child2> --delegates-required <M>`)
to authorize 1-of-1 or M-of-N **child delegate keys** for day-to-day emergency response:

- Child keys can sign child appointments (`--number <parent_epoch> --sub-number 1, 2, ...`) to
  reset the anchor list or enact non-downgrading `rules_version` upgrades under that active parent
  epoch, without ever touching the cold parent key(s).
- Child keys **cannot** sub-delegate or modify `delegate_keys`.
- If a child key is ever lost or compromised, the offline parent key(s) sign `--number <parent_epoch + 1>`
  with `--revoke-delegates` (or rotated `--delegate-keys`), immediately revoking all old child keys
  and overriding any `(parent_epoch, sub_epoch)` records the compromised child key signed, **without
  changing `network_id`**.

## 6. Operating

```bash
# A new network. The genesis key is made elsewhere and only its public half is given; this node
# becomes the first anchor node.
bsb-mesh keygen --genesis --out genesis.key             # on the machine that keeps the key
bsb-mesh init --new-network --genesis-key <public half> --config config.toml --data-dir ./data

# Joining a network: with its network file (or nothing at all for the main network).
bsb-mesh init --network-file their-network.toml --config config.toml --data-dir ./data
```

**Changing the list, as an anchor node.** The commands talk to the running node (the one of
`--config`, at the address it listens on), sign with the node's own key, and publish through that
node so that it holds everything its key signed. They refuse to sign through another node without
`--force`. Every resolution is independent and non-blocking; the CLI exits immediately after
publishing the signed event.

```bash
bsb-mesh council status                      # current anchors, open resolutions, voting rules,
                                             # alarms, and pinned-peer agreement
bsb-mesh council propose --add <node key> --voting-days 7 --reason "admit new anchor"
                                             # create an independent resolution (also --remove,
                                             # --voting-hours, --voting-secs; default 7d, mainnet 3..30d)
bsb-mesh council resign --yes --reason "retiring server"
                                             # unilaterally step down as an anchor (1/1 self-approved,
                                             # enters 3d notice immediately; forbidden if last anchor)
bsb-mesh council vote --resolution <id> --choice approve|reject|abstain --reason "..."
                                             # cast or update your ballot on a specific resolution
bsb-mesh council sign --proposal <id>        # shorthand for `council vote --choice approve`
bsb-mesh council veto --proposal <id>        # shorthand for `council vote --choice reject`
bsb-mesh council list [--all]                # list active resolutions (--all includes closed history)
bsb-mesh council show <id>                   # full audit detail & every anchor's ballot on one resolution
bsb-mesh council stats                       # per-anchor participation stats (approve/reject/abstain/missed)
bsb-mesh council propose --upgrade-rules-to 9 --reason "rule set 9"
                                             # put a newer rule set in force. Every node has to run
                                             # a binary that knows it by then: one that does not
                                             # stops serving (3.4 f)
```

- Multiple resolutions can be proposed and voted on in parallel. The proposer starts with an
  implicit `approve` (`rev = 0`) and can later override it with `council vote` (`rev >= 1`).
- Once `>= need(|L|)` members of the entire current anchor roster (`2/2` at `n = 2`, `2/3` at
  `n = 3`, `floor(2n/3) + 1` for `n >= 4`; or `1/1` for self-resignation) have `approve` ballots
  with timestamps `<= deadline_ms`, the resolution immediately enters the notice period (`T`, 3
  days on mainnet) and then takes effect after grace confirmation (`G`) on every node whose pinned
  peers answer (3.8, limits 5 and 6).
- **Changing a vote / notice-period retraction**: An anchor can update its ballot on an open
  resolution (`rev` increments automatically up to 32). New `approve` ballots are refused after
  `deadline_ms`, while `reject` and `abstain` retraction ballots remain accepted during the voting
  and notice periods — if approvals drop below `need(|L|)` before the notice period completes, the
  resolution is withdrawn from `pending`. Once the notice period finishes and the step enters grace
  confirmation (`decided`), retractions are locked out (section 3.3).
- The commands refuse to sign through a node that is not established, that is on another
  network than `--config`, and (without `--force`) through a node that is not the signing key's
  own, or that decided a step differently from one of its pinned peers.
- `council propose` on the only anchor node of a network warns that the node needs pinned peers
  once the proposed list is in force (3.4, the last paragraph).

**The genesis key (parent & child certificates), in an emergency.** On the machine that holds it;
no network access needed.

```bash
# 1. Parent root key appoints anchors AND issues 2-of-3 child delegate certificates (parent epoch 1):
bsb-mesh appoint --network-id <network id> --key /cold/parent1.key \
  --number 1 --anchors <node1>,<node2> \
  --delegate-keys <child1>,<child2>,<child3> --delegates-required 2 \
  --out parent-1.json

# 2. Later emergency: authorized child keys reset anchors under parent epoch 1 (epoch 1.1) without touching cold storage:
bsb-mesh appoint --network-id <network id> --key /warm/child1.key \
  --number 1 --sub-number 1 --anchors <node1>,<node3> --out child-1-1a.json
bsb-mesh appoint --network-id <network id> --key /warm/child2.key \
  --number 1 --sub-number 1 --anchors <node1>,<node3> --out child-1-1b.json

# 3. Revoke or rotate compromised child certificates using the cold parent key(s) (parent epoch 2 overrides all 1.*):
bsb-mesh appoint --network-id <network id> --key /cold/parent1.key \
  --number 2 --anchors <node1>,<node3> --revoke-delegates --out parent-2-revoke.json

curl -X POST https://any-node.example/fed/v1/events \
  -H 'Content-Type: application/json' -d @parent-1.json
```

For a parent appointment, `--number` is one more than `appointment_seq` in `/fed/v1/network-definition`.
For a child appointment, `--number` equals the active parent `appointment_seq` and `--sub-number` is
one more than `appointment_sub_seq` (starting at `1`). With M-of-N keys, `M` holders sign the exact
same parameters and POST each signed JSON event. An appointment starts its epoch under the rules
version given with `--rules-version` (without it: the base version of the network definition).
Where the anchor nodes have raised the version by resolution, `bsb-mesh appoint` refuses to sign
without `--rules-version`: pass the version in force to keep it.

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
- Keep `bsb-mesh.council.json` (next to the database) when you rebuild or move a node. It is small
  and is also mirrored automatically into the database's `meta` table (`council_chain_json`). A node
  that loses both takes the history back from its pinned peers by itself, or from a node that has it
  (`council adopt`), or from its backup (`council import`).
- `curl https://any-node.example/fed/v1/network-definition` shows `anchors`, `appointment_seq`,
  `council_steps` and under `council` the chain digest, pending changes, alarms and how the node
  compares with its pinned peers. `chain_digest` stands for the list a node applies and the
  final steps that led to it: two nodes with the same digest apply the same list.

A node that becomes an anchor node signs for its bridge within the hour (at once after a
restart).

**Regular keys (rule set 9)** are signed for by each anchor node's daily settlement (4.6):

```bash
bsb-mesh node settle --dry-run               # what this anchor node's settlement would change
bsb-mesh node settle                         # run it now
```

**Many statements at once.** A statement is one record per subject (4.1); these commands sign a
whole table of them, and second what other anchor nodes signed
([DEPLOYMENT.md](DEPLOYMENT.md) section 8):

```bash
bsb-mesh node suspicious --csv > list.csv    # contributors most of whose newest segments were
                                             # voted out, as a table to look through and cut down
bsb-mesh node ban-list --file list.csv [--dry-run]
                                             # sign `ban` / `hide` / `revoke` for every row
bsb-mesh node cosign [--dry-run]             # sign the bans and hidings of other anchor nodes
                                             # that are not in force yet
bsb-mesh node list-impact --add <node key> --remove <node key>
                                             # before proposing a change of the list (3.7): which
                                             # bans, hidings, locks, regular keys and units would
                                             # stop or start to count with the list as it would be
bsb-mesh node sources [--peer <url> [--csv]] # what unpinned peers brought: records of authors
                                             # this node did not know, by the peer they came from
```

Nothing about them is a rule of its own: each row becomes an ordinary `trust.attest` record of
this anchor node, and counts when more than half of the anchor nodes say the same.

## 7. Changing the network definition

Consensus event and rollup records are not bound to a network; council governance records
(`council.appoint`, `council.propose`, and `council.vote`) — as well as presentation-only signed
statements (`PROTOCOL.md` §8) — are. Moving a network to a new
definition (new rules, another genesis key after a theft or for a new holder, other parameters)
means: the operators who agree put the new `[network]` section in place. They keep their
databases; the new definition's `seed_keys` name the anchor nodes to go on with, and earlier
appointments and list changes, made for the old network id, are void. Nodes that do not follow
stay on the old network and are no longer synced with.

This is the only way to replace a root parent genesis key (`[network] genesis_keys`), and it needs
the operators' agreement, not the old key's. (Child delegate keys, by contrast, are rotated or
revoked in-network by the parent genesis key without changing the network definition; section 5.)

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
