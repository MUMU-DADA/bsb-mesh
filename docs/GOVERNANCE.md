**English | [简体中文](GOVERNANCE.zh-CN.md)**

# How a bsb-mesh Network Is Governed

This document explains in plain language and diagrams how a `bsb-mesh` network works and who has authority over what.
The complete, exact specification with every formula and constant lives in [ANCHORS.md](ANCHORS.md); wherever the two differ, [ANCHORS.md](ANCHORS.md) is authoritative.

Like an open cryptographic algorithm, every rule is public: anyone can replay the signed records under the same rules and verify whether any node is playing by the book.

## 1. Who Is in the Network

![Three roles in a bsb-mesh network](images/overview.svg)

- **Users**: submit segments and vote via browser extensions or client apps. They can connect to any node.
- **Nodes**: anyone can run a node. Nodes sync with one another, hold the same set of signed records, and compute the exact same results under the same rules.
- **Anchor nodes**: nodes whose authority counts. Hiding segments, banning users, skip/census statistics, and changes to the anchor list itself are all decided **jointly** by anchor nodes — with several anchor nodes, no single one decides alone. (Two things one anchor node can do by itself: take back a segment that was submitted through its own bridge, and, from rule set 9 on, keep a segment in service against the community by voting for it.)
- **Genesis key (parent genesis certificate / child genesis certificate)**: the offline last-resort backstop. Used only in emergencies to reset the anchor list (or activate an in-network rule upgrade); the root **parent genesis certificate** can also issue, rotate, and revoke day-to-day **child genesis certificates**. It stays unused in normal operation and only steps in when the anchor nodes cannot resolve a crisis on their own.

## 2. What Defines a Network

![What defines a network](images/networks.svg)

The genesis data fingerprint, genesis public keys, starting anchor list, and all consensus rules and parameters together form the **network definition**, whose hash is the `network_id`. Only nodes with the same `network_id` sync with each other; changing even one item creates a separate, unrelated network.

- **Mainnet**: the network established by the project founders with their genesis keys, whose public definition (`networks/mainnet.toml`) is compiled into the binary; `bsb-mesh init` and `sudo bsb-mesh join` join mainnet by default.
- **Community networks**: anyone can launch an independent network with their own genesis key (`bsb-mesh init --new-network`) and share the exported network file for others to join (`bsb-mesh init --network-file <file>`). The binary contains no private keys, and nobody holds special privileges over another network.

> **Mainnet key isolation warning**: Apart from council governance events and presentation-only `SignedStatement` records, regular events and attestations do not carry `network_id`. **Never reuse testnet node keys, bridge keys, or genesis keys on mainnet** — otherwise bans or votes signed on testnet could be replayed verbatim onto mainnet.

## 3. How a Submission Becomes the Same Result Everywhere

![How a submission becomes the same result everywhere](images/records.svg)

Nodes have no local override over consensus: local configuration only controls what a node admits at its door and how fast it runs, never the calculated result.

## 4. Who Can Decide What

![Who can decide what](images/powers.svg)

Key takeaways:

- Whenever a network has multiple anchor nodes, hiding a segment, banning a user, or locking a category requires a **majority (> 50%)** of anchor nodes to sign the same attestation.
- Anchor status applies **retroactively as of today** to everything a node has ever signed: when a new anchor node joins, its earlier attestations take effect immediately; when an anchor node is removed, everything it ever signed loses authority at once (segments it hid are restored unless enough of the remaining anchor nodes say the same, and its skip reports drop to zero). Replacing a rogue anchor node automatically undoes its actions.
- Anonymous votes can be farmed indefinitely, so all anonymous crowd votes combined are capped at **at most 1 vote** and can never independently take a segment down or restore a removed one.
- **From rule set 9 on, regular contributors count.** A key is a regular contributor once it has at least 5 segments of its own in service for a week; the anchor nodes say so automatically, once a day. Three regular contributors voting against a segment take it out of service (votes for it offset at most two of them), and the same number moves it to another category. They cannot touch a locked segment, a segment an anchor node submitted or voted for, or a locked category, and they never bring back a segment that is out of service for any other reason. A user of an old extension (no key of their own) is one voter, at however many anchor nodes they vote.
- **The rules are checked by a machine.** They are written down as a formal model in [`formal/`](../formal/README.md) (Lean 4), with the properties above stated as theorems (who counts as a regular contributor is an input of the model), and the node is tested against that model case by case.

## 5. How the Anchor List Changes

![How the anchor list changes](images/listchange.svg)

Day-to-day membership changes (admitting new anchor nodes or removing offline/malicious ones) are decided by the anchor nodes themselves through **independent resolution events** — **no genesis key needed**, and parallel resolutions never block one another:

1. **File an independent resolution (`council.propose`)**: any current anchor node signs a resolution specifying nodes to add (`--add`) and/or remove (`--remove`), or an in-network rule upgrade (`--upgrade-rules-to <version>`), with a reason and optional voting window (**default 7 days**; mainnet allows **3 to 30 days**). Each resolution gets its own ID (its `event_id`), so multiple resolutions can be proposed and voted on in parallel without blocking or colliding with one another. The command returns immediately and counts the proposer's implicit `approve` vote.
2. **Vote per resolution (`council.vote`)**: before the voting deadline, each current anchor node explicitly votes `approve`, `reject`, or `abstain` on a specific resolution ID (with an optional reason).
   - **Quorum is calculated strictly over all current anchor nodes**: 2 anchors require unanimous `2/2`, 3 anchors require `2/3` (`2` votes, tolerating 1 offline node), and 4 or more anchors require strictly more than two-thirds (`floor(2n/3) + 1`). **Non-votes and abstentions never shrink the denominator** — for tallying they act like rejections (preventing stall tactics or sneaking a vote through while operators are away).
   - **Missed votes are tracked separately for accountability**: once voting closes, anchors that failed to vote before the deadline are explicitly recorded as **`missed`**, separate from `reject` and `abstain`, and rolled into per-anchor governance participation metrics (`bsb-mesh council stats`).
3. **Enter notice as soon as quorum is met**: the moment `approve` votes reach quorum before the deadline, the resolution **immediately** enters the 3-day notice period (no need to wait out the remaining voting window). During notice, every node displays the pending resolution publicly while it still has no effect. Resolutions that fail to reach quorum by the deadline automatically become `expired`, and resolutions where `reject + abstain` makes quorum mathematically unreachable close immediately as `rejected`.
4. **Confirmation**: once the 3-day notice period finishes, each node spends about 1 hour confirming the exact same resolution ID with its pinned peers; the change is finalized only after a majority of pinned peers confirm the same outcome.
5. **Enactment and in-network rule upgrades**: the new anchor list (or new `active_rules_version`) takes effect and each node archives the step on disk. From that point on, nobody can rewrite that step. If a resolution or genesis appointment raises `active_rules_version` beyond the maximum rule version supported by an older binary, outdated nodes immediately raise an `unsupported_rules_upgrade` alarm and return `503` on read/write APIs to prompt an upgrade — without changing `network_id`.
6. **Unilateral anchor self-resignation (self-removal only)**: an anchor node choosing to step down cleanly can run `bsb-mesh council resign --yes` (or file a `council.propose` containing only `--remove <self>` with no additions or rule upgrades). Such a resolution **requires no votes from other anchors** (`1/1` self-confirmation enters the **3-day notice + confirmation period** immediately), other anchors can neither block it nor be marked `missed` for it, and the resigning anchor may still withdraw via `council veto` during notice. It is subject to the **last-anchor floor**: resignation is forbidden when only 1 anchor remains (if the last 2 anchors resign concurrently, deterministic ordering enacts the earlier one and automatically voids the second so the network can never collapse to an empty list).

Why require a notice period instead of enacting as soon as enough signatures exist?

- **Prevent retroactive history rewrites.** If signatures alone decided the list, someone who later stole enough old keys (or former anchors colluding after removal) could backdate an alternative resolution for an earlier step and rewrite everything afterward. With a notice period, every node archives each completed step in real time; late or backdated records signed by old lists are rejected and raise an alarm.
- **Prevent silent takeovers.** Three days gives everyone time to notice, retract votes during notice, or alert the genesis key holders if needed.

What if someone changes their mind mid-way? Throughout both the **voting window and the 3-day notice period** (even after the original voting deadline has passed), any approving anchor node can change its vote to `reject` or `abstain` (`bsb-mesh council vote --resolution <id> --choice reject` or `council veto --proposal <id>`). If active approvals drop below quorum, the resolution immediately exits the notice queue and will not take effect. **Once the 3-day notice period ends and confirmation begins, vote retractions lock and can no longer cancel that step** (preventing a last-second retraction from splitting nodes that already finalized from those that rolled back). If multiple resolutions finish notice at the same time, the entire network applies the one with the earlier creation timestamp first in deterministic order and re-evaluates the remaining resolutions independently against the updated list.

## 6. How a New Node Learns the Anchor List History

![How a new node learns the anchor list history](images/newnode.svg)

Because every enacted step is archived by nodes at the time it finishes, a newly joining node asks its pinned peers (`pinned_peers` in `config.toml` — the nodes its operator explicitly chose to trust) and verifies their answers against the signed records it holds. Until the anchor list is established, the new node refuses to serve segments (avoiding serving content that has already been hidden or banned).

This applies to running nodes too: **every node decides list transitions together with its pinned peers.** For a change to take effect on a node, both its own notice period and a majority of its pinned peers' notice periods must finish; changes missed while offline are adopted from a majority of pinned peers upon reconnect. Random peers discovered dynamically have no say in governance. Therefore:

- **In any multi-node network, every node should pin at least 3 peers operated by different people**, ideally anchor nodes. A node only follows list changes when a majority of its pinned peers respond and agree; when they cannot be reached, it keeps its current list unchanged.
- **A node with no pinned peers** decides on its own only while it is the sole anchor on the list (when nobody else can sign a valid change — the initial state of a network founder). **As soon as a second anchor node joins the list, the founder must pin other anchor nodes**, otherwise it stops following list changes and any node pinning only the founder stalls as well. The node warns loudly in logs, `council status`, and the dashboard when this happens.

Each node stores its council history in a small sidecar file next to the database (`bsb-mesh.council.json` alongside `bsb-mesh.db`) and automatically mirrors it into the database's `meta` table (`council_chain_json`). Keeping `*.council.json` when rebuilding a database — or keeping the database when a container recreation loses the local sidecar — lets the node recover its anchor list cleanly on startup.

## 7. Genesis Key (Parent / Child Genesis Certificates): Emergency Backstop Only

The genesis key exists to **reset the anchor list** in an emergency (and optionally activate an **in-network rule upgrade**; the root **parent genesis certificate** can also authorize/revoke day-to-day **child genesis certificates**). An appointment takes effect immediately and overrides prior anchor decisions. A genesis key does not vote, hide segments, ban users, or report statistics, and no running node needs it.

It is a safety net, not day-to-day management:

| Situation | Who handles it |
| --- | --- |
| Admitting a new anchor node or replacing an offline/rogue minority | The anchor nodes themselves (Section 5) |
| One anchor node's key is stolen | The anchor nodes themselves: replace it via resolution |
| Very old keys are stolen and used to rewrite history | Nobody needs to act: rejected automatically, alarm raised |
| A quorum of anchor nodes collude (`2/3` at 3 nodes, `> 2/3` at 4+) | **Genesis key (parent / child cert)**: visible during notice; holder resets the list |
| Deadlock (too many anchors offline to reach quorum) | **Genesis key (parent / child cert)** |
| Emergency that cannot wait 3 days | **Genesis key (parent / child cert)** |
| Many nodes lost their archives and cannot establish the list | **Genesis key (parent / child cert)** issues a fresh appointment; operators of widely pinned nodes run `council establish`, and all other nodes follow automatically |

Key properties:

- **Every use is public across the network**: an appointment is a signed public record showing its epoch number and signers on every node.
- **Two-tier hierarchy — cold-storage parent genesis certificate + day-to-day child genesis certificates**: the root genesis key baked into the network definition (**parent genesis certificate**, strongly recommended as an offline multisig such as `2-of-3`) holds supreme authority to reset anchor lists and upgrade rule versions, and **exclusively** holds the power to issue, rotate, and revoke **child genesis certificates** (`--delegate-keys`, supporting `1-of-1` or `M-of-N`). Day-to-day emergency response can use child certificates under the current parent epoch (`--sub-number 1, 2, ...`); child certificates cannot delegate further (no grandchildren) and cannot downgrade rule versions. If a child certificate is ever suspected of compromise, the offline parent simply signs the next parent epoch (`--number <prev+1> --revoke-delegates` or rotates in new child keys) to **revoke the old child certificate and supersede all of its appointments without changing `network_id`**.
- **If the parent genesis certificate is lost**: normal operations continue unaffected; any previously authorized child certificates remain valid within that parent epoch, though child certificates can no longer be rotated or revoked.
- **If a threshold of parent genesis keys is stolen**: root keys baked into `[network] genesis_keys` cannot be revoked from inside the network (which is why cold multisig + day-to-day child certificates is recommended). In that extreme case, operators must agree out of band to migrate to a fresh network definition.

## 8. Operator Playbook

**Joining a network**

```bash
sudo bsb-mesh join --name "Community Node"  # Linux one-command systemd join + automatic P2P genesis bootstrap
# Or step by step:
bsb-mesh init                               # Join built-in mainnet (or --network-file network.toml for a community network)
# Optional offline import instead of automatic P2P genesis bootstrap:
# bsb-mesh import-genesis /path/to/database.zip
bsb-mesh serve
```

The network file ships bootstrap peers that `init` writes into `pinned_peers`; expand `[federation] pinned_peers` to at least 3 peers run by different operators.

**Creating a new network**

```bash
bsb-mesh keygen --genesis --out genesis.key # Generate a Suite-2 post-quantum genesis key on a trusted offline machine
bsb-mesh init --new-network --genesis-key <genesis-key-id>
bsb-mesh import-genesis /path/to/database.zip
bsb-mesh network --export > my-network.toml # Share with anyone who wants to join
```

**Proposing, voting, and inspecting council history (anchor nodes)**

```bash
bsb-mesh council status                                # Current list, active resolutions, voting rules, alarms
bsb-mesh council propose --add <node-pubkey> --voting-days 7 --reason "Admit community node"
                                                       # File an independent resolution (also --remove, --voting-hours/--voting-secs)
bsb-mesh council resign --yes --reason "Retiring host" # Unilateral self-resignation (no other votes; 3-day notice; blocked if last anchor)
bsb-mesh council vote --resolution <id> --choice approve|reject|abstain --reason "Verified"
                                                       # Explicitly vote or update vote on a resolution
bsb-mesh council sign --proposal <id>                  # Shortcut: vote approve
bsb-mesh council veto --proposal <id>                  # Shortcut: vote reject (can retract approval during notice)
bsb-mesh council list --all                            # List all resolutions (including enacted/rejected/expired history)
bsb-mesh council show <id>                             # Inspect per-anchor votes and missed records for a resolution
bsb-mesh council stats                                 # Inspect per-anchor governance participation stats (approve/reject/abstain/missed)
```

These commands return immediately after publishing through the signer's own node (so the local node always knows what it signed). When the list contains only the founder, `council propose` reminds the operator to configure `pinned_peers` once the new list takes effect.

**Emergency appointments & child certificate rotation** (offline on the machine holding the keys)

```bash
# 1. Parent genesis certificate (cold storage) sets the anchor list and authorizes 2-of-3 child certs (parent epoch 1):
bsb-mesh appoint --network-id <network-id> --key /cold/parent.key \
  --number 1 --anchors <pubkey1>,<pubkey2> \
  --delegate-keys <child1>,<child2>,<child3> --delegates-required 2 --out parent-1.json

# 2. Routine emergency response using authorized child certs under parent epoch 1 (epoch 1.1) without touching cold storage:
bsb-mesh appoint --network-id <network-id> --key /warm/child1.key \
  --number 1 --sub-number 1 --anchors <pubkey1>,<pubkey3> --out child-1-1a.json
bsb-mesh appoint --network-id <network-id> --key /warm/child2.key \
  --number 1 --sub-number 1 --anchors <pubkey1>,<pubkey3> --out child-1-1b.json

# 3. If a child cert leaks, issue the next parent epoch (--number 2) from cold storage to revoke or rotate child certs immediately:
bsb-mesh appoint --network-id <network-id> --key /cold/parent.key \
  --number 2 --anchors <pubkey1>,<pubkey3> --revoke-delegates --out parent-2.json
# Submit the resulting JSON to any node (POST /fed/v1/events) to propagate network-wide
```

**Three routine habits for every operator**

1. Pin at least 3 peers operated by different people over HTTPS, ideally anchor nodes. Network founders must do the same once a second anchor node joins.
2. Back up and keep `bsb-mesh.council.json` (tiny file). If lost, a node with pinned peers recovers automatically from them; you can also run `bsb-mesh council adopt --from <peer-url>` or `bsb-mesh council import <backup-file>`.
3. Glance at the dashboard or `bsb-mesh council status` occasionally: check pending list changes, alarms, and agreement with your pinned peers.

## 9. What These Rules Cannot Prevent

These limitations are stated openly — they are what the genesis key backstops:

- **A quorum of anchor nodes colluding** (`2/3` at 3 nodes, `> 2/3` at 4+) can replace the anchor list after the notice period finishes. The 3-day notice window gives everyone time to spot it and invoke the genesis key.
- **Anchor list changes take slightly over three days**, including removing a malicious anchor node. During that time it retains one vote (which cannot act alone). Faster removal requires the genesis key.
- **A node trusts its pinned peers.** A lying majority of pinned peers can steer a new node onto an alternative chain signed with stolen old keys; for an already-established node, a lying majority of pinned peers plus the quorum of anchor keys (2 of 3; more than two thirds from 4 on) could rush enactment without waiting for notice, or stall a change from enacting. They can never fabricate an unsigned list, nor rewrite a step the node already archived. Always pin peers run by different operators.
- **What a new node checks is that enough members signed.** A node that joins later takes each past step from its pinned peers and checks in its own records that enough members of the list at that step signed for it in time. It cannot check that they all stood behind it at one moment (signers write the dates of their own ballots), so for that it has its pinned peers' word. In return, nobody can keep new nodes out by signing a back-dated ballot after a step is final.
- **Pinned peers must be reachable.** Following a change requires responses from a majority of pinned peers: 1/1 or 2/2 when pinning 1–2, 2/3 when pinning 3, 3/5 when pinning 5. If unreachable, the node holds its existing list.
- **Unpinned nodes only self-advance while they are the sole anchor.** Once a second anchor node exists, pinning peers is mandatory.
- **A late retraction right at the notice boundary** (where some nodes received a retraction just before notice ended while fast nodes finalized early), combined with dishonest or offline pinned peers, rolls back automatically if the minority lacks pinned-peer confirmation; in an extreme symmetric split, the node flags disagreement clearly so the operator can align via `council adopt` or a genesis appointment.
- **Anchor nodes are not elected by end users.** User elections require users to hold their own cryptographic keys, which legacy extensions do not have; two automated election designs (by uptime and by genesis contribution) were rejected in review as gameable. For now, current anchors vet new anchors publicly by supermajority (`2/2` at 2 nodes, `2/3` at 3 nodes, `> 2/3` at 4+), so spinning up extra servers cannot buy seats. User elections can be introduced in a future rule version once clients carry user keys.

## 10. FAQ

**Does the genesis key have too much power?**
It can only reset the anchor list in emergencies, activate in-network rule upgrades, and (parent certificate only) manage child genesis certificates. It never participates in voting, hiding, banning, or statistics, and every use is a permanent public record. Day-to-day anchor changes never require it. Any community that does not trust a network's genesis key holders can launch its own network with its own genesis key at any time.

**Why is the notice period 3 days?**
Long enough for operators across time zones and weekends to notice and react, yet short enough that routine membership updates do not drag on. It is a network-definition parameter, so community networks can choose a different value.

**How do I verify that two nodes agree completely?**
Check `/fed/v1/network-definition` and `/fed/v1/network` on both nodes: they expose the anchor list, its history digest (`chain_digest`), and all five consistency root fingerprints — `genesis_hash`, `events_root_xor`, `stats_root_hash`, `nodes_root_hash`, and `profiles_root_hash`. When those fingerprints match, both nodes produce byte-identical results.
