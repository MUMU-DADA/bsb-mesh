# BSB-Mesh Protocol Specification (`bsb-mesh/v1`)

## 1. Design Principles

`bsb-mesh/v1` is a leaderless, federated, content-addressed protocol for Bilibili video segment skipping (SponsorBlock / BilibiliSponsorBlock compatible):

1. **Zero Floating Point in Protocol**: All timestamps and durations inside `SignedEvent.payload` are unsigned integer milliseconds (`u64`). Conversion to/from floating-point seconds happens strictly at the `/api/*` BSB compatibility boundary.
2. **Canonical Content Addressing**: Every event is uniquely identified by `event_id = SHA-256(JCS(unsigned_envelope))` (64-char lowercase hex), guaranteeing cross-language hash determinism and global write idempotency.
3. **Post-Quantum Hybrid Signatures (`docs/SIGNATURES.md`)**: Every key is a hybrid Ed25519 + ML-DSA key (`0x01`: Ed25519 + ML-DSA-44 by default; `0x02`: Ed25519 + ML-DSA-87 for genesis keys), identified everywhere by its 64-hex `key_id = SHA-256("bsb-mesh:key-id:v2:" || pk)`. Events (`v = 2`) sign `"bsb-mesh:event:v2:" || raw_32_bytes(event_id)` with both halves; Ed25519 is checked first (strict RFC 8032 with canonical `A`), followed by FIPS 204 `ML-DSA.Verify` (empty context, `ml-dsa = "=0.1.2"`). Every batch is self-contained (attaches `pubkey` on at least one record per distinct author).
4. **Deterministic CRDT Convergence**: Votes carry an explicit per-`(author, target_uuid)` monotonic revision `rev: u32` (`1..=32`) with deterministic LWW precedence `max(rev) > max(created_at) > lex_max(event_id)`, accumulated in `BTreeMap` fixed-point milli-units (`i64`) with deterministic category tie-breaking.
5. **One Result per Network**: The genesis data fingerprint, the genesis keys, the starting anchor nodes and every parameter of the rules below form the *network definition* (section 5). Its hash is the `network_id`; nodes only exchange data with nodes of the same `network_id`. Within a network the served result is a pure function of the genesis data, the stored records and the network definition: no node key, no per-node setting and no arrival order enters into it. The program ships no key: a deployment under another genesis key is another network.
   - **Proof-of-work** (`submit_pow_bits`, default 18; `vote_pow_bits`, default 14) is required of every event, whoever signed it. It only prices storage; it does not buy influence. A node that changes network definition sets stored events that do not meet the new one aside (they no longer count and are not served to peers; they are put back if a later definition admits them).
   - **Clock**: an event or rollup dated more than 5 minutes (`MAX_FUTURE_SKEW_MS`, a protocol constant) ahead of the receiving node's clock is declined until its date has passed. Together with the expiry of dated attestations this is the only place a node's clock enters; two nodes can therefore disagree for as long as their clocks differ around such a moment.
   - **Records are not bound to a network**, with one family of exceptions. A record is valid wherever its signature and proof-of-work are; whether it counts depends on that network's definition. This is what lets a network change its definition and keep its history. It also means an anchor node's key speaks in every network in which it is an anchor node: unrelated networks must not share node keys. The exceptions are the council governance events (`council.appoint`, `council.propose`, and `council.vote`), which name the `network` they are for and are void everywhere else (they are still stored and passed on like any record).
   - **Vote weights** (in full: [ANCHORS.md](ANCHORS.md) section 4): the key of an anchor node or of a bridge in its unit `2.0`; a legacy user behind such a bridge `1.0`, or `2.0` if listed in the genesis VIP list. Full votes are summed per unit (an anchor node and its bridges) and each unit's sum is clamped, so that with several anchor nodes no unit alone takes a segment out of service (`votes <= -2`); with a single anchor node there is no clamp. One legacy user counts once per unit. Everyone else is the crowd: an unknown native key `1.0`, a legacy user behind any other bridge `bridge_crowd_vote_milli / 1000` (default `0.3`) with each such bridge clamped to `±1.0`, and the crowd's combined net effect on one segment clamped to `±crowd_cap_milli / 1000` (default `1.0`; never more than half a unit's clamp), so freshly minted keys or bridges can never change a segment's category by themselves. The crowd never takes a segment across the service line (`-2`) in either direction: it cannot take one out of service, also not one the genesis data left at `-1`, and cannot raise one that the snapshot score plus full votes put there. With several anchor nodes it takes the required number of units to take a segment out of service, to bring back one the genesis data left out of service, or to change its category; the crowd neither completes nor blocks any of these. The submitter's own downvote withdraws the segment, their own category vote wins at once, their own upvote is ignored. A locked segment can only be pulled down or re-categorised by full votes (not even by its submitter).
   - Legacy unsigned BSB extension writes use mainline 5,000-round `getHash(userID, 5000)` (64 lowercase hex, enforced) and are explicitly tagged `"origin": "bridge"` using a dedicated isolated `bridge_keypair`. A legacy identity can only be proven to the bridge the user talks to, never to the network; that is why a bridge's users count in full (and appear under their plain legacy ID) only when the bridge belongs to an anchor node's unit, and are otherwise namespaced as `bridge:<first 24 hex of the bridge key_id>:<legacy id>`. The one place that looks past the namespace is the bridge's own door: when a node answers `/api/userInfo` or `/api/contributionStats` for a legacy ID, it also counts what its own bridge filed for that ID, so a user of a node that is not an anchor node still finds their own submissions there. No other node does that for them, and nothing network-wide (segments, votes, leaderboards, totals) changes.
   - Daily per-author quotas, the surge PoW uplift and turning banned keys away are **a node's own door policy for direct posts only**; they are never applied to events pulled from a peer, so all nodes keep the same records.
6. **Dual-Channel HTTP Federation**: Fast incremental cursor pulls (`/fed/v1/events?since_seq=...`, auto-resetting on remote DB rebuild) + rate-limited lightweight announce notifications (`/fed/v1/announce`), backed by an adaptive 16-way BFS bucket-split reconciliation endpoint (`/fed/v1/reconcile?prefix=...`) indexed by the **trailing 2 bytes** (`event_id[30..32]`, immune to leading-zero PoW bucket collapse) with `after_id` leaf pagination. Pages are capped by count (500) and by bytes (~1 MB) and carry `has_more`; the pulling side accepts at most 2 MB per response and decodes pulled event and rollup pages per-entry so unsupported future event kinds, origins, or newer format versions are skipped without stalling cursors, penalizing relays, or losing batch-attached author public keys. A node distinguishes events that are **invalid** (`event_id` is not the hash of the envelope, or the signature does not verify; checked first; the relaying peer is penalized) from events it merely **declined** (clock window, missing proof-of-work, unsupported payload, and at its own door quota, surge and bans: nobody is penalized and the cursor still advances). Peer penalties halve every 10 minutes.
7. **Authority Computed from the Shared Log**: Whose word counts is not configured per node. The *anchor nodes* are the ones the network definition starts with; they change their own list with public independent resolution events (`council.propose` + `council.vote`, requiring `> 2/3` of the entire current anchor roster before deadline and a notice period), and the genesis key can name the list outright in an emergency via `council.appoint`; what they decide together follows from their `trust.attest` events ([ANCHORS.md](ANCHORS.md)). Everything computed from the list is a function of the list and the records. How a node arrives at the list involves its own clock and memory and its pinned peers (ANCHORS.md 3.4, 3.5). Raw events remain immutable; materialized views (`segments_view`) recompute incrementally per dirty segment set whenever the computed answer changes.

## 2. SignedEvent Envelope (`v = 2`)

```json
{
  "v": 2,
  "kind": "segment.submit",
  "origin": "native",
  "author": "<64-hex key_id>",
  "created_at": 1796835600000,
  "payload": {
    "video_id": "BV14741127BN",
    "cid": "168885122",
    "start_ms": 177000,
    "end_ms": 226000,
    "video_duration_ms": 952800,
    "category": "sponsor",
    "action_type": "skip",
    "description": "",
    "service": "Bilibili"
  },
  "pow_nonce": 249120,
  "event_id": "<64-hex sha256>",
  "sig": "<base64url no-pad: ed_sig(64) || pq_sig>",
  "pubkey": "<optional base64url no-pad: suite || ed_pk(32) || pq_pk>"
}
```

### Size and field limits (protocol constants)

- The canonical JSON of the unsigned envelope is at most **4096 bytes**.
- `video_id`, `cid`, `old_cid`, `new_cid` ≤ 64 bytes; `description`, `trust.attest.reason`, `council.vote.reason` ≤ 256 bytes; `council.propose.reason` ≤ 512 bytes; `service` ≤ 32 ASCII letters/digits/`_`/`-`; `legacy_user_hash` is exactly 64 lowercase hex characters and only allowed with `origin = "bridge"`.
- `segment.vote.category` is only allowed when `vote_type = "category"`. On `trust.attest`, `category` must be a known category for `video_category` subjects; for other subjects it is not interpreted and only bounded in length.

### Event Kinds

- `segment.submit`: Creates a segment whose global `UUID` equals `event_id`.
- `segment.vote`: Votes on any `target_uuid` (either a `SignedEvent` ID or a legacy genesis UUID string). Fields: `target_uuid`, `rev`, `vote_type` (`"up" | "down" | "undo" | "category"`), optional `category`.
- `segment.cid_migrate`: Moves segments from `old_cid` to `new_cid` on `video_id`. Takes effect once more than half of the anchor nodes signed the same one.
- `trust.attest`: Statement of an anchor node, or of a bridge about its anchor node (`subject_type`: `"pubkey" | "legacy_user" | "segment" | "video_category"`, `subject_id`, `action`: `"trust" | "ban" | "hide" | "lock" | "revoke"`, optional `category`, `reason`, `expires_at`). A `lock` on a `video_category` (and a lock row of the genesis snapshot, which also names the action type) means what it means in mainline: the category takes no new submissions. Every segment in it that is not part of the genesis snapshot is hidden, whenever it was submitted (where a network has a single anchor node, native submissions by that node's key are exempt); a segment's own `locked` flag comes from the genesis snapshot only. When a statement takes effect: [ANCHORS.md](ANCHORS.md) section 4.
- `council.appoint`: Emergency genesis appointment of an anchor list: `network` (the network id), `epoch` (`1 ..= 2^53 - 1`), `seq` (must be `0`), `anchors` (1 to 32 node keys, lowercase hex, sorted, unique; always the complete list). Native origin only, `submit_pow_bits`. Never declined for its timestamp. [ANCHORS.md](ANCHORS.md) section 3.1–3.2.
- `council.propose`: An independent council resolution (`resolution_id = event_id`): `network` (the network id), `epoch` (`0 ..= 2^53 - 1`), `add` and `remove` (disjoint sorted unique 64-hex node key lists, each ≤ 32, at least one non-empty), `reason` (≤ 512 bytes), `voting_secs` (default 604800 = 7d; allowed `[min_voting_secs, 2592000]`, i.e. 3d–30d on mainnet; `deadline_ms = created_at + voting_secs * 1000`). Native origin only, `submit_pow_bits`, normal future-skew check applies. Proposer holds an implicit `approve` (`rev = 0`). [ANCHORS.md](ANCHORS.md) section 3.1 & 3.3.
- `council.vote`: An explicit ballot targeting a specific resolution: `network` (the network id), `resolution_id` (64-hex `council.propose` event id), `choice` (`"approve" | "reject" | "abstain"`), `rev` (`1 ..= 32`, LWW per `(author, resolution_id)`), optional `reason` (≤ 256 bytes). Native origin only, `vote_pow_bits`, normal future-skew check applies. New `approve` ballots require `created_at <= deadline_ms`; `reject`/`abstain` retraction ballots remain valid past `deadline_ms` until finalization. [ANCHORS.md](ANCHORS.md) section 3.1 & 3.3.

## 3. Federation Endpoints (`/fed/v1/*`)

- `GET /fed/v1/info` — Node pubkey, protocol version, `genesis_hash`, `network_id`, `event_count`, `latest_seq`, and healthy `known_peers`. A peer whose `network_id` differs (or is missing) is not synced with.
- `GET /fed/v1/network` — Full decentralized network telemetry: `reconcile.root_xor_hash` (set-convergence fingerprint), per-peer RTT/lag/health/genesis match, 5-layer security funnel rejection breakdown, and the anchor nodes in force with their bridges.
- `GET /metrics` — Prometheus / OpenMetrics text exposition.
- `GET /dashboard` (and `/`) — Embedded zero-dependency live monitoring dashboard.
- `GET /fed/v1/reconcile?prefix=<0..4 hex>` — Returns up to 16 child prefix buckets `{ prefix, count, xor_hash }` from the in-memory 65,536-bucket index.
- `GET /fed/v1/events?since_seq=<u64>&limit=<1..500>`, `?prefix=<1..4 hex bucket prefix>&after_id=<64 hex>&limit=<1..500>` or `?ids=<comma separated>` — Returns `{ events, last_seq, has_more }`.
- `POST /fed/v1/events` — Batch ingest (max 512 KB / 25 events, per-IP bad-sig rate limit). Verified in exact 9-step order ([SIGNATURES.md](SIGNATURES.md) §5): whole-batch key pre-pass → shapes/lengths (`v = 2`) → dedup → envelope hash → clock/ban/payload → PoW → key lookup (`unknown_key`) → strict Ed25519 → ML-DSA (`catch_unwind` + 1,024-entry LRU) → quota & atomic storage with `keys`.
- `POST /fed/v1/announce` — Lightweight notification `{ node_pubkey, public_url, latest_seq, event_ids[<=64] }`. The announce is unauthenticated: an unknown `public_url` must answer `/fed/v1/info` under the announced `node_pubkey` before it is added as a peer.
- `GET /fed/v1/network-definition` — The network definition this node works under (`network_id`, `rules_version`, `genesis_hash`, `genesis_keys`, `genesis_keys_required`, `seed_keys`, PoW and vote parameters, `council_notice_secs`) and what it computes: `appointment_seq` and `appointment_signers` (the genesis appointment the list goes back to; 0 while the definition's own list is the start), `council_steps` (steps the anchor nodes have taken since), `council` (`established`, `epoch`, `epoch_start`, `step_in_progress`, `chain_digest`, `pending`, `alarms`, `pinned_peers`, `waiting`), `anchors`, `units` (anchor node → its bridges), `banned_pubkeys`, and counts of banned legacy users, hidden segments and locked categories. `chain_digest` covers whether the node is established, the epoch and every step that is final: two nodes of one network with the same `chain_digest` apply the same `anchors`, and with the same records return the same `units` and decisions.
- `GET /fed/v1/council` — This node's chain (ANCHORS.md 3.4): `network_id`, `established`, `epoch`, `epoch_start` (the id of the genesis appointment the epoch started from, or `"definition"`), `decided` (per step `{seq, resolution_id, is_final}`; final steps come first), `ripe` (set of `resolution_id`s whose notice period is over on this node for the step in progress), `counts` (for decided steps that are not final: step -> how deep the node's own pinned peers back that exact `resolution_id`, ANCHORS.md 3.4 d), plus for people: `notice_secs`, `grace_secs`, `default_voting_secs`, `min_voting_secs`, `max_voting_secs`, `now_ms`, `step_in_progress`, `list` (the list the step in progress is measured against), `needed`, `anchors_in_force`, `pending` (`[{resolution_id, first_complete_at_ms, ripe_at_ms}]`), `node_pubkey` (the answering node's own key), `on_its_own` (it has no pinned peers and decides by itself: it does not federate, or it is the only anchor node), `fresh` (decided steps that are not final), `alarms`, `pinned_peers` (`{pinned, answered, agree, differ, elsewhere}`; `differ` counts pinned peers that decided a step differently, final or not), `waiting`, `chain_digest`. With `?detail=1` (rate-limited like event pulls) also `resolutions` (`ResolutionView` with `resolution_id`, `status`, `add`, `remove`, `reason`, `voting_secs`, `deadline_ms`, `approves_count`/`rejects_count`/`abstains_count`/`missed_count`, and per-member `ballots`; up to 64 by default or 256 with `&include_closed=1`, plus anti-crowding-out retention of every current anchor's newest open resolution; `&resolution=<prefix>` / `&proposal=<prefix>` prioritizes matches), `resolutions_total`, `member_stats` (per-anchor governance participation counts and `participation_rate_milli`), `totals`, and with `&voter=<node key>` (`&signer=` alias) `voter_ballots`. The answer is not signed: it is what a node's pinned peers are trusted for (ANCHORS.md 3.8, limit 4). A node ignores an answer no node could give (ids that are not ids, steps out of order, more than 65536 steps, more than 512 KB).
- `GET /fed/v1/stats/rollups?since_date=YYYY-MM-DD&since_seq=<u64>` — Exports `{ stats_root_hash, rollups: [SignedStatsRollup], last_seq, latest_seq, has_more }`, paged along the serving node's local receive sequence (byte-capped), for transitive multi-hop gossip of daily skip counters.
- `POST /fed/v1/stats/rollups` — Zero-trust batch ingestion of `SignedStatsRollup`s (max 25 / 512 KB).

## 4. Decentralized Statistics & Byzantine Defense (`SignedStatsRollup`)

To replicate mainline BilibiliSponsorBlock's `/api/overview`, `/api/communityStats`, `/api/leaderboard`, and `/api/contributionStats` across a leaderless federated network with **Strong Eventual Consistency**, **strict idempotency**, and **malicious-node protection**:

1. **State-Based Cumulative Rollup (No Wire `savedMs`)**:
   - Each node tracks local skips per `(stat_date_cst, self_node_pubkey, segment_id)` and signs a cumulative `SignedStatsRollup` with domain `"bsb-mesh:stats-rollup:v3:"` and strictly monotonic `rev >= 1`. Rollups carry their own format version `v = 3` (a rollup with any other `v` is unsupported: refused, never served, and not counted against whoever relayed it). The signed hash is `rollup_hash = SHA-256(JCS({v, node_pubkey, stat_date, rev, updated_at, entries_count, entries_hash, pow_nonce}))` with `entries_hash = SHA-256(JCS(entries))`, so proof-of-work iterates over a small header and does not grow with the entry list. A rollup carries at most 2,000 entries (the most-skipped ones).
   - `savedMs` is **never** transmitted over the wire; every node deterministically computes `savedMs = skips * clamp(end_ms - start_ms, 0..=86_400_000)` locally from verified `segments_view` (`action_type == "skip"`, `hidden == 0`, `votes > -2`), eliminating duration/time forgery.
2. **Convergence & Idempotency**:
   - Per `(stat_date, node_pubkey)`, peers select the winning rollup via strict total order `(rev, updated_at, rollup_hash)` and compute `stats_root_hash = SHA-256(sorted (stat_date, node_pubkey, rev, rollup_hash))`.
   - Replays, retries, multi-hop duplicates, and stale out-of-order rollups are pure no-ops (zero double-counting).
3. **One Network-Wide Rule for Skip Counts**: Skip counts come from anonymous viewers, so no node can check another node's numbers (nor could the mainline server). What every node can check is who reported them. The rule, identical on all nodes:
   - **Anchor nodes only**: a rollup is kept and counted only if its `node_pubkey` is an anchor node. When a node stops being one, its numbers leave every total on every node, retroactively.
   - **A node counts of itself what it published**: a node's raw counters are kept apart; what enters its totals is the content of the rollups it signed, exactly what its peers hold. The node clamps what it signs to the caps, so its own rollup is always one its peers accept.
   - **Fixed caps**: at most 50,000 skips per segment per day and 500,000 skips per node per day, at most 2,000 entries per rollup. A rollup beyond a cap is refused as a whole.
   - **No age limit**: a rollup about any past day is accepted and exchanged (only a `stat_date` later than tomorrow is refused: one day of clock tolerance), and `stats_root_hash` covers the rollups of all days, i.e. exactly what totals are computed from. A node that joins late ends up with the same totals. A node re-reads a peer's rollups from the start when the anchor nodes, as it sees them or as the peer does (the peer's answer carries `anchors_digest`), are not the ones of its last full read (a rollup it declined, or the peer did not hand out, may be on offer now), and otherwise once a day; a mere difference in roots, which is normal while reports are in transit, does not trigger a re-read.
   - **A node's own rollups handed back by a peer**: if such a rollup is newer than what the node has (its database was rebuilt or restored), the node adopts it, never counts less than it once published, and continues from that revision.
   - **Clock & Structure Guard**: Strict CST date window, future skew check, sorted unique `segment_id` entries, `skips > 0`, and max entries cap.
   - **Equivocation Detection**: Two different rollups with the same revision, or a newer revision that lowers the counter of a segment it still lists, increment `rollups_equivocations_detected`. This is the authoring node's behaviour; the peer that relays such a rollup is not penalized (only relaying a rollup whose hash or signature does not verify is).
   - **Local Client Anti-Spam**: `POST /api/viewedVideoSponsorTime` enforces per-IP token bucket + `(IP, UUID)` cooldown deduplication.
4. **What is verifiable**: counts derived from signed events (submissions, contributors, votes) can be recomputed by anyone from the log. Skip counts are *attributable* (each number is signed by a named anchor node and bounded by the caps) and *reproducible* (all nodes holding the same rollups show the same totals; `stats_root_hash` lets two nodes confirm it), but not provable.

## 5. Network Definition, Genesis Fingerprint and Authority

### 5.1 Network id

`network_id = SHA-256(text)` where `text` is exactly (one `key=value` per line, each line ending in `\n`; key lists are lowercase hex, sorted, de-duplicated, comma separated):

```
bsb-mesh-network-v2
rules=7
genesis=<genesis fingerprint, or "none">
genesis_keys=<the key ids that can appoint anchor nodes>
genesis_keys_required=<u32>
seeds=<node key ids of the starting anchor nodes>
submit_pow_bits=<u32>
vote_pow_bits=<u32>
bridge_crowd_vote_milli=<u32>
crowd_cap_milli=<u32>
council_notice_secs=<u64>
```

`rules` is the version of the rules in this document that turn records into results; changing any of them means raising it.

### 5.2 Genesis fingerprint (version 2)

The genesis data is the single root every node of a network continues from. Its fingerprint is computed from the imported tables, so it does not depend on how the source file was packed or ordered, and any node can recompute it (`bsb-mesh verify-genesis`):

`SHA-256` over the byte stream: `"bsb-mesh-genesis-fingerprint-v2\n"`, then for each of the tables `genesis_segments`, `genesis_vip_users`, `genesis_lock_categories`, `user_names` (in this order): `"table:" name "\n"`, every row in primary-key order (byte-wise) with each column written as a 4-byte little-endian length followed by the value (text as UTF-8, integers in decimal), then `"rows:"` and the row count as 8 bytes little-endian.

Columns: `genesis_segments(segment_id, video_id, cid, hash_full, hash_prefix4, start_ms, end_ms, video_duration_ms, category, action_type, description, service, legacy_user_id, time_submitted_ms, base_votes, base_locked, base_hidden, base_shadow_hidden, base_views)`, `genesis_vip_users(legacy_user_id)`, `genesis_lock_categories(video_id, category, action_type, reason, service)`, `user_names(public_user_id, user_name)`.

`import-genesis` runs in one transaction and checks the fingerprint of the result before committing: it refuses a file whose fingerprint differs from the pinned `[network] genesis_hash` (nothing is imported), refuses to mix a second snapshot into a database, and a node whose config pins other data than its database holds does not start.

### 5.3 Authority

Who the anchor nodes are (the starting list, appointments by the genesis key), what they decide together (statements, units, vote clamps) and how the genesis key is used are specified in [ANCHORS.md](ANCHORS.md). In short:

- the anchor nodes are the list a node's chain arrives at (ANCHORS.md section 3): `seed_keys`, replaced by the complete genesis appointment with the highest number, changed step by step by the anchor nodes themselves;
- `hide`, `lock`, `ban` and cid migrations take effect when more than half of the anchor nodes say the same; with a single anchor node, that node decides;
- a key is an anchor node (or not) for everything it ever signed: who counts is asked at the time of computing, not at the time of signing.

For each author and subject, the newest attestation by `(created_at, event_id)` is that author's statement about the subject. If it has expired (`expires_at`), the author has no statement about the subject: an older, superseded attestation does not apply again. Any newer attestation replaces the older one, whatever its action (so an action that means nothing for the subject type simply withdraws the earlier statement, like `revoke`).

The computation depends on nothing but the network definition, the list of anchor nodes the node applies (ANCHORS.md 3.4: the one thing a node does not work out from the records alone), the stored records and (for expiry) the time, so every node with the same list, the same records and the same time gets the same answer (`GET /fed/v1/network-definition` shows all of it; the same `chain_digest` means the same list).

A node records which computed snapshot its materialized view was last brought in line with. If that is not the current one at the next sweep or start (the process died between committing a record and recomputing what it affects, or something expired while the node was down), the view is recomputed.
