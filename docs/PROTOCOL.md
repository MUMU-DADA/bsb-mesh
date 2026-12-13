# BSB-Mesh Protocol Specification (`bsb-mesh/v1`)

## 1. Design Principles

`bsb-mesh/v1` is a leaderless, federated, content-addressed protocol for multi-site video segment skipping (SponsorBlock / BilibiliSponsorBlock compatible, built-in `Bilibili` and `YouTube` site registry under `RULES_VERSION = 8`):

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

- `segment.submit`: Creates a segment whose global `UUID` equals `event_id`. Payload carries canonical `service` (`"Bilibili"` or `"YouTube"`); `video_id`, `(category, action_type)` (including YouTube's `hook`), and `cid` (`uses_cid` only on Bilibili) are validated against the built-in site registry (`src/sites.rs`).
- `segment.vote`: Votes on any `target_uuid` (either a `SignedEvent` ID or a legacy genesis UUID string). Fields: `target_uuid`, `service` (canonical site name, default `"Bilibili"`), `rev`, `vote_type` (`"up" | "down" | "undo" | "category"`), optional `category` (validated against `service`). Materialization ignores votes whose `service` does not match the target segment's canonical `service`.
- `segment.cid_migrate`: Moves segments from `old_cid` to `new_cid` on `video_id` for a `uses_cid` site (`service`, default `"Bilibili"`; rejected on non-CID sites like `"YouTube"`). Takes effect once more than half of the anchor nodes signed the same one.
- `trust.attest`: Statement of an anchor node, or of a bridge about its anchor node (`subject_type`: `"pubkey" | "legacy_user" | "segment" | "video_category"`, `subject_id`, `action`: `"trust" | "ban" | "hide" | "lock" | "revoke"`, optional `category`, optional `service` — required/default `"Bilibili"` for `video_category`, optional site scope for `segment`, omitted for global `pubkey`/`legacy_user`, `reason`, `expires_at`). A `lock` on a `(service, video_id, category)` (and a lock row of the genesis snapshot, which stays strictly isolated in its primary genesis site's scope) means what it means in mainline: the category takes no new submissions. Every segment in it that is not part of the genesis snapshot is hidden, whenever it was submitted (where a network has a single anchor node, native submissions by that node's key are exempt); a segment's own `locked` flag comes from the genesis snapshot only. When a statement takes effect: [ANCHORS.md](ANCHORS.md) section 4.
- `council.appoint`: Emergency genesis appointment of an anchor list: `network` (the network id), `epoch` (`1 ..= 2^53 - 1`), `seq` (must be `0`), `anchors` (1 to 32 node keys, lowercase hex, sorted, unique; always the complete list). Native origin only, `submit_pow_bits`. Never declined for its timestamp. [ANCHORS.md](ANCHORS.md) section 3.1–3.2.
- `council.propose`: An independent council resolution (`resolution_id = event_id`): `network` (the network id), `epoch` (`0 ..= 2^53 - 1`), `add` and `remove` (disjoint sorted unique 64-hex node key lists, each ≤ 32, at least one non-empty), `reason` (≤ 512 bytes), `voting_secs` (default 604800 = 7d; allowed `[min_voting_secs, 2592000]`, i.e. 3d–30d on mainnet; `deadline_ms = created_at + voting_secs * 1000`). Native origin only, `submit_pow_bits`, normal future-skew check applies. Proposer holds an implicit `approve` (`rev = 0`). [ANCHORS.md](ANCHORS.md) section 3.1 & 3.3.
- `council.vote`: An explicit ballot targeting a specific resolution: `network` (the network id), `resolution_id` (64-hex `council.propose` event id), `choice` (`"approve" | "reject" | "abstain"`), `rev` (`1 ..= 32`, LWW per `(author, resolution_id)`), optional `reason` (≤ 256 bytes). Native origin only, `vote_pow_bits`, normal future-skew check applies. New `approve` ballots require `created_at <= deadline_ms`; `reject`/`abstain` retraction ballots remain valid past `deadline_ms` until finalization. [ANCHORS.md](ANCHORS.md) section 3.1 & 3.3.

## 3. Federation Endpoints (`/fed/v1/*`)

- `GET /fed/v1/info` — Node pubkey, protocol version, `genesis_hash`, `network_id`, `event_count`, `latest_seq`, healthy `known_peers`, `supported_services`, `enabled_services`, `global_root_xor`, and per-site `site_roots_xor`. A peer whose `network_id` differs (or is missing) is not synced with. When called with `?challenge=<16..64 lowercase hex>` (rate-limited to 60/min/IP), the node also signs the challenge with `node_kp` (`DOMAIN_NODE_PING_V1`) over `{bridge_pubkey, challenge, established, genesis_hash, network_id, node_pubkey}` so anchors can live-witness `public` reachability.
- `GET /fed/v1/network` — Full decentralized network telemetry: `self_node` (including `node_name`, `genesis_hash`, `supported_services`, `enabled_services`, `configured_services`), `reconcile` (`root_xor_hash`, `global_root_xor`, `site_roots_xor`), `stats_federation` (`stats_root_hash`, `site_stats_roots`, `nodes_root_hash`, `profiles_root_hash`, and rollup/census/profile counters), per-peer RTT/lag/health/genesis match/`node_name`, 5-layer security funnel rejection breakdown, and `trust` (including anchor nodes with `node_name`, their bound bridges, and optional `promotion_notice` during anchor-promotion backfill).
- `GET /metrics` — Prometheus / OpenMetrics text exposition.
- `GET /dashboard` (and `/`, `/stats/overview`, `/stats`, `/stats/nodes`, `/nodes`, `/council`, `/monitor`) — Embedded zero-dependency 6-tab live monitoring & statistics console (with multi-site selector and promotion notice banner).
- `GET /fed/v1/reconcile?prefix=<0..4 hex>[&scope=global|<Site>]` — Returns up to 16 child prefix buckets `{ prefix, count, xor_hash }` from the in-memory `ScopedReconcileIndex` (65,536 buckets per logical scope).
- `GET /fed/v1/events?since_seq=<u64>&limit=<1..500>[&scopes=global,<Site>,...]`, `?prefix=<1..4 hex bucket prefix>[&scope=global|<Site>]&after_id=<64 hex>&limit=<1..500>` or `?ids=<comma separated>` — Returns `{ events, last_seq, has_more }`. Fast sync requests `scopes=global,<shared enabled sites>` so selective community nodes never pull unenabled site traffic.
- `POST /fed/v1/events` — Batch ingest (max 512 KB / 25 events, per-IP bad-sig rate limit). Verified in exact 9-step order ([SIGNATURES.md](SIGNATURES.md) §5): whole-batch key pre-pass → shapes/lengths (`v = 2`) → dedup → envelope hash → clock/ban/payload → PoW → key lookup (`unknown_key`) → strict Ed25519 → ML-DSA (`catch_unwind` + 1,024-entry LRU) → quota & atomic storage with `keys`.
- `POST /fed/v1/announce` — Lightweight notification `{ node_pubkey, public_url, latest_seq, event_ids[<=64] }`. The announce is unauthenticated: an unknown `public_url` must answer `/fed/v1/info` under the announced `node_pubkey` before it is added as a peer.
- `GET /fed/v1/network-definition` — The network definition this node works under (`network_id`, `rules_version`, `genesis_hash`, `genesis_keys`, `genesis_keys_required`, `seed_keys`, PoW and vote parameters, `council_notice_secs`) and what it computes: `appointment_seq` and `appointment_signers` (the genesis appointment the list goes back to; 0 while the definition's own list is the start), `council_steps` (steps the anchor nodes have taken since), `council` (`established`, `epoch`, `epoch_start`, `step_in_progress`, `chain_digest`, `pending`, `alarms`, `pinned_peers`, `waiting`), `anchors`, `units` (anchor node → its bridges), `banned_pubkeys`, and counts of banned legacy users, hidden segments and locked categories. `chain_digest` covers whether the node is established, the epoch and every step that is final: two nodes of one network with the same `chain_digest` apply the same `anchors`, and with the same records return the same `units` and decisions.
- `GET /fed/v1/council` — This node's chain (ANCHORS.md 3.4): `network_id`, `established`, `epoch`, `epoch_start` (the id of the genesis appointment the epoch started from, or `"definition"`), `decided` (per step `{seq, resolution_id, is_final}`; final steps come first), `ripe` (set of `resolution_id`s whose notice period is over on this node for the step in progress), `counts` (for decided steps that are not final: step -> how deep the node's own pinned peers back that exact `resolution_id`, ANCHORS.md 3.4 d), plus for people: `notice_secs`, `grace_secs`, `default_voting_secs`, `min_voting_secs`, `max_voting_secs`, `now_ms`, `step_in_progress`, `list` (the list the step in progress is measured against), `needed`, `anchors_in_force`, `member_names` (optional display names resolved from `display_profiles`), `pending` (`[{resolution_id, first_complete_at_ms, ripe_at_ms}]`), `node_pubkey` (the answering node's own key), `on_its_own` (it has no pinned peers and decides by itself: it does not federate, or it is the only anchor node), `fresh` (decided steps that are not final), `alarms`, `pinned_peers` (`{pinned, answered, agree, differ, elsewhere}`; `differ` counts pinned peers that decided a step differently, final or not), `waiting`, `chain_digest`. With `?detail=1` (rate-limited like event pulls) also `resolutions` (`ResolutionView` with `resolution_id`, `status`, `add`, `remove`, `reason`, `voting_secs`, `deadline_ms`, `approves_count`/`rejects_count`/`abstains_count`/`missed_count`, and per-member `ballots`; up to 64 by default or 256 with `&include_closed=1`, plus anti-crowding-out retention of every current anchor's newest open resolution; `&resolution=<prefix>` / `&proposal=<prefix>` prioritizes matches), `resolutions_total`, `member_stats` (per-anchor governance participation counts and `participation_rate_milli`), `totals`, and with `&voter=<node key>` (`&signer=` alias) `voter_ballots`. The answer is not signed: it is what a node's pinned peers are trusted for (ANCHORS.md 3.8, limit 4). A node ignores an answer no node could give (ids that are not ids, steps out of order, more than 65536 steps, more than 512 KB).
- `GET /fed/v1/stats/rollups?since_date=YYYY-MM-DD&since_seq=<u64>&limit=<1..500>[&services=<Site>,...]` — Exports `{ stats_root_hash, site_stats_roots, rollups: [SignedStatsRollup], last_seq, latest_seq, has_more, anchors_digest }`, paged along the serving node's local receive sequence (byte-capped), for transitive multi-hop gossip of per-site daily skip counters.
- `POST /fed/v1/stats/rollups` — Zero-trust batch ingestion of `SignedStatsRollup`s (max 25 / 512 KB).
- `GET /fed/v1/node-challenge` — Issues a stateless 60-second IP-bound HMAC `challenge_token` (rate-limited 30/min/IP) for NAT-bound community nodes submitting daily heartbeats.
- `POST /fed/v1/node-heartbeat` — Accepts a bilaterally signed, PoW-backed `NodeHeartbeatProof` (rate-limited 20/min/IP + bad-sig budget) on active anchor nodes; live-probes declared `public_url`s or verifies `challenge_token` under per-IP/IPv6-`/64` daily admission caps.
- `GET /fed/v1/stats/nodes?since_date=YYYY-MM-DD&since_seq=<u64>&limit=<1..500>` — Exports `{ nodes_root_hash, rollups: [SignedNodeCensusRollup], last_seq, latest_seq, has_more, anchors_digest }` along local `recv_seq` (byte-capped under 2 MB).
- `POST /fed/v1/stats/nodes` — Zero-trust batch ingestion of anchor-signed `SignedNodeCensusRollup`s (max 25 / 512 KB).
- `GET /fed/v1/profiles?since_seq=<u64>&limit=<1..500>` — Exports `{ profiles_root_hash, profiles: [SignedDisplayProfile], last_seq, latest_seq, has_more }` for mutable display-name sync across peers.
- `POST /fed/v1/profiles` — Zero-trust batch ingestion of `SignedDisplayProfile`s (max 50 / 512 KB, per-IP bad-sig rate limit).

## 4. Decentralized Statistics & Byzantine Defense (`SignedStatsRollup`)

To replicate mainline BilibiliSponsorBlock's `/api/overview`, `/api/communityStats`, `/api/leaderboard`, and `/api/contributionStats` across a leaderless federated network with **Strong Eventual Consistency**, **strict idempotency**, and **malicious-node protection**:

1. **State-Based Cumulative Per-Site Rollup (No Wire `savedMs`)**:
   - Each node tracks local skips per `(service, stat_date_cst, self_node_pubkey, segment_id)` and signs a cumulative per-site `SignedStatsRollup` (`service`, default `"Bilibili"`) with domain `"bsb-mesh:stats-rollup:v3:"` and strictly monotonic `rev >= 1` per `(service, node_pubkey, stat_date)`. Rollups carry their own format version `v = 3` (a rollup with any other `v` or an unsupported future `service` is declined cleanly with `bad_score == 0`). For the default site (`"Bilibili"`), the signed header omits `"service"` (`SHA-256(JCS({v, node_pubkey, stat_date, rev, updated_at, entries_count, entries_hash, pow_nonce}))`), preserving byte-for-byte compatibility with v3 vectors and pre-v8 upgraded DB rows; for all non-default sites (e.g. `"YouTube"`), `"service": service` is included in the JCS header so every site's hash domain is strictly disjoint. `entries_hash = SHA-256(JCS(entries))`, capped at 2,000 entries per `(service, day)` rollup.
   - `savedMs` is **never** transmitted over the wire; every node deterministically computes `savedMs = skips * clamp(end_ms - start_ms, 0..=86_400_000)` locally from verified `segments_view` (`action_type == "skip"`, `hidden == 0`, `votes > -2`), eliminating duration/time forgery.
2. **Convergence & Idempotency**:
   - Per `(service, stat_date, node_pubkey)`, peers select the winning rollup via strict total order `(rev, updated_at, rollup_hash)` and compute per-site `site_stats_roots[service]` and combined `stats_root_hash` (strictly ordered by `(service, stat_date, node_pubkey)`).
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
rules=8
genesis=<genesis fingerprint, or "none">
[genesis_hashes=<sorted canonical Site:hash pairs, omitted when empty>]
genesis_keys=<the key ids that can appoint anchor nodes>
genesis_keys_required=<u32>
seeds=<node key ids of the starting anchor nodes>
submit_pow_bits=<u32>
vote_pow_bits=<u32>
bridge_crowd_vote_milli=<u32>
crowd_cap_milli=<u32>
council_notice_secs=<u64>
```

`rules` is the version of the rules in this document that turn records into results; changing any of them means raising it (`RULES_VERSION = 8` introduces single-DB multi-site logical scoping, the built-in site registry, and role-based site hosting boundaries).

### 5.1.1 Multi-Site Logical Scoping & Role Service Boundaries (`RULES_VERSION = 8`)

- **Single physical DB, logical scopes**: Every node maintains a single SQLite file (`bsb-mesh.db`) or PostgreSQL database partitioned logically into `global` (`council.*`, global `trust.attest`, `display_profiles`, `node_census_rollups`) and per-site scopes (`"Bilibili"`, `"YouTube"`, ...).
- **Anchor nodes**: Active anchors automatically host **every** built-in site in the binary so no site can ever suffer zero-anchor moderation or zero skip statistics.
- **Community nodes**: Operators choose `[node] enabled_services` (at least 1 built-in site, default `["Bilibili"]`). Selective nodes sync and persist only `global` + their enabled sites; unenabled or unknown future sites are cleanly policy-declined (`bad_score == 0`, with wire-attached pubkeys salvaged for same-batch records), and `/api/*` requests for unenabled/unsupported sites answer `400` (`Cache-Control: no-store`) JSON (`service_not_enabled` / `unsupported_service`).
- **Smooth promotion during notice window**: When a selective community node appears in `add` of an open council resolution (`voting`/`notice`/`settling`), it immediately emits `promotion_notice` (logs, `/fed/v1/network`, `/api/capabilities`, and Web console banner), widens its effective hosted sites to all built-in sites, and rewinds peer event/rollup cursors (`service_scope_epoch`) so historical missing-site events and rollups backfill automatically before the anchor role takes effect.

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

## 6. Decentralized Node Census (`SignedNodeCensusRollup`, `v = 1`)

To measure network scale (anchor / public community / NAT community nodes), software versions, signature suites, and per-node contribution history across all nodes without modifying `RULES_VERSION` or `network_id`:

1. **Bilateral Heartbeat & Live Anchor Witnessing (`NodeHeartbeatProof`, `v = 1`)**:
   - A running node constructs a `NodeHeartbeatProof` containing `v = 1`, `network_id`, `genesis_hash`, `stat_date` (`Asia/Shanghai`, matching `timestamp_ms`), `timestamp_ms` (within `±MAX_FUTURE_SKEW_MS = 5 min`), `node_pubkey` / `node_pubkey_b64`, distinct `bridge_pubkey` / `bridge_pubkey_b64`, `version`, optional `public_url`, optional `challenge_token`, and `pow_nonce` meeting `[network] submit_pow_bits`.
   - `node_sig` signs `"bsb-mesh:node-heartbeat:v1:" || heartbeat_hash` (`SHA-256(JCS(unsigned))`); `bridge_sig` signs `"bsb-mesh:node-bridge-bind:v1:" || SHA-256(JCS({bridge_pubkey, network_id, node_pubkey}))`. Both halves prove bilateral control of the node and bridge keys.
   - **Public vs. NAT reachability**: If `public_url` passes SSRF checks (blocking private/loopback/IPv6 transition & reserved CIDRs), the anchor actively calls `GET {public_url}/fed/v1/info?challenge=<128-bit hex>` and verifies the live `DOMAIN_NODE_PING_V1` signature along with matching `network_id`, `genesis_hash`, `established`, `node_pubkey`, and `bridge_pubkey` before certifying `reachability = "public"`. Otherwise, the node must present a fresh 60-second IP-bound stateless HMAC `challenge_token` from `GET /fed/v1/node-challenge` to be certified `reachability = "nat"` (with empty `public_url`).
   - **Anti-Sybil admission caps** (per anchor, per CST day, per client IPv4 or IPv6 `/64`): at most **2** `public` community nodes (`MAX_PUBLIC_NODES_PER_IP_DAY = 2`), **1** `nat` community node (`MAX_NAT_NODES_PER_IP_DAY = 1`), and **1,000** entries per anchor rollup (`CENSUS_MAX_ENTRIES = 1_000`). Banned `node_pubkey` / `bridge_pubkey` identities are excluded retroactively network-wide.
2. **Daily Node Census LWW-CRDT (`SignedNodeCensusRollup`, `v = 1`)**:
   - Each anchor signs its daily witnessed node list (`entries` strictly sorted and unique by `node_pubkey`, non-empty, `<= 1_000`) with `rollup_hash = SHA-256(JCS({v, anchor_pubkey, stat_date, rev, updated_at, entries_count, entries_hash, pow_nonce}))` and hybrid signature over `"bsb-mesh:node-census:v1:" || rollup_hash`.
   - Peers sync via `/fed/v1/stats/nodes` along `recv_seq`, merge per `(stat_date, anchor_pubkey)` by deterministic order `(rev, updated_at, rollup_hash)`, and apply the same anchor-only policy as `SignedStatsRollup`.
   - **Deterministic `nodes_root_hash`**: `SHA-256` over all policy-eligible rows in `node_census_rollups` ordered by `(stat_date ASC, anchor_pubkey ASC)` (byte-wise `COLLATE "C"`): `stat_date || "|" || anchor_pubkey || "|" || rev_i64_le || "|" || rollup_hash || "\n"`.
   - **Single-owner bridge attribution**: In `/api/nodeStats` and `/api/nodeContribution`, each `bridge_pubkey` is attributed to at most one latest-verified `node_pubkey` (with active anchor unit bindings taking precedence) so bridged submissions can never be double-counted across nodes. Both bridged submissions and native node submissions (`origin = "native"`, `author = node_pubkey`) are broken down separately.

## 7. Mutable Display Name Profiles (`SignedDisplayProfile`, `v = 1`)

Display names are **strictly presentation-only mutable labels** overlaid on top of immutable genesis `user_names` and canonical 64-hex identifiers (`pubkey` / `publicUserID`). They never alter `genesis_hash`, the four immutable genesis tables, vote weights, trust authority, or contributor deduplication.

1. **Envelope (`SignedDisplayProfile`, `v = 1`)**:
   - Fields: `v = 1`, `subject_kind` (`"pubkey"` or `"legacy_user"`), `subject_id` (64 lowercase hex), `display_name` (trimmed UTF-8, `<= 64` Unicode scalar values, `<= 128` bytes, no control characters; `""` explicitly clears the custom name back to raw ID), `rev`, `updated_at` (`<= now_ms + MAX_FUTURE_SKEW_MS`), `signer_pubkey`, `lamport_proof` (omitted when empty), `pow_nonce`, `profile_hash = SHA-256(JCS({v, subject_kind, subject_id, display_name, rev, updated_at, signer_pubkey, lamport_proof, pow_nonce}))`, `sig` (hybrid signature over `"bsb-mesh:display-profile:v1:" || profile_hash`), and optional `pubkey`.
   - Required PoW: `min(vote_pow_bits, DISPLAY_PROFILE_MAX_POW_BITS)` (default `14` bits).
2. **Zero-Trust Ownership Proofs**:
   - **`subject_kind = "pubkey"`** (nodes and native keypairs): must be self-signed (`signer_pubkey == subject_id`), `lamport_proof == ""`, `rev` in `1..=1_000_000`.
   - **`subject_kind = "legacy_user"`** (mainline BSB plugin `POST /api/setUsername`): since mainline plugins send `privateUserID` over HTTPS and public identity is `publicUserID = SHA256^5000(privateUserID)`, the receiving node constructs a **Lamport hash-chain proof** `lamport_proof = SHA256^(5000 - rev)(privateUserID)` for `rev` in `1..=256` (`MAX_LEGACY_NAME_REV = 256`). Every peer verifies `SHA256^rev(lamport_proof) == subject_id` without ever seeing `privateUserID`. Because SHA-256 is one-way, revealing step `5000 - rev` never allows forging a higher `rev' > rev`.
3. **Commutative LWW Merge (`profile_wins`) & Resolution Precedence**:
   - For `pubkey`: strictly higher `(rev, updated_at, profile_hash)` wins.
   - For `legacy_user`: strictly higher `rev` always wins (requires an unrevealed Lamport preimage); at equal `rev`, a trusted anchor/vouched-bridge signer (`trust.is_trusted(signer_pubkey)`) takes precedence over an untrusted signer (preventing replay hijacking of a revealed `rev` proof), then `(updated_at, profile_hash)`.
   - **Display precedence**: non-banned dynamic `display_profiles` (explicit `""` overrides even a genesis name) `>` immutable genesis `user_names` `>` raw canonical ID.
   - **Deterministic `profiles_root_hash`**: `SHA-256` over all non-banned rows in `display_profiles` ordered by `(subject_kind ASC, subject_id ASC)` (`COLLATE "C"`): `subject_kind || "|" || subject_id || "|" || rev_decimal || "|" || profile_hash || "\n"` (or `SHA-256("empty-profiles-v1")` when empty).

## 8. Local Node Automation API (`/api/node/*`)

Nodes can act as first-class native contributors for automated server-side segment ingestion pipelines (independent of browser extensions) using their own `node.key` (`origin = "native"`, `legacy_user_hash = null`):

- **Endpoints**:
  - `POST /api/node/submitSegments` — Accepts single or batched (`1..=25`) segments (`videoID`, `cid`, `videoDuration`, `service`, `segments` or flat `startTime`/`endTime`/`category`/`actionType`/`description`). Enforces category lock rules (exempt when this node is the sole anchor) and performs both intra-batch and DB idempotent deduplication on `(videoID, cid, start_ms, end_ms, category, actionType)`, returning `[{ UUID, duplicate, videoID, cid, category, actionType, segment, author, origin: "native" }]`.
  - `POST /api/node/vote` — Casts or updates (`up` / `down` / `undo` / `category`, or numeric `1` / `0` / `20`) a native vote as `node.key`, automatically advancing `rev` and returning `{ status: "ok", duplicate, rev, eventID?, author }`.
  - `POST /api/node/profile` — Updates or clears (`""`) this node's mutable display name (`{ name }`), signing and broadcasting a `SignedDisplayProfile` (`{ nodePubkey, nodeName, rev, unchanged }`).
- **Authentication Boundary**:
  - When `[node] local_api_token` is empty (default): strictly requires a direct loopback TCP peer (`127.0.0.1` / `::1`) with **zero** reverse-proxy forwarding headers (`X-Forwarded-For`, `CF-Connecting-IP`, `X-Real-IP`, `Forwarded`, `CF-Ray`, `True-Client-IP`), returning `403 Forbidden` to proxied public traffic even when Nginx/cloudflared connects over `127.0.0.1`.
  - When `[node] local_api_token` is configured: requires constant-time `Authorization: Bearer <local_api_token>`, returning `401 Unauthorized` otherwise.
