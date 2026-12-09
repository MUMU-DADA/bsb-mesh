# BSB-Mesh Protocol Specification (`bsb-mesh/v1`)

## 1. Design Principles

`bsb-mesh/v1` is a leaderless, federated, content-addressed protocol for Bilibili video segment skipping (SponsorBlock / BilibiliSponsorBlock compatible):

1. **Zero Floating Point in Protocol**: All timestamps and durations inside `SignedEvent.payload` are unsigned integer milliseconds (`u64`). Conversion to/from floating-point seconds happens strictly at the `/api/*` BSB compatibility boundary.
2. **Canonical Content Addressing**: Every event is uniquely identified by `event_id = SHA-256(JCS(unsigned_envelope))` (64-char lowercase hex), guaranteeing cross-language hash determinism and global write idempotency.
3. **Domain-Separated Ed25519 Signatures**: Signatures sign `"bsb-mesh:event:v1:" || raw_32_bytes(event_id)` and are uniformly verified with strict Ed25519 semantics (`verify_strict`), eliminating cofactor-8 discrepancies across nodes.
4. **Deterministic CRDT Convergence**: Votes carry an explicit per-`(author, target_uuid)` monotonic revision `rev: u32` (`1..=32`) with deterministic LWW precedence `max(rev) > max(created_at) > lex_max(event_id)`, accumulated in `BTreeMap` fixed-point milli-units (`i64`) with deterministic category tie-breaking.
5. **Anti-Sybil & Bridge Isolation**: Untrusted authors must satisfy leading-zero PoW (`submit=18 bits`, `vote=14 bits`). PoW only prices storage; it does not buy influence. Votes are weighted by who vouches for the voter: trusted native key `2.0`, legacy user behind a trusted bridge `1.0`; legacy users of the materializing node's own bridge `0.3` each with their combined net effect on a segment clamped to `±local_bridge_cap` (default `2.0`); every other untrusted voter (unknown native keys `1.0` each, each untrusted remote bridge clamped to `±1.0`) with a combined net effect clamped to `±untrusted_remote_cap` (default `1.0`), so freshly minted keys can never hide a segment (`votes <= -2`) or change its category by themselves. The submitter's own downvote withdraws the segment, their own category vote wins at once, their own upvote is ignored. Once the snapshot score plus trusted votes put a segment at `-2` or below, untrusted votes cannot raise it again; a locked segment can only be pulled down or re-categorised by trusted votes (not even by its submitter). Legacy unsigned BSB extension writes use mainline 5,000-round `getHash(userID, 5000)` (64 lowercase hex, enforced) and are explicitly tagged `"origin": "bridge"` using a dedicated isolated `bridge_keypair`. Daily per-author quotas and the surge PoW uplift are **local admission policy for direct posts only**; they are never applied to events pulled from a peer.
6. **Dual-Channel HTTP Federation**: Fast incremental cursor pulls (`/fed/v1/events?since_seq=...`, auto-resetting on remote DB rebuild) + rate-limited lightweight announce notifications (`/fed/v1/announce`), backed by an adaptive 16-way BFS bucket-split reconciliation endpoint (`/fed/v1/reconcile?prefix=...`) indexed by the **trailing 2 bytes** (`event_id[30..32]`, immune to leading-zero PoW bucket collapse) with `after_id` leaf pagination. Pages are capped by count (500) and by bytes (~1 MB) and carry `has_more`; the pulling side accepts at most 2 MB per response. A node distinguishes events that are **invalid** (`event_id` is not the hash of the envelope, or the signature does not verify; checked before any local policy; the relaying peer is penalized) from events it merely **declined** under local policy (ban, quota, PoW level, clock window, bridge policy, unsupported payload: nobody is penalized and the cursor still advances). Peer penalties halve every 10 minutes.
7. **Subjective Web of Trust**: Nodes subscribe to signed moderation lists (`TrustList`). Author score is `Score(P) = Σ W_s * (+1 if trust else -2 if ban)`, with local rules overriding (`W_local = ∞`). Raw events remain immutable; materialized views (`segments_view`) recompute incrementally per dirty segment set.

## 2. SignedEvent Envelope

```json
{
  "v": 1,
  "kind": "segment.submit",
  "origin": "native",
  "author": "<64-hex ed25519 pubkey>",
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
  "sig": "<128-hex ed25519 signature>"
}
```

### Size and field limits (protocol constants)

- The canonical JSON of the unsigned envelope is at most **4096 bytes**.
- `video_id`, `cid`, `old_cid`, `new_cid` ≤ 64 bytes; `description`, `reason` ≤ 256 bytes; `service` ≤ 32 ASCII letters/digits/`_`/`-`; `legacy_user_hash` is exactly 64 lowercase hex characters and only allowed with `origin = "bridge"`.
- `segment.vote.category` is only allowed when `vote_type = "category"`; any `category` on `trust.attest` must be a known category.

### Event Kinds

- `segment.submit`: Creates a segment whose global `UUID` equals `event_id`.
- `segment.vote`: Votes on any `target_uuid` (either a `SignedEvent` ID or a legacy genesis UUID string). Fields: `target_uuid`, `rev`, `vote_type` (`"up" | "down" | "undo" | "category"`), optional `category`.
- `segment.cid_migrate`: Moves segments from `old_cid` to `new_cid` on `video_id`. In v0.1, materialized only when authored by a `trusted` pubkey.
- `trust.attest`: Moderation statement (`subject_type`: `"pubkey" | "legacy_user" | "segment" | "video_category"`, `subject_id`, `action`: `"trust" | "ban" | "hide" | "lock" | "revoke"`, optional `category`, `reason`, `expires_at`). A `lock` on a `video_category` (and a lock row of the genesis snapshot, which also names the action type) means what it means in mainline: the category takes no new submissions. Every segment in it that is neither part of the genesis snapshot nor a native submission by a trusted key is hidden, whenever it was submitted; a segment's own `locked` flag comes from the genesis snapshot only.

## 3. Federation Endpoints (`/fed/v1/*`)

- `GET /fed/v1/info` — Node pubkey, protocol version, `genesis_hash`, `event_count`, `latest_seq`, and healthy `known_peers`.
- `GET /fed/v1/network` — Full decentralized network telemetry: `reconcile.root_xor_hash` (set-convergence fingerprint), per-peer RTT/lag/health/genesis match, 5-layer security funnel rejection breakdown, and Web-of-Trust source health.
- `GET /metrics` — Prometheus / OpenMetrics text exposition.
- `GET /dashboard` (and `/`) — Embedded zero-dependency live monitoring dashboard.
- `GET /fed/v1/reconcile?prefix=<0..4 hex>` — Returns up to 16 child prefix buckets `{ prefix, count, xor_hash }` from the in-memory 65,536-bucket index.
- `GET /fed/v1/events?since_seq=<u64>&limit=<1..500>`, `?prefix=<1..4 hex bucket prefix>&after_id=<64 hex>&limit=<1..500>` or `?ids=<comma separated>` — Returns `{ events, last_seq, has_more }`.
- `POST /fed/v1/events` — Batch ingest (max 256 KB / 100 events). Verified strictly in order: dedup → time window → banned pubkey → SHA-256 + PoW → Ed25519 `verify_batch`.
- `POST /fed/v1/announce` — Lightweight notification `{ node_pubkey, public_url, latest_seq, event_ids[<=64] }`. The announce is unauthenticated: an unknown `public_url` must answer `/fed/v1/info` under the announced `node_pubkey` before it is added as a peer.
- `GET /fed/v1/trust-list` — Signed `TrustList` document of this node's local `trust.attest` rules.
- `GET /fed/v1/stats/rollups?since_date=YYYY-MM-DD&since_seq=<u64>` — Exports `{ stats_root_hash, rollups: [SignedStatsRollup], last_seq, latest_seq, has_more }`, paged along the serving node's local receive sequence (byte-capped), for transitive multi-hop gossip of daily skip counters.
- `POST /fed/v1/stats/rollups` — Zero-trust batch ingestion of `SignedStatsRollup`s (max 50 / 256 KB).

## 4. Decentralized Statistics & Byzantine Defense (`SignedStatsRollup`)

To replicate mainline BilibiliSponsorBlock's `/api/overview`, `/api/communityStats`, `/api/leaderboard`, and `/api/contributionStats` across a leaderless federated network with **Strong Eventual Consistency**, **strict idempotency**, and **malicious-node protection**:

1. **State-Based Cumulative Rollup (No Wire `savedMs`)**:
   - Each node tracks local skips per `(stat_date_cst, self_node_pubkey, segment_id)` and signs a cumulative `SignedStatsRollup` with domain `"bsb-mesh:stats-rollup:v1:"` and strictly monotonic `rev >= 1`. Rollups carry their own format version `v = 2` (a rollup with any other `v` is unsupported: refused, never served, and not counted against whoever relayed it). The signed hash is `rollup_hash = SHA-256(JCS({v, node_pubkey, stat_date, rev, updated_at, entries_count, entries_hash, pow_nonce}))` with `entries_hash = SHA-256(JCS(entries))`, so proof-of-work iterates over a small header and does not grow with the entry list. A rollup carries at most `max_entries_per_rollup` entries (the most-skipped ones).
   - `savedMs` is **never** transmitted over the wire; every node deterministically computes `savedMs = skips * clamp(end_ms - start_ms, 0..=86_400_000)` locally from verified `segments_view` (`action_type == "skip"`, `hidden == 0`, `votes > -2`), eliminating duration/time forgery.
2. **Convergence & Idempotency**:
   - Per `(stat_date, node_pubkey)`, peers select the winning rollup via strict total order `(rev, updated_at, rollup_hash)` and compute `stats_root_hash = SHA-256(sorted (stat_date, node_pubkey, rev, rollup_hash))`.
   - Replays, retries, multi-hop duplicates, and stale out-of-order rollups are pure no-ops (zero double-counting).
3. **6-Layer Anti-Malicious-Node Funnel**:
   - **Web-of-Trust Ban & Retroactive Purge**: Rollups from banned `node_pubkey`s are rejected at Ingress AND dynamically excluded at query time (banning a compromised node retroactively wipes its fake skips network-wide).
   - **Sybil Defense**: `trusted_nodes_only = true` (default), or open mode requiring Rollup PoW (`untrusted_rollup_pow_bits`, default 18) plus strict daily per-segment and per-node caps (`max_untrusted_skips_per_segment_per_day`, `max_untrusted_total_skips_per_day`).
   - **Clock & Structure Guard**: Strict CST date window, future skew check, sorted unique `segment_id` entries, `skips > 0`, and max entries cap.
   - **Equivocation Detection**: Two different rollups with the same revision, or a newer revision that lowers the counter of a segment it still lists, increment `rollups_equivocations_detected`. This is the authoring node's behaviour; the peer that relays such a rollup is not penalized (only relaying a rollup whose hash or signature does not verify is).
   - **Local Client Anti-Spam**: `POST /api/viewedVideoSponsorTime` enforces per-IP token bucket + `(IP, UUID)` cooldown deduplication.
