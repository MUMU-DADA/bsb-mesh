# Post-Quantum Hybrid Signatures (`docs/SIGNATURES.md`)

**English | [简体中文](SIGNATURES.zh-CN.md)**

Status: Implemented in Rule Sets 6–9 (base `RULES_VERSION = 8`, `SignedEvent` `v = 2`, `SignedStatsRollup` `v = 3`, `NodeHeartbeatProof` & `SignedNodeCensusRollup` `v = 1`, `SignedDisplayProfile` `v = 1`, `SignedStatement` `v = 1`). Note: `docs/vectors/hybrid_test_vectors.json` records `rules_version = 6`, the rule set in which the `v = 2` event and `v = 3` rollup signature formats were frozen; the cryptographic wire formats are byte-for-byte unchanged in Rule Sets 8 and 9.

> **Mainnet Key Isolation Warning**: While `council.*` events and `SignedStatement` records bind `network` (`network_id`), consensus data records (`segment.*`, `trust.attest`, `stats_rollup`, `display_profiles`) deliberately omit `network_id` so history survives future network migrations. **Never reuse testnet keys (node, bridge, or genesis) on mainnet**—a record signed by a key that is an anchor on mainnet is valid on mainnet regardless of which network it was originally created for.

## 1. Suites

Every key in `bsb-mesh` is a **hybrid key**: an Ed25519 key paired with an ML-DSA key (FIPS 204). A signature is valid only if **both** halves verify over the exact same message. Forging a signature requires breaking both Ed25519 and ML-DSA.

| Suite byte | Ed25519 + | Wire public key (`s \|\| ed_pk \|\| pq_pk`) | Public key base64url chars | Wire signature (`ed_sig \|\| pq_sig`) | Signature base64url chars | Used for |
| --- | --- | --- | --- | --- | --- | --- |
| `0x01` | ML-DSA-44 | `1 + 32 + 1312 = 1345` bytes | `1794` | `64 + 2420 = 2484` bytes | `3312` | Every key by default (node, bridge, native author) |
| `0x02` | ML-DSA-87 | `1 + 32 + 2592 = 2625` bytes | `3500` | `64 + 4627 = 4691` bytes | `6255` | Genesis keys (`bsb-mesh keygen --genesis`, `init --new-network`) |

A verifier accepts both suites for any key; which suite a key belongs to is committed inside `pk` and therefore inside its `key_id`. (The genesis key is the one key whose forgery cannot be undone inside a network, and it signs only a handful of emergency records in its lifetime, so it uses the strongest parameter set.)

- **ML-DSA**: Pure `ML-DSA.Sign` / `ML-DSA.Verify` (FIPS 204 Algorithms 2 and 3) with empty context string `""`. Never `_internal`, never HashML-DSA. Signing may be hedged or deterministic; `bsb-mesh` uses deterministic signing (`rnd` = 32 zero bytes) matching the published test vectors.
- **Ed25519**: Strict RFC 8032 verification: `S < L`, `R` and `A` decode canonically (`y < 2^255 - 19` for `A`) and are not of small order, cofactorless verification equation. Each signature is verified individually (never batch verification, whose acceptance set differs).
- **FIPS 204 exactness**: Acceptance of the ML-DSA half is FIPS 204 Algorithm 3 byte-exact: any failure of `sigDecode`, `HintBitUnpack` (excess hints `> omega`, non-increasing indices, non-zero padding), or `z` infinity-norm checks (`>= GAMMA1 - BETA`) is rejected. The C2SP Wycheproof ML-DSA-44 and ML-DSA-87 verification suites plus explicit hint, norm, and Ed25519 edge-case vectors are tested in CI.
- **Strict base64url**: RFC 4648 base64url alphabet (`A-Z`, `a-z`, `0-9`, `-`, `_`), no `=` padding, and non-zero unused trailing pad bits are rejected to eliminate encoding malleability.

## 2. Keys and Key IDs

- **Secret key file**:
  - Line 1: exactly 64 **lowercase** ASCII hex characters representing a 32-byte master seed `m` (uppercase is refused), optionally followed by `\n`.
  - Optional line 2: `suite=2` marks a Suite-2 (`Ed25519 + ML-DSA-87`) key; absent means Suite 1 (`Ed25519 + ML-DSA-44`). Any other second line or extra lines are refused.
- **Deterministic derivation** (ASCII labels, no null terminator; `s` is the single suite byte `0x01` or `0x02`):
  - `ed_seed = SHA-256("bsb-mesh:key:v2:ed25519:" || s || m)`
  - `pq_seed = SHA-256("bsb-mesh:key:v2:ml-dsa:" || s || m)`
  - The Ed25519 key is the standard Ed25519 signing key for seed `ed_seed`.
  - The ML-DSA key is `ML-DSA.KeyGen_internal(pq_seed)` (FIPS 204 Algorithm 6) for the suite's parameter set.
- **Wire public key**: `pk = s || ed_pk (32 bytes) || pq_pk (1312 or 2592 bytes)`, encoded as base64url without padding (`1794` chars for Suite 1, `3500` chars for Suite 2).
- **Key ID**: `SHA-256("bsb-mesh:key-id:v2:" || pk)` formatted as 64 lowercase hex characters.
  - Every protocol field, rule, and configuration entry that names a key (`author`, `node_pubkey`, `genesis_keys`, `seed_keys`, `anchors`, `trust.attest` subjects, units, bans) holds this 64-char `key_id`.
  - `bsb-mesh keygen` (and `bsb-mesh keygen --genesis`) prints the `key_id`. At startup a node logs a notice for any `genesis_keys` or `seed_keys` id that has not yet been seen with a public key.
- **Unvouched bridge namespace**: `bridge:<24 hex>:<legacy_user_hash>` uses the first **24** hex characters of the bridge's `key_id` (lengthened from 12 to prevent prefix grinding).

## 3. Records

### `SignedEvent` (`v = 2`)

```json
{
  "v": 2,
  "kind": "segment.submit",
  "origin": "native",
  "author": "<64-char lowercase hex key_id>",
  "created_at": 1796835600000,
  "payload": {},
  "pow_nonce": 0,
  "event_id": "<64-char lowercase hex sha256>",
  "sig": "<base64url no-pad: ed_sig (64) || pq_sig>",
  "pubkey": "<base64url no-pad: s || ed_pk (32) || pq_pk>"
}
```

- `event_id = SHA-256(JCS({v, kind, origin, author, created_at, payload, pow_nonce}))`, at most 4096 bytes of canonical JSON. `sig` and `pubkey` are not part of `event_id`.
- Both halves sign `"bsb-mesh:event:v2:" || event_id (32 raw bytes)`.
- `pubkey` is optional on the wire: either absent or a non-empty valid base64url string (never `null` or `""`). When present it must hash to `author`.
- `sig` must have the exact wire length of the suite of the verifying key (`2484` bytes / `3312` chars for Suite 1; `4691` bytes / `6255` chars for Suite 2).
- `v = 1` records are **invalid**.
- `pow_nonce` remains `u64` (JavaScript implementations should use `BigInt` above `2^53`).

### `SignedStatsRollup` (`v = 3`)

- Format version `v = 3`; `node_pubkey` holds the reporting anchor node's `key_id` (field name preserved for compatibility).
- Both halves sign `"bsb-mesh:stats-rollup:v3:" || rollup_hash (32 raw bytes)`.
- `sig` and optional `pubkey` follow the same rules as `SignedEvent`.

### `NodeHeartbeatProof` & `SignedNodeCensusRollup` (`v = 1`)

- **Live reachability probe (`GET /fed/v1/info?challenge=...&target_url=...`)**: `node_kp` signs `"bsb-mesh:node-ping:v1:" || SHA-256(JCS({bridge_pubkey, challenge, established, genesis_hash, network_id, node_pubkey[, target_url]}))` (when `target_url` is supplied, the server rejects mismatches against its configured `public_url` and binds `target_url` into the signed digest).
- **Bilateral bridge binding**: `bridge_kp` signs `"bsb-mesh:node-bridge-bind:v1:" || SHA-256(JCS({bridge_pubkey, network_id, node_pubkey}))` (`node_pubkey != bridge_pubkey`). This proof (`bridge_pubkey_b64`, `bridge_bind_sig`) is also carried inside `NodeCensusEntry` and verified by peers before attributing bridged submissions to a node.
- **`NodeHeartbeatProof` (`v = 1`)**: carries both `node_sig` over `"bsb-mesh:node-heartbeat:v1:" || heartbeat_hash` (`32` raw bytes) and `bridge_sig` (bilateral bridge binding), with inline `node_pubkey_b64` and `bridge_pubkey_b64`.
- **`SignedNodeCensusRollup` (`v = 1`)**: `anchor_pubkey` signs `"bsb-mesh:node-census:v1:" || rollup_hash (32 raw bytes)`; `sig` and optional `pubkey` follow the same rules as `SignedEvent`.
- **Signed announce (`POST /fed/v1/announce`)**: `node_kp` signs `"bsb-mesh:fed-announce:v1:" || SHA-256(JCS({event_ids, latest_seq, node_pubkey, public_url, timestamp_ms}))` (`±5 min` freshness window).

### `SignedDisplayProfile` (`v = 1`)

- Format version `v = 1`; signs `"bsb-mesh:display-profile:v1:" || profile_hash (32 raw bytes)` with `signer_pubkey`.
- For `subject_kind = "pubkey"`, `signer_pubkey` must equal `subject_id` (self-signed).
- For `subject_kind = "legacy_user"`, `signer_pubkey` is the signing bridge/node key, and the Lamport hash-chain preimage `lamport_proof = SHA256^(5000 - rev)(privateUserID)` (`rev` in `1..=256`, verified via `SHA256^rev(lamport_proof) == subject_id`) proves possession of a preimage without exposing `privateUserID` to peers. Because legacy BSB clients disclose `privateUserID` to whichever bridge they use, federated `legacy_user` profiles are accepted **only** from trusted signers (anchors or vouched bridges, `trust.is_trusted(&signer_pubkey)`), and rows are stored per `(subject_kind, subject_id, signer_pubkey)`.

### `SignedStatement` (`v = 1`)

- Format version `v = 1`; presentation-only self/anchor statement envelope `{v: 1, kind, network, signer, rev, updated_at[, expires_at], body, pow_nonce, hash, sig, pubkey}` (`rev` in `1..=1_000_000`; `expires_at` is present if and only if `kind == "announcement"`).
- `hash = SHA-256(JCS({v, kind, network, signer, rev, updated_at[, expires_at], body, pow_nonce}))`, requiring `submit_pow_bits` leading zero bits on `hash`.
- Both halves sign `"bsb-mesh:statement:v1:" || hash (32 raw bytes)`.
- Inline `pubkey` is **always required** on every `SignedStatement` (and must hash to `signer`); statement signers are never inserted into the core `keys` table.

### Domain Separation Registry

Every hash derivation and hybrid signature uses an explicit, non-overlapping ASCII prefix (`src/crypto.rs`):

| Constant | ASCII Prefix | Used for |
| --- | --- | --- |
| `DOMAIN_KEY_ED25519_V2` | `bsb-mesh:key:v2:ed25519:` | Ed25519 seed derivation |
| `DOMAIN_KEY_MLDSA_V2` | `bsb-mesh:key:v2:ml-dsa:` | ML-DSA seed derivation |
| `DOMAIN_KEY_ID_V2` | `bsb-mesh:key-id:v2:` | 64-hex `key_id` hash |
| `DOMAIN_EVENT_V2` | `bsb-mesh:event:v2:` | `SignedEvent` (`v = 2`) |
| `DOMAIN_STATS_ROLLUP_V3` | `bsb-mesh:stats-rollup:v3:` | `SignedStatsRollup` (`v = 3`) |
| `DOMAIN_NODE_PING_V1` | `bsb-mesh:node-ping:v1:` | Live `/fed/v1/info?challenge=...&target_url=...` probe |
| `DOMAIN_NODE_BRIDGE_BIND_V1` | `bsb-mesh:node-bridge-bind:v1:` | Bilateral `node_pubkey <-> bridge_pubkey` bind |
| `DOMAIN_NODE_HEARTBEAT_V1` | `bsb-mesh:node-heartbeat:v1:` | `NodeHeartbeatProof` (`v = 1`) |
| `DOMAIN_NODE_CENSUS_V1` | `bsb-mesh:node-census:v1:` | `SignedNodeCensusRollup` (`v = 1`) |
| `DOMAIN_DISPLAY_PROFILE_V1` | `bsb-mesh:display-profile:v1:` | `SignedDisplayProfile` (`v = 1`) |
| `DOMAIN_FED_ANNOUNCE_V1` | `bsb-mesh:fed-announce:v1:` | Signed `POST /fed/v1/announce` notification |
| `DOMAIN_STATEMENT_V1` | `bsb-mesh:statement:v1:` | `SignedStatement` (`v = 1`) |

## 4. Self-Contained Public Key Distribution

Each node maintains a local database table `keys(key_id TEXT PRIMARY KEY, suite INTEGER NOT NULL, pubkey BLOB/BYTEA NOT NULL)` (identical semantics on SQLite and PostgreSQL).

- **Self-contained batches**: Every served page (`/fed/v1/events*`, `/fed/v1/stats/rollups`, `/fed/v1/stats/nodes`, `/fed/v1/profiles`, `/mesh/v1/profiles`, `/fed/v1/statements`) and every posted batch attaches `pubkey` on at least one record (specifically the first record, or every record for `SignedStatement`) of every distinct author/signer in that batch. There is no separate public-key fetch endpoint.
- **Whole-batch pre-pass**: When receiving a batch, a node first scans the entire batch and collects every attached `pubkey` that decodes validly and hashes to its record's `author`/`node_pubkey`/`anchor_pubkey`/`signer_pubkey`, regardless of whether the carrying record is later duplicate or declined (clock, PoW, quota). Each record then resolves its key from its own attached `pubkey`, the batch pre-pass map, or `keys`.
- **Atomic persistence invariant**: A key is written into `keys` in the **same database transaction** as the first stored record of its author (`events`, `events_set_aside`, `stats_rollups`, or `node_census_rollups`). Every stored event/rollup author always has a row in `keys`. (`display_profiles` and `statements` embed each signer's `pubkey` directly inside `raw_json` rather than inserting arbitrary profile/statement signers into `keys`.)
- **`unknown_key`**: A record whose author has no key in either the batch or `keys` is *declined* with machine-readable reason `unknown_key`. On a direct post, the client attaches `pubkey` and retries. On a peer pull, it is a serving-rule violation (**penalty 1**), because an honest peer always has the key of everything it stored.

## 5. Verification Order and Defenses

Per event record (verdicts are **never** cached by `event_id`, since `sig` and `pubkey` are outside `event_id` and caching "invalid" would allow censorship):

1. Shapes and lengths (`v == 2`, hex ids, strict base64url alphabet/lengths, non-null/non-empty `pubkey` if present): *invalid*.
2. Already stored (or duplicate within batch): *duplicate*.
3. Envelope JCS hash equals `event_id`: *invalid* on mismatch (*declined* if canonical JSON exceeds 4096 bytes).
4. Clock window (`MAX_FUTURE_SKEW_MS = 5 min`, exempt for `council.appoint`), payload validation, and (direct posts only) banned author list: *declined*.
5. Network proof-of-work (`submit_pow_bits = 18`, `vote_pow_bits = 14`, plus direct-post surge uplift): *declined*.
6. Key resolution: attached `pubkey` not hashing to `author` -> *invalid*; suite/signature length mismatch -> *invalid*; no key found -> *declined* (`unknown_key`).
7. **Ed25519 half first** (strict RFC 8032, run off async workers in `spawn_blocking`): *invalid* (ML-DSA and its key cache are untouched if Ed25519 fails).
8. **ML-DSA half** (inside `catch_unwind`, using a bounded **1,024-entry LRU** of parsed verifying keys keyed by verified `key_id`): verification failure -> *invalid*; a caught panic inside the ML-DSA library -> *declined*, logged as an alarm, and never counted against a peer.
9. Daily quota (direct posts only) -> store record and, if new, its `keys` row atomically.

- Direct posts (`POST /fed/v1/events`, `POST /mesh/v1/events`, `POST /fed/v1/stats/rollups`, `POST /fed/v1/stats/nodes`, `POST /fed/v1/profiles`, `POST /mesh/v1/profiles`, `POST /fed/v1/statements`, `POST /mesh/v1/statements`, `POST /fed/v1/node-heartbeat`, and `signed_event` on `POST /api/skipSegments`) that fail signature or key-shape/binding verification are charged against a per-IP bad-signature rate limiter (`20` failed signatures/min; valid posts spend zero budget).
- Verifier pinning: RustCrypto `ml-dsa` pinned exactly to `=0.1.3` (with transitive crates pinned to releases at least two weeks old). Any future upgrade of the ML-DSA verifier is consensus-relevant and must be differential-tested against the previous release using the negative vector sets.

## 6. Wire Limits & Budgets

- Page byte accounting counts `payload + 3750` bytes per record (plus extra length for Suite-2 signatures) plus the actual wire size of each attached `pubkey` (`~1808` / `~3514` bytes), keeping pages under the 1 MB soft budget and well below the 2 MB puller cap.
- `POST /fed/v1/events` & `POST /mesh/v1/events`: at most **25** records per request and **512 KB** HTTP body limit (previously 100 records / 256 KB).
- `POST /fed/v1/stats/rollups`: at most **25** rollups per request and **512 KB** HTTP body limit.
- `POST /fed/v1/stats/nodes`: at most **25** node census rollups per request and **512 KB** HTTP body limit.
- `POST /fed/v1/profiles` & `POST /mesh/v1/profiles`: at most **50** display profiles per request and **512 KB** HTTP body limit.
- `POST /fed/v1/statements` & `POST /mesh/v1/statements`: at most **20** statements per request (**30** statements/min/IP) and **512 KB** HTTP body limit (`GET /fed/v1/statements` pages are soft-capped at **1.5 MB** / **500** records).

## 7. Outside the Signature Scheme

- **Hashes**: SHA-256 (`event_id`, `rollup_hash`, `key_id`, `network_id`, genesis fingerprint, PoW, legacy `getHash(userID, 5000)`) retains 128-bit post-quantum collision/preimage security margins under Grover's algorithm and requires no change.
- **Proof-of-work defaults**: Kept at `submit_pow_bits = 18` and `vote_pow_bits = 14` to preserve smooth legacy bridge and native client responsiveness.
- **Transport TLS**: Legacy extension users send private `userID` values over HTTPS to the reverse proxy in front of `bsb-mesh`. Operators should enable hybrid post-quantum TLS key exchange (**`X25519MLKEM768`**) on their reverse proxy (Nginx / Caddy / Cloudflare / Envoy).

## 8. Published Test Vectors

- Positive & negative hybrid vectors: [`docs/vectors/hybrid_test_vectors.json`](vectors/hybrid_test_vectors.json)
  - Suite 1 (`Ed25519 + ML-DSA-44`) and Suite 2 (`Ed25519 + ML-DSA-87`): master seed -> `ed_seed`, `pq_seed`, `pubkey_b64`, `key_id`, deterministic `SignedEvent` (`v = 2`) and `SignedStatsRollup` (`v = 3`) signatures.
  - Explicit negative vectors: non-canonical Ed25519 `A` (`y >= 2^255 - 19`, including a curve point accepted by ZIP-215), small-order `A`, small-order `R`, `S >= L`, ML-DSA hint unpack violations (count `> omega`, out-of-order indices, non-zero padding), `z` infinity-norm overflow, half-corrupted hybrid signatures, and base64url non-zero trailing pad bits.
- Upstream C2SP Wycheproof ML-DSA-44 & ML-DSA-87 verification suites: [`tests/vectors/wycheproof_mldsa.zip`](../tests/vectors/wycheproof_mldsa.zip), executed in full (every empty-context test vector) by `cargo test --locked`.
