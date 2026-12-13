**English | [简体中文](README.zh-CN.md)**

# bsb-mesh

**A natively decentralized federated node compatible with existing BilibiliSponsorBlock and SponsorBlock data formats and primary REST APIs (built-in multi-site support for `Bilibili` and `YouTube`)**, shipped as a single Rust binary. See [Mainline Compatibility Scope](#mainline-compatibility-scope) below.

## Core Features

1. **Protocol-Level Decentralization (`bsb-mesh/v1`)**
   - **Post-quantum hybrid cryptographic identities + domain-separated signatures ([docs/SIGNATURES.md](docs/SIGNATURES.md))**: uses `Ed25519 + ML-DSA-44` (Suite 1) by default and `Ed25519 + ML-DSA-87` (Suite 2, `keygen --genesis`) for genesis keys. Identities are addressed network-wide by 64-hex `key_id = SHA-256("bsb-mesh:key-id:v2:" || pk)`, with public keys carried inline per batch and both signature halves required — eliminating single-server `globalSalt` lock-in.
   - **Float-free canonical event envelopes (JCS + integer millisecond `u64`)**: `event_id = SHA-256(JCS(...))` doubles as the global 64-hex `UUID`, providing deterministic cross-language hashing and network-wide write idempotency.
   - **Clock-skew-resistant LWW-CRDT votes**: every `(author, target_uuid)` pair uses an explicit monotonic revision `rev` (`1..=32`), converging deterministically under out-of-order delivery by `max(rev) > max(created_at) > lex_max(event_id)` while rejecting events skewed more than 5 minutes into the future.
2. **Multi-Site Single-Database Logical Scoping + Dual-Channel HTTP Federation (`RULES_VERSION = 8`, `/fed/v1/*`)**
   - **Built-in site registry (`Bilibili` / `YouTube`) and role boundaries**: physically always a single database (one `bsb-mesh.db` or one PostgreSQL database), logically split into a shared **`global` scope** (council, trust/bans, display profiles, node census) and per-site **`site` scopes** (events, stats rollups, and 65,536-bucket XOR indexes exposing `global_root_xor`, `site_roots_xor[service]`, and `site_stats_roots[service]`). **Anchor nodes** automatically host all built-in sites; **community nodes** pick at least one site via `[node] enabled_services` (default `["Bilibili"]`) and sync/persist only selected sites. When a community node is proposed for promotion to anchor node, it automatically raises `promotion_notice`, rewinds peer cursors, and backfills missing site history during the 3-day notice period.
   - **Fast path**: `GET /fed/v1/events?since_seq=...&scopes=...` catches up over the intersection of both peers' site scopes, paired with signed, per-peer-debounced (`>= 5 s`) lightweight `POST /fed/v1/announce` hints (at most 64 IDs to trigger on-demand pulls, preventing broadcast storms and anonymous reflection; `known_peers` are admitted only after `/fed/v1/info` handshake) plus a bounded in-memory retry queue (up to 2,048 items) for peer events temporarily rejected due to brief future clock skew.
   - **Slow-path anti-entropy reconciliation**: maintains per-scope **65,536-bucket 2-byte XOR indexes (`ScopedReconcileIndex`)** in memory and heals divergences via 16-way adaptive **lexicographic depth-first (DFS)** prefix splitting on `GET /fed/v1/reconcile?prefix=...&scope=...` (persisting scan cursors across rounds, depth `<= 4`, `<= 64` requests/round), allowing large nodes offline for weeks to heal smoothly.
3. **One Result per Network (Network Definition) + 5-Stage Anti-DoS Funnel**
   - Genesis data, genesis public keys, the starting anchor list, and all scoring/stats rules form a single **network definition** whose hash is `network_id`. Only nodes sharing the same `network_id` sync. Within a network, any two nodes holding the same records compute byte-identical results regardless of their own keys, local settings, or message arrival order. See [One Result per Network](#one-result-per-network).
   - Who holds authority: **anchor nodes**. The starting anchor list lives in the network definition; thereafter, **anchor nodes update their own list or enact in-network rule upgrades via independent resolution events (`council.propose` / `council.vote`)** (parallel non-blocking votes with configurable 3–30 day / default 7-day voting windows; reaching supermajority quorum — `2/2` at 2 anchors, `2/3` at 3 anchors, strictly `> 2/3` (`floor(2n/3)+1`) at 4+ anchors — enters a 3-day notice period; unilateral self-resignation is also supported, and per-anchor participation & missed-vote stats are tracked automatically). The network's **genesis key (parent genesis certificate / child genesis certificate)** acts only as an emergency backstop (no node can promote itself). The binary contains no private keys: anyone can launch an independent network with their own genesis key. Changes recompute only the affected dirty set in non-blocking micro-batches. See [docs/GOVERNANCE.md](docs/GOVERNANCE.md) for the illustrated guide and [docs/ANCHORS.md](docs/ANCHORS.md) for the full specification.
   - Multi-layer admission funnel ([docs/SIGNATURES.md](docs/SIGNATURES.md) §5): 512 KB / 25-event hard cap + per-IP bad-signature throttle → schema validation (`v = 2`) → in-memory dedup → envelope hash → timestamp & payload bounds → PoW (18 bits submit / 14 bits vote, identical for everyone) → pubkey lookup & binding → Ed25519 (strict RFC 8032) before ML-DSA (dedicated thread pool + `catch_unwind` + 1,024-slot LRU cache).
4. **Drop-In Compatibility with Existing SponsorBlock Clients (`/api/*` + Mainline Dashboards + Node Direct Submit)**
   - Built-in streaming `import-genesis` loads upstream `database.zip` snapshots (480k public historical records plus optional `userNames.csv`; L1 index slimming + L2 read-only `base_*` single-table merge cuts disk usage by ~51% while preserving `genesis_hash` v2 byte-for-byte; fresh SQLite imports use atomic staging — ~17 s on a 1C1G host with zero 2x WAL spike — and commit or roll back atomically). Preserves arbitrary historical UUIDs and virtual authors `genesis:<old_user_id>`, while confining legacy Bilibili `service="YouTube"` alias rows strictly within the `Bilibili` scope. Once `genesis_hash` is pinned in config, mismatched files are rejected before any writes occur.
   - Exposes standard `/api/skipSegments/:prefix`, `/api/skipSegments`, `/api/videoLabels/:prefix`, `/api/videoLabels`, `/api/voteOnSponsorTime`, `/api/viewedVideoSponsorTime`, `/api/lockCategories`, `/api/lockCategories/:prefix`, `/api/lockReason`, `/api/segmentInfo`, `/api/searchSegments`, `/api/userInfo`, `/api/userStats`, `/api/isUserVIP`, `/api/getViewsForUser`, `/api/getSavedTimeForUser`, `/api/userID`, `/api/getUsername`, `/api/setUsername`, `/api/capabilities` (advertising `supportedServices` / `enabledServices` / `promotionNotice`), `/api/ota` (optional `[bsb_api] ota_file`), `/api/ready`, `/api/status`, `/api/status/:value`, plus `?service=all|Bilibili|YouTube`-filterable analytics endpoints `/api/overview`, `/api/communityStats`, `/api/leaderboard` (`filter=all|users|nodes`), `/api/contributionStats`, and `/api/getTotalStats`. Requests for disabled or unsupported sites return `400` with `Cache-Control: no-store` structured JSON (`service_not_enabled` / `unsupported_service`).
   - **Mutable display-name overlay (`display_profiles`, `profiles_root_hash`)**: nodes and native pubkeys can set or clear display names at any time via `[node] name`, `POST /api/node/profile`, or `bsb-mesh sign-profile` (self-signed). Legacy extension users can rename via `POST /api/setUsername` using a Lamport hash-chain proof `SHA256^(5000 - rev)(privateUserID)` so the raw `userID` is never leaked to the federation (up to 256 renames per account). Because legacy extensions send private `userID`s to whichever server they connect to, the federation only accepts `legacy_user` profiles attested by a **trusted anchor node or bound bridge** (unendorsed community nodes apply changes locally only); storage is commutative per `(subject_kind, subject_id, signer_pubkey)`, so banning a rogue bridge immediately restores records from another trusted bridge. Names are strictly cosmetic — **they never mutate immutable genesis `user_names` or `genesis_hash`, and core identity/permissions always remain bound to `pubkey` / `publicUserID`**.
   - **Local automated direct submission (`/api/node/*` + `bsb-mesh node` CLI)**: for unattended video-analysis pipelines, a node can sign and broadcast natively with its `node.key` (`origin = "native"`) via `POST /api/node/submitSegments`, `POST /api/node/vote`, and `POST /api/node/profile` with intra-batch and in-DB idempotent deduplication (`duplicate: true/false`). Mounted separately without public CORS, these endpoints reject browser `Origin` or cross-site `Sec-Fetch-Site` headers (`403`) and **always enforce constant-time Bearer token auth (`401`)** (high-entropy `[node] local_api_token` auto-generated by `init`/`join`, or an auto-created `0600` `local_api.token` sidecar read automatically by `bsb-mesh node`).
5. **Decentralized Anti-Gaming Network Statistics & Five Consistency Root Fingerprints**
   - **Skip Statistics Rollups (`stats_root_hash`)**: nodes aggregate local skips per `Asia/Shanghai` calendar day and sign monotonically versioned `SignedStatsRollup` records (`v = 3`, domain-separated `bsb-mesh:stats-rollup:v3:`, hybrid signature), merging across peers by deterministic total order `(rev, updated_at, rollup_hash)` into `stats_root_hash` with zero double-counting under replay or multi-hop relay. `savedMs` is never trusted from remote peers (recomputed deterministically from local `segments_view`); only anchor nodes' reports count under daily per-segment/per-node caps, and removing an anchor node **zeros out its historical reports simultaneously across all nodes**. Local `/api/viewedVideoSponsorTime` enforces per-IP token buckets and `(IP, UUID)` cooldown deduplication.
   - **Node Census & Contribution Rollups (`nodes_root_hash`)**: combines `NodeHeartbeatProof` (mutual signatures between node pubkey and bound bridge pubkey + daily PoW), live anchor challenge probes (distinguishing `Public` vs `NAT` nodes with per-subnet Sybil caps), and daily `/fed/v1/stats/nodes` `SignedNodeCensusRollup` sync to produce `nodes_root_hash`. Public cacheable `/api/nodeStats` and `/api/nodeContribution` endpoints expose historical network size curves and per-node contribution rankings (anchor / former anchor / community node) broken down into bridged vs native submissions.
   - **Five cross-node consistency root fingerprints**: any two nodes (SQLite or PostgreSQL) can verify byte-for-byte agreement via `genesis_hash`, `events_root_xor`, `stats_root_hash`, `nodes_root_hash`, and `profiles_root_hash` (plus council `chain_digest`).
6. **Zero-Dependency 6-Page Web Console, SSH Full-Screen TUI Wizard & Built-in Bilingual i18n**
   - **Built-in English & Simplified Chinese i18n**: all 6 Web console pages provide a top-bar language switcher; the full-screen SSH TUI toggles live between English and Simplified Chinese with the **`L`** key; CLI and TUI support `--lang en|zh-CN` or `BSB_LANG` (auto-detecting locale when unset); all docs and config templates ([config.example.toml](config.example.toml) / [config.example.zh-CN.toml](config.example.zh-CN.toml)) ship in both languages.
   - **Full-screen terminal TUI console (auto-launched by `./bsb-mesh` with no args, or `bsb-mesh tui`)**: designed for zero-friction SSH setup and operations with 4 tabs — `[1 Live Overview]` (health, consistency fingerprints, real-time P2P genesis bootstrap progress bar), `[2 Peers & Traffic]` (60-minute request bar chart, security funnel, peer states), `[3 Council Governance]` (epochs/child certs, anchor participation stats, resolution details), and `[4 Setup & Config Wizard]` (site selection, Cloudflare/Nginx proxy presets, one-click `systemd` install/restart/rename).
   - **Pre-join dataset probing & hardware preflight (`bsb-mesh preflight`)**: queries bootstrap peers for live per-site dataset sizes before downloading anything, estimates steady-state disk, initial P2P merge-sort peak disk, and host/cgroup RAM, and blocks early with a single-site `Bilibili` recommendation when storage is tight (override with `--skip-preflight` or `BSB_SKIP_PREFLIGHT=1` if needed).
   - `/dashboard` (**Node**: display name & identity, consistency root fingerprints, peer names/status, inbound event & stats security funnels)
   - `/stats/overview` (**Overview**, matching mainline `/stats/overview/`: global KPIs, 14-day trend charts, category breakdown)
   - `/stats` (**Community**, matching mainline `/stats/`: today's activity, leaderboard with **`All / Users / Nodes`** filter, readable names and clickable `[Anchor]`/`[Former Anchor]`/`[Community]` badges, per-user history)
   - `/stats/nodes` (**Nodes**, alias `/nodes`: historical network size curve, version/signature-suite distribution, online nodes today, node leaderboard & per-node detail splitting bridged vs native contributions)
   - `/council` (**Governance**: active appointment epoch & child genesis certificate status, anchor display names & bound bridges, moderation summary, resolution archive & per-anchor votes)
   - `/monitor` (**Local Traffic**, backed by `/api/localMonitor`: node-local per-endpoint request counts, 60-minute rolling chart, cache hit ratio, RSS / DB+WAL size, and recent signed events with readable author names — never synced across peers; read-only public by default, restrict at your reverse proxy if desired)
7. **Flexible Storage, Native IPv6 Dual-Stack & Production Self-Healing ([docs/DEPLOYMENT.md](docs/DEPLOYMENT.md))**
   - Default zero-external-dependency single binary: Rust + `rusqlite (bundled)` (single-writer actor with zero `SQLITE_BUSY`, read-only pool, WAL partial indexes, startup genesis baseline precomputation, atomic staging fast `import-genesis`), running at ~70 MB steady-state RSS on a 1C1G VPS. Also includes multi-stage [Dockerfile](Dockerfile), [docker-compose.yml](docker-compose.yml) (SQLite / PostgreSQL / Cloudflare Tunnel profiles), and GitHub Actions CI + multi-arch single-binary release workflows.
   - Native `[storage]` backend switching: supports `sqlite` (default) and `postgres` (pure-Rust driver, zero OpenSSL, `TEXT COLLATE "C"` across all columns for byte-identical root fingerprints across engines, automatic reconnect self-healing, per-connection prepared-statement cache, and batched `VALUES` writes) so high-traffic nodes can scale horizontally on PostgreSQL + Cloudflare edge caching.
   - Native IPv6 dual-stack & self-healing maintenance: binding `[::]:9876` enables `IPV6_V6ONLY = false` to serve IPv4 + IPv6 on one socket with comprehensive IPv6 transition/reserved SSRF blocking; `*.council.json` is automatically mirrored into the DB `meta` table for lossless recovery; background maintenance runs every 30 minutes to prune signed local draft rows older than 7 days and run non-blocking SQLite `wal_checkpoint(PASSIVE)` + `optimize`.

---

## Quick Start

> See [config.example.toml](config.example.toml) for every configuration key. All commands accept `--lang en|zh-CN` or `BSB_LANG` to choose output language.

```bash
# 1. Build the release single binary
cargo build --release

# 2. Zero-friction interactive deployment & terminal dashboard (recommended for SSH operators):
#    a) Run with no arguments in an interactive terminal to launch the full-screen TUI (press L anytime to toggle EN/ZH-CN):
#       probes live mainnet dataset sizes & host hardware, guides site + Cloudflare/Nginx proxy config,
#       and installs/starts the systemd service in one click (existing nodes open straight to live monitoring):
sudo ./target/release/bsb-mesh --lang en
#       (Or invoke explicitly: bsb-mesh tui --config /etc/bsb-mesh/config.toml; non-interactive pipes print help and exit)
#    b) Run hardware & dataset preflight only (read-only; supports --json and --services all):
./target/release/bsb-mesh preflight --services Bilibili,YouTube

# 3. One-command CLI join & service setup (includes pre-join hardware preflight; uses built-in networks/mainnet.toml, or pass --network-file):
#    a) Linux one-command join + systemd background service (safe to close SSH immediately; pulls & verifies genesis over P2P):
sudo ./target/release/bsb-mesh join --name "Community Volunteer Node" --services Bilibili
#       (Equivalent form: sudo bsb-mesh init --mainnet --enable --name "Community Volunteer Node")
#       (Override preflight if needed: --skip-preflight or BSB_SKIP_PREFLIGHT=1)
#       (Preview systemd unit without modifying disk: bsb-mesh join --network-file network.toml --print-unit)
#       (Remove systemd service while preserving keys & DB by default: sudo bsb-mesh uninstall-service)
#
#    b) Foreground / Docker auto-init and run (auto-initializes from built-in mainnet or --network-file when config.toml is absent):
./target/release/bsb-mesh serve --name "Community Volunteer Node" --services Bilibili
#       (Use an external network file, e.g., testnet: bsb-mesh serve --network-file networks/testnet.toml --name "Test Node")
#       (Or: bsb-mesh join --foreground --network-file network.toml)
#
#    c) Manual step-by-step init (or launch your own independent network):
#       - Join mainnet or a specific network file:
./target/release/bsb-mesh init --network-file network.toml --config config.toml --data-dir ./data
#       - Launch a new network (this node is the first anchor; generate the genesis key offline with `bsb-mesh keygen --genesis`):
./target/release/bsb-mesh init --new-network --genesis-key <genesis-key-id> --config config.toml --data-dir ./data

# 4. Genesis data sync (choose either):
#    - Automatic P2P genesis bootstrap (recommended): simply start the node (`join` / `serve`); it pulls genesis snapshots
#      for hosted sites from `pinned_peers` and verifies SHA-256 row-by-row (or run `bootstrap-genesis` standalone).
#    - Offline import (for new networks or local snapshots): files whose fingerprint mismatches the network definition are rejected.
./target/release/bsb-mesh import-genesis --config config.toml /path/to/database.zip
#    Inspect this node's network definition and network_id (only nodes with identical network_id sync):
./target/release/bsb-mesh network --config config.toml

# 5. Start the node (serves /api/* gateway, /fed/v1/* federation, and /dashboard web console)
./target/release/bsb-mesh serve --config config.toml

# 6. Inspect network status (full-screen TUI, browser at /dashboard, or CLI)
./target/release/bsb-mesh status --url http://127.0.0.1:9876
# Prometheus metrics: GET http://127.0.0.1:9876/metrics
# Full telemetry JSON: GET http://127.0.0.1:9876/fed/v1/network
```

### Common Signing & CLI Commands

```bash
# Generate a standalone user/moderator hybrid key (Suite 1: Ed25519 + ML-DSA-44)
bsb-mesh keygen --out ./author.key
# Generate a network genesis key (Suite 2: Ed25519 + ML-DSA-87, keep offline)
bsb-mesh keygen --genesis --out ./genesis.key

# Sign a native segment submission locally (with 18-bit PoW)
bsb-mesh sign-submit --key ./author.key --video-id BV14741127BN --cid 168885122 \
  --start-ms 177000 --end-ms 226000 --category sponsor --pow-bits 18 > event.json

# Push to any federated node
curl -X POST http://127.0.0.1:9876/fed/v1/events \
  -H 'Content-Type: application/json' -d @event.json

# Sign an attestation with an anchor node's key (hide segment / lock category / ban legacy user or pubkey / bind bridge / revoke)
# With multiple anchor nodes, a majority (> 50%) must sign the same attestation for it to take effect
bsb-mesh sign-attest --key ./data/node.key --subject-type segment \
  --subject-id <UUID> --action hide --reason "false positive" --out attest.json
# Push to any node; it syncs across the network alongside regular events
curl -X POST http://127.0.0.1:9876/fed/v1/events \
  -H 'Content-Type: application/json' -d @attest.json

# Anchor council governance (Rule Set 8 independent resolutions; day-to-day membership needs no genesis key)
bsb-mesh council status                                # Active anchor list, pending resolutions, rules, alarms & peer agreement
bsb-mesh council propose --add <node-pubkey> --voting-days 7 --reason "Admit new anchor"
                                                       # File an independent resolution (default 7d, mainnet 3–30d; also --remove)
bsb-mesh council resign --yes --reason "Retiring host" # Unilateral self-resignation (no other votes; 3-day notice; blocked if last anchor)
bsb-mesh council vote --resolution <id> --choice approve|reject|abstain --reason "..."
                                                       # Vote or update vote on a resolution (shortcuts: council sign / council veto)
bsb-mesh council list --all                            # List all resolutions (including enacted/rejected/expired history)
bsb-mesh council show <id>                             # Inspect per-anchor votes and missed records for one resolution
bsb-mesh council stats                                 # Inspect per-anchor governance participation (approve/reject/abstain/missed)

# Node display name & local automated direct submission (uses node.key native identity + auto-loaded Bearer token; --service Bilibili|YouTube)
bsb-mesh node set-name --config config.toml --name "Community Node"      # Change display name at runtime (--clear removes it)
bsb-mesh node submit --config config.toml --service Bilibili --video-id BV14741127BN \
  --cid 168885122 --start-sec 177.0 --end-sec 226.0 --category sponsor   # Direct-submit one segment (or --batch-json for batches)
bsb-mesh node vote --config config.toml --uuid <UUID> --vote-type up     # Direct-submit vote (up|down|undo|category)
bsb-mesh sign-profile --key ./author.key --name "Contributor" --rev 1    # Offline-sign a standalone pubkey display name (POST /fed/v1/profiles)

# Low-overhead read-only streaming export of an upstream-compatible database.zip (throttled; never blocks live serve)
bsb-mesh export-snapshot --config config.toml --service Bilibili --out ./bilibili-database.zip --write-sha256

# Emergency anchor-list reset via parent / child genesis certificates (run offline on the key-holding machine; immediate override)
# 1) Offline parent genesis certificate resets anchors & authorizes child certs (--delegate-keys supports 1-of-1 or M-of-N):
bsb-mesh appoint --network-id <network_id> --key /cold-storage/genesis.key \
  --number 1 --anchors <node-pubkey-1>,<node-pubkey-2> \
  --delegate-keys <child-pubkey-1>,<child-pubkey-2> --delegates-required 1 --out parent-1.json
# 2) Routine emergency response via authorized child certificate (--sub-number >= 1; cannot delegate further):
bsb-mesh appoint --network-id <network_id> --key /warm/child1.key \
  --number 1 --sub-number 1 --anchors <node-pubkey-1>,<new-node-pubkey> --out child-1-1.json
# 3) If a child cert leaks, issue the next parent epoch (--number 2 --revoke-delegates) from offline storage to revoke & supersede it:
bsb-mesh appoint --network-id <network_id> --key /cold-storage/genesis.key \
  --number 2 --anchors <node-pubkey-1>,<new-node-pubkey> --revoke-delegates --out parent-2.json
# Submit to any node; /fed/v1/network-definition and /fed/v1/council expose the active epoch and child certificates
curl -X POST http://127.0.0.1:9876/fed/v1/events \
  -H 'Content-Type: application/json' -d @parent-1.json
```

## One Result per Network

**Goal**: within a single network, every node produces the exact same result from the exact same records — anyone can compare two nodes and audit every answer.

**Network definition** (`[network]` in `config.toml`, identical on every node in the network; `bsb-mesh network` prints it along with the derived `network_id`):

| Key | Meaning |
| --- | --- |
| `genesis_hash` | Fingerprint of the immutable genesis dataset. Every node builds forward from this root. |
| `genesis_hashes` | Optional per-site genesis fingerprint table (`[network.genesis_hashes]`); included in `network_id` when non-empty. |
| `genesis_keys` | Parent genesis certificate public keys (supports multisig): kept offline to reset anchor lists in emergencies, upgrade in-network rules, and issue/rotate/revoke child genesis certificates. |
| `genesis_keys_required` | Threshold of parent genesis keys required to sign the same appointment (default 1; e.g., 2-of-3). |
| `seed_keys` | Starting anchor list (node public keys). Thereafter the anchor nodes manage their own list. |
| `council_notice_secs` | Notice period (seconds) for anchor-list changes, default `259200` (3 days). `0` disables notice — suitable only for tests or private single-operator networks. |
| `submit_pow_bits` / `vote_pow_bits` | Mandatory PoW difficulty for every record, identical for everyone. |
| `bridge_crowd_vote_milli` / `crowd_cap_milli` | Anonymous crowd per-vote weight and total cap per segment. |

Everything outside `[network]` only governs admission and performance at this node's door — never consensus calculation. Legacy keys that could make nodes diverge (`[[trust_sources]]`, `[votes]`, `pow.submit_bits`, `stats.trusted_nodes_only`, etc.) have been removed and trigger a startup warning if still present.

Four caveats to know:
- **The anchor list is established jointly with each node's pinned peers.** Every transition goes through the notice period, is timed by each node's clock, confirmed with pinned peers, and archived locally (`*.council.json` next to the DB). Once archived, nobody can rewrite it; new nodes query pinned peers and verify every signature against local records. Once established, all derived results are byte-identical across nodes, and `/fed/v1/network-definition` exposes `chain_digest` for comparison.
- **Clocks.** Expiry of time-bounded attestations and future-timestamp admission (fixed 5-minute tolerance) follow each node's local clock (swept once per minute). Around an expiry boundary two nodes may differ briefly for a minute or two; a host with a badly drifted clock will diverge continuously.
- **Nodes with stats disabled** (`stats.enabled = false`) neither accept nor sync skip rollups, so their stats pages are incomplete.
- **`federation.require_same_network = false`** mixes records across different networks and is strictly for experiments.

Note also that apart from council governance events (`council.appoint`, `council.propose`, `council.vote`), records themselves do not embed `network_id` (allowing historical records to survive network-definition migrations): a node pubkey's attestations count in whichever network lists it as an anchor node. **Important warning: never reuse testnet node keys, bridge keys, or genesis keys on mainnet!** Council governance events explicitly bind `network_id` and are rejected on every other network.

**Who holds authority** (illustrated guide in [docs/GOVERNANCE.md](docs/GOVERNANCE.md), full specification in [docs/ANCHORS.md](docs/ANCHORS.md)):

- **Anchor nodes** hold network authority. The starting anchor list is defined in `[network]`; thereafter, **anchor nodes update the list or enact in-network rule upgrades via independent resolutions**: any current anchor node may file `council.propose` (`--add` / `--remove` / `--upgrade-rules-to <version>`, 3–30 day voting window, default 7 days, running in parallel without blocking other proposals), and other anchors vote `approve` / `reject` / `abstain` per resolution ID via `council.vote`. Reaching supermajority quorum of all current anchors (`2/2` at 2 anchors, `2/3` at 3 anchors, `floor(2n/3)+1` at 4+) immediately starts the 3-day notice period (non-votes and abstentions never shrink the denominator, tallying like rejections while tracking `missed` separately for accountability). Approving anchors may retract their vote throughout voting and the 3-day notice period; **once notice ends and confirmation begins (~1 hour), retractions lock**. Late or backdated records signed by old lists after enactment are rejected and raise an alarm.
- **Genesis key (parent genesis certificate / child genesis certificate)** serves strictly as an emergency backstop to reset the anchor list or activate an in-network rule upgrade immediately, overriding prior anchor decisions (e.g., anchor collusion, deadlock, or emergencies that cannot wait 3 days). The root key baked into the network definition (**parent genesis certificate**, offline cold storage) also exclusively issues, rotates, and revokes day-to-day **child genesis certificates** (`--delegate-keys`). Neither votes, hides, bans, or reports stats, and no running node needs them. Every use is permanently visible across the network. Because parent genesis public keys are part of `network_id`, switching root genesis keys defines a completely separate network.
- **Nodes decide list transitions together with `pinned_peers`**: a change enacts only after both the local node's notice period and a majority of pinned peers' notice periods finish; changes missed while offline are adopted from a majority of pinned peers only when verified against local signed records. New nodes refuse to serve segments (`/api/ready` returns `503`) until the anchor list is established. In multi-node networks, pin at least 3 peers run by different operators (ideally anchor nodes). An unpinned node advances on its own only while it is the sole anchor: founders must configure `pinned_peers` as soon as a second anchor joins.
- When a genesis key issues an appointment, every running node switches to it immediately — including nodes that lost their council archive.
- Anchor status applies retroactively as of today: earlier attestations by a newly added anchor take effect at once, while everything ever signed by a removed anchor loses effect simultaneously (its hides restore, its skip stats zero out, and its bound bridge reverts to the anonymous crowd).
- **Anchor nodes act jointly**: hiding segments, locking categories, banning legacy users or non-anchor pubkeys, and migrating CIDs all require a **majority (> 50%)** of anchor nodes to sign the same attestation (any anchor can revoke its own). A single-anchor network acts like a standalone server.
- An anchor node and its **bound bridge** form one **unit**: the anchor signs `trust` for the bridge and the bridge signs `trust` exclusively for that anchor. Only legacy users behind a bound bridge receive full-weight votes. Anchor nodes automatically mutually bind their own local bridge on startup.
- Individual users behind an unbound bridge can be banned by their leaderboard `bridge:…` identifier without affecting the real underlying legacy user elsewhere.
- Only the newest attestation per `(author, subject)` counts (by attestation timestamp, then `event_id`), independent of arrival order; when the newest expires, older ones do not resurrect.
- Attestations targeting an anchor node pubkey or genesis pubkey are always ignored: anchor nodes can only be removed via list change, and anchors cannot ban the genesis key.
- A node grants itself no special privileges: its own node key, bridge, and skip counts matter only if it is an anchor node, computed identically to how every other node evaluates it.

**Appointment epoch numbers are strictly monotonic and single-use**: increment `--number` by 1 for each parent appointment and increment `--sub-number` by 1 for each child appointment within the active parent epoch. Reusing a sequence number with a different list would wipe subsequent anchor decisions; the CLI refuses when it can inspect existing records.

**What if genesis keys are lost or compromised**: if a day-to-day **child genesis certificate** is lost or suspected of compromise, the offline **parent genesis certificate** simply signs the next parent epoch (`--number <prev+1> --revoke-delegates` or rotates in new child keys) to revoke and supersede it in-network without changing `network_id`. If the offline **parent genesis certificate** itself is lost, normal operations continue unimpeded (anchors still manage their list, and authorized child certs remain active for that parent epoch), though child certs can no longer be rotated or revoked. If a full threshold of root parent keys is stolen, root keys baked into `[network] genesis_keys` cannot be revoked from inside the network; operators must coordinate out of band on a fresh network definition (new parent genesis keys, existing anchors in `seed_keys`) while keeping their database intact. Production mainnets should therefore keep **multisig parent genesis certificates (e.g., 2-of-3) in deep offline cold storage and use child genesis certificates for routine emergency response**.

**Why anchor nodes are not user-elected**: user-driven anchor selection remains the long-term goal. Two automated designs (by uptime and by genesis contribution) were rejected during independent review: uptime is Sybil-farmable, and contribution-based voting requires end users to hold cryptographic keys that legacy extensions lack. Until rewritten clients carry user keys, current anchor nodes vet new anchors publicly by supermajority (spinning up extra servers cannot buy seats), with the genesis key as backstop; user elections can be introduced in a future rule version. See [docs/ANCHORS.md](docs/ANCHORS.md) Section 8.

## Ingestion, Voting & Peer Scoring Rules (Important)

- **Peer admission depends solely on the record and network definition.** Rejections fall into two categories: *invalid* (bad hash or signature — every honest node agrees) and *not admitted* (time window, insufficient PoW, unknown payload, or door-only local limits like daily quotas, surge PoW, or direct pushes from banned keys). Only peers forwarding *invalid* data incur penalty points; penalties halve every 10 minutes, and reaching 10 points isolates the peer for 30 minutes before auto-recovery. Records from banned pubkeys are still stored when pulled from peers (simply excluded from calculation) so all nodes converge on the exact same record set.
- **Quotas and surge PoW apply only to direct pushes** (`POST /fed/v1/events`). Historical records pulled from peers neither consume quotas nor trigger/suffer from surge difficulty; spam lacking valid PoW never triggers surge.
- **Canonicalized events cannot exceed 4,096 bytes** (protocol constant), with strict length/value bounds on every field (`legacy_user_hash` must be 64-char lowercase hex). Pagination caps both item count and byte size with `has_more`.
- **Vote weights**: an anchor node's (and its bound bridge's) own pubkey carries 2 votes; legacy users behind a bound bridge carry 1 vote (2 votes if listed as genesis VIPs), because binding vouches for user attribution. Full-weight votes aggregate per unit with a **per-unit cap**: in multi-anchor networks, no single unit can downvote a segment out of service alone (`±1` cap per unit for 2–6 anchors, requiring two units to agree; see the table in [docs/ANCHORS.md](docs/ANCHORS.md) for larger councils), while a single-anchor network has no cap. One legacy user counts at most once per unit. Everyone else belongs to the anonymous crowd: unknown pubkeys carry 1 vote each, users behind unbound bridges carry 0.3 votes each (capped at `±1` per bridge), and the entire crowd combined caps at `±1` per segment (under half one unit's cap in multi-anchor networks). Because keys and bridges are free to create, the crowd can never change a category alone and **can never cross the hide threshold (`-2`) in either direction** — neither hiding an active segment (even one at `-1` in genesis) nor restoring a hidden one. Taking down, restoring, or recategorizing a segment requires the prescribed number of anchor units to agree. Locked segments can only be downvoted or recategorized by full-weight votes, not even by the original submitter.
- **Category locks match mainline semantics**: locked `(video, category)` pairs reject new submissions. Except for segments already present in genesis (and native submissions by the sole anchor in a 1-anchor network), segments in a locked category are never served regardless of submission time; per-segment `locked` flags come solely from genesis data.
- **Bridge mainline voting rules** (`legacy_bridge.enforce_mainline_vote_rules`, local admission only): missing target returns `404`; non-VIP users must already have a visible submission in the same category and only one user per client IP may vote on a segment (otherwise `200` no-op); submitters downvoting their own segment retract it (undo restores); duplicate submissions return `409`; locked categories return `403`.
- **Statistics**: submission and contributor counts derive deterministically from signed records and are auditable by any node. Skip counts come from anonymous viewers and cannot be cryptographically verified by another node (just as on mainline), so only anchor nodes' signed daily rollups count (a node counts only its own published signed rollups, nothing extra), under fixed daily per-segment/per-node caps, and removing an anchor zeroes out its reports everywhere. Every day's rollups are retained and synced so newly joined nodes converge on identical totals covered by `statsRootHash`. A node rebuilt with the same node key recovers its own previously signed rollups from peers and continues cleanly.
- **Sync occurs only within the same network** (identical `network_id`).

## Mainline Compatibility Scope

Audited against upstream `BilibiliSponsorBlock/server` and `ajayyy/SponsorBlockServer`: hash-prefix and direct segment queries (`/api/skipSegments`, `/api/skipSegments/<prefix>`), full-video labels (`/api/videoLabels`, `/api/videoLabels/<prefix>`, selecting locked first then `sponsor > exclusive_access > selfpromo > aigc_*`), submissions, voting, skip reporting, `/api/capabilities`, `/api/ota` (disabled by default returning `503 ota_disabled`; optionally serve static JSON via `[bsb_api] ota_file`), `/api/ready`, `/api/status`, `/api/status/<field>`, `/api/userInfo` (plus legacy alias `/api/getUserInfo`), `/api/userStats`, `/api/isUserVIP`, `/api/getViewsForUser`, `/api/getSavedTimeForUser`, `/api/userID`, `/api/segmentInfo`, `/api/segmentID`, `/api/chapterNames`, `/api/searchSegments`, `/api/getTotalStats`, `/api/getDaysSavedFormatted`, `/api/getTopUsers`, `/api/getTopCategoryUsers` (returns upstream-style `503` overload guard on large sites exceeding 500k category rows), `/api/getUsername`, `/api/setUsername` (Lamport hash-chain proof protecting raw `userID`, up to 256 renames; federated only from trusted anchors/bound bridges, immediately visible locally on unendorsed community nodes), `/api/lockCategories`, `/api/lockCategories/<prefix>`, `/api/lockReason`, and user-ID / video hashing algorithms. Also includes `bsb-mesh export-snapshot` for throttled, read-only streaming export of upstream-compatible `database.zip` archives (`sponsorTimes.csv`, `lockCategories.csv`, `vipUsers.csv`, `userNames.csv`, `manifest.json`, and optional `.sha256`).

Nodes also expose native direct-write endpoints for local or authorized automation pipelines: `POST /api/node/submitSegments` (idempotent deduplication), `POST /api/node/vote`, and `POST /api/node/profile`. Mounted off public CORS, they reject browser `Origin` or cross-site `Sec-Fetch-Site` requests (`403`) and always require constant-time `Authorization: Bearer <token>` auth (`401`, backed by `[node] local_api_token` or an auto-generated `0600` `local_api.token`; see [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) §5).

Whether a node is an anchor node or community node never changes how browser extensions work — only vote/stats weight (`tests/suite/client_compat.rs` exercises extension requests against both). On a community node, users query, submit, vote, retract, and see their own submissions via that node in "My Contributions" as usual (local view only; network-wide segments, scores, leaderboards, and totals remain identical across nodes), while votes count under anonymous crowd caps (0.3 each, 1-vote total cap) and skip reports are not tallied globally. If that node later becomes an anchor node, those users' earlier submissions and votes are automatically recalculated at full weight.

Intentionally unsupported centralized scraper endpoints (requiring live upstream Bilibili/YouTube API scraping and centralized locks incompatible with decentralized multi-node operation): `GET/POST /api/cidReplacement` explicitly returns `501` (CID migration in federation is handled by anchor council `segment.cid_migrate` events, and `/api/capabilities` advertises `cidReplacement.reporting = false`); cross-platform video porting reads `GET /api/portVideo` and `GET /api/portVideo/<prefix>` return `404` (matching mainline empty-data behavior, silently ignored by extensions), and writes `POST /api/portVideo`, `POST /api/votePort`, and `POST /api/updatePortedSegments` return `501`.

Deployment note: nodes listen on plain HTTP only (supporting native dual-stack IPv4/IPv6 on `[::]:9876`). Always deploy behind an HTTPS reverse proxy or Cloudflare orange-cloud proxy with post-quantum hybrid TLS key exchange (`X25519MLKEM768`), and configure `node.trusted_proxies` (otherwise all users share one rate-limit bucket). See [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) for PostgreSQL migration, 1C1G tuning, IPv6, node API auth, `systemd` units, and Cloudflare Edge Cache Rules, and [config.example.toml](config.example.toml) for all configuration options.

For wire protocol and cryptographic specifications, see [docs/PROTOCOL.md](docs/PROTOCOL.md) and [docs/SIGNATURES.md](docs/SIGNATURES.md).

## License

Released under the [BSD 3-Clause License](LICENSE).
