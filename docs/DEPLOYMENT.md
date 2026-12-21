**English | [简体中文](DEPLOYMENT.zh-CN.md)**

# bsb-mesh Production Deployment Guide

This guide covers production deployment of `bsb-mesh` from lightweight single-host community nodes (1 vCPU / 1 GB VPS) up to high-concurrency PostgreSQL nodes behind Cloudflare edge caching.

---

## 1. Storage Engine Selection (`[storage]`: SQLite vs PostgreSQL)

`bsb-mesh` abstracts database execution (`DbConn`) behind 7 domain repository traits (including `ProfileStore`), with built-in support for **SQLite (default, zero external dependencies)** and **PostgreSQL (enabled by default via the `postgres` Cargo feature, pure-Rust driver, zero OpenSSL dependency)**.

### 1.1 Configuration

```toml
[storage]
# "sqlite" (default, uses [node] db_path) or "postgres"
backend = "sqlite"
# Required when backend = "postgres" (standard PostgreSQL connection URL)
url = ""
# Read connection pool size; 0 = auto (SQLite reuses [node] read_pool_size, PostgreSQL defaults to 16)
max_connections = 0
# Optional covering partial index for 4-hex prefix queries on mechanical HDD storage nodes (default false)
hdd_covering_index = false
```

To switch a node to PostgreSQL:

```toml
[storage]
backend = "postgres"
url = "postgres://bsb_mesh:YOUR_PASSWORD@127.0.0.1:5432/bsb_mesh"
max_connections = 16
```

> **Minimal SQLite-only build**: to drop the `postgres` driver dependency and shrink the binary further, build with `cargo build --release --no-default-features`.

The PostgreSQL backend includes built-in production hardening:
- **Automatic reconnect self-healing**: `PgConn` detects closed connections, SQLSTATE `08xxx` / `57P01–57P03`, and underlying I/O drops, automatically reconnecting during queries and transaction `BEGIN` (surviving database restarts and idle timeouts without downtime).
- **Per-connection statement cache & batched writes**: each connection caches up to 256 prepared statements (cleared automatically on reconnect), and high-frequency skip rollup and node census writes are persisted in 300–400-row batched `VALUES` statements.

### 1.2 Key Guarantee for Cross-Engine Consensus Equivalence (`TEXT COLLATE "C"`)

Whether a node runs SQLite or PostgreSQL, the entire network must compute byte-identical values for all five consistency root fingerprints:

1. `genesis_hash` (immutable genesis data fingerprint)
2. `events_root_xor` (signed event set fingerprint)
3. `stats_root_hash` (daily skip statistics rollup root fingerprint)
4. `nodes_root_hash` (network-wide node census root fingerprint)
5. `profiles_root_hash` (mutable display-name overlay root fingerprint)

PostgreSQL text sorting can otherwise vary by OS locale (e.g., `en_US.UTF-8` vs `zh_CN.UTF-8`). `bsb-mesh` explicitly declares `COLLATE "C"` (UTF-8 binary byte order) on all `TEXT` columns when initializing PostgreSQL schemas, matching SQLite's default `BINARY` collation identically. Mixed SQLite/PostgreSQL networks can sync directly without requiring a special global database locale.

> **Dual council-chain persistence (`council.json` + database `meta` mirror)**: the council resolution chain is stored by default in `<db_path>.council.json` and **automatically mirrored into `meta.council_chain_json`** on startup and every transition (leaving the four genesis tables untouched). If a container rebuild or stateless node loses its local `.council.json`, the node first **verifies every step of the mirrored chain against locally verified events and the network definition (`verify_mirrored_chain`)** before restoring `established = true`. Production operators should still include `node.key`, `bridge.key`, and `.council.json` in offline backups.
>
> **Mainnet key isolation & startup safety guards**:
> - **Never reuse testnet `node.key`, `bridge.key`, or `genesis.key` on mainnet** (consensus data records omit `network_id`).
> - If `config.toml` already exists while `node.key` or `bridge.key` is missing (for example, an unmounted data volume), `bsb-mesh serve` **refuses to start** rather than silently generating a fresh keypair.
> - `bsb-mesh keygen --out <path>` refuses to overwrite an existing file by default to protect genesis and anchor keys (pass `--force` explicitly to overwrite).
> - `serve`, `import-genesis`, and `bootstrap-genesis` share an exclusive `<db_path>.active.lock` file lock in SQLite mode so offline tools cannot overwrite an active database while the node is running.

### 1.3 Migrating Between SQLite and PostgreSQL

Because a node's entire state is defined by its **immutable genesis snapshot** plus **federated signed logs, CRDT rollups, and display profiles**, switching storage engines requires no manual SQL dump or conversion script:

1. Back up your existing `node.key`, `bridge.key`, and `<db_path>.council.json`.
2. Update `[storage]` in your config (keeping the original keys and `council.json` path).
3. Run `bsb-mesh import-genesis --config config.toml /path/to/database.zip` to load genesis data, and verify with `bsb-mesh verify-genesis --config config.toml`.
4. Start the node; fast-path cursor sync, 65,536-bucket prefix reconciliation, skip rollups, node census rollups, display profiles (`/fed/v1/profiles`), and signed statements (`/fed/v1/statements`) catch up from peers within seconds until all five root fingerprints match byte-for-byte.

### 1.4 Moving an Older PostgreSQL Database to 18

`bsb-mesh` needs **PostgreSQL 18 or newer**. Connected to an older server it refuses to start and changes nothing. The official `postgres:18` image also keeps its data elsewhere (mount `/var/lib/postgresql`, no longer `/var/lib/postgresql/data`) and refuses to start on the data of an older version.

Export and import, and keep the old database untouched so that you can go back at any time (the old container is called `bsb-pg-old` here):

```bash
# 1. Stop bsb-mesh (not the old database). Leave <db_path>.council.json, node.key and bridge.key where they are.
# 2. Start PostgreSQL 18 with a new, empty volume, on another port than the old one:
docker run -d --name bsb-pg18 --restart unless-stopped \
  -e POSTGRES_USER=bsb_mesh -e POSTGRES_PASSWORD='<password>' -e POSTGRES_DB=bsb_mesh \
  -v bsb_pg18:/var/lib/postgresql -p 127.0.0.1:5433:5432 postgres:18-alpine
# 3. Export the old database to a file and import it into the new one:
docker exec bsb-pg-old pg_dump -U bsb_mesh -d bsb_mesh -Fc -Z 1 > bsb-mesh.dump
docker cp bsb-mesh.dump bsb-pg18:/tmp/bsb-mesh.dump
docker exec bsb-pg18 pg_restore -U bsb_mesh -d bsb_mesh -j 4 --exit-on-error /tmp/bsb-mesh.dump
docker exec bsb-pg18 psql -U bsb_mesh -d bsb_mesh -c 'VACUUM ANALYZE'
docker exec bsb-pg18 rm /tmp/bsb-mesh.dump
# 4. Change the port in [storage] url to 5433, check the genesis data, then start bsb-mesh:
bsb-mesh verify-genesis --config config.toml
```

Afterwards compare the event count and root fingerprints in `/fed/v1/info` with another node, and check that `ripe_at_ms` of pending resolutions in `/fed/v1/council?detail=1` is the same as before. Delete the old database only after a few days of stable operation.

### 1.5 Multi-Site Single-Database Logical Scoping, Per-Site Selection & Lossless L1/L2 Upgrade (`RULES_VERSION = 8`)

- **Single-database logical scoping**: whether hosting one site or all built-in sites (currently `Bilibili` and `YouTube`), a node always uses a single physical SQLite file (`bsb-mesh.db`) or a single PostgreSQL database, logically partitioned into a network-wide **`global` scope** and per-site **`site` scopes**.
- **Community node per-site selection (`[node] enabled_services`)**:
  ```toml
  [node]
  # Community nodes choose which built-in sites to host (at least 1; defaults to ["Bilibili"])
  # Anchor nodes automatically host all built-in sites (["Bilibili", "YouTube"]) regardless of this setting
  enabled_services = ["Bilibili"]
  ```
  - Community nodes only sync and persist `global` plus their selected site scopes. Requests to `/api/*` for disabled or unsupported sites return `400` with `Cache-Control: no-store` structured JSON (`service_not_enabled` / `unsupported_service`) so Cloudflare never caches them erroneously.
  - When a single-site community node is proposed for promotion to anchor node and enters voting / the 3-day notice period, it automatically surfaces a **`promotion_notice`** alert in logs, `/fed/v1/network`, `bsb-mesh status`, `/api/capabilities`, and the Web dashboard header, expands its effective site set to all built-in sites, rewinds peer cursors, and backfills missing site genesis snapshots online over P2P. Until the missing site's genesis snapshot passes SHA-256 verification, `/api/*` requests for that site return `503 service_backfilling` rather than serving incomplete data.
- **Lossless storage reduction & automatic pre-v8 migration**: L1 (dropping redundant 64-hex user indexes) + L2 (merging `genesis_segments` into `segments_view` read-only `base_*` baseline columns) shrinks disk usage by ~51% while keeping `genesis_hash` v2 byte-identical. On startup from pre-v8 databases, both SQLite and PostgreSQL automatically backfill `events.scope`, normalize legacy Bilibili genesis rows' `service`, and migrate leading `service` primary keys on stats tables inside transactions/savepoints — no manual rebuild required.

---

## 2. 1C1G Low-Memory Tuning & Fast `import-genesis`

### 2.1 Automatic Low-Memory Adaptation

When usable host/cgroup RAM is `<= 2048 MiB` (`2 GiB`, minimum of host memory and Linux cgroup v2 `memory.max`), `bsb-mesh` automatically activates its low-memory profile on startup:

- Default SQLite `read_pool_size` drops from `8` to `4`; the read-only pool sets `mmap_size = 0`, `temp_store = FILE`, and `cache_size = -2048` (~2 MB/conn); the single writer sets `cache_size = -4096`.
- The 480,000+ segment ID in-memory deduplication set uses a compact 128-bit truncated hash table (`SegmentIdSet`, ~9 MB RAM).
- Measured steady-state RSS on a 1 vCPU / 1 GB VPS is ~**70 MB** while serving all 480k genesis records, federation sync, and the 6-page Web console.

### 2.2 Atomic Staging Fast Genesis Import (Zero 2x WAL Disk Spike)

When running `bsb-mesh import-genesis` into a fresh SQLite database, `bsb-mesh` automatically uses its **atomic staging path**:

1. Creates `<db_path>.importing.<pid>` in the same directory with `PRAGMA journal_mode = OFF; synchronous = OFF; locking_mode = EXCLUSIVE;`.
2. Creates only base tables and primary keys, streams all 480k genesis rows, and checks `genesis_hash` (if `--expect` or configured `genesis_hash` mismatches, deletes the temp file cleanly with nothing written to the target path).
3. Builds all secondary and partial indexes sequentially afterward (letting SQLite sort B-Trees cleanly with minimal random I/O).
4. Switches back to `PRAGMA journal_mode = WAL; synchronous = NORMAL; wal_checkpoint(TRUNCATE);`, calls `fsync` on the temp file, atomically `rename`s it into place, and calls `fsync` on the parent directory.
> Note: stop `bsb-mesh serve` before running `import-genesis` or `bootstrap-genesis` (they share the `<db_path>.active.lock` exclusive lock so an active database is never overwritten).

This reduces peak import disk usage on 1C1G hosts from ~2.0x (previously >600 MB `-wal` spikes) down to **~1.0x** while cutting import time several-fold.

### 2.3 Runtime Background Maintenance (Draft Pruning & SQLite WAL Cleanup)

Every **30 minutes** (first pass 60 seconds after startup), the node runs lightweight background maintenance:

- Prunes local draft rows older than **7 `Asia/Shanghai` calendar days** that have already been archived into signed `stats_rollups` / `node_census_rollups` (unsigned drafts and long-term network stats tables are preserved 100%).
- On SQLite, also runs non-blocking `PRAGMA wal_checkpoint(PASSIVE); PRAGMA optimize;` to prevent unbounded `-wal` growth and keep query-planner statistics fresh.

### 2.4 One-Command `systemd` Service Registration (Recommended) & Reference Unit

On Linux hosts, a single command installs the binary (via atomic replace to avoid `ETXTBSY`), creates the system user, initializes config and keys, and runs `systemctl enable --now` (you can close your SSH session immediately while the node pulls genesis over P2P and comes online in the background):

```bash
# Join built-in mainnet and enable background service (pass --network-file <FILE> for external network files)
sudo ./bsb-mesh join --name "Community Volunteer Node" --services Bilibili --cache-mb 32
# Large mechanical-HDD archive/storage nodes can also enable the covering index:
# sudo ./bsb-mesh join --name "Archive Node" --services all --hdd-index --cache-mb 64

# Preview the generated systemd unit file without root or writing to disk
./bsb-mesh join --network-file networks/testnet.toml --print-unit

# Stop and remove the systemd service (keeps /etc/bsb-mesh/config.toml and /var/lib/bsb-mesh keys/data by default)
sudo bsb-mesh uninstall-service
```

Reference `systemd` unit (generated automatically by `bsb-mesh join`; always keep `SQLITE_TMPDIR=/var/lib/bsb-mesh` so a small `tmpfs` `/tmp` on low-RAM VPS hosts does not run out of space during multi-million-row index sorts):

```ini
[Unit]
Description=bsb-mesh decentralized SponsorBlock node (bsb-mesh)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=bsb-mesh
Group=bsb-mesh
WorkingDirectory=/var/lib/bsb-mesh
Environment="RUST_LOG=bsb_mesh=info,tower_http=info"
Environment="SQLITE_TMPDIR=/var/lib/bsb-mesh"
ExecStart="/usr/local/bin/bsb-mesh" serve --config "/etc/bsb-mesh/config.toml"
Restart=on-failure
RestartSec=3
LimitNOFILE=65535
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ReadWritePaths="/var/lib/bsb-mesh"

[Install]
WantedBy=multi-user.target
```

Installing a newer version (`bsb-mesh join` again, or "Install this version and restart" in the TUI) writes this file anew. A unit that was different is kept as `bsb-mesh.service.old`. Put limits or variables of your own into a drop-in (`sudo systemctl edit bsb-mesh`), which is never touched.

### 2.5 Interactive Terminal TUI Wizard, Dashboard, Hardware Preflight & Built-in i18n (`bsb-mesh tui` / `preflight`)

To save community operators from downloading gigabytes of genesis data onto an undersized VPS only to fail on startup, `bsb-mesh` includes **two pre-join hardware preflight gates** and a **full-screen SSH terminal console**:

- **Terminal interface**: run `./bsb-mesh` in an SSH terminal, or `bsb-mesh tui --config /etc/bsb-mesh/config.toml`. The log, the settings and the service need `sudo` (the local token is read from the config file).

  To see what it looks like without having a node: `bsb-mesh tui --demo`. The node and its data are made up; everything can be tried, nothing is sent and nothing is changed.

  With Docker, open it inside the container: `docker exec -it bsb-mesh bsb-mesh tui`.

  | Key | Page | What it shows |
  | --- | --- | --- |
  | `1` | Monitor | Made to be left open: the curve of requests per second, answer times, memory / load / cache / disk, and the submissions and votes as they arrive. Space halts it, `f` shows only the curve, `t` switches between live and the last hour |
  | `2` | Community | Today's totals and the all-time leaderboard (`s` order, `f` users or nodes, `w` site, `t` today's lists); arrows show who moved since it was opened |
  | `3` | Nodes | The state of every peer and why one is not connected; `c` compares the data with all peers |
  | `4` | Council | The anchor nodes, resolutions and the time left; `v` votes (anchor nodes) |
  | `5` | Search | Users and nodes (part of a name, a node's address, a key), all segments of a video, hidden ones too (BV id, YouTube id or the link), the id of a segment. `/` searches from any page |
  | `6` | Log | Slow, failed and rate limited requests; `f` filters |
  | `7` | Settings | Language, mouse; name, introduction, picture, announcement; start / restart / stop the service; the config file. Without a node this is the deployment wizard: it checks whether memory and disk of this machine suffice and then installs the service |

  - Wherever a user or a node is shown, Enter (or a second click) opens its record, with the same content as on the web console.
  - To mark text while the mouse is on, hold Option (iTerm2) or Shift (Windows Terminal), or switch the mouse off in the settings.
  - "Visitors via" only tells the node what visitors pass through, so that it can tell them apart. **It does not install or connect a Cloudflare tunnel, Nginx or Caddy**; those are yours to set up (only the official Docker image brings `cloudflared` along, see section 6).
  - Everything that changes something is explained and confirmed first. Only the values changed here are written to the config file; what you wrote there yourself stays.
  - The curve leaves out the requests of the interface itself. It turns orange where visitors were rate limited and red where requests failed.
  - During the first deployment, page 1 shows how much of the genesis data has arrived. `q` quits the interface; the node keeps running.
- **Built-in bilingual i18n (English & Simplified Chinese)**:
  - **CLI & TUI**: select language explicitly via the global flag `--lang en|zh-CN` or environment variable `BSB_LANG=en|zh-CN` (defaults to terminal locale detection with English fallback). Inside the full-screen TUI, press **`L`** at any time to toggle live between English and Simplified Chinese.
  - **Web console**: all 6 built-in Web pages include a top-bar language switcher (`EN` / `中文`) persisted in browser storage, requiring no server-side configuration.
- **Standalone preflight & dual-gate protection**:
  ```bash
  # Check whether this host can carry single-site or full multi-site storage (read-only; --json for machine output)
  ./bsb-mesh preflight --services Bilibili
  ./bsb-mesh preflight --network-file networks/testnet.toml --services Bilibili,YouTube --json

  # join / init (network join) / bootstrap-genesis and serve (before P2P genesis download) all run preflight automatically;
  # if disk space is insufficient for all sites (e.g., ~25 GiB initial merge-sort peak with 22.7M YouTube rows),
  # preflight blocks early and recommends single-site Bilibili (< 1 GiB peak).
  # Override explicitly when storage expansion is planned or for special tests:
  sudo ./bsb-mesh join --services all --skip-preflight
  # Or via environment variable: BSB_SKIP_PREFLIGHT=1 bsb-mesh serve --config /etc/bsb-mesh/config.toml
  ```

### 2.6 Zero-PII Bounded Audit & Slow-Request Logging (`[logging]`)

`bsb-mesh` includes a built-in zero-PII, anti-flood structured logger protecting 1C1G and slow-disk nodes from log-amplification DoS:

```toml
[logging]
format = "text"          # "text" (default) or "json" on stdout
audit_enabled = true     # 200-slot memory ring (Bearer-gated on /api/localMonitor) + non-blocking stdout
slow_request_ms = 1000   # Log requests slower than this threshold in ms (0 disables)
max_lines_per_min = 20   # Hard global cap on emitted audit/HTTP log lines per minute
```

- **Zero PII by construction**: never logs client IPs, `userID`, Bearer tokens, video IDs, hashes, or user `key_id`s; dynamic URL parameters are stripped down to compile-time Axum `MatchedPath` route templates (e.g. `/mesh/v1/segments/{service}/{prefix}`), with `User-Agent` sanitized to `<= 64` printable ASCII bytes.
- **Anti-storm folding & non-blocking drain**: identical `(route, kind)` events within a 60s window fold into a single summary (`suppressed=N`), written through a bounded 256-slot non-blocking channel (`bsb_mesh_logs_dropped_total` tracks overflow without ever blocking request threads).

---

## 3. Native IPv6 Dual-Stack, Reverse Proxy, Cloudflare Proxy & Post-Quantum TLS

`bsb-mesh` itself listens only on plain HTTP (bind to `127.0.0.1:9876`, `[::1]:9876`, or dual-stack `[::]:9876` firewalled to reverse-proxy origin IPs). Always place an HTTPS reverse proxy or Cloudflare orange-cloud proxy in front of production nodes.

### 3.1 Native IPv6 Dual-Stack Listener & SSRF Protection

- **Single dual-stack socket**: setting `listen = "[::]:9876"` under `[node]` explicitly configures `IPV6_V6ONLY = false` via `socket2`, accepting both IPv4 and IPv6 connections on one socket on both Linux and macOS.
- **CLI wildcard auto-mapping**: when `[node] listen` is `0.0.0.0:9876` or `[::]:9876`, `bsb-mesh council` and `bsb-mesh node` subcommands automatically connect to local loopback (`http://127.0.0.1:9876` / `http://[::1]:9876`) without requiring `--url`.
- **IPv6 SSRF & rate-limit bucketing**: `[federation] reject_private_peers = true` (default) blocks private IPv4 ranges plus all IPv6 private, link-local, transition, and reserved blocks (including `::x.y.z.w`, `64:ff9b:1::/48`, 6to4 `2002::/16`, Teredo `2001:0000::/32`, `100::/64`, `2001:2::/48`, `2001:db8::/32`, and ORCHID/ORCHIDv2). Short-window client IPv6 rate limiting and per-IP vote deduplication bucket by `/64`; daily skip-view quotas (`2,000`/day) and NAT node-census admission bucket coarser by **IPv4 `/24` and IPv6 `/48`** (preventing a single `/48` from minting thousands of Sybil nodes or exhausting anchor skip caps). Live probes of domain-based `Public` nodes bucket by registrable domain (`dom:<eTLD+1>`) so honest nodes sharing Cloudflare/CDN egress IPs do not penalize each other.

### 3.2 Real Client IP & Rate-Limit Configuration

Configure your proxy trust chain properly in `config.toml`, otherwise every client will share the reverse proxy's single rate-limit bucket:

```toml
[node]
# Trust ONLY your local reverse proxy or Cloudflare origin IP ranges; never open 0.0.0.0/0 on public direct connections
trusted_proxies = ["127.0.0.1/32", "::1/128"]
# Use "cf-connecting-ip" behind Cloudflare orange-cloud; use "x-forwarded-for" or "x-real-ip" behind Nginx/Caddy
client_ip_header = "cf-connecting-ip"
```

### 3.3 Post-Quantum Hybrid TLS (`X25519MLKEM768`)

- **Cloudflare orange-cloud**: edge TLS 1.3 natively supports `X25519MLKEM768` post-quantum hybrid key exchange with zero extra configuration. If your origin cannot bind port 443 (e.g., shared VPS), use Cloudflare **Origin Rules** to route to a high origin port or **Cloudflare Tunnel** for zero public ports.
- **Self-hosted Nginx / Caddy**: use OpenSSL 3.5+ or Go 1.24+ (Caddy 2.9+), enable `TLSv1.3`, and configure the `X25519MLKEM768:X25519` key-exchange group.

### 3.4 Least-Privilege Firewall Rules

- Allow only your reverse proxy or Cloudflare origin IP ranges to reach the node's HTTP port (Cloudflare Authenticated Origin Pulls or origin IP allowlists are recommended).
- Bind database ports (e.g., PostgreSQL `5432/tcp`) exclusively to `127.0.0.1` or private internal interfaces — never expose them publicly.

---

## 4. Cloudflare Edge Cache Rule Template

`bsb-mesh` emits short-TTL `Cache-Control: public, max-age=...` headers on path-scoped native `/mesh/v1/*` reads (`/mesh/v1/segments/*`, `/mesh/v1/locks/*`, `/mesh/v1/lock-reasons/*`, `/mesh/v1/avatars`, `/mesh/v1/announcements`, `/mesh/v1/nodes` and its alias `/api/mirror/nodes`) and idempotent `/api/*` public reads (`/api/skipSegments*`, `/api/videoLabels*`, `/api/lockCategories*`, `/api/lockReason`, `/api/overview`, `/api/leaderboard`, `/api/communityStats`, `/api/nodeStats`, `/api/nodeContribution`, etc.). Legacy `/api/*` reads whose site was inferred from request headers (`Origin` / `Referer` / `X-Client-Name` / `User-Agent`) without an explicit `?service=` parameter automatically emit `Cache-Control: private, max-age=...` so `respect_origin` CDN edges never mix Bilibili and YouTube responses. Capability discovery, live monitoring, user/statement state, and federation endpoints emit `Cache-Control: no-store` (`/api/ota` returns `503` + `no-store` unless `[bsb_api] ota_file` is configured, in which case it returns `200` + `public, max-age=300`).

Because Cloudflare only caches static file extensions by default and skips extensionless JSON APIs, create an explicit allowlist rule under Cloudflare **Rules → Cache Rules** (phase `http_request_cache_settings`) caching only idempotent `GET /api/*` and `GET /mesh/v1/*` read paths for your hostnames. **NEVER cache `/fed/v1/*`, `/mesh/v1/network`, `/mesh/v1/users/*`, `/mesh/v1/statements*`, `/mesh/v1/profiles`, `/api/capabilities`, `/api/localMonitor`, `/api/ready`, `/api/status*`, `/metrics`, or any `POST` write endpoint**:

### 4.1 Rule Expression

```text
(
  http.host in {"node1.example.com" "node2.example.com"}
  and http.request.method eq "GET"
  and (
    starts_with(http.request.uri.path, "/api/skipSegments")
    or starts_with(http.request.uri.path, "/api/videoLabels")
    or starts_with(http.request.uri.path, "/api/lockCategories")
    or starts_with(http.request.uri.path, "/mesh/v1/segments/")
    or starts_with(http.request.uri.path, "/mesh/v1/locks/")
    or starts_with(http.request.uri.path, "/mesh/v1/lock-reasons/")
    or http.request.uri.path in {
      "/mesh/v1/avatars"
      "/mesh/v1/announcements"
      "/mesh/v1/nodes"
      "/api/mirror/nodes"
      "/api/lockReason"
      "/api/overview"
      "/api/leaderboard"
      "/api/communityStats"
      "/api/nodeStats"
      "/api/nodeContribution"
      "/api/getTotalStats"
      "/api/getDaysSavedFormatted"
      "/api/getTopUsers"
      "/api/getTopCategoryUsers"
      "/api/segmentInfo"
      "/api/segmentID"
      "/api/chapterNames"
      "/api/userInfo"
      "/api/getUserInfo"
      "/api/userStats"
      "/api/contributionStats"
    }
  )
)
```

### 4.2 Action Parameters

- **Cache eligibility**: `Eligible for cache` (`"cache": true`)
- **Edge TTL**: `Use cache-control header if present, bypass cache if not` (`"edge_ttl": {"mode": "respect_origin"}`)
- **Browser TTL**: **MUST be set to `Respect origin TTL`** (`"browser_ttl": {"mode": "respect_origin"}`) — Cloudflare Free plans rewrite browser TTL to 4 hours (`max-age=14400`) by default; without respecting origin headers, browser extensions will cache stale `/api/skipSegments/*` responses for hours and miss new submissions or votes.

Complete Ruleset `action_parameters` JSON example:

```json
{
  "cache": true,
  "edge_ttl": { "mode": "respect_origin" },
  "browser_ttl": { "mode": "respect_origin" }
}
```

### 4.3 Post-Launch Verification Checklist

1. Request a public read endpoint twice and confirm the second response carries `cf-cache-status: HIT`:
   ```bash
   curl -sI "https://node1.example.com/api/overview" | grep -iE 'cache-control|cf-cache-status'
   curl -sI "https://node1.example.com/api/overview" | grep -iE 'cache-control|cf-cache-status'
   ```
2. Confirm federation, health, and local monitor endpoints always return `cf-cache-status: DYNAMIC` (never cached at the edge):
   ```bash
   for p in /fed/v1/info /fed/v1/network /mesh/v1/network /api/localMonitor /api/ready; do
     echo "=== $p ==="
     curl -sI "https://node1.example.com$p" | grep -iE 'cache-control|cf-cache-status'
   done
   ```
3. Verify all consistency root fingerprints (global + per-site event and stats roots) match byte-for-byte across nodes hosting the same sites with zero alarms:
   ```bash
   curl -s "https://node1.example.com/fed/v1/network" | jq '{
     node_name: .self_node.node_name,
     enabled_services: .self_node.enabled_services,
     established: .trust.established,
     promotion_notice: .trust.promotion_notice,
     appointment_seq: .trust.appointment_seq,
     council_steps: .trust.council_steps,
     alarms: .trust.council_alarms,
     genesis_hash: .self_node.genesis_hash,
     global_root: .reconcile.global_root_xor,
     site_roots: .reconcile.site_roots_xor,
     events_root: .reconcile.root_xor_hash,
     stats_root: .stats_federation.stats_root_hash,
     site_stats_roots: .stats_federation.site_stats_roots,
     nodes_root: .stats_federation.nodes_root_hash,
     profiles_root: .stats_federation.profiles_root_hash
   }'
   ```
4. Confirm unauthorized callers cannot invoke local direct-submission endpoints through the reverse proxy (missing/invalid Bearer token must return `401`; browser cross-site `Origin` / `Sec-Fetch-Site` requests return `403`):
   ```bash
   curl -s -o /dev/null -w "%{http_code}\n" -X POST "https://node1.example.com/api/node/submitSegments" \
     -H 'Content-Type: application/json' -d '{}'
   ```

> **Access control for `/api/localMonitor` and `/monitor`**: `/api/localMonitor` exposes **node-local traffic and process metrics only** (never synced to the network). It is open read-only by default for dashboard convenience. The recent audit log in it (`recent_audit_logs`: visitors' User-Agents, refused signatures, quarantined peers) is returned only for requests carrying `Authorization: Bearer <local_api_token>`; otherwise the list is empty and `audit_logs_visible` is `false`. The same token also brings `extension_clients`: how many requests of the bsb-mesh browser extension arrived since the node started, counted by the words of the mark the extension puts into `Accept` (`ch=` where the copy came from — `cws`, `edge-store`, `amo`, `github`, `dev` —, `platform=`, `os=` and `v=`; any other word counts as `other`). Only these counts are kept, in memory, and never sent to other nodes; `bsb-mesh tui` shows them on its Log page. If you prefer to keep local traffic and memory metrics private, restrict `/api/localMonitor` and `/monitor` via Nginx/Caddy auth or Cloudflare Access.

---

## 5. Node Display Name, Signed Statements & Local Automated Direct Submission (`/api/node/*`)

### 5.1 Configuring Node Name, Bio, Pixel Avatar & Anchor Announcements

Display names and statements are purely human-readable presentation metadata — they never change a node's unique cryptographic identifier `node_pubkey` or consensus results:

- **Auto-sign name on startup**: set `name = "Community-Node-NYC"` (<= 64 chars / <= 128 bytes) under `[node]` in `config.toml`; the node automatically signs and broadcasts a `SignedDisplayProfile` on startup (skipping re-signing if unchanged so revisions and PoW are not wasted).
- **Change name, bio, 32×32 pixel avatar, or anchor announcements/moderation at runtime**:
  ```bash
  bsb-mesh node set-name --config /etc/bsb-mesh/config.toml --name "Community-Node-FRA"
  bsb-mesh node set-name --config /etc/bsb-mesh/config.toml --clear

  # Node introduction (<= 160 chars, single line) & 32x32 pixel avatar (generate code locally at https://<any-node>/avatar)
  bsb-mesh node set-bio --config /etc/bsb-mesh/config.toml --text "24/7 dual-site community mirror"
  bsb-mesh node set-avatar --config /etc/bsb-mesh/config.toml --code "<code-from-/avatar>"

  # Anchor nodes only: publish/withdraw network announcements (1..=30 days) or hide abusive bios/avatars
  bsb-mesh node announce --config /etc/bsb-mesh/config.toml --level info --title "Maintenance" --text "Rolling upgrade" --days 3
  bsb-mesh node announce --config /etc/bsb-mesh/config.toml --withdraw
  bsb-mesh node hide-profile --config /etc/bsb-mesh/config.toml --key <64-hex-key-id>
  ```

### 5.2 Security Boundaries & Usage for Local Automated Direct Submission

`POST /api/node/submitSegments`, `POST /api/node/vote`, `POST /api/node/profile`, and `POST /api/node/statement` sign records directly with the node's own `node.key` (`origin = "native"`), persist them locally, and broadcast them across the federation with automatic intra-batch and in-DB idempotent deduplication (returning `duplicate: true/false`). This makes them ideal as the ingestion endpoint for unattended automated video-analysis pipelines.

- **Mandatory constant-time Bearer auth + no CORS + no cross-site browser requests**:
  - `/api/node/*` is mounted on a dedicated CORS-free router; any request carrying an `Origin` header or a non-`none` `Sec-Fetch-Site` header is immediately rejected with **`403 Forbidden`** (blocking cross-site browser calls and DNS rebinding).
  - **There is no unauthenticated loopback bypass** (preventing misconfigured reverse proxies that omit forwarding headers from exposing write access): every request must supply `Authorization: Bearer <token>`, otherwise it receives **`401 Unauthorized`**.
  - `bsb-mesh init` and `bsb-mesh join` automatically generate a high-entropy random `[node] local_api_token` (writing `config.toml` with `0600` permissions). If an older config leaves it blank, the node automatically generates and reads `<node_key_dir>/local_api.token` (`0600`), which `bsb-mesh node ...` loads automatically with no manual copying.
- **Authorized cross-host calls**: to let an automated worker on another machine call this node's direct-submission API, set a high-entropy random secret in `[node] local_api_token` (expose over HTTPS only):
  ```toml
  [node]
  local_api_token = "replace-with-64-hex-random-secret"
  ```
  Pass `Authorization: Bearer <local_api_token>` with each call:
  ```bash
  # Direct-submit a single segment via CLI (reads config.toml or local_api.token automatically)
  bsb-mesh node submit --config /etc/bsb-mesh/config.toml \
    --video-id BV14741127BN --cid 168885122 \
    --start-sec 177.0 --end-sec 226.0 --category sponsor

  # Or batch-submit via HTTP API (up to 25 segments per call, safe for idempotent retries)
  curl -sS -X POST "http://127.0.0.1:9876/api/node/submitSegments" \
    -H "Authorization: Bearer $(cat /var/lib/bsb-mesh/local_api.token)" \
    -H "Content-Type: application/json" \
    -d '{
      "videoID": "BV14741127BN",
      "cid": "168885122",
      "videoDuration": 952.8,
      "segments": [
        {"segment": [177.0, 226.0], "category": "sponsor", "actionType": "skip"}
      ]
    }'
  ```

### 5.3 The console's page "Get the Extension" (`[clients]`, changed without a restart)

The console has a page `/install` ("Extension" in the navigation, and a line leading to it at the top of "Overview" and "Community") that tells visitors where to install the browser extension of this network: it recognises the visitor's browser and puts that store's button first; a store where the extension is not listed yet is shown as "in review", with what can be done meanwhile; and one part is for people who install by hand, leading to the newest packages.

The addresses come from `[clients]` in the configuration file:

```toml
[clients]
show = true            # false: this node has no such page, and no way to it
chrome_store = ""      # empty = the address built into the program; "none" = nothing here
edge_store = ""        # the listing's address, once it is live
firefox_store = ""
releases = ""          # where the packages for installing by hand are
guide = ""             # a page that shows how to install them
```

- **This section is read again while the node runs** (the file is looked at every 5 seconds at most): on the day a store listing goes live, write its address in and save; a few seconds later the page shows an install button. No restart, and pages that visitors have open follow at their next refresh. No other section is read again.
- Only plain `https://` addresses are taken (no blanks, quotes or angle brackets); one that is not is left out, with one line in the log. While the file is half-written or cannot be read, the page stays as it was.
- An address left empty is the one built into the program, and follows when a later version changes it; so normally this section is not needed at all, only between "the listing went live" and "the next version is out".
- With Docker the configuration file is in the data volume (`/data/config.toml`): edit that file on the host.
- To check: `curl -s http://127.0.0.1:8080/api/clients`.

---

## 6. Container Deployment (Docker / Compose) & Multi-Arch Prebuilt Releases

For 1C1G low-spec VPS hosts, **a bare-metal single binary + `systemd` remains the leanest and most direct choice**. For NAS setups, container panels, or fast orchestration with PostgreSQL / Cloudflare Tunnel, the repository includes a slim multi-stage [Dockerfile](../Dockerfile) and [docker-compose.yml](../docker-compose.yml).

### 6.1 Docker Compose Quick Start

```bash
# Option A: official mainnet release image (single command auto-initializes /data/config.toml & keys and pulls genesis over P2P)
docker compose up -d

# Option B: custom network file (or dev image before networks/mainnet.toml is populated)
mkdir -p ./data
docker compose run --rm bsb-mesh init --network-file /data/network.toml \
  --config /data/config.toml --listen 0.0.0.0:9876 --data-dir /data
# (Optional: import a local offline database.zip if available; otherwise `up -d` bootstraps over P2P automatically)
# docker compose run --rm bsb-mesh import-genesis --config /data/config.toml /data/database.zip
docker compose up -d
```

Optional container modes & Compose profiles:
- **Single-container zero-public-port Cloudflare Tunnel (built into image, no Compose required)**: the official `bsb-mesh` image embeds a pinned static `cloudflared` (`cloudflare/cloudflared:2026.12.0`). When `CLOUDFLARE_TUNNEL_TOKEN` is unset, `docker-entrypoint.sh` `exec`s `bsb-mesh` directly with zero overhead. When `CLOUDFLARE_TUNNEL_TOKEN` is set (point your Cloudflare Zero Trust Public Hostname to `http://127.0.0.1:9876`), the entrypoint drops privileges to UID/GID `10001:10001`, scrubs the raw tunnel secret from `bsb-mesh`'s environment, auto-configures loopback `trusted_proxies` + `client_ip_header = "cf-connecting-ip"` (plus optional `BSB_PUBLIC_URL` / `BSB_NODE_NAME`), and supervises `cloudflared` in the background with exponential-backoff reconnects without ever terminating `bsb-mesh`:
  ```bash
  docker run -d --name bsb-mesh --init --restart unless-stopped \
    -v ./data:/data \
    -e CLOUDFLARE_TUNNEL_TOKEN='<tunnel-token>' \
    -e BSB_PUBLIC_URL='https://node.example.com' \
    ghcr.io/mumudada/bsb-mesh:latest
  ```
- **High-concurrency PostgreSQL 18 stack**: set `[storage] backend = "postgres"` and `url = "postgres://bsb_mesh:<password>@postgres:5432/bsb_mesh"` in `./data/config.toml`, then run:
  ```bash
  BSB_PG_PASSWORD='replace-with-strong-password' docker compose --profile postgres up -d
  ```
- **Sidecar Cloudflare Tunnel Compose stack**: point your Cloudflare Zero Trust Public Hostname to `http://bsb-mesh:9876`, add the Docker bridge CIDR (e.g., `172.16.0.0/12`) to `[node] trusted_proxies`, and set `client_ip_header = "cf-connecting-ip"`:
  ```bash
  CLOUDFLARE_TUNNEL_TOKEN='<tunnel-token>' docker compose --profile tunnel up -d
  ```
- **Minimal SQLite-only image** (omitting the PostgreSQL driver):
  ```bash
  docker build --build-arg CARGO_NO_DEFAULT_FEATURES=1 -t bsb-mesh:sqlite-only .
  ```

> **Container health check note**: the image's built-in `HEALTHCHECK` probes `GET /api/status` (process liveness) so orchestrators do not restart newly joined nodes while they establish their anchor chain from pinned peers. External reverse proxies and load balancers should probe `GET /api/ready` for traffic readiness.

### 6.2 CI & Multi-Platform Prebuilt Releases (`.github/workflows/`)

- **[ci.yml](../.github/workflows/ci.yml)**: enforces zero `rusqlite` imports outside `src/db/`, warning-free `--no-default-features` SQLite-only builds, full unit/integration tests, real PostgreSQL 18 cross-engine parity / reconnect / causal-disorder / display-profile / statement-discovery tests, and `Dockerfile` build verification.
- **[release.yml](../.github/workflows/release.yml)**: pins every third-party GitHub Action to a full commit SHA; on `v*` tag pushes (or manual `workflow_dispatch` dry runs), after all tests pass, cross-compiles and publishes 5 single-binary release archives, `SHA256SUMS.txt`, and GitHub Sigstore **Build Provenance Attestations** (verifiable via `gh attestation verify`):
  - `x86_64-unknown-linux-musl` / `aarch64-unknown-linux-musl` (fully static, zero `glibc` dependency across distros)
  - `x86_64-unknown-linux-gnu` / `aarch64-unknown-linux-gnu` (high-throughput `glibc 2.31` baseline, compatible with Debian 11+ / Ubuntu 20.04+ / RHEL 9+)
  - `aarch64-apple-darwin` (native macOS Apple Silicon build)
  - To also publish multi-arch `linux/amd64` + `linux/arm64` container images to GHCR, set repository variable `ENABLE_GHCR_PUBLISH = true`.

### 6.3 Several nodes behind one address (load balancing)

1. Every node keeps its OWN `public_url`; peers check that this node's key answers there, so it must not lead to another node.
2. Give all of them the same `service_url`, the shared address clients use (or set `service_url = ""` on a node that should not serve client traffic).
3. **Send each user to the same node every time** (session affinity / sticky sessions). Under rule set 8 two anchor nodes count votes separately: a user without a key who lands on another node is a second voter there (the door of an anchor node's bridge turns such a second vote away). From rule set 9 on such a user is one voter and the newest vote counts. Either way they cannot remove a segment sent in through the first node.
4. Check with `curl https://<any node>/mesh/v1/nodes` after about 5 minutes.

## 7. Putting Rule Set 9 in Force

Rule set 9 (regular contributors, one legacy user one vote; [ANCHORS.md](ANCHORS.md) sections 4.3 and 4.6) does not change the network id. A binary that knows it goes on applying rule set 8 until the anchor nodes put rule set 9 in force:

1. **Every node upgrades first.** A node whose binary does not know the rule set in force stops serving (`503`, alarm `unsupported_rules_upgrade`) until it is upgraded; at its first start with the new binary it counts every voted-on segment again, and the alarm goes away. Check under `GET /mesh/v1/nodes` that every address shows `max_supported_rules_version` of at least 9 (`0` means a program too old to say; the same number is on every answer of a node as the header `X-Bsb-Mesh-Rules-Max`, [PROTOCOL.md](PROTOCOL.md) section 9.1), and announce the date (`bsb-mesh node announce`).
2. **One anchor node proposes, the others approve**: `bsb-mesh council propose --upgrade-rules-to 9 --reason "rule set 9"`, then `bsb-mesh council sign --proposal <id>` on the others. After the quorum, the notice period (3 days on the main network) and the confirmation, every node switches by itself and counts every voted-on segment again.
3. **Within the day each anchor node's settlement signs for the regular keys** (`[settlement]`; `bsb-mesh node settle --dry-run` shows what it would sign).
4. Until then nothing changes for users, with one exception: the door of an anchor node's bridge is careful with votes against segments from the moment the new binary runs (`[legacy_bridge] guard_votes`).

An emergency appointment made afterwards has to name the rules version (`bsb-mesh appoint --rules-version 9 ...`); the command refuses to leave it out.

## 8. The Node's Own Door (`[risk]`)

Every node decides for itself how much one contributor, one address and one video may put through it. This is a node's own policy, not a rule of the network: records another node stored are taken from it whatever is set here, so two nodes may be set differently without ever disagreeing about a record. What protects the network is in the rules (the votes of unknown keys are capped together; regular keys are named by more than half of the anchor nodes). The door protects the node: its disk, its CPU, and what its bridge signs for.

| Who | Segments | Votes | Else |
|---|---|---|---|
| A key of a unit (anchor node, a bot it answers for), the node itself | not limited; stopped at 50,000 a day (a stolen key) | not limited | |
| VIP of the genesis data | 300 a day | not limited | |
| Regular contributor (5 segments in service, each at least 7 days old; or a key the anchor nodes name regular) | 300 a day | 100 a day, of those 20 against segments, of those 3 against one author | |
| Newcomer (everybody else) | 10 in 10 minutes, 50 a day | 30 a day | 5 changes of name, introduction or picture a day |
| Suspicious (at least 10 of the newest 50 segments voted out or hidden, and at least half) | half a newcomer's | 30 a day | |

Newcomers are also counted together: per address (20 segments in 10 minutes, 150 a day, 10 different newcomers a day; an address refused 20 times in 10 minutes has half of that for an hour), per video (10 segments a day), and at the node as a whole (in any 10 minutes never fewer than 100 segments are let through, and otherwise 3 times what the busiest 10 minutes of the last 7 days were like). A segment or vote posted directly with a date more than 30 minutes back is not taken, and neither is the same segment a second time by the same key.

All numbers are settings (`[risk]` in `config.toml`; 0 switches a limit off). Counting is in memory, by the node's clock, in 10-minute windows and days of the Asia/Shanghai calendar; a restart starts the counts again. Addresses are never stored or passed on.

**Observe first.** `mode = "observe"` is the default, also for a node that is upgraded: everything is counted, nothing is refused. Look at what would have been refused for a week or so:

```bash
bsb-mesh node risk            # per limit: refused, and "would refuse" while observing
curl -s localhost:9876/metrics | grep bsb_mesh_door
```

Then set `mode = "enforce"` and restart. A request over a limit is answered `429` with `Retry-After` (seconds until the window or the day ends). `mode = "off"` counts nothing. Under `enforce` the fixed daily quota of `[pow]` (`max_daily_submits_per_untrusted`) is no longer asked of regular contributors, whose day is larger than it.

Independent of `[risk]` and always on: the door of an anchor node's bridge is careful with votes against segments (`[legacy_bridge] guard_votes`, section 7).

**What unpinned peers bring** (`sync_mode`, a switch of its own, `observe` by default). Anybody can run a node, and what a node stored other nodes pull from it: a way around every door. So a node counts what peers bring that its operator did not pin (`[federation] pinned_peers`): records of authors it does not know (no key of a unit, no regular contributor). Under `sync_mode = "enforce"` it takes 300 such records a day from one unpinned peer and 2,000 from all of them together; what is beyond that stays with the peer until a pinned peer has it, or until tomorrow. Records of known authors, appointments, resolutions and ballots, and everything from pinned peers are always taken, and a peer is never blamed for what was left with it. On a peer's account is only what was new to the node; and since every node counts for itself, the network as a whole takes at most these numbers once per node that enforces them and that others pin (with three anchor nodes: three times). This is the one setting with which a node does not take everything another node stored, so:

- pin the nodes you take on their word, as a rule the anchor nodes; what an anchor node took reaches everybody;
- if you run a community node with users of its own, ask the anchor nodes' operators to pin it, or its newcomers' records reach the network 300 a day per anchor node;
- `bsb-mesh node sources` shows what unpinned peers brought (the node notes the peer a record of an unknown author first came from; this is not stored in the records and not passed on), `bsb-mesh node sources --peer <url> --csv` gives the authors as a table for `ban-list`.

**Those who misbehave** (anchor nodes):

```bash
bsb-mesh node suspicious                  # who looks suspicious by this node's records
bsb-mesh node suspicious --csv > list.csv # the same as a table; look it through, delete rows
bsb-mesh node ban-list --file list.csv --dry-run   # what the list comes to
bsb-mesh node ban-list --file list.csv             # sign it: one statement per row
bsb-mesh node cosign --dry-run            # bans of other anchor nodes that wait for a second
bsb-mesh node cosign                      # sign them
```

The table has a header line and the columns `subject_type` (`pubkey`, `legacy_user`, `segment`), `subject_id`, and optionally `action` (`ban`, `hide`, `revoke`), `reason`, `expires_days`; other columns are ignored. A statement counts when more than half of the anchor nodes say the same ([ANCHORS.md](ANCHORS.md) section 4.1), so a list signed by one anchor node of three changes nothing until a second one signs it or seconds it with `cosign`. Subjects the node has no record of are left out unless `--include-unknown` is given.

**A contact for appeals** (optional): a ban is lifted by signing `revoke` (the same table, `action` = `revoke`), but someone banned by mistake has to know whom to ask. `bsb-mesh node set-contact --address <e-mail address or https:// page>` (or "Contact" on the TUI's settings page) publishes one as a signed statement: this node's pages show it, and an anchor node's also appears on its card on the Governance page of every node, and clients can read it (`contact` in `GET /mesh/v1/nodes`). Appeals go to the operators who decide, not to the authors of the program. Publishing none is just as fine; when none of a network's anchor nodes publishes one, the page says plainly that there is no way to appeal for now. `--clear` takes it back.
