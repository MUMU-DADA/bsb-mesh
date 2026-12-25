**English | [简体中文](README.zh-CN.md)**

<div align="center">

# bsb-mesh

**Decentralized federated server compatible with [SponsorBlock](https://github.com/ajayyy/SponsorBlockServer) and [BilibiliSponsorBlock](https://github.com/BilibiliSponsorBlock/server) — single Rust binary with built-in `Bilibili` & `YouTube` support.**

![Rust](https://img.shields.io/badge/Rust-Single%20Binary-DEA584?style=flat-square&logo=rust&logoColor=white)
![Storage](https://img.shields.io/badge/Storage-SQLite%20%7C%20PostgreSQL%2018-336791?style=flat-square)
![PQ](https://img.shields.io/badge/Signatures-Ed25519%20%2B%20ML--DSA-2E7D32?style=flat-square)
![License](https://img.shields.io/badge/License-BSD--3--Clause-blue?style=flat-square)

[Clients](#compatible-clients) ·
[Quick Start](#quick-start) ·
[One Result per Network](#one-result-per-network) ·
[Directory](#directory-structure) ·
[Docs](#documentation) ·
[Acknowledgments](#acknowledgments)

</div>

---

SponsorBlock and BilibiliSponsorBlock let viewers crowdsource timestamps to skip sponsors, intros, outros, and highlights. **`bsb-mesh`** is an independent Rust server compatible with the primary upstream REST APIs and CSV snapshots while eliminating single-server lock-in: independent operators run P2P federated nodes (`/fed/v1/*`) converging on byte-identical results within the same network.

- **Protocol-level decentralization**: post-quantum hybrid identities (`Ed25519 + ML-DSA-44/87`), JCS envelopes, LWW-CRDT votes, and dual-channel HTTP + 65,536-bucket DFS reconciliation.
- **Multi-site single DB**: built-in `Bilibili` & `YouTube` scopes in bundled SQLite (~70 MB RSS on 1C1G) or PostgreSQL 18; anchor nodes host all sites, community nodes choose hosted sites.
- **Zero-touch onboarding & TUI**: hardware `preflight`, automatic P2P genesis bootstrap, Linux one-command `systemd` join, and a terminal interface with a live monitor to leave open (`L` toggles `en` / `zh-CN`).
- **Zero-dependency Web console**: 6 pages (`/dashboard`, `/stats/overview`, `/stats`, `/stats/nodes`, `/council`, `/monitor`), a page that sends visitors to the browser extension in their browser's store (`/install`; Chrome Web Store, Edge Add-ons, Firefox Add-ons, a userscript for Safari, or by hand), plus browser-only pixel avatar maker (`/avatar`) and an API page where requests can be tried on the spot (`/docs`), with live `en` / `zh-CN` switching.
- **Native `/mesh/v1/*` API & signed statements**: clean path-scoped client API, automatic service discovery (`/mesh/v1/nodes`), anchor announcements, user/node bios, 32×32 pixel avatars, and key deactivation.
- **Auditable stats & 5 root hashes**: signed daily skip & node census rollups, Lamport display-name overlay, and cross-engine byte-identical verification.
- **Production-ready**: native IPv6 dual-stack, 5-stage anti-DoS funnel, zero-PII bounded audit logging, Bearer-authenticated `/api/node/*` direct write API, and multi-arch Docker (with optional built-in single-container Cloudflare Tunnel) / CI releases.

> [!NOTE]
> Deploy production nodes behind HTTPS (Nginx / Caddy / Cloudflare) via `systemd` or Docker Compose ([docs/DEPLOYMENT.md](docs/DEPLOYMENT.md)). Local build commands below are for development and testing.

## Compatible Clients

| Scope | Clients | Upstream / Ecosystem |
| --- | --- | --- |
| **Bilibili + YouTube · Browser (recommended)** | **bsb-mesh-extension**, this project's own extension: from the Chrome, Edge and Firefox stores, for Safari as a userscript | [Install](https://mumu-dada.github.io/bsb-mesh-extension/) · [MUMU-DADA/bsb-mesh-extension](https://github.com/MUMU-DADA/bsb-mesh-extension) |
| **Bilibili · Browser** | BilibiliSponsorBlock / BiliFlashDrop (Chrome, Edge, Firefox, Safari) & userscripts | [BilibiliSponsorBlock/plugin](https://github.com/BilibiliSponsorBlock/plugin) |
| **Bilibili · Mobile / Desktop / TV** | PiliPlus, BiliPai | [PiliPlus](https://github.com/bggRGjQaUbCoE/PiliPlus) · [BiliPai](https://github.com/jay3-yy/BiliPai) |
| **YouTube · Browser** | SponsorBlock (Chrome, Firefox, Edge, Safari, Opera) | [ajayyy/SponsorBlock](https://github.com/ajayyy/SponsorBlock) |
| **YouTube / Multi-Site · Apps & CLI** | ReVanced Extended, FreeTube, Tubular (probably), iSponsorBlockTV, mpv_sponsorblock, Kodi, `yt-dlp --sponsorblock-api` | [3rd-Party Ports](https://wiki.sponsor.ajay.app/w/3rd_Party_Ports) · [yt-dlp](https://github.com/yt-dlp/yt-dlp) |

**Cannot be pointed at a node for now** (the address is built into the program): bilibili-linux, LibreTube, SmartTube, PipePipe. **No SponsorBlock feature**: pilipala, BiliRoamingX. **Not checked** (no source, or not looked at yet): BiliRoaming, BBLL, BiliSB, BiliTV, ATV-Bilibili, iSponsorBlock (uYouPlus / YTLite).

**Connect**: Client Settings → **Server Address** → set any HTTPS `bsb-mesh` root URL (e.g. `https://your-node.example.com`, without the path of a console page such as `/dashboard` or `/monitor`; trailing `/` or `/api` suffixes and omitted `service` parameters are automatically normalized for 3rd-party clients). Check `GET /api/capabilities` for hosted sites. Where each client keeps this setting and what to type, and which clients have the address built in and cannot be pointed at a node: [docs/CLIENTS.md](docs/CLIENTS.md).

**For developers**: every node has a page `/docs` (every request described; those that only read can be tried on the spot) and serves `GET /openapi.json` (the same for tools, OpenAPI 3.1), `GET /api/capabilities` (the sites this node hosts) and `GET /mesh/v1/nodes` (the addresses of the network's nodes at the moment).

**Open snapshots**: nodes P2P-bootstrap pinned genesis data automatically, or import/export upstream `database.zip` via `import-genesis` / `export-snapshot`. Respect upstream dataset licenses (e.g. [CC BY-NC-SA 4.0](https://creativecommons.org/licenses/by-nc-sa/4.0/)).

## Quick Start

All commands accept `--lang en|zh-CN` or `BSB_LANG`. See [config.example.toml](config.example.toml) and `bsb-mesh --help`.

```bash
# Build from source (or download a prebuilt binary from Releases)
cargo build --release --locked

# Interactive SSH TUI wizard & live monitor (press L to toggle EN/ZH-CN)
sudo ./target/release/bsb-mesh

# One-command Linux systemd join (includes hardware preflight & P2P genesis bootstrap)
sudo ./target/release/bsb-mesh join --name "Community Node" --services Bilibili
# Preflight only:   bsb-mesh preflight --services Bilibili,YouTube
# Testnet serve:    bsb-mesh serve --network-file networks/testnet.toml
# Node status:      bsb-mesh status --url http://127.0.0.1:9876

# Docker Compose (SQLite default; optional `--profile postgres` / `--profile tunnel`)
docker compose up -d

# Run test suite (183 unit + 258 integration tests; pure SQLite: `--no-default-features`)
RUSTFLAGS="-D warnings" cargo test --locked
```

> Offline signing (`keygen`, `sign-*`), `council` governance, `appoint` genesis certificates, and PostgreSQL / Cloudflare tuning are covered in [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) and `bsb-mesh <cmd> --help`.

## One Result per Network

All nodes in a network share one `[network]` definition (`genesis_hash` / `genesis_hashes`, `genesis_keys`, `seed_keys`, PoW, vote caps) hashed into `network_id`. Nodes sync only within the same `network_id` and compute byte-identical answers verified by five root hashes (`genesis_hash`, `events_root_xor`, `stats_root_hash`, `nodes_root_hash`, `profiles_root_hash` + `chain_digest`).

**Anchor nodes** govern membership and in-network rule upgrades via parallel resolutions (`council.propose` / `council.vote` + 3-day notice, plus self-resignation); offline **parent / child genesis certificates** act strictly as an emergency backstop. See [docs/GOVERNANCE.md](docs/GOVERNANCE.md) and [docs/ANCHORS.md](docs/ANCHORS.md). Never reuse testnet keys on mainnet.

## Directory Structure

| Path | Purpose |
| --- | --- |
| `src/` | Core node, PQ crypto, protocol, council/trust, federation, TUI, preflight, CLI, i18n |
| `src/api/` | Upstream-compatible `/api/*`, native `/mesh/v1/*`, `/fed/v1/*`, `/api/node/*`, embedded `dashboard.html`, `avatar.html`, `docs.html` & `openapi.json` |
| `src/db/` | Storage layer: bundled SQLite actor/pool, pure-Rust PostgreSQL 18, snapshot import/export |
| `networks/` | Built-in `mainnet.toml` template and `testnet.toml` fixture |
| `docs/` | Bilingual guides, specifications, 12 SVG diagrams, and test vectors |
| `tests/` & `scripts/` | 258-test integration suite (`tests/suite.rs`) and 6-node loopback simulator (`scripts/simulate_cluster.py`) |
| `Dockerfile` / `docker-compose.yml` | Multi-stage image + SQLite / PostgreSQL 18 / Cloudflare Tunnel profiles |
| `.github/workflows/` | CI + PostgreSQL parity (`ci.yml`) and multi-arch `cargo-zigbuild` releases (`release.yml`) |

## Documentation

| Resource | Description |
| --- | --- |
| [docs/GOVERNANCE.md](docs/GOVERNANCE.md) | Illustrated guide to anchor nodes, council resolutions, and genesis certificates |
| [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) | Production deployment: TUI, `systemd`, Docker, Nginx/Cloudflare, 1C1G, PostgreSQL 18, IPv6 |
| [docs/CLIENTS.md](docs/CLIENTS.md) | Per-client setup guide for Bilibili & YouTube apps/extensions (exact menus, URL formats, incompatible clients) |
| [docs/ANCHORS.md](docs/ANCHORS.md) | Formal specification of anchor authority, the council, vote caps and community votes (Rule Sets 8 and 9) |
| [formal/](formal/README.md) | The rules as a machine-checked model (Lean 4), and the cases the node is tested against |
| [docs/PROTOCOL.md](docs/PROTOCOL.md) | Wire protocol (`bsb-mesh/v1`), JCS envelopes, sync, DFS reconciliation, CRDT stats |
| [docs/SIGNATURES.md](docs/SIGNATURES.md) | Post-quantum hybrid signatures (`Ed25519 + ML-DSA-44/87`) & 5-stage anti-DoS funnel |
| [config.example.toml](config.example.toml) | Annotated configuration template |
| [src/api/openapi.json](src/api/openapi.json) | The HTTP interface for clients and tools (OpenAPI 3.1); every node serves it at `GET /openapi.json` |
| [src/api/docs.html](src/api/docs.html) | The page `/docs`, drawn from `openapi.json`; the text of its guide stands in it as Markdown, in both languages |
| [SponsorBlock API](https://wiki.sponsor.ajay.app/w/API_Docs) · [BSB Server Docs](https://github.com/BilibiliSponsorBlock/server/tree/master/doc) | Upstream REST API references (centralized scraper endpoints `/api/cidReplacement` → `501`; `/api/portVideo` & `/api/branding` → `404` read / `501` write) |

## Acknowledgments

Sincere thanks to the two upstream projects whose open APIs, data formats, and communities made `bsb-mesh` possible:

- **[ajayyy/SponsorBlockServer](https://github.com/ajayyy/SponsorBlockServer)** & **[ajayyy/SponsorBlock](https://github.com/ajayyy/SponsorBlock)** ([@ajayyy](https://github.com/ajayyy) and contributors) — for pioneering crowdsourced segment skipping, the hash-prefix REST API, and publicly downloadable database snapshots.
- **[BilibiliSponsorBlock/server](https://github.com/BilibiliSponsorBlock/server)** & **[BilibiliSponsorBlock/plugin](https://github.com/BilibiliSponsorBlock/plugin)** (the original author and community maintainers) — for bringing SponsorBlock to Bilibili with `BV`/`cid` semantics, full-video labels, categories, and statistics APIs.

> [!NOTE]
> `bsb-mesh` is an independent clean-room Rust implementation (BSD-3-Clause), unaffiliated with official upstream servers, domains, or extension store listings.

## License

Released under the [BSD 3-Clause License](LICENSE).
