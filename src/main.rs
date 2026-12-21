#![forbid(unsafe_code)]

mod council_cli;

use anyhow::{Context, Result};
use bsb_mesh::i18n::{self, Locale};
use bsb_mesh::{api, config, crypto, db, federation, onboarding, preflight, protocol, state, tui};
use clap::{Args, CommandFactory, FromArgMatches, Parser, Subcommand};
use config::Config;
use crypto::NodeKeyPair;
use protocol::{
    now_unix_ms, EventKind, EventOrigin, SegmentSubmitPayload, SegmentVotePayload,
    SignedDisplayProfile, SignedEvent, TrustAction, TrustAttestPayload, TrustSubjectType, VoteType,
};
use state::AppState;
use std::net::SocketAddr;
use std::path::PathBuf;
use tracing::info;

#[derive(Parser)]
#[command(
    name = "bsb-mesh",
    version,
    about = "Decentralized federated SponsorBlock-compatible node (Bilibili & YouTube)"
)]
struct Cli {
    /// Interface language (`en` or `zh-CN`; overrides `BSB_LANG` and system `LANG`)
    #[arg(long, global = true, value_name = "LANG")]
    lang: Option<String>,
    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Args, Clone, Debug, Default)]
struct CliNodeSetupArgs {
    /// Optional human-readable display name for this node (`[node] name`, 1..=64 chars)
    #[arg(long)]
    name: Option<String>,
    /// Video sites hosted by this community node (comma-separated: Bilibili, YouTube, or `all`)
    #[arg(long, value_delimiter = ',')]
    services: Option<Vec<String>>,
    /// Optional public HTTPS base URL advertised to federation peers (`[node] public_url`)
    #[arg(long)]
    public_url: Option<String>,
    /// Extra pinned bootstrap peer URL(s) to append to `[federation] pinned_peers`
    #[arg(long = "peer", value_delimiter = ',')]
    extra_peers: Vec<String>,
    /// Optional in-process LRU response cache size in MiB (`[bsb_api] segment_cache_mb`)
    #[arg(long)]
    cache_mb: Option<usize>,
    /// Enable/disable covering partial index for mechanical HDD storage (`[storage] hdd_covering_index`)
    #[arg(long, num_args = 0..=1, default_missing_value = "true")]
    hdd_index: Option<bool>,
    /// Skip pre-join network footprint estimation and local hardware preflight safety checks
    #[arg(long, default_value_t = false)]
    skip_preflight: bool,
}

impl CliNodeSetupArgs {
    fn into_overrides(self, listen: Option<String>) -> onboarding::NodeOverrides {
        onboarding::NodeOverrides {
            listen,
            name: self.name,
            public_url: self.public_url,
            services: self.services,
            extra_peers: self.extra_peers,
            cache_mb: self.cache_mb,
            hdd_index: self.hdd_index,
            trusted_proxies: None,
            client_ip_header: None,
        }
    }
}

#[derive(Subcommand)]
enum Commands {
    /// Launch the full-screen interactive terminal TUI console (deployment wizard & live monitor).
    /// Also opens automatically when `bsb-mesh` is run with no subcommand in an interactive terminal.
    #[command(visible_aliases = ["ui", "console", "setup"])]
    Tui {
        /// Optional path to `config.toml` (auto-detected if omitted)
        #[arg(short, long)]
        config: Option<PathBuf>,
        /// Optional node HTTP base URL override (e.g. `http://127.0.0.1:9876`)
        #[arg(short, long)]
        url: Option<String>,
        /// Try the interface with a made-up node: no connection, no config, nothing is changed
        #[arg(long, conflicts_with_all = ["config", "url"])]
        demo: bool,
    },
    /// Probe target network data volume and assess whether this host has enough disk, RAM, and CPU
    /// before downloading genesis snapshots
    #[command(visible_aliases = ["check-host"])]
    Preflight {
        /// Explicitly check against the compiled-in main network (`networks/mainnet.toml`)
        #[arg(long, visible_alias = "join-mainnet", conflicts_with = "network_file")]
        mainnet: bool,
        /// Check against the network described by this TOML file
        #[arg(long)]
        network_file: Option<PathBuf>,
        /// Existing config file to inspect (provides default data-dir, services, and pinned peers)
        #[arg(short, long)]
        config: Option<PathBuf>,
        /// Target data directory whose filesystem free space will be measured (default: `./data`)
        #[arg(long)]
        data_dir: Option<PathBuf>,
        /// Output machine-readable JSON report instead of formatted summary
        #[arg(long, default_value_t = false)]
        json: bool,
        #[command(flatten)]
        setup: CliNodeSetupArgs,
    },
    /// One-command join the main network (or `--network-file`) and enable/start the node.
    /// On Linux with systemd, installs `/usr/local/bin/bsb-mesh`, `/etc/bsb-mesh/config.toml`,
    /// `/var/lib/bsb-mesh`, and enables `bsb-mesh.service` in the background (so you can close
    /// the terminal immediately). Pass `--foreground` to run directly in this terminal instead.
    #[command(visible_aliases = ["up", "install-service"])]
    Join {
        /// Explicitly join the compiled-in main network (`networks/mainnet.toml`)
        #[arg(long, visible_alias = "join-mainnet", conflicts_with = "network_file")]
        mainnet: bool,
        /// Join the network described by this TOML file instead of the compiled-in main network
        #[arg(long)]
        network_file: Option<PathBuf>,
        /// Config file path (default: `/etc/bsb-mesh/config.toml` for systemd, `config.toml` with `--foreground`)
        #[arg(short, long)]
        config: Option<PathBuf>,
        /// Data directory for database and keys (default: `/var/lib/bsb-mesh` for systemd, `./data` with `--foreground`)
        #[arg(long)]
        data_dir: Option<PathBuf>,
        /// HTTP listen address (e.g. `127.0.0.1:9876`, `0.0.0.0:9876`, `[::]:9876`)
        #[arg(long)]
        listen: Option<String>,
        /// Overwrite `[network]` if an existing config file belongs to another network
        #[arg(long, default_value_t = false)]
        force_config: bool,
        /// Run in the foreground in this terminal instead of installing a systemd background service
        #[arg(long, default_value_t = false, conflicts_with = "print_unit")]
        foreground: bool,
        /// Validate flags and print the generated systemd `.service` unit without requiring root or modifying disk
        #[arg(long, visible_alias = "dry-run", default_value_t = false)]
        print_unit: bool,
        /// systemd service name (default: `bsb-mesh`)
        #[arg(long, default_value = onboarding::DEFAULT_SERVICE_NAME)]
        service_name: String,
        /// Linux system user running the systemd service (default: `bsb-mesh`)
        #[arg(long, default_value = onboarding::DEFAULT_SERVICE_USER)]
        service_user: String,
        /// Destination binary path referenced by the systemd unit (default: `/usr/local/bin/bsb-mesh`)
        #[arg(long, default_value = onboarding::DEFAULT_SYSTEMD_BIN)]
        install_bin: PathBuf,
        #[command(flatten)]
        setup: CliNodeSetupArgs,
    },
    /// Stop, disable, and remove the installed Linux systemd service unit (preserves keys & database by default)
    UninstallService {
        /// systemd service name (default: `bsb-mesh`)
        #[arg(long, default_value = onboarding::DEFAULT_SERVICE_NAME)]
        service_name: String,
        /// Installed binary path to remove when `--remove-bin` is set
        #[arg(long, default_value = onboarding::DEFAULT_SYSTEMD_BIN)]
        install_bin: PathBuf,
        /// Also remove the installed binary (`--install-bin`)
        #[arg(long, default_value_t = false)]
        remove_bin: bool,
        /// Also delete `--config` and `--data-dir` (WARNING: deletes node keys and database)
        #[arg(long, default_value_t = false)]
        purge_data: bool,
        /// Config path to delete when `--purge-data` is set
        #[arg(short, long, default_value = onboarding::DEFAULT_SYSTEMD_CONFIG)]
        config: PathBuf,
        /// Data directory to delete when `--purge-data` is set
        #[arg(long, default_value = onboarding::DEFAULT_SYSTEMD_DATA_DIR)]
        data_dir: PathBuf,
    },
    /// Initialize config.toml and hybrid Ed25519 + ML-DSA node/bridge keys. The node joins the main network
    /// (the one this program was built with, `networks/mainnet.toml`) unless `--network-file` or
    /// `--new-network` says otherwise. Pass `--enable` on Linux to also install & start the systemd service.
    Init {
        /// Config file path (default: `config.toml`, or `/etc/bsb-mesh/config.toml` with `--enable`)
        #[arg(short, long)]
        config: Option<PathBuf>,
        /// HTTP listen address (default: `127.0.0.1:9876`)
        #[arg(long)]
        listen: Option<String>,
        /// Data directory for database and keys (default: `./data`, or `/var/lib/bsb-mesh` with `--enable`)
        #[arg(long)]
        data_dir: Option<PathBuf>,
        /// Explicitly require joining the compiled-in main network (`networks/mainnet.toml`)
        #[arg(long, visible_alias = "join-mainnet", conflicts_with_all = ["new_network", "network_file"])]
        mainnet: bool,
        /// Join the network this file describes instead of the main network (same format as
        /// `networks/mainnet.toml`; `bsb-mesh network --export` prints one).
        #[arg(long, conflicts_with = "new_network")]
        network_file: Option<PathBuf>,
        /// Start a network of your own: this node is its first anchor node, and a fresh genesis
        /// key is made in the data directory (or name yours with `--genesis-key`).
        #[arg(long)]
        new_network: bool,
        /// With `--new-network`: the key id of a genesis key made elsewhere
        /// (`bsb-mesh keygen --genesis`) and kept offline. Comma-separate several. No genesis key
        /// is made on this machine then.
        #[arg(long, value_delimiter = ',', requires = "new_network")]
        genesis_key: Vec<String>,
        /// With several `--genesis-key`: how many of them have to sign an appointment.
        #[arg(long, requires = "genesis_key")]
        genesis_keys_required: Option<u32>,
        /// Also install and enable the Linux systemd background service (`systemctl enable --now`)
        #[arg(long, visible_alias = "install-service", default_value_t = false, conflicts_with = "new_network")]
        enable: bool,
        /// Overwrite `[network]` if an existing config file belongs to another network
        #[arg(long, default_value_t = false)]
        force_config: bool,
        /// systemd service name when `--enable` is set (default: `bsb-mesh`)
        #[arg(long, default_value = onboarding::DEFAULT_SERVICE_NAME)]
        service_name: String,
        /// Linux system user when `--enable` is set (default: `bsb-mesh`)
        #[arg(long, default_value = onboarding::DEFAULT_SERVICE_USER)]
        service_user: String,
        /// Destination binary path when `--enable` is set (default: `/usr/local/bin/bsb-mesh`)
        #[arg(long, default_value = onboarding::DEFAULT_SYSTEMD_BIN)]
        install_bin: PathBuf,
        #[command(flatten)]
        setup: CliNodeSetupArgs,
    },
    /// Import the genesis data (an official SponsorBlock/BSB database.zip or unpacked CSV directory)
    /// this network continues from. Refuses a snapshot whose fingerprint differs from the pinned one.
    ImportGenesis {
        #[arg(short, long, default_value = "config.toml")]
        config: PathBuf,
        /// Path to database.zip or a directory containing sponsorTimes.csv (+ optional lockCategories.csv, vipUsers.csv, userNames.csv)
        zip_path: PathBuf,
        /// Fingerprint the snapshot must have (default: `[network.genesis_hashes].<service>` or `[network] genesis_hash`)
        #[arg(long)]
        expect: Option<String>,
        /// Target canonical site scope for this genesis import (default: Bilibili)
        #[arg(long, default_value = "Bilibili")]
        service: String,
    },
    /// Recompute the fingerprint of the genesis data in the database and compare it with the
    /// stored one and with the one the config pins
    VerifyGenesis {
        #[arg(short, long, default_value = "config.toml")]
        config: PathBuf,
        /// Optional canonical site scope to verify (e.g. Bilibili or YouTube)
        #[arg(long)]
        service: Option<String>,
    },
    /// Automatically download, verify, and import missing pinned genesis data from `[federation] pinned_peers`
    BootstrapGenesis {
        #[arg(short, long, default_value = "config.toml")]
        config: PathBuf,
        /// Skip pre-bootstrap network footprint & hardware preflight check
        #[arg(long, default_value_t = false)]
        skip_preflight: bool,
    },
    /// Stream-export an upstream-compatible `database.zip` snapshot (read-only, chunked & throttled to avoid impacting live serving)
    ExportSnapshot {
        #[arg(short, long, default_value = "config.toml")]
        config: PathBuf,
        /// Destination `.zip` file path (written atomically via temp file + rename)
        #[arg(short, long)]
        out: PathBuf,
        /// Optional site scope to export (Bilibili, YouTube, or all; default: all)
        #[arg(long)]
        service: Option<String>,
        /// Export only active visible segments (`hidden = 0` and `votes > -2`)
        #[arg(long, default_value_t = false)]
        visible_only: bool,
        /// Rows per short keyset-paginated read query (prevents SQLite WAL blocking; default: 10000)
        #[arg(long, default_value_t = 10_000)]
        chunk_size: usize,
        /// Pause in milliseconds between chunks to yield disk/CPU to a live node (default: 10; use 0 for full speed)
        #[arg(long, default_value_t = 10)]
        throttle_ms: u64,
        /// ZIP compression level: 0 = stored (minimal CPU), 1 = fastest deflate (default), 2..=9
        #[arg(long, default_value_t = 1)]
        compression_level: u8,
        /// Also write `<out>.sha256` checksum file alongside the archive
        #[arg(long, default_value_t = false)]
        write_sha256: bool,
    },
    /// Print the network definition this node's config and database add up to, and its id
    Network {
        #[arg(short, long, default_value = "config.toml")]
        config: PathBuf,
        /// Print the network as a file others can join with `bsb-mesh init --network-file`
        /// (the format of `networks/mainnet.toml`), with the genesis data pinned.
        #[arg(long)]
        export: bool,
    },
    /// Run the BSB-Mesh federated node (BSB compatible /api/* + /fed/v1/*).
    /// When `--config` does not exist yet (and `--no-auto-init` is not set), automatically
    /// initializes config + keys for the compiled-in main network (or `--network-file`) and
    /// P2P-bootstraps missing pinned genesis data before serving.
    Serve {
        #[arg(short, long, default_value = "config.toml")]
        config: PathBuf,
        /// Explicitly target the compiled-in main network (`networks/mainnet.toml`)
        #[arg(long, visible_alias = "join-mainnet", conflicts_with = "network_file")]
        mainnet: bool,
        /// Network file used when auto-initializing a missing config (or verified against an existing config)
        #[arg(long)]
        network_file: Option<PathBuf>,
        /// Data directory used when auto-initializing a missing config (default: `./data`, or `/data` for `/data/config.toml`)
        #[arg(long)]
        data_dir: Option<PathBuf>,
        /// Override HTTP listen address (`[node] listen`)
        #[arg(long)]
        listen: Option<String>,
        /// Refuse to auto-create `--config` if it does not exist yet
        #[arg(long, default_value_t = false)]
        no_auto_init: bool,
        /// Persist explicit CLI overrides back into an existing `--config` file
        #[arg(long, default_value_t = false)]
        save: bool,
        #[command(flatten)]
        setup: CliNodeSetupArgs,
    },
    /// Query and display distributed network topology, convergence hash, and security stats from a running node
    Status {
        #[arg(short, long, default_value = "http://127.0.0.1:9876")]
        url: String,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Generate a standalone hybrid Ed25519 + ML-DSA keypair: a native author's key (suite 1:
    /// Ed25519 + ML-DSA-44), or with `--genesis` a network genesis key (suite 2: Ed25519 +
    /// ML-DSA-87; its key id goes into `[network] genesis_keys`, the file stays offline)
    Keygen {
        #[arg(short, long)]
        out: Option<PathBuf>,
        /// Generate a suite-2 (Ed25519 + ML-DSA-87) keypair for a network's offline genesis key
        #[arg(long, default_value_t = false)]
        genesis: bool,
        /// Overwrite an existing file at `--out` (refused by default to protect genesis/anchor keys)
        #[arg(long, default_value_t = false)]
        force: bool,
    },
    /// Construct and sign a native segment.submit event (with PoW) and output JSON
    SignSubmit {
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        video_id: String,
        #[arg(long, default_value = "")]
        cid: String,
        #[arg(long)]
        start_ms: u64,
        #[arg(long)]
        end_ms: u64,
        #[arg(long, default_value_t = 0)]
        video_duration_ms: u64,
        #[arg(long, default_value = "sponsor")]
        category: String,
        #[arg(long, default_value = "skip")]
        action_type: String,
        #[arg(long, default_value = "")]
        description: String,
        /// Built-in target site (Bilibili | YouTube)
        #[arg(long, default_value = "Bilibili")]
        service: String,
        #[arg(long, default_value_t = 18)]
        pow_bits: u32,
    },
    /// Construct and sign a native segment.vote event (with PoW) and output JSON
    SignVote {
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        target_uuid: String,
        #[arg(long, default_value_t = 1)]
        rev: u32,
        /// up | down | undo | category
        #[arg(long)]
        vote_type: String,
        #[arg(long)]
        category: Option<String>,
        /// Built-in target site (Bilibili | YouTube)
        #[arg(long, default_value = "Bilibili")]
        service: String,
        #[arg(long, default_value_t = 14)]
        pow_bits: u32,
    },
    /// Sign a `trust.attest` event as an anchor node: answer for a bridge, hide a segment,
    /// lock a category, ban a legacy user, or take any of those back. Prints the event as JSON;
    /// POST it to any node's `/fed/v1/events` (`{"events":[...]}`) to publish it network-wide.
    SignAttest {
        #[arg(long)]
        key: PathBuf,
        /// pubkey | legacy_user | segment | video_category
        #[arg(long)]
        subject_type: String,
        #[arg(long)]
        subject_id: String,
        /// trust | ban | hide | lock | regular | revoke
        #[arg(long)]
        action: String,
        #[arg(long)]
        category: Option<String>,
        /// Target site for `video_category` locks (defaults to Bilibili; omitted/forbidden for global `pubkey`, `legacy_user`, and `segment` subjects)
        #[arg(long)]
        service: Option<String>,
        #[arg(long, default_value = "")]
        reason: String,
        /// Stop applying after this many days (default: until revoked)
        #[arg(long)]
        expires_in_days: Option<u64>,
        #[arg(long, default_value_t = 18)]
        pow_bits: u32,
        #[arg(short, long)]
        out: Option<PathBuf>,
    },
    /// Sign an emergency appointment (`council.appoint`) with a parent genesis key or authorized
    /// child delegate key: name the anchor nodes of a network (and optionally raise its in-place
    /// `rules_version` or authorize/revoke child delegate certificates), overriding whatever list
    /// is in force. In normal running the anchor nodes change their own list (`bsb-mesh council`).
    /// Prints the event as JSON; POST it to any node's `/fed/v1/events` to publish it network-wide.
    /// With M-of-N parent or child keys, `M` holders sign the exact same parameters. Needs no
    /// network access. The network is taken from `--config`, or named directly with `--network-id`
    /// on an air-gapped machine that has neither config nor database.
    Appoint {
        #[arg(short, long, default_value = "config.toml")]
        config: PathBuf,
        /// The id of the network the appointment is for (`bsb-mesh network`, or
        /// `/fed/v1/network-definition`). With it, `--config` is not read.
        #[arg(long)]
        network_id: Option<String>,
        /// The parent genesis key file (when `--sub-number 0`) or authorized child delegate key file (when `--sub-number >= 1`).
        #[arg(long)]
        key: PathBuf,
        /// Parent epoch number: one more than the parent epoch in force (`appointment_seq`), or the active parent epoch when signing a child appointment (`--sub-number >= 1`).
        #[arg(long, alias = "seq")]
        number: u64,
        /// Child sub-appointment number under `--number` (`0` = parent/root certificate; `>= 1` = child delegate certificate).
        #[arg(long, alias = "sub-epoch", default_value_t = 0)]
        sub_number: u64,
        /// The node public keys of the anchor nodes, comma-separated.
        #[arg(long, value_delimiter = ',')]
        anchors: Vec<String>,
        /// Optional in-network rules version activated by this appointment (preserves `network_id`)
        #[arg(long)]
        rules_version: Option<u32>,
        /// Parent certificate only (`--sub-number 0`): authorize child delegate public keys (comma-separated, up to 16).
        #[arg(long, value_delimiter = ',')]
        delegate_keys: Vec<String>,
        /// Parent certificate only (`--sub-number 0`): required M-of-N threshold of `--delegate-keys` (defaults to all `--delegate-keys`).
        #[arg(long)]
        delegates_required: Option<u32>,
        /// Parent certificate only (`--sub-number 0`): explicitly revoke all child delegate keys (`delegate_keys = []`).
        #[arg(long, conflicts_with_all = ["delegate_keys", "delegates_required"])]
        revoke_delegates: bool,
        /// Proof-of-work bits. Default: the network's level from `--config`, or 18 with `--network-id`.
        #[arg(long)]
        pow_bits: Option<u32>,
        #[arg(short, long)]
        out: Option<PathBuf>,
    },
    /// The anchor nodes' own list: see it, propose and sign changes of it, and look after this
    /// node's record of how it came about (docs/ANCHORS.md section 3)
    Council {
        #[command(subcommand)]
        command: council_cli::CouncilCommand,
    },
    /// Submit segments, cast votes, or update this node's display name via its local automation API
    /// (signs natively with `node.key`, using the node itself as the contributor identity)
    Node {
        #[command(subcommand)]
        command: NodeCliCommand,
    },
    /// Construct and sign a standalone mutable display-name profile JSON (`POST /fed/v1/profiles`)
    SignProfile {
        #[arg(long)]
        key: PathBuf,
        /// Display name (1..=64 chars; pass empty string "" to clear)
        #[arg(long)]
        name: String,
        #[arg(long, default_value_t = 1)]
        rev: u32,
        #[arg(long, default_value_t = 14)]
        pow_bits: u32,
    },
}

#[derive(Subcommand)]
enum NodeCliCommand {
    /// Submit one or more segments directly as this node (`POST /api/node/submitSegments`)
    Submit {
        #[arg(short, long, default_value = "config.toml")]
        config: PathBuf,
        /// Optional node base URL override (default: local loopback derived from `[node] listen`)
        #[arg(long)]
        url: Option<String>,
        /// Optional Bearer token override (default: `[node] local_api_token` or `<node_key_dir>/local_api.token`)
        #[arg(long)]
        token: Option<String>,
        /// Optional JSON file matching `/api/node/submitSegments` body for batch submission
        #[arg(long)]
        batch_json: Option<PathBuf>,
        #[arg(long)]
        video_id: Option<String>,
        #[arg(long, default_value = "")]
        cid: String,
        #[arg(long)]
        start_sec: Option<f64>,
        #[arg(long)]
        end_sec: Option<f64>,
        #[arg(long, default_value_t = 0.0)]
        video_duration_sec: f64,
        #[arg(long, default_value = "sponsor")]
        category: String,
        #[arg(long, default_value = "skip")]
        action_type: String,
        #[arg(long, default_value = "")]
        description: String,
        /// Built-in target site (Bilibili | YouTube)
        #[arg(long, default_value = "Bilibili")]
        service: String,
    },
    /// Vote on a segment directly as this node (`POST /api/node/vote`)
    Vote {
        #[arg(short, long, default_value = "config.toml")]
        config: PathBuf,
        #[arg(long)]
        url: Option<String>,
        #[arg(long)]
        token: Option<String>,
        #[arg(long)]
        uuid: String,
        /// up | down | undo | category
        #[arg(long)]
        vote_type: String,
        #[arg(long)]
        category: Option<String>,
    },
    /// Set or clear (`--clear`) this node's mutable display name at runtime (`POST /api/node/profile`)
    SetName {
        #[arg(short, long, default_value = "config.toml")]
        config: PathBuf,
        #[arg(long)]
        url: Option<String>,
        #[arg(long)]
        token: Option<String>,
        #[arg(long, conflicts_with = "clear")]
        name: Option<String>,
        #[arg(long, default_value_t = false)]
        clear: bool,
    },
    /// Set or clear (`--clear`) this node's introduction, shown next to its name
    SetBio {
        #[command(flatten)]
        node: LocalNodeArgs,
        /// At most 160 characters, one line
        #[arg(long, required_unless_present = "clear", conflicts_with = "clear")]
        text: Option<String>,
        #[arg(long, default_value_t = false)]
        clear: bool,
    },
    /// Announce something to the whole network, or take the announcement back (anchor nodes only)
    Announce {
        #[command(flatten)]
        node: LocalNodeArgs,
        #[arg(long, required_unless_present = "withdraw", conflicts_with = "withdraw")]
        title: Option<String>,
        /// Longer text (at most 1000 characters)
        #[arg(long, default_value = "")]
        text: String,
        /// info | maintenance | critical
        #[arg(long, default_value = "info")]
        level: String,
        /// Optional https:// address with more details
        #[arg(long, default_value = "")]
        link: String,
        /// Days until it disappears by itself (1 to 30)
        #[arg(long, default_value_t = 7)]
        days: u64,
        /// Take this node's announcement back
        #[arg(long, default_value_t = false)]
        withdraw: bool,
    },
    /// Publish or clear (`--clear`) how to reach whoever runs this node (optional; shown on the
    /// node's pages and on every node's page as an anchor node's contact for appeals)
    SetContact {
        #[command(flatten)]
        node: LocalNodeArgs,
        /// An e-mail address or a plain https:// page
        #[arg(long, required_unless_present = "clear", conflicts_with = "clear")]
        address: Option<String>,
        #[arg(long, default_value_t = false)]
        clear: bool,
    },
    /// Set or clear (`--clear`) this node's picture (32x32 pixels, 16 colours)
    SetAvatar {
        #[command(flatten)]
        node: LocalNodeArgs,
        /// The code made by the page `/avatar` of any node
        #[arg(long, required_unless_present = "clear", conflicts_with = "clear")]
        code: Option<String>,
        #[arg(long, default_value_t = false)]
        clear: bool,
    },
    /// Hide introduction and picture of a key that breaks the rules, or show them again (anchor
    /// nodes only)
    HideProfile {
        #[command(flatten)]
        node: LocalNodeArgs,
        /// Key id of the user or node
        #[arg(long)]
        key: String,
        /// Show them again
        #[arg(long, default_value_t = false)]
        undo: bool,
    },
    /// Run this anchor node's settlement now: sign for the keys that qualify as regular
    /// contributors and take the statement back for those that no longer do (rule set 9)
    Settle {
        #[command(flatten)]
        node: LocalNodeArgs,
        /// Only say what would change; sign nothing
        #[arg(long, default_value_t = false)]
        dry_run: bool,
    },
    /// Show what this node's door counted and refused, or would have refused while it only
    /// observes (`[risk]`)
    Risk {
        #[command(flatten)]
        node: LocalNodeArgs,
    },
    /// List the contributors most of whose newest segments were voted out, by this node's records
    Suspicious {
        #[command(flatten)]
        node: LocalNodeArgs,
        /// Print a table that `ban-list --file` reads (look it through and cut it down first)
        #[arg(long, default_value_t = false)]
        csv: bool,
    },
    /// Sign a whole list of statements as this anchor node: a table with the columns
    /// subject_type (pubkey, legacy_user, segment), subject_id and optionally action (ban, hide,
    /// revoke), reason, expires_days
    BanList {
        #[command(flatten)]
        node: LocalNodeArgs,
        /// The table (CSV with a header line)
        #[arg(long)]
        file: PathBuf,
        /// Only say what the list comes to; sign nothing
        #[arg(long, default_value_t = false)]
        dry_run: bool,
        /// Also sign for subjects this node has no record of
        #[arg(long, default_value_t = false)]
        include_unknown: bool,
    },
    /// Show what unpinned peers brought: records of authors this node did not know, by the peer
    /// they first came from
    Sources {
        #[command(flatten)]
        node: LocalNodeArgs,
        /// The authors of the records this peer brought (its address as the first list shows it)
        #[arg(long)]
        peer: Option<String>,
        /// With --peer: print a table that `ban-list --file` reads
        #[arg(long, default_value_t = false)]
        csv: bool,
    },
    /// Before proposing a change of the anchor list: show which statements (bans, hidings,
    /// locks, regular keys, units) would stop or start to count with the list as it would be
    ListImpact {
        #[command(flatten)]
        node: LocalNodeArgs,
        /// Node key ids that would be added, comma-separated
        #[arg(long, value_delimiter = ',')]
        add: Vec<String>,
        /// Node key ids that would be removed, comma-separated
        #[arg(long, value_delimiter = ',')]
        remove: Vec<String>,
    },
    /// Second the bans and hidings other anchor nodes signed that are not in force yet
    Cosign {
        #[command(flatten)]
        node: LocalNodeArgs,
        /// Only list them; sign nothing
        #[arg(long, default_value_t = false)]
        dry_run: bool,
    },
}

#[derive(Debug, clap::Args)]
struct LocalNodeArgs {
    #[arg(short, long, default_value = "config.toml")]
    config: PathBuf,
    /// Optional node base URL override (default: local loopback derived from `[node] listen`)
    #[arg(long)]
    url: Option<String>,
    /// Optional Bearer token override (default: the node's own token)
    #[arg(long)]
    token: Option<String>,
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli_lang = i18n::prescan_cli_lang_arg(std::env::args_os())?;
    let locale = cli_lang.unwrap_or_else(i18n::detect_env_locale);
    i18n::set_active_locale(locale);

    let mut cmd = localize_clap_command(Cli::command(), locale);
    let matches = cmd.clone().get_matches();
    let cli = Cli::from_arg_matches(&matches)?;
    let _ = &cli.lang;

    let is_tui = match &cli.command {
        None => {
            use std::io::IsTerminal;
            std::io::stdin().is_terminal() && std::io::stdout().is_terminal()
        }
        Some(Commands::Tui { .. }) => true,
        _ => false,
    };

    if !is_tui {
        tracing_subscriber::fmt()
            .with_env_filter(
                tracing_subscriber::EnvFilter::try_from_default_env()
                    .unwrap_or_else(|_| "bsb_mesh=info,tower_http=info".into()),
            )
            .init();
    }

    let Some(command) = cli.command else {
        if is_tui {
            return tui::run_tui(None, None, cli_lang, false).await;
        } else {
            cmd.print_help()?;
            println!();
            return Ok(());
        }
    };

    match command {
        Commands::Tui { config, url, demo } => {
            tui::run_tui(config, url, cli_lang, demo).await?;
        }
        Commands::Preflight {
            mainnet,
            network_file,
            config,
            data_dir,
            json,
            setup,
        } => {
            let loaded_cfg = if let Some(ref cfg_path) = config {
                Some(Config::load(cfg_path)?)
            } else {
                None
            };

            let target_data_dir = data_dir.unwrap_or_else(|| {
                if let Some(ref c) = loaded_cfg {
                    c.node
                        .db_path
                        .parent()
                        .filter(|p| !p.as_os_str().is_empty())
                        .map(std::path::Path::to_path_buf)
                        .unwrap_or_else(|| PathBuf::from("./data"))
                } else {
                    PathBuf::from("./data")
                }
            });
            let db_path = loaded_cfg
                .as_ref()
                .map(|c| c.node.db_path.clone())
                .unwrap_or_else(|| target_data_dir.join("bsb-mesh.db"));

            let selected_services = setup.services.clone().unwrap_or_else(|| {
                loaded_cfg
                    .as_ref()
                    .map(|c| c.node.enabled_services.clone())
                    .unwrap_or_else(|| vec![bsb_mesh::sites::DEFAULT_SITE.to_string()])
            });
            let hdd_index = setup
                .hdd_index
                .or_else(|| loaded_cfg.as_ref().map(|c| c.storage.hdd_covering_index))
                .unwrap_or(false);
            let cache_mb = setup
                .cache_mb
                .or_else(|| loaded_cfg.as_ref().map(|c| c.bsb_api.segment_cache_mb))
                .unwrap_or(0);

            let builtin = bsb_mesh::network::main_network()?;
            let (probe, seed_keys) = if let Some(path) = network_file {
                let (nf, _) = onboarding::resolve_join_network_file(
                    &onboarding::JoinTarget::NetworkFile(path),
                    builtin,
                )?;
                let mut peers = nf.bootstrap_peers.clone();
                for p in &setup.extra_peers {
                    let trimmed = p.trim();
                    if !trimmed.is_empty() && !peers.iter().any(|x| x.eq_ignore_ascii_case(trimmed))
                    {
                        peers.push(trimmed.to_string());
                    }
                }
                let probe = preflight::probe_network_footprint(&nf.network, &peers, false).await;
                (probe, nf.network.seed_keys)
            } else if mainnet {
                let (nf, _) = onboarding::resolve_join_network_file(
                    &onboarding::JoinTarget::BuiltinMainnet,
                    builtin,
                )?;
                let mut peers = nf.bootstrap_peers.clone();
                for p in &setup.extra_peers {
                    let trimmed = p.trim();
                    if !trimmed.is_empty() && !peers.iter().any(|x| x.eq_ignore_ascii_case(trimmed))
                    {
                        peers.push(trimmed.to_string());
                    }
                }
                let reject_private = setup.extra_peers.is_empty();
                let probe =
                    preflight::probe_network_footprint(&nf.network, &peers, reject_private).await;
                (probe, nf.network.seed_keys)
            } else if let Some(ref c) = loaded_cfg {
                let mut peers = c.federation.pinned_peers.clone();
                for p in &setup.extra_peers {
                    let trimmed = p.trim();
                    if !trimmed.is_empty() && !peers.iter().any(|x| x.eq_ignore_ascii_case(trimmed))
                    {
                        peers.push(trimmed.to_string());
                    }
                }
                let reject_private =
                    c.federation.reject_private_peers && setup.extra_peers.is_empty();
                let probe =
                    preflight::probe_network_footprint(&c.network, &peers, reject_private).await;
                (probe, c.network.seed_keys.clone())
            } else if let Some(nf) = builtin {
                let mut peers = nf.bootstrap_peers.clone();
                for p in &setup.extra_peers {
                    let trimmed = p.trim();
                    if !trimmed.is_empty() && !peers.iter().any(|x| x.eq_ignore_ascii_case(trimmed))
                    {
                        peers.push(trimmed.to_string());
                    }
                }
                let reject_private = setup.extra_peers.is_empty();
                let probe =
                    preflight::probe_network_footprint(&nf.network, &peers, reject_private).await;
                (probe, nf.network.seed_keys)
            } else if !setup.extra_peers.is_empty() {
                let probe = preflight::probe_network_footprint(
                    &bsb_mesh::network::NetworkConfig::default(),
                    &setup.extra_peers,
                    false,
                )
                .await;
                (probe, Vec::new())
            } else {
                (preflight::reference_mainnet_probe(), Vec::new())
            };

            let node_key_path = loaded_cfg
                .as_ref()
                .map(|c| c.node.node_key_path.clone())
                .unwrap_or_else(|| target_data_dir.join("node.key"));
            let is_seed = node_key_path
                .exists()
                .then(|| NodeKeyPair::load(&node_key_path).ok())
                .flatten()
                .is_some_and(|kp| {
                    let pk = kp.pubkey_hex();
                    seed_keys.iter().any(|s| s.eq_ignore_ascii_case(&pk))
                });

            let host = preflight::detect_host_specs(&target_data_dir, &db_path);
            let report = preflight::evaluate_preflight(
                &host,
                &probe,
                &selected_services,
                is_seed,
                hdd_index,
                cache_mb,
            );
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                print!("{}", report.format_pretty());
            }
            if report.verdict == preflight::PreflightVerdict::Fail {
                anyhow::bail!(
                    "host preflight check failed: insufficient disk space or memory for selected configuration"
                );
            }
        }
        Commands::Join {
            mainnet: _,
            network_file,
            config,
            data_dir,
            listen,
            force_config,
            foreground,
            print_unit,
            service_name,
            service_user,
            install_bin,
            setup,
        } => {
            let target = match network_file {
                Some(path) => onboarding::JoinTarget::NetworkFile(path),
                None => onboarding::JoinTarget::BuiltinMainnet,
            };
            let skip_preflight = setup.skip_preflight;
            let overrides = setup.into_overrides(listen);
            let builtin = bsb_mesh::network::main_network()?;

            if print_unit {
                let config_path = config.unwrap_or_else(|| PathBuf::from(onboarding::DEFAULT_SYSTEMD_CONFIG));
                let data_path = data_dir.unwrap_or_else(|| PathBuf::from(onboarding::DEFAULT_SYSTEMD_DATA_DIR));
                let (unit, file, net_id) = onboarding::preview_systemd_unit(
                    &config_path,
                    &data_path,
                    &target,
                    builtin,
                    &overrides,
                    &service_name,
                    &service_user,
                    &install_bin,
                )?;
                let net_label = if file.name.is_empty() {
                    net_id
                        .as_deref()
                        .unwrap_or(locale.pick("(unpinned)", "（未固定）"))
                } else {
                    file.name.as_str()
                };
                match locale {
                    Locale::En => eprintln!(
                        "# Preview systemd unit for network {net_label} (no files modified):"
                    ),
                    Locale::ZhCn => eprintln!(
                        "# 网络 {net_label} 的 systemd 服务单元预览（未修改任何文件）："
                    ),
                }
                print!("{unit}");
            } else if foreground {
                let config_path = config.unwrap_or_else(|| PathBuf::from("config.toml"));
                let data_path = data_dir.unwrap_or_else(|| PathBuf::from("./data"));
                run_join_preflight_gate(
                    &target,
                    builtin.clone(),
                    &data_path,
                    &config_path,
                    &overrides,
                    skip_preflight,
                )
                .await?;
                let mut outcome = onboarding::prepare_join_config(
                    &config_path,
                    &data_path,
                    &target,
                    builtin,
                    &overrides,
                    None,
                    force_config,
                    false,
                )?;
                outcome.cfg.skip_preflight = skip_preflight_requested(skip_preflight);
                info!(
                    "Joined {} ({}) config={} pubkey={} enabled_services={:?}",
                    outcome.network_desc,
                    outcome.network_id.as_deref().unwrap_or("unpinned"),
                    outcome.config_path.display(),
                    outcome.node_pubkey,
                    outcome.cfg.node.enabled_services,
                );
                run_server(outcome.cfg).await?;
            } else {
                let config_path = config.unwrap_or_else(|| PathBuf::from(onboarding::DEFAULT_SYSTEMD_CONFIG));
                let data_path = data_dir.unwrap_or_else(|| PathBuf::from(onboarding::DEFAULT_SYSTEMD_DATA_DIR));
                run_join_preflight_gate(
                    &target,
                    builtin.clone(),
                    &data_path,
                    &config_path,
                    &overrides,
                    skip_preflight,
                )
                .await?;
                let req = onboarding::SystemdInstallRequest {
                    config_path,
                    data_dir: data_path,
                    target,
                    overrides,
                    force_config,
                    service_name,
                    service_user,
                    install_bin,
                    unit_dir: PathBuf::from(onboarding::DEFAULT_SYSTEMD_UNIT_DIR),
                    source_exe: onboarding::own_program()?,
                };
                let outcome = onboarding::install_and_enable_systemd(&req, builtin)?;
                print_systemd_install_summary(&outcome, locale)?;
            }
        }
        Commands::UninstallService {
            service_name,
            install_bin,
            remove_bin,
            purge_data,
            config,
            data_dir,
        } => {
            let actions = onboarding::uninstall_systemd_service(&onboarding::SystemdUninstallRequest {
                service_name: service_name.clone(),
                unit_dir: PathBuf::from(onboarding::DEFAULT_SYSTEMD_UNIT_DIR),
                install_bin,
                config_path: config.clone(),
                data_dir: data_dir.clone(),
                remove_bin,
                purge_data,
                skip_systemctl: false,
            })?;
            for act in &actions {
                println!("  - {act}");
            }
            if !purge_data {
                match locale {
                    Locale::En => println!(
                        "Preserved config ({}) and data/keys ({}). Pass --purge-data to delete them.",
                        config.display(),
                        data_dir.display()
                    ),
                    Locale::ZhCn => println!(
                        "已保留配置文件（{}）与数据/密钥目录（{}）。如需一并删除请传入 --purge-data。",
                        config.display(),
                        data_dir.display()
                    ),
                }
            }
        }
        Commands::Init {
            config,
            listen,
            data_dir,
            mainnet,
            network_file,
            new_network,
            genesis_key,
            genesis_keys_required,
            enable,
            force_config,
            service_name,
            service_user,
            install_bin,
            setup,
        } => {
            let skip_preflight = setup.skip_preflight;
            let overrides = setup.into_overrides(listen.clone());
            let builtin = bsb_mesh::network::main_network()?;

            if enable {
                let target = match network_file {
                    Some(path) => onboarding::JoinTarget::NetworkFile(path),
                    None => onboarding::JoinTarget::BuiltinMainnet,
                };
                let config_path = config.unwrap_or_else(|| PathBuf::from(onboarding::DEFAULT_SYSTEMD_CONFIG));
                let data_path = data_dir.unwrap_or_else(|| PathBuf::from(onboarding::DEFAULT_SYSTEMD_DATA_DIR));
                run_join_preflight_gate(
                    &target,
                    builtin.clone(),
                    &data_path,
                    &config_path,
                    &overrides,
                    skip_preflight,
                )
                .await?;
                let req = onboarding::SystemdInstallRequest {
                    config_path,
                    data_dir: data_path,
                    target,
                    overrides,
                    force_config,
                    service_name,
                    service_user,
                    install_bin,
                    unit_dir: PathBuf::from(onboarding::DEFAULT_SYSTEMD_UNIT_DIR),
                    source_exe: onboarding::own_program()?,
                };
                let outcome = onboarding::install_and_enable_systemd(&req, builtin)?;
                print_systemd_install_summary(&outcome, locale)?;
            } else {
                let config = config.unwrap_or_else(|| PathBuf::from("config.toml"));
                let data_dir = data_dir.unwrap_or_else(|| PathBuf::from("./data"));

                // Which network: explicit file / `--mainnet`, compiled-in main network, or a new one.
                let join_target: Option<onboarding::JoinTarget> = if new_network {
                    None
                } else if let Some(path) = network_file {
                    Some(onboarding::JoinTarget::NetworkFile(path))
                } else if mainnet || builtin.is_some() {
                    Some(onboarding::JoinTarget::BuiltinMainnet)
                } else {
                    None
                };

                if let Some(target) = join_target {
                    run_join_preflight_gate(
                        &target,
                        builtin.clone(),
                        &data_dir,
                        &config,
                        &overrides,
                        skip_preflight,
                    )
                    .await?;
                    let outcome = onboarding::prepare_join_config(
                        &config,
                        &data_dir,
                        &target,
                        builtin,
                        &overrides,
                        None,
                        force_config,
                        false,
                    )?;
                    print_join_init_summary(&outcome, locale);
                } else {
                    if !new_network {
                        match locale {
                            Locale::En => println!(
                                "This build of the program names no main network (networks/mainnet.toml is a\n\
                                 blank form), so this node starts a network of its own, as with --new-network.\n"
                            ),
                            Locale::ZhCn => println!(
                                "当前构建未内置主网定义（networks/mainnet.toml 为空白模板），因此本节点将如同传入 --new-network 一样启动一个全新独立网络。\n"
                            ),
                        }
                    }
                    let mut cfg = Config::default();
                    cfg.node.db_path = data_dir.join("bsb-mesh.db");
                    cfg.node.node_key_path = data_dir.join("node.key");
                    cfg.node.bridge_key_path = data_dir.join("bridge.key");
                    if cfg.node.local_api_token.trim().is_empty() {
                        cfg.node.local_api_token = bsb_mesh::config::generate_local_api_token_hex();
                    }
                    onboarding::apply_node_overrides(&mut cfg, &overrides)?;

                    let node_existed = cfg.node.node_key_path.exists();
                    let node_kp = NodeKeyPair::load_or_create(&cfg.node.node_key_path)?;
                    let bridge_kp = NodeKeyPair::load_or_create(&cfg.node.bridge_key_path)?;

                    // A network of its own: this node as the only anchor node, and a genesis key:
                    // the operator's own (public half given), or one made here and now.
                    cfg.network.seed_keys = vec![node_kp.pubkey_hex()];
                    let genesis_key_path = data_dir.join("genesis.key");
                    let made_here = genesis_key.is_empty();
                    let genesis_existed = genesis_key_path.exists();
                    if made_here {
                        let genesis_kp = NodeKeyPair::load_or_create_genesis(&genesis_key_path)?;
                        cfg.network.genesis_keys = vec![genesis_kp.pubkey_hex()];
                    } else {
                        cfg.network.genesis_keys = genesis_key.iter().map(|k| k.trim().to_ascii_lowercase()).collect();
                        if let Some(k) = genesis_keys_required {
                            cfg.network.genesis_keys_required = k;
                        }
                    }
                    // (Checks key shapes and that the required number fits.)
                    bsb_mesh::network::NetworkParams::resolve(&cfg.network, "none")?;
                    cfg.save(&config)?;
                    // The creator of a network knows that nothing has happened to its anchor list yet:
                    // its record of the list starts out established, for this definition and no other
                    // (council.rs). A real record (one that is bound to a network) is never replaced.
                    let chain_path = bsb_mesh::council::ChainStore::path_for(&cfg.node.db_path);
                    let definition = bsb_mesh::network::NetworkParams::definition_id_of(&cfg.network)?;
                    match bsb_mesh::council::ChainStore::read_file(&chain_path) {
                        Ok(Some(c)) if !c.network_id.is_empty() => {}
                        Ok(_) => {
                            bsb_mesh::council::ChainStore::write_file(
                                &chain_path,
                                &bsb_mesh::council::ChainState::of_a_creator(&definition),
                            )?;
                        }
                        Err(e) => eprintln!("WARNING: {e:#}"),
                    }
                    println!(
                        "{}: {}",
                        locale.pick("Initialized config", "已初始化配置"),
                        config.display()
                    );
                    println!("  node_pubkey    = {}", node_kp.pubkey_hex());
                    println!("  bridge_pubkey  = {}", bridge_kp.pubkey_hex());
                    for k in &cfg.network.genesis_keys {
                        println!("  genesis_pubkey = {k}");
                    }
                    if made_here {
                        match locale {
                            Locale::En => println!(
                                "\nThis is a network of its own. Its genesis key is {}.\n\
                                 Whoever holds that file can name the anchor nodes of this network\n\
                                 (`bsb-mesh appoint`): move it off this machine and keep it safe. The node does not\n\
                                 need it to run.",
                                genesis_key_path.display()
                            ),
                            Locale::ZhCn => println!(
                                "\n这是一个全新的独立网络。其创世密钥位于 {}。\n\
                                 任何持有该文件的人都可以任命该网络的锚点节点（`bsb-mesh appoint`）：\n\
                                 请立即将其移离本机并离线妥善保管，节点日常运行不需要该文件。",
                                genesis_key_path.display()
                            ),
                        }
                        if node_existed && !genesis_existed {
                            match locale {
                                Locale::En => println!(
                                    "\nNOTE: this data directory already held a node key but no genesis key, so a NEW\n\
                                     genesis key was made and the config written now describes a NEW network. If this\n\
                                     node belongs to an existing network, put that network's [network] section back\n\
                                     and delete the genesis key made here."
                                ),
                                Locale::ZhCn => println!(
                                    "\n注意：该数据目录原有节点密钥但无创世密钥，因此刚生成了一个全新的创世密钥，\n\
                                     当前写入的配置对应一个全新网络。如果此节点属于既有网络，请恢复原网络的 [network]\n\
                                     配置段并删除此处新建的创世密钥。"
                                ),
                            }
                        }
                    } else {
                        match locale {
                            Locale::En => println!(
                                "\nThis is a network of its own, under the genesis key(s) you named. No genesis key\n\
                                 was made on this machine."
                            ),
                            Locale::ZhCn => println!(
                                "\n这是一个使用您指定创世密钥的独立网络，本机未生成新的创世密钥。"
                            ),
                        }
                    }
                    match locale {
                        Locale::En => println!(
                            "Others join it with a network file: once the genesis data is imported, run\n  \
                             bsb-mesh network --config {} --export > my-network.toml\n\
                             and hand that file out (`bsb-mesh join --network-file my-network.toml`).",
                            config.display()
                        ),
                        Locale::ZhCn => println!(
                            "其他节点可通过网络定义文件加入：导入创世数据后，运行\n  \
                             bsb-mesh network --config {} --export > my-network.toml\n\
                             并将该文件分发给社区节点（`bsb-mesh join --network-file my-network.toml`）。",
                            config.display()
                        ),
                    }
                }
            }
        }
        Commands::ImportGenesis {
            config,
            zip_path,
            expect,
            service,
        } => {
            let cfg = Config::load(&config)?;
            let Some(site) = bsb_mesh::sites::lookup_site(&service) else {
                anyhow::bail!(
                    "unsupported --service '{}' (supported: {})",
                    service,
                    bsb_mesh::sites::supported_service_names().join(", ")
                );
            };
            let pinned = expect.unwrap_or_else(|| {
                if !cfg.network.genesis_hashes.is_empty() {
                    cfg.network
                        .genesis_hashes
                        .get(site.name)
                        .cloned()
                        .unwrap_or_default()
                } else {
                    cfg.network.genesis_hash.clone()
                }
            });
            if !cfg.network.genesis_hashes.is_empty() {
                let net_pin = cfg
                    .network
                    .genesis_hashes
                    .get(site.name)
                    .map(|s| s.trim().to_ascii_lowercase())
                    .filter(|s| !s.is_empty() && s != "none");
                if net_pin.is_none() {
                    anyhow::bail!(
                        "network pins [network.genesis_hashes] without site '{}'; importing arbitrary genesis for an unpinned site is forbidden",
                        site.name
                    );
                }
            }
            let expected = Some(pinned.as_str()).filter(|p| !p.trim().is_empty());
            if cfg.storage_backend_kind()? == db::backend::StorageBackendKind::Sqlite {
                // Fail fast if a live `bsb-mesh serve` process holds the SQLite active lock.
                let _lock_probe = db::genesis::acquire_sqlite_active_lock(&cfg.node.db_path)?;
            }
            let report = db::genesis::import_genesis_for_config_service(
                &cfg,
                &zip_path,
                expected,
                site.name,
            )?;
            match locale {
                Locale::En => println!(
                    "Imported genesis data (service={}):\n  segments    = {}\n  locks       = {}\n  vips        = {}\n  fingerprint = {}",
                    site.name,
                    report.segments_imported,
                    report.locks_imported,
                    report.vips_imported,
                    report.genesis_hash
                ),
                Locale::ZhCn => println!(
                    "已导入创世数据（站点={}）：\n  片段数      = {}\n  锁定数      = {}\n  VIP 数      = {}\n  创世指纹    = {}",
                    site.name,
                    report.segments_imported,
                    report.locks_imported,
                    report.vips_imported,
                    report.genesis_hash
                ),
            }
            if expected.is_none() {
                if site.name != bsb_mesh::sites::DEFAULT_SITE || !cfg.network.genesis_hashes.is_empty() {
                    match locale {
                        Locale::En => println!(
                            "\nThe fingerprint was not checked against anything. To pin per-site genesis data\n\
                             across anchors and selective community nodes, put into the config of every node:\n\n  \
                             [network]\n  genesis_hash = \"\"\n\n  [network.genesis_hashes]\n  {} = \"{}\"",
                            site.name, report.genesis_hash
                        ),
                        Locale::ZhCn => println!(
                            "\n未对该指纹进行预期比对。如需在锚点节点与按站点同步的社区节点间固定按站点创世数据，\n\
                             请将以下内容写入每个节点的配置：\n\n  \
                             [network]\n  genesis_hash = \"\"\n\n  [network.genesis_hashes]\n  {} = \"{}\"",
                            site.name, report.genesis_hash
                        ),
                    }
                } else {
                    match locale {
                        Locale::En => println!(
                            "\nThe fingerprint was not checked against anything. To pin this data as the root of your\n\
                             network, put it into the config of every node:\n\n  [network]\n  genesis_hash = \"{}\"",
                            report.genesis_hash
                        ),
                        Locale::ZhCn => println!(
                            "\n未对该指纹进行预期比对。如需将此数据固定为您网络的创世起点，\n\
                             请将其写入每个节点的配置：\n\n  [network]\n  genesis_hash = \"{}\"",
                            report.genesis_hash
                        ),
                    }
                }
            }
        }
        Commands::VerifyGenesis { config, service } => {
            let cfg = Config::load(&config)?;
            if let Some(svc_raw) = service {
                let Some(site) = bsb_mesh::sites::lookup_site(&svc_raw) else {
                    anyhow::bail!(
                        "unsupported --service '{}' (supported: {})",
                        svc_raw,
                        bsb_mesh::sites::supported_service_names().join(", ")
                    );
                };
                let report = db::genesis::verify_genesis_for_config_service(&cfg, site.name)?;
                let pinned = cfg
                    .network
                    .genesis_hashes
                    .get(site.name)
                    .map(|s| s.trim().to_ascii_lowercase())
                    .filter(|s| !s.is_empty())
                    .or_else(|| {
                        let p = cfg.network.genesis_hash.trim().to_ascii_lowercase();
                        (!p.is_empty() && cfg.network.genesis_hashes.is_empty()).then_some(p)
                    })
                    .unwrap_or_default();
                let old_fmt_note = locale.pick(
                    "   (written by an older version, in another format)",
                    "   （由旧版本以其他格式写入）",
                );
                let not_pinned = locale.pick("(not pinned)", "（未固定）");
                println!("{}: {}", locale.pick("service                    ", "站点                       "), site.name);
                println!("{}: {}", locale.pick("recomputed from the tables ", "按数据表重算指纹           "), report.actual);
                println!(
                    "{}: {}{}",
                    locale.pick("stored                     ", "数据库记录指纹             "),
                    report.stored,
                    if report.stored_is_current_format { "" } else { old_fmt_note }
                );
                println!(
                    "{}: {}",
                    locale.pick("pinned in the config       ", "配置文件固定指纹           "),
                    if pinned.is_empty() { not_pinned } else { pinned.as_str() }
                );
                if report.stored_is_current_format && report.actual != report.stored {
                    anyhow::bail!(
                        "the genesis tables for '{}' do not match the stored fingerprint: they were changed after the import",
                        site.name
                    );
                }
                if !pinned.is_empty() && pinned != report.actual {
                    anyhow::bail!(
                        "the genesis data for '{}' in this database is not the one the config pins",
                        site.name
                    );
                }
                if report.actual == "none" {
                    anyhow::bail!("this database holds no genesis data for '{}'", site.name);
                }
                println!("{}", locale.pick("OK", "校验通过 (OK)"));
            } else {
                let old_fmt_note = locale.pick(
                    "   (written by an older version, in another format)",
                    "   （由旧版本以其他格式写入）",
                );
                let not_pinned = locale.pick("(not pinned)", "（未固定）");
                let multi_reports = db::genesis::verify_all_sites_genesis_for_config(&cfg)?;
                if multi_reports.len() > 1 || !cfg.network.genesis_hashes.is_empty() {
                    if multi_reports.is_empty() {
                        anyhow::bail!("this database holds no genesis data");
                    }
                    for (site_name, report) in &multi_reports {
                        let pinned = cfg
                            .network
                            .genesis_hashes
                            .get(site_name)
                            .map(|s| s.trim().to_ascii_lowercase())
                            .unwrap_or_default();
                        println!("[{site_name}]");
                        println!("  {}: {}", locale.pick("recomputed from the tables ", "按数据表重算指纹           "), report.actual);
                        println!(
                            "  {}: {}{}",
                            locale.pick("stored                     ", "数据库记录指纹             "),
                            report.stored,
                            if report.stored_is_current_format { "" } else { old_fmt_note }
                        );
                        println!(
                            "  {}: {}",
                            locale.pick("pinned in the config       ", "配置文件固定指纹           "),
                            if pinned.is_empty() { not_pinned } else { pinned.as_str() }
                        );
                        if report.stored_is_current_format
                            && report.stored != "none"
                            && report.actual != report.stored
                        {
                            anyhow::bail!(
                                "the genesis tables for '{site_name}' do not match the stored fingerprint"
                            );
                        }
                        if !pinned.is_empty() && pinned != report.actual {
                            anyhow::bail!(
                                "the genesis data for '{site_name}' in this database does not match [network.genesis_hashes]"
                            );
                        }
                        if report.actual == "none" {
                            anyhow::bail!("this database holds no genesis data for '{site_name}'");
                        }
                    }
                    println!("{}", locale.pick("OK", "校验通过 (OK)"));
                } else {
                    let report = db::genesis::verify_genesis_for_config(&cfg)?;
                    let actual = report.actual;
                    let stored = report.stored;
                    let stored_is_current_format = report.stored_is_current_format;
                    let pinned = cfg.network.genesis_hash.trim().to_ascii_lowercase();
                    println!("{}: {actual}", locale.pick("recomputed from the tables ", "按数据表重算指纹           "));
                    println!(
                        "{}: {stored}{}",
                        locale.pick("stored                     ", "数据库记录指纹             "),
                        if stored_is_current_format { "" } else { old_fmt_note }
                    );
                    println!(
                        "{}: {}",
                        locale.pick("pinned in the config       ", "配置文件固定指纹           "),
                        if pinned.is_empty() { not_pinned } else { pinned.as_str() }
                    );
                    if stored_is_current_format && actual != stored {
                        anyhow::bail!("the genesis tables do not match the stored fingerprint: they were changed after the import");
                    }
                    if !pinned.is_empty() && pinned != actual {
                        anyhow::bail!("the genesis data in this database is not the one the config pins");
                    }
                    if actual == "none" {
                        anyhow::bail!("this database holds no genesis data");
                    }
                    println!("{}", locale.pick("OK", "校验通过 (OK)"));
                }
            }
        }
        Commands::BootstrapGenesis {
            config,
            skip_preflight,
        } => {
            let mut cfg = Config::load(&config)?;
            cfg.skip_preflight = skip_preflight_requested(skip_preflight);
            if !cfg.skip_preflight {
                let data_dir = cfg
                    .node
                    .db_path
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .unwrap_or_else(|| std::path::Path::new("."));
                let probe = preflight::probe_network_footprint(
                    &cfg.network,
                    &cfg.federation.pinned_peers,
                    cfg.federation.reject_private_peers,
                )
                .await;
                let host = preflight::detect_host_specs(data_dir, &cfg.node.db_path);
                let is_seed = cfg
                    .node
                    .node_key_path
                    .exists()
                    .then(|| NodeKeyPair::load(&cfg.node.node_key_path).ok())
                    .flatten()
                    .is_some_and(|kp| {
                        let pk = kp.pubkey_hex();
                        cfg.network
                            .seed_keys
                            .iter()
                            .any(|s| s.eq_ignore_ascii_case(&pk))
                    });
                let report = preflight::evaluate_preflight(
                    &host,
                    &probe,
                    &cfg.node.enabled_services,
                    is_seed,
                    cfg.storage.hdd_covering_index,
                    cfg.bsb_api.segment_cache_mb,
                );
                eprintln!("{}", report.format_pretty());
                if report.verdict == preflight::PreflightVerdict::Fail {
                    anyhow::bail!(
                        "preflight hardware check failed before bootstrapping genesis. Adjust config, free disk space, or pass `--skip-preflight` (or `BSB_SKIP_PREFLIGHT=1`) to override."
                    );
                }
            }
            let bootstrapped = db::genesis::bootstrap_genesis_for_config(&cfg)?;
            if bootstrapped.is_empty() {
                println!(
                    "{}",
                    locale.pick(
                        "All required pinned genesis snapshots are already present locally.",
                        "所需固定创世快照均已存在于本地。",
                    )
                );
            } else {
                for (site, fp) in bootstrapped {
                    match locale {
                        Locale::En => println!("Bootstrapped [{site}] genesis verified: {fp}"),
                        Locale::ZhCn => println!("已完成 [{site}] 创世数据引导并校验通过：{fp}"),
                    }
                }
            }
        }
        Commands::ExportSnapshot {
            config,
            out,
            service,
            visible_only,
            chunk_size,
            throttle_ms,
            compression_level,
            write_sha256,
        } => {
            let cfg = Config::load(&config)?;
            let opts = db::export::SnapshotExportOptions {
                out_path: out,
                service_filter: service,
                visible_only,
                chunk_size,
                throttle_ms,
                compression_level: compression_level.min(9),
                write_sha256,
            };
            let rep = db::export::export_snapshot_for_config(&cfg, &opts)?;
            match locale {
                Locale::En => {
                    println!("Exported upstream-compatible snapshot:");
                    println!("  Output       : {} ({} bytes)", rep.out_path.display(), rep.bytes);
                    println!("  SHA-256      : {}", rep.sha256);
                    if let Some(sp) = &rep.sha256_path {
                        println!("  Checksum file: {}", sp.display());
                    }
                    println!("  Service      : {} (visible_only={})", rep.service, rep.visible_only);
                    println!("  Network ID   : {}", rep.network_id);
                    println!(
                        "  Rows         : segments={}, locks={}, vips={}, usernames={}",
                        rep.counts.segments, rep.counts.locks, rep.counts.vips, rep.counts.usernames
                    );
                    println!("  Elapsed      : {} ms", rep.elapsed_ms);
                }
                Locale::ZhCn => {
                    println!("已导出上游兼容快照：");
                    println!("  输出文件     : {}（{} 字节）", rep.out_path.display(), rep.bytes);
                    println!("  SHA-256      : {}", rep.sha256);
                    if let Some(sp) = &rep.sha256_path {
                        println!("  校验文件     : {}", sp.display());
                    }
                    println!("  站点范围     : {}（仅可见={}）", rep.service, rep.visible_only);
                    println!("  网络 ID      : {}", rep.network_id);
                    println!(
                        "  导出行数     : 片段={}, 锁定={}, VIP={}, 用户名={}",
                        rep.counts.segments, rep.counts.locks, rep.counts.vips, rep.counts.usernames
                    );
                    println!("  耗时         : {} ms", rep.elapsed_ms);
                }
            }
        }
        Commands::Network { config, export } => {
            use bsb_mesh::network::{main_network, NetworkFile};
            let cfg = Config::load(&config)?;
            let genesis = match db::genesis::read_genesis_fingerprint_for_config(&cfg) {
                Ok(Some(g)) => g,
                Ok(None) | Err(_) => {
                    let pinned = cfg.network.genesis_hash.trim().to_ascii_lowercase();
                    if pinned.is_empty() {
                        "none".to_string()
                    } else {
                        pinned
                    }
                }
            };
            let net = bsb_mesh::network::NetworkParams::resolve(&cfg.network, &genesis)?;
            let main = main_network()?;
            let is_main = match &main {
                Some(m) => m.network_id().ok().as_deref() == Some(net.network_id.as_str()),
                None => false,
            };
            if export {
                // The definition as this node works under it, with the genesis data pinned.
                let mut network = cfg.network.clone();
                if cfg.network.genesis_hash.trim().is_empty() && !cfg.network.genesis_hashes.is_empty() {
                    network.genesis_hash = String::new();
                } else {
                    network.genesis_hash = if genesis == "none" { String::new() } else { genesis.clone() };
                }
                network.genesis_keys = net.genesis_keys.clone();
                network.seed_keys = net.seed_keys.clone();
                let file = NetworkFile {
                    name: main.as_ref().filter(|_| is_main).map(|m| m.name.clone()).unwrap_or_default(),
                    bootstrap_peers: if cfg.node.public_url.trim().is_empty() {
                        Vec::new()
                    } else {
                        vec![cfg.node.public_url.trim().to_string()]
                    },
                    genesis_data: main.as_ref().filter(|_| is_main).map(|m| m.genesis_data.clone()).unwrap_or_default(),
                    network,
                };
                println!("# Network file for network {}", net.network_id);
                println!("# Join with: bsb-mesh init --network-file <this file>");
                print!("{}", file.to_toml()?);
                if genesis == "none" {
                    eprintln!(
                        "{}",
                        locale.pick(
                            "NOTE: no genesis data is imported, so the file does not pin any.",
                            "提示：当前尚未导入创世数据，因此导出的文件未固定任何创世指纹。",
                        )
                    );
                }
                if file.bootstrap_peers.is_empty() {
                    eprintln!(
                        "{}",
                        locale.pick(
                            "NOTE: [node] public_url is empty, so the file names no node to connect to; add one to bootstrap_peers.",
                            "提示：[node] public_url 为空，因此导出的文件未列出任何引导节点；请在 bootstrap_peers 中手动补充。",
                        )
                    );
                }
            } else {
                print!("{}", net.canonical_text());
                println!("\nnetwork id = {}", net.network_id);
                println!(
                    "{}",
                    locale.pick(
                        "Nodes exchange data only with nodes that have the same network id.",
                        "节点仅与拥有相同 network id 的对等节点交换数据。",
                    )
                );
                match (&main, is_main) {
                    (Some(_), true) => println!(
                        "{}",
                        locale.pick(
                            "This is the main network (the one this program joins by default).",
                            "这是当前构建默认加入的主网。",
                        )
                    ),
                    (Some(m), false) => match locale {
                        Locale::En => println!(
                            "This is NOT the main network this program joins by default ({}).",
                            m.network_id().unwrap_or_default()
                        ),
                        Locale::ZhCn => println!(
                            "这不是当前构建默认加入的主网（默认主网为 {}）。",
                            m.network_id().unwrap_or_default()
                        ),
                    },
                    (None, _) => println!(
                        "{}",
                        locale.pick(
                            "(This build of the program names no main network.)",
                            "（当前构建未内置主网定义。）",
                        )
                    ),
                }
            }
        }
        Commands::Serve {
            config,
            mainnet,
            network_file,
            data_dir,
            listen,
            no_auto_init,
            save,
            setup,
        } => {
            let explicit_target = if let Some(path) = network_file {
                Some(onboarding::JoinTarget::NetworkFile(path))
            } else if mainnet {
                Some(onboarding::JoinTarget::BuiltinMainnet)
            } else {
                None
            };
            let skip_preflight = skip_preflight_requested(setup.skip_preflight);
            let overrides = setup.into_overrides(listen);
            let builtin = bsb_mesh::network::main_network()?;
            let (mut cfg, auto_inited) = onboarding::resolve_or_init_serve_config(
                &config,
                data_dir.as_deref(),
                explicit_target.as_ref(),
                builtin,
                &overrides,
                no_auto_init,
                save,
            )?;
            cfg.skip_preflight = skip_preflight;
            // (`[clients]` is read from this file again while the node runs: `src/clients.rs`.)
            cfg.config_path = Some(config.clone());
            if auto_inited {
                info!(
                    "Auto-initialized {} (enabled_services={:?}, pinned_peers={})",
                    config.display(),
                    cfg.node.enabled_services,
                    cfg.federation.pinned_peers.len()
                );
            } else {
                // Guard against mis-mounted or empty data directories silently regenerating
                // a fresh anchor/node identity when `config.toml` already exists.
                if !cfg.node.node_key_path.exists() {
                    anyhow::bail!(
                        "node key file {} is missing while config {} already exists (refusing to silently regenerate identity; check mounted data volume or run `bsb-mesh init`)",
                        cfg.node.node_key_path.display(),
                        config.display()
                    );
                }
                if !cfg.node.bridge_key_path.exists() {
                    anyhow::bail!(
                        "bridge key file {} is missing while config {} already exists (refusing to silently regenerate identity; check mounted data volume or run `bsb-mesh init`)",
                        cfg.node.bridge_key_path.display(),
                        config.display()
                    );
                }
            }
            run_server(cfg).await?;
        }
        Commands::Status { url, json } => {
            let base = url.trim_end_matches('/');
            let endpoint = format!("{base}/fed/v1/network");
            let client = reqwest::Client::builder()
                .timeout(std::time::Duration::from_secs(5))
                .build()?;
            let v: serde_json::Value = client
                .get(&endpoint)
                .send()
                .await?
                .error_for_status()?
                .json()
                .await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&v)?);
            } else {
                print_pretty_network_status(&v, locale);
            }
        }
        Commands::Keygen { out, genesis, force } => {
            if let Some(ref p) = out {
                if p.exists() && !force {
                    anyhow::bail!(
                        "refusing to overwrite existing key file {} (pass --force to overwrite)",
                        p.display()
                    );
                }
            }
            let kp = if genesis {
                NodeKeyPair::generate_genesis()
            } else {
                NodeKeyPair::generate()
            };
            let suite_desc = if kp.suite() == crypto::SUITE_HYBRID_87 {
                "2 (Ed25519 + ML-DSA-87)"
            } else {
                "1 (Ed25519 + ML-DSA-44)"
            };
            if let Some(p) = out {
                kp.save_to_file(&p)?;
                match locale {
                    Locale::En => println!("Saved secret key to {}", p.display()),
                    Locale::ZhCn => println!("已保存私钥文件至 {}", p.display()),
                }
                println!("suite  = {suite_desc}");
                println!("key_id = {}", kp.key_id());
            } else {
                println!("secret = {}", kp.secret_hex());
                if kp.suite() == crypto::SUITE_HYBRID_87 {
                    println!("suite  = 2");
                }
                println!("key_id = {}", kp.key_id());
            }
        }
        Commands::SignSubmit {
            key,
            video_id,
            cid,
            start_ms,
            end_ms,
            video_duration_ms,
            category,
            action_type,
            description,
            service,
            pow_bits,
        } => {
            let Some(site) = bsb_mesh::sites::lookup_site(&service) else {
                anyhow::bail!(
                    "unsupported --service '{}' (supported: {})",
                    service,
                    bsb_mesh::sites::supported_service_names().join(", ")
                );
            };
            let kp = NodeKeyPair::load(&key)?;
            let payload = serde_json::to_value(SegmentSubmitPayload {
                video_id,
                cid,
                start_ms,
                end_ms,
                video_duration_ms,
                category,
                action_type,
                description,
                service: site.name.to_string(),
                legacy_user_hash: None,
            })?;
            let ev = SignedEvent::build_and_sign(
                &kp,
                EventOrigin::Native,
                EventKind::SegmentSubmit,
                payload,
                now_unix_ms(),
                pow_bits,
            )?;
            println!("{}", serde_json::to_string_pretty(&ev)?);
        }
        Commands::SignVote {
            key,
            target_uuid,
            rev,
            vote_type,
            category,
            service,
            pow_bits,
        } => {
            let Some(site) = bsb_mesh::sites::lookup_site(&service) else {
                anyhow::bail!(
                    "unsupported --service '{}' (supported: {})",
                    service,
                    bsb_mesh::sites::supported_service_names().join(", ")
                );
            };
            let kp = NodeKeyPair::load(&key)?;
            let vt = match vote_type.as_str() {
                "up" => VoteType::Up,
                "down" => VoteType::Down,
                "undo" => VoteType::Undo,
                "category" => VoteType::Category,
                other => anyhow::bail!("invalid vote_type '{other}' (expected up|down|undo|category)"),
            };
            let payload = serde_json::to_value(SegmentVotePayload {
                target_uuid,
                rev,
                vote_type: vt,
                category,
                service: site.name.to_string(),
                legacy_user_hash: None,
            })?;
            let ev = SignedEvent::build_and_sign(
                &kp,
                EventOrigin::Native,
                EventKind::SegmentVote,
                payload,
                now_unix_ms(),
                pow_bits,
            )?;
            println!("{}", serde_json::to_string_pretty(&ev)?);
        }
        Commands::SignAttest {
            key,
            subject_type,
            subject_id,
            action,
            category,
            service,
            reason,
            expires_in_days,
            pow_bits,
            out,
        } => {
            let kp = NodeKeyPair::load(&key)?;
            let st = match subject_type.as_str() {
                "pubkey" => TrustSubjectType::Pubkey,
                "legacy_user" => TrustSubjectType::LegacyUser,
                "segment" => TrustSubjectType::Segment,
                "video_category" => TrustSubjectType::VideoCategory,
                other => anyhow::bail!("invalid subject_type '{other}'"),
            };
            let act = match action.as_str() {
                "trust" => TrustAction::Trust,
                "ban" => TrustAction::Ban,
                "hide" => TrustAction::Hide,
                "lock" => TrustAction::Lock,
                "revoke" => TrustAction::Revoke,
                "regular" => TrustAction::Regular,
                other => anyhow::bail!("invalid action '{other}'"),
            };
            let resolved_service = match (st, service.as_deref()) {
                (
                    TrustSubjectType::Pubkey
                    | TrustSubjectType::LegacyUser
                    | TrustSubjectType::Segment,
                    Some(s),
                ) if !s.trim().is_empty() => {
                    anyhow::bail!(
                        "--service is not allowed for global subject_type '{subject_type}'"
                    );
                }
                (
                    TrustSubjectType::Pubkey
                    | TrustSubjectType::LegacyUser
                    | TrustSubjectType::Segment,
                    _,
                ) => None,
                (TrustSubjectType::VideoCategory, raw) => {
                    let s = raw.filter(|x| !x.trim().is_empty()).unwrap_or(bsb_mesh::sites::DEFAULT_SITE);
                    let Some(site) = bsb_mesh::sites::lookup_site(s) else {
                        anyhow::bail!(
                            "unsupported --service '{s}' (supported: {})",
                            bsb_mesh::sites::supported_service_names().join(", ")
                        );
                    };
                    Some(site.name.to_string())
                }
            };
            let now = now_unix_ms();
            let payload = serde_json::to_value(TrustAttestPayload {
                subject_type: st,
                subject_id,
                action: act,
                category,
                service: resolved_service,
                reason,
                expires_at: expires_in_days.map(|d| now.saturating_add(d.saturating_mul(86_400_000))),
                subject_ids: Vec::new(),
            })?;
            let ev = SignedEvent::build_and_sign(
                &kp,
                EventOrigin::Native,
                EventKind::TrustAttest,
                payload,
                now,
                pow_bits,
            )?;
            let json = serde_json::to_string_pretty(&ev)?;
            if let Some(p) = out {
                std::fs::write(&p, &json)?;
                match locale {
                    Locale::En => eprintln!(
                        "Wrote signed attestation to {} (author={})",
                        p.display(),
                        ev.author
                    ),
                    Locale::ZhCn => eprintln!(
                        "已将签名背书写入 {}（作者={}）",
                        p.display(),
                        ev.author
                    ),
                }
            } else {
                println!("{json}");
            }
        }
        Commands::Council { command } => council_cli::run(command).await?,
        Commands::Appoint {
            config,
            network_id,
            key,
            number: seq,
            sub_number,
            anchors,
            rules_version,
            delegate_keys,
            delegates_required,
            revoke_delegates,
            pow_bits,
            out,
        } => {
            if seq == 0 || seq > protocol::MAX_APPOINT_SEQ {
                anyhow::bail!("--number must be in 1..={}", protocol::MAX_APPOINT_SEQ);
            }
            if sub_number > protocol::MAX_APPOINT_SEQ {
                anyhow::bail!("--sub-number must be in 0..={}", protocol::MAX_APPOINT_SEQ);
            }
            if sub_number > 0
                && (!delegate_keys.is_empty() || delegates_required.is_some() || revoke_delegates)
            {
                anyhow::bail!(
                    "--delegate-keys / --delegates-required / --revoke-delegates are only allowed on a parent appointment (--sub-number 0); child certificates cannot sub-delegate"
                );
            }
            let kp = NodeKeyPair::load(&key)?;
            let mut list: Vec<String> = anchors
                .iter()
                .map(|k| k.trim().to_ascii_lowercase())
                .filter(|k| !k.is_empty())
                .collect();
            list.sort();
            list.dedup();
            if list.is_empty() {
                anyhow::bail!("--anchors must name at least one 64-character hex anchor public key");
            }
            for k in &list {
                if k.len() != 64 || bsb_mesh::crypto::parse_hex_32(k).is_err() {
                    anyhow::bail!("anchor key '{k}' is not a 64-character hex public key");
                }
            }

            let mut del_list: Vec<String> = if revoke_delegates {
                Vec::new()
            } else {
                delegate_keys
                    .iter()
                    .map(|k| k.trim().to_ascii_lowercase())
                    .filter(|k| !k.is_empty())
                    .collect()
            };
            del_list.sort();
            del_list.dedup();
            if del_list.len() > bsb_mesh::network::MAX_GENESIS_KEYS {
                anyhow::bail!(
                    "--delegate-keys may contain at most {} child delegate keys",
                    bsb_mesh::network::MAX_GENESIS_KEYS
                );
            }
            for k in &del_list {
                if k.len() != 64 || bsb_mesh::crypto::parse_hex_32(k).is_err() {
                    anyhow::bail!("delegate key '{k}' is not a 64-character hex public key");
                }
            }
            let resolved_delegates_required = if del_list.is_empty() {
                if delegates_required.is_some() {
                    anyhow::bail!("--delegates-required requires at least one key in --delegate-keys");
                }
                0
            } else {
                let req = delegates_required.unwrap_or(del_list.len() as u32);
                if req == 0 || req as usize > del_list.len() {
                    anyhow::bail!(
                        "--delegates-required ({req}) must be in 1..={} (number of --delegate-keys)",
                        del_list.len()
                    );
                }
                req
            };

            let (network_id, bits, required) = if let Some(id) = network_id {
                let id = id.trim().to_ascii_lowercase();
                if id.len() != 64 || bsb_mesh::crypto::parse_hex_32(&id).is_err() {
                    anyhow::bail!("--network-id must be the 64-character hex id of the network");
                }
                eprintln!(
                    "NOTE: without a database this command cannot check that appointment no. {}{} is unused. \
                     A second list under a used number throws away whatever the anchor nodes decided since.",
                    seq,
                    if sub_number > 0 { format!(".{sub_number}") } else { String::new() }
                );
                (id, pow_bits.unwrap_or(18), 1)
            } else {
                let cfg = Config::load(&config)?;
                // The genesis fingerprint is part of the network id: read it from the database,
                // or, where there is no database (a machine that only holds the key), from the
                // config that pins it.
                let from_db_fp = db::backend::run_outside_tokio({
                    let cfg_clone = cfg.clone();
                    move || {
                        let conn_opt = db::backend::open_cli_conn(&cfg_clone).ok().flatten();
                        let fp = conn_opt.map(|conn| {
                            db::genesis::read_or_compute_genesis_fingerprint_readonly(conn.as_ref())
                                .ok()
                                .filter(|s| s != "none")
                        });
                        Ok::<_, anyhow::Error>(fp)
                    }
                })?;
                if from_db_fp.is_none() {
                    eprintln!(
                        "NOTE: no database at {}, so this command cannot check that appointment no. {}{} is \
                         unused. A second list under a used number throws away whatever the anchor nodes \
                         decided since.",
                        cfg.node.db_path.display(),
                        seq,
                        if sub_number > 0 { format!(".{sub_number}") } else { String::new() }
                    );
                }
                let pinned = cfg.network.genesis_hash.trim().to_ascii_lowercase();
                let has_db = from_db_fp.is_some();
                let genesis = match from_db_fp {
                    Some(found) => found.unwrap_or_else(|| "none".to_string()),
                    None if !pinned.is_empty() => pinned,
                    None if !cfg.network.genesis_hashes.is_empty() => "none".to_string(),
                    None => {
                        eprintln!(
                            "WARNING: no database at {} and `[network] genesis_hash` is not set, so the \
                             network id is worked out for a network WITHOUT genesis data. Compare the id \
                             printed below with the network's (`/fed/v1/network-definition`); an \
                             appointment for another id counts nowhere. Or pass --network-id.",
                            cfg.node.db_path.display()
                        );
                        "none".to_string()
                    }
                };
                let net = bsb_mesh::network::NetworkParams::resolve(&cfg.network, &genesis)?;
                let rules = bsb_mesh::trust::MembershipRules::from_network(&net).council;
                let chain_file = bsb_mesh::council::ChainStore::path_for(&cfg.node.db_path);
                let used = if has_db {
                    let wanted = bsb_mesh::council::Wanted {
                        network_id: net.network_id.clone(),
                        genesis_keys: net.genesis_keys.clone(),
                        genesis_required: net.genesis_keys_required.max(1) as usize,
                        ..Default::default()
                    };
                    db::backend::run_outside_tokio(move || {
                        let conn_opt = db::backend::open_cli_conn(&cfg).ok().flatten();
                        match conn_opt {
                            Some(conn) => db::repo::load_council_wanted(conn.as_ref(), &wanted),
                            None => Ok(Vec::new()),
                        }
                    })?
                } else {
                    Vec::new()
                };
                let in_force = bsb_mesh::council::epoch_start(&rules, &used);

                // An appointment starts its epoch from the rules version it names, not from the
                // one in force: what the anchor nodes raised by resolution since does not carry
                // over (docs/ANCHORS.md section 3.2). So whoever signs has to say which rules
                // the new epoch runs under; leaving it out would quietly put older rules back.
                let version_in_force = bsb_mesh::council::ChainStore::read_file(&chain_file)
                    .ok()
                    .flatten()
                    .filter(|c| c.network_id == net.network_id)
                    .map(|c| c.applied_rules_version())
                    .unwrap_or(in_force.rules_version)
                    .max(in_force.rules_version);
                let base_version = if sub_number == 0 {
                    bsb_mesh::network::RULES_VERSION
                } else {
                    in_force.rules_version
                };
                match rules_version {
                    None if has_db && version_in_force > base_version => anyhow::bail!(
                        "rule set {version_in_force} is in force, and an appointment without --rules-version starts its epoch under rule set {base_version}. Pass --rules-version {version_in_force} to keep the rules in force, or --rules-version {base_version} to go back to the older ones on purpose."
                    ),
                    Some(rv) if has_db && rv < version_in_force => eprintln!(
                        "WARNING: rule set {version_in_force} is in force; this appointment puts rule set {rv} back in force."
                    ),
                    None if !has_db => eprintln!(
                        "NOTE: without a database this command cannot see which rules version is in force. An appointment without --rules-version starts its epoch under rule set {base_version}."
                    ),
                    _ => {}
                }

                let required_sigs = if sub_number == 0 {
                    if !net.genesis_keys.contains(&kp.pubkey_hex()) {
                        anyhow::bail!(
                            "{} is not a parent genesis key of the network this config describes ({})",
                            kp.pubkey_hex(),
                            net.network_id
                        );
                    }
                    let other_list_under_it = used.iter().any(|r| {
                        matches!(
                            r,
                            bsb_mesh::council::CouncilEvent::Appoint {
                                author,
                                network,
                                epoch,
                                sub_epoch: 0,
                                anchors: a,
                                rules_version: rv,
                                delegate_keys: dk,
                                delegates_required: dr,
                                ..
                            } if net.genesis_keys.contains(author)
                                && network == &net.network_id
                                && *epoch == seq
                                && (a != &list
                                    || rv != &rules_version
                                    || dk != &del_list
                                    || *dr != resolved_delegates_required)
                        )
                    });
                    if seq > in_force.epoch + 1 {
                        eprintln!(
                            "WARNING: appointment no. {} is in force; the next parent epoch is no. {}, not {seq}. Numbers only \
                             go up, so every number skipped is gone.",
                            in_force.epoch,
                            in_force.epoch + 1
                        );
                    }
                    if seq < in_force.epoch
                        || (seq == in_force.epoch && in_force.sub_epoch > 0)
                        || other_list_under_it
                    {
                        anyhow::bail!(
                            "parent appointment no. {seq} is used already (epoch {}.{} is in force). Use --number {} or higher: a \
                             new parent epoch supersedes any active child sub-epoch and revokes or rotates child delegate keys.",
                            in_force.epoch,
                            in_force.sub_epoch,
                            in_force.epoch + 1
                        );
                    }
                    if !in_force.delegate_keys.is_empty() && del_list.is_empty() && !revoke_delegates {
                        eprintln!(
                            "NOTE: neither --delegate-keys nor --revoke-delegates was passed, so parent appointment no. {seq} \
                             authorizes NO child delegate keys (revoking the {} previous delegate key(s)). Pass --delegate-keys to carry over or rotate child keys.",
                            in_force.delegate_keys.len()
                        );
                    }
                    net.genesis_keys_required
                } else if has_db {
                    if in_force.epoch == 0 || in_force.delegate_keys.is_empty() {
                        anyhow::bail!(
                            "no child delegate keys are authorized in active parent epoch {} (parent genesis key(s) must first publish an appointment with --delegate-keys)",
                            in_force.epoch
                        );
                    }
                    if seq != in_force.epoch {
                        anyhow::bail!(
                            "active parent epoch is {}, so a child appointment must pass --number {} (got {seq})",
                            in_force.epoch,
                            in_force.epoch
                        );
                    }
                    if !in_force.delegate_keys.contains(&kp.pubkey_hex()) {
                        anyhow::bail!(
                            "{} is not an authorized child delegate key for active parent epoch {}",
                            kp.pubkey_hex(),
                            in_force.epoch
                        );
                    }
                    if let Some(rv) = rules_version {
                        if rv < in_force.rules_version {
                            anyhow::bail!(
                                "child appointment cannot downgrade rules_version ({rv}) below active parent epoch rules_version ({})",
                                in_force.rules_version
                            );
                        }
                    }
                    let other_child_under_it = used.iter().any(|r| {
                        matches!(
                            r,
                            bsb_mesh::council::CouncilEvent::Appoint {
                                author,
                                network,
                                epoch,
                                sub_epoch,
                                anchors: a,
                                rules_version: rv,
                                ..
                            } if in_force.delegate_keys.contains(author)
                                && network == &net.network_id
                                && *epoch == seq
                                && *sub_epoch == sub_number
                                && (a != &list || rv != &rules_version)
                        )
                    });
                    if sub_number > in_force.sub_epoch + 1 {
                        eprintln!(
                            "WARNING: child sub-epoch {}.{} is in force; the next child sub-number is {}, not {sub_number}.",
                            in_force.epoch,
                            in_force.sub_epoch,
                            in_force.sub_epoch + 1
                        );
                    }
                    if sub_number < in_force.sub_epoch || other_child_under_it {
                        anyhow::bail!(
                            "child appointment no. {seq}.{sub_number} is used already (epoch {}.{} is in force). Use --sub-number {} or higher.",
                            in_force.epoch,
                            in_force.sub_epoch,
                            in_force.sub_epoch + 1
                        );
                    }
                    in_force.delegates_required.max(1)
                } else {
                    eprintln!(
                        "NOTE: without a local database this command cannot verify active delegate_keys for parent epoch {seq}; \
                         nodes will only accept this child appointment if parent epoch {seq} is active and authorizes {}.",
                        kp.pubkey_hex()
                    );
                    1
                };
                (
                    net.network_id.clone(),
                    pow_bits.unwrap_or(net.submit_pow_bits),
                    required_sigs,
                )
            };
            if seq > 1_000_000 || sub_number > 1_000_000 {
                eprintln!(
                    "WARNING: appointment number {seq}{} is unusually high. Numbers only go up: once it \
                     is published, every later appointment needs a higher one, and the highest \
                     possible number ({}) can never be replaced.",
                    if sub_number > 0 { format!(".{sub_number}") } else { String::new() },
                    protocol::MAX_APPOINT_SEQ
                );
            }
            let payload = serde_json::to_value(protocol::CouncilAppointPayload {
                network: network_id.clone(),
                epoch: seq,
                sub_epoch: sub_number,
                seq: 0,
                anchors: list.clone(),
                rules_version,
                delegate_keys: del_list.clone(),
                delegates_required: resolved_delegates_required,
            })?;
            let ev = SignedEvent::build_and_sign(
                &kp,
                EventOrigin::Native,
                EventKind::CouncilAppoint,
                payload,
                now_unix_ms(),
                bits,
            )?;
            let json = serde_json::to_string_pretty(&ev)?;
            if let Some(p) = out {
                std::fs::write(&p, &json)?;
            } else {
                println!("{json}");
            }
            if sub_number == 0 {
                let del_note = if del_list.is_empty() {
                    if revoke_delegates {
                        " (all child delegate keys revoked)".to_string()
                    } else {
                        String::new()
                    }
                } else {
                    format!(
                        " (authorizing {}/{} child delegate key(s))",
                        resolved_delegates_required,
                        del_list.len()
                    )
                };
                eprintln!(
                    "Parent appointment no. {seq} for network {network_id}: {} anchor node(s){del_note}, signed by {}.{}",
                    list.len(),
                    ev.author,
                    if required > 1 {
                        format!(" It counts once {required} parent genesis keys have signed the exact same appointment.")
                    } else {
                        String::new()
                    }
                );
            } else {
                eprintln!(
                    "Child appointment no. {seq}.{sub_number} for network {network_id}: {} anchor node(s), signed by delegate {}.{}",
                    list.len(),
                    ev.author,
                    if required > 1 {
                        format!(" It counts once {required} authorized child delegate keys have signed the exact same appointment.")
                    } else {
                        String::new()
                    }
                );
            }
        }
        Commands::SignProfile {
            key,
            name,
            rev,
            pow_bits,
        } => {
            let kp = NodeKeyPair::load_or_create(&key)?;
            let prof = SignedDisplayProfile::build_and_sign_pubkey(
                &kp,
                &name,
                rev,
                now_unix_ms(),
                pow_bits,
            )?;
            println!("{}", serde_json::to_string_pretty(&prof)?);
        }
        Commands::Node { command } => {
            run_node_cli(command).await?;
        }
    }

    Ok(())
}

async fn run_node_cli(cmd: NodeCliCommand) -> Result<()> {
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(60))
        .build()?;
    let resolve_endpoint = |cfg_path: &PathBuf,
                            url_override: Option<String>,
                            token_override: Option<String>|
     -> Result<(String, String)> {
        let cfg = Config::load(cfg_path)?;
        let base = url_override
            .unwrap_or_else(|| state::local_connect_url_for_listen(&cfg.node.listen))
            .trim_end_matches('/')
            .to_string();
        let tok = token_override.unwrap_or_else(|| {
            let from_cfg = cfg.node.local_api_token.trim().to_string();
            if !from_cfg.is_empty() {
                from_cfg
            } else {
                let sidecar = bsb_mesh::config::local_api_token_path_for(&cfg.node.node_key_path);
                std::fs::read_to_string(&sidecar)
                    .map(|s| s.trim().to_string())
                    .unwrap_or_default()
            }
        });
        Ok((base, tok))
    };

    match cmd {
        NodeCliCommand::Submit {
            config,
            url,
            token,
            batch_json,
            video_id,
            cid,
            start_sec,
            end_sec,
            video_duration_sec,
            category,
            action_type,
            description,
            service,
        } => {
            let (base, tok) = resolve_endpoint(&config, url, token)?;
            let body: serde_json::Value = if let Some(path) = batch_json {
                let raw = std::fs::read_to_string(&path)?;
                serde_json::from_str(&raw)?
            } else {
                let Some(vid) = video_id.filter(|s| !s.is_empty()) else {
                    anyhow::bail!("--video-id is required unless --batch-json is provided");
                };
                let (Some(s), Some(e)) = (start_sec, end_sec) else {
                    anyhow::bail!("--start-sec and --end-sec are required unless --batch-json is provided");
                };
                serde_json::json!({
                    "videoID": vid,
                    "cid": cid,
                    "service": service,
                    "videoDuration": video_duration_sec,
                    "segments": [{
                        "segment": [s, e],
                        "category": category,
                        "actionType": action_type,
                        "description": description,
                    }]
                })
            };
            let mut req = client.post(format!("{base}/api/node/submitSegments")).json(&body);
            if !tok.is_empty() {
                req = req.bearer_auth(tok);
            }
            let resp = req.send().await?;
            let status = resp.status();
            let text = resp.text().await?;
            if !status.is_success() {
                anyhow::bail!("POST /api/node/submitSegments failed ({status}): {text}");
            }
            println!("{text}");
        }
        NodeCliCommand::Vote {
            config,
            url,
            token,
            uuid,
            vote_type,
            category,
        } => {
            let (base, tok) = resolve_endpoint(&config, url, token)?;
            let body = serde_json::json!({
                "UUID": uuid,
                "type": vote_type,
                "category": category,
            });
            let mut req = client.post(format!("{base}/api/node/vote")).json(&body);
            if !tok.is_empty() {
                req = req.bearer_auth(tok);
            }
            let resp = req.send().await?;
            let status = resp.status();
            let text = resp.text().await?;
            if !status.is_success() {
                anyhow::bail!("POST /api/node/vote failed ({status}): {text}");
            }
            println!("{text}");
        }
        NodeCliCommand::SetName {
            config,
            url,
            token,
            name,
            clear,
        } => {
            let (base, tok) = resolve_endpoint(&config, url, token)?;
            let desired = if clear {
                String::new()
            } else {
                name.ok_or_else(|| anyhow::anyhow!("specify --name \"...\" or --clear"))?
            };
            let body = serde_json::json!({ "name": desired });
            let mut req = client.post(format!("{base}/api/node/profile")).json(&body);
            if !tok.is_empty() {
                req = req.bearer_auth(tok);
            }
            let resp = req.send().await?;
            let status = resp.status();
            let text = resp.text().await?;
            if !status.is_success() {
                anyhow::bail!("POST /api/node/profile failed ({status}): {text}");
            }
            println!("{text}");
        }
        NodeCliCommand::SetBio { node, text, clear: _ } => {
            let body = serde_json::json!({ "kind": "bio", "text": text.unwrap_or_default() });
            let (base, tok) = resolve_endpoint(&node.config, node.url, node.token)?;
            post_node_statement(&client, &base, &tok, &body).await?;
        }
        NodeCliCommand::Announce { node, title, text, level, link, days, withdraw } => {
            let body = if withdraw {
                serde_json::json!({ "kind": "announcement", "withdraw": true })
            } else {
                serde_json::json!({
                    "kind": "announcement",
                    "level": level,
                    "title": title.unwrap_or_default(),
                    "text": text,
                    "link": link,
                    "days": days,
                })
            };
            let (base, tok) = resolve_endpoint(&node.config, node.url, node.token)?;
            post_node_statement(&client, &base, &tok, &body).await?;
        }
        NodeCliCommand::SetContact { node, address, clear: _ } => {
            let body = serde_json::json!({ "kind": "contact", "address": address.unwrap_or_default() });
            let (base, tok) = resolve_endpoint(&node.config, node.url, node.token)?;
            post_node_statement(&client, &base, &tok, &body).await?;
        }
        NodeCliCommand::SetAvatar { node, code, clear: _ } => {
            let code = code.unwrap_or_default();
            let (palette, pixels) = match code.trim().split_once('.') {
                Some(parts) => parts,
                None if code.is_empty() => ("", ""),
                None => anyhow::bail!("this is not an avatar code: make one on the page /avatar"),
            };
            let body = serde_json::json!({ "kind": "avatar", "palette": palette, "pixels": pixels });
            let (base, tok) = resolve_endpoint(&node.config, node.url, node.token)?;
            post_node_statement(&client, &base, &tok, &body).await?;
        }
        NodeCliCommand::HideProfile { node, key, undo } => {
            let body = serde_json::json!({ "kind": "hide", "key": key, "hidden": !undo });
            let (base, tok) = resolve_endpoint(&node.config, node.url, node.token)?;
            post_node_statement(&client, &base, &tok, &body).await?;
        }
        NodeCliCommand::Settle { node, dry_run } => {
            let (base, tok) = resolve_endpoint(&node.config, node.url, node.token)?;
            let mut req = client
                .post(format!("{base}/api/node/settle"))
                .json(&serde_json::json!({ "dry_run": dry_run }));
            if !tok.is_empty() {
                req = req.bearer_auth(tok);
            }
            let resp = req.send().await?;
            let status = resp.status();
            let text = resp.text().await?;
            if !status.is_success() {
                anyhow::bail!("POST /api/node/settle failed ({status}): {text}");
            }
            println!("{text}");
        }
        NodeCliCommand::Risk { node } => {
            let (base, tok) = resolve_endpoint(&node.config, node.url, node.token)?;
            let v = node_api(&client, reqwest::Method::GET, &base, &tok, "/api/node/risk", None).await?;
            let st = &v["status"];
            println!("mode: {}", st["mode"].as_str().unwrap_or("?"));
            println!(
                "newcomers in this 10 minutes: {} of {} (ordinary windows known: {})",
                st["surge_now"], st["surge_line_per_10min"], st["surge_windows_known"]
            );
            println!(
                "identities counted today: {}   addresses watched: {}",
                st["identities_counted"], st["addresses_watched"]
            );
            println!("{:<26} {:>10} {:>14}", "limit", "refused", "would refuse");
            for r in st["rules"].as_array().into_iter().flatten() {
                println!(
                    "{:<26} {:>10} {:>14}",
                    r["rule"].as_str().unwrap_or("?"),
                    r["refused"].as_u64().unwrap_or(0),
                    r["would_refuse"].as_u64().unwrap_or(0)
                );
            }
        }
        NodeCliCommand::Suspicious { node, csv } => {
            let (base, tok) = resolve_endpoint(&node.config, node.url, node.token)?;
            if csv {
                let mut req = client.get(format!("{base}/api/node/suspicious?format=csv"));
                if !tok.is_empty() {
                    req = req.bearer_auth(tok);
                }
                let resp = req.send().await?;
                let status = resp.status();
                let text = resp.text().await?;
                if !status.is_success() {
                    anyhow::bail!("GET /api/node/suspicious failed ({status}): {text}");
                }
                print!("{text}");
            } else {
                let v = node_api(&client, reqwest::Method::GET, &base, &tok, "/api/node/suspicious", None)
                    .await?;
                let list = v["suspicious"].as_array().cloned().unwrap_or_default();
                println!("{} suspicious contributor(s) by this node's records", list.len());
                for s in list {
                    println!(
                        "  {:<11} {}  {} of the newest {} voted out, {} standing{}",
                        s["subject_type"].as_str().unwrap_or("?"),
                        s["subject_id"].as_str().unwrap_or("?"),
                        s["recent_bad"],
                        s["recent"],
                        s["standing"],
                        if s["banned"].as_bool() == Some(true) { "  (banned)" } else { "" }
                    );
                }
            }
        }
        NodeCliCommand::BanList { node, file, dry_run, include_unknown } => {
            let (base, tok) = resolve_endpoint(&node.config, node.url, node.token)?;
            let text = std::fs::read_to_string(&file)
                .with_context(|| format!("reading {}", file.display()))?;
            let mut lines = text.lines();
            let header = lines.next().unwrap_or_default().to_string();
            let rows: Vec<&str> = lines.filter(|l| !l.trim().is_empty()).collect();
            if rows.is_empty() {
                anyhow::bail!("{} has no rows under its header line", file.display());
            }
            let (mut new, mut already, mut effect, mut signed) = (0u64, 0u64, 0u64, 0u64);
            let (mut unknown, mut invalid): (Vec<String>, Vec<String>) = (Vec::new(), Vec::new());
            // A long list goes in parts; a part is posted again until nothing of it is left
            // (each call signs a few: every statement costs a proof-of-work).
            for (n, part) in rows.chunks(500).enumerate() {
                let csv = format!("{header}\n{}\n", part.join("\n"));
                let mut first = true;
                loop {
                    let body = serde_json::json!({
                        "csv": csv, "dry_run": dry_run, "include_unknown": include_unknown
                    });
                    let v = node_api(&client, reqwest::Method::POST, &base, &tok, "/api/node/ban-list", Some(body))
                        .await?;
                    if first {
                        first = false;
                        new += v["list"]["new"].as_u64().unwrap_or(0);
                        already += v["list"]["already_said"].as_u64().unwrap_or(0);
                        effect += v["list"]["would_take_effect"].as_u64().unwrap_or(0);
                        for (to, key) in [(&mut unknown, "unknown"), (&mut invalid, "invalid")] {
                            for x in v["list"][key].as_array().into_iter().flatten() {
                                // (Line numbers count within a part of 500 rows.)
                                let s = x.as_str().unwrap_or_default();
                                to.push(if n == 0 { s.to_string() } else { format!("part {}: {s}", n + 1) });
                            }
                        }
                    }
                    signed += v["signed"].as_u64().unwrap_or(0);
                    let left = v["left"].as_u64().unwrap_or(0);
                    if dry_run || left == 0 {
                        break;
                    }
                    eprintln!("signed {signed}, {left} left in this part ...");
                }
            }
            println!("rows: {}", rows.len());
            println!("  to sign: {new}  (with them, {effect} take effect: more than half of the anchor nodes say so)");
            println!("  already said by this node: {already}");
            println!("  unknown to this node, left out: {}", unknown.len());
            println!("  cannot be read: {}", invalid.len());
            for x in unknown.iter().take(20) {
                println!("    unknown: {x}");
            }
            for x in invalid.iter().take(20) {
                println!("    {x}");
            }
            if dry_run {
                println!("Nothing was signed (--dry-run).");
            } else {
                println!("Signed {signed} statement(s).");
            }
        }
        NodeCliCommand::Sources { node, peer, csv } => {
            let (base, tok) = resolve_endpoint(&node.config, node.url, node.token)?;
            match peer {
                None => {
                    let v = node_api(&client, reqwest::Method::GET, &base, &tok, "/api/node/sources", None).await?;
                    let peers = v["peers"].as_array().cloned().unwrap_or_default();
                    println!("{} unpinned peer(s) brought records of authors this node did not know", peers.len());
                    for p in peers {
                        println!(
                            "  {:>7} record(s) of {:>5} author(s)  {}{}",
                            p["records"].as_u64().unwrap_or(0),
                            p["authors"].as_u64().unwrap_or(0),
                            p["peer_url"].as_str().unwrap_or("?"),
                            if p["pinned"].as_bool() == Some(true) { "  (pinned now)" } else { "" }
                        );
                    }
                }
                Some(peer) => {
                    let mut url = reqwest::Url::parse(&format!("{base}/api/node/sources"))?;
                    url.query_pairs_mut().append_pair("peer", &peer);
                    if csv {
                        url.query_pairs_mut().append_pair("format", "csv");
                    }
                    let mut req = client.get(url);
                    if !tok.is_empty() {
                        req = req.bearer_auth(tok);
                    }
                    let resp = req.send().await?;
                    let status = resp.status();
                    let text = resp.text().await?;
                    if !status.is_success() {
                        anyhow::bail!("GET /api/node/sources failed ({status}): {text}");
                    }
                    if csv {
                        print!("{text}");
                    } else {
                        let v: serde_json::Value = serde_json::from_str(&text)?;
                        let authors = v["authors"].as_array().cloned().unwrap_or_default();
                        println!("{} author(s) in what {} brought", authors.len(), peer);
                        for a in authors {
                            println!(
                                "  {:>7} record(s)  {}{}",
                                a["records"].as_u64().unwrap_or(0),
                                a["author"].as_str().unwrap_or("?"),
                                if a["banned"].as_bool() == Some(true) { "  (banned)" } else { "" }
                            );
                        }
                    }
                }
            }
        }
        NodeCliCommand::ListImpact { node, add, remove } => {
            let (base, tok) = resolve_endpoint(&node.config, node.url, node.token)?;
            let body = serde_json::json!({ "add": add, "remove": remove });
            let v = node_api(&client, reqwest::Method::POST, &base, &tok, "/api/node/list-impact", Some(body)).await?;
            let i = &v["impact"];
            println!(
                "anchor nodes: {} -> {}   needed for a statement to count: {} -> {}",
                i["anchors_now"], i["anchors_then"], i["needed_now"], i["needed_then"]
            );
            let mut any = false;
            for k in i["kinds"].as_array().into_iter().flatten() {
                let (lost, gained) = (k["lost"].as_u64().unwrap_or(0), k["gained"].as_u64().unwrap_or(0));
                if lost + gained == 0 {
                    continue;
                }
                any = true;
                println!("{}: {lost} would no longer count, {gained} would start to count", k["kind"].as_str().unwrap_or("?"));
                for (sign, key) in [("-", "lost_shown"), ("+", "gained_shown")] {
                    for x in k[key].as_array().into_iter().flatten() {
                        println!("  {sign} {}", x.as_str().unwrap_or("?"));
                    }
                }
            }
            if !any {
                println!("Nothing that counts now would change.");
            }
        }
        NodeCliCommand::Cosign { node, dry_run } => {
            let (base, tok) = resolve_endpoint(&node.config, node.url, node.token)?;
            let mut signed = 0u64;
            let mut first = true;
            loop {
                let body = serde_json::json!({ "dry_run": dry_run });
                let v = node_api(&client, reqwest::Method::POST, &base, &tok, "/api/node/cosign", Some(body))
                    .await?;
                if first {
                    first = false;
                    println!(
                        "{} statement(s) of other anchor nodes are not in force yet and wait for this node to second them",
                        v["pending"]
                    );
                    for x in v["shown"].as_array().into_iter().flatten() {
                        let s = &x["statement"];
                        println!(
                            "  {} {} {}  (asked by {} anchor node(s)){}",
                            s["action"].as_str().unwrap_or("?"),
                            s["subject_type"].as_str().unwrap_or("?"),
                            s["subject_id"].as_str().unwrap_or("?"),
                            x["anchor_nodes_asking"],
                            s["reason"].as_str().filter(|r| !r.is_empty()).map(|r| format!("  {r}")).unwrap_or_default()
                        );
                    }
                }
                signed += v["signed"].as_u64().unwrap_or(0);
                if dry_run || v["left"].as_u64().unwrap_or(0) == 0 {
                    break;
                }
            }
            if dry_run {
                println!("Nothing was signed (--dry-run).");
            } else {
                println!("Signed {signed} statement(s).");
            }
        }
    }
    Ok(())
}

/// One call of this node's local API (`/api/node/...`), answered in JSON.
async fn node_api(
    client: &reqwest::Client,
    method: reqwest::Method,
    base: &str,
    token: &str,
    path: &str,
    body: Option<serde_json::Value>,
) -> Result<serde_json::Value> {
    let mut req = client.request(method.clone(), format!("{base}{path}"));
    if let Some(b) = &body {
        req = req.json(b);
    }
    if !token.is_empty() {
        req = req.bearer_auth(token);
    }
    // Signing a part of a list takes a while.
    let resp = req.timeout(std::time::Duration::from_secs(600)).send().await?;
    let status = resp.status();
    let text = resp.text().await?;
    if !status.is_success() {
        anyhow::bail!("{method} {path} failed ({status}): {text}");
    }
    serde_json::from_str(&text).with_context(|| format!("{method} {path}: the answer is not JSON"))
}

async fn post_node_statement(
    client: &reqwest::Client,
    base: &str,
    token: &str,
    body: &serde_json::Value,
) -> Result<()> {
    let mut req = client.post(format!("{base}/api/node/statement")).json(body);
    if !token.is_empty() {
        req = req.bearer_auth(token);
    }
    let resp = req.send().await?;
    let status = resp.status();
    let text = resp.text().await?;
    if !status.is_success() {
        anyhow::bail!("POST /api/node/statement failed ({status}): {text}");
    }
    println!("{text}");
    Ok(())
}

fn print_pretty_network_status(v: &serde_json::Value, locale: Locale) {
    let sn = &v["self_node"];
    let rec = &v["reconcile"];
    let data = &v["data"];
    let sf = &v["stats_federation"];
    let sec = &v["security"];
    let peers = &v["peers"];
    let trust = &v["trust"];

    match locale {
        Locale::En => println!(
            "BSB-Mesh Network Status ({} v{})",
            sn["protocol"].as_str().unwrap_or("?"),
            sn["version"].as_str().unwrap_or("?")
        ),
        Locale::ZhCn => println!(
            "BSB-Mesh 网络状态（{} v{}）",
            sn["protocol"].as_str().unwrap_or("?"),
            sn["version"].as_str().unwrap_or("?")
        ),
    }
    println!("==============================================================");
    println!(
        "{}: {}",
        locale.pick("Node Pubkey  ", "节点公钥     "),
        sn["node_pubkey"].as_str().unwrap_or("?")
    );
    if let Some(name) = sn["node_name"].as_str().filter(|s| !s.is_empty()) {
        println!("{}: {name}", locale.pick("Node Name    ", "节点名称     "));
    }
    println!(
        "{}: {}",
        locale.pick("Genesis Hash ", "创世指纹     "),
        sn["genesis_hash"].as_str().unwrap_or("?")
    );
    println!(
        "{}: {}",
        locale.pick("Network ID   ", "网络 ID      "),
        sn["network_id"].as_str().unwrap_or("?")
    );
    if let Some(enabled) = sn["enabled_services"].as_array() {
        let en: Vec<&str> = enabled.iter().filter_map(|x| x.as_str()).collect();
        let sup: Vec<&str> = sn["supported_services"]
            .as_array()
            .map(|a| a.iter().filter_map(|x| x.as_str()).collect())
            .unwrap_or_default();
        match locale {
            Locale::En => println!(
                "Sites        : enabled=[{}] | supported=[{}]",
                en.join(", "),
                sup.join(", ")
            ),
            Locale::ZhCn => println!(
                "托管站点     : 已启用=[{}] | 支持=[{}]",
                en.join(", "),
                sup.join(", ")
            ),
        }
    }
    println!(
        "{}: {}",
        locale.pick("Events XOR   ", "事件集合根   "),
        rec["root_xor_hash"].as_str().unwrap_or("?")
    );
    if let Some(g) = rec["global_root_xor"].as_str().filter(|s| !s.is_empty()) {
        println!("{}: {g}", locale.pick("Global XOR   ", "全局事件根   "));
    }
    if let Some(map) = rec["site_roots_xor"].as_object() {
        for (site, root) in map {
            match locale {
                Locale::En => println!("Site XOR [{site}]: {}", root.as_str().unwrap_or("?")),
                Locale::ZhCn => println!("站点根 [{site}] : {}", root.as_str().unwrap_or("?")),
            }
        }
    }
    println!(
        "{}: {}",
        locale.pick("Stats Root   ", "统计集合根   "),
        sf["stats_root_hash"].as_str().unwrap_or("?")
    );
    if let Some(map) = sf["site_stats_roots"].as_object() {
        for (site, root) in map {
            match locale {
                Locale::En => println!("Stats [{site}]   : {}", root.as_str().unwrap_or("?")),
                Locale::ZhCn => println!("站点统计 [{site}]: {}", root.as_str().unwrap_or("?")),
            }
        }
    }
    println!(
        "{}: {}",
        locale.pick("Nodes Root   ", "节点普查根   "),
        sf["nodes_root_hash"].as_str().unwrap_or("?")
    );
    println!(
        "{}: {}",
        locale.pick("Profiles Root", "显示名称根   "),
        sf["profiles_root_hash"].as_str().unwrap_or("?")
    );
    if let Some(pn) = trust.get("promotion_notice").filter(|x| !x.is_null()) {
        let missing: Vec<&str> = pn["missing_configured_services"]
            .as_array()
            .map(|a| a.iter().filter_map(|x| x.as_str()).collect())
            .unwrap_or_default();
        match locale {
            Locale::En => println!(
                "PROMOTION    : WARNING proposed as anchor (resolution={} status={}) -> auto-backfilling missing site(s): [{}]",
                pn["resolution_id"].as_str().unwrap_or("?"),
                pn["status"].as_str().unwrap_or("?"),
                missing.join(", "),
            ),
            Locale::ZhCn => println!(
                "晋升提示     : 警告：本节点已被提名为锚点节点（决议={} 状态={}）-> 正在自动补全缺失站点：[{}]",
                pn["resolution_id"].as_str().unwrap_or("?"),
                pn["status"].as_str().unwrap_or("?"),
                missing.join(", "),
            ),
        }
    }
    match locale {
        Locale::En => println!(
            "Uptime       : {}s | latest_seq={} | buckets={}/{}",
            sn["uptime_secs"].as_u64().unwrap_or(0),
            sn["latest_seq"].as_u64().unwrap_or(0),
            rec["non_empty_buckets"].as_u64().unwrap_or(0),
            rec["total_buckets"].as_u64().unwrap_or(65536),
        ),
        Locale::ZhCn => println!(
            "运行状态     : 已运行={}s | 最新序号={} | 非空桶={}/{}",
            sn["uptime_secs"].as_u64().unwrap_or(0),
            sn["latest_seq"].as_u64().unwrap_or(0),
            rec["non_empty_buckets"].as_u64().unwrap_or(0),
            rec["total_buckets"].as_u64().unwrap_or(65536),
        ),
    }
    let saved_mins = sf["total_saved_ms"].as_u64().unwrap_or(0) as f64 / 60_000.0;
    match locale {
        Locale::En => {
            println!(
                "Data         : segments={} (genesis={}, federated={}, hidden={}) | videos={} | contributors={}",
                data["visible_segments"].as_u64().unwrap_or(0),
                data["genesis_segments"].as_u64().unwrap_or(0),
                data["federated_segments"].as_u64().unwrap_or(0),
                data["hidden_segments"].as_u64().unwrap_or(0),
                data["unique_videos"].as_u64().unwrap_or(0),
                sf["total_contributors"].as_u64().unwrap_or(0),
            );
            println!(
                "Stats CRDT   : skips={} (local={}, federated={}) | saved={:.2}m | nodes={} | rollups={} (acc={} dup={} rej={} eq={})",
                sf["total_skips"].as_u64().unwrap_or(0),
                sf["local_skips"].as_u64().unwrap_or(0),
                sf["federated_skips"].as_u64().unwrap_or(0),
                saved_mins,
                sf["reporting_nodes"].as_u64().unwrap_or(0),
                sf["total_rollups"].as_u64().unwrap_or(0),
                sf["rollups_accepted"].as_u64().unwrap_or(0),
                sf["rollups_duplicates"].as_u64().unwrap_or(0),
                sf["rollups_rejected"].as_u64().unwrap_or(0),
                sf["rollups_equivocations_detected"].as_u64().unwrap_or(0),
            );
            println!(
                "Node Census  : active_today={} lifetime={} reporting_anchors={} rollups={} | profiles={}",
                sf["today_active_nodes"].as_u64().unwrap_or(0),
                sf["lifetime_verified_nodes"].as_u64().unwrap_or(0),
                sf["census_reporting_anchors"].as_u64().unwrap_or(0),
                sf["census_total_rollups"].as_u64().unwrap_or(0),
                sf["total_profiles"].as_u64().unwrap_or(0),
            );
            println!(
                "Security     : events(acc={} dup={} rej={}: sig={} pow={} ban={} fut={} quota={}) | views_dedup={} | adaptive_pow={}",
                sec["ingress_accepted"].as_u64().unwrap_or(0),
                sec["ingress_duplicates"].as_u64().unwrap_or(0),
                sec["ingress_rejected"].as_u64().unwrap_or(0),
                sec["rejected_bad_sig"].as_u64().unwrap_or(0),
                sec["rejected_low_pow"].as_u64().unwrap_or(0),
                sec["rejected_banned_author"].as_u64().unwrap_or(0),
                sec["rejected_future_skew"].as_u64().unwrap_or(0),
                sec["rejected_quota"].as_u64().unwrap_or(0),
                sf["views_deduped_or_limited"].as_u64().unwrap_or(0),
                sec["adaptive_pow_active"].as_bool().unwrap_or(false),
            );
        }
        Locale::ZhCn => {
            println!(
                "数据规模     : 可见片段={}（创世={}, 联邦={}, 隐藏={}）| 视频数={} | 贡献者={}",
                data["visible_segments"].as_u64().unwrap_or(0),
                data["genesis_segments"].as_u64().unwrap_or(0),
                data["federated_segments"].as_u64().unwrap_or(0),
                data["hidden_segments"].as_u64().unwrap_or(0),
                data["unique_videos"].as_u64().unwrap_or(0),
                sf["total_contributors"].as_u64().unwrap_or(0),
            );
            println!(
                "统计联邦     : 跳过={}（本地={}, 联邦={}）| 节省={:.2}分钟 | 上报节点={} | 汇总={}（收={} 重={} 拒={} 双花={}）",
                sf["total_skips"].as_u64().unwrap_or(0),
                sf["local_skips"].as_u64().unwrap_or(0),
                sf["federated_skips"].as_u64().unwrap_or(0),
                saved_mins,
                sf["reporting_nodes"].as_u64().unwrap_or(0),
                sf["total_rollups"].as_u64().unwrap_or(0),
                sf["rollups_accepted"].as_u64().unwrap_or(0),
                sf["rollups_duplicates"].as_u64().unwrap_or(0),
                sf["rollups_rejected"].as_u64().unwrap_or(0),
                sf["rollups_equivocations_detected"].as_u64().unwrap_or(0),
            );
            println!(
                "节点普查     : 今日活跃={} 历史累计={} 上报锚点={} 普查汇总={} | 显示名称={}",
                sf["today_active_nodes"].as_u64().unwrap_or(0),
                sf["lifetime_verified_nodes"].as_u64().unwrap_or(0),
                sf["census_reporting_anchors"].as_u64().unwrap_or(0),
                sf["census_total_rollups"].as_u64().unwrap_or(0),
                sf["total_profiles"].as_u64().unwrap_or(0),
            );
            println!(
                "安全防护     : 事件(收={} 重={} 拒={}: 验签={} PoW={} 封禁={} 时间={} 配额={}) | 跳过限流/去重={} | 自适应PoW={}",
                sec["ingress_accepted"].as_u64().unwrap_or(0),
                sec["ingress_duplicates"].as_u64().unwrap_or(0),
                sec["ingress_rejected"].as_u64().unwrap_or(0),
                sec["rejected_bad_sig"].as_u64().unwrap_or(0),
                sec["rejected_low_pow"].as_u64().unwrap_or(0),
                sec["rejected_banned_author"].as_u64().unwrap_or(0),
                sec["rejected_future_skew"].as_u64().unwrap_or(0),
                sec["rejected_quota"].as_u64().unwrap_or(0),
                sf["views_deduped_or_limited"].as_u64().unwrap_or(0),
                sec["adaptive_pow_active"].as_bool().unwrap_or(false),
            );
        }
    }
    let app_seq = trust["appointment_seq"].as_u64().unwrap_or(0);
    let app_sub = trust["appointment_sub_seq"].as_u64().unwrap_or(0);
    let app_str = if app_sub > 0 {
        format!("{app_seq}.{app_sub}")
    } else {
        app_seq.to_string()
    };
    match locale {
        Locale::En => {
            println!(
                "Authority    : established={} alarms={} anchor_nodes={} (appointment no. {}, steps={}) banned_pk={} banned_legacy={} hidden_seg={} | this node is {}an anchor node, its bridge's users {}count in full",
                trust["established"].as_bool().unwrap_or(false),
                trust["council_alarms"].as_u64().unwrap_or(0),
                trust["anchor_nodes"].as_array().map(|a| a.len()).unwrap_or(0),
                app_str,
                trust["council_steps"].as_u64().unwrap_or(0),
                trust["banned_pubkeys"].as_u64().unwrap_or(0),
                trust["banned_legacy_users"].as_u64().unwrap_or(0),
                trust["hidden_segments"].as_u64().unwrap_or(0),
                if trust["self_is_anchor"].as_bool().unwrap_or(false) { "" } else { "not " },
                if trust["bridge_counts_in_full"].as_bool().unwrap_or(false) { "" } else { "do not " },
            );
            println!(
                "\nPeers        : total={} healthy={} degraded={} quarantined={} (pinned={}, discovered={})",
                peers["total"].as_u64().unwrap_or(0),
                peers["healthy"].as_u64().unwrap_or(0),
                peers["degraded"].as_u64().unwrap_or(0),
                peers["quarantined"].as_u64().unwrap_or(0),
                peers["pinned"].as_u64().unwrap_or(0),
                peers["discovered"].as_u64().unwrap_or(0),
            );
        }
        Locale::ZhCn => {
            println!(
                "权威与信任   : 已建立={} 告警={} 锚点节点={}（任命编号 {}，议会步数={}）封禁公钥={} 封禁旧用户={} 隐藏片段={} | 本节点{}锚点节点，绑定桥用户{}",
                trust["established"].as_bool().unwrap_or(false),
                trust["council_alarms"].as_u64().unwrap_or(0),
                trust["anchor_nodes"].as_array().map(|a| a.len()).unwrap_or(0),
                app_str,
                trust["council_steps"].as_u64().unwrap_or(0),
                trust["banned_pubkeys"].as_u64().unwrap_or(0),
                trust["banned_legacy_users"].as_u64().unwrap_or(0),
                trust["hidden_segments"].as_u64().unwrap_or(0),
                if trust["self_is_anchor"].as_bool().unwrap_or(false) { "是" } else { "不是" },
                if trust["bridge_counts_in_full"].as_bool().unwrap_or(false) { "全权计票" } else { "未获全权计票" },
            );
            println!(
                "\n对等节点     : 总计={} 健康={} 降级={} 隔离={}（固定={}, 发现={}）",
                peers["total"].as_u64().unwrap_or(0),
                peers["healthy"].as_u64().unwrap_or(0),
                peers["degraded"].as_u64().unwrap_or(0),
                peers["quarantined"].as_u64().unwrap_or(0),
                peers["pinned"].as_u64().unwrap_or(0),
                peers["discovered"].as_u64().unwrap_or(0),
            );
        }
    }
    if let Some(list) = peers["list"].as_array() {
        for p in list {
            let rtt = p["rtt_ms"]
                .as_u64()
                .map(|m| format!("{m}ms"))
                .unwrap_or_else(|| "-".into());
            let name_tag = p["node_name"]
                .as_str()
                .filter(|s| !s.is_empty())
                .map(|n| format!(" ({n})"))
                .unwrap_or_default();
            println!(
                "  - {:36} [{:11}] rtt={:<6} lag={:<4} events={} fail={}/bad={}{}",
                p["url"].as_str().unwrap_or("?"),
                p["state"].as_str().unwrap_or("?"),
                rtt,
                p["lag_events"].as_u64().unwrap_or(0),
                p["remote_event_count"].as_u64().unwrap_or(0),
                p["fail_count"].as_u64().unwrap_or(0),
                p["bad_score"].as_u64().unwrap_or(0),
                name_tag,
            );
        }
    }
}

fn skip_preflight_requested(flag: bool) -> bool {
    flag || std::env::var("BSB_SKIP_PREFLIGHT").ok().as_deref() == Some("1")
}

async fn run_join_preflight_gate(
    target: &onboarding::JoinTarget,
    builtin: Option<bsb_mesh::network::NetworkFile>,
    data_dir: &std::path::Path,
    config_path: &std::path::Path,
    overrides: &onboarding::NodeOverrides,
    skip_preflight: bool,
) -> Result<()> {
    if skip_preflight_requested(skip_preflight) {
        return Ok(());
    }
    let (net_file, _) = onboarding::resolve_join_network_file(target, builtin)?;
    let existing_cfg = config_path
        .exists()
        .then(|| Config::load(config_path).ok())
        .flatten();

    let mut peers = net_file.bootstrap_peers.clone();
    if let Some(ref existing) = existing_cfg {
        for p in &existing.federation.pinned_peers {
            if !peers.iter().any(|x| x.eq_ignore_ascii_case(p)) {
                peers.push(p.clone());
            }
        }
    }
    for p in &overrides.extra_peers {
        let trimmed = p.trim();
        if !trimmed.is_empty() && !peers.iter().any(|x| x.eq_ignore_ascii_case(trimmed)) {
            peers.push(trimmed.to_string());
        }
    }

    let db_path = existing_cfg
        .as_ref()
        .map(|c| c.node.db_path.clone())
        .unwrap_or_else(|| data_dir.join("bsb-mesh.db"));

    let selected_services = overrides.services.clone().unwrap_or_else(|| {
        existing_cfg
            .as_ref()
            .map(|c| c.node.enabled_services.clone())
            .unwrap_or_else(|| vec![bsb_mesh::sites::DEFAULT_SITE.to_string()])
    });
    let hdd_index = overrides
        .hdd_index
        .or_else(|| existing_cfg.as_ref().map(|c| c.storage.hdd_covering_index))
        .unwrap_or(false);
    let cache_mb = overrides
        .cache_mb
        .or_else(|| existing_cfg.as_ref().map(|c| c.bsb_api.segment_cache_mb))
        .unwrap_or(0);

    let node_key_path = existing_cfg
        .as_ref()
        .map(|c| c.node.node_key_path.clone())
        .unwrap_or_else(|| data_dir.join("node.key"));
    let is_seed = node_key_path
        .exists()
        .then(|| NodeKeyPair::load(&node_key_path).ok())
        .flatten()
        .is_some_and(|kp| {
            let pk = kp.pubkey_hex();
            net_file
                .network
                .seed_keys
                .iter()
                .any(|s| s.eq_ignore_ascii_case(&pk))
        });

    let reject_private = matches!(target, onboarding::JoinTarget::BuiltinMainnet)
        && overrides.extra_peers.is_empty()
        && existing_cfg
            .as_ref()
            .map(|c| c.federation.reject_private_peers)
            .unwrap_or(true);

    let probe = preflight::probe_network_footprint(&net_file.network, &peers, reject_private).await;
    let host = preflight::detect_host_specs(data_dir, &db_path);
    let report = preflight::evaluate_preflight(
        &host,
        &probe,
        &selected_services,
        is_seed,
        hdd_index,
        cache_mb,
    );
    eprintln!("{}", report.format_pretty());
    if report.verdict == preflight::PreflightVerdict::Fail {
        anyhow::bail!(
            "preflight hardware check failed (no files were modified). Adjust options or pass `--skip-preflight` (or `BSB_SKIP_PREFLIGHT=1`) to override."
        );
    }
    Ok(())
}

async fn run_server(cfg: Config) -> Result<()> {
    let addr: SocketAddr = cfg.node.listen.parse()?;
    let state = AppState::build(cfg)?;
    state.audit.set_stdout_enabled(true);
    info!(
        "Starting bsb-mesh node pubkey={} bridge={} on http://{}",
        state.node_kp.pubkey_hex(),
        state.bridge_kp.pubkey_hex(),
        addr
    );
    federation::spawn_background_loops(state.clone());

    let router = api::build_router(state.clone());
    let listener = bsb_mesh::state::bind_tcp_listener(addr)
        .map_err(|e| anyhow::anyhow!("cannot listen on {addr}: {e}"))?;
    let (stopping, stop_seen) = tokio::sync::oneshot::channel::<()>();
    let server = axum::serve(
        listener,
        router.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async move {
        shutdown_signal().await;
        let _ = stopping.send(());
    });
    // A statistics query on a slow disk can run for minutes. Requests get a moment to finish; what
    // only reads after that is left behind, and a supervisor never has to kill the process.
    tokio::select! {
        res = server => res?,
        _ = async {
            let _ = stop_seen.await;
            tokio::time::sleep(STOP_GRACE).await;
        } => info!("stopping without waiting for the requests still running"),
    }

    // The writer may be in the middle of something long (the first statistics of a new index on a
    // slow disk). Both databases undo an unfinished write by themselves at the next start.
    let finish = async {
        state.flush_view_buffer().await;
        state.db.close_writer().await;
    };
    if tokio::time::timeout(FINISH_LIMIT, finish).await.is_ok() {
        info!("bsb-mesh stopped cleanly");
    } else {
        tracing::warn!("stopped while a long write was still running; it will be undone at the next start");
    }
    // (Returning would wait for every read still running on a blocking thread.)
    std::process::exit(0);
}

/// How long requests may still run after the signal to stop.
const STOP_GRACE: std::time::Duration = std::time::Duration::from_secs(5);
/// How long the last writes may take after that.
const FINISH_LIMIT: std::time::Duration = std::time::Duration::from_secs(15);

fn print_join_init_summary(outcome: &onboarding::JoinOutcome, locale: Locale) {
    let verb = if outcome.created_config {
        locale.pick("Initialized", "已初始化")
    } else if outcome.updated_config {
        locale.pick("Updated", "已更新")
    } else {
        locale.pick("Verified existing", "已校验现有")
    };
    println!(
        "{verb}{}: {}",
        locale.pick(" config", "配置"),
        outcome.config_path.display()
    );
    println!("  node_pubkey      = {}", outcome.node_pubkey);
    println!("  bridge_pubkey    = {}", outcome.bridge_pubkey);
    if !outcome.cfg.node.name.is_empty() {
        println!("  node_name        = {}", outcome.cfg.node.name);
    }
    println!(
        "  enabled_services = [{}]",
        outcome.cfg.node.enabled_services.join(", ")
    );
    let name_tag = if outcome.network_file.name.is_empty() {
        String::new()
    } else {
        format!(" \"{}\"", outcome.network_file.name)
    };
    match locale {
        Locale::En => println!("\nThis node joins {}{name_tag}.", outcome.network_desc),
        Locale::ZhCn => println!("\n本节点将加入 {}{name_tag}。", outcome.network_desc),
    }
    if let Some(net_id) = &outcome.network_id {
        println!("  network id       = {net_id}");
    } else {
        match locale {
            Locale::En => println!(
                "The network file does not pin its genesis data; the network id follows from\n\
                 what you import (`bsb-mesh network` prints it)."
            ),
            Locale::ZhCn => println!(
                "该网络文件未固定创世指纹；network id 将由导入的创世数据决定（可运行 `bsb-mesh network` 查看）。"
            ),
        }
    }

    let has_pinned_genesis = !outcome.network_file.network.genesis_hash.trim().is_empty()
        || !outcome.network_file.network.genesis_hashes.is_empty();
    let has_peers = !outcome.cfg.federation.pinned_peers.is_empty();

    if has_pinned_genesis && has_peers {
        match locale {
            Locale::En => println!(
                "\nZero-touch P2P genesis bootstrap is ready! Simply start the node and missing\n\
                 pinned genesis data for [{}] will download and SHA-256 verify automatically:\n  \
                 bsb-mesh serve --config {}\n  \
                 (or install & enable a background Linux systemd service: sudo bsb-mesh join)",
                outcome.cfg.node.enabled_services.join(", "),
                outcome.config_path.display()
            ),
            Locale::ZhCn => println!(
                "\n零配置 P2P 创世自动引导已就绪！直接启动节点，缺失的 [{}] 固定创世数据将自动下载并做 SHA-256 校验：\n  \
                 bsb-mesh serve --config {}\n  \
                 （或直接安装并启用 Linux systemd 后台服务：sudo bsb-mesh join）",
                outcome.cfg.node.enabled_services.join(", "),
                outcome.config_path.display()
            ),
        }
        if !outcome.network_file.genesis_data.is_empty() {
            println!(
                "  ({}: {})",
                locale.pick("optional offline snapshot", "可选离线快照来源"),
                outcome.network_file.genesis_data
            );
        }
    } else if has_pinned_genesis {
        if !outcome.network_file.network.genesis_hashes.is_empty() {
            println!(
                "{}",
                locale.pick(
                    "Next, import the genesis snapshot(s) for each site this node hosts:",
                    "接下来，请为本节点托管的每个站点导入创世快照：",
                )
            );
            for site in &outcome.cfg.node.enabled_services {
                if outcome.network_file.network.genesis_hashes.contains_key(site) {
                    println!(
                        "  bsb-mesh import-genesis --config {} --service {} /path/to/{}-genesis",
                        outcome.config_path.display(),
                        site,
                        site.to_ascii_lowercase()
                    );
                }
            }
        } else {
            match locale {
                Locale::En => println!(
                    "Next, import the network's genesis data; a file with another fingerprint is refused:\n  \
                     bsb-mesh import-genesis --config {} /path/to/database.zip",
                    outcome.config_path.display()
                ),
                Locale::ZhCn => println!(
                    "接下来，请导入该网络的创世数据（指纹不符的文件会被拒绝）：\n  \
                     bsb-mesh import-genesis --config {} /path/to/database.zip",
                    outcome.config_path.display()
                ),
            }
        }
        if !outcome.network_file.genesis_data.is_empty() {
            println!(
                "  ({}: {})",
                locale.pick("where to get it", "获取地址"),
                outcome.network_file.genesis_data
            );
        }
        println!(
            "{}",
            locale.pick(
                "The network file names no bootstrap peer: add one under [federation] pinned_peers (or pass --peer URL).",
                "该网络文件未指定引导节点：请在 [federation] pinned_peers 中添加（或传入 --peer URL）。",
            )
        );
    } else if !has_peers {
        println!(
            "{}",
            locale.pick(
                "The network file names no node to connect to: add one under [federation] pinned_peers (or pass --peer URL).",
                "该网络文件未指定要连接的节点：请在 [federation] pinned_peers 中添加（或传入 --peer URL）。",
            )
        );
    }

    println!(
        "{}",
        locale.pick(
            "To start a network of your own instead, run `bsb-mesh init --new-network`.",
            "若要启动您自己的独立网络，请运行 `bsb-mesh init --new-network`。",
        )
    );
}

fn print_systemd_install_summary(
    outcome: &onboarding::SystemdInstallOutcome,
    locale: Locale,
) -> anyhow::Result<()> {
    let action = if outcome.restarted_existing {
        locale.pick("restarted", "重启")
    } else {
        locale.pick("started", "启动")
    };
    let name_tag = if outcome.join.network_file.name.is_empty() {
        String::new()
    } else {
        format!(" \"{}\"", outcome.join.network_file.name)
    };
    match locale {
        Locale::En => println!(
            "Enabled and {action} systemd service '{}.service' for {}{name_tag}.",
            outcome.service_name, outcome.join.network_desc
        ),
        Locale::ZhCn => println!(
            "已启用并{action} systemd 服务 '{}.service'（网络：{}{name_tag}）。",
            outcome.service_name, outcome.join.network_desc
        ),
    }
    println!("  binary           = {}", outcome.install_bin.display());
    println!("  config           = {}", outcome.join.config_path.display());
    println!("  data_dir         = {}", outcome.join.data_dir.display());
    println!("  unit_file        = {}", outcome.unit_path.display());
    println!("  service_user     = {}:{}", outcome.service_user, outcome.service_group);
    println!("  listen           = {}", outcome.join.cfg.node.listen);
    println!("  node_pubkey      = {}", outcome.join.node_pubkey);
    println!("  bridge_pubkey    = {}", outcome.join.bridge_pubkey);
    if !outcome.join.cfg.node.name.is_empty() {
        println!("  node_name        = {}", outcome.join.cfg.node.name);
    }
    if let Some(net_id) = &outcome.join.network_id {
        println!("  network_id       = {net_id}");
    }
    println!(
        "  enabled_services = [{}]",
        outcome.join.cfg.node.enabled_services.join(", ")
    );
    if let Some(old) = &outcome.old_unit {
        println!("  old_unit_file    = {}", old.display());
    }
    if let Some(log) = &outcome.ended_at_once {
        match locale {
            Locale::En => anyhow::bail!("the service is installed, but the node ended right after its start:\n{log}"),
            Locale::ZhCn => anyhow::bail!("服务已装好，但节点启动后马上就退出了：\n{log}"),
        }
    }
    let local_url = state::local_connect_url_for_listen(&outcome.join.cfg.node.listen);
    match locale {
        Locale::En => println!(
            "\nThe node is now running in the background — you may safely close this terminal.\n\
             Missing pinned genesis data will download, SHA-256 verify, and index automatically over P2P.\n\
             Useful commands:\n  \
               journalctl -u {} -f\n  \
               {} status --url {}\n  \
               sudo {} uninstall-service --service-name {}",
            outcome.service_name,
            outcome.install_bin.display(),
            local_url,
            outcome.install_bin.display(),
            outcome.service_name
        ),
        Locale::ZhCn => println!(
            "\n节点已在后台运行——您现在可以安全关闭终端。\n\
             缺失的固定创世数据将通过 P2P 自动下载、SHA-256 校验并构建索引。\n\
             常用运维命令：\n  \
               journalctl -u {} -f\n  \
               {} status --url {}\n  \
               sudo {} uninstall-service --service-name {}",
            outcome.service_name,
            outcome.install_bin.display(),
            local_url,
            outcome.install_bin.display(),
            outcome.service_name
        ),
    }
    Ok(())
}

fn set_arg_help(cmd: clap::Command, id: &str, help: &'static str) -> clap::Command {
    if cmd.get_arguments().any(|a| a.get_id().as_str() == id) {
        cmd.mut_arg(id, |a| a.help(help))
    } else {
        cmd
    }
}

fn localize_sub(
    cmd: clap::Command,
    name: &str,
    f: impl FnOnce(clap::Command) -> clap::Command,
) -> clap::Command {
    if cmd.get_subcommands().any(|s| s.get_name() == name) {
        cmd.mut_subcommand(name, f)
    } else {
        cmd
    }
}

fn localize_setup_args(cmd: clap::Command) -> clap::Command {
    let cmd = set_arg_help(cmd, "name", "可选的节点显示名称（[node] name，1..=64 字符）");
    let cmd = set_arg_help(
        cmd,
        "services",
        "此社区节点托管的视频站点（逗号分隔：Bilibili、YouTube 或 all）",
    );
    let cmd = set_arg_help(
        cmd,
        "public_url",
        "可选的对外公开 HTTPS 基础地址，用于通告给联邦对等节点（[node] public_url）",
    );
    let cmd = set_arg_help(
        cmd,
        "extra_peers",
        "追加到 [federation] pinned_peers 的额外引导对等节点 URL",
    );
    let cmd = set_arg_help(
        cmd,
        "cache_mb",
        "可选的进程内 LRU 响应缓存大小，单位 MiB（[bsb_api] segment_cache_mb）",
    );
    let cmd = set_arg_help(
        cmd,
        "hdd_index",
        "为机械硬盘（HDD）启用/关闭覆盖部分索引（[storage] hdd_covering_index）",
    );
    set_arg_help(
        cmd,
        "skip_preflight",
        "跳过入网前网络数据量预估与本机硬件安全检查",
    )
}

fn localize_clap_command(cmd: clap::Command, locale: Locale) -> clap::Command {
    if locale != Locale::ZhCn {
        return cmd;
    }
    let cmd = cmd.about("去中心化联邦 SponsorBlock 兼容节点（内置 Bilibili / YouTube 多站点）");
    let cmd = set_arg_help(
        cmd,
        "lang",
        "界面语言（en 或 zh-CN；优先级高于 BSB_LANG 与系统 LANG）",
    );

    let cmd = localize_sub(cmd, "tui", |s| {
        let s = s.about("启动全屏交互式终端 TUI 控制台（部署向导与实时监控）；交互式终端无参数运行 bsb-mesh 时也会自动进入");
        let s = set_arg_help(s, "config", "可选的 config.toml 路径（留空则自动探测）");
        let s = set_arg_help(s, "url", "可选的节点 HTTP 基础地址覆盖（例如 http://127.0.0.1:9876）");
        set_arg_help(s, "demo", "用编出来的节点体验界面：不联网、不读配置、不改动任何东西")
    });

    let cmd = localize_sub(cmd, "preflight", |s| {
        let s = s.about("入网前探测目标网络数据量，并评估本机磁盘、内存与 CPU 是否足以承载创世快照");
        let s = set_arg_help(s, "mainnet", "显式检查内置主网（networks/mainnet.toml）");
        let s = set_arg_help(s, "network_file", "按指定网络定义 TOML 文件进行预检");
        let s = set_arg_help(s, "config", "现有配置文件路径（用于读取默认数据目录、站点范围与固定对等节点）");
        let s = set_arg_help(s, "data_dir", "待测量可用磁盘空间的目标数据目录（默认 ./data）");
        let s = set_arg_help(s, "json", "输出机器可读 JSON 报告而非格式化文本摘要");
        localize_setup_args(s)
    });

    let cmd = localize_sub(cmd, "join", |s| {
        let s = s.about("一键加入主网（或 --network-file）并安装/启动节点；Linux systemd 下默认后台运行（可直接关闭终端），传 --foreground 在前台运行");
        let s = set_arg_help(s, "mainnet", "显式加入内置主网（networks/mainnet.toml）");
        let s = set_arg_help(s, "network_file", "加入指定 TOML 网络文件描述的网络，而非内置主网");
        let s = set_arg_help(s, "config", "配置文件路径（systemd 默认 /etc/bsb-mesh/config.toml，--foreground 默认 config.toml）");
        let s = set_arg_help(s, "data_dir", "数据库与密钥数据目录（systemd 默认 /var/lib/bsb-mesh，--foreground 默认 ./data）");
        let s = set_arg_help(s, "listen", "HTTP 监听地址（例如 127.0.0.1:9876、0.0.0.0:9876、[::]:9876）");
        let s = set_arg_help(s, "force_config", "若现有配置文件属于其他网络，强制覆盖其 [network] 配置段");
        let s = set_arg_help(s, "foreground", "直接在当前终端前台运行，而不安装 systemd 后台服务");
        let s = set_arg_help(s, "print_unit", "校验参数并打印生成的 systemd .service 单元预览（无需 root、不改磁盘）");
        let s = set_arg_help(s, "service_name", "systemd 服务名（默认 bsb-mesh）");
        let s = set_arg_help(s, "service_user", "运行 systemd 服务的 Linux 系统用户（默认 bsb-mesh）");
        let s = set_arg_help(s, "install_bin", "systemd 单元引用的目标二进制路径（默认 /usr/local/bin/bsb-mesh）");
        localize_setup_args(s)
    });

    let cmd = localize_sub(cmd, "uninstall-service", |s| {
        let s = s.about("停止、禁用并移除已安装的 Linux systemd 服务单元（默认保留密钥与数据库）");
        let s = set_arg_help(s, "service_name", "systemd 服务名（默认 bsb-mesh）");
        let s = set_arg_help(s, "install_bin", "传 --remove-bin 时待删除的已安装二进制路径");
        let s = set_arg_help(s, "remove_bin", "同时删除已安装的二进制文件（--install-bin）");
        let s = set_arg_help(s, "purge_data", "同时删除 --config 与 --data-dir（警告：将删除节点密钥与数据库）");
        let s = set_arg_help(s, "config", "传 --purge-data 时待删除的配置文件路径");
        set_arg_help(s, "data_dir", "传 --purge-data 时待删除的数据目录")
    });

    let cmd = localize_sub(cmd, "init", |s| {
        let s = s.about("初始化 config.toml 与混合 Ed25519 + ML-DSA 节点/桥接密钥；默认加入内置主网，传 --enable 可同时安装并启动 systemd 服务");
        let s = set_arg_help(s, "config", "配置文件路径（默认 config.toml；传 --enable 时默认 /etc/bsb-mesh/config.toml）");
        let s = set_arg_help(s, "listen", "HTTP 监听地址（默认 127.0.0.1:9876）");
        let s = set_arg_help(s, "data_dir", "数据库与密钥目录（默认 ./data；传 --enable 时默认 /var/lib/bsb-mesh）");
        let s = set_arg_help(s, "mainnet", "显式要求加入内置主网（networks/mainnet.toml）");
        let s = set_arg_help(s, "network_file", "加入指定网络文件描述的网络（格式同 networks/mainnet.toml）");
        let s = set_arg_help(s, "new_network", "启动一个全新的独立网络：本节点为起始锚点节点并生成创世密钥");
        let s = set_arg_help(s, "genesis_key", "配合 --new-network：指定离线生成的创世密钥 ID（多个以逗号分隔）");
        let s = set_arg_help(s, "genesis_keys_required", "多个 --genesis-key 时，签署任命所需的 M-of-N 门限");
        let s = set_arg_help(s, "enable", "同时安装并启用 Linux systemd 后台服务（systemctl enable --now）");
        let s = set_arg_help(s, "force_config", "若现有配置文件属于其他网络，强制覆盖其 [network] 配置段");
        localize_setup_args(s)
    });

    let cmd = localize_sub(cmd, "import-genesis", |s| {
        let s = s.about("导入官方 SponsorBlock/BSB database.zip 或解压后的 CSV 目录作为创世数据；指纹不符将拒绝");
        let s = set_arg_help(s, "config", "配置文件路径（默认 config.toml）");
        let s = set_arg_help(s, "zip_path", "database.zip 或包含 sponsorTimes.csv 的目录路径");
        let s = set_arg_help(s, "expect", "期望的创世快照指纹（默认取配置中固定的指纹）");
        set_arg_help(s, "service", "目标站点范围（默认 Bilibili）")
    });

    let cmd = localize_sub(cmd, "verify-genesis", |s| {
        let s = s.about("重新计算数据库中创世数据的指纹，并与已存储值及配置固定值比对");
        let s = set_arg_help(s, "config", "配置文件路径（默认 config.toml）");
        set_arg_help(s, "service", "可选：仅校验指定站点（如 Bilibili 或 YouTube）")
    });

    let cmd = localize_sub(cmd, "bootstrap-genesis", |s| {
        let s = s.about("从 [federation] pinned_peers 自动 P2P 下载、校验并导入缺失的固定创世数据");
        let s = set_arg_help(s, "config", "配置文件路径（默认 config.toml）");
        set_arg_help(s, "skip_preflight", "跳过引导前的网络数据量与硬件预检")
    });

    let cmd = localize_sub(cmd, "export-snapshot", |s| {
        let s = s.about("流式导出上游兼容的 database.zip 快照（只读、分片限速，不影响在线服务）");
        let s = set_arg_help(s, "config", "配置文件路径（默认 config.toml）");
        let s = set_arg_help(s, "out", "目标 .zip 输出路径（原子写入）");
        let s = set_arg_help(s, "service", "可选导出站点（Bilibili、YouTube 或 all；默认 all）");
        let s = set_arg_help(s, "visible_only", "仅导出有效可见片段（hidden = 0 且 votes > -2）");
        let s = set_arg_help(s, "chunk_size", "每批键集分页读取行数（默认 10000）");
        let s = set_arg_help(s, "throttle_ms", "批次间休眠毫秒数以让出磁盘/CPU（默认 10，0 为全速）");
        let s = set_arg_help(s, "compression_level", "ZIP 压缩级别：0=仅存储，1=最快压缩（默认），2..=9");
        set_arg_help(s, "write_sha256", "同时写出 <out>.sha256 校验文件")
    });

    let cmd = localize_sub(cmd, "network", |s| {
        let s = s.about("打印当前配置与数据库所对应的网络定义及其 network_id");
        let s = set_arg_help(s, "config", "配置文件路径（默认 config.toml）");
        set_arg_help(s, "export", "导出可供他人通过 `bsb-mesh init --network-file` 加入的网络定义 TOML 文件")
    });

    let cmd = localize_sub(cmd, "serve", |s| {
        let s = s.about("运行 BSB-Mesh 联邦节点（兼容 BSB /api/* 与 /fed/v1/*）；配置缺失时可自动初始化并 P2P 引导创世数据");
        let s = set_arg_help(s, "config", "配置文件路径（默认 config.toml）");
        let s = set_arg_help(s, "mainnet", "显式指定内置主网（networks/mainnet.toml）");
        let s = set_arg_help(s, "network_file", "自动初始化缺失配置时使用的网络定义文件（或校验现有配置）");
        let s = set_arg_help(s, "data_dir", "自动初始化时使用的数据目录（默认 ./data）");
        let s = set_arg_help(s, "listen", "覆盖 HTTP 监听地址（[node] listen）");
        let s = set_arg_help(s, "no_auto_init", "配置文件不存在时拒绝自动创建");
        let s = set_arg_help(s, "save", "将显式传入的 CLI 覆盖项写回现有配置文件");
        localize_setup_args(s)
    });

    let cmd = localize_sub(cmd, "status", |s| {
        let s = s.about("从运行中的节点查询并展示分布式网络拓扑、收敛指纹与安全统计");
        let s = set_arg_help(s, "url", "目标节点基础 URL（默认 http://127.0.0.1:9876）");
        set_arg_help(s, "json", "输出原始 JSON 响应")
    });

    let cmd = localize_sub(cmd, "keygen", |s| {
        let s = s.about("生成独立混合 Ed25519 + ML-DSA 密钥对（默认套件 1；加 --genesis 生成离线套件 2 创世密钥）");
        let s = set_arg_help(s, "out", "输出私钥文件路径（留空则打印到标准输出）");
        let s = set_arg_help(s, "genesis", "生成套件 2（Ed25519 + ML-DSA-87）离线创世密钥对");
        set_arg_help(s, "force", "允许覆盖已存在的 --out 文件（默认拒绝以保护创世/锚点密钥）")
    });

    let cmd = localize_sub(cmd, "sign-submit", |s| {
        let s = s.about("构造并签名一条原生 segment.submit 事件（含 PoW）并输出 JSON");
        set_arg_help(s, "service", "目标内置站点（Bilibili | YouTube）")
    });

    let cmd = localize_sub(cmd, "sign-vote", |s| {
        let s = s.about("构造并签名一条原生 segment.vote 事件（含 PoW）并输出 JSON");
        let s = set_arg_help(s, "vote_type", "投票类型：up | down | undo | category");
        set_arg_help(s, "service", "目标内置站点（Bilibili | YouTube）")
    });

    let cmd = localize_sub(cmd, "sign-attest", |s| {
        let s = s.about("以锚点节点身份签名 trust.attest 事件（信任绑定桥/隐藏片段/锁定分类/封禁用户/撤销）并输出 JSON");
        let s = set_arg_help(s, "subject_type", "客体类型：pubkey | legacy_user | segment | video_category");
        let s = set_arg_help(s, "action", "动作：trust | ban | hide | lock | regular | revoke");
        let s = set_arg_help(s, "expires_in_days", "多少天后自动失效（默认持续有效直至撤销）");
        set_arg_help(s, "out", "将签名后的 JSON 写入指定文件")
    });

    let cmd = localize_sub(cmd, "appoint", |s| {
        let s = s.about("使用创世母证书或已授权创世子证书签名紧急任命事件（council.appoint），支持离线 M-of-N 签名");
        let s = set_arg_help(s, "config", "配置文件路径（默认 config.toml）");
        let s = set_arg_help(s, "network_id", "目标网络 64 位十六进制 network_id（离线机器传入后不读取 --config）");
        let s = set_arg_help(s, "key", "创世母证书私钥（--sub-number 0）或已授权创世子证书私钥（--sub-number >= 1）");
        let s = set_arg_help(s, "number", "父纪元编号（严格递增；签发子任命时填写当前生效的父纪元编号）");
        let s = set_arg_help(s, "sub_number", "父纪元下的子任命序号（0=母证书，>=1=子证书）");
        let s = set_arg_help(s, "anchors", "锚点节点公钥列表（逗号分隔）");
        let s = set_arg_help(s, "rules_version", "可选：随本次任命激活的网内规则版本（保持 network_id 不变）");
        let s = set_arg_help(s, "delegate_keys", "仅母证书：授权的创世子证书公钥列表（逗号分隔，最多 16 个）");
        let s = set_arg_help(s, "delegates_required", "仅母证书：子证书 M-of-N 门限（默认等于全部子证书数）");
        let s = set_arg_help(s, "revoke_delegates", "仅母证书：显式吊销所有创世子证书（delegate_keys = []）");
        let s = set_arg_help(s, "pow_bits", "工作量证明位数（默认取配置网络参数，或 --network-id 时默认 18）");
        set_arg_help(s, "out", "将签名后的事件 JSON 写入指定文件")
    });

    let cmd = localize_sub(cmd, "council", |s| {
        let s = s.about("锚点议会治理：查看锚点节点名单、发起与表决独立决议、主动退位、审计与维护链文件（参见 docs/ANCHORS.zh-CN.md 第 3 节）");
        let s = localize_sub(s, "status", |c| {
            c.about("查看当前锚点节点名单、进行中/公示中决议、近期历史、告警与固定对等节点一致性")
        });
        let s = localize_sub(s, "propose", |c| {
            let c = c.about("发起独立议会决议（council.propose），提议新增/移除锚点节点或升级网络规则版本");
            let c = set_arg_help(c, "add", "提议新增的锚点节点公钥（逗号分隔）");
            let c = set_arg_help(c, "remove", "提议移除的锚点节点公钥（逗号分隔）");
            let c = set_arg_help(c, "upgrade_rules_to", "可选：提议升级网内规则版本（须高于当前 active_rules_version，不改变 network_id）");
            let c = set_arg_help(c, "reason", "人类可读的提案理由/摘要（最多 512 字节）");
            let c = set_arg_help(c, "voting_days", "自定义投票窗口天数（默认 7 天；主网范围 3..=30 天）");
            let c = set_arg_help(c, "voting_hours", "自定义投票窗口小时数");
            set_arg_help(c, "voting_secs", "自定义投票窗口秒数")
        });
        let s = localize_sub(s, "resign", |c| {
            let c = c.about("单方面辞去锚点节点身份（立即进入公示期；最后 1 个锚点节点禁止退位）");
            let c = set_arg_help(c, "reason", "退位说明（最多 512 字节）");
            set_arg_help(c, "yes", "确认单方退位（未传 --yes 时仅预览警告并中止）")
        });
        let s = localize_sub(s, "vote", |c| {
            let c = c.about("对指定决议投出或修改明确表决票（approve | reject | abstain）");
            let c = set_arg_help(c, "resolution", "目标决议 ID（或无歧义十六进制前缀）");
            let c = set_arg_help(c, "choice", "表决立场：approve（赞成）| reject（反对）| abstain（弃权）");
            set_arg_help(c, "reason", "可选投票理由（最多 256 字节）")
        });
        let s = localize_sub(s, "sign", |c| c.about("`council vote --choice approve` 的快捷别名"));
        let s = localize_sub(s, "veto", |c| c.about("`council vote --choice reject` 的快捷别名"));
        let s = localize_sub(s, "list", |c| {
            let c = c.about("列出独立议会决议（默认仅活跃决议；传 --all 查看完整历史）");
            set_arg_help(c, "all", "显示全部历史决议（含已生效/已否决/已过期）")
        });
        let s = localize_sub(s, "show", |c| {
            let c = c.about("查看单条决议的完整审计详情与每个锚点节点的表决记录");
            set_arg_help(c, "resolution", "目标决议 ID（或无歧义十六进制前缀）")
        });
        let s = localize_sub(s, "stats", |c| {
            c.about("展示各锚点节点的治理参与统计（提案、赞成/反对/弃权/缺席）")
        });
        let s = localize_sub(s, "adopt", |c| {
            c.about("从指定节点采纳已生效的历史议会步骤（会与本地记录校验）")
        });
        let s = localize_sub(s, "establish", |c| {
            c.about("声明当前纪元尚无已生效决议（若本地已有纪元记录将拒绝）")
        });
        let s = localize_sub(s, "export", |c| c.about("导出本节点的议会链记录文件用于备份"));
        localize_sub(s, "import", |c| {
            c.about("用 `council export` 备份文件替换本节点的议会链记录")
        })
    });

    let cmd = localize_sub(cmd, "node", |s| {
        let s = s.about("通过本机自动化 API 以节点自身（node.key）身份提交片段、投票或修改显示名称");
        let s = localize_sub(s, "submit", |c| {
            c.about("以本节点身份直接提交一个或多个片段（POST /api/node/submitSegments）")
        });
        let s = localize_sub(s, "vote", |c| {
            c.about("以本节点身份直接对片段投票（POST /api/node/vote）")
        });
        let s = localize_sub(s, "set-name", |c| {
            c.about("在运行时设置或清除（--clear）本节点的可变显示名称（POST /api/node/profile）")
        });
        let s = localize_sub(s, "set-bio", |c| {
            let c = c.about("设置或清除（--clear）本节点的简介，显示在名称旁边");
            set_arg_help(c, "text", "简介，最多 160 个字符，不能换行")
        });
        let s = localize_sub(s, "announce", |c| {
            let c = c.about("向全网发布公告，或用 --withdraw 撤回（仅限锚点节点）");
            let c = set_arg_help(c, "title", "标题，最多 80 个字符");
            let c = set_arg_help(c, "text", "正文，最多 1000 个字符");
            let c = set_arg_help(c, "level", "级别：info（通知）| maintenance（维护）| critical（紧急）");
            let c = set_arg_help(c, "link", "可选：详情页地址，必须是 https://");
            let c = set_arg_help(c, "days", "多少天后自动消失（1 到 30）");
            set_arg_help(c, "withdraw", "撤回本节点的公告")
        });
        let s = localize_sub(s, "set-contact", |c| {
            let c = c.about("公开或清除（--clear）本节点运营者的联系方式（可选；显示在本节点的页面上，锚点节点的还会作为申诉渠道显示在全网各节点的页面上）");
            set_arg_help(c, "address", "邮箱地址，或 https:// 开头的网页地址")
        });
        let s = localize_sub(s, "set-avatar", |c| {
            let c = c.about("设置或清除（--clear）本节点的头像（32×32 像素，16 色）");
            set_arg_help(c, "code", "头像代码，在任一节点的 /avatar 页面制作")
        });
        let s = localize_sub(s, "hide-profile", |c| {
            let c = c.about("屏蔽某把密钥的违规简介和头像，或用 --undo 恢复显示（仅限锚点节点）");
            let c = set_arg_help(c, "key", "用户或节点的密钥编号");
            set_arg_help(c, "undo", "恢复显示")
        });
        let s = localize_sub(s, "settle", |c| {
            let c = c.about("立即执行本锚点节点的结算：为符合条件的密钥签发老用户身份，对不再符合的撤回（规则集 9）");
            set_arg_help(c, "dry_run", "只列出会有哪些变化，不签发任何记录")
        });
        let s = localize_sub(s, "risk", |c| {
            c.about("查看本节点入口风控的计数：各项限额拦截了多少次，观察模式下本会拦截多少次（[risk]）")
        });
        let s = localize_sub(s, "suspicious", |c| {
            let c = c.about("按本节点的记录，列出最近提交的片段多数被踩下线的可疑贡献者");
            set_arg_help(c, "csv", "输出成 ban-list --file 可以直接读取的表格（请先过目并删减）")
        });
        let s = localize_sub(s, "ban-list", |c| {
            let c = c.about("以本锚点节点的名义批量签发裁定：表格的列为 subject_type（pubkey、legacy_user、segment）、subject_id，可选 action（ban、hide、revoke）、reason、expires_days");
            let c = set_arg_help(c, "file", "表格文件（CSV，第一行为列名）");
            let c = set_arg_help(c, "dry_run", "只预览这份清单的结果，不签发任何记录");
            set_arg_help(c, "include_unknown", "本节点没有任何记录的对象也一并签发")
        });
        let s = localize_sub(s, "sources", |c| {
            let c = c.about("查看未置顶的对等节点带进来了什么：本节点不认识的作者的记录，按最先带它进来的节点统计");
            let c = set_arg_help(c, "peer", "列出这个节点带进来的记录的作者（地址以第一张列表显示的为准）");
            set_arg_help(c, "csv", "与 --peer 一起用：输出成 ban-list --file 可以直接读取的表格")
        });
        let s = localize_sub(s, "list-impact", |c| {
            let c = c.about("提议变更锚点名单之前：列出按变更后的名单，哪些裁定（封禁、隐藏、分类锁定、老用户、单元）会失效或开始生效");
            let c = set_arg_help(c, "add", "拟加入的节点密钥编号，逗号分隔");
            set_arg_help(c, "remove", "拟移除的节点密钥编号，逗号分隔")
        });
        localize_sub(s, "cosign", |c| {
            let c = c.about("附议其他锚点节点已签发、但尚未过半生效的封禁和隐藏");
            set_arg_help(c, "dry_run", "只列出待附议的裁定，不签发任何记录")
        })
    });

    localize_sub(cmd, "sign-profile", |s| {
        let s = s.about("构造并签名一条独立的可变显示名称配置 JSON（POST /fed/v1/profiles）");
        set_arg_help(s, "name", "显示名称（1..=64 字符；传空字符串 \"\" 表示清除）")
    })
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}
