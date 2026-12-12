mod council_cli;

use anyhow::Result;
use bsb_mesh::{api, config, crypto, db, federation, protocol, state};
use clap::{Parser, Subcommand};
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
    about = "Decentralized federated SponsorBlock-compatible node for Bilibili"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Initialize config.toml and hybrid Ed25519 + ML-DSA node/bridge keys. The node joins the main network
    /// (the one this program was built with, `networks/mainnet.toml`) unless `--network-file` or
    /// `--new-network` says otherwise.
    Init {
        #[arg(short, long, default_value = "config.toml")]
        config: PathBuf,
        #[arg(long, default_value = "127.0.0.1:9876")]
        listen: String,
        #[arg(long, default_value = "./data")]
        data_dir: PathBuf,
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
    },
    /// Import the genesis data (an official BilibiliSponsorBlock database.zip) this network
    /// continues from. Refuses a file whose fingerprint differs from the pinned one.
    ImportGenesis {
        #[arg(short, long, default_value = "config.toml")]
        config: PathBuf,
        /// Path to database.zip
        zip_path: PathBuf,
        /// Fingerprint the file must have (default: `[network] genesis_hash` of the config)
        #[arg(long)]
        expect: Option<String>,
    },
    /// Recompute the fingerprint of the genesis data in the database and compare it with the
    /// stored one and with the one the config pins
    VerifyGenesis {
        #[arg(short, long, default_value = "config.toml")]
        config: PathBuf,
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
    /// Run the BSB-Mesh federated node (BSB compatible /api/* + /fed/v1/*)
    Serve {
        #[arg(short, long, default_value = "config.toml")]
        config: PathBuf,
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
        /// trust | ban | hide | lock | revoke
        #[arg(long)]
        action: String,
        #[arg(long)]
        category: Option<String>,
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
    /// Sign an appointment with a genesis key: name the anchor nodes of a network, overriding
    /// whatever list is in force. This is the genesis key's whole job, and it is meant for
    /// emergencies: in normal running the anchor nodes change their own list
    /// (`bsb-mesh council`). Prints the event as JSON; POST it to any node's `/fed/v1/events` to
    /// publish it network-wide. With several genesis keys, each signs the same `--number` and
    /// `--anchors`. Needs no network access. The network is taken from `--config` (the node's
    /// config file, or a copy of it), or named directly with `--network-id` on a machine that
    /// has neither config nor database.
    Appoint {
        #[arg(short, long, default_value = "config.toml")]
        config: PathBuf,
        /// The id of the network the appointment is for (`bsb-mesh network`, or
        /// `/fed/v1/network-definition`). With it, `--config` is not read.
        #[arg(long)]
        network_id: Option<String>,
        /// The genesis key file.
        #[arg(long)]
        key: PathBuf,
        /// Number of this appointment: one more than the one in force (`appointment_seq` in
        /// `/fed/v1/network-definition`). Never reuse a number for another list.
        #[arg(long, alias = "seq")]
        number: u64,
        /// The node public keys of the anchor nodes, comma-separated.
        #[arg(long, value_delimiter = ',')]
        anchors: Vec<String>,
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
        /// Optional Bearer token override (default: `[node] local_api_token`)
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
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "bsb_mesh=info,tower_http=info".into()),
        )
        .init();

    let cli = Cli::parse();
    match cli.command {
        Commands::Init {
            config,
            listen,
            data_dir,
            network_file,
            new_network,
            genesis_key,
            genesis_keys_required,
        } => {
            use bsb_mesh::network::{main_network, NetworkFile};
            let mut cfg = Config::default();
            cfg.node.listen = listen;
            cfg.node.db_path = data_dir.join("bsb-mesh.db");
            cfg.node.node_key_path = data_dir.join("node.key");
            cfg.node.bridge_key_path = data_dir.join("bridge.key");

            // Which network: the one a file describes, the main network, or a new one.
            let join: Option<(NetworkFile, String)> = if new_network {
                None
            } else if let Some(path) = network_file {
                let text = std::fs::read_to_string(&path)
                    .map_err(|e| anyhow::anyhow!("cannot read {}: {e}", path.display()))?;
                let file = NetworkFile::parse(&text)
                    .map_err(|e| anyhow::anyhow!("{} is not a network file: {e}", path.display()))?;
                if file.network.genesis_keys.is_empty() && file.network.seed_keys.is_empty() {
                    anyhow::bail!(
                        "{} names neither a genesis key nor an anchor node: there is nothing to join",
                        path.display()
                    );
                }
                Some((file, format!("the network described in {}", path.display())))
            } else {
                main_network()?.map(|m| (m, "the main network".to_string()))
            };

            let node_existed = cfg.node.node_key_path.exists();
            let node_kp = NodeKeyPair::load_or_create(&cfg.node.node_key_path)?;
            let bridge_kp = NodeKeyPair::load_or_create(&cfg.node.bridge_key_path)?;
            if let Some((file, what)) = join {
                cfg.network = file.network.clone();
                cfg.federation.pinned_peers = file.bootstrap_peers.clone();
                cfg.save(&config)?;
                // A creator's chain file left in this data directory by an earlier `init` is not
                // for a node that joins somebody's network: there it was not there.
                let chain_path = bsb_mesh::council::ChainStore::path_for(&cfg.node.db_path);
                if matches!(bsb_mesh::council::ChainStore::read_file(&chain_path), Ok(Some(c)) if c.network_id.is_empty()) {
                    std::fs::remove_file(&chain_path)?;
                }
                println!("Initialized config: {}", config.display());
                println!("  node_pubkey    = {}", node_kp.pubkey_hex());
                println!("  bridge_pubkey  = {}", bridge_kp.pubkey_hex());
                let name = if file.name.is_empty() { String::new() } else { format!(" \"{}\"", file.name) };
                println!("\nThis node joins {what}{name}.");
                if file.network.genesis_hash.trim().is_empty() {
                    println!(
                        "The network file does not pin its genesis data; the network id follows from\n\
                         what you import (`bsb-mesh network` prints it)."
                    );
                } else {
                    println!("  network id     = {}", file.network_id()?);
                    println!(
                        "Next, import the network's genesis data; a file with another fingerprint is refused:\n  \
                         bsb-mesh import-genesis --config {} /path/to/database.zip",
                        config.display()
                    );
                    if !file.genesis_data.is_empty() {
                        println!("  (where to get it: {})", file.genesis_data);
                    }
                }
                if file.bootstrap_peers.is_empty() {
                    println!("The file names no node to connect to: add one under [federation] pinned_peers.");
                }
                println!(
                    "To start a network of your own instead, run `bsb-mesh init --new-network`."
                );
            } else {
                if !new_network {
                    println!(
                        "This build of the program names no main network (networks/mainnet.toml is a\n\
                         blank form), so this node starts a network of its own, as with --new-network.\n"
                    );
                }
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
                println!("Initialized config: {}", config.display());
                println!("  node_pubkey    = {}", node_kp.pubkey_hex());
                println!("  bridge_pubkey  = {}", bridge_kp.pubkey_hex());
                for k in &cfg.network.genesis_keys {
                    println!("  genesis_pubkey = {k}");
                }
                if made_here {
                    println!(
                        "\nThis is a network of its own. Its genesis key is {}.\n\
                         Whoever holds that file can name the anchor nodes of this network\n\
                         (`bsb-mesh appoint`): move it off this machine and keep it safe. The node does not\n\
                         need it to run.",
                        genesis_key_path.display()
                    );
                    if node_existed && !genesis_existed {
                        println!(
                            "\nNOTE: this data directory already held a node key but no genesis key, so a NEW\n\
                             genesis key was made and the config written now describes a NEW network. If this\n\
                             node belongs to an existing network, put that network's [network] section back\n\
                             and delete the genesis key made here."
                        );
                    }
                } else {
                    println!(
                        "\nThis is a network of its own, under the genesis key(s) you named. No genesis key\n\
                         was made on this machine."
                    );
                }
                println!(
                    "Others join it with a network file: once the genesis data is imported, run\n  \
                     bsb-mesh network --config {} --export > my-network.toml\n\
                     and hand that file out (`bsb-mesh init --network-file my-network.toml`).",
                    config.display()
                );
            }
        }
        Commands::ImportGenesis {
            config,
            zip_path,
            expect,
        } => {
            let cfg = Config::load(&config)?;
            let pinned = expect.unwrap_or_else(|| cfg.network.genesis_hash.clone());
            let expected = Some(pinned.as_str()).filter(|p| !p.trim().is_empty());
            let report = db::genesis::import_genesis_for_config(&cfg, &zip_path, expected)?;
            println!(
                "Imported genesis data:\n  segments    = {}\n  locks       = {}\n  vips        = {}\n  fingerprint = {}",
                report.segments_imported,
                report.locks_imported,
                report.vips_imported,
                report.genesis_hash
            );
            if expected.is_none() {
                println!(
                    "\nThe fingerprint was not checked against anything. To pin this data as the root of your\n\
                     network, put it into the config of every node:\n\n  [network]\n  genesis_hash = \"{}\"",
                    report.genesis_hash
                );
            }
        }
        Commands::VerifyGenesis { config } => {
            let cfg = Config::load(&config)?;
            let report = db::genesis::verify_genesis_for_config(&cfg)?;
            let actual = report.actual;
            let stored = report.stored;
            let stored_is_current_format = report.stored_is_current_format;
            let pinned = cfg.network.genesis_hash.trim().to_ascii_lowercase();
            println!("recomputed from the tables : {actual}");
            println!(
                "stored                     : {stored}{}",
                if stored_is_current_format { "" } else { "   (written by an older version, in another format)" }
            );
            println!(
                "pinned in the config       : {}",
                if pinned.is_empty() { "(not pinned)" } else { pinned.as_str() }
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
            println!("OK");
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
                network.genesis_hash = if genesis == "none" { String::new() } else { genesis.clone() };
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
                    eprintln!("NOTE: no genesis data is imported, so the file does not pin any.");
                }
                if file.bootstrap_peers.is_empty() {
                    eprintln!("NOTE: [node] public_url is empty, so the file names no node to connect to; add one to bootstrap_peers.");
                }
            } else {
                print!("{}", net.canonical_text());
                println!("\nnetwork id = {}", net.network_id);
                println!("Nodes exchange data only with nodes that have the same network id.");
                match (&main, is_main) {
                    (Some(_), true) => println!("This is the main network (the one this program joins by default)."),
                    (Some(m), false) => println!(
                        "This is NOT the main network this program joins by default ({}).",
                        m.network_id().unwrap_or_default()
                    ),
                    (None, _) => println!("(This build of the program names no main network.)"),
                }
            }
        }
        Commands::Serve { config } => {
            let cfg = Config::load(&config)?;
            let addr: SocketAddr = cfg.node.listen.parse()?;
            let state = AppState::build(cfg)?;
            info!(
                "Starting bsb-mesh node pubkey={} bridge={} on http://{}",
                state.node_kp.pubkey_hex(),
                state.bridge_kp.pubkey_hex(),
                addr
            );
            federation::spawn_background_loops(state.clone());

            let router = api::build_router(state.clone());
            let listener = bsb_mesh::state::bind_tcp_listener(addr)?;
            axum::serve(
                listener,
                router.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .with_graceful_shutdown(shutdown_signal())
            .await?;

            state.flush_view_buffer().await;
            info!("bsb-mesh stopped cleanly");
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
                print_pretty_network_status(&v);
            }
        }
        Commands::Keygen { out, genesis } => {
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
                println!("Saved secret key to {}", p.display());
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
            pow_bits,
        } => {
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
                service: "Bilibili".into(),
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
            pow_bits,
        } => {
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
                other => anyhow::bail!("invalid action '{other}'"),
            };
            let now = now_unix_ms();
            let payload = serde_json::to_value(TrustAttestPayload {
                subject_type: st,
                subject_id,
                action: act,
                category,
                reason,
                expires_at: expires_in_days.map(|d| now.saturating_add(d.saturating_mul(86_400_000))),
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
                eprintln!("Wrote signed attestation to {} (author={})", p.display(), ev.author);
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
            anchors,
            pow_bits,
            out,
        } => {
            let kp = NodeKeyPair::load(&key)?;
            // (network id, proof-of-work bits, how many genesis keys have to sign)
            let mut list: Vec<String> = anchors.iter().map(|k| k.trim().to_ascii_lowercase()).collect();
            list.sort();
            list.dedup();
            let (network_id, bits, required) = if let Some(id) = network_id {
                let id = id.trim().to_ascii_lowercase();
                if id.len() != 64 || bsb_mesh::crypto::parse_hex_32(&id).is_err() {
                    anyhow::bail!("--network-id must be the 64-character hex id of the network");
                }
                eprintln!(
                    "NOTE: without a database this command cannot check that appointment no. {seq} is unused. \
                     A second list under a used number throws away whatever the anchor nodes decided since."
                );
                (id, pow_bits.unwrap_or(18), 1)
            } else {
                let cfg = Config::load(&config)?;
                // The genesis fingerprint is part of the network id: read it from the database,
                // or, where there is no database (a machine that only holds the key), from the
                // config that pins it.
                let (used, from_db) = db::backend::run_outside_tokio(|| {
                    let conn_opt = db::backend::open_cli_conn(&cfg).ok().flatten();
                    let used = match &conn_opt {
                        Some(conn) => db::repo::load_council_records(
                            conn.as_ref(),
                            &cfg.network
                                .genesis_keys
                                .iter()
                                .map(|k| k.trim().to_ascii_lowercase())
                                .collect::<Vec<_>>(),
                        )?,
                        None => Vec::new(),
                    };
                    let fp = conn_opt.map(|conn| {
                        db::genesis::read_or_compute_genesis_fingerprint_readonly(conn.as_ref())
                            .ok()
                            .filter(|s| s != "none")
                    });
                    Ok::<_, anyhow::Error>((used, fp))
                })?;
                if from_db.is_none() {
                    eprintln!(
                        "NOTE: no database at {}, so this command cannot check that appointment no. {seq} is \
                         unused. A second list under a used number throws away whatever the anchor nodes \
                         decided since.",
                        cfg.node.db_path.display()
                    );
                }
                let pinned = cfg.network.genesis_hash.trim().to_ascii_lowercase();
                let genesis = match from_db {
                    Some(found) => found.unwrap_or_else(|| "none".to_string()),
                    None if !pinned.is_empty() => pinned,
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
                if !net.genesis_keys.contains(&kp.pubkey_hex()) {
                    anyhow::bail!(
                        "{} is not a genesis key of the network this config describes ({})",
                        kp.pubkey_hex(),
                        net.network_id
                    );
                }
                // A number is used once: for one list. (Several genesis keys sign the same
                // number AND list; that is the one reuse there is.)
                let rules = bsb_mesh::trust::MembershipRules::from_network(&net).council;
                let in_force = bsb_mesh::council::epoch_start(&rules, &used);
                let other_list_under_it = used.iter().any(|r| {
                    matches!(
                        r,
                        bsb_mesh::council::CouncilEvent::Appoint { network, epoch, anchors, .. }
                            if network == &net.network_id && *epoch == seq && anchors != &list
                    )
                });
                if seq > in_force.epoch + 1 {
                    eprintln!(
                        "WARNING: appointment no. {} is in force; the next one is no. {}, not {seq}. Numbers only \
                         go up, so every number skipped is gone.",
                        in_force.epoch,
                        in_force.epoch + 1
                    );
                }
                if seq < in_force.epoch || other_list_under_it {
                    anyhow::bail!(
                        "appointment no. {seq} is used already (no. {} is in force). Use a higher number: a \
                         second list under a used number throws away whatever the anchor nodes decided since.",
                        in_force.epoch
                    );
                }
                (
                    net.network_id.clone(),
                    pow_bits.unwrap_or(net.submit_pow_bits),
                    net.genesis_keys_required,
                )
            };
            if seq > 1_000_000 {
                eprintln!(
                    "WARNING: appointment number {seq} is unusually high. Numbers only go up: once it \
                     is published, every later appointment needs a higher one, and the highest \
                     possible number ({}) can never be replaced.",
                    protocol::MAX_APPOINT_SEQ
                );
            }
            let payload = serde_json::to_value(protocol::CouncilAppointPayload {
                network: network_id.clone(),
                epoch: seq,
                seq: 0,
                anchors: list.clone(),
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
            eprintln!(
                "Appointment no. {seq} for network {network_id}: {} anchor node(s), signed by {}.{}",
                list.len(),
                ev.author,
                if required > 1 {
                    format!(" It counts once {required} genesis keys have signed the same number and list.")
                } else {
                    String::new()
                }
            );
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
        let tok = token_override.unwrap_or_else(|| cfg.node.local_api_token.trim().to_string());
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
    }
    Ok(())
}

fn print_pretty_network_status(v: &serde_json::Value) {
    let sn = &v["self_node"];
    let rec = &v["reconcile"];
    let data = &v["data"];
    let sf = &v["stats_federation"];
    let sec = &v["security"];
    let peers = &v["peers"];
    let trust = &v["trust"];

    println!(
        "BSB-Mesh Network Status ({} v{})",
        sn["protocol"].as_str().unwrap_or("?"),
        sn["version"].as_str().unwrap_or("?")
    );
    println!("==============================================================");
    println!("Node Pubkey  : {}", sn["node_pubkey"].as_str().unwrap_or("?"));
    if let Some(name) = sn["node_name"].as_str().filter(|s| !s.is_empty()) {
        println!("Node Name    : {name}");
    }
    println!("Genesis Hash : {}", sn["genesis_hash"].as_str().unwrap_or("?"));
    println!("Network ID   : {}", sn["network_id"].as_str().unwrap_or("?"));
    println!("Events XOR   : {}", rec["root_xor_hash"].as_str().unwrap_or("?"));
    println!("Stats Root   : {}", sf["stats_root_hash"].as_str().unwrap_or("?"));
    println!("Nodes Root   : {}", sf["nodes_root_hash"].as_str().unwrap_or("?"));
    println!("Profiles Root: {}", sf["profiles_root_hash"].as_str().unwrap_or("?"));
    println!(
        "Uptime       : {}s | latest_seq={} | buckets={}/{}",
        sn["uptime_secs"].as_u64().unwrap_or(0),
        sn["latest_seq"].as_u64().unwrap_or(0),
        rec["non_empty_buckets"].as_u64().unwrap_or(0),
        rec["total_buckets"].as_u64().unwrap_or(65536),
    );
    let saved_mins = sf["total_saved_ms"].as_u64().unwrap_or(0) as f64 / 60_000.0;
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
    println!(
        "Authority    : established={} alarms={} anchor_nodes={} (appointment no. {}, steps={}) banned_pk={} banned_legacy={} hidden_seg={} | this node is {}an anchor node, its bridge's users {}count in full",
        trust["established"].as_bool().unwrap_or(false),
        trust["council_alarms"].as_u64().unwrap_or(0),
        trust["anchor_nodes"].as_array().map(|a| a.len()).unwrap_or(0),
        trust["appointment_seq"].as_u64().unwrap_or(0),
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
