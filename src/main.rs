use anyhow::Result;
use bsb_mesh::{api, config, crypto, db, federation, protocol, state};
use clap::{Parser, Subcommand};
use config::Config;
use crypto::NodeKeyPair;
use protocol::{
    now_unix_ms, EventKind, EventOrigin, SegmentSubmitPayload, SegmentVotePayload, SignedEvent,
    SignedTrustList, TrustAction, TrustAttestPayload, TrustSubjectType, VoteType,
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
    /// Initialize config.toml and Ed25519 node/bridge keys
    Init {
        #[arg(short, long, default_value = "config.toml")]
        config: PathBuf,
        #[arg(long, default_value = "127.0.0.1:9876")]
        listen: String,
        #[arg(long, default_value = "./data")]
        data_dir: PathBuf,
    },
    /// Stream-import an official BilibiliSponsorBlock database.zip genesis snapshot
    ImportGenesis {
        #[arg(short, long, default_value = "config.toml")]
        config: PathBuf,
        /// Path to database.zip
        zip_path: PathBuf,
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
    /// Generate a standalone Ed25519 keypair for a native author or trust-list moderator
    Keygen {
        #[arg(short, long)]
        out: Option<PathBuf>,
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
    /// Generate a signed static TrustList JSON file (uBlock-style moderation source)
    SignTrustList {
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
        #[arg(short, long)]
        out: Option<PathBuf>,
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
        } => {
            let mut cfg = Config::default();
            cfg.node.listen = listen;
            cfg.node.db_path = data_dir.join("bsb-mesh.db");
            cfg.node.node_key_path = data_dir.join("node.key");
            cfg.node.bridge_key_path = data_dir.join("bridge.key");
            cfg.save(&config)?;

            let node_kp = NodeKeyPair::load_or_create(&cfg.node.node_key_path)?;
            let bridge_kp = NodeKeyPair::load_or_create(&cfg.node.bridge_key_path)?;
            println!("Initialized config: {}", config.display());
            println!("  node_pubkey   = {}", node_kp.pubkey_hex());
            println!("  bridge_pubkey = {}", bridge_kp.pubkey_hex());
        }
        Commands::ImportGenesis { config, zip_path } => {
            let cfg = Config::load(&config)?;
            let report = db::genesis::import_database_zip(&cfg.node.db_path, &zip_path)?;
            println!(
                "Imported genesis snapshot:\n  segments = {}\n  locks    = {}\n  vips     = {}\n  hash     = {}",
                report.segments_imported,
                report.locks_imported,
                report.vips_imported,
                report.genesis_hash
            );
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
            let listener = tokio::net::TcpListener::bind(addr).await?;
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
        Commands::Keygen { out } => {
            let kp = NodeKeyPair::generate();
            if let Some(p) = out {
                kp.save_to_file(&p)?;
                println!("Saved secret key to {}", p.display());
                println!("pubkey = {}", kp.pubkey_hex());
            } else {
                println!("secret = {}", kp.secret_hex());
                println!("pubkey = {}", kp.pubkey_hex());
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
            let kp = NodeKeyPair::load_or_create(&key)?;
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
            let kp = NodeKeyPair::load_or_create(&key)?;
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
        Commands::SignTrustList {
            key,
            subject_type,
            subject_id,
            action,
            category,
            reason,
            out,
        } => {
            let kp = NodeKeyPair::load_or_create(&key)?;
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
            let list = SignedTrustList::build_and_sign(
                &kp,
                now_unix_ms(),
                vec![TrustAttestPayload {
                    subject_type: st,
                    subject_id,
                    action: act,
                    category,
                    reason,
                    expires_at: None,
                }],
            )?;
            let json = serde_json::to_string_pretty(&list)?;
            if let Some(p) = out {
                std::fs::write(&p, &json)?;
                println!("Wrote signed trust list to {} (issuer={})", p.display(), list.issuer);
            } else {
                println!("{json}");
            }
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
    println!("Genesis Hash : {}", sn["genesis_hash"].as_str().unwrap_or("?"));
    println!("Events XOR   : {}", rec["root_xor_hash"].as_str().unwrap_or("?"));
    println!("Stats Root   : {}", sf["stats_root_hash"].as_str().unwrap_or("?"));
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
        "Trust Rules  : trusted_pk={} banned_pk={} banned_legacy={} hidden_seg={} sources={}",
        trust["trusted_pubkeys"].as_u64().unwrap_or(0),
        trust["banned_pubkeys"].as_u64().unwrap_or(0),
        trust["banned_legacy_users"].as_u64().unwrap_or(0),
        trust["hidden_segments"].as_u64().unwrap_or(0),
        trust["sources"].as_array().map(|a| a.len()).unwrap_or(0),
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
            println!(
                "  - {:36} [{:11}] rtt={:<6} lag={:<4} events={} fail={}/bad={}",
                p["url"].as_str().unwrap_or("?"),
                p["state"].as_str().unwrap_or("?"),
                rtt,
                p["lag_events"].as_u64().unwrap_or(0),
                p["remote_event_count"].as_u64().unwrap_or(0),
                p["fail_count"].as_u64().unwrap_or(0),
                p["bad_score"].as_u64().unwrap_or(0),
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
