//! The `bsb-mesh council` commands: how the operator of an anchor node takes part in changing the
//! anchor list, and how a node's own record of the list (its chain file) is looked after
//! (docs/ANCHORS.md section 3).
//!
//! The signing commands ask a running node what the step in progress is, and refuse what the
//! rule would punish: a second signature for a step is only ever made as an explicit veto.

use anyhow::{anyhow, bail, Context, Result};
use bsb_mesh::config::Config;
use bsb_mesh::council::{self, short, Agreement, Alarm, ChainState, ChainStore, CouncilRules, PeerReport, Proposal};
use bsb_mesh::crypto::NodeKeyPair;
use bsb_mesh::db;
use bsb_mesh::federation::FedIngestResponse;
use bsb_mesh::network::NetworkParams;
use bsb_mesh::protocol::{self, now_unix_ms, EventKind, EventOrigin, SignedEvent};
use bsb_mesh::trust::MembershipRules;
use clap::{Args, Subcommand};
use serde::Deserialize;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

#[derive(Subcommand)]
pub enum CouncilCommand {
    /// Show the anchor list as a node sees it: the list in force, the step in progress, every
    /// proposal for it with its signatures and the time left, alarms, and whether the node
    /// agrees with its pinned peers
    Status {
        /// The node's config (for the address it listens on)
        #[arg(short, long, default_value = "config.toml")]
        config: PathBuf,
        /// The node to ask. Default: the node of `--config`, at the address it listens on
        #[arg(short, long)]
        url: Option<String>,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    // (The signing commands below ask the node of `--config` unless told another `--url`.)
    /// As an anchor node: propose a change of the anchor list (sign the list that results).
    /// It takes effect once more than two thirds of the anchor nodes have signed the same list
    /// and the network's notice period has passed without a second complete proposal
    Propose {
        #[command(flatten)]
        at: SignArgs,
        /// Node public keys to add, comma-separated
        #[arg(long, value_delimiter = ',')]
        add: Vec<String>,
        /// Node public keys to remove, comma-separated
        #[arg(long, value_delimiter = ',')]
        remove: Vec<String>,
    },
    /// As an anchor node: sign a proposal another anchor node made (`council status` lists them)
    Sign {
        #[command(flatten)]
        at: SignArgs,
        /// The proposal's id, or the start of it
        #[arg(long)]
        proposal: String,
    },
    /// As an anchor node: object to a complete proposal whose notice period is running, by
    /// signing "the list stays as it is" for the same step. Once more than two thirds have done
    /// so the step is void and nothing changes
    Veto {
        #[command(flatten)]
        at: SignArgs,
    },
    /// As an anchor node: sign "the list stays as it is" for the step in progress, to use the
    /// step's number up and with it every proposal for it that was abandoned half-signed
    Close {
        #[command(flatten)]
        at: SignArgs,
    },
    /// Take the history of the anchor list from one named node that was there: the steps that
    /// are final on it, as far as the records this node holds bear them out. For a node without
    /// pinned peers that was away, a node that lost its record, or one that differs from its
    /// pinned peers
    Adopt {
        #[arg(short, long, default_value = "config.toml")]
        config: PathBuf,
        /// The node to take it from, e.g. https://node.example
        #[arg(long)]
        from: String,
        /// Go ahead although this replaces steps that are final on this node
        #[arg(long, default_value_t = false)]
        yes: bool,
    },
    /// Declare that nothing has been decided about the list in the current epoch, and that this
    /// node knows the list from here on. Only where that is true: the first node to speak after
    /// a new network definition, or after an appointment by the genesis key
    Establish {
        #[arg(short, long, default_value = "config.toml")]
        config: PathBuf,
        #[arg(long, default_value_t = false)]
        yes: bool,
    },
    /// Print this node's record of the anchor list (its chain file), for a backup or another node
    Export {
        #[arg(short, long, default_value = "config.toml")]
        config: PathBuf,
        #[arg(short, long)]
        out: Option<PathBuf>,
    },
    /// Replace this node's record of the anchor list with an exported one, as it is: your word
    /// that the file is right (nothing is checked against the records)
    Import {
        #[arg(short, long, default_value = "config.toml")]
        config: PathBuf,
        file: PathBuf,
    },
}

#[derive(Args)]
pub struct SignArgs {
    /// This anchor node's config (for its key, its address and its network)
    #[arg(short, long, default_value = "config.toml")]
    config: PathBuf,
    /// The node to ask for the step in progress and to publish through. Default: this node, at
    /// the address it listens on
    #[arg(short, long)]
    url: Option<String>,
    /// Write the signed record to this file instead of publishing it
    #[arg(short, long)]
    out: Option<PathBuf>,
    /// Show what would be signed and stop
    #[arg(long, default_value_t = false)]
    dry_run: bool,
    /// Sign although this node differs from one of its pinned peers about a decided step, or
    /// through a node that is not this key's own
    #[arg(long, default_value_t = false)]
    force: bool,
}

/// `GET /fed/v1/council`, as far as the commands need it.
#[derive(Debug, Deserialize)]
struct Status {
    network_id: String,
    established: bool,
    epoch: u64,
    #[serde(default)]
    decided: Vec<council::StepReport>,
    notice_secs: u64,
    #[serde(default)]
    grace_secs: u64,
    now_ms: u64,
    step_in_progress: u64,
    list: Vec<String>,
    needed: usize,
    #[serde(default)]
    anchors_in_force: Vec<String>,
    #[serde(default)]
    proposals: Vec<Proposal>,
    #[serde(default)]
    proposals_total: usize,
    /// The proposals for the step in progress the asking key has signed (all of them, listed or not).
    #[serde(default)]
    signed_by_signer: Vec<String>,
    /// The key of the node that answered.
    #[serde(default)]
    node_pubkey: String,
    /// It has no pinned peers and decides by itself (it does not federate, or it is the only
    /// anchor node).
    #[serde(default)]
    on_its_own: bool,
    #[serde(default)]
    pending: Vec<Pending>,
    #[serde(default)]
    fresh: Vec<u64>,
    #[serde(default)]
    alarms: Vec<Alarm>,
    #[serde(default)]
    pinned_peers: Agreement,
    #[serde(default)]
    waiting: Option<String>,
    #[serde(default)]
    chain_digest: String,
}

#[derive(Debug, Deserialize)]
struct Pending {
    proposal: String,
    ripe_at_ms: u64,
}

enum What {
    Propose { add: Vec<String>, remove: Vec<String> },
    Sign { proposal: String },
    Veto,
    Close,
}

pub async fn run(cmd: CouncilCommand) -> Result<()> {
    match cmd {
        CouncilCommand::Status { config, url, json } => {
            // Like the signing commands: the node of `--config` unless told otherwise.
            let url = match url {
                Some(url) => url,
                None => match Config::load(&config) {
                    Ok(cfg) => format!("http://{}", cfg.node.listen),
                    Err(_) => "http://127.0.0.1:9876".to_string(),
                },
            };
            status(&url, json).await
        }
        CouncilCommand::Propose { at, add, remove } => sign(at, What::Propose { add, remove }).await,
        CouncilCommand::Sign { at, proposal } => sign(at, What::Sign { proposal }).await,
        CouncilCommand::Veto { at } => sign(at, What::Veto).await,
        CouncilCommand::Close { at } => sign(at, What::Close).await,
        CouncilCommand::Adopt { config, from, yes } => adopt(&config, &from, yes).await,
        CouncilCommand::Establish { config, yes } => establish(&config, yes),
        CouncilCommand::Export { config, out } => export(&config, out),
        CouncilCommand::Import { config, file } => import(&config, &file),
    }
}

fn http() -> Result<reqwest::Client> {
    Ok(reqwest::Client::builder().timeout(std::time::Duration::from_secs(10)).build()?)
}

async fn fetch_status(
    client: &reqwest::Client,
    base: &str,
    signer: Option<&str>,
    proposal: Option<&str>,
) -> Result<(Status, serde_json::Value)> {
    let mut url = format!("{base}/fed/v1/council?detail=1");
    if let Some(key) = signer {
        url.push_str(&format!("&signer={key}"));
    }
    if let Some(id) = proposal {
        url.push_str(&format!("&proposal={id}"));
    }
    let v: serde_json::Value = client
        .get(&url)
        .send()
        .await
        .with_context(|| format!("cannot reach the node at {base} (is it running?)"))?
        .error_for_status()?
        .json()
        .await?;
    let st: Status = serde_json::from_value(v.clone()).with_context(|| format!("unexpected answer from {url}"))?;
    Ok((st, v))
}

fn span(ms: u64) -> String {
    let s = ms / 1000;
    match s {
        0..=119 => format!("{s} s"),
        120..=7199 => format!("{} min", s / 60),
        7200..=172_799 => format!("{} h {} min", s / 3600, s % 3600 / 60),
        _ => format!("{} d {} h", s / 86_400, s % 86_400 / 3600),
    }
}

/// What a list would change, against the list it is measured against.
fn print_change(list: &[String], target: &[String]) {
    let (old, new): (BTreeSet<&String>, BTreeSet<&String>) = (list.iter().collect(), target.iter().collect());
    if old == new {
        println!("      (the list stays as it is)");
    }
    for k in new.difference(&old) {
        println!("      + {k}");
    }
    for k in old.difference(&new) {
        println!("      - {k}");
    }
}

async fn status(url: &str, json: bool) -> Result<()> {
    let base = url.trim_end_matches('/');
    let (st, raw) = fetch_status(&http()?, base, None, None).await?;
    if json {
        println!("{}", serde_json::to_string_pretty(&raw)?);
        return Ok(());
    }
    println!("Network          : {}", st.network_id);
    println!(
        "Anchor list      : {}, {} step(s) by the anchor nodes since",
        if st.epoch == 0 {
            "the definition's own list".to_string()
        } else {
            format!("appointment no. {} by the genesis key(s)", st.epoch)
        },
        st.decided.len()
    );
    if !st.established {
        println!(
            "\nThis node is NOT ESTABLISHED: it does not know how the anchor list came about and applies no anchor list yet.\n  {}",
            st.waiting.as_deref().unwrap_or("waiting for its pinned peers")
        );
        let a = &st.pinned_peers;
        println!(
            "Pinned peers     : {} configured, {} answered. It takes the history from more than half of them;\n\
             or from one named node with `bsb-mesh council adopt --from URL`.",
            a.pinned, a.answered
        );
        return Ok(());
    }
    println!("Anchor nodes in force ({}):", st.anchors_in_force.len());
    for k in &st.anchors_in_force {
        println!("  {k}");
    }
    if !st.fresh.is_empty() {
        println!(
            "Decided, not in force yet (a decision stands for {} first): step(s) {:?}",
            span(st.grace_secs * 1000),
            st.fresh
        );
    }
    if st.notice_secs == 0 {
        println!("\nThis network has no notice period: a list more than two thirds signed applies at once.");
    }
    println!(
        "\nStep in progress : {} (a change needs {} of {} signatures, then {} without a second complete proposal)",
        st.step_in_progress,
        st.needed,
        st.list.len(),
        span(st.notice_secs * 1000)
    );
    if st.proposals.is_empty() {
        println!("  no proposal");
    }
    if st.proposals_total > st.proposals.len() {
        println!(
            "  ({} proposals in all; the pending and the best-signed ones are shown)",
            st.proposals_total
        );
    }
    for p in &st.proposals {
        let pending = st.pending.iter().find(|x| x.proposal == p.id);
        let state = match pending {
            Some(x) if x.ripe_at_ms <= st.now_ms => "COMPLETE, notice period over here".to_string(),
            Some(x) => format!("COMPLETE, notice period ends in {}", span(x.ripe_at_ms - st.now_ms)),
            None if p.complete => "COMPLETE".to_string(),
            None => "not complete".to_string(),
        };
        println!("  proposal {}  {}/{} signatures  {state}", short(&p.id), p.signers.len(), st.needed);
        print_change(&st.list, &p.anchors);
    }
    if st.pending.len() > 1 {
        println!("  Two complete proposals for this step: it is void (the list stays as it is) once this node decides it.");
    }
    if let Some(w) = &st.waiting {
        println!("Waiting          : {w}");
    }
    let a = &st.pinned_peers;
    if a.pinned > 0 {
        println!(
            "Pinned peers     : {} configured, {} answered, {} agree with this node, {} differ, {} in another epoch",
            a.pinned, a.answered, a.agree, a.differ, a.elsewhere
        );
        if a.differ > 0 {
            println!(
                "  A pinned peer decided a step differently from this node. Inside the grace period that\n  \
                 sorts itself out; if it stays, compare `council status` on both. `bsb-mesh council adopt\n  \
                 --from URL` takes the history from a node you trust."
            );
        }
    } else if st.on_its_own {
        println!(
            "Pinned peers     : none. This node decides about the list by itself, from the records it holds\n                   \
             (it does not federate, or it is the only anchor node). As soon as the list names\n                   \
             another anchor node it needs pinned peers ([federation] pinned_peers) to follow\n                   \
             further changes."
        );
    } else {
        println!(
            "Pinned peers     : NONE, and this node is not the only anchor node: it does NOT follow changes of\n                   \
             the anchor list. Pin at least three nodes run by different people\n                   \
             ([federation] pinned_peers)."
        );
    }
    if !st.alarms.is_empty() {
        println!("\nALARMS ({}): a second complete list change arrived for a step already decided.", st.alarms.len());
        println!("They are ignored, but more than two thirds of that step's anchor keys signed them:");
        println!("some of those keys are in the wrong hands.");
        for al in &st.alarms {
            println!("  epoch {} step {}: proposal {}", al.epoch, al.seq, short(&al.proposal));
        }
    }
    println!("\nChain digest     : {}", st.chain_digest);
    Ok(())
}

async fn sign(at: SignArgs, what: What) -> Result<()> {
    let cfg = Config::load(&at.config)?;
    let kp = NodeKeyPair::load(&cfg.node.node_key_path)
        .with_context(|| format!("cannot read this node's key {}", cfg.node.node_key_path.display()))?;
    let me = kp.pubkey_hex();
    let base = match &at.url {
        Some(url) => url.trim_end_matches('/').to_string(),
        None => format!("http://{}", cfg.node.listen),
    };
    let client = http()?;
    let (mut st, _) = fetch_status(&client, &base, Some(&me), None).await?;
    // What is signed names the network, epoch, step and list the node at `base` reports: make
    // sure that node is on the network this config describes.
    let (rules, _conn, _path) = local(&at.config)?;
    if st.network_id != rules.network_id {
        bail!(
            "the node at {base} is on network {}, this config describes network {}: is that the right node?",
            short(&st.network_id),
            short(&rules.network_id)
        );
    }
    if !st.established {
        bail!(
            "the node at {base} is not established ({}): it does not know which step is in progress",
            st.waiting.as_deref().unwrap_or("waiting for its pinned peers")
        );
    }
    if !st.list.contains(&me) {
        bail!("this node's key {me} is not one of the anchor nodes; only anchor nodes sign changes of the list");
    }
    // A signature goes through the signer's own node: that node then holds everything its key
    // signed, whatever else it has or has not pulled.
    if st.node_pubkey != me && !at.force {
        bail!(
            "the node at {base} is not this key's own node (its key is {}). Sign through your own node, so \
             that it knows what its key signed; if it is down, start it first. (--force signs through this \
             one all the same: your own node then learns of the signature only when it pulls it.)",
            if st.node_pubkey.is_empty() { "unknown".to_string() } else { short(&st.node_pubkey) }
        );
    }
    let step = st.step_in_progress;
    let key = |raw: &String| -> Result<String> {
        let k = raw.trim().to_ascii_lowercase();
        if k.len() != 64 || bsb_mesh::crypto::parse_hex_32(&k).is_err() {
            bail!("'{raw}' is not a 64-character hex node key");
        }
        Ok(k)
    };
    let target: Vec<String> = match &what {
        What::Propose { add, remove } => {
            let mut list: BTreeSet<String> = st.list.iter().cloned().collect();
            for k in add {
                list.insert(key(k)?);
            }
            for k in remove {
                if !list.remove(&key(k)?) {
                    bail!("{k} is not on the list");
                }
            }
            let list: Vec<String> = list.into_iter().collect();
            if list == st.list {
                bail!("that leaves the list as it is (to close a step without a change: `council close`)");
            }
            if list.is_empty() || list.len() > protocol::MAX_ANCHORS {
                bail!("a list has between 1 and {} anchor nodes", protocol::MAX_ANCHORS);
            }
            list
        }
        What::Sign { proposal } => {
            let wanted = proposal.trim().to_ascii_lowercase();
            if wanted.is_empty() || !wanted.bytes().all(|b| b.is_ascii_hexdigit()) {
                bail!("'{proposal}' is not a proposal id");
            }
            // (Asked for by id: the node lists it first, however many others there are.)
            st = fetch_status(&client, &base, Some(&me), Some(&wanted)).await?.0;
            let hits: Vec<&Proposal> = st.proposals.iter().filter(|p| p.id.starts_with(&wanted)).collect();
            match hits.as_slice() {
                [one] => one.anchors.clone(),
                [] => bail!("no proposal for step {step} starts with '{wanted}' (`bsb-mesh council status` lists them)"),
                _ => bail!("several proposals start with '{wanted}': give more of the id"),
            }
        }
        What::Veto | What::Close => st.list.clone(),
    };
    let target_id = council::proposal_id(&st.network_id, st.epoch, step, &target);
    if !st.proposals.iter().any(|p| p.id == target_id) && st.proposals_total > st.proposals.len() {
        // (So that its signatures so far are counted right below.)
        st = fetch_status(&client, &base, Some(&me), Some(&target_id)).await?.0;
    }
    if st.step_in_progress != step {
        bail!("the step in progress changed while this command was running: run it again");
    }
    if st.signed_by_signer.contains(&target_id) {
        bail!("this node has already signed that for step {step}");
    }
    // A signature that helps complete a second proposal close to the end of a notice period can
    // reach some nodes before the end of their period and others after.
    let others_pending: Vec<&Pending> = st.pending.iter().filter(|p| p.proposal != target_id).collect();
    let guard_ms = (12 * 3_600_000u64).min(st.notice_secs * 1000 / 2);
    if others_pending.iter().any(|p| p.ripe_at_ms.saturating_sub(st.now_ms) < guard_ms) {
        bail!(
            "another proposal for step {step} is complete and its notice period ends in less than {} on this \
             node. A signature for anything else this late could complete a second proposal on some nodes \
             before the end of their period and on others after, and split the network. Let that change \
             settle and undo it with a new proposal, or ask the holder of the genesis key.",
            span(guard_ms)
        );
    }
    let differ_note = "one of this node's pinned peers decided a step differently from this node: it may not be \
                       looking at the step the network is at. Resolve that first (`bsb-mesh council status`), \
                       or pass --force";
    match what {
        What::Veto => {
            if others_pending.is_empty() {
                bail!(
                    "no complete proposal is pending for step {step}: there is nothing to veto \
                     (to bury proposals that never completed, use `council close`)"
                );
            }
            if st.pinned_peers.differ > 0 && !at.force {
                bail!("{differ_note}.");
            }
        }
        _ => {
            if let Some(other) = st.signed_by_signer.first() {
                bail!(
                    "this node has already signed another proposal for step {step} ({}). A second signature \
                     can complete two proposals, and then the step is void. If stopping a pending change is \
                     what you want, use `bsb-mesh council veto`.",
                    short(other)
                );
            }
            if st.pinned_peers.differ > 0 && !at.force {
                bail!("{differ_note}.");
            }
        }
    }

    let already = st.proposals.iter().find(|p| p.id == target_id).map(|p| p.signers.len()).unwrap_or(0);
    println!("Network  : {}", st.network_id);
    println!("Epoch    : {}   step: {step}", st.epoch);
    println!("Proposal : {}", short(&target_id));
    print_change(&st.list, &target);
    println!("Signatures after this one: {} of {} needed.", already + 1, st.needed);
    if !others_pending.is_empty() {
        println!(
            "Another proposal for this step is complete already. Once this one is complete too, there are two: \
             the step is void and the list stays as it is."
        );
    } else if target == st.list {
        println!(
            "Once complete, and after {} without a second complete proposal, the step's number is used up; \
             the list stays as it is.",
            span(st.notice_secs * 1000)
        );
    } else {
        println!(
            "Once complete it is in force after {} without a second complete proposal, and {} more.",
            span(st.notice_secs * 1000),
            span(st.grace_secs * 1000)
        );
        if st.on_its_own && target.len() > 1 {
            println!(
                "NOTE: this node has no pinned peers. Once the list names another anchor node, it needs \
                 pinned peers ([federation] pinned_peers: the other anchor nodes) to follow any further change."
            );
        }
    }
    if target != st.list {
        println!(
            "Statements of anchor nodes this adds count from then on, whenever they were made; \
             statements of anchor nodes it removes stop counting."
        );
    }
    if at.dry_run {
        println!("(dry run: nothing signed)");
        return Ok(());
    }
    let payload = serde_json::to_value(protocol::CouncilAppointPayload {
        network: st.network_id.clone(),
        epoch: st.epoch,
        seq: step,
        anchors: target,
    })?;
    let ev = SignedEvent::build_and_sign(
        &kp,
        EventOrigin::Native,
        EventKind::CouncilAppoint,
        payload,
        now_unix_ms(),
        cfg.network.submit_pow_bits,
    )?;
    if let Some(path) = at.out {
        std::fs::write(&path, serde_json::to_string_pretty(&ev)?)?;
        println!("Signed. Written to {} (POST it to a node's /fed/v1/events to publish it).", path.display());
        return Ok(());
    }
    let res: FedIngestResponse = client
        .post(format!("{base}/fed/v1/events"))
        .json(&serde_json::json!({ "events": [ev] }))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    if res.accepted + res.duplicates == 0 {
        bail!("the node did not take the record: {}", res.errors.join("; "));
    }
    println!("Signed and published through {base}. `bsb-mesh council status --url {base}` shows how it stands.");
    Ok(())
}

/// The network this config and its database add up to, the database, and where the chain is kept.
fn local(config: &Path) -> Result<(CouncilRules, rusqlite::Connection, PathBuf)> {
    let cfg = Config::load(config)?;
    let conn = rusqlite::Connection::open_with_flags(&cfg.node.db_path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
        .with_context(|| format!("no database at {} (start the node once first)", cfg.node.db_path.display()))?;
    let genesis = db::genesis::compute_genesis_fingerprint(&conn)?.unwrap_or_else(|| "none".to_string());
    let net = NetworkParams::resolve(&cfg.network, &genesis)?;
    Ok((MembershipRules::from_network(&net).council, conn, ChainStore::path_for(&cfg.node.db_path)))
}

/// The chain on disk if it is this network's, else a fresh one.
fn chain_on_disk(path: &Path, rules: &CouncilRules, now_ms: u64) -> Result<ChainState> {
    Ok(ChainStore::read_file(path)?
        .filter(|c| c.network_id == rules.network_id)
        .unwrap_or_else(|| ChainState::new(rules, false, now_ms)))
}

fn no_chain_without_notice(rules: &CouncilRules) -> Result<()> {
    if rules.notice_secs == 0 {
        bail!("this network has no notice period: its anchor list follows from the records alone, there is no history to keep");
    }
    Ok(())
}

async fn adopt(config: &Path, from: &str, yes: bool) -> Result<()> {
    let (rules, conn, path) = local(config)?;
    no_chain_without_notice(&rules)?;
    let base = from.trim_end_matches('/');
    let report: PeerReport = http()?
        .get(format!("{base}/fed/v1/council"))
        .send()
        .await
        .with_context(|| format!("cannot reach {base}"))?
        .error_for_status()?
        .json()
        .await?;
    let records = db::repo::load_all_council_records(&conn)?;
    let now = now_unix_ms();
    let (got, chain) = ChainStore::update_file(&path, |on_disk| {
        let mut chain = on_disk
            .filter(|c| c.network_id == rules.network_id)
            .unwrap_or_else(|| ChainState::new(&rules, false, now));
        let got = chain.adopt_from(&rules, &records, &report, now)?;
        if !got.replaced.is_empty() && !yes {
            bail!(
                "that would replace step(s) {:?}, which are final on this node with another outcome (or not \
                 decided there). A final step is this node's own record of what it saw; replace it only if \
                 you trust {base} over it. Run again with --yes to go ahead.",
                got.replaced
            );
        }
        Ok((chain.clone(), (got, chain)))
    })?;
    println!(
        "Took the history of the anchor list from {base}: epoch {}, {} of the {} step(s) it reports, {} anchor node(s) in force.",
        chain.epoch,
        got.taken,
        got.reported,
        chain.applied_list().len()
    );
    if let Some(why) = &got.stopped {
        println!("It stops there: {why}.");
    }
    if !got.replaced.is_empty() {
        println!("Replaced on this node: step(s) {:?}.", got.replaced);
    }
    println!(
        "This node is established; its step in progress is {}.{}",
        chain.step_in_progress(),
        if chain.pending.is_empty() {
            " A proposal that is complete for that step starts its notice period on this node when the node next looks."
        } else {
            " The proposals pending for that step keep the time this node first saw them."
        }
    );
    println!("A running node reads the file at its next pass (within a minute).");
    Ok(())
}

fn establish(config: &Path, yes: bool) -> Result<()> {
    let (rules, conn, path) = local(config)?;
    no_chain_without_notice(&rules)?;
    let now = now_unix_ms();
    if chain_on_disk(&path, &rules, now)?.established {
        println!("This node is established already.");
        return Ok(());
    }
    // "Nothing has been decided in this epoch" is not something a node can be told where the
    // records it holds say otherwise: any signature of a member for a step of this epoch.
    let records = db::repo::load_all_council_records(&conn)?;
    if !council::nothing_signed_in_epoch(&rules, &records) {
        bail!(
            "the anchor nodes have signed changes of the list in this epoch, and this node has no record of how \
             that went. Take the history from a node that has it: `bsb-mesh council adopt --from URL`, or from a \
             backup of this node's chain file: `bsb-mesh council import FILE`. If no node has it any more, the \
             holder of the genesis key names the list anew (`bsb-mesh appoint`); after that this command works."
        );
    }
    if !yes {
        bail!(
            "This tells the node that nothing has been decided about the anchor list in the current epoch, and \
             that it knows the list from here on.\n\
             Right for: the first node to speak after a new network definition, or after an appointment by the \
             genesis key when every node lost its record.\n\
             Wrong for a node that joined later, and for a node that lost its files in a network that has \
             other nodes (the records that would show a history may simply not have arrived yet): give it \
             pinned peers, or use `bsb-mesh council adopt --from URL`.\n\
             Run again with --yes to go ahead."
        );
    }
    ChainStore::update_file(&path, |on_disk| {
        let mut chain = on_disk
            .filter(|c| c.network_id == rules.network_id)
            .unwrap_or_else(|| ChainState::new(&rules, false, now));
        chain.establish();
        Ok((chain, ()))
    })?;
    println!("Done. A running node reads the file at its next pass (within a minute).");
    Ok(())
}

fn export(config: &Path, out: Option<PathBuf>) -> Result<()> {
    let (rules, _conn, path) = local(config)?;
    let chain = ChainStore::read_file(&path)?
        .filter(|c| c.network_id == rules.network_id)
        .ok_or_else(|| anyhow!("this node has no record of the anchor list for its network yet ({})", path.display()))?;
    let text = serde_json::to_string_pretty(&chain)?;
    match out {
        Some(p) => {
            std::fs::write(&p, text)?;
            println!("Written to {}", p.display());
        }
        None => println!("{text}"),
    }
    Ok(())
}

fn import(config: &Path, file: &Path) -> Result<()> {
    let (rules, _conn, path) = local(config)?;
    no_chain_without_notice(&rules)?;
    let text = std::fs::read_to_string(file).with_context(|| format!("cannot read {}", file.display()))?;
    let other: ChainState =
        serde_json::from_str(&text).with_context(|| format!("{} is not an exported chain", file.display()))?;
    let now = now_unix_ms();
    let chain = ChainStore::update_file(&path, |on_disk| {
        let mut chain = on_disk
            .filter(|c| c.network_id == rules.network_id)
            .unwrap_or_else(|| ChainState::new(&rules, false, now));
        chain.import(&rules, other, now)?;
        Ok((chain.clone(), chain))
    })?;
    println!(
        "Imported: epoch {}, {} final step(s), {} anchor node(s) in force. A running node reads the file at its next pass (within a minute).",
        chain.epoch,
        chain.decided.len(),
        chain.applied_list().len()
    );
    Ok(())
}
