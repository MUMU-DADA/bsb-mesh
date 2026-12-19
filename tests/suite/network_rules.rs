//! Tests for the network definition (rule set 4): one genesis root, one set of rules, and therefore
//! one result on every node that holds the same records.
//! Proof-of-work difficulty is lowered for speed; that is part of the test network's definition.

use bsb_mesh::api::build_router;
use bsb_mesh::config::Config;
use bsb_mesh::crypto::NodeKeyPair;
use bsb_mesh::db::genesis::{compute_genesis_fingerprint, import_database_zip};
use bsb_mesh::db::IngestSource;
use bsb_mesh::federation::{sync_one_peer_fast, sync_one_peer_stats_rollups, vouch_for_own_bridge};
use bsb_mesh::protocol::{
    now_unix_ms, unix_ms_to_cst_date, CidMigratePayload, DailySkipEntry, EventKind, EventOrigin,
    SegmentSubmitPayload, SegmentVotePayload, SignedEvent, SignedStatsRollup, TrustAction,
    TrustAttestPayload, TrustSubjectType, VoteType,
};
use bsb_mesh::state::AppState;
use serde_json::Value;
use std::fs::File;
use std::io::Write;
use std::net::SocketAddr;
use std::path::Path;
use tokio::net::TcpListener;
use zip::write::SimpleFileOptions;

const SUBMIT_BITS: u32 = 8;
const VOTE_BITS: u32 = 6;

const SPONSOR_TIMES_HEADER: &str = "videoID,startTime,endTime,votes,locked,UUID,userID,timeSubmitted,views,category,actionType,service,videoDuration,hidden,shadowHidden,hashedVideoID,cid,description\n";

fn temp_dir(tag: &str) -> crate::common::TempDir {
    crate::common::temp_dir(&format!("net_{tag}"))
}


fn node_cfg(dir: &Path, name: &str) -> Config {
    let mut cfg = Config::default();
    // (No notice period: the anchor list follows from the records alone, as these tests assume.)
    cfg.network.council_notice_secs = 0;
    let d = dir.join(name);
    std::fs::create_dir_all(&d).unwrap();
    cfg.node.db_path = d.join("bsb-mesh.db");
    cfg.node.node_key_path = d.join("node.key");
    cfg.node.bridge_key_path = d.join("bridge.key");
    cfg.node.read_pool_size = 4;
    cfg.federation.reject_private_peers = false;
    cfg.pow.adaptive_surge_per_sec = 0;
    cfg.network.submit_pow_bits = SUBMIT_BITS;
    cfg.network.vote_pow_bits = VOTE_BITS;
    cfg
}

async fn spawn(mut cfg: Config) -> (AppState, String) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let url = format!("http://{addr}");
    cfg.node.listen = addr.to_string();
    cfg.node.public_url = url.clone();
    let state = AppState::build(cfg).unwrap();
    let router = build_router(state.clone());
    tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });
    (state, url)
}

fn write_zip(path: &Path, files: &[(&str, String)]) {
    let f = File::create(path).unwrap();
    let mut zw = zip::ZipWriter::new(f);
    for (name, content) in files {
        zw.start_file(*name, SimpleFileOptions::default()).unwrap();
        zw.write_all(content.as_bytes()).unwrap();
    }
    zw.finish().unwrap();
}

fn hex_id(n: u64) -> String {
    format!("{n:064x}")
}

fn submit(kp: &NodeKeyPair, origin: EventOrigin, video: &str, start_ms: u64, legacy: Option<String>) -> SignedEvent {
    SignedEvent::build_and_sign(
        kp,
        origin,
        EventKind::SegmentSubmit,
        serde_json::to_value(SegmentSubmitPayload {
            video_id: video.into(),
            cid: "100".into(),
            start_ms,
            end_ms: start_ms + 20_000,
            video_duration_ms: 600_000,
            category: "sponsor".into(),
            action_type: "skip".into(),
            description: "".into(),
            service: "Bilibili".into(),
            legacy_user_hash: legacy,
        })
        .unwrap(),
        now_unix_ms(),
        SUBMIT_BITS,
    )
    .unwrap()
}

fn vote(kp: &NodeKeyPair, origin: EventOrigin, target: &str, vt: VoteType, legacy: Option<String>) -> SignedEvent {
    SignedEvent::build_and_sign(
        kp,
        origin,
        EventKind::SegmentVote,
        serde_json::to_value(SegmentVotePayload {
            target_uuid: target.into(),
            service: "Bilibili".into(),
            rev: 1,
            vote_type: vt,
            category: None,
            legacy_user_hash: legacy,
        })
        .unwrap(),
        now_unix_ms(),
        VOTE_BITS,
    )
    .unwrap()
}

fn attest_at(
    kp: &NodeKeyPair,
    subject_type: TrustSubjectType,
    subject_id: &str,
    action: TrustAction,
    category: Option<&str>,
    created_at: u64,
) -> SignedEvent {
    SignedEvent::build_and_sign(
        kp,
        EventOrigin::Native,
        EventKind::TrustAttest,
        serde_json::to_value(TrustAttestPayload {
            subject_type,
            subject_id: subject_id.into(),
            action,
            category: category.map(|c| c.to_string()),
            service: (subject_type == TrustSubjectType::VideoCategory).then(|| "Bilibili".to_string()),
            reason: String::new(),
            expires_at: None,
            subject_ids: Vec::new(),
        })
        .unwrap(),
        created_at,
        SUBMIT_BITS,
    )
    .unwrap()
}

fn attest(kp: &NodeKeyPair, subject_type: TrustSubjectType, subject_id: &str, action: TrustAction) -> SignedEvent {
    attest_at(kp, subject_type, subject_id, action, None, crate::common::monotonic_now_ms())
}

async fn ingest(state: &AppState, events: Vec<SignedEvent>, source: IngestSource) -> (usize, usize) {
    let res = state.verify_and_ingest_batch(events, source).await.unwrap();
    (res.accepted, res.rejected)
}

/// Every row and every column of the materialized result a node serves from.
async fn dump_view(state: &AppState) -> Vec<String> {
    state
        .db
        .reader
        .with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT segment_id, video_id, cid, hash_full, hash_prefix4, start_ms, end_ms,
                        video_duration_ms, category, action_type, description, service, author,
                        contributor_id, origin, votes, vote_score, locked, hidden, views,
                        time_submitted_ms
                 FROM segments_view ORDER BY segment_id",
            )?;
            let cols = stmt.column_count();
            let mut rows = stmt.query([])?;
            let mut out = Vec::new();
            while let Some(r) = rows.next()? {
                let mut line = String::new();
                for i in 0..cols {
                    line.push_str(&format!("{:?}|", r.get_ref(i)?));
                }
                out.push(line);
            }
            Ok(out)
        })
        .await
        .unwrap()
}

async fn row(state: &AppState, segment_id: &str) -> (i64, i64, String, String) {
    let id = segment_id.to_string();
    state
        .db
        .reader
        .with_conn(move |conn| {
            Ok(conn.query_row(
                "SELECT votes, hidden, category, contributor_id FROM segments_view WHERE segment_id = ?1",
                [id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )?)
        })
        .await
        .unwrap()
}

/// 1. The heart of it: three nodes with different keys and different local settings, fed the same
///    records in three different orders, end up with byte-identical results.
#[tokio::test]
async fn same_records_give_the_same_result_on_every_node() {
    let root = temp_dir("same");
    let vip_user = hex_id(0x71);
    let zip = root.join("database.zip");
    write_zip(
        &zip,
        &[
            (
                "sponsorTimes.csv",
                format!(
                    "{SPONSOR_TIMES_HEADER}\
                     BVgenA,10.0,40.0,0,0,gen-a,{old},1700000000000,7,sponsor,skip,Bilibili,600.0,0,0,,100,\n\
                     BVgenB,10.0,40.0,2,1,gen-b,{old},1700000000000,9,intro,skip,Bilibili,600.0,0,0,,100,\n\
                     BVgenC,10.0,40.0,1,0,gen-c,{old2},1700000000000,3,sponsor,skip,Bilibili,600.0,0,0,,100,\n",
                    old = hex_id(0x01),
                    old2 = hex_id(0x02),
                ),
            ),
            ("vipUsers.csv", format!("userID\n{vip_user}\n")),
            (
                "lockCategories.csv",
                "videoID,category,actionType,reason,service\nBVlock,sponsor,skip,clean,Bilibili\n".to_string(),
            ),
        ],
    );

    let founder = NodeKeyPair::generate();
    let mut cfgs: Vec<Config> = ["a", "b", "c"].iter().map(|n| node_cfg(&root, n)).collect();
    for cfg in cfgs.iter_mut() {
        cfg.network.seed_keys = vec![founder.pubkey_hex()];
        import_database_zip(&cfg.node.db_path, &zip, None).unwrap();
    }
    // Local settings that must make no difference to the result.
    cfgs[1].pow.max_daily_submits_per_untrusted = 1;
    cfgs[1].pow.max_daily_votes_per_untrusted = 1;
    cfgs[1].legacy_bridge.enabled = false;
    cfgs[1].legacy_bridge.enforce_mainline_vote_rules = false;
    cfgs[1].stats.enabled = false;
    cfgs[2].node.read_pool_size = 2;
    cfgs[2].bsb_api.empty_status = 404;
    cfgs[2].federation.enable_peer_discovery = false;
    let mut nodes = Vec::new();
    for cfg in cfgs {
        nodes.push(spawn(cfg).await.0);
    }
    assert_eq!(nodes[0].db.network.network_id, nodes[1].db.network.network_id);
    assert_eq!(nodes[0].db.network.network_id, nodes[2].db.network.network_id);

    let member = NodeKeyPair::generate();
    let good_bridge = NodeKeyPair::generate();
    let rogue_bridge = NodeKeyPair::generate();
    let outsider = NodeKeyPair::generate();
    let anon1 = NodeKeyPair::generate();
    let anon2 = NodeKeyPair::generate();
    let t0 = now_unix_ms();

    let s1 = submit(&anon1, EventOrigin::Native, "BVone", 30_000, None);
    let s2 = submit(&anon2, EventOrigin::Native, "BVtwo", 30_000, None);
    let s3 = submit(&good_bridge, EventOrigin::Bridge, "BVthree", 30_000, Some(hex_id(0x33)));
    let s4 = submit(&anon1, EventOrigin::Native, "BVlock", 30_000, None);
    let s5 = submit(&rogue_bridge, EventOrigin::Bridge, "BVfive", 30_000, Some(hex_id(0x01)));

    let mut events: Vec<SignedEvent> = vec![
        // The founder's unit: the founder (the anchor node) and two keys sign for each other.
        attest(&founder, TrustSubjectType::Pubkey, &member.pubkey_hex(), TrustAction::Trust),
        attest(&member, TrustSubjectType::Pubkey, &founder.pubkey_hex(), TrustAction::Trust),
        attest(&founder, TrustSubjectType::Pubkey, &good_bridge.pubkey_hex(), TrustAction::Trust),
        attest(&good_bridge, TrustSubjectType::Pubkey, &founder.pubkey_hex(), TrustAction::Trust),
        s1.clone(),
        s2.clone(),
        s3.clone(),
        s4.clone(),
        s5.clone(),
        // s1: a crowd of throw-away keys votes it down, a member votes it up.
        vote(&member, EventOrigin::Native, &s1.event_id, VoteType::Up, None),
        // gen-a: a genesis VIP behind the vouched bridge votes it down.
        vote(&good_bridge, EventOrigin::Bridge, "gen-a", VoteType::Down, Some(vip_user.clone())),
        // gen-c: an ordinary user behind the vouched bridge votes it up.
        vote(&good_bridge, EventOrigin::Bridge, "gen-c", VoteType::Up, Some(hex_id(0x44))),
        // gen-b is locked: the member re-categorises it, the crowd cannot pull it down.
        SignedEvent::build_and_sign(
            &member,
            EventOrigin::Native,
            EventKind::SegmentVote,
            serde_json::to_value(SegmentVotePayload {
                target_uuid: "gen-b".into(),
                service: "Bilibili".into(),
                rev: 1,
                vote_type: VoteType::Category,
                category: Some("outro".into()),
                legacy_user_hash: None,
            })
            .unwrap(),
            now_unix_ms(),
            VOTE_BITS,
        )
        .unwrap(),
        // The anchor node moves BVone's segments to a new cid.
        SignedEvent::build_and_sign(
            &founder,
            EventOrigin::Native,
            EventKind::SegmentCidMigrate,
            serde_json::to_value(CidMigratePayload {
                video_id: "BVone".into(),
                old_cid: "100".into(),
                new_cid: "200".into(),
                service: "Bilibili".into(),
                reason: "re-upload".into(),
            })
            .unwrap(),
            now_unix_ms(),
            SUBMIT_BITS,
        )
        .unwrap(),
        // Moderation by the founder: ban a legacy user, ban a key, lock a category.
        attest(&founder, TrustSubjectType::LegacyUser, &hex_id(0x02), TrustAction::Ban),
        attest(&founder, TrustSubjectType::Pubkey, &anon2.pubkey_hex(), TrustAction::Ban),
        attest_at(&founder, TrustSubjectType::VideoCategory, "BVthree", TrustAction::Lock, Some("sponsor"), t0),
        // The founder hides s5 and later takes it back (two attestations, dated in that order).
        attest_at(&founder, TrustSubjectType::Segment, &s5.event_id, TrustAction::Hide, None, t0),
        attest_at(&founder, TrustSubjectType::Segment, &s5.event_id, TrustAction::Revoke, None, t0 + 5),
        // Somebody who is not a member tries all of the above.
        attest(&outsider, TrustSubjectType::Pubkey, &rogue_bridge.pubkey_hex(), TrustAction::Trust),
        attest(&outsider, TrustSubjectType::Segment, &s1.event_id, TrustAction::Hide),
        attest(&outsider, TrustSubjectType::Pubkey, &member.pubkey_hex(), TrustAction::Ban),
    ];
    for _ in 0..6 {
        events.push(vote(&NodeKeyPair::generate(), EventOrigin::Native, &s1.event_id, VoteType::Down, None));
        events.push(vote(&NodeKeyPair::generate(), EventOrigin::Native, "gen-b", VoteType::Down, None));
    }
    // A bridge nobody vouches for stuffs votes under many legacy IDs, the VIP's among them.
    for i in 0..8u64 {
        events.push(vote(&rogue_bridge, EventOrigin::Bridge, "gen-c", VoteType::Down, Some(hex_id(0x900 + i))));
    }
    events.push(vote(&rogue_bridge, EventOrigin::Bridge, &s3.event_id, VoteType::Down, Some(vip_user.clone())));

    // Node A: in the order written. Node B: backwards, one event at a time (votes before their
    // segments, members' votes before the attestations that make them members). Node C: shuffled
    // into uneven batches.
    let n = events.len();
    assert_eq!(ingest(&nodes[0], events.clone(), IngestSource::PeerPull).await, (n, 0));
    for ev in events.iter().rev() {
        assert_eq!(ingest(&nodes[1], vec![ev.clone()], IngestSource::PeerPull).await, (1, 0));
    }
    let mut shuffled = events.clone();
    shuffled.sort_by(|a, b| a.event_id.cmp(&b.event_id));
    for chunk in shuffled.chunks(7) {
        ingest(&nodes[2], chunk.to_vec(), IngestSource::PeerPull).await;
    }

    let view_a = dump_view(&nodes[0]).await;
    assert_eq!(view_a.len(), 8, "3 genesis + 5 submitted segments");
    assert_eq!(view_a, dump_view(&nodes[1]).await, "same records, other order, other local settings");
    assert_eq!(view_a, dump_view(&nodes[2]).await);
    for other in [&nodes[1], &nodes[2]] {
        let (ta, tb) = (nodes[0].db.current_trust(), other.db.current_trust());
        assert!(ta.diff_affected(&tb).is_empty());
        assert_eq!(ta.trusted_pubkeys.len(), 3);
    }

    // And the result is the intended one, not merely the same one.
    let (votes, hidden, _, _) = row(&nodes[1], &s1.event_id).await;
    assert_eq!((votes, hidden), (1, 0), "member +2, crowd capped at -1");
    assert_eq!(row(&nodes[1], "gen-a").await.0, -2, "a genesis VIP behind a vouched bridge keeps a moderator's weight");
    assert_eq!(row(&nodes[1], "gen-c").await.1, 1, "its submitter was banned");
    let (votes_b, _, cat_b, _) = row(&nodes[1], "gen-b").await;
    assert_eq!((votes_b, cat_b.as_str()), (2, "outro"), "locked: only the member's vote took effect");
    assert_eq!(row(&nodes[1], &s2.event_id).await.1, 1, "its author's key was banned");
    let (v3, h3, _, who3) = row(&nodes[1], &s3.event_id).await;
    assert_eq!((v3, h3), (0, 1), "locked category hides a bridge submission; the rogue bridge's 'VIP' is crowd");
    assert_eq!(who3, hex_id(0x33), "users of a vouched bridge appear under their own ID");
    assert_eq!(row(&nodes[1], &s4.event_id).await.1, 1, "genesis lock on (BVlock, sponsor)");
    let (_, h5, _, who5) = row(&nodes[1], &s5.event_id).await;
    assert_eq!(h5, 0, "hide then revoke: the newer attestation wins on every node");
    assert!(who5.starts_with("bridge:"), "an unvouched bridge cannot pass its user off as a genesis user");
}

/// 2. A node is nobody special to itself: its own key's votes and attestations, its own bridge's
///    users and its own skip counts are treated exactly as every other node treats them.
#[tokio::test]
async fn a_node_gives_itself_no_special_treatment() {
    let root = temp_dir("self");
    let zip = root.join("database.zip");
    let gen_row = |id: &str, views: u32| {
        format!("BV{id},10.0,40.0,0,0,{id},{},1700000000000,{views},sponsor,skip,Bilibili,600.0,0,0,,100,\n", hex_id(1))
    };
    write_zip(
        &zip,
        &[(
            "sponsorTimes.csv",
            format!(
                "{SPONSOR_TIMES_HEADER}{}{}{}{}",
                gen_row("gen-a", 7),
                gen_row("gen-v", 0),
                gen_row("gen-h", 0),
                gen_row("gen-z", 0)
            ),
        )],
    );
    let founder = NodeKeyPair::generate();
    let mut cfg = node_cfg(&root, "a");
    cfg.network.seed_keys = vec![founder.pubkey_hex()];
    import_database_zip(&cfg.node.db_path, &zip, None).unwrap();
    let (state, url) = spawn(cfg).await;
    let http = reqwest::Client::new();
    let own = state.node_kp.clone();

    // Not an anchor node: its downvote is one crowd vote, its "hide" is ignored.
    assert!(!vouch_for_own_bridge(&state).await.unwrap());
    let own_events = vec![
        vote(&own, EventOrigin::Native, "gen-v", VoteType::Down, None),
        attest(&own, TrustSubjectType::Segment, "gen-h", TrustAction::Hide),
    ];
    assert_eq!(ingest(&state, own_events, IngestSource::Local).await, (2, 0));
    assert_eq!(row(&state, "gen-v").await.0, -1);
    assert_eq!(row(&state, "gen-h").await.1, 0);

    // Its own skip counts are recorded but appear in no total, on this node or any other.
    assert!(state.record_view("203.0.113.9", "gen-z"));
    state.flush_view_buffer().await;
    let ov: Value = http.get(format!("{url}/api/overview")).send().await.unwrap().json().await.unwrap();
    assert_eq!(ov["totals"]["skips"], 7, "only the genesis views");

    // The network's anchor node and this node's key sign for each other: the key joins the
    // anchor's unit, so its
    // vote now counts in full (also the one it cast before). Nothing else changes: only anchor
    // nodes decide what is hidden, and only anchor nodes' skip counts enter the totals. A node
    // becomes an anchor node by an appointment of the genesis key, not by an anchor's signature.
    let vouch = attest(&founder, TrustSubjectType::Pubkey, &own.pubkey_hex(), TrustAction::Trust);
    assert_eq!(ingest(&state, vec![vouch], IngestSource::DirectPost).await, (1, 0));
    assert_eq!(row(&state, "gen-v").await.0, -1, "one signature does not make a unit");
    let back = attest(&own, TrustSubjectType::Pubkey, &founder.pubkey_hex(), TrustAction::Trust);
    assert_eq!(ingest(&state, vec![back], IngestSource::Local).await, (1, 0));
    assert_eq!(row(&state, "gen-v").await.0, -2, "a key an anchor node answers for votes in full");
    assert_eq!(row(&state, "gen-h").await.1, 0, "its hide still does not apply");
    assert!(!vouch_for_own_bridge(&state).await.unwrap(), "still not an anchor node");
    let ov: Value = http.get(format!("{url}/api/overview")).send().await.unwrap().json().await.unwrap();
    assert_eq!(ov["totals"]["skips"], 7, "its report still does not count");
    let def: Value = http.get(format!("{url}/fed/v1/network-definition")).send().await.unwrap().json().await.unwrap();
    assert_eq!(def["anchors"].as_array().unwrap().len(), 1);
    assert_eq!(def["anchors"][0], founder.pubkey_hex().as_str());
    assert_eq!(
        def["units"][founder.pubkey_hex().as_str()],
        serde_json::json!([own.pubkey_hex()]),
        "one anchor node, and the key it answers for in its unit"
    );
    assert_eq!(def["network_id"], state.db.network.network_id.as_str());
}

/// 3. Nodes only exchange data inside one network: the same genesis data with another starting
///    list, another genesis key, or other rule parameters, is another network.
#[tokio::test]
async fn other_starting_list_or_rules_is_another_network() {
    let root = temp_dir("netid");
    let founder = NodeKeyPair::generate();
    let mut cfg_a = node_cfg(&root, "a");
    cfg_a.network.seed_keys = vec![founder.pubkey_hex()];
    let mut cfg_same = node_cfg(&root, "same");
    cfg_same.network.seed_keys = vec![founder.pubkey_hex().to_uppercase()];
    let mut cfg_other_seed = node_cfg(&root, "seed");
    cfg_other_seed.network.seed_keys = vec![NodeKeyPair::generate().pubkey_hex()];
    let mut cfg_other_rule = node_cfg(&root, "rule");
    cfg_other_rule.network.seed_keys = vec![founder.pubkey_hex()];
    cfg_other_rule.network.crowd_cap_milli = 2000;
    // The same starting list under somebody else's genesis key is somebody else's network.
    let mut cfg_other_genesis = node_cfg(&root, "genesis");
    cfg_other_genesis.network.seed_keys = vec![founder.pubkey_hex()];
    cfg_other_genesis.network.genesis_keys = vec![NodeKeyPair::generate().pubkey_hex()];

    let (state_a, url_a) = spawn(cfg_a).await;
    let ev = submit(&NodeKeyPair::generate(), EventOrigin::Native, "BVnet", 1_000, None);
    assert_eq!(ingest(&state_a, vec![ev], IngestSource::DirectPost).await, (1, 0));

    for (cfg, expect_sync) in [
        (cfg_same, true),
        (cfg_other_seed, false),
        (cfg_other_rule, false),
        (cfg_other_genesis, false),
    ] {
        let (state, _) = spawn(cfg).await;
        state.peers.add_discovered(&url_a);
        let pulled = sync_one_peer_fast(&state, &url_a).await.unwrap();
        let peer = state.peers.list_all().into_iter().find(|p| p.url == url_a).unwrap();
        assert_eq!(pulled == 1, expect_sync);
        assert_eq!(peer.network_mismatch, !expect_sync);
    }
}

fn appoint(genesis: &NodeKeyPair, network_id: &str, seq: u64, anchors: &[&NodeKeyPair]) -> SignedEvent {
    let mut list: Vec<String> = anchors.iter().map(|k| k.pubkey_hex()).collect();
    list.sort();
    SignedEvent::build_and_sign(
        genesis,
        EventOrigin::Native,
        EventKind::CouncilAppoint,
        serde_json::to_value(bsb_mesh::protocol::CouncilAppointPayload { network: network_id.to_string(), epoch: seq, sub_epoch: 0, seq: 0, anchors: list, rules_version: None, delegate_keys: vec![], delegates_required: 0 })
        .unwrap(),
        now_unix_ms(),
        SUBMIT_BITS,
    )
    .unwrap()
}

fn anchors_of(state: &AppState) -> Vec<String> {
    state.db.current_trust().anchors.iter().cloned().collect()
}

/// 3b. The genesis key of a network names its anchor nodes, on every node of that network, and
///     nobody else can: not an anchor node, not a stranger, not the same key speaking for another
///     network. Who is an anchor node decides whose statements apply, also the ones made before.
#[tokio::test]
async fn the_genesis_key_names_the_anchor_nodes_and_nobody_else_can() {
    let root = temp_dir("appoint");
    let genesis = NodeKeyPair::generate();
    let (first, second) = (NodeKeyPair::generate(), NodeKeyPair::generate());
    let mut cfgs: Vec<Config> = ["a", "b"].iter().map(|n| node_cfg(&root, n)).collect();
    for cfg in cfgs.iter_mut() {
        cfg.network.genesis_keys = vec![genesis.pubkey_hex()];
        cfg.network.seed_keys = vec![first.pubkey_hex()];
    }
    let (state_b, _) = spawn(cfgs.pop().unwrap()).await;
    let (state_a, url_a) = spawn(cfgs.pop().unwrap()).await;
    let net = state_a.db.network.network_id.clone();
    assert_eq!(net, state_b.db.network.network_id);
    state_b.peers.add_discovered(&url_a);

    // Two segments; the first anchor node hides one, the future anchor node "hides" the other.
    let s1 = submit(&NodeKeyPair::generate(), EventOrigin::Native, "BVapp1", 30_000, None);
    let s2 = submit(&NodeKeyPair::generate(), EventOrigin::Native, "BVapp2", 30_000, None);
    let events = vec![
        s1.clone(),
        s2.clone(),
        attest(&first, TrustSubjectType::Segment, &s1.event_id, TrustAction::Hide),
        attest(&second, TrustSubjectType::Segment, &s2.event_id, TrustAction::Hide),
    ];
    assert_eq!(ingest(&state_a, events, IngestSource::DirectPost).await, (4, 0));
    sync_one_peer_fast(&state_b, &url_a).await.unwrap();
    for st in [&state_a, &state_b] {
        assert_eq!(anchors_of(st), vec![first.pubkey_hex()]);
        assert_eq!((row(st, &s1.event_id).await.1, row(st, &s2.event_id).await.1), (1, 0));
    }

    // An anchor node and a stranger try to appoint: the records are kept, nothing changes.
    let stranger = NodeKeyPair::generate();
    let attempts = vec![
        appoint(&first, &net, 1, &[&first, &stranger]),
        appoint(&stranger, &net, 9, &[&stranger]),
    ];
    assert_eq!(ingest(&state_a, attempts, IngestSource::DirectPost).await, (2, 0));
    assert_eq!(anchors_of(&state_a), vec![first.pubkey_hex()]);
    // The genesis key speaking for another network: a record like any other, void here.
    let elsewhere = appoint(&genesis, &"7".repeat(64), 5, &[&stranger]);
    assert_eq!(ingest(&state_a, vec![elsewhere], IngestSource::DirectPost).await, (1, 0));
    assert_eq!(anchors_of(&state_a), vec![first.pubkey_hex()]);

    // The genesis key appoints the second node in the first one's place. Node A is told; Node B
    // hears of it from Node A.
    let change = appoint(&genesis, &net, 1, &[&second]);
    assert_eq!(ingest(&state_a, vec![change], IngestSource::DirectPost).await, (1, 0));
    assert!(sync_one_peer_fast(&state_b, &url_a).await.unwrap() >= 1);
    for st in [&state_a, &state_b] {
        assert_eq!(anchors_of(st), vec![second.pubkey_hex()]);
        assert_eq!(
            (row(st, &s1.event_id).await.1, row(st, &s2.event_id).await.1),
            (0, 1),
            "the first node's hide no longer applies, the second node's earlier one does"
        );
    }
    let def: Value = reqwest::Client::new()
        .get(format!("{url_a}/fed/v1/network-definition"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(def["appointment_seq"], 1);
    assert_eq!(def["genesis_keys"][0], genesis.pubkey_hex().as_str());
    assert_eq!(def["anchors"][0], second.pubkey_hex().as_str());

    // Numbers decide, not arrival: number 3 puts the first node back, and number 2 turning up
    // afterwards changes nothing.
    let third = appoint(&genesis, &net, 3, &[&first]);
    let late_second = appoint(&genesis, &net, 2, &[&stranger]);
    assert_eq!(ingest(&state_a, vec![third], IngestSource::DirectPost).await, (1, 0));
    assert_eq!(ingest(&state_a, vec![late_second], IngestSource::DirectPost).await, (1, 0));
    sync_one_peer_fast(&state_b, &url_a).await.unwrap();
    for st in [&state_a, &state_b] {
        assert_eq!(anchors_of(st), vec![first.pubkey_hex()]);
        assert_eq!((row(st, &s1.event_id).await.1, row(st, &s2.event_id).await.1), (1, 0));
    }
    assert_eq!(dump_view(&state_a).await, dump_view(&state_b).await);
}

/// 3c. A network can ask for several genesis keys to agree. One of them alone appoints nobody.
#[tokio::test]
async fn several_genesis_keys_have_to_sign_the_same_appointment() {
    let root = temp_dir("appoint2");
    let keys: Vec<NodeKeyPair> = (0..3).map(|_| NodeKeyPair::generate()).collect();
    let (first, second) = (NodeKeyPair::generate(), NodeKeyPair::generate());
    let mut cfg = node_cfg(&root, "a");
    cfg.network.genesis_keys = keys.iter().map(|k| k.pubkey_hex()).collect();
    cfg.network.genesis_keys_required = 2;
    cfg.network.seed_keys = vec![first.pubkey_hex()];
    let (state, _) = spawn(cfg).await;
    let net = state.db.network.network_id.clone();

    assert_eq!(ingest(&state, vec![appoint(&keys[0], &net, 1, &[&second])], IngestSource::DirectPost).await, (1, 0));
    assert_eq!(anchors_of(&state), vec![first.pubkey_hex()], "one signature of the two asked for");
    // A second key signing another list under the same number does not complete it.
    assert_eq!(ingest(&state, vec![appoint(&keys[1], &net, 1, &[&first, &second])], IngestSource::DirectPost).await, (1, 0));
    assert_eq!(anchors_of(&state), vec![first.pubkey_hex()]);
    // The same number and the same list from a second key does.
    assert_eq!(ingest(&state, vec![appoint(&keys[2], &net, 1, &[&second])], IngestSource::DirectPost).await, (1, 0));
    assert_eq!(anchors_of(&state), vec![second.pubkey_hex()]);
    assert_eq!(state.db.current_trust().council.signers.len(), 2);
}

/// 3d. What depends on HOW MANY anchor nodes there are is worked out again when that number
///     changes, also where no signer's own standing changed: a cid migration two of three signed
///     stops applying among four (three are needed), and applies again with a third signature.
#[tokio::test]
async fn a_bigger_council_recounts_what_fewer_anchor_nodes_decided() {
    let root = temp_dir("recount");
    let genesis = NodeKeyPair::generate();
    let keys: Vec<NodeKeyPair> = (0..4).map(|_| NodeKeyPair::generate()).collect();
    let mut cfg = node_cfg(&root, "a");
    cfg.network.genesis_keys = vec![genesis.pubkey_hex()];
    cfg.network.seed_keys = keys[..3].iter().map(|k| k.pubkey_hex()).collect();
    let (state, _) = spawn(cfg).await;
    let net = state.db.network.network_id.clone();
    let cid_of = |id: String| {
        let state = state.clone();
        async move {
            state
                .db
                .reader
                .with_conn(move |conn| {
                    Ok(conn.query_row("SELECT cid FROM segments_view WHERE segment_id = ?1", [id], |r| {
                        r.get::<_, String>(0)
                    })?)
                })
                .await
                .unwrap()
        }
    };
    let migrate = |kp: &NodeKeyPair| {
        SignedEvent::build_and_sign(
            kp,
            EventOrigin::Native,
            EventKind::SegmentCidMigrate,
            serde_json::to_value(CidMigratePayload {
                video_id: "BVrecount".into(),
                old_cid: "100".into(),
                new_cid: "200".into(),
                service: "Bilibili".into(),
                reason: String::new(),
            })
            .unwrap(),
            now_unix_ms(),
            SUBMIT_BITS,
        )
        .unwrap()
    };

    // (The helper submits under cid "100".)
    let seg = submit(&NodeKeyPair::generate(), EventOrigin::Native, "BVrecount", 30_000, None);
    let events = vec![seg.clone(), migrate(&keys[0]), migrate(&keys[1])];
    assert_eq!(ingest(&state, events, IngestSource::DirectPost).await, (3, 0));
    assert_eq!(cid_of(seg.event_id.clone()).await, "200", "two of three anchor nodes signed");

    let four: Vec<&NodeKeyPair> = keys.iter().collect();
    assert_eq!(ingest(&state, vec![appoint(&genesis, &net, 1, &four)], IngestSource::DirectPost).await, (1, 0));
    assert_eq!(anchors_of(&state).len(), 4);
    assert_eq!(cid_of(seg.event_id.clone()).await, "100", "two of four is not more than half");

    assert_eq!(ingest(&state, vec![migrate(&keys[2])], IngestSource::DirectPost).await, (1, 0));
    assert_eq!(cid_of(seg.event_id.clone()).await, "200", "three of four");
}

/// 3e. Several anchor nodes hold authority together. With three of them: a statement needs two,
///     the votes of one anchor node's unit count for one vote at most, a segment goes out of
///     service only when two units are against it (also one the genesis data left at -1), a
///     category changes only when two units back the new one, and the crowd tips none of these.
#[tokio::test]
async fn several_anchor_nodes_decide_together() {
    let root = temp_dir("together");
    let (vip, user1, user2, banned_user) = (hex_id(0x71), hex_id(0x11), hex_id(0x12), hex_id(0x66));
    let zip = root.join("database.zip");
    write_zip(
        &zip,
        &[
            (
                "sponsorTimes.csv",
                format!(
                    "{SPONSOR_TIMES_HEADER}\
                     BVt0,10.0,40.0,0,0,t-zero,{old},1700000000000,7,sponsor,skip,Bilibili,600.0,0,0,,100,\n\
                     BVt1,10.0,40.0,-1,0,t-minus,{old},1700000000000,7,sponsor,skip,Bilibili,600.0,0,0,,100,\n\
                     BVt2,10.0,40.0,0,0,t-cat,{old},1700000000000,7,sponsor,skip,Bilibili,600.0,0,0,,100,\n\
                     BVt3,10.0,40.0,0,0,t-hide,{old},1700000000000,7,sponsor,skip,Bilibili,600.0,0,0,,100,\n\
                     BVt4,10.0,40.0,0,0,t-ban,{banned_user},1700000000000,7,sponsor,skip,Bilibili,600.0,0,0,,100,\n\
                     BVt5,10.0,40.0,0,0,t-crowd,{old},1700000000000,7,sponsor,skip,Bilibili,600.0,0,0,,100,\n\
                     BVt6,10.0,40.0,-2,0,t-out,{old},1700000000000,7,sponsor,skip,Bilibili,600.0,0,0,,100,\n",
                    old = hex_id(0x01),
                ),
            ),
            ("vipUsers.csv", format!("userID\n{vip}\n")),
        ],
    );
    let k = NodeKeyPair::generate;
    let (a, b, c, bridge_a, bridge_b) = (k(), k(), k(), k(), k());
    let mut cfg = node_cfg(&root, "n");
    cfg.network.seed_keys = vec![a.pubkey_hex(), b.pubkey_hex(), c.pubkey_hex()];
    import_database_zip(&cfg.node.db_path, &zip, None).unwrap();
    let (state, url) = spawn(cfg).await;
    let put = |events: Vec<SignedEvent>| {
        let state = state.clone();
        async move {
            let n = events.len();
            assert_eq!(ingest(&state, events, IngestSource::PeerPull).await, (n, 0));
        }
    };
    let cat_vote = |kp: &NodeKeyPair, origin: EventOrigin, target: &str, cat: &str, legacy: Option<String>| {
        SignedEvent::build_and_sign(
            kp,
            origin,
            EventKind::SegmentVote,
            serde_json::to_value(SegmentVotePayload {
                target_uuid: target.into(),
                service: "Bilibili".into(),
                rev: 1,
                vote_type: VoteType::Category,
                category: Some(cat.into()),
                legacy_user_hash: legacy,
            })
            .unwrap(),
            now_unix_ms(),
            VOTE_BITS,
        )
        .unwrap()
    };
    let served = |video: &'static str| {
        let url = url.clone();
        async move {
            let v: Value = reqwest::Client::new()
                .get(format!("{url}/api/skipSegments?videoID={video}"))
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            v.as_array().map(|a| a.len()).unwrap_or(0)
        }
    };
    use EventOrigin::{Bridge, Native};
    use TrustSubjectType::{LegacyUser, Pubkey, Segment};

    // Each of A and B has a bridge: the two sign for each other.
    put(vec![
        attest(&a, Pubkey, &bridge_a.pubkey_hex(), TrustAction::Trust),
        attest(&bridge_a, Pubkey, &a.pubkey_hex(), TrustAction::Trust),
        attest(&b, Pubkey, &bridge_b.pubkey_hex(), TrustAction::Trust),
        attest(&bridge_b, Pubkey, &b.pubkey_hex(), TrustAction::Trust),
    ])
    .await;
    let trust = state.db.current_trust();
    assert_eq!((trust.anchors.len(), trust.majority(), trust.units_needed()), (3, 2, 2));
    assert_eq!(trust.unit(&bridge_a.pubkey_hex()), Some(a.pubkey_hex().as_str()));

    // Statements: one anchor node is not enough, two are, and one of the two can take it back.
    put(vec![
        attest(&a, Segment, "t-hide", TrustAction::Hide),
        attest(&a, LegacyUser, &banned_user, TrustAction::Ban),
    ])
    .await;
    assert_eq!((row(&state, "t-hide").await.1, row(&state, "t-ban").await.1), (0, 0));
    put(vec![
        attest(&c, Segment, "t-hide", TrustAction::Hide),
        attest(&b, LegacyUser, &banned_user, TrustAction::Ban),
    ])
    .await;
    assert_eq!((row(&state, "t-hide").await.1, row(&state, "t-ban").await.1), (1, 1));
    put(vec![attest(&c, Segment, "t-hide", TrustAction::Revoke)]).await;
    assert_eq!(row(&state, "t-hide").await.1, 0);

    // Votes: whatever comes through A's unit (a VIP, another user, A's own key) is one vote.
    put(vec![
        vote(&bridge_a, Bridge, "t-zero", VoteType::Down, Some(vip.clone())),
        vote(&bridge_a, Bridge, "t-zero", VoteType::Down, Some(user1.clone())),
        vote(&a, Native, "t-zero", VoteType::Down, None),
    ])
    .await;
    assert_eq!(row(&state, "t-zero").await.0, -1);
    // The crowd does not take it across the line either.
    put(vec![vote(&k(), Native, "t-zero", VoteType::Down, None), vote(&k(), Native, "t-zero", VoteType::Down, None)]).await;
    assert_eq!(row(&state, "t-zero").await.0, -1);
    assert_eq!(served("BVt0").await, 1);
    // A second unit does.
    put(vec![vote(&bridge_b, Bridge, "t-zero", VoteType::Down, Some(user2.clone()))]).await;
    assert_eq!(row(&state, "t-zero").await.0, -2);
    assert_eq!(served("BVt0").await, 0);

    // A segment the genesis data left at -1: one unit, or the crowd, or both, leave it in service.
    put(vec![
        vote(&bridge_a, Bridge, "t-minus", VoteType::Down, Some(vip.clone())),
        vote(&k(), Native, "t-minus", VoteType::Down, None),
    ])
    .await;
    assert_eq!(row(&state, "t-minus").await.0, -1);
    assert_eq!(served("BVt1").await, 1);
    put(vec![vote(&b, Native, "t-minus", VoteType::Down, None)]).await;
    assert_eq!(served("BVt1").await, 0, "two units are against it");

    // Category: one unit and a stranger together do not change it; two units do.
    put(vec![
        cat_vote(&bridge_a, Bridge, "t-cat", "intro", Some(vip.clone())),
        cat_vote(&k(), Native, "t-cat", "intro", None),
    ])
    .await;
    assert_eq!(row(&state, "t-cat").await.2, "sponsor");
    put(vec![cat_vote(&c, Native, "t-cat", "intro", None)]).await;
    assert_eq!(row(&state, "t-cat").await.2, "intro");
    // And strangers backing the original category do not undo what two units agreed on.
    put(vec![
        cat_vote(&k(), Native, "t-cat", "sponsor", None),
        cat_vote(&k(), Native, "t-cat", "sponsor", None),
    ])
    .await;
    assert_eq!(row(&state, "t-cat").await.2, "intro");

    // The other way across the line: a segment the genesis data left out of service comes back
    // when two units are for it, not with one unit and the crowd.
    assert_eq!(served("BVt6").await, 0);
    put(vec![
        vote(&bridge_a, Bridge, "t-out", VoteType::Up, Some(vip.clone())),
        vote(&k(), Native, "t-out", VoteType::Up, None),
    ])
    .await;
    assert_eq!((row(&state, "t-out").await.0, served("BVt6").await), (-2, 0));
    put(vec![vote(&b, Native, "t-out", VoteType::Up, None)]).await;
    // (-2 from the genesis data, +1 from each of the two units, and now the stranger's half vote.)
    assert_eq!((row(&state, "t-out").await.0, served("BVt6").await), (1, 1));

    // The crowd as a whole moves a segment by half of what one unit can: here half a vote.
    let mut ups = Vec::new();
    for _ in 0..4 {
        ups.push(vote(&k(), Native, "t-crowd", VoteType::Up, None));
    }
    put(ups).await;
    let score: f64 = state
        .db
        .reader
        .with_conn(|conn| Ok(conn.query_row("SELECT vote_score FROM segments_view WHERE segment_id = 't-crowd'", [], |r| r.get(0))?))
        .await
        .unwrap();
    assert_eq!(score, 0.5);
}

fn genesis_files(votes: i64, locked: i64, hidden: i64, views: i64, vip: &str, lock_cat: &str, name: &str) -> Vec<(&'static str, String)> {
    vec![
        (
            "sponsorTimes.csv",
            format!(
                "{SPONSOR_TIMES_HEADER}\
                 BVfp1,10.0,40.0,{votes},{locked},fp-1,{u},1700000000000,{views},sponsor,skip,Bilibili,600.0,{hidden},0,,100,\n\
                 BVfp2,50.0,70.0,1,0,fp-2,{u},1700000000001,4,intro,skip,Bilibili,600.0,0,0,,100,\n",
                u = hex_id(5)
            ),
        ),
        ("vipUsers.csv", format!("userID\n{vip}\n")),
        (
            "lockCategories.csv",
            format!("videoID,category,actionType,reason,service\nBVfp1,{lock_cat},skip,clean,Bilibili\n"),
        ),
        ("userNames.csv", format!("userID,userName\n{},{name}\n", hex_id(5))),
    ]
}

fn fingerprint_of(root: &Path, tag: &str, files: &[(&str, String)]) -> String {
    let zip = root.join(format!("{tag}.zip"));
    write_zip(&zip, files);
    let db = root.join(format!("{tag}.db"));
    import_database_zip(&db, &zip, None).unwrap().genesis_hash
}

/// 4. The genesis fingerprint covers everything that was imported, not only which segments exist:
///    one changed vote count, lock, hidden flag, view count, VIP, locked category or user name gives
///    another fingerprint. How the file was packed and ordered does not matter.
#[test]
fn genesis_fingerprint_covers_the_whole_content() {
    let root = temp_dir("fp");
    let vip = hex_id(9);
    let base = fingerprint_of(&root, "base", &genesis_files(3, 0, 0, 10, &vip, "sponsor", "Alice"));
    assert_eq!(base.len(), 64);
    assert_eq!(base, fingerprint_of(&root, "again", &genesis_files(3, 0, 0, 10, &vip, "sponsor", "Alice")));

    let variants = [
        ("votes", genesis_files(4, 0, 0, 10, &vip, "sponsor", "Alice")),
        ("locked", genesis_files(3, 1, 0, 10, &vip, "sponsor", "Alice")),
        ("hidden", genesis_files(3, 0, 1, 10, &vip, "sponsor", "Alice")),
        ("views", genesis_files(3, 0, 0, 11, &vip, "sponsor", "Alice")),
        ("vip", genesis_files(3, 0, 0, 10, &hex_id(10), "sponsor", "Alice")),
        ("lockcat", genesis_files(3, 0, 0, 10, &vip, "intro", "Alice")),
        ("name", genesis_files(3, 0, 0, 10, &vip, "sponsor", "Mallory")),
    ];
    for (tag, files) in &variants {
        assert_ne!(base, fingerprint_of(&root, tag, files), "a changed {tag} must change the fingerprint");
    }

    // Same content, rows and files in another order: same fingerprint.
    let mut reordered = genesis_files(3, 0, 0, 10, &vip, "sponsor", "Alice");
    let st = reordered[0].1.clone();
    let mut lines: Vec<&str> = st.lines().collect();
    lines.swap(1, 2);
    reordered[0].1 = lines.join("\n") + "\n";
    reordered.reverse();
    assert_eq!(base, fingerprint_of(&root, "reordered", &reordered));

    // The stored value is what the tables add up to, and can be recomputed at any time.
    let conn = rusqlite::Connection::open(root.join("base.db")).unwrap();
    assert_eq!(compute_genesis_fingerprint(&conn).unwrap().as_deref(), Some(base.as_str()));
    conn.execute("UPDATE segments_view SET base_votes = 99 WHERE segment_id = 'fp-1'", []).unwrap();
    assert_ne!(compute_genesis_fingerprint(&conn).unwrap().as_deref(), Some(base.as_str()));
}

/// 5. The genesis data is the one root: a file with another fingerprint than the pinned one is
///    refused without touching the database, two snapshots cannot be mixed, and a node whose
///    config pins other data than it holds does not start.
#[tokio::test]
async fn only_the_pinned_genesis_data_is_accepted() {
    let root = temp_dir("pin");
    let vip = hex_id(9);
    let good_zip = root.join("good.zip");
    let other_zip = root.join("other.zip");
    write_zip(&good_zip, &genesis_files(3, 0, 0, 10, &vip, "sponsor", "Alice"));
    write_zip(&other_zip, &genesis_files(3, 0, 1, 10, &vip, "sponsor", "Alice"));
    let good_fp = fingerprint_of(&root, "probe", &genesis_files(3, 0, 0, 10, &vip, "sponsor", "Alice"));

    let mut cfg = node_cfg(&root, "a");
    let db = cfg.node.db_path.clone();

    // Wrong file against the pin: refused, nothing imported, no leftovers.
    let err = import_database_zip(&db, &other_zip, Some(&good_fp)).unwrap_err().to_string();
    assert!(err.contains("Nothing was imported"), "{err}");
    {
        let conn = rusqlite::Connection::open(&db).unwrap();
        assert_eq!(compute_genesis_fingerprint(&conn).unwrap(), None);
    }
    let leftovers: Vec<String> = std::fs::read_dir(db.parent().unwrap())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n.contains("genesis-check"))
        .collect();
    assert!(leftovers.is_empty(), "{leftovers:?}");

    // The right file: accepted (the pin may be written in upper case), and again (idempotent).
    let rep = import_database_zip(&db, &good_zip, Some(&good_fp.to_uppercase())).unwrap();
    assert_eq!(rep.genesis_hash, good_fp);
    assert_eq!(import_database_zip(&db, &good_zip, None).unwrap().genesis_hash, good_fp);

    // A second, different snapshot into the same database: refused, the first one is intact.
    let err = import_database_zip(&db, &other_zip, None).unwrap_err().to_string();
    assert!(err.contains("cannot be mixed"), "{err}");
    {
        let conn = rusqlite::Connection::open(&db).unwrap();
        assert_eq!(compute_genesis_fingerprint(&conn).unwrap().as_deref(), Some(good_fp.as_str()));
    }

    // A config that pins other data: the node refuses to start. With the right pin it starts.
    cfg.network.genesis_hash = "ab".repeat(32);
    let err = match AppState::build(cfg.clone()) {
        Ok(_) => panic!("a node must not start on genesis data other than the pinned one"),
        Err(e) => e.to_string(),
    };
    assert!(err.contains("pins the genesis data fingerprint"), "{err}");
    cfg.network.genesis_hash = good_fp.clone();
    let state = AppState::build(cfg.clone()).unwrap();
    assert_eq!(*state.db.genesis_hash, good_fp);
    drop(state);

    // A database written before fingerprints covered the whole content: recomputed at the next start.
    {
        let conn = rusqlite::Connection::open(&db).unwrap();
        conn.execute("UPDATE meta SET value = ?1 WHERE key = 'genesis_hash'", ["cd".repeat(32)]).unwrap();
        conn.execute("DELETE FROM meta WHERE key = 'genesis_hash_v'", []).unwrap();
    }
    let state = AppState::build(cfg).unwrap();
    assert_eq!(*state.db.genesis_hash, good_fp);
}

/// 6. What a node keeps from its peers depends on the event and the network definition only: a
///    member gets no proof-of-work discount, and a banned key's events are still kept (they just
///    count for nothing), so all nodes hold the same records. A node's own door may be stricter.
#[tokio::test]
async fn stored_records_do_not_depend_on_who_signed_them() {
    let root = temp_dir("store");
    let founder = NodeKeyPair::generate();
    let mut cfg = node_cfg(&root, "a");
    cfg.network.seed_keys = vec![founder.pubkey_hex()];
    let (state, _url) = spawn(cfg).await;

    // A member's event without proof-of-work is declined like anybody else's.
    let lazy = loop {
        let ev = SignedEvent::build_and_sign(
            &founder,
            EventOrigin::Native,
            EventKind::SegmentSubmit,
            serde_json::to_value(SegmentSubmitPayload {
                video_id: "BVlazy".into(),
                cid: "1".into(),
                start_ms: now_unix_ms() % 500_000,
                end_ms: 600_000,
                video_duration_ms: 700_000,
                category: "sponsor".into(),
                action_type: "skip".into(),
                description: "".into(),
                service: "Bilibili".into(),
                legacy_user_hash: None,
            })
            .unwrap(),
            now_unix_ms(),
            0,
        )
        .unwrap();
        let id = hex::decode(&ev.event_id).unwrap();
        if id[0] != 0 {
            break ev;
        }
    };
    for source in [IngestSource::PeerPull, IngestSource::DirectPost, IngestSource::Local] {
        let res = state.verify_and_ingest_batch(vec![lazy.clone()], source).await.unwrap();
        assert_eq!((res.accepted, res.declined, res.invalid), (0, 1, 0));
    }

    // A banned key: turned away at the door, kept when a peer relays it, never counted.
    let spammer = NodeKeyPair::generate();
    let ban = attest(&founder, TrustSubjectType::Pubkey, &spammer.pubkey_hex(), TrustAction::Ban);
    assert_eq!(ingest(&state, vec![ban], IngestSource::PeerPull).await, (1, 0));
    let direct = submit(&spammer, EventOrigin::Native, "BVspam", 1_000, None);
    let relayed = submit(&spammer, EventOrigin::Native, "BVspam", 50_000, None);
    let res = state.verify_and_ingest_batch(vec![direct], IngestSource::DirectPost).await.unwrap();
    assert_eq!((res.accepted, res.declined), (0, 1));
    let relayed_id = relayed.event_id.clone();
    assert_eq!(ingest(&state, vec![relayed], IngestSource::PeerPull).await, (1, 0));
    assert_eq!(row(&state, &relayed_id).await.1, 1, "kept, but not served");
}

/// 7. Skip statistics: the same totals on every node, because only anchor nodes' signed reports
///    count and the caps are network rules. A report is refused the same way everywhere, and a
///    reporter's numbers leave every total the moment it is no longer an anchor node.
#[tokio::test]
async fn statistics_follow_one_network_wide_rule() {
    let root = temp_dir("stats");
    let reporter = NodeKeyPair::generate();
    let genesis = NodeKeyPair::generate();
    let mut cfg_a = node_cfg(&root, "a");
    let mut cfg_b = node_cfg(&root, "b");
    for cfg in [&mut cfg_a, &mut cfg_b] {
        cfg.network.genesis_keys = vec![genesis.pubkey_hex()];
        cfg.network.seed_keys = vec![reporter.pubkey_hex()];
    }
    cfg_b.stats.rollup_sign_interval_secs = 30;
    cfg_b.stats.view_dedup_window_secs = 1;
    let (state_a, url_a) = spawn(cfg_a).await;
    let (state_b, url_b) = spawn(cfg_b).await;
    let http = reqwest::Client::new();

    let seg = submit(&NodeKeyPair::generate(), EventOrigin::Native, "BVstat", 10_000, None);
    for s in [&state_a, &state_b] {
        assert_eq!(ingest(s, vec![seg.clone()], IngestSource::PeerPull).await, (1, 0));
    }
    let today = unix_ms_to_cst_date(now_unix_ms());
    let report = |key: &NodeKeyPair, skips: u64| {
        SignedStatsRollup::build_and_sign(
            key,
            today.clone(),
            1,
            now_unix_ms(),
            vec![DailySkipEntry {
                segment_id: seg.event_id.clone(),
                skips,
            }],
            0,
        )
        .unwrap()
    };
    let good = report(&reporter, 12);
    let from_outsider = report(&NodeKeyPair::generate(), 12);
    let over_cap = report(&reporter, bsb_mesh::network::ROLLUP_MAX_SKIPS_PER_SEGMENT + 1);
    for s in [&state_a, &state_b] {
        let r = s.verify_and_merge_rollups(vec![from_outsider.clone()]).await.unwrap();
        assert_eq!((r.accepted, r.rejected), (0, 1));
        let r = s.verify_and_merge_rollups(vec![over_cap.clone()]).await.unwrap();
        assert_eq!((r.accepted, r.rejected), (0, 1));
        let r = s.verify_and_merge_rollups(vec![good.clone()]).await.unwrap();
        assert_eq!((r.accepted, r.rejected), (1, 0));
    }
    let ov_a: Value = http.get(format!("{url_a}/api/overview")).send().await.unwrap().json().await.unwrap();
    let ov_b: Value = http.get(format!("{url_b}/api/overview")).send().await.unwrap().json().await.unwrap();
    assert_eq!(ov_a["totals"]["skips"], 12);
    assert_eq!(ov_a["totals"]["savedMs"], 12 * 20_000);
    assert_eq!(ov_a["totals"], ov_b["totals"]);
    assert_eq!(ov_a["history"], ov_b["history"]);
    assert_eq!(ov_a["federation"]["statsRootHash"], ov_b["federation"]["statsRootHash"]);
    assert_eq!(ov_a["federation"]["reportingNodes"], 1);
    assert_eq!(ov_a["collection"], ov_b["collection"]);

    // The genesis key names another anchor node. The reporter's numbers are gone from every
    // total on both nodes, also from the days they were reported for; a third node that hears of
    // the appointment BEFORE the report (and so declines the report) shows the same.
    let net = state_a.db.network.network_id.clone();
    let successor = NodeKeyPair::generate();
    let change = appoint(&genesis, &net, 1, &[&successor]);
    let mut cfg_c = node_cfg(&root, "c");
    cfg_c.network.genesis_keys = vec![genesis.pubkey_hex()];
    cfg_c.network.seed_keys = vec![reporter.pubkey_hex()];
    let (state_c, url_c) = spawn(cfg_c).await;
    assert_eq!(ingest(&state_c, vec![seg.clone(), change.clone()], IngestSource::PeerPull).await, (2, 0));
    let r = state_c.verify_and_merge_rollups(vec![good.clone()]).await.unwrap();
    assert_eq!((r.accepted, r.rejected), (0, 1));
    for s in [&state_a, &state_b] {
        assert_eq!(ingest(s, vec![change.clone()], IngestSource::PeerPull).await, (1, 0));
    }
    let mut seen = Vec::new();
    for url in [&url_a, &url_b, &url_c] {
        let ov: Value = http.get(format!("{url}/api/overview")).send().await.unwrap().json().await.unwrap();
        assert_eq!(ov["totals"]["skips"], 0, "{url}");
        assert_eq!(ov["federation"]["reportingNodes"], 0, "{url}");
        seen.push((ov["totals"].clone(), ov["history"].clone(), ov["collection"].clone(), ov["federation"]["statsRootHash"].clone()));
    }
    assert_eq!(seen[0], seen[1]);
    assert_eq!(seen[0], seen[2], "arrival order of report and appointment makes no difference");
}

/// 7b. A node only hands out the reports of those it takes for anchor nodes. A peer that reads it
///     while it is behind on appointments gets nothing for an anchor node it does not know of yet;
///     once it has caught up, the peer reads its reports again and gets them.
#[tokio::test]
async fn reports_a_node_held_back_are_fetched_once_it_has_caught_up() {
    let root = temp_dir("stats_behind");
    let (genesis, first, reporter) = (NodeKeyPair::generate(), NodeKeyPair::generate(), NodeKeyPair::generate());
    let mut cfgs: Vec<Config> = ["s", "p"].iter().map(|n| node_cfg(&root, n)).collect();
    for cfg in cfgs.iter_mut() {
        cfg.network.genesis_keys = vec![genesis.pubkey_hex()];
        cfg.network.seed_keys = vec![first.pubkey_hex()];
    }
    let (reader, _) = spawn(cfgs.pop().unwrap()).await;
    let (server, url_server) = spawn(cfgs.pop().unwrap()).await;
    let net = server.db.network.network_id.clone();
    let seg = submit(&NodeKeyPair::generate(), EventOrigin::Native, "BVbehind", 10_000, None);
    let with_reporter = appoint(&genesis, &net, 1, &[&first, &reporter]);
    let without = appoint(&genesis, &net, 2, &[&first]);
    let with_reporter_again = appoint(&genesis, &net, 3, &[&first, &reporter]);

    // The serving node took the reporter's numbers while it was an anchor node, and still holds
    // them now that (as far as it knows) it no longer is one.
    assert_eq!(ingest(&server, vec![seg.clone(), with_reporter.clone()], IngestSource::PeerPull).await, (2, 0));
    let report_of = |key: &NodeKeyPair, skips: u64| {
        SignedStatsRollup::build_and_sign(
            key,
            unix_ms_to_cst_date(now_unix_ms()),
            1,
            now_unix_ms(),
            vec![DailySkipEntry { segment_id: seg.event_id.clone(), skips }],
            0,
        )
        .unwrap()
    };
    let reports = vec![report_of(&reporter, 9), report_of(&first, 4)];
    assert_eq!(server.verify_and_merge_rollups(reports).await.unwrap().accepted, 2);
    assert_eq!(ingest(&server, vec![without.clone()], IngestSource::PeerPull).await, (1, 0));

    // The reading node already knows the reporter is an anchor node again; the serving node does
    // not. The first read brings the other anchor node's report and passes over the reporter's.
    let all = vec![seg.clone(), with_reporter, without, with_reporter_again.clone()];
    assert_eq!(ingest(&reader, all, IngestSource::PeerPull).await, (4, 0));
    assert!(reader.db.current_trust().is_anchor(&reporter.pubkey_hex()));
    reader.peers.add_discovered(&url_server);
    assert_eq!(sync_one_peer_stats_rollups(&reader, &url_server).await.unwrap(), 1);

    // The serving node catches up. The next read fetches what was held back.
    assert_eq!(ingest(&server, vec![with_reporter_again], IngestSource::PeerPull).await, (1, 0));
    assert_eq!(sync_one_peer_stats_rollups(&reader, &url_server).await.unwrap(), 1);
    let policy = reader.stats_policy();
    let root_reader = reader.db.reader.with_conn(move |c| bsb_mesh::db::stats::query_stats_root_hash(c, &policy)).await.unwrap();
    let policy = server.stats_policy();
    let root_server = server.db.reader.with_conn(move |c| bsb_mesh::db::stats::query_stats_root_hash(c, &policy)).await.unwrap();
    assert_eq!(root_reader, root_server);
}

/// 8. Old settings that used to let one node compute differently are reported, not silently obeyed.
#[test]
fn removed_per_node_settings_are_reported() {
    let raw = r#"
        [pow]
        submit_bits = 12
        [votes]
        local_bridge_cap = 5.0
        [stats]
        trusted_nodes_only = false
        [legacy_bridge]
        untrusted_bridge_vote_weight = 1.0
        [[trust_sources]]
        name = "x"
        url = "https://example.org/list.json"
        pubkey = "00"
    "#;
    let cfg: Config = toml::from_str(raw).unwrap();
    assert_eq!(cfg.network, bsb_mesh::network::NetworkConfig::default(), "old keys change nothing");
    let warnings = bsb_mesh::config::removed_settings_in(raw);
    assert_eq!(warnings.len(), 5, "{warnings:?}");
    assert!(bsb_mesh::config::removed_settings_in("[network]\nseed_keys = []\n").is_empty());
    // A config written by an older `init` carries an empty list: nothing was subscribed, no alarm.
    assert!(bsb_mesh::config::removed_settings_in("trust_sources = []\n").is_empty());
}

/// 9. A database that an older version left with the effects of per-node rules (a segment hidden by
///    a trust list that node subscribed to, votes weighted the old way) is brought to the network's
///    result at the first start, so nodes with different pasts do not keep different results.
#[tokio::test]
async fn stale_effects_of_old_rules_are_recomputed_at_upgrade() {
    let root = temp_dir("stale");
    let zip = root.join("database.zip");
    write_zip(&zip, &genesis_files(3, 0, 0, 10, &hex_id(9), "sponsor", "Alice"));
    let cfg = node_cfg(&root, "a");
    import_database_zip(&cfg.node.db_path, &zip, None).unwrap();
    let state = AppState::build(cfg.clone()).unwrap();
    let pristine = dump_view(&state).await;
    drop(state);
    {
        let conn = rusqlite::Connection::open(&cfg.node.db_path).unwrap();
        conn.execute("UPDATE segments_view SET hidden = 1 WHERE segment_id = 'fp-2'", []).unwrap();
        conn.execute("UPDATE segments_view SET votes = -5, vote_score = -5.0, category = 'outro' WHERE segment_id = 'fp-1'", []).unwrap();
        conn.execute(
            "UPDATE meta SET value = 'rules=2|bridge=x|bw=300|lc=2000|rc=1000' WHERE key = 'materialize_fingerprint'",
            [],
        )
        .unwrap();
    }
    let state = AppState::build(cfg).unwrap();
    assert_eq!(dump_view(&state).await, pristine);
}

/// 10. A rule with an expiry date stops applying once the periodic sweep runs after that date, and
///     the affected segment is recomputed.
#[tokio::test]
async fn expired_rules_are_swept() {
    let root = temp_dir("expiry");
    let founder = NodeKeyPair::generate();
    let mut cfg = node_cfg(&root, "a");
    cfg.network.seed_keys = vec![founder.pubkey_hex()];
    let (state, _url) = spawn(cfg).await;
    let seg = submit(&NodeKeyPair::generate(), EventOrigin::Native, "BVexp", 1_000, None);
    let now = now_unix_ms();
    let hide = SignedEvent::build_and_sign(
        &founder,
        EventOrigin::Native,
        EventKind::TrustAttest,
        serde_json::to_value(TrustAttestPayload {
            subject_type: TrustSubjectType::Segment,
            subject_id: seg.event_id.clone(),
            action: TrustAction::Hide,
            category: None,
            service: None,
            reason: "for a moment".into(),
            expires_at: Some(now + 1_200),
            subject_ids: Vec::new(),
        })
        .unwrap(),
        now,
        SUBMIT_BITS,
    )
    .unwrap();
    let id = seg.event_id.clone();
    assert_eq!(ingest(&state, vec![seg, hide], IngestSource::PeerPull).await, (2, 0));
    assert_eq!(row(&state, &id).await.1, 1);
    assert_eq!(state.db.refresh_trust_expiry().await.unwrap(), 0, "not yet");
    state.db.advance_clock_ms(1_400);
    assert_eq!(state.db.refresh_trust_expiry().await.unwrap(), 1);
    assert_eq!(row(&state, &id).await.1, 0);
}
