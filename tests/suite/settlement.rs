//! An anchor node's daily settlement (rule set 9, `src/settlement.rs`): for which keys it signs
//! that they are regular contributors, and when it takes that back.

use bsb_mesh::api::build_router;
use bsb_mesh::config::Config;
use bsb_mesh::crypto::NodeKeyPair;
use bsb_mesh::db::genesis::import_database_zip;
use bsb_mesh::db::IngestSource;
use bsb_mesh::protocol::{
    now_unix_ms, CouncilAppointPayload, EventKind, EventOrigin, SegmentSubmitPayload,
    SegmentVotePayload, SignedEvent, TrustAction, TrustAttestPayload, TrustSubjectType, VoteType,
};
use bsb_mesh::settlement;
use bsb_mesh::state::AppState;
use reqwest::StatusCode;
use std::fs::File;
use std::io::Write;
use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use tokio::net::TcpListener;
use zip::write::SimpleFileOptions;

const SUBMIT_BITS: u32 = 8;
const VOTE_BITS: u32 = 6;
const DAY_MS: u64 = 86_400_000;
const HEADER: &str = "videoID,startTime,endTime,votes,locked,UUID,userID,timeSubmitted,views,category,actionType,service,videoDuration,hidden,shadowHidden,hashedVideoID,cid,description\n";

fn submit(kp: &NodeKeyPair, video: &str) -> SignedEvent {
    SignedEvent::build_and_sign(
        kp,
        EventOrigin::Native,
        EventKind::SegmentSubmit,
        serde_json::to_value(SegmentSubmitPayload {
            video_id: video.into(),
            cid: "100".into(),
            start_ms: 10_000,
            end_ms: 40_000,
            video_duration_ms: 600_000,
            category: "sponsor".into(),
            action_type: "skip".into(),
            description: "".into(),
            service: "Bilibili".into(),
            legacy_user_hash: None,
        })
        .unwrap(),
        now_unix_ms(),
        SUBMIT_BITS,
    )
    .unwrap()
}

fn downvote(kp: &NodeKeyPair, target: &str) -> SignedEvent {
    SignedEvent::build_and_sign(
        kp,
        EventOrigin::Native,
        EventKind::SegmentVote,
        serde_json::to_value(SegmentVotePayload {
            target_uuid: target.into(),
            service: "Bilibili".into(),
            rev: 1,
            vote_type: VoteType::Down,
            category: None,
            legacy_user_hash: None,
        })
        .unwrap(),
        now_unix_ms(),
        VOTE_BITS,
    )
    .unwrap()
}

fn attest(
    kp: &NodeKeyPair,
    subject_type: TrustSubjectType,
    subject_id: &str,
    more: &[String],
    action: TrustAction,
) -> SignedEvent {
    attest_at(kp, subject_type, subject_id, more, action, crate::common::monotonic_now_ms())
}

fn attest_at(
    kp: &NodeKeyPair,
    subject_type: TrustSubjectType,
    subject_id: &str,
    more: &[String],
    action: TrustAction,
    at: u64,
) -> SignedEvent {
    SignedEvent::build_and_sign(
        kp,
        EventOrigin::Native,
        EventKind::TrustAttest,
        serde_json::to_value(TrustAttestPayload {
            subject_type,
            subject_id: subject_id.into(),
            action,
            category: None,
            service: None,
            reason: String::new(),
            expires_at: None,
            subject_ids: more.to_vec(),
        })
        .unwrap(),
        at,
        SUBMIT_BITS,
    )
    .unwrap()
}

#[tokio::test]
async fn an_anchor_node_signs_for_the_keys_that_qualify_and_takes_it_back() {
    let root = crate::common::temp_dir("settlement");
    // Genesis segments to vote on.
    let zip = root.join("database.zip");
    {
        let mut rows = String::new();
        for i in 0..25 {
            rows.push_str(&format!(
                "BVg{i},10.0,40.0,0,0,g-{i},{:064x},1700000000000,7,sponsor,skip,Bilibili,600.0,0,0,,100,\n",
                1
            ));
        }
        let f = File::create(&zip).unwrap();
        let mut zw = zip::ZipWriter::new(f);
        zw.start_file("sponsorTimes.csv", SimpleFileOptions::default()).unwrap();
        zw.write_all(format!("{HEADER}{rows}").as_bytes()).unwrap();
        zw.finish().unwrap();
    }

    // This node is anchor node A; anchor node B exists as a key.
    let k = NodeKeyPair::generate;
    let (a, b, genesis) = (k(), k(), k());
    let mut cfg = Config::default();
    cfg.network.council_notice_secs = 0;
    let d = root.join("n");
    std::fs::create_dir_all(&d).unwrap();
    cfg.node.db_path = d.join("bsb-mesh.db");
    cfg.node.node_key_path = d.join("node.key");
    cfg.node.bridge_key_path = d.join("bridge.key");
    cfg.node.read_pool_size = 4;
    cfg.node.local_api_token = "settlement-test-token".into();
    cfg.federation.enabled = false;
    cfg.pow.adaptive_surge_per_sec = 0;
    cfg.network.submit_pow_bits = SUBMIT_BITS;
    cfg.network.vote_pow_bits = VOTE_BITS;
    cfg.network.seed_keys = vec![a.pubkey_hex(), b.pubkey_hex()];
    cfg.network.genesis_keys = vec![genesis.pubkey_hex()];
    assert!(cfg.settlement.enabled);
    assert_eq!(
        (cfg.settlement.min_segments, cfg.settlement.min_age_days, cfg.settlement.max_against_per_day),
        (5, 7, 20)
    );
    let clock = cfg.clock_offset_ms.clone();
    a.save_to_file(&cfg.node.node_key_path).unwrap();
    import_database_zip(&cfg.node.db_path, &zip, None).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let url = format!("http://{addr}");
    cfg.node.listen = addr.to_string();
    cfg.node.public_url = url.clone();
    let state = AppState::build(cfg).unwrap();
    let router = build_router(state.clone());
    tokio::spawn(async move {
        let _ = axum::serve(listener, router.into_make_service_with_connect_info::<SocketAddr>()).await;
    });
    let put = |events: Vec<SignedEvent>| {
        let state = state.clone();
        async move {
            let n = events.len();
            let res = state.verify_and_ingest_batch(events, IngestSource::PeerPull).await.unwrap();
            assert_eq!((res.accepted, res.rejected), (n, 0), "{:?}", res.errors.first());
        }
    };

    // Five keys with segments of their own: six, five, four, five, five.
    let keys: Vec<NodeKeyPair> = (0..5).map(|_| k()).collect();
    let id = |i: usize| keys[i].pubkey_hex();
    let mut own: Vec<Vec<String>> = Vec::new();
    for (i, n) in [6usize, 5, 4, 5, 5].iter().enumerate() {
        let evs: Vec<SignedEvent> = (0..*n).map(|j| submit(&keys[i], &format!("BVk{i}x{j}"))).collect();
        own.push(evs.iter().map(|e| e.event_id.clone()).collect());
        put(evs).await;
    }

    // Under rule set 8 there is no settlement.
    let before = settlement::run(&state, false).await.unwrap();
    assert!(before.skipped.is_some() && before.signed == 0);

    let mut list = vec![a.pubkey_hex(), b.pubkey_hex()];
    list.sort();
    put(vec![SignedEvent::build_and_sign(
        &genesis,
        EventOrigin::Native,
        EventKind::CouncilAppoint,
        serde_json::to_value(CouncilAppointPayload {
            network: state.db.network.network_id.clone(),
            epoch: 1,
            sub_epoch: 0,
            seq: 0,
            anchors: list,
            rules_version: Some(bsb_mesh::network::RULES_V9),
            delegate_keys: vec![],
            delegates_required: 0,
        })
        .unwrap(),
        now_unix_ms(),
        SUBMIT_BITS,
    )
    .unwrap()])
    .await;
    assert!(state.db.current_trust().rules9());

    // The segments arrived today: nobody qualifies yet, whatever date the records carry.
    let fresh = settlement::run(&state, false).await.unwrap();
    assert_eq!((fresh.qualify, fresh.signed, fresh.skipped.clone()), (0, 0, None));

    // Eight days later.
    clock.store(8 * DAY_MS, Ordering::Relaxed);
    // The fourth key votes down 21 segments in one day; the fifth is banned.
    let mut downs: Vec<SignedEvent> = (0..21).map(|i| downvote(&keys[3], &format!("g-{i}"))).collect();
    downs.push(attest(&a, TrustSubjectType::Pubkey, &id(4), &[], TrustAction::Ban));
    downs.push(attest(&b, TrustSubjectType::Pubkey, &id(4), &[], TrustAction::Ban));
    put(downs).await;

    let mut want = vec![id(0), id(1)];
    want.sort();
    let dry = settlement::run(&state, true).await.unwrap();
    assert_eq!((dry.qualify, dry.grant.clone(), dry.signed), (2, want.clone(), 0));
    assert_eq!(dry.held, vec![id(3)], "a day above the limit on votes against segments");
    assert!(dry.revoke.is_empty() && dry.refused.is_none());

    let done = settlement::run(&state, false).await.unwrap();
    assert_eq!((done.grant.clone(), done.signed), (want.clone(), 1), "one record for both keys");
    // One anchor node of two is not more than half.
    assert!(state.db.current_trust().regular_pubkeys.is_empty());
    put(vec![attest(&b, TrustSubjectType::Pubkey, &want[0], &want[1..], TrustAction::Regular)]).await;
    let trust = state.db.current_trust();
    assert!(trust.is_regular(&id(0)) && trust.is_regular(&id(1)));
    assert!(!trust.is_regular(&id(2)) && !trust.is_regular(&id(3)) && !trust.is_regular(&id(4)));

    // Settling again changes nothing.
    let again = settlement::run(&state, false).await.unwrap();
    assert_eq!((again.qualify, again.grant.len(), again.revoke.len(), again.signed), (2, 0, 0, 0));

    // This node bans the first key by itself; the other anchor node has not, so the ban is not
    // in force. A node does not call regular a key it banned: the next settlement leaves its
    // ban as its newest word about the key.
    // (The node's own time, like the records its settlement signs: the newest word of an
    // anchor node about a key is the one with the latest date.)
    let pause = || tokio::time::sleep(std::time::Duration::from_millis(5));
    pause().await;
    put(vec![attest_at(&a, TrustSubjectType::Pubkey, &id(0), &[], TrustAction::Ban, state.now_ms())]).await;
    pause().await;
    assert!(!state.db.current_trust().is_banned(&id(0)) && !state.db.current_trust().is_regular(&id(0)));
    let own_ban = settlement::run(&state, false).await.unwrap();
    assert_eq!((own_ban.qualify, own_ban.grant.len(), own_ban.signed), (1, 0, 0), "{own_ban:?}");
    // Once it takes the ban back, the key qualifies and is signed for again.
    pause().await;
    put(vec![attest_at(&a, TrustSubjectType::Pubkey, &id(0), &[], TrustAction::Revoke, state.now_ms())]).await;
    pause().await;
    let unbanned = settlement::run(&state, false).await.unwrap();
    assert_eq!((unbanned.qualify, unbanned.grant.clone(), unbanned.signed), (2, vec![id(0)], 1));
    assert!(state.db.current_trust().is_regular(&id(0)));

    // The anchor nodes hide one segment of the second key: four are left in service, and this
    // node takes its statement back.
    put(vec![
        attest(&a, TrustSubjectType::Segment, &own[1][0], &[], TrustAction::Hide),
        attest(&b, TrustSubjectType::Segment, &own[1][0], &[], TrustAction::Hide),
    ])
    .await;
    let back = settlement::run(&state, false).await.unwrap();
    assert_eq!((back.qualify, back.revoke.clone(), back.signed), (1, vec![id(1)], 1));
    let trust = state.db.current_trust();
    assert!(trust.is_regular(&id(0)) && !trust.is_regular(&id(1)));

    // A node whose records are missing would take back most of what it said: that is refused.
    let strangers: Vec<String> = {
        let mut v: Vec<String> = (0..20).map(|_| k().pubkey_hex()).collect();
        v.sort();
        v
    };
    put(vec![attest(&a, TrustSubjectType::Pubkey, &strangers[0], &strangers[1..], TrustAction::Regular)]).await;
    let refused = settlement::run(&state, false).await.unwrap();
    assert!(refused.refused.is_some() && refused.revoke.is_empty() && refused.signed == 0);

    // The local endpoint: only with the token.
    let http = reqwest::Client::new();
    let no_token = http.post(format!("{url}/api/node/settle")).send().await.unwrap();
    assert_eq!(no_token.status(), StatusCode::UNAUTHORIZED);
    let with_token = http
        .post(format!("{url}/api/node/settle"))
        .bearer_auth("settlement-test-token")
        .json(&serde_json::json!({ "dry_run": true }))
        .send()
        .await
        .unwrap();
    assert_eq!(with_token.status(), StatusCode::OK);
    let body: serde_json::Value = with_token.json().await.unwrap();
    assert_eq!(body["dry_run"], true);
    assert_eq!(body["settlement"]["qualify"], 1);
}
