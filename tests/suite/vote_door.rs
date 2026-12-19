//! The door of a bridge that belongs to an anchor node's unit (`[legacy_bridge] guard_votes`).
//!
//! Its users' votes count in full, so it is careful with them: votes against a segment only
//! from regular contributors and only so many a day, no vote from a user who already has one on
//! the same segment through another anchor node's bridge (while rule set 8 is in force), and
//! nothing at all from a banned user.

use bsb_mesh::api::build_router;
use bsb_mesh::config::Config;
use bsb_mesh::crypto::{bsb_public_user_id, NodeKeyPair};
use bsb_mesh::db::genesis::import_database_zip;
use bsb_mesh::db::IngestSource;
use bsb_mesh::federation::vouch_for_own_bridge;
use bsb_mesh::protocol::{
    now_unix_ms, CouncilAppointPayload, EventKind, EventOrigin, SegmentVotePayload, SignedEvent,
    TrustAction, TrustAttestPayload, TrustSubjectType, VoteType,
};
use bsb_mesh::state::AppState;
use reqwest::StatusCode;
use serde_json::json;
use std::fs::File;
use std::io::Write;
use std::net::SocketAddr;
use tokio::net::TcpListener;
use zip::write::SimpleFileOptions;

const SUBMIT_BITS: u32 = 8;
const VOTE_BITS: u32 = 6;
const HEADER: &str = "videoID,startTime,endTime,votes,locked,UUID,userID,timeSubmitted,views,category,actionType,service,videoDuration,hidden,shadowHidden,hashedVideoID,cid,description\n";

fn private_id(tag: &str) -> String {
    format!("door-private-id-{tag}-0123456789abcdef")
}

fn attest(kp: &NodeKeyPair, subject_type: TrustSubjectType, subject_id: &str, action: TrustAction) -> SignedEvent {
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
            subject_ids: Vec::new(),
        })
        .unwrap(),
        crate::common::monotonic_now_ms(),
        SUBMIT_BITS,
    )
    .unwrap()
}

async fn votes(state: &AppState, id: &str) -> i64 {
    let id = id.to_string();
    state
        .db
        .reader
        .with_conn(move |conn| {
            Ok(conn.query_row("SELECT votes FROM segments_view WHERE segment_id = ?1", [id], |r| r.get(0))?)
        })
        .await
        .unwrap()
}

/// How many vote records name this segment.
async fn vote_records(state: &AppState, id: &str) -> i64 {
    let id = id.to_string();
    state
        .db
        .reader
        .with_conn(move |conn| {
            Ok(conn.query_row(
                "SELECT COUNT(*) FROM events WHERE target_uuid = ?1 AND kind = 'segment.vote'",
                [id],
                |r| r.get(0),
            )?)
        })
        .await
        .unwrap()
}

#[tokio::test]
async fn the_door_of_an_anchor_nodes_bridge_is_careful_with_votes() {
    let root = crate::common::temp_dir("vote_door");
    let pubid = |tag: &str| bsb_public_user_id(&private_id(tag));
    let old = format!("{:064x}", 1);
    let other_author = format!("{:064x}", 2);

    // Genesis data: who has how many segments in service, and the segments that are voted on.
    let mut rows = String::new();
    let mut row = |video: &str, id: &str, user: &str| {
        rows.push_str(&format!(
            "{video},10.0,40.0,0,0,{id},{user},1700000000000,7,sponsor,skip,Bilibili,600.0,0,0,,100,\n"
        ));
    };
    for user in ["regular", "regular2", "banned"] {
        for i in 0..5 {
            row(&format!("BV{user}{i}"), &format!("{user}-{i}"), &pubid(user));
        }
    }
    row("BVnew0", "new-0", &pubid("newcomer"));
    for i in 1..=9 {
        row(&format!("BVt{i}"), &format!("t-{i}"), &old);
    }
    row("BVp1", "p-1", &other_author);
    let zip = root.join("database.zip");
    {
        let f = File::create(&zip).unwrap();
        let mut zw = zip::ZipWriter::new(f);
        zw.start_file("sponsorTimes.csv", SimpleFileOptions::default()).unwrap();
        zw.write_all(format!("{HEADER}{rows}").as_bytes()).unwrap();
        zw.start_file("vipUsers.csv", SimpleFileOptions::default()).unwrap();
        zw.write_all(format!("userID\n{}\n", pubid("vip")).as_bytes()).unwrap();
        zw.finish().unwrap();
    }

    // This node is anchor node A; anchor node B and its bridge exist as keys only.
    let (a, b, bridge_b, genesis) =
        (NodeKeyPair::generate(), NodeKeyPair::generate(), NodeKeyPair::generate(), NodeKeyPair::generate());
    let mut cfg = Config::default();
    cfg.network.council_notice_secs = 0;
    let d = root.join("n");
    std::fs::create_dir_all(&d).unwrap();
    cfg.node.db_path = d.join("bsb-mesh.db");
    cfg.node.node_key_path = d.join("node.key");
    cfg.node.bridge_key_path = d.join("bridge.key");
    cfg.node.read_pool_size = 4;
    cfg.federation.reject_private_peers = false;
    cfg.pow.adaptive_surge_per_sec = 0;
    cfg.network.submit_pow_bits = SUBMIT_BITS;
    cfg.network.vote_pow_bits = VOTE_BITS;
    cfg.network.seed_keys = vec![a.pubkey_hex(), b.pubkey_hex()];
    cfg.network.genesis_keys = vec![genesis.pubkey_hex()];
    assert!(cfg.legacy_bridge.guard_votes, "on unless switched off");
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
    assert!(vouch_for_own_bridge(&state).await.unwrap());
    put(vec![
        attest(&b, TrustSubjectType::Pubkey, &bridge_b.pubkey_hex(), TrustAction::Trust),
        attest(&bridge_b, TrustSubjectType::Pubkey, &b.pubkey_hex(), TrustAction::Trust),
    ])
    .await;
    let trust = state.db.current_trust();
    assert_eq!(trust.unit(&state.bridge_kp.pubkey_hex()), Some(a.pubkey_hex().as_str()));
    assert_eq!(trust.unit(&bridge_b.pubkey_hex()), Some(b.pubkey_hex().as_str()));

    let http = reqwest::Client::new();
    let vote = |user: &'static str, id: &'static str, what: &'static str| {
        let (http, url) = (http.clone(), url.clone());
        async move {
            http.post(format!("{url}/api/voteOnSponsorTime?UUID={id}&userID={}&{what}", private_id(user)))
                .send()
                .await
                .unwrap()
                .status()
        }
    };

    // Somebody with one segment: the vote against is answered "OK" and not taken; a vote for is.
    assert_eq!(vote("newcomer", "t-1", "type=0").await, StatusCode::OK);
    assert_eq!((votes(&state, "t-1").await, vote_records(&state, "t-1").await), (0, 0));
    assert_eq!(vote("newcomer", "t-1", "category=intro").await, StatusCode::OK);
    assert_eq!(vote_records(&state, "t-1").await, 0);
    assert_eq!(vote("newcomer", "t-1", "type=1").await, StatusCode::OK);
    assert_eq!((votes(&state, "t-1").await, vote_records(&state, "t-1").await), (1, 1));
    // ... and a vote against their own segment is always taken. (It counts as one vote of this
    // unit: with several anchor nodes nobody speaks as the submitter of a genesis segment.)
    assert_eq!(vote("newcomer", "new-0", "type=0").await, StatusCode::OK);
    assert_eq!((votes(&state, "new-0").await, vote_records(&state, "new-0").await), (-1, 1));

    // A regular contributor (five segments in service, each older than a week), and a VIP.
    assert_eq!(vote("regular", "t-2", "type=0").await, StatusCode::OK);
    assert_eq!(votes(&state, "t-2").await, -1);
    assert_eq!(vote("regular", "t-3", "category=intro").await, StatusCode::OK);
    assert_eq!(vote_records(&state, "t-3").await, 1);
    assert_eq!(vote("vip", "t-4", "type=0").await, StatusCode::OK);
    assert_eq!(votes(&state, "t-4").await, -1);

    // One person, one unit: this user already voted the segment down through anchor node B's
    // bridge. A second vote here would put a second unit against it and take it out of service.
    let through_b = SignedEvent::build_and_sign(
        &bridge_b,
        EventOrigin::Bridge,
        EventKind::SegmentVote,
        serde_json::to_value(SegmentVotePayload {
            target_uuid: "t-5".into(),
            service: "Bilibili".into(),
            rev: 1,
            vote_type: VoteType::Down,
            category: None,
            legacy_user_hash: Some(pubid("regular2")),
        })
        .unwrap(),
        now_unix_ms() - 10_000,
        VOTE_BITS,
    )
    .unwrap();
    put(vec![through_b]).await;
    assert_eq!(votes(&state, "t-5").await, -1);
    assert_eq!(vote("regular2", "t-5", "type=0").await, StatusCode::OK);
    assert_eq!(vote("regular2", "t-5", "type=1").await, StatusCode::OK);
    assert_eq!((votes(&state, "t-5").await, vote_records(&state, "t-5").await), (-1, 1));

    // Three votes a day against the segments of one author (t-2 and t-3 were the first two).
    assert_eq!(vote("regular", "t-6", "type=0").await, StatusCode::OK);
    assert_eq!(votes(&state, "t-6").await, -1);
    assert_eq!(vote("regular", "t-7", "type=0").await, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(vote_records(&state, "t-7").await, 0);
    // Voting the same again is not a new vote, and another author's segment is another matter.
    assert_eq!(vote("regular", "t-6", "type=0").await, StatusCode::OK);
    assert_eq!(vote("regular", "p-1", "type=0").await, StatusCode::OK);
    assert_eq!(votes(&state, "p-1").await, -1);
    // Twenty a day in all.
    let per_day = bsb_mesh::state::LEGACY_AGAINST_PER_DAY;
    for i in 0..per_day {
        assert!(state.take_legacy_against_budget("somebody", &format!("author-{i}")));
    }
    assert!(!state.take_legacy_against_budget("somebody", "one-more-author"));

    // A banned user is turned away, for votes and for submissions; nothing is stored.
    put(vec![
        attest(&a, TrustSubjectType::LegacyUser, &pubid("banned"), TrustAction::Ban),
        attest(&b, TrustSubjectType::LegacyUser, &pubid("banned"), TrustAction::Ban),
    ])
    .await;
    assert_eq!(vote("banned", "t-8", "type=0").await, StatusCode::FORBIDDEN);
    assert_eq!(vote("banned", "t-8", "type=1").await, StatusCode::FORBIDDEN);
    assert_eq!(vote_records(&state, "t-8").await, 0);
    let submit = http
        .post(format!("{url}/api/skipSegments"))
        .json(&json!({
            "videoID": "BVbannedNew",
            "cid": "4242",
            "userID": private_id("banned"),
            "userAgent": "BilibiliSponsorBlock/test",
            "videoDuration": 600.0,
            "segments": [{ "segment": [30.0, 55.5], "category": "sponsor", "actionType": "skip", "description": "" }]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(submit.status(), StatusCode::FORBIDDEN);
    let stored: i64 = state
        .db
        .reader
        .with_conn(|conn| {
            Ok(conn.query_row("SELECT COUNT(*) FROM events WHERE kind = 'segment.submit'", [], |r| r.get(0))?)
        })
        .await
        .unwrap();
    assert_eq!(stored, 0);

    // Rule set 9 counts a legacy user once in all, their newest vote: now the user who voted
    // through anchor node B may vote here, and that vote replaces the other.
    let mut list = vec![a.pubkey_hex(), b.pubkey_hex()];
    list.sort();
    let appoint = SignedEvent::build_and_sign(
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
    .unwrap();
    put(vec![appoint]).await;
    assert!(state.db.current_trust().rules9());
    assert_eq!(votes(&state, "t-5").await, -1);
    assert_eq!(vote("regular2", "t-5", "type=1").await, StatusCode::OK);
    assert_eq!((votes(&state, "t-5").await, vote_records(&state, "t-5").await), (1, 2));
}
