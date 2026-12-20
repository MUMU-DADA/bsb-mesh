//! A node's own door (`[risk]`, `src/risk.rs`) and its operator's tools (`src/moderation.rs`),
//! on a running node: who is held to what at the old interface and at the native door, what a
//! door that only observes does, and a list of bans signed at once.
//!
//! The limits themselves (windows, addresses, the gate) are tested where they are computed, in
//! `src/risk.rs`; here it is about every entrance asking, and answering `429` with `Retry-After`.

use bsb_mesh::api::build_router;
use bsb_mesh::config::Config;
use bsb_mesh::crypto::{bsb_public_user_id, NodeKeyPair};
use bsb_mesh::db::genesis::import_database_zip;
use bsb_mesh::db::IngestSource;
use bsb_mesh::protocol::{
    EventKind, EventOrigin, SegmentSubmitPayload, SegmentVotePayload, SignedEvent, TrustAction,
    TrustAttestPayload, TrustSubjectType, VoteType,
};
use bsb_mesh::risk::{RiskMode, Tier};
use bsb_mesh::state::AppState;
use bsb_mesh::statements::{BioBody, SignedStatement, StatementBody};
use reqwest::StatusCode;
use serde_json::{json, Value};
use std::fs::File;
use std::io::Write;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use tokio::net::TcpListener;
use zip::write::SimpleFileOptions;

const SUBMIT_BITS: u32 = 8;
const VOTE_BITS: u32 = 6;
const TOKEN: &str = "risk-test-token";
const HEADER: &str = "videoID,startTime,endTime,votes,locked,UUID,userID,timeSubmitted,views,category,actionType,service,videoDuration,hidden,shadowHidden,hashedVideoID,cid,description\n";

fn private_id(tag: &str) -> String {
    format!("risk-private-id-{tag}-0123456789abcdef")
}

/// A video id of the right shape, another one for every `n`.
fn bv(n: u32) -> String {
    const AL: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    let mut s = String::from("BV1");
    let mut x = n as usize + 7;
    for _ in 0..9 {
        s.push(AL[x % AL.len()] as char);
        x = x / AL.len() + 3 * (x % 5) + 1;
    }
    s
}

struct Node {
    /// The node's files: gone when this is dropped.
    _dir: crate::common::TempDir,
    state: AppState,
    url: String,
    http: reqwest::Client,
    clock: Arc<AtomicU64>,
}

impl Node {
    /// The node's own time, never the same twice. Advancing `clock` keeps `state.now_ms()`
    /// (used by server-side signing such as `/api/node/cosign`) at or ahead of prior test events.
    fn at(&self) -> u64 {
        self.clock.fetch_add(1, Ordering::SeqCst);
        self.state.now_ms()
    }

    fn submit_ev(&self, kp: &NodeKeyPair, video: &str, start_ms: u64, at: u64) -> SignedEvent {
        SignedEvent::build_and_sign(
            kp,
            EventOrigin::Native,
            EventKind::SegmentSubmit,
            serde_json::to_value(SegmentSubmitPayload {
                video_id: video.into(),
                cid: "100".into(),
                start_ms,
                end_ms: start_ms + 20_000,
                video_duration_ms: 600_000,
                category: "sponsor".into(),
                action_type: "skip".into(),
                description: String::new(),
                service: "Bilibili".into(),
                legacy_user_hash: None,
            })
            .unwrap(),
            at,
            SUBMIT_BITS,
        )
        .unwrap()
    }

    fn vote_ev(&self, kp: &NodeKeyPair, target: &str, vote_type: VoteType) -> SignedEvent {
        SignedEvent::build_and_sign(
            kp,
            EventOrigin::Native,
            EventKind::SegmentVote,
            serde_json::to_value(SegmentVotePayload {
                target_uuid: target.into(),
                service: "Bilibili".into(),
                rev: 1,
                vote_type,
                category: None,
                legacy_user_hash: None,
            })
            .unwrap(),
            self.at(),
            VOTE_BITS,
        )
        .unwrap()
    }

    fn attest(&self, kp: &NodeKeyPair, t: TrustSubjectType, id: &str, action: TrustAction) -> SignedEvent {
        SignedEvent::build_and_sign(
            kp,
            EventOrigin::Native,
            EventKind::TrustAttest,
            serde_json::to_value(TrustAttestPayload {
                subject_type: t,
                subject_id: id.into(),
                action,
                category: None,
                service: None,
                reason: String::new(),
                expires_at: None,
                subject_ids: Vec::new(),
            })
            .unwrap(),
            self.at(),
            SUBMIT_BITS,
        )
        .unwrap()
    }

    /// As if pulled from a peer: no door.
    async fn put(&self, events: Vec<SignedEvent>) {
        let n = events.len();
        let res = self.state.verify_and_ingest_batch(events, IngestSource::PeerPull).await.unwrap();
        assert_eq!((res.accepted, res.rejected), (n, 0), "{:?}", res.errors.first());
    }

    /// Through the native door. The status, `Retry-After`, and the answer.
    async fn post(&self, ev: &SignedEvent) -> (StatusCode, Option<u64>, Value) {
        let resp = self
            .http
            .post(format!("{}/fed/v1/events", self.url))
            .json(&json!({ "events": [ev] }))
            .send()
            .await
            .unwrap();
        let status = resp.status();
        let retry = resp
            .headers()
            .get("retry-after")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse().ok());
        (status, retry, resp.json().await.unwrap_or(Value::Null))
    }

    /// Through the old interface: one segment.
    async fn old_submit(&self, user: &str, video: &str, start: f64) -> (StatusCode, Option<u64>, String) {
        let resp = self
            .http
            .post(format!("{}/api/skipSegments", self.url))
            .json(&json!({
                "videoID": video, "cid": "100", "userID": private_id(user), "userAgent": "t",
                "service": "Bilibili", "videoDuration": 600,
                "segments": [{ "segment": [start, start + 20.0], "category": "sponsor", "actionType": "skip" }]
            }))
            .send()
            .await
            .unwrap();
        let status = resp.status();
        let retry = resp
            .headers()
            .get("retry-after")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse().ok());
        (status, retry, resp.text().await.unwrap_or_default())
    }

    async fn old_vote(&self, user: &str, id: &str, what: &str) -> StatusCode {
        self.http
            .post(format!("{}/api/voteOnSponsorTime?UUID={id}&userID={}&{what}", self.url, private_id(user)))
            .send()
            .await
            .unwrap()
            .status()
    }

    async fn local(&self, method: reqwest::Method, path: &str, body: Option<Value>) -> (StatusCode, String) {
        let mut req = self.http.request(method, format!("{}{path}", self.url)).bearer_auth(TOKEN);
        if let Some(b) = body {
            req = req.json(&b);
        }
        let resp = req.send().await.unwrap();
        (resp.status(), resp.text().await.unwrap_or_default())
    }

    async fn counts(&self, rule: &str) -> (u64, u64) {
        let (status, text) = self.local(reqwest::Method::GET, "/api/node/risk", None).await;
        assert_eq!(status, StatusCode::OK, "{text}");
        let v: Value = serde_json::from_str(&text).unwrap();
        let r = v["status"]["rules"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["rule"] == rule)
            .unwrap_or_else(|| panic!("no rule {rule}"))
            .clone();
        (r["refused"].as_u64().unwrap(), r["would_refuse"].as_u64().unwrap())
    }
}

/// A node with a little genesis data: a legacy user with five old segments ("regular"), one
/// with a single segment each ("newbie", "watcher"), and segments of somebody else to vote on
/// (`t-1` ...). `anchors`: the anchor nodes besides this node itself.
async fn node(name: &str, anchors: &[&NodeKeyPair], tune: impl FnOnce(&mut Config)) -> (Node, NodeKeyPair) {
    node_in(name, anchors, None, tune).await
}

/// `network`: the anchor nodes and the genesis key of a network several nodes share (this node
/// is then none of its anchor nodes); `None`: a network of this node's own.
async fn node_in(
    name: &str,
    anchors: &[&NodeKeyPair],
    network: Option<(&[String], &str)>,
    tune: impl FnOnce(&mut Config),
) -> (Node, NodeKeyPair) {
    let root = crate::common::temp_dir(name);
    let pubid = |tag: &str| bsb_public_user_id(&private_id(tag));
    let old = format!("{:064x}", 1);
    let mut rows = String::new();
    let mut row = |video: &str, id: &str, user: &str| {
        rows.push_str(&format!(
            "{video},10.0,40.0,0,0,{id},{user},1700000000000,7,sponsor,skip,Bilibili,600.0,0,0,,100,\n"
        ));
    };
    for i in 0..5 {
        row(&format!("BVregular{i}"), &format!("regular-{i}"), &pubid("regular"));
    }
    row("BVnewbie0", "newbie-0", &pubid("newbie"));
    row("BVwatcher0", "watcher-0", &pubid("watcher"));
    for i in 1..=6 {
        row(&format!("BVt{i}"), &format!("t-{i}"), &old);
    }
    let zip = root.join("database.zip");
    {
        let f = File::create(&zip).unwrap();
        let mut zw = zip::ZipWriter::new(f);
        zw.start_file("sponsorTimes.csv", SimpleFileOptions::default()).unwrap();
        zw.write_all(format!("{HEADER}{rows}").as_bytes()).unwrap();
        zw.finish().unwrap();
    }

    let me = NodeKeyPair::generate();
    let clock = Arc::new(AtomicU64::new(0));
    let mut cfg = Config::default();
    cfg.clock_offset_ms = clock.clone();
    cfg.network.council_notice_secs = 0;
    let d = root.join("n");
    std::fs::create_dir_all(&d).unwrap();
    cfg.node.db_path = d.join("bsb-mesh.db");
    cfg.node.node_key_path = d.join("node.key");
    cfg.node.bridge_key_path = d.join("bridge.key");
    cfg.node.read_pool_size = 4;
    cfg.node.local_api_token = TOKEN.into();
    cfg.federation.enabled = false;
    cfg.pow.adaptive_surge_per_sec = 0;
    cfg.network.submit_pow_bits = SUBMIT_BITS;
    cfg.network.vote_pow_bits = VOTE_BITS;
    cfg.network.seed_keys =
        std::iter::once(me.pubkey_hex()).chain(anchors.iter().map(|k| k.pubkey_hex())).collect();
    cfg.network.genesis_keys = vec![NodeKeyPair::generate().pubkey_hex()];
    if let Some((seeds, genesis)) = network {
        cfg.network.seed_keys = seeds.to_vec();
        cfg.network.genesis_keys = vec![genesis.to_string()];
        cfg.federation.enabled = true;
        cfg.federation.reject_private_peers = false;
        cfg.federation.pinned_peers = Vec::new();
    }
    tune(&mut cfg);
    me.save_to_file(&cfg.node.node_key_path).unwrap();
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
    (Node { _dir: root, state, url, http: reqwest::Client::new(), clock }, me)
}

#[tokio::test]
async fn a_door_that_enforces_holds_newcomers_and_lets_regular_contributors_through() {
    let (n, me) = node("risk_enforce", &[], |cfg| {
        cfg.risk.mode = RiskMode::Enforce;
        cfg.risk.new_submits_per_10min = 3;
        cfg.risk.new_votes_per_day = 2;
        cfg.risk.new_statements_per_day = 1;
        // The fixed quota of `[pow]` is smaller than a regular contributor's day.
        cfg.pow.max_daily_submits_per_untrusted = 12;
    })
    .await;

    // --- The old interface. A user with one old segment is a newcomer: three in ten minutes.
    for i in 0..3 {
        let (status, _, text) = n.old_submit("newbie", &bv(i), 10.0).await;
        assert_eq!(status, StatusCode::OK, "segment {i}: {text}");
    }
    let (status, retry, text) = n.old_submit("newbie", &bv(3), 10.0).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{text}");
    assert!(text.contains("ten minutes"), "{text}");
    assert!(matches!(retry, Some(1..=600)), "Retry-After: {retry:?}");
    // Five old segments in service: a regular contributor, asked for the day only.
    for i in 10..15 {
        let (status, _, text) = n.old_submit("regular", &bv(i), 10.0).await;
        assert_eq!(status, StatusCode::OK, "segment {i}: {text}");
    }
    // A newcomer's votes: two a day.
    assert_eq!(n.old_vote("newbie", "t-1", "type=1").await, StatusCode::OK);
    assert_eq!(n.old_vote("newbie", "t-2", "type=1").await, StatusCode::OK);
    assert_eq!(n.old_vote("newbie", "t-3", "type=1").await, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(n.old_vote("regular", "t-3", "type=1").await, StatusCode::OK);

    // --- The native door: the same three in ten minutes for a key nobody knows.
    let newcomer = NodeKeyPair::generate();
    for i in 0..3 {
        let (status, _, body) = n.post(&n.submit_ev(&newcomer, &bv(20 + i), 10_000, n.at())).await;
        assert_eq!((status, body["accepted"].as_u64()), (StatusCode::OK, Some(1)), "{body}");
    }
    let (status, retry, body) = n.post(&n.submit_ev(&newcomer, &bv(23), 10_000, n.at())).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{body}");
    assert!(matches!(retry, Some(1..=600)), "Retry-After: {retry:?}");
    assert!(body["errors"][0].as_str().unwrap().contains("ident_10min"), "{body}");
    // The wait is in the body, too: a script in a browser does not get to see the headers of
    // another site unless the site names them, which this node does as well.
    assert_eq!(body["retry_after_secs"].as_u64(), retry, "{body}");
    let from_a_page = n
        .http
        .post(format!("{}/mesh/v1/events", n.url))
        .header("Origin", "https://www.bilibili.com")
        .json(&json!({ "events": [n.submit_ev(&newcomer, &bv(24), 10_000, n.at())] }))
        .send()
        .await
        .unwrap();
    assert_eq!(from_a_page.status(), StatusCode::TOO_MANY_REQUESTS);
    // (Next to the headers that name the node: `tests/suite/node_identity.rs`.)
    let exposed = from_a_page
        .headers()
        .get("access-control-expose-headers")
        .and_then(|v| v.to_str().ok())
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    assert!(exposed.split(',').any(|name| name.trim() == "retry-after"), "{exposed}");
    // Its votes: two a day, like at the old interface.
    assert_eq!(n.post(&n.vote_ev(&newcomer, "t-1", VoteType::Up)).await.0, StatusCode::OK);
    assert_eq!(n.post(&n.vote_ev(&newcomer, "t-2", VoteType::Down)).await.0, StatusCode::OK);
    assert_eq!(n.post(&n.vote_ev(&newcomer, "t-3", VoteType::Up)).await.0, StatusCode::TOO_MANY_REQUESTS);
    // What it says about itself: one statement a day.
    let say = |text: &str, rev: u32| {
        let body = StatementBody::Bio(BioBody { text: text.into() });
        let st = SignedStatement::build_and_sign(
            &newcomer, &n.state.db.network.network_id, &body, rev, n.at(), None, SUBMIT_BITS,
        )
        .unwrap();
        serde_json::to_value(&st).unwrap()
    };
    let first = n.state.verify_and_merge_statements_from(vec![say("hello", 1)], true).await.unwrap();
    assert_eq!((first.accepted, first.rate_limited), (1, 0), "{:?}", first.errors);
    let second = n.state.verify_and_merge_statements_from(vec![say("hello again", 2)], true).await.unwrap();
    assert_eq!((second.accepted, second.rate_limited), (0, 1), "{:?}", second.errors);
    assert!(second.retry_after_secs > 0);
    // ... while the same handed on by a peer is taken: the door is for those who come through it.
    let third = n.state.verify_and_merge_statements(vec![say("hello again", 2)]).await.unwrap();
    assert_eq!(third.accepted, 1, "{:?}", third.errors);

    // A date the author wrote two hours back, and the same segment twice: not taken, and not a
    // matter of waiting.
    let other = NodeKeyPair::generate();
    let (status, retry, body) =
        n.post(&n.submit_ev(&other, &bv(30), 10_000, n.at() - 2 * 3_600_000)).await;
    assert_eq!((status, retry), (StatusCode::BAD_REQUEST, None), "{body}");
    assert!(body["errors"][0].as_str().unwrap().contains("stale_date"), "{body}");
    assert_eq!(n.post(&n.submit_ev(&other, &bv(31), 10_000, n.at())).await.0, StatusCode::OK);
    let (status, _, body) = n.post(&n.submit_ev(&other, &bv(31), 10_000, n.at())).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(body["errors"][0].as_str().unwrap().contains("duplicate"), "{body}");
    // (Another key may submit the very same segment.)
    let third_key = NodeKeyPair::generate();
    assert_eq!(n.post(&n.submit_ev(&third_key, &bv(31), 10_000, n.at())).await.0, StatusCode::OK);

    // --- Suspicious: ten segments, all of them hidden by the anchor node. Half a newcomer's.
    let shady = NodeKeyPair::generate();
    let segs: Vec<SignedEvent> = (0..10).map(|i| n.submit_ev(&shady, &bv(40 + i), 10_000, n.at())).collect();
    let ids: Vec<String> = segs.iter().map(|e| e.event_id.clone()).collect();
    n.put(segs).await;
    n.put(ids.iter().map(|id| n.attest(&me, TrustSubjectType::Segment, id, TrustAction::Hide)).collect()).await;
    assert_eq!(n.state.risk_tier_of_key(&shady.pubkey_hex()).await.unwrap(), Tier::Suspicious);
    let (status, _, body) = n.post(&n.submit_ev(&shady, &bv(60), 10_000, n.at())).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        n.post(&n.submit_ev(&shady, &bv(61), 10_000, n.at())).await.0,
        StatusCode::TOO_MANY_REQUESTS,
        "half of three is one"
    );
    // The operator sees it, and gets a table the ban list reads.
    let (status, text) = n.local(reqwest::Method::GET, "/api/node/suspicious", None).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    let v: Value = serde_json::from_str(&text).unwrap();
    let list = v["suspicious"].as_array().unwrap();
    assert_eq!(list.len(), 1, "{text}");
    assert_eq!(list[0]["subject_id"], shady.pubkey_hex());
    assert_eq!((list[0]["recent_bad"].as_u64(), list[0]["banned"].as_bool()), (Some(10), Some(false)));
    let (_, csv) = n.local(reqwest::Method::GET, "/api/node/suspicious?format=csv", None).await;
    assert!(csv.lines().nth(1).unwrap().starts_with(&format!("pubkey,{},ban,", shady.pubkey_hex())), "{csv}");
    // (Without the token there is nothing to see.)
    let bare = n.http.get(format!("{}/api/node/risk", n.url)).send().await.unwrap();
    assert_eq!(bare.status(), StatusCode::UNAUTHORIZED);

    // --- A key becomes a regular contributor: five segments this node has had for a week.
    let regular = NodeKeyPair::generate();
    n.put((0..5).map(|i| n.submit_ev(&regular, &bv(70 + i), 10_000, n.at())).collect()).await;
    assert_eq!(n.state.risk_tier_of_key(&regular.pubkey_hex()).await.unwrap(), Tier::Newcomer);
    n.clock.fetch_add(8 * 86_400_000, Ordering::SeqCst);
    n.state.risk_tiers.clear();
    assert_eq!(n.state.risk_tier_of_key(&regular.pubkey_hex()).await.unwrap(), Tier::Regular);
    // Thirteen in a row: more than a newcomer's ten minutes, and more than the fixed quota of
    // twelve, which a door that enforces its own limits does not ask of regular contributors.
    for i in 0..13 {
        let (status, _, body) = n.post(&n.submit_ev(&regular, &bv(80 + i), 10_000, n.at())).await;
        assert_eq!((status, body["accepted"].as_u64()), (StatusCode::OK, Some(1)), "segment {i}: {body}");
    }
    // The anchor node's own key is exempt.
    assert_eq!(n.state.risk_tier_of_key(&me.pubkey_hex()).await.unwrap(), Tier::Exempt);

    // What the node counted: refusals, and nothing "would have been".
    let (refused, would) = n.counts("ident_10min").await;
    assert!(refused >= 3 && would == 0, "ident_10min: {refused} refused, {would} would");
    assert_eq!(n.counts("stale_date").await, (1, 0));
    assert_eq!(n.counts("duplicate").await, (1, 0));
    assert_eq!(n.counts("ident_day_statements").await, (1, 0));
}

#[tokio::test]
async fn a_door_that_only_observes_refuses_nothing() {
    // The default: `observe`.
    let (n, _) = node("risk_observe", &[], |cfg| {
        assert_eq!(cfg.risk.mode, RiskMode::Observe, "what an upgraded node starts with");
        cfg.risk.new_submits_per_10min = 3;
    })
    .await;
    for i in 0..6 {
        let (status, _, text) = n.old_submit("newbie", &bv(i), 10.0).await;
        assert_eq!(status, StatusCode::OK, "segment {i}: {text}");
    }
    let key = NodeKeyPair::generate();
    for i in 0..5 {
        let (status, _, body) = n.post(&n.submit_ev(&key, &bv(20 + i), 10_000, n.at())).await;
        assert_eq!((status, body["accepted"].as_u64()), (StatusCode::OK, Some(1)), "{body}");
    }
    // A date two hours back is taken, too, and counted.
    let (status, _, body) = n.post(&n.submit_ev(&key, &bv(30), 10_000, n.at() - 2 * 3_600_000)).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    // Three of the old-interface user's six and three of the key's six were over the limit.
    assert_eq!(n.counts("ident_10min").await, (0, 6));
    assert_eq!(n.counts("stale_date").await, (0, 1));

    // Switched off, a door counts nothing.
    let (off, _) = node("risk_off", &[], |cfg| {
        cfg.risk.mode = RiskMode::Off;
        cfg.risk.new_submits_per_10min = 1;
    })
    .await;
    for i in 0..3 {
        assert_eq!(off.old_submit("newbie", &bv(i), 10.0).await.0, StatusCode::OK);
    }
    assert_eq!(off.counts("ident_10min").await, (0, 0));
}

#[tokio::test]
async fn a_list_of_bans_is_signed_at_once_and_seconded_by_another_anchor_node() {
    // Two anchor nodes: this node, and one that exists as a key.
    let b = NodeKeyPair::generate();
    let (n, _) = node("risk_banlist", &[&b], |_| {}).await;
    let trust = || n.state.db.current_trust();
    let legacy = bsb_public_user_id(&private_id("regular"));
    let (k, z, unknown) = (NodeKeyPair::generate(), NodeKeyPair::generate(), NodeKeyPair::generate());
    // The node has records of `k` and `z`, none of `unknown`.
    n.put(vec![n.submit_ev(&k, &bv(1), 10_000, n.at()), n.submit_ev(&z, &bv(2), 10_000, n.at())]).await;

    let list = format!(
        "subject_type,subject_id,action,reason,expires_days\n\
         pubkey,{},ban,spam,\n\
         pubkey,{},ban,,\n\
         legacy_user,{legacy},,flooding,30\n\
         pubkey,not-a-key,ban,,\n",
        k.pubkey_hex(),
        unknown.pubkey_hex()
    );
    let call = |dry_run: bool, csv: String| {
        let n = &n;
        async move {
            let (status, text) = n
                .local(reqwest::Method::POST, "/api/node/ban-list", Some(json!({ "csv": csv, "dry_run": dry_run })))
                .await;
            assert_eq!(status, StatusCode::OK, "{text}");
            serde_json::from_str::<Value>(&text).unwrap()
        }
    };

    // A look first: two to sign, one this node knows nothing of, one line that is no key.
    let v = call(true, list.clone()).await;
    assert_eq!((v["list"]["rows"].as_u64(), v["list"]["new"].as_u64()), (Some(4), Some(2)), "{v}");
    assert_eq!(v["list"]["unknown"], json!([unknown.pubkey_hex()]));
    assert_eq!(v["list"]["invalid"].as_array().unwrap().len(), 1, "{v}");
    assert_eq!((v["signed"].as_u64(), v["left"].as_u64()), (Some(0), Some(2)));
    // One of two anchor nodes: nothing would take effect yet.
    assert_eq!(v["list"]["would_take_effect"].as_u64(), Some(0));

    // Signed. One anchor node of two is not more than half.
    let v = call(false, list.clone()).await;
    assert_eq!((v["signed"].as_u64(), v["left"].as_u64()), (Some(2), Some(0)), "{v}");
    assert!(!trust().is_banned(&k.pubkey_hex()) && !trust().is_legacy_user_banned(&legacy));
    // The same list again signs nothing twice.
    let v = call(false, list.clone()).await;
    assert_eq!((v["list"]["new"].as_u64(), v["list"]["already_said"].as_u64()), (Some(0), Some(2)), "{v}");
    assert_eq!(v["signed"].as_u64(), Some(0));

    // The other anchor node says the same about `k`: now it is in force.
    n.put(vec![n.attest(&b, TrustSubjectType::Pubkey, &k.pubkey_hex(), TrustAction::Ban)]).await;
    assert!(trust().is_banned(&k.pubkey_hex()));

    // The other anchor node bans `z`, which this node said nothing about: something to second.
    n.put(vec![n.attest(&b, TrustSubjectType::Pubkey, &z.pubkey_hex(), TrustAction::Ban)]).await;
    let second = |dry_run: bool| {
        let n = &n;
        async move {
            let (status, text) =
                n.local(reqwest::Method::POST, "/api/node/cosign", Some(json!({ "dry_run": dry_run }))).await;
            assert_eq!(status, StatusCode::OK, "{text}");
            serde_json::from_str::<Value>(&text).unwrap()
        }
    };
    let v = second(true).await;
    assert_eq!(v["pending"].as_u64(), Some(1), "{v}");
    assert_eq!(v["shown"][0]["statement"]["subject_id"], z.pubkey_hex());
    assert_eq!(v["shown"][0]["anchor_nodes_asking"].as_u64(), Some(1));
    assert!(!trust().is_banned(&z.pubkey_hex()));
    let v = second(false).await;
    assert_eq!((v["signed"].as_u64(), v["left"].as_u64()), (Some(1), Some(0)), "{v}");
    assert!(trust().is_banned(&z.pubkey_hex()));
    assert_eq!(second(true).await["pending"].as_u64(), Some(0));

    // What this node said about a key for other reasons is no word about a ban: it answered for
    // `y` once and took that back. The other anchor node bans `y`: that waits for a second.
    // `q` this node banned and un-banned: it has spoken, and is not asked again.
    let (y, q) = (NodeKeyPair::generate(), NodeKeyPair::generate());
    n.put(vec![n.submit_ev(&y, &bv(3), 10_000, n.at()), n.submit_ev(&q, &bv(4), 10_000, n.at())]).await;
    let me = n.state.node_kp.clone();
    n.put(vec![n.attest(&me, TrustSubjectType::Pubkey, &y.pubkey_hex(), TrustAction::Trust)]).await;
    n.put(vec![n.attest(&me, TrustSubjectType::Pubkey, &y.pubkey_hex(), TrustAction::Revoke)]).await;
    n.put(vec![n.attest(&me, TrustSubjectType::Pubkey, &q.pubkey_hex(), TrustAction::Ban)]).await;
    n.put(vec![n.attest(&me, TrustSubjectType::Pubkey, &q.pubkey_hex(), TrustAction::Revoke)]).await;
    n.put(vec![
        n.attest(&b, TrustSubjectType::Pubkey, &y.pubkey_hex(), TrustAction::Ban),
        n.attest(&b, TrustSubjectType::Pubkey, &q.pubkey_hex(), TrustAction::Ban),
    ])
    .await;
    let v = second(true).await;
    assert_eq!(v["pending"].as_u64(), Some(1), "{v}");
    assert_eq!(v["shown"][0]["statement"]["subject_id"], y.pubkey_hex());
    // A `revoke` in a list takes back a ban, nothing else: about `y` there is none of this node.
    let v = call(true, format!("subject_type,subject_id,action\npubkey,{},revoke\n", y.pubkey_hex())).await;
    assert_eq!((v["list"]["new"].as_u64(), v["list"]["already_said"].as_u64()), (Some(0), Some(1)), "{v}");
    assert_eq!(second(false).await["signed"].as_u64(), Some(1));
    assert!(trust().is_banned(&y.pubkey_hex()) && !trust().is_banned(&q.pubkey_hex()));

    // Before the list of anchor nodes changes: what would change in what counts. `z` and `y`
    // are banned by both anchor nodes, so with a third one two of three still say so; without
    // the other anchor node, this node alone decides, and its own ban of the legacy user counts.
    let third = NodeKeyPair::generate().pubkey_hex();
    let impact = |body: Value| {
        let n = &n;
        async move {
            let (status, text) = n.local(reqwest::Method::POST, "/api/node/list-impact", Some(body)).await;
            assert_eq!(status, StatusCode::OK, "{text}");
            serde_json::from_str::<Value>(&text).unwrap()["impact"].clone()
        }
    };
    let kind = |i: &Value, name: &str| {
        let k = i["kinds"].as_array().unwrap().iter().find(|k| k["kind"] == name).unwrap().clone();
        (k["lost"].as_u64().unwrap(), k["gained"].as_u64().unwrap())
    };
    let i = impact(json!({ "add": [third] })).await;
    assert_eq!((i["anchors_then"].as_u64(), i["needed_now"].as_u64(), i["needed_then"].as_u64()), (Some(3), Some(2), Some(2)));
    assert_eq!(kind(&i, "banned keys"), (0, 0), "{i}");
    let i = impact(json!({ "remove": [b.pubkey_hex()] })).await;
    assert_eq!((i["anchors_then"].as_u64(), i["needed_then"].as_u64()), (Some(1), Some(1)));
    assert_eq!(kind(&i, "banned legacy users"), (0, 1), "{i}");
    assert_eq!(kind(&i, "banned keys"), (0, 0), "{i}");
    // Without this node, only the other anchor node's word is left: it banned `k`, too.
    let i = impact(json!({ "remove": [n.state.node_kp.pubkey_hex()] })).await;
    assert_eq!(kind(&i, "banned keys"), (0, 1), "{i}");
    assert_eq!(i["kinds"].as_array().unwrap().iter().find(|k| k["kind"] == "banned keys").unwrap()["gained_shown"], json!([q.pubkey_hex()]));
    // Somebody who is no anchor node cannot be removed.
    let (status, _) = n.local(reqwest::Method::POST, "/api/node/list-impact", Some(json!({ "remove": [z.pubkey_hex()] }))).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Taking a statement back goes through the same list.
    let v = call(false, format!("subject_type,subject_id,action\npubkey,{},revoke\n", k.pubkey_hex())).await;
    assert_eq!(v["signed"].as_u64(), Some(1), "{v}");
    assert!(!trust().is_banned(&k.pubkey_hex()), "one of two again");
    // ... and with the list a second time there is nothing left to take back.
    let v = call(true, format!("subject_type,subject_id,action\npubkey,{},revoke\n", k.pubkey_hex())).await;
    assert_eq!((v["list"]["new"].as_u64(), v["list"]["already_said"].as_u64()), (Some(0), Some(1)), "{v}");
}

/// How many records of this author the node stores.
async fn records_of(n: &Node, author: &str) -> i64 {
    let author = author.to_string();
    n.state
        .db
        .reader
        .with_conn(move |conn| {
            Ok(conn.query_row("SELECT COUNT(*) FROM events WHERE author = ?1", [author], |r| r.get(0))?)
        })
        .await
        .unwrap()
}

#[tokio::test]
async fn an_unpinned_peer_brings_only_so_much_of_what_unknown_authors_signed() {
    use bsb_mesh::federation::{handshake_and_add_peer, reconcile_with_peer, sync_one_peer_fast};
    // One network, its anchor node a key that runs no node here.
    let anchor = NodeKeyPair::generate();
    let seeds = vec![anchor.pubkey_hex()];
    let genesis = NodeKeyPair::generate().pubkey_hex();
    let net = Some((seeds.as_slice(), genesis.as_str()));

    // The peer everybody pulls from: five segments of a key nobody knows, two of the anchor node.
    let (source, source_key) = node_in("sync_source", &[], net, |_| {}).await;
    let stranger = NodeKeyPair::generate();
    source.put((0..5).map(|i| source.submit_ev(&stranger, &bv(i), 10_000, source.at())).collect()).await;
    source.put((0..2).map(|i| source.submit_ev(&anchor, &bv(10 + i), 10_000, source.at())).collect()).await;
    let (x, a) = (stranger.pubkey_hex(), anchor.pubkey_hex());

    // A node that found the peer by itself and enforces: three records of unknown authors a day.
    let (n, _) = node_in("sync_enforce", &[], net, |cfg| {
        cfg.risk.sync_mode = RiskMode::Enforce;
        cfg.risk.sync_new_records_per_peer_per_day = 3;
    })
    .await;
    assert!(handshake_and_add_peer(&n.state, &source.url, &source_key.pubkey_hex()).await);
    assert!(!n.state.peers.is_pinned(&source.url));
    sync_one_peer_fast(&n.state, &source.url).await.unwrap();
    assert_eq!((records_of(&n, &x).await, records_of(&n, &a).await), (3, 2), "the anchor node's are always taken");
    // Asking again today changes nothing, and is not held against the peer.
    assert_eq!(reconcile_with_peer(&n.state, &source.url).await.unwrap(), 0);
    assert_eq!(records_of(&n, &x).await, 3);
    assert_eq!(n.state.peers.current_bad_score(&source.url), 0);
    assert_eq!(n.counts("sync_peer_day").await.0, 2);
    // The node noted where the three came from.
    let (status, text) = n.local(reqwest::Method::GET, "/api/node/sources", None).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    let v: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(v["peers"].as_array().unwrap().len(), 1, "{text}");
    assert_eq!(v["peers"][0]["peer_url"], source.url);
    assert_eq!((v["peers"][0]["records"].as_u64(), v["peers"][0]["authors"].as_u64()), (Some(3), Some(1)));
    let (_, csv) = n
        .local(reqwest::Method::GET, &format!("/api/node/sources?peer={}&format=csv", source.url), None)
        .await;
    assert!(csv.lines().nth(1).unwrap().starts_with(&format!("pubkey,{x},ban,")), "{csv}");
    // Tomorrow the rest comes.
    n.clock.fetch_add(86_400_000, Ordering::SeqCst);
    reconcile_with_peer(&n.state, &source.url).await.unwrap();
    assert_eq!(records_of(&n, &x).await, 5);

    // A node whose operator pinned the peer takes everything, and notes nothing.
    let pinned_url = source.url.clone();
    let (p, _) = node_in("sync_pinned", &[], net, move |cfg| {
        cfg.risk.sync_mode = RiskMode::Enforce;
        cfg.risk.sync_new_records_per_peer_per_day = 3;
        cfg.federation.pinned_peers = vec![pinned_url];
    })
    .await;
    assert!(p.state.peers.is_pinned(&source.url));
    sync_one_peer_fast(&p.state, &source.url).await.unwrap();
    assert_eq!((records_of(&p, &x).await, records_of(&p, &a).await), (5, 2));
    let (_, text) = p.local(reqwest::Method::GET, "/api/node/sources", None).await;
    assert_eq!(serde_json::from_str::<Value>(&text).unwrap()["peers"].as_array().unwrap().len(), 0);

    // A node that only observes (the default) takes everything, counts what it would have left,
    // and notes where the records of unknown authors came from.
    let (o, _) = node_in("sync_observe", &[], net, |cfg| {
        assert_eq!(cfg.risk.sync_mode, RiskMode::Observe);
        cfg.risk.sync_new_records_per_peer_per_day = 3;
    })
    .await;
    assert!(handshake_and_add_peer(&o.state, &source.url, &source_key.pubkey_hex()).await);
    sync_one_peer_fast(&o.state, &source.url).await.unwrap();
    assert_eq!((records_of(&o, &x).await, records_of(&o, &a).await), (5, 2));
    assert_eq!(o.counts("sync_peer_day").await, (0, 2));
    let (_, text) = o.local(reqwest::Method::GET, "/api/node/sources", None).await;
    assert_eq!(serde_json::from_str::<Value>(&text).unwrap()["peers"][0]["records"].as_u64(), Some(5));
}

#[tokio::test]
async fn a_node_that_is_no_anchor_node_signs_no_lists() {
    // The only anchor node is somebody else.
    let other = NodeKeyPair::generate();
    let (n, _) = node("risk_not_anchor", &[], |cfg| {
        cfg.network.seed_keys = vec![other.pubkey_hex()];
    })
    .await;
    let (status, text) = n
        .local(
            reqwest::Method::POST,
            "/api/node/ban-list",
            Some(json!({ "csv": format!("subject_type,subject_id\npubkey,{}\n", other.pubkey_hex()) })),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{text}");
    let (status, _) = n.local(reqwest::Method::POST, "/api/node/cosign", None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    // Its door is its own all the same.
    assert_eq!(n.local(reqwest::Method::GET, "/api/node/risk", None).await.0, StatusCode::OK);
}
