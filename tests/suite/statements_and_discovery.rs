//! Signed statements (introductions, switching a key off, announcements, hiding) and the list of
//! addresses clients can be sent to. With `BSB_TEST_POSTGRES_URL` the storage part also runs on
//! PostgreSQL (`--test-threads=1`).

use bsb_mesh::api::build_router;
use bsb_mesh::config::Config;
use bsb_mesh::crypto::NodeKeyPair;
use bsb_mesh::db::{statements as db_statements, IngestSource};
use bsb_mesh::discovery;
use bsb_mesh::federation::{sync_one_peer_fast, sync_one_peer_statements};
use bsb_mesh::network::NetworkConfig;
use bsb_mesh::protocol::{EventKind, EventOrigin, SegmentSubmitPayload, SignedEvent};
use bsb_mesh::state::AppState;
use bsb_mesh::statements::{
    AccountBody, AnnouncementBody, AnnouncementLevel, AvatarBody, BioBody, ContactBody, HideBody,
    ServiceBody, SignedStatement, StatementBody,
};
use rand::{rngs::StdRng, seq::SliceRandom, SeedableRng};
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::Ordering;
use tokio::net::TcpListener;

const DAY: u64 = 86_400_000;

fn net_of(anchors: &[&NodeKeyPair]) -> NetworkConfig {
    let mut net = NetworkConfig::default();
    net.seed_keys = anchors.iter().map(|k| k.pubkey_hex()).collect();
    net.seed_keys.sort();
    net.submit_pow_bits = 4;
    net.vote_pow_bits = 4;
    net.council_notice_secs = 0;
    net
}

fn cfg_of(dir: &Path, name: &str, net: &NetworkConfig, key: Option<&NodeKeyPair>) -> Config {
    let d = dir.join(name);
    std::fs::create_dir_all(&d).unwrap();
    let mut cfg = Config::default();
    cfg.node.db_path = d.join("bsb-mesh.db");
    cfg.node.node_key_path = d.join("node.key");
    cfg.node.bridge_key_path = d.join("bridge.key");
    cfg.node.read_pool_size = 2;
    cfg.node.local_api_token = "operator".into();
    cfg.federation.reject_private_peers = false;
    cfg.federation.max_outbound_pulls_per_ip_per_min = 10_000;
    cfg.pow.adaptive_surge_per_sec = 0;
    cfg.network = net.clone();
    if let Some(k) = key {
        k.save_to_file(&cfg.node.node_key_path).unwrap();
    }
    cfg
}

async fn spawn(mut cfg: Config) -> (AppState, String) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let url = format!("http://{addr}");
    cfg.node.listen = addr.to_string();
    if cfg.node.public_url.is_empty() {
        cfg.node.public_url = url.clone();
    }
    let state = AppState::build(cfg).unwrap();
    let router = build_router(state.clone());
    tokio::spawn(async move {
        axum::serve(listener, router.into_make_service_with_connect_info::<SocketAddr>())
            .await
            .unwrap();
    });
    (state, url)
}

async fn get(url: String) -> Value {
    reqwest::get(url).await.unwrap().json().await.unwrap()
}

async fn post(url: String, token: Option<&str>, body: &Value) -> (u16, String) {
    let mut req = reqwest::Client::new().post(url).json(body);
    if let Some(t) = token {
        req = req.bearer_auth(t);
    }
    let resp = req.send().await.unwrap();
    (resp.status().as_u16(), resp.text().await.unwrap())
}

fn say(
    st: &AppState,
    kp: &NodeKeyPair,
    body: StatementBody,
    rev: u32,
    at: u64,
    until: Option<u64>,
) -> SignedStatement {
    SignedStatement::build_and_sign(kp, &st.db.network.network_id, &body, rev, at, until, 4).unwrap()
}

fn bio(text: &str) -> StatementBody {
    StatementBody::Bio(BioBody { text: text.into() })
}

fn off(deactivated: bool) -> StatementBody {
    StatementBody::Account(AccountBody { deactivated })
}

/// A picture in stripes, its first pixel of colour `n`.
fn pic(n: u8) -> AvatarBody {
    let px: Vec<u8> = (0..512u32).map(|i| ((i / 16 + n as u32) % 16) as u8 * 17).collect();
    AvatarBody {
        palette: "0123456789abcdef".repeat(3),
        pixels: bsb_mesh::crypto::base64url_encode(&px),
    }
}

fn news(level: AnnouncementLevel, title: &str) -> StatementBody {
    StatementBody::Announcement(AnnouncementBody {
        level,
        title: title.into(),
        text: "details".into(),
        link: String::new(),
    })
}

fn val(s: &SignedStatement) -> Value {
    serde_json::to_value(s).unwrap()
}

async fn root(st: &AppState) -> (usize, String) {
    let cache = st.db.statements_root.clone();
    let (counted, remembered) = st
        .db
        .reader
        .with_db(move |c| Ok((db_statements::statements_root(c)?, cache.get(c)?)))
        .await
        .unwrap();
    assert_eq!(counted.1, remembered);
    counted
}

fn segment(kp: &NodeKeyPair, start_ms: u64, at: u64) -> SignedEvent {
    SignedEvent::build_and_sign(
        kp,
        EventOrigin::Native,
        EventKind::SegmentSubmit,
        serde_json::to_value(SegmentSubmitPayload {
            video_id: "BV1InBatch22".into(),
            cid: "10".into(),
            start_ms,
            end_ms: start_ms + 10_000,
            video_duration_ms: 300_000,
            category: "sponsor".into(),
            action_type: "skip".into(),
            description: String::new(),
            service: "Bilibili".into(),
            legacy_user_hash: None,
        })
        .unwrap(),
        at,
        4,
    )
    .unwrap()
}

/// The same statements in any order and any portions leave the same rows, also on a node that does
/// not know yet that one of the signers is an anchor node, and on both storage backends.
#[tokio::test]
async fn statements_end_up_the_same_in_any_order() {
    let dir = crate::common::temp_dir("st_order");
    let anchor = NodeKeyPair::generate();
    let users: Vec<NodeKeyPair> = (0..4).map(|_| NodeKeyPair::generate()).collect();
    let net = net_of(&[&anchor]);
    let (a, _) = spawn(cfg_of(&dir, "a", &net, Some(&anchor))).await;
    let t = a.now_ms() - DAY;

    let mut all = Vec::new();
    for (i, u) in users.iter().enumerate() {
        let i = i as u64;
        all.push(say(&a, u, bio("first"), 1, t + i, None));
        all.push(say(&a, u, bio("second"), 2, t + 10 + i, None));
        // Two different statements with the same revision and date: the hash decides.
        all.push(say(&a, u, StatementBody::Avatar(pic(i as u8)), 1, t + i, None));
        all.push(say(&a, u, bio("twin one"), 3, t + 20, None));
        all.push(say(&a, u, bio("twin two"), 3, t + 20, None));
        all.push(say(&a, u, off(i % 2 == 0), 1, t + 5, None));
        all.push(say(
            &a,
            u,
            StatementBody::Service(ServiceBody { url: format!("https://n{i}.example.org") }),
            1,
            t,
            None,
        ));
    }
    all.push(say(&a, &anchor, news(AnnouncementLevel::Info, "one"), 1, t, Some(t + 5 * DAY)));
    all.push(say(&a, &anchor, news(AnnouncementLevel::Info, "two"), 2, t + 1, Some(t + 5 * DAY)));
    let hide = StatementBody::Hide(HideBody { keys: vec![users[0].pubkey_hex()] });
    all.push(say(&a, &anchor, hide, 1, t, None));

    let mut nodes = vec![a];
    let mut urls = Vec::new();
    for name in ["b", "c"] {
        let (st, url) = spawn(cfg_of(&dir, name, &net, None)).await;
        nodes.push(st);
        urls.push(url);
    }
    #[cfg(feature = "postgres")]
    if let Some(url) = crate::causal_and_disorder_matrix::emptied_postgres_url() {
        let mut cfg = cfg_of(&dir, "pg", &net, None);
        cfg.storage.backend = "postgres".into();
        cfg.storage.url = url;
        cfg.storage.max_connections = 2;
        let (st, url) = spawn(cfg).await;
        nodes.push(st);
        urls.push(url);
    }
    let mut roots = Vec::new();
    for (i, node) in nodes.iter().enumerate() {
        let mut plan = all.clone();
        plan.shuffle(&mut StdRng::seed_from_u64(i as u64));
        for part in plan.chunks(3 + i) {
            let res =
                node.verify_and_merge_statements(part.iter().map(val).collect()).await.unwrap();
            assert_eq!((res.invalid, res.declined, res.skipped), (0, 0, 0), "{:?}", res.errors);
        }
        // Everything once more changes nothing.
        let again = node.verify_and_merge_statements(all.iter().map(val).collect()).await.unwrap();
        assert_eq!(again.accepted, 0);
        roots.push(root(node).await);
        let expected_off = users.iter().step_by(2).map(|u| u.pubkey_hex()).collect();
        assert_eq!(*node.db.deactivated_keys(), expected_off);
    }
    assert_eq!(roots[0].0, 4 * 4 + 2);
    assert!(roots.iter().all(|r| *r == roots[0]), "{roots:?}");

    // And over the wire, from a node on either storage backend.
    for (i, url) in urls.iter().enumerate() {
        let (new, _) = spawn(cfg_of(&dir, &format!("new{i}"), &net, None)).await;
        assert_eq!(sync_one_peer_statements(&new, url).await.unwrap(), roots[0].0);
        assert_eq!(root(&new).await, roots[0]);
        assert_eq!(sync_one_peer_statements(&new, url).await.unwrap(), 0);
    }
}

/// What arrives from outside is checked one by one, and only what is broken counts as such.
#[tokio::test]
async fn foreign_broken_and_unknown_statements_are_kept_out() {
    let dir = crate::common::temp_dir("st_gate");
    let anchor = NodeKeyPair::generate();
    let user = NodeKeyPair::generate();
    let (a, url) = spawn(cfg_of(&dir, "a", &net_of(&[&anchor]), Some(&anchor))).await;
    let t = a.now_ms();

    let good = say(&a, &user, bio("hello"), 1, t, None);
    let mut forged = val(&say(&a, &user, bio("forged"), 2, t, None));
    forged["sig"] = val(&good)["sig"].clone();
    let mut altered = val(&good);
    altered["body"]["text"] = json!("altered");
    let mut newer = val(&good);
    newer["v"] = json!(2);
    let mut unknown = val(&good);
    unknown["kind"] = json!("mood");
    let abroad =
        SignedStatement::build_and_sign(&user, &"0".repeat(64), &bio("x"), 5, t, None, 4).unwrap();
    let early = say(&a, &user, bio("from tomorrow"), 6, t + DAY, None);

    let body = json!({ "statements": [
        forged, altered, newer, unknown, val(&abroad), val(&early), json!("nonsense"), val(&good)
    ]});
    let (status, text) = post(format!("{url}/mesh/v1/statements"), None, &body).await;
    let res: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(status, 200);
    assert_eq!(
        (&res["accepted"], &res["invalid"], &res["declined"], &res["skipped"]),
        (&json!(1), &json!(2), &json!(2), &json!(3)),
        "{text}"
    );
    let shown = get(format!("{url}/mesh/v1/statements/{}", user.pubkey_hex())).await;
    assert_eq!(shown["bio"], "hello");
    assert_eq!(shown["revs"], json!({ "bio": 1 }));
    assert_eq!(get(format!("{url}/mesh/v1/users/{}", user.pubkey_hex())).await["bio"], "hello");
}

/// Statements travel over two hops by pulling; a node that lost its place reads everything again;
/// an older node without the endpoint does no harm.
#[tokio::test]
async fn statements_travel_between_nodes() {
    let dir = crate::common::temp_dir("st_sync");
    let anchor = NodeKeyPair::generate();
    let user = NodeKeyPair::generate();
    let net = net_of(&[&anchor]);
    let (a, url_a) = spawn(cfg_of(&dir, "a", &net, Some(&anchor))).await;
    let (b, url_b) = spawn(cfg_of(&dir, "b", &net, None)).await;
    let (c, _) = spawn(cfg_of(&dir, "c", &net, None)).await;
    b.peers.add_discovered(&url_a);
    c.peers.add_discovered(&url_b);
    let t = a.now_ms();

    // Node C's clock is slow: it cannot take the newest statement yet.
    let soon = say(&a, &user, bio("soon"), 2, t + 200_000, None);
    a.verify_and_merge_statements(vec![
        val(&say(&a, &user, bio("now"), 1, t, None)),
        val(&say(&a, &anchor, news(AnnouncementLevel::Info, "hi"), 1, t, Some(t + DAY))),
    ])
    .await
    .unwrap();
    assert_eq!(sync_one_peer_statements(&b, &url_a).await.unwrap(), 2);
    assert_eq!(sync_one_peer_statements(&b, &url_a).await.unwrap(), 0);
    assert_eq!(sync_one_peer_statements(&c, &url_b).await.unwrap(), 2);

    b.db.clock_offset_ms.store(200_000, Ordering::SeqCst);
    b.verify_and_merge_statements(vec![val(&soon)]).await.unwrap();
    assert_ne!(root(&b).await, root(&c).await);
    assert_eq!(sync_one_peer_statements(&c, &url_b).await.unwrap(), 1, "within the allowed skew");
    assert_eq!(root(&b).await, root(&c).await);

    // Passed over for good by the cursor, found again by reading everything once more.
    let later = say(&a, &user, bio("later"), 3, t + 400_000, None);
    b.db.clock_offset_ms.store(400_000, Ordering::SeqCst);
    b.verify_and_merge_statements(vec![val(&later)]).await.unwrap();
    assert_eq!(sync_one_peer_statements(&c, &url_b).await.unwrap(), 0);
    c.db.clock_offset_ms.store(400_000, Ordering::SeqCst);
    assert_eq!(sync_one_peer_statements(&c, &url_b).await.unwrap(), 1);
    assert_eq!(root(&b).await, root(&c).await);
    assert_eq!(c.peers.current_bad_score(&url_b), 0);

    let old = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let old_url = format!("http://{}", old.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(old, axum::Router::new()).await });
    assert_eq!(sync_one_peer_statements(&c, &old_url).await.unwrap(), 0);
}

/// Announcements: any anchor node in force, nobody else; urgent ones first; gone when withdrawn,
/// expired, or when the anchor node is none any more.
#[tokio::test]
async fn announcements_come_from_anchor_nodes_only_and_go_away_again() {
    let dir = crate::common::temp_dir("st_news");
    let (k1, k2) = (NodeKeyPair::generate(), NodeKeyPair::generate());
    let net = net_of(&[&k1, &k2]);
    let (a, url) = spawn(cfg_of(&dir, "a", &net, Some(&k1))).await;
    let (_, url_community) = spawn(cfg_of(&dir, "x", &net, None)).await;
    let titles = || {
        let url = url.clone();
        async move {
            let d = get(format!("{url}/mesh/v1/announcements")).await;
            d["announcements"]
                .as_array()
                .unwrap()
                .iter()
                .map(|n| n["title"].as_str().unwrap().to_string())
                .collect::<Vec<_>>()
        }
    };
    let t = a.now_ms();

    let say_it = json!({ "kind": "announcement", "title": "Upgrade on Friday", "level": "maintenance", "days": 2 });
    let ep = |u: &str| format!("{u}/api/node/statement");
    assert_eq!(post(ep(&url), None, &say_it).await.0, 401);
    assert_eq!(post(ep(&url_community), Some("operator"), &say_it).await.0, 403);
    assert_eq!(post(ep(&url), Some("operator"), &say_it).await.0, 200);

    let outsider = NodeKeyPair::generate();
    a.verify_and_merge_statements(vec![
        val(&say(&a, &outsider, news(AnnouncementLevel::Critical, "fake"), 1, t, Some(t + DAY))),
        val(&say(&a, &k2, news(AnnouncementLevel::Critical, "urgent"), 1, t, Some(t + DAY))),
    ])
    .await
    .unwrap();
    assert_eq!(titles().await, ["urgent", "Upgrade on Friday"]);

    // Time passes: the one-day announcement is over, the two-day one is not.
    a.db.clock_offset_ms.store(DAY + 1_000, Ordering::SeqCst);
    assert_eq!(titles().await, ["Upgrade on Friday"]);
    let gone = json!({ "kind": "announcement", "withdraw": true });
    assert_eq!(post(ep(&url), Some("operator"), &gone).await.0, 200);
    assert!(titles().await.is_empty());

    for (what, bad) in [
        ("too long ahead", json!({ "kind": "announcement", "title": "x", "days": 31 })),
        ("no title", json!({ "kind": "announcement", "text": "x" })),
        ("link", json!({ "kind": "announcement", "title": "x", "link": "javascript:alert(1)" })),
    ] {
        assert_eq!(post(ep(&url), Some("operator"), &bad).await.0, 400, "{what}");
    }
}

/// Introductions: shown, hidden by an anchor node, shown again; an anchor node's own cannot be
/// hidden by another one, and a community node's wish to hide has no effect.
#[tokio::test]
async fn an_anchor_node_can_hide_an_introduction() {
    let dir = crate::common::temp_dir("st_hide");
    let (k1, k2, user) =
        (NodeKeyPair::generate(), NodeKeyPair::generate(), NodeKeyPair::generate());
    let (a, url) = spawn(cfg_of(&dir, "a", &net_of(&[&k1, &k2]), Some(&k1))).await;
    let t = a.now_ms();
    let outsider = NodeKeyPair::generate();
    let hide_user = StatementBody::Hide(HideBody { keys: vec![user.pubkey_hex()] });
    a.verify_and_merge_statements(vec![
        val(&say(&a, &user, bio("buy my things"), 1, t, None)),
        val(&say(&a, &k2, bio("second anchor"), 1, t, None)),
        val(&say(&a, &outsider, hide_user, 1, t, None)),
    ])
    .await
    .unwrap();
    let shown = |k: &NodeKeyPair| get(format!("{url}/mesh/v1/statements/{}", k.pubkey_hex()));
    assert_eq!(shown(&user).await["bio"], "buy my things");

    let hide = |k: &NodeKeyPair, on: bool| {
        let body = json!({ "kind": "hide", "key": k.pubkey_hex(), "hidden": on });
        let url = format!("{url}/api/node/statement");
        async move { post(url, Some("operator"), &body).await.0 }
    };
    assert_eq!(hide(&user, true).await, 200);
    assert_eq!(hide(&k2, true).await, 200);
    let now = shown(&user).await;
    assert_eq!((&now["bio"], &now["hidden_by"]), (&json!(""), &json!([k1.pubkey_hex()])));
    assert_eq!(shown(&k2).await["bio"], "second anchor");
    assert_eq!(hide(&user, false).await, 200);
    assert_eq!(shown(&user).await["bio"], "buy my things");
}

/// A contact for appeals: optional, published by the operator (an e-mail address or an https://
/// page, nothing else), shown with the introduction and on the anchor nodes' cards of the console,
/// hidden together with the introduction, and taken back with an empty one.
#[tokio::test]
async fn an_operator_can_publish_a_contact_for_appeals() {
    let dir = crate::common::temp_dir("st_contact");
    let (k1, k2) = (NodeKeyPair::generate(), NodeKeyPair::generate());
    let (a, url) = spawn(cfg_of(&dir, "a", &net_of(&[&k1, &k2]), Some(&k1))).await;
    let say_contact = |address: &str| {
        let body = json!({ "kind": "contact", "address": address });
        let url = format!("{url}/api/node/statement");
        async move { post(url, Some("operator"), &body).await.0 }
    };
    let shown = |k: &NodeKeyPair| get(format!("{url}/mesh/v1/statements/{}", k.pubkey_hex()));
    assert_eq!(shown(&k1).await["contact"], Value::Null, "nothing published, nothing shown");
    assert_eq!(say_contact("write to me").await, 400);
    assert_eq!(say_contact("http://example.org/appeals").await, 400);
    assert_eq!(say_contact("ops@example.org").await, 200);
    assert_eq!(shown(&k1).await["contact"], "ops@example.org");

    // The other anchor node's, arriving from elsewhere; it shows on the cards of both.
    let t = a.now_ms();
    let page = StatementBody::Contact(ContactBody { address: "https://example.org/appeals".into() });
    a.verify_and_merge_statements(vec![val(&say(&a, &k2, page, 1, t, None))]).await.unwrap();
    let net = get(format!("{url}/fed/v1/network")).await;
    assert_eq!(net["self_node"]["contact"], "ops@example.org");
    let cards: Vec<(String, String)> = net["trust"]["anchor_nodes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|n| (n["pubkey"].as_str().unwrap().to_string(), n["contact"].as_str().unwrap().to_string()))
        .collect();
    assert!(cards.contains(&(k1.pubkey_hex(), "ops@example.org".into())), "{cards:?}");
    assert!(cards.contains(&(k2.pubkey_hex(), "https://example.org/appeals".into())), "{cards:?}");

    // Hidden with the introduction by an anchor node, back when shown again (as for introductions,
    // an anchor node cannot hide another anchor node's).
    let other = NodeKeyPair::generate();
    let spam = StatementBody::Contact(ContactBody { address: "https://example.org/buy".into() });
    a.verify_and_merge_statements(vec![val(&say(&a, &other, spam, 1, t, None))]).await.unwrap();
    let hide = |k: &NodeKeyPair, on: bool| {
        let body = json!({ "kind": "hide", "key": k.pubkey_hex(), "hidden": on });
        let url = format!("{url}/api/node/statement");
        async move { post(url, Some("operator"), &body).await.0 }
    };
    assert_eq!(shown(&other).await["contact"], "https://example.org/buy");
    assert_eq!(hide(&other, true).await, 200);
    assert_eq!(shown(&other).await["contact"], Value::Null);
    assert_eq!(hide(&k2, true).await, 200);
    assert_eq!(shown(&k2).await["contact"], "https://example.org/appeals");
    assert_eq!(hide(&other, false).await, 200);
    assert_eq!(shown(&other).await["contact"], "https://example.org/buy");

    // An empty one takes it back.
    assert_eq!(say_contact("").await, 200);
    assert_eq!(shown(&k1).await["contact"], Value::Null);
}

/// Pictures: set with the operator's command, fetched in one go for a list, and gone when hidden,
/// when the key is banned or switched off, or when they turn out to be a QR code.
#[tokio::test]
async fn pictures_are_shown_unless_something_speaks_against_it() {
    let dir = crate::common::temp_dir("st_pics");
    let anchor = NodeKeyPair::generate();
    let users: Vec<NodeKeyPair> = (0..5).map(|_| NodeKeyPair::generate()).collect();
    let (a, url) = spawn(cfg_of(&dir, "a", &net_of(&[&anchor]), Some(&anchor))).await;
    let t = a.now_ms();
    let op = format!("{url}/api/node/statement");
    let own = pic(9);
    let set = json!({ "kind": "avatar", "palette": own.palette, "pixels": own.pixels });
    assert_eq!(post(op.clone(), Some("operator"), &set).await.0, 200);
    assert_eq!(
        post(op.clone(), Some("operator"), &json!({ "kind": "avatar", "palette": "x", "pixels": "y" }))
            .await
            .0,
        400
    );

    // The corner squares of a 21x21 QR code on a white ground.
    let dark = |x: usize, y: usize| {
        [(8, 8), (22, 8), (8, 22)].iter().any(|(cx, cy)| {
            let d = x.abs_diff(*cx).max(y.abs_diff(*cy));
            d <= 3 && d != 2
        })
    };
    let px: Vec<u8> = (0..512)
        .map(|i| {
            let (x, y) = (i * 2 % 32, i * 2 / 32);
            (dark(x, y) as u8) << 4 | dark(x + 1, y) as u8
        })
        .collect();
    let code = AvatarBody {
        palette: format!("fff{}", "0".repeat(45)),
        pixels: bsb_mesh::crypto::base64url_encode(&px),
    };
    let qr = json!({ "kind": "avatar", "palette": code.palette, "pixels": code.pixels });
    assert_eq!(post(op.clone(), Some("operator"), &qr).await.0, 400);

    let mut list = Vec::new();
    for (i, u) in users.iter().enumerate() {
        let picture = if i == 4 { code.clone() } else { pic(i as u8) };
        list.push(val(&say(&a, u, StatementBody::Avatar(picture), 1, t, None)));
    }
    list.push(val(&say(&a, &users[1], off(true), 1, t, None)));
    assert_eq!(a.verify_and_merge_statements(list).await.unwrap().accepted, 6);
    let hide = json!({ "kind": "hide", "key": users[2].pubkey_hex(), "hidden": true });
    assert_eq!(post(op.clone(), Some("operator"), &hide).await.0, 200);

    let mut keys: Vec<String> = users.iter().map(|u| u.pubkey_hex()).collect();
    keys.extend([anchor.pubkey_hex(), "f".repeat(64)]);
    let shown = get(format!("{url}/mesh/v1/avatars?keys={}", keys.join(","))).await;
    let shown = shown["avatars"].as_object().unwrap().clone();
    let mut expected = vec![keys[0].clone(), keys[3].clone(), keys[5].clone()];
    expected.sort();
    assert_eq!(shown.keys().cloned().collect::<Vec<_>>(), expected);
    assert_eq!(shown[&keys[5]]["pixels"], own.pixels.as_str());
    let one = get(format!("{url}/mesh/v1/statements/{}", keys[3])).await;
    assert_eq!(one["avatar"]["pixels"], pic(3).pixels.as_str());
    assert_eq!(get(format!("{url}/mesh/v1/statements/{}", keys[2])).await["avatar"], Value::Null);

    let clear = json!({ "kind": "avatar", "palette": "", "pixels": "" });
    assert_eq!(post(op, Some("operator"), &clear).await.0, 200);
    assert_eq!(
        get(format!("{url}/mesh/v1/statements/{}", keys[5])).await["avatar"],
        Value::Null
    );
    for bad in ["", "abc", &vec!["f".repeat(64); 1].join(",").replace('f', "F")] {
        let r = reqwest::get(format!("{url}/mesh/v1/avatars?keys={bad}")).await.unwrap();
        assert_eq!(r.status(), 400, "{bad}");
    }
}

/// Switching a key off hides its name and introduction, takes it off the leaderboard and closes
/// this node's door to new records of it. The segments and the totals stay as they are, and so do
/// the records other nodes hold.
#[tokio::test]
async fn a_switched_off_key_disappears_from_view_but_not_from_the_results() {
    let dir = crate::common::temp_dir("st_off");
    let anchor = NodeKeyPair::generate();
    let user = NodeKeyPair::generate();
    let net = net_of(&[&anchor]);
    let (a, url) = spawn(cfg_of(&dir, "a", &net, Some(&anchor))).await;
    let (b, _) = spawn(cfg_of(&dir, "b", &net, None)).await;
    b.peers.add_discovered(&url);
    let t = a.now_ms();
    let me = user.pubkey_hex();

    let name = bsb_mesh::protocol::SignedDisplayProfile::build_and_sign_pubkey(
        &user, "Somebody", 1, t, 4,
    )
    .unwrap();
    a.verify_and_merge_remote_display_profiles(vec![name]).await.unwrap();
    a.verify_and_ingest_batch(vec![segment(&user, 5_000, t)], IngestSource::DirectPost)
        .await
        .unwrap();
    a.verify_and_merge_statements(vec![val(&say(&a, &user, bio("hello"), 1, t, None))])
        .await
        .unwrap();

    let overview = || get(format!("{url}/api/overview"));
    let listed = || {
        let (url, me) = (url.clone(), me.clone());
        async move {
            let d = get(format!("{url}/api/leaderboard?sort=submissions")).await;
            let rows = d["rows"].as_array().unwrap().clone();
            assert_eq!(d["pagination"]["total"], rows.len());
            rows.into_iter().find(|r| r["publicUserID"] == me.as_str())
        }
    };
    let totals_before = overview().await["totals"].clone();
    assert_eq!(listed().await.unwrap()["userName"], "Somebody");

    a.verify_and_merge_statements(vec![val(&say(&a, &user, off(true), 1, t, None))])
        .await
        .unwrap();
    assert!(listed().await.is_none());
    assert_eq!(overview().await["totals"], totals_before);
    let shown = get(format!("{url}/mesh/v1/users/{me}")).await;
    assert_eq!((&shown["deactivated"], &shown["bio"]), (&json!(true), &json!("")));
    assert_ne!(shown["display_name"], "Somebody");
    assert_eq!(shown["segment_count"], 1);

    // Closed here, but a record that came in elsewhere is still exchanged.
    let late = segment(&user, 50_000, t + 1);
    let res =
        a.verify_and_ingest_batch(vec![late.clone()], IngestSource::DirectPost).await.unwrap();
    assert_eq!((res.accepted, res.declined), (0, 1));
    a.verify_and_ingest_batch(vec![late.clone()], IngestSource::PeerPull).await.unwrap();
    sync_one_peer_fast(&b, &url).await.unwrap();
    assert!(b.db.has_event(&late.event_id));

    // And back.
    a.verify_and_merge_statements(vec![val(&say(&a, &user, off(false), 2, t + 2, None))])
        .await
        .unwrap();
    assert_eq!(listed().await.unwrap()["userName"], "Somebody");
}

/// The list of addresses: a shared address with the nodes behind it, only what answers, only from
/// nodes that are anchor nodes or were seen at work, and gone when it stops answering.
#[tokio::test]
async fn only_addresses_that_answer_are_handed_out() {
    let dir = crate::common::temp_dir("st_nodes");
    let (k1, k2, k3) = (NodeKeyPair::generate(), NodeKeyPair::generate(), NodeKeyPair::generate());
    let net = net_of(&[&k1, &k2, &k3]);
    let (a, url_a) = spawn(cfg_of(&dir, "a", &net, Some(&k1))).await;
    // The second node sends its clients to the first one's address; the third serves nobody.
    let mut cfg_b = cfg_of(&dir, "b", &net, Some(&k2));
    cfg_b.node.service_url = Some(url_a.clone());
    let (b, url_b) = spawn(cfg_b).await;
    let mut cfg_c = cfg_of(&dir, "c", &net, Some(&k3));
    cfg_c.node.service_url = Some(String::new());
    let (c, _) = spawn(cfg_c).await;
    b.peers.add_discovered(&url_a);

    assert!(discovery::publish_own_service(&a).await.unwrap());
    assert!(!discovery::publish_own_service(&a).await.unwrap(), "said once is enough");
    assert!(discovery::publish_own_service(&b).await.unwrap());
    assert!(!discovery::publish_own_service(&c).await.unwrap());

    // A stranger names an address that works, and one that does not exist.
    let t = a.now_ms();
    let (s1, s2) = (NodeKeyPair::generate(), NodeKeyPair::generate());
    let at = |u: &str| StatementBody::Service(ServiceBody { url: u.into() });
    b.verify_and_merge_statements(vec![
        val(&say(&b, &s1, at(&url_b), 1, t, None)),
        val(&say(&b, &s2, at("http://127.0.0.1:9"), 1, t, None)),
    ])
    .await
    .unwrap();
    sync_one_peer_statements(&b, &url_a).await.unwrap();

    discovery::refresh(&b).await.unwrap();
    let list = get(format!("{url_b}/mesh/v1/nodes")).await["nodes"].as_array().unwrap().clone();
    // The same list under the address other old-interface clients ask for.
    let mirror = get(format!("{url_b}/api/mirror/nodes")).await["nodes"].as_array().unwrap().clone();
    assert_eq!(mirror, list);
    assert!(mirror.iter().all(|n| n["url"].is_string()));
    assert_eq!(list.len(), 1, "{list:?}");
    assert_eq!(list[0]["url"], url_a.as_str());
    assert_eq!(list[0]["by_anchor"], true);
    assert_eq!(list[0]["nodes"].as_array().unwrap().len(), 2);
    assert_eq!(list[0]["sites"], json!(["Bilibili", "YouTube"]));
    // Which program answers there, and the newest rule set it can follow: what whoever runs
    // the network looks at before a new rule set is put in force.
    assert_eq!(list[0]["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(
        list[0]["max_supported_rules_version"],
        bsb_mesh::network::MAX_SUPPORTED_RULES_VERSION
    );
    assert_eq!(get(format!("{url_b}/mesh/v1/network")).await["service_url"], url_a.as_str());

    // Not looked at again for a while: no longer handed out.
    b.db.clock_offset_ms.store(16 * 60_000, Ordering::SeqCst);
    assert!(discovery::listing(&b).await.unwrap().is_empty());
    // An old statement is not believed any more, however well the address works.
    b.db.clock_offset_ms.store(46 * DAY, Ordering::SeqCst);
    discovery::refresh(&b).await.unwrap();
    assert!(discovery::listing(&b).await.unwrap().is_empty());
    assert!(discovery::publish_own_service(&b).await.unwrap(), "repeated after a while");
}
