//! Every answer of a node names the node: the version of its program, the rule set in force on
//! the network as the node sees it, and the newest rule set the program can follow
//! (`X-Bsb-Mesh-Version`, `X-Bsb-Mesh-Rules`, `X-Bsb-Mesh-Rules-Max`, set in `src/api/mod.rs`).
//!
//! Checked on a running node, for every kind of answer a client can get, before and after the
//! network moves from rule set 8 to rule set 9.

use bsb_mesh::api::{
    build_router, NODE_VERSION_HEADER, RULES_IN_FORCE_HEADER, RULES_SUPPORTED_HEADER,
};
use bsb_mesh::config::Config;
use bsb_mesh::crypto::NodeKeyPair;
use bsb_mesh::db::IngestSource;
use bsb_mesh::network::{MAX_SUPPORTED_RULES_VERSION, RULES_V9, RULES_VERSION};
use bsb_mesh::protocol::{
    now_unix_ms, CouncilAppointPayload, EventKind, EventOrigin, SignedEvent,
};
use bsb_mesh::state::AppState;
use reqwest::header::HeaderMap;
use reqwest::StatusCode;
use std::net::SocketAddr;

const SUBMIT_BITS: u32 = 8;

/// The three headers of an answer, as text.
fn named(headers: &HeaderMap) -> (String, String, String) {
    let text = |name: &axum::http::HeaderName| {
        headers
            .get(name.as_str())
            .map(|v| v.to_str().unwrap().to_string())
            .unwrap_or_else(|| "(missing)".to_string())
    };
    (
        text(&NODE_VERSION_HEADER),
        text(&RULES_IN_FORCE_HEADER),
        text(&RULES_SUPPORTED_HEADER),
    )
}

#[tokio::test]
async fn every_answer_names_the_program_and_the_rules_before_and_after_rule_set_9() {
    let dir = crate::common::temp_dir("node_identity");
    let genesis = NodeKeyPair::generate();
    let anchors = [NodeKeyPair::generate(), NodeKeyPair::generate(), NodeKeyPair::generate()];
    let mut cfg = Config::default();
    cfg.node.listen = "127.0.0.1:0".to_string();
    cfg.node.db_path = dir.join("bsb-mesh.db");
    cfg.node.node_key_path = dir.join("node.key");
    cfg.node.bridge_key_path = dir.join("bridge.key");
    cfg.node.local_api_token = "identity-test-token".to_string();
    cfg.federation.enabled = false;
    cfg.network.council_notice_secs = 0;
    cfg.network.submit_pow_bits = SUBMIT_BITS;
    cfg.network.seed_keys = anchors.iter().map(|a| a.pubkey_hex()).collect();
    cfg.network.genesis_keys = vec![genesis.pubkey_hex()];
    let state = AppState::build(cfg).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let router = build_router(state.clone());
    let server = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });
    let base = format!("http://{addr}");
    let http = reqwest::Client::new();
    let version = env!("CARGO_PKG_VERSION").to_string();
    let newest = MAX_SUPPORTED_RULES_VERSION.to_string();

    // What a client may get back: data in both interfaces, the node about itself, plain text,
    // the node's own page, an address nobody answers, a refused write, a question from a script
    // of another site before it asks.
    let ask = |rules: String| {
        let (http, base, version, newest) = (http.clone(), base.clone(), version.clone(), newest.clone());
        async move {
            let gets = [
                ("/api/ready", None),
                ("/mesh/v1/network", None),
                ("/mesh/v1/nodes", None),
                ("/mesh/v1/segments/Bilibili/9887", None),
                ("/api/skipSegments/9887?service=Bilibili", None),
                ("/api/status", None),
                ("/fed/v1/info", None),
                ("/metrics", None),
                ("/", None),
                ("/no/such/address", Some(StatusCode::NOT_FOUND)),
                // The operator's interface without its token: refused, and named all the same.
                ("/api/node/risk", Some(StatusCode::UNAUTHORIZED)),
            ];
            for (path, want) in gets {
                let resp = http.get(format!("{base}{path}")).send().await.unwrap();
                if let Some(status) = want {
                    assert_eq!(resp.status(), status, "{path}");
                }
                assert_eq!(
                    named(resp.headers()),
                    (version.clone(), rules.clone(), newest.clone()),
                    "GET {path} ({})",
                    resp.status()
                );
            }
            // A write that is refused (nothing a node can read).
            let resp = http
                .post(format!("{base}/mesh/v1/events"))
                .header("content-type", "application/json")
                .body("not json")
                .send()
                .await
                .unwrap();
            assert!(resp.status().is_client_error(), "{}", resp.status());
            assert_eq!(named(resp.headers()), (version.clone(), rules.clone(), newest.clone()));
            // A script of another site: the browser asks first, and is told that the page may
            // read the three headers.
            let resp = http
                .request(reqwest::Method::OPTIONS, format!("{base}/mesh/v1/network"))
                .header("origin", "https://www.bilibili.com")
                .header("access-control-request-method", "GET")
                .send()
                .await
                .unwrap();
            assert_eq!(named(resp.headers()), (version.clone(), rules.clone(), newest.clone()));
            // ... and may keep that answer for two hours instead of asking before every request.
            assert_eq!(resp.headers()["access-control-max-age"], "7200");
            let resp = http
                .get(format!("{base}/mesh/v1/network"))
                .header("origin", "https://www.bilibili.com")
                .send()
                .await
                .unwrap();
            let exposed = resp
                .headers()
                .get("access-control-expose-headers")
                .map(|v| v.to_str().unwrap().to_ascii_lowercase())
                .unwrap_or_default();
            for name in [&NODE_VERSION_HEADER, &RULES_IN_FORCE_HEADER, &RULES_SUPPORTED_HEADER] {
                assert!(exposed.contains(name.as_str()), "{exposed}");
            }
            assert!(exposed.contains("retry-after"), "{exposed}");
            // The same numbers in the node's answer about itself.
            let body: serde_json::Value = resp.json().await.unwrap();
            assert_eq!(body["version"], version.as_str());
            assert_eq!(body["active_rules_version"].to_string(), rules);
            assert_eq!(body["max_supported_rules_version"], MAX_SUPPORTED_RULES_VERSION);
            assert_eq!(body["rules_supported"], true);
        }
    };

    // ---- rule set 8
    assert_eq!(state.db.active_rules_version(), RULES_VERSION);
    ask(RULES_VERSION.to_string()).await;

    // ---- the genesis key names the anchor nodes and puts rule set 9 in force
    let mut list: Vec<String> = anchors.iter().map(|a| a.pubkey_hex()).collect();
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
            rules_version: Some(RULES_V9),
            delegate_keys: vec![],
            delegates_required: 0,
        })
        .unwrap(),
        now_unix_ms(),
        SUBMIT_BITS,
    )
    .unwrap();
    let res = state
        .verify_and_ingest_batch(vec![appoint], IngestSource::PeerPull)
        .await
        .unwrap();
    assert_eq!(res.accepted, 1, "{:?}", res.errors);
    assert_eq!(state.db.active_rules_version(), RULES_V9);
    assert!(state.db.is_rules_version_supported());
    ask(RULES_V9.to_string()).await;

    // The dashboard's figures say the rule set results are computed with, not the program's base.
    let stats: serde_json::Value = http
        .get(format!("{base}/fed/v1/network"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(stats["trust"]["rules_version"], RULES_V9, "{}", stats["trust"]);

    server.abort();
}
