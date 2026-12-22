//! Batch 3 integration tests:
//! 1. Three-tier route isolation (`/mesh/v1/*` native client endpoints + shared `segment_cache` +
//!    8 KB `prefix_bitmaps` + separated telemetry curves across `/api/*`, `/mesh/v1/*`, `/fed/v1/*`).
//! 2. Zero-PII, DoS-proof bounded audit & slow-request logger (`<= 512 B`, O(1) enum folding,
//!    `<= 20 lines/min` cap, 256-slot non-blocking channel overflow -> `bsb_mesh_logs_dropped_total`,
//!    200-slot ring in `/api/localMonitor`, `ExpectedOtaDisabled503` exemption, and new `/metrics`).
//! 3. Single-image on-demand Cloudflare Tunnel onboarding (`apply_container_tunnel_env_from_values`
//!    + POSIX `scripts/docker-entrypoint.sh` direct `exec` vs background HTTP/2 supervisor).

use crate::common::{monotonic_now_ms, temp_dir};
use bsb_mesh::api;
use bsb_mesh::config::Config;
use bsb_mesh::crypto::{video_id_sha256_hex, NodeKeyPair};
use bsb_mesh::db::genesis::import_genesis_for_config_service;
use bsb_mesh::logging::{
    AuditInput, AuditKind, AuditRouteTemplate, AUDIT_CHANNEL_CAPACITY, AUDIT_RING_CAPACITY,
    MAX_LOG_LINE_BYTES,
};
use bsb_mesh::onboarding::{
    apply_container_tunnel_env_from_values, resolve_or_init_serve_config, JoinTarget, NodeOverrides,
};
use bsb_mesh::protocol::{
    EventKind, EventOrigin, SegmentSubmitPayload, SegmentVotePayload, SignedDisplayProfile,
    SignedEvent, TrustAction, TrustAttestPayload, TrustSubjectType, VoteType,
};
use bsb_mesh::state::AppState;
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::Ordering;

const SUBMIT_BITS: u32 = 6;
const VOTE_BITS: u32 = 4;

fn write_mini_genesis_dir(dir: &Path) {
    std::fs::create_dir_all(dir).unwrap();
    std::fs::write(
        dir.join("sponsorTimes.csv"),
        "videoID,startTime,endTime,votes,locked,incorrectVotes,UUID,userID,timeSubmitted,views,category,actionType,service,videoDuration,hidden,reputation,shadowHidden,hashedVideoID,userAgent,description,cid\n\
         BV1MeshGen01,10.0,25.0,5,0,1,gen_mesh_seg_01,0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef,1700000000000,120,sponsor,skip,Bilibili,300.0,0,0,0,,test,genesis sponsor,111\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("lockCategories.csv"),
        "userID,videoID,category,reason,actionType,service,cid\n\
         0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef,BV1MeshLock1,intro,genesis intro lock,skip,Bilibili,\n",
    )
    .unwrap();
    std::fs::write(dir.join("vipUsers.csv"), "userID\n").unwrap();
    std::fs::write(
        dir.join("userNames.csv"),
        "userID,userName,locked\n",
    )
    .unwrap();
}

async fn spawn_test_node(mut cfg: Config) -> (AppState, String, tokio::task::JoinHandle<()>) {
    cfg.node.listen = "127.0.0.1:0".to_string();
    let state = AppState::build(cfg).unwrap();
    let router = api::build_router(state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");
    let handle = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });
    (state, base_url, handle)
}

#[tokio::test]
async fn mesh_v1_all_eight_endpoints_cache_sharing_and_three_tier_traffic_isolation() {
    let dir = temp_dir("mesh_v1_suite");
    let genesis_dir = dir.join("genesis_csv");
    write_mini_genesis_dir(&genesis_dir);

    let node_kp = NodeKeyPair::generate();
    let bridge_kp = NodeKeyPair::generate();
    node_kp.save_to_file(&dir.join("node.key")).unwrap();
    bridge_kp.save_to_file(&dir.join("bridge.key")).unwrap();

    let mut cfg = Config::default();
    cfg.node.name = "MeshAnchor01".to_string();
    cfg.node.db_path = dir.join("node.db");
    cfg.node.node_key_path = dir.join("node.key");
    cfg.node.bridge_key_path = dir.join("bridge.key");
    cfg.node.enabled_services = vec!["Bilibili".to_string()];
    cfg.network.seed_keys = vec![node_kp.pubkey_hex()];
    cfg.network.submit_pow_bits = SUBMIT_BITS;
    cfg.network.vote_pow_bits = VOTE_BITS;
    cfg.network.council_notice_secs = 0;
    cfg.bsb_api.segment_cache_mb = 4;
    // Set legacy empty_status = 404 to verify /mesh/v1/segments still deterministically returns 200 []!
    cfg.bsb_api.empty_status = 404;
    cfg.federation.enabled = false;

    let rep =
        import_genesis_for_config_service(&cfg, &genesis_dir, None, "Bilibili").expect("genesis");
    cfg.network.genesis_hash = rep.genesis_hash.clone();

    let (state, base, server_task) = spawn_test_node(cfg).await;
    let http = reqwest::Client::builder().no_gzip().build().unwrap();

    // 1. GET /mesh/v1/network
    let net_resp = http
        .get(format!("{base}/mesh/v1/network"))
        .send()
        .await
        .unwrap();
    assert_eq!(net_resp.status(), 200);
    let net_json: Value = net_resp.json().await.unwrap();
    assert_eq!(net_json["protocol"], "bsb-mesh/v1");
    assert_eq!(net_json["node_name"], "MeshAnchor01");
    assert_eq!(net_json["established"], true);
    assert_eq!(net_json["rules_supported"], true);
    assert_eq!(net_json["pow"]["effective_submit_pow_bits"], SUBMIT_BITS);
    assert_eq!(net_json["pow"]["effective_vote_pow_bits"], VOTE_BITS);
    assert_eq!(net_json["capabilities"]["max_events_per_batch"], 25);

    // 2. Legacy compatibility shim MUST NOT touch /mesh/v1/*
    for shimmed in [
        format!("{base}/api/mesh/v1/network"),
        format!("{base}/mesh/v1/network/"),
        format!("{base}//mesh/v1/network"),
    ] {
        let r = http.get(&shimmed).send().await.unwrap();
        assert_eq!(
            r.status(),
            404,
            "native /mesh/v1/* must not be shimmed ({shimmed})"
        );
    }

    // 3. POST /mesh/v1/events (submit + vote) & POST /mesh/v1/profiles + GET /mesh/v1/profiles
    let user_kp = NodeKeyPair::generate();
    let vid = "BV1Native999";
    let vid_hash = video_id_sha256_hex(vid);
    let vid_prefix = &vid_hash[..4];

    let submit_ev = SignedEvent::build_and_sign(
        &user_kp,
        EventOrigin::Native,
        EventKind::SegmentSubmit,
        serde_json::to_value(SegmentSubmitPayload {
            video_id: vid.to_string(),
            cid: "222".to_string(),
            start_ms: 15_000,
            end_ms: 45_000,
            video_duration_ms: 180_000,
            category: "sponsor".to_string(),
            action_type: "skip".to_string(),
            description: "native mesh segment".to_string(),
            service: "Bilibili".to_string(),
            legacy_user_hash: None,
        })
        .unwrap(),
        monotonic_now_ms(),
        SUBMIT_BITS,
    )
    .unwrap();
    let seg_uuid = submit_ev.event_id.clone();

    let vote_ev = SignedEvent::build_and_sign(
        &node_kp,
        EventOrigin::Native,
        EventKind::SegmentVote,
        serde_json::to_value(SegmentVotePayload {
            target_uuid: seg_uuid.clone(),
            service: "Bilibili".to_string(),
            rev: 1,
            vote_type: VoteType::Up,
            category: None,
            legacy_user_hash: None,
        })
        .unwrap(),
        monotonic_now_ms(),
        VOTE_BITS,
    )
    .unwrap();

    // Runtime anchor lock event on BV1Native999 for `outro`
    let lock_ev = SignedEvent::build_and_sign(
        &node_kp,
        EventOrigin::Native,
        EventKind::TrustAttest,
        serde_json::to_value(TrustAttestPayload {
            subject_type: TrustSubjectType::VideoCategory,
            subject_id: vid.to_string(),
            action: TrustAction::Lock,
            category: Some("outro".to_string()),
            service: Some("Bilibili".to_string()),
            reason: "anchor runtime lock".to_string(),
            expires_at: None,
            subject_ids: Vec::new(),
        })
        .unwrap(),
        monotonic_now_ms(),
        SUBMIT_BITS,
    )
    .unwrap();

    let ev_resp = http
        .post(format!("{base}/mesh/v1/events"))
        .json(&json!({ "events": [submit_ev, vote_ev, lock_ev] }))
        .send()
        .await
        .unwrap();
    assert_eq!(ev_resp.status(), 200);
    let ev_body: Value = ev_resp.json().await.unwrap();
    assert_eq!(ev_body["accepted"], 3);

    // Profile publish & query via /mesh/v1/profiles
    let prof = SignedDisplayProfile::build_and_sign_pubkey(
        &user_kp,
        "NativeAlice",
        1,
        monotonic_now_ms(),
        VOTE_BITS,
    )
    .unwrap();
    let prof_post = http
        .post(format!("{base}/mesh/v1/profiles"))
        .json(&json!({ "profiles": [prof] }))
        .send()
        .await
        .unwrap();
    assert_eq!(prof_post.status(), 200);

    let prof_get: Value = http
        .get(format!("{base}/mesh/v1/profiles?since_seq=0"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(prof_get["profiles"]
        .as_array()
        .unwrap()
        .iter()
        .any(|p| p["display_name"] == "NativeAlice"));

    // 4. GET /mesh/v1/segments/{service}/{prefix}: shares segment_cache with /api/skipSegments/{prefix}?service=Bilibili
    let legacy_warm = http
        .get(format!(
            "{base}/api/skipSegments/{vid_prefix}?service=Bilibili"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(legacy_warm.status(), 200);
    let hits_before = state.segment_cache.hits.load(Ordering::Relaxed);

    let seg_resp = http
        .get(format!("{base}/mesh/v1/segments/Bilibili/{vid_prefix}"))
        .header("Accept-Encoding", "gzip")
        .send()
        .await
        .unwrap();
    assert_eq!(seg_resp.status(), 200);
    assert!(
        state.segment_cache.hits.load(Ordering::Relaxed) > hits_before,
        "/mesh/v1/segments must hit shared single-site segment_cache entry"
    );
    let cc = seg_resp
        .headers()
        .get("cache-control")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(
        cc.starts_with("public,"),
        "path-scoped /mesh/v1/segments must always emit Cache-Control: public (got {cc})"
    );
    let etag = seg_resp
        .headers()
        .get("etag")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();

    // 304 Not Modified via ETag
    let not_mod = http
        .get(format!("{base}/mesh/v1/segments/Bilibili/{vid_prefix}"))
        .header("If-None-Match", &etag)
        .send()
        .await
        .unwrap();
    assert_eq!(not_mod.status(), 304);

    // Empty bucket on /mesh/v1/segments returns 200 [] even though legacy empty_status == 404
    let empty_seg = http
        .get(format!("{base}/mesh/v1/segments/Bilibili/ffff0000"))
        .send()
        .await
        .unwrap();
    assert_eq!(empty_seg.status(), 200);
    assert_eq!(empty_seg.text().await.unwrap(), "[]");

    // Unknown service returns 400
    let bad_svc = http
        .get(format!("{base}/mesh/v1/segments/UnknownSite/{vid_prefix}"))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_svc.status(), 400);

    // 5. GET /mesh/v1/locks/{service}/{prefix} & GET /mesh/v1/lock-reasons/{service}/{video_id}
    let gen_lock_prefix = &video_id_sha256_hex("BV1MeshLock1")[..4];
    let gen_locks: Value = http
        .get(format!("{base}/mesh/v1/locks/Bilibili/{gen_lock_prefix}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(gen_locks
        .as_array()
        .unwrap()
        .iter()
        .any(|item| item["videoID"] == "BV1MeshLock1"));

    let rt_locks: Value = http
        .get(format!("{base}/mesh/v1/locks/Bilibili/{vid_prefix}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(rt_locks
        .as_array()
        .unwrap()
        .iter()
        .any(|item| item["videoID"] == vid));

    let reasons: Value = http
        .get(format!(
            "{base}/mesh/v1/lock-reasons/Bilibili/{vid}?category=outro"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(reasons
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r["category"] == "outro" && r["locked"] == 1));

    // 6. POST /mesh/v1/views + GET /mesh/v1/users/{key_id}
    let view_resp = http
        .post(format!("{base}/mesh/v1/views"))
        .json(&json!({ "uuid": seg_uuid }))
        .send()
        .await
        .unwrap();
    assert_eq!(view_resp.status(), 200);
    let view_json: Value = view_resp.json().await.unwrap();
    assert_eq!(view_json["recorded"], true);
    state.flush_view_buffer().await;

    let user_resp = http
        .get(format!("{base}/mesh/v1/users/{}", user_kp.pubkey_hex()))
        .send()
        .await
        .unwrap();
    assert_eq!(user_resp.status(), 200);
    let user_json: Value = user_resp.json().await.unwrap();
    assert_eq!(user_json["key_id"], user_kp.pubkey_hex());
    assert_eq!(user_json["display_name"], "NativeAlice");
    assert_eq!(user_json["segment_count"], 1);
    assert_eq!(user_json["view_count"], 1);

    // Private non-hex legacy userID MUST be rejected with 400 on /mesh/v1/users/{key_id}
    let reject_priv = http
        .get(format!("{base}/mesh/v1/users/legacy_private_userid_12345"))
        .send()
        .await
        .unwrap();
    assert_eq!(reject_priv.status(), 400);

    // Also make 1 /fed/v1/info call so all 3 tiers have non-zero traffic
    let _ = http.get(format!("{base}/fed/v1/info")).send().await.unwrap();

    // 7. Verify 3-tier traffic separation in /api/localMonitor and /metrics
    let mon: Value = http
        .get(format!("{base}/api/localMonitor"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let cats = &mon["traffic"]["categories"];
    assert!(cats["bsb_prefix_reads"].as_u64().unwrap() >= 1);
    assert!(cats["native_mesh_reads"].as_u64().unwrap() >= 6);
    assert!(cats["native_mesh_writes"].as_u64().unwrap() >= 3);
    assert!(cats["federation_rpc"].as_u64().unwrap() >= 1);
    let mesh_minute_sum: u64 = mon["traffic"]["minute_series"]
        .as_array()
        .unwrap()
        .iter()
        .map(|pt| pt["mesh_reqs"].as_u64().unwrap_or(0))
        .sum();
    assert!(mesh_minute_sum >= 9);

    let prom = http
        .get(format!("{base}/metrics"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(prom.contains("bsb_mesh_http_requests_by_tier_total{tier=\"native_mesh_read\"}"));
    assert!(prom.contains("bsb_mesh_http_requests_by_tier_total{tier=\"native_mesh_write\"}"));
    assert!(prom.contains("bsb_mesh_http_requests_by_tier_total{tier=\"legacy_api_read\"}"));
    assert!(prom.contains("bsb_mesh_http_requests_by_tier_total{tier=\"federation_rpc\"}"));

    server_task.abort();
}

#[tokio::test]
async fn zero_pii_bounded_audit_logging_folding_caps_and_new_prometheus_metrics() {
    let dir = temp_dir("audit_zero_pii");
    let genesis_dir = dir.join("genesis_csv");
    write_mini_genesis_dir(&genesis_dir);

    let node_kp = NodeKeyPair::generate();
    let bridge_kp = NodeKeyPair::generate();
    node_kp.save_to_file(&dir.join("node.key")).unwrap();
    bridge_kp.save_to_file(&dir.join("bridge.key")).unwrap();

    let mut cfg = Config::default();
    cfg.node.db_path = dir.join("node.db");
    cfg.node.node_key_path = dir.join("node.key");
    cfg.node.bridge_key_path = dir.join("bridge.key");
    cfg.node.trusted_proxies = vec!["127.0.0.1/32".to_string()];
    cfg.node.client_ip_header = "cf-connecting-ip".to_string();
    cfg.node.local_api_token = "real_node_admin_secret_token_998877".to_string();
    cfg.network.seed_keys = vec![node_kp.pubkey_hex()];
    cfg.network.submit_pow_bits = SUBMIT_BITS;
    cfg.network.vote_pow_bits = VOTE_BITS;
    cfg.network.council_notice_secs = 0;
    cfg.federation.enabled = false;
    cfg.federation.max_outbound_pulls_per_ip_per_min = 2;
    cfg.logging.format = "json".to_string();
    cfg.logging.audit_enabled = true;
    cfg.logging.slow_request_ms = 5_000;
    cfg.logging.max_lines_per_min = 20;

    let rep =
        import_genesis_for_config_service(&cfg, &genesis_dir, None, "Bilibili").expect("genesis");
    cfg.network.genesis_hash = rep.genesis_hash;

    let (state, base, server_task) = spawn_test_node(cfg).await;
    state.audit.enable_test_capture();
    let http = reqwest::Client::new();

    let secret_ip_1 = "203.0.113.199";
    let secret_ip_2 = "198.51.100.222";
    let secret_token = "attacker_secret_bearer_token_do_not_log";
    let secret_uid = "private_user_secret_id_55443322";
    let secret_vid = "BV1SecretPrivate9";
    let secret_prefix = "deadbeef";
    let dirty_ua = format!(
        "EvilScraper/9.9\tFAKE_AUDIT=1 \"quoted\" \\bslash {}",
        "X".repeat(200)
    );

    // 1. Expected /api/ota 503 (ota_disabled) MUST NOT increment 5xx faults or emit audit logs
    let ota_resp = http
        .get(format!("{base}/api/ota"))
        .header("CF-Connecting-IP", secret_ip_1)
        .send()
        .await
        .unwrap();
    assert_eq!(ota_resp.status(), 503);
    assert_eq!(
        state.metrics.http_5xx_faults_total.load(Ordering::Relaxed),
        0,
        "expected ota_disabled 503 must be excluded from http_5xx_faults_total"
    );
    assert!(
        state.audit.snapshot_recent().is_empty(),
        "expected ota_disabled 503 must not produce an audit log"
    );

    // 2. Normal fast 200 & 404 requests MUST NOT emit audit logs
    let fast_ok = http
        .get(format!(
            "{base}/api/skipSegments/{secret_prefix}?service=Bilibili&userID={secret_uid}"
        ))
        .header("CF-Connecting-IP", secret_ip_1)
        .send()
        .await
        .unwrap();
    assert_eq!(fast_ok.status(), 200);
    let fast_404 = http
        .get(format!("{base}/nonexistent/{secret_vid}?userID={secret_uid}"))
        .header("CF-Connecting-IP", secret_ip_1)
        .send()
        .await
        .unwrap();
    assert_eq!(fast_404.status(), 404);
    assert!(state.audit.snapshot_recent().is_empty());

    // 3. Unauthorized /api/node/* rejected (401 + 403) -> audited without leaking token or IP
    let auth_401 = http
        .post(format!("{base}/api/node/profile"))
        .header("CF-Connecting-IP", secret_ip_1)
        .header("Authorization", format!("Bearer {secret_token}"))
        .json(&json!({ "name": "Hacked" }))
        .send()
        .await
        .unwrap();
    assert_eq!(auth_401.status(), 401);

    let auth_403 = http
        .post(format!("{base}/api/node/profile"))
        .header("CF-Connecting-IP", secret_ip_1)
        .header("Origin", "https://evil.example")
        .header("Authorization", "Bearer real_node_admin_secret_token_998877")
        .json(&json!({ "name": "Hacked" }))
        .send()
        .await
        .unwrap();
    assert_eq!(auth_403.status(), 403);

    // 4. Genesis export audit (/fed/v1/genesis/manifest + /fed/v1/genesis/chunk)
    let man_resp = http
        .get(format!("{base}/fed/v1/genesis/manifest"))
        .header("CF-Connecting-IP", secret_ip_1)
        .header("User-Agent", &dirty_ua)
        .send()
        .await
        .unwrap();
    assert_eq!(man_resp.status(), 200);

    let chunk_ok = http
        .get(format!(
            "{base}/fed/v1/genesis/chunk?service=Bilibili&table=segments&cursor=&limit=50"
        ))
        .header("CF-Connecting-IP", secret_ip_1)
        .header("User-Agent", &dirty_ua)
        .send()
        .await
        .unwrap();
    assert_eq!(chunk_ok.status(), 200);
    assert_eq!(
        state.metrics.genesis_chunks_served.load(Ordering::Relaxed),
        1
    );
    assert!(state.metrics.genesis_bytes_out.load(Ordering::Relaxed) > 0);

    // Malicious service/table query string must be mapped to static "invalid", never echoed
    let chunk_bad = http
        .get(format!(
            "{base}/fed/v1/genesis/chunk?service=SecretServiceLeak&table=SecretTableLeak"
        ))
        .header("CF-Connecting-IP", secret_ip_1)
        .header("User-Agent", &dirty_ua)
        .send()
        .await
        .unwrap();
    assert_eq!(chunk_bad.status(), 400);

    // 5. Trigger 429 flood on /fed/v1/events (max_outbound_pulls_per_ip_per_min = 2) -> verify folding!
    for _ in 0..12 {
        let _ = http
            .get(format!("{base}/fed/v1/events?since_seq=0"))
            .header("CF-Connecting-IP", secret_ip_1)
            .header("X-Forwarded-For", secret_ip_2)
            .send()
            .await
            .unwrap();
    }
    let recent = state.audit.snapshot_recent();
    let fed_429_entry = recent
        .iter()
        .find(|e| e.kind == "http_429_limited" && e.route == "/fed/v1/events")
        .expect("429 on /fed/v1/events must be audited");
    assert_eq!(
        fed_429_entry.suppressed, 9,
        "10 rate-limited 429s in same 60s window must emit 1st and fold 9 duplicates"
    );

    // Advance simulated clock by +61s and trigger 1 more 429 -> next stdout JSON line carries suppressed=9
    state
        .config
        .clock_offset_ms
        .fetch_add(61_000, Ordering::SeqCst);
    let r_next = http
        .get(format!("{base}/fed/v1/events?since_seq=0"))
        .header("CF-Connecting-IP", secret_ip_1)
        .send()
        .await
        .unwrap();
    assert_eq!(r_next.status(), 429);

    // 6. Advance to a fresh minute and fire 35 distinct (route, kind) events to verify <= 20 lines/min cap
    state
        .config
        .clock_offset_ms
        .fetch_add(61_000, Ordering::SeqCst);
    let all_templates = [
        AuditRouteTemplate::ApiSkipSegmentsPrefix,
        AuditRouteTemplate::ApiSkipSegments,
        AuditRouteTemplate::ApiVideoLabelsPrefix,
        AuditRouteTemplate::ApiVideoLabels,
        AuditRouteTemplate::ApiLockCategoriesPrefix,
        AuditRouteTemplate::ApiLockCategories,
        AuditRouteTemplate::ApiLockReason,
        AuditRouteTemplate::ApiVote,
        AuditRouteTemplate::ApiViews,
        AuditRouteTemplate::ApiUserRead,
        AuditRouteTemplate::ApiUsername,
        AuditRouteTemplate::ApiStatsRead,
        AuditRouteTemplate::ApiStatusOrReady,
        AuditRouteTemplate::ApiNodeAdmin,
        AuditRouteTemplate::MeshNetwork,
        AuditRouteTemplate::MeshSegments,
        AuditRouteTemplate::MeshLocks,
        AuditRouteTemplate::MeshLockReasons,
        AuditRouteTemplate::MeshUsers,
        AuditRouteTemplate::MeshEvents,
        AuditRouteTemplate::MeshProfiles,
        AuditRouteTemplate::MeshViews,
        AuditRouteTemplate::FedEvents,
        AuditRouteTemplate::FedReconcile,
        AuditRouteTemplate::FedProfiles,
    ];
    let dropped_before_cap = state.metrics.logs_dropped_total.load(Ordering::Relaxed);
    for tpl in all_templates {
        state.audit.record(AuditInput::http(
            AuditKind::SlowRequest,
            tpl,
            "GET",
            200,
            2_500,
            128,
            "slow_request",
        ));
    }
    let dropped_after_cap = state.metrics.logs_dropped_total.load(Ordering::Relaxed);
    assert_eq!(
        dropped_after_cap - dropped_before_cap,
        5,
        "25 distinct events in 1 minute must cap stdout at 20 lines/min and count 5 dropped"
    );

    // Give background channel consumer a brief tick to drain all emitted lines
    tokio::time::sleep(std::time::Duration::from_millis(40)).await;
    let lines = state.audit.take_captured_lines();
    assert!(!lines.is_empty());

    // The extension's mark in `Accept` is counted by its words; anything else is "other", and
    // other programs are not counted at all.
    for accept in [
        "application/json;client=bsb-mesh-extension;v=0.8.1;ch=cws;platform=chrome;os=windows",
        "application/json;client=bsb-mesh-extension;v=0.8.1;ch=amo;platform=firefox;os=linux",
        "application/json;client=bsb-mesh-extension;v=0.8.1-<b>;ch=nonsense;platform=chrome;os=windows",
        "application/json;client=bsb-mesh-extension;v=0.8.1;ch=userscript;platform=safari;os=macos;via=userscripts",
        "application/json;client=someone-else;v=1;ch=cws;platform=chrome;os=windows",
        "application/json",
    ] {
        let r = http.get(format!("{base}/api/status")).header("Accept", accept).send().await.unwrap();
        assert!(r.status().is_success());
    }

    // Without the operator's token the audit log stays closed; the numbers are open.
    for token in [None, Some("not-the-token")] {
        let mut req = http.get(format!("{base}/api/localMonitor"));
        if let Some(t) = token {
            req = req.bearer_auth(t);
        }
        let open: Value = req.send().await.unwrap().json().await.unwrap();
        assert_eq!(open["audit_logs_visible"], false);
        assert_eq!(open["recent_audit_logs"], json!([]));
        assert!(open["logs_dropped_total"].is_number());
        assert!(open.get("extension_clients").is_none(), "{open}");
    }

    let mon_text = http
        .get(format!("{base}/api/localMonitor"))
        .bearer_auth("real_node_admin_secret_token_998877")
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();

    // Every emitted JSON line must be valid single-line JSON, <= 512 bytes, and 100% free of PII!
    let forbidden_secrets = [
        secret_ip_1,
        secret_ip_2,
        "127.0.0.1",
        secret_token,
        "real_node_admin_secret_token_998877",
        secret_uid,
        secret_vid,
        secret_prefix,
        "SecretServiceLeak",
        "SecretTableLeak",
        "\"quoted\"",
        "\\bslash",
        &"X".repeat(80),
    ];
    let mut saw_carried_suppressed = false;
    for line in &lines {
        assert!(
            line.len() <= MAX_LOG_LINE_BYTES,
            "line exceeded 512B: {} B",
            line.len()
        );
        assert!(!line.contains('\n') && !line.contains('\r'));
        let parsed: Value = serde_json::from_str(line).expect("valid single-line JSON audit");
        if parsed["route"] == "/fed/v1/events" && parsed["suppressed"] == 9 {
            saw_carried_suppressed = true;
        }
        for secret in &forbidden_secrets {
            assert!(
                !line.contains(secret),
                "PII / secret '{secret}' leaked into audit line: {line}"
            );
        }
    }
    assert!(
        saw_carried_suppressed,
        "next window line must report suppressed=9 from previous 60s window"
    );
    let mon: Value = serde_json::from_str(&mon_text).unwrap();
    assert_eq!(mon["audit_logs_visible"], true);
    assert!(!mon["recent_audit_logs"].as_array().unwrap().is_empty());
    assert_eq!(
        mon["extension_clients"],
        json!({
            "requests": 4,
            "channels": {"amo": 1, "cws": 1, "other": 1, "userscript": 1},
            "platforms": {"chrome": 2, "firefox": 1, "safari": 1},
            "systems": {"linux": 1, "macos": 1, "windows": 2},
            "managers": {"userscripts": 1},
            "versions": {"0.8.1": 3, "other": 1}
        })
    );
    for secret in &forbidden_secrets {
        assert!(
            !mon_text.contains(secret),
            "PII / secret '{secret}' leaked into /api/localMonitor: {mon_text}"
        );
    }

    // 7. Verify all new Prometheus metrics & 8-bucket cumulative histogram
    let prom = http
        .get(format!("{base}/metrics"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    for expected_metric in [
        "bsb_mesh_genesis_chunks_total 1",
        "bsb_mesh_genesis_bytes_out_total ",
        "bsb_mesh_rate_limited_total{scope=\"bridge\"}",
        "bsb_mesh_rate_limited_total{scope=\"fed_egress\"}",
        "bsb_mesh_rate_limited_total{scope=\"genesis_export\"}",
        "bsb_mesh_rate_limited_total{scope=\"fed_ingress\"}",
        "bsb_mesh_http_5xx_faults_total 0",
        "bsb_mesh_logs_dropped_total 5",
        "bsb_mesh_http_request_duration_ms_bucket{le=\"1\"}",
        "bsb_mesh_http_request_duration_ms_bucket{le=\"5\"}",
        "bsb_mesh_http_request_duration_ms_bucket{le=\"20\"}",
        "bsb_mesh_http_request_duration_ms_bucket{le=\"100\"}",
        "bsb_mesh_http_request_duration_ms_bucket{le=\"250\"}",
        "bsb_mesh_http_request_duration_ms_bucket{le=\"1000\"}",
        "bsb_mesh_http_request_duration_ms_bucket{le=\"5000\"}",
        "bsb_mesh_http_request_duration_ms_bucket{le=\"+Inf\"}",
        "bsb_mesh_http_request_duration_ms_sum ",
        "bsb_mesh_http_request_duration_ms_count ",
    ] {
        assert!(
            prom.contains(expected_metric),
            "missing expected metric '{expected_metric}' in:\n{prom}"
        );
    }

    server_task.abort();

    // 8. Standalone 256-slot non-blocking channel overflow & 200-slot ring cap test (text format)
    let mut overflow_cfg = bsb_mesh::config::LoggingConfig::default();
    overflow_cfg.format = "text".to_string();
    overflow_cfg.max_lines_per_min = 10_000;
    let clock = std::sync::Arc::new( std::sync::atomic::AtomicU64::new(0) );
    let dropped = std::sync::Arc::new( std::sync::atomic::AtomicU64::new(0) );
    let logger = bsb_mesh::logging::AuditLogger::new(&overflow_cfg, clock.clone(), dropped.clone());
    logger.set_drain_paused_for_test(true);

    let start_t = std::time::Instant::now();
    for i in 0..300u64 {
        clock.store(i * 60_000, Ordering::SeqCst);
        logger.record(AuditInput::http(
            AuditKind::SlowRequest,
            AuditRouteTemplate::ApiSkipSegmentsPrefix,
            "GET",
            200,
            1_500,
            512,
            "slow_request",
        ));
    }
    assert!(
        start_t.elapsed() < std::time::Duration::from_millis(200),
        "full 256-slot audit channel must never block callers"
    );
    assert_eq!(
        dropped.load(Ordering::Relaxed),
        (300 - AUDIT_CHANNEL_CAPACITY) as u64,
        "overflow beyond 256 channel slots must drop immediately and increment logs_dropped_total"
    );
    assert_eq!(
        logger.snapshot_recent().len(),
        AUDIT_RING_CAPACITY,
        "in-memory audit ring buffer must stay strictly bounded at 200 entries"
    );
    logger.set_drain_paused_for_test(false);
}

#[tokio::test]
async fn docker_single_image_cloudflare_tunnel_onboarding_and_entrypoint_supervisor() {
    let dir = temp_dir("docker_cf_tunnel");

    // Part A: Rust onboarding env configuration (`apply_container_tunnel_env_from_values`)
    let mut cfg = Config::default();
    let no_ov = NodeOverrides::default();

    // Inactive tunnel + no env -> zero changes
    let changed_idle =
        apply_container_tunnel_env_from_values(&mut cfg, &no_ov, None, None, false).unwrap();
    assert!(!changed_idle);
    assert!(cfg.node.trusted_proxies.is_empty());
    assert!(cfg.node.client_ip_header.is_empty());

    // Active tunnel + BSB_PUBLIC_URL + BSB_NODE_NAME -> configures loopback proxies & cf-connecting-ip
    cfg.node.trusted_proxies = vec!["172.18.0.0/16".to_string()];
    let changed_tun = apply_container_tunnel_env_from_values(
        &mut cfg,
        &no_ov,
        Some("https://mesh-nas.example.com/"),
        Some("Home-NAS-Node"),
        true,
    )
    .unwrap();
    assert!(changed_tun);
    assert_eq!(cfg.node.public_url, "https://mesh-nas.example.com");
    assert_eq!(cfg.node.name, "Home-NAS-Node");
    assert_eq!(cfg.node.client_ip_header, "cf-connecting-ip");
    assert_eq!(
        cfg.node.trusted_proxies,
        vec![
            "172.18.0.0/16".to_string(),
            "127.0.0.1/32".to_string(),
            "::1/128".to_string()
        ]
    );

    // Idempotent on subsequent container restarts
    let changed_again = apply_container_tunnel_env_from_values(
        &mut cfg,
        &no_ov,
        Some("https://mesh-nas.example.com"),
        Some("Home-NAS-Node"),
        true,
    )
    .unwrap();
    assert!(!changed_again);

    // Verify `resolve_or_init_serve_config` works cleanly with a network file
    let net_kp = NodeKeyPair::generate();
    let net_file_path = dir.join("net.toml");
    std::fs::write(
        &net_file_path,
        format!(
            "name = \"test-net\"\nbootstrap_peers = []\n\n[network]\nseed_keys = [\"{}\"]\n",
            net_kp.pubkey_hex()
        ),
    )
    .unwrap();
    let cfg_path = dir.join("data/config.toml");
    let data_dir = dir.join("data");
    let (inited_cfg, auto_inited) = resolve_or_init_serve_config(
        &cfg_path,
        Some(&data_dir),
        Some(&JoinTarget::NetworkFile(net_file_path)),
        None,
        &no_ov,
        false,
        false,
    )
    .unwrap();
    assert!(auto_inited);
    assert!(cfg_path.exists());
    assert_eq!(inited_cfg.network.seed_keys, vec![net_kp.pubkey_hex()]);

    // Part B: Execute real `scripts/docker-entrypoint.sh` under `/bin/sh` with mock binaries
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        use std::process::Stdio;

        let entrypoint = Path::new(env!("CARGO_MANIFEST_DIR")).join("scripts/docker-entrypoint.sh");
        assert!(entrypoint.exists(), "scripts/docker-entrypoint.sh missing");

        let mock_bsb = dir.join("mock-bsb-mesh.sh");
        let mock_cf = dir.join("mock-cloudflared.sh");
        let bsb_log = dir.join("bsb.log");
        let cf_log = dir.join("cf.log");
        let cf_count_file = dir.join("cf.count");

        std::fs::write(
            &mock_bsb,
            format!(
                "#!/bin/sh\n\
                 printf 'PID=%s ARGS=%s TUN_ACTIVE=%s RAW_CF=%s RAW_TUN=%s\\n' \
                   \"$$\" \"$*\" \"${{BSB_TUNNEL_ACTIVE:-}}\" \"${{CLOUDFLARE_TUNNEL_TOKEN:-}}\" \"${{TUNNEL_TOKEN:-}}\" >> '{}'\n\
                 if [ \"${{1:-}}\" != \"serve\" ]; then\n\
                     exit 0\n\
                 fi\n\
                 trap 'echo BSB_TERM >> \"{}\"; exit 0' TERM INT\n\
                 while true; do sleep 0.2; done\n",
                bsb_log.display(),
                bsb_log.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&mock_bsb, std::fs::Permissions::from_mode(0o755)).unwrap();

        // Mock cloudflared: crashes on 1st run (`exit 1`) to verify auto-reconnect & bsb-mesh
        // decoupling, then stays running on 2nd+ run until SIGTERM!
        std::fs::write(
            &mock_cf,
            format!(
                "#!/bin/sh\n\
                 cnt=0\n\
                 if [ -f '{}' ]; then cnt=$(cat '{}'); fi\n\
                 cnt=$((cnt + 1))\n\
                 printf '%s' \"$cnt\" > '{}'\n\
                 has_tok=no\n\
                 if [ \"${{TUNNEL_TOKEN:-}}\" = \"secret_cf_tok_123\" ]; then has_tok=yes; fi\n\
                 printf 'RUN=%s ARGS=%s HAS_ENV_TOK=%s\\n' \"$cnt\" \"$*\" \"$has_tok\" >> '{}'\n\
                 if [ \"$cnt\" = \"1\" ]; then\n\
                     exit 1\n\
                 fi\n\
                 trap 'echo CF_TERM >> \"{}\"; exit 0' TERM INT\n\
                 while true; do sleep 0.2; done\n",
                cf_count_file.display(),
                cf_count_file.display(),
                cf_count_file.display(),
                cf_log.display(),
                cf_log.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&mock_cf, std::fs::Permissions::from_mode(0o755)).unwrap();

        // Case 1: No CLOUDFLARE_TUNNEL_TOKEN -> direct `exec` (same PID, 0 cloudflared runs)
        let status_no_tok = std::process::Command::new("/bin/sh")
            .arg(&entrypoint)
            .args(["preflight", "--json"])
            .env("HOME", dir.as_ref())
            .env("BSB_SKIP_ROOT_DROP", "1")
            .env("BSB_MESH_BIN", &mock_bsb)
            .env("CLOUDFLARED_BIN", &mock_cf)
            .env_remove("CLOUDFLARE_TUNNEL_TOKEN")
            .status()
            .unwrap();
        assert!(status_no_tok.success());
        assert!(!cf_log.exists(), "cloudflared must not start without token");

        // Case 2: CLOUDFLARE_TUNNEL_TOKEN set, but one-shot CLI `preflight` -> direct `exec`, scrubbed env
        std::fs::remove_file(&bsb_log).unwrap();
        let status_oneshot = std::process::Command::new("/bin/sh")
            .arg(&entrypoint)
            .arg("preflight")
            .env("HOME", dir.as_ref())
            .env("BSB_SKIP_ROOT_DROP", "1")
            .env("BSB_MESH_BIN", &mock_bsb)
            .env("CLOUDFLARED_BIN", &mock_cf)
            .env("CLOUDFLARE_TUNNEL_TOKEN", "secret_cf_tok_123")
            .status()
            .unwrap();
        assert!(status_oneshot.success());
        assert!(
            !cf_log.exists(),
            "cloudflared must not start on non-serve one-shot CLI commands"
        );
        let oneshot_log = std::fs::read_to_string(&bsb_log).unwrap();
        assert!(
            oneshot_log.contains("RAW_CF= RAW_TUN="),
            "tunnel secret must be scrubbed before exec-ing one-shot CLI: {oneshot_log}"
        );

        // Case 3: CLOUDFLARE_TUNNEL_TOKEN set on `serve` -> background HTTP/2 supervisor + crash recovery
        std::fs::remove_file(&bsb_log).unwrap();
        let mut child = std::process::Command::new("/bin/sh")
            .arg(&entrypoint)
            .args(["serve", "--config", "/data/config.toml"])
            .env("HOME", dir.as_ref())
            .env("BSB_SKIP_ROOT_DROP", "1")
            .env("BSB_MESH_BIN", &mock_bsb)
            .env("CLOUDFLARED_BIN", &mock_cf)
            .env("BSB_TUNNEL_BACKOFF_MIN_SECS", "1")
            .env("CLOUDFLARE_TUNNEL_TOKEN", "  secret_cf_tok_123 \n")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();

        // Wait up to 5s for cloudflared to crash on RUN=1, sleep 1s, and reconnect on RUN=2
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            if cf_log.exists() {
                let text = std::fs::read_to_string(&cf_log).unwrap_or_default();
                if text.contains("RUN=2 ") {
                    break;
                }
            }
            assert!(
                std::time::Instant::now() < deadline,
                "timed out waiting for cloudflared supervisor auto-reconnect"
            );
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }

        // bsb-mesh must STILL be alive (only 1 PID line in bsb.log, entrypoint still running!)
        assert!(
            child.try_wait().unwrap().is_none(),
            "bsb-mesh container must stay alive when cloudflared crashes and reconnects"
        );
        let bsb_serve_log = std::fs::read_to_string(&bsb_log).unwrap();
        assert!(bsb_serve_log.contains("TUN_ACTIVE=1 RAW_CF= RAW_TUN="));
        assert_eq!(bsb_serve_log.lines().count(), 1);

        let cf_serve_log = std::fs::read_to_string(&cf_log).unwrap();
        assert!(cf_serve_log.contains(
            "RUN=1 ARGS=tunnel --no-autoupdate --edge-ip-version 4 --protocol http2 run HAS_ENV_TOK=yes"
        ));
        assert!(cf_serve_log.contains(
            "RUN=2 ARGS=tunnel --no-autoupdate --edge-ip-version 4 --protocol http2 run HAS_ENV_TOK=yes"
        ));
        assert!(
            !cf_serve_log.contains("secret_cf_tok_123"),
            "tunnel secret must never appear in cloudflared command-line argv"
        );

        // Send SIGTERM to entrypoint and assert clean shutdown of both processes
        let pid = child.id() as i32;
        let _ = std::process::Command::new("kill")
            .args(["-TERM", &pid.to_string()])
            .status();
        let exit_deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let exit = loop {
            if let Some(st) = child.try_wait().unwrap() {
                break st;
            }
            assert!(
                std::time::Instant::now() < exit_deadline,
                "entrypoint SIGTERM timeout"
            );
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        };
        assert!(exit.success());
    }
}

/// The slow-request log leaves out the proof of work the node computes for a request (waiting
/// for a mining slot included), and still notes a request that is slow for any other reason.
#[tokio::test]
async fn slow_request_log_leaves_out_the_proof_of_work_the_node_computes() {
    let dir = temp_dir("slow_log_pow");
    let genesis_dir = dir.join("genesis_csv");
    write_mini_genesis_dir(&genesis_dir);

    let node_kp = NodeKeyPair::generate();
    let bridge_kp = NodeKeyPair::generate();
    node_kp.save_to_file(&dir.join("node.key")).unwrap();
    bridge_kp.save_to_file(&dir.join("bridge.key")).unwrap();

    let token = "slow_log_pow_local_token_445566";
    let mut cfg = Config::default();
    cfg.node.db_path = dir.join("node.db");
    cfg.node.node_key_path = dir.join("node.key");
    cfg.node.bridge_key_path = dir.join("bridge.key");
    cfg.node.local_api_token = token.to_string();
    cfg.network.seed_keys = vec![node_kp.pubkey_hex()];
    cfg.network.submit_pow_bits = SUBMIT_BITS;
    cfg.network.vote_pow_bits = VOTE_BITS;
    cfg.network.council_notice_secs = 0;
    cfg.federation.enabled = false;
    cfg.logging.format = "json".to_string();
    cfg.logging.audit_enabled = true;
    cfg.logging.slow_request_ms = 200;

    let rep =
        import_genesis_for_config_service(&cfg, &genesis_dir, None, "Bilibili").expect("genesis");
    cfg.network.genesis_hash = rep.genesis_hash;

    let (state, base, server_task) = spawn_test_node(cfg).await;
    state.audit.enable_test_capture();
    let slow_entries = |state: &AppState| {
        state
            .audit
            .snapshot_recent()
            .into_iter()
            .filter(|e| e.kind == "slow_request")
            .count()
    };
    let submission = |video: &str| {
        json!({
            "videoID": video,
            "segments": [{ "segment": [15.0, 35.0], "category": "sponsor", "actionType": "skip" }]
        })
    };
    let wait = std::time::Duration::from_millis(400);

    // 1. Every mining slot is taken for 400 ms, so the request waits that long for one: the time
    //    belongs to proof of work and is not noted.
    let slots = state.bridge_pow_sem.available_permits() as u32;
    let held = state.bridge_pow_sem.clone().acquire_many_owned(slots).await.unwrap();
    let release = tokio::spawn(async move {
        tokio::time::sleep(wait).await;
        drop(held);
    });
    let http = reqwest::Client::new();
    let started = std::time::Instant::now();
    let resp = http
        .post(format!("{base}/api/node/submitSegments"))
        .header("Authorization", format!("Bearer {token}"))
        .json(&submission("BV1SlowPowWait1"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert!(started.elapsed() >= wait, "the request did wait for a mining slot");
    release.await.unwrap();
    assert_eq!(slow_entries(&state), 0, "proof-of-work time is not a slow request");

    // 2. The same route, slow for another reason (its body comes 400 ms after its headers): noted.
    let addr = base.trim_start_matches("http://").to_string();
    let body = submission("BV1SlowBodyLate").to_string();
    let header = format!(
        "POST /api/node/submitSegments HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {token}\r\n\
         Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let status_line = tokio::task::spawn_blocking(move || {
        use std::io::{Read, Write};
        let mut s = std::net::TcpStream::connect(&addr).unwrap();
        s.write_all(header.as_bytes()).unwrap();
        s.flush().unwrap();
        std::thread::sleep(wait);
        s.write_all(body.as_bytes()).unwrap();
        let mut answer = String::new();
        s.read_to_string(&mut answer).unwrap();
        answer.lines().next().unwrap_or_default().to_string()
    })
    .await
    .unwrap();
    assert!(status_line.starts_with("HTTP/1.1 200"), "{status_line}");
    assert_eq!(slow_entries(&state), 1, "a request slow for another reason is still noted");

    server_task.abort();
}
