//! Post-quantum hybrid signature (`docs/SIGNATURES.md` / Rule Set 6) + C2SP Wycheproof ML-DSA-44/87
//! verification + in-repo test genesis key (`tests/fixtures/test_genesis.key`) & `networks/testnet.toml` tests.

use axum::{routing::get, Json, Router};
use bsb_mesh::api::build_router;
use bsb_mesh::config::Config;
use bsb_mesh::crypto::{
    base64url_decode_strict, derive_subseeds, run_mldsa_catching_panic, verify_ed25519_raw,
    verify_hybrid_signature, verify_mldsa_raw_catching_panic, MlDsaVerifyOutcome, NodeKeyPair,
    DOMAIN_EVENT_V2, SUITE_HYBRID_44, SUITE_HYBRID_87,
};
use bsb_mesh::db::IngestSource;
use bsb_mesh::federation::{
    sync_one_peer_fast, sync_one_peer_stats_rollups, FedEventsPage, FedInfoResponse,
    FedIngestResponse, FedStatsRollupsPage,
};
use bsb_mesh::network::{main_network, NetworkFile};
use bsb_mesh::protocol::{
    now_unix_ms, unix_ms_to_cst_date, DailySkipEntry, EventKind, EventOrigin,
    SegmentSubmitPayload, SignedEvent, SignedStatsRollup, TrustAction, TrustAttestPayload,
    TrustSubjectType,
};
use bsb_mesh::state::AppState;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashSet;
use std::io::Read;
use std::net::SocketAddr;
use std::path::Path;
use std::process::Command;

const SUBMIT_BITS: u32 = 6;
const VOTE_BITS: u32 = 4;

fn node_cfg(root: &Path, name: &str) -> Config {
    let dir = root.join(name);
    std::fs::create_dir_all(&dir).unwrap();
    let mut cfg = Config::default();
    cfg.node.listen = "127.0.0.1:0".into();
    cfg.node.db_path = dir.join("bsb.db");
    cfg.node.node_key_path = dir.join("node.key");
    cfg.node.bridge_key_path = dir.join("bridge.key");
    cfg.node.read_pool_size = 2;
    cfg.federation.enabled = true;
    cfg.federation.reject_private_peers = false;
    cfg.federation.enable_peer_discovery = false;
    cfg.network.submit_pow_bits = SUBMIT_BITS;
    cfg.network.vote_pow_bits = VOTE_BITS;
    cfg.network.council_notice_secs = 0;
    cfg.pow.adaptive_surge_per_sec = 0;
    cfg
}

async fn spawn(cfg: Config) -> (AppState, String) {
    let state = AppState::build(cfg).unwrap();
    let app = build_router(state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap();
    });
    (state, format!("http://{addr}"))
}

fn submit_ev(kp: &NodeKeyPair, vid: &str, start_ms: u64, created_at: u64, pow_bits: u32) -> SignedEvent {
    SignedEvent::build_and_sign(
        kp,
        EventOrigin::Native,
        EventKind::SegmentSubmit,
        serde_json::to_value(SegmentSubmitPayload {
            video_id: vid.into(),
            cid: "1".into(),
            start_ms,
            end_ms: start_ms + 5_000,
            video_duration_ms: 100_000,
            category: "sponsor".into(),
            action_type: "skip".into(),
            description: String::new(),
            service: "Bilibili".into(),
            legacy_user_hash: None,
        })
        .unwrap(),
        created_at,
        pow_bits,
    )
    .unwrap()
}

/// 1. Published deterministic positive & negative hybrid vectors (`docs/vectors/hybrid_test_vectors.json`).
#[test]
fn published_positive_and_negative_hybrid_test_vectors() {
    let raw = std::fs::read_to_string("docs/vectors/hybrid_test_vectors.json")
        .expect("docs/vectors/hybrid_test_vectors.json must exist");
    let doc: Value = serde_json::from_str(&raw).unwrap();

    assert_eq!(doc["rules_version"].as_u64(), Some(6));
    assert_eq!(doc["event_version"].as_u64(), Some(2));
    assert_eq!(doc["rollup_version"].as_u64(), Some(3));

    // Positive Suite-1 & Suite-2 derivation, event, and rollup deterministic signatures
    let suites = doc["suites"].as_array().unwrap();
    assert_eq!(suites.len(), 2);
    for s in suites {
        let suite = s["suite"].as_u64().unwrap() as u8;
        let master_seed: [u8; 32] = hex::decode(s["master_seed_hex"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let (ed_seed, pq_seed) = derive_subseeds(&master_seed, suite).unwrap();
        assert_eq!(hex::encode(ed_seed), s["ed_seed_hex"].as_str().unwrap());
        assert_eq!(hex::encode(pq_seed), s["pq_seed_hex"].as_str().unwrap());

        let kp = NodeKeyPair::from_master_seed(master_seed, suite).unwrap();
        assert_eq!(kp.public_key_b64(), s["pubkey_b64"].as_str().unwrap());
        assert_eq!(kp.key_id(), s["key_id"].as_str().unwrap());
        assert_eq!(
            kp.public_key_bytes().len() as u64,
            s["pubkey_bytes_len"].as_u64().unwrap()
        );

        let ev: SignedEvent = serde_json::from_value(s["event"].clone()).unwrap();
        let (ev_h, _) = ev.verify_hash_and_payload().unwrap();
        ev.verify_signature(&ev_h).unwrap();
        let re_ev = SignedEvent::build_and_sign(
            &kp,
            ev.origin,
            ev.kind,
            ev.payload.clone(),
            ev.created_at,
            0,
        )
        .unwrap();
        assert_eq!(re_ev.event_id, ev.event_id);
        assert_eq!(re_ev.sig, ev.sig);

        let roll: SignedStatsRollup = serde_json::from_value(s["rollup"].clone()).unwrap();
        let roll_h = roll.verify_hash_and_structure(100).unwrap();
        roll.verify_signature(&roll_h).unwrap();
        let re_roll = SignedStatsRollup::build_and_sign(
            &kp,
            roll.stat_date.clone(),
            roll.rev,
            roll.updated_at,
            roll.entries.clone(),
            0,
        )
        .unwrap();
        assert_eq!(re_roll.rollup_hash, roll.rollup_hash);
        assert_eq!(re_roll.sig, roll.sig);
    }

    // Negative ML-DSA hint & z-norm vectors
    let neg_mldsa = doc["negative_mldsa_vectors"].as_array().unwrap();
    assert_eq!(neg_mldsa.len(), 8);
    for v in neg_mldsa {
        let pk_b64 = v["pubkey_b64"].as_str().unwrap();
        let key_id = v["key_id"].as_str().unwrap();
        let ev_id: [u8; 32] = hex::decode(v["event_id"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let sig_b64 = v["sig_b64"].as_str().unwrap();
        assert!(
            verify_hybrid_signature(pk_b64, key_id, DOMAIN_EVENT_V2, &ev_id, sig_b64).is_err(),
            "ML-DSA negative vector {} must be rejected",
            v["case"]
        );
    }

    // Negative Ed25519 edge-case vectors (non-canonical A, small-order A/R, S >= L)
    let neg_ed = doc["negative_ed25519_vectors"].as_array().unwrap();
    assert_eq!(neg_ed.len(), 5);
    for v in neg_ed {
        let ed_pk: [u8; 32] = hex::decode(v["ed_pk_hex"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let msg = hex::decode(v["msg_hex"].as_str().unwrap()).unwrap();
        let ed_sig: [u8; 64] = hex::decode(v["ed_sig_hex"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        assert!(
            verify_ed25519_raw(&ed_pk, &msg, &ed_sig).is_err(),
            "Ed25519 edge case {} must be rejected",
            v["case"]
        );
    }

    // Half-corrupted hybrid signatures & non-zero base64url trailing pad bits
    let s1 = &suites[0];
    let s1_pk = s1["pubkey_b64"].as_str().unwrap();
    let s1_kid = s1["key_id"].as_str().unwrap();
    let s1_ev_id: [u8; 32] = hex::decode(s1["event"]["event_id"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let neg_hyb = &doc["negative_hybrid_and_encoding_vectors"];
    assert!(verify_hybrid_signature(
        s1_pk,
        s1_kid,
        DOMAIN_EVENT_V2,
        &s1_ev_id,
        neg_hyb["suite1_bad_ed25519_half_sig_b64"].as_str().unwrap(),
    )
    .is_err());
    assert!(verify_hybrid_signature(
        s1_pk,
        s1_kid,
        DOMAIN_EVENT_V2,
        &s1_ev_id,
        neg_hyb["suite1_bad_mldsa_half_sig_b64"].as_str().unwrap(),
    )
    .is_err());
    assert!(
        base64url_decode_strict(neg_hyb["suite1_pubkey_nonzero_pad_bits_b64"].as_str().unwrap())
            .is_err()
    );
    assert!(
        base64url_decode_strict(neg_hyb["suite2_sig_nonzero_pad_bits_b64"].as_str().unwrap())
            .is_err()
    );
    // Suite-1 key verified with Suite-2 signature length -> mismatch error
    let s2_sig = suites[1]["event"]["sig"].as_str().unwrap();
    assert!(verify_hybrid_signature(s1_pk, s1_kid, DOMAIN_EVENT_V2, &s1_ev_id, s2_sig).is_err());
}

/// 2. Full C2SP Wycheproof ML-DSA-44 and ML-DSA-87 verification suites (`tests/vectors/wycheproof_mldsa.zip`).
#[test]
fn wycheproof_mldsa_44_and_87_verify_vectors() {
    #[derive(Deserialize)]
    struct WFile {
        #[serde(rename = "testGroups")]
        groups: Vec<WGroup>,
    }
    #[derive(Deserialize)]
    struct WGroup {
        #[serde(default, rename = "publicKey")]
        public_key: String,
        tests: Vec<WTest>,
    }
    #[derive(Deserialize)]
    struct WTest {
        #[serde(rename = "tcId")]
        id: usize,
        comment: String,
        msg: String,
        #[serde(default)]
        ctx: String,
        sig: String,
        result: String,
    }

    let f = std::fs::File::open("tests/vectors/wycheproof_mldsa.zip")
        .expect("tests/vectors/wycheproof_mldsa.zip must exist");
    let mut zip = zip::ZipArchive::new(f).unwrap();

    let mut read_json = |name: &str| -> WFile {
        let mut entry = zip.by_name(name).unwrap();
        let mut buf = String::new();
        entry.read_to_string(&mut buf).unwrap();
        serde_json::from_str(&buf).unwrap()
    };

    let f44 = read_json("mldsa_44_verify_test.json");
    let f87 = read_json("mldsa_87_verify_test.json");

    let run_file = |suite: u8, wf: WFile| -> (usize, usize) {
        let mut valid_cnt = 0usize;
        let mut invalid_cnt = 0usize;
        for g in wf.groups {
            let pk = hex::decode(&g.public_key).unwrap();
            for t in g.tests {
                if !t.ctx.is_empty() {
                    // bsb-mesh uses empty context only (`docs/SIGNATURES.md` §1).
                    continue;
                }
                let msg = hex::decode(&t.msg).unwrap();
                let sig = hex::decode(&t.sig).unwrap();
                let outcome = verify_mldsa_raw_catching_panic(suite, &pk, &msg, &sig);
                match t.result.as_str() {
                    "valid" => {
                        assert_eq!(
                            outcome,
                            MlDsaVerifyOutcome::Valid,
                            "suite {suite} Wycheproof tcId={} ({}) should be VALID",
                            t.id,
                            t.comment
                        );
                        valid_cnt += 1;
                    }
                    "invalid" => {
                        assert_eq!(
                            outcome,
                            MlDsaVerifyOutcome::Invalid,
                            "suite {suite} Wycheproof tcId={} ({}) should be INVALID",
                            t.id,
                            t.comment
                        );
                        invalid_cnt += 1;
                    }
                    other => panic!("unexpected Wycheproof result '{other}' on tcId={}", t.id),
                }
            }
        }
        (valid_cnt, invalid_cnt)
    };

    let (r44, r87) = std::thread::scope(|s| {
        let t44 = s.spawn(|| run_file(SUITE_HYBRID_44, f44));
        let t87 = s.spawn(|| run_file(SUITE_HYBRID_87, f87));
        (t44.join().unwrap(), t87.join().unwrap())
    });

    assert_eq!(r44, (75, 98), "unexpected ML-DSA-44 empty-context Wycheproof counts");
    assert_eq!(r87, (69, 165), "unexpected ML-DSA-87 empty-context Wycheproof counts");
}

/// 3. Self-contained batch pre-pass, `keys` persistence invariant, `unknown_key` handling & peer
///    penalty, censorship resistance (no `event_id` verdict cache), and wire pubkey null/empty/v1 rules.
#[tokio::test]
async fn batch_prepass_key_invariant_unknown_key_and_censorship_resistance() {
    let root = crate::common::temp_dir("pq_batch");
    let (state_a, url_a) = spawn(node_cfg(&root, "a")).await;
    let (state_b, _url_b) = spawn(node_cfg(&root, "b")).await;
    let now = now_unix_ms();

    // 3a. Whole-batch pre-pass: event #1 carries `pubkey` but is declined (future clock skew);
    // events #2 and #3 omit `pubkey` and MUST still verify and persist author's key in `keys`!
    let author = NodeKeyPair::generate();
    let ev1_future = submit_ev(&author, "BVpre1", 10_000, now + 600_000, SUBMIT_BITS);
    let mut ev2 = submit_ev(&author, "BVpre2", 20_000, now, SUBMIT_BITS);
    let mut ev3 = submit_ev(&author, "BVpre3", 30_000, now, SUBMIT_BITS);
    ev2.pubkey = None;
    ev3.pubkey = None;
    let res = state_a
        .verify_and_ingest_batch(vec![ev1_future, ev2, ev3], IngestSource::DirectPost)
        .await
        .unwrap();
    assert_eq!((res.accepted, res.declined, res.invalid), (2, 1, 0));
    assert!(state_a.db.get_key(author.key_id()).is_some());

    // 3b. Direct post without `pubkey` for unseen author -> declined with `unknown_key`;
    // re-sending with `pubkey` succeeds.
    let newcomer = NodeKeyPair::generate();
    let real_ev = submit_ev(&newcomer, "BVunk1", 10_000, now, SUBMIT_BITS);
    let mut stripped = real_ev.clone();
    stripped.pubkey = None;
    let r_unk = state_a
        .verify_and_ingest_batch(vec![stripped], IngestSource::DirectPost)
        .await
        .unwrap();
    assert_eq!(
        (r_unk.accepted, r_unk.declined, r_unk.invalid, r_unk.unknown_key),
        (0, 1, 0, 1)
    );
    assert!(r_unk.errors.iter().any(|e| e.contains("unknown_key")));

    // 3c. Censorship resistance (`docs/SIGNATURES.md` §5): attacker sends the exact `event_id`
    // envelope first with a garbage signature (marked invalid); honest author then sends the real
    // event -> MUST be accepted (verdicts are never cached by `event_id`).
    let mut poisoned = real_ev.clone();
    poisoned.sig = "A".repeat(bsb_mesh::crypto::SIG_B64_LEN_S1);
    let r_bad = state_a
        .verify_and_ingest_batch(vec![poisoned], IngestSource::DirectPost)
        .await
        .unwrap();
    assert_eq!((r_bad.accepted, r_bad.invalid), (0, 1));
    let r_ok = state_a
        .verify_and_ingest_batch(vec![real_ev.clone()], IngestSource::DirectPost)
        .await
        .unwrap();
    assert_eq!((r_ok.accepted, r_ok.invalid), (1, 0));

    // 3d. `v = 1`, explicit `"pubkey": null`, and `"pubkey": ""` are all `invalid`.
    let mut v1_ev = submit_ev(&newcomer, "BVv1", 20_000, now, SUBMIT_BITS);
    v1_ev.v = 1;
    let r_v1 = state_a
        .verify_and_ingest_batch(vec![v1_ev], IngestSource::PeerPull)
        .await
        .unwrap();
    assert_eq!((r_v1.accepted, r_v1.invalid, r_v1.declined), (0, 1, 0));

    let valid_tmp = submit_ev(&newcomer, "BVnull", 30_000, now, SUBMIT_BITS);
    let mut v_null = serde_json::to_value(&valid_tmp).unwrap();
    v_null["pubkey"] = Value::Null;
    let ev_null: SignedEvent = serde_json::from_value(v_null).unwrap();
    let r_null = state_a
        .verify_and_ingest_batch(vec![ev_null], IngestSource::PeerPull)
        .await
        .unwrap();
    assert_eq!((r_null.accepted, r_null.invalid, r_null.declined), (0, 1, 0));

    let mut v_empty = serde_json::to_value(&valid_tmp).unwrap();
    v_empty["pubkey"] = json!("");
    let ev_empty: SignedEvent = serde_json::from_value(v_empty).unwrap();
    let r_empty = state_a
        .verify_and_ingest_batch(vec![ev_empty], IngestSource::PeerPull)
        .await
        .unwrap();
    assert_eq!((r_empty.accepted, r_empty.invalid, r_empty.declined), (0, 1, 0));

    // 3e. Self-contained page serving: `GET /fed/v1/events` attaches `pubkey` on the FIRST event
    // of each distinct author in the page, omits it on subsequent events of the same author, and
    // lets node B pull cleanly with zero penalties.
    let http = reqwest::Client::new();
    let page: FedEventsPage = http
        .get(format!("{url_a}/fed/v1/events?since_seq=0&limit=500"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(page.events.len(), 3);
    let mut seen_authors = HashSet::new();
    for ev in &page.events {
        if seen_authors.insert(ev.author.clone()) {
            assert!(ev.pubkey.is_some(), "first event of author must carry pubkey");
        } else {
            assert!(ev.pubkey.is_none(), "repeat event of same author in page should omit pubkey");
        }
    }
    state_b.peers.add_discovered(&url_a);
    let pulled = sync_one_peer_fast(&state_b, &url_a).await.unwrap();
    assert_eq!(pulled, 3);
    assert_eq!(state_b.peers.current_bad_score(&url_a), 0);

    // Every stored author across `events` has a row in `keys` on both nodes.
    for st in [&state_a, &state_b] {
        let missing: i64 = st
            .db
            .reader
            .with_conn(|conn| {
                Ok(conn.query_row(
                    "SELECT COUNT(*) FROM events e LEFT JOIN keys k ON k.key_id = e.author WHERE k.key_id IS NULL",
                    [],
                    |r| r.get(0),
                )?)
            })
            .await
            .unwrap();
        assert_eq!(missing, 0);
    }

    // 3f. Faulty peer serving an event without `pubkey` for an unseen author -> penalty 1.
    let ghost = NodeKeyPair::generate();
    let mut ghost_ev = submit_ev(&ghost, "BVghost", 10_000, now, SUBMIT_BITS);
    ghost_ev.pubkey = None;
    let fake_peer_kp = NodeKeyPair::generate();
    let net_id = state_b.db.network.network_id.clone();
    let gen_hash = (*state_b.db.genesis_hash).clone();
    let fake_info = FedInfoResponse {
        protocol: "bsb-mesh/v1".into(),
        node_pubkey: fake_peer_kp.pubkey_hex(),
        bridge_pubkey: fake_peer_kp.pubkey_hex(),
        genesis_hash: gen_hash,
        network_id: net_id,
        event_count: 1,
        latest_seq: 1,
        known_peers: vec![],
        supported_services: bsb_mesh::sites::supported_service_names(),
        enabled_services: vec!["Bilibili".to_string()],
        global_root_xor: String::new(),
        site_roots_xor: Default::default(),
    };
    let fake_page = FedEventsPage {
        events: vec![ghost_ev],
        last_seq: 1,
        has_more: false,
        next_after_id: None,
    };
    let fake_router = Router::new()
        .route("/fed/v1/info", get(move || async move { Json(fake_info.clone()) }))
        .route("/fed/v1/events", get(move || async move { Json(fake_page.clone()) }));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fake_url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        axum::serve(listener, fake_router).await.unwrap();
    });
    state_b.peers.add_discovered(&fake_url);
    let _ = sync_one_peer_fast(&state_b, &fake_url).await.unwrap();
    assert_eq!(state_b.peers.current_bad_score(&fake_url), 1);
}

/// 4. Moved HTTP limits (max 25 events, 512 KB body), per-IP bad-sig rate limiter, and `catch_unwind` fault.
#[tokio::test]
async fn post_limits_per_ip_bad_sig_limiter_and_verifier_fault_classification() {
    let root = crate::common::temp_dir("pq_limits");
    let (_state, url) = spawn(node_cfg(&root, "a")).await;
    let http = reqwest::Client::new();
    let now = now_unix_ms();

    // 26 events -> 400 BAD_REQUEST
    let kp = NodeKeyPair::generate();
    let evs26: Vec<SignedEvent> = (0..26u64)
        .map(|i| submit_ev(&kp, "BVlim26", i * 10_000, now, SUBMIT_BITS))
        .collect();
    let r26 = http
        .post(format!("{url}/fed/v1/events"))
        .json(&evs26)
        .send()
        .await
        .unwrap();
    assert_eq!(r26.status(), 400);

    // 25 valid events from 25 distinct Suite-2 keys with ~250-byte descriptions (> 256 KB body, < 512 KB) -> 200 OK!
    let evs25_big: Vec<SignedEvent> = (0..25u64)
        .map(|i| {
            let gkp = NodeKeyPair::generate_genesis();
            SignedEvent::build_and_sign(
                &gkp,
                EventOrigin::Native,
                EventKind::SegmentSubmit,
                serde_json::to_value(SegmentSubmitPayload {
                    video_id: format!("BVbig_{i:048}"),
                    cid: format!("cid_{i:048}"),
                    start_ms: 1_000,
                    end_ms: 5_000,
                    video_duration_ms: 100_000,
                    category: "sponsor".into(),
                    action_type: "skip".into(),
                    description: "d".repeat(240),
                    service: "Bilibili".into(),
                    legacy_user_hash: None,
                })
                .unwrap(),
                now,
                SUBMIT_BITS,
            )
            .unwrap()
        })
        .collect();
    let body_bytes = serde_json::to_vec(&evs25_big).unwrap();
    assert!(
        body_bytes.len() > 256 * 1024 && body_bytes.len() < 512 * 1024,
        "expected 256KB < body < 512KB, got {} bytes",
        body_bytes.len()
    );
    let r25 = http
        .post(format!("{url}/fed/v1/events"))
        .header("content-type", "application/json")
        .body(body_bytes)
        .send()
        .await
        .unwrap();
    assert_eq!(r25.status(), 200);
    let resp25: FedIngestResponse = r25.json().await.unwrap();
    assert_eq!(resp25.accepted, 25);

    // > 512 KB body -> 413 PAYLOAD_TOO_LARGE
    let huge = vec![b' '; 520 * 1024];
    let r_huge = http
        .post(format!("{url}/fed/v1/events"))
        .header("content-type", "application/json")
        .body(huge)
        .send()
        .await
        .unwrap();
    assert_eq!(r_huge.status(), 413);

    // Per-IP bad-sig rate limiter: 20 bad signatures drain the IP's budget, next request gets 429.
    let mut bad_batch = Vec::new();
    for i in 0..20u64 {
        let mut e = submit_ev(&kp, "BVbadsig", i * 10_000, now, SUBMIT_BITS);
        let mut raw = base64url_decode_strict(&e.sig).unwrap();
        raw[0] ^= 0xff;
        e.sig = bsb_mesh::crypto::base64url_encode(&raw);
        bad_batch.push(e);
    }
    let r_drain = http
        .post(format!("{url}/fed/v1/events"))
        .json(&bad_batch)
        .send()
        .await
        .unwrap();
    assert_eq!(r_drain.status(), 400);

    let probe = submit_ev(&kp, "BVafter429", 999_000, now, SUBMIT_BITS);
    let r_429 = http
        .post(format!("{url}/fed/v1/events"))
        .json(&probe)
        .send()
        .await
        .unwrap();
    assert_eq!(r_429.status(), 429);

    // Caught panic in ML-DSA verifier becomes LibraryFault (declined, never unwinds).
    let fault = run_mldsa_catching_panic(|| panic!("simulated panic in ml-dsa"));
    assert!(matches!(fault, MlDsaVerifyOutcome::LibraryFault(_)));
}

/// 5. In-repo Suite-2 test genesis key (`tests/fixtures/test_genesis.key`) & `networks/testnet.toml`
///    end-to-end CLI + two-node epoch reset + v3 stats rollup sync test (also ensures
///    `networks/mainnet.toml`, when populated, never reuses any in-repo test key).
#[tokio::test]
async fn in_repo_test_genesis_key_and_testnet_end_to_end() {
    let gen_kp = NodeKeyPair::load(Path::new("tests/fixtures/test_genesis.key")).unwrap();
    let seed_anc_kp = NodeKeyPair::load(Path::new("tests/fixtures/test_anchor.key")).unwrap();
    assert_eq!(gen_kp.suite(), SUITE_HYBRID_87);
    assert_eq!(seed_anc_kp.suite(), SUITE_HYBRID_44);

    let testnet_raw = std::fs::read_to_string("networks/testnet.toml").unwrap();
    let testnet = NetworkFile::parse(&testnet_raw).unwrap();
    assert_eq!(testnet.name, "bsb-mesh-testnet");
    assert_eq!(testnet.network.genesis_keys, vec![gen_kp.pubkey_hex()]);
    assert_eq!(testnet.network.seed_keys, vec![seed_anc_kp.pubkey_hex()]);
    assert_eq!(testnet.network.submit_pow_bits, 18);
    assert_eq!(testnet.network.vote_pow_bits, 14);

    if let Some(main) = main_network().unwrap() {
        assert!(!main.name.is_empty(), "populated mainnet must have a name");
        assert!(
            !main.network.genesis_keys.contains(&gen_kp.pubkey_hex()),
            "networks/mainnet.toml must NEVER reuse tests/fixtures/test_genesis.key"
        );
        assert!(
            !main.network.seed_keys.contains(&seed_anc_kp.pubkey_hex()),
            "networks/mainnet.toml must NEVER reuse tests/fixtures/test_anchor.key"
        );
        assert_ne!(
            main.network_id().unwrap(),
            testnet.network_id().unwrap(),
            "mainnet and testnet must have distinct network_ids"
        );
    }

    // Exercise real CLI binary: `keygen --genesis`, `init --network-file networks/testnet.toml`, `appoint`.
    let bin = env!("CARGO_BIN_EXE_bsb-mesh");
    let root = crate::common::temp_dir("pq_testnet_cli");

    let gen_out_path = root.join("cli_genesis.key");
    let out = Command::new(bin)
        .args(["keygen", "--genesis", "--out", gen_out_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(out.status.success(), "keygen --genesis failed: {:?}", out);
    let cli_gen = NodeKeyPair::load(&gen_out_path).unwrap();
    assert_eq!(cli_gen.suite(), SUITE_HYBRID_87);
    let keygen_stdout = String::from_utf8_lossy(&out.stdout);
    assert!(keygen_stdout.contains(cli_gen.key_id()));

    let cli_cfg_path = root.join("cli_node.toml");
    let cli_data_dir = root.join("cli_data");
    let init_out = Command::new(bin)
        .args([
            "init",
            "--network-file",
            "networks/testnet.toml",
            "--config",
            cli_cfg_path.to_str().unwrap(),
            "--data-dir",
            cli_data_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        init_out.status.success(),
        "init --network-file networks/testnet.toml failed: {}",
        String::from_utf8_lossy(&init_out.stderr)
    );
    let loaded_cli_cfg = Config::load(&cli_cfg_path).unwrap();
    assert_eq!(loaded_cli_cfg.network.genesis_keys, vec![gen_kp.pubkey_hex()]);
    assert_eq!(loaded_cli_cfg.network.seed_keys, vec![seed_anc_kp.pubkey_hex()]);

    // Two-node testnet cluster using `tests/fixtures/test_genesis.key` & `test_anchor.key`:
    // appoint a brand-new Suite-1 anchor (`new_anchor`) via CLI `bsb-mesh appoint`, sync across
    // both nodes, and verify both attestations and v3 stats rollups converge!
    let new_anchor = NodeKeyPair::generate();
    let mut cfg_a = node_cfg(&root, "a");
    let mut cfg_b = node_cfg(&root, "b");
    for cfg in [&mut cfg_a, &mut cfg_b] {
        cfg.network.genesis_keys = testnet.network.genesis_keys.clone();
        cfg.network.genesis_keys_required = testnet.network.genesis_keys_required;
        cfg.network.seed_keys = testnet.network.seed_keys.clone();
    }
    let (state_a, url_a) = spawn(cfg_a).await;
    let (state_b, _url_b) = spawn(cfg_b).await;

    let appoint_path = root.join("appoint_1.json");
    let appoint_out = Command::new(bin)
        .args([
            "appoint",
            "--network-id",
            &state_a.db.network.network_id,
            "--key",
            "tests/fixtures/test_genesis.key",
            "--number",
            "1",
            "--anchors",
            new_anchor.key_id(),
            "--pow-bits",
            &SUBMIT_BITS.to_string(),
            "--out",
            appoint_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        appoint_out.status.success(),
        "bsb-mesh appoint failed: {}",
        String::from_utf8_lossy(&appoint_out.stderr)
    );
    let appoint_ev: SignedEvent =
        serde_json::from_str(&std::fs::read_to_string(&appoint_path).unwrap()).unwrap();
    assert_eq!(appoint_ev.v, 2);
    assert_eq!(appoint_ev.author, gen_kp.key_id());
    assert!(appoint_ev.pubkey.is_some());

    // Publish Suite-2 genesis appointment to node A
    let http = reqwest::Client::new();
    let post_res: FedIngestResponse = http
        .post(format!("{url_a}/fed/v1/events"))
        .json(&appoint_ev)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(post_res.accepted, 1);

    // Verify new_anchor is now the active anchor on node A (epoch 1)
    assert!(state_a.db.current_trust().is_anchor(new_anchor.key_id()));
    assert!(!state_a.db.current_trust().is_anchor(seed_anc_kp.key_id()));

    // New anchor signs a trust.attest (hide a segment) and a v3 SignedStatsRollup
    let now = now_unix_ms();
    let seg = submit_ev(&new_anchor, "BVtestnet1", 10_000, now, SUBMIT_BITS);
    let attest = SignedEvent::build_and_sign(
        &new_anchor,
        EventOrigin::Native,
        EventKind::TrustAttest,
        serde_json::to_value(TrustAttestPayload {
            subject_type: TrustSubjectType::Segment,
            subject_id: seg.event_id.clone(),
            action: TrustAction::Hide,
            category: None,
            service: None,
            reason: "testnet verification".into(),
            expires_at: None,
            subject_ids: Vec::new(),
        })
        .unwrap(),
        now,
        SUBMIT_BITS,
    )
    .unwrap();
    let r = state_a
        .verify_and_ingest_batch(vec![seg.clone(), attest], IngestSource::DirectPost)
        .await
        .unwrap();
    assert_eq!(r.accepted, 2);

    let today = unix_ms_to_cst_date(now);
    let rollup = SignedStatsRollup::build_and_sign(
        &new_anchor,
        today,
        1,
        now,
        vec![DailySkipEntry {
            segment_id: seg.event_id.clone(),
            skips: 7,
        }],
        0,
    )
    .unwrap();
    assert_eq!(rollup.v, 3);
    let rr = state_a.verify_and_merge_rollups(vec![rollup]).await.unwrap();
    assert_eq!(rr.accepted, 1);

    // Node B pulls events + v3 rollups from node A -> converges to epoch 1, hidden segment, and matching rollup!
    state_b.peers.add_discovered(&url_a);
    let ev_pulled = sync_one_peer_fast(&state_b, &url_a).await.unwrap();
    assert_eq!(ev_pulled, 3);
    assert!(state_b.db.current_trust().is_anchor(new_anchor.key_id()));
    assert!(state_b.db.current_trust().is_segment_hidden(&seg.event_id));

    let roll_page: FedStatsRollupsPage = http
        .get(format!("{url_a}/fed/v1/stats/rollups?since_date=1970-01-01&since_seq=0"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(roll_page.rollups.len(), 1);
    assert!(roll_page.rollups[0].pubkey.is_some());

    let roll_pulled = sync_one_peer_stats_rollups(&state_b, &url_a).await.unwrap();
    assert_eq!(roll_pulled, 1);
    assert_eq!(state_b.peers.current_bad_score(&url_a), 0);
}
