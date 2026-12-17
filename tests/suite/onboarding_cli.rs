use bsb_mesh::config::Config;
use bsb_mesh::crypto::NodeKeyPair;
use bsb_mesh::network::{NetworkConfig, NetworkFile};
use bsb_mesh::onboarding::{
    self, JoinTarget, NodeOverrides, SystemdInstallRequest, SystemdUninstallRequest,
};
use bsb_mesh::state::AppState;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::net::TcpListener;
use std::path::Path;
use std::process::{Child, Command};
use std::time::Duration;

use crate::common::temp_dir;

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn free_loopback_addr() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().to_string()
}

fn write_genesis_dir(dir: &Path, seg_uuid: &str, vid: &str, service_csv: &str, category: &str) {
    std::fs::create_dir_all(dir).unwrap();
    std::fs::write(
        dir.join("sponsorTimes.csv"),
        format!(
            "videoID,startTime,endTime,votes,locked,incorrectVotes,UUID,userID,timeSubmitted,views,category,actionType,service,videoDuration,hidden,reputation,shadowHidden,hashedVideoID,userAgent,description\n\
             {vid},5.0,15.0,3,0,0,{seg_uuid},u_seed_1,1700000000000,10,{category},skip,{service_csv},120.0,0,0,0,,test,seeded\n"
        ),
    )
    .unwrap();
    std::fs::write(
        dir.join("lockCategories.csv"),
        "videoID,userID,actionType,category,hashedVideoID,reason,service\n",
    )
    .unwrap();
    std::fs::write(dir.join("vipUsers.csv"), "userID\nu_seed_1\n").unwrap();
    std::fs::write(dir.join("userNames.csv"), "userID,userName\nu_seed_1,SeedUser\n").unwrap();
}

#[test]
fn blank_mainnet_refuses_join_serve_and_init_mainnet_while_plain_init_stays_compatible() {
    let bin = env!("CARGO_BIN_EXE_bsb-mesh");
    let root = temp_dir("onboarding_blank_mainnet");
    let builtin = bsb_mesh::network::main_network().unwrap();

    // Common: `serve --no-auto-init` with missing config always fails with normal file-read error.
    let missing_cfg = root.join("serve_missing.toml");
    let missing_data = root.join("serve_missing_data");
    let no_auto = Command::new(bin)
        .args([
            "serve",
            "--no-auto-init",
            "--config",
            missing_cfg.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!no_auto.status.success());
    assert!(String::from_utf8_lossy(&no_auto.stderr).contains("failed to read config file"));

    if let Some(main) = builtin {
        // Built-in mainnet is populated: zero-flag `join --print-unit` and `init --mainnet` work out of the box.
        let join_out = Command::new(bin)
            .args(["join", "--print-unit"])
            .output()
            .unwrap();
        assert!(
            join_out.status.success(),
            "join --print-unit should succeed with populated mainnet.toml, stderr={}",
            String::from_utf8_lossy(&join_out.stderr)
        );
        let unit = String::from_utf8_lossy(&join_out.stdout);
        assert!(unit.contains("ExecStart=\"/usr/local/bin/bsb-mesh\" serve --config \"/etc/bsb-mesh/config.toml\""));

        let init_mainnet_cfg = root.join("init_mainnet.toml");
        let init_mainnet_data = root.join("init_mainnet_data");
        let init_mainnet = Command::new(bin)
            .args([
                "init",
                "--mainnet",
                "--skip-preflight",
                "--config",
                init_mainnet_cfg.to_str().unwrap(),
                "--data-dir",
                init_mainnet_data.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(
            init_mainnet.status.success(),
            "init --mainnet failed: {}",
            String::from_utf8_lossy(&init_mainnet.stderr)
        );
        let joined_cfg = Config::load(&init_mainnet_cfg).unwrap();
        assert_eq!(joined_cfg.network.genesis_keys, main.network.genesis_keys);
        assert_eq!(joined_cfg.network.seed_keys, main.network.seed_keys);
        assert_eq!(joined_cfg.federation.pinned_peers, main.bootstrap_peers);
        assert!(!init_mainnet_data.join("genesis.key").exists());

        // Explicit `init --new-network` still starts an independent private network and honors node flags.
        let priv_cfg_path = root.join("priv.toml");
        let priv_data = root.join("priv_data");
        let priv_init = Command::new(bin)
            .args([
                "init",
                "--new-network",
                "--config",
                priv_cfg_path.to_str().unwrap(),
                "--data-dir",
                priv_data.to_str().unwrap(),
                "--name",
                "自建测试节点",
                "--cache-mb",
                "12",
                "--hdd-index",
            ])
            .output()
            .unwrap();
        assert!(
            priv_init.status.success(),
            "init --new-network failed: {}",
            String::from_utf8_lossy(&priv_init.stderr)
        );
        let priv_cfg = Config::load(&priv_cfg_path).unwrap();
        assert_eq!(priv_cfg.node.name, "自建测试节点");
        assert_eq!(priv_cfg.bsb_api.segment_cache_mb, 12);
        assert!(priv_cfg.storage.hdd_covering_index);
        assert!(priv_data.join("genesis.key").exists());
        return;
    }

    // 1. `join --print-unit` without `--network-file` refuses blank mainnet.toml cleanly.
    let join_out = Command::new(bin)
        .args(["join", "--print-unit"])
        .output()
        .unwrap();
    assert!(!join_out.status.success());
    let join_err = String::from_utf8_lossy(&join_out.stderr);
    assert!(
        join_err.contains("empty built-in networks/mainnet.toml"),
        "unexpected stderr: {join_err}"
    );

    // 2. `serve` with missing config and no `--network-file` refuses blank mainnet.toml and creates no files.
    let serve_out = Command::new(bin)
        .args([
            "serve",
            "--config",
            missing_cfg.to_str().unwrap(),
            "--data-dir",
            missing_data.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!serve_out.status.success());
    let serve_err = String::from_utf8_lossy(&serve_out.stderr);
    assert!(
        serve_err.contains("empty built-in networks/mainnet.toml"),
        "unexpected stderr: {serve_err}"
    );
    assert!(!missing_cfg.exists());
    assert!(!missing_data.exists());

    // 3. `init --mainnet` explicitly refuses blank mainnet.toml and creates no files.
    let init_mainnet_cfg = root.join("init_mainnet.toml");
    let init_mainnet_data = root.join("init_mainnet_data");
    let init_mainnet = Command::new(bin)
        .args([
            "init",
            "--mainnet",
            "--config",
            init_mainnet_cfg.to_str().unwrap(),
            "--data-dir",
            init_mainnet_data.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!init_mainnet.status.success());
    assert!(
        String::from_utf8_lossy(&init_mainnet.stderr)
            .contains("empty built-in networks/mainnet.toml")
    );
    assert!(!init_mainnet_cfg.exists());
    assert!(!init_mainnet_data.exists());

    // 4. Plain `init` without `--mainnet` or `--enable` remains backwards-compatible (starts private network)
    //    and honors the new node setup flags (`--name`, `--cache-mb`, `--hdd-index`).
    let priv_cfg_path = root.join("priv.toml");
    let priv_data = root.join("priv_data");
    let priv_init = Command::new(bin)
        .args([
            "init",
            "--config",
            priv_cfg_path.to_str().unwrap(),
            "--data-dir",
            priv_data.to_str().unwrap(),
            "--name",
            "自建测试节点",
            "--cache-mb",
            "12",
            "--hdd-index",
        ])
        .output()
        .unwrap();
    assert!(
        priv_init.status.success(),
        "plain init failed: {}",
        String::from_utf8_lossy(&priv_init.stderr)
    );
    let priv_cfg = Config::load(&priv_cfg_path).unwrap();
    assert_eq!(priv_cfg.node.name, "自建测试节点");
    assert_eq!(priv_cfg.bsb_api.segment_cache_mb, 12);
    assert!(priv_cfg.storage.hdd_covering_index);
    assert!(priv_data.join("genesis.key").exists());
}

#[test]
fn join_print_unit_and_rootless_systemd_staging_idempotency_and_uninstall() {
    let bin = env!("CARGO_BIN_EXE_bsb-mesh");
    let root = temp_dir("onboarding_systemd_stage");

    // 1. Subprocess `join --print-unit` and visible alias `up --print-unit` work rootlessly.
    for subcmd in ["join", "up"] {
        let out = Command::new(bin)
            .args([
                subcmd,
                "--network-file",
                "networks/testnet.toml",
                "--name",
                "社区测试节点",
                "--services",
                "Bilibili,YouTube",
                "--cache-mb",
                "32",
                "--hdd-index",
                "--print-unit",
            ])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{subcmd} --print-unit failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let unit = String::from_utf8_lossy(&out.stdout);
        assert!(unit.contains("Environment=\"SQLITE_TMPDIR=/var/lib/bsb-mesh\""));
        assert!(unit.contains("ProtectSystem=strict"));
        assert!(unit.contains("ExecStart=\"/usr/local/bin/bsb-mesh\" serve --config \"/etc/bsb-mesh/config.toml\""));
    }

    // 2. Rootless staged systemd install into temp directories.
    let etc_cfg = root.join("etc/bsb-mesh/config.toml");
    let data_dir = root.join("var/lib/bsb-mesh");
    let unit_dir = root.join("systemd");
    let install_bin = root.join("bin/bsb-mesh");
    let fake_exe = root.join("src_bsb_mesh_v1");
    std::fs::write(&fake_exe, b"#!/bin/sh\necho v1\n").unwrap();

    let req1 = SystemdInstallRequest {
        config_path: etc_cfg.clone(),
        data_dir: data_dir.clone(),
        target: JoinTarget::NetworkFile(Path::new("networks/testnet.toml").to_path_buf()),
        overrides: NodeOverrides {
            listen: Some("127.0.0.1:9876".into()),
            name: Some("初版节点".into()),
            services: Some(vec!["all".into()]),
            cache_mb: Some(32),
            hdd_index: Some(true),
            ..Default::default()
        },
        force_config: false,
        service_name: "bsb-mesh".into(),
        service_user: "bsb-mesh".into(),
        install_bin: install_bin.clone(),
        unit_dir: unit_dir.clone(),
        source_exe: fake_exe.clone(),
    };
    let out1 = onboarding::stage_systemd_files(&req1, None, "bsb-mesh").unwrap();
    assert!(out1.join.created_config);
    assert!(etc_cfg.exists());
    assert!(install_bin.exists());
    assert!(out1.unit_path.exists());
    assert_eq!(std::fs::read(&install_bin).unwrap(), b"#!/bin/sh\necho v1\n");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&install_bin).unwrap().permissions().mode() & 0o777, 0o755);
    }
    let cfg1 = Config::load(&etc_cfg).unwrap();
    assert_eq!(cfg1.node.name, "初版节点");
    assert_eq!(cfg1.node.enabled_services, vec!["Bilibili", "YouTube"]);
    assert_eq!(cfg1.bsb_api.segment_cache_mb, 32);
    assert!(cfg1.storage.hdd_covering_index);

    // 3. Preserve custom config fields (`local_api_token`) and keys across idempotent upgrade re-run.
    let mut customized = cfg1.clone();
    customized.node.local_api_token = "keep-this-secret-token".to_string();
    customized.save(&etc_cfg).unwrap();

    let fake_exe_v2 = root.join("src_bsb_mesh_v2");
    std::fs::write(&fake_exe_v2, b"#!/bin/sh\necho v2\n").unwrap();
    let req2 = SystemdInstallRequest {
        overrides: NodeOverrides {
            name: Some("升级后节点".into()),
            cache_mb: Some(64),
            ..Default::default()
        },
        source_exe: fake_exe_v2,
        ..req1.clone()
    };
    let out2 = onboarding::stage_systemd_files(&req2, None, "bsb-mesh").unwrap();
    assert!(!out2.join.created_config);
    assert!(out2.join.updated_config);
    assert_eq!(out2.join.node_pubkey, out1.join.node_pubkey);
    assert_eq!(std::fs::read(&install_bin).unwrap(), b"#!/bin/sh\necho v2\n");
    let cfg2 = Config::load(&etc_cfg).unwrap();
    assert_eq!(cfg2.node.local_api_token, "keep-this-secret-token");
    assert_eq!(cfg2.node.name, "升级后节点");
    assert_eq!(cfg2.bsb_api.segment_cache_mb, 64);

    // 3b. A new version of the program for a service that is there already: the config alone says
    // which network it is, nothing in it changes, and a unit changed by hand is kept.
    assert!(out2.old_unit.is_none());
    let before = std::fs::read(&etc_cfg).unwrap();
    std::fs::write(&out2.unit_path, out2.unit_content.clone() + "MemoryMax=1G\n").unwrap();
    let req_same = SystemdInstallRequest {
        target: JoinTarget::AsConfigured,
        overrides: NodeOverrides::default(),
        ..req2.clone()
    };
    let same = onboarding::stage_systemd_files(&req_same, None, "bsb-mesh").unwrap();
    assert_eq!(std::fs::read(&etc_cfg).unwrap(), before);
    assert_eq!(same.join.node_pubkey, out1.join.node_pubkey);
    assert!(std::fs::read_to_string(same.old_unit.unwrap()).unwrap().ends_with("MemoryMax=1G\n"));
    assert_eq!(std::fs::read_to_string(&same.unit_path).unwrap(), same.unit_content);

    // 4. Switching to another network without `--force-config` is refused; with `force_config=true` succeeds.
    let other_net_path = root.join("other_net.toml");
    let other_net = NetworkFile {
        name: "other-net".into(),
        bootstrap_peers: vec!["https://other.example.com".into()],
        genesis_data: String::new(),
        network: NetworkConfig {
            genesis_keys: vec!["c".repeat(64)],
            seed_keys: vec!["d".repeat(64)],
            ..NetworkConfig::default()
        },
    };
    std::fs::write(&other_net_path, other_net.to_toml().unwrap()).unwrap();

    let req_conflict = SystemdInstallRequest {
        target: JoinTarget::NetworkFile(other_net_path.clone()),
        force_config: false,
        ..req2.clone()
    };
    assert!(onboarding::stage_systemd_files(&req_conflict, None, "bsb-mesh").is_err());

    let req_force = SystemdInstallRequest {
        force_config: true,
        ..req_conflict
    };
    let out_force = onboarding::stage_systemd_files(&req_force, None, "bsb-mesh").unwrap();
    assert_eq!(out_force.join.cfg.network.genesis_keys, vec!["c".repeat(64)]);
    assert_eq!(out_force.join.node_pubkey, out1.join.node_pubkey);

    // 5. Uninstall removes the unit file while preserving keys and config by default.
    let actions = onboarding::uninstall_systemd_service(&SystemdUninstallRequest {
        service_name: "bsb-mesh".into(),
        unit_dir: unit_dir.clone(),
        install_bin: install_bin.clone(),
        config_path: etc_cfg.clone(),
        data_dir: data_dir.clone(),
        remove_bin: false,
        purge_data: false,
        skip_systemctl: true,
    })
    .unwrap();
    assert!(!actions.is_empty());
    assert!(!out1.unit_path.exists());
    assert!(etc_cfg.exists());
    assert!(data_dir.join("node.key").exists());
    assert!(install_bin.exists());
}

#[tokio::test]
async fn subprocess_serve_auto_init_from_zero_config_serves_api_and_display_name() {
    let bin = env!("CARGO_BIN_EXE_bsb-mesh");
    let root = temp_dir("onboarding_serve_subproc");
    let cfg_path = root.join("auto_config.toml");
    let data_dir = root.join("auto_data");
    let listen = free_loopback_addr();

    assert!(!cfg_path.exists());
    assert!(!data_dir.exists());

    let child = Command::new(bin)
        .args([
            "serve",
            "--network-file",
            "networks/testnet.toml",
            "--config",
            cfg_path.to_str().unwrap(),
            "--data-dir",
            data_dir.to_str().unwrap(),
            "--listen",
            &listen,
            "--name",
            "一键启动社区节点",
            "--services",
            "Bilibili",
            "--cache-mb",
            "16",
        ])
        .spawn()
        .unwrap();
    let _guard = ChildGuard(child);

    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(2))
        .build()
        .unwrap();
    let url = format!("http://{listen}/fed/v1/network");

    let mut payload: Option<Value> = None;
    for _ in 0..80 {
        if let Ok(resp) = http.get(&url).send().await {
            if resp.status().is_success() {
                if let Ok(v) = resp.json::<Value>().await {
                    if v["self_node"]["node_name"].as_str() == Some("一键启动社区节点") {
                        payload = Some(v);
                        break;
                    }
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    let net_json = payload.expect("subprocess `bsb-mesh serve` did not auto-init and become reachable");
    assert_eq!(net_json["self_node"]["node_name"], json!("一键启动社区节点"));
    assert_eq!(net_json["self_node"]["enabled_services"], json!(["Bilibili"]));

    assert!(cfg_path.exists());
    assert!(data_dir.join("node.key").exists());
    assert!(data_dir.join("bridge.key").exists());
    assert!(data_dir.join("bsb-mesh.db").exists());
    let persisted = Config::load(&cfg_path).unwrap();
    assert_eq!(persisted.node.name, "一键启动社区节点");
    assert_eq!(persisted.bsb_api.segment_cache_mb, 16);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn simulated_filled_mainnet_zero_flag_serve_auto_init_p2p_bootstraps_and_converges() {
    let root = temp_dir("onboarding_sim_mainnet_p2p");
    let bili_dir = root.join("bili_gen");
    let yt_dir = root.join("yt_gen");
    write_genesis_dir(&bili_dir, "onb-bili-1", "BV1OnbTest001", "YouTube", "sponsor");
    write_genesis_dir(&yt_dir, "onb-yt-1", "dQw4w9WgXcQ", "YouTube", "hook");

    // 1. Boot a seed anchor node with both Bilibili and YouTube genesis snapshots.
    let anc_dir = root.join("anchor");
    std::fs::create_dir_all(&anc_dir).unwrap();
    let mut anc_cfg = Config::default();
    anc_cfg.node.db_path = anc_dir.join("bsb-mesh.db");
    anc_cfg.node.node_key_path = anc_dir.join("node.key");
    anc_cfg.node.bridge_key_path = anc_dir.join("bridge.key");
    anc_cfg.node.enabled_services = vec!["Bilibili".into(), "YouTube".into()];
    anc_cfg.federation.reject_private_peers = false;
    let anc_kp = NodeKeyPair::load_or_create(&anc_cfg.node.node_key_path).unwrap();
    let gen_kp = NodeKeyPair::generate_genesis();

    let rep_b = bsb_mesh::db::genesis::import_database_zip_for_service(
        &anc_cfg.node.db_path,
        &bili_dir,
        None,
        "Bilibili",
    )
    .unwrap();
    let rep_y = bsb_mesh::db::genesis::import_database_zip_for_service(
        &anc_cfg.node.db_path,
        &yt_dir,
        None,
        "YouTube",
    )
    .unwrap();

    let mut genesis_hashes = BTreeMap::new();
    genesis_hashes.insert("Bilibili".into(), rep_b.genesis_hash.clone());
    genesis_hashes.insert("YouTube".into(), rep_y.genesis_hash.clone());
    anc_cfg.network = NetworkConfig {
        genesis_hash: String::new(),
        genesis_hashes,
        genesis_keys: vec![gen_kp.pubkey_hex()],
        genesis_keys_required: 1,
        seed_keys: vec![anc_kp.pubkey_hex()],
        council_notice_secs: 0,
        ..NetworkConfig::default()
    };
    let chain_path = bsb_mesh::council::ChainStore::path_for(&anc_cfg.node.db_path);
    let def_id = bsb_mesh::network::NetworkParams::definition_id_of(&anc_cfg.network).unwrap();
    bsb_mesh::council::ChainStore::write_file(
        &chain_path,
        &bsb_mesh::council::ChainState::of_a_creator(&def_id),
    )
    .unwrap();

    let anc_state = AppState::build(anc_cfg.clone()).unwrap();
    let anc_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let anc_addr = anc_listener.local_addr().unwrap();
    let anc_url = format!("http://{anc_addr}");
    let anc_router = bsb_mesh::api::build_router(anc_state.clone());
    tokio::spawn(async move {
        let _ = axum::serve(
            anc_listener,
            anc_router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await;
    });

    // 2. Simulate a compiled-in `networks/mainnet.toml` release binary and auto-init a brand-new
    //    community node from zero config + empty data directory.
    let simulated_mainnet = NetworkFile {
        name: "bsb-mesh-mainnet".into(),
        bootstrap_peers: vec![anc_url.clone()],
        genesis_data: String::new(),
        network: anc_cfg.network.clone(),
    };
    let join_cfg_path = root.join("community/config.toml");
    let join_data_dir = root.join("community/data");
    let (mut join_cfg, auto_inited) = onboarding::resolve_or_init_serve_config(
        &join_cfg_path,
        Some(&join_data_dir),
        None,
        Some(simulated_mainnet),
        &NodeOverrides {
            name: Some("零配置主网社区节点".into()),
            cache_mb: Some(8),
            ..Default::default()
        },
        false,
        false,
    )
    .unwrap();
    assert!(auto_inited);
    assert!(join_cfg_path.exists());
    assert_eq!(join_cfg.node.enabled_services, vec!["Bilibili"]);
    assert_eq!(join_cfg.federation.pinned_peers, vec![anc_url.clone()]);

    // Allow loopback peer in test environment, then boot via standard AppState::build (triggers P2P bootstrap).
    join_cfg.federation.reject_private_peers = false;
    let comm_state = AppState::build(join_cfg.clone()).unwrap();
    assert_eq!(comm_state.db.network.network_id, anc_state.db.network.network_id);

    // Verify Bilibili genesis was P2P-bootstrapped and verified while YouTube was skipped.
    let verified = bsb_mesh::db::genesis::verify_all_sites_genesis_for_config(&join_cfg).unwrap();
    assert_eq!(verified.len(), 1);
    assert_eq!(verified[0].0, "Bilibili");
    assert_eq!(verified[0].1.actual, rep_b.genesis_hash);

    // Serve and confirm the bootstrapped genesis segment is immediately queryable.
    let comm_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let comm_addr = comm_listener.local_addr().unwrap();
    let comm_router = bsb_mesh::api::build_router(comm_state);
    tokio::spawn(async move {
        let _ = axum::serve(
            comm_listener,
            comm_router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await;
    });

    let http = reqwest::Client::new();
    let segs: Value = http
        .get(format!(
            "http://{comm_addr}/api/skipSegments?videoID=BV1OnbTest001&service=Bilibili&category=sponsor"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(segs.as_array().unwrap().len(), 1);
    assert_eq!(segs[0]["UUID"], json!("onb-bili-1"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn live_manifest_footprints_and_subprocess_preflight_json() {
    let bin = env!("CARGO_BIN_EXE_bsb-mesh");
    let root = temp_dir("onboarding_preflight_live");
    let bili_dir = root.join("bili_gen");
    let yt_dir = root.join("yt_gen");
    write_genesis_dir(&bili_dir, "pf-bili-1", "BV1Preflight01", "YouTube", "sponsor");
    write_genesis_dir(&yt_dir, "pf-yt-1", "dQw4w9WgXcQ", "YouTube", "hook");

    let anc_dir = root.join("anchor");
    std::fs::create_dir_all(&anc_dir).unwrap();
    let mut anc_cfg = Config::default();
    anc_cfg.node.db_path = anc_dir.join("bsb-mesh.db");
    anc_cfg.node.node_key_path = anc_dir.join("node.key");
    anc_cfg.node.bridge_key_path = anc_dir.join("bridge.key");
    anc_cfg.node.enabled_services = vec!["Bilibili".into(), "YouTube".into()];
    anc_cfg.federation.reject_private_peers = false;
    let anc_kp = NodeKeyPair::load_or_create(&anc_cfg.node.node_key_path).unwrap();
    let gen_kp = NodeKeyPair::generate_genesis();

    let rep_b = bsb_mesh::db::genesis::import_database_zip_for_service(
        &anc_cfg.node.db_path,
        &bili_dir,
        None,
        "Bilibili",
    )
    .unwrap();
    let rep_y = bsb_mesh::db::genesis::import_database_zip_for_service(
        &anc_cfg.node.db_path,
        &yt_dir,
        None,
        "YouTube",
    )
    .unwrap();

    let mut genesis_hashes = BTreeMap::new();
    genesis_hashes.insert("Bilibili".into(), rep_b.genesis_hash.clone());
    genesis_hashes.insert("YouTube".into(), rep_y.genesis_hash.clone());
    anc_cfg.network = NetworkConfig {
        genesis_hash: String::new(),
        genesis_hashes,
        genesis_keys: vec![gen_kp.pubkey_hex()],
        genesis_keys_required: 1,
        seed_keys: vec![anc_kp.pubkey_hex()],
        council_notice_secs: 0,
        ..NetworkConfig::default()
    };
    let chain_path = bsb_mesh::council::ChainStore::path_for(&anc_cfg.node.db_path);
    let def_id = bsb_mesh::network::NetworkParams::definition_id_of(&anc_cfg.network).unwrap();
    bsb_mesh::council::ChainStore::write_file(
        &chain_path,
        &bsb_mesh::council::ChainState::of_a_creator(&def_id),
    )
    .unwrap();

    let anc_state = AppState::build(anc_cfg.clone()).unwrap();
    let anc_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let anc_addr = anc_listener.local_addr().unwrap();
    let anc_url = format!("http://{anc_addr}");
    let anc_router = bsb_mesh::api::build_router(anc_state);
    tokio::spawn(async move {
        let _ = axum::serve(
            anc_listener,
            anc_router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await;
    });

    // 1. Direct HTTP check on `/fed/v1/genesis/manifest` confirms exact O(1) site_footprints.
    let http = reqwest::Client::new();
    let manifest: Value = http
        .get(format!("{anc_url}/fed/v1/genesis/manifest"))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(manifest["site_footprints"]["Bilibili"]["genesis_segments"], json!(1));
    assert_eq!(manifest["site_footprints"]["YouTube"]["genesis_segments"], json!(1));
    assert_eq!(manifest["site_footprints"]["Bilibili"]["genesis_vips"], json!(1));
    assert_eq!(manifest["site_footprints"]["Bilibili"]["genesis_usernames"], json!(1));

    // 2. Write a temporary network file pointing at the live anchor and run `bsb-mesh preflight --json`.
    let net_file = NetworkFile {
        name: "preflight-live-net".into(),
        bootstrap_peers: vec![anc_url.clone()],
        genesis_data: String::new(),
        network: anc_cfg.network.clone(),
    };
    let net_path = root.join("live_net.toml");
    std::fs::write(&net_path, net_file.to_toml().unwrap()).unwrap();
    let probe_data_dir = root.join("fresh_community_data");

    let out = Command::new(bin)
        .args([
            "preflight",
            "--network-file",
            net_path.to_str().unwrap(),
            "--data-dir",
            probe_data_dir.to_str().unwrap(),
            "--services",
            "Bilibili,YouTube",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "preflight failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["verdict"], json!("pass"));
    assert_eq!(report["probe"]["source"]["kind"], json!("live_manifest"));
    let sites = report["sites"].as_array().unwrap();
    assert_eq!(sites.len(), 2);
    assert_eq!(sites[0]["service"], json!("Bilibili"));
    assert_eq!(sites[0]["genesis_segments"], json!(1));
    assert_eq!(sites[1]["service"], json!("YouTube"));
    assert_eq!(sites[1]["genesis_segments"], json!(1));
}

#[test]
fn no_args_non_tty_prints_help_and_exits_cleanly() {
    let bin = env!("CARGO_BIN_EXE_bsb-mesh");
    let out = Command::new(bin)
        .env("BSB_LANG", "en")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "zero-arg non-TTY invocation should exit 0, got stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("Usage: bsb-mesh"),
        "expected CLI help output on non-TTY stdout, got: {stdout}"
    );
    assert!(stdout.contains("tui"));
    assert!(stdout.contains("preflight"));
}
