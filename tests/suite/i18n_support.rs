//! End-to-end verification for bilingual internationalization (`en` + `zh-CN`) across:
//! 1. CLI `--lang`, `BSB_LANG`, `LANG` detection, precedence, `--help`, subcommands & `preflight`.
//! 2. Web console (`/dashboard`) bilingual dictionary, switcher hook, CSP, and canonical terms.
//! 3. Documentation (`README*.md`, `docs/*.md`), 12 SVG architecture diagrams, and config examples.

use bsb_mesh::api::build_router;
use bsb_mesh::config::Config;
use bsb_mesh::state::AppState;
use std::net::SocketAddr;
use std::path::Path;
use std::process::{Command, Stdio};

const FORBIDDEN_TERMS: &[&str] = &["创世锚点", "议会锚点", "合规锚点"];

fn cmd_clean_locale(bin: &str) -> Command {
    let mut cmd = Command::new(bin);
    cmd.env_remove("BSB_LANG")
        .env_remove("LC_ALL")
        .env_remove("LC_MESSAGES")
        .env_remove("LANG");
    cmd
}

#[test]
fn cli_help_and_preflight_localization_and_precedence() {
    let bin = env!("CARGO_BIN_EXE_bsb-mesh");
    let tmp = crate::common::temp_dir("i18n_cli");

    // 1. `--lang en` overrides both `BSB_LANG=zh-CN` and `LANG=zh_CN.UTF-8`.
    let out_en = cmd_clean_locale(bin)
        .env("BSB_LANG", "zh-CN")
        .env("LANG", "zh_CN.UTF-8")
        .args(["--lang", "en", "--help"])
        .output()
        .unwrap();
    assert!(out_en.status.success());
    let en_help = String::from_utf8_lossy(&out_en.stdout);
    assert!(
        en_help.contains("Usage: bsb-mesh")
            && en_help.contains("Decentralized federated SponsorBlock-compatible node"),
        "expected English help when --lang en overrides env, got:\n{en_help}"
    );

    // 2. `--lang zh-CN` overrides `BSB_LANG=en` and `LANG=en_US.UTF-8`.
    let out_zh = cmd_clean_locale(bin)
        .env("BSB_LANG", "en")
        .env("LANG", "en_US.UTF-8")
        .args(["--lang", "zh-CN", "--help"])
        .output()
        .unwrap();
    assert!(out_zh.status.success());
    let zh_help = String::from_utf8_lossy(&out_zh.stdout);
    assert!(
        zh_help.contains("去中心化联邦 SponsorBlock 兼容节点")
            && zh_help.contains("启动全屏交互式终端 TUI 控制台")
            && zh_help.contains("入网前探测目标网络数据量"),
        "expected Simplified Chinese help with --lang zh-CN, got:\n{zh_help}"
    );

    // 3. `BSB_LANG=zh-CN` overrides `LANG=en_US.UTF-8`.
    let out_env_bsb = cmd_clean_locale(bin)
        .env("BSB_LANG", "zh-CN")
        .env("LANG", "en_US.UTF-8")
        .arg("--help")
        .output()
        .unwrap();
    assert!(out_env_bsb.status.success());
    assert!(
        String::from_utf8_lossy(&out_env_bsb.stdout).contains("去中心化联邦 SponsorBlock 兼容节点")
    );

    // 4. `LANG=zh_CN.UTF-8` activates Simplified Chinese when BSB_LANG/LC_ALL/LC_MESSAGES unset.
    let out_env_lang = cmd_clean_locale(bin)
        .env("LANG", "zh_CN.UTF-8")
        .arg("--help")
        .output()
        .unwrap();
    assert!(out_env_lang.status.success());
    assert!(
        String::from_utf8_lossy(&out_env_lang.stdout).contains("去中心化联邦 SponsorBlock 兼容节点")
    );

    // 5. Neutral `LANG=C.UTF-8` falls back cleanly to English.
    let out_neutral = cmd_clean_locale(bin)
        .env("LANG", "C.UTF-8")
        .arg("--help")
        .output()
        .unwrap();
    assert!(out_neutral.status.success());
    assert!(
        String::from_utf8_lossy(&out_neutral.stdout)
            .contains("Decentralized federated SponsorBlock-compatible node")
    );

    // 6. Unknown `--lang` fails fast with explicit diagnostic.
    let out_bad = cmd_clean_locale(bin)
        .args(["--lang", "Klingon", "--help"])
        .output()
        .unwrap();
    assert!(!out_bad.status.success());
    assert!(
        String::from_utf8_lossy(&out_bad.stderr).contains("unsupported --lang"),
        "expected unsupported --lang error, got: {}",
        String::from_utf8_lossy(&out_bad.stderr)
    );

    // 7. Nested subcommand help (`council --help`) localizes to Chinese.
    let out_council = cmd_clean_locale(bin)
        .args(["--lang", "zh-CN", "council", "--help"])
        .output()
        .unwrap();
    assert!(out_council.status.success());
    let council_help = String::from_utf8_lossy(&out_council.stdout);
    assert!(
        council_help.contains("锚点议会治理")
            && council_help.contains("发起独立议会决议")
            && council_help.contains("单方面辞去锚点节点身份"),
        "expected localized council help, got:\n{council_help}"
    );

    // 8. Zero-arg non-TTY invocation respects `BSB_LANG=zh-CN`.
    let out_noarg = cmd_clean_locale(bin)
        .env("BSB_LANG", "zh-CN")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert!(out_noarg.status.success());
    assert!(
        String::from_utf8_lossy(&out_noarg.stdout).contains("去中心化联邦 SponsorBlock 兼容节点")
    );

    // 9. `preflight` pretty report renders in both English and Simplified Chinese.
    let data_dir = tmp.join("pf_data");
    let pf_en = cmd_clean_locale(bin)
        .args([
            "--lang",
            "en",
            "preflight",
            "--network-file",
            "networks/testnet.toml",
            "--data-dir",
            data_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    let pf_en_out = String::from_utf8_lossy(&pf_en.stdout);
    assert!(
        pf_en_out.contains("BSB-Mesh Pre-Join"),
        "expected English preflight report, got:\n{pf_en_out}"
    );

    let pf_zh = cmd_clean_locale(bin)
        .args([
            "--lang",
            "zh-CN",
            "preflight",
            "--network-file",
            "networks/testnet.toml",
            "--data-dir",
            data_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    let pf_zh_out = String::from_utf8_lossy(&pf_zh.stdout);
    assert!(
        pf_zh_out.contains("BSB-Mesh 入网前数据量预估与本机硬件评估"),
        "expected Chinese preflight report, got:\n{pf_zh_out}"
    );
}

#[test]
fn docs_diagrams_and_config_examples_bilingual_parity() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));

    // 1. Root README pair.
    let readme_en = std::fs::read_to_string(manifest_dir.join("README.md")).unwrap();
    let readme_zh = std::fs::read_to_string(manifest_dir.join("README.zh-CN.md")).unwrap();
    assert!(readme_en.contains("README.zh-CN.md"));
    assert!(readme_zh.contains("README.md"));
    assert!(readme_en.contains("One Result per Network"));
    assert!(readme_zh.contains("全网统一一个结果"));

    // 2. Six paired docs under `docs/`.
    let doc_names = ["ANCHORS", "CLIENTS", "DEPLOYMENT", "GOVERNANCE", "PROTOCOL", "SIGNATURES"];
    let mut all_texts: Vec<(String, String)> = vec![
        ("README.md".into(), readme_en),
        ("README.zh-CN.md".into(), readme_zh),
    ];
    for name in doc_names {
        let en_rel = format!("docs/{name}.md");
        let zh_rel = format!("docs/{name}.zh-CN.md");
        let en_txt = std::fs::read_to_string(manifest_dir.join(&en_rel))
            .unwrap_or_else(|e| panic!("missing {en_rel}: {e}"));
        let zh_txt = std::fs::read_to_string(manifest_dir.join(&zh_rel))
            .unwrap_or_else(|e| panic!("missing {zh_rel}: {e}"));
        assert!(
            en_txt.contains(&format!("{name}.zh-CN.md")),
            "{en_rel} must link to {name}.zh-CN.md"
        );
        assert!(
            zh_txt.contains(&format!("{name}.md")),
            "{zh_rel} must link to {name}.md"
        );
        if name == "GOVERNANCE" {
            assert!(
                en_txt.contains("images/overview.svg") && !en_txt.contains("images/overview.zh-CN.svg"),
                "docs/GOVERNANCE.md should reference English SVG diagrams"
            );
            assert!(
                zh_txt.contains("images/overview.zh-CN.svg"),
                "docs/GOVERNANCE.zh-CN.md should reference Simplified Chinese SVG diagrams"
            );
        }
        all_texts.push((en_rel, en_txt));
        all_texts.push((zh_rel, zh_txt));
    }

    // 3. Twelve paired SVG diagrams under `docs/images/`.
    for stem in ["overview", "networks", "records", "powers", "listchange", "newnode"] {
        for suffix in [".svg", ".zh-CN.svg"] {
            let rel = format!("docs/images/{stem}{suffix}");
            let svg = std::fs::read_to_string(manifest_dir.join(&rel))
                .unwrap_or_else(|e| panic!("missing {rel}: {e}"));
            let trimmed = svg.trim();
            assert!(
                trimmed.starts_with("<svg") || trimmed.starts_with("<?xml"),
                "{rel} should start with <svg or <?xml"
            );
            assert!(trimmed.ends_with("</svg>"), "{rel} should end with </svg>");
            all_texts.push((rel, svg));
        }
    }

    // 4. Config example pair parses to identical `Config` structures.
    let cfg_en_raw = std::fs::read_to_string(manifest_dir.join("config.example.toml")).unwrap();
    let cfg_zh_raw =
        std::fs::read_to_string(manifest_dir.join("config.example.zh-CN.toml")).unwrap();
    let cfg_en: Config = toml::from_str(&cfg_en_raw).expect("parse config.example.toml");
    let cfg_zh: Config = toml::from_str(&cfg_zh_raw).expect("parse config.example.zh-CN.toml");
    assert_eq!(
        toml::to_string(&cfg_en).unwrap(),
        toml::to_string(&cfg_zh).unwrap(),
        "config.example.toml and config.example.zh-CN.toml must define identical keys and values"
    );
    all_texts.push(("config.example.toml".into(), cfg_en_raw));
    all_texts.push(("config.example.zh-CN.toml".into(), cfg_zh_raw));

    // 5. Forbidden mixed Chinese terms must not appear anywhere in bilingual assets.
    for (name, text) in &all_texts {
        for bad in FORBIDDEN_TERMS {
            assert!(
                !text.contains(bad),
                "{name} contains forbidden mixed term '{bad}'"
            );
        }
    }
}

#[tokio::test]
async fn web_console_dashboard_bilingual_payload_and_csp() {
    let tmp = crate::common::temp_dir("i18n_web");
    let mut cfg = Config::default();
    cfg.node.db_path = tmp.join("bsb-mesh.db");
    cfg.node.node_key_path = tmp.join("node.key");
    cfg.node.bridge_key_path = tmp.join("bridge.key");
    cfg.node.listen = "127.0.0.1:0".into();
    cfg.federation.enabled = false;
    let state = AppState::build(cfg).unwrap();
    let router = build_router(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });

    let client = reqwest::Client::new();
    let resp = client
        .get(format!("http://{addr}/dashboard"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    assert!(
        resp.headers().contains_key("content-security-policy"),
        "/dashboard must preserve Content-Security-Policy header"
    );
    let html = resp.text().await.unwrap();
    assert!(html.contains("BSB-Mesh"));
    assert!(html.contains("/api/overview"));
    assert!(html.contains("/api/communityStats"));
    assert!(html.contains("view-nodes"));
    assert!(html.contains("view-council"));
    assert!(html.contains("view-monitor"));
    assert!(
        html.contains("bsb-lang") && html.contains("data-act=\"lang\""),
        "/dashboard must expose bilingual storage key and language toggle action"
    );
    assert!(
        html.contains("Decentralized SponsorBlock Network")
            && html.contains("Consistency Fingerprints")
            && html.contains("分布式空降助手网络")
            && html.contains("一致性指纹"),
        "/dashboard must embed both English and Simplified Chinese dictionaries"
    );
    assert!(
        !html.contains("tb-gov-stats"),
        "council voting-rate table must stay removed"
    );
    // The network's day is that of UTC+8; the console names the zone (东八区 / UTC+8), never a city.
    assert!(html.contains("东八区") && html.contains("UTC+8"));
    for city in ["北京时间", "Beijing"] {
        assert!(
            !html.contains(city),
            "/dashboard names the time zone after a city: '{city}'"
        );
    }
    for bad in FORBIDDEN_TERMS {
        assert!(
            !html.contains(bad),
            "/dashboard contains forbidden mixed term '{bad}'"
        );
    }

    handle.abort();
}
