//! Pre-join target network data-footprint estimation and host hardware preflight assessment.
//!
//! Probes bootstrap/pinned peers before any genesis chunks are downloaded so community operators
//! never waste bandwidth or time downloading snapshots that exceed local disk or memory limits.

use crate::config::Config;
use crate::db::genesis::{FedGenesisManifestResponse, SiteGenesisFootprint};
use crate::federation::FedInfoResponse;
use crate::i18n::{active_locale, Locale};
use crate::network::{NetworkConfig, NetworkParams};
use crate::state::{is_allowed_peer_url, normalize_peer_url};
use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

pub const MIB: u64 = 1024 * 1024;
pub const GIB: u64 = 1024 * 1024 * 1024;

/// Detected local hardware & target storage state.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostSpecs {
    pub cpu_cores: usize,
    pub total_ram_bytes: Option<u64>,
    pub avail_ram_bytes: Option<u64>,
    pub disk_mount_probe_path: PathBuf,
    pub disk_total_bytes: Option<u64>,
    pub disk_avail_bytes: Option<u64>,
    pub existing_db_bytes: u64,
    pub already_imported_sites: BTreeSet<String>,
}

/// How the network footprint figures were obtained.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ProbeSource {
    /// Exact O(1) manifest footprint from an upgraded peer (`GET /fed/v1/genesis/manifest`).
    LiveManifest { peer: String },
    /// Live peer overview + reconcile bucket fallback for older v8 peers.
    LiveOverviewFallback { peer: String },
    /// No peer was reachable; conservative baseline estimated from pinned hashes.
    OfflineBaseline { note: String },
    /// Built-in reference profile (when inspecting host readiness without a network file).
    ReferenceProfile,
}

/// Probed per-site row counts and global federated event counts for a target network.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkFootprintProbe {
    pub source: ProbeSource,
    pub pinned_sites: BTreeSet<String>,
    pub site_footprints: BTreeMap<String, SiteGenesisFootprint>,
    pub global_events: u64,
    pub probed_peers: Vec<String>,
}

/// Per-site storage & download estimate.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SiteEstimate {
    pub service: String,
    pub pinned: bool,
    pub already_imported: bool,
    pub genesis_segments: u64,
    pub genesis_aux_rows: u64,
    pub federated_events: u64,
    pub wire_download_bytes: u64,
    pub steady_db_bytes: u64,
    pub bootstrap_temp_peak_bytes: u64,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PreflightVerdict {
    Pass,
    Warn,
    Fail,
}

/// Complete preflight assessment report comparing target network footprint against host specs.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PreflightReport {
    pub verdict: PreflightVerdict,
    pub host: HostSpecs,
    pub probe: NetworkFootprintProbe,
    pub effective_services: Vec<String>,
    pub is_anchor_or_seed: bool,
    pub hdd_covering_index: bool,
    pub segment_cache_mb: usize,
    pub sites: Vec<SiteEstimate>,
    pub total_wire_download_bytes: u64,
    pub steady_total_db_bytes: u64,
    pub missing_steady_bytes: u64,
    pub required_free_disk_bytes: u64,
    pub peak_total_disk_during_install: u64,
    pub steady_ram_bytes: u64,
    pub min_required_total_ram_bytes: u64,
    pub estimated_bootstrap_secs_min: u64,
    pub estimated_bootstrap_secs_max: u64,
    pub reasons: Vec<String>,
    pub warnings: Vec<String>,
    pub recommended_services: Option<Vec<String>>,
    pub recommendation: Option<String>,
}

/// Detect local CPU cores, usable RAM (respecting Linux cgroup limits), available disk space on the
/// target `data_dir` filesystem, and any already-imported SQLite genesis sites.
pub fn detect_host_specs(target_data_dir: &Path, db_path: &Path) -> HostSpecs {
    let cpu_cores = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);
    let (total_ram_bytes, avail_ram_bytes) = detect_ram_bytes();
    let probe_path = deepest_existing_ancestor(target_data_dir);
    let (disk_total_bytes, disk_avail_bytes) = detect_disk_bytes(&probe_path);
    let (existing_db_bytes, already_imported_sites) =
        crate::db::genesis::inspect_local_sqlite_state(db_path);

    HostSpecs {
        cpu_cores,
        total_ram_bytes,
        avail_ram_bytes,
        disk_mount_probe_path: probe_path,
        disk_total_bytes,
        disk_avail_bytes,
        existing_db_bytes,
        already_imported_sites,
    }
}

pub(crate) fn deepest_existing_ancestor(path: &Path) -> PathBuf {
    let abs = crate::onboarding::absolutize_path(path).unwrap_or_else(|_| path.to_path_buf());
    for anc in abs.ancestors() {
        if anc.exists() {
            return anc.to_path_buf();
        }
    }
    PathBuf::from(".")
}

pub(crate) fn detect_ram_bytes() -> (Option<u64>, Option<u64>) {
    #[cfg(target_os = "linux")]
    {
        let mut mem_total: Option<u64> = None;
        let mut mem_avail: Option<u64> = None;
        let mut mem_free: u64 = 0;
        let mut buffers: u64 = 0;
        let mut cached: u64 = 0;
        if let Ok(text) = std::fs::read_to_string("/proc/meminfo") {
            for line in text.lines() {
                let parse_kb = |prefix: &str| -> Option<u64> {
                    line.strip_prefix(prefix)?
                        .split_whitespace()
                        .next()?
                        .parse::<u64>()
                        .ok()
                        .map(|kb| kb.saturating_mul(1024))
                };
                if let Some(v) = parse_kb("MemTotal:") {
                    mem_total = Some(v);
                } else if let Some(v) = parse_kb("MemAvailable:") {
                    mem_avail = Some(v);
                } else if let Some(v) = parse_kb("MemFree:") {
                    mem_free = v;
                } else if let Some(v) = parse_kb("Buffers:") {
                    buffers = v;
                } else if let Some(v) = parse_kb("Cached:") {
                    cached = v;
                }
            }
        }
        if mem_avail.is_none() && (mem_free > 0 || buffers > 0 || cached > 0) {
            mem_avail = Some(mem_free.saturating_add(buffers).saturating_add(cached));
        }

        // Respect cgroup v2 (`memory.max` / `memory.current`) and cgroup v1 limits in containers/VPS.
        let cgroup_v2_max = std::fs::read_to_string("/sys/fs/cgroup/memory.max")
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .filter(|&b| b > 0 && b < (1u64 << 50));
        let cgroup_v2_cur = std::fs::read_to_string("/sys/fs/cgroup/memory.current")
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok());
        let cgroup_v1_max = std::fs::read_to_string("/sys/fs/cgroup/memory/memory.limit_in_bytes")
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .filter(|&b| b > 0 && b < (1u64 << 50));
        let cgroup_v1_cur = std::fs::read_to_string("/sys/fs/cgroup/memory/memory.usage_in_bytes")
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok());

        let (cg_max, cg_cur) = match (cgroup_v2_max, cgroup_v1_max) {
            (Some(m), _) => (Some(m), cgroup_v2_cur),
            (None, Some(m)) => (Some(m), cgroup_v1_cur),
            (None, None) => (None, None),
        };
        if let Some(limit) = cg_max {
            mem_total = Some(mem_total.map_or(limit, |t| t.min(limit)));
            if let Some(cur) = cg_cur {
                let cg_avail = limit.saturating_sub(cur);
                mem_avail = Some(mem_avail.map_or(cg_avail, |a| a.min(cg_avail)));
            } else {
                mem_avail = mem_avail.map(|a| a.min(limit));
            }
        }
        (mem_total, mem_avail)
    }
    #[cfg(target_os = "macos")]
    {
        #[allow(unsafe_code)]
        let total = {
            let mut size: u64 = 0;
            let mut len = std::mem::size_of::<u64>();
            let name = c"hw.memsize";
            // SAFETY: `name` is a static NUL-terminated C string; `size` and `len` are valid
            // stack variables with `len` initialized to `size_of::<u64>()`; `newp` is null with
            // `newlen == 0` (read-only query), and we verify both return code 0 and exact length.
            let rc = unsafe {
                libc::sysctlbyname(
                    name.as_ptr(),
                    (&mut size as *mut u64).cast::<libc::c_void>(),
                    &mut len,
                    std::ptr::null_mut(),
                    0,
                )
            };
            if rc == 0 && len == std::mem::size_of::<u64>() && size > 0 {
                Some(size)
            } else {
                None
            }
        };
        let avail = detect_macos_avail_ram_bytes()
            .or_else(|| total.map(|t| t.saturating_mul(65) / 100));
        (total, avail)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        (None, None)
    }
}

#[cfg(target_os = "macos")]
fn detect_macos_avail_ram_bytes() -> Option<u64> {
    let out = std::process::Command::new("/usr/bin/vm_stat")
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let mut page_size: u64 = 16_384;
    let mut pages_avail: u64 = 0;
    for line in text.lines() {
        if let Some(idx) = line.find("page size of ") {
            let rest = &line[idx + "page size of ".len()..];
            if let Some(ps) = rest
                .split_whitespace()
                .next()
                .and_then(|s| s.parse::<u64>().ok())
            {
                if ps > 0 {
                    page_size = ps;
                }
            }
            continue;
        }
        for prefix in ["Pages free:", "Pages inactive:", "Pages speculative:"] {
            if let Some(rest) = line.strip_prefix(prefix) {
                let digits = rest.trim().trim_end_matches('.');
                if let Ok(n) = digits.parse::<u64>() {
                    pages_avail = pages_avail.saturating_add(n);
                }
            }
        }
    }
    if pages_avail > 0 {
        Some(pages_avail.saturating_mul(page_size))
    } else {
        None
    }
}

pub(crate) fn detect_disk_bytes(path: &Path) -> (Option<u64>, Option<u64>) {
    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        let Ok(c_path) = CString::new(path.as_os_str().as_bytes()) else {
            return (None, None);
        };
        #[allow(unsafe_code)]
        // SAFETY: `c_path` is a valid NUL-terminated `CString` borrowed for the duration of the
        // call, and `libc::statvfs` is a plain C data struct valid when zero-initialized and read
        // only after `libc::statvfs` succeeds (`== 0`).
        unsafe {
            let mut st: libc::statvfs = std::mem::zeroed();
            if libc::statvfs(c_path.as_ptr(), &mut st) != 0 {
                return (None, None);
            }
            #[allow(clippy::unnecessary_cast)]
            let frsize = if st.f_frsize > 0 {
                st.f_frsize as u64
            } else {
                st.f_bsize as u64
            };
            #[allow(clippy::unnecessary_cast)]
            let total = (st.f_blocks as u64).saturating_mul(frsize);
            #[allow(clippy::unnecessary_cast)]
            let avail = (st.f_bavail as u64).saturating_mul(frsize);
            (Some(total), Some(avail))
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        (None, None)
    }
}

/// Identify which built-in sites are pinned by `network`.
pub fn pinned_sites_of(network: &NetworkConfig) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    if !network.genesis_hashes.is_empty() {
        for (raw_site, raw_hash) in &network.genesis_hashes {
            let h = raw_hash.trim();
            if h.len() == 64 && !h.eq_ignore_ascii_case("none") {
                if let Some(site) = crate::sites::lookup_site(raw_site) {
                    out.insert(site.name.to_string());
                }
            }
        }
    } else if network.genesis_hash.trim().len() == 64 {
        out.insert(crate::sites::DEFAULT_SITE.to_string());
    }
    out
}

/// Offline conservative baseline per pinned site when peers cannot be reached.
pub fn offline_baseline_for_site(service: &str) -> SiteGenesisFootprint {
    match service {
        "Bilibili" => SiteGenesisFootprint {
            genesis_segments: 500_000,
            genesis_locks: 1_500,
            genesis_vips: 50,
            genesis_usernames: 30_000,
            federated_events: 5_000,
        },
        "YouTube" => SiteGenesisFootprint {
            genesis_segments: 23_000_000,
            genesis_locks: 192_000,
            genesis_vips: 150,
            genesis_usernames: 363_000,
            federated_events: 10_000,
        },
        _ => SiteGenesisFootprint::default(),
    }
}

/// Built-in mainnet reference profile used when running `bsb-mesh preflight` without a network file.
pub fn reference_mainnet_probe() -> NetworkFootprintProbe {
    let mut pinned_sites = BTreeSet::new();
    let mut site_footprints = BTreeMap::new();
    for s in crate::sites::BUILTIN_SITES {
        pinned_sites.insert(s.name.to_string());
        site_footprints.insert(s.name.to_string(), offline_baseline_for_site(s.name));
    }
    NetworkFootprintProbe {
        source: ProbeSource::ReferenceProfile,
        pinned_sites,
        site_footprints,
        global_events: 2_000,
        probed_peers: Vec::new(),
    }
}

/// Probe up to 3 bootstrap/pinned peers to obtain exact live per-site data volume,
/// falling back gracefully to older v8 overview/reconcile endpoints or offline pinned baselines.
pub async fn probe_network_footprint(
    network: &NetworkConfig,
    peers: &[String],
    reject_private_peers: bool,
) -> NetworkFootprintProbe {
    probe_network_footprint_with_locale(network, peers, reject_private_peers, active_locale()).await
}

pub async fn probe_network_footprint_with_locale(
    network: &NetworkConfig,
    peers: &[String],
    reject_private_peers: bool,
    locale: Locale,
) -> NetworkFootprintProbe {
    let pinned_sites = pinned_sites_of(network);
    let expected_net_id = if !pinned_sites.is_empty() {
        let probe_genesis = if !network.genesis_hash.trim().is_empty() {
            network.genesis_hash.trim().to_ascii_lowercase()
        } else {
            "none".to_string()
        };
        NetworkParams::resolve(network, &probe_genesis)
            .ok()
            .map(|p| p.network_id)
    } else {
        None
    };

    let mut eligible_peers = Vec::new();
    for raw in peers {
        let Some(u) = normalize_peer_url(raw) else {
            continue;
        };
        if !is_allowed_peer_url(&u, reject_private_peers) {
            continue;
        }
        if !eligible_peers.contains(&u) {
            eligible_peers.push(u);
        }
        if eligible_peers.len() >= 3 {
            break;
        }
    }

    if !eligible_peers.is_empty() {
        if let Ok(client) = reqwest::Client::builder()
            .timeout(Duration::from_secs(4))
            .connect_timeout(Duration::from_millis(2500))
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(format!("bsb-mesh-preflight/{}", env!("CARGO_PKG_VERSION")))
            .build()
        {
            for peer in &eligible_peers {
                if let Some(probed) =
                    probe_single_peer(&client, peer, expected_net_id.as_deref(), &pinned_sites)
                        .await
                {
                    return probed;
                }
            }
        }
    }

    // Offline fallback: apply conservative baseline ONLY for sites actually pinned in `network`.
    let mut site_footprints = BTreeMap::new();
    for svc in &pinned_sites {
        site_footprints.insert(svc.clone(), offline_baseline_for_site(svc));
    }
    let note = if eligible_peers.is_empty() {
        match locale {
            Locale::En => {
                "No reachable bootstrap peers configured; estimating conservatively from pinned sites"
                    .to_string()
            }
            Locale::ZhCn => "未配置可达引导节点，按网络定义中钉住的站点采用保守基线估算".to_string(),
        }
    } else {
        match locale {
            Locale::En => format!(
                "Could not reach bootstrap peer(s) ({}); estimating conservatively from pinned baseline",
                eligible_peers.join(", ")
            ),
            Locale::ZhCn => format!(
                "暂时无法连接引导节点（{}），已按保守基线估算",
                eligible_peers.join(", ")
            ),
        }
    };
    NetworkFootprintProbe {
        source: ProbeSource::OfflineBaseline { note },
        pinned_sites,
        site_footprints,
        global_events: 0,
        probed_peers: eligible_peers,
    }
}

async fn probe_single_peer(
    client: &reqwest::Client,
    peer: &str,
    expected_net_id: Option<&str>,
    pinned_sites: &BTreeSet<String>,
) -> Option<NetworkFootprintProbe> {
    // 1. Primary: O(1) manifest with additive `site_footprints` + `global_events`.
    let manifest_url = format!("{peer}/fed/v1/genesis/manifest");
    if let Ok(resp) = client.get(&manifest_url).send().await {
        if resp.status().is_success() {
            if let Ok(manifest) = resp.json::<FedGenesisManifestResponse>().await {
                if manifest.protocol == "bsb-mesh/v1" {
                    let net_ok = expected_net_id
                        .map(|exp| manifest.network_id == exp)
                        .unwrap_or(true);
                    if net_ok && !manifest.site_footprints.is_empty() {
                        return Some(NetworkFootprintProbe {
                            source: ProbeSource::LiveManifest {
                                peer: peer.to_string(),
                            },
                            pinned_sites: pinned_sites.clone(),
                            site_footprints: manifest.site_footprints,
                            global_events: manifest.global_events,
                            probed_peers: vec![peer.to_string()],
                        });
                    }
                }
            }
        }
    }

    // 2. Legacy v8 peer fallback: `/fed/v1/info` + `/api/overview?service=...` + `/fed/v1/reconcile?scope=...`.
    let info_url = format!("{peer}/fed/v1/info");
    let info_resp = client.get(&info_url).send().await.ok()?;
    if !info_resp.status().is_success() {
        return None;
    }
    let info: FedInfoResponse = info_resp.json().await.ok()?;
    if info.protocol != "bsb-mesh/v1" {
        return None;
    }
    if let Some(exp) = expected_net_id {
        if !info.network_id.is_empty() && info.network_id != exp {
            return None;
        }
    }

    let mut site_footprints = BTreeMap::new();
    let sites_to_probe: Vec<String> = if !info.enabled_services.is_empty() {
        info.enabled_services.clone()
    } else {
        vec![crate::sites::DEFAULT_SITE.to_string()]
    };

    for svc in &sites_to_probe {
        let mut fp = SiteGenesisFootprint::default();
        let ov_url = format!("{peer}/api/overview?service={svc}");
        if let Ok(r) = client.get(&ov_url).send().await {
            if r.status().is_success() {
                if let Ok(v) = r.json::<serde_json::Value>().await {
                    let vis_segs = v["totals"]["segments"].as_u64().unwrap_or(0);
                    let contribs = v["totals"]["contributors"].as_u64().unwrap_or(0);
                    // `/api/overview` reports visible segments (~84% of all genesis rows on YouTube/BSB);
                    // adjust slightly upward when large to cover hidden genesis rows accurately.
                    fp.genesis_segments = if vis_segs >= 100_000 {
                        vis_segs.saturating_mul(118) / 100
                    } else {
                        vis_segs
                    };
                    fp.genesis_usernames = contribs;
                }
            }
        }
        fp.federated_events = fetch_scope_event_count(client, peer, svc).await.unwrap_or(0);
        site_footprints.insert(svc.clone(), fp);
    }

    let global_events = fetch_scope_event_count(client, peer, crate::sites::GLOBAL_SCOPE)
        .await
        .unwrap_or(0);

    Some(NetworkFootprintProbe {
        source: ProbeSource::LiveOverviewFallback {
            peer: peer.to_string(),
        },
        pinned_sites: pinned_sites.clone(),
        site_footprints,
        global_events,
        probed_peers: vec![peer.to_string()],
    })
}

async fn fetch_scope_event_count(client: &reqwest::Client, peer: &str, scope: &str) -> Option<u64> {
    let url = format!("{peer}/fed/v1/reconcile?scope={scope}");
    let resp = client.get(&url).send().await.ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let buckets: Vec<serde_json::Value> = resp.json().await.ok()?;
    let sum = buckets
        .iter()
        .filter_map(|b| b["count"].as_u64())
        .fold(0u64, |acc, n| acc.saturating_add(n));
    Some(sum)
}

/// Evaluate whether `host` can safely download, index, and run the selected sites from `probe`.
pub fn evaluate_preflight(
    host: &HostSpecs,
    probe: &NetworkFootprintProbe,
    selected_services: &[String],
    is_anchor_or_seed: bool,
    hdd_covering_index: bool,
    segment_cache_mb: usize,
) -> PreflightReport {
    evaluate_preflight_with_locale(
        host,
        probe,
        selected_services,
        is_anchor_or_seed,
        hdd_covering_index,
        segment_cache_mb,
        active_locale(),
    )
}

/// Evaluate whether `host` can safely download, index, and run the selected sites from `probe`,
/// producing human-readable reasons/warnings/recommendations in `locale`.
pub fn evaluate_preflight_with_locale(
    host: &HostSpecs,
    probe: &NetworkFootprintProbe,
    selected_services: &[String],
    is_anchor_or_seed: bool,
    hdd_covering_index: bool,
    segment_cache_mb: usize,
    locale: Locale,
) -> PreflightReport {
    let mut eff_set: BTreeSet<String> = BTreeSet::new();
    if is_anchor_or_seed {
        for s in crate::sites::BUILTIN_SITES {
            eff_set.insert(s.name.to_string());
        }
    } else {
        for raw in selected_services {
            if raw.trim().eq_ignore_ascii_case("all") {
                for s in crate::sites::BUILTIN_SITES {
                    eff_set.insert(s.name.to_string());
                }
            } else if let Some(site) = crate::sites::lookup_site(raw.trim()) {
                eff_set.insert(site.name.to_string());
            }
        }
        if eff_set.is_empty() {
            eff_set.insert(crate::sites::DEFAULT_SITE.to_string());
        }
    }
    let effective_services: Vec<String> = crate::sites::BUILTIN_SITES
        .iter()
        .filter(|s| eff_set.contains(s.name))
        .map(|s| s.name.to_string())
        .collect();

    let mut sites = Vec::with_capacity(effective_services.len());
    let mut total_wire_download_bytes = 0u64;
    let mut sum_steady_site_bytes = 0u64;
    let mut missing_steady_site_bytes = 0u64;
    let mut max_site_temp_peak = 0u64;
    let mut any_missing_genesis_site = false;
    let mut total_missing_segs = 0u64;
    let mut total_selected_segments = 0u64;

    for svc in &effective_services {
        let pinned = probe.pinned_sites.contains(svc);
        let already_imported = host.already_imported_sites.contains(svc);
        let fp = probe
            .site_footprints
            .get(svc)
            .cloned()
            .unwrap_or_else(|| {
                if pinned {
                    offline_baseline_for_site(svc)
                } else {
                    SiteGenesisFootprint::default()
                }
            });
        let aux_rows = fp
            .genesis_locks
            .saturating_add(fp.genesis_usernames)
            .saturating_add(fp.genesis_vips);
        let wire_genesis = if already_imported {
            0
        } else {
            fp.genesis_segments
                .saturating_mul(140)
                .saturating_add(aux_rows.saturating_mul(45))
        };
        let wire_download_bytes =
            wire_genesis.saturating_add(fp.federated_events.saturating_mul(1_800));
        let hdd_extra = if hdd_covering_index {
            fp.genesis_segments
                .saturating_add(fp.federated_events)
                .saturating_mul(105)
        } else {
            0
        };
        let steady_db_bytes = fp
            .genesis_segments
            .saturating_mul(680)
            .saturating_add(aux_rows.saturating_mul(220))
            .saturating_add(fp.federated_events.saturating_mul(5_200))
            .saturating_add(hdd_extra);
        let bootstrap_temp_peak_bytes = if already_imported || fp.genesis_segments == 0 {
            0
        } else {
            fp.genesis_segments.saturating_mul(490)
        };

        total_wire_download_bytes = total_wire_download_bytes.saturating_add(wire_download_bytes);
        sum_steady_site_bytes = sum_steady_site_bytes.saturating_add(steady_db_bytes);
        total_selected_segments = total_selected_segments
            .saturating_add(fp.genesis_segments)
            .saturating_add(fp.federated_events);

        if !already_imported {
            missing_steady_site_bytes =
                missing_steady_site_bytes.saturating_add(steady_db_bytes);
            max_site_temp_peak = max_site_temp_peak.max(bootstrap_temp_peak_bytes);
            if fp.genesis_segments > 0 {
                any_missing_genesis_site = true;
                total_missing_segs = total_missing_segs.saturating_add(fp.genesis_segments);
            }
        }

        sites.push(SiteEstimate {
            service: svc.clone(),
            pinned,
            already_imported,
            genesis_segments: fp.genesis_segments,
            genesis_aux_rows: aux_rows,
            federated_events: fp.federated_events,
            wire_download_bytes,
            steady_db_bytes,
            bootstrap_temp_peak_bytes,
        });
    }

    let base_global_bytes = 32 * MIB + probe.global_events.saturating_mul(5_200);
    let steady_total_db_bytes = base_global_bytes.saturating_add(sum_steady_site_bytes);
    let missing_steady_bytes = missing_steady_site_bytes.saturating_add(if host.existing_db_bytes == 0 {
        base_global_bytes
    } else {
        0
    });
    let existing_copy_peak = if host.existing_db_bytes > 0 && any_missing_genesis_site {
        host.existing_db_bytes
    } else {
        0
    };
    let safety_headroom_bytes = if total_missing_segs == 0 && steady_total_db_bytes < 64 * MIB {
        32 * MIB
    } else if total_missing_segs < 50_000 {
        (steady_total_db_bytes / 4).clamp(32 * MIB, 512 * MIB)
    } else {
        (steady_total_db_bytes / 8).max(512 * MIB)
    };
    let staging_peak = max_site_temp_peak.saturating_add(existing_copy_peak);
    let required_free_disk_bytes =
        missing_steady_bytes.saturating_add(staging_peak.max(safety_headroom_bytes));
    let peak_total_disk_during_install =
        host.existing_db_bytes.saturating_add(required_free_disk_bytes);

    let low_mem_profile = host.total_ram_bytes.is_some_and(|b| b <= 2048 * MIB);
    let cache_bytes = (segment_cache_mb as u64).saturating_mul(MIB);
    let steady_ram_bytes = (if low_mem_profile { 78 * MIB } else { 145 * MIB })
        .saturating_add(cache_bytes)
        .saturating_add((total_selected_segments / 1_000_000).saturating_mul(3 * MIB));
    // 850 MiB accommodates real 1 GiB Linux VPS hosts whose `/proc/meminfo` MemTotal is ~950-990 MiB.
    let min_required_total_ram_bytes = if total_selected_segments >= 5_000_000 {
        850 * MIB
    } else {
        384 * MIB
    }
    .saturating_add(cache_bytes);

    // Rough initial P2P download + index build duration range.
    let dl_fast_s = total_wire_download_bytes / (25 * MIB).max(1);
    let dl_slow_s = total_wire_download_bytes / (5 * MIB).max(1);
    let idx_rate_fast: u64 = if host.cpu_cores >= 4 && !low_mem_profile {
        45_000
    } else if host.cpu_cores >= 2 {
        28_000
    } else {
        16_000
    };
    let idx_rate_slow: u64 = (idx_rate_fast / 2).max(8_000);
    let idx_fast_s = total_missing_segs / idx_rate_fast.max(1);
    let idx_slow_s = total_missing_segs / idx_rate_slow.max(1);
    let estimated_bootstrap_secs_min = dl_fast_s.saturating_add(idx_fast_s);
    let estimated_bootstrap_secs_max = dl_slow_s.saturating_add(idx_slow_s).max(estimated_bootstrap_secs_min);

    let mut reasons = Vec::new();
    let mut warnings = Vec::new();

    if let Some(avail) = host.disk_avail_bytes {
        if avail < required_free_disk_bytes {
            let deficit = required_free_disk_bytes.saturating_sub(avail);
            let msg = match locale {
                Locale::En => format!(
                    "Insufficient free disk space: {} has only {} free; selected sites ([{}]) need {} steady-state and {} peak during initial P2P staging/sort (short by ~{})",
                    host.disk_mount_probe_path.display(),
                    format_bytes(avail),
                    effective_services.join(", "),
                    format_bytes(steady_total_db_bytes),
                    format_bytes(required_free_disk_bytes),
                    format_bytes(deficit),
                ),
                Locale::ZhCn => format!(
                    "目标磁盘剩余空间不足：{} 仅剩 {}，安装所选站点（[{}]）稳态需 {}、首次引导暂存与排序峰值需 {}（缺口约 {}）",
                    host.disk_mount_probe_path.display(),
                    format_bytes(avail),
                    effective_services.join(", "),
                    format_bytes(steady_total_db_bytes),
                    format_bytes(required_free_disk_bytes),
                    format_bytes(deficit),
                ),
            };
            reasons.push(msg);
        } else if avail < required_free_disk_bytes.saturating_mul(120) / 100 {
            let msg = match locale {
                Locale::En => format!(
                    "Tight disk headroom: {} free is close to the {} initial bootstrap peak (consider freeing space or hosting fewer sites)",
                    format_bytes(avail),
                    format_bytes(required_free_disk_bytes),
                ),
                Locale::ZhCn => format!(
                    "磁盘余量较紧：当前剩余 {}，接近首次引导峰值需求 {}（建议清理空间或关闭不必要站点）",
                    format_bytes(avail),
                    format_bytes(required_free_disk_bytes),
                ),
            };
            warnings.push(msg);
        }
    } else {
        warnings.push(
            locale
                .pick(
                    "Unable to query free disk space on the target path; please verify storage manually",
                    "未能读取目标路径的剩余磁盘空间，请人工确认存储足够",
                )
                .to_string(),
        );
    }

    if let Some(tot_ram) = host.total_ram_bytes {
        if tot_ram < min_required_total_ram_bytes {
            let msg = match locale {
                Locale::En => format!(
                    "Insufficient host/container RAM: {} available total is below the {} safety floor for this configuration (estimated steady RSS ~{})",
                    format_bytes(tot_ram),
                    format_bytes(min_required_total_ram_bytes),
                    format_bytes(steady_ram_bytes),
                ),
                Locale::ZhCn => format!(
                    "物理/容器内存不足：当前可用总额 {}，低于所选配置的最低安全门槛 {}（稳态约占 {}）",
                    format_bytes(tot_ram),
                    format_bytes(min_required_total_ram_bytes),
                    format_bytes(steady_ram_bytes),
                ),
            };
            reasons.push(msg);
        } else if steady_ram_bytes > tot_ram.saturating_mul(85) / 100 {
            let msg = match locale {
                Locale::En => format!(
                    "Response cache too large: segment_cache_mb = {} MB pushes estimated steady RAM to {}, exceeding 85% of total RAM ({})",
                    segment_cache_mb,
                    format_bytes(steady_ram_bytes),
                    format_bytes(tot_ram),
                ),
                Locale::ZhCn => format!(
                    "内存缓存过大：segment_cache_mb = {} MB 使预计稳态内存达到 {}，超过总内存 {} 的 85%",
                    segment_cache_mb,
                    format_bytes(steady_ram_bytes),
                    format_bytes(tot_ram),
                ),
            };
            reasons.push(msg);
        }
    }

    if total_missing_segs >= 5_000_000 && (host.cpu_cores <= 1 || low_mem_profile) {
        let msg = match locale {
            Locale::En => format!(
                "Large cold bootstrap notice: ~{:.1}M pending segments on a {}-core{} host; initial P2P download & indexing will take ~{} — systemd background mode is strongly recommended so closing SSH will not interrupt it",
                total_missing_segs as f64 / 1_000_000.0,
                host.cpu_cores,
                host.total_ram_bytes
                    .map(|r| format!(" / {}", format_bytes(r)))
                    .unwrap_or_default(),
                format_duration_range_with_locale(
                    estimated_bootstrap_secs_min,
                    estimated_bootstrap_secs_max,
                    locale,
                ),
            ),
            Locale::ZhCn => format!(
                "大库冷引导提示：所选待引导站点含约 {:.1}M 条片段，当前主机为 {} 核{}，首次 P2P 下载与建索引预计耗时 {}，强烈建议走 systemd 后台模式避免断开 SSH",
                total_missing_segs as f64 / 1_000_000.0,
                host.cpu_cores,
                host.total_ram_bytes
                    .map(|r| format!(" / {}", format_bytes(r)))
                    .unwrap_or_default(),
                format_duration_range_with_locale(
                    estimated_bootstrap_secs_min,
                    estimated_bootstrap_secs_max,
                    locale,
                ),
            ),
        };
        warnings.push(msg);
    }

    if let ProbeSource::OfflineBaseline { note } = &probe.source {
        if !probe.pinned_sites.is_empty() {
            warnings.push(note.clone());
        }
    }

    let verdict = if !reasons.is_empty() {
        PreflightVerdict::Fail
    } else if !warnings.is_empty() {
        PreflightVerdict::Warn
    } else {
        PreflightVerdict::Pass
    };

    // Automatic single-site recommendation when multi-site selection fails on constrained hosts.
    let mut recommended_services = None;
    let mut recommendation = None;
    if verdict == PreflightVerdict::Fail && !is_anchor_or_seed && effective_services.len() > 1 {
        let bili_only = vec![crate::sites::DEFAULT_SITE.to_string()];
        let alt = evaluate_preflight_with_locale(host, probe, &bili_only, false, false, 0, locale);
        if alt.verdict != PreflightVerdict::Fail {
            recommended_services = Some(bili_only);
            recommendation = Some(match locale {
                Locale::En => format!(
                    "Recommendation: this host cannot fit all selected sites ([{}]), but can smoothly run a single-site Bilibili community node (~{} steady, ~{} peak). Use `--services Bilibili` (or uncheck YouTube in the TUI wizard).",
                    effective_services.join(", "),
                    format_bytes(alt.steady_total_db_bytes),
                    format_bytes(alt.required_free_disk_bytes),
                ),
                Locale::ZhCn => format!(
                    "推荐方案：本机资源不足以托管全站（[{}]），但可流畅运行单站 Bilibili 社区节点（稳态约 {}，首次峰值仅需 {}）。请改用 `--services Bilibili`（或在 TUI 向导中取消勾选 YouTube）。",
                    effective_services.join(", "),
                    format_bytes(alt.steady_total_db_bytes),
                    format_bytes(alt.required_free_disk_bytes),
                ),
            });
        }
    } else if verdict == PreflightVerdict::Fail && segment_cache_mb > 0 {
        let alt = evaluate_preflight_with_locale(
            host,
            probe,
            &effective_services,
            is_anchor_or_seed,
            hdd_covering_index,
            0,
            locale,
        );
        if alt.verdict != PreflightVerdict::Fail {
            recommended_services = Some(effective_services.clone());
            recommendation = Some(
                locale
                    .pick(
                        "Recommendation: lowering or disabling the in-memory segment cache (`--cache-mb 0`) brings RAM usage within host limits.",
                        "推荐方案：调低或关闭内存片段缓存（`--cache-mb 0`）后即可满足本机内存要求。",
                    )
                    .to_string(),
            );
        }
    }

    PreflightReport {
        verdict,
        host: host.clone(),
        probe: probe.clone(),
        effective_services,
        is_anchor_or_seed,
        hdd_covering_index,
        segment_cache_mb,
        sites,
        total_wire_download_bytes,
        steady_total_db_bytes,
        missing_steady_bytes,
        required_free_disk_bytes,
        peak_total_disk_during_install,
        steady_ram_bytes,
        min_required_total_ram_bytes,
        estimated_bootstrap_secs_min,
        estimated_bootstrap_secs_max,
        reasons,
        warnings,
        recommended_services,
        recommendation,
    }
}

/// Gate 2: Called inside `bootstrap_genesis_from_peers_sqlite_already_locked` right after
/// discovering peers' manifests and BEFORE copying the existing DB or downloading chunk 1.
pub fn check_sqlite_bootstrap_disk_headroom(
    cfg: &Config,
    missing_sites: &[(String, String)],
    discovered_footprints: &BTreeMap<String, SiteGenesisFootprint>,
    global_events: u64,
) -> Result<()> {
    if missing_sites.is_empty() || cfg.skip_preflight {
        return Ok(());
    }
    let data_dir = cfg
        .node
        .db_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let host = detect_host_specs(data_dir, &cfg.node.db_path);
    let selected: Vec<String> = missing_sites.iter().map(|(s, _)| s.clone()).collect();
    let pinned_sites: BTreeSet<String> = selected.iter().cloned().collect();
    let probe = NetworkFootprintProbe {
        source: ProbeSource::LiveManifest {
            peer: "bootstrap-peer".to_string(),
        },
        pinned_sites,
        site_footprints: discovered_footprints.clone(),
        global_events,
        probed_peers: Vec::new(),
    };
    let report = evaluate_preflight(
        &host,
        &probe,
        &selected,
        false,
        cfg.storage.hdd_covering_index,
        cfg.bsb_api.segment_cache_mb,
    );
    if report.verdict == PreflightVerdict::Fail {
        let mut msg = format!(
            "P2P genesis bootstrap preflight check FAILED before downloading any data:\n{}",
            report.reasons.join("\n")
        );
        if let Some(rec) = &report.recommendation {
            msg.push_str(&format!("\n{rec}"));
        }
        msg.push_str(
            "\n(Set `[node] enabled_services = [\"Bilibili\"]`, free disk space, or pass `--skip-preflight` / `BSB_SKIP_PREFLIGHT=1` to override.)",
        );
        bail!("{msg}");
    }
    Ok(())
}

impl PreflightReport {
    pub fn format_pretty(&self) -> String {
        self.format_pretty_with_locale(active_locale())
    }

    pub fn format_pretty_with_locale(&self, locale: Locale) -> String {
        let mut s = String::new();
        match locale {
            Locale::En => {
                let badge = match self.verdict {
                    PreflightVerdict::Pass => "[PASS] Host disk and RAM have plenty of headroom",
                    PreflightVerdict::Warn => "[WARN] Deployable with performance/headroom notices",
                    PreflightVerdict::Fail => {
                        "[FAIL] Insufficient host disk or RAM; blocked before downloading"
                    }
                };
                s.push_str("BSB-Mesh Pre-Join Network Footprint & Host Hardware Preflight\n");
                s.push_str("==============================================================\n");
                s.push_str(&format!("Verdict      : {badge}\n"));
                let src_desc = match &self.probe.source {
                    ProbeSource::LiveManifest { peer } => format!("live bootstrap peer ({peer})"),
                    ProbeSource::LiveOverviewFallback { peer } => {
                        format!("live legacy v8 peer fallback ({peer})")
                    }
                    ProbeSource::OfflineBaseline { note } => format!("offline baseline ({note})"),
                    ProbeSource::ReferenceProfile => {
                        "built-in mainnet reference profile (offline)".to_string()
                    }
                };
                s.push_str(&format!("Probe Source : {src_desc}\n"));
                s.push_str(&format!(
                    "Host Specs   : {} CPU cores | RAM {} (avail {}) | Disk {} free {} / {}\n",
                    self.host.cpu_cores,
                    self.host
                        .total_ram_bytes
                        .map(format_bytes)
                        .unwrap_or_else(|| "unknown".into()),
                    self.host
                        .avail_ram_bytes
                        .map(format_bytes)
                        .unwrap_or_else(|| "unknown".into()),
                    self.host.disk_mount_probe_path.display(),
                    self.host
                        .disk_avail_bytes
                        .map(format_bytes)
                        .unwrap_or_else(|| "unknown".into()),
                    self.host
                        .disk_total_bytes
                        .map(format_bytes)
                        .unwrap_or_else(|| "unknown".into()),
                ));
                s.push_str(&format!(
                    "Hosted Sites : [{}]{} | Cache {} MB | HDD covering index {}\n",
                    self.effective_services.join(", "),
                    if self.is_anchor_or_seed {
                        " (anchor all-sites)"
                    } else {
                        ""
                    },
                    self.segment_cache_mb,
                    if self.hdd_covering_index { "on" } else { "off" },
                ));
                for site in &self.sites {
                    let tag = if site.already_imported {
                        " [already imported]"
                    } else if !site.pinned {
                        " [no pinned genesis]"
                    } else {
                        ""
                    };
                    s.push_str(&format!(
                        "  - {:8}: {} genesis / {} federated | download ~{} | on-disk ~{}{tag}\n",
                        site.service,
                        site.genesis_segments,
                        site.federated_events,
                        format_bytes(site.wire_download_bytes),
                        format_bytes(site.steady_db_bytes),
                    ));
                }
                s.push_str(&format!(
                    "Total Est.   : download ~{} | steady disk ~{} | bootstrap peak free needed {} | steady RAM ~{}\n",
                    format_bytes(self.total_wire_download_bytes),
                    format_bytes(self.steady_total_db_bytes),
                    format_bytes(self.required_free_disk_bytes),
                    format_bytes(self.steady_ram_bytes),
                ));
                if self.estimated_bootstrap_secs_max > 0 {
                    s.push_str(&format!(
                        "Est. Time    : initial P2P download & indexing ~{}\n",
                        format_duration_range_with_locale(
                            self.estimated_bootstrap_secs_min,
                            self.estimated_bootstrap_secs_max,
                            locale,
                        ),
                    ));
                }
                for r in &self.reasons {
                    s.push_str(&format!("  [BLOCK] {r}\n"));
                }
                for w in &self.warnings {
                    s.push_str(&format!("  [WARN]  {w}\n"));
                }
                if let Some(rec) = &self.recommendation {
                    s.push_str(&format!("  [TIP]   {rec}\n"));
                }
            }
            Locale::ZhCn => {
                let badge = match self.verdict {
                    PreflightVerdict::Pass => "[PASS] 本机性能与空间充裕，可安全部署",
                    PreflightVerdict::Warn => "[WARN] 可以部署，但存在性能/空间注意点",
                    PreflightVerdict::Fail => "[FAIL] 本机磁盘或内存不足，已阻止盲目下载",
                };
                s.push_str("BSB-Mesh 入网前数据量预估与本机硬件评估\n");
                s.push_str("==============================================================\n");
                s.push_str(&format!("评估结论 : {badge}\n"));
                let src_desc = match &self.probe.source {
                    ProbeSource::LiveManifest { peer } => format!("实时探测引导节点 ({peer})"),
                    ProbeSource::LiveOverviewFallback { peer } => {
                        format!("实时探测旧版 v8 节点 ({peer})")
                    }
                    ProbeSource::OfflineBaseline { note } => format!("离线保守基线 ({note})"),
                    ProbeSource::ReferenceProfile => "标准主网参考模型（离线评估）".to_string(),
                };
                s.push_str(&format!("探测来源 : {src_desc}\n"));
                s.push_str(&format!(
                    "本机硬件 : {} 核 CPU | 内存 {}（可用 {}）| 磁盘 {} 可用 {} / {}\n",
                    self.host.cpu_cores,
                    self.host
                        .total_ram_bytes
                        .map(format_bytes)
                        .unwrap_or_else(|| "未知".into()),
                    self.host
                        .avail_ram_bytes
                        .map(format_bytes)
                        .unwrap_or_else(|| "未知".into()),
                    self.host.disk_mount_probe_path.display(),
                    self.host
                        .disk_avail_bytes
                        .map(format_bytes)
                        .unwrap_or_else(|| "未知".into()),
                    self.host
                        .disk_total_bytes
                        .map(format_bytes)
                        .unwrap_or_else(|| "未知".into()),
                ));
                s.push_str(&format!(
                    "托管站点 : [{}]{} | 缓存 {} MB | HDD 覆盖索引 {}\n",
                    self.effective_services.join(", "),
                    if self.is_anchor_or_seed {
                        "（锚点全站）"
                    } else {
                        ""
                    },
                    self.segment_cache_mb,
                    if self.hdd_covering_index { "开" } else { "关" },
                ));
                for site in &self.sites {
                    let tag = if site.already_imported {
                        " [本地已导入]"
                    } else if !site.pinned {
                        " [无创世快照]"
                    } else {
                        ""
                    };
                    s.push_str(&format!(
                        "  - {:8}: 创世 {} 条 / 增量 {} 条 | 下载约 {} | 落盘约 {}{tag}\n",
                        site.service,
                        site.genesis_segments,
                        site.federated_events,
                        format_bytes(site.wire_download_bytes),
                        format_bytes(site.steady_db_bytes),
                    ));
                }
                s.push_str(&format!(
                    "合计预估 : 下载流量约 {} | 稳态占盘约 {} | 首次引导峰值需可用空间 {} | 稳态内存约 {}\n",
                    format_bytes(self.total_wire_download_bytes),
                    format_bytes(self.steady_total_db_bytes),
                    format_bytes(self.required_free_disk_bytes),
                    format_bytes(self.steady_ram_bytes),
                ));
                if self.estimated_bootstrap_secs_max > 0 {
                    s.push_str(&format!(
                        "预计耗时 : 首次 P2P 拉取与索引构建约 {}\n",
                        format_duration_range_with_locale(
                            self.estimated_bootstrap_secs_min,
                            self.estimated_bootstrap_secs_max,
                            locale,
                        ),
                    ));
                }
                for r in &self.reasons {
                    s.push_str(&format!("  [阻止] {r}\n"));
                }
                for w in &self.warnings {
                    s.push_str(&format!("  [提示] {w}\n"));
                }
                if let Some(rec) = &self.recommendation {
                    s.push_str(&format!("  [建议] {rec}\n"));
                }
            }
        }
        s
    }
}

pub fn format_bytes(b: u64) -> String {
    if b >= GIB {
        format!("{:.2} GiB", b as f64 / GIB as f64)
    } else if b >= MIB {
        format!("{:.1} MiB", b as f64 / MIB as f64)
    } else if b >= 1024 {
        format!("{:.1} KiB", b as f64 / 1024.0)
    } else {
        format!("{b} B")
    }
}

pub fn format_duration_range(min_s: u64, max_s: u64) -> String {
    format_duration_range_with_locale(min_s, max_s, active_locale())
}

pub fn format_duration_range_with_locale(min_s: u64, max_s: u64, locale: Locale) -> String {
    let fmt = |sec: u64| -> String {
        match locale {
            Locale::En => {
                if sec < 60 {
                    format!("{}s", sec.max(1))
                } else if sec < 3600 {
                    format!("{} min", (sec + 30) / 60)
                } else {
                    format!("{:.1} hr", sec as f64 / 3600.0)
                }
            }
            Locale::ZhCn => {
                if sec < 60 {
                    format!("{} 秒", sec.max(1))
                } else if sec < 3600 {
                    format!("{} 分钟", (sec + 30) / 60)
                } else {
                    format!("{:.1} 小时", sec as f64 / 3600.0)
                }
            }
        }
    };
    if fmt(min_s) == fmt(max_s) {
        fmt(max_s)
    } else {
        format!("{} ~ {}", fmt(min_s), fmt(max_s))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_full_probe() -> NetworkFootprintProbe {
        let mut pinned_sites = BTreeSet::new();
        pinned_sites.insert("Bilibili".to_string());
        pinned_sites.insert("YouTube".to_string());
        let mut site_footprints = BTreeMap::new();
        site_footprints.insert(
            "Bilibili".to_string(),
            SiteGenesisFootprint {
                genesis_segments: 480_801,
                genesis_locks: 1_200,
                genesis_vips: 40,
                genesis_usernames: 28_000,
                federated_events: 1_000,
            },
        );
        site_footprints.insert(
            "YouTube".to_string(),
            SiteGenesisFootprint {
                genesis_segments: 22_708_581,
                genesis_locks: 192_000,
                genesis_vips: 132,
                genesis_usernames: 363_000,
                federated_events: 2_000,
            },
        );
        NetworkFootprintProbe {
            source: ProbeSource::LiveManifest {
                peer: "https://anchor1.example.com".to_string(),
            },
            pinned_sites,
            site_footprints,
            global_events: 500,
            probed_peers: vec!["https://anchor1.example.com".to_string()],
        }
    }

    #[test]
    fn detect_host_specs_works_for_nonexistent_nested_dir() {
        let nested = std::env::temp_dir().join("bsb_mesh_preflight_nonexistent_a/b/c");
        let db = nested.join("bsb-mesh.db");
        let specs = detect_host_specs(&nested, &db);
        assert!(specs.cpu_cores >= 1);
        assert!(specs.total_ram_bytes.unwrap_or(0) > 0);
        assert!(specs.disk_avail_bytes.unwrap_or(0) > 0);
        assert_eq!(specs.existing_db_bytes, 0);
        assert!(specs.already_imported_sites.is_empty());
    }

    #[test]
    fn preflight_1c1g_15gib_passes_bilibili_and_blocks_full_multisite_with_recommendation() {
        let probe = sample_full_probe();
        let host = HostSpecs {
            cpu_cores: 1,
            total_ram_bytes: Some(960 * MIB),
            avail_ram_bytes: Some(720 * MIB),
            disk_mount_probe_path: PathBuf::from("/var/lib"),
            disk_total_bytes: Some(20 * GIB),
            disk_avail_bytes: Some(15 * GIB),
            existing_db_bytes: 0,
            already_imported_sites: BTreeSet::new(),
        };

        // Single-site Bilibili passes comfortably (< 1.2 GiB peak required vs 15 GiB free).
        let bili = evaluate_preflight(&host, &probe, &["Bilibili".into()], false, false, 0);
        assert_eq!(bili.verdict, PreflightVerdict::Pass);
        assert!(bili.required_free_disk_bytes < 1200 * MIB);

        // Dual-site Bilibili + YouTube (~14.9 GiB steady, ~25 GiB bootstrap peak) fails early and recommends Bilibili!
        let full = evaluate_preflight(
            &host,
            &probe,
            &["Bilibili".into(), "YouTube".into()],
            false,
            false,
            0,
        );
        assert_eq!(full.verdict, PreflightVerdict::Fail);
        assert!(full.required_free_disk_bytes > 20 * GIB);
        assert_eq!(
            full.recommended_services.as_deref(),
            Some(&["Bilibili".to_string()][..])
        );
        assert!(full.recommendation.as_deref().unwrap_or("").contains("--services Bilibili"));
    }

    #[test]
    fn preflight_does_not_double_count_already_imported_sites() {
        let probe = sample_full_probe();
        let mut imported = BTreeSet::new();
        imported.insert("Bilibili".to_string());
        imported.insert("YouTube".to_string());
        let host = HostSpecs {
            cpu_cores: 2,
            total_ram_bytes: Some(2048 * MIB),
            avail_ram_bytes: Some(1500 * MIB),
            disk_mount_probe_path: PathBuf::from("/var/lib"),
            disk_total_bytes: Some(25 * GIB),
            disk_avail_bytes: Some(10 * GIB),
            existing_db_bytes: 14 * GIB,
            already_imported_sites: imported,
        };
        let rep = evaluate_preflight(
            &host,
            &probe,
            &["Bilibili".into(), "YouTube".into()],
            false,
            false,
            32,
        );
        assert_eq!(rep.verdict, PreflightVerdict::Pass);
        assert!(rep.required_free_disk_bytes < 4 * GIB);
    }

    #[test]
    fn preflight_blocks_tiny_ram_host() {
        let probe = sample_full_probe();
        let host = HostSpecs {
            cpu_cores: 1,
            total_ram_bytes: Some(256 * MIB),
            avail_ram_bytes: Some(180 * MIB),
            disk_mount_probe_path: PathBuf::from("/var/lib"),
            disk_total_bytes: Some(50 * GIB),
            disk_avail_bytes: Some(40 * GIB),
            existing_db_bytes: 0,
            already_imported_sites: BTreeSet::new(),
        };
        let rep_zh = evaluate_preflight_with_locale(
            &host,
            &probe,
            &["Bilibili".into()],
            false,
            false,
            0,
            Locale::ZhCn,
        );
        assert_eq!(rep_zh.verdict, PreflightVerdict::Fail);
        assert!(rep_zh.reasons.iter().any(|r| r.contains("内存不足")));
        assert!(rep_zh
            .format_pretty_with_locale(Locale::ZhCn)
            .contains("BSB-Mesh 入网前数据量预估"));

        let rep_en = evaluate_preflight_with_locale(
            &host,
            &probe,
            &["Bilibili".into()],
            false,
            false,
            0,
            Locale::En,
        );
        assert_eq!(rep_en.verdict, PreflightVerdict::Fail);
        assert!(rep_en
            .reasons
            .iter()
            .any(|r| r.contains("Insufficient host/container RAM")));
        assert!(rep_en
            .format_pretty_with_locale(Locale::En)
            .contains("BSB-Mesh Pre-Join Network Footprint"));
    }
}
