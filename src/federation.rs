use crate::db::{
    node_census as db_census, profiles as db_profiles,
    repo::{self, VoteParent},
    stats as db_stats, IngestSource,
};
use crate::protocol::{
    sign_node_ping_challenge, unix_ms_to_cst_date, verify_node_bridge_bind,
    verify_node_ping_challenge, EventKind, EventOrigin, NodeCensusEntry, NodeHeartbeatProof,
    NodeReachability, ReconcileBucket, SignedDisplayProfile, SignedEvent, SignedNodeCensusRollup,
    SignedStatsRollup, TrustAction, TrustAttestPayload, TrustSubjectType,
    NODE_CENSUS_FORMAT_VERSION,
};
use crate::state::{is_allowed_peer_url, normalize_peer_url, AppState};
use anyhow::Result;
use rand::{rngs::OsRng, RngCore};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::atomic::Ordering;
use std::time::Duration;
use tracing::{debug, info, warn};

const MAX_RECONCILE_DEPTH: usize = 4;
const MAX_RECONCILE_REQUESTS: usize = 64;
const LEAF_PULL_THRESHOLD: u32 = 128;
const MAX_FAST_SYNC_PAGES: usize = 8;
const MAX_ROLLUP_SYNC_PAGES: usize = 8;
const ROLLUP_RESCAN_MIN_GAP_MS: u64 = 30 * 60 * 1000;
const ROLLUP_FULL_REREAD_MS: u64 = 24 * 3600 * 1000;
/// Shortest time between two complete readings of one peer's statements.
const STATEMENT_REREAD_MS: u64 = 3600 * 1000;
const MAX_OUTBOUND_JSON_BYTES: usize = 2 * 1024 * 1024; // 2 MB Gzip-bomb cap

pub(crate) async fn read_json_bounded<T: DeserializeOwned>(
    mut resp: reqwest::Response,
    max_bytes: usize,
) -> Result<T> {
    let mut buf = Vec::new();
    while let Some(chunk) = resp.chunk().await? {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            anyhow::bail!("remote peer response exceeded max size ({max_bytes} bytes)");
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(serde_json::from_slice(&buf)?)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FedInfoResponse {
    pub protocol: String,
    pub node_pubkey: String,
    pub bridge_pubkey: String,
    pub genesis_hash: String,
    /// Identifies the network definition (genesis data, genesis keys, starting anchor nodes, rules) the node
    /// works under. Empty when the node runs a version from before network definitions.
    #[serde(default)]
    pub network_id: String,
    pub event_count: u64,
    pub latest_seq: u64,
    pub known_peers: Vec<String>,
    /// All sites compiled into this node's binary registry.
    #[serde(default)]
    pub supported_services: Vec<String>,
    /// Sites effectively hosted by this node (all built-in sites for anchors & promoting nodes).
    #[serde(default)]
    pub enabled_services: Vec<String>,
    /// 64-hex XOR root of the `"global"` logical scope (council + trust + governance).
    #[serde(default)]
    pub global_root_xor: String,
    /// Per-site 64-hex XOR roots (`site -> root_xor`) for each hosted site.
    #[serde(default)]
    pub site_roots_xor: BTreeMap<String, String>,
}

/// Wire response for `GET /fed/v1/info` (and `?challenge=<hex>`), extending `FedInfoResponse` with
/// flat presence metadata and optional hybrid-signed liveness + bridge-binding proof.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FedInfoWithPresence {
    #[serde(flatten)]
    pub info: FedInfoResponse,
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub suite: u8,
    #[serde(default)]
    pub established: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_pubkey_b64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bridge_pubkey_b64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bridge_bind_sig: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub challenge_sig: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FedNodeChallengeResponse {
    pub challenge_token: String,
    pub expires_in_secs: u64,
    pub network_id: String,
    pub genesis_hash: String,
    pub required_pow_bits: u32,
    pub is_anchor: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FedNodeCensusPage {
    pub nodes_root_hash: String,
    pub rollups: Vec<SignedNodeCensusRollup>,
    #[serde(default)]
    pub last_seq: u64,
    #[serde(default)]
    pub latest_seq: u64,
    #[serde(default)]
    pub has_more: bool,
    #[serde(default)]
    pub anchors_digest: String,
    #[serde(default)]
    pub snapshot_atomic: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FedProfilesPage {
    pub profiles_root_hash: String,
    pub profiles: Vec<SignedDisplayProfile>,
    #[serde(default)]
    pub last_seq: u64,
    #[serde(default)]
    pub latest_seq: u64,
    #[serde(default)]
    pub has_more: bool,
    #[serde(default)]
    pub trust_digest: String,
    #[serde(default)]
    pub snapshot_atomic: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FedEventsPage {
    pub events: Vec<SignedEvent>,
    pub last_seq: u64,
    /// More matching events exist beyond this page (pages are capped by bytes as well as count).
    #[serde(default)]
    pub has_more: bool,
    /// For `prefix` paging: pass this as `after_id` to get the next page (the last row the server
    /// looked at, whether or not it could be returned).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_after_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FedAnnounceRequest {
    pub node_pubkey: String,
    #[serde(default)]
    pub public_url: String,
    pub latest_seq: u64,
    #[serde(default)]
    pub event_ids: Vec<String>,
    #[serde(default)]
    pub timestamp_ms: u64,
    #[serde(default)]
    pub node_pubkey_b64: String,
    #[serde(default)]
    pub sig: String,
}

/// Freshness window for signed `/fed/v1/announce` messages (`±5 minutes`).
pub const FED_ANNOUNCE_MAX_SKEW_MS: u64 = 300_000;

fn fed_announce_hash(
    node_pubkey: &str,
    public_url: &str,
    latest_seq: u64,
    event_ids: &[String],
    timestamp_ms: u64,
) -> Result<[u8; 32], crate::protocol::ProtocolError> {
    let canon = crate::crypto::canonical_json(&serde_json::json!({
        "event_ids": event_ids,
        "latest_seq": latest_seq,
        "node_pubkey": node_pubkey,
        "public_url": public_url,
        "timestamp_ms": timestamp_ms,
    }))?;
    Ok(crate::crypto::sha256_bytes(canon.as_bytes()))
}

impl FedAnnounceRequest {
    pub fn build_and_sign(
        kp: &crate::crypto::NodeKeyPair,
        public_url: String,
        latest_seq: u64,
        event_ids: Vec<String>,
        timestamp_ms: u64,
    ) -> Result<Self, crate::protocol::ProtocolError> {
        let node_pubkey = kp.pubkey_hex();
        let hash32 = fed_announce_hash(
            &node_pubkey,
            &public_url,
            latest_seq,
            &event_ids,
            timestamp_ms,
        )?;
        let sig = kp.sign_domain(crate::crypto::DOMAIN_FED_ANNOUNCE_V1, &hash32)?;
        Ok(Self {
            node_pubkey,
            public_url,
            latest_seq,
            event_ids,
            timestamp_ms,
            node_pubkey_b64: kp.public_key_b64().to_string(),
            sig,
        })
    }

    pub fn verify_signature(&self, now_ms: u64) -> Result<(), crate::protocol::ProtocolError> {
        if self.event_ids.len() > 64 {
            return Err(crate::protocol::ProtocolError::InvalidPayload(
                "fed_announce".into(),
                "event_ids exceeds 64 entries".into(),
            ));
        }
        if self.node_pubkey_b64.is_empty() || self.sig.is_empty() || self.timestamp_ms == 0 {
            return Err(crate::protocol::ProtocolError::InvalidPayload(
                "fed_announce".into(),
                "missing signature or timestamp_ms".into(),
            ));
        }
        let skew = self.timestamp_ms.abs_diff(now_ms);
        if skew > FED_ANNOUNCE_MAX_SKEW_MS {
            return Err(crate::protocol::ProtocolError::InvalidPayload(
                "fed_announce".into(),
                format!("announce timestamp outside ±{}ms window", FED_ANNOUNCE_MAX_SKEW_MS),
            ));
        }
        let hash32 = fed_announce_hash(
            &self.node_pubkey,
            &self.public_url,
            self.latest_seq,
            &self.event_ids,
            self.timestamp_ms,
        )?;
        crate::crypto::verify_hybrid_signature(
            &self.node_pubkey_b64,
            &self.node_pubkey,
            crate::crypto::DOMAIN_FED_ANNOUNCE_V1,
            &hash32,
            &self.sig,
        )?;
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FedIngestResponse {
    pub accepted: usize,
    pub duplicates: usize,
    pub rejected: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub errors: Vec<String>,
    /// With `429`: after how many seconds the same will be taken again. Also in the body
    /// because a script in a browser does not get to see `Retry-After` of another site.
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub retry_after_secs: u64,
}

fn is_zero_u64(n: &u64) -> bool {
    *n == 0
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FedStatsRollupsPage {
    pub stats_root_hash: String,
    #[serde(default)]
    pub site_stats_roots: BTreeMap<String, String>,
    pub rollups: Vec<SignedStatsRollup>,
    /// `recv_seq` of the last rollup row covered by this page (cursor for the next request).
    #[serde(default)]
    pub last_seq: u64,
    /// Highest `recv_seq` the serving node has; lower than the caller's cursor means it was rebuilt.
    #[serde(default)]
    pub latest_seq: u64,
    #[serde(default)]
    pub has_more: bool,
    /// A fingerprint of who the serving node takes the anchor nodes to be. It only hands out
    /// reports of those, so when this changes, reports it skipped before may be on offer now.
    #[serde(default)]
    pub anchors_digest: String,
    #[serde(default)]
    pub snapshot_atomic: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FedRollupIngestResponse {
    pub accepted: usize,
    pub duplicates: usize,
    pub rejected: usize,
    pub equivocations: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub errors: Vec<String>,
}

/// Wire-level event page decoded per-entry so future unknown event kinds, origins, or newer
/// protocol versions never poison an entire sync page or stall a peer cursor.
#[derive(Debug, Deserialize)]
struct WireEventsPage {
    events: Vec<serde_json::Value>,
    last_seq: u64,
    #[serde(default)]
    has_more: bool,
    #[serde(default)]
    next_after_id: Option<String>,
}

#[derive(Debug)]
struct DecodedEventsPage {
    events: Vec<SignedEvent>,
    raw_count: usize,
    last_seq: u64,
    has_more: bool,
    last_id: Option<String>,
}

fn is_lower_hex_64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn decode_wire_events_page(raw: WireEventsPage) -> Result<DecodedEventsPage> {
    let raw_count = raw.events.len();
    let raw_tail_id = raw
        .events
        .last()
        .and_then(|v| v.get("event_id"))
        .and_then(|v| v.as_str())
        .filter(|s| is_lower_hex_64(s))
        .map(|s| s.to_string());

    // Pass 1: salvage any non-empty `pubkey` attached to an author's first record in the page
    // (`docs/SIGNATURES.md` §4), so skipping an unsupported future first record never strips
    // the key needed by a subsequent supported record from the same author.
    let mut carried_pubkeys: HashMap<String, String> = HashMap::new();
    for val in &raw.events {
        if let Some(obj) = val.as_object() {
            if let (Some(author), Some(pk)) = (
                obj.get("author").and_then(|v| v.as_str()),
                obj.get("pubkey").and_then(|v| v.as_str()),
            ) {
                if is_lower_hex_64(author) && !pk.is_empty() {
                    carried_pubkeys
                        .entry(author.to_string())
                        .or_insert_with(|| pk.to_string());
                }
            }
        }
    }

    // Pass 2: skip unsupported future protocol versions or unknown v2 kinds/origins; keep
    // legacy v < PROTOCOL_VERSION and malformed known records strict so Step 1 / wire checks hold.
    let mut events = Vec::with_capacity(raw_count);
    for val in raw.events {
        let Some(obj) = val.as_object() else {
            anyhow::bail!("event entry in page is not a JSON object");
        };
        let v_num = obj.get("v").and_then(|x| x.as_u64());
        let kind_s = obj.get("kind").and_then(|x| x.as_str());
        let origin_s = obj.get("origin").and_then(|x| x.as_str());

        let is_future_version = v_num.is_some_and(|v| v > crate::protocol::PROTOCOL_VERSION as u64);
        let is_unknown_current = v_num == Some(crate::protocol::PROTOCOL_VERSION as u64)
            && (kind_s.is_some_and(|k| {
                serde_json::from_value::<EventKind>(serde_json::Value::String(k.to_string())).is_err()
            }) || origin_s.is_some_and(|o| {
                serde_json::from_value::<EventOrigin>(serde_json::Value::String(o.to_string())).is_err()
            }));
        if is_future_version || is_unknown_current {
            debug!(
                "Skipping unsupported future event in peer page (v={:?}, kind={:?}, origin={:?})",
                v_num, kind_s, origin_s
            );
            continue;
        }
        let ev: SignedEvent = serde_json::from_value(val)?;
        events.push(ev);
    }

    // Pass 3: re-attach salvaged pubkey to the first kept record of an author if none of its
    // kept records carry one.
    let mut authors_with_pk: HashSet<String> = events
        .iter()
        .filter(|e| e.pubkey.is_some())
        .map(|e| e.author.clone())
        .collect();
    for ev in &mut events {
        if ev.pubkey.is_none() && !authors_with_pk.contains(&ev.author) {
            if let Some(pk) = carried_pubkeys.get(&ev.author) {
                ev.pubkey = Some(pk.clone());
                authors_with_pk.insert(ev.author.clone());
            }
        }
    }

    let last_id = raw
        .next_after_id
        .or(raw_tail_id)
        .or_else(|| events.last().map(|e| e.event_id.clone()));

    Ok(DecodedEventsPage {
        events,
        raw_count,
        last_seq: raw.last_seq,
        has_more: raw.has_more,
        last_id,
    })
}

/// Wire-level rollup page decoded per-entry so unsupported rollup versions (`v != 3`) with
/// incompatible schemas are skipped cleanly without stalling sync or dropping salvaged pubkeys.
#[derive(Debug, Deserialize)]
struct WireStatsRollupsPage {
    stats_root_hash: String,
    rollups: Vec<serde_json::Value>,
    #[serde(default)]
    last_seq: u64,
    #[serde(default)]
    latest_seq: u64,
    #[serde(default)]
    has_more: bool,
    #[serde(default)]
    anchors_digest: String,
    #[serde(default)]
    snapshot_atomic: bool,
}

#[derive(Debug)]
struct DecodedRollupsPage {
    stats_root_hash: String,
    rollups: Vec<SignedStatsRollup>,
    last_seq: u64,
    latest_seq: u64,
    has_more: bool,
    anchors_digest: String,
    snapshot_atomic: bool,
}

fn decode_wire_rollups_page(raw: WireStatsRollupsPage) -> Result<DecodedRollupsPage> {
    let mut carried_pubkeys: HashMap<String, String> = HashMap::new();
    for val in &raw.rollups {
        if let Some(obj) = val.as_object() {
            if let (Some(node_pk), Some(pk)) = (
                obj.get("node_pubkey").and_then(|v| v.as_str()),
                obj.get("pubkey").and_then(|v| v.as_str()),
            ) {
                if is_lower_hex_64(node_pk) && !pk.is_empty() {
                    carried_pubkeys
                        .entry(node_pk.to_string())
                        .or_insert_with(|| pk.to_string());
                }
            }
        }
    }

    let mut rollups = Vec::with_capacity(raw.rollups.len());
    for val in raw.rollups {
        let Some(obj) = val.as_object() else {
            anyhow::bail!("rollup entry in page is not a JSON object");
        };
        if let Some(v_num) = obj.get("v").and_then(|x| x.as_u64()) {
            if v_num != crate::protocol::ROLLUP_FORMAT_VERSION as u64 {
                debug!("Skipping unsupported stats rollup version v={v_num} in peer page");
                continue;
            }
        }
        let r: SignedStatsRollup = serde_json::from_value(val)?;
        rollups.push(r);
    }

    let mut authors_with_pk: HashSet<String> = rollups
        .iter()
        .filter(|r| r.pubkey.is_some())
        .map(|r| r.node_pubkey.clone())
        .collect();
    for r in &mut rollups {
        if r.pubkey.is_none() && !authors_with_pk.contains(&r.node_pubkey) {
            if let Some(pk) = carried_pubkeys.get(&r.node_pubkey) {
                r.pubkey = Some(pk.clone());
                authors_with_pk.insert(r.node_pubkey.clone());
            }
        }
    }

    Ok(DecodedRollupsPage {
        stats_root_hash: raw.stats_root_hash,
        rollups,
        last_seq: raw.last_seq,
        latest_seq: raw.latest_seq,
        has_more: raw.has_more,
        anchors_digest: raw.anchors_digest,
        snapshot_atomic: raw.snapshot_atomic,
    })
}

#[derive(Debug, Deserialize)]
struct WireNodeCensusPage {
    nodes_root_hash: String,
    rollups: Vec<serde_json::Value>,
    #[serde(default)]
    last_seq: u64,
    #[serde(default)]
    latest_seq: u64,
    #[serde(default)]
    has_more: bool,
    #[serde(default)]
    anchors_digest: String,
    #[serde(default)]
    snapshot_atomic: bool,
}

#[derive(Debug)]
struct DecodedNodeCensusPage {
    nodes_root_hash: String,
    rollups: Vec<SignedNodeCensusRollup>,
    last_seq: u64,
    latest_seq: u64,
    has_more: bool,
    anchors_digest: String,
    snapshot_atomic: bool,
}

fn decode_wire_node_census_page(raw: WireNodeCensusPage) -> Result<DecodedNodeCensusPage> {
    let mut carried_pubkeys: HashMap<String, String> = HashMap::new();
    for val in &raw.rollups {
        if let Some(obj) = val.as_object() {
            if let (Some(anchor_pk), Some(pk)) = (
                obj.get("anchor_pubkey").and_then(|v| v.as_str()),
                obj.get("pubkey").and_then(|v| v.as_str()),
            ) {
                if is_lower_hex_64(anchor_pk) && !pk.is_empty() {
                    carried_pubkeys
                        .entry(anchor_pk.to_string())
                        .or_insert_with(|| pk.to_string());
                }
            }
        }
    }

    let mut rollups = Vec::with_capacity(raw.rollups.len());
    for val in raw.rollups {
        let Some(obj) = val.as_object() else {
            anyhow::bail!("node census entry in page is not a JSON object");
        };
        if let Some(v_num) = obj.get("v").and_then(|x| x.as_u64()) {
            if v_num != NODE_CENSUS_FORMAT_VERSION as u64 {
                debug!("Skipping unsupported node census rollup version v={v_num} in peer page");
                continue;
            }
        }
        let r: SignedNodeCensusRollup = serde_json::from_value(val)?;
        rollups.push(r);
    }

    let mut authors_with_pk: HashSet<String> = rollups
        .iter()
        .filter(|r| r.pubkey.is_some())
        .map(|r| r.anchor_pubkey.clone())
        .collect();
    for r in &mut rollups {
        if r.pubkey.is_none() && !authors_with_pk.contains(&r.anchor_pubkey) {
            if let Some(pk) = carried_pubkeys.get(&r.anchor_pubkey) {
                r.pubkey = Some(pk.clone());
                authors_with_pk.insert(r.anchor_pubkey.clone());
            }
        }
    }

    Ok(DecodedNodeCensusPage {
        nodes_root_hash: raw.nodes_root_hash,
        rollups,
        last_seq: raw.last_seq,
        latest_seq: raw.latest_seq,
        has_more: raw.has_more,
        anchors_digest: raw.anchors_digest,
        snapshot_atomic: raw.snapshot_atomic,
    })
}

#[derive(Debug, Deserialize)]
struct WireProfilesPage {
    profiles_root_hash: String,
    profiles: Vec<serde_json::Value>,
    #[serde(default)]
    last_seq: u64,
    #[serde(default)]
    latest_seq: u64,
    #[serde(default)]
    has_more: bool,
    #[serde(default)]
    trust_digest: String,
    #[serde(default)]
    snapshot_atomic: bool,
}

#[derive(Debug, Default)]
pub struct DecodedProfileItems {
    pub profiles: Vec<SignedDisplayProfile>,
    pub skipped_future: usize,
    pub malformed: usize,
    pub errors: Vec<String>,
}

/// Per-entry decoder for `SignedDisplayProfile` batches (`GET /fed/v1/profiles` & `POST /fed/v1/profiles`).
/// Salvages attached `pubkey`s across all entries by `signer_pubkey`, skips unsupported future
/// versions (`v > DISPLAY_PROFILE_FORMAT_VERSION`) or unknown subject kinds, and isolates malformed
/// entries without dropping valid profiles in the same batch.
pub fn decode_wire_profile_items(raw_items: Vec<serde_json::Value>) -> DecodedProfileItems {
    let mut out = DecodedProfileItems::default();
    let mut carried_pubkeys: HashMap<String, String> = HashMap::new();
    for val in &raw_items {
        if let Some(obj) = val.as_object() {
            if let (Some(signer_pk), Some(pk)) = (
                obj.get("signer_pubkey").and_then(|v| v.as_str()),
                obj.get("pubkey").and_then(|v| v.as_str()),
            ) {
                if is_lower_hex_64(signer_pk) && !pk.is_empty() {
                    carried_pubkeys
                        .entry(signer_pk.to_string())
                        .or_insert_with(|| pk.to_string());
                }
            }
        }
    }

    out.profiles.reserve(raw_items.len());
    for (idx, val) in raw_items.into_iter().enumerate() {
        let Some(obj) = val.as_object() else {
            out.malformed += 1;
            out.errors
                .push(format!("profile[{idx}]: entry is not a JSON object"));
            continue;
        };
        let v_num = obj.get("v").and_then(|x| x.as_u64());
        let kind_s = obj.get("subject_kind").and_then(|x| x.as_str());
        let is_future_version =
            v_num.is_some_and(|v| v > crate::protocol::DISPLAY_PROFILE_FORMAT_VERSION as u64);
        let is_unknown_kind = v_num
            == Some(crate::protocol::DISPLAY_PROFILE_FORMAT_VERSION as u64)
            && kind_s.is_some_and(|k| {
                serde_json::from_value::<crate::protocol::ProfileSubjectKind>(
                    serde_json::Value::String(k.to_string()),
                )
                .is_err()
            });
        if is_future_version || is_unknown_kind {
            out.skipped_future += 1;
            out.errors.push(format!(
                "profile[{idx}]: unsupported display profile version={v_num:?} subject_kind={kind_s:?}"
            ));
            continue;
        }
        match serde_json::from_value::<SignedDisplayProfile>(val) {
            Ok(p) => out.profiles.push(p),
            Err(e) => {
                out.malformed += 1;
                out.errors
                    .push(format!("profile[{idx}]: malformed display profile ({e})"));
            }
        }
    }

    let mut signers_with_pk: HashSet<String> = out
        .profiles
        .iter()
        .filter(|p| p.pubkey.is_some())
        .map(|p| p.signer_pubkey.clone())
        .collect();
    for p in &mut out.profiles {
        if p.pubkey.is_none() && !signers_with_pk.contains(&p.signer_pubkey) {
            if let Some(pk) = carried_pubkeys.get(&p.signer_pubkey) {
                p.pubkey = Some(pk.clone());
                signers_with_pk.insert(p.signer_pubkey.clone());
            }
        }
    }

    out
}

pub fn spawn_background_loops(state: AppState) {
    // 0. Non-blocking startup warmups: build/persist deferred HDD prefix4 bitmaps and pre-warm
    //    `cached_total_stats_summary` so the first `/api/status*` probe after restart never stalls.
    {
        let st = state.clone();
        tokio::spawn(async move {
            st.db.warm_and_persist_prefix_bitmaps().await;
            crate::api::bsb::warm_total_stats_summary_caches(&st).await;
            if let Err(e) = st.db.keep_video_counts().await {
                warn!("could not keep the per-video counts for the next start: {e:#}");
            }
        });
    }

    // 1. Periodic async view counter flush + startup crash recovery for unsigned local rollups
    {
        let st = state.clone();
        let interval = Duration::from_secs(st.config.bsb_api.view_flush_interval_secs.max(5));
        tokio::spawn(async move {
            st.recover_unsigned_local_rollups().await;
            let mut ticker = tokio::time::interval(interval);
            ticker.tick().await;
            loop {
                ticker.tick().await;
                st.flush_view_buffer_periodic().await;
            }
        });
    }

    // 1a. Sign whatever the periodic flush left unsigned (signing is spaced out per day)
    {
        let st = state.clone();
        let every = Duration::from_secs(st.config.stats.rollup_sign_interval_secs.max(30));
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(every);
            ticker.tick().await;
            loop {
                ticker.tick().await;
                st.recover_unsigned_local_rollups().await;
            }
        });
    }

    // 1a2. Anchor self-witnessing & crash recovery for unsigned local node census rollups
    if state.config.stats.enabled {
        let st = state.clone();
        let every = Duration::from_secs(st.config.stats.rollup_sign_interval_secs.clamp(5, 60));
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(1)).await;
            st.witness_self_if_anchor(true).await;
            st.recover_unsigned_local_node_census().await;
            let mut ticker = tokio::time::interval(every);
            ticker.tick().await;
            loop {
                ticker.tick().await;
                st.witness_self_if_anchor(false).await;
                st.recover_unsigned_local_node_census().await;
            }
        });
    }

    // 1b. The sweep on the clock: `expires_at` of attestations, and the anchor list's notice and
    //     grace periods (council.rs). Once a minute; more often only in a network whose notice
    //     period is itself a matter of seconds (test networks).
    {
        let st = state.clone();
        let notice = st.db.network.council_notice_secs;
        let every = if notice == 0 { 60 } else { (notice / 4).clamp(1, 60) };
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(every));
            let backfill_running = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            ticker.tick().await;
            loop {
                ticker.tick().await;
                match st.db.refresh_trust_expiry().await {
                    Ok(remat) if remat > 0 => {
                        info!("Trust rules and anchor list refreshed; rematerialized {} segments", remat)
                    }
                    Ok(_) => {}
                    // (Attestations stop expiring and the anchor list stops moving while this fails.)
                    Err(e) => warn!("the sweep on the clock failed: {e:#}"),
                }
                let missing = st.db.missing_genesis_sites_for_hosted();
                if !missing.is_empty()
                    && st.config.federation.enabled
                    && !st.config.federation.pinned_peers.is_empty()
                    && !backfill_running.swap(true, Ordering::AcqRel)
                {
                    let st_bg = st.clone();
                    let flag = backfill_running.clone();
                    tokio::spawn(async move {
                        let sites: Vec<String> = missing.iter().map(|(s, _)| s.clone()).collect();
                        info!("Starting automatic online P2P genesis backfill for newly hosted site(s): {sites:?}");
                        match st_bg
                            .db
                            .bootstrap_genesis_sites_online((*st_bg.config).clone(), missing)
                            .await
                        {
                            Ok(done) => {
                                info!("Completed online P2P genesis backfill: {done:?}");
                                sync_all_peers_fast(&st_bg).await;
                                reconcile_all_peers(&st_bg).await;
                            }
                            Err(e) => warn!("Online P2P genesis backfill failed (will retry): {e:#}"),
                        }
                        flag.store(false, Ordering::Release);
                    });
                }
            }
        });
    }

    // 1c. Periodic database maintenance: prune signed local draft rows older than 7 CST days and
    //     run non-blocking SQLite passive WAL checkpoint + `PRAGMA optimize`.
    {
        let st = state.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(60)).await;
            let mut ticker = tokio::time::interval(Duration::from_secs(1800));
            loop {
                ticker.tick().await;
                match st.db.run_maintenance().await {
                    Ok(rep)
                        if rep.pruned_skip_drafts > 0
                            || rep.pruned_witness_drafts > 0
                            || rep.pruned_non_anchor_rollups > 0 =>
                    {
                        debug!(
                            "DB maintenance pruned {} skip draft(s), {} witness draft(s), and {} non-anchor rollup row(s)",
                            rep.pruned_skip_drafts,
                            rep.pruned_witness_drafts,
                            rep.pruned_non_anchor_rollups
                        );
                    }
                    Ok(_) => {}
                    Err(e) => warn!("DB maintenance failed: {e:#}"),
                }
                if let Err(e) = st.db.keep_video_counts().await {
                    warn!("could not keep the per-video counts for the next start: {e:#}");
                }
            }
        });
    }

    // 1c2. Indexes that came with an update (`LATE_INDEXES`) are built right after the start, next to
    //      everything else. That reads large tables once (some minutes on a slow disk); an SQLite
    //      node takes no submissions meanwhile. Whoever updates a node restarts it at a time that
    //      suits them, so there is nothing to wait for.
    {
        let st = state.clone();
        tokio::spawn(async move {
            let _ = st.db.missing_late_indexes().await;
            tokio::time::sleep(Duration::from_secs(10)).await;
            let mut ticker = tokio::time::interval(Duration::from_secs(600));
            loop {
                ticker.tick().await;
                let missing = match st.db.missing_late_indexes().await {
                    Ok(none) if none.is_empty() => return,
                    Ok(some) => some,
                    Err(e) => {
                        warn!("could not look for missing indexes: {e:#}");
                        continue;
                    }
                };
                for name in missing {
                    info!("Building the index {name}; this can take a while");
                    let started = std::time::Instant::now();
                    match st.db.build_late_index(&st.config, name).await {
                        Ok(()) => info!("Built the index {name} in {:.0}s", started.elapsed().as_secs_f64()),
                        Err(e) => warn!("could not build the index {name}: {e:#}"),
                    }
                }
                // (The next round sees what is there, notes it, and ends this loop if it is all.)
                let _ = st.db.missing_late_indexes().await;
            }
        });
    }

    // 1c3. The labels of the Bilibili covers stay in the system's file cache: they are read through
    //      at the start and then every ten seconds, which takes some milliseconds while they are
    //      there. A backup or the node's own maintenance can push them all out within a second; then
    //      the next round fetches them back. When that is slow, the disk has enough to do: the
    //      pause is twenty times as long as the round took, up to a minute.
    {
        let st = state.clone();
        tokio::spawn(async move {
            let (often, seldom) = (Duration::from_secs(10), Duration::from_secs(60));
            loop {
                let pause = match st.db.keep_labels_in_memory().await {
                    Ok(Some(took)) => {
                        let ms = took.as_millis().max(1) as u64;
                        st.metrics.labels_read_through_ms.store(ms, Ordering::Relaxed);
                        (took * 20).clamp(often, seldom)
                    }
                    Ok(None) => seldom,
                    Err(e) => {
                        warn!("could not read the video labels through: {e:#}");
                        seldom
                    }
                };
                tokio::time::sleep(pause).await;
            }
        });
    }

    // 1d. Proactive in-memory dashboard stats cache pre-warmer: warms standard dashboard views at
    //     startup and immediately whenever `stats_epoch` increments (or before TTL expiry) so
    //     human UI interactions hit pre-serialized RAM entries in <1 ms instead of cold DB scans.
    {
        let st = state.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(350)).await;
            let mut last_epoch = 0u64;
            let mut last_warm_at = std::time::Instant::now()
                .checked_sub(Duration::from_secs(300))
                .unwrap_or_else(std::time::Instant::now);
            let mut ticker = tokio::time::interval(Duration::from_millis(1200));
            loop {
                ticker.tick().await;
                let cur_epoch = st.db.stats_epoch.load(Ordering::Acquire);
                if cur_epoch != last_epoch || last_warm_at.elapsed() >= Duration::from_secs(45) {
                    crate::api::stats::warm_dashboard_caches_once(&st).await;
                    last_epoch = st.db.stats_epoch.load(Ordering::Acquire);
                    last_warm_at = std::time::Instant::now();
                }
            }
        });
    }

    // 2. An anchor node signs for its own bridge.
    if state.config.legacy_bridge.enabled {
        let st = state.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(2)).await;
            let mut ticker = tokio::time::interval(Duration::from_secs(3600));
            loop {
                ticker.tick().await;
                if let Err(e) = vouch_for_own_bridge(&st).await {
                    warn!("could not sign for this node's own bridge: {e}");
                }
            }
        });
    }

    // 2b. An anchor node's daily settlement (rule set 9): which keys are regular contributors.
    crate::settlement::spawn(state.clone());

    if !state.config.federation.enabled {
        return;
    }

    // 3. Fast-path incremental cursor sync loop
    {
        let st = state.clone();
        let interval = Duration::from_secs(st.config.federation.sync_interval_secs.max(2));
        tokio::spawn(async move {
            // Brief startup jitter
            tokio::time::sleep(Duration::from_millis(500)).await;
            loop {
                sync_all_peers_fast(&st).await;
                tokio::time::sleep(interval).await;
            }
        });
    }

    // 4. Slow-path 65,536-bucket prefix-split reconciliation loop (partition healing & offline catchup)
    {
        let st = state.clone();
        let interval = Duration::from_secs(st.config.federation.reconcile_interval_secs.max(10));
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(3)).await;
            loop {
                reconcile_all_peers(&st).await;
                tokio::time::sleep(interval).await;
            }
        });
    }

    // 4b. Signed statements (introductions, announcements, service addresses). Not part of the
    //     network's results, so this also runs on a node too old for the network's rules.
    {
        let st = state.clone();
        let interval = Duration::from_secs(st.config.stats.rollup_sync_interval_secs.max(5));
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(4)).await;
            loop {
                sync_all_peers_statements(&st).await;
                tokio::time::sleep(interval).await;
            }
        });
    }

    // 4c. Where clients can be sent: say where this node serves them, and look at the others.
    {
        let st = state.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(8)).await;
            loop {
                if let Err(e) = crate::discovery::publish_own_service(&st).await {
                    warn!("could not publish this node's service address: {e}");
                }
                if let Err(e) = crate::discovery::refresh(&st).await {
                    warn!("could not refresh the list of service addresses: {e}");
                }
                tokio::time::sleep(Duration::from_secs(crate::discovery::ROUND_SECS)).await;
            }
        });
    }

    // 5. Federated CRDT stats, node census & display profile sync loop
    if state.config.stats.enabled {
        let st = state.clone();
        let interval = Duration::from_secs(st.config.stats.rollup_sync_interval_secs.max(5));
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(4)).await;
            loop {
                sync_all_peers_stats_rollups(&st).await;
                sync_all_peers_node_census(&st).await;
                sync_all_peers_profiles(&st).await;
                tokio::time::sleep(interval).await;
            }
        });

        // 6. Active node presence witnessing (anchors probe peers; community nodes send signed heartbeats)
        let st2 = state.clone();
        let witness_interval =
            Duration::from_secs(st2.config.stats.rollup_sign_interval_secs.clamp(2, 300));
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(2)).await;
            loop {
                run_node_presence_round(&st2).await;
                tokio::time::sleep(witness_interval).await;
            }
        });
    }
}

/// If this node is an anchor node, make sure it and its bridge key have signed for each other, so
/// the votes of the node's own legacy users count as part of its unit. An explicit attestation
/// either of them already made about the other (for example `revoke`) is left alone.
pub async fn vouch_for_own_bridge(state: &AppState) -> anyhow::Result<bool> {
    let node_pk = state.node_kp.pubkey_hex();
    let bridge_pk = state.bridge_kp.pubkey_hex();
    if !state.db.current_trust().is_anchor(&node_pk) {
        return Ok(false);
    }
    // A unit needs both signatures: the node's for its bridge and the bridge's for its node.
    let mut signed = false;
    for (signer, subject, why) in [
        (state.node_kp.clone(), bridge_pk.clone(), "this node's own bridge"),
        (state.bridge_kp.clone(), node_pk.clone(), "the node this bridge belongs to"),
    ] {
        let (author, about) = (signer.pubkey_hex(), subject.clone());
        let latest: Option<(u64, TrustAction)> = state
            .db
            .reader
            .with_db(move |conn| repo::latest_pubkey_attestation(conn, &author, &about))
            .await?;
        if latest.is_some() {
            continue;
        }
        let now = state.now_ms();
        let bits = state.base_pow_bits(EventKind::TrustAttest);
        let ev = tokio::task::spawn_blocking(move || {
            let payload = serde_json::to_value(TrustAttestPayload {
                subject_type: TrustSubjectType::Pubkey,
                subject_id: subject,
                action: TrustAction::Trust,
                category: None,
                service: None,
                reason: why.to_string(),
                expires_at: None,
                subject_ids: Vec::new(),
            })?;
            Ok::<_, anyhow::Error>(SignedEvent::build_and_sign(
                &signer,
                EventOrigin::Native,
                EventKind::TrustAttest,
                payload,
                now,
                bits,
            )?)
        })
        .await??;
        let res = state.verify_and_ingest_batch(vec![ev], IngestSource::Local).await?;
        signed |= res.accepted > 0;
    }
    if signed {
        info!("This node is an anchor node: it and its bridge signed for each other");
    }
    Ok(signed)
}

/// Run `job` for every given peer concurrently, each bounded by the per-peer round timeout, so one
/// slow or stalling peer can no longer delay everybody else's sync.
///
/// `affects_health`: whether success/failure of this job feeds the peer's reachability backoff.
/// (A peer that cannot serve statistics must not be backed off for event sync.)
async fn run_for_peers<F, Fut>(
    state: &AppState,
    peers: Vec<String>,
    what: &'static str,
    affects_health: bool,
    job: F,
) where
    F: Fn(AppState, String) -> Fut,
    Fut: std::future::Future<Output = Result<usize>> + Send + 'static,
{
    let round = Duration::from_secs(state.config.federation.peer_round_timeout_secs.max(5));
    let mut set = tokio::task::JoinSet::new();
    for url in peers {
        let st = state.clone();
        let fut = job(state.clone(), url.clone());
        set.spawn(async move {
            match tokio::time::timeout(round, fut).await {
                Ok(Ok(n)) => {
                    if affects_health {
                        st.peers.mark_ok(&url);
                    }
                    if n > 0 {
                        debug!("{what} with {url}: {n} new");
                    }
                }
                Ok(Err(e)) => {
                    let fails = if affects_health { st.peers.mark_fail(&url) } else { 0 };
                    debug!("{what} failed for {url} (fail #{fails}): {e}");
                }
                Err(_) => {
                    let fails = if affects_health { st.peers.mark_fail(&url) } else { 0 };
                    debug!("{what} timed out for {url} (fail #{fails})");
                }
            }
        });
    }
    while set.join_next().await.is_some() {}
}

pub async fn sync_all_peers_fast(state: &AppState) {
    let _ = state.retry_due_deferred_future_events().await;
    let peers = state
        .peers
        .list_active_due(state.now_ms())
        .into_iter()
        .map(|p| p.url)
        .collect();
    run_for_peers(state, peers, "fast sync", true, |st, url| async move {
        sync_one_peer_fast(&st, &url).await
    })
    .await;
}

/// Peers we exchange data with: reachable, not quarantined, and on the same genesis snapshot.
fn data_peer_urls(state: &AppState) -> Vec<String> {
    data_peers_of(&state.peers, state.now_ms())
}

fn data_peers_of(peers: &crate::state::PeerRegistry, now_ms: u64) -> Vec<String> {
    peers
        .list_active_due(now_ms)
        .into_iter()
        // `node_pubkey` is set by the first successful `/fed/v1/info` exchange, which is also
        // where the genesis snapshot is compared.
        .filter(|p| !p.network_mismatch && p.node_pubkey.is_some())
        .map(|p| p.url)
        .collect()
}

/// Only provable misbehaviour counts against a peer: it relayed events whose hash or signature does
/// not verify. Events this node merely declined (ban, quota, proof-of-work level, clock, bridge
/// policy) say nothing about the peer and never stop the cursor.
fn penalize_if_invalid(state: &AppState, peer_url: &str, invalid: usize) {
    if invalid > 0 {
        let penalty = if invalid >= 10 { 3 } else { 2 };
        let bs = state.peers.penalize(peer_url, penalty);
        warn!(
            "Peer {} relayed {} events with a bad hash or signature (bad_score={})",
            peer_url, invalid, bs
        );
    }
}

/// A peer always has the public key of every record it stored (`docs/SIGNATURES.md` §4).
/// Serving records whose author's public key is missing from both the batch and our `keys` table
/// is a serving-rule violation (penalty 1).
fn penalize_if_unknown_key(state: &AppState, peer_url: &str, unknown_key: usize) {
    if unknown_key > 0 {
        let bs = state.peers.penalize(peer_url, 1);
        warn!(
            "Peer {} served {} record(s) without their author's public key (bad_score={})",
            peer_url, unknown_key, bs
        );
    }
}

#[derive(Debug, Default)]
struct PeerPullIngestOutcome {
    accepted: usize,
    duplicates: usize,
    invalid: usize,
    unknown_key: usize,
    /// Requests made to the peer for parents of votes (they count towards a round's budget).
    parent_requests: usize,
}

impl PeerPullIngestOutcome {
    fn add(&mut self, s: &crate::state::BatchVerifyStats) {
        self.accepted += s.accepted;
        self.duplicates += s.duplicates;
        self.invalid += s.invalid;
        self.unknown_key += s.unknown_key;
    }
}

/// Most ids asked for in one `GET /fed/v1/events?ids=...`.
const PARENT_FETCH_IDS: usize = 64;

/// `AppState::ingest_pulled` behind the door for unpinned peers (`AppState::sync_door`): what the
/// door lets through is verified and stored, and of the records it counted against the peer's
/// day, those that were stored are noted with the peer they came from.
async fn ingest_through_sync_door(
    state: &AppState,
    peer_url: &str,
    events: Vec<SignedEvent>,
) -> Result<(crate::state::BatchVerifyStats, Vec<SignedEvent>)> {
    let (events, counted, left) = state.sync_door(peer_url, events).await?;
    if left > 0 {
        debug!("Left {left} record(s) of unknown authors with {peer_url}: its day is used up");
    }
    if events.is_empty() {
        state.risk.sync_stored(peer_url, 0, left as u32, state.now_ms());
        return Ok((crate::state::BatchVerifyStats::default(), Vec::new()));
    }
    let (stats, parentless) = state.ingest_pulled(events).await?;
    // On the peer's account is what this node did not have: a record another peer brought in
    // the meantime is not.
    let stored: HashSet<&String> = stats.new_event_ids.iter().collect();
    let ids: Vec<String> = counted.into_iter().filter(|id| stored.contains(id)).collect();
    state.risk.sync_stored(peer_url, ids.len() as u32, left as u32, state.now_ms());
    if let Err(e) = state.db.note_event_sources(peer_url.to_string(), ids, state.now_ms()).await {
        warn!("Could not note where records came from: {e}");
    }
    Ok((stats, parentless))
}

/// Store a page of records pulled from `peer_url`, votes last (`AppState::ingest_pulled`). For
/// votes whose parent (`segment.submit` / `council.propose`) is not stored here, the peer is asked
/// for the parent by id, at most once per page and parent. Votes that still have none are left
/// out; those whose parent waits for this node's clock wait with it.
///
/// Leaving a vote out is NOT held against the peer and does not end the round. An honest node can
/// well hold a vote this node finds no parent for (see `ingest_pulled`), and blaming it made one
/// such record enough for honest nodes to quarantine each other. What a peer does answer for, a
/// wrong hash or signature in the votes or in the parents it sends, is still counted.
async fn ingest_peer_pulled_events(
    state: &AppState,
    peer_url: &str,
    events: Vec<SignedEvent>,
) -> Result<PeerPullIngestOutcome> {
    let mut outcome = PeerPullIngestOutcome::default();
    if events.is_empty() {
        return Ok(outcome);
    }
    let offered: HashSet<String> = events.iter().map(|e| e.event_id.clone()).collect();

    let (stats, parentless) = ingest_through_sync_door(state, peer_url, events).await?;
    outcome.add(&stats);
    let parentless = state.set_aside_with_parent(parentless);

    if !parentless.is_empty() {
        // What to ask for, and what may come back. A parent that was in this very page has just
        // been turned away: asking for it again would not change that.
        let mut wanted: BTreeMap<String, VoteParent> = BTreeMap::new();
        for ev in &parentless {
            let Ok(parsed) = ev.parse_and_validate_payload() else {
                continue;
            };
            let scope = SignedEvent::logical_scope_from_parsed(&parsed);
            if let Some(parent) = VoteParent::of(&parsed, scope) {
                if is_lower_hex_64(parent.id()) && !offered.contains(parent.id()) {
                    wanted.insert(parent.id().to_string(), parent);
                }
            }
        }
        let ids: Vec<String> = wanted.keys().cloned().collect();
        for chunk in ids.chunks(PARENT_FETCH_IDS) {
            outcome.parent_requests += 1;
            let url = format!("{peer_url}/fed/v1/events?ids={}", chunk.join(","));
            let resp = state.http.get(&url).send().await?.error_for_status()?;
            let wire: WireEventsPage = read_json_bounded(resp, MAX_OUTBOUND_JSON_BYTES).await?;
            let page = decode_wire_events_page(wire)?;
            let parents: Vec<SignedEvent> = page
                .events
                .into_iter()
                .filter(|pev| {
                    let Ok(parsed) = pev.parse_and_validate_payload() else {
                        return false;
                    };
                    let scope = SignedEvent::logical_scope_from_parsed(&parsed);
                    match (wanted.get(&pev.event_id), parsed) {
                        (
                            Some(VoteParent::Segment { scope: want, .. }),
                            crate::protocol::ParsedPayload::SegmentSubmit(_),
                        ) => *want == scope,
                        (
                            Some(VoteParent::Resolution { .. }),
                            crate::protocol::ParsedPayload::CouncilPropose(_),
                        ) => true,
                        _ => false,
                    }
                })
                .collect();
            if !parents.is_empty() {
                let (stats, _) = ingest_through_sync_door(state, peer_url, parents).await?;
                outcome.add(&stats);
            }
        }

        let left_out = if ids.is_empty() {
            parentless
        } else {
            let (stats, still_parentless) = ingest_through_sync_door(state, peer_url, parentless).await?;
            outcome.add(&stats);
            state.set_aside_with_parent(still_parentless)
        };
        if !left_out.is_empty() {
            debug!(
                "Left out {} vote(s) from {}: what they vote on is not known here",
                left_out.len(),
                peer_url
            );
        }
    }

    penalize_if_invalid(state, peer_url, outcome.invalid);
    penalize_if_unknown_key(state, peer_url, outcome.unknown_key);
    Ok(outcome)
}

/// Remember how far this peer's records were read.
///
/// A node whose software is too old for the network's rules turns away everything but council
/// records. All of that must still lie ahead of it once it is upgraded, so until then the stored
/// position stays where it was and progress is only kept in memory.
async fn save_sync_position(
    state: &AppState,
    peer_url: &str,
    node_pubkey: &str,
    cursor: u64,
) -> Result<()> {
    if !state.db.is_rules_version_supported() {
        state.peers.set_paused_cursor(peer_url, Some(cursor));
        return Ok(());
    }
    state
        .db
        .update_peer_cursor(
            peer_url.to_string(),
            node_pubkey.to_string(),
            cursor,
            0,
            state.peers.current_bad_score(peer_url),
        )
        .await
}

/// What the anchor list's rules need from a sync round with a peer (council.rs): that this node
/// has everything the peer had to offer, and, from a pinned peer, what that peer has decided
/// about the list. Failing to get the answer is not held against the peer; the node then simply
/// counts one answer less.
async fn council_round(state: &AppState, peer_url: &str, caught_up: bool, round_started_ms: u64) {
    let chain = &state.db.membership.chain;
    let now_ms = state.now_ms();
    if caught_up {
        // Stamped with the moment the round BEGAN: what the peer got hold of while the round
        // was running this node may not have pulled.
        chain.note_caught_up(peer_url, round_started_ms);
    }
    if state.db.network.council_notice_secs == 0 || !chain.is_pinned(peer_url) {
        return;
    }
    let url = format!("{peer_url}/fed/v1/council");
    let report: Result<crate::council::PeerReport> = async {
        let resp = state.http.get(&url).send().await?.error_for_status()?;
        read_json_bounded(resp, MAX_COUNCIL_ANSWER_BYTES).await
    }
    .await;
    match report {
        Ok(report) => {
            if !chain.note_report(peer_url, report, now_ms) {
                debug!("pinned peer {peer_url} gave an answer about the anchor list that no node could give; dropped");
                return;
            }
            // A node that is waiting for its pinned peers does not wait for the next sweep too.
            if !state.db.is_established() {
                if let Err(e) = state.db.refresh_trust_expiry().await {
                    warn!("could not bring the anchor list up to date: {e:#}");
                }
            }
        }
        Err(e) => debug!("no answer about the anchor list from pinned peer {peer_url}: {e}"),
    }
}

/// A pinned peer's answer about the anchor list is small (about 100 bytes per decided step).
const MAX_COUNCIL_ANSWER_BYTES: usize = 512 * 1024;

/// Compute the ordered intersection of locally hosted sites and a remote peer's advertised
/// `enabled_services`. When `remote_enabled` is empty (unseen peer or pre-v8 peer), returns
/// `local_enabled` so syncing remains backward compatible and converges without requiring a
/// prior handshake.
pub fn shared_enabled_services(local_enabled: &[String], remote_enabled: &[String]) -> Vec<String> {
    if remote_enabled.is_empty() {
        return local_enabled.to_vec();
    }
    let remote_set: HashSet<&str> = remote_enabled.iter().map(String::as_str).collect();
    local_enabled
        .iter()
        .filter(|s| remote_set.contains(s.as_str()))
        .cloned()
        .collect()
}

fn build_fast_sync_scopes(local_enabled: &[String], remote_enabled: &[String]) -> String {
    let mut scopes = Vec::with_capacity(local_enabled.len() + 1);
    scopes.push(crate::sites::GLOBAL_SCOPE.to_string());
    scopes.extend(shared_enabled_services(local_enabled, remote_enabled));
    scopes.join(",")
}

/// The scopes to ask a peer for right now: only the council's while this node's software is too
/// old for the network's rules (it would turn everything else away).
fn fast_sync_scopes_now(state: &AppState, remote_enabled: &[String]) -> String {
    if state.db.is_rules_version_supported() {
        build_fast_sync_scopes(&state.effective_enabled_services(), remote_enabled)
    } else {
        crate::sites::GLOBAL_SCOPE.to_string()
    }
}

pub async fn sync_one_peer_fast(state: &AppState, peer_url: &str) -> Result<usize> {
    // (For the anchor list's rules: when this round with the peer began.)
    let round_started_ms = state.now_ms();
    // 1. Fetch peer info for peer discovery, RTT measurement & genesis check (bounded to 2 MB)
    let t0 = std::time::Instant::now();
    let info_url = format!("{peer_url}/fed/v1/info");
    let info_resp = state.http.get(&info_url).send().await?.error_for_status()?;
    let info: FedInfoResponse = read_json_bounded(info_resp, MAX_OUTBOUND_JSON_BYTES).await?;
    let rtt_ms = t0.elapsed().as_millis() as u64;

    if info.node_pubkey == state.node_kp.pubkey_hex() {
        // (A pinned peer that is this node itself is not one of the peers it asks.)
        state.db.membership.chain.note_self(peer_url);
        return Ok(0);
    }

    if state.config.federation.enable_peer_discovery {
        let mut verified_candidates = 0usize;
        for discovered in info.known_peers.iter().take(32) {
            if verified_candidates >= 4 {
                break;
            }
            if let Some(norm_cand) = state.peers.can_accept_discovered(discovered) {
                verified_candidates += 1;
                if let Ok(permit) = state.announce_pull_sem.clone().try_acquire_owned() {
                    let st = state.clone();
                    tokio::spawn(async move {
                        let _permit = permit;
                        let _ = handshake_and_add_discovered_peer(&st, &norm_cand).await;
                    });
                }
            }
        }
    }
    state
        .peers
        .record_peer_services(peer_url, info.enabled_services.clone());

    // 2. Load persisted cursor; reset to 0 if remote rebuilt its DB (`latest_seq < cursor`)
    //    or rotated its `node_pubkey`.
    let purl = peer_url.to_string();
    let (stored_pk, mut cursor, _fails, _stored_bad) = state
        .db
        .reader
        .with_db(move |conn| repo::load_peer_cursor(conn, &purl))
        .await?;

    // Nodes of different networks (other genesis data, other genesis keys or starting anchor nodes, other
    // rules) would compute different results from the same records, so they do not exchange data.
    let network_mismatch = state.config.federation.require_same_network
        && info.network_id != state.db.network.network_id;
    state.peers.set_network_mismatch(peer_url, network_mismatch);
    if network_mismatch {
        debug!(
            "Peer {} is on a different network ({} vs ours {}); not syncing",
            peer_url, info.network_id, state.db.network.network_id
        );
        state.peers.record_handshake_telemetry(
            peer_url,
            info.node_pubkey,
            info.genesis_hash,
            info.event_count,
            info.latest_seq,
            cursor,
            rtt_ms,
        );
        return Ok(0);
    }

    if info.latest_seq < cursor || (!stored_pk.is_empty() && stored_pk != info.node_pubkey) {
        info!(
            "Peer {} sequence/pubkey reset detected (cursor={} -> remote latest_seq={}); resetting cursor to 0",
            peer_url, cursor, info.latest_seq
        );
        cursor = 0;
        state.peers.set_paused_cursor(peer_url, None);
    }
    if state.db.is_rules_version_supported() {
        state.peers.set_paused_cursor(peer_url, None);
    } else {
        cursor = cursor.max(state.peers.paused_cursor(peer_url));
    }

    if info.latest_seq <= cursor {
        state.peers.record_handshake_telemetry(
            peer_url,
            info.node_pubkey,
            info.genesis_hash,
            info.event_count,
            info.latest_seq,
            cursor,
            rtt_ms,
        );
        council_round(state, peer_url, true, round_started_ms).await;
        return Ok(0);
    }

    let mut scope_epoch = state.db.service_scope_epoch();
    let mut scopes_csv = fast_sync_scopes_now(state, &info.enabled_services);

    let mut total_accepted = 0usize;
    let mut round_fetched = 0usize;
    let mut round_useful = 0usize;
    for _ in 0..MAX_FAST_SYNC_PAGES {
        let url = format!(
            "{peer_url}/fed/v1/events?since_seq={cursor}&limit=500&scopes={scopes_csv}"
        );
        let resp = state.http.get(&url).send().await?.error_for_status()?;
        let wire: WireEventsPage = read_json_bounded(resp, MAX_OUTBOUND_JSON_BYTES).await?;
        let page = decode_wire_events_page(wire)?;

        let fetched_len = page.raw_count;
        round_fetched += fetched_len;
        if !page.events.is_empty() {
            let res = ingest_peer_pulled_events(state, peer_url, page.events).await?;
            total_accepted += res.accepted;
            round_useful += res.accepted + res.duplicates;
        }

        // Critical cursor-rewind guard: if ingesting this page expanded our hosted site scope
        // (e.g., an open council promotion resolution activated `promotion_notice`),
        // `evaluate_promotion_and_sync_scope` already reset `peer_cursors.last_seq = 0`.
        // Rewind local `cursor` to 0 and widen `scopes_csv` immediately instead of overwriting
        // the DB cursor with `next_cursor`!
        let cur_epoch = state.db.service_scope_epoch();
        if cur_epoch != scope_epoch {
            scope_epoch = cur_epoch;
            scopes_csv = fast_sync_scopes_now(state, &info.enabled_services);
            cursor = 0;
            save_sync_position(state, peer_url, &info.node_pubkey, 0).await?;
            continue;
        }

        // The cursor always moves past what was offered, whatever this node decided to keep, and
        // is saved after every page: if this round is cut short (per-peer time limit, shutdown),
        // the next one continues from here instead of downloading the same pages again.
        // Once the final page is reached (`reached_end`), also step over any trailing SQLite
        // AUTOINCREMENT / set-aside / unenabled-site sequence gap up to `info.latest_seq` (which
        // was committed before this pull started), so `lag_events` converges to 0 and
        // `council_round` sees `caught_up == true`.
        let reached_end = !(page.has_more || fetched_len >= 500);
        let next_cursor = if reached_end {
            page.last_seq.max(info.latest_seq)
        } else {
            page.last_seq
        };
        if next_cursor > cursor {
            cursor = next_cursor;
            save_sync_position(state, peer_url, &info.node_pubkey, cursor).await?;
        } else {
            break;
        }
        if reached_end {
            break;
        }
    }

    state.peers.record_handshake_telemetry(
        peer_url,
        info.node_pubkey,
        info.genesis_hash,
        info.event_count,
        info.latest_seq,
        cursor,
        rtt_ms,
    );
    council_round(state, peer_url, cursor >= info.latest_seq, round_started_ms).await;
    // Nothing in a whole page or more was of any use to this node. That is not an offence, but it
    // is not worth fetching every few seconds either: report it as a failed round so the ordinary
    // exponential backoff applies (the cursor has already moved on).
    if round_fetched >= 500 && round_useful == 0 {
        anyhow::bail!("peer served {round_fetched} events, none of which this node keeps");
    }
    Ok(total_accepted)
}

pub async fn reconcile_all_peers(state: &AppState) {
    let peers = data_peer_urls(state);
    run_for_peers(state, peers, "bucket-split reconcile", true, |st, url| async move {
        let n = reconcile_with_peer(&st, &url).await?;
        if n > 0 {
            info!("Bucket-split reconcile with {} healed {} missing events", url, n);
        }
        Ok(n)
    })
    .await;
}

fn is_valid_child_bucket_prefix(parent: &str, child: &str) -> bool {
    if parent.len() == 4 {
        return child == parent;
    }
    child.len() == parent.len() + 1
        && child.starts_with(parent)
        && child
            .as_bytes()
            .last()
            .map(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            .unwrap_or(false)
}

/// Adaptive 16-way BFS bucket-split set reconciliation against a remote peer.
/// Uses trailing 2-byte buckets (immune to leading-zero PoW collapse), strict remote bucket validation,
/// and paginated `after_id` leaf pulls bounded by `MAX_RECONCILE_REQUESTS`.
///
/// For v8 multi-site peers advertising `enabled_services` in `/fed/v1/info`, reconciles each
/// shared logical scope (`"global"` plus every site hosted by both sides) independently and skips
/// scopes whose root XOR already matches.
pub async fn reconcile_with_peer(state: &AppState, peer_url: &str) -> Result<usize> {
    // What an unpinned peer has beyond its day would be asked for and left with it again
    // (`[risk] sync_mode = "enforce"`): tomorrow, or once a pinned peer has it.
    if !state.peers.is_pinned(peer_url) && state.risk.sync_exhausted(peer_url, state.now_ms()) {
        return Ok(0);
    }
    let mut requests_used = 0usize;
    let mut total_accepted = 0usize;

    let info_url = format!("{peer_url}/fed/v1/info");
    let remote_info = match state.http.get(&info_url).send().await {
        Ok(resp) if resp.status().is_success() => {
            read_json_bounded::<FedInfoResponse>(resp, MAX_OUTBOUND_JSON_BYTES)
                .await
                .ok()
        }
        _ => None,
    };

    if let Some(info) = remote_info {
        if !info.enabled_services.is_empty() {
            state
                .peers
                .record_peer_services(peer_url, info.enabled_services.clone());
            let mut scopes: Vec<String> = vec![crate::sites::GLOBAL_SCOPE.to_string()];
            if state.db.is_rules_version_supported() {
                scopes.extend(shared_enabled_services(
                    &state.effective_enabled_services(),
                    &info.enabled_services,
                ));
            }

            for scope in scopes {
                if requests_used >= MAX_RECONCILE_REQUESTS {
                    break;
                }
                let local_root = state
                    .db
                    .reconcile_index
                    .read()
                    .unwrap()
                    .scope_summary(&scope)
                    .map(|s| s.2)
                    .unwrap_or_else(|| "0".repeat(64));
                let remote_root = if scope == crate::sites::GLOBAL_SCOPE {
                    (!info.global_root_xor.is_empty()).then_some(info.global_root_xor.as_str())
                } else {
                    info.site_roots_xor.get(&scope).map(String::as_str)
                };
                if remote_root == Some(local_root.as_str()) {
                    continue;
                }
                let (accepted, aborted) = reconcile_one_scope(
                    state,
                    peer_url,
                    Some(scope.as_str()),
                    &mut requests_used,
                )
                .await?;
                total_accepted += accepted;
                if aborted {
                    return Ok(total_accepted);
                }
            }
            return Ok(total_accepted);
        }
    }

    let scope = (!state.db.is_rules_version_supported()).then_some(crate::sites::GLOBAL_SCOPE);
    let (accepted, _) = reconcile_one_scope(state, peer_url, scope, &mut requests_used).await?;
    Ok(total_accepted + accepted)
}

async fn reconcile_one_scope(
    state: &AppState,
    peer_url: &str,
    scope: Option<&str>,
    requests_used: &mut usize,
) -> Result<(usize, bool)> {
    let scope_key = scope.unwrap_or("*");
    let resume_prefix = state.peers.reconcile_resume_prefix(peer_url, scope_key);
    let mut stack: Vec<String> = vec![String::new()];
    let mut total_accepted = 0usize;
    let mut hit_budget_at: Option<String> = None;

    while let Some(prefix) = stack.pop() {
        if *requests_used >= MAX_RECONCILE_REQUESTS {
            hit_budget_at = Some(prefix);
            break;
        }
        *requests_used += 1;

        let url = match scope {
            Some(sc) => format!("{peer_url}/fed/v1/reconcile?prefix={prefix}&scope={sc}"),
            None => format!("{peer_url}/fed/v1/reconcile?prefix={prefix}"),
        };
        let resp = state.http.get(&url).send().await?.error_for_status()?;
        let mut remote_buckets: Vec<ReconcileBucket> =
            read_json_bounded(resp, MAX_OUTBOUND_JSON_BYTES).await?;

        if remote_buckets.len() > 16 {
            let bs = state.peers.penalize(peer_url, 3);
            warn!(
                "Peer {} returned oversized reconcile bucket list (len={}, bad_score={})",
                peer_url,
                remote_buckets.len(),
                bs
            );
            return Ok((total_accepted, true));
        }
        remote_buckets.sort_by(|a, b| a.prefix.cmp(&b.prefix));

        let local_buckets = {
            let idx = state.db.reconcile_index.read().unwrap();
            match scope {
                Some(sc) => idx.query_children_scoped(Some(sc), &prefix)?,
                None => idx.query_children(&prefix)?,
            }
        };

        let mut seen_children = HashSet::new();
        let mut children_to_push: Vec<String> = Vec::new();
        for rb in remote_buckets {
            if !is_valid_child_bucket_prefix(&prefix, &rb.prefix)
                || !seen_children.insert(rb.prefix.clone())
            {
                let bs = state.peers.penalize(peer_url, 3);
                warn!(
                    "Peer {} returned invalid/duplicate bucket prefix '{}' under '{}' (bad_score={})",
                    peer_url, rb.prefix, prefix, bs
                );
                return Ok((total_accepted, true));
            }
            // Skip subtrees strictly before the persistent lexicographic resume cursor.
            if !resume_prefix.is_empty()
                && rb.prefix.as_str() < resume_prefix.as_str()
                && !resume_prefix.starts_with(rb.prefix.as_str())
            {
                continue;
            }

            let lb = local_buckets.iter().find(|b| b.prefix == rb.prefix);
            let same = lb
                .map(|l| l.count == rb.count && l.xor_hash == rb.xor_hash)
                .unwrap_or(false);
            if same || rb.count == 0 {
                continue;
            }
            let local_cnt = lb.map(|l| l.count).unwrap_or(0);
            let depth = rb.prefix.len();

            if depth >= MAX_RECONCILE_DEPTH
                || rb.count.saturating_add(local_cnt) <= LEAF_PULL_THRESHOLD
            {
                // Paginate leaf bucket pulls using `after_id` so large buckets still converge
                let mut after_id: Option<String> = None;
                let mut pulled_any_in_leaf = false;
                loop {
                    if *requests_used >= MAX_RECONCILE_REQUESTS {
                        hit_budget_at = Some(rb.prefix.clone());
                        break;
                    }
                    *requests_used += 1;
                    let ev_url = match (scope, &after_id) {
                        (Some(sc), Some(aid)) => format!(
                            "{peer_url}/fed/v1/events?prefix={}&scope={sc}&after_id={aid}&limit=500",
                            rb.prefix
                        ),
                        (Some(sc), None) => format!(
                            "{peer_url}/fed/v1/events?prefix={}&scope={sc}&limit=500",
                            rb.prefix
                        ),
                        (None, Some(aid)) => format!(
                            "{peer_url}/fed/v1/events?prefix={}&after_id={aid}&limit=500",
                            rb.prefix
                        ),
                        (None, None) => {
                            format!("{peer_url}/fed/v1/events?prefix={}&limit=500", rb.prefix)
                        }
                    };
                    let resp = state.http.get(&ev_url).send().await?.error_for_status()?;
                    let wire: WireEventsPage =
                        read_json_bounded(resp, MAX_OUTBOUND_JSON_BYTES).await?;
                    let page = decode_wire_events_page(wire)?;

                    if page.raw_count == 0 {
                        // Rows the peer could not decode: step over them and keep going.
                        if page.has_more && page.last_id.is_some() && page.last_id != after_id {
                            after_id = page.last_id;
                            continue;
                        }
                        if !pulled_any_in_leaf && rb.count > 0 {
                            let bs = state.peers.penalize(peer_url, 3);
                            warn!(
                                "Peer {} returned fraudulent empty leaf for bucket '{}' (claimed count={}, bad_score={})",
                                peer_url, rb.prefix, rb.count, bs
                            );
                            return Ok((total_accepted, true));
                        }
                        break;
                    }
                    pulled_any_in_leaf = true;
                    let page_len = page.raw_count;
                    let has_more = page.has_more || page_len >= 500;
                    let last_id = page.last_id.clone();

                    if !page.events.is_empty() {
                        let res = ingest_peer_pulled_events(state, peer_url, page.events).await?;
                        total_accepted += res.accepted;
                        *requests_used += res.parent_requests;
                        if res.invalid > 0 || res.unknown_key > 0 {
                            return Ok((total_accepted, true));
                        }
                    }
                    if !has_more {
                        break;
                    }
                    match last_id {
                        Some(id) if after_id.as_deref() != Some(id.as_str()) => {
                            after_id = Some(id);
                        }
                        _ => break,
                    }
                }
                if hit_budget_at.is_some() {
                    break;
                }
            } else {
                children_to_push.push(rb.prefix);
            }
        }
        // Push children in reverse lexicographic order so DFS visits them in ascending order.
        for child in children_to_push.into_iter().rev() {
            stack.push(child);
        }
        if hit_budget_at.is_some() {
            break;
        }
    }

    if let Some(next_prefix) = hit_budget_at.or_else(|| stack.last().cloned()) {
        state
            .peers
            .set_reconcile_resume_prefix(peer_url, scope_key, next_prefix);
    } else {
        // Full lexicographic sweep finished: wrap resume cursor back to the beginning.
        state
            .peers
            .set_reconcile_resume_prefix(peer_url, scope_key, String::new());
    }
    Ok((total_accepted, false))
}

/// At most one announce goes out every this long (to every data peer at once). A receiver takes
/// 30 a minute from one address (`post_fed_announce`: a bucket that refills one every 2 s), and
/// pulls what announces name at most once every 5 s per peer. A node that ingested page after
/// page of a bulk sync sent one per page and was answered `429` 10,135 times in one night
/// (2026-12-20). One every 2.5 s is 24 a minute: below the line, still within seconds.
pub const ANNOUNCE_EVERY_MS: u64 = 2_500;
/// The most event ids one announce names (a receiver reads no more).
pub const ANNOUNCE_MAX_IDS: usize = 64;

/// Announces waiting to go out. The first new events go out at once; those that come while the
/// last announce is younger than `ANNOUNCE_EVERY_MS` wait and go out together when it is not.
#[derive(Default)]
pub struct AnnounceOutbox {
    inner: std::sync::Mutex<OutboxState>,
}

#[derive(Default)]
struct OutboxState {
    last_sent: Option<std::time::Instant>,
    /// A send is planned and takes along whatever is added before it goes.
    planned: bool,
    ids: Vec<String>,
    latest_seq: u64,
}

impl AnnounceOutbox {
    fn lock(&self) -> std::sync::MutexGuard<'_, OutboxState> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// What an announce needs when it goes out. It holds no database: a send that waits never keeps
/// a stopped (or restarted) node's database open.
struct Announcer {
    outbox: std::sync::Arc<AnnounceOutbox>,
    peers: std::sync::Arc<crate::state::PeerRegistry>,
    kp: std::sync::Arc<crate::crypto::NodeKeyPair>,
    config: std::sync::Arc<crate::config::Config>,
    http: reqwest::Client,
}

impl Announcer {
    fn of(state: &AppState) -> Self {
        Self {
            outbox: state.announce_outbox.clone(),
            peers: state.peers.clone(),
            kp: state.node_kp.clone(),
            config: state.config.clone(),
            http: state.http.clone(),
        }
    }

    /// The node's clock (`AppState::now_ms`).
    fn now_ms(&self) -> u64 {
        crate::protocol::now_unix_ms()
            .saturating_add(self.config.clock_offset_ms.load(Ordering::Relaxed))
    }

    /// Sends what waits in the outbox to every data peer.
    async fn flush(self) {
        let (latest_seq, ids) = {
            let mut o = self.outbox.lock();
            o.planned = false;
            o.last_sent = Some(std::time::Instant::now());
            (o.latest_seq, std::mem::take(&mut o.ids))
        };
        if ids.is_empty() {
            return;
        }
        let now_ms = self.now_ms();
        let targets = data_peers_of(&self.peers, now_ms);
        if targets.is_empty() {
            return;
        }
        let kp = self.kp.clone();
        let public_url = self.config.node.public_url.clone();
        let Ok(Ok(payload)) = tokio::task::spawn_blocking(move || {
            FedAnnounceRequest::build_and_sign(&kp, public_url, latest_seq, ids, now_ms)
        })
        .await
        else {
            return;
        };
        for url in targets {
            let url = format!("{url}/fed/v1/announce");
            let http = self.http.clone();
            let body = payload.clone();
            tokio::spawn(async move {
                let _ = http.post(&url).json(&body).send().await;
            });
        }
    }
}

/// Lightweight signed announce push: names at most 64 event_ids so peers fetch only missing IDs.
/// New events that come in quick succession go out together (`ANNOUNCE_EVERY_MS`); beyond 64,
/// the rest reach the peers by the regular sync.
pub async fn broadcast_announce(state: &AppState, latest_seq: u64, event_ids: Vec<String>) {
    if event_ids.is_empty() {
        return;
    }
    let wait = {
        let mut o = state.announce_outbox.lock();
        o.latest_seq = o.latest_seq.max(latest_seq);
        for id in event_ids {
            if o.ids.len() >= ANNOUNCE_MAX_IDS {
                break;
            }
            if !o.ids.contains(&id) {
                o.ids.push(id);
            }
        }
        if o.planned {
            return;
        }
        o.planned = true;
        let every = Duration::from_millis(ANNOUNCE_EVERY_MS);
        o.last_sent
            .map(|at| every.saturating_sub(at.elapsed()))
            .unwrap_or(Duration::ZERO)
    };
    let announcer = Announcer::of(state);
    if wait.is_zero() {
        announcer.flush().await;
    } else {
        tokio::spawn(async move {
            tokio::time::sleep(wait).await;
            announcer.flush().await;
        });
    }
}

/// Verify an unknown discovered `peer_url` via `/fed/v1/info` handshake before adding it to
/// `PeerRegistry`, preventing peer-table poisoning from untrusted `known_peers` gossip.
pub async fn handshake_and_add_discovered_peer(state: &AppState, peer_url: &str) -> bool {
    let info_url = format!("{peer_url}/fed/v1/info");
    let Ok(resp) = state.http.get(&info_url).send().await else {
        return false;
    };
    if !resp.status().is_success() {
        return false;
    }
    let Ok(info) = read_json_bounded::<FedInfoResponse>(resp, MAX_OUTBOUND_JSON_BYTES).await else {
        return false;
    };
    if info.protocol != "bsb-mesh/v1"
        || info.node_pubkey.is_empty()
        || info.node_pubkey == state.node_kp.pubkey_hex()
    {
        return false;
    }
    if state.config.federation.require_same_network
        && info.network_id != state.db.network.network_id
    {
        return false;
    }
    state.peers.add_discovered(peer_url)
}

/// An announce is unauthenticated, so before an unknown URL becomes a peer it has to answer
/// `/fed/v1/info` as a node that claims the announced public key. This keeps third parties from
/// pointing our sync loops at arbitrary web servers.
pub async fn handshake_and_add_peer(state: &AppState, peer_url: &str, claimed_pubkey: &str) -> bool {
    let info_url = format!("{peer_url}/fed/v1/info");
    let Ok(resp) = state.http.get(&info_url).send().await else {
        return false;
    };
    if !resp.status().is_success() {
        return false;
    }
    let Ok(info) = read_json_bounded::<FedInfoResponse>(resp, MAX_OUTBOUND_JSON_BYTES).await else {
        return false;
    };
    if info.protocol != "bsb-mesh/v1"
        || info.node_pubkey != claimed_pubkey
        || info.node_pubkey == state.node_kp.pubkey_hex()
    {
        return false;
    }
    if state.config.federation.require_same_network
        && info.network_id != state.db.network.network_id
    {
        return false;
    }
    state.peers.add_discovered(peer_url);
    true
}

/// Trigger immediate targeted pull of specific missing event_ids from an announcing peer.
pub async fn pull_specific_events(state: AppState, peer_url: String, missing_ids: Vec<String>) {
    if missing_ids.is_empty() {
        return;
    }
    let csv_ids = missing_ids
        .into_iter()
        .take(64)
        .collect::<Vec<_>>()
        .join(",");
    let url = format!("{peer_url}/fed/v1/events?ids={csv_ids}");
    if let Ok(resp) = state.http.get(&url).send().await {
        if !resp.status().is_success() {
            return;
        }
        if let Ok(wire) = read_json_bounded::<WireEventsPage>(resp, MAX_OUTBOUND_JSON_BYTES).await {
            if let Ok(page) = decode_wire_events_page(wire) {
                if !page.events.is_empty() {
                    if let Ok(res) =
                        ingest_peer_pulled_events(&state, &peer_url, page.events).await
                    {
                        if res.accepted > 0 {
                            debug!("Pulled {} announced events from {}", res.accepted, peer_url);
                        }
                    }
                }
            }
        }
    }
}

pub async fn sync_all_peers_stats_rollups(state: &AppState) {
    let peers = data_peer_urls(state);
    run_for_peers(state, peers, "stats rollup sync", false, |st, url| async move {
        sync_one_peer_stats_rollups(&st, &url).await
    })
    .await;
}

/// Pull signed daily stats rollups from a peer, page by page along the peer's `recv_seq` cursor,
/// run the Byzantine defense funnel, and merge deterministically via LWW-CRDT.
pub async fn sync_one_peer_stats_rollups(state: &AppState, peer_url: &str) -> Result<usize> {
    let (accepted, rewound) = sync_stats_rollups_pass(state, peer_url).await?;
    if rewound {
        // The set of anchor nodes changed since this peer's reports were last read in full: read them
        // again right away instead of waiting for the next round.
        return Ok(accepted + sync_stats_rollups_pass(state, peer_url).await?.0);
    }
    Ok(accepted)
}

/// One pass over a peer's rollups from this node's cursor. Returns how many were accepted and
/// whether the cursor was rewound for a full re-read.
async fn sync_stats_rollups_pass(state: &AppState, peer_url: &str) -> Result<(usize, bool)> {
    // Rewind this peer's rollup cursor immediately if our effective hosted site scope expanded.
    state
        .peers
        .sync_rollup_scope_epoch(peer_url, state.db.service_scope_epoch());
    let shared_services = shared_enabled_services(
        &state.effective_enabled_services(),
        &state.peers.peer_enabled_services(peer_url),
    );
    if shared_services.is_empty() {
        return Ok((0, false));
    }
    let services_csv = shared_services.join(",");

    // Reports of every day are exchanged: a node that joins late must end up with the same reports
    // (and therefore the same totals) as one that was there from the start.
    let since_date = db_stats::EARLIEST_STAT_DATE;
    let mut cursor = state.peers.rollup_cursor(peer_url);
    let mut total_accepted = 0usize;
    let mut caught_up = false;
    // What decides which reports change hands: who this node takes the anchor nodes to be (it
    // only keeps theirs), and who the peer does (it only hands out theirs). The peer's half is
    // known once its first page is here.
    let own_view = state.db.current_trust().members_digest();
    let mut members = own_view.clone();
    let mut full_read_pending = cursor == 0;
    let mut is_first_page = true;
    let init_policy = state.stats_policy();
    let init_shared = shared_services.clone();
    let initial_local_root = state
        .db
        .reader
        .with_db(move |conn| {
            db_stats::query_stats_root_hash_for_services(conn, &init_policy, Some(&init_shared))
        })
        .await?;

    for _ in 0..MAX_ROLLUP_SYNC_PAGES {
        let url = if is_first_page && !initial_local_root.is_empty() {
            format!(
                "{peer_url}/fed/v1/stats/rollups?since_date={since_date}&since_seq={cursor}&services={services_csv}&if_none_match_root={initial_local_root}&expect_view={own_view}"
            )
        } else {
            format!(
                "{peer_url}/fed/v1/stats/rollups?since_date={since_date}&since_seq={cursor}&services={services_csv}"
            )
        };
        let resp = state.http.get(&url).send().await?.error_for_status()?;
        let wire: WireStatsRollupsPage = read_json_bounded(resp, MAX_OUTBOUND_JSON_BYTES).await?;
        let page = decode_wire_rollups_page(wire)?;

        members = format!("{own_view}|{}", page.anchors_digest);
        if page.latest_seq < cursor {
            // The peer rebuilt its database: start over from the beginning.
            cursor = 0;
            state.peers.set_rollup_cursor(peer_url, 0);
            full_read_pending = true;
            is_first_page = true;
            continue;
        }
        if full_read_pending {
            // A read from the very beginning: remember under which views it was made.
            state.peers.note_rollup_full_read(peer_url, ROLLUP_FULL_REREAD_MS, &members);
            full_read_pending = false;
        }
        let first_page = std::mem::replace(&mut is_first_page, false);

        if first_page && !page.stats_root_hash.is_empty() {
            let matches_local = if page.stats_root_hash == initial_local_root {
                true
            } else {
                let policy = state.stats_policy();
                let shared_for_db = shared_services.clone();
                let fresh_root = state
                    .db
                    .reader
                    .with_db(move |conn| {
                        db_stats::query_stats_root_hash_for_services(
                            conn,
                            &policy,
                            Some(&shared_for_db),
                        )
                    })
                    .await?;
                page.stats_root_hash == fresh_root
            };
            if matches_local {
                if page.snapshot_atomic && page.anchors_digest == own_view {
                    if page.latest_seq > cursor {
                        state.peers.set_rollup_cursor(peer_url, page.latest_seq);
                    }
                    return Ok((0, false));
                }
                if cursor >= page.latest_seq {
                    return Ok((0, false));
                }
            }
        }

        if !page.rollups.is_empty() {
            let res = state.verify_and_merge_rollups(page.rollups).await?;
            total_accepted += res.accepted;
            if res.invalid > 0 {
                let bs = state.peers.penalize(peer_url, 2);
                warn!(
                    "Peer {} relayed {} stats rollups with a bad hash or signature (bad_score={})",
                    peer_url, res.invalid, bs
                );
            }
            penalize_if_unknown_key(state, peer_url, res.unknown_key);
            // Two different rollups with the same revision are the *authoring* node's doing; the
            // peer that relays one of them is not at fault and is not penalized.
            if res.equivocations > 0 {
                debug!(
                    "{} equivocating stats rollups seen via {} (author-side, relay not penalized)",
                    res.equivocations, peer_url
                );
            }
        }

        if page.last_seq > cursor {
            cursor = page.last_seq;
            state.peers.set_rollup_cursor(peer_url, cursor);
        }
        if !page.has_more {
            caught_up = true;
            break;
        }
    }

    // The cursor has passed everything the peer has, and yet the two sides do not agree
    // (otherwise the root-hash shortcut above would have returned). That is the normal state
    // whenever one side has a report the other has not fetched yet, and then there is nothing
    // to do here. But what this node accepts, and what the peer hands out,
    // depends on who each of them takes the anchor nodes to be, and that can change after the
    // cursor moved on: when either view is not the one of the last full read (or none happened
    // yet), the peer's reports are read again from the start.
    // Duplicates are free; the rewind is rate-limited per peer and otherwise happens once a day.
    let mut rewound = false;
    if caught_up {
        // (Whether or not this pass brought something: on a busy link every pass does.)
        rewound = state.peers.rewind_rollup_cursor(peer_url, ROLLUP_RESCAN_MIN_GAP_MS, &members);
        if rewound {
            debug!("Stats roots differ with {peer_url}: re-reading all of its rollups (the anchor nodes changed on one side, or the daily re-read is due)");
        }
    }
    Ok((total_accepted, rewound))
}

pub fn build_fed_info(state: &AppState) -> FedInfoResponse {
    let enabled_services = state.effective_enabled_services();
    let (event_count, global_root_xor, site_roots_xor) = {
        let idx = state.db.reconcile_index.read().unwrap();
        let (g_root, _) = idx.roots();
        let mut s_roots = BTreeMap::new();
        for svc in &enabled_services {
            s_roots.insert(
                svc.clone(),
                idx.scope_summary(svc)
                    .map(|s| s.2)
                    .unwrap_or_else(|| "0".repeat(64)),
            );
        }
        (idx.total_count(), g_root, s_roots)
    };
    FedInfoResponse {
        protocol: "bsb-mesh/v1".to_string(),
        node_pubkey: state.node_kp.pubkey_hex(),
        bridge_pubkey: state.bridge_kp.pubkey_hex(),
        genesis_hash: state.db.genesis_hash.as_ref().clone(),
        network_id: state.db.network.network_id.clone(),
        event_count,
        latest_seq: state.db.latest_seq.load(Ordering::Relaxed),
        known_peers: state.peers.healthy_urls(16),
        supported_services: crate::sites::supported_service_names(),
        enabled_services,
        global_root_xor,
        site_roots_xor,
    }
}

pub fn build_fed_info_presence(state: &AppState) -> FedInfoWithPresence {
    FedInfoWithPresence {
        info: build_fed_info(state),
        version: env!("CARGO_PKG_VERSION").to_string(),
        suite: state.node_kp.suite(),
        established: state.db.is_established(),
        node_pubkey_b64: None,
        bridge_pubkey_b64: None,
        bridge_bind_sig: None,
        challenge_sig: None,
    }
}

pub async fn build_fed_info_with_challenge(
    state: &AppState,
    challenge: String,
    target_url: Option<String>,
) -> Result<FedInfoWithPresence> {
    let mut out = build_fed_info_presence(state);
    let node_kp = state.node_kp.clone();
    let network_id = state.db.network.network_id.clone();
    let genesis_hash = state.db.genesis_hash.as_ref().clone();
    let bridge_pubkey = state.bridge_kp.pubkey_hex();
    let established = out.established;
    let sig = tokio::task::spawn_blocking(move || {
        sign_node_ping_challenge(
            &node_kp,
            &network_id,
            &genesis_hash,
            &bridge_pubkey,
            &challenge,
            established,
            target_url.as_deref(),
        )
    })
    .await
    .map_err(|e| anyhow::anyhow!("challenge signing task panicked: {e}"))??;
    out.node_pubkey_b64 = Some(state.node_kp.public_key_b64().to_string());
    out.bridge_pubkey_b64 = Some(state.bridge_kp.public_key_b64().to_string());
    if !state.own_bridge_bind_sig.is_empty() {
        out.bridge_bind_sig = Some(state.own_bridge_bind_sig.clone());
    }
    out.challenge_sig = Some(sig);
    Ok(out)
}

#[derive(Debug)]
pub enum ProbeWitnessOutcome {
    Witnessed(String, NodeCensusEntry),
    IpCapExceeded,
    NotVerified(String),
}

/// Anchor active liveness + bilateral identity probe (`GET {peer_url}/fed/v1/info?challenge=...&target_url=...`).
pub async fn probe_peer_live_witness(state: &AppState, peer_url: &str) -> ProbeWitnessOutcome {
    let Some(norm_url) = normalize_peer_url(peer_url) else {
        return ProbeWitnessOutcome::NotVerified("invalid peer_url".into());
    };
    if !is_allowed_peer_url(&norm_url, state.config.federation.reject_private_peers) {
        return ProbeWitnessOutcome::NotVerified("peer_url blocked by SSRF policy".into());
    }
    let mut nonce = [0u8; 16];
    OsRng.fill_bytes(&mut nonce);
    let challenge = hex::encode(nonce);
    let Ok(mut req_url) = reqwest::Url::parse(&format!("{norm_url}/fed/v1/info")) else {
        return ProbeWitnessOutcome::NotVerified("invalid peer_url".into());
    };
    req_url
        .query_pairs_mut()
        .append_pair("challenge", &challenge)
        .append_pair("target_url", &norm_url);
    let resp = match state.http.get(req_url).send().await {
        Ok(r) => r,
        Err(e) => return ProbeWitnessOutcome::NotVerified(format!("http error: {e}")),
    };
    // Bucket Public census probes by verified registrable domain when probing a domain hostname
    // (avoiding false rejections when unrelated nodes share Cloudflare/CDN egress IPs), falling
    // back to coarse IPv4 `/24` / IPv6 `/48` subnet for direct IP peers.
    let remote_bucket_key = crate::api::bsb::registrable_domain_bucket_for_url(&norm_url)
        .or_else(|| {
            resp.remote_addr()
                .map(|sa| crate::api::bsb::census_subnet_key_for_ip(sa.ip()))
        })
        .unwrap_or_else(|| norm_url.clone());
    if !resp.status().is_success() {
        return ProbeWitnessOutcome::NotVerified(format!("http status {}", resp.status()));
    }
    let info: FedInfoWithPresence = match read_json_bounded(resp, MAX_OUTBOUND_JSON_BYTES).await {
        Ok(v) => v,
        Err(e) => return ProbeWitnessOutcome::NotVerified(format!("invalid json: {e}")),
    };

    if info.info.protocol != "bsb-mesh/v1"
        || info.info.network_id != state.db.network.network_id
        || !state
            .db
            .network
            .accepts_peer_genesis_hash(&state.db.genesis_hash, &info.info.genesis_hash)
    {
        return ProbeWitnessOutcome::NotVerified("network or genesis mismatch".into());
    }
    if !info.established {
        return ProbeWitnessOutcome::NotVerified("peer is not established yet".into());
    }
    if info.info.node_pubkey == state.node_kp.pubkey_hex()
        || info.info.node_pubkey == info.info.bridge_pubkey
    {
        return ProbeWitnessOutcome::NotVerified("self or invalid key pair".into());
    }
    let trust = state.db.current_trust();
    if trust.is_banned(&info.info.node_pubkey) || trust.is_banned(&info.info.bridge_pubkey) {
        return ProbeWitnessOutcome::NotVerified("node or bridge is banned".into());
    }
    let (Some(node_pk_b64), Some(bridge_pk_b64), Some(bridge_bind_sig), Some(challenge_sig)) = (
        info.node_pubkey_b64,
        info.bridge_pubkey_b64,
        info.bridge_bind_sig,
        info.challenge_sig,
    ) else {
        return ProbeWitnessOutcome::NotVerified("peer did not return challenge proof".into());
    };

    let node_pk = info.info.node_pubkey.clone();
    let bridge_pk = info.info.bridge_pubkey.clone();
    let net_id = info.info.network_id.clone();
    let gen_hash = info.info.genesis_hash.clone();
    let established = info.established;
    let bridge_pk_b64_v = bridge_pk_b64.clone();
    let bridge_bind_sig_v = bridge_bind_sig.clone();
    let norm_url_v = norm_url.clone();
    let verified = tokio::task::spawn_blocking(move || {
        let suite = verify_node_ping_challenge(
            &node_pk_b64,
            &node_pk,
            &net_id,
            &gen_hash,
            &bridge_pk,
            &challenge,
            established,
            Some(&norm_url_v),
            &challenge_sig,
        )?;
        verify_node_bridge_bind(
            &bridge_pk_b64_v,
            &bridge_pk,
            &net_id,
            &node_pk,
            &bridge_bind_sig_v,
        )?;
        Ok::<u8, crate::protocol::ProtocolError>(suite)
    })
    .await;

    let suite = match verified {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => return ProbeWitnessOutcome::NotVerified(format!("proof invalid: {e}")),
        Err(e) => return ProbeWitnessOutcome::NotVerified(format!("verify task failed: {e}")),
    };

    let now_ms = state.now_ms();
    let today = unix_ms_to_cst_date(now_ms);
    if !state.admit_census_ip_budget(
        &today,
        &remote_bucket_key,
        NodeReachability::Public,
        &info.info.node_pubkey,
    ) {
        return ProbeWitnessOutcome::IpCapExceeded;
    }

    let version = if !info.version.is_empty()
        && info.version.len() <= 32
        && info.version.bytes().all(|b| (0x21..=0x7e).contains(&b))
    {
        info.version
    } else {
        "unknown".to_string()
    };

    ProbeWitnessOutcome::Witnessed(
        today,
        NodeCensusEntry {
            node_pubkey: info.info.node_pubkey,
            bridge_pubkey: info.info.bridge_pubkey,
            suite,
            version,
            reachability: NodeReachability::Public,
            public_url: norm_url,
            last_seen_ms: now_ms,
            bridge_pubkey_b64: bridge_pk_b64,
            bridge_bind_sig,
        },
    )
}

pub async fn sync_all_peers_node_census(state: &AppState) {
    let peers = data_peer_urls(state);
    run_for_peers(state, peers, "node census sync", false, |st, url| async move {
        sync_one_peer_node_census(&st, &url).await
    })
    .await;
}

/// Pull signed daily node census rollups from a peer, treating HTTP 404 as `Ok(0)` during rolling upgrades.
pub async fn sync_one_peer_node_census(state: &AppState, peer_url: &str) -> Result<usize> {
    let (accepted, rewound) = sync_node_census_pass(state, peer_url).await?;
    if rewound {
        return Ok(accepted + sync_node_census_pass(state, peer_url).await?.0);
    }
    Ok(accepted)
}

async fn sync_node_census_pass(state: &AppState, peer_url: &str) -> Result<(usize, bool)> {
    let since_date = db_stats::EARLIEST_STAT_DATE;
    let mut cursor = state.peers.census_cursor(peer_url);
    let mut total_accepted = 0usize;
    let mut caught_up = false;
    let own_view = state.db.current_trust().members_digest();
    let mut members = own_view.clone();
    let mut full_read_pending = cursor == 0;
    let mut is_first_page = true;
    let init_policy = state.stats_policy();
    let initial_local_root = state
        .db
        .reader
        .with_db(move |conn| db_census::query_nodes_root_hash(conn, &init_policy))
        .await?;

    for _ in 0..MAX_ROLLUP_SYNC_PAGES {
        let url = if is_first_page && !initial_local_root.is_empty() {
            format!(
                "{peer_url}/fed/v1/stats/nodes?since_date={since_date}&since_seq={cursor}&if_none_match_root={initial_local_root}&expect_view={own_view}"
            )
        } else {
            format!("{peer_url}/fed/v1/stats/nodes?since_date={since_date}&since_seq={cursor}")
        };
        let resp = state.http.get(&url).send().await?;
        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            // Peer runs an older binary before node census existed; skip cleanly without penalty.
            return Ok((0, false));
        }
        let resp = resp.error_for_status()?;
        let wire: WireNodeCensusPage = read_json_bounded(resp, MAX_OUTBOUND_JSON_BYTES).await?;
        let page = decode_wire_node_census_page(wire)?;

        members = format!("{own_view}|{}", page.anchors_digest);
        if page.latest_seq < cursor {
            cursor = 0;
            state.peers.set_census_cursor(peer_url, 0);
            full_read_pending = true;
            is_first_page = true;
            continue;
        }
        if full_read_pending {
            state
                .peers
                .note_census_full_read(peer_url, ROLLUP_FULL_REREAD_MS, &members);
            full_read_pending = false;
        }
        let first_page = std::mem::replace(&mut is_first_page, false);

        if first_page && !page.nodes_root_hash.is_empty() {
            let matches_local = if page.nodes_root_hash == initial_local_root {
                true
            } else {
                let policy = state.stats_policy();
                let fresh_root = state
                    .db
                    .reader
                    .with_db(move |conn| db_census::query_nodes_root_hash(conn, &policy))
                    .await?;
                page.nodes_root_hash == fresh_root
            };
            if matches_local {
                if page.snapshot_atomic && page.anchors_digest == own_view {
                    if page.latest_seq > cursor {
                        state.peers.set_census_cursor(peer_url, page.latest_seq);
                    }
                    return Ok((0, false));
                }
                if cursor >= page.latest_seq {
                    return Ok((0, false));
                }
            }
        }

        if !page.rollups.is_empty() {
            let res = state
                .verify_and_merge_node_census_rollups(page.rollups)
                .await?;
            total_accepted += res.accepted;
            if res.invalid > 0 {
                let bs = state.peers.penalize(peer_url, 2);
                warn!(
                    "Peer {} relayed {} node census rollups with a bad hash or signature (bad_score={})",
                    peer_url, res.invalid, bs
                );
            }
            penalize_if_unknown_key(state, peer_url, res.unknown_key);
        }

        if page.last_seq > cursor {
            cursor = page.last_seq;
            state.peers.set_census_cursor(peer_url, cursor);
        }
        if !page.has_more {
            caught_up = true;
            break;
        }
    }

    let mut rewound = false;
    if caught_up {
        rewound = state
            .peers
            .rewind_census_cursor(peer_url, ROLLUP_RESCAN_MIN_GAP_MS, &members);
    }
    Ok((total_accepted, rewound))
}

/// Best-effort fan-out of a newly signed local display profile to healthy peers (`POST /fed/v1/profiles`).
pub async fn broadcast_display_profile(state: &AppState, profile: SignedDisplayProfile) {
    if !state.config.federation.enabled {
        return;
    }
    let peers = data_peer_urls(state);
    if peers.is_empty() {
        return;
    }
    let payload = serde_json::json!({ "profiles": [profile] });
    for peer in peers.into_iter().take(12) {
        let http = state.http.clone();
        let body = payload.clone();
        tokio::spawn(async move {
            let url = format!("{peer}/fed/v1/profiles");
            let _ = http
                .post(&url)
                .timeout(Duration::from_secs(4))
                .json(&body)
                .send()
                .await;
        });
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct FedStatementsPage {
    /// Fingerprint of everything the serving node holds.
    pub root: String,
    /// (Left as JSON: a kind this node does not know must not spoil the page.)
    pub statements: Vec<serde_json::Value>,
    pub last_seq: u64,
    pub latest_seq: u64,
    #[serde(default)]
    pub has_more: bool,
}

/// Pass statements on to peers right away. (Whoever misses it gets them with the next round.)
pub fn broadcast_statements(state: &AppState, statements: Vec<serde_json::Value>) {
    if !state.config.federation.enabled || statements.is_empty() {
        return;
    }
    let payload = serde_json::json!({ "statements": statements });
    for peer in data_peer_urls(state).into_iter().take(12) {
        let http = state.http.clone();
        let body = payload.clone();
        tokio::spawn(async move {
            let _ = http
                .post(format!("{peer}/fed/v1/statements"))
                .timeout(Duration::from_secs(4))
                .json(&body)
                .send()
                .await;
        });
    }
}

pub async fn sync_all_peers_statements(state: &AppState) {
    let peers = data_peer_urls(state);
    run_for_peers(state, peers, "statement sync", false, |st, url| async move {
        sync_one_peer_statements(&st, &url).await
    })
    .await;
}

/// Pull a peer's statements from where the last round stopped. A peer that does not know them yet
/// (404) is simply an older version.
pub async fn sync_one_peer_statements(state: &AppState, peer_url: &str) -> Result<usize> {
    let own_root = || async {
        let cache = state.db.statements_root.clone();
        state.db.reader.with_db(move |conn| cache.get(conn)).await
    };
    let root_before = own_root().await?;
    let mut cursor = state.peers.statements_cursor(peer_url);
    let mut accepted = 0usize;
    for page_no in 0..MAX_ROLLUP_SYNC_PAGES {
        let mut url = format!("{peer_url}/fed/v1/statements?since_seq={cursor}&limit=200");
        if page_no == 0 {
            url.push_str(&format!("&if_root={root_before}"));
        }
        let resp = state.http.get(&url).send().await?;
        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(accepted);
        }
        let page: FedStatementsPage =
            read_json_bounded(resp.error_for_status()?, MAX_OUTBOUND_JSON_BYTES).await?;
        if page_no == 0 && page.root == root_before {
            state.peers.set_statements_cursor(peer_url, page.latest_seq);
            return Ok(0);
        }
        if page.latest_seq < cursor {
            // The peer started over with an empty database.
            cursor = 0;
            state.peers.set_statements_cursor(peer_url, 0);
            continue;
        }
        if !page.statements.is_empty() {
            let res = state.verify_and_merge_statements(page.statements).await?;
            accepted += res.accepted;
            penalize_if_invalid(state, peer_url, res.invalid);
        }
        if page.last_seq > cursor {
            cursor = page.last_seq;
            state.peers.set_statements_cursor(peer_url, cursor);
        }
        if !page.has_more {
            if own_root().await? != page.root {
                // Something was passed over earlier (a slow clock, an unknown kind), or this node
                // has more than the peer. Only reading everything again can tell.
                state.peers.reread_statements(peer_url, STATEMENT_REREAD_MS);
            }
            break;
        }
    }
    Ok(accepted)
}

pub async fn sync_all_peers_profiles(state: &AppState) {
    let peers = data_peer_urls(state);
    run_for_peers(state, peers, "display profile sync", false, |st, url| async move {
        sync_one_peer_profiles(&st, &url).await
    })
    .await;
}

/// Pull signed mutable display-name profiles from a peer, treating HTTP 404 as `Ok(0)` during rolling upgrades.
pub async fn sync_one_peer_profiles(state: &AppState, peer_url: &str) -> Result<usize> {
    let (accepted, rewound) = sync_profiles_pass(state, peer_url).await?;
    if rewound {
        return Ok(accepted + sync_profiles_pass(state, peer_url).await?.0);
    }
    Ok(accepted)
}

async fn sync_profiles_pass(state: &AppState, peer_url: &str) -> Result<(usize, bool)> {
    let mut cursor = state.peers.profiles_cursor(peer_url);
    let mut total_accepted = 0usize;
    let mut caught_up = false;
    let mut full_read_pending = cursor == 0;
    let mut is_first_page = true;
    let init_trust = state.db.current_trust();
    let own_trust = init_trust.profiles_trust_digest();
    let mut trust_pair = own_trust.clone();
    let (_, initial_local_root) = state
        .db
        .reader
        .with_db(move |conn| db_profiles::query_profiles_summary(conn, &init_trust))
        .await?;

    for _ in 0..MAX_ROLLUP_SYNC_PAGES {
        let url = if is_first_page && !initial_local_root.is_empty() {
            format!(
                "{peer_url}/fed/v1/profiles?since_seq={cursor}&limit=200&if_none_match_root={initial_local_root}&expect_view={own_trust}"
            )
        } else {
            format!("{peer_url}/fed/v1/profiles?since_seq={cursor}&limit=200")
        };
        let resp = state.http.get(&url).send().await?;
        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok((0, false));
        }
        let resp = resp.error_for_status()?;
        let wire: WireProfilesPage = read_json_bounded(resp, MAX_OUTBOUND_JSON_BYTES).await?;
        let decoded_items = decode_wire_profile_items(wire.profiles);
        if decoded_items.malformed > 0 {
            let bs = state.peers.penalize(peer_url, 2);
            warn!(
                "Peer {} served {} malformed display profile entry/entries in page (bad_score={})",
                peer_url, decoded_items.malformed, bs
            );
        }
        let page = FedProfilesPage {
            profiles_root_hash: wire.profiles_root_hash,
            profiles: decoded_items.profiles,
            last_seq: wire.last_seq,
            latest_seq: wire.latest_seq,
            has_more: wire.has_more,
            trust_digest: wire.trust_digest,
            snapshot_atomic: wire.snapshot_atomic,
        };

        trust_pair = format!("{own_trust}|{}", page.trust_digest);
        if page.latest_seq < cursor {
            cursor = 0;
            state.peers.set_profiles_cursor(peer_url, 0);
            full_read_pending = true;
            is_first_page = true;
            continue;
        }
        if full_read_pending {
            state
                .peers
                .note_profiles_full_read(peer_url, ROLLUP_FULL_REREAD_MS, &trust_pair);
            full_read_pending = false;
        }
        let first_page = std::mem::replace(&mut is_first_page, false);

        if first_page && !page.profiles_root_hash.is_empty() {
            let matches_local = if page.profiles_root_hash == initial_local_root {
                true
            } else {
                let trust = state.db.current_trust();
                let (_, fresh_root) = state
                    .db
                    .reader
                    .with_db(move |conn| db_profiles::query_profiles_summary(conn, &trust))
                    .await?;
                page.profiles_root_hash == fresh_root
            };
            if matches_local {
                if page.snapshot_atomic
                    && !page.trust_digest.is_empty()
                    && page.trust_digest == own_trust
                {
                    if page.latest_seq > cursor {
                        state.peers.set_profiles_cursor(peer_url, page.latest_seq);
                    }
                    return Ok((0, false));
                }
                if cursor >= page.latest_seq {
                    return Ok((0, false));
                }
            }
        }

        if !page.profiles.is_empty() {
            let res = state
                .verify_and_merge_remote_display_profiles(page.profiles)
                .await?;
            total_accepted += res.accepted;
            if res.invalid > 0 {
                let bs = state.peers.penalize(peer_url, 2);
                warn!(
                    "Peer {} relayed {} display profiles with a bad hash or signature (bad_score={})",
                    peer_url, res.invalid, bs
                );
            }
            penalize_if_unknown_key(state, peer_url, res.unknown_key);
        }

        if page.last_seq > cursor {
            cursor = page.last_seq;
            state.peers.set_profiles_cursor(peer_url, cursor);
        }
        if !page.has_more {
            caught_up = true;
            break;
        }
    }

    let mut rewound = false;
    if caught_up {
        rewound = state
            .peers
            .rewind_profiles_cursor(peer_url, ROLLUP_RESCAN_MIN_GAP_MS, &trust_pair);
    }
    Ok((total_accepted, rewound))
}

/// Active node presence round:
/// - Anchor nodes self-witness and actively challenge-probe known peers (`GET /fed/v1/info?challenge=...`).
/// - Non-anchor community nodes fetch a stateless challenge from up to 3 anchor peers and POST a
///   bilaterally-signed PoW `NodeHeartbeatProof` to `/fed/v1/node-heartbeat`.
pub async fn run_node_presence_round(state: &AppState) {
    if !state.config.stats.enabled || !state.db.is_established() {
        return;
    }
    let trust = state.db.current_trust();
    let self_pk = state.node_kp.pubkey_hex();

    if trust.is_anchor(&self_pk) {
        let mut witnessed: Vec<(String, NodeCensusEntry)> = Vec::new();
        if let Some(self_entry) = state.build_self_census_entry() {
            witnessed.push(self_entry);
        }
        let peers = data_peer_urls(state);
        let timeout = Duration::from_secs(state.config.federation.peer_round_timeout_secs.max(5));
        let mut set = tokio::task::JoinSet::new();
        for url in peers {
            let st = state.clone();
            set.spawn(async move {
                match tokio::time::timeout(timeout, probe_peer_live_witness(&st, &url)).await {
                    Ok(ProbeWitnessOutcome::Witnessed(date, entry)) => Some((date, entry)),
                    Ok(ProbeWitnessOutcome::IpCapExceeded) => {
                        debug!("node census probe skipped {url}: daily per-IP cap reached");
                        None
                    }
                    Ok(ProbeWitnessOutcome::NotVerified(reason)) => {
                        debug!("node census probe did not verify {url}: {reason}");
                        None
                    }
                    Err(_) => {
                        debug!("node census probe timed out for {url}");
                        None
                    }
                }
            });
        }
        while let Some(joined) = set.join_next().await {
            if let Ok(Some(item)) = joined {
                witnessed.push(item);
            }
        }
        if !witnessed.is_empty() {
            state.record_witnessed_nodes(witnessed, true).await;
        }
        return;
    }

    // Non-anchor community node: submit signed daily heartbeat to up to 3 anchor peers.
    let now_ms = state.now_ms();
    let mut candidates: Vec<(bool, String)> = state
        .peers
        .list_active_due(now_ms)
        .into_iter()
        .filter(|p| !p.network_mismatch && p.node_pubkey.is_some())
        .map(|p| {
            let is_a = p
                .node_pubkey
                .as_deref()
                .map(|pk| trust.is_anchor(pk))
                .unwrap_or(false);
            (is_a, p.url)
        })
        .collect();
    candidates.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));

    let public_url = normalize_peer_url(&state.config.node.public_url).unwrap_or_default();
    let mut sent = 0usize;
    for (_, peer_url) in candidates {
        if sent >= 3 {
            break;
        }
        let chal_url = format!("{peer_url}/fed/v1/node-challenge");
        let Ok(resp) = state.http.get(&chal_url).send().await else {
            continue;
        };
        if !resp.status().is_success() {
            continue;
        }
        let Ok(chal) = read_json_bounded::<FedNodeChallengeResponse>(resp, 64 * 1024).await else {
            continue;
        };
        if !chal.is_anchor || chal.network_id != state.db.network.network_id {
            continue;
        }
        let node_kp = state.node_kp.clone();
        let bridge_kp = state.bridge_kp.clone();
        let net_id = state.db.network.network_id.clone();
        let gen_hash = state.db.genesis_hash.as_ref().clone();
        let ts = state.now_ms();
        let ver = env!("CARGO_PKG_VERSION").to_string();
        let pub_u = public_url.clone();
        let token = chal.challenge_token;
        let pow_bits = chal.required_pow_bits.max(state.db.network.submit_pow_bits);
        let built = tokio::task::spawn_blocking(move || {
            NodeHeartbeatProof::build_and_sign(
                &node_kp, &bridge_kp, net_id, gen_hash, ts, ver, pub_u, token, pow_bits,
            )
        })
        .await;
        let Ok(Ok(proof)) = built else {
            continue;
        };
        let hb_url = format!("{peer_url}/fed/v1/node-heartbeat");
        if let Ok(hb_resp) = state.http.post(&hb_url).json(&proof).send().await {
            if hb_resp.status().is_success() {
                sent += 1;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::NodeKeyPair;
    use crate::protocol::{DailySkipEntry, SegmentSubmitPayload};
    use serde_json::json;

    #[test]
    fn decode_wire_events_skips_future_kinds_and_salvages_pubkey() {
        let kp = NodeKeyPair::generate();
        let pk_b64 = kp.public_key_b64();
        let author = kp.pubkey_hex();
        let mut real_ev = SignedEvent::build_and_sign(
            &kp,
            EventOrigin::Native,
            EventKind::SegmentSubmit,
            serde_json::to_value(SegmentSubmitPayload {
                video_id: "BV1future001".into(),
                cid: "1".into(),
                start_ms: 1000,
                end_ms: 5000,
                video_duration_ms: 60_000,
                category: "sponsor".into(),
                action_type: "skip".into(),
                description: String::new(),
                service: "Bilibili".into(),
                legacy_user_hash: None,
            })
            .unwrap(),
            1_700_000_000_000,
            0,
        )
        .unwrap();
        // Peer attached `pubkey` on the first (future-kind) record of this author and omitted it here.
        real_ev.pubkey = None;

        let tail_future_id = "f".repeat(64);
        let wire: WireEventsPage = serde_json::from_value(json!({
            "events": [
                {
                    "v": 2,
                    "kind": "future.chapter_v2",
                    "origin": "native",
                    "author": author,
                    "pubkey": pk_b64,
                    "created_at": 1_700_000_000_000u64,
                    "payload": { "brand_new": true },
                    "pow_nonce": 0,
                    "event_id": "a".repeat(64),
                    "sig": "AAAA"
                },
                serde_json::to_value(&real_ev).unwrap(),
                {
                    "v": 3,
                    "kind": "segment.submit",
                    "origin": "native",
                    "author": author,
                    "created_at": 1_700_000_000_001u64,
                    "payload": { "v3_shape": 42 },
                    "event_id": tail_future_id,
                    "sig": "BBBB"
                }
            ],
            "last_seq": 42,
            "has_more": true
        }))
        .unwrap();

        let decoded = decode_wire_events_page(wire).unwrap();
        assert_eq!(decoded.raw_count, 3);
        assert_eq!(decoded.last_seq, 42);
        assert!(decoded.has_more);
        assert_eq!(decoded.last_id.as_deref(), Some(tail_future_id.as_str()));
        assert_eq!(decoded.events.len(), 1);
        assert_eq!(decoded.events[0].event_id, real_ev.event_id);
        assert_eq!(decoded.events[0].pubkey.as_deref(), Some(pk_b64));
    }

    #[test]
    fn decode_wire_events_preserves_legacy_v1_and_rejects_malformed_v2() {
        let kp = NodeKeyPair::generate();
        let mut v1_ev = SignedEvent::build_and_sign(
            &kp,
            EventOrigin::Native,
            EventKind::SegmentSubmit,
            serde_json::to_value(SegmentSubmitPayload {
                video_id: "BV1legacyv1".into(),
                cid: "1".into(),
                start_ms: 1000,
                end_ms: 5000,
                video_duration_ms: 60_000,
                category: "sponsor".into(),
                action_type: "skip".into(),
                description: String::new(),
                service: "Bilibili".into(),
                legacy_user_hash: None,
            })
            .unwrap(),
            1_700_000_000_000,
            0,
        )
        .unwrap();
        v1_ev.v = 1;
        let wire: WireEventsPage = serde_json::from_value(json!({
            "events": [serde_json::to_value(&v1_ev).unwrap()],
            "last_seq": 1
        }))
        .unwrap();
        let decoded = decode_wire_events_page(wire).unwrap();
        assert_eq!(decoded.events.len(), 1);
        assert_eq!(decoded.events[0].v, 1);

        let bad_wire: WireEventsPage = serde_json::from_value(json!({
            "events": [{
                "v": 2,
                "kind": "segment.submit",
                "origin": "native",
                "author": kp.pubkey_hex(),
                "pow_nonce": "not-a-number"
            }],
            "last_seq": 2
        }))
        .unwrap();
        assert!(decode_wire_events_page(bad_wire).is_err());
    }

    #[test]
    fn decode_wire_rollups_skips_unsupported_versions_and_salvages_pubkey() {
        let kp = NodeKeyPair::generate();
        let pk_b64 = kp.public_key_b64();
        let node_pk = kp.pubkey_hex();
        let mut r3 = SignedStatsRollup::build_and_sign(
            &kp,
            "2026-12-10".into(),
            1,
            1_796_835_600_000,
            vec![DailySkipEntry {
                segment_id: "seg-1".into(),
                skips: 5,
            }],
            0,
        )
        .unwrap();
        r3.pubkey = None;

        let wire: WireStatsRollupsPage = serde_json::from_value(json!({
            "stats_root_hash": "0".repeat(64),
            "rollups": [
                {
                    "v": 4,
                    "node_pubkey": node_pk,
                    "pubkey": pk_b64,
                    "future_field": [1, 2, 3]
                },
                serde_json::to_value(&r3).unwrap()
            ],
            "last_seq": 9,
            "latest_seq": 9,
            "has_more": false,
            "anchors_digest": "abcd"
        }))
        .unwrap();

        let decoded = decode_wire_rollups_page(wire).unwrap();
        assert_eq!(decoded.rollups.len(), 1);
        assert_eq!(decoded.rollups[0].rollup_hash, r3.rollup_hash);
        assert_eq!(decoded.rollups[0].pubkey.as_deref(), Some(pk_b64));
    }
}
