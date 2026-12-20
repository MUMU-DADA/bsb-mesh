use crate::crypto::{
    bsb_iterated_hash, bsb_public_user_id, canonical_json, decode_pubkey_b64, decode_sig_b64,
    leading_zero_bits, mine_pow, parse_hex_32, sha256_bytes, verify_hybrid_signature,
    CryptoError,
    NodeKeyPair, DOMAIN_DISPLAY_PROFILE_V1, DOMAIN_EVENT_V2, DOMAIN_NODE_BRIDGE_BIND_V1,
    DOMAIN_NODE_CENSUS_V1, DOMAIN_NODE_HEARTBEAT_V1, DOMAIN_NODE_PING_V1, DOMAIN_STATS_ROLLUP_V3,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;

pub const PROTOCOL_VERSION: u32 = 2;
/// How far ahead of a node's own clock an event's or a rollup's date may be when the node receives
/// it. A protocol constant: with a per-node value, nodes would keep different records.
pub const MAX_FUTURE_SKEW_MS: u64 = 300_000;
/// Format version of `SignedStatsRollup` (its `v` field). Version 3 uses hybrid Ed25519 + ML-DSA
/// signatures over `DOMAIN_STATS_ROLLUP_V3` and key ids in `node_pubkey`. A node only signs,
/// verifies, stores and serves the current version; any other is "unsupported", never "forged".
pub const ROLLUP_FORMAT_VERSION: u32 = 3;
/// Format version of `SignedNodeCensusRollup` and `NodeHeartbeatProof` (`v` field).
pub const NODE_CENSUS_FORMAT_VERSION: u32 = 1;
/// Format version of `SignedDisplayProfile` (`v` field).
pub const DISPLAY_PROFILE_FORMAT_VERSION: u32 = 1;
/// Maximum display name length in Unicode scalar values.
pub const MAX_DISPLAY_NAME_CHARS: usize = 64;
/// Maximum display name length in UTF-8 bytes.
pub const MAX_DISPLAY_NAME_BYTES: usize = 128;
/// Maximum Lamport hash-chain rename revisions per legacy `userID` (`5000 - rev >= 4744`).
pub const MAX_LEGACY_NAME_REV: u32 = 256;
/// Maximum monotonic rename revisions per native/node `pubkey` (effectively unlimited).
pub const MAX_PUBKEY_NAME_REV: u32 = 1_000_000;
/// Cap on required PoW bits for `SignedDisplayProfile` (aligned with `vote_pow_bits`).
pub const DISPLAY_PROFILE_MAX_POW_BITS: u32 = 14;
pub const MAX_VOTE_REV: u32 = 32;
pub const MAX_DESCRIPTION_LEN: usize = 256;
pub const MAX_REASON_LEN: usize = 256;
/// Hard protocol cap on the canonical (JCS) size of one unsigned event envelope. Every honest node
/// applies the same limit, so an accepted event can always be relayed inside one bounded page.
pub const MAX_EVENT_CANONICAL_BYTES: usize = 4096;
pub const MAX_SERVICE_LEN: usize = 32;
pub const MAX_ID_FIELD_LEN: usize = 64;

/// Reject any Unicode/ASCII control character (including `U+0000`) in identifier fields so SQLite
/// and PostgreSQL text columns always accept the exact same set of protocol records.
pub fn has_forbidden_id_chars(s: &str) -> bool {
    s.chars().any(|c| c.is_control())
}

/// Reject `U+0000` and control characters (allowing `\n` and `\t`) in human-readable text fields.
pub fn has_forbidden_text_chars(s: &str) -> bool {
    s.chars().any(|c| c == '\0' || (c.is_control() && c != '\n' && c != '\t'))
}

pub const VALID_CATEGORIES: &[&str] = &[
    "sponsor",
    "selfpromo",
    "exclusive_access",
    "interaction",
    "poi_highlight",
    "intro",
    "outro",
    "preview",
    "hook",
    "filler",
    "padding",
    "jumpscare",
    "music_offtopic",
    "chapter",
    // Mainline BilibiliSponsorBlock full-video AIGC labels
    "aigc_voiceover",
    "aigc_script",
    "aigc_video",
    "aigc_overall",
];

pub const VALID_ACTION_TYPES: &[&str] = &["skip", "mute", "full", "poi", "chapter"];

#[derive(Debug, Error)]
pub enum ProtocolError {
    #[error("unsupported protocol version: {0}")]
    UnsupportedVersion(u32),
    #[error("invalid payload for kind {0}: {1}")]
    InvalidPayload(String, String),
    #[error("event_id mismatch (computed {computed}, got {got})")]
    EventIdMismatch { computed: String, got: String },
    #[error("insufficient PoW: got {got} leading zero bits, required {required}")]
    InsufficientPow { got: u32, required: u32 },
    #[error("event too large: canonical size {size} bytes exceeds protocol maximum {max}")]
    EventTooLarge { size: usize, max: usize },
    #[error("future timestamp exceeds max skew ({skew_ms}ms > {max_ms}ms)")]
    FutureTimestamp { skew_ms: u64, max_ms: u64 },
    #[error("crypto error: {0}")]
    Crypto(#[from] CryptoError),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventOrigin {
    Native,
    Bridge,
}

impl EventOrigin {
    pub fn as_str(&self) -> &'static str {
        match self {
            EventOrigin::Native => "native",
            EventOrigin::Bridge => "bridge",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EventKind {
    #[serde(rename = "segment.submit")]
    SegmentSubmit,
    #[serde(rename = "segment.vote")]
    SegmentVote,
    #[serde(rename = "segment.cid_migrate")]
    SegmentCidMigrate,
    #[serde(rename = "trust.attest")]
    TrustAttest,
    /// A genesis key names the anchor nodes of its network (emergency epoch override, docs/ANCHORS.md).
    #[serde(rename = "council.appoint")]
    CouncilAppoint,
    /// An independent anchor-council resolution proposing additions/removals with a voting window.
    #[serde(rename = "council.propose")]
    CouncilPropose,
    /// An anchor node's explicit ballot (`approve` / `reject` / `abstain`) on an independent resolution.
    #[serde(rename = "council.vote")]
    CouncilVote,
}

impl EventKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            EventKind::SegmentSubmit => "segment.submit",
            EventKind::SegmentVote => "segment.vote",
            EventKind::SegmentCidMigrate => "segment.cid_migrate",
            EventKind::TrustAttest => "trust.attest",
            EventKind::CouncilAppoint => "council.appoint",
            EventKind::CouncilPropose => "council.propose",
            EventKind::CouncilVote => "council.vote",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SegmentSubmitPayload {
    pub video_id: String,
    #[serde(default)]
    pub cid: String,
    pub start_ms: u64,
    pub end_ms: u64,
    #[serde(default)]
    pub video_duration_ms: u64,
    pub category: String,
    #[serde(default = "default_action_type")]
    pub action_type: String,
    #[serde(default)]
    pub description: String,
    #[serde(default = "default_service")]
    pub service: String,
    /// Optional legacy hashed userID (populated only when origin == "bridge")
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub legacy_user_hash: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VoteType {
    Up,
    Down,
    Undo,
    Category,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SegmentVotePayload {
    /// Any valid segment identifier (64-hex SignedEvent ID or legacy genesis UUID string)
    pub target_uuid: String,
    /// Monotonic revision per (author, target_uuid), 1..=32
    pub rev: u32,
    pub vote_type: VoteType,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub category: Option<String>,
    #[serde(default = "default_service")]
    pub service: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub legacy_user_hash: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CidMigratePayload {
    pub video_id: String,
    pub old_cid: String,
    pub new_cid: String,
    #[serde(default = "default_service")]
    pub service: String,
    #[serde(default)]
    pub reason: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustSubjectType {
    Pubkey,
    LegacyUser,
    Segment,
    VideoCategory,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustAction {
    Trust,
    Ban,
    Hide,
    Lock,
    Revoke,
    /// Rule set 9: this key is a regular contributor (docs/ANCHORS.md section 4.1). Counted from
    /// rule set 9 on; a binary that does not know it declines the record.
    Regular,
}

/// Most additional subjects one `trust.attest` record names in `subject_ids` (the record still
/// fits `MAX_EVENT_CANONICAL_BYTES`).
pub const MAX_ATTEST_SUBJECT_IDS: usize = 50;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustAttestPayload {
    pub subject_type: TrustSubjectType,
    pub subject_id: String,
    pub action: TrustAction,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub category: Option<String>,
    /// Site scope (`None` for global `Pubkey`/`LegacyUser`; canonical built-in site for `VideoCategory`
    /// defaulting to `"Bilibili"` when omitted; optional canonical site for `Segment`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service: Option<String>,
    #[serde(default)]
    pub reason: String,
    /// Optional expiration unix ms (0 or None = no expiry)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
    /// Rule set 9: more subjects of the same statement, so that one record can speak about many
    /// keys. Only for `pubkey` subjects with `regular` or `revoke`: lowercase 64-hex key ids,
    /// strictly ascending, none of them `subject_id`, at most `MAX_ATTEST_SUBJECT_IDS`. Left out
    /// when empty, so records without it are byte for byte what they were.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub subject_ids: Vec<String>,
}

/// Most anchor nodes one appointment can name.
pub const MAX_ANCHORS: usize = 32;

/// Highest appointment and step number. Every JSON implementation reads integers up to here
/// exactly (2^53 - 1), which matters for clients that check the anchor list themselves.
pub const MAX_APPOINT_SEQ: u64 = (1 << 53) - 1;

/// Default voting window for an independent council resolution: 7 days.
pub const DEFAULT_RESOLUTION_VOTING_SECS: u64 = 7 * 86_400;
/// Minimum voting window on mainnet (with 3-day notice period): 3 days.
pub const MIN_MAINNET_RESOLUTION_VOTING_SECS: u64 = 3 * 86_400;
/// Maximum voting window for any council resolution: 30 days.
pub const MAX_RESOLUTION_VOTING_SECS: u64 = 30 * 86_400;
/// Maximum UTF-8 byte length of a council resolution reason.
pub const MAX_COUNCIL_REASON_BYTES: usize = 512;
/// Maximum UTF-8 byte length of a council vote rationale.
pub const MAX_COUNCIL_VOTE_REASON_BYTES: usize = 256;

fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

fn is_zero_u32(v: &u32) -> bool {
    *v == 0
}

/// `council.appoint`: an emergency appointment by a network's root genesis key(s) (`sub_epoch == 0`)
/// or by active child/delegate genesis key(s) (`sub_epoch >= 1`) authorized by the winning root
/// appointment at `epoch` (docs/ANCHORS.md).
///
/// Must have `seq == 0` and `epoch >= 1`. It starts a new `(epoch, sub_epoch)` and overrides
/// everything before it.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CouncilAppointPayload {
    /// The id of the network this is for. It is void anywhere else.
    pub network: String,
    /// Root (parent) epoch number (`1..=MAX_APPOINT_SEQ`).
    pub epoch: u64,
    /// Sub-epoch number (`0` for root/parent certificate appointments; `1..=MAX_APPOINT_SEQ` for
    /// child/delegate certificate appointments under `epoch`).
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub sub_epoch: u64,
    /// Must be 0 (genesis appointment).
    pub seq: u64,
    /// The node keys of the anchor nodes: the complete list, lowercase hex, sorted, no duplicates.
    pub anchors: Vec<String>,
    /// Optional in-network rules version activated by this appointment (preserves `network_id`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rules_version: Option<u32>,
    /// Optional sorted unique 64-hex child/delegate genesis keys (`0..=16`) authorized for `epoch`
    /// by a root appointment (`sub_epoch == 0`). Empty (`[]`) revokes/omits child certificates;
    /// forbidden when `sub_epoch > 0` (child certificates cannot sub-delegate).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub delegate_keys: Vec<String>,
    /// Number of distinct `delegate_keys` required to enact a child appointment (`sub_epoch >= 1`)
    /// under `epoch`. `0` (omitted) when `delegate_keys` is empty; `1..=delegate_keys.len()` otherwise.
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub delegates_required: u32,
}

/// `council.propose`: an independent council resolution proposing additions and/or removals of
/// anchor nodes (and/or an in-network rules version upgrade) within `(epoch, sub_epoch)`, with a
/// custom voting window `voting_secs`. Its `event_id` is the unique `resolution_id`. The proposer
/// holds an implicit initial `approve` ballot (`rev = 0`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CouncilProposePayload {
    /// Network id this resolution belongs to (64-hex).
    pub network: String,
    /// Root epoch number this resolution belongs to (0 before any genesis appointment; >= 1 after).
    pub epoch: u64,
    /// Sub-epoch number this resolution belongs to (0 under root epoch / definition; >= 1 after a child appointment).
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub sub_epoch: u64,
    /// Node keys to add (0..=MAX_ANCHORS, sorted, unique, lowercase 64-hex).
    #[serde(default)]
    pub add: Vec<String>,
    /// Node keys to remove (0..=MAX_ANCHORS, sorted, unique, lowercase 64-hex).
    #[serde(default)]
    pub remove: Vec<String>,
    /// Optional target rules version upgrade (`> current active_rules_version`, preserving `network_id`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rules_version: Option<u32>,
    /// Human-readable motivation / summary (UTF-8, max 512 bytes).
    #[serde(default)]
    pub reason: String,
    /// Voting window duration in seconds (protocol hard cap 1..=30 days; network floor enforced in `council.rs`).
    pub voting_secs: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CouncilVoteChoice {
    Approve,
    Reject,
    Abstain,
}

/// `council.vote`: an anchor node's explicit ballot on an independent resolution `resolution_id`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CouncilVotePayload {
    /// Network id (64-hex).
    pub network: String,
    /// Target `council.propose` `event_id` (64-hex).
    pub resolution_id: String,
    /// Explicit ballot choice: `approve` | `reject` | `abstain`.
    pub choice: CouncilVoteChoice,
    /// Monotonic LWW revision per `(author, resolution_id)` (`1..=32`).
    pub rev: u32,
    /// Optional brief rationale (UTF-8, max 256 bytes).
    #[serde(default)]
    pub reason: String,
}

fn is_lower_hex(s: &str) -> bool {
    s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_hex_key(s: &str) -> bool {
    s.len() == 64 && is_lower_hex(s)
}

/// Custom deserializer for optional wire `pubkey` (`docs/SIGNATURES.md` §3):
/// - Omitted field -> `#[serde(default)]` yields `None` (valid)
/// - Present string -> `Some(s)` (empty string `""` is rejected as invalid in Step 1)
/// - Explicit `"pubkey": null` -> mapped to `Some("")` so Step 1 marks that specific record invalid
///   rather than aborting JSON parsing of an entire multi-record page from a peer.
fn deserialize_wire_pubkey<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct WirePubkeyVisitor;
    impl<'de> serde::de::Visitor<'de> for WirePubkeyVisitor {
        type Value = Option<String>;
        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            f.write_str("a non-empty base64url public key string")
        }
        fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
            Ok(Some(v.to_string()))
        }
        fn visit_string<E: serde::de::Error>(self, v: String) -> Result<Self::Value, E> {
            Ok(Some(v))
        }
        fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
            Ok(Some(String::new()))
        }
        fn visit_none<E: serde::de::Error>(self) -> Result<Self::Value, E> {
            Ok(Some(String::new()))
        }
    }
    deserializer.deserialize_any(WirePubkeyVisitor)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedEvent {
    pub v: u32,
    pub kind: EventKind,
    pub origin: EventOrigin,
    pub author: String,
    pub created_at: u64,
    pub payload: Value,
    pub pow_nonce: u64,
    pub event_id: String,
    pub sig: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_wire_pubkey"
    )]
    pub pubkey: Option<String>,
}

#[derive(Debug, Clone)]
pub enum ParsedPayload {
    SegmentSubmit(SegmentSubmitPayload),
    SegmentVote(SegmentVotePayload),
    SegmentCidMigrate(CidMigratePayload),
    TrustAttest(TrustAttestPayload),
    CouncilAppoint(CouncilAppointPayload),
    CouncilPropose(CouncilProposePayload),
    CouncilVote(CouncilVotePayload),
}

impl SignedEvent {
    /// Construct, mine PoW (if `min_pow_bits > 0`), and sign a protocol event.
    pub fn build_and_sign(
        kp: &NodeKeyPair,
        origin: EventOrigin,
        kind: EventKind,
        payload: Value,
        created_at: u64,
        min_pow_bits: u32,
    ) -> Result<Self, ProtocolError> {
        // Validate BEFORE mining so an invalid or oversized payload never costs proof-of-work.
        validate_payload(kind, origin, &payload)?;
        let author = kp.pubkey_hex();
        let text = |nonce: u64| -> Result<String, ProtocolError> {
            Ok(canonical_json(&json!({
                "v": PROTOCOL_VERSION,
                "kind": kind,
                "origin": origin,
                "author": author,
                "created_at": created_at,
                "payload": payload,
                "pow_nonce": nonce,
            }))?)
        };
        // Checked once, before any work: the nonce is one digit now and can grow to 20.
        let size = text(0)?.len();
        if size + 19 > MAX_EVENT_CANONICAL_BYTES {
            return Err(ProtocolError::EventTooLarge {
                size,
                max: MAX_EVENT_CANONICAL_BYTES,
            });
        }
        let (nonce, event_id_bytes) = mine_pow(text, min_pow_bits)?;
        let event_id_hex = hex::encode(event_id_bytes);

        let sig = kp.sign_domain(DOMAIN_EVENT_V2, &event_id_bytes)?;
        let ev = SignedEvent {
            v: PROTOCOL_VERSION,
            kind,
            origin,
            author,
            created_at,
            payload,
            pow_nonce: nonce,
            event_id: event_id_hex,
            sig,
            pubkey: Some(kp.public_key_b64().to_string()),
        };
        Ok(ev)
    }

    /// Check that `event_id` is the SHA-256 of this envelope's canonical form (plus shapes and
    /// the protocol size cap). This is the part every honest node agrees on regardless of its
    /// configuration: a mismatch means whoever relayed the event relayed something forged.
    /// Only meaningful for `v == PROTOCOL_VERSION`.
    pub fn verify_event_id(&self) -> Result<[u8; 32], ProtocolError> {
        let _ = parse_hex_32(&self.author)?;
        let _ = decode_sig_b64(&self.sig)?;
        let _ = parse_hex_32(&self.event_id)?;

        let unsigned = json!({
            "v": self.v,
            "kind": self.kind,
            "origin": self.origin,
            "author": self.author,
            "created_at": self.created_at,
            "payload": self.payload,
            "pow_nonce": self.pow_nonce,
        });
        let canon = canonical_json(&unsigned)?;
        if canon.len() > MAX_EVENT_CANONICAL_BYTES {
            return Err(ProtocolError::EventTooLarge {
                size: canon.len(),
                max: MAX_EVENT_CANONICAL_BYTES,
            });
        }
        let computed_bytes = sha256_bytes(canon.as_bytes());
        let computed_hex = hex::encode(computed_bytes);
        if computed_hex != self.event_id {
            return Err(ProtocolError::EventIdMismatch {
                computed: computed_hex,
                got: self.event_id.clone(),
            });
        }
        Ok(computed_bytes)
    }

    /// Version check, `verify_event_id`, then payload rules.
    /// Does NOT run hybrid signature verification (call `verify_signature` or batch verify separately).
    pub fn verify_hash_and_payload(&self) -> Result<([u8; 32], ParsedPayload), ProtocolError> {
        if self.v != PROTOCOL_VERSION {
            return Err(ProtocolError::UnsupportedVersion(self.v));
        }
        let computed_bytes = self.verify_event_id()?;
        let parsed = self.parse_and_validate_payload()?;
        Ok((computed_bytes, parsed))
    }

    pub fn verify_signature(&self, event_id_bytes: &[u8; 32]) -> Result<(), ProtocolError> {
        let pk_b64 = self
            .pubkey
            .as_deref()
            .filter(|s| !s.is_empty())
            .ok_or(CryptoError::InvalidKeyLength)?;
        self.verify_signature_with_pubkey(pk_b64, event_id_bytes)
    }

    pub fn verify_signature_with_pubkey(
        &self,
        pk_b64: &str,
        event_id_bytes: &[u8; 32],
    ) -> Result<(), ProtocolError> {
        verify_hybrid_signature(pk_b64, &self.author, DOMAIN_EVENT_V2, event_id_bytes, &self.sig)?;
        Ok(())
    }

    pub fn check_pow(&self, event_id_bytes: &[u8; 32], required_bits: u32) -> Result<(), ProtocolError> {
        if required_bits == 0 {
            return Ok(());
        }
        let got = leading_zero_bits(event_id_bytes);
        if got < required_bits {
            return Err(ProtocolError::InsufficientPow {
                got,
                required: required_bits,
            });
        }
        Ok(())
    }

    pub fn check_future_skew(&self, now_ms: u64, max_skew_ms: u64) -> Result<(), ProtocolError> {
        if self.created_at > now_ms {
            let skew_ms = self.created_at - now_ms;
            if skew_ms > max_skew_ms {
                return Err(ProtocolError::FutureTimestamp {
                    skew_ms,
                    max_ms: max_skew_ms,
                });
            }
        }
        Ok(())
    }

    pub fn parse_and_validate_payload(&self) -> Result<ParsedPayload, ProtocolError> {
        validate_payload(self.kind, self.origin, &self.payload)
    }

    /// Deterministic logical scope (`"global"` or canonical built-in site name) derived purely
    /// from this event's validated payload with zero database lookups.
    pub fn logical_scope_from_parsed(parsed: &ParsedPayload) -> &'static str {
        match parsed {
            ParsedPayload::CouncilAppoint(_)
            | ParsedPayload::CouncilPropose(_)
            | ParsedPayload::CouncilVote(_) => crate::sites::GLOBAL_SCOPE,
            ParsedPayload::SegmentSubmit(p) => crate::sites::lookup_site_exact(&p.service)
                .map(|s| s.name)
                .unwrap_or(crate::sites::DEFAULT_SITE),
            ParsedPayload::SegmentVote(p) => crate::sites::lookup_site_exact(&p.service)
                .map(|s| s.name)
                .unwrap_or(crate::sites::DEFAULT_SITE),
            ParsedPayload::SegmentCidMigrate(p) => crate::sites::lookup_site_exact(&p.service)
                .map(|s| s.name)
                .unwrap_or(crate::sites::DEFAULT_SITE),
            ParsedPayload::TrustAttest(t) => match t.subject_type {
                TrustSubjectType::Pubkey
                | TrustSubjectType::LegacyUser
                | TrustSubjectType::Segment => crate::sites::GLOBAL_SCOPE,
                TrustSubjectType::VideoCategory => {
                    let svc = t.service.as_deref().unwrap_or(crate::sites::DEFAULT_SITE);
                    crate::sites::lookup_site_exact(svc)
                        .map(|s| s.name)
                        .unwrap_or(crate::sites::DEFAULT_SITE)
                }
            },
        }
    }

    pub fn logical_scope(&self) -> Result<&'static str, ProtocolError> {
        let parsed = self.parse_and_validate_payload()?;
        Ok(Self::logical_scope_from_parsed(&parsed))
    }

    pub fn target_uuid_for_index(&self, parsed: &ParsedPayload) -> Option<String> {
        match parsed {
            ParsedPayload::SegmentSubmit(_) => Some(self.event_id.clone()),
            ParsedPayload::SegmentVote(v) => Some(v.target_uuid.clone()),
            ParsedPayload::TrustAttest(t) if t.subject_type == TrustSubjectType::Segment => {
                Some(t.subject_id.clone())
            }
            ParsedPayload::CouncilVote(v) => Some(v.resolution_id.clone()),
            _ => None,
        }
    }
}

/// Validate a payload against the rules of its event kind. Pure function of `(kind, origin, payload)`
/// so it can run before proof-of-work mining as well as on receipt.
pub fn validate_payload(
    kind: EventKind,
    origin: EventOrigin,
    payload: &Value,
) -> Result<ParsedPayload, ProtocolError> {
    let kind_str = kind.as_str().to_string();
    match kind {
        EventKind::SegmentSubmit => {
            let p: SegmentSubmitPayload = serde_json::from_value(payload.clone())
                .map_err(|e| ProtocolError::InvalidPayload(kind_str.clone(), e.to_string()))?;
            let Some(site) = crate::sites::lookup_site_exact(&p.service) else {
                return Err(ProtocolError::InvalidPayload(
                    kind_str,
                    format!("unsupported service '{}'", p.service),
                ));
            };
            if !site.is_valid_video_id(&p.video_id) || has_forbidden_id_chars(&p.video_id) {
                return Err(ProtocolError::InvalidPayload(kind_str, "invalid video_id".into()));
            }
            if !site.uses_cid && !p.cid.is_empty() {
                return Err(ProtocolError::InvalidPayload(
                    kind_str,
                    format!("service '{}' does not use cid", site.name),
                ));
            }
            if p.cid.len() > 64 || has_forbidden_id_chars(&p.cid) {
                return Err(ProtocolError::InvalidPayload(kind_str, "invalid cid".into()));
            }
            if p.end_ms < p.start_ms {
                return Err(ProtocolError::InvalidPayload(kind_str, "end_ms < start_ms".into()));
            }
            if !site.allows_category(&p.category) {
                return Err(ProtocolError::InvalidPayload(
                    kind_str,
                    format!("unknown category '{}' for service '{}'", p.category, site.name),
                ));
            }
            if !site.allows_action_type(&p.action_type) {
                return Err(ProtocolError::InvalidPayload(
                    kind_str,
                    format!("unknown action_type '{}'", p.action_type),
                ));
            }
            if !site.allows_category_action(&p.category, &p.action_type) {
                return Err(ProtocolError::InvalidPayload(
                    kind_str,
                    format!(
                        "action_type '{}' not allowed for category '{}' on service '{}'",
                        p.action_type, p.category, site.name
                    ),
                ));
            }
            if p.action_type != "full" && p.action_type != "poi" && p.end_ms == p.start_ms {
                return Err(ProtocolError::InvalidPayload(
                    kind_str,
                    "zero-length segment only allowed for full/poi".into(),
                ));
            }
            if p.description.len() > MAX_DESCRIPTION_LEN || has_forbidden_text_chars(&p.description) {
                return Err(ProtocolError::InvalidPayload(
                    kind_str,
                    "description too long or contains control characters".into(),
                ));
            }
            if origin == EventOrigin::Native && p.legacy_user_hash.is_some() {
                return Err(ProtocolError::InvalidPayload(
                    kind_str,
                    "native events must not carry legacy_user_hash".into(),
                ));
            }
            if let Some(ref lh) = p.legacy_user_hash {
                if !is_valid_legacy_user_hash(lh) {
                    return Err(ProtocolError::InvalidPayload(
                        kind_str,
                        "legacy_user_hash must be 64 lowercase hex characters".into(),
                    ));
                }
            }
            Ok(ParsedPayload::SegmentSubmit(p))
        }
        EventKind::SegmentVote => {
            let p: SegmentVotePayload = serde_json::from_value(payload.clone())
                .map_err(|e| ProtocolError::InvalidPayload(kind_str.clone(), e.to_string()))?;
            let Some(site) = crate::sites::lookup_site_exact(&p.service) else {
                return Err(ProtocolError::InvalidPayload(
                    kind_str,
                    format!("unsupported service '{}'", p.service),
                ));
            };
            if p.target_uuid.is_empty()
                || p.target_uuid.len() > 128
                || has_forbidden_id_chars(&p.target_uuid)
            {
                return Err(ProtocolError::InvalidPayload(kind_str, "invalid target_uuid".into()));
            }
            if p.rev == 0 || p.rev > MAX_VOTE_REV {
                return Err(ProtocolError::InvalidPayload(
                    kind_str,
                    format!("rev must be 1..={MAX_VOTE_REV}"),
                ));
            }
            if p.vote_type == VoteType::Category {
                match &p.category {
                    Some(cat) if site.allows_category(cat) => {}
                    _ => {
                        return Err(ProtocolError::InvalidPayload(
                            kind_str,
                            format!(
                                "category vote requires valid category for service '{}'",
                                site.name
                            ),
                        ))
                    }
                }
            } else if p.category.is_some() {
                return Err(ProtocolError::InvalidPayload(
                    kind_str,
                    "category is only allowed on category votes".into(),
                ));
            }
            if origin == EventOrigin::Native && p.legacy_user_hash.is_some() {
                return Err(ProtocolError::InvalidPayload(
                    kind_str,
                    "native events must not carry legacy_user_hash".into(),
                ));
            }
            if let Some(ref lh) = p.legacy_user_hash {
                if !is_valid_legacy_user_hash(lh) {
                    return Err(ProtocolError::InvalidPayload(
                        kind_str,
                        "legacy_user_hash must be 64 lowercase hex characters".into(),
                    ));
                }
            }
            Ok(ParsedPayload::SegmentVote(p))
        }
        EventKind::SegmentCidMigrate => {
            let p: CidMigratePayload = serde_json::from_value(payload.clone())
                .map_err(|e| ProtocolError::InvalidPayload(kind_str.clone(), e.to_string()))?;
            let Some(site) = crate::sites::lookup_site_exact(&p.service) else {
                return Err(ProtocolError::InvalidPayload(
                    kind_str,
                    format!("unsupported service '{}'", p.service),
                ));
            };
            if !site.uses_cid {
                return Err(ProtocolError::InvalidPayload(
                    kind_str,
                    format!("service '{}' does not support cid_migrate", site.name),
                ));
            }
            if !site.is_valid_video_id(&p.video_id)
                || p.old_cid.is_empty()
                || p.new_cid.is_empty()
                || p.old_cid == p.new_cid
            {
                return Err(ProtocolError::InvalidPayload(kind_str, "invalid cid_migrate fields".into()));
            }
            if p.video_id.len() > MAX_ID_FIELD_LEN
                || p.old_cid.len() > MAX_ID_FIELD_LEN
                || p.new_cid.len() > MAX_ID_FIELD_LEN
                || has_forbidden_id_chars(&p.video_id)
                || has_forbidden_id_chars(&p.old_cid)
                || has_forbidden_id_chars(&p.new_cid)
            {
                return Err(ProtocolError::InvalidPayload(kind_str, "cid_migrate field invalid or too long".into()));
            }
            if p.reason.len() > MAX_REASON_LEN || has_forbidden_text_chars(&p.reason) {
                return Err(ProtocolError::InvalidPayload(
                    kind_str,
                    "reason too long or contains control characters".into(),
                ));
            }
            Ok(ParsedPayload::SegmentCidMigrate(p))
        }
        EventKind::TrustAttest => {
            let p: TrustAttestPayload = serde_json::from_value(payload.clone())
                .map_err(|e| ProtocolError::InvalidPayload(kind_str.clone(), e.to_string()))?;
            p.validate(&kind_str)?;
            Ok(ParsedPayload::TrustAttest(p))
        }
        EventKind::CouncilAppoint => {
            let p: CouncilAppointPayload = serde_json::from_value(payload.clone())
                .map_err(|e| ProtocolError::InvalidPayload(kind_str.clone(), e.to_string()))?;
            if origin != EventOrigin::Native {
                return Err(ProtocolError::InvalidPayload(kind_str, "must be a native event".into()));
            }
            if !is_hex_key(&p.network) {
                return Err(ProtocolError::InvalidPayload(kind_str, "invalid network id".into()));
            }
            if p.seq != 0 || p.epoch == 0 || p.epoch > MAX_APPOINT_SEQ || p.sub_epoch > MAX_APPOINT_SEQ {
                return Err(ProtocolError::InvalidPayload(
                    kind_str,
                    format!(
                        "council.appoint requires seq=0, epoch in 1..={MAX_APPOINT_SEQ}, and sub_epoch in 0..={MAX_APPOINT_SEQ}"
                    ),
                ));
            }
            if p.sub_epoch > 0 {
                if !p.delegate_keys.is_empty() || p.delegates_required != 0 {
                    return Err(ProtocolError::InvalidPayload(
                        kind_str,
                        "child appointments (sub_epoch >= 1) cannot authorize or modify delegate_keys".into(),
                    ));
                }
            } else if p.delegate_keys.is_empty() {
                if p.delegates_required != 0 {
                    return Err(ProtocolError::InvalidPayload(
                        kind_str,
                        "delegates_required must be 0 when delegate_keys is empty".into(),
                    ));
                }
            } else {
                let max_del = crate::network::MAX_GENESIS_KEYS;
                let valid_delegates = p.delegate_keys.len() <= max_del
                    && p.delegate_keys.iter().all(|k| is_hex_key(k))
                    && p.delegate_keys.windows(2).all(|w| w[0] < w[1]);
                if !valid_delegates {
                    return Err(ProtocolError::InvalidPayload(
                        kind_str,
                        format!("delegate_keys must be 1..={max_del} sorted unique 64-hex keys"),
                    ));
                }
                if p.delegates_required == 0 || (p.delegates_required as usize) > p.delegate_keys.len() {
                    return Err(ProtocolError::InvalidPayload(
                        kind_str,
                        format!(
                            "delegates_required must be in 1..={} (got {})",
                            p.delegate_keys.len(),
                            p.delegates_required
                        ),
                    ));
                }
            }
            let well_formed = !p.anchors.is_empty()
                && p.anchors.len() <= MAX_ANCHORS
                && p.anchors.iter().all(|k| is_hex_key(k))
                && p.anchors.windows(2).all(|w| w[0] < w[1]);
            if !well_formed {
                return Err(ProtocolError::InvalidPayload(
                    kind_str,
                    format!("anchors must be 1..={MAX_ANCHORS} node keys, sorted, without duplicates"),
                ));
            }
            if let Some(v) = p.rules_version {
                if !(crate::network::RULES_VERSION..=crate::network::MAX_FUTURE_RULES_VERSION)
                    .contains(&v)
                {
                    return Err(ProtocolError::InvalidPayload(
                        kind_str,
                        format!(
                            "rules_version must be in {}..={}",
                            crate::network::RULES_VERSION,
                            crate::network::MAX_FUTURE_RULES_VERSION
                        ),
                    ));
                }
            }
            Ok(ParsedPayload::CouncilAppoint(p))
        }
        EventKind::CouncilPropose => {
            let p: CouncilProposePayload = serde_json::from_value(payload.clone())
                .map_err(|e| ProtocolError::InvalidPayload(kind_str.clone(), e.to_string()))?;
            if origin != EventOrigin::Native {
                return Err(ProtocolError::InvalidPayload(kind_str, "must be a native event".into()));
            }
            if !is_hex_key(&p.network) {
                return Err(ProtocolError::InvalidPayload(kind_str, "invalid network id".into()));
            }
            if p.epoch > MAX_APPOINT_SEQ || p.sub_epoch > MAX_APPOINT_SEQ {
                return Err(ProtocolError::InvalidPayload(
                    kind_str,
                    format!("epoch and sub_epoch must each be at most {MAX_APPOINT_SEQ}"),
                ));
            }
            if p.epoch == 0 && p.sub_epoch > 0 {
                return Err(ProtocolError::InvalidPayload(
                    kind_str,
                    "sub_epoch must be 0 when epoch is 0".into(),
                ));
            }
            if p.add.is_empty() && p.remove.is_empty() && p.rules_version.is_none() {
                return Err(ProtocolError::InvalidPayload(
                    kind_str,
                    "resolution must specify at least one key to add/remove or a rules_version upgrade"
                        .into(),
                ));
            }
            if let Some(v) = p.rules_version {
                if !(crate::network::RULES_VERSION + 1..=crate::network::MAX_FUTURE_RULES_VERSION)
                    .contains(&v)
                {
                    return Err(ProtocolError::InvalidPayload(
                        kind_str,
                        format!(
                            "rules_version upgrade must be in {}..={}",
                            crate::network::RULES_VERSION + 1,
                            crate::network::MAX_FUTURE_RULES_VERSION
                        ),
                    ));
                }
            }
            let valid_list = |xs: &[String]| {
                xs.len() <= MAX_ANCHORS
                    && xs.iter().all(|k| is_hex_key(k))
                    && xs.windows(2).all(|w| w[0] < w[1])
            };
            if !valid_list(&p.add) || !valid_list(&p.remove) {
                return Err(ProtocolError::InvalidPayload(
                    kind_str,
                    format!("add/remove must each be 0..={MAX_ANCHORS} sorted unique 64-hex keys"),
                ));
            }
            if p.add.iter().any(|k| p.remove.contains(k)) {
                return Err(ProtocolError::InvalidPayload(
                    kind_str,
                    "add and remove lists must be disjoint".into(),
                ));
            }
            if p.voting_secs == 0 || p.voting_secs > MAX_RESOLUTION_VOTING_SECS {
                return Err(ProtocolError::InvalidPayload(
                    kind_str,
                    format!("voting_secs must be in 1..={MAX_RESOLUTION_VOTING_SECS}"),
                ));
            }
            if p.reason.len() > MAX_COUNCIL_REASON_BYTES
                || p.reason.chars().any(|c| c.is_control() && c != '\n' && c != '\t')
            {
                return Err(ProtocolError::InvalidPayload(
                    kind_str,
                    format!("reason must be at most {MAX_COUNCIL_REASON_BYTES} bytes without control characters"),
                ));
            }
            Ok(ParsedPayload::CouncilPropose(p))
        }
        EventKind::CouncilVote => {
            let p: CouncilVotePayload = serde_json::from_value(payload.clone())
                .map_err(|e| ProtocolError::InvalidPayload(kind_str.clone(), e.to_string()))?;
            if origin != EventOrigin::Native {
                return Err(ProtocolError::InvalidPayload(kind_str, "must be a native event".into()));
            }
            if !is_hex_key(&p.network) {
                return Err(ProtocolError::InvalidPayload(kind_str, "invalid network id".into()));
            }
            if !is_hex_key(&p.resolution_id) {
                return Err(ProtocolError::InvalidPayload(kind_str, "invalid resolution_id".into()));
            }
            if p.rev == 0 || p.rev > MAX_VOTE_REV {
                return Err(ProtocolError::InvalidPayload(
                    kind_str,
                    format!("rev must be 1..={MAX_VOTE_REV}"),
                ));
            }
            if p.reason.len() > MAX_COUNCIL_VOTE_REASON_BYTES
                || p.reason.chars().any(|c| c.is_control() && c != '\n' && c != '\t')
            {
                return Err(ProtocolError::InvalidPayload(
                    kind_str,
                    format!("reason must be at most {MAX_COUNCIL_VOTE_REASON_BYTES} bytes without control characters"),
                ));
            }
            Ok(ParsedPayload::CouncilVote(p))
        }
    }
}


/// `service` is a short ASCII label ("Bilibili", "YouTube", ...), never free text.
pub fn is_valid_service(service: &str) -> bool {
    !service.is_empty()
        && service.len() <= MAX_SERVICE_LEN
        && service.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Legacy public user IDs are the 64-char lowercase hex output of mainline `getHash(userID, 5000)`.
pub fn is_valid_legacy_user_hash(lh: &str) -> bool {
    lh.len() == 64 && lh.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

impl TrustAttestPayload {
    pub fn validate(&self, ctx: &str) -> Result<(), ProtocolError> {
        if self.subject_id.is_empty()
            || self.subject_id.len() > 128
            || has_forbidden_id_chars(&self.subject_id)
        {
            return Err(ProtocolError::InvalidPayload(
                ctx.into(),
                "invalid subject_id".into(),
            ));
        }
        if self.reason.len() > MAX_REASON_LEN || has_forbidden_text_chars(&self.reason) {
            return Err(ProtocolError::InvalidPayload(
                ctx.into(),
                "reason too long or contains control characters".into(),
            ));
        }
        if self.subject_type == TrustSubjectType::Pubkey {
            let _ = parse_hex_32(&self.subject_id)?;
        }
        if self.action == TrustAction::Regular && self.subject_type != TrustSubjectType::Pubkey {
            return Err(ProtocolError::InvalidPayload(
                ctx.into(),
                "regular is a statement about a pubkey".into(),
            ));
        }
        if !self.subject_ids.is_empty() {
            if self.subject_type != TrustSubjectType::Pubkey
                || !matches!(self.action, TrustAction::Regular | TrustAction::Revoke)
            {
                return Err(ProtocolError::InvalidPayload(
                    ctx.into(),
                    "subject_ids is for regular or revoke statements about pubkeys".into(),
                ));
            }
            if self.subject_ids.len() > MAX_ATTEST_SUBJECT_IDS {
                return Err(ProtocolError::InvalidPayload(
                    ctx.into(),
                    format!("subject_ids names more than {MAX_ATTEST_SUBJECT_IDS} keys"),
                ));
            }
            let first = self.subject_id.to_ascii_lowercase();
            let mut prev: Option<&str> = None;
            for id in &self.subject_ids {
                let _ = parse_hex_32(id)?;
                let lower = !id.bytes().any(|b| b.is_ascii_uppercase());
                if !lower || *id == first || prev.is_some_and(|p| p >= id.as_str()) {
                    return Err(ProtocolError::InvalidPayload(
                        ctx.into(),
                        "subject_ids must be lowercase, strictly ascending and not repeat subject_id"
                            .into(),
                    ));
                }
                prev = Some(id);
            }
        }
        match self.subject_type {
            TrustSubjectType::Pubkey
            | TrustSubjectType::LegacyUser
            | TrustSubjectType::Segment => {
                if self.service.is_some() {
                    return Err(ProtocolError::InvalidPayload(
                        ctx.into(),
                        "global trust rule (pubkey/legacy_user/segment) must not specify service"
                            .into(),
                    ));
                }
            }
            TrustSubjectType::VideoCategory => {
                let svc = self.service.as_deref().unwrap_or(crate::sites::DEFAULT_SITE);
                let Some(site) = crate::sites::lookup_site_exact(svc) else {
                    return Err(ProtocolError::InvalidPayload(
                        ctx.into(),
                        format!("unsupported service '{svc}' in video_category trust rule"),
                    ));
                };
                if !site.is_valid_video_id(&self.subject_id) {
                    return Err(ProtocolError::InvalidPayload(
                        ctx.into(),
                        format!("invalid video_id for service '{}'", site.name),
                    ));
                }
                match &self.category {
                    Some(cat) if site.allows_category(cat) => {}
                    _ => {
                        return Err(ProtocolError::InvalidPayload(
                            ctx.into(),
                            format!(
                                "video_category trust rule requires valid category for service '{}'",
                                site.name
                            ),
                        ))
                    }
                }
            }
        }
        if self.subject_type != TrustSubjectType::VideoCategory {
            if let Some(cat) = &self.category {
                // Not interpreted for these rule types; only bounded, so a list written for a newer
                // category set is not rejected as a whole by older nodes.
                if cat.len() > MAX_ID_FIELD_LEN || has_forbidden_id_chars(cat) {
                    return Err(ProtocolError::InvalidPayload(
                        ctx.into(),
                        "category invalid or too long in trust rule".into(),
                    ));
                }
            }
        }
        Ok(())
    }
}

/// Cumulative skip counter entry for a single segment on one `Asia/Shanghai` calendar day.
/// Note: `saved_ms` is intentionally NOT transmitted over the wire — every receiving peer
/// computes `saved_ms` deterministically from its own verified `segments_view` to prevent forgery.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DailySkipEntry {
    pub segment_id: String,
    pub skips: u64,
}

/// Signed, cumulative, state-based G-Counter CRDT daily skip rollup published by a federation node.
/// Convergence rule across peers: deterministic total order `(rev, updated_at, rollup_hash)` per
/// `(stat_date, node_pubkey)` guarantees Strong Eventual Consistency and strict idempotency under
/// retries, out-of-order delivery, and multi-hop gossip.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedStatsRollup {
    pub v: u32,
    pub node_pubkey: String,
    /// Canonical built-in site name (`"Bilibili"`, `"YouTube"`, ...).
    #[serde(default = "default_service")]
    pub service: String,
    /// Calendar date in `Asia/Shanghai` (`UTC+08:00`), format `YYYY-MM-DD`
    pub stat_date: String,
    /// Strictly monotonic revision counter per `(service, node_pubkey, stat_date)` (>= 1)
    pub rev: u64,
    pub updated_at: u64,
    /// Strictly sorted by `segment_id` ascending, unique, `skips > 0`
    pub entries: Vec<DailySkipEntry>,
    pub pow_nonce: u64,
    pub rollup_hash: String,
    pub sig: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_wire_pubkey"
    )]
    pub pubkey: Option<String>,
}

impl SignedStatsRollup {
    /// Canonicalize entries (sort by `segment_id`), mine optional PoW, and sign with `DOMAIN_STATS_ROLLUP_V3`
    /// for the default `"Bilibili"` site.
    pub fn build_and_sign(
        kp: &NodeKeyPair,
        stat_date: String,
        rev: u64,
        updated_at: u64,
        entries: Vec<DailySkipEntry>,
        min_pow_bits: u32,
    ) -> Result<Self, ProtocolError> {
        Self::build_and_sign_for_service(
            kp,
            crate::sites::DEFAULT_SITE.to_string(),
            stat_date,
            rev,
            updated_at,
            entries,
            min_pow_bits,
        )
    }

    /// Canonicalize entries, mine optional PoW, and sign a per-site stats rollup.
    pub fn build_and_sign_for_service(
        kp: &NodeKeyPair,
        service: String,
        stat_date: String,
        rev: u64,
        updated_at: u64,
        mut entries: Vec<DailySkipEntry>,
        min_pow_bits: u32,
    ) -> Result<Self, ProtocolError> {
        let Some(site) = crate::sites::lookup_site_exact(&service) else {
            return Err(ProtocolError::InvalidPayload(
                "stats_rollup".into(),
                format!("unsupported service '{service}'"),
            ));
        };
        let service = site.name.to_string();
        if rev == 0 {
            return Err(ProtocolError::InvalidPayload(
                "stats_rollup".into(),
                "rev must be >= 1".into(),
            ));
        }
        if parse_cst_date(&stat_date).is_none() {
            return Err(ProtocolError::InvalidPayload(
                "stats_rollup".into(),
                "invalid stat_date (expected YYYY-MM-DD)".into(),
            ));
        }
        entries.retain(|e| !e.segment_id.is_empty() && e.segment_id.len() <= 128 && e.skips > 0);
        entries.sort_by(|a, b| a.segment_id.cmp(&b.segment_id));
        entries.dedup_by(|a, b| {
            if a.segment_id == b.segment_id {
                b.skips = b.skips.max(a.skips);
                true
            } else {
                false
            }
        });

        let node_pubkey = kp.pubkey_hex();
        // The entry list is hashed ONCE; proof-of-work then iterates over a small fixed-size header,
        // so signing cost no longer grows with the number of entries.
        let entries_hash = rollup_entries_hash(&entries)?;
        let (nonce, hash_bytes) = mine_pow(
            |nonce| {
                rollup_header_canon(
                    ROLLUP_FORMAT_VERSION,
                    &node_pubkey,
                    &service,
                    &stat_date,
                    rev,
                    updated_at,
                    entries.len(),
                    &entries_hash,
                    nonce,
                )
            },
            min_pow_bits,
        )?;
        let hash_hex = hex::encode(hash_bytes);

        let sig = kp.sign_domain(DOMAIN_STATS_ROLLUP_V3, &hash_bytes)?;
        let rollup = Self {
            v: ROLLUP_FORMAT_VERSION,
            node_pubkey,
            service,
            stat_date,
            rev,
            updated_at,
            entries,
            pow_nonce: nonce,
            rollup_hash: hash_hex,
            sig,
            pubkey: Some(kp.public_key_b64().to_string()),
        };
        Ok(rollup)
    }

    /// Validate version, hex/base64url shapes, service, date format, strict sorted uniqueness of entries, caps, and canonical SHA-256.
    /// Does NOT verify hybrid signature (call `verify_signature` or batch verify separately).
    pub fn verify_hash_and_structure(
        &self,
        max_entries: usize,
    ) -> Result<[u8; 32], ProtocolError> {
        if self.v != ROLLUP_FORMAT_VERSION {
            return Err(ProtocolError::UnsupportedVersion(self.v));
        }
        let _ = parse_hex_32(&self.node_pubkey)?;
        let _ = parse_hex_32(&self.rollup_hash)?;
        let _ = decode_sig_b64(&self.sig)?;
        if crate::sites::lookup_site_exact(&self.service).is_none() {
            return Err(ProtocolError::InvalidPayload(
                "stats_rollup".into(),
                format!("unsupported service '{}'", self.service),
            ));
        }
        if self.rev == 0 {
            return Err(ProtocolError::InvalidPayload(
                "stats_rollup".into(),
                "rev must be >= 1".into(),
            ));
        }
        validate_stat_date_bounds("stats_rollup", &self.stat_date, self.updated_at)?;
        if self.entries.len() > max_entries {
            return Err(ProtocolError::InvalidPayload(
                "stats_rollup".into(),
                format!("entries count {} exceeds max {}", self.entries.len(), max_entries),
            ));
        }
        let mut prev_id: Option<&str> = None;
        for e in &self.entries {
            if e.segment_id.is_empty()
                || e.segment_id.len() > 128
                || has_forbidden_id_chars(&e.segment_id)
            {
                return Err(ProtocolError::InvalidPayload(
                    "stats_rollup".into(),
                    "invalid segment_id in rollup entry".into(),
                ));
            }
            if e.skips == 0 {
                return Err(ProtocolError::InvalidPayload(
                    "stats_rollup".into(),
                    "rollup entry skips must be > 0".into(),
                ));
            }
            if let Some(prev) = prev_id {
                if e.segment_id.as_str() <= prev {
                    return Err(ProtocolError::InvalidPayload(
                        "stats_rollup".into(),
                        "rollup entries must be strictly sorted and unique by segment_id".into(),
                    ));
                }
            }
            prev_id = Some(&e.segment_id);
        }

        let entries_hash = rollup_entries_hash(&self.entries)?;
        let canon = rollup_header_canon(
            self.v,
            &self.node_pubkey,
            &self.service,
            &self.stat_date,
            self.rev,
            self.updated_at,
            self.entries.len(),
            &entries_hash,
            self.pow_nonce,
        )?;
        let computed = sha256_bytes(canon.as_bytes());
        let computed_hex = hex::encode(computed);
        if computed_hex != self.rollup_hash {
            return Err(ProtocolError::EventIdMismatch {
                computed: computed_hex,
                got: self.rollup_hash.clone(),
            });
        }
        Ok(computed)
    }

    pub fn verify_signature(&self, hash32: &[u8; 32]) -> Result<(), ProtocolError> {
        let pk_b64 = self
            .pubkey
            .as_deref()
            .filter(|s| !s.is_empty())
            .ok_or(CryptoError::InvalidKeyLength)?;
        self.verify_signature_with_pubkey(pk_b64, hash32)
    }

    pub fn verify_signature_with_pubkey(
        &self,
        pk_b64: &str,
        hash32: &[u8; 32],
    ) -> Result<(), ProtocolError> {
        verify_hybrid_signature(
            pk_b64,
            &self.node_pubkey,
            DOMAIN_STATS_ROLLUP_V3,
            hash32,
            &self.sig,
        )?;
        Ok(())
    }

    pub fn check_pow(&self, hash32: &[u8; 32], required_bits: u32) -> Result<(), ProtocolError> {
        if required_bits == 0 {
            return Ok(());
        }
        let got = leading_zero_bits(hash32);
        if got < required_bits {
            return Err(ProtocolError::InsufficientPow {
                got,
                required: required_bits,
            });
        }
        Ok(())
    }

    pub fn check_future_skew(&self, now_ms: u64, max_skew_ms: u64) -> Result<(), ProtocolError> {
        if self.updated_at > now_ms {
            let skew_ms = self.updated_at - now_ms;
            if skew_ms > max_skew_ms {
                return Err(ProtocolError::FutureTimestamp {
                    skew_ms,
                    max_ms: max_skew_ms,
                });
            }
        }
        Ok(())
    }

    /// Guard against future-dated or ancient backfill rollups.
    /// Allows `today_cst - max_age_days <= stat_date <= today_cst + 1` (1-day clock tolerance).
    pub fn check_date_window(&self, now_ms: u64, max_age_days: u32) -> Result<(), ProtocolError> {
        let Some(entry_day) = parse_cst_date(&self.stat_date) else {
            return Err(ProtocolError::InvalidPayload(
                "stats_rollup".into(),
                "invalid stat_date".into(),
            ));
        };
        let today_day = unix_ms_to_cst_day_index(now_ms);
        if entry_day > today_day + 1 {
            return Err(ProtocolError::InvalidPayload(
                "stats_rollup".into(),
                format!("stat_date '{}' is in the future", self.stat_date),
            ));
        }
        if max_age_days > 0 && entry_day < today_day - max_age_days as i64 {
            return Err(ProtocolError::InvalidPayload(
                "stats_rollup".into(),
                format!("stat_date '{}' exceeds max age ({max_age_days}d)", self.stat_date),
            ));
        }
        Ok(())
    }

    pub fn total_skips(&self) -> u64 {
        self.entries
            .iter()
            .fold(0u64, |acc, e| acc.saturating_add(e.skips))
    }

    pub fn max_entry_skips(&self) -> u64 {
        self.entries.iter().map(|e| e.skips).max().unwrap_or(0)
    }
}

/// SHA-256 (hex) over the canonical JSON of the sorted entry list.
fn rollup_entries_hash(entries: &[DailySkipEntry]) -> Result<String, ProtocolError> {
    let canon = canonical_json(&json!(entries))?;
    Ok(hex::encode(sha256_bytes(canon.as_bytes())))
}

/// Canonical signed header of a stats rollup:
/// - Default site (`"Bilibili"`): `SHA-256(JCS({v, node_pubkey, stat_date, rev, updated_at, entries_count, entries_hash, pow_nonce}))`
///   (preserving byte-for-byte compatibility with v3 vectors and pre-v8 upgraded DB rows).
/// - Non-default sites (e.g. `"YouTube"`): includes `"service": service` in the JCS header object.
/// Because `service` is strictly validated against `BUILTIN_SITES`, the 8-key and 9-key preimages
/// are strictly disjoint and collision-free across sites.
#[allow(clippy::too_many_arguments)]
fn rollup_header_canon(
    v: u32,
    node_pubkey: &str,
    service: &str,
    stat_date: &str,
    rev: u64,
    updated_at: u64,
    entries_count: usize,
    entries_hash: &str,
    pow_nonce: u64,
) -> Result<String, ProtocolError> {
    let mut obj = serde_json::Map::with_capacity(9);
    obj.insert("v".into(), json!(v));
    obj.insert("node_pubkey".into(), json!(node_pubkey));
    if service != crate::sites::DEFAULT_SITE {
        obj.insert("service".into(), json!(service));
    }
    obj.insert("stat_date".into(), json!(stat_date));
    obj.insert("rev".into(), json!(rev));
    obj.insert("updated_at".into(), json!(updated_at));
    obj.insert("entries_count".into(), json!(entries_count as u64));
    obj.insert("entries_hash".into(), json!(entries_hash));
    obj.insert("pow_nonce".into(), json!(pow_nonce));
    Ok(canonical_json(&Value::Object(obj))?)
}

/// Verified reachability tier of a running node witnessed on a given `Asia/Shanghai` date.
/// Ordering satisfies `Nat < Public` so verified public reachability dominates NAT when merging.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeReachability {
    Nat,
    Public,
}

impl NodeReachability {
    pub fn as_str(&self) -> &'static str {
        match self {
            NodeReachability::Nat => "nat",
            NodeReachability::Public => "public",
        }
    }

    pub fn from_db_str(s: &str) -> Self {
        if s == "public" {
            NodeReachability::Public
        } else {
            NodeReachability::Nat
        }
    }
}

fn is_valid_node_version(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 32
        && s.bytes().all(|b| (0x21..=0x7e).contains(&b))
}

fn is_valid_public_url_field(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && (s.starts_with("https://") || s.starts_with("http://"))
        && s.bytes().all(|b| (0x21..=0x7e).contains(&b))
}

/// Canonical 32-byte digest for bilateral `node_pubkey <-> bridge_pubkey` ownership proof.
pub fn node_bridge_bind_hash(
    network_id: &str,
    node_pubkey: &str,
    bridge_pubkey: &str,
) -> Result<[u8; 32], ProtocolError> {
    let canon = canonical_json(&json!({
        "bridge_pubkey": bridge_pubkey,
        "network_id": network_id,
        "node_pubkey": node_pubkey,
    }))?;
    Ok(sha256_bytes(canon.as_bytes()))
}

pub fn sign_node_bridge_bind(
    bridge_kp: &NodeKeyPair,
    network_id: &str,
    node_pubkey: &str,
) -> Result<String, ProtocolError> {
    let hash32 = node_bridge_bind_hash(network_id, node_pubkey, &bridge_kp.pubkey_hex())?;
    Ok(bridge_kp.sign_domain(DOMAIN_NODE_BRIDGE_BIND_V1, &hash32)?)
}

pub fn verify_node_bridge_bind(
    bridge_pubkey_b64: &str,
    bridge_pubkey: &str,
    network_id: &str,
    node_pubkey: &str,
    sig_b64: &str,
) -> Result<(), ProtocolError> {
    let _ = parse_hex_32(network_id)?;
    let _ = parse_hex_32(node_pubkey)?;
    let _ = parse_hex_32(bridge_pubkey)?;
    if node_pubkey == bridge_pubkey {
        return Err(ProtocolError::InvalidPayload(
            "node_bridge_bind".into(),
            "node_pubkey and bridge_pubkey must be distinct".into(),
        ));
    }
    let hash32 = node_bridge_bind_hash(network_id, node_pubkey, bridge_pubkey)?;
    verify_hybrid_signature(
        bridge_pubkey_b64,
        bridge_pubkey,
        DOMAIN_NODE_BRIDGE_BIND_V1,
        &hash32,
        sig_b64,
    )?;
    Ok(())
}

/// Earliest accepted `stat_date` for signed stats and node census rollups, blocking
/// multi-decade historical backfills (1970–2024) by a compromised anchor key.
pub const MIN_VALID_STAT_DATE: &str = "2025-01-01";

/// Validate `stat_date` format, lower bound (`>= 2025-01-01`), and consistency with `updated_at`
/// (`stat_date` must lie within `[cst_day(updated_at) - 7, cst_day(updated_at) + 1]`).
pub fn validate_stat_date_bounds(
    kind: &str,
    stat_date: &str,
    updated_at: u64,
) -> Result<(), ProtocolError> {
    let Some(entry_day) = parse_cst_date(stat_date) else {
        return Err(ProtocolError::InvalidPayload(
            kind.into(),
            format!("invalid stat_date '{stat_date}'"),
        ));
    };
    let min_day = parse_cst_date(MIN_VALID_STAT_DATE).unwrap();
    if entry_day < min_day {
        return Err(ProtocolError::InvalidPayload(
            kind.into(),
            format!("stat_date '{stat_date}' predates minimum {MIN_VALID_STAT_DATE}"),
        ));
    }
    let upd_day = unix_ms_to_cst_day_index(updated_at);
    if entry_day < upd_day - 7 || entry_day > upd_day + 1 {
        return Err(ProtocolError::InvalidPayload(
            kind.into(),
            format!(
                "stat_date '{stat_date}' is outside [updated_at - 7d, updated_at + 1d] window"
            ),
        ));
    }
    Ok(())
}

/// Canonical 32-byte digest signed by `node_kp` when answering `GET /fed/v1/info?challenge=...`.
/// When `target_url` is provided, it is cryptographically bound into the challenge preimage so a
/// reverse proxy cannot relay a victim node's challenge response to hijack its `public_url`.
pub fn node_ping_challenge_hash(
    network_id: &str,
    genesis_hash: &str,
    node_pubkey: &str,
    bridge_pubkey: &str,
    challenge: &str,
    established: bool,
    target_url: Option<&str>,
) -> Result<[u8; 32], ProtocolError> {
    let mut obj = serde_json::Map::with_capacity(7);
    obj.insert("bridge_pubkey".into(), json!(bridge_pubkey));
    obj.insert("challenge".into(), json!(challenge));
    obj.insert("established".into(), json!(established));
    obj.insert("genesis_hash".into(), json!(genesis_hash));
    obj.insert("network_id".into(), json!(network_id));
    obj.insert("node_pubkey".into(), json!(node_pubkey));
    if let Some(url) = target_url.filter(|u| !u.is_empty()) {
        obj.insert("target_url".into(), json!(url));
    }
    let canon = canonical_json(&Value::Object(obj))?;
    Ok(sha256_bytes(canon.as_bytes()))
}

#[allow(clippy::too_many_arguments)]
pub fn sign_node_ping_challenge(
    node_kp: &NodeKeyPair,
    network_id: &str,
    genesis_hash: &str,
    bridge_pubkey: &str,
    challenge: &str,
    established: bool,
    target_url: Option<&str>,
) -> Result<String, ProtocolError> {
    let hash32 = node_ping_challenge_hash(
        network_id,
        genesis_hash,
        &node_kp.pubkey_hex(),
        bridge_pubkey,
        challenge,
        established,
        target_url,
    )?;
    Ok(node_kp.sign_domain(DOMAIN_NODE_PING_V1, &hash32)?)
}

/// Verify a live `/fed/v1/info?challenge=...` signature and return the verified node suite (`1` or `2`).
#[allow(clippy::too_many_arguments)]
pub fn verify_node_ping_challenge(
    node_pubkey_b64: &str,
    node_pubkey: &str,
    network_id: &str,
    genesis_hash: &str,
    bridge_pubkey: &str,
    challenge: &str,
    established: bool,
    target_url: Option<&str>,
    sig_b64: &str,
) -> Result<u8, ProtocolError> {
    if challenge.len() < 16 || challenge.len() > 64 || !is_lower_hex(challenge) {
        return Err(ProtocolError::InvalidPayload(
            "node_ping".into(),
            "challenge must be 16..=64 lowercase hex chars".into(),
        ));
    }
    let (suite, _) = decode_pubkey_b64(node_pubkey_b64)?;
    let hash32 = node_ping_challenge_hash(
        network_id,
        genesis_hash,
        node_pubkey,
        bridge_pubkey,
        challenge,
        established,
        target_url,
    )?;
    verify_hybrid_signature(
        node_pubkey_b64,
        node_pubkey,
        DOMAIN_NODE_PING_V1,
        &hash32,
        sig_b64,
    )?;
    Ok(suite)
}

/// Bilateral hybrid-signed, PoW-backed daily heartbeat proof submitted by a community node to an anchor.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeHeartbeatProof {
    pub v: u32,
    pub network_id: String,
    pub genesis_hash: String,
    pub stat_date: String,
    pub timestamp_ms: u64,
    pub node_pubkey: String,
    pub node_pubkey_b64: String,
    pub bridge_pubkey: String,
    pub bridge_pubkey_b64: String,
    pub version: String,
    #[serde(default)]
    pub public_url: String,
    #[serde(default)]
    pub challenge_token: String,
    pub pow_nonce: u64,
    pub heartbeat_hash: String,
    pub node_sig: String,
    pub bridge_sig: String,
}

#[allow(clippy::too_many_arguments)]
fn heartbeat_canon(
    v: u32,
    network_id: &str,
    genesis_hash: &str,
    stat_date: &str,
    timestamp_ms: u64,
    node_pubkey: &str,
    bridge_pubkey: &str,
    version: &str,
    public_url: &str,
    challenge_token: &str,
    pow_nonce: u64,
) -> Result<String, ProtocolError> {
    let unsigned = json!({
        "v": v,
        "network_id": network_id,
        "genesis_hash": genesis_hash,
        "stat_date": stat_date,
        "timestamp_ms": timestamp_ms,
        "node_pubkey": node_pubkey,
        "bridge_pubkey": bridge_pubkey,
        "version": version,
        "public_url": public_url,
        "challenge_token": challenge_token,
        "pow_nonce": pow_nonce,
    });
    Ok(canonical_json(&unsigned)?)
}

impl NodeHeartbeatProof {
    #[allow(clippy::too_many_arguments)]
    pub fn build_and_sign(
        node_kp: &NodeKeyPair,
        bridge_kp: &NodeKeyPair,
        network_id: String,
        genesis_hash: String,
        timestamp_ms: u64,
        version: String,
        public_url: String,
        challenge_token: String,
        min_pow_bits: u32,
    ) -> Result<Self, ProtocolError> {
        let node_pubkey = node_kp.pubkey_hex();
        let bridge_pubkey = bridge_kp.pubkey_hex();
        if node_pubkey == bridge_pubkey {
            return Err(ProtocolError::InvalidPayload(
                "node_heartbeat".into(),
                "node_pubkey and bridge_pubkey must differ".into(),
            ));
        }
        if !is_valid_node_version(&version) {
            return Err(ProtocolError::InvalidPayload(
                "node_heartbeat".into(),
                "invalid version string".into(),
            ));
        }
        if !public_url.is_empty() && !is_valid_public_url_field(&public_url) {
            return Err(ProtocolError::InvalidPayload(
                "node_heartbeat".into(),
                "invalid public_url".into(),
            ));
        }
        let stat_date = unix_ms_to_cst_date(timestamp_ms);
        let (nonce, hash_bytes) = mine_pow(
            |nonce| {
                heartbeat_canon(
                    NODE_CENSUS_FORMAT_VERSION,
                    &network_id,
                    &genesis_hash,
                    &stat_date,
                    timestamp_ms,
                    &node_pubkey,
                    &bridge_pubkey,
                    &version,
                    &public_url,
                    &challenge_token,
                    nonce,
                )
            },
            min_pow_bits,
        )?;
        let hash_hex = hex::encode(hash_bytes);

        let node_sig = node_kp.sign_domain(DOMAIN_NODE_HEARTBEAT_V1, &hash_bytes)?;
        let bridge_sig = sign_node_bridge_bind(bridge_kp, &network_id, &node_pubkey)?;
        Ok(Self {
            v: NODE_CENSUS_FORMAT_VERSION,
            network_id,
            genesis_hash,
            stat_date,
            timestamp_ms,
            node_pubkey,
            node_pubkey_b64: node_kp.public_key_b64().to_string(),
            bridge_pubkey,
            bridge_pubkey_b64: bridge_kp.public_key_b64().to_string(),
            version,
            public_url,
            challenge_token,
            pow_nonce: nonce,
            heartbeat_hash: hash_hex,
            node_sig,
            bridge_sig,
        })
    }

    /// Validate fields, network/genesis match, clock skew, PoW, `node_sig`, and `bridge_sig`.
    /// Returns the verified node suite (`1` or `2`).
    pub fn validate_and_verify(
        &self,
        expected_network_id: &str,
        expected_genesis_hash: &str,
        now_ms: u64,
        required_pow_bits: u32,
    ) -> Result<u8, ProtocolError> {
        if self.v != NODE_CENSUS_FORMAT_VERSION {
            return Err(ProtocolError::UnsupportedVersion(self.v));
        }
        if self.network_id != expected_network_id || self.genesis_hash != expected_genesis_hash {
            return Err(ProtocolError::InvalidPayload(
                "node_heartbeat".into(),
                "network_id or genesis_hash mismatch".into(),
            ));
        }
        let _ = parse_hex_32(&self.node_pubkey)?;
        let _ = parse_hex_32(&self.bridge_pubkey)?;
        if self.node_pubkey == self.bridge_pubkey {
            return Err(ProtocolError::InvalidPayload(
                "node_heartbeat".into(),
                "node_pubkey and bridge_pubkey must be distinct".into(),
            ));
        }
        if !is_valid_node_version(&self.version) {
            return Err(ProtocolError::InvalidPayload(
                "node_heartbeat".into(),
                "invalid version string".into(),
            ));
        }
        if !self.public_url.is_empty() && !is_valid_public_url_field(&self.public_url) {
            return Err(ProtocolError::InvalidPayload(
                "node_heartbeat".into(),
                "invalid public_url".into(),
            ));
        }
        if self.challenge_token.len() > 128 {
            return Err(ProtocolError::InvalidPayload(
                "node_heartbeat".into(),
                "challenge_token too long".into(),
            ));
        }
        if self.timestamp_ms > now_ms {
            let skew_ms = self.timestamp_ms - now_ms;
            if skew_ms > MAX_FUTURE_SKEW_MS {
                return Err(ProtocolError::FutureTimestamp {
                    skew_ms,
                    max_ms: MAX_FUTURE_SKEW_MS,
                });
            }
        } else if now_ms - self.timestamp_ms > MAX_FUTURE_SKEW_MS {
            return Err(ProtocolError::InvalidPayload(
                "node_heartbeat".into(),
                "heartbeat timestamp is stale".into(),
            ));
        }
        if self.stat_date != unix_ms_to_cst_date(self.timestamp_ms) {
            return Err(ProtocolError::InvalidPayload(
                "node_heartbeat".into(),
                "stat_date does not match timestamp_ms in Asia/Shanghai".into(),
            ));
        }

        let canon = heartbeat_canon(
            self.v,
            &self.network_id,
            &self.genesis_hash,
            &self.stat_date,
            self.timestamp_ms,
            &self.node_pubkey,
            &self.bridge_pubkey,
            &self.version,
            &self.public_url,
            &self.challenge_token,
            self.pow_nonce,
        )?;
        let computed = sha256_bytes(canon.as_bytes());
        let computed_hex = hex::encode(computed);
        if computed_hex != self.heartbeat_hash {
            return Err(ProtocolError::EventIdMismatch {
                computed: computed_hex,
                got: self.heartbeat_hash.clone(),
            });
        }
        if required_pow_bits > 0 {
            let got = leading_zero_bits(&computed);
            if got < required_pow_bits {
                return Err(ProtocolError::InsufficientPow {
                    got,
                    required: required_pow_bits,
                });
            }
        }

        let (suite, _) = decode_pubkey_b64(&self.node_pubkey_b64)?;
        verify_hybrid_signature(
            &self.node_pubkey_b64,
            &self.node_pubkey,
            DOMAIN_NODE_HEARTBEAT_V1,
            &computed,
            &self.node_sig,
        )?;
        verify_node_bridge_bind(
            &self.bridge_pubkey_b64,
            &self.bridge_pubkey,
            &self.network_id,
            &self.node_pubkey,
            &self.bridge_sig,
        )?;
        Ok(suite)
    }
}

/// One anchor-witnessed live node entry inside a daily `SignedNodeCensusRollup`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeCensusEntry {
    pub node_pubkey: String,
    pub bridge_pubkey: String,
    pub suite: u8,
    pub version: String,
    pub reachability: NodeReachability,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub public_url: String,
    pub last_seen_ms: u64,
    /// Full base64url public key of `bridge_pubkey` carrying the node's own bilateral
    /// `DOMAIN_NODE_BRIDGE_BIND_V1` proof so peers can cryptographically verify bridge ownership.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub bridge_pubkey_b64: String,
    /// Bilateral signature by `bridge_pubkey` binding `bridge_pubkey -> node_pubkey` for this network.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub bridge_bind_sig: String,
}

/// Anchor-signed daily node census LWW-CRDT rollup synced across all nodes via `/fed/v1/stats/nodes`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedNodeCensusRollup {
    pub v: u32,
    pub anchor_pubkey: String,
    pub stat_date: String,
    pub rev: u64,
    pub updated_at: u64,
    pub entries: Vec<NodeCensusEntry>,
    pub pow_nonce: u64,
    pub rollup_hash: String,
    pub sig: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_wire_pubkey"
    )]
    pub pubkey: Option<String>,
}

fn census_entries_hash(entries: &[NodeCensusEntry]) -> Result<String, ProtocolError> {
    let canon = canonical_json(&json!(entries))?;
    Ok(hex::encode(sha256_bytes(canon.as_bytes())))
}

#[allow(clippy::too_many_arguments)]
fn census_header_canon(
    v: u32,
    anchor_pubkey: &str,
    stat_date: &str,
    rev: u64,
    updated_at: u64,
    entries_count: usize,
    entries_hash: &str,
    pow_nonce: u64,
) -> Result<String, ProtocolError> {
    let unsigned = json!({
        "v": v,
        "anchor_pubkey": anchor_pubkey,
        "stat_date": stat_date,
        "rev": rev,
        "updated_at": updated_at,
        "entries_count": entries_count as u64,
        "entries_hash": entries_hash,
        "pow_nonce": pow_nonce,
    });
    Ok(canonical_json(&unsigned)?)
}

impl SignedNodeCensusRollup {
    pub fn build_and_sign(
        kp: &NodeKeyPair,
        stat_date: String,
        rev: u64,
        updated_at: u64,
        mut entries: Vec<NodeCensusEntry>,
        min_pow_bits: u32,
    ) -> Result<Self, ProtocolError> {
        if rev == 0 {
            return Err(ProtocolError::InvalidPayload(
                "node_census".into(),
                "rev must be >= 1".into(),
            ));
        }
        if parse_cst_date(&stat_date).is_none() {
            return Err(ProtocolError::InvalidPayload(
                "node_census".into(),
                "invalid stat_date (expected YYYY-MM-DD)".into(),
            ));
        }
        for e in &mut entries {
            if e.reachability == NodeReachability::Nat {
                e.public_url.clear();
            }
        }
        entries.sort_by(|a, b| a.node_pubkey.cmp(&b.node_pubkey));
        entries.dedup_by(|a, b| {
            if a.node_pubkey == b.node_pubkey {
                if a.reachability > b.reachability
                    || (a.reachability == b.reachability && a.last_seen_ms > b.last_seen_ms)
                {
                    *b = a.clone();
                }
                true
            } else {
                false
            }
        });
        if entries.is_empty() {
            return Err(ProtocolError::InvalidPayload(
                "node_census".into(),
                "entries must not be empty".into(),
            ));
        }

        let anchor_pubkey = kp.pubkey_hex();
        let entries_hash = census_entries_hash(&entries)?;
        let (nonce, hash_bytes) = mine_pow(
            |nonce| {
                census_header_canon(
                    NODE_CENSUS_FORMAT_VERSION,
                    &anchor_pubkey,
                    &stat_date,
                    rev,
                    updated_at,
                    entries.len(),
                    &entries_hash,
                    nonce,
                )
            },
            min_pow_bits,
        )?;
        let hash_hex = hex::encode(hash_bytes);

        let sig = kp.sign_domain(DOMAIN_NODE_CENSUS_V1, &hash_bytes)?;
        let rollup = Self {
            v: NODE_CENSUS_FORMAT_VERSION,
            anchor_pubkey,
            stat_date,
            rev,
            updated_at,
            entries,
            pow_nonce: nonce,
            rollup_hash: hash_hex,
            sig,
            pubkey: Some(kp.public_key_b64().to_string()),
        };
        Ok(rollup)
    }

    pub fn validate_structure_and_hash(&self, max_entries: usize) -> Result<[u8; 32], ProtocolError> {
        if self.v != NODE_CENSUS_FORMAT_VERSION {
            return Err(ProtocolError::UnsupportedVersion(self.v));
        }
        let _ = parse_hex_32(&self.anchor_pubkey)?;
        let _ = parse_hex_32(&self.rollup_hash)?;
        let _ = decode_sig_b64(&self.sig)?;
        if self.rev == 0 {
            return Err(ProtocolError::InvalidPayload(
                "node_census".into(),
                "rev must be >= 1".into(),
            ));
        }
        validate_stat_date_bounds("node_census", &self.stat_date, self.updated_at)?;
        if self.entries.is_empty() || self.entries.len() > max_entries {
            return Err(ProtocolError::InvalidPayload(
                "node_census".into(),
                format!("entries count {} out of bounds (1..={max_entries})", self.entries.len()),
            ));
        }

        let mut prev_pk: Option<&str> = None;
        for e in &self.entries {
            let _ = parse_hex_32(&e.node_pubkey)?;
            let _ = parse_hex_32(&e.bridge_pubkey)?;
            if e.node_pubkey == e.bridge_pubkey {
                return Err(ProtocolError::InvalidPayload(
                    "node_census".into(),
                    "entry node_pubkey and bridge_pubkey must differ".into(),
                ));
            }
            if !matches!(e.suite, 1 | 2) {
                return Err(ProtocolError::InvalidPayload(
                    "node_census".into(),
                    format!("unsupported entry suite {}", e.suite),
                ));
            }
            if !is_valid_node_version(&e.version) {
                return Err(ProtocolError::InvalidPayload(
                    "node_census".into(),
                    "invalid entry version".into(),
                ));
            }
            if !e.bridge_pubkey_b64.is_empty() || !e.bridge_bind_sig.is_empty() {
                if e.bridge_pubkey_b64.is_empty() || e.bridge_bind_sig.is_empty() {
                    return Err(ProtocolError::InvalidPayload(
                        "node_census".into(),
                        "bridge_pubkey_b64 and bridge_bind_sig must be paired".into(),
                    ));
                }
                let (b_suite, b_pk) = decode_pubkey_b64(&e.bridge_pubkey_b64)?;
                if crate::crypto::compute_key_id_hex(&b_pk) != e.bridge_pubkey {
                    return Err(ProtocolError::InvalidPayload(
                        "node_census".into(),
                        "entry bridge_pubkey_b64 does not hash to bridge_pubkey".into(),
                    ));
                }
                let b_sig = decode_sig_b64(&e.bridge_bind_sig)?;
                if Some(b_sig.len()) != crate::crypto::sig_len_for_suite(b_suite) {
                    return Err(ProtocolError::InvalidPayload(
                        "node_census".into(),
                        "entry bridge_bind_sig length does not match suite".into(),
                    ));
                }
            }
            match e.reachability {
                NodeReachability::Nat => {
                    if !e.public_url.is_empty() {
                        return Err(ProtocolError::InvalidPayload(
                            "node_census".into(),
                            "nat entry must not carry public_url".into(),
                        ));
                    }
                }
                NodeReachability::Public => {
                    if !is_valid_public_url_field(&e.public_url) {
                        return Err(ProtocolError::InvalidPayload(
                            "node_census".into(),
                            "public entry requires valid http(s) public_url".into(),
                        ));
                    }
                }
            }
            if let Some(prev) = prev_pk {
                if e.node_pubkey.as_str() <= prev {
                    return Err(ProtocolError::InvalidPayload(
                        "node_census".into(),
                        "entries must be strictly sorted and unique by node_pubkey".into(),
                    ));
                }
            }
            prev_pk = Some(&e.node_pubkey);
        }

        let entries_hash = census_entries_hash(&self.entries)?;
        let canon = census_header_canon(
            self.v,
            &self.anchor_pubkey,
            &self.stat_date,
            self.rev,
            self.updated_at,
            self.entries.len(),
            &entries_hash,
            self.pow_nonce,
        )?;
        let computed = sha256_bytes(canon.as_bytes());
        let computed_hex = hex::encode(computed);
        if computed_hex != self.rollup_hash {
            return Err(ProtocolError::EventIdMismatch {
                computed: computed_hex,
                got: self.rollup_hash.clone(),
            });
        }
        Ok(computed)
    }

    pub fn verify_signature_with_pubkey(
        &self,
        pk_b64: &str,
        hash32: &[u8; 32],
    ) -> Result<(), ProtocolError> {
        verify_hybrid_signature(
            pk_b64,
            &self.anchor_pubkey,
            DOMAIN_NODE_CENSUS_V1,
            hash32,
            &self.sig,
        )?;
        Ok(())
    }

    pub fn check_pow(&self, hash32: &[u8; 32], required_bits: u32) -> Result<(), ProtocolError> {
        if required_bits == 0 {
            return Ok(());
        }
        let got = leading_zero_bits(hash32);
        if got < required_bits {
            return Err(ProtocolError::InsufficientPow {
                got,
                required: required_bits,
            });
        }
        Ok(())
    }

    pub fn check_future_skew(&self, now_ms: u64, max_skew_ms: u64) -> Result<(), ProtocolError> {
        if self.updated_at > now_ms {
            let skew_ms = self.updated_at - now_ms;
            if skew_ms > max_skew_ms {
                return Err(ProtocolError::FutureTimestamp {
                    skew_ms,
                    max_ms: max_skew_ms,
                });
            }
        }
        Ok(())
    }

    pub fn check_date_window(&self, now_ms: u64, max_age_days: u32) -> Result<(), ProtocolError> {
        let Some(entry_day) = parse_cst_date(&self.stat_date) else {
            return Err(ProtocolError::InvalidPayload(
                "node_census".into(),
                "invalid stat_date".into(),
            ));
        };
        let today_day = unix_ms_to_cst_day_index(now_ms);
        if entry_day > today_day + 1 {
            return Err(ProtocolError::InvalidPayload(
                "node_census".into(),
                format!("stat_date '{}' is in the future", self.stat_date),
            ));
        }
        if max_age_days > 0 && entry_day < today_day - max_age_days as i64 {
            return Err(ProtocolError::InvalidPayload(
                "node_census".into(),
                format!("stat_date '{}' exceeds max age ({max_age_days}d)", self.stat_date),
            ));
        }
        Ok(())
    }
}

/// Subject class for a mutable display name profile.
/// Display names are presentation-only labels and never replace `pubkey` / `publicUserID`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProfileSubjectKind {
    Pubkey,
    LegacyUser,
}

impl ProfileSubjectKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Pubkey => "pubkey",
            Self::LegacyUser => "legacy_user",
        }
    }

    pub fn from_db_str(s: &str) -> Option<Self> {
        match s {
            "pubkey" => Some(Self::Pubkey),
            "legacy_user" => Some(Self::LegacyUser),
            _ => None,
        }
    }
}

/// Normalize and validate a mutable display name.
/// Trims leading/trailing whitespace, allows `""` (clears custom name back to hash fallback),
/// and rejects control characters or oversized strings (`<= 64` chars, `<= 128` UTF-8 bytes).
pub fn normalize_display_name(raw: &str) -> Result<String, ProtocolError> {
    let trimmed = raw.trim();
    if trimmed.len() > MAX_DISPLAY_NAME_BYTES {
        return Err(ProtocolError::InvalidPayload(
            "display_profile".into(),
            format!("display_name exceeds {MAX_DISPLAY_NAME_BYTES} UTF-8 bytes"),
        ));
    }
    if trimmed.chars().count() > MAX_DISPLAY_NAME_CHARS {
        return Err(ProtocolError::InvalidPayload(
            "display_profile".into(),
            format!("display_name exceeds {MAX_DISPLAY_NAME_CHARS} characters"),
        ));
    }
    if trimmed.chars().any(|c| c.is_control()) {
        return Err(ProtocolError::InvalidPayload(
            "display_profile".into(),
            "display_name must not contain control characters".into(),
        ));
    }
    Ok(trimmed.to_string())
}

/// Signed mutable display-name record synchronized across peers via `/fed/v1/profiles`.
///
/// - For `Pubkey` (nodes & native authors): self-signed by `subject_id == signer_pubkey`,
///   monotonic `rev` in `1..=1_000_000`, `lamport_proof` empty.
/// - For `LegacyUser` (mainline BSB plugin `userID`): carries a zero-trust Lamport hash-chain
///   proof `lamport_proof = SHA256^(5000 - rev)(privateUserID)` for `rev` in `1..=256`. Any node
///   verifies `SHA256^rev(lamport_proof) == subject_id` without ever learning `privateUserID`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedDisplayProfile {
    pub v: u32,
    pub subject_kind: ProfileSubjectKind,
    pub subject_id: String,
    pub display_name: String,
    pub rev: u32,
    pub updated_at: u64,
    pub signer_pubkey: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub lamport_proof: String,
    pub pow_nonce: u64,
    pub profile_hash: String,
    pub sig: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_wire_pubkey"
    )]
    pub pubkey: Option<String>,
}

#[allow(clippy::too_many_arguments)]
fn display_profile_canon(
    v: u32,
    subject_kind: ProfileSubjectKind,
    subject_id: &str,
    display_name: &str,
    rev: u32,
    updated_at: u64,
    signer_pubkey: &str,
    lamport_proof: &str,
    pow_nonce: u64,
) -> Result<String, ProtocolError> {
    let unsigned = json!({
        "v": v,
        "subject_kind": subject_kind,
        "subject_id": subject_id,
        "display_name": display_name,
        "rev": rev,
        "updated_at": updated_at,
        "signer_pubkey": signer_pubkey,
        "lamport_proof": lamport_proof,
        "pow_nonce": pow_nonce,
    });
    Ok(canonical_json(&unsigned)?)
}

impl SignedDisplayProfile {
    /// Sign a display name for a native keypair or node (`subject_id == kp.pubkey_hex()`).
    pub fn build_and_sign_pubkey(
        kp: &NodeKeyPair,
        raw_name: &str,
        rev: u32,
        updated_at: u64,
        min_pow_bits: u32,
    ) -> Result<Self, ProtocolError> {
        if rev == 0 || rev > MAX_PUBKEY_NAME_REV {
            return Err(ProtocolError::InvalidPayload(
                "display_profile".into(),
                format!("pubkey profile rev must be 1..={MAX_PUBKEY_NAME_REV}"),
            ));
        }
        let display_name = normalize_display_name(raw_name)?;
        let pubkey_hex = kp.pubkey_hex();
        Self::mine_and_sign(
            kp,
            ProfileSubjectKind::Pubkey,
            pubkey_hex,
            display_name,
            rev,
            updated_at,
            String::new(),
            min_pow_bits,
        )
    }

    /// Sign a display name for a mainline BSB legacy `private_user_id` with a Lamport hash-chain
    /// ownership proof (`lamport_proof = SHA256^(5000 - rev)(private_user_id)`).
    pub fn build_and_sign_legacy_user(
        signer_kp: &NodeKeyPair,
        private_user_id: &str,
        raw_name: &str,
        rev: u32,
        updated_at: u64,
        min_pow_bits: u32,
    ) -> Result<Self, ProtocolError> {
        if private_user_id.len() < 8 || private_user_id.len() > 256 {
            return Err(ProtocolError::InvalidPayload(
                "display_profile".into(),
                "private userID must be 8..=256 characters".into(),
            ));
        }
        if rev == 0 || rev > MAX_LEGACY_NAME_REV {
            return Err(ProtocolError::InvalidPayload(
                "display_profile".into(),
                format!("legacy user profile rev must be 1..={MAX_LEGACY_NAME_REV}"),
            ));
        }
        let display_name = normalize_display_name(raw_name)?;
        let lamport_proof = bsb_iterated_hash(private_user_id, 5000 - rev as usize);
        let subject_id = bsb_iterated_hash(&lamport_proof, rev as usize);
        debug_assert_eq!(subject_id, bsb_public_user_id(private_user_id));
        Self::mine_and_sign(
            signer_kp,
            ProfileSubjectKind::LegacyUser,
            subject_id,
            display_name,
            rev,
            updated_at,
            lamport_proof,
            min_pow_bits,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn mine_and_sign(
        signer_kp: &NodeKeyPair,
        subject_kind: ProfileSubjectKind,
        subject_id: String,
        display_name: String,
        rev: u32,
        updated_at: u64,
        lamport_proof: String,
        min_pow_bits: u32,
    ) -> Result<Self, ProtocolError> {
        let signer_pubkey = signer_kp.pubkey_hex();
        let (nonce, hash32) = mine_pow(
            |nonce| {
                display_profile_canon(
                    DISPLAY_PROFILE_FORMAT_VERSION,
                    subject_kind,
                    &subject_id,
                    &display_name,
                    rev,
                    updated_at,
                    &signer_pubkey,
                    &lamport_proof,
                    nonce,
                )
            },
            min_pow_bits,
        )?;
        let hash_hex = hex::encode(hash32);
        let sig = signer_kp.sign_domain(DOMAIN_DISPLAY_PROFILE_V1, &hash32)?;
        Ok(Self {
            v: DISPLAY_PROFILE_FORMAT_VERSION,
            subject_kind,
            subject_id,
            display_name,
            rev,
            updated_at,
            signer_pubkey,
            lamport_proof,
            pow_nonce: nonce,
            profile_hash: hash_hex,
            sig,
            pubkey: Some(signer_kp.public_key_b64().to_string()),
        })
    }

    /// Validate version, field shapes, display-name normalization, future clock skew,
    /// zero-trust ownership proof (self-sign or Lamport hash chain), canonical hash, and PoW.
    pub fn validate_structure_and_pow(
        &self,
        now_ms: u64,
        required_pow_bits: u32,
    ) -> Result<[u8; 32], ProtocolError> {
        if self.v != DISPLAY_PROFILE_FORMAT_VERSION {
            return Err(ProtocolError::UnsupportedVersion(self.v));
        }
        if !is_hex_key(&self.subject_id)
            || !is_hex_key(&self.signer_pubkey)
            || !is_hex_key(&self.profile_hash)
        {
            return Err(ProtocolError::InvalidPayload(
                "display_profile".into(),
                "subject_id, signer_pubkey, and profile_hash must be 64 lowercase hex chars".into(),
            ));
        }
        let _ = decode_sig_b64(&self.sig)?;
        let norm = normalize_display_name(&self.display_name)?;
        if norm != self.display_name {
            return Err(ProtocolError::InvalidPayload(
                "display_profile".into(),
                "display_name must already be trimmed".into(),
            ));
        }
        if self.updated_at > now_ms {
            let skew_ms = self.updated_at - now_ms;
            if skew_ms > MAX_FUTURE_SKEW_MS {
                return Err(ProtocolError::FutureTimestamp {
                    skew_ms,
                    max_ms: MAX_FUTURE_SKEW_MS,
                });
            }
        }
        match self.subject_kind {
            ProfileSubjectKind::Pubkey => {
                if self.rev == 0 || self.rev > MAX_PUBKEY_NAME_REV {
                    return Err(ProtocolError::InvalidPayload(
                        "display_profile".into(),
                        format!("pubkey profile rev must be 1..={MAX_PUBKEY_NAME_REV}"),
                    ));
                }
                if self.signer_pubkey != self.subject_id {
                    return Err(ProtocolError::InvalidPayload(
                        "display_profile".into(),
                        "pubkey display profile must be self-signed by subject_id".into(),
                    ));
                }
                if !self.lamport_proof.is_empty() {
                    return Err(ProtocolError::InvalidPayload(
                        "display_profile".into(),
                        "pubkey display profile must not carry lamport_proof".into(),
                    ));
                }
            }
            ProfileSubjectKind::LegacyUser => {
                if self.rev == 0 || self.rev > MAX_LEGACY_NAME_REV {
                    return Err(ProtocolError::InvalidPayload(
                        "display_profile".into(),
                        format!("legacy user profile rev must be 1..={MAX_LEGACY_NAME_REV}"),
                    ));
                }
                if !is_hex_key(&self.lamport_proof) {
                    return Err(ProtocolError::InvalidPayload(
                        "display_profile".into(),
                        "legacy_user profile requires 64-hex lamport_proof".into(),
                    ));
                }
                let derived = bsb_iterated_hash(&self.lamport_proof, self.rev as usize);
                if derived != self.subject_id {
                    return Err(ProtocolError::InvalidPayload(
                        "display_profile".into(),
                        "lamport_proof does not hash to subject_id".into(),
                    ));
                }
            }
        }

        let canon = display_profile_canon(
            self.v,
            self.subject_kind,
            &self.subject_id,
            &self.display_name,
            self.rev,
            self.updated_at,
            &self.signer_pubkey,
            &self.lamport_proof,
            self.pow_nonce,
        )?;
        let computed = sha256_bytes(canon.as_bytes());
        let computed_hex = hex::encode(computed);
        if computed_hex != self.profile_hash {
            return Err(ProtocolError::EventIdMismatch {
                computed: computed_hex,
                got: self.profile_hash.clone(),
            });
        }
        if required_pow_bits > 0 {
            let got = leading_zero_bits(&computed);
            if got < required_pow_bits {
                return Err(ProtocolError::InsufficientPow {
                    got,
                    required: required_pow_bits,
                });
            }
        }
        Ok(computed)
    }

    pub fn verify_signature_with_pubkey(
        &self,
        pk_b64: &str,
        hash32: &[u8; 32],
    ) -> Result<(), ProtocolError> {
        verify_hybrid_signature(
            pk_b64,
            &self.signer_pubkey,
            DOMAIN_DISPLAY_PROFILE_V1,
            hash32,
            &self.sig,
        )?;
        Ok(())
    }
}

pub const CST_OFFSET_MS: i64 = 8 * 3600 * 1000;
pub const MS_PER_DAY: i64 = 86_400_000;

/// Howard Hinnant's civil-calendar conversion: days since Unix epoch (1970-01-01) -> (year, month, day).
pub fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    (y, m as u32, d as u32)
}

/// Howard Hinnant's civil-calendar conversion: (year, month, day) -> days since 1970-01-01.
pub fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = m as u64;
    let d = d as u64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe as i64 - 719_468
}

pub fn unix_ms_to_cst_day_index(unix_ms: u64) -> i64 {
    (unix_ms as i64 + CST_OFFSET_MS).div_euclid(MS_PER_DAY)
}

pub fn day_index_to_cst_date(day_idx: i64) -> String {
    let (y, m, d) = civil_from_days(day_idx);
    format!("{y:04}-{m:02}-{d:02}")
}

/// Convert Unix epoch milliseconds to `Asia/Shanghai` (`UTC+08:00`) date string `YYYY-MM-DD`.
pub fn unix_ms_to_cst_date(unix_ms: u64) -> String {
    day_index_to_cst_date(unix_ms_to_cst_day_index(unix_ms))
}

/// Strictly validate and parse `YYYY-MM-DD` into Unix day index.
pub fn parse_cst_date(date: &str) -> Option<i64> {
    let bytes = date.as_bytes();
    if bytes.len() != 10 || bytes[4] != b'-' || bytes[7] != b'-' {
        return None;
    }
    let y: i64 = date[0..4].parse().ok()?;
    let m: u32 = date[5..7].parse().ok()?;
    let d: u32 = date[8..10].parse().ok()?;
    if !(1970..=9999).contains(&y) || !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return None;
    }
    let idx = days_from_civil(y, m, d);
    if civil_from_days(idx) != (y, m, d) {
        return None;
    }
    Some(idx)
}

/// Return `[start_unix_ms, end_unix_ms_exclusive)` for an `Asia/Shanghai` calendar date.
pub fn cst_date_bounds_ms(date: &str) -> Option<(i64, i64)> {
    let idx = parse_cst_date(date)?;
    let start = idx * MS_PER_DAY - CST_OFFSET_MS;
    Some((start, start + MS_PER_DAY))
}

/// Return the last `days` `Asia/Shanghai` dates ending on `today_ms` (ascending order).
pub fn last_n_cst_dates(today_ms: u64, days: usize) -> Vec<String> {
    let days = days.max(1);
    let end_idx = unix_ms_to_cst_day_index(today_ms);
    let start_idx = end_idx - (days as i64 - 1);
    (start_idx..=end_idx).map(day_index_to_cst_date).collect()
}

/// Format Unix epoch ms as RFC 3339 UTC timestamp (`YYYY-MM-DDTHH:MM:SS.mmmZ`).
pub fn unix_ms_to_rfc3339_utc(unix_ms: u64) -> String {
    let total_ms = unix_ms as i64;
    let day_idx = total_ms.div_euclid(MS_PER_DAY);
    let rem_ms = total_ms.rem_euclid(MS_PER_DAY);
    let (y, m, d) = civil_from_days(day_idx);
    let hours = rem_ms / 3_600_000;
    let rem = rem_ms % 3_600_000;
    let mins = rem / 60_000;
    let rem = rem % 60_000;
    let secs = rem / 1_000;
    let millis = rem % 1_000;
    format!("{y:04}-{m:02}-{d:02}T{hours:02}:{mins:02}:{secs:02}.{millis:03}Z")
}

/// 2.3 MB in-memory 65,536-bucket XOR index for O(1) 16-way bucket-split set reconciliation.
/// Indexed by the LAST 2 bytes (`event_id[30..32]`, i.e. trailing 4 hex chars) so leading-zero
/// PoW on `event_id[0..4]` never collapses events into bucket `0000`.
#[derive(Debug, Clone)]
pub struct ReconcileIndex {
    buckets: Vec<(u32, [u8; 32])>, // len == 65536, indexed by last 2 bytes of event_id
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReconcileBucket {
    pub prefix: String,
    pub count: u32,
    pub xor_hash: String,
}

/// Extract the 4-char lowercase hex reconcile bucket key (last 4 hex chars of 64-hex `event_id`).
#[inline]
pub fn event_bucket4(event_id: &str) -> &str {
    if event_id.len() == 64 && event_id.is_ascii() {
        &event_id[60..64]
    } else {
        ""
    }
}

impl ReconcileIndex {
    pub fn new() -> Self {
        Self {
            buckets: vec![(0u32, [0u8; 32]); 65536],
        }
    }

    pub fn insert(&mut self, event_id: &[u8; 32]) {
        let idx = ((event_id[30] as usize) << 8) | (event_id[31] as usize);
        let entry = &mut self.buckets[idx];
        entry.0 = entry.0.saturating_add(1);
        for (dst, &src) in entry.1.iter_mut().zip(event_id.iter()) {
            *dst ^= src;
        }
    }

    pub fn total_count(&self) -> u64 {
        self.buckets.iter().map(|(c, _)| *c as u64).sum()
    }

    /// Returns `(total_events, non_empty_buckets, root_xor_hex)`.
    /// Two nodes with identical `root_xor_hex` hold the exact same set of signed events.
    pub fn summary(&self) -> (u64, u32, String) {
        let mut total = 0u64;
        let mut non_empty = 0u32;
        let mut root_xor = [0u8; 32];
        for &(c, ref x) in &self.buckets {
            if c > 0 {
                total += c as u64;
                non_empty += 1;
                for (dst, &src) in root_xor.iter_mut().zip(x.iter()) {
                    *dst ^= src;
                }
            }
        }
        (total, non_empty, hex::encode(root_xor))
    }

    /// Given a hex prefix of length 0..=3, returns its 16 child prefix buckets (length + 1).
    /// Given a hex prefix of length 4, returns the single exact 2-byte bucket.
    pub fn query_children(&self, prefix: &str) -> Result<Vec<ReconcileBucket>, ProtocolError> {
        let prefix = prefix.to_ascii_lowercase();
        if prefix.len() > 4 || !prefix.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            return Err(ProtocolError::InvalidPayload(
                "reconcile".into(),
                "prefix must be 0..=4 hex chars".into(),
            ));
        }

        if prefix.len() == 4 {
            let idx = usize::from_str_radix(&prefix, 16).unwrap();
            let (count, xor) = self.buckets[idx];
            return Ok(vec![ReconcileBucket {
                prefix,
                count,
                xor_hash: hex::encode(xor),
            }]);
        }

        let shift = (3 - prefix.len()) * 4;
        let base = if prefix.is_empty() {
            0usize
        } else {
            usize::from_str_radix(&prefix, 16).unwrap() << ((4 - prefix.len()) * 4)
        };
        let span = 1usize << shift;

        let mut out = Vec::with_capacity(16);
        for nibble in 0..16usize {
            let start = base + nibble * span;
            let end = start + span;
            let mut count = 0u32;
            let mut xor = [0u8; 32];
            for &(c, ref x) in &self.buckets[start..end] {
                if c > 0 {
                    count = count.saturating_add(c);
                    for (dst, &src) in xor.iter_mut().zip(x.iter()) {
                        *dst ^= src;
                    }
                }
            }
            out.push(ReconcileBucket {
                prefix: format!("{prefix}{nibble:x}"),
                count,
                xor_hash: hex::encode(xor),
            });
        }
        Ok(out)
    }
}

/// Multi-site logical-scoped reconcile index maintaining the aggregate index (`all`),
/// the shared `global` index, and one per-site index for each built-in site (`Bilibili`, `YouTube`, ...).
#[derive(Debug, Clone)]
pub struct ScopedReconcileIndex {
    pub all: ReconcileIndex,
    pub global: ReconcileIndex,
    pub sites: BTreeMap<String, ReconcileIndex>,
}

impl Default for ScopedReconcileIndex {
    fn default() -> Self {
        Self::new()
    }
}

impl ScopedReconcileIndex {
    pub fn new() -> Self {
        let mut sites = BTreeMap::new();
        for spec in crate::sites::BUILTIN_SITES {
            sites.insert(spec.name.to_string(), ReconcileIndex::new());
        }
        Self {
            all: ReconcileIndex::new(),
            global: ReconcileIndex::new(),
            sites,
        }
    }

    pub fn insert(&mut self, scope: &str, event_id: &[u8; 32]) {
        self.all.insert(event_id);
        if scope == crate::sites::GLOBAL_SCOPE {
            self.global.insert(event_id);
        } else {
            let key = crate::sites::lookup_site(scope)
                .map(|s| s.name.to_string())
                .unwrap_or_else(|| scope.to_string());
            self.sites
                .entry(key)
                .or_insert_with(ReconcileIndex::new)
                .insert(event_id);
        }
    }

    pub fn total_count(&self) -> u64 {
        self.all.total_count()
    }

    /// Aggregate `(total_events, non_empty_buckets, root_xor_hex)` across all stored scopes.
    pub fn summary(&self) -> (u64, u32, String) {
        self.all.summary()
    }

    pub fn index_for_scope(&self, scope: Option<&str>) -> Option<&ReconcileIndex> {
        match scope.map(str::trim) {
            None | Some("") | Some("all") => Some(&self.all),
            Some(s) if s.eq_ignore_ascii_case(crate::sites::GLOBAL_SCOPE) => Some(&self.global),
            Some(s) => {
                let canon = crate::sites::lookup_site(s).map(|sp| sp.name).unwrap_or(s);
                self.sites.get(canon)
            }
        }
    }

    pub fn scope_summary(&self, scope: &str) -> Option<(u64, u32, String)> {
        self.index_for_scope(Some(scope)).map(ReconcileIndex::summary)
    }

    /// Returns `(global_root_xor, site_roots_xor)` for all built-in sites (and any tracked site key).
    pub fn roots(&self) -> (String, BTreeMap<String, String>) {
        let (_, _, global_root) = self.global.summary();
        let mut site_roots = BTreeMap::new();
        for (site, idx) in &self.sites {
            let (_, _, root) = idx.summary();
            site_roots.insert(site.clone(), root);
        }
        (global_root, site_roots)
    }

    pub fn query_children(&self, prefix: &str) -> Result<Vec<ReconcileBucket>, ProtocolError> {
        self.all.query_children(prefix)
    }

    pub fn query_children_scoped(
        &self,
        scope: Option<&str>,
        prefix: &str,
    ) -> Result<Vec<ReconcileBucket>, ProtocolError> {
        let Some(idx) = self.index_for_scope(scope) else {
            return Err(ProtocolError::InvalidPayload(
                "reconcile".into(),
                format!("unknown scope '{}'", scope.unwrap_or_default()),
            ));
        };
        idx.query_children(prefix)
    }
}

pub fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn default_action_type() -> String {
    "skip".to_string()
}

fn default_service() -> String {
    "Bilibili".to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proof_of_work_finds_the_first_nonce_as_before_and_the_event_holds() {
        // `mine_pow` hashes only the nonce and what follows it each round; the old loop built and
        // hashed the whole event. Same nonce, same id, and the event passes its checks.
        let kp = NodeKeyPair::generate();
        let payload = json!({
            "service": "Bilibili", "video_id": "BV1xx411c7mD", "cid": "1", "start_ms": 1000,
            "end_ms": 20000, "video_duration_ms": 600000, "category": "sponsor",
            "action_type": "skip", "description": "",
        });
        let ev = SignedEvent::build_and_sign(
            &kp,
            EventOrigin::Native,
            EventKind::SegmentSubmit,
            payload.clone(),
            1_800_000_000_000,
            12,
        )
        .unwrap();
        let mut nonce = 0u64;
        let id = loop {
            let canon = canonical_json(&json!({
                "v": PROTOCOL_VERSION, "kind": EventKind::SegmentSubmit, "origin": EventOrigin::Native,
                "author": kp.pubkey_hex(), "created_at": 1_800_000_000_000u64, "payload": payload,
                "pow_nonce": nonce,
            }))
            .unwrap();
            let h = sha256_bytes(canon.as_bytes());
            if leading_zero_bits(&h) >= 12 {
                break h;
            }
            nonce += 1;
        };
        assert_eq!((ev.pow_nonce, ev.event_id.clone()), (nonce, hex::encode(id)));
        let checked = ev.verify_event_id().unwrap();
        ev.verify_signature(&checked).unwrap();
    }

    #[test]
    fn appointment_payload_rules() {
        let kp = NodeKeyPair::generate();
        let (a, b) = ("a".repeat(64), "b".repeat(64));
        let build = |origin: EventOrigin, payload: serde_json::Value| {
            SignedEvent::build_and_sign(&kp, origin, EventKind::CouncilAppoint, payload, now_unix_ms(), 0)
                .map_err(|e| e.to_string())
                .and_then(|ev| ev.parse_and_validate_payload().map_err(|e| e.to_string()))
        };
        let ok = json!({"network": "1".repeat(64), "epoch": 1, "seq": 0, "anchors": [a, b]});
        assert!(matches!(build(EventOrigin::Native, ok.clone()), Ok(ParsedPayload::CouncilAppoint(_))));
        assert!(build(EventOrigin::Bridge, ok.clone()).is_err());
        let with = |k: &str, v: serde_json::Value| {
            let mut p = ok.clone();
            p[k] = v;
            p
        };
        assert!(build(EventOrigin::Native, with("epoch", json!(MAX_APPOINT_SEQ))).is_ok());
        // Valid parent delegation & valid child sub_epoch
        let mut parent_del = ok.clone();
        parent_del["delegate_keys"] = json!([a.clone(), b.clone()]);
        parent_del["delegates_required"] = json!(2);
        assert!(build(EventOrigin::Native, parent_del).is_ok());
        assert!(build(EventOrigin::Native, with("sub_epoch", json!(1))).is_ok());

        // Child appointment attempting sub-delegation is rejected at wire level
        let mut bad_sub_del = ok.clone();
        bad_sub_del["sub_epoch"] = json!(1);
        bad_sub_del["delegate_keys"] = json!([a.clone()]);
        bad_sub_del["delegates_required"] = json!(1);
        assert!(build(EventOrigin::Native, bad_sub_del).is_err());

        for bad in [
            with("epoch", json!(0)),
            with("epoch", json!(MAX_APPOINT_SEQ + 1)),
            with("sub_epoch", json!(MAX_APPOINT_SEQ + 1)),
            with("delegates_required", json!(1)), // empty delegate_keys with required > 0
            with("seq", json!(1)),
            with("seq", json!(MAX_APPOINT_SEQ)),
            with("network", json!("net")),
            with("anchors", json!([])),
            with("anchors", json!([b, a])),
            with("anchors", json!([a, a])),
            with("anchors", json!(["A".repeat(64)])),
            with("anchors", json!((0..=MAX_ANCHORS).map(|i| format!("{i:064x}")).collect::<Vec<_>>())),
            with("extra", json!(1)),
        ] {
            assert!(build(EventOrigin::Native, bad.clone()).is_err(), "{bad}");
        }
    }

    #[test]
    fn council_propose_and_vote_payload_rules() {
        let kp = NodeKeyPair::generate();
        let (a, b, net, res) = ("a".repeat(64), "b".repeat(64), "1".repeat(64), "2".repeat(64));
        let build_prop = |origin: EventOrigin, payload: serde_json::Value| {
            SignedEvent::build_and_sign(&kp, origin, EventKind::CouncilPropose, payload, now_unix_ms(), 0)
                .map_err(|e| e.to_string())
                .and_then(|ev| ev.parse_and_validate_payload().map_err(|e| e.to_string()))
        };
        let ok_p = json!({
            "network": net,
            "epoch": 0,
            "add": [a],
            "remove": [b],
            "reason": "replace inactive anchor",
            "voting_secs": DEFAULT_RESOLUTION_VOTING_SECS
        });
        assert!(matches!(build_prop(EventOrigin::Native, ok_p.clone()), Ok(ParsedPayload::CouncilPropose(_))));
        assert!(build_prop(EventOrigin::Bridge, ok_p.clone()).is_err());
        let with_p = |k: &str, v: serde_json::Value| {
            let mut p = ok_p.clone();
            p[k] = v;
            p
        };
        for bad in [
            with_p("network", json!("bad")),
            with_p("epoch", json!(MAX_APPOINT_SEQ + 1)),
            json!({"network": "1".repeat(64), "epoch": 0, "add": [], "remove": [], "voting_secs": 3600}),
            with_p("add", json!([b, a])),
            with_p("add", json!([a, a])),
            with_p("remove", json!([a])), // overlaps with add
            with_p("voting_secs", json!(0)),
            with_p("voting_secs", json!(MAX_RESOLUTION_VOTING_SECS + 1)),
            with_p("reason", json!("x".repeat(MAX_COUNCIL_REASON_BYTES + 1))),
            with_p("reason", json!("bad\u{0007}ctrl")),
            with_p("extra", json!(1)),
        ] {
            assert!(build_prop(EventOrigin::Native, bad.clone()).is_err(), "{bad}");
        }

        let build_vote = |origin: EventOrigin, payload: serde_json::Value| {
            SignedEvent::build_and_sign(&kp, origin, EventKind::CouncilVote, payload, now_unix_ms(), 0)
                .map_err(|e| e.to_string())
                .and_then(|ev| ev.parse_and_validate_payload().map_err(|e| e.to_string()))
        };
        let ok_v = json!({
            "network": "1".repeat(64),
            "resolution_id": res,
            "choice": "approve",
            "rev": 1,
            "reason": "looks good"
        });
        assert!(matches!(build_vote(EventOrigin::Native, ok_v.clone()), Ok(ParsedPayload::CouncilVote(_))));
        assert!(build_vote(EventOrigin::Bridge, ok_v.clone()).is_err());
        let ev_v = SignedEvent::build_and_sign(&kp, EventOrigin::Native, EventKind::CouncilVote, ok_v.clone(), now_unix_ms(), 0).unwrap();
        let parsed_v = ev_v.parse_and_validate_payload().unwrap();
        assert_eq!(ev_v.target_uuid_for_index(&parsed_v).as_deref(), Some(res.as_str()));
        let with_v = |k: &str, v: serde_json::Value| {
            let mut p = ok_v.clone();
            p[k] = v;
            p
        };
        for bad in [
            with_v("network", json!("bad")),
            with_v("resolution_id", json!("short")),
            with_v("choice", json!("maybe")),
            with_v("rev", json!(0)),
            with_v("rev", json!(MAX_VOTE_REV + 1)),
            with_v("reason", json!("r".repeat(MAX_COUNCIL_VOTE_REASON_BYTES + 1))),
            with_v("reason", json!("bad\u{0000}nul")),
            with_v("extra", json!(1)),
        ] {
            assert!(build_vote(EventOrigin::Native, bad.clone()).is_err(), "{bad}");
        }
    }

    #[test]
    fn sign_verify_and_pow_event() {
        let kp = NodeKeyPair::generate();
        let payload = serde_json::to_value(SegmentSubmitPayload {
            video_id: "BV14741127BN".into(),
            cid: "168885122".into(),
            start_ms: 177_000,
            end_ms: 226_000,
            video_duration_ms: 952_800,
            category: "sponsor".into(),
            action_type: "skip".into(),
            description: "".into(),
            service: "Bilibili".into(),
            legacy_user_hash: None,
        })
        .unwrap();

        let ev = SignedEvent::build_and_sign(
            &kp,
            EventOrigin::Native,
            EventKind::SegmentSubmit,
            payload,
            1_796_835_600_000,
            10,
        )
        .unwrap();

        let (h, parsed) = ev.verify_hash_and_payload().unwrap();
        ev.verify_signature(&h).unwrap();
        ev.check_pow(&h, 10).unwrap();
        assert!(matches!(parsed, ParsedPayload::SegmentSubmit(_)));

        // Tamper payload -> must fail hash check
        let mut tampered = ev.clone();
        tampered.payload["start_ms"] = json!(178_000);
        assert!(tampered.verify_hash_and_payload().is_err());

        // Insufficient PoW check
        assert!(ev.check_pow(&h, 30).is_err());
    }

    #[test]
    fn reconcile_index_aggregates_cleanly_despite_leading_zero_pow() {
        let mut idx = ReconcileIndex::new();
        // Both events have 16+ leading zero bits (PoW) in bytes [0..2],
        // yet distribute cleanly into distinct buckets via trailing bytes [30..32]!
        let mut a = [0u8; 32];
        a[30] = 0xab;
        a[31] = 0xcd;
        a[10] = 0x11;
        let mut b = [0u8; 32];
        b[30] = 0xab;
        b[31] = 0xce;
        b[10] = 0x22;
        idx.insert(&a);
        idx.insert(&b);

        let root = idx.query_children("").unwrap();
        assert_eq!(root.len(), 16);
        assert_eq!(root[0xa].count, 2);
        assert_eq!(root[0xa].prefix, "a");

        let l2 = idx.query_children("ab").unwrap();
        assert_eq!(l2[0xc].count, 2);

        let l3 = idx.query_children("abc").unwrap();
        assert_eq!(l3[0xd].count, 1);
        assert_eq!(l3[0xe].count, 1);
        assert_eq!(l3[0xd].xor_hash, hex::encode(a));
    }

    #[test]
    fn cst_date_and_rfc3339_conversions() {
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(parse_cst_date("2024-02-29").is_some(), true);
        assert_eq!(parse_cst_date("2025-02-29").is_none(), true);
        assert_eq!(parse_cst_date("2026-04-31").is_none(), true);

        // 2026-12-09T18:05:01.107Z == 2026-12-10 02:05:01.107 +08:00
        let ts: u64 = 1_796_839_501_107;
        assert_eq!(unix_ms_to_rfc3339_utc(ts), "2026-12-09T18:05:01.107Z");
        assert_eq!(unix_ms_to_cst_date(ts), "2026-12-10");

        let (start, end) = cst_date_bounds_ms("2026-12-10").unwrap();
        assert!(ts as i64 >= start && (ts as i64) < end);
        assert_eq!(end - start, MS_PER_DAY);

        let window = last_n_cst_dates(ts, 3);
        assert_eq!(window, vec!["2026-12-08", "2026-12-09", "2026-12-10"]);
    }

    #[test]
    fn signed_stats_rollup_sign_verify_pow_and_tamper_defense() {
        let kp = NodeKeyPair::generate();
        let now = 1_796_839_501_107u64;
        let rollup = SignedStatsRollup::build_and_sign(
            &kp,
            "2026-12-10".into(),
            1,
            now,
            vec![
                DailySkipEntry {
                    segment_id: "seg-b".into(),
                    skips: 5,
                },
                DailySkipEntry {
                    segment_id: "seg-a".into(),
                    skips: 3,
                },
            ],
            8,
        )
        .unwrap();

        // Entries auto-sorted by segment_id
        assert_eq!(rollup.entries[0].segment_id, "seg-a");
        assert_eq!(rollup.entries[1].segment_id, "seg-b");
        assert_eq!(rollup.total_skips(), 8);

        let h = rollup.verify_hash_and_structure(100).unwrap();
        rollup.verify_signature(&h).unwrap();
        rollup.check_pow(&h, 8).unwrap();
        rollup.check_date_window(now, 30).unwrap();

        // Tamper skip count -> fails hash verification
        let mut tampered = rollup.clone();
        tampered.entries[0].skips = 999999;
        assert!(tampered.verify_hash_and_structure(100).is_err());

        // Tamper service between Bilibili and YouTube -> must fail EventIdMismatch in both directions
        let mut bilibili_as_yt = rollup.clone();
        bilibili_as_yt.service = "YouTube".into();
        assert!(matches!(
            bilibili_as_yt.verify_hash_and_structure(100),
            Err(ProtocolError::EventIdMismatch { .. })
        ));
        let yt_rollup = SignedStatsRollup::build_and_sign_for_service(
            &kp,
            "YouTube".into(),
            "2026-12-10".into(),
            1,
            now,
            vec![DailySkipEntry {
                segment_id: "yt-seg-1".into(),
                skips: 4,
            }],
            0,
        )
        .unwrap();
        let yt_h = yt_rollup.verify_hash_and_structure(100).unwrap();
        yt_rollup.verify_signature(&yt_h).unwrap();
        let mut yt_as_bilibili = yt_rollup.clone();
        yt_as_bilibili.service = "Bilibili".into();
        assert!(matches!(
            yt_as_bilibili.verify_hash_and_structure(100),
            Err(ProtocolError::EventIdMismatch { .. })
        ));

        // Unsorted entries -> rejected
        let mut unsorted = rollup.clone();
        unsorted.entries.reverse();
        assert!(unsorted.verify_hash_and_structure(100).is_err());

        // Future stat_date -> rejected
        let mut future = rollup.clone();
        future.stat_date = "2026-12-20".into();
        assert!(future.check_date_window(now, 30).is_err());
    }

    #[test]
    fn wire_pubkey_deserializes_omitted_vs_null_vs_empty_vs_present() {
        let kp = NodeKeyPair::generate();
        let ev = SignedEvent::build_and_sign(
            &kp,
            EventOrigin::Native,
            EventKind::SegmentSubmit,
            serde_json::to_value(SegmentSubmitPayload {
                video_id: "BV14741127BN".into(),
                cid: "168885122".into(),
                start_ms: 1_000,
                end_ms: 5_000,
                video_duration_ms: 100_000,
                category: "sponsor".into(),
                action_type: "skip".into(),
                description: "".into(),
                service: "Bilibili".into(),
                legacy_user_hash: None,
            })
            .unwrap(),
            1_796_835_600_000,
            0,
        )
        .unwrap();

        let mut val = serde_json::to_value(&ev).unwrap();
        let obj = val.as_object_mut().unwrap();
        assert!(obj.get("pubkey").and_then(|v| v.as_str()).is_some());

        // Absent -> None
        obj.remove("pubkey");
        let parsed: SignedEvent = serde_json::from_value(val.clone()).unwrap();
        assert_eq!(parsed.pubkey, None);

        // Explicit null -> Some("") so Step 1 rejects as invalid
        val.as_object_mut().unwrap().insert("pubkey".into(), Value::Null);
        let parsed_null: SignedEvent = serde_json::from_value(val.clone()).unwrap();
        assert_eq!(parsed_null.pubkey.as_deref(), Some(""));

        // Explicit empty string -> Some("")
        val.as_object_mut().unwrap().insert("pubkey".into(), json!(""));
        let parsed_empty: SignedEvent = serde_json::from_value(val).unwrap();
        assert_eq!(parsed_empty.pubkey.as_deref(), Some(""));
    }

    #[test]
    fn node_bridge_bind_and_ping_challenge_verify_and_reject_tampering() {
        let node_kp = NodeKeyPair::generate();
        let bridge_kp = NodeKeyPair::generate();
        let net_id = "1".repeat(64);
        let gen_hash = "2".repeat(64);

        let bind_sig = sign_node_bridge_bind(&bridge_kp, &net_id, &node_kp.pubkey_hex()).unwrap();
        verify_node_bridge_bind(
            bridge_kp.public_key_b64(),
            &bridge_kp.pubkey_hex(),
            &net_id,
            &node_kp.pubkey_hex(),
            &bind_sig,
        )
        .unwrap();

        // node_pubkey == bridge_pubkey must be rejected
        assert!(verify_node_bridge_bind(
            node_kp.public_key_b64(),
            &node_kp.pubkey_hex(),
            &net_id,
            &node_kp.pubkey_hex(),
            &bind_sig,
        )
        .is_err());

        // Wrong network_id must fail signature verification
        assert!(verify_node_bridge_bind(
            bridge_kp.public_key_b64(),
            &bridge_kp.pubkey_hex(),
            &"9".repeat(64),
            &node_kp.pubkey_hex(),
            &bind_sig,
        )
        .is_err());

        let chal = "abcdef0123456789abcdef0123456789";
        let target = "https://node.example.org";
        let ping_sig = sign_node_ping_challenge(
            &node_kp,
            &net_id,
            &gen_hash,
            &bridge_kp.pubkey_hex(),
            chal,
            true,
            Some(target),
        )
        .unwrap();
        let suite = verify_node_ping_challenge(
            node_kp.public_key_b64(),
            &node_kp.pubkey_hex(),
            &net_id,
            &gen_hash,
            &bridge_kp.pubkey_hex(),
            chal,
            true,
            Some(target),
            &ping_sig,
        )
        .unwrap();
        assert_eq!(suite, node_kp.suite());

        // Different challenge, established flag, or target_url fails
        assert!(verify_node_ping_challenge(
            node_kp.public_key_b64(),
            &node_kp.pubkey_hex(),
            &net_id,
            &gen_hash,
            &bridge_kp.pubkey_hex(),
            "00000000000000000000000000000000",
            true,
            Some(target),
            &ping_sig,
        )
        .is_err());
        assert!(verify_node_ping_challenge(
            node_kp.public_key_b64(),
            &node_kp.pubkey_hex(),
            &net_id,
            &gen_hash,
            &bridge_kp.pubkey_hex(),
            chal,
            false,
            Some(target),
            &ping_sig,
        )
        .is_err());
        assert!(verify_node_ping_challenge(
            node_kp.public_key_b64(),
            &node_kp.pubkey_hex(),
            &net_id,
            &gen_hash,
            &bridge_kp.pubkey_hex(),
            chal,
            true,
            Some("https://evil-proxy.example.org"),
            &ping_sig,
        )
        .is_err());
    }

    #[test]
    fn node_heartbeat_proof_enforces_pow_skew_and_bilateral_signatures() {
        let node_kp = NodeKeyPair::generate();
        let bridge_kp = NodeKeyPair::generate();
        let net_id = "a".repeat(64);
        let gen_hash = "b".repeat(64);
        let now = 1_796_835_600_000u64;

        let proof = NodeHeartbeatProof::build_and_sign(
            &node_kp,
            &bridge_kp,
            net_id.clone(),
            gen_hash.clone(),
            now,
            "0.1.0".into(),
            "https://node.example.org".into(),
            "1796835600000.deadbeef".into(),
            8,
        )
        .unwrap();

        let suite = proof
            .validate_and_verify(&net_id, &gen_hash, now + 1000, 8)
            .unwrap();
        assert_eq!(suite, node_kp.suite());

        // Higher PoW requirement rejected
        assert!(proof
            .validate_and_verify(&net_id, &gen_hash, now + 1000, 28)
            .is_err());
        // Stale timestamp rejected
        assert!(proof
            .validate_and_verify(&net_id, &gen_hash, now + MAX_FUTURE_SKEW_MS + 10_000, 8)
            .is_err());
        // Tampered public_url rejected
        let mut tampered_url = proof.clone();
        tampered_url.public_url = "https://evil.example.org".into();
        assert!(tampered_url
            .validate_and_verify(&net_id, &gen_hash, now, 8)
            .is_err());
        // Tampered bridge_sig rejected
        let mut tampered_bridge = proof.clone();
        tampered_bridge.bridge_sig = node_kp
            .sign_domain(DOMAIN_NODE_BRIDGE_BIND_V1, &[0u8; 32])
            .unwrap();
        assert!(tampered_bridge
            .validate_and_verify(&net_id, &gen_hash, now, 8)
            .is_err());
    }

    #[test]
    fn node_census_rollup_sorts_dedups_with_public_dominance_and_verifies() {
        let anchor_kp = NodeKeyPair::generate();
        let n1 = NodeKeyPair::generate();
        let b1 = NodeKeyPair::generate();
        let n2 = NodeKeyPair::generate();
        let b2 = NodeKeyPair::generate();
        let now = 1_796_835_600_000u64;

        let rollup = SignedNodeCensusRollup::build_and_sign(
            &anchor_kp,
            "2026-12-10".into(),
            1,
            now,
            vec![
                NodeCensusEntry {
                    node_pubkey: n2.pubkey_hex(),
                    bridge_pubkey: b2.pubkey_hex(),
                    suite: 1,
                    version: "0.1.0".into(),
                    reachability: NodeReachability::Nat,
                    public_url: "https://should-be-stripped.example".into(),
                    last_seen_ms: now,
                    bridge_pubkey_b64: String::new(),
                    bridge_bind_sig: String::new(),
                },
                NodeCensusEntry {
                    node_pubkey: n1.pubkey_hex(),
                    bridge_pubkey: b1.pubkey_hex(),
                    suite: 1,
                    version: "0.1.0".into(),
                    reachability: NodeReachability::Nat,
                    public_url: String::new(),
                    last_seen_ms: now + 500,
                    bridge_pubkey_b64: String::new(),
                    bridge_bind_sig: String::new(),
                },
                NodeCensusEntry {
                    node_pubkey: n1.pubkey_hex(),
                    bridge_pubkey: b1.pubkey_hex(),
                    suite: 1,
                    version: "0.1.0".into(),
                    reachability: NodeReachability::Public,
                    public_url: "https://n1.example.org".into(),
                    last_seen_ms: now,
                    bridge_pubkey_b64: String::new(),
                    bridge_bind_sig: String::new(),
                },
            ],
            0,
        )
        .unwrap();

        assert_eq!(rollup.entries.len(), 2);
        // Sorted strictly ascending by node_pubkey
        assert!(rollup.entries[0].node_pubkey < rollup.entries[1].node_pubkey);
        // n1 kept Public over Nat; n2 stripped public_url for Nat
        let e1 = rollup
            .entries
            .iter()
            .find(|e| e.node_pubkey == n1.pubkey_hex())
            .unwrap();
        assert_eq!(e1.reachability, NodeReachability::Public);
        assert_eq!(e1.public_url, "https://n1.example.org");
        let e2 = rollup
            .entries
            .iter()
            .find(|e| e.node_pubkey == n2.pubkey_hex())
            .unwrap();
        assert_eq!(e2.reachability, NodeReachability::Nat);
        assert!(e2.public_url.is_empty());

        let hash32 = rollup.validate_structure_and_hash(100).unwrap();
        rollup
            .verify_signature_with_pubkey(anchor_kp.public_key_b64(), &hash32)
            .unwrap();
        rollup.check_date_window(now, 30).unwrap();

        // Unsorted entries rejected
        let mut unsorted = rollup.clone();
        unsorted.entries.reverse();
        assert!(unsorted.validate_structure_and_hash(100).is_err());

        // NAT entry with non-empty public_url rejected
        let mut bad_nat = rollup.clone();
        for e in &mut bad_nat.entries {
            if e.reachability == NodeReachability::Nat {
                e.public_url = "https://forged.example".into();
            }
        }
        assert!(bad_nat.validate_structure_and_hash(100).is_err());
    }

    #[test]
    fn display_profile_pubkey_and_legacy_lamport_proof_verify_and_reject_forgeries() {
        let node_kp = NodeKeyPair::generate();
        let bridge_kp = NodeKeyPair::generate();
        let now = 1_796_835_600_000u64;

        // 1. Pubkey self-signed display name + empty clear
        let p_node = SignedDisplayProfile::build_and_sign_pubkey(
            &node_kp,
            "  上海锚点-01  ",
            1,
            now,
            6,
        )
        .unwrap();
        assert_eq!(p_node.display_name, "上海锚点-01");
        let h1 = p_node.validate_structure_and_pow(now + 1000, 6).unwrap();
        p_node
            .verify_signature_with_pubkey(node_kp.public_key_b64(), &h1)
            .unwrap();

        // Empty string clears display name
        let p_clear =
            SignedDisplayProfile::build_and_sign_pubkey(&node_kp, "   ", 2, now + 500, 0).unwrap();
        assert_eq!(p_clear.display_name, "");
        let h_clear = p_clear.validate_structure_and_pow(now + 1000, 0).unwrap();
        p_clear
            .verify_signature_with_pubkey(node_kp.public_key_b64(), &h_clear)
            .unwrap();

        // Control chars and oversized names rejected
        assert!(SignedDisplayProfile::build_and_sign_pubkey(
            &node_kp,
            "bad\nname",
            3,
            now,
            0
        )
        .is_err());
        assert!(SignedDisplayProfile::build_and_sign_pubkey(
            &node_kp,
            &"a".repeat(65),
            3,
            now,
            0
        )
        .is_err());

        // Impersonation of another pubkey rejected
        let other_kp = NodeKeyPair::generate();
        let mut impersonated = p_node.clone();
        impersonated.subject_id = other_kp.pubkey_hex();
        assert!(impersonated.validate_structure_and_pow(now, 0).is_err());

        // 2. LegacyUser zero-trust Lamport hash-chain proof across rev=1, rev=2, rev=256
        let priv_uid = "legacy-secret-user-id-for-lamport-test";
        let pub_uid = bsb_public_user_id(priv_uid);
        for (rev, name) in [(1, "空降老兵"), (2, "空降老兵v2"), (256, "终极改名")] {
            let p_leg = SignedDisplayProfile::build_and_sign_legacy_user(
                &bridge_kp, priv_uid, name, rev, now, 0,
            )
            .unwrap();
            assert_eq!(p_leg.subject_id, pub_uid);
            assert_eq!(p_leg.lamport_proof.len(), 64);
            let h = p_leg.validate_structure_and_pow(now, 0).unwrap();
            p_leg
                .verify_signature_with_pubkey(bridge_kp.public_key_b64(), &h)
                .unwrap();
        }
        // rev=257 rejected
        assert!(SignedDisplayProfile::build_and_sign_legacy_user(
            &bridge_kp, priv_uid, "over", 257, now, 0
        )
        .is_err());

        // Forged Lamport proof (using rev=1's revealed proof to claim rev=2) MUST fail!
        let p_r1 = SignedDisplayProfile::build_and_sign_legacy_user(
            &bridge_kp, priv_uid, "First", 1, now, 0,
        )
        .unwrap();
        let mut forged_r2 = p_r1.clone();
        forged_r2.rev = 2;
        forged_r2.display_name = "Hijacked".into();
        let canon = display_profile_canon(
            forged_r2.v,
            forged_r2.subject_kind,
            &forged_r2.subject_id,
            &forged_r2.display_name,
            forged_r2.rev,
            forged_r2.updated_at,
            &forged_r2.signer_pubkey,
            &forged_r2.lamport_proof,
            forged_r2.pow_nonce,
        )
        .unwrap();
        let h_forged = sha256_bytes(canon.as_bytes());
        forged_r2.profile_hash = hex::encode(h_forged);
        forged_r2.sig = bridge_kp
            .sign_domain(DOMAIN_DISPLAY_PROFILE_V1, &h_forged)
            .unwrap();
        assert!(forged_r2.validate_structure_and_pow(now, 0).is_err());
    }
}
