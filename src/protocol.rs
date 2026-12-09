use crate::crypto::{
    canonical_json, leading_zero_bits, parse_hex_32, parse_hex_64, sha256_bytes,
    verify_domain_signature, CryptoError, NodeKeyPair, DOMAIN_EVENT_V1, DOMAIN_TRUST_LIST_V1,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;

pub const PROTOCOL_VERSION: u32 = 1;
pub const MAX_VOTE_REV: u32 = 32;
pub const MAX_DESCRIPTION_LEN: usize = 256;
pub const MAX_REASON_LEN: usize = 256;

pub const VALID_CATEGORIES: &[&str] = &[
    "sponsor",
    "selfpromo",
    "exclusive_access",
    "interaction",
    "poi_highlight",
    "intro",
    "outro",
    "preview",
    "filler",
    "padding",
    "jumpscare",
    "music_offtopic",
    "chapter",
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
}

impl EventKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            EventKind::SegmentSubmit => "segment.submit",
            EventKind::SegmentVote => "segment.vote",
            EventKind::SegmentCidMigrate => "segment.cid_migrate",
            EventKind::TrustAttest => "trust.attest",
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub legacy_user_hash: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CidMigratePayload {
    pub video_id: String,
    pub old_cid: String,
    pub new_cid: String,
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
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustAttestPayload {
    pub subject_type: TrustSubjectType,
    pub subject_id: String,
    pub action: TrustAction,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub category: Option<String>,
    #[serde(default)]
    pub reason: String,
    /// Optional expiration unix ms (0 or None = no expiry)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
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
}

#[derive(Debug, Clone)]
pub enum ParsedPayload {
    SegmentSubmit(SegmentSubmitPayload),
    SegmentVote(SegmentVotePayload),
    SegmentCidMigrate(CidMigratePayload),
    TrustAttest(TrustAttestPayload),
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
        let author = kp.pubkey_hex();
        let mut nonce: u64 = 0;
        let (event_id_bytes, event_id_hex) = loop {
            let unsigned = json!({
                "v": PROTOCOL_VERSION,
                "kind": kind,
                "origin": origin,
                "author": author,
                "created_at": created_at,
                "payload": payload,
                "pow_nonce": nonce,
            });
            let canon = canonical_json(&unsigned)?;
            let hash = sha256_bytes(canon.as_bytes());
            if min_pow_bits == 0 || leading_zero_bits(&hash) >= min_pow_bits {
                break (hash, hex::encode(hash));
            }
            nonce = nonce.wrapping_add(1);
        };

        let sig = kp.sign_domain(DOMAIN_EVENT_V1, &event_id_bytes);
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
        };
        // Sanity check our own payload rules
        ev.parse_and_validate_payload()?;
        Ok(ev)
    }

    /// Recompute canonical JCS SHA-256 and validate payload semantics & author/sig hex shapes.
    /// Does NOT run Ed25519 signature verification (call `verify_signature` or batch verify separately).
    pub fn verify_hash_and_payload(&self) -> Result<([u8; 32], ParsedPayload), ProtocolError> {
        if self.v != PROTOCOL_VERSION {
            return Err(ProtocolError::UnsupportedVersion(self.v));
        }
        // Validate hex shapes upfront
        let _ = parse_hex_32(&self.author)?;
        let _ = parse_hex_64(&self.sig)?;
        let _ = parse_hex_32(&self.event_id)?;

        let parsed = self.parse_and_validate_payload()?;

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
        let computed_bytes = sha256_bytes(canon.as_bytes());
        let computed_hex = hex::encode(computed_bytes);
        if computed_hex != self.event_id {
            return Err(ProtocolError::EventIdMismatch {
                computed: computed_hex,
                got: self.event_id.clone(),
            });
        }
        Ok((computed_bytes, parsed))
    }

    pub fn verify_signature(&self, event_id_bytes: &[u8; 32]) -> Result<(), ProtocolError> {
        verify_domain_signature(&self.author, DOMAIN_EVENT_V1, event_id_bytes, &self.sig)?;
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
        let kind_str = self.kind.as_str().to_string();
        match self.kind {
            EventKind::SegmentSubmit => {
                let p: SegmentSubmitPayload = serde_json::from_value(self.payload.clone())
                    .map_err(|e| ProtocolError::InvalidPayload(kind_str.clone(), e.to_string()))?;
                if p.video_id.is_empty() || p.video_id.len() > 64 {
                    return Err(ProtocolError::InvalidPayload(kind_str, "invalid video_id".into()));
                }
                if p.cid.len() > 64 {
                    return Err(ProtocolError::InvalidPayload(kind_str, "cid too long".into()));
                }
                if p.end_ms < p.start_ms {
                    return Err(ProtocolError::InvalidPayload(kind_str, "end_ms < start_ms".into()));
                }
                if !VALID_CATEGORIES.contains(&p.category.as_str()) {
                    return Err(ProtocolError::InvalidPayload(
                        kind_str,
                        format!("unknown category '{}'", p.category),
                    ));
                }
                if !VALID_ACTION_TYPES.contains(&p.action_type.as_str()) {
                    return Err(ProtocolError::InvalidPayload(
                        kind_str,
                        format!("unknown action_type '{}'", p.action_type),
                    ));
                }
                if p.action_type != "full" && p.action_type != "poi" && p.end_ms == p.start_ms {
                    return Err(ProtocolError::InvalidPayload(
                        kind_str,
                        "zero-length segment only allowed for full/poi".into(),
                    ));
                }
                if p.description.len() > MAX_DESCRIPTION_LEN {
                    return Err(ProtocolError::InvalidPayload(kind_str, "description too long".into()));
                }
                Ok(ParsedPayload::SegmentSubmit(p))
            }
            EventKind::SegmentVote => {
                let p: SegmentVotePayload = serde_json::from_value(self.payload.clone())
                    .map_err(|e| ProtocolError::InvalidPayload(kind_str.clone(), e.to_string()))?;
                if p.target_uuid.is_empty() || p.target_uuid.len() > 128 {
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
                        Some(cat) if VALID_CATEGORIES.contains(&cat.as_str()) => {}
                        _ => {
                            return Err(ProtocolError::InvalidPayload(
                                kind_str,
                                "category vote requires valid category".into(),
                            ))
                        }
                    }
                }
                Ok(ParsedPayload::SegmentVote(p))
            }
            EventKind::SegmentCidMigrate => {
                let p: CidMigratePayload = serde_json::from_value(self.payload.clone())
                    .map_err(|e| ProtocolError::InvalidPayload(kind_str.clone(), e.to_string()))?;
                if p.video_id.is_empty() || p.old_cid.is_empty() || p.new_cid.is_empty() || p.old_cid == p.new_cid {
                    return Err(ProtocolError::InvalidPayload(kind_str, "invalid cid_migrate fields".into()));
                }
                if p.reason.len() > MAX_REASON_LEN {
                    return Err(ProtocolError::InvalidPayload(kind_str, "reason too long".into()));
                }
                Ok(ParsedPayload::SegmentCidMigrate(p))
            }
            EventKind::TrustAttest => {
                let p: TrustAttestPayload = serde_json::from_value(self.payload.clone())
                    .map_err(|e| ProtocolError::InvalidPayload(kind_str.clone(), e.to_string()))?;
                if p.subject_id.is_empty() || p.subject_id.len() > 128 {
                    return Err(ProtocolError::InvalidPayload(kind_str, "invalid subject_id".into()));
                }
                if p.reason.len() > MAX_REASON_LEN {
                    return Err(ProtocolError::InvalidPayload(kind_str, "reason too long".into()));
                }
                if p.subject_type == TrustSubjectType::Pubkey {
                    let _ = parse_hex_32(&p.subject_id)?;
                }
                Ok(ParsedPayload::TrustAttest(p))
            }
        }
    }

    pub fn target_uuid_for_index(&self, parsed: &ParsedPayload) -> Option<String> {
        match parsed {
            ParsedPayload::SegmentSubmit(_) => Some(self.event_id.clone()),
            ParsedPayload::SegmentVote(v) => Some(v.target_uuid.clone()),
            ParsedPayload::TrustAttest(t) if t.subject_type == TrustSubjectType::Segment => {
                Some(t.subject_id.clone())
            }
            _ => None,
        }
    }
}

/// Signed static/dynamic moderation TrustList (uBlock-style subscription format)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedTrustList {
    pub v: u32,
    pub issuer: String,
    pub updated_at: u64,
    pub rules: Vec<TrustAttestPayload>,
    pub list_hash: String,
    pub sig: String,
}

impl SignedTrustList {
    pub fn build_and_sign(
        kp: &NodeKeyPair,
        updated_at: u64,
        rules: Vec<TrustAttestPayload>,
    ) -> Result<Self, ProtocolError> {
        let issuer = kp.pubkey_hex();
        let unsigned = json!({
            "v": PROTOCOL_VERSION,
            "issuer": issuer,
            "updated_at": updated_at,
            "rules": rules,
        });
        let canon = canonical_json(&unsigned)?;
        let hash_bytes = sha256_bytes(canon.as_bytes());
        let list_hash = hex::encode(hash_bytes);
        let sig = kp.sign_domain(DOMAIN_TRUST_LIST_V1, &hash_bytes);
        Ok(Self {
            v: PROTOCOL_VERSION,
            issuer,
            updated_at,
            rules,
            list_hash,
            sig,
        })
    }

    pub fn verify(&self, expected_pubkey: &str) -> Result<(), ProtocolError> {
        if self.v != PROTOCOL_VERSION {
            return Err(ProtocolError::UnsupportedVersion(self.v));
        }
        if self.issuer != expected_pubkey {
            return Err(ProtocolError::InvalidPayload(
                "trust_list".into(),
                "issuer pubkey mismatch".into(),
            ));
        }
        let unsigned = json!({
            "v": self.v,
            "issuer": self.issuer,
            "updated_at": self.updated_at,
            "rules": self.rules,
        });
        let canon = canonical_json(&unsigned)?;
        let computed = sha256_bytes(canon.as_bytes());
        let computed_hex = hex::encode(computed);
        if computed_hex != self.list_hash {
            return Err(ProtocolError::EventIdMismatch {
                computed: computed_hex,
                got: self.list_hash.clone(),
            });
        }
        verify_domain_signature(&self.issuer, DOMAIN_TRUST_LIST_V1, &computed, &self.sig)?;
        Ok(())
    }
}

/// 2.3 MB in-memory 65,536-bucket XOR index for O(1) 16-way prefix-split set reconciliation.
#[derive(Debug, Clone)]
pub struct ReconcileIndex {
    buckets: Vec<(u32, [u8; 32])>, // len == 65536, indexed by first 2 bytes of event_id
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReconcileBucket {
    pub prefix: String,
    pub count: u32,
    pub xor_hash: String,
}

impl ReconcileIndex {
    pub fn new() -> Self {
        Self {
            buckets: vec![(0u32, [0u8; 32]); 65536],
        }
    }

    pub fn insert(&mut self, event_id: &[u8; 32]) {
        let idx = ((event_id[0] as usize) << 8) | (event_id[1] as usize);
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
    fn reconcile_index_aggregates_cleanly() {
        let mut idx = ReconcileIndex::new();
        let mut a = [0u8; 32];
        a[0] = 0xab;
        a[1] = 0xcd;
        a[31] = 0x11;
        let mut b = [0u8; 32];
        b[0] = 0xab;
        b[1] = 0xce;
        b[31] = 0x22;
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
    fn trust_list_sign_and_verify() {
        let kp = NodeKeyPair::generate();
        let rules = vec![TrustAttestPayload {
            subject_type: TrustSubjectType::Segment,
            subject_id: "fake-uuid-123".into(),
            action: TrustAction::Hide,
            category: None,
            reason: "spam".into(),
            expires_at: None,
        }];
        let tl = SignedTrustList::build_and_sign(&kp, 1_796_835_600_000, rules).unwrap();
        tl.verify(&kp.pubkey_hex()).unwrap();

        let other = NodeKeyPair::generate();
        assert!(tl.verify(&other.pubkey_hex()).is_err());
    }
}
