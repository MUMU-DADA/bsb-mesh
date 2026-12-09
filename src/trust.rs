use crate::config::TrustSourceConfig;
use crate::protocol::{now_unix_ms, SignedTrustList, TrustAction, TrustAttestPayload, TrustSubjectType};
use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthorStanding {
    Banned,
    Neutral,
    Trusted,
}

#[derive(Debug, Clone)]
pub struct LoadedTrustSource {
    #[allow(dead_code)]
    pub name: String,
    #[allow(dead_code)]
    pub pubkey: String,
    pub weight: f64,
    pub rules: Vec<TrustAttestPayload>,
}

/// Immutable compiled snapshot of Web-of-Trust decisions for O(1) concurrent reads & deterministic materialization.
#[derive(Debug, Clone, Default)]
pub struct TrustSnapshot {
    #[allow(dead_code)]
    pub node_pubkey: String,
    pub pubkey_standing: HashMap<String, AuthorStanding>,
    pub banned_pubkeys: HashSet<String>,
    pub trusted_pubkeys: HashSet<String>,
    pub banned_legacy_users: HashSet<String>,
    pub hidden_segments: HashSet<String>,
    pub locked_video_categories: HashMap<(String, String), bool>,
}

impl TrustSnapshot {
    /// Deterministic asymmetric trust arbitration:
    /// - Local rules signed by `node_pubkey` have infinite precedence (W_local = ∞).
    /// - Subscribed sources contribute `Score(P) = Σ W_s * (+1 if trust else -2 if ban)`.
    ///   Score < 0 => Banned; Score >= 1.0 => Trusted; otherwise Neutral.
    /// - `hide_segment`: hidden if local hide OR Σ W_s(hide) > 0.
    pub fn compile(
        node_pubkey: &str,
        local_rules: &[TrustAttestPayload],
        sources: &[LoadedTrustSource],
        now_ms: u64,
    ) -> Self {
        let mut snap = TrustSnapshot {
            node_pubkey: node_pubkey.to_string(),
            ..Default::default()
        };

        // Track local overrides (last rule per (subject_type, subject_id, category) wins)
        let mut local_pk: HashMap<String, TrustAction> = HashMap::new();
        let mut local_legacy: HashMap<String, TrustAction> = HashMap::new();
        let mut local_seg: HashMap<String, TrustAction> = HashMap::new();
        let mut local_lock: HashMap<(String, String), TrustAction> = HashMap::new();

        for r in local_rules {
            if is_expired(r, now_ms) {
                continue;
            }
            match r.subject_type {
                TrustSubjectType::Pubkey => {
                    local_pk.insert(r.subject_id.clone(), r.action);
                }
                TrustSubjectType::LegacyUser => {
                    local_legacy.insert(normalize_legacy_user_id(&r.subject_id), r.action);
                }
                TrustSubjectType::Segment => {
                    local_seg.insert(r.subject_id.clone(), r.action);
                }
                TrustSubjectType::VideoCategory => {
                    let cat = r.category.clone().unwrap_or_default();
                    local_lock.insert((r.subject_id.clone(), cat), r.action);
                }
            }
        }

        // Accumulate external subscribed sources
        let mut pk_scores: HashMap<String, f64> = HashMap::new();
        let mut legacy_ban_score: HashMap<String, f64> = HashMap::new();
        let mut seg_hide_score: HashMap<String, f64> = HashMap::new();
        let mut lock_score: HashMap<(String, String), f64> = HashMap::new();

        for src in sources {
            let w = src.weight.clamp(0.0, 10.0);
            if w <= 0.0 {
                continue;
            }
            // Deduplicate within a single source: later rule in list overrides earlier rule for same subject
            let mut src_pk: HashMap<String, TrustAction> = HashMap::new();
            let mut src_legacy: HashMap<String, TrustAction> = HashMap::new();
            let mut src_seg: HashMap<String, TrustAction> = HashMap::new();
            let mut src_lock: HashMap<(String, String), TrustAction> = HashMap::new();

            for r in &src.rules {
                if is_expired(r, now_ms) {
                    continue;
                }
                match r.subject_type {
                    TrustSubjectType::Pubkey => {
                        src_pk.insert(r.subject_id.clone(), r.action);
                    }
                    TrustSubjectType::LegacyUser => {
                        src_legacy.insert(normalize_legacy_user_id(&r.subject_id), r.action);
                    }
                    TrustSubjectType::Segment => {
                        src_seg.insert(r.subject_id.clone(), r.action);
                    }
                    TrustSubjectType::VideoCategory => {
                        let cat = r.category.clone().unwrap_or_default();
                        src_lock.insert((r.subject_id.clone(), cat), r.action);
                    }
                }
            }

            for (pk, act) in src_pk {
                match act {
                    TrustAction::Trust => *pk_scores.entry(pk).or_insert(0.0) += w,
                    TrustAction::Ban => *pk_scores.entry(pk).or_insert(0.0) -= 2.0 * w,
                    _ => {}
                }
            }
            for (lu, act) in src_legacy {
                match act {
                    TrustAction::Ban => *legacy_ban_score.entry(lu).or_insert(0.0) += w,
                    TrustAction::Trust => *legacy_ban_score.entry(lu).or_insert(0.0) -= w,
                    _ => {}
                }
            }
            for (seg, act) in src_seg {
                if act == TrustAction::Hide {
                    *seg_hide_score.entry(seg).or_insert(0.0) += w;
                }
            }
            for (k, act) in src_lock {
                if act == TrustAction::Lock {
                    *lock_score.entry(k).or_insert(0.0) += w;
                }
            }
        }

        // Apply external pubkey scores first
        for (pk, score) in pk_scores {
            let standing = if score < 0.0 {
                AuthorStanding::Banned
            } else if score >= 1.0 {
                AuthorStanding::Trusted
            } else {
                AuthorStanding::Neutral
            };
            snap.set_standing(&pk, standing);
        }

        // Node's own pubkey is always trusted unless explicitly overridden
        if !node_pubkey.is_empty() {
            snap.set_standing(node_pubkey, AuthorStanding::Trusted);
        }

        // Apply local overrides (W_local = ∞)
        for (pk, act) in local_pk {
            match act {
                TrustAction::Trust => snap.set_standing(&pk, AuthorStanding::Trusted),
                TrustAction::Ban => snap.set_standing(&pk, AuthorStanding::Banned),
                TrustAction::Revoke => snap.set_standing(&pk, AuthorStanding::Neutral),
                _ => {}
            }
        }

        for (lu, score) in legacy_ban_score {
            if score > 0.0 {
                snap.banned_legacy_users.insert(lu);
            }
        }
        for (lu, act) in local_legacy {
            match act {
                TrustAction::Ban => {
                    snap.banned_legacy_users.insert(lu);
                }
                TrustAction::Revoke | TrustAction::Trust => {
                    snap.banned_legacy_users.remove(&lu);
                }
                _ => {}
            }
        }

        for (seg, score) in seg_hide_score {
            if score > 0.0 {
                snap.hidden_segments.insert(seg);
            }
        }
        for (seg, act) in local_seg {
            match act {
                TrustAction::Hide => {
                    snap.hidden_segments.insert(seg);
                }
                TrustAction::Revoke => {
                    snap.hidden_segments.remove(&seg);
                }
                _ => {}
            }
        }

        for (k, score) in lock_score {
            if score > 0.0 {
                snap.locked_video_categories.insert(k, true);
            }
        }
        for (k, act) in local_lock {
            match act {
                TrustAction::Lock => {
                    snap.locked_video_categories.insert(k, true);
                }
                TrustAction::Revoke => {
                    snap.locked_video_categories.remove(&k);
                }
                _ => {}
            }
        }

        snap
    }

    fn set_standing(&mut self, pubkey: &str, standing: AuthorStanding) {
        self.banned_pubkeys.remove(pubkey);
        self.trusted_pubkeys.remove(pubkey);
        match standing {
            AuthorStanding::Banned => {
                self.banned_pubkeys.insert(pubkey.to_string());
                self.pubkey_standing.insert(pubkey.to_string(), standing);
            }
            AuthorStanding::Trusted => {
                self.trusted_pubkeys.insert(pubkey.to_string());
                self.pubkey_standing.insert(pubkey.to_string(), standing);
            }
            AuthorStanding::Neutral => {
                self.pubkey_standing.remove(pubkey);
            }
        }
    }

    pub fn standing(&self, pubkey: &str) -> AuthorStanding {
        self.pubkey_standing
            .get(pubkey)
            .copied()
            .unwrap_or(AuthorStanding::Neutral)
    }

    pub fn is_trusted(&self, pubkey: &str) -> bool {
        self.trusted_pubkeys.contains(pubkey)
    }

    pub fn is_banned(&self, pubkey: &str) -> bool {
        self.banned_pubkeys.contains(pubkey)
    }

    pub fn is_segment_hidden(&self, segment_id: &str) -> bool {
        self.hidden_segments.contains(segment_id)
    }

    pub fn is_legacy_user_banned(&self, legacy_user_id: &str) -> bool {
        let stripped = legacy_user_id
            .strip_prefix("genesis:")
            .unwrap_or(legacy_user_id);
        self.banned_legacy_users.contains(stripped)
            || self.banned_legacy_users.contains(legacy_user_id)
    }

    pub fn is_category_locked(&self, video_id: &str, category: &str) -> bool {
        self.locked_video_categories
            .get(&(video_id.to_string(), category.to_string()))
            .copied()
            .unwrap_or(false)
    }

    /// Compute the set of pubkeys, legacy users, and segments whose effective status changed between two snapshots.
    pub fn diff_affected(&self, other: &TrustSnapshot) -> TrustDiff {
        let mut changed_pubkeys = HashSet::new();
        for k in self.pubkey_standing.keys().chain(other.pubkey_standing.keys()) {
            if self.standing(k) != other.standing(k) {
                changed_pubkeys.insert(k.clone());
            }
        }
        let changed_legacy: HashSet<String> = self
            .banned_legacy_users
            .symmetric_difference(&other.banned_legacy_users)
            .cloned()
            .collect();
        let changed_segments: HashSet<String> = self
            .hidden_segments
            .symmetric_difference(&other.hidden_segments)
            .cloned()
            .collect();
        let mut changed_videos = HashSet::new();
        for k in self
            .locked_video_categories
            .keys()
            .chain(other.locked_video_categories.keys())
        {
            if self.locked_video_categories.get(k) != other.locked_video_categories.get(k) {
                changed_videos.insert(k.0.clone());
            }
        }
        TrustDiff {
            changed_pubkeys,
            changed_legacy,
            changed_segments,
            changed_videos,
        }
    }
}

#[derive(Debug, Default)]
pub struct TrustDiff {
    pub changed_pubkeys: HashSet<String>,
    pub changed_legacy: HashSet<String>,
    pub changed_segments: HashSet<String>,
    pub changed_videos: HashSet<String>,
}

impl TrustDiff {
    pub fn is_empty(&self) -> bool {
        self.changed_pubkeys.is_empty()
            && self.changed_legacy.is_empty()
            && self.changed_segments.is_empty()
            && self.changed_videos.is_empty()
    }
}

fn is_expired(r: &TrustAttestPayload, now_ms: u64) -> bool {
    matches!(r.expires_at, Some(exp) if exp > 0 && exp <= now_ms)
}

pub fn normalize_legacy_user_id(raw: &str) -> String {
    raw.strip_prefix("genesis:").unwrap_or(raw).to_string()
}

pub const MAX_TRUST_LIST_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_TRUST_LIST_RULES: usize = 50_000;

/// Fetch and verify a signed trust list from an HTTP(S) URL or local `file://` path.
/// Enforces a hard 2 MB streaming cap to prevent Gzip-bomb OOM attacks.
pub async fn fetch_signed_trust_list(
    http: &reqwest::Client,
    src: &TrustSourceConfig,
) -> anyhow::Result<SignedTrustList> {
    let raw = if let Some(path) = src.url.strip_prefix("file://") {
        let bytes = tokio::fs::read(path).await?;
        if bytes.len() > MAX_TRUST_LIST_BYTES {
            anyhow::bail!("trust list file exceeds max size ({MAX_TRUST_LIST_BYTES} bytes)");
        }
        String::from_utf8(bytes)?
    } else {
        let mut resp = http.get(&src.url).send().await?.error_for_status()?;
        let mut buf = Vec::new();
        while let Some(chunk) = resp.chunk().await? {
            if buf.len().saturating_add(chunk.len()) > MAX_TRUST_LIST_BYTES {
                anyhow::bail!("trust list HTTP response exceeds max size ({MAX_TRUST_LIST_BYTES} bytes)");
            }
            buf.extend_from_slice(&chunk);
        }
        String::from_utf8(buf)?
    };
    let list: SignedTrustList = serde_json::from_str(&raw)?;
    if list.rules.len() > MAX_TRUST_LIST_RULES {
        anyhow::bail!("trust list exceeds max rules ({MAX_TRUST_LIST_RULES})");
    }
    list.verify(&src.pubkey)?;
    // Basic sanity: reject lists claiming updated_at absurdly far in future (> 1 day)
    let now = now_unix_ms();
    if list.updated_at > now.saturating_add(86_400_000) {
        anyhow::bail!("trust list updated_at is too far in the future");
    }
    Ok(list)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn asymmetric_ban_beats_equal_weight_trust() {
        let alice = "a".repeat(64);
        let src_a = LoadedTrustSource {
            name: "A".into(),
            pubkey: "1".repeat(64),
            weight: 2.0,
            rules: vec![TrustAttestPayload {
                subject_type: TrustSubjectType::Pubkey,
                subject_id: alice.clone(),
                action: TrustAction::Trust,
                category: None,
                reason: "".into(),
                expires_at: None,
            }],
        };
        let src_b = LoadedTrustSource {
            name: "B".into(),
            pubkey: "2".repeat(64),
            weight: 2.0,
            rules: vec![TrustAttestPayload {
                subject_type: TrustSubjectType::Pubkey,
                subject_id: alice.clone(),
                action: TrustAction::Ban,
                category: None,
                reason: "spam".into(),
                expires_at: None,
            }],
        };
        // Score = +2.0 - 4.0 = -2.0 -> Banned
        let snap = TrustSnapshot::compile("", &[], &[src_a.clone(), src_b.clone()], 1000);
        assert_eq!(snap.standing(&alice), AuthorStanding::Banned);

        // Local override wins unconditionally
        let local = vec![TrustAttestPayload {
            subject_type: TrustSubjectType::Pubkey,
            subject_id: alice.clone(),
            action: TrustAction::Trust,
            category: None,
            reason: "verified locally".into(),
            expires_at: None,
        }];
        let snap2 = TrustSnapshot::compile("", &local, &[src_a, src_b], 1000);
        assert_eq!(snap2.standing(&alice), AuthorStanding::Trusted);
    }

    #[test]
    fn removing_trust_source_reverts_hidden_segment() {
        let seg = "seg-uuid-1".to_string();
        let src = LoadedTrustSource {
            name: "mod".into(),
            pubkey: "3".repeat(64),
            weight: 1.0,
            rules: vec![TrustAttestPayload {
                subject_type: TrustSubjectType::Segment,
                subject_id: seg.clone(),
                action: TrustAction::Hide,
                category: None,
                reason: "".into(),
                expires_at: None,
            }],
        };
        let s1 = TrustSnapshot::compile("", &[], &[src], 1000);
        assert!(s1.is_segment_hidden(&seg));

        let s2 = TrustSnapshot::compile("", &[], &[], 1000);
        assert!(!s2.is_segment_hidden(&seg));
        let diff = s1.diff_affected(&s2);
        assert!(diff.changed_segments.contains(&seg));
    }
}
