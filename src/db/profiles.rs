//! Mutable display-name overlay (`display_profiles`) and node-identity metadata lookups.
//!
//! Display names are strictly presentation-only labels overlaid on top of immutable genesis
//! `user_names` and canonical `pubkey` / `publicUserID` identifiers. They never alter core
//! cryptographic identities, vote weights, trust rules, or `genesis_hash`.

use crate::crypto::base64url_encode;
use crate::db::backend::{DbConn, DbConnExt};
use crate::db::RollupMergeOutcome;
use crate::protocol::{ProfileSubjectKind, SignedDisplayProfile};
use crate::sql_params;
use crate::trust::TrustSnapshot;
use anyhow::Result;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, RwLock};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DisplayProfilePage {
    pub profiles: Vec<SignedDisplayProfile>,
    pub last_seq: u64,
    pub latest_seq: u64,
    pub has_more: bool,
}

#[derive(Debug, Clone, Default)]
pub struct DisplayProfileMap {
    /// Non-banned `pubkey -> display_name` (empty `""` means explicitly cleared by owner).
    pub pubkey: HashMap<String, String>,
    /// Non-banned `public_user_id -> display_name` (empty `""` means explicitly cleared by owner).
    pub legacy: HashMap<String, String>,
}

impl DisplayProfileMap {
    /// Resolve a contributor ID (64-hex pubkey, 64-hex `publicUserID`, or `bridge:<short>:<64hex>`)
    /// returning `(display_label, has_custom_name)`.
    ///
    /// Precedence:
    /// 1. Dynamic signed `display_profiles` (explicit `""` clears even a genesis name)
    /// 2. Optional immutable genesis `user_names` fallback
    /// 3. Raw `uid` fallback (`has_custom_name = false`)
    pub fn resolve_user_display(
        &self,
        uid: &str,
        genesis_fallback: Option<&str>,
    ) -> (String, bool) {
        let dyn_hit = self
            .pubkey
            .get(uid)
            .or_else(|| self.legacy.get(uid))
            .or_else(|| extract_bridge_legacy_id(uid).and_then(|lh| self.legacy.get(lh)));

        if let Some(name) = dyn_hit {
            if name.is_empty() {
                return (uid.to_string(), false);
            }
            return (name.clone(), true);
        }

        if let Some(g) = genesis_fallback {
            let trimmed = g.trim();
            if !trimmed.is_empty() && trimmed != uid {
                return (trimmed.to_string(), true);
            }
        }
        (uid.to_string(), false)
    }

    /// Resolve a node's mutable display name (`""` if unset or cleared).
    pub fn resolve_node_name(&self, node_pubkey: &str) -> String {
        self.pubkey.get(node_pubkey).cloned().unwrap_or_default()
    }

    /// Resolve any author pubkey (node or native author) to its custom display name (`""` if unset).
    pub fn resolve_pubkey_name(&self, pubkey: &str) -> String {
        self.pubkey.get(pubkey).cloned().unwrap_or_default()
    }
}

/// Extract the trailing 64-hex `publicUserID` from `bridge:<prefix>:<64hex>`.
fn extract_bridge_legacy_id(uid: &str) -> Option<&str> {
    let rest = uid.strip_prefix("bridge:")?;
    let (_, lh) = rest.split_once(':')?;
    if lh.len() == 64 && lh.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        Some(lh)
    } else {
        None
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct NodeIdentityMeta {
    pub role: String,
    #[serde(rename = "isAnchor")]
    pub is_anchor: bool,
    #[serde(rename = "isSeed")]
    pub is_seed: bool,
    #[serde(rename = "publicUrl", skip_serializing_if = "String::is_empty")]
    pub public_url: String,
}

/// Deterministic, order-independent (commutative) LWW tie-breaker between two valid profiles
/// for the same `(subject_kind, subject_id)`.
///
/// - `Pubkey`: strictly higher `(rev, updated_at, profile_hash)` wins.
/// - `LegacyUser`: strictly higher `rev` ALWAYS wins (requires an unrevealed Lamport hash-chain
///   preimage `SHA256^(5000 - rev)(privateUserID)`); at equal `rev`, an anchor/vouched-bridge
///   signer (`trust.is_trusted`) beats an unvouched signer, then `(updated_at, profile_hash)`.
pub fn profile_wins(
    new: &SignedDisplayProfile,
    cur: &SignedDisplayProfile,
    trust: &TrustSnapshot,
) -> bool {
    match new.subject_kind {
        ProfileSubjectKind::Pubkey => {
            (new.rev, new.updated_at, new.profile_hash.as_str())
                > (cur.rev, cur.updated_at, cur.profile_hash.as_str())
        }
        ProfileSubjectKind::LegacyUser => (
            new.rev,
            trust.is_trusted(&new.signer_pubkey),
            new.updated_at,
            new.profile_hash.as_str(),
        ) > (
            cur.rev,
            trust.is_trusted(&cur.signer_pubkey),
            cur.updated_at,
            cur.profile_hash.as_str(),
        ),
    }
}

/// Merge pre-verified `SignedDisplayProfile` records into `display_profiles` in one transaction.
pub fn merge_display_profiles_tx<C: DbConn + ?Sized>(
    conn: &C,
    profiles: &[(SignedDisplayProfile, u8, Vec<u8>)],
    trust: &TrustSnapshot,
    known_keys: &Arc<RwLock<HashMap<String, (u8, Vec<u8>)>>>,
) -> Result<RollupMergeOutcome> {
    if profiles.is_empty() {
        return Ok(RollupMergeOutcome::default());
    }

    let mut newly_learned_keys: Vec<(String, u8, Vec<u8>)> = Vec::new();
    let outcome = conn.with_tx(|tx| {
        let mut next_seq: i64 = tx
            .query_row(
                "SELECT COALESCE(MAX(recv_seq), 0) FROM display_profiles",
                sql_params![],
                |r| r.get(0),
            )?;
        let mut accepted = 0usize;
        let mut duplicates = 0usize;

        for (prof, suite, pk_raw) in profiles {
            if !pk_raw.is_empty() {
                tx.execute(
                    "INSERT INTO keys (key_id, suite, pubkey) VALUES (?1, ?2, ?3)
                     ON CONFLICT(key_id) DO NOTHING",
                    sql_params![&prof.signer_pubkey, *suite as i64, pk_raw.as_slice()],
                )?;
                newly_learned_keys.push((prof.signer_pubkey.clone(), *suite, pk_raw.clone()));
            }

            let kind_str = prof.subject_kind.as_str();
            let existing: Option<(String, String)> = tx.query_opt(
                "SELECT profile_hash, raw_json FROM display_profiles
                 WHERE subject_kind = ?1 AND subject_id = ?2",
                sql_params![kind_str, &prof.subject_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?;

            if let Some((cur_hash, cur_raw)) = existing {
                if cur_hash == prof.profile_hash {
                    duplicates += 1;
                    continue;
                }
                if let Ok(cur_prof) = serde_json::from_str::<SignedDisplayProfile>(&cur_raw) {
                    if !profile_wins(prof, &cur_prof, trust) {
                        duplicates += 1;
                        continue;
                    }
                }
            }

            let mut stored = prof.clone();
            if stored.pubkey.is_none() && !pk_raw.is_empty() {
                stored.pubkey = Some(base64url_encode(pk_raw));
            }
            let raw_json = serde_json::to_string(&stored)?;
            next_seq += 1;

            tx.execute(
                "INSERT INTO display_profiles
                    (subject_kind, subject_id, display_name, rev, updated_at, signer_pubkey, profile_hash, raw_json, recv_seq)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
                 ON CONFLICT(subject_kind, subject_id) DO UPDATE SET
                    display_name = excluded.display_name,
                    rev = excluded.rev,
                    updated_at = excluded.updated_at,
                    signer_pubkey = excluded.signer_pubkey,
                    profile_hash = excluded.profile_hash,
                    raw_json = excluded.raw_json,
                    recv_seq = excluded.recv_seq",
                sql_params![
                    kind_str,
                    &stored.subject_id,
                    &stored.display_name,
                    stored.rev as i64,
                    stored.updated_at as i64,
                    &stored.signer_pubkey,
                    &stored.profile_hash,
                    &raw_json,
                    next_seq
                ],
            )?;
            accepted += 1;
        }

        Ok(RollupMergeOutcome {
            accepted,
            duplicates,
            equivocations: 0,
        })
    })?;

    if !newly_learned_keys.is_empty() {
        let mut guard = known_keys.write().unwrap();
        for (kid, suite, pk_raw) in newly_learned_keys {
            guard.entry(kid).or_insert((suite, pk_raw));
        }
    }

    Ok(outcome)
}

/// Query the currently stored `(rev, display_name)` for one subject (ignoring banned signers).
pub fn query_subject_profile_state<C: DbConn + ?Sized>(
    conn: &C,
    trust: &TrustSnapshot,
    kind: ProfileSubjectKind,
    subject_id: &str,
) -> Result<Option<(u32, String)>> {
    let row: Option<(i64, String, String)> = conn.query_opt(
        "SELECT rev, display_name, signer_pubkey FROM display_profiles
         WHERE subject_kind = ?1 AND subject_id = ?2",
        sql_params![kind.as_str(), subject_id],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )?;
    Ok(row.and_then(|(rev, name, signer)| {
        if trust.is_banned(&signer) {
            None
        } else {
            Some((rev.max(0) as u32, name))
        }
    }))
}

/// Query a single subject's dynamic display name overlay (checks `pubkey` then `legacy_user`,
/// excluding banned signers/subjects). Returns `Some("")` if explicitly cleared.
pub fn query_one_dynamic_display_name<C: DbConn + ?Sized>(
    conn: &C,
    trust: &TrustSnapshot,
    uid: &str,
) -> Result<Option<String>> {
    if !trust.is_banned(uid) {
        if let Some((name, signer)) = conn.query_opt(
            "SELECT display_name, signer_pubkey FROM display_profiles
             WHERE subject_kind = 'pubkey' AND subject_id = ?1",
            sql_params![uid],
            |r| Ok((r.get::<String>(0)?, r.get::<String>(1)?)),
        )? {
            if !trust.is_banned(&signer) {
                return Ok(Some(name));
            }
        }
    }
    let legacy_id = extract_bridge_legacy_id(uid).unwrap_or(uid);
    if !trust.is_legacy_user_banned(legacy_id) {
        if let Some((name, signer)) = conn.query_opt(
            "SELECT display_name, signer_pubkey FROM display_profiles
             WHERE subject_kind = 'legacy_user' AND subject_id = ?1",
            sql_params![legacy_id],
            |r| Ok((r.get::<String>(0)?, r.get::<String>(1)?)),
        )? {
            if !trust.is_banned(&signer) {
                return Ok(Some(name));
            }
        }
    }
    Ok(None)
}

/// Page signed display profiles ordered by `recv_seq ASC` for `/fed/v1/profiles`.
pub fn query_profiles_since_seq<C: DbConn + ?Sized>(
    conn: &C,
    trust: &TrustSnapshot,
    since_seq: u64,
    limit: usize,
) -> Result<DisplayProfilePage> {
    let lim = limit.clamp(1, 500) as i64;
    let latest_seq: u64 = conn
        .query_row(
            "SELECT COALESCE(MAX(recv_seq), 0) FROM display_profiles",
            sql_params![],
            |r| r.get::<i64>(0),
        )?
        .max(0) as u64;

    let mut rows: Vec<(u64, String, String, String, String)> = Vec::new();
    conn.query_each(
        "SELECT recv_seq, subject_kind, subject_id, signer_pubkey, raw_json
         FROM display_profiles
         WHERE recv_seq > ?1
         ORDER BY recv_seq ASC
         LIMIT ?2",
        sql_params![since_seq as i64, lim + 1],
        |r| Ok(rows.push((r.get::<i64>(0)?.max(0) as u64, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))),
    )?;

    let has_more = rows.len() > lim as usize;
    if has_more {
        rows.truncate(lim as usize);
    }

    let mut last_seq = since_seq;
    let mut profiles = Vec::with_capacity(rows.len());
    for (seq, kind_str, sid, signer, raw) in rows {
        if seq > last_seq {
            last_seq = seq;
        }
        if trust.is_banned(&signer) {
            continue;
        }
        if kind_str == "pubkey" && trust.is_banned(&sid) {
            continue;
        }
        if kind_str == "legacy_user" && trust.is_legacy_user_banned(&sid) {
            continue;
        }
        if let Ok(p) = serde_json::from_str::<SignedDisplayProfile>(&raw) {
            profiles.push(p);
        }
    }

    Ok(DisplayProfilePage {
        profiles,
        last_seq,
        latest_seq,
        has_more,
    })
}

/// Compute `(active_profile_count, profiles_root_hash)` deterministically over all non-banned profiles.
pub fn query_profiles_summary<C: DbConn + ?Sized>(
    conn: &C,
    trust: &TrustSnapshot,
) -> Result<(usize, String)> {
    let mut rows: Vec<(String, String, i64, String)> = Vec::new();
    conn.query_each(
        "SELECT subject_kind, subject_id, rev, signer_pubkey, profile_hash
         FROM display_profiles
         ORDER BY subject_kind ASC, subject_id ASC",
        sql_params![],
        |r| {
            let kind: String = r.get(0)?;
            let sid: String = r.get(1)?;
            let rev: i64 = r.get(2)?;
            let signer: String = r.get(3)?;
            let hash: String = r.get(4)?;
            if trust.is_banned(&signer) {
                return Ok(());
            }
            if kind == "pubkey" && trust.is_banned(&sid) {
                return Ok(());
            }
            if kind == "legacy_user" && trust.is_legacy_user_banned(&sid) {
                return Ok(());
            }
            rows.push((kind, sid, rev, hash));
            Ok(())
        },
    )?;

    let count = rows.len();
    let mut hasher = Sha256::new();
    if rows.is_empty() {
        hasher.update(b"empty-profiles-v1");
    } else {
        for (kind, sid, rev, hash) in rows {
            hasher.update(kind.as_bytes());
            hasher.update(b"|");
            hasher.update(sid.as_bytes());
            hasher.update(b"|");
            hasher.update(rev.to_string().as_bytes());
            hasher.update(b"|");
            hasher.update(hash.as_bytes());
            hasher.update(b"\n");
        }
    }
    Ok((count, hex::encode(hasher.finalize())))
}

/// Load all unbanned dynamic display names into a fast in-memory lookup map.
pub fn load_display_profiles_map<C: DbConn + ?Sized>(
    conn: &C,
    trust: &TrustSnapshot,
) -> Result<DisplayProfileMap> {
    let mut out = DisplayProfileMap::default();
    conn.query_each(
        "SELECT subject_kind, subject_id, display_name, signer_pubkey FROM display_profiles",
        sql_params![],
        |r| {
            let kind: String = r.get(0)?;
            let sid: String = r.get(1)?;
            let name: String = r.get(2)?;
            let signer: String = r.get(3)?;
            if trust.is_banned(&signer) {
                return Ok(());
            }
            match kind.as_str() {
                "pubkey" if !trust.is_banned(&sid) => {
                    out.pubkey.insert(sid, name);
                }
                "legacy_user" if !trust.is_legacy_user_banned(&sid) => {
                    out.legacy.insert(sid, name);
                }
                _ => {}
            }
            Ok(())
        },
    )?;
    Ok(out)
}

/// Load every known node pubkey and its orthogonal role metadata (`anchor` | `former_anchor` | `community`).
///
/// Sources (all tiny, zero genesis scan):
/// 1. Active `trust.anchors` and starting `trust.seed_pubkeys`
/// 2. Historical anchors from `node_census_rollups`, `stats_rollups`, and `council.*` events
/// 3. Verified nodes from `daily_node_census` and `local_node_witnesses`
/// 4. Optional `own_node_pubkey` (so a freshly started node submitting segments is immediately
///    recognized as a node identity even before its first census rollup)
pub fn load_known_node_identities<C: DbConn + ?Sized>(
    conn: &C,
    trust: &TrustSnapshot,
    own_node_pubkey: Option<&str>,
) -> Result<HashMap<String, NodeIdentityMeta>> {
    let mut ever_anchor_pks: HashSet<String> = trust.seed_pubkeys.iter().cloned().collect();
    for sql in [
        "SELECT DISTINCT anchor_pubkey FROM node_census_rollups",
        "SELECT DISTINCT node_pubkey FROM stats_rollups",
        "SELECT DISTINCT author FROM events WHERE kind IN ('council.propose', 'council.vote')",
    ] {
        conn.query_each(sql, sql_params![], |r| {
            ever_anchor_pks.insert(r.get::<String>(0)?);
            Ok(())
        })?;
    }

    let mut urls: BTreeMap<String, (String, i64, String)> = BTreeMap::new();
    for sql in [
        "SELECT node_pubkey, stat_date, last_seen_ms, public_url FROM daily_node_census",
        "SELECT node_pubkey, stat_date, last_seen_ms, public_url FROM local_node_witnesses",
    ] {
        conn.query_each(sql, sql_params![], |r| {
            let pk: String = r.get(0)?;
            let date: String = r.get(1)?;
            let seen: i64 = r.get(2)?;
            let url: String = r.get(3)?;
            if trust.is_banned(&pk) {
                return Ok(());
            }
            let cand = (date, seen, url);
            let replace = match urls.get(&pk) {
                None => true,
                Some(cur) => cand > *cur,
            };
            if replace {
                urls.insert(pk, cand);
            }
            Ok(())
        })?;
    }

    let mut pks: HashSet<String> = HashSet::new();
    for a in &trust.anchors {
        if !trust.is_banned(a) {
            pks.insert(a.clone());
        }
    }
    for s in &trust.seed_pubkeys {
        if !trust.is_banned(s) {
            pks.insert(s.clone());
        }
    }
    for e in &ever_anchor_pks {
        if !trust.is_banned(e) {
            pks.insert(e.clone());
        }
    }
    for k in urls.keys() {
        pks.insert(k.clone());
    }
    if let Some(own) = own_node_pubkey.filter(|s| !s.is_empty()) {
        if !trust.is_banned(own) {
            pks.insert(own.to_string());
        }
    }

    let mut out = HashMap::with_capacity(pks.len());
    for pk in pks {
        let is_anchor = trust.is_anchor(&pk);
        let is_seed = trust.seed_pubkeys.contains(&pk);
        let role = if is_anchor {
            "anchor"
        } else if ever_anchor_pks.contains(&pk) {
            "former_anchor"
        } else {
            "community"
        };
        let public_url = urls.get(&pk).map(|x| x.2.clone()).unwrap_or_default();
        out.insert(
            pk,
            NodeIdentityMeta {
                role: role.to_string(),
                is_anchor,
                is_seed,
                public_url,
            },
        );
    }
    Ok(out)
}
