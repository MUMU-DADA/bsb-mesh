//! Mutable display-name overlay (`display_profiles`) and node-identity metadata lookups.
//!
//! Display names are strictly presentation-only labels overlaid on top of immutable genesis
//! `user_names` and canonical `pubkey` / `publicUserID` identifiers. They never alter core
//! cryptographic identities, vote weights, trust rules, or `genesis_hash`.
//!
//! Storage is keyed by `(subject_kind, subject_id, signer_pubkey)` so writes are strictly
//! commutative and independent of arrival order or transient trust state. If a rogue bridge
//! signer is later banned, any other trusted signer's record for the same `LegacyUser`
//! immediately surfaces on read without re-syncing.

use crate::crypto::base64url_encode;
use crate::db::backend::{DbConn, DbConnExt, SqlParam};
use crate::db::RollupMergeOutcome;
use crate::protocol::{ProfileSubjectKind, SignedDisplayProfile};
use crate::sql_params;
use crate::trust::TrustSnapshot;
use anyhow::Result;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};

/// Upper bound on distinct `(subject_kind, subject_id)` profile rows attributable to a single
/// `signer_pubkey`, preventing an individual key from filling `display_profiles` unboundedly.
pub const MAX_PROFILES_PER_SIGNER: usize = 50_000;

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
pub(crate) fn extract_bridge_legacy_id(uid: &str) -> Option<&str> {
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

#[derive(Debug, Clone)]
struct LegacyCandidate {
    display_name: String,
    rev: i64,
    updated_at: i64,
    signer_pubkey: String,
    profile_hash: String,
}

fn legacy_signer_eligible(
    signer: &str,
    trust: &TrustSnapshot,
    own_bridge: Option<&str>,
) -> bool {
    if trust.is_banned(signer) {
        return false;
    }
    trust.is_trusted(signer) || own_bridge.is_some_and(|ob| ob == signer)
}

fn legacy_candidate_wins(
    cand: &LegacyCandidate,
    cur: &LegacyCandidate,
    trust: &TrustSnapshot,
) -> bool {
    let cand_key = (
        trust.is_trusted(&cand.signer_pubkey),
        cand.rev,
        cand.updated_at,
        cand.profile_hash.as_str(),
        cand.signer_pubkey.as_str(),
    );
    let cur_key = (
        trust.is_trusted(&cur.signer_pubkey),
        cur.rev,
        cur.updated_at,
        cur.profile_hash.as_str(),
        cur.signer_pubkey.as_str(),
    );
    cand_key > cur_key
}

/// Pure commutative write-time comparator for two profiles sharing the same
/// `(subject_kind, subject_id, signer_pubkey)` key.
pub fn profile_wins_same_signer(
    new: &SignedDisplayProfile,
    cur: &SignedDisplayProfile,
) -> bool {
    (new.rev, new.updated_at, new.profile_hash.as_str())
        > (cur.rev, cur.updated_at, cur.profile_hash.as_str())
}

/// Deterministic read-time comparator between two valid profiles for the same
/// `(subject_kind, subject_id)` across potentially different signers.
///
/// - `Pubkey`: strictly higher `(rev, updated_at, profile_hash)` wins.
/// - `LegacyUser`: trusted (anchor / vouched bridge) signers beat local unvouched fallbacks,
///   then strictly higher `(rev, updated_at, profile_hash, signer_pubkey)` wins.
pub fn profile_wins(
    new: &SignedDisplayProfile,
    cur: &SignedDisplayProfile,
    trust: &TrustSnapshot,
) -> bool {
    match new.subject_kind {
        ProfileSubjectKind::Pubkey => profile_wins_same_signer(new, cur),
        ProfileSubjectKind::LegacyUser => (
            trust.is_trusted(&new.signer_pubkey),
            new.rev,
            new.updated_at,
            new.profile_hash.as_str(),
            new.signer_pubkey.as_str(),
        ) > (
            trust.is_trusted(&cur.signer_pubkey),
            cur.rev,
            cur.updated_at,
            cur.profile_hash.as_str(),
            cur.signer_pubkey.as_str(),
        ),
    }
}

/// Merge pre-verified `SignedDisplayProfile` records into `display_profiles` in one transaction.
///
/// Storage is keyed by `(subject_kind, subject_id, signer_pubkey)` and writes do NOT insert
/// arbitrary profile signers into the core `keys` table (each row embeds its own `pubkey` in
/// `raw_json`). Writes are purely commutative and never depend on transient `TrustSnapshot` state.
pub fn merge_display_profiles_tx<C: DbConn + ?Sized>(
    conn: &C,
    profiles: &[(SignedDisplayProfile, u8, Vec<u8>)],
) -> Result<RollupMergeOutcome> {
    if profiles.is_empty() {
        return Ok(RollupMergeOutcome::default());
    }

    let outcome = conn.with_tx(|tx| {
        let mut next_seq: i64 = tx.query_row(
            "SELECT COALESCE(MAX(recv_seq), 0) FROM display_profiles",
            sql_params![],
            |r| r.get(0),
        )?;
        let mut accepted = 0usize;
        let mut duplicates = 0usize;
        let mut signer_counts: HashMap<String, usize> = HashMap::new();

        for (prof, _suite, pk_raw) in profiles {
            let kind_str = prof.subject_kind.as_str();
            let existing: Option<(String, String)> = tx.query_opt(
                "SELECT profile_hash, raw_json FROM display_profiles
                 WHERE subject_kind = ?1 AND subject_id = ?2 AND signer_pubkey = ?3",
                sql_params![kind_str, &prof.subject_id, &prof.signer_pubkey],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?;

            let is_new_row = existing.is_none();
            if let Some((cur_hash, cur_raw)) = existing {
                if cur_hash == prof.profile_hash {
                    duplicates += 1;
                    continue;
                }
                if let Ok(cur_prof) = serde_json::from_str::<SignedDisplayProfile>(&cur_raw) {
                    if !profile_wins_same_signer(prof, &cur_prof) {
                        duplicates += 1;
                        continue;
                    }
                }
            } else {
                let count = if let Some(&c) = signer_counts.get(&prof.signer_pubkey) {
                    c
                } else {
                    let c: i64 = tx.query_row(
                        "SELECT COUNT(*) FROM display_profiles WHERE signer_pubkey = ?1",
                        sql_params![&prof.signer_pubkey],
                        |r| r.get(0),
                    )?;
                    let c = c.max(0) as usize;
                    signer_counts.insert(prof.signer_pubkey.clone(), c);
                    c
                };
                if count >= MAX_PROFILES_PER_SIGNER {
                    continue;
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
                 ON CONFLICT(subject_kind, subject_id, signer_pubkey) DO UPDATE SET
                    display_name = excluded.display_name,
                    rev = excluded.rev,
                    updated_at = excluded.updated_at,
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
            if is_new_row {
                *signer_counts.entry(prof.signer_pubkey.clone()).or_insert(0) += 1;
            }
            accepted += 1;
        }

        Ok(RollupMergeOutcome {
            accepted,
            duplicates,
            equivocations: 0,
        })
    })?;

    Ok(outcome)
}

/// Query the winning `(rev, display_name)` for one subject using canonical trust eligibility
/// (ignoring banned signers; `LegacyUser` requires a trusted signer unless `own_bridge` is given).
pub fn query_subject_profile_state<C: DbConn + ?Sized>(
    conn: &C,
    trust: &TrustSnapshot,
    kind: ProfileSubjectKind,
    subject_id: &str,
) -> Result<Option<(u32, String)>> {
    query_subject_profile_state_with_local(conn, trust, None, kind, subject_id)
}

/// Same as [`query_subject_profile_state`], additionally accepting an optional local `own_bridge`
/// signer at strictly lower priority than trusted signers (for unvouched community-node UX).
pub fn query_subject_profile_state_with_local<C: DbConn + ?Sized>(
    conn: &C,
    trust: &TrustSnapshot,
    own_bridge: Option<&str>,
    kind: ProfileSubjectKind,
    subject_id: &str,
) -> Result<Option<(u32, String)>> {
    match kind {
        ProfileSubjectKind::Pubkey => {
            if trust.is_banned(subject_id) {
                return Ok(None);
            }
            let row: Option<(i64, String)> = conn.query_opt(
                "SELECT rev, display_name FROM display_profiles
                 WHERE subject_kind = 'pubkey' AND subject_id = ?1 AND signer_pubkey = ?1",
                sql_params![subject_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?;
            let Some((rev, name)) = row else { return Ok(None) };
            // A key its owner switched off goes without its name.
            let off = !crate::db::statements::deactivated_among(conn, &[subject_id])?.is_empty();
            Ok(Some((rev.max(0) as u32, if off { String::new() } else { name })))
        }
        ProfileSubjectKind::LegacyUser => {
            if trust.is_legacy_user_banned(subject_id) {
                return Ok(None);
            }
            let mut best: Option<LegacyCandidate> = None;
            conn.query_each(
                "SELECT display_name, rev, updated_at, signer_pubkey, profile_hash
                 FROM display_profiles
                 WHERE subject_kind = 'legacy_user' AND subject_id = ?1",
                sql_params![subject_id],
                |r| {
                    let cand = LegacyCandidate {
                        display_name: r.get(0)?,
                        rev: r.get(1)?,
                        updated_at: r.get(2)?,
                        signer_pubkey: r.get(3)?,
                        profile_hash: r.get(4)?,
                    };
                    if !legacy_signer_eligible(&cand.signer_pubkey, trust, own_bridge) {
                        return Ok(());
                    }
                    let replace = match best.as_ref() {
                        None => true,
                        Some(cur) => legacy_candidate_wins(&cand, cur, trust),
                    };
                    if replace {
                        best = Some(cand);
                    }
                    Ok(())
                },
            )?;
            Ok(best.map(|b| (b.rev.max(0) as u32, b.display_name)))
        }
    }
}

/// Query a single subject's dynamic display name overlay (checks `pubkey` then `legacy_user`,
/// excluding banned signers/subjects). Returns `Some("")` if explicitly cleared.
pub fn query_one_dynamic_display_name<C: DbConn + ?Sized>(
    conn: &C,
    trust: &TrustSnapshot,
    uid: &str,
) -> Result<Option<String>> {
    query_one_dynamic_display_name_with_local(conn, trust, None, uid)
}

/// Same as [`query_one_dynamic_display_name`], also honoring an optional local `own_bridge` fallback.
pub fn query_one_dynamic_display_name_with_local<C: DbConn + ?Sized>(
    conn: &C,
    trust: &TrustSnapshot,
    own_bridge: Option<&str>,
    uid: &str,
) -> Result<Option<String>> {
    if let Some((_, name)) =
        query_subject_profile_state_with_local(conn, trust, own_bridge, ProfileSubjectKind::Pubkey, uid)?
    {
        return Ok(Some(name));
    }
    let legacy_id = extract_bridge_legacy_id(uid).unwrap_or(uid);
    if let Some((_, name)) = query_subject_profile_state_with_local(
        conn,
        trust,
        own_bridge,
        ProfileSubjectKind::LegacyUser,
        legacy_id,
    )? {
        return Ok(Some(name));
    }
    Ok(None)
}

/// Page canonical signed display profiles ordered by `recv_seq ASC` for `/fed/v1/profiles`.
///
/// Exports only non-banned self-signed `Pubkey` profiles and non-banned trusted-signer
/// (`trust.is_trusted`) `LegacyUser` profiles so peers converge on all eligible signer rows
/// without relaying unvouched `LegacyUser` entries.
pub fn query_profiles_latest_seq<C: DbConn + ?Sized>(conn: &C) -> Result<u64> {
    let latest_seq: i64 = conn.query_row(
        "SELECT COALESCE(MAX(recv_seq), 0) FROM display_profiles",
        sql_params![],
        |r| r.get(0),
    )?;
    Ok(latest_seq.max(0) as u64)
}

pub fn query_profiles_since_seq<C: DbConn + ?Sized>(
    conn: &C,
    trust: &TrustSnapshot,
    since_seq: u64,
    limit: usize,
) -> Result<DisplayProfilePage> {
    let lim = limit.clamp(1, 500) as i64;
    let latest_seq = query_profiles_latest_seq(conn)?;

    let mut rows: Vec<(u64, String, String, String, String)> = Vec::new();
    conn.query_each(
        "SELECT recv_seq, subject_kind, subject_id, signer_pubkey, raw_json
         FROM display_profiles
         WHERE recv_seq > ?1
         ORDER BY recv_seq ASC
         LIMIT ?2",
        sql_params![since_seq as i64, lim + 1],
        |r| {
            Ok(rows.push((
                r.get::<i64>(0)?.max(0) as u64,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
            )))
        },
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
        if kind_str == "pubkey" && (signer != sid || trust.is_banned(&sid)) {
            continue;
        }
        if kind_str == "legacy_user"
            && (!trust.is_trusted(&signer) || trust.is_legacy_user_banned(&sid))
        {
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

/// Compute `(active_subject_count, profiles_root_hash)` deterministically over all canonical
/// non-banned profiles (`Pubkey`: `signer == sid`; `LegacyUser`: `trust.is_trusted(&signer)`).
pub fn query_profiles_summary<C: DbConn + ?Sized>(
    conn: &C,
    trust: &TrustSnapshot,
) -> Result<(usize, String)> {
    let mut rows: Vec<(String, String, String, i64, String)> = Vec::new();
    let mut subjects: HashSet<(String, String)> = HashSet::new();
    conn.query_each(
        "SELECT subject_kind, subject_id, signer_pubkey, rev, profile_hash
         FROM display_profiles
         ORDER BY subject_kind ASC, subject_id ASC, signer_pubkey ASC",
        sql_params![],
        |r| {
            let kind: String = r.get(0)?;
            let sid: String = r.get(1)?;
            let signer: String = r.get(2)?;
            let rev: i64 = r.get(3)?;
            let hash: String = r.get(4)?;
            if trust.is_banned(&signer) {
                return Ok(());
            }
            if kind == "pubkey" && (signer != sid || trust.is_banned(&sid)) {
                return Ok(());
            }
            if kind == "legacy_user"
                && (!trust.is_trusted(&signer) || trust.is_legacy_user_banned(&sid))
            {
                return Ok(());
            }
            subjects.insert((kind.clone(), sid.clone()));
            rows.push((kind, sid, signer, rev, hash));
            Ok(())
        },
    )?;

    let count = subjects.len();
    let mut hasher = Sha256::new();
    if rows.is_empty() {
        hasher.update(b"empty-profiles-v1");
    } else {
        for (kind, sid, signer, rev, hash) in rows {
            hasher.update(kind.as_bytes());
            hasher.update(b"|");
            hasher.update(sid.as_bytes());
            hasher.update(b"|");
            hasher.update(signer.as_bytes());
            hasher.update(b"|");
            hasher.update(rev.to_string().as_bytes());
            hasher.update(b"|");
            hasher.update(hash.as_bytes());
            hasher.update(b"\n");
        }
    }
    Ok((count, hex::encode(hasher.finalize())))
}

/// Targeted indexed lookup of winning display profiles ONLY for the requested `pubkeys` and
/// `legacy_ids` (chunked `WHERE subject_kind = ... AND subject_id IN (...)`), avoiding full-table
/// scans of `display_profiles` on hot read endpoints.
pub fn load_display_profiles_for_subjects<C: DbConn + ?Sized>(
    conn: &C,
    trust: &TrustSnapshot,
    own_bridge: Option<&str>,
    pubkeys: &[String],
    legacy_ids: &[String],
) -> Result<DisplayProfileMap> {
    let mut out = DisplayProfileMap::default();

    let unique_pks: Vec<&str> = {
        let mut seen = HashSet::with_capacity(pubkeys.len());
        pubkeys
            .iter()
            .filter(|s| !s.is_empty() && !trust.is_banned(s) && seen.insert(s.as_str()))
            .map(|s| s.as_str())
            .collect()
    };
    for chunk in unique_pks.chunks(250) {
        let placeholders = (1..=chunk.len())
            .map(|i| format!("?{i}"))
            .collect::<Vec<_>>()
            .join(", ");
        let sql = format!(
            "SELECT subject_id, display_name, signer_pubkey
             FROM display_profiles
             WHERE subject_kind = 'pubkey' AND subject_id IN ({placeholders})"
        );
        let params: Vec<SqlParam<'_>> = chunk.iter().map(|s| SqlParam::Text(s)).collect();
        conn.query_each(&sql, &params, |r| {
            let sid: String = r.get(0)?;
            let name: String = r.get(1)?;
            let signer: String = r.get(2)?;
            if signer == sid && !trust.is_banned(&signer) {
                out.pubkey.insert(sid, name);
            }
            Ok(())
        })?;
    }
    // A key its owner switched off goes without its name.
    for key in crate::db::statements::deactivated_among(conn, &unique_pks)? {
        out.pubkey.insert(key, String::new());
    }

    let unique_legacy: Vec<&str> = {
        let mut seen = HashSet::with_capacity(legacy_ids.len());
        legacy_ids
            .iter()
            .filter(|s| {
                !s.is_empty() && !trust.is_legacy_user_banned(s) && seen.insert(s.as_str())
            })
            .map(|s| s.as_str())
            .collect()
    };
    let mut best_legacy: HashMap<String, LegacyCandidate> = HashMap::new();
    for chunk in unique_legacy.chunks(250) {
        let placeholders = (1..=chunk.len())
            .map(|i| format!("?{i}"))
            .collect::<Vec<_>>()
            .join(", ");
        let sql = format!(
            "SELECT subject_id, display_name, rev, updated_at, signer_pubkey, profile_hash
             FROM display_profiles
             WHERE subject_kind = 'legacy_user' AND subject_id IN ({placeholders})"
        );
        let params: Vec<SqlParam<'_>> = chunk.iter().map(|s| SqlParam::Text(s)).collect();
        conn.query_each(&sql, &params, |r| {
            let sid: String = r.get(0)?;
            let cand = LegacyCandidate {
                display_name: r.get(1)?,
                rev: r.get(2)?,
                updated_at: r.get(3)?,
                signer_pubkey: r.get(4)?,
                profile_hash: r.get(5)?,
            };
            if !legacy_signer_eligible(&cand.signer_pubkey, trust, own_bridge) {
                return Ok(());
            }
            let replace = match best_legacy.get(&sid) {
                None => true,
                Some(cur) => legacy_candidate_wins(&cand, cur, trust),
            };
            if replace {
                best_legacy.insert(sid, cand);
            }
            Ok(())
        })?;
    }
    for (sid, cand) in best_legacy {
        out.legacy.insert(sid, cand.display_name);
    }

    Ok(out)
}

/// Helper to load display profiles for a mixed slice of contributor IDs (which may be raw
/// pubkeys, raw 64-hex `publicUserID`s, or `bridge:<prefix>:<64hex>` identifiers).
pub fn load_display_profiles_for_contributors<C: DbConn + ?Sized>(
    conn: &C,
    trust: &TrustSnapshot,
    own_bridge: Option<&str>,
    uids: &[String],
) -> Result<DisplayProfileMap> {
    let mut pks: Vec<String> = Vec::with_capacity(uids.len());
    let mut legacy: Vec<String> = Vec::with_capacity(uids.len());
    for uid in uids {
        if let Some(lh) = extract_bridge_legacy_id(uid) {
            legacy.push(lh.to_string());
        } else {
            pks.push(uid.clone());
            legacy.push(uid.clone());
        }
    }
    load_display_profiles_for_subjects(conn, trust, own_bridge, &pks, &legacy)
}

/// Load all unbanned dynamic display names into a fast in-memory lookup map.
/// Prefer [`load_display_profiles_for_subjects`] on hot read endpoints.
pub fn load_display_profiles_map<C: DbConn + ?Sized>(
    conn: &C,
    trust: &TrustSnapshot,
) -> Result<DisplayProfileMap> {
    let mut out = DisplayProfileMap::default();
    let mut best_legacy: HashMap<String, LegacyCandidate> = HashMap::new();
    conn.query_each(
        "SELECT subject_kind, subject_id, display_name, rev, updated_at, signer_pubkey, profile_hash
         FROM display_profiles",
        sql_params![],
        |r| {
            let kind: String = r.get(0)?;
            let sid: String = r.get(1)?;
            let name: String = r.get(2)?;
            let rev: i64 = r.get(3)?;
            let updated_at: i64 = r.get(4)?;
            let signer: String = r.get(5)?;
            let profile_hash: String = r.get(6)?;
            if trust.is_banned(&signer) {
                return Ok(());
            }
            match kind.as_str() {
                "pubkey" if signer == sid && !trust.is_banned(&sid) => {
                    out.pubkey.insert(sid, name);
                }
                "legacy_user"
                    if trust.is_trusted(&signer) && !trust.is_legacy_user_banned(&sid) =>
                {
                    let cand = LegacyCandidate {
                        display_name: name,
                        rev,
                        updated_at,
                        signer_pubkey: signer,
                        profile_hash,
                    };
                    let replace = match best_legacy.get(&sid) {
                        None => true,
                        Some(cur) => legacy_candidate_wins(&cand, cur, trust),
                    };
                    if replace {
                        best_legacy.insert(sid, cand);
                    }
                }
                _ => {}
            }
            Ok(())
        },
    )?;
    for (sid, cand) in best_legacy {
        out.legacy.insert(sid, cand.display_name);
    }
    for key in crate::db::statements::load_deactivated(conn)? {
        out.pubkey.insert(key, String::new());
    }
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
