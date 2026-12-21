//! Storage of signed statements (`crate::statements`): one row per `(kind, signer)`.
//!
//! What is stored depends on the records alone, never on who their signers are at the moment;
//! `trust` is only asked by the functions that say what to SHOW.

use crate::db::backend::{DbConn, DbConnExt, SqlDialect, SqlParam};
use crate::db::RollupMergeOutcome;
use crate::sql_params;
use crate::statements::{
    AnnouncementBody, AvatarBody, SignedStatement, StatementBody, StatementKind, SERVICE_STALE_MS,
};
use crate::trust::TrustSnapshot;
use anyhow::Result;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashSet};

/// Stop filling a page once its records are this large.
const MAX_PAGE_BYTES: usize = 1_500_000;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StatementPage {
    pub statements: Vec<SignedStatement>,
    pub last_seq: u64,
    pub latest_seq: u64,
    pub has_more: bool,
}

/// Store verified statements; for each `(kind, signer)` the winning one stays.
pub fn merge_statements_tx<C: DbConn + ?Sized>(
    conn: &C,
    statements: &[SignedStatement],
) -> Result<RollupMergeOutcome> {
    if statements.is_empty() {
        return Ok(RollupMergeOutcome::default());
    }
    conn.with_tx(|tx| {
        let mut out = RollupMergeOutcome::default();
        let mut seq: i64 = tx.query_row(
            "SELECT COALESCE(MAX(recv_seq), 0) FROM statements",
            sql_params![],
            |r| r.get(0),
        )?;
        for st in statements {
            let Some(body) = st.body() else {
                continue;
            };
            let current: Option<(i64, i64, String)> = tx.query_opt(
                "SELECT rev, updated_at, hash FROM statements WHERE kind = ?1 AND signer = ?2",
                sql_params![&st.kind, &st.signer],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )?;
            if let Some((rev, updated_at, hash)) = current {
                if !st.wins_over(rev as u32, updated_at as u64, &hash) {
                    out.duplicates += 1;
                    continue;
                }
            }
            seq += 1;
            tx.execute(
                "INSERT INTO statements
                    (kind, signer, rev, updated_at, expires_at, live, hash, raw_json, recv_seq)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
                 ON CONFLICT(kind, signer) DO UPDATE SET
                    rev = excluded.rev,
                    updated_at = excluded.updated_at,
                    expires_at = excluded.expires_at,
                    live = excluded.live,
                    hash = excluded.hash,
                    raw_json = excluded.raw_json,
                    recv_seq = excluded.recv_seq",
                sql_params![
                    &st.kind,
                    &st.signer,
                    st.rev as i64,
                    st.updated_at as i64,
                    st.expires_at.unwrap_or(0) as i64,
                    i64::from(body.is_live()),
                    &st.hash,
                    serde_json::to_string(st)?,
                    seq
                ],
            )?;
            out.accepted += 1;
        }
        Ok(out)
    })
}

/// How many statements are stored, and a fingerprint of them all: two nodes with the same
/// fingerprint hold the same statements.
pub fn statements_root<C: DbConn + ?Sized>(conn: &C) -> Result<(usize, String)> {
    let mut h = Sha256::new();
    let mut n = 0usize;
    h.update(b"bsb-mesh:statements:v1\n");
    conn.query_each(
        "SELECT kind, signer, hash FROM statements ORDER BY kind ASC, signer ASC",
        sql_params![],
        |r| {
            let (kind, signer, hash): (String, String, String) = (r.get(0)?, r.get(1)?, r.get(2)?);
            h.update(format!("{kind}|{signer}|{hash}\n").as_bytes());
            n += 1;
            Ok(())
        },
    )?;
    Ok((n, hex::encode(h.finalize())))
}

/// `statements_root`, remembered. Every stored change takes a higher `recv_seq`, so the
/// fingerprint is the same as long as the highest one is.
#[derive(Debug, Default)]
pub struct RootCache(std::sync::Mutex<Option<(u64, String)>>);

impl RootCache {
    pub fn get<C: DbConn + ?Sized>(&self, conn: &C) -> Result<String> {
        conn.with_read_snapshot(|tx| {
            let seq = latest_seq(tx)?;
            let held = self.0.lock().unwrap_or_else(|e| e.into_inner()).clone();
            if let Some((_, root)) = held.filter(|(s, _)| *s == seq) {
                return Ok(root);
            }
            let (_, root) = statements_root(tx)?;
            *self.0.lock().unwrap_or_else(|e| e.into_inner()) = Some((seq, root.clone()));
            Ok(root)
        })
    }
}

/// Does this statement change what the statistics pages show?
pub fn concerns_statistics(st: &SignedStatement) -> bool {
    st.kind == StatementKind::Account.as_str()
}

pub fn latest_seq<C: DbConn + ?Sized>(conn: &C) -> Result<u64> {
    let n: i64 = conn.query_row(
        "SELECT COALESCE(MAX(recv_seq), 0) FROM statements",
        sql_params![],
        |r| r.get(0),
    )?;
    Ok(n.max(0) as u64)
}

pub fn statements_since<C: DbConn + ?Sized>(
    conn: &C,
    since_seq: u64,
    limit: usize,
) -> Result<StatementPage> {
    let latest_seq = latest_seq(conn)?;
    let limit = limit.clamp(1, 500);
    let mut page = StatementPage {
        statements: Vec::new(),
        last_seq: since_seq,
        latest_seq,
        has_more: false,
    };
    let mut bytes = 0usize;
    let mut full = false;
    conn.query_each(
        "SELECT recv_seq, raw_json FROM statements WHERE recv_seq > ?1
         ORDER BY recv_seq ASC LIMIT ?2",
        sql_params![since_seq.min(i64::MAX as u64) as i64, limit as i64 + 1],
        |r| {
            let (seq, raw): (i64, String) = (r.get(0)?, r.get(1)?);
            if full || page.statements.len() >= limit || bytes + raw.len() > MAX_PAGE_BYTES {
                full = true;
                page.has_more = true;
                return Ok(());
            }
            bytes += raw.len();
            page.statements.push(serde_json::from_str(&raw)?);
            page.last_seq = seq.max(0) as u64;
            Ok(())
        },
    )?;
    Ok(page)
}

pub fn load_statement<C: DbConn + ?Sized>(
    conn: &C,
    kind: StatementKind,
    signer: &str,
) -> Result<Option<SignedStatement>> {
    let raw: Option<String> = conn.query_opt(
        "SELECT raw_json FROM statements WHERE kind = ?1 AND signer = ?2",
        sql_params![kind.as_str(), signer],
        |r| r.get(0),
    )?;
    Ok(raw.map(|r| serde_json::from_str(&r)).transpose()?)
}

fn load_live<C: DbConn + ?Sized>(conn: &C, kind: StatementKind) -> Result<Vec<SignedStatement>> {
    let mut out = Vec::new();
    conn.query_each(
        "SELECT raw_json FROM statements WHERE kind = ?1 AND live = 1 ORDER BY signer ASC",
        sql_params![kind.as_str()],
        |r| {
            let raw: String = r.get(0)?;
            out.push(serde_json::from_str(&raw)?);
            Ok(())
        },
    )?;
    Ok(out)
}

/// (Offline tools may open the database of a node that has not run this version yet.)
fn table_is_there<C: DbConn + ?Sized>(conn: &C) -> Result<bool> {
    let sql = match conn.dialect() {
        SqlDialect::Sqlite => {
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'statements'"
        }
        SqlDialect::Postgres => {
            "SELECT 1 FROM information_schema.tables
             WHERE table_schema = current_schema() AND table_name = 'statements'"
        }
    };
    Ok(conn.query_opt(sql, sql_params![], |_| Ok(()))?.is_some())
}

/// Keys whose owners switched them off.
pub fn load_deactivated<C: DbConn + ?Sized>(conn: &C) -> Result<HashSet<String>> {
    let mut out = HashSet::new();
    if !table_is_there(conn)? {
        return Ok(out);
    }
    conn.query_each(
        "SELECT signer FROM statements WHERE kind = 'account' AND live = 1",
        sql_params![],
        |r| {
            out.insert(r.get::<String>(0)?);
            Ok(())
        },
    )?;
    Ok(out)
}

/// Those of `keys` that were switched off (one indexed lookup per 250 keys).
pub fn deactivated_among<C: DbConn + ?Sized>(conn: &C, keys: &[&str]) -> Result<HashSet<String>> {
    let mut out = HashSet::new();
    for chunk in keys.chunks(250) {
        let marks = (1..=chunk.len()).map(|i| format!("?{i}")).collect::<Vec<_>>().join(", ");
        let sql = format!(
            "SELECT signer FROM statements WHERE kind = 'account' AND live = 1 AND signer IN ({marks})"
        );
        let params: Vec<SqlParam<'_>> = chunk.iter().map(|s| SqlParam::Text(s)).collect();
        conn.query_each(&sql, &params, |r| {
            out.insert(r.get::<String>(0)?);
            Ok(())
        })?;
    }
    Ok(out)
}

/// The announcements to show now: those of the anchor nodes in force that have not expired, the
/// most urgent first, then the newest.
pub fn current_announcements<C: DbConn + ?Sized>(
    conn: &C,
    trust: &TrustSnapshot,
    now_ms: u64,
) -> Result<Vec<(SignedStatement, AnnouncementBody)>> {
    let mut out = Vec::new();
    for anchor in &trust.anchors {
        let Some(st) = load_statement(conn, StatementKind::Announcement, anchor)? else {
            continue;
        };
        if st.expires_at.unwrap_or(0) <= now_ms {
            continue;
        }
        if let Some(body @ StatementBody::Announcement(_)) = st.body() {
            if body.is_live() {
                let StatementBody::Announcement(a) = body else { continue };
                out.push((st, a));
            }
        }
    }
    out.sort_by(|(s1, a1), (s2, a2)| {
        a2.level
            .cmp(&a1.level)
            .then(s2.updated_at.cmp(&s1.updated_at))
            .then(s1.signer.cmp(&s2.signer))
    });
    Ok(out)
}

/// Keys whose introduction and picture are hidden, each with the anchor nodes in force that hide
/// them. What an anchor node shows of itself is not for another one to hide.
fn hidden_keys<C: DbConn + ?Sized>(
    conn: &C,
    trust: &TrustSnapshot,
) -> Result<BTreeMap<String, Vec<String>>> {
    let mut out: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for anchor in &trust.anchors {
        let st = load_statement(conn, StatementKind::Hide, anchor)?;
        if let Some(StatementBody::Hide(h)) = st.and_then(|s| s.body()) {
            for key in h.keys.into_iter().filter(|k| !trust.is_anchor(k)) {
                out.entry(key).or_default().push(anchor.clone());
            }
        }
    }
    Ok(out)
}

/// What a key says about itself, as it is to be shown.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Introduction {
    pub bio: String,
    pub avatar: Option<AvatarBody>,
    /// How to reach whoever runs the key's node, if published (`ContactBody`).
    #[serde(skip_serializing_if = "String::is_empty")]
    pub contact: String,
    /// The owner switched the key off.
    pub deactivated: bool,
    /// Anchor nodes that hide introduction and picture (both are empty then).
    pub hidden_by: Vec<String>,
}

pub fn introduction_of<C: DbConn + ?Sized>(
    conn: &C,
    trust: &TrustSnapshot,
    key: &str,
) -> Result<Introduction> {
    let mut out = Introduction {
        deactivated: !deactivated_among(conn, &[key])?.is_empty(),
        ..Introduction::default()
    };
    if out.deactivated || trust.is_banned(key) {
        return Ok(out);
    }
    for kind in [StatementKind::Bio, StatementKind::Avatar, StatementKind::Contact] {
        match load_statement(conn, kind, key)?.and_then(|s| s.body()).filter(|b| b.is_live()) {
            Some(StatementBody::Bio(b)) => out.bio = b.text,
            Some(StatementBody::Avatar(a)) if !a.looks_like_a_qr_code() => out.avatar = Some(a),
            Some(StatementBody::Contact(c)) => out.contact = c.address,
            _ => {}
        }
    }
    if !out.bio.is_empty() || out.avatar.is_some() || !out.contact.is_empty() {
        if let Some(by) = hidden_keys(conn, trust)?.remove(key) {
            out.hidden_by = by;
            out.bio.clear();
            out.avatar = None;
            out.contact.clear();
        }
    }
    Ok(out)
}

/// The same for an id that may also be a user of an older extension. Those have no key, so they
/// cannot sign an introduction: `None`.
pub fn introduction_if_key<C: DbConn + ?Sized>(
    conn: &C,
    trust: &TrustSnapshot,
    id: &str,
) -> Result<Option<Introduction>> {
    let has_key = conn
        .query_opt(
            "SELECT 1 FROM keys WHERE key_id = ?1
             UNION SELECT 1 FROM statements WHERE signer = ?1 LIMIT 1",
            sql_params![id],
            |_| Ok(true),
        )?
        .unwrap_or(false);
    has_key.then(|| introduction_of(conn, trust, id)).transpose()
}

/// The introductions to show for `keys`, for lists; keys without one are left out.
pub fn bios_of<C: DbConn + ?Sized>(
    conn: &C,
    trust: &TrustSnapshot,
    keys: &[&str],
) -> Result<BTreeMap<String, String>> {
    let mut out = BTreeMap::new();
    for key in keys.iter().filter(|k| !trust.is_banned(k)) {
        let st = load_statement(conn, StatementKind::Bio, key)?;
        if let Some(StatementBody::Bio(b)) = st.and_then(|s| s.body()) {
            if !b.text.is_empty() {
                out.insert(key.to_string(), b.text);
            }
        }
    }
    if !out.is_empty() {
        let found: Vec<&str> = out.keys().map(String::as_str).collect();
        let off = deactivated_among(conn, &found)?;
        let hidden = hidden_keys(conn, trust)?;
        out.retain(|k, _| !off.contains(k) && !hidden.contains_key(k));
    }
    Ok(out)
}

/// The contacts to show for `keys` (see `ContactBody`); keys without one are left out, and so are
/// keys whose owner switched them off or whose introduction the anchor nodes hide.
pub fn contacts_of<C: DbConn + ?Sized>(
    conn: &C,
    trust: &TrustSnapshot,
    keys: &[&str],
) -> Result<BTreeMap<String, String>> {
    let mut out = BTreeMap::new();
    for key in keys.iter().filter(|k| !trust.is_banned(k)) {
        let st = load_statement(conn, StatementKind::Contact, key)?;
        if let Some(StatementBody::Contact(c)) = st.and_then(|s| s.body()) {
            if !c.address.is_empty() {
                out.insert(key.to_string(), c.address);
            }
        }
    }
    if !out.is_empty() {
        let found: Vec<&str> = out.keys().map(String::as_str).collect();
        let off = deactivated_among(conn, &found)?;
        let hidden = hidden_keys(conn, trust)?;
        out.retain(|k, _| !off.contains(k) && !hidden.contains_key(k));
    }
    Ok(out)
}

/// The pictures to show for `keys`; keys without one are left out.
pub fn avatars_of<C: DbConn + ?Sized>(
    conn: &C,
    trust: &TrustSnapshot,
    keys: &BTreeSet<String>,
) -> Result<BTreeMap<String, AvatarBody>> {
    let mut out = BTreeMap::new();
    for key in keys.iter().filter(|k| !trust.is_banned(k)) {
        let st = load_statement(conn, StatementKind::Avatar, key)?;
        if let Some(StatementBody::Avatar(a)) = st.and_then(|s| s.body()) {
            if a != AvatarBody::none() && !a.looks_like_a_qr_code() {
                out.insert(key.clone(), a);
            }
        }
    }
    if !out.is_empty() {
        let found: Vec<&str> = out.keys().map(String::as_str).collect();
        let off = deactivated_among(conn, &found)?;
        let hidden = hidden_keys(conn, trust)?;
        out.retain(|k, _| !off.contains(k) && !hidden.contains_key(k));
    }
    Ok(out)
}

/// Addresses nodes say they serve clients at, each with the nodes that name it. Old statements
/// and those of banned or switched-off keys are left out.
pub fn announced_services<C: DbConn + ?Sized>(
    conn: &C,
    trust: &TrustSnapshot,
    now_ms: u64,
) -> Result<BTreeMap<String, BTreeSet<String>>> {
    let off = load_deactivated(conn)?;
    let mut out: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for st in load_live(conn, StatementKind::Service)? {
        if st.updated_at.saturating_add(SERVICE_STALE_MS) < now_ms
            || trust.is_banned(&st.signer)
            || off.contains(&st.signer)
        {
            continue;
        }
        if let Some(StatementBody::Service(s)) = st.body() {
            out.entry(s.url).or_default().insert(st.signer);
        }
    }
    Ok(out)
}
