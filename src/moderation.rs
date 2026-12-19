//! What the operator of an anchor node does about those who misbehave: see who looks
//! suspicious, sign a whole list of statements at once, and second what other anchor nodes
//! signed.
//!
//! Nothing here is a rule of its own. Every statement is an ordinary `trust.attest` record of
//! this anchor node, one per subject, and counts when more than half of the anchor nodes say the
//! same (docs/ANCHORS.md section 4.1). The list of suspicious contributors is worked out from
//! the records each time it is asked for; it is not stored and not passed on.

use crate::api::bsb::check_local_node_api_auth;
use crate::db::backend::{DbConn, DbConnExt};
use crate::db::IngestSource;
use crate::protocol::{
    EventKind, EventOrigin, SignedEvent, TrustAction, TrustAttestPayload, TrustSubjectType,
};
use crate::sql_params;
use crate::state::AppState;
use crate::trust::{author_says, Attestation, Says, TrustSnapshot};
use anyhow::Result;
use axum::extract::{ConnectInfo, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::SocketAddr;
use tracing::error;

const DAY_MS: u64 = 86_400_000;
/// How far back the list of suspicious contributors looks, and how many it shows.
const SUSPECT_DAYS: u64 = 30;
const MAX_SUSPECTS: i64 = 5_000;
/// Most rows one posted list has, and most statements one call signs (each costs a
/// proof-of-work; the command repeats the call until nothing is left).
pub const MAX_LIST_ROWS: usize = 2_000;
pub const MAX_SIGN_PER_CALL: usize = 25;

/// A contributor most of whose newest segments were voted out or hidden.
#[derive(Debug, Clone, Serialize)]
pub struct Suspect {
    pub subject_type: &'static str,
    pub subject_id: String,
    /// Of the newest segments since the genesis data: how many were looked at, how many of
    /// them are hidden or voted below zero.
    pub recent: u32,
    pub recent_bad: u32,
    /// Segments in service that this node has had for 7 days.
    pub standing: u32,
    pub first_seen_ms: u64,
    pub banned: bool,
}

/// Who looks suspicious by this node's records (the same test as its door: `crate::risk`).
pub fn suspects<C: DbConn + ?Sized>(conn: &C, trust: &TrustSnapshot, now_ms: u64) -> Result<Vec<Suspect>> {
    let since = now_ms.saturating_sub(SUSPECT_DAYS * DAY_MS) as i64;
    let mut found: Vec<(String, String, i64)> = Vec::new();
    conn.query_each(
        "SELECT contributor_id, MIN(origin), MIN(time_submitted_ms) FROM segments_view
         WHERE origin != 'genesis' AND time_submitted_ms >= ?1 AND contributor_id != ''
         GROUP BY contributor_id
         HAVING SUM(CASE WHEN hidden != 0 OR votes < 0 THEN 1 ELSE 0 END) >= ?2
         ORDER BY contributor_id LIMIT ?3",
        sql_params![since, crate::risk::SUSPICIOUS_MIN_BAD as i64, MAX_SUSPECTS],
        |r| {
            found.push((r.get(0)?, r.get(1)?, r.get(2)?));
            Ok(())
        },
    )?;
    let mut out = Vec::new();
    for (id, origin, first) in found {
        let standing = crate::db::repo::contributor_standing(
            conn,
            &[id.as_str()],
            now_ms,
            crate::db::repo::STANDING_GENESIS_ROWS,
        )?;
        if !standing.suspicious() {
            continue;
        }
        let key = origin == "native";
        out.push(Suspect {
            subject_type: if key { "pubkey" } else { "legacy_user" },
            banned: if key { trust.is_banned(&id) } else { trust.is_legacy_user_banned(&id) },
            subject_id: id,
            recent: standing.recent,
            recent_bad: standing.recent_bad,
            standing: standing.standing,
            first_seen_ms: first.max(0) as u64,
        });
    }
    Ok(out)
}

/// The list as a table an operator can read, cut down, and hand back to `ban-list`: the first
/// five columns are that command's.
pub fn suspects_csv(list: &[Suspect]) -> String {
    let mut out = String::from(
        "subject_type,subject_id,action,reason,expires_days,recent,recent_bad,standing,first_seen,banned\n",
    );
    for s in list {
        out.push_str(&format!(
            "{},{},ban,suspicious: {} of the newest {} segments voted out,,{},{},{},{},{}\n",
            s.subject_type,
            s.subject_id,
            s.recent_bad,
            s.recent,
            s.recent,
            s.recent_bad,
            s.standing,
            crate::protocol::unix_ms_to_cst_date(s.first_seen_ms),
            s.banned
        ));
    }
    out
}

/// One statement an operator asks for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Row {
    pub subject_type: TrustSubjectType,
    pub subject_id: String,
    pub action: TrustAction,
    pub reason: String,
    pub expires_at: Option<u64>,
}

/// Read a list: a table with a header line, columns `subject_type` (`pubkey`, `legacy_user`,
/// `segment`), `subject_id`, and optionally `action` (`ban`, the default for keys and users;
/// `hide`, the default for segments; `revoke`), `reason`, `expires_days`. Other columns are
/// ignored. Returns the rows that can be signed and, per line that cannot, why.
pub fn parse_list(text: &str, now_ms: u64) -> (Vec<Row>, Vec<String>) {
    let mut rows = Vec::new();
    let mut bad = Vec::new();
    let mut rd = csv::ReaderBuilder::new()
        .flexible(true)
        .trim(csv::Trim::All)
        .from_reader(text.as_bytes());
    let col: HashMap<String, usize> = match rd.headers() {
        Ok(h) => h.iter().enumerate().map(|(i, name)| (name.to_ascii_lowercase(), i)).collect(),
        Err(e) => return (rows, vec![format!("header: {e}")]),
    };
    let (Some(&c_type), Some(&c_id)) = (col.get("subject_type"), col.get("subject_id")) else {
        return (rows, vec!["header: the columns subject_type and subject_id are needed".into()]);
    };
    let mut seen: BTreeSet<(String, String)> = BTreeSet::new();
    for (i, rec) in rd.records().enumerate() {
        let line = i + 2;
        let rec = match rec {
            Ok(r) => r,
            Err(e) => {
                bad.push(format!("line {line}: {e}"));
                continue;
            }
        };
        let get = |name: &str| col.get(name).and_then(|&c| rec.get(c)).unwrap_or("").trim();
        let (raw_type, raw_id) = (rec.get(c_type).unwrap_or("").trim(), rec.get(c_id).unwrap_or("").trim());
        if raw_type.is_empty() && raw_id.is_empty() {
            continue;
        }
        let subject_type = match raw_type {
            "pubkey" => TrustSubjectType::Pubkey,
            "legacy_user" => TrustSubjectType::LegacyUser,
            "segment" => TrustSubjectType::Segment,
            other => {
                bad.push(format!("line {line}: subject_type '{other}' (pubkey, legacy_user or segment)"));
                continue;
            }
        };
        let hides = subject_type == TrustSubjectType::Segment;
        let action = match (get("action"), hides) {
            ("", false) | ("ban", false) => TrustAction::Ban,
            ("", true) | ("hide", true) => TrustAction::Hide,
            ("revoke", _) => TrustAction::Revoke,
            (other, _) => {
                bad.push(format!(
                    "line {line}: action '{other}' ({} or revoke)",
                    if hides { "hide" } else { "ban" }
                ));
                continue;
            }
        };
        let expires_at = match get("expires_days") {
            "" => None,
            days => match days.parse::<u64>() {
                Ok(d) if (1..=3650).contains(&d) => Some(now_ms.saturating_add(d * DAY_MS)),
                _ => {
                    bad.push(format!("line {line}: expires_days '{days}' (1 to 3650, or empty)"));
                    continue;
                }
            },
        };
        let subject_id = if subject_type == TrustSubjectType::Pubkey {
            raw_id.to_ascii_lowercase()
        } else {
            raw_id.to_string()
        };
        let payload = TrustAttestPayload {
            subject_type,
            subject_id: subject_id.clone(),
            action,
            category: None,
            service: None,
            reason: get("reason").to_string(),
            expires_at,
            subject_ids: Vec::new(),
        };
        if let Err(e) = payload.validate("list") {
            bad.push(format!("line {line}: {e}"));
            continue;
        }
        if !seen.insert((raw_type.to_string(), subject_id.clone())) {
            bad.push(format!("line {line}: {raw_type} {subject_id} is in the list twice"));
            continue;
        }
        rows.push(Row { subject_type, subject_id, action, reason: payload.reason, expires_at });
    }
    (rows, bad)
}

/// Every anchor node's `trust.attest` records, by author.
fn statements_by_author<C: DbConn + ?Sized>(
    conn: &C,
    trust: &TrustSnapshot,
) -> Result<HashMap<String, Vec<Attestation>>> {
    let mut by: HashMap<String, Vec<Attestation>> = HashMap::new();
    conn.query_each(
        "SELECT author, created_at, event_id, payload_json FROM events WHERE kind = 'trust.attest'",
        sql_params![],
        |r| {
            let author: String = r.get(0)?;
            if !trust.is_anchor(&author) {
                return Ok(());
            }
            let raw: String = r.get(3)?;
            if let Ok(rule) = serde_json::from_str::<TrustAttestPayload>(&raw) {
                by.entry(author).or_default().push(Attestation {
                    created_at: r.get::<i64>(1)?.max(0) as u64,
                    event_id: r.get(2)?,
                    rule,
                });
            }
            Ok(())
        },
    )?;
    Ok(by)
}

fn said<'a>(says: &'a Says, t: TrustSubjectType, id: &str) -> Option<&'a TrustAction> {
    match t {
        TrustSubjectType::Pubkey => says.pubkey.get(id),
        TrustSubjectType::LegacyUser => says.legacy.get(&crate::trust::normalize_legacy_user_id(id)),
        TrustSubjectType::Segment => says.segment.get(id),
        TrustSubjectType::VideoCategory => None,
    }
}

fn subject_is_known<C: DbConn + ?Sized>(conn: &C, t: TrustSubjectType, id: &str) -> Result<bool> {
    let found = |sql: &str| -> Result<bool> {
        Ok(conn.query_opt(sql, sql_params![id], |_| Ok(true))?.unwrap_or(false))
    };
    match t {
        TrustSubjectType::Pubkey => found("SELECT 1 FROM keys WHERE key_id = ?1"),
        TrustSubjectType::LegacyUser => Ok(found(
            "SELECT 1 FROM segments_view WHERE contributor_id = ?1 LIMIT 1",
        )? || found("SELECT 1 FROM events WHERE legacy_user_hash = ?1 LIMIT 1")?),
        TrustSubjectType::Segment => found("SELECT 1 FROM segments_view WHERE segment_id = ?1"),
        TrustSubjectType::VideoCategory => Ok(false),
    }
}

/// What a list comes to at this node.
#[derive(Debug, Default, Serialize)]
pub struct ListPlan {
    pub rows: usize,
    /// Statements this node would sign (the list of them is `to_sign`).
    pub new: usize,
    /// This node's newest statement about the subject already says so.
    pub already_said: usize,
    /// Of `new`: with this node's statement more than half of the anchor nodes say so.
    pub would_take_effect: usize,
    /// Subjects this node has no record of: left out unless `include_unknown`.
    pub unknown: Vec<String>,
    /// Lines that cannot be read, and why.
    pub invalid: Vec<String>,
    #[serde(skip)]
    pub to_sign: Vec<Row>,
}

pub fn plan_list<C: DbConn + ?Sized>(
    conn: &C,
    trust: &TrustSnapshot,
    me: &str,
    rows: Vec<Row>,
    invalid: Vec<String>,
    include_unknown: bool,
    now_ms: u64,
) -> Result<ListPlan> {
    let mut by = statements_by_author(conn, trust)?;
    let rules9 = trust.rules9();
    let mine = author_says(by.remove(me).unwrap_or_default(), now_ms, rules9);
    let others: Vec<Says> = by.into_values().map(|l| author_says(l, now_ms, rules9)).collect();
    let majority = trust.anchors.len() / 2 + 1;
    let mut plan = ListPlan { rows: rows.len() + invalid.len(), invalid, ..ListPlan::default() };
    for row in rows {
        let now_says = said(&mine, row.subject_type, &row.subject_id).copied();
        let same = match row.action {
            // A list takes back bans and hidings: where this node's newest word is something
            // else (it calls the key regular, it answers for it), there is nothing to take back.
            TrustAction::Revoke => !matches!(now_says, Some(TrustAction::Ban | TrustAction::Hide)),
            action => now_says == Some(action),
        };
        if same {
            plan.already_said += 1;
            continue;
        }
        if row.action != TrustAction::Revoke
            && !include_unknown
            && !subject_is_known(conn, row.subject_type, &row.subject_id)?
        {
            plan.unknown.push(row.subject_id.clone());
            continue;
        }
        if row.action != TrustAction::Revoke {
            let with_me = 1 + others
                .iter()
                .filter(|s| said(s, row.subject_type, &row.subject_id) == Some(&row.action))
                .count();
            if with_me >= majority {
                plan.would_take_effect += 1;
            }
        }
        plan.to_sign.push(row);
    }
    plan.new = plan.to_sign.len();
    Ok(plan)
}

/// The keys whose ban this author took back: the newest of its statements about them that is
/// not a `revoke` was a ban, and a `revoke` came after it.
fn bans_taken_back(mut list: Vec<Attestation>, rules9: bool) -> BTreeSet<String> {
    list.sort_by(|a, b| (a.created_at, &a.event_id).cmp(&(b.created_at, &b.event_id)));
    let mut last: HashMap<String, TrustAction> = HashMap::new();
    let mut out = BTreeSet::new();
    for att in list {
        let r = att.rule;
        if r.subject_type != TrustSubjectType::Pubkey
            || (!rules9 && (r.action == TrustAction::Regular || !r.subject_ids.is_empty()))
        {
            continue;
        }
        for key in std::iter::once(r.subject_id.to_ascii_lowercase()).chain(r.subject_ids.iter().cloned()) {
            match r.action {
                TrustAction::Revoke => {
                    if last.get(&key) == Some(&TrustAction::Ban) {
                        out.insert(key);
                    }
                }
                TrustAction::Ban => {
                    out.remove(&key);
                    last.insert(key, TrustAction::Ban);
                }
                other => {
                    last.insert(key, other);
                }
            }
        }
    }
    out
}

/// Bans and hidings other anchor nodes signed that are not in force yet and that this node
/// could second: it has not said the same, and has not taken the same back either.
///
/// About a key an anchor node says other things, too (it answers for it, it calls it regular,
/// its settlement takes that back): such a statement is no word about a ban, and the key stays
/// in the list.
pub fn pending_cosign<C: DbConn + ?Sized>(
    conn: &C,
    trust: &TrustSnapshot,
    me: &str,
    now_ms: u64,
) -> Result<Vec<(Row, usize)>> {
    let mut by = statements_by_author(conn, trust)?;
    let rules9 = trust.rules9();
    let my_list = by.remove(me).unwrap_or_default();
    let unbanned = bans_taken_back(my_list.clone(), rules9);
    let mine = author_says(my_list, now_ms, rules9);
    let mut asked: BTreeMap<(u8, String), (Row, usize)> = BTreeMap::new();
    for (_, list) in by {
        // The reasons and expiry dates are in the records, not in what they reduce to.
        let details: HashMap<String, (String, Option<u64>)> = list
            .iter()
            .map(|a| (a.rule.subject_id.clone(), (a.rule.reason.clone(), a.rule.expires_at)))
            .collect();
        let says = author_says(list, now_ms, rules9);
        let groups: [(u8, TrustSubjectType, &BTreeMap<String, TrustAction>, TrustAction); 3] = [
            (0, TrustSubjectType::Pubkey, &says.pubkey, TrustAction::Ban),
            (1, TrustSubjectType::LegacyUser, &says.legacy, TrustAction::Ban),
            (2, TrustSubjectType::Segment, &says.segment, TrustAction::Hide),
        ];
        for (n, t, map, action) in groups {
            for (id, a) in map {
                if *a != action {
                    continue;
                }
                let spoken = match t {
                    TrustSubjectType::Pubkey => {
                        mine.pubkey.get(id) == Some(&TrustAction::Ban) || unbanned.contains(id)
                    }
                    // About a legacy user or a segment there is nothing else to say.
                    _ => said(&mine, t, id).is_some(),
                };
                if spoken {
                    continue;
                }
                let in_force = match t {
                    TrustSubjectType::Pubkey => trust.is_banned(id),
                    TrustSubjectType::LegacyUser => trust.is_legacy_user_banned(id),
                    _ => trust.is_segment_hidden(id),
                };
                if in_force {
                    continue;
                }
                let (reason, expires_at) = details.get(id).cloned().unwrap_or_default();
                asked
                    .entry((n, id.clone()))
                    .and_modify(|e| e.1 += 1)
                    .or_insert((Row { subject_type: t, subject_id: id.clone(), action, reason, expires_at }, 1));
            }
        }
    }
    Ok(asked.into_values().collect())
}

/// Sign and store up to `MAX_SIGN_PER_CALL` of `rows` as this anchor node. Returns how many.
pub async fn sign_rows(state: &AppState, rows: &[Row]) -> Result<usize> {
    let bits = state.base_pow_bits(EventKind::TrustAttest);
    let mut created_at = state.now_ms();
    let mut signed = 0;
    for row in rows.iter().take(MAX_SIGN_PER_CALL) {
        let payload = serde_json::to_value(TrustAttestPayload {
            subject_type: row.subject_type,
            subject_id: row.subject_id.clone(),
            action: row.action,
            category: None,
            service: None,
            reason: row.reason.clone(),
            expires_at: row.expires_at,
            subject_ids: Vec::new(),
        })?;
        let kp = state.node_kp.clone();
        let at = created_at;
        created_at += 1;
        let ev = tokio::task::spawn_blocking(move || {
            SignedEvent::build_and_sign(&kp, EventOrigin::Native, EventKind::TrustAttest, payload, at, bits)
        })
        .await??;
        let res = state.verify_and_ingest_batch(vec![ev], IngestSource::Local).await?;
        if res.accepted == 0 {
            anyhow::bail!("a statement was not stored: {}", res.errors.join("; "));
        }
        signed += 1;
    }
    Ok(signed)
}

/// `GET /api/node/risk` (with `local_api_token`): what this node's door counted (`[risk]`).
pub async fn get_node_risk(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    if let Err(err) = check_local_node_api_auth(&state, addr, &headers) {
        return err.into_response();
    }
    Json(serde_json::json!({
        "status": state.risk.status(state.now_ms()),
        "limits": state.risk.config(),
    }))
    .into_response()
}

#[derive(Debug, Default, Deserialize)]
pub struct FormatQuery {
    #[serde(default)]
    format: String,
}

/// `GET /api/node/suspicious` (with `local_api_token`): contributors most of whose newest
/// segments were voted out. `?format=csv`: as a table `POST /api/node/ban-list` reads.
pub async fn get_node_suspicious(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(q): Query<FormatQuery>,
) -> Response {
    if let Err(err) = check_local_node_api_auth(&state, addr, &headers) {
        return err.into_response();
    }
    let (trust, now_ms) = (state.db.current_trust(), state.now_ms());
    match state.db.reader.with_db(move |conn| suspects(conn, &trust, now_ms)).await {
        Ok(list) if q.format == "csv" => (
            [(axum::http::header::CONTENT_TYPE, "text/csv; charset=utf-8")],
            suspects_csv(&list),
        )
            .into_response(),
        Ok(list) => Json(serde_json::json!({ "suspicious": list })).into_response(),
        Err(e) => {
            error!("get_node_suspicious: {e:#}");
            (StatusCode::INTERNAL_SERVER_ERROR, "internal server error").into_response()
        }
    }
}

/// What a change of the list of anchor nodes would change in what counts: "more than half"
/// becomes another number, and what a removed anchor node said is no longer among it.
#[derive(Debug, Default, Serialize)]
pub struct ListImpact {
    pub anchors_now: usize,
    pub anchors_then: usize,
    /// How many anchor nodes have to say the same for a statement to count, now and then.
    pub needed_now: usize,
    pub needed_then: usize,
    /// Per kind of statement: what counts now and would not then (`lost`), and the other way
    /// round (`gained`). At most `MAX_IMPACT_SHOWN` of each are listed; the numbers are complete.
    pub kinds: Vec<ImpactKind>,
}

#[derive(Debug, Default, Serialize)]
pub struct ImpactKind {
    pub kind: &'static str,
    pub lost: usize,
    pub gained: usize,
    pub lost_shown: Vec<String>,
    pub gained_shown: Vec<String>,
}

const MAX_IMPACT_SHOWN: usize = 100;

/// Work out `ListImpact` for adding `add` and removing `remove`, from the records this node
/// holds. Nothing is signed or stored: the trust state is compiled a second time for the list
/// as it would be, and the two are compared.
pub fn list_impact<C: DbConn + ?Sized>(
    conn: &C,
    rules: &crate::trust::MembershipRules,
    now: &TrustSnapshot,
    add: &[String],
    remove: &[String],
    now_ms: u64,
) -> Result<ListImpact> {
    let mut council = (*now.council).clone();
    for k in remove {
        council.anchors.remove(k);
    }
    for k in add {
        council.anchors.insert(k.clone());
    }
    let then = TrustSnapshot::compile_network(rules, now_ms, council, |author| {
        let mut out = Vec::new();
        conn.query_each(
            "SELECT created_at, event_id, payload_json FROM events
             WHERE kind = 'trust.attest' AND author = ?1",
            sql_params![author],
            |r| {
                let raw: String = r.get(2)?;
                if let Ok(rule) = serde_json::from_str::<TrustAttestPayload>(&raw) {
                    out.push(Attestation {
                        created_at: r.get::<i64>(0)?.max(0) as u64,
                        event_id: r.get(1)?,
                        rule,
                    });
                }
                Ok(())
            },
        )?;
        Ok(out)
    })?;
    let locks = |s: &TrustSnapshot| -> BTreeSet<String> {
        s.locked_video_categories
            .iter()
            .filter(|(_, on)| **on)
            .map(|((svc, video, cat), _)| format!("{svc} {video} {cat}"))
            .collect()
    };
    let set = |s: &std::collections::HashSet<String>| -> BTreeSet<String> { s.iter().cloned().collect() };
    let units = |s: &TrustSnapshot| -> BTreeSet<String> {
        s.unit_of.iter().filter(|(k, a)| k != a).map(|(k, _)| k.clone()).collect()
    };
    let pairs: [(&'static str, BTreeSet<String>, BTreeSet<String>); 6] = [
        ("banned keys", set(&now.banned_pubkeys), set(&then.banned_pubkeys)),
        ("banned legacy users", set(&now.banned_legacy_users), set(&then.banned_legacy_users)),
        ("hidden segments", set(&now.hidden_segments), set(&then.hidden_segments)),
        ("locked categories", locks(now), locks(&then)),
        ("regular keys", set(&now.regular_pubkeys), set(&then.regular_pubkeys)),
        ("keys of units (bridges, bots)", units(now), units(&then)),
    ];
    let mut out = ListImpact {
        anchors_now: now.anchors.len(),
        anchors_then: then.anchors.len(),
        needed_now: now.anchors.len() / 2 + 1,
        needed_then: then.anchors.len() / 2 + 1,
        kinds: Vec::new(),
    };
    for (kind, a, b) in pairs {
        let lost: Vec<String> = a.difference(&b).cloned().collect();
        let gained: Vec<String> = b.difference(&a).cloned().collect();
        out.kinds.push(ImpactKind {
            kind,
            lost: lost.len(),
            gained: gained.len(),
            lost_shown: lost.into_iter().take(MAX_IMPACT_SHOWN).collect(),
            gained_shown: gained.into_iter().take(MAX_IMPACT_SHOWN).collect(),
        });
    }
    Ok(out)
}

#[derive(Debug, Default, Deserialize)]
pub struct ImpactBody {
    #[serde(default)]
    pub add: Vec<String>,
    #[serde(default)]
    pub remove: Vec<String>,
}

/// `POST /api/node/list-impact` (with `local_api_token`): what adding and removing these anchor
/// nodes would change in what counts (`ListImpact`). Signs and stores nothing.
pub async fn post_node_list_impact(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<ImpactBody>,
) -> Response {
    if let Err(err) = check_local_node_api_auth(&state, addr, &headers) {
        return err.into_response();
    }
    let clean = |v: Vec<String>| -> Vec<String> {
        v.into_iter().map(|k| k.trim().to_ascii_lowercase()).filter(|k| !k.is_empty()).collect()
    };
    let (add, remove) = (clean(body.add), clean(body.remove));
    let is_key = |k: &String| k.len() == 64 && k.bytes().all(|b| b.is_ascii_hexdigit());
    if (add.is_empty() && remove.is_empty()) || !add.iter().chain(&remove).all(is_key) {
        return (StatusCode::BAD_REQUEST, "add, remove: node key ids (64 hex characters), at least one")
            .into_response();
    }
    let trust = state.db.current_trust();
    if let Some(k) = remove.iter().find(|k| !trust.is_anchor(k)) {
        return (StatusCode::BAD_REQUEST, format!("{k} is not an anchor node")).into_response();
    }
    if let Some(k) = add.iter().find(|k| trust.is_anchor(k)) {
        return (StatusCode::BAD_REQUEST, format!("{k} is an anchor node already")).into_response();
    }
    let rules = state.db.membership.clone();
    let now_ms = state.now_ms();
    match state
        .db
        .reader
        .with_db(move |conn| list_impact(conn, &rules, &trust, &add, &remove, now_ms))
        .await
    {
        Ok(impact) => Json(serde_json::json!({ "impact": impact })).into_response(),
        Err(e) => {
            error!("post_node_list_impact: {e:#}");
            (StatusCode::INTERNAL_SERVER_ERROR, "internal server error").into_response()
        }
    }
}

#[derive(Debug, Default, Deserialize)]
pub struct SourcesQuery {
    #[serde(default)]
    peer: String,
    #[serde(default)]
    format: String,
}

/// `GET /api/node/sources` (with `local_api_token`): what unpinned peers brought, by this
/// node's own notes: per peer how many records of authors the node did not know, and of how
/// many authors. `?peer=<url>`: the authors of the records that peer brought;
/// `&format=csv`: as a table `POST /api/node/ban-list` reads.
pub async fn get_node_sources(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(q): Query<SourcesQuery>,
) -> Response {
    if let Err(err) = check_local_node_api_auth(&state, addr, &headers) {
        return err.into_response();
    }
    let trust = state.db.current_trust();
    let peer = q.peer.trim().trim_end_matches('/').to_string();
    if peer.is_empty() {
        let res = state.db.reader.with_db(|conn| crate::db::repo::event_sources_by_peer(conn)).await;
        return match res {
            Ok(rows) => {
                let peers: Vec<serde_json::Value> = rows
                    .into_iter()
                    .map(|(url, records, authors, last)| {
                        serde_json::json!({
                            "peer_url": url,
                            "records": records,
                            "authors": authors,
                            "last_ms": last,
                            "pinned": state.peers.is_pinned(&url),
                        })
                    })
                    .collect();
                Json(serde_json::json!({ "peers": peers })).into_response()
            }
            Err(e) => {
                error!("get_node_sources: {e:#}");
                (StatusCode::INTERNAL_SERVER_ERROR, "internal server error").into_response()
            }
        };
    }
    let peer_q = peer.clone();
    match state
        .db
        .reader
        .with_db(move |conn| crate::db::repo::event_source_authors(conn, &peer_q))
        .await
    {
        Ok(rows) if q.format == "csv" => {
            let mut out = String::from("subject_type,subject_id,action,reason,expires_days,records,banned\n");
            for (author, n) in &rows {
                out.push_str(&format!(
                    "pubkey,{author},ban,brought by {},,{n},{}\n",
                    peer.replace(',', " "),
                    trust.is_banned(author)
                ));
            }
            ([(axum::http::header::CONTENT_TYPE, "text/csv; charset=utf-8")], out).into_response()
        }
        Ok(rows) => {
            let authors: Vec<serde_json::Value> = rows
                .into_iter()
                .map(|(author, n)| {
                    serde_json::json!({ "author": author, "records": n, "banned": trust.is_banned(&author) })
                })
                .collect();
            Json(serde_json::json!({ "peer_url": peer, "authors": authors })).into_response()
        }
        Err(e) => {
            error!("get_node_sources: {e:#}");
            (StatusCode::INTERNAL_SERVER_ERROR, "internal server error").into_response()
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct ListBody {
    /// The table (see `parse_list`).
    pub csv: String,
    #[serde(default)]
    pub dry_run: bool,
    #[serde(default)]
    pub include_unknown: bool,
}

/// `POST /api/node/ban-list` (with `local_api_token`): sign a list of statements as this
/// anchor node. Answers what the list comes to; unless `dry_run`, signs up to
/// `MAX_SIGN_PER_CALL` of them and says how many are `left`: post the same list again for the
/// rest (what is signed already is not signed twice).
pub async fn post_node_ban_list(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<ListBody>,
) -> Response {
    if let Err(err) = check_local_node_api_auth(&state, addr, &headers) {
        return err.into_response();
    }
    let me = state.node_kp.pubkey_hex();
    let trust = state.db.current_trust();
    if !trust.is_anchor(&me) {
        return (StatusCode::FORBIDDEN, "this node is not an anchor node: its statements would not count")
            .into_response();
    }
    let now_ms = state.now_ms();
    let (rows, invalid) = parse_list(&body.csv, now_ms);
    if rows.len() + invalid.len() > MAX_LIST_ROWS {
        return (
            StatusCode::BAD_REQUEST,
            format!("at most {MAX_LIST_ROWS} rows at a time (the command splits a longer list)"),
        )
            .into_response();
    }
    let include_unknown = body.include_unknown;
    let plan = match state
        .db
        .reader
        .with_db(move |conn| plan_list(conn, &trust, &me, rows, invalid, include_unknown, now_ms))
        .await
    {
        Ok(p) => p,
        Err(e) => {
            error!("post_node_ban_list: {e:#}");
            return (StatusCode::INTERNAL_SERVER_ERROR, "internal server error").into_response();
        }
    };
    let signed = if body.dry_run {
        0
    } else {
        match sign_rows(&state, &plan.to_sign).await {
            Ok(n) => n,
            Err(e) => {
                error!("post_node_ban_list: {e:#}");
                return (StatusCode::INTERNAL_SERVER_ERROR, format!("signing failed: {e}")).into_response();
            }
        }
    };
    let left = if body.dry_run { plan.new } else { plan.new - signed };
    Json(serde_json::json!({ "dry_run": body.dry_run, "list": plan, "signed": signed, "left": left }))
        .into_response()
}

#[derive(Debug, Default, Deserialize)]
pub struct CosignBody {
    #[serde(default)]
    pub dry_run: bool,
}

/// `POST /api/node/cosign` (with `local_api_token`): the bans and hidings other anchor nodes
/// signed that are not in force yet and that this node said nothing about. Unless `dry_run`,
/// signs up to `MAX_SIGN_PER_CALL` of them; `left` says how many remain.
pub async fn post_node_cosign(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Option<Json<CosignBody>>,
) -> Response {
    if let Err(err) = check_local_node_api_auth(&state, addr, &headers) {
        return err.into_response();
    }
    let dry_run = body.map(|b| b.0.dry_run).unwrap_or(false);
    let me = state.node_kp.pubkey_hex();
    let trust = state.db.current_trust();
    if !trust.is_anchor(&me) {
        return (StatusCode::FORBIDDEN, "this node is not an anchor node: its statements would not count")
            .into_response();
    }
    let now_ms = state.now_ms();
    let pending = match state
        .db
        .reader
        .with_db(move |conn| pending_cosign(conn, &trust, &me, now_ms))
        .await
    {
        Ok(p) => p,
        Err(e) => {
            error!("post_node_cosign: {e:#}");
            return (StatusCode::INTERNAL_SERVER_ERROR, "internal server error").into_response();
        }
    };
    let rows: Vec<Row> = pending.iter().map(|(r, _)| r.clone()).collect();
    let signed = if dry_run {
        0
    } else {
        match sign_rows(&state, &rows).await {
            Ok(n) => n,
            Err(e) => {
                error!("post_node_cosign: {e:#}");
                return (StatusCode::INTERNAL_SERVER_ERROR, format!("signing failed: {e}")).into_response();
            }
        }
    };
    let shown: Vec<serde_json::Value> = pending
        .iter()
        .take(200)
        .map(|(r, by)| serde_json::json!({ "statement": r, "anchor_nodes_asking": by }))
        .collect();
    Json(serde_json::json!({
        "dry_run": dry_run,
        "pending": pending.len(),
        "shown": shown,
        "signed": signed,
        "left": pending.len() - signed,
    }))
    .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_800_000_000_000;

    #[test]
    fn a_list_is_read_line_by_line_and_says_what_is_wrong_with_a_line() {
        let key = "ab".repeat(32);
        let text = format!(
            "subject_type,subject_id,action,reason,expires_days,recent\n\
             pubkey,{},ban,spam,,50\n\
             legacy_user,bridge:0123456789abcdef01234567:{key},,,30,\n\
             segment,some-uuid,,bad segment,,\n\
             pubkey,{key},revoke,,,\n\
             pubkey,not-a-key,ban,,,\n\
             video,x,ban,,,\n\
             pubkey,{key2},hide,,,\n\
             pubkey,{key2},ban,,soon,\n\
             ,,,,,\n",
            key.to_ascii_uppercase(),
            key2 = "cd".repeat(32),
        );
        let (rows, bad) = parse_list(&text, NOW);
        assert_eq!(rows.len(), 3, "{bad:?}");
        assert_eq!(
            (rows[0].subject_type, rows[0].subject_id.as_str(), rows[0].action, rows[0].reason.as_str()),
            (TrustSubjectType::Pubkey, key.as_str(), TrustAction::Ban, "spam")
        );
        assert_eq!((rows[1].action, rows[1].expires_at), (TrustAction::Ban, Some(NOW + 30 * DAY_MS)));
        assert_eq!((rows[2].subject_type, rows[2].action), (TrustSubjectType::Segment, TrustAction::Hide));
        // The same key a second time, a key that is none, a type and an action that do not
        // exist, a number that is none; the empty line is passed over.
        assert_eq!(bad.len(), 5, "{bad:?}");
        assert!(bad[0].starts_with("line 5:") && bad[0].contains("twice"), "{bad:?}");
        assert!(bad[1].starts_with("line 6:"));
        assert!(bad[2].contains("subject_type 'video'"));
        assert!(bad[3].contains("action 'hide'"));
        assert!(bad[4].contains("expires_days 'soon'"));

        // What `suspicious --csv` writes is read as it is.
        let list = [Suspect {
            subject_type: "pubkey",
            subject_id: key.clone(),
            recent: 20,
            recent_bad: 12,
            standing: 1,
            first_seen_ms: NOW,
            banned: false,
        }];
        let (rows, bad) = parse_list(&suspects_csv(&list), NOW);
        assert!(bad.is_empty(), "{bad:?}");
        assert_eq!(rows.len(), 1);
        assert_eq!((rows[0].action, rows[0].subject_id.as_str()), (TrustAction::Ban, key.as_str()));
        assert!(rows[0].reason.starts_with("suspicious: 12 of the newest 20"));

        // No header, no list.
        assert!(parse_list("pubkey,abc\n", NOW).1[0].starts_with("header"));
    }
}
