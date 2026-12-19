//! The daily settlement of an anchor node (rule set 9): which keys are regular contributors.
//!
//! A key is regular while more than half of the anchor nodes say so (`trust.attest`, action
//! `regular`; docs/ANCHORS.md section 4.1). Nobody signs these statements by hand. Once a day
//! every anchor node looks at the records it holds and signs for the keys that qualify, and
//! takes its statement back for the keys that no longer do. Each anchor node judges by its own
//! records and its own clock; where they differ for a while, "more than half" decides.
//!
//! A key qualifies when
//! - it has at least `min_segments` segments of its own in service that this node received at
//!   least `min_age_days` ago (the day a record ARRIVED: the date a record carries is written
//!   by its author and can lie in the past);
//! - on no day of the last `hold_days` did this node receive more than `max_votes_per_day`
//!   votes signed by it, or more than `max_against_per_day` votes against segments (downvotes
//!   and votes for another category): a node's door holds its own users to such limits, but
//!   somebody who runs a node of their own is behind no door;
//! - it is not banned, and not a key that carries authority itself.
//!
//! The settlement is a function of the records and the clock: running it again changes nothing.
//! Only changes are signed, up to `MAX_ATTEST_SUBJECT_IDS + 1` keys in one record.

use crate::api::bsb::check_local_node_api_auth;
use crate::config::SettlementConfig;
use crate::db::backend::{DbConn, DbConnExt};
use crate::db::IngestSource;
use crate::protocol::{
    unix_ms_to_cst_date, EventKind, EventOrigin, SegmentVotePayload, SignedEvent, TrustAction,
    TrustAttestPayload, TrustSubjectType, VoteType, MAX_ATTEST_SUBJECT_IDS,
};
use crate::sql_params;
use crate::state::AppState;
use crate::trust::{Attestation, TrustSnapshot};
use anyhow::Result;
use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::time::Duration;
use tracing::{error, info, warn};

const DAY_MS: u64 = 86_400_000;
/// Most statements changed in one settlement (a brake, should the records ever be read wrong).
const MAX_CHANGES: usize = 5_000;

/// What one settlement would do, or did.
#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
pub struct Plan {
    /// Keys that qualify by this node's records.
    pub qualify: usize,
    /// Keys this node now calls regular for the first time.
    pub grant: Vec<String>,
    /// Keys for which this node takes its statement back.
    pub revoke: Vec<String>,
    /// Keys held back because of a day above the vote limits.
    pub held: Vec<String>,
    /// Why nothing was taken back, if taking back was refused.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refused: Option<String>,
    /// Why there was no settlement at all (not an anchor node, rule set 9 not in force).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub skipped: Option<String>,
    /// Records signed and stored (0 for a dry run).
    pub signed: usize,
}

/// Work out what this node's settlement changes. Reads only.
pub fn plan<C: DbConn + ?Sized>(
    conn: &C,
    trust: &TrustSnapshot,
    me: &str,
    genesis_keys: &[String],
    cfg: &SettlementConfig,
    now_ms: u64,
) -> Result<Plan> {
    // 1. Keys with enough segments of their own in service that arrived long enough ago.
    let before = now_ms.saturating_sub(cfg.min_age_days as u64 * DAY_MS) as i64;
    let mut candidates: BTreeSet<String> = BTreeSet::new();
    conn.query_each(
        "SELECT s.author, COUNT(*) FROM segments_view s
         JOIN events e ON e.event_id = s.segment_id
         WHERE s.origin != 'genesis' AND s.origin = 'native' AND s.has_genesis_base = 0
           AND s.hidden = 0 AND s.votes > -2 AND e.received_at <= ?1
         GROUP BY s.author HAVING COUNT(*) >= ?2",
        sql_params![before, cfg.min_segments.max(1) as i64],
        |r| {
            candidates.insert(r.get::<String>(0)?);
            Ok(())
        },
    )?;

    // 2. What this node says now.
    let mut mine_list: Vec<Attestation> = Vec::new();
    conn.query_each(
        "SELECT created_at, event_id, payload_json FROM events
         WHERE kind = 'trust.attest' AND author = ?1",
        sql_params![me],
        |r| {
            let raw: String = r.get(2)?;
            if let Ok(rule) = serde_json::from_str::<TrustAttestPayload>(&raw) {
                mine_list.push(Attestation {
                    created_at: r.get::<i64>(0)?.max(0) as u64,
                    event_id: r.get(1)?,
                    rule,
                });
            }
            Ok(())
        },
    )?;
    let mine = crate::trust::regular_subjects(mine_list.clone(), now_ms);
    // A key this node banned itself is not one it calls regular, whether or not the ban is in
    // force yet: signing for it again would put this node's own ban out of its newest word.
    let my_bans: BTreeSet<String> = crate::trust::author_says(mine_list, now_ms, true)
        .pubkey
        .into_iter()
        .filter(|(_, action)| *action == TrustAction::Ban)
        .map(|(key, _)| key)
        .collect();

    // 3. A day above the limits, for the keys it matters for.
    let since = now_ms.saturating_sub(cfg.hold_days as u64 * DAY_MS) as i64;
    let mut held: Vec<String> = Vec::new();
    for key in candidates.union(&mine) {
        let mut days: BTreeMap<String, (u32, u32)> = BTreeMap::new();
        conn.query_each(
            "SELECT received_at, payload_json FROM events
             WHERE author = ?1 AND kind = 'segment.vote' AND received_at >= ?2",
            sql_params![key.as_str(), since],
            |r| {
                let at = r.get::<i64>(0)?.max(0) as u64;
                let raw: String = r.get(1)?;
                let day = days.entry(unix_ms_to_cst_date(at)).or_insert((0, 0));
                day.0 += 1;
                if let Ok(p) = serde_json::from_str::<SegmentVotePayload>(&raw) {
                    if matches!(p.vote_type, VoteType::Down | VoteType::Category) {
                        day.1 += 1;
                    }
                }
                Ok(())
            },
        )?;
        if days
            .values()
            .any(|(all, against)| *all > cfg.max_votes_per_day || *against > cfg.max_against_per_day)
        {
            held.push(key.clone());
        }
    }
    let held_set: BTreeSet<&String> = held.iter().collect();

    // 4. Who qualifies, and what changes.
    let qualify: BTreeSet<&String> = candidates
        .iter()
        .filter(|k| {
            !held_set.contains(k)
                && !my_bans.contains(*k)
                && !trust.is_banned(k)
                && !trust.is_trusted(k)
                && !genesis_keys.contains(*k)
        })
        .collect();
    let mut out = Plan {
        qualify: qualify.len(),
        grant: qualify.iter().filter(|k| !mine.contains(**k)).map(|k| (*k).clone()).collect(),
        revoke: mine.iter().filter(|k| !qualify.contains(k)).cloned().collect(),
        held,
        ..Plan::default()
    };
    out.grant.truncate(MAX_CHANGES);
    // Taking back most of what this node said at once is what a node with half its records
    // missing would do (a database that is still being filled). It is refused; an operator who
    // means it revokes by hand.
    if mine.len() >= 20 && out.revoke.len() * 2 > mine.len() {
        out.refused = Some(format!(
            "this settlement would take back {} of this node's {} statements: refused, the records of this node may be incomplete",
            out.revoke.len(),
            mine.len()
        ));
        out.revoke.clear();
    }
    out.revoke.truncate(MAX_CHANGES);
    Ok(out)
}

/// One settlement of this node. `dry_run`: work it out, sign nothing.
pub async fn run(state: &AppState, dry_run: bool) -> Result<Plan> {
    let me = state.node_kp.pubkey_hex();
    let trust = state.db.current_trust();
    if !trust.is_anchor(&me) {
        return Ok(Plan { skipped: Some("this node is not an anchor node".into()), ..Plan::default() });
    }
    if !trust.rules9() {
        return Ok(Plan { skipped: Some("rule set 9 is not in force".into()), ..Plan::default() });
    }
    let cfg = state.config.settlement.clone();
    let now_ms = state.now_ms();
    let (me_q, trust_q) = (me.clone(), trust.clone());
    let genesis_keys = state.db.network.genesis_keys.clone();
    let mut plan = state
        .db
        .reader
        .with_db(move |conn| plan(conn, &trust_q, &me_q, &genesis_keys, &cfg, now_ms))
        .await?;
    if dry_run {
        return Ok(plan);
    }

    let bits = state.base_pow_bits(EventKind::TrustAttest);
    let mut created_at = now_ms;
    for (keys, action) in [(&plan.grant, TrustAction::Regular), (&plan.revoke, TrustAction::Revoke)] {
        for chunk in keys.chunks(MAX_ATTEST_SUBJECT_IDS + 1) {
            let payload = serde_json::to_value(TrustAttestPayload {
                subject_type: TrustSubjectType::Pubkey,
                subject_id: chunk[0].clone(),
                action,
                category: None,
                service: None,
                reason: "settlement".into(),
                expires_at: None,
                subject_ids: chunk[1..].to_vec(),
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
                anyhow::bail!("settlement record was not stored: {}", res.errors.join("; "));
            }
            plan.signed += 1;
        }
    }
    Ok(plan)
}

/// The settlement loop of a running node: once a day, after `hour_cst` (Asia/Shanghai), and
/// soon after rule set 9 comes into force. A node that just started waits first, so that it
/// does not judge by records it has not caught up on.
pub fn spawn(state: AppState) {
    if !state.config.settlement.enabled {
        return;
    }
    tokio::spawn(async move {
        let mut done_for_day = String::new();
        let mut ticker = tokio::time::interval(Duration::from_secs(600));
        loop {
            ticker.tick().await;
            let cfg = &state.config.settlement;
            if state.started_at.elapsed().as_secs() < cfg.min_uptime_secs {
                continue;
            }
            let now_ms = state.now_ms();
            let today = unix_ms_to_cst_date(now_ms);
            let hour_cst = ((now_ms / 3_600_000) + 8) % 24;
            if today == done_for_day || hour_cst < cfg.hour_cst as u64 {
                continue;
            }
            match run(&state, false).await {
                Ok(p) if p.skipped.is_some() => {}
                Ok(p) => {
                    done_for_day = today;
                    if let Some(why) = &p.refused {
                        error!("Settlement: {why}");
                    }
                    if p.signed > 0 || !p.held.is_empty() {
                        info!(
                            "Settlement: {} key(s) qualify as regular; {} newly signed for, {} taken back, {} held back for a day above the vote limits ({} record(s))",
                            p.qualify,
                            p.grant.len(),
                            p.revoke.len(),
                            p.held.len(),
                            p.signed
                        );
                    }
                }
                Err(e) => warn!("Settlement failed (will be tried again): {e:#}"),
            }
        }
    });
}

#[derive(Debug, Default, Deserialize)]
pub struct SettleBody {
    #[serde(default)]
    pub dry_run: bool,
}

/// `POST /api/node/settle` (with `local_api_token`): run this node's settlement now, or with
/// `{"dry_run": true}` only say what it would change.
pub async fn post_node_settle(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Option<Json<SettleBody>>,
) -> Response {
    if let Err(err) = check_local_node_api_auth(&state, addr, &headers) {
        return err.into_response();
    }
    let dry_run = body.map(|b| b.0.dry_run).unwrap_or(false);
    match run(&state, dry_run).await {
        Ok(plan) => Json(serde_json::json!({ "dry_run": dry_run, "settlement": plan })).into_response(),
        Err(e) => {
            error!("post_node_settle: {e:#}");
            (StatusCode::INTERNAL_SERVER_ERROR, "settlement failed").into_response()
        }
    }
}
