use crate::council::{ChainState, CouncilEvent, CouncilRules};
use crate::crypto::{base64url_encode, parse_hex_32, video_id_sha256_hex, SIG_B64_LEN_S1};
use crate::db::backend::{DbConn, DbConnExt, DbRow, SqlDialect, SqlParam};
use crate::db::traits::RecentEventRow;
use crate::db::{IngestOutcome, IngestSource};
use crate::protocol::{
    event_bucket4, CidMigratePayload, CouncilAppointPayload, CouncilProposePayload,
    CouncilVotePayload, EventKind, EventOrigin, ParsedPayload, ScopedReconcileIndex,
    SegmentSubmitPayload, SegmentVotePayload, SignedEvent, TrustAttestPayload, VoteType,
};
use crate::sql_params;
use crate::trust::{Attestation, AuthorStanding, MembershipRules, TrustDiff, TrustSnapshot};
use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

#[derive(Debug, Clone, Serialize)]
pub struct BsbSegmentDto {
    pub cid: String,
    pub category: String,
    #[serde(rename = "actionType")]
    pub action_type: String,
    pub segment: [f64; 2],
    #[serde(rename = "UUID")]
    pub uuid: String,
    #[serde(rename = "videoDuration")]
    pub video_duration: f64,
    pub locked: i64,
    pub votes: i64,
    pub description: String,
}

#[derive(Debug, Clone)]
pub struct ViewSegmentRow {
    pub segment_id: String,
    pub video_id: String,
    pub cid: String,
    #[allow(dead_code)]
    pub hash_full: String,
    pub start_ms: i64,
    pub end_ms: i64,
    pub video_duration_ms: i64,
    pub category: String,
    pub action_type: String,
    pub description: String,
    pub votes: i64,
    pub vote_score: f64,
    pub locked: i64,
    pub has_genesis_base: i64,
    pub time_submitted_ms: i64,
}

impl ViewSegmentRow {
    pub fn to_dto(&self) -> BsbSegmentDto {
        BsbSegmentDto {
            cid: self.cid.clone(),
            category: self.category.clone(),
            action_type: self.action_type.clone(),
            segment: [self.start_ms as f64 / 1000.0, self.end_ms as f64 / 1000.0],
            uuid: self.segment_id.clone(),
            video_duration: self.video_duration_ms as f64 / 1000.0,
            locked: self.locked,
            votes: self.votes,
            description: self.description.clone(),
        }
    }
}

/// The vote-weighting part of the network definition. Together with the genesis data, the stored
/// events and the trust snapshot (itself computed from the network definition and stored events)
/// this is everything materialization depends on, so every node of a network gets the same result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MaterializeParams {
    /// Weight of one legacy user's vote behind a bridge no anchor node answers for (milli-votes).
    pub bridge_weight_milli: i64,
    /// Cap on the combined net effect of all voters outside the anchor nodes' units on one segment (milli-votes).
    pub crowd_cap_milli: i64,
}

impl MaterializeParams {
    pub fn from_network(net: &crate::network::NetworkParams) -> Self {
        Self {
            bridge_weight_milli: net.bridge_crowd_vote_milli as i64,
            crowd_cap_milli: net.crowd_cap_milli as i64,
        }
    }

    /// The default rules, for offline tools that have no config file (genesis import).
    pub fn offline_defaults() -> Self {
        Self::from_network(&crate::network::NetworkParams::offline_defaults("none"))
    }
}

/// Every stored `council.appoint` record signed by one of the given keys.
pub fn load_council_records<'a, C, I>(conn: &C, authors: I) -> Result<Vec<CouncilEvent>>
where
    C: DbConn + ?Sized,
    I: IntoIterator<Item = &'a String>,
{
    let mut out = Vec::new();
    for key in authors {
        conn.query_each(
            "SELECT event_id, payload_json FROM events WHERE kind = 'council.appoint' AND author = ?1",
            sql_params![key],
            |r| {
                let raw: String = r.get(1)?;
                if let Ok(p) = serde_json::from_str::<CouncilAppointPayload>(&raw) {
                    if p.seq == 0 && p.epoch >= 1 {
                        out.push(CouncilEvent::Appoint {
                            event_id: r.get(0)?,
                            author: key.clone(),
                            network: p.network,
                            epoch: p.epoch,
                            sub_epoch: p.sub_epoch,
                            anchors: p.anchors,
                            rules_version: p.rules_version,
                            delegate_keys: p.delegate_keys,
                            delegates_required: p.delegates_required,
                        });
                    }
                }
                Ok(())
            },
        )?;
    }
    Ok(out)
}

/// Every stored council record (`council.appoint`, `council.propose`, `council.vote`), whoever
/// signed it (offline tools only: a running node reads only the records of keys that can matter).
pub fn load_all_council_records<C: DbConn + ?Sized>(conn: &C) -> Result<Vec<CouncilEvent>> {
    let mut out = Vec::new();
    conn.query_each(
        "SELECT event_id, kind, author, created_at, payload_json FROM events
         WHERE kind IN ('council.appoint', 'council.propose', 'council.vote')",
        sql_params![],
        |r| {
            let event_id: String = r.get(0)?;
            let kind: String = r.get(1)?;
            let author: String = r.get(2)?;
            let created_at = r.get::<i64>(3)?.max(0) as u64;
            let raw: String = r.get(4)?;
            match kind.as_str() {
                "council.appoint" => {
                    if let Ok(p) = serde_json::from_str::<CouncilAppointPayload>(&raw) {
                        if p.seq == 0 && p.epoch >= 1 {
                            out.push(CouncilEvent::Appoint {
                                event_id,
                                author,
                                network: p.network,
                                epoch: p.epoch,
                                sub_epoch: p.sub_epoch,
                                anchors: p.anchors,
                                rules_version: p.rules_version,
                                delegate_keys: p.delegate_keys,
                                delegates_required: p.delegates_required,
                            });
                        }
                    }
                }
                "council.propose" => {
                    if let Ok(p) = serde_json::from_str::<CouncilProposePayload>(&raw) {
                        out.push(CouncilEvent::Propose {
                            resolution_id: event_id,
                            proposer: author,
                            created_at,
                            network: p.network,
                            epoch: p.epoch,
                            sub_epoch: p.sub_epoch,
                            add: p.add,
                            remove: p.remove,
                            rules_version: p.rules_version,
                            reason: p.reason,
                            voting_secs: p.voting_secs,
                        });
                    }
                }
                "council.vote" => {
                    if let Ok(p) = serde_json::from_str::<CouncilVotePayload>(&raw) {
                        out.push(CouncilEvent::Vote {
                            event_id,
                            voter: author,
                            created_at,
                            network: p.network,
                            resolution_id: p.resolution_id,
                            choice: p.choice,
                            rev: p.rev,
                            reason: p.reason,
                        });
                    }
                }
                _ => {}
            }
            Ok(())
        },
    )?;
    Ok(out)
}

/// The indexed SQLite SQL statements [`load_council_wanted`] runs (also verified by query-plan tests).
pub fn council_statements() -> [(&'static str, String); 3] {
    council_statements_for_dialect(SqlDialect::Sqlite)
}

/// Dialect-aware indexed SQL statements for [`load_council_wanted`].
pub fn council_statements_for_dialect(dialect: SqlDialect) -> [(&'static str, String); 3] {
    match dialect {
        SqlDialect::Sqlite => {
            const NET: &str = "json_extract(payload_json, '$.network')";
            const EPOCH: &str = "json_extract(payload_json, '$.epoch')";
            [
                (
                    "genesis appointments",
                    "SELECT event_id, created_at, payload_json FROM events INDEXED BY idx_ev_council
                     WHERE kind IN ('council.appoint', 'council.propose') AND kind = 'council.appoint' AND author = ?1"
                        .to_string(),
                ),
                (
                    "epoch resolutions",
                    format!(
                        "SELECT event_id, created_at, payload_json FROM events INDEXED BY idx_ev_council
                         WHERE kind IN ('council.appoint', 'council.propose') AND kind = 'council.propose' AND author = ?1 AND {NET} = ?2 AND {EPOCH} = ?3 AND created_at >= ?4"
                    ),
                ),
                (
                    "resolution votes",
                    "SELECT event_id, created_at, payload_json FROM events INDEXED BY idx_ev_target_author
                     WHERE target_uuid = ?1 AND author = ?2 AND kind = 'council.vote'"
                        .to_string(),
                ),
            ]
        }
        SqlDialect::Postgres => {
            const NET: &str = "(payload_json::jsonb ->> 'network')";
            const EPOCH: &str = "((payload_json::jsonb ->> 'epoch')::bigint)";
            [
                (
                    "genesis appointments",
                    "SELECT event_id, created_at, payload_json FROM events
                     WHERE kind IN ('council.appoint', 'council.propose') AND kind = 'council.appoint' AND author = ?1"
                        .to_string(),
                ),
                (
                    "epoch resolutions",
                    format!(
                        "SELECT event_id, created_at, payload_json FROM events
                         WHERE kind IN ('council.appoint', 'council.propose') AND kind = 'council.propose' AND author = ?1 AND {NET} = ?2 AND {EPOCH} = ?3 AND created_at >= ?4"
                    ),
                ),
                (
                    "resolution votes",
                    "SELECT event_id, created_at, payload_json FROM events
                     WHERE target_uuid = ?1 AND author = ?2 AND kind = 'council.vote'"
                        .to_string(),
                ),
            ]
        }
    }
}

/// Load the exact governance records requested by [`crate::council::Wanted`], going strictly
/// through `idx_ev_council`, the `event_id` unique index, and `idx_ev_target_author`.
pub fn load_council_wanted<C: DbConn + ?Sized>(
    conn: &C,
    w: &crate::council::Wanted,
) -> Result<Vec<CouncilEvent>> {
    let mut out = Vec::new();
    let [(_, genesis_sql), (_, propose_sql), (_, vote_sql)] =
        council_statements_for_dialect(conn.dialect());

    // 1a. Parent/root genesis appointments (`seq == 0`, `epoch >= 1`, `sub_epoch == 0`).
    for key in &w.genesis_keys {
        conn.query_each(&genesis_sql, sql_params![key], |r| {
            let raw: String = r.get(2)?;
            if let Ok(p) = serde_json::from_str::<CouncilAppointPayload>(&raw) {
                if p.seq == 0 && p.epoch >= 1 {
                    out.push(CouncilEvent::Appoint {
                        event_id: r.get(0)?,
                        author: key.clone(),
                        network: p.network,
                        epoch: p.epoch,
                        sub_epoch: p.sub_epoch,
                        anchors: p.anchors,
                        rules_version: p.rules_version,
                        delegate_keys: p.delegate_keys,
                        delegates_required: p.delegates_required,
                    });
                }
            }
            Ok(())
        })?;
    }

    // 1b. Two-phase child/delegate appointment discovery: load appointments authored by the
    //     `delegate_keys` authorized by the winning root appointment (handles out-of-order sync
    //     where a child record arrived before its parent delegation certificate).
    let active_delegates = crate::council::active_delegate_keys_from_root_records(
        &w.network_id,
        &w.genesis_keys,
        w.genesis_required,
        &out,
    );
    for dkey in &active_delegates {
        if w.genesis_keys.iter().any(|gk| gk == dkey) {
            continue;
        }
        conn.query_each(&genesis_sql, sql_params![dkey], |r| {
            let raw: String = r.get(2)?;
            if let Ok(p) = serde_json::from_str::<CouncilAppointPayload>(&raw) {
                if p.seq == 0 && p.epoch >= 1 {
                    out.push(CouncilEvent::Appoint {
                        event_id: r.get(0)?,
                        author: dkey.clone(),
                        network: p.network,
                        epoch: p.epoch,
                        sub_epoch: p.sub_epoch,
                        anchors: p.anchors,
                        rules_version: p.rules_version,
                        delegate_keys: p.delegate_keys,
                        delegates_required: p.delegates_required,
                    });
                }
            }
            Ok(())
        })?;
    }

    // 2. Active-window `council.propose` records authored by epoch members.
    let mut loaded_rids: BTreeSet<String> = BTreeSet::new();
    if !w.network_id.is_empty() && !w.members.is_empty() {
        for key in &w.members {
            conn.query_each(
                &propose_sql,
                sql_params![key, &w.network_id, w.epoch as i64, w.min_created_at_ms as i64],
                |r| {
                    let event_id: String = r.get(0)?;
                    let created_at = r.get::<i64>(1)?.max(0) as u64;
                    let raw: String = r.get(2)?;
                    if let Ok(p) = serde_json::from_str::<CouncilProposePayload>(&raw) {
                        if loaded_rids.insert(event_id.clone()) {
                            out.push(CouncilEvent::Propose {
                                resolution_id: event_id,
                                proposer: key.clone(),
                                created_at,
                                network: p.network,
                                epoch: p.epoch,
                                sub_epoch: p.sub_epoch,
                                add: p.add,
                                remove: p.remove,
                                rules_version: p.rules_version,
                                reason: p.reason,
                                voting_secs: p.voting_secs,
                            });
                        }
                    }
                    Ok(())
                },
            )?;
        }
    }

    // 3. Pinned resolution IDs (pending / unfinalized / peer-reported / alarm recheck) via unique index.
    for rid in &w.pinned_resolutions {
        if loaded_rids.contains(rid) {
            continue;
        }
        if let Some(r) = conn.query_opt(
            "SELECT event_id, author, created_at, payload_json FROM events
             WHERE event_id = ?1 AND kind = 'council.propose'",
            sql_params![rid],
            |r| {
                Ok((
                    r.get::<String>(0)?,
                    r.get::<String>(1)?,
                    r.get::<i64>(2)?.max(0) as u64,
                    r.get::<String>(3)?,
                ))
            },
        )? {
            if let Ok(p) = serde_json::from_str::<CouncilProposePayload>(&r.3) {
                if loaded_rids.insert(r.0.clone()) {
                    out.push(CouncilEvent::Propose {
                        resolution_id: r.0,
                        proposer: r.1,
                        created_at: r.2,
                        network: p.network,
                        epoch: p.epoch,
                        sub_epoch: p.sub_epoch,
                        add: p.add,
                        remove: p.remove,
                        rules_version: p.rules_version,
                        reason: p.reason,
                        voting_secs: p.voting_secs,
                    });
                }
            }
        }
    }

    // 4. Explicit `council.vote` ballots for every loaded resolution authored by epoch members.
    if !loaded_rids.is_empty() && !w.members.is_empty() {
        for rid in &loaded_rids {
            for voter in &w.members {
                conn.query_each(&vote_sql, sql_params![rid, voter], |r| {
                    let event_id: String = r.get(0)?;
                    let created_at = r.get::<i64>(1)?.max(0) as u64;
                    let raw: String = r.get(2)?;
                    if let Ok(p) = serde_json::from_str::<CouncilVotePayload>(&raw) {
                        out.push(CouncilEvent::Vote {
                            event_id,
                            voter: voter.clone(),
                            created_at,
                            network: p.network,
                            resolution_id: p.resolution_id,
                            choice: p.choice,
                            rev: p.rev,
                            reason: p.reason,
                        });
                    }
                    Ok(())
                })?;
            }
        }
    }

    Ok(out)
}

/// Load the complete epoch governance history (all proposals & member votes in `chain.epoch`)
/// for `/fed/v1/council?detail=1`, `bsb-mesh council list / show / stats`, and `/dashboard`.
pub fn load_council_history<C: DbConn + ?Sized>(
    conn: &C,
    rules: &CouncilRules,
    chain: &ChainState,
) -> Result<Vec<CouncilEvent>> {
    let mut pinned: BTreeSet<String> = chain.decided.iter().map(|s| s.resolution_id.clone()).collect();
    pinned.extend(chain.pending.keys().cloned());
    let w = crate::council::Wanted {
        network_id: rules.network_id.clone(),
        genesis_keys: rules.genesis_keys.clone(),
        genesis_required: rules.required.max(1),
        epoch: chain.epoch,
        sub_epoch: chain.sub_epoch,
        members: chain.member_keys(),
        min_created_at_ms: 0,
        pinned_resolutions: pinned,
    };
    load_council_wanted(conn, &w)
}

/// Compile the network-wide trust snapshot: the anchor nodes in force on this node
/// (docs/ANCHORS.md; this also brings the node's chain up to date with the records and the
/// clock) and what they have decided.
pub fn compile_trust<C: DbConn + ?Sized>(
    conn: &C,
    rules: &MembershipRules,
    now_ms: u64,
) -> Result<TrustSnapshot> {
    let council = rules
        .chain
        .advance(&rules.council, now_ms, |wanted| load_council_wanted(conn, wanted))?;
    TrustSnapshot::compile_network(rules, now_ms, council, |author| {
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
    })
}

/// The newest attestation `author` made about the public key `subject`: `(created_at, action)`.
pub fn latest_pubkey_attestation<C: DbConn + ?Sized>(
    conn: &C,
    author: &str,
    subject: &str,
) -> Result<Option<(u64, crate::protocol::TrustAction)>> {
    let mut best: Option<(u64, String, crate::protocol::TrustAction)> = None;
    conn.query_each(
        "SELECT created_at, event_id, payload_json FROM events
         WHERE kind = 'trust.attest' AND author = ?1",
        sql_params![author],
        |r| {
            let raw: String = r.get(2)?;
            let Ok(p) = serde_json::from_str::<TrustAttestPayload>(&raw) else {
                return Ok(());
            };
            if p.subject_type != crate::protocol::TrustSubjectType::Pubkey
                || !p.subject_id.eq_ignore_ascii_case(subject)
            {
                return Ok(());
            }
            let at = r.get::<i64>(0)?.max(0) as u64;
            let id: String = r.get(1)?;
            if best.as_ref().map(|(bat, bid, _)| (at, &id) > (*bat, bid)).unwrap_or(true) {
                best = Some((at, id, p.action));
            }
            Ok(())
        },
    )?;
    Ok(best.map(|(at, _, action)| (at, action)))
}

fn legacy_hash_of(parsed: &ParsedPayload, origin: EventOrigin) -> Option<&str> {
    if origin != EventOrigin::Bridge {
        return None;
    }
    match parsed {
        ParsedPayload::SegmentSubmit(p) => p.legacy_user_hash.as_deref(),
        ParsedPayload::SegmentVote(p) => p.legacy_user_hash.as_deref(),
        _ => None,
    }
}

/// What a vote has to hang on to be kept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VoteParent {
    /// The segment voted on, on the site the vote names.
    Segment { segment_id: String, scope: &'static str },
    /// The council resolution voted on.
    Resolution { resolution_id: String },
}

impl VoteParent {
    /// `None` for anything that is not a vote.
    pub fn of(parsed: &ParsedPayload, scope: &'static str) -> Option<Self> {
        match parsed {
            ParsedPayload::SegmentVote(v) => {
                Some(VoteParent::Segment { segment_id: v.target_uuid.clone(), scope })
            }
            ParsedPayload::CouncilVote(v) => {
                Some(VoteParent::Resolution { resolution_id: v.resolution_id.clone() })
            }
            _ => None,
        }
    }

    pub fn id(&self) -> &str {
        match self {
            VoteParent::Segment { segment_id, .. } => segment_id,
            VoteParent::Resolution { resolution_id } => resolution_id,
        }
    }
}

/// Is the record a vote hangs on actually STORED (and, for a segment, on the same site)?
///
/// Only the tables are asked, never what else came in the same batch: a parent that travelled
/// along may itself be refused (proof-of-work, signature, quota, clock), and a vote kept without
/// it would be a record no other node can make sense of. Inside a write transaction this sees the
/// rows that transaction has already inserted.
pub fn vote_parent_is_stored<C: DbConn + ?Sized>(conn: &C, parent: &VoteParent) -> Result<bool> {
    match parent {
        VoteParent::Segment { segment_id, scope } => {
            let submitted: Option<(String, String)> = conn.query_opt(
                "SELECT kind, scope FROM events WHERE event_id = ?1",
                sql_params![segment_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?;
            if let Some((kind, ev_scope)) = submitted {
                return Ok(kind == EventKind::SegmentSubmit.as_str() && ev_scope == *scope);
            }
            // Genesis segments exist only in the view.
            let service: Option<String> = conn.query_opt(
                "SELECT service FROM segments_view WHERE segment_id = ?1",
                sql_params![segment_id],
                |r| r.get(0),
            )?;
            Ok(service.is_some_and(|s| service_matches(&s, scope)))
        }
        VoteParent::Resolution { resolution_id } => {
            let kind: Option<String> = conn.query_opt(
                "SELECT kind FROM events WHERE event_id = ?1",
                sql_params![resolution_id],
                |r| r.get(0),
            )?;
            Ok(kind.as_deref() == Some(EventKind::CouncilPropose.as_str()))
        }
    }
}

/// The video of a segment, for `events.video_id` of the votes and attestations on it: the console's
/// list of recent events links them to their video (the event itself names only the segment). For a
/// vote the same rows were read moments before to check its parent, and the segment is read again
/// anyway when it is recomputed, so this adds no disk reads to speak of (a lookup when the list is
/// shown instead would cost about 1.8 s on a cold hard disk for 40 events, measured). `None` when
/// the segment is not here (yet). `events.video_id` never leaves the node, and only
/// `segment.cid_migrate` rows are looked up by it.
fn segment_video_id<C: DbConn + ?Sized>(conn: &C, segment_id: &str) -> Result<Option<String>> {
    let submitted: Option<Option<String>> = conn.query_opt(
        "SELECT video_id FROM events WHERE event_id = ?1 AND kind = 'segment.submit'",
        sql_params![segment_id],
        |r| r.get(0),
    )?;
    if let Some(video) = submitted {
        return Ok(video);
    }
    conn.query_opt("SELECT video_id FROM segments_view WHERE segment_id = ?1", sql_params![segment_id], |r| r.get(0))
}

/// Insert a batch of pre-verified events inside a single transaction, update the 65,536-bucket XOR
/// index, and incrementally rematerialize all touched segments.
///
/// Daily per-author quotas are a LOCAL admission policy: they are enforced only for
/// `IngestSource::DirectPost`, atomically against the unforgeable local `received_at`. Events pulled
/// from a peer are never quota-checked, because "how many of this author's events did *I* receive
/// in the last 24 hours" differs on every node and would make honest nodes reject each other's
/// history.
#[allow(clippy::too_many_arguments)]
pub fn ingest_batch_tx<C: DbConn + ?Sized>(
    conn: &C,
    events: &[(SignedEvent, u8, Vec<u8>)],
    source: IngestSource,
    reconcile_index: &Arc<RwLock<ScopedReconcileIndex>>,
    trust_snapshot: &Arc<RwLock<TrustSnapshot>>,
    known_event_ids: &Arc<RwLock<crate::db::EventIdCache>>,
    known_segment_ids: &Arc<RwLock<crate::db::SegmentIdSet>>,
    known_keys: &Arc<RwLock<crate::db::KeyCache>>,
    latest_seq: &Arc<AtomicU64>,
    node_pubkey: &str,
    rules: &MembershipRules,
    mat: &MaterializeParams,
    max_daily_submits: u32,
    max_daily_votes: u32,
    quota_exempt: &[String],
    now_ms: u64,
    prefix_bitmaps: Option<&crate::db::ServicePrefixBitmaps>,
) -> Result<IngestOutcome> {
    let since_24h = now_ms.saturating_sub(86_400_000) as i64;
    let initial_trust = trust_snapshot.read().unwrap().clone();
    let initial_seq = latest_seq.load(Ordering::Relaxed);

    let (
        inserted,
        duplicates,
        quota_rejected,
        quota_errors,
        parentless_errors,
        new_event_ids,
        new_event_scopes,
        new_segment_ids,
        new_keys,
        max_seq,
        trust_changed,
        trust_snap,
        trust_diff,
        view_was_in_line,
        touched_prefixes,
    ) = conn.with_tx(|tx| {
        let mut inserted = 0usize;
        let mut duplicates = 0usize;
        let mut quota_rejected = 0usize;
        let mut quota_errors = Vec::new();
        let mut parentless_errors: Vec<String> = Vec::new();
        let mut new_event_ids = Vec::new();
        let mut new_event_scopes: Vec<(String, &'static str)> = Vec::new();
        let mut new_segment_ids = Vec::new();
        let mut new_keys: Vec<(String, u8, Vec<u8>)> = Vec::new();
        let mut dirty_segments: HashSet<String> = HashSet::new();
        let mut dirty_cid_migrations: Vec<(String, CidMigratePayload)> = Vec::new();
        let mut trust_changed = false;
        let mut max_seq = initial_seq;
        let mut trust_snap = initial_trust.clone();
        let mut daily_counts_cache: HashMap<(String, &'static str), u32> = HashMap::new();

        for (ev, suite, pk_bytes) in events {
            let parsed = ev.parse_and_validate_payload()?;
            let scope = SignedEvent::logical_scope_from_parsed(&parsed);

            // What comes in through this node's own door is judged here, against what has really
            // been written: earlier checks only know what the batch claims to contain. (Records
            // pulled from peers have been through `AppState::ingest_pulled`, which asks the same
            // question after the parents were stored.)
            if source != IngestSource::PeerPull {
                if let Some(parent) = VoteParent::of(&parsed, scope) {
                    if !vote_parent_is_stored(tx, &parent)? {
                        parentless_errors.push(format!(
                            "{}: vote target '{}' does not exist here (or not on this site)",
                            ev.event_id,
                            parent.id()
                        ));
                        continue;
                    }
                }
            }

            // (Appointments, resolutions and ballots are outside every quota of a door.)
            let quota_key = if source == IngestSource::DirectPost
                && !trust_snap.is_trusted(&ev.author)
                && ev.author != node_pubkey
                && !quota_exempt.contains(&ev.author)
                && !matches!(
                    ev.kind,
                    EventKind::CouncilAppoint | EventKind::CouncilPropose | EventKind::CouncilVote
                )
            {
                let limit = match ev.kind {
                    EventKind::SegmentVote => max_daily_votes,
                    _ => max_daily_submits,
                };
                if limit > 0 {
                    let key = (ev.author.clone(), ev.kind.as_str());
                    let cur = if let Some(&c) = daily_counts_cache.get(&key) {
                        c
                    } else {
                        let c: i64 = tx.query_row(
                            "SELECT COUNT(*) FROM events WHERE author = ?1 AND kind = ?2 AND received_at >= ?3",
                            sql_params![ev.author, ev.kind.as_str(), since_24h],
                            |r| r.get(0),
                        )?;
                        let c_u32 = c.clamp(0, u32::MAX as i64) as u32;
                        daily_counts_cache.insert(key.clone(), c_u32);
                        c_u32
                    };
                    if cur >= limit {
                        quota_rejected += 1;
                        quota_errors.push(format!(
                            "{}: untrusted author exceeded daily quota ({limit})",
                            ev.event_id
                        ));
                        continue;
                    }
                    Some(key)
                } else {
                    None
                }
            } else {
                None
            };

            let target_uuid = ev.target_uuid_for_index(&parsed);
            let video_id = match &parsed {
                ParsedPayload::SegmentSubmit(p) => Some(p.video_id.clone()),
                ParsedPayload::SegmentCidMigrate(p) => Some(p.video_id.clone()),
                ParsedPayload::SegmentVote(v) => segment_video_id(tx, &v.target_uuid)?,
                ParsedPayload::TrustAttest(p) if p.subject_type == crate::protocol::TrustSubjectType::Segment => {
                    segment_video_id(tx, &p.subject_id)?
                }
                _ => None,
            };
            let payload_json = serde_json::to_string(&ev.payload)?;
            let bucket4 = event_bucket4(&ev.event_id);

            let legacy_hash = legacy_hash_of(&parsed, ev.origin);
            let write_res = tx.with_tx(|sp| {
                let inserted_seq: Option<i64> = sp.query_opt(
                    "INSERT INTO events (
                        event_id, v, kind, origin, author, created_at, received_at, bucket4,
                        payload_json, pow_nonce, sig, target_uuid, video_id, legacy_user_hash, scope
                     ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15)
                     ON CONFLICT(event_id) DO NOTHING
                     RETURNING ingest_seq",
                    sql_params![
                        ev.event_id,
                        ev.v as i64,
                        ev.kind.as_str(),
                        ev.origin.as_str(),
                        ev.author,
                        ev.created_at as i64,
                        now_ms as i64,
                        bucket4,
                        payload_json,
                        ev.pow_nonce as i64,
                        ev.sig,
                        target_uuid,
                        video_id,
                        legacy_hash,
                        scope,
                    ],
                    |r| r.get(0),
                )?;
                if inserted_seq.is_some() {
                    sp.execute(
                        "INSERT INTO keys (key_id, suite, pubkey) VALUES (?1, ?2, ?3) ON CONFLICT DO NOTHING",
                        sql_params![ev.author, *suite as i64, pk_bytes.as_slice()],
                    )?;
                }
                Ok(inserted_seq)
            });

            let inserted_seq = match write_res {
                Ok(seq) => seq,
                Err(e) => {
                    tracing::warn!(
                        "Declining event {} during batch ingest after isolated savepoint error: {e:#}",
                        ev.event_id
                    );
                    quota_rejected += 1;
                    quota_errors.push(format!("{}: storage rejected event ({e})", ev.event_id));
                    continue;
                }
            };

            let Some(rowid_i64) = inserted_seq else {
                duplicates += 1;
                continue;
            };
            let rowid = rowid_i64.max(0) as u64;
            if rowid > max_seq {
                max_seq = rowid;
            }
            new_keys.push((ev.author.clone(), *suite, pk_bytes.clone()));
            if let Some(key) = quota_key {
                *daily_counts_cache.entry(key).or_insert(0) += 1;
            }

            inserted += 1;
            new_event_ids.push(ev.event_id.clone());
            new_event_scopes.push((ev.event_id.clone(), scope));

            match parsed {
                ParsedPayload::SegmentSubmit(_) => {
                    dirty_segments.insert(ev.event_id.clone());
                    new_segment_ids.push(ev.event_id.clone());
                }
                ParsedPayload::SegmentVote(v) => {
                    dirty_segments.insert(v.target_uuid);
                }
                ParsedPayload::SegmentCidMigrate(m) => {
                    dirty_cid_migrations.push((ev.author.clone(), m));
                }
                ParsedPayload::TrustAttest(p) => {
                    let forms_a_unit = p.subject_type == crate::protocol::TrustSubjectType::Pubkey
                        && trust_snap.claimed_keys.contains(&ev.author)
                        && trust_snap.is_anchor(&p.subject_id.to_ascii_lowercase());
                    if trust_snap.is_trusted(&ev.author) || forms_a_unit {
                        trust_changed = true;
                    }
                }
                ParsedPayload::CouncilAppoint(p) => {
                    if rules.chain.concerns_appoint(&rules.council, &ev.author, &p.network) {
                        trust_changed = true;
                    }
                }
                ParsedPayload::CouncilPropose(p) => {
                    if rules.chain.concerns_propose(
                        &rules.council,
                        &ev.author,
                        &p.network,
                        p.epoch,
                        p.sub_epoch,
                        &ev.event_id,
                    ) {
                        trust_changed = true;
                    }
                }
                ParsedPayload::CouncilVote(p) => {
                    if rules.chain.concerns_vote(
                        &rules.council,
                        &ev.author,
                        &p.network,
                        &p.resolution_id,
                    ) {
                        trust_changed = true;
                    }
                }
            }
        }

        let mut trust_diff = TrustDiff::default();
        let mut view_was_in_line = false;
        if trust_changed {
            let new_snap = compile_trust(tx, rules, now_ms)?;
            trust_diff = trust_snap.diff_affected(&new_snap);
            if !trust_diff.is_empty() {
                view_was_in_line =
                    get_view_trust_digest(tx)?.as_deref() == Some(trust_snap.digest().as_str());
            }
            trust_snap = new_snap;
        }

        for (author, mig) in dirty_cid_migrations {
            if trust_snap.is_anchor(&author) {
                tx.query_each(
                    "SELECT segment_id FROM segments_view WHERE service = ?1 AND video_id = ?2",
                    sql_params![&mig.service, &mig.video_id],
                    |r| {
                        dirty_segments.insert(r.get::<String>(0)?);
                        Ok(())
                    },
                )?;
            }
        }

        let mut touched_prefixes: Vec<u16> = Vec::with_capacity(dirty_segments.len());
        for seg_id in &dirty_segments {
            if let Some(p4) =
                materialize_one_segment_with_bitmaps(tx, seg_id, &trust_snap, mat, prefix_bitmaps)?
            {
                touched_prefixes.push(p4);
            }
        }
        if !trust_diff.is_empty() {
            set_view_trust_digest(tx, VIEW_DIGEST_PENDING)?;
        }

        Ok((
            inserted,
            duplicates,
            quota_rejected,
            quota_errors,
            parentless_errors,
            new_event_ids,
            new_event_scopes,
            new_segment_ids,
            new_keys,
            max_seq,
            trust_changed,
            trust_snap,
            trust_diff,
            view_was_in_line,
            touched_prefixes,
        ))
    })?;

    // Update shared in-memory state after successful commit
    if !new_keys.is_empty() {
        let mut kk = known_keys.write().unwrap();
        for (kid, suite, pk) in new_keys {
            kk.insert(kid, (suite, pk));
        }
    }
    if !new_event_scopes.is_empty() {
        let mut r_idx = reconcile_index.write().unwrap();
        let mut k_ids = known_event_ids.write().unwrap();
        for (eid, scope) in &new_event_scopes {
            if let Ok(arr) = parse_hex_32(eid) {
                r_idx.insert(scope, &arr);
            }
            k_ids.insert(eid);
        }
        latest_seq.store(max_seq, Ordering::Relaxed);
    }
    if !new_segment_ids.is_empty() {
        let mut k_segs = known_segment_ids.write().unwrap();
        for sid in new_segment_ids {
            k_segs.insert(&sid);
        }
    }

    let invalidate_all_segments = trust_changed && !trust_diff.is_empty();
    if trust_changed {
        *trust_snapshot.write().unwrap() = trust_snap.clone();
        if !trust_diff.is_empty() {
            let _ = rematerialize_dirty_from_trust_diff_with_bitmaps(
                conn,
                &trust_diff,
                &trust_snap,
                mat,
                prefix_bitmaps,
            )?;
            if view_was_in_line {
                set_view_trust_digest(conn, &trust_snap.digest())?;
            }
        }
    }

    Ok(IngestOutcome {
        inserted,
        duplicates,
        quota_rejected,
        quota_errors,
        parentless_rejected: parentless_errors.len(),
        parentless_errors,
        new_event_ids,
        latest_seq: max_seq,
        touched_prefixes,
        invalidate_all_segments,
    })
}

fn materialize_in_batches<C: DbConn + ?Sized>(
    conn: &C,
    ids: Vec<String>,
    trust: &TrustSnapshot,
    mat: &MaterializeParams,
    prefix_bitmaps: Option<&crate::db::ServicePrefixBitmaps>,
) -> Result<usize> {
    let total = ids.len();
    for chunk in ids.chunks(200) {
        conn.with_tx(|tx| {
            for seg_id in chunk {
                let _ =
                    materialize_one_segment_with_bitmaps(tx, seg_id, trust, mat, prefix_bitmaps)?;
            }
            Ok(())
        })?;
    }
    Ok(total)
}

/// Recompute every segment that any stored event refers to.
pub fn rematerialize_all_event_targets<C: DbConn + ?Sized>(
    conn: &C,
    trust: &TrustSnapshot,
    mat: &MaterializeParams,
) -> Result<usize> {
    rematerialize_all_event_targets_with_bitmaps(conn, trust, mat, None)
}

pub fn rematerialize_all_event_targets_with_bitmaps<C: DbConn + ?Sized>(
    conn: &C,
    trust: &TrustSnapshot,
    mat: &MaterializeParams,
    prefix_bitmaps: Option<&crate::db::ServicePrefixBitmaps>,
) -> Result<usize> {
    let ids: Vec<String> = conn.query_collect(
        "SELECT DISTINCT target_uuid FROM events WHERE target_uuid IS NOT NULL",
        sql_params![],
        |r| r.get(0),
    )?;
    materialize_in_batches(conn, ids, trust, mat, prefix_bitmaps)
}

/// `meta.view_trust_digest` while a trust change is committed but its segments are not yet recomputed.
pub const VIEW_DIGEST_PENDING: &str = "pending";

/// Record which trust snapshot `segments_view` is in line with (see `TrustSnapshot::digest`).
pub fn set_view_trust_digest<C: DbConn + ?Sized>(conn: &C, digest: &str) -> Result<()> {
    conn.execute(
        "INSERT INTO meta (key, value) VALUES ('view_trust_digest', ?1)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        sql_params![digest],
    )?;
    Ok(())
}

pub fn get_view_trust_digest<C: DbConn + ?Sized>(conn: &C) -> Result<Option<String>> {
    conn.query_opt(
        "SELECT value FROM meta WHERE key = 'view_trust_digest'",
        sql_params![],
        |r| r.get(0),
    )
}

pub fn repair_view_fully<C: DbConn + ?Sized>(
    conn: &C,
    trust: &TrustSnapshot,
    mat: &MaterializeParams,
) -> Result<usize> {
    repair_view_fully_with_bitmaps(conn, trust, mat, None)
}

pub fn repair_view_fully_with_bitmaps<C: DbConn + ?Sized>(
    conn: &C,
    trust: &TrustSnapshot,
    mat: &MaterializeParams,
    prefix_bitmaps: Option<&crate::db::ServicePrefixBitmaps>,
) -> Result<usize> {
    let orphans = conn.execute(
        "DELETE FROM segments_view
         WHERE has_genesis_base = 0
           AND origin != 'genesis'
           AND segment_id NOT IN (SELECT event_id FROM events WHERE kind = 'segment.submit')",
        sql_params![],
    )? as usize;
    let mut n = orphans;
    n += rematerialize_all_event_targets_with_bitmaps(conn, trust, mat, prefix_bitmaps)?;
    let all_rule_subjects = TrustSnapshot::default().diff_affected(trust);
    n += rematerialize_dirty_from_trust_diff_with_bitmaps(
        conn,
        &all_rule_subjects,
        trust,
        mat,
        prefix_bitmaps,
    )?;
    n += rematerialize_deviating_genesis_rows_with_bitmaps(conn, trust, mat, prefix_bitmaps)?;
    Ok(n)
}

const EVENT_COLUMNS: &str = "event_id, v, kind, origin, author, created_at, received_at, bucket4, \
     payload_json, pow_nonce, sig, target_uuid, video_id, legacy_user_hash, scope";

fn event_meets_pow(net: &crate::network::NetworkParams, event_id: &str, kind: &str) -> bool {
    let need = if kind == "segment.vote" {
        net.vote_pow_bits
    } else {
        net.submit_pow_bits
    };
    match parse_hex_32(event_id) {
        Ok(bytes) => crate::crypto::leading_zero_bits(&bytes) >= need,
        Err(_) => false,
    }
}

pub fn align_events_with_network_pow<C: DbConn + ?Sized>(
    conn: &C,
    net: &crate::network::NetworkParams,
    set_aside_too: bool,
) -> Result<(usize, usize)> {
    let scan = |table: &str, want_ok: bool| -> Result<Vec<String>> {
        let mut out = Vec::new();
        conn.query_each(&format!("SELECT event_id, kind FROM {table}"), sql_params![], |r| {
            let id: String = r.get(0)?;
            let kind: String = r.get(1)?;
            if event_meets_pow(net, &id, &kind) == want_ok {
                out.push(id);
            }
            Ok(())
        })?;
        Ok(out)
    };
    let back = scan("events_set_aside", true)?;
    let aside = if set_aside_too {
        scan("events", false)?
    } else {
        Vec::new()
    };
    for (ids, from, to) in [
        (&back, "events_set_aside", "events"),
        (&aside, "events", "events_set_aside"),
    ] {
        let copy_sql = format!(
            "INSERT INTO {to} ({EVENT_COLUMNS})
             SELECT {EVENT_COLUMNS} FROM {from} WHERE event_id = ?1
             ON CONFLICT DO NOTHING"
        );
        let del_sql = format!("DELETE FROM {from} WHERE event_id = ?1");
        for chunk in ids.chunks(500) {
            conn.with_tx(|tx| {
                for id in chunk {
                    tx.execute(&copy_sql, sql_params![id])?;
                    tx.execute(&del_sql, sql_params![id])?;
                }
                Ok(())
            })?;
        }
    }
    Ok((aside.len(), back.len()))
}

pub fn rematerialize_deviating_genesis_rows<C: DbConn + ?Sized>(
    conn: &C,
    trust: &TrustSnapshot,
    mat: &MaterializeParams,
) -> Result<usize> {
    rematerialize_deviating_genesis_rows_with_bitmaps(conn, trust, mat, None)
}

pub fn rematerialize_deviating_genesis_rows_with_bitmaps<C: DbConn + ?Sized>(
    conn: &C,
    trust: &TrustSnapshot,
    mat: &MaterializeParams,
    prefix_bitmaps: Option<&crate::db::ServicePrefixBitmaps>,
) -> Result<usize> {
    // Note: live `service` is intentionally decoupled from raw `base_service` so Bilibili genesis
    // rows whose legacy CSV carried `service="YouTube"` stay normalized to `"Bilibili"` without
    // mutating `base_service` (which feeds `genesis_hash` v2).
    let ids: Vec<String> = conn.query_collect(
        "SELECT segment_id
         FROM segments_view
         WHERE has_genesis_base = 1
           AND (votes != base_votes
                OR vote_score != CAST(base_votes AS DOUBLE PRECISION)
                OR category != base_category
                OR cid != base_cid
                OR locked != CASE WHEN base_locked != 0 THEN 1 ELSE 0 END
                OR hidden != CASE WHEN base_hidden != 0 OR base_shadow_hidden != 0 THEN 1 ELSE 0 END)",
        sql_params![],
        |r| r.get(0),
    )?;
    materialize_in_batches(conn, ids, trust, mat, prefix_bitmaps)
}

pub fn rematerialize_dirty_from_trust_diff<C: DbConn + ?Sized>(
    conn: &C,
    diff: &TrustDiff,
    trust: &TrustSnapshot,
    mat: &MaterializeParams,
) -> Result<usize> {
    rematerialize_dirty_from_trust_diff_with_bitmaps(conn, diff, trust, mat, None)
}

pub fn rematerialize_dirty_from_trust_diff_with_bitmaps<C: DbConn + ?Sized>(
    conn: &C,
    diff: &TrustDiff,
    trust: &TrustSnapshot,
    mat: &MaterializeParams,
    prefix_bitmaps: Option<&crate::db::ServicePrefixBitmaps>,
) -> Result<usize> {
    let mut dirty: HashSet<String> = diff.changed_segments.clone();
    let mut dirty_videos: HashSet<(String, String)> = diff.changed_videos.clone();

    if diff.weights_changed {
        conn.query_each(
            "SELECT DISTINCT target_uuid FROM events
             WHERE kind = 'segment.vote' AND target_uuid IS NOT NULL",
            sql_params![],
            |r| {
                dirty.insert(r.get::<String>(0)?);
                Ok(())
            },
        )?;
    }

    if diff.majority_changed {
        conn.query_each(
            "SELECT DISTINCT scope, video_id FROM events
             WHERE kind = 'segment.cid_migrate' AND video_id IS NOT NULL",
            sql_params![],
            |r| {
                dirty_videos.insert((r.get::<String>(0)?, r.get::<String>(1)?));
                Ok(())
            },
        )?;
    }

    for pk in &diff.changed_pubkeys {
        conn.query_each(
            "SELECT DISTINCT target_uuid FROM events WHERE author = ?1 AND target_uuid IS NOT NULL",
            sql_params![pk],
            |r| {
                dirty.insert(r.get::<String>(0)?);
                Ok(())
            },
        )?;
        conn.query_each(
            "SELECT DISTINCT scope, video_id FROM events
             WHERE author = ?1 AND kind = 'segment.cid_migrate' AND video_id IS NOT NULL",
            sql_params![pk],
            |r| {
                dirty_videos.insert((r.get::<String>(0)?, r.get::<String>(1)?));
                Ok(())
            },
        )?;
    }

    for lu in &diff.changed_legacy {
        if let Some(rest) = lu.strip_prefix("bridge:") {
            if let Some((bridge_prefix, lh)) = rest.split_once(':') {
                conn.query_each(
                    "SELECT DISTINCT target_uuid FROM events
                     WHERE legacy_user_hash = ?1 AND substr(author, 1, ?2) = ?3
                       AND target_uuid IS NOT NULL",
                    sql_params![lh, bridge_prefix.len() as i64, bridge_prefix],
                    |r| {
                        dirty.insert(r.get::<String>(0)?);
                        Ok(())
                    },
                )?;
            }
            continue;
        }
        let stripped = lu.strip_prefix("genesis:").unwrap_or(lu);
        conn.query_each(
            "SELECT segment_id FROM segments_view WHERE contributor_id = ?1 AND has_genesis_base = 1",
            sql_params![stripped],
            |r| {
                dirty.insert(r.get::<String>(0)?);
                Ok(())
            },
        )?;
        conn.query_each(
            "SELECT DISTINCT target_uuid FROM events
             WHERE legacy_user_hash = ?1 AND target_uuid IS NOT NULL",
            sql_params![stripped],
            |r| {
                dirty.insert(r.get::<String>(0)?);
                Ok(())
            },
        )?;
    }

    for (svc, vid) in &dirty_videos {
        conn.query_each(
            "SELECT segment_id FROM segments_view WHERE service = ?1 AND video_id = ?2",
            sql_params![svc, vid],
            |r| {
                dirty.insert(r.get::<String>(0)?);
                Ok(())
            },
        )?;
    }

    materialize_in_batches(conn, dirty.into_iter().collect(), trust, mat, prefix_bitmaps)
}

/// Who cast a vote, for the purpose of "is this the segment's own submitter?".
enum Identity<'a> {
    Native(&'a str),
    Bridged { bridge: &'a str, legacy: &'a str },
    Genesis(&'a str),
}

/// How a legacy user behind a bridge no anchor node answers for is identified network-wide: the claim
/// "this is legacy user X" is only that bridge's word, so it stays inside that bridge's namespace.
pub fn bridge_namespaced_id(bridge_pubkey: &str, legacy_user_hash: &str) -> String {
    let short = &bridge_pubkey[..bridge_pubkey.len().min(24)];
    format!("bridge:{short}:{legacy_user_hash}")
}

/// A bridge whose word about who its legacy users are the network takes: one that forms a unit
/// with an anchor node.
fn bridge_is_vouched(bridge: &str, trust: &TrustSnapshot) -> bool {
    trust.is_trusted(bridge)
}

fn is_same_identity(submitter: &Identity<'_>, voter: &Identity<'_>, trust: &TrustSnapshot) -> bool {
    match (submitter, voter) {
        (Identity::Native(a), Identity::Native(b)) => a == b,
        (
            Identity::Bridged { bridge: b1, legacy: l1 },
            Identity::Bridged { bridge: b2, legacy: l2 },
        ) => {
            // Through the same bridge key that filed the submission. (Where a single anchor node
            // is the whole authority, any of its bridges will do, as before.)
            l1 == l2
                && (b1 == b2
                    || (trust.anchors.len() == 1
                        && bridge_is_vouched(b1, trust)
                        && bridge_is_vouched(b2, trust)))
        }
        (Identity::Genesis(l1), Identity::Bridged { bridge: b2, legacy: l2 }) => {
            // A genesis identity can only be shown to the bridge the user talks to. With several
            // anchor nodes none of them may speak for it alone (it would let one anchor withdraw
            // any genesis segment); with a single one that anchor is the authority anyway.
            l1 == l2 && trust.anchors.len() == 1 && bridge_is_vouched(b2, trust)
        }
        _ => false,
    }
}

/// Deterministic reduction: `genesis_segments + events(submit/vote/cid_migrate) + TrustSnapshot -> segments_view`.
/// Uses `BTreeMap` + fixed-point milli-units (`i64`). The result is a pure function of the genesis
/// data, the stored events, the trust snapshot and `MaterializeParams`: nothing about the node doing
/// the computing (its keys, its config, the order in which events reached it) enters into it.
///
/// Vote weighting (milli-votes):
/// - full votes: an anchor node's own key 2000; a legacy user behind an anchor node's bridge 1000,
///   or 2000 if the user is on the genesis VIP list. They are summed per unit (an anchor node and
///   its bridges) and each unit's sum is clamped to `±unit_cap_milli()`: with several anchor nodes
///   no unit alone takes a segment out of service (a bridge can claim any number of users); with
///   a single anchor node there is no cap. One legacy user counts once per unit (from rule
///   set 9 on: once in all, their newest vote, in the unit that received it);
/// - everyone else is the crowd: an unknown key 1000, a legacy user behind a bridge no anchor node
///   answers for `bridge_weight_milli`, each such bridge clamped to ±1000 in total, and the whole
///   crowd's net effect on one segment clamped to `±crowd_cap_milli` (never more than half a
///   unit's cap). A crowd alone can neither hide a segment nor change its category, however many
///   throw-away keys or bridges it brings;
/// - the submitter's own downvote withdraws the segment at once, their own category vote wins at
///   once, their own upvote is ignored (mainline behaviour);
/// - a segment that is locked (moderator-confirmed) can only be pulled down or re-categorised by
///   votes that count in full;
/// - a segment is out of service at -2000 or lower. Votes take it across that line, in either
///   direction, only when `k(n)` units are on that side (so a segment the genesis data left at
///   -1 does not fall to one unit of several, and one it left at -2 does not come back with
///   one), and the crowd never takes a segment across the line;
/// - a challenging category has to beat the original one's head start
///   (`TrustSnapshot::original_category_milli`): fewer than `k(n)` units cannot, even with the
///   whole crowd, and the crowd cannot stop `k(n)` units (`crowd_category_cap_milli`).
///
/// From rule set 9 on (formal/BsbMeshRules/Rules9.lean):
/// - the votes of regular keys (`TrustSnapshot::is_regular`) are no longer part of the crowd.
///   They are the community's, one each: the regular keys against a segment, less at most two
///   of those for it, take it out of service at three, whatever the units say; and the same
///   numbers move it to another category (the one with most votes, then the smaller name);
/// - not when the segment is protected: it is locked, it was submitted by an anchor node or a
///   key of a unit, or such a key itself voted for it (for the category: voted on its
///   category). And the community moves nothing out of or into a category that is locked for
///   the video, and never brings back what is out of service.
///
/// A locked `(video, category[, action])` hides every submission in it that is neither part of the
/// genesis snapshot nor (where there is a single anchor node) a native submission by that node's key,
/// whenever it was made.
pub fn materialize_one_segment<C: DbConn + ?Sized>(
    tx: &C,
    segment_id: &str,
    trust: &TrustSnapshot,
    mat: &MaterializeParams,
) -> Result<Option<u16>> {
    materialize_one_segment_with_bitmaps(tx, segment_id, trust, mat, None)
}

pub fn materialize_one_segment_with_bitmaps<C: DbConn + ?Sized>(
    tx: &C,
    segment_id: &str,
    trust: &TrustSnapshot,
    mat: &MaterializeParams,
    prefix_bitmaps: Option<&crate::db::ServicePrefixBitmaps>,
) -> Result<Option<u16>> {
    struct BaseSeg {
        video_id: String,
        cid: String,
        hash_full: String,
        hash_prefix4: String,
        start_ms: i64,
        end_ms: i64,
        video_duration_ms: i64,
        category: String,
        action_type: String,
        description: String,
        service: String,
        author: String,
        contributor_id: String,
        legacy_user_hash: Option<String>,
        origin: String,
        base_votes: i64,
        base_locked: i64,
        base_hidden: i64,
        base_views: i64,
        time_submitted_ms: i64,
        is_genesis: bool,
    }

    let mut base: Option<BaseSeg> = tx.query_opt(
        "SELECT video_id, base_cid, hash_full, hash_prefix4, start_ms, end_ms, video_duration_ms,
                base_category, action_type, description, service, contributor_id,
                base_votes, base_locked, base_hidden, base_shadow_hidden, base_views, time_submitted_ms
         FROM segments_view WHERE segment_id = ?1 AND has_genesis_base = 1",
        sql_params![segment_id],
        |r| {
            let luid: String = r.get(11)?;
            let h: i64 = r.get(14)?;
            let sh: i64 = r.get(15)?;
            Ok(BaseSeg {
                video_id: r.get(0)?,
                cid: r.get(1)?,
                hash_full: r.get(2)?,
                hash_prefix4: r.get(3)?,
                start_ms: r.get(4)?,
                end_ms: r.get(5)?,
                video_duration_ms: r.get(6)?,
                category: r.get(7)?,
                action_type: r.get(8)?,
                description: r.get(9)?,
                service: r.get(10)?,
                author: String::new(),
                contributor_id: luid.clone(),
                legacy_user_hash: Some(luid),
                origin: "genesis".to_string(),
                base_votes: r.get(12)?,
                base_locked: r.get(13)?,
                base_hidden: if h != 0 || sh != 0 { 1 } else { 0 },
                base_views: r.get(16)?,
                time_submitted_ms: r.get(17)?,
                is_genesis: true,
            })
        },
    )?;

    if base.is_none() {
        base = tx
            .query_opt(
                "SELECT origin, author, created_at, payload_json
                 FROM events WHERE event_id = ?1 AND kind = 'segment.submit'",
                sql_params![segment_id],
                |r| {
                    Ok((
                        r.get::<String>(0)?,
                        r.get::<String>(1)?,
                        r.get::<i64>(2)?,
                        r.get::<String>(3)?,
                    ))
                },
            )?
            .and_then(|(origin, author, created_at, payload_json)| {
                let p: SegmentSubmitPayload = serde_json::from_str(&payload_json).ok()?;
                let hash_full = video_id_sha256_hex(&p.video_id);
                let hash_prefix4 = hash_full[..4].to_string();
                let contributor_id = match (&origin[..], p.legacy_user_hash.as_deref()) {
                    ("bridge", Some(lh)) if !lh.is_empty() && bridge_is_vouched(&author, trust) => {
                        lh.to_string()
                    }
                    ("bridge", Some(lh)) if !lh.is_empty() => bridge_namespaced_id(&author, lh),
                    _ => author.clone(),
                };
                Some(BaseSeg {
                    video_id: p.video_id,
                    cid: p.cid,
                    hash_full,
                    hash_prefix4,
                    start_ms: p.start_ms as i64,
                    end_ms: p.end_ms as i64,
                    video_duration_ms: p.video_duration_ms as i64,
                    category: p.category,
                    action_type: p.action_type,
                    description: p.description,
                    service: p.service,
                    author,
                    contributor_id,
                    legacy_user_hash: p.legacy_user_hash,
                    origin,
                    base_votes: 0,
                    base_locked: 0,
                    base_hidden: 0,
                    base_views: 0,
                    time_submitted_ms: created_at,
                    is_genesis: false,
                })
            });
    }

    let Some(mut seg) = base else {
        return Ok(None);
    };

    let base_views = seg.base_views;

    // 2. Apply trusted CID migrations for this (service, video_id) when the site uses CIDs.
    if crate::sites::lookup_site_exact(&seg.service)
        .map(|s| s.uses_cid)
        .unwrap_or(false)
    {
        let need = trust.majority();
        let mut signers: BTreeMap<(String, String), BTreeSet<String>> = BTreeMap::new();
        tx.query_each(
            "SELECT author, payload_json FROM events
             WHERE kind = 'segment.cid_migrate' AND video_id = ?1
             ORDER BY created_at ASC, event_id ASC",
            sql_params![&seg.video_id],
            |r| {
                let author: String = r.get(0)?;
                if !trust.is_anchor(&author) {
                    return Ok(());
                }
                let raw: String = r.get(1)?;
                if let Ok(mig) = serde_json::from_str::<CidMigratePayload>(&raw) {
                    if mig.service != seg.service {
                        return Ok(());
                    }
                    let set = signers
                        .entry((mig.old_cid.clone(), mig.new_cid.clone()))
                        .or_default();
                    let completes = set.insert(author) && set.len() == need;
                    if completes && !seg.cid.is_empty() && seg.cid == mig.old_cid {
                        seg.cid = mig.new_cid;
                    }
                }
                Ok(())
            },
        )?;
    }

    // 3. Deterministic LWW-CRDT per voter (strictly scoped to votes matching `seg.service` so a
    // mis-labeled cross-site vote can never diverge a full-hosting anchor from a single-site node).
    #[derive(Clone)]
    struct VoteWin {
        rev: u32,
        created_at: u64,
        event_id: String,
        origin: EventOrigin,
        author: String,
        payload: SegmentVotePayload,
    }
    let mut winners: BTreeMap<String, VoteWin> = BTreeMap::new();
    tx.query_each(
        "SELECT event_id, origin, author, created_at, payload_json
         FROM events WHERE kind = 'segment.vote' AND target_uuid = ?1",
        sql_params![segment_id],
        |r| {
            let eid: String = r.get(0)?;
            let origin_s: String = r.get(1)?;
            let author: String = r.get(2)?;
            let created_at = r.get::<i64>(3)? as u64;
            let raw: String = r.get(4)?;
            let Ok(payload) = serde_json::from_str::<SegmentVotePayload>(&raw) else {
                return Ok(());
            };
            if payload.service != seg.service {
                return Ok(());
            }
            let origin = if origin_s == "bridge" {
                EventOrigin::Bridge
            } else {
                EventOrigin::Native
            };
            let voter_key = match (&origin, &payload.legacy_user_hash) {
                (EventOrigin::Bridge, Some(lh)) if !lh.is_empty() => format!("{author}:legacy:{lh}"),
                _ => author.clone(),
            };
            let cand = VoteWin {
                rev: payload.rev,
                created_at,
                event_id: eid,
                origin,
                author,
                payload,
            };
            let replace = match winners.get(&voter_key) {
                None => true,
                Some(cur) => {
                    (cand.rev, cand.created_at, &cand.event_id)
                        > (cur.rev, cur.created_at, &cur.event_id)
                }
            };
            if replace {
                winners.insert(voter_key, cand);
            }
            Ok(())
        },
    )?;

    // The bridges of one unit share one namespace of legacy users (their word on who a user is
    // counts), so a user who votes at two of them is still one voter: the newest vote stands.
    // Within one bridge the revision decides (above); across bridges revisions are unrelated, so
    // the bridge's date and then the event id do.
    {
        let mut shared: BTreeMap<String, (String, u64, String)> = BTreeMap::new();
        for (key, win) in &winners {
            let Some(lh) = win.payload.legacy_user_hash.as_deref().filter(|l| !l.is_empty()) else {
                continue;
            };
            if win.origin != EventOrigin::Bridge || !bridge_is_vouched(&win.author, trust) {
                continue;
            }
            // Rule set 8, once per unit: the same legacy ID at two anchor nodes is two votes
            // (each inside its unit's cap), so no anchor node can replace a vote that came in
            // through another. That let one person stand behind two units and take a segment
            // out of service alone. Rule set 9, once in all: the newest vote of a legacy ID
            // counts, in the unit that received it (formal/BsbMeshRules/Identity.lean).
            let slot = if trust.rules9() {
                lh.to_string()
            } else {
                let unit = trust.unit(&win.author).unwrap_or(win.author.as_str());
                format!("{unit}\u{0}{lh}")
            };
            let cand = (key.clone(), win.created_at, win.event_id.clone());
            match shared.get(&slot) {
                Some(cur) if (cur.1, &cur.2) >= (cand.1, &cand.2) => {}
                _ => {
                    shared.insert(slot, cand);
                }
            }
        }
        let keep: HashSet<String> = shared.into_values().map(|(key, _, _)| key).collect();
        winners.retain(|key, win| {
            let is_member_bridge_vote = win.origin == EventOrigin::Bridge
                && win.payload.legacy_user_hash.as_deref().map(|l| !l.is_empty()).unwrap_or(false)
                && bridge_is_vouched(&win.author, trust);
            !is_member_bridge_vote || keep.contains(key)
        });
    }

    let submitter = if seg.is_genesis {
        Identity::Genesis(seg.legacy_user_hash.as_deref().unwrap_or(""))
    } else {
        match (seg.origin.as_str(), seg.legacy_user_hash.as_deref()) {
            ("bridge", Some(lh)) if !lh.is_empty() => Identity::Bridged {
                bridge: &seg.author,
                legacy: lh,
            },
            _ => Identity::Native(&seg.author),
        }
    };

    // Fixed-point milli-votes: 1000 = 1.0 vote.
    let bw = mat.bridge_weight_milli.clamp(0, 1000);
    // Full votes are summed per unit (an anchor node, its own key and its bridges' users) and
    // each unit's sum is cut to the unit cap, so no single anchor node hides a segment unless it
    // is the only one (docs/ANCHORS.md section 4.3).
    let unit_cap = trust.unit_cap_milli();
    let mut unit_net: BTreeMap<String, i64> = BTreeMap::new();
    let mut crowd_native_net: i64 = 0;
    let mut crowd_bridge_net: BTreeMap<String, i64> = BTreeMap::new();
    let mut unit_cat: BTreeMap<(String, String), i64> = BTreeMap::new();
    let mut crowd_native_cat: BTreeMap<String, i64> = BTreeMap::new();
    let mut crowd_bridge_cat: BTreeMap<(String, String), i64> = BTreeMap::new();
    let mut self_removed = false;
    let mut self_category: Option<String> = None;
    // Rule set 9: the community (regular keys), and what protects a segment from it.
    let rules9 = trust.rules9();
    let (mut community_down, mut community_up) = (0i64, 0i64);
    let mut community_cat: BTreeMap<String, i64> = BTreeMap::new();
    let (mut full_up, mut full_cat) = (false, false);

    for win in winners.into_values() {
        let standing = trust.standing(&win.author);
        if standing == AuthorStanding::Banned {
            continue;
        }
        let legacy = match (win.origin, win.payload.legacy_user_hash.as_deref()) {
            (EventOrigin::Bridge, Some(lh)) if !lh.is_empty() => Some(lh),
            _ => None,
        };
        if let Some(lh) = legacy {
            if trust.is_legacy_user_banned(lh)
                || (standing != AuthorStanding::Trusted
                    && trust.is_legacy_user_banned(&bridge_namespaced_id(&win.author, lh)))
            {
                continue;
            }
        }

        let voter = match legacy {
            Some(lh) => Identity::Bridged {
                bridge: &win.author,
                legacy: lh,
            },
            None => Identity::Native(&win.author),
        };
        if is_same_identity(&submitter, &voter, trust) {
            match win.payload.vote_type {
                VoteType::Down => self_removed = true,
                VoteType::Category => self_category = win.payload.category.clone(),
                VoteType::Up | VoteType::Undo => {}
            }
            continue;
        }

        // Rule set 9: a regular key's vote is the community's, one each, and not the crowd's.
        if rules9
            && win.origin == EventOrigin::Native
            && standing == AuthorStanding::Neutral
            && trust.is_regular(&win.author)
        {
            match win.payload.vote_type {
                VoteType::Down => community_down += 1,
                VoteType::Up => community_up += 1,
                VoteType::Category => {
                    if let Some(cat) = win.payload.category.clone() {
                        *community_cat.entry(cat).or_insert(0) += 1;
                    }
                }
                VoteType::Undo => {}
            }
            continue;
        }
        // An anchor node, or a key of a unit, voting itself (not a legacy user through a bridge).
        if standing == AuthorStanding::Trusted && win.origin == EventOrigin::Native {
            match win.payload.vote_type {
                VoteType::Up => full_up = true,
                VoteType::Category => full_cat = true,
                VoteType::Down | VoteType::Undo => {}
            }
        }

        #[derive(Clone, Copy, PartialEq)]
        enum Bucket {
            Full,
            CrowdNative,
            CrowdBridge,
        }
        let (bucket, weight): (Bucket, i64) = match (standing, win.origin) {
            (AuthorStanding::Trusted, EventOrigin::Native) => (Bucket::Full, 2000),
            (AuthorStanding::Trusted, EventOrigin::Bridge) => {
                let is_vip = match legacy {
                    Some(lh) => tx
                        .query_opt(
                            "SELECT 1 FROM genesis_vip_users WHERE scope = ?1 AND legacy_user_id = ?2 LIMIT 1",
                            sql_params![&seg.service, lh],
                            |_| Ok(()),
                        )?
                        .is_some(),
                    None => false,
                };
                (Bucket::Full, if is_vip { 2000 } else { 1000 })
            }
            (_, EventOrigin::Bridge) => (Bucket::CrowdBridge, bw),
            (_, EventOrigin::Native) => (Bucket::CrowdNative, 1000),
        };

        let signed = match win.payload.vote_type {
            VoteType::Up => weight,
            VoteType::Down => -weight,
            VoteType::Undo => 0,
            VoteType::Category => 0,
        };
        let unit = trust.unit(&win.author).unwrap_or(win.author.as_str()).to_string();
        if signed != 0 {
            match bucket {
                Bucket::Full => {
                    let e = unit_net.entry(unit.clone()).or_insert(0);
                    *e = e.saturating_add(signed);
                }
                Bucket::CrowdNative => crowd_native_net = crowd_native_net.saturating_add(signed),
                Bucket::CrowdBridge => {
                    let e = crowd_bridge_net.entry(win.author.clone()).or_insert(0);
                    *e = e.saturating_add(signed);
                }
            }
        }
        if win.payload.vote_type == VoteType::Category {
            if let Some(cat) = win.payload.category.clone() {
                match bucket {
                    Bucket::Full => {
                        let e = unit_cat.entry((unit.clone(), cat)).or_insert(0);
                        *e = e.saturating_add(weight);
                    }
                    Bucket::CrowdNative => {
                        let e = crowd_native_cat.entry(cat).or_insert(0);
                        *e = e.saturating_add(weight);
                    }
                    Bucket::CrowdBridge => {
                        let e = crowd_bridge_cat.entry((win.author.clone(), cat)).or_insert(0);
                        *e = e.saturating_add(weight);
                    }
                }
            }
        }
    }

    let crowd_cap = trust.crowd_cap_milli(mat.crowd_cap_milli).max(0);
    let mut trusted_net: i64 = 0;
    // Units whose votes, taken together, are against the segment, and units that are for it.
    let (mut units_against, mut units_for) = (0usize, 0usize);
    for net in unit_net.into_values() {
        let net = net.clamp(-unit_cap, unit_cap);
        if net < 0 {
            units_against += 1;
        } else if net > 0 {
            units_for += 1;
        }
        trusted_net = trusted_net.saturating_add(net);
    }
    let mut trusted_cat: BTreeMap<String, i64> = BTreeMap::new();
    for ((_unit, cat), sc) in unit_cat {
        let e = trusted_cat.entry(cat).or_insert(0);
        *e = e.saturating_add(sc.clamp(0, unit_cap));
    }

    // A bridge no anchor node answers for can claim any number of legacy users, so each is worth one vote at most.
    let mut crowd_net = crowd_native_net;
    for net in crowd_bridge_net.into_values() {
        crowd_net = crowd_net.saturating_add(net.clamp(-1000, 1000));
    }
    let mut crowd_net = crowd_net.clamp(-crowd_cap, crowd_cap);

    let locked = if seg.base_locked != 0 { 1 } else { 0 };
    if locked != 0 {
        // A locked segment was confirmed by a moderator: only votes that count in full can pull it
        // down or change its category. That includes its own submitter.
        crowd_net = crowd_net.max(0);
        self_removed = false;
        self_category = None;
        crowd_native_cat.clear();
        crowd_bridge_cat.clear();
    }

    // The service line: a segment is out of service at -2000 or lower. Votes take a segment
    // across that line, in either direction, only when `k(n)` units are on that side. (The sum
    // alone does not say that: a segment the genesis data left at -1 would fall to a single
    // unit, and one it left at -2 would come back with a single unit's vote.) And the crowd
    // never takes a segment across the line: keys and bridges are free to make.
    const OUT_OF_SERVICE: i64 = -2000;
    let base_part = seg.base_votes.saturating_mul(1000);
    let mut trusted_part = base_part.saturating_add(trusted_net);
    let needed = trust.units_needed();
    if base_part > OUT_OF_SERVICE && trusted_part <= OUT_OF_SERVICE && units_against < needed {
        trusted_part = OUT_OF_SERVICE + 1;
    } else if base_part <= OUT_OF_SERVICE && trusted_part > OUT_OF_SERVICE && units_for < needed {
        trusted_part = OUT_OF_SERVICE;
    }
    if trusted_part <= OUT_OF_SERVICE {
        // The snapshot score plus full votes already take this segment out of service. The crowd
        // may push it further down but can never bring it back.
        crowd_net = crowd_net.min(0);
    } else {
        // In service by full votes: the crowd may pull it down to the line, not across.
        crowd_net = crowd_net.max(OUT_OF_SERVICE + 1 - trusted_part);
    }
    let mut vote_score_milli: i64 = trusted_part.saturating_add(crowd_net);
    if self_removed {
        vote_score_milli = vote_score_milli.min(-2000);
    }
    // Rule set 9: three regular keys against the segment, less at most two of those for it,
    // take it out of service, unless it is protected. (The community only takes out: nothing
    // here raises a score.)
    let trusted_author = !seg.is_genesis && seg.origin == "native" && trust.is_trusted(&seg.author);
    let community_reaches = |votes: i64, other_side: i64| {
        votes - other_side.min(crate::network::COMMUNITY_OFFSET_CAP) >= crate::network::COMMUNITY_LINE
    };
    if rules9
        && locked == 0
        && !trusted_author
        && !full_up
        && community_reaches(community_down, community_up)
    {
        vote_score_milli = vote_score_milli.min(OUT_OF_SERVICE);
    }

    // Category scores. The original category starts with a score a challenger has to beat: one
    // vote where a single anchor node is the authority; where there are several, more than
    // `k(n) - 1` units and the whole crowd can bring together (`original_category_milli`).
    let original_cat = trust.original_category_milli();
    let mut cat_scores_milli: BTreeMap<String, i64> = BTreeMap::new();
    *cat_scores_milli.entry(seg.category.clone()).or_insert(0) += original_cat;
    for (cat, sc) in trusted_cat {
        let e = cat_scores_milli.entry(cat).or_insert(0);
        *e = e.saturating_add(sc);
    }
    let mut crowd_cat_total: BTreeMap<String, i64> = crowd_native_cat;
    for ((_bridge, cat), sc) in crowd_bridge_cat {
        let e = crowd_cat_total.entry(cat).or_insert(0);
        *e = e.saturating_add(sc.clamp(0, 1000));
    }
    // (The crowd's say on categories has a cap of its own, see `crowd_category_cap_milli`.)
    let crowd_cat_cap = trust.crowd_category_cap_milli(crowd_cap);
    for (cat, sc) in crowd_cat_total {
        let e = cat_scores_milli.entry(cat).or_insert(0);
        *e = e.saturating_add(sc.clamp(0, crowd_cat_cap));
    }
    if let Some(cat) = self_category {
        let e = cat_scores_milli.entry(cat).or_insert(0);
        *e = e.saturating_add(10_000);
    }

    // Strict deterministic category resolution: the highest score wins; the original category keeps
    // its place on a tie, and among challengers the lexicographically smallest wins a tie
    // (`BTreeMap` iterates in ascending name order and only a strictly higher score replaces).
    let mut final_category = seg.category.clone();
    let mut best_cat_score = *cat_scores_milli.get(&final_category).unwrap_or(&original_cat);
    for (cat, sc) in cat_scores_milli {
        if sc > best_cat_score {
            best_cat_score = sc;
            final_category = cat;
        }
    }

    // Is this category locked for the video (by the anchor nodes, or in the genesis data)?
    let locked_for_video = |category: &str| -> Result<bool> {
        if trust.is_category_locked(&seg.service, &seg.video_id, category) {
            return Ok(true);
        }
        Ok(tx
            .query_opt(
                "SELECT 1 FROM genesis_lock_categories
                 WHERE scope = ?1 AND video_id = ?2 AND category = ?3 AND action_type = ?4
                 LIMIT 1",
                sql_params![&seg.service, seg.video_id, category, seg.action_type],
                |_| Ok(true),
            )?
            .unwrap_or(false))
    };

    // Rule set 9: the community moves an unprotected segment to the category three regular
    // keys ask for, less at most two for the category it has; among several, the one with most
    // votes, then the smaller name. Nothing moves out of or into a locked category.
    if rules9
        && !community_cat.is_empty()
        && locked == 0
        && !trusted_author
        && !full_cat
        && !locked_for_video(&final_category)?
    {
        let for_present = community_cat.get(&final_category).copied().unwrap_or(0);
        let mut best: Option<(i64, String)> = None;
        // (Ascending names, and only strictly more votes replace: the smaller name wins a tie.)
        for (cat, n) in &community_cat {
            if *cat == final_category
                || !community_reaches(*n, for_present)
                || best.as_ref().is_some_and(|(most, _)| *most >= *n)
                || locked_for_video(cat)?
            {
                continue;
            }
            best = Some((*n, cat.clone()));
        }
        if let Some((_, cat)) = best {
            final_category = cat;
        }
    }

    // 4. Visibility arbitration from TrustSnapshot + genesis_lock_categories
    let author_banned = if seg.is_genesis {
        trust.is_legacy_user_banned(&seg.contributor_id)
    } else if seg.origin == "bridge" {
        // A legacy user can be banned under the plain ID, or (behind a bridge no anchor node answers for)
        // under the namespaced ID it is listed with, which leaves the genuine user alone.
        trust.is_banned(&seg.author)
            || seg
                .legacy_user_hash
                .as_deref()
                .map(|lh| trust.is_legacy_user_banned(lh))
                .unwrap_or(false)
            || trust.is_legacy_user_banned(&seg.contributor_id)
    } else {
        trust.is_banned(&seg.author)
    };
    // A locked (service, video, category) means moderators decided what belongs there: submissions
    // that are not part of the genesis snapshot and do not come from the single anchor node's own
    // key are not served.
    let category_locked = locked_for_video(&final_category)?;
    // (Only where a single anchor node is the whole authority can its own key write into a
    // locked category; with several, no anchor node has powers of its own.)
    let submitted_by_trusted_key =
        seg.origin == "native" && trust.anchors.len() == 1 && trust.is_anchor(&seg.author);
    let lock_suppressed = category_locked && !seg.is_genesis && !submitted_by_trusted_key;
    let hidden = if seg.base_hidden != 0
        || author_banned
        || trust.is_segment_hidden(segment_id)
        || lock_suppressed
    {
        1
    } else {
        0
    };

    let votes_int = if vote_score_milli >= 0 {
        (vote_score_milli + 500) / 1000
    } else {
        vote_score_milli / 1000
    };
    let vote_score = vote_score_milli as f64 / 1000.0;

    if seg.is_genesis {
        tx.execute(
            "UPDATE segments_view
             SET cid = ?1,
                 category = ?2,
                 service = ?3,
                 votes = ?4,
                 vote_score = ?5,
                 locked = ?6,
                 hidden = ?7,
                 views = ?8
             WHERE segment_id = ?9 AND has_genesis_base = 1",
            sql_params![
                seg.cid,
                final_category,
                seg.service,
                votes_int,
                vote_score,
                locked,
                hidden,
                base_views,
                segment_id,
            ],
        )?;
    } else {
        tx.execute(
            "INSERT INTO segments_view (
                segment_id, video_id, cid, hash_full, hash_prefix4,
                start_ms, end_ms, video_duration_ms, category, action_type,
                description, service, author, contributor_id, origin, votes, vote_score,
                locked, hidden, views, time_submitted_ms, has_genesis_base
             ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,?21,0)
             ON CONFLICT(segment_id) DO UPDATE SET
                video_id = excluded.video_id,
                cid = excluded.cid,
                hash_full = excluded.hash_full,
                hash_prefix4 = excluded.hash_prefix4,
                start_ms = excluded.start_ms,
                end_ms = excluded.end_ms,
                video_duration_ms = excluded.video_duration_ms,
                category = excluded.category,
                action_type = excluded.action_type,
                description = excluded.description,
                service = excluded.service,
                author = excluded.author,
                contributor_id = excluded.contributor_id,
                origin = excluded.origin,
                votes = excluded.votes,
                vote_score = excluded.vote_score,
                locked = excluded.locked,
                hidden = excluded.hidden,
                views = excluded.views,
                time_submitted_ms = excluded.time_submitted_ms,
                has_genesis_base = 0",
            sql_params![
                segment_id,
                seg.video_id,
                seg.cid,
                seg.hash_full,
                seg.hash_prefix4,
                seg.start_ms,
                seg.end_ms,
                seg.video_duration_ms,
                final_category,
                seg.action_type,
                seg.description,
                seg.service,
                seg.author,
                seg.contributor_id,
                seg.origin,
                votes_int,
                vote_score,
                locked,
                hidden,
                base_views,
                seg.time_submitted_ms,
            ],
        )?;
    }

    let p4_opt = u16::from_str_radix(&seg.hash_prefix4, 16).ok();
    if seg.action_type == "full" {
        if let (Some(bm), Some(p4)) = (prefix_bitmaps, p4_opt) {
            bm.record_full_label(&seg.service, p4);
        }
    }

    Ok(p4_opt)
}

pub(crate) fn service_matches(seg_service: &str, req_service: &str) -> bool {
    let seg_norm = crate::sites::lookup_site(seg_service)
        .map(|s| s.name)
        .unwrap_or(if seg_service.is_empty() {
            crate::sites::DEFAULT_SITE
        } else {
            seg_service
        });
    let req_norm = crate::sites::lookup_site(req_service)
        .map(|s| s.name)
        .unwrap_or(if req_service.is_empty() {
            crate::sites::DEFAULT_SITE
        } else {
            req_service
        });
    seg_norm == req_norm
}

/// Production SQL for `GET /api/skipSegments/{prefix}` (Phase 1).
/// Selects only the 14 columns covered by `idx_seg_prefix_cover` (HDD) and filters `(hash_prefix4, service)`
/// directly inside `idx_seg_hash4(hash_prefix4, service, action_type)` (SSD), skipping 98% cross-site rows
/// before any table page is read. `has_genesis_base` and `time_submitted_ms` are fetched lazily by primary
/// key only on the `<1%` of videos with tied overlapping candidates.
pub const SQL_SKIP_SEGMENTS_PREFIX: &str =
    "SELECT segment_id, video_id, cid, hash_full, start_ms, end_ms, video_duration_ms,
            category, action_type, description, votes, vote_score, locked, service
     FROM segments_view
     WHERE hash_prefix4 = ?1 AND service = ?2 AND hidden = 0 AND votes > -2";

/// The same for a prefix of more than four digits: `?3` is what follows the fourth (up to the
/// eighth), `?4` the same with a `g` behind it, which sorts after every hex digit. SponsorBlock
/// for YouTube sends five, so only a sixteenth of the bucket is wanted; with `idx_seg_hash8` only
/// that much is read.
pub const SQL_SKIP_SEGMENTS_LONG_PREFIX: &str =
    "SELECT segment_id, video_id, cid, hash_full, start_ms, end_ms, video_duration_ms,
            category, action_type, description, votes, vote_score, locked, service
     FROM segments_view
     WHERE hash_prefix4 = ?1 AND service = ?2 AND hidden = 0 AND votes > -2
       AND substr(hash_full, 5, 4) >= ?3 AND substr(hash_full, 5, 4) < ?4";

/// `SQL_SKIP_SEGMENTS_PREFIX` for whole-video labels only (`?actionType=full`, which our extension
/// asks for the covers in a list). The small index of the labels says which rows they are, so only
/// those are read from the table and not every segment of the bucket: for Bilibili about one row
/// instead of seven, for YouTube with five digits usually none instead of eighteen. The rows
/// themselves decide everything else, as before: a signed record may carry a label with times or a
/// text, so nothing may be taken for granted here.
pub const SQL_LABEL_SEGMENTS_PREFIX: &str =
    "SELECT segment_id, video_id, cid, hash_full, start_ms, end_ms, video_duration_ms,
            category, action_type, description, votes, vote_score, locked, service
     FROM segments_view INDEXED BY idx_seg_full_labels
     WHERE hash_prefix4 = ?1 AND service = ?2 AND action_type = 'full' AND hidden = 0 AND votes > -2";

/// `SQL_SKIP_SEGMENTS_LONG_PREFIX` for whole-video labels only. (The index holds the hash as well,
/// so labels under other digits are left out before their row is read.)
pub const SQL_LABEL_SEGMENTS_LONG_PREFIX: &str =
    "SELECT segment_id, video_id, cid, hash_full, start_ms, end_ms, video_duration_ms,
            category, action_type, description, votes, vote_score, locked, service
     FROM segments_view INDEXED BY idx_seg_full_labels
     WHERE hash_prefix4 = ?1 AND service = ?2 AND action_type = 'full' AND hidden = 0 AND votes > -2
       AND substr(hash_full, 5, 4) >= ?3 AND substr(hash_full, 5, 4) < ?4";

/// The labels of one site under neighbouring four-digit buckets (`?2` to `?3`, both included): one
/// short piece of `idx_seg_full_labels`. The index is named on purpose (SQLite only). Where it is
/// missing, SQLite would not take the wide `idx_seg_prefix_cover` for a range of buckets but walk
/// every visible segment of the site, half a million on the main network; an error is better.
pub const SQL_VIDEO_LABELS_IN_ONE_PIECE: &str =
    "SELECT segment_id, video_id, cid, hash_full, video_duration_ms,
            category, votes, locked
     FROM segments_view INDEXED BY idx_seg_full_labels
     WHERE action_type = 'full' AND service = ?1 AND hash_prefix4 >= ?2 AND hash_prefix4 <= ?3
       AND hidden = 0 AND votes > -2";

/// Production covering-index SQL for the labels of one four-digit bucket, for PostgreSQL and for a
/// hard-disk node whose `idx_seg_full_labels` is still being built (`idx_seg_prefix_cover`).
pub const SQL_VIDEO_LABELS_PREFIX: &str =
    "SELECT segment_id, video_id, cid, hash_full, video_duration_ms,
            category, votes, locked
     FROM segments_view
     WHERE hash_prefix4 = ?1 AND service = ?2 AND action_type = 'full' AND hidden = 0 AND votes > -2";

fn canonical_query_service(service: &str) -> &str {
    crate::sites::lookup_site(service)
        .map(|s| s.name)
        .unwrap_or(if service.is_empty() {
            crate::sites::DEFAULT_SITE
        } else {
            service
        })
}

/// Check whether `segs` contains any competing non-chapter pair on the same `(cid, action_type)`
/// that ties on `(locked > 0, vote_score.trunc() as i64)`, requiring `has_genesis_base` /
/// `time_submitted_ms` hydration for deterministic Sybil-resistant tie-breaking.
fn video_needs_tie_break_hydration(segs: &[ViewSegmentRow]) -> bool {
    if segs.len() <= 1 {
        return false;
    }
    for i in 0..segs.len() {
        let a = &segs[i];
        if a.action_type == "chapter" {
            continue;
        }
        let a_locked = a.locked > 0;
        let a_tier = a.vote_score.trunc() as i64;
        for b in &segs[(i + 1)..] {
            if b.action_type == "chapter" {
                continue;
            }
            if a.cid == b.cid
                && a.action_type == b.action_type
                && a_locked == (b.locked > 0)
                && a_tier == (b.vote_score.trunc() as i64)
            {
                let competes = a.action_type == "full"
                    || a.action_type == "poi"
                    || (a.category == b.category
                        && overlap_ratio(a.start_ms, a.end_ms, b.start_ms, b.end_ms) >= 0.25);
                if competes {
                    return true;
                }
            }
        }
    }
    false
}

fn hydrate_tie_break_fields<C: DbConn + ?Sized>(
    conn: &C,
    segs: &mut [ViewSegmentRow],
) -> Result<()> {
    for seg in segs.iter_mut() {
        if let Some((hgb, ts)) = conn.query_opt(
            "SELECT has_genesis_base, time_submitted_ms FROM segments_view WHERE segment_id = ?1",
            sql_params![&seg.segment_id],
            |r| Ok((r.get::<i64>(0)?, r.get::<i64>(1)?)),
        )? {
            seg.has_genesis_base = hgb;
            seg.time_submitted_ms = ts;
        }
    }
    Ok(())
}

/// Query segments by 4..=32 hex hash prefix (k-anonymity), grouped by videoID.
pub fn query_by_hash_prefix<C: DbConn + ?Sized>(
    conn: &C,
    prefix: &str,
    categories: &[String],
    action_types: &[String],
    service: &str,
) -> Result<Vec<(String, String, Vec<BsbSegmentDto>)>> {
    let prefix4 = &prefix[..4];
    let req_norm = canonical_query_service(service);
    let mut by_video: HashMap<String, (String, Vec<ViewSegmentRow>)> = HashMap::new();

    let mut push_row = |r: &super::backend::DbRow<'_>| -> Result<()> {
        let seg_service: String = r.get(13)?;
        if !service_matches(&seg_service, req_norm) {
            return Ok(());
        }
        let hash_full: String = r.get(3)?;
        if !hash_full.starts_with(prefix) {
            return Ok(());
        }
        let cat: String = r.get(7)?;
        let act: String = r.get(8)?;
        if !categories.is_empty() && !categories.iter().any(|c| c == &cat) {
            return Ok(());
        }
        if !action_types.is_empty() && !action_types.iter().any(|a| a == &act) {
            return Ok(());
        }
        let row = ViewSegmentRow {
            segment_id: r.get(0)?,
            video_id: r.get(1)?,
            cid: r.get(2)?,
            hash_full: hash_full.clone(),
            start_ms: r.get(4)?,
            end_ms: r.get(5)?,
            video_duration_ms: r.get(6)?,
            category: cat,
            action_type: act,
            description: r.get(9)?,
            votes: r.get(10)?,
            vote_score: r.get(11)?,
            locked: r.get(12)?,
            has_genesis_base: 0,
            time_submitted_ms: 0,
        };
        let entry = by_video
            .entry(row.video_id.clone())
            .or_insert_with(|| (hash_full, Vec::new()));
        entry.1.push(row);
        Ok(())
    };

    let more = &prefix[4..prefix.len().min(8)];
    let end = format!("{more}g");
    let mut read = |bucket: &str, part_of_it: &str| {
        if more.is_empty() {
            conn.query_each(bucket, sql_params![prefix4, req_norm], &mut push_row)
        } else {
            conn.query_each(part_of_it, sql_params![prefix4, req_norm, more, &end], &mut push_row)
        }
    };
    let only_labels = matches!(action_types, [only] if only == "full");
    let through_the_labels = match conn.dialect() {
        _ if !only_labels => None,
        SqlDialect::Sqlite => Some(read(SQL_LABEL_SEGMENTS_PREFIX, SQL_LABEL_SEGMENTS_LONG_PREFIX)),
        // (PostgreSQL finds the index by itself and has no word for naming it.)
        SqlDialect::Postgres => {
            let unnamed = |sql: &str| sql.replace(" INDEXED BY idx_seg_full_labels", "");
            Some(read(&unnamed(SQL_LABEL_SEGMENTS_PREFIX), &unnamed(SQL_LABEL_SEGMENTS_LONG_PREFIX)))
        }
    };
    match through_the_labels {
        Some(Err(e)) if label_index_is_missing(&e) => read(SQL_SKIP_SEGMENTS_PREFIX, SQL_SKIP_SEGMENTS_LONG_PREFIX)?,
        Some(done) => done?,
        None => read(SQL_SKIP_SEGMENTS_PREFIX, SQL_SKIP_SEGMENTS_LONG_PREFIX)?,
    }

    let mut out = Vec::with_capacity(by_video.len());
    for (vid, (h, mut segs)) in by_video {
        if video_needs_tie_break_hydration(&segs) {
            hydrate_tie_break_fields(conn, &mut segs)?;
        }
        let chosen = select_best_overlapping(segs, false);
        let dtos: Vec<BsbSegmentDto> = chosen.into_iter().map(|s| s.to_dto()).collect();
        if !dtos.is_empty() {
            out.push((vid, h, dtos));
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(out)
}

/// Direct query by videoID (and optional cid, matching cid == req OR cid == "").
pub fn query_by_video_id<C: DbConn + ?Sized>(
    conn: &C,
    video_id: &str,
    cid: Option<&str>,
    categories: &[String],
    action_types: &[String],
    service: &str,
) -> Result<Vec<BsbSegmentDto>> {
    let mut segs = Vec::new();
    conn.query_each(
        "SELECT segment_id, video_id, cid, hash_full, start_ms, end_ms, video_duration_ms,
                category, action_type, description, votes, vote_score, locked, service,
                has_genesis_base, time_submitted_ms
         FROM segments_view
         WHERE video_id = ?1 AND hidden = 0 AND votes > -2",
        sql_params![video_id],
        |r| {
            let seg_service: String = r.get(13)?;
            if !service_matches(&seg_service, service) {
                return Ok(());
            }
            let seg_cid: String = r.get(2)?;
            if let Some(req_cid) = cid {
                if !seg_cid.is_empty() && seg_cid != req_cid {
                    return Ok(());
                }
            }
            let cat: String = r.get(7)?;
            let act: String = r.get(8)?;
            if !categories.is_empty() && !categories.iter().any(|c| c == &cat) {
                return Ok(());
            }
            if !action_types.is_empty() && !action_types.iter().any(|a| a == &act) {
                return Ok(());
            }
            segs.push(ViewSegmentRow {
                segment_id: r.get(0)?,
                video_id: r.get(1)?,
                cid: seg_cid,
                hash_full: r.get(3)?,
                start_ms: r.get(4)?,
                end_ms: r.get(5)?,
                video_duration_ms: r.get(6)?,
                category: cat,
                action_type: act,
                description: r.get(9)?,
                votes: r.get(10)?,
                vote_score: r.get(11)?,
                locked: r.get(12)?,
                has_genesis_base: r.get(14)?,
                time_submitted_ms: r.get(15)?,
            });
            Ok(())
        },
    )?;
    let chosen = select_best_overlapping(segs, cid.is_some());
    Ok(chosen.into_iter().map(|s| s.to_dto()).collect())
}

/// Deterministic overlap selection: group overlapping segments of the same (cid, category, action_type)
/// and pick the highest-ranked segment.
/// Ranking resists Sybil anonymous crowd votes (`<= 0.5` on multi-anchor networks) and `0000...`
/// PoW `segment_id` grinding:
/// `locked > truncated_vote_tier > has_genesis_base > earliest time_submitted_ms > exact vote_score > segment_id`.
/// Like mainline, at most ONE full-video label and ONE highlight are returned per cid scope.
fn select_best_overlapping(
    mut segs: Vec<ViewSegmentRow>,
    single_cid_scope: bool,
) -> Vec<ViewSegmentRow> {
    if segs.len() <= 1 {
        return segs;
    }
    let rank = |a: &ViewSegmentRow, b: &ViewSegmentRow| {
        let a_tier = a.vote_score.trunc() as i64;
        let b_tier = b.vote_score.trunc() as i64;
        let time_ord = match (a.time_submitted_ms > 0, b.time_submitted_ms > 0) {
            (true, true) => a.time_submitted_ms.cmp(&b.time_submitted_ms),
            _ => std::cmp::Ordering::Equal,
        };
        (b.locked > 0)
            .cmp(&(a.locked > 0))
            .then(b_tier.cmp(&a_tier))
            .then((b.has_genesis_base > 0).cmp(&(a.has_genesis_base > 0)))
            .then(time_ord)
            .then(
                b.vote_score
                    .partial_cmp(&a.vote_score)
                    .unwrap_or(std::cmp::Ordering::Equal),
            )
            .then(a.segment_id.cmp(&b.segment_id))
    };
    segs.sort_by(|a, b| {
        let cid_ord = if single_cid_scope {
            std::cmp::Ordering::Equal
        } else {
            a.cid.cmp(&b.cid)
        };
        cid_ord
            .then(a.category.cmp(&b.category))
            .then(a.action_type.cmp(&b.action_type))
            .then(rank(a, b))
    });

    let mut chosen: Vec<ViewSegmentRow> = Vec::with_capacity(segs.len());
    // Best full-video label / highlight per cid scope (ranked across categories).
    let mut singles: Vec<ViewSegmentRow> = Vec::new();
    for cand in segs {
        if cand.action_type == "chapter" {
            chosen.push(cand);
            continue;
        }
        if cand.action_type == "full" || cand.action_type == "poi" {
            let slot = singles.iter_mut().find(|ex| {
                ex.action_type == cand.action_type && (single_cid_scope || ex.cid == cand.cid)
            });
            match slot {
                Some(ex) => {
                    if rank(&cand, ex) == std::cmp::Ordering::Less {
                        *ex = cand;
                    }
                }
                None => singles.push(cand),
            }
            continue;
        }
        let overlaps_existing = chosen.iter().any(|ex| {
            (single_cid_scope || ex.cid == cand.cid)
                && ex.category == cand.category
                && ex.action_type == cand.action_type
                && overlap_ratio(ex.start_ms, ex.end_ms, cand.start_ms, cand.end_ms) >= 0.25
        });
        if !overlaps_existing {
            chosen.push(cand);
        }
    }
    chosen.extend(singles);
    chosen.sort_by(|a, b| a.start_ms.cmp(&b.start_ms).then(a.segment_id.cmp(&b.segment_id)));
    chosen
}

fn overlap_ratio(s1: i64, e1: i64, s2: i64, e2: i64) -> f64 {
    let ov = (e1.min(e2) - s1.max(s2)).max(0) as f64;
    let total = (e1.max(e2) - s1.min(s2)).max(1) as f64;
    ov / total
}

#[derive(Debug, Clone, Serialize)]
pub struct BsbVideoLabelItem {
    pub cid: String,
    pub category: String,
    #[serde(rename = "UUID")]
    pub uuid: String,
    pub locked: i64,
    pub votes: i64,
    #[serde(rename = "videoDuration")]
    pub video_duration: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct BsbVideoLabelHashEntry {
    pub cid: String,
    pub category: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct BsbVideoLabelHashGroup {
    #[serde(rename = "videoID")]
    pub video_id: String,
    pub segments: Vec<BsbVideoLabelHashEntry>,
}

/// Mainline `fullVideoPriority` ordering for `actionType = "full"` video labels
/// (`BilibiliSponsorBlock/server/src/config/categoryDefinitions.ts`).
pub fn full_video_label_priority(category: &str) -> Option<u32> {
    match category {
        "sponsor" => Some(0),
        "exclusive_access" => Some(1),
        "selfpromo" => Some(2),
        "aigc_voiceover" | "aigc_script" | "aigc_video" | "aigc_overall" => Some(u32::MAX),
        _ => None,
    }
}

fn choose_video_labels(rows: Vec<ViewSegmentRow>) -> Vec<BsbVideoLabelItem> {
    let mut by_cid: BTreeMap<String, Vec<ViewSegmentRow>> = BTreeMap::new();
    for r in rows {
        if r.action_type == "full" && full_video_label_priority(&r.category).is_some() {
            by_cid.entry(r.cid.clone()).or_default().push(r);
        }
    }
    let mut out = Vec::with_capacity(by_cid.len());
    for (_cid, mut choices) in by_cid {
        if choices.len() > 1 && choices.iter().any(|c| c.locked != 0) {
            choices.retain(|c| c.locked != 0);
        }
        choices.sort_by(|a, b| {
            let pa = full_video_label_priority(&a.category).unwrap_or(u32::MAX);
            let pb = full_video_label_priority(&b.category).unwrap_or(u32::MAX);
            pa.cmp(&pb)
                .then_with(|| b.votes.cmp(&a.votes))
                .then_with(|| a.segment_id.cmp(&b.segment_id))
        });
        if let Some(best) = choices.into_iter().next() {
            out.push(BsbVideoLabelItem {
                cid: best.cid,
                category: best.category,
                uuid: best.segment_id,
                locked: best.locked,
                votes: best.votes,
                video_duration: (best.video_duration_ms as f64) / 1000.0,
            });
        }
    }
    out
}

/// Mainline-compatible `GET /api/videoLabels?videoID=<vid>&service=<svc>`.
pub fn query_video_labels_by_video_id<C: DbConn + ?Sized>(
    conn: &C,
    video_id: &str,
    service: &str,
) -> Result<Vec<BsbVideoLabelItem>> {
    let req_norm = canonical_query_service(service);
    let mut rows = Vec::new();
    conn.query_each(
        "SELECT segment_id, video_id, cid, hash_full, video_duration_ms,
                category, votes, locked
         FROM segments_view
         WHERE video_id = ?1 AND service = ?2 AND action_type = 'full' AND hidden = 0 AND votes > -2",
        sql_params![video_id, req_norm],
        |r| {
            rows.push(video_label_row(r)?);
            Ok(())
        },
    )?;
    Ok(choose_video_labels(rows))
}

/// Is this SQLite's answer that `idx_seg_full_labels` does not exist? (On a hard-disk node that was
/// updated from an older version it is still being built for some minutes after the start.)
fn label_index_is_missing(e: &anyhow::Error) -> bool {
    format!("{e:#}").contains("no such index")
}

/// Hand every label of `service` in `buckets` to `keep`: in one piece where the small index of the
/// labels is there, else bucket by bucket, without those that hold none (more than half of
/// Bilibili's). Whether the index is there is not kept anywhere, the database says so each time.
fn each_label<C: DbConn + ?Sized>(
    conn: &C,
    service: &str,
    buckets: std::ops::RangeInclusive<u16>,
    bitmaps: &crate::db::ServicePrefixBitmaps,
    mut keep: impl FnMut(ViewSegmentRow),
) -> Result<()> {
    let service = canonical_query_service(service);
    let mut row = |r: &DbRow<'_>| {
        keep(video_label_row(r)?);
        Ok(())
    };
    let name = |bucket: u16| format!("{bucket:04x}");
    if conn.dialect() == SqlDialect::Sqlite {
        let ends = (name(*buckets.start()), name(*buckets.end()));
        let read = conn.query_each(SQL_VIDEO_LABELS_IN_ONE_PIECE, sql_params![service, &ends.0, &ends.1], &mut row);
        match read {
            Err(e) if label_index_is_missing(&e) => {} // (Said before the first row.)
            done => return done,
        }
    }
    for bucket in buckets.filter(|b| bitmaps.full_label_may_contain(service, *b)) {
        conn.query_each(SQL_VIDEO_LABELS_PREFIX, sql_params![&name(bucket), service], &mut row)?;
    }
    Ok(())
}

/// Read every label of `service` once and count them. What matters is that the pages of the index
/// pass by (`DbHandle::keep_labels_in_memory`). `None` without that index, and on PostgreSQL.
pub fn read_all_labels_once<C: DbConn + ?Sized>(conn: &C, service: &str) -> Result<Option<i64>> {
    if conn.dialect() != SqlDialect::Sqlite {
        return Ok(None);
    }
    let counted = conn.query_row(
        "SELECT COUNT(*) FROM segments_view INDEXED BY idx_seg_full_labels
         WHERE action_type = 'full' AND service = ?1 AND hidden = 0 AND votes > -2",
        sql_params![canonical_query_service(service)],
        |r| r.get(0),
    );
    match counted {
        Err(e) if label_index_is_missing(&e) => Ok(None),
        n => n.map(Some),
    }
}

/// One row of a label query: the columns of `SQL_VIDEO_LABELS_PREFIX`, in its order.
fn video_label_row(r: &DbRow<'_>) -> Result<ViewSegmentRow> {
    Ok(ViewSegmentRow {
        segment_id: r.get(0)?,
        video_id: r.get(1)?,
        cid: r.get(2)?,
        hash_full: r.get(3)?,
        start_ms: 0,
        end_ms: 0,
        video_duration_ms: r.get(4)?,
        category: r.get(5)?,
        action_type: "full".to_string(),
        description: String::new(),
        votes: r.get(6)?,
        vote_score: 0.0,
        locked: r.get(7)?,
        has_genesis_base: 0,
        time_submitted_ms: 0,
    })
}

/// The four-digit buckets a hash prefix of three or more hex digits falls in: `abcd…` is all in
/// `abcd`, `abc` takes in the sixteen from `abc0` to `abcf`.
pub fn hash_prefix_buckets(prefix: &str) -> std::ops::RangeInclusive<u16> {
    if prefix.len() >= 4 {
        let only = u16::from_str_radix(&prefix[..4], 16).unwrap_or(0);
        only..=only
    } else {
        let first = u16::from_str_radix(prefix, 16).unwrap_or(0) << 4;
        first..=first + 15
    }
}

/// Mainline-compatible `GET /api/videoLabels/{prefix}?service=<svc>`. Three digits are enough here
/// (SponsorBlock asked so up to 5.11.1, the Bilibili extension up to 0.9.4).
pub fn query_video_labels_by_hash<C: DbConn + ?Sized>(
    conn: &C,
    prefix: &str,
    service: &str,
    bitmaps: &crate::db::ServicePrefixBitmaps,
) -> Result<Vec<BsbVideoLabelHashGroup>> {
    let mut by_video: BTreeMap<String, Vec<ViewSegmentRow>> = BTreeMap::new();
    each_label(conn, service, hash_prefix_buckets(prefix), bitmaps, |row| {
        if row.hash_full.starts_with(prefix) {
            by_video.entry(row.video_id.clone()).or_default().push(row);
        }
    })?;

    let mut out = Vec::with_capacity(by_video.len());
    for (video_id, segs) in by_video {
        let chosen = choose_video_labels(segs);
        if !chosen.is_empty() {
            out.push(BsbVideoLabelHashGroup {
                video_id,
                segments: chosen
                    .into_iter()
                    .map(|item| BsbVideoLabelHashEntry {
                        cid: item.cid,
                        category: item.category,
                    })
                    .collect(),
            });
        }
    }
    Ok(out)
}

/// `POST /api/videoLabels/batch`: the labels of the videos in `wanted` (four-digit hash bucket →
/// video ids in it). Every bucket is read as for the prefix endpoint, which needs no table pages
/// (that matters on a hard disk), and only the wanted videos are kept; so a video gets exactly the
/// labels the prefix endpoint gives it, with the fields of `GET /api/videoLabels?videoID=`. Videos
/// without labels are left out of the map.
pub fn query_video_labels_of_videos<C: DbConn + ?Sized>(
    conn: &C,
    wanted: &BTreeMap<u16, Vec<String>>,
    service: &str,
    bitmaps: &crate::db::ServicePrefixBitmaps,
) -> Result<HashMap<String, Vec<BsbVideoLabelItem>>> {
    let mut by_video: HashMap<String, Vec<ViewSegmentRow>> = HashMap::new();
    for (&bucket, ids) in wanted {
        each_label(conn, service, bucket..=bucket, bitmaps, |row| {
            if ids.contains(&row.video_id) {
                by_video.entry(row.video_id.clone()).or_default().push(row);
            }
        })?;
    }
    Ok(by_video
        .into_iter()
        .map(|(video_id, rows)| (video_id, choose_video_labels(rows)))
        .filter(|(_, labels)| !labels.is_empty())
        .collect())
}

/// Soft byte budget for one page of events served to a peer. Together with the protocol's
/// per-event size cap this keeps every page well under the 2 MB the pulling side accepts.
pub const EVENT_PAGE_BYTE_BUDGET: usize = 1_000_000;

/// One page of events for a peer: at most `limit` events and roughly `EVENT_PAGE_BYTE_BUDGET` bytes.
pub struct EventPage {
    pub events: Vec<SignedEvent>,
    /// `ingest_seq` of the last row consumed (cursor for `since_seq` paging).
    pub last_seq: u64,
    /// `event_id` of the last row consumed, even if that row could not be decoded
    /// (cursor for `after_id` paging).
    pub last_id: Option<String>,
    /// True when more matching rows exist beyond this page.
    pub has_more: bool,
}

/// Collect rows into a self-contained page: attaches `pubkey` from `keys` on the first event of
/// each distinct author in the page, and accounts `payload + 3750` + real attached key size so
/// every page stays well under the 2 MB puller cap (`docs/SIGNATURES.md` §4 & §6).
/// `rows` must have been queried with `LIMIT limit + 1`.
fn collect_event_page<C: DbConn + ?Sized>(
    conn: &C,
    sql: &str,
    params: &[SqlParam<'_>],
    limit: usize,
    since_seq: u64,
) -> Result<EventPage> {
    let mut events = Vec::new();
    let mut seen_authors: HashSet<String> = HashSet::new();
    let mut last_seq = since_seq;
    let mut bytes = 0usize;
    let mut consumed = 0usize;
    let mut has_more = false;
    let mut last_id: Option<String> = None;
    conn.query_each(sql, params, |r| {
        if has_more {
            return Ok(());
        }
        if consumed >= limit || (consumed > 0 && bytes >= EVENT_PAGE_BYTE_BUDGET) {
            has_more = true;
            return Ok(());
        }
        consumed += 1;
        last_seq = r.get::<i64>(0)? as u64;
        last_id = Some(r.get::<String>(1)?);
        if let Some((mut ev, payload_len)) = row_to_event(r)? {
            if seen_authors.insert(ev.author.clone()) {
                if let Some(pk_blob) = conn.query_opt(
                    "SELECT pubkey FROM keys WHERE key_id = ?1",
                    sql_params![&ev.author],
                    |kr| kr.get::<Vec<u8>>(0),
                )? {
                    ev.pubkey = Some(base64url_encode(&pk_blob));
                }
            }
            let sig_extra = ev.sig.len().saturating_sub(SIG_B64_LEN_S1);
            let pk_extra = ev.pubkey.as_ref().map(|p| p.len() + 14).unwrap_or(0);
            bytes += payload_len + 3750 + sig_extra + pk_extra;
            events.push(ev);
        }
        Ok(())
    })?;
    Ok(EventPage {
        events,
        last_seq,
        last_id,
        has_more,
    })
}

pub fn query_events_since_seq<C: DbConn + ?Sized>(
    conn: &C,
    since_seq: u64,
    limit: usize,
) -> Result<EventPage> {
    query_events_since_seq_scoped(conn, since_seq, None, limit)
}

/// Cursor-based event page optionally filtered to a set of logical scopes (`"global"`, `"Bilibili"`,
/// `"YouTube"`, ...).
pub fn query_events_since_seq_scoped<C: DbConn + ?Sized>(
    conn: &C,
    since_seq: u64,
    scopes: Option<&[String]>,
    limit: usize,
) -> Result<EventPage> {
    let limit = limit.clamp(1, 500);
    if let Some(scope_list) = scopes {
        if scope_list.is_empty() {
            return Ok(EventPage {
                events: Vec::new(),
                last_seq: since_seq,
                last_id: None,
                has_more: false,
            });
        }
        let mut placeholders = Vec::with_capacity(scope_list.len());
        let mut params: Vec<SqlParam<'_>> = Vec::with_capacity(scope_list.len() + 2);
        params.push(SqlParam::Int(since_seq as i64));
        for (i, s) in scope_list.iter().enumerate() {
            placeholders.push(format!("?{}", i + 2));
            params.push(SqlParam::Text(s.as_str()));
        }
        let lim_idx = scope_list.len() + 2;
        params.push(SqlParam::Int((limit + 1) as i64));
        let sql = format!(
            "SELECT ingest_seq, event_id, v, kind, origin, author, created_at, payload_json, pow_nonce, sig
             FROM events
             WHERE ingest_seq > ?1 AND scope IN ({})
             ORDER BY ingest_seq ASC
             LIMIT ?{lim_idx}",
            placeholders.join(",")
        );
        return collect_event_page(conn, &sql, &params, limit, since_seq);
    }
    collect_event_page(
        conn,
        "SELECT ingest_seq, event_id, v, kind, origin, author, created_at, payload_json, pow_nonce, sig
         FROM events
         WHERE ingest_seq > ?1
         ORDER BY ingest_seq ASC
         LIMIT ?2",
        sql_params![since_seq as i64, (limit + 1) as i64],
        limit,
        since_seq,
    )
}

/// Query events matching a 1..=4 hex `bucket4` prefix (last 2 bytes of `event_id`),
/// with deterministic `(bucket4, event_id)` keyset pagination via `after_id`.
pub fn query_events_by_bucket<C: DbConn + ?Sized>(
    conn: &C,
    bucket_prefix: &str,
    after_id: Option<&str>,
    limit: usize,
) -> Result<EventPage> {
    query_events_by_bucket_scoped(conn, None, bucket_prefix, after_id, limit)
}

/// Bucket query optionally scoped to a single logical scope (`"global"` or canonical site name),
/// served directly via `idx_ev_scope_bucket_eid`.
pub fn query_events_by_bucket_scoped<C: DbConn + ?Sized>(
    conn: &C,
    scope: Option<&str>,
    bucket_prefix: &str,
    after_id: Option<&str>,
    limit: usize,
) -> Result<EventPage> {
    let limit = limit.clamp(1, 500);
    let bp = &bucket_prefix[..bucket_prefix.len().min(4)];
    let lo = format!("{bp}{}", "0".repeat(4 - bp.len()));
    let hi = format!("{bp}{}", "f".repeat(4 - bp.len()));

    match (scope, after_id.filter(|s| s.len() == 64 && s.is_ascii())) {
        (Some(sc), Some(aid)) => {
            let ab4 = event_bucket4(aid);
            collect_event_page(
                conn,
                "SELECT ingest_seq, event_id, v, kind, origin, author, created_at, payload_json, pow_nonce, sig
                 FROM events
                 WHERE scope = ?1 AND bucket4 >= ?2 AND bucket4 <= ?3
                   AND (bucket4 > ?4 OR (bucket4 = ?4 AND event_id > ?5))
                 ORDER BY bucket4 ASC, event_id ASC
                 LIMIT ?6",
                sql_params![sc, lo, hi, ab4, aid, (limit + 1) as i64],
                limit,
                0,
            )
        }
        (Some(sc), None) => collect_event_page(
            conn,
            "SELECT ingest_seq, event_id, v, kind, origin, author, created_at, payload_json, pow_nonce, sig
             FROM events
             WHERE scope = ?1 AND bucket4 >= ?2 AND bucket4 <= ?3
             ORDER BY bucket4 ASC, event_id ASC
             LIMIT ?4",
            sql_params![sc, lo, hi, (limit + 1) as i64],
            limit,
            0,
        ),
        (None, Some(aid)) => {
            let ab4 = event_bucket4(aid);
            collect_event_page(
                conn,
                "SELECT ingest_seq, event_id, v, kind, origin, author, created_at, payload_json, pow_nonce, sig
                 FROM events
                 WHERE bucket4 >= ?1 AND bucket4 <= ?2
                   AND (bucket4 > ?3 OR (bucket4 = ?3 AND event_id > ?4))
                 ORDER BY bucket4 ASC, event_id ASC
                 LIMIT ?5",
                sql_params![lo, hi, ab4, aid, (limit + 1) as i64],
                limit,
                0,
            )
        }
        (None, None) => collect_event_page(
            conn,
            "SELECT ingest_seq, event_id, v, kind, origin, author, created_at, payload_json, pow_nonce, sig
             FROM events
             WHERE bucket4 >= ?1 AND bucket4 <= ?2
             ORDER BY bucket4 ASC, event_id ASC
             LIMIT ?3",
            sql_params![lo, hi, (limit + 1) as i64],
            limit,
            0,
        ),
    }
}

pub fn query_events_by_ids<C: DbConn + ?Sized>(conn: &C, ids: &[String]) -> Result<Vec<SignedEvent>> {
    let mut out = Vec::new();
    let mut seen_authors: HashSet<String> = HashSet::new();
    let mut bytes = 0usize;
    for id in ids.iter().take(100) {
        if bytes >= EVENT_PAGE_BYTE_BUDGET {
            break;
        }
        if let Some((mut ev, payload_len)) = conn
            .query_opt(
                "SELECT ingest_seq, event_id, v, kind, origin, author, created_at, payload_json, pow_nonce, sig
                 FROM events WHERE event_id = ?1",
                sql_params![id],
                |r| row_to_event(r),
            )?
            .flatten()
        {
            if seen_authors.insert(ev.author.clone()) {
                if let Some(pk_blob) = conn.query_opt(
                    "SELECT pubkey FROM keys WHERE key_id = ?1",
                    sql_params![&ev.author],
                    |kr| kr.get::<Vec<u8>>(0),
                )? {
                    ev.pubkey = Some(base64url_encode(&pk_blob));
                }
            }
            let sig_extra = ev.sig.len().saturating_sub(SIG_B64_LEN_S1);
            let pk_extra = ev.pubkey.as_ref().map(|p| p.len() + 14).unwrap_or(0);
            bytes += payload_len + 3750 + sig_extra + pk_extra;
            out.push(ev);
        }
    }
    Ok(out)
}

pub fn query_recent_events<C: DbConn + ?Sized>(conn: &C, limit: usize) -> Result<Vec<RecentEventRow>> {
    let limit = limit.clamp(1, 200);
    conn.query_collect(
        "SELECT ingest_seq, event_id, kind, origin, author, legacy_user_hash, created_at, received_at, video_id, target_uuid
         FROM events
         ORDER BY ingest_seq DESC
         LIMIT ?1",
        sql_params![limit as i64],
        |r| {
            Ok(RecentEventRow {
                ingest_seq: r.get::<i64>(0)?.max(0) as u64,
                event_id: r.get(1)?,
                kind: r.get(2)?,
                origin: r.get(3)?,
                author: r.get(4)?,
                legacy_user_hash: r.get(5)?,
                created_at: r.get::<i64>(6)?.max(0) as u64,
                received_at: r.get::<i64>(7)?.max(0) as u64,
                video_id: r.get(8)?,
                target_uuid: r.get(9)?,
            })
        },
    )
}

/// What one voter currently has on record for one segment.
#[derive(Debug, Clone)]
pub struct VoterState {
    pub next_rev: u32,
    pub current: Option<(VoteType, Option<String>)>,
}

/// Look up a voter's vote history on one segment (served by `idx_ev_target_author`).
pub fn voter_state<C: DbConn + ?Sized>(
    conn: &C,
    author: &str,
    target_uuid: &str,
    legacy_user_hash: Option<&str>,
) -> Result<VoterState> {
    let mut best: Option<(u32, i64, String, SegmentVotePayload)> = None;
    conn.query_each(
        "SELECT event_id, created_at, payload_json FROM events
         WHERE target_uuid = ?1 AND author = ?2 AND kind = 'segment.vote'",
        sql_params![target_uuid, author],
        |r| {
            let eid: String = r.get(0)?;
            let created_at: i64 = r.get(1)?;
            let raw: String = r.get(2)?;
            let Ok(p) = serde_json::from_str::<SegmentVotePayload>(&raw) else {
                return Ok(());
            };
            if p.legacy_user_hash.as_deref() != legacy_user_hash {
                return Ok(());
            }
            let better = match &best {
                None => true,
                Some((rev, ts, id, _)) => (p.rev, created_at, &eid) > (*rev, *ts, id),
            };
            if better {
                best = Some((p.rev, created_at, eid, p));
            }
            Ok(())
        },
    )?;
    Ok(match best {
        None => VoterState {
            next_rev: 1,
            current: None,
        },
        Some((rev, _, _, p)) => VoterState {
            next_rev: rev.saturating_add(1).min(crate::protocol::MAX_VOTE_REV),
            current: Some((p.vote_type, p.category)),
        },
    })
}

/// Minimal facts about a materialized segment, for the legacy bridge's local admission rules.
#[derive(Debug, Clone)]
pub struct SegmentBrief {
    pub video_id: String,
    pub category: String,
    pub contributor_id: String,
    pub service: String,
}

pub fn segment_brief<C: DbConn + ?Sized>(conn: &C, segment_id: &str) -> Result<Option<SegmentBrief>> {
    conn.query_opt(
        "SELECT video_id, category, contributor_id, service FROM segments_view WHERE segment_id = ?1",
        sql_params![segment_id],
        |r| {
            Ok(SegmentBrief {
                video_id: r.get(0)?,
                category: r.get(1)?,
                contributor_id: r.get(2)?,
                service: r.get(3)?,
            })
        },
    )
}

pub fn user_has_visible_submission<C: DbConn + ?Sized>(
    conn: &C,
    contributor_ids: &[&str],
    category: &str,
) -> Result<bool> {
    for id in contributor_ids {
        if conn
            .query_opt(
                "SELECT 1 FROM segments_view
                 WHERE contributor_id = ?1 AND category = ?2 AND hidden = 0 AND votes > -2 LIMIT 1",
                sql_params![*id, category],
                |_| Ok(true),
            )?
            .unwrap_or(false)
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// A regular contributor, as a bridge's door sees a legacy user: at least this many segments in
/// service, each submitted at least this long ago.
pub const LEGACY_REGULAR_MIN_SEGMENTS: usize = 5;
pub const LEGACY_REGULAR_MIN_AGE_MS: u64 = 7 * 86_400_000;
/// The door reads at most this many of a user's segments to find out (first a few, which is
/// enough for almost everybody who is one).
const LEGACY_REGULAR_READS: [i64; 2] = [20, 200];

/// Does this legacy user (under any of the ids a bridge knows them by) have
/// `LEGACY_REGULAR_MIN_SEGMENTS` segments in service that are `LEGACY_REGULAR_MIN_AGE_MS` old?
/// A door policy, not a rule of the network: the read is bounded, so a user with very many
/// segments of which very few are in service may be missed.
pub fn legacy_user_is_regular<C: DbConn + ?Sized>(
    conn: &C,
    contributor_ids: &[&str],
    now_ms: u64,
) -> Result<bool> {
    let before = now_ms.saturating_sub(LEGACY_REGULAR_MIN_AGE_MS) as i64;
    for limit in LEGACY_REGULAR_READS {
        let (mut standing, mut read) = (0usize, 0i64);
        for id in contributor_ids {
            conn.query_each(
                "SELECT hidden, votes, time_submitted_ms FROM segments_view
                 WHERE contributor_id = ?1 LIMIT ?2",
                sql_params![*id, limit],
                |r| {
                    read += 1;
                    let (hidden, votes, at): (i64, i64, i64) = (r.get(0)?, r.get(1)?, r.get(2)?);
                    if hidden == 0 && votes > -2 && at <= before {
                        standing += 1;
                    }
                    Ok(())
                },
            )?;
        }
        if standing >= LEGACY_REGULAR_MIN_SEGMENTS {
            return Ok(true);
        }
        // Everything this user has was read: no need for the larger read.
        if read < limit {
            return Ok(false);
        }
    }
    Ok(false)
}

/// How many of a contributor's segments since the genesis data the standing scan reads (newest
/// first), and of how many of those it asks whether they were voted out.
const STANDING_FED_ROWS: i64 = 200;
const STANDING_RECENT_ROWS: u32 = 50;
/// How many rows it reads to find segments of the genesis data.
pub const STANDING_GENESIS_ROWS: i64 = 200;
/// The same on a node whose database is on a spinning disk, where every row is a seek.
pub const STANDING_GENESIS_ROWS_HDD: i64 = 50;

/// What the records say about a contributor (a key id, or the ids a legacy user is known by),
/// for the door of this node (`crate::risk`): how many segments stand, and how many of the
/// newest were voted out. Both reads are bounded, whatever the contributor has.
///
/// "This node has had it for 7 days" asks the day a record ARRIVED where there is one: the date
/// in a record is written by its author. (Segments of the genesis data have their own date only.)
pub fn contributor_standing<C: DbConn + ?Sized>(
    conn: &C,
    contributor_ids: &[&str],
    now_ms: u64,
    genesis_rows: i64,
) -> Result<crate::risk::Standing> {
    let before = now_ms.saturating_sub(LEGACY_REGULAR_MIN_AGE_MS) as i64;
    let in_service = |hidden: i64, votes: i64| hidden == 0 && votes > -2;
    let mut out = crate::risk::Standing::default();
    for id in contributor_ids {
        conn.query_each(
            "SELECT s.hidden, s.votes, COALESCE(e.received_at, s.time_submitted_ms)
             FROM segments_view s LEFT JOIN events e ON e.event_id = s.segment_id
             WHERE s.contributor_id = ?1 AND s.origin != 'genesis'
             ORDER BY s.time_submitted_ms DESC, s.segment_id ASC LIMIT ?2",
            sql_params![*id, STANDING_FED_ROWS],
            |r| {
                let (hidden, votes, at): (i64, i64, i64) = (r.get(0)?, r.get(1)?, r.get(2)?);
                if out.recent < STANDING_RECENT_ROWS {
                    out.recent += 1;
                    if hidden != 0 || votes < 0 {
                        out.recent_bad += 1;
                    }
                }
                if in_service(hidden, votes) && at <= before {
                    out.standing += 1;
                }
                Ok(())
            },
        )?;
    }
    if (out.standing as usize) < LEGACY_REGULAR_MIN_SEGMENTS {
        for id in contributor_ids {
            // (No `origin = 'genesis'` in the query: with it, a contributor with very many
            // newer segments and none in the genesis data would be read to the end.)
            conn.query_each(
                "SELECT hidden, votes, time_submitted_ms, origin FROM segments_view
                 WHERE contributor_id = ?1 LIMIT ?2",
                sql_params![*id, genesis_rows.max(1)],
                |r| {
                    let (hidden, votes, at): (i64, i64, i64) = (r.get(0)?, r.get(1)?, r.get(2)?);
                    let origin: String = r.get(3)?;
                    if origin == "genesis" && in_service(hidden, votes) && at <= before {
                        out.standing += 1;
                    }
                    Ok(())
                },
            )?;
        }
    }
    Ok(out)
}

/// The other bridges through which this legacy user has a vote in force on `target_uuid`
/// (their newest there is not "undo").
pub fn other_bridges_voted_through<C: DbConn + ?Sized>(
    conn: &C,
    target_uuid: &str,
    legacy_user_hash: &str,
    own_bridge: &str,
) -> Result<Vec<String>> {
    let mut authors: BTreeSet<String> = BTreeSet::new();
    conn.query_each(
        "SELECT author, legacy_user_hash FROM events
         WHERE target_uuid = ?1 AND kind = 'segment.vote' AND origin = 'bridge'",
        sql_params![target_uuid],
        |r| {
            let author: String = r.get(0)?;
            let lh: Option<String> = r.get(1)?;
            if author != own_bridge && lh.as_deref() == Some(legacy_user_hash) {
                authors.insert(author);
            }
            Ok(())
        },
    )?;
    let mut out = Vec::new();
    for author in authors {
        let state = voter_state(conn, &author, target_uuid, Some(legacy_user_hash))?;
        if matches!(state.current, Some((vt, _)) if vt != VoteType::Undo) {
            out.push(author);
        }
    }
    Ok(out)
}

pub fn find_duplicate_segment<C: DbConn + ?Sized>(
    conn: &C,
    service: &str,
    video_id: &str,
    cid: &str,
    start_ms: u64,
    end_ms: u64,
    category: &str,
    action_type: &str,
) -> Result<Option<String>> {
    conn.query_opt(
        "SELECT segment_id FROM segments_view
         WHERE service = ?1 AND video_id = ?2 AND cid = ?3 AND start_ms = ?4 AND end_ms = ?5
           AND category = ?6 AND action_type = ?7 AND hidden = 0 AND votes > -2
         LIMIT 1",
        sql_params![
            service,
            video_id,
            cid,
            start_ms as i64,
            end_ms as i64,
            category,
            action_type
        ],
        |r| r.get(0),
    )
}

/// What unpinned peers brought (`event_sources`): per peer how many records of unknown authors,
/// of how many authors, and when the last one came.
pub fn event_sources_by_peer<C: DbConn + ?Sized>(conn: &C) -> Result<Vec<(String, i64, i64, i64)>> {
    let mut out = Vec::new();
    conn.query_each(
        "SELECT s.peer_url, COUNT(*), COUNT(DISTINCT e.author), MAX(s.received_at)
         FROM event_sources s JOIN events e ON e.event_id = s.event_id
         GROUP BY s.peer_url ORDER BY COUNT(*) DESC, s.peer_url LIMIT 200",
        sql_params![],
        |r| {
            out.push((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?));
            Ok(())
        },
    )?;
    Ok(out)
}

/// The authors of the records one unpinned peer brought, with how many records each.
pub fn event_source_authors<C: DbConn + ?Sized>(conn: &C, peer_url: &str) -> Result<Vec<(String, i64)>> {
    let mut out = Vec::new();
    conn.query_each(
        "SELECT e.author, COUNT(*) FROM event_sources s JOIN events e ON e.event_id = s.event_id
         WHERE s.peer_url = ?1 GROUP BY e.author ORDER BY COUNT(*) DESC, e.author LIMIT 5000",
        sql_params![peer_url],
        |r| {
            out.push((r.get(0)?, r.get(1)?));
            Ok(())
        },
    )?;
    Ok(out)
}

/// Did this key already submit exactly this segment (whatever became of it)?
pub fn own_duplicate_segment<C: DbConn + ?Sized>(
    conn: &C,
    author: &str,
    p: &SegmentSubmitPayload,
) -> Result<bool> {
    Ok(conn
        .query_opt(
            "SELECT 1 FROM segments_view
             WHERE service = ?1 AND video_id = ?2 AND cid = ?3 AND start_ms = ?4 AND end_ms = ?5
               AND category = ?6 AND action_type = ?7 AND author = ?8
             LIMIT 1",
            sql_params![
                p.service.as_str(),
                p.video_id.as_str(),
                p.cid.as_str(),
                p.start_ms as i64,
                p.end_ms as i64,
                p.category.as_str(),
                p.action_type.as_str(),
                author
            ],
            |_| Ok(true),
        )?
        .unwrap_or(false))
}

/// Whose segment this is, as the contributor lists know them (a key id, a legacy user's id).
pub fn segment_contributor<C: DbConn + ?Sized>(conn: &C, segment_id: &str) -> Result<Option<String>> {
    conn.query_opt(
        "SELECT contributor_id FROM segments_view WHERE segment_id = ?1",
        sql_params![segment_id],
        |r| r.get(0),
    )
}

pub fn category_lock_reason<C: DbConn + ?Sized>(
    conn: &C,
    trust: &TrustSnapshot,
    service: &str,
    video_id: &str,
    category: &str,
    action_type: &str,
) -> Result<Option<String>> {
    if let Some(reason) = conn.query_opt(
        "SELECT reason FROM genesis_lock_categories
         WHERE scope = ?1 AND video_id = ?2 AND category = ?3 AND action_type = ?4
         ORDER BY length(reason) DESC, reason DESC
         LIMIT 1",
        sql_params![service, video_id, category, action_type],
        |r| r.get::<String>(0),
    )? {
        return Ok(Some(reason));
    }
    if trust.is_category_locked(service, video_id, category) {
        return Ok(Some(String::new()));
    }
    Ok(None)
}

#[allow(dead_code)]
pub fn count_recent_events_by_author<C: DbConn + ?Sized>(
    conn: &C,
    author: &str,
    kind: EventKind,
    since_ms: u64,
) -> Result<u32> {
    let cnt: i64 = conn.query_row(
        "SELECT COUNT(*) FROM events WHERE author = ?1 AND kind = ?2 AND received_at >= ?3",
        sql_params![author, kind.as_str(), since_ms as i64],
        |r| r.get(0),
    )?;
    Ok(cnt as u32)
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DbNetworkBreakdown {
    pub visible_segments: u64,
    pub hidden_segments: u64,
    pub genesis_segments: u64,
    pub federated_segments: u64,
    pub unique_videos: u64,
    pub unique_authors: u64,
    pub total_views: u64,
    pub events_by_kind: HashMap<String, u64>,
    pub events_by_origin: HashMap<String, u64>,
}

pub fn query_network_breakdown<C: DbConn + ?Sized>(conn: &C) -> Result<DbNetworkBreakdown> {
    query_network_breakdown_with_baseline(conn, None)
}

pub fn query_network_breakdown_with_baseline<C: DbConn + ?Sized>(
    conn: &C,
    baseline: Option<&crate::db::stats::GenesisStatsBaseline>,
) -> Result<DbNetworkBreakdown> {
    let mut b = DbNetworkBreakdown::default();
    if let Some((b_all, base)) = baseline.and_then(|b| b.global_scope().map(|s| (b, s))) {
        let _snap = crate::db::stats::ReadSnapshotGuard::enter(conn)?;
        let delta = b_all.cached_view_delta(conn, None)?;
        let total_segs = base.all_segments.saturating_add(delta.federated_total_count);
        let vis = (base.not_hidden_segments as i64 + delta.d_not_hidden_segments).max(0) as u64;
        b.visible_segments = vis;
        b.hidden_segments = total_segs.saturating_sub(vis);
        b.total_views = (base.all_base_views + delta.d_all_views).max(0) as u64;
        b.unique_videos = delta.adjust_all_videos_cached(conn, "", base, Some(b_all))?;
        b.genesis_segments = base.all_segments;
        b.federated_segments = delta.federated_total_count;
    } else {
        let (vis, hid, views, vids): (i64, i64, i64, i64) = conn.query_row(
            "SELECT
                CAST(COALESCE(SUM(CASE WHEN hidden = 0 THEN 1 ELSE 0 END), 0) AS BIGINT),
                CAST(COALESCE(SUM(CASE WHEN hidden != 0 THEN 1 ELSE 0 END), 0) AS BIGINT),
                CAST(COALESCE(SUM(views), 0) AS BIGINT),
                COUNT(DISTINCT video_id)
             FROM segments_view",
            sql_params![],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )?;
        b.visible_segments = vis as u64;
        b.hidden_segments = hid as u64;
        b.total_views = views as u64;
        b.unique_videos = vids as u64;

        let (gen_cnt, fed_cnt): (i64, i64) = conn.query_row(
            "SELECT
                CAST(COALESCE(SUM(CASE WHEN origin = 'genesis' THEN 1 ELSE 0 END), 0) AS BIGINT),
                CAST(COALESCE(SUM(CASE WHEN origin != 'genesis' THEN 1 ELSE 0 END), 0) AS BIGINT)
             FROM segments_view",
            sql_params![],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        b.genesis_segments = gen_cnt as u64;
        b.federated_segments = fed_cnt as u64;
    }

    let authors: i64 =
        conn.query_row("SELECT COUNT(DISTINCT author) FROM events", sql_params![], |r| r.get(0))?;
    b.unique_authors = authors as u64;

    conn.query_each(
        "SELECT kind, COUNT(*) FROM events GROUP BY kind",
        sql_params![],
        |r| {
            b.events_by_kind
                .insert(r.get::<String>(0)?, r.get::<i64>(1)? as u64);
            Ok(())
        },
    )?;
    conn.query_each(
        "SELECT origin, COUNT(*) FROM events GROUP BY origin",
        sql_params![],
        |r| {
            b.events_by_origin
                .insert(r.get::<String>(0)?, r.get::<i64>(1)? as u64);
            Ok(())
        },
    )?;

    Ok(b)
}

#[allow(dead_code)]
pub fn query_total_stats<C: DbConn + ?Sized>(conn: &C) -> Result<(u64, u64, u64)> {
    let (total_segments, total_views): (i64, i64) = conn.query_row(
        "SELECT COUNT(*), CAST(COALESCE(SUM(views), 0) AS BIGINT) FROM segments_view WHERE hidden = 0",
        sql_params![],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    let total_events: i64 =
        conn.query_row("SELECT COUNT(*) FROM events", sql_params![], |r| r.get(0))?;
    Ok((total_segments as u64, total_views as u64, total_events as u64))
}

/// Fast indexed prefix lookup for `GET /api/segmentID?UUID=<partial>&videoID=<vid>[&service=<svc>]`.
/// Uses `idx_seg_video_all(video_id, cid)` and matches prefix in Rust (immune to SQL LIKE wildcards).
pub fn query_segment_id_by_prefix<C: DbConn + ?Sized>(
    conn: &C,
    video_id: &str,
    partial_uuid: &str,
    service_filter: Option<&str>,
) -> Result<Option<String>> {
    let mut found: Option<String> = None;
    conn.query_each(
        "SELECT segment_id, service
         FROM segments_view
         WHERE video_id = ?1
         ORDER BY segment_id ASC",
        sql_params![video_id],
        |r| {
            if found.is_some() {
                return Ok(());
            }
            let seg_id: String = r.get(0)?;
            let svc: String = r.get(1)?;
            if service_filter.map(|req| req != svc).unwrap_or(false) {
                return Ok(());
            }
            if seg_id.starts_with(partial_uuid) {
                found = Some(seg_id);
            }
            Ok(())
        },
    )?;
    Ok(found)
}

/// Fast indexed lookup for `GET /api/chapterNames?description=<q>&videoID=<vid>[&service=<svc>]`.
/// Queries only the single video via `idx_seg_video_all` (never scans 19M+ genesis rows).
pub fn query_chapter_names_for_video<C: DbConn + ?Sized>(
    conn: &C,
    video_id: &str,
    description_query: &str,
    service_filter: Option<&str>,
    limit: usize,
) -> Result<Vec<String>> {
    let needle = description_query.trim().to_lowercase();
    if needle.is_empty() || limit == 0 {
        return Ok(Vec::new());
    }
    let mut by_desc: HashMap<String, i64> = HashMap::new();
    conn.query_each(
        "SELECT description, votes, locked, service
         FROM segments_view
         WHERE video_id = ?1 AND hidden = 0 AND description != ''",
        sql_params![video_id],
        |r| {
            let desc: String = r.get(0)?;
            let votes: i64 = r.get(1)?;
            let locked: i64 = r.get(2)?;
            let svc: String = r.get(3)?;
            if locked == 0 && votes < 0 {
                return Ok(());
            }
            if service_filter.map(|req| req != svc).unwrap_or(false) {
                return Ok(());
            }
            if desc.to_lowercase().contains(&needle) {
                let entry = by_desc.entry(desc).or_insert(0);
                *entry = entry.saturating_add(votes);
            }
            Ok(())
        },
    )?;
    let mut items: Vec<(String, i64)> = by_desc.into_iter().collect();
    items.sort_unstable_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    items.truncate(limit);
    Ok(items.into_iter().map(|(d, _)| d).collect())
}

pub fn load_peer_cursor<C: DbConn + ?Sized>(
    conn: &C,
    peer_url: &str,
) -> Result<(String, u64, u32, u32)> {
    let res = conn.query_opt(
        "SELECT peer_pubkey, last_seq, fail_count, bad_score FROM peer_cursors WHERE peer_url = ?1",
        sql_params![peer_url],
        |r| {
            Ok((
                r.get::<String>(0)?,
                r.get::<i64>(1)? as u64,
                r.get::<i64>(2)? as u32,
                r.get::<i64>(3)? as u32,
            ))
        },
    )?;
    Ok(res.unwrap_or((String::new(), 0, 0, 0)))
}

/// Decode one `events` row; also returns `payload_json.len()` for byte-budgeted paging.
fn row_to_event(r: &DbRow<'_>) -> Result<Option<(SignedEvent, usize)>> {
    let event_id: String = r.get(1)?;
    let v = r.get::<i64>(2)? as u32;
    let kind_s: String = r.get(3)?;
    let origin_s: String = r.get(4)?;
    let author: String = r.get(5)?;
    let created_at = r.get::<i64>(6)? as u64;
    let payload_json: String = r.get(7)?;
    let pow_nonce = r.get::<i64>(8)? as u64;
    let sig: String = r.get(9)?;

    let kind: EventKind = match serde_json::from_value(serde_json::Value::String(kind_s)) {
        Ok(k) => k,
        Err(_) => return Ok(None),
    };
    let origin: EventOrigin = match serde_json::from_value(serde_json::Value::String(origin_s)) {
        Ok(o) => o,
        Err(_) => return Ok(None),
    };
    let payload: serde_json::Value = match serde_json::from_str(&payload_json) {
        Ok(p) => p,
        Err(_) => return Ok(None),
    };
    let payload_len = payload_json.len();
    Ok(Some((
        SignedEvent {
            v,
            kind,
            origin,
            author,
            created_at,
            payload,
            pow_nonce,
            event_id,
            sig,
            pubkey: None,
        },
        payload_len,
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(id: &str, cid: &str, cat: &str, act: &str, start: i64, end: i64, score: f64, locked: i64) -> ViewSegmentRow {
        ViewSegmentRow {
            segment_id: id.into(),
            video_id: "BV1".into(),
            cid: cid.into(),
            hash_full: String::new(),
            start_ms: start,
            end_ms: end,
            video_duration_ms: 0,
            category: cat.into(),
            action_type: act.into(),
            description: String::new(),
            votes: score as i64,
            vote_score: score,
            locked,
            has_genesis_base: 0,
            time_submitted_ms: 0,
        }
    }

    #[test]
    fn at_most_one_full_label_and_one_highlight_per_cid() {
        let segs = vec![
            row("full-low", "1", "sponsor", "full", 0, 0, 1.0, 0),
            row("full-high", "1", "selfpromo", "full", 0, 0, 5.0, 0),
            row("full-other-cid", "2", "sponsor", "full", 0, 0, 0.0, 0),
            row("poi-a", "1", "poi_highlight", "poi", 30_000, 30_000, 2.0, 0),
            row("poi-b", "1", "poi_highlight", "poi", 90_000, 90_000, 0.0, 1),
            row("skip-1", "1", "sponsor", "skip", 10_000, 20_000, 1.0, 0),
            row("skip-1-dup", "1", "sponsor", "skip", 10_500, 20_000, 0.0, 0),
            row("chapter-1", "1", "chapter", "chapter", 0, 5_000, 0.0, 0),
            row("chapter-2", "1", "chapter", "chapter", 0, 5_000, 0.0, 0),
        ];
        let mut ids: Vec<String> = select_best_overlapping(segs, false)
            .into_iter()
            .map(|s| s.segment_id)
            .collect();
        ids.sort();
        assert_eq!(
            ids,
            vec!["chapter-1", "chapter-2", "full-high", "full-other-cid", "poi-b", "skip-1"]
        );
    }
}
