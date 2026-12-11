use crate::crypto::{base64url_encode, parse_hex_32, video_id_sha256_hex, SIG_B64_LEN_S1};
use crate::db::{IngestOutcome, IngestSource};
use crate::protocol::{
    event_bucket4, CidMigratePayload, CouncilAppointPayload, CouncilProposePayload,
    CouncilVotePayload, EventKind, EventOrigin, ParsedPayload, ReconcileIndex,
    SegmentSubmitPayload, SegmentVotePayload, SignedEvent, TrustAttestPayload, VoteType,
};
use crate::council::{ChainState, CouncilEvent, CouncilRules};
use crate::trust::{Attestation, AuthorStanding, MembershipRules, TrustDiff, TrustSnapshot};
use anyhow::Result;
use rusqlite::{Connection, OptionalExtension};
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
pub fn load_council_records<'a, I>(conn: &Connection, authors: I) -> Result<Vec<CouncilEvent>>
where
    I: IntoIterator<Item = &'a String>,
{
    let mut out = Vec::new();
    let mut stmt = conn.prepare(
        "SELECT event_id, payload_json FROM events WHERE kind = 'council.appoint' AND author = ?1",
    )?;
    for key in authors {
        let mut rows = stmt.query([key])?;
        while let Some(r) = rows.next()? {
            let raw: String = r.get(1)?;
            if let Ok(p) = serde_json::from_str::<CouncilAppointPayload>(&raw) {
                if p.seq == 0 && p.epoch >= 1 {
                    out.push(CouncilEvent::Appoint {
                        event_id: r.get(0)?,
                        author: key.clone(),
                        network: p.network,
                        epoch: p.epoch,
                        anchors: p.anchors,
                    });
                }
            }
        }
    }
    Ok(out)
}

/// Every stored council record (`council.appoint`, `council.propose`, `council.vote`), whoever
/// signed it (offline tools only: a running node reads only the records of keys that can matter).
pub fn load_all_council_records(conn: &Connection) -> Result<Vec<CouncilEvent>> {
    let mut out = Vec::new();
    let mut stmt = conn.prepare(
        "SELECT event_id, kind, author, created_at, payload_json FROM events
         WHERE kind IN ('council.appoint', 'council.propose', 'council.vote')",
    )?;
    let mut rows = stmt.query([])?;
    while let Some(r) = rows.next()? {
        let event_id: String = r.get(0)?;
        let kind: String = r.get(1)?;
        let author: String = r.get(2)?;
        let created_at = r.get::<_, i64>(3)?.max(0) as u64;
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
                            anchors: p.anchors,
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
                        add: p.add,
                        remove: p.remove,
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
    }
    Ok(out)
}

/// The indexed SQL statements [`load_council_wanted`] runs:
/// 1. Genesis appointments of a genesis key (`idx_ev_council`)
/// 2. Independent resolutions of a member in `(network, epoch)` since `min_created_at_ms` (`idx_ev_council`)
/// 3. Explicit ballots on a `resolution_id` by a member (`idx_ev_target_author`)
pub fn council_statements() -> [(&'static str, String); 3] {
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

/// Load the exact governance records requested by [`crate::council::Wanted`], going strictly
/// through `idx_ev_council`, `sqlite_autoindex_events_1`, and `idx_ev_target_author`.
pub fn load_council_wanted(conn: &Connection, w: &crate::council::Wanted) -> Result<Vec<CouncilEvent>> {
    let mut out = Vec::new();
    let [(_, genesis_sql), (_, propose_sql), (_, vote_sql)] = council_statements();

    // 1. Genesis appointments (`seq == 0`, `epoch >= 1`).
    if !w.genesis_keys.is_empty() {
        let mut genesis = conn.prepare(&genesis_sql)?;
        for key in &w.genesis_keys {
            let mut rows = genesis.query([key])?;
            while let Some(r) = rows.next()? {
                let raw: String = r.get(2)?;
                if let Ok(p) = serde_json::from_str::<CouncilAppointPayload>(&raw) {
                    if p.seq == 0 && p.epoch >= 1 {
                        out.push(CouncilEvent::Appoint {
                            event_id: r.get(0)?,
                            author: key.clone(),
                            network: p.network,
                            epoch: p.epoch,
                            anchors: p.anchors,
                        });
                    }
                }
            }
        }
    }

    // 2. Active-window `council.propose` records authored by epoch members.
    let mut loaded_rids: BTreeSet<String> = BTreeSet::new();
    if !w.network_id.is_empty() && !w.members.is_empty() {
        let mut props = conn.prepare(&propose_sql)?;
        for key in &w.members {
            let mut rows = props.query(rusqlite::params![
                key,
                &w.network_id,
                w.epoch as i64,
                w.min_created_at_ms as i64
            ])?;
            while let Some(r) = rows.next()? {
                let event_id: String = r.get(0)?;
                let created_at = r.get::<_, i64>(1)?.max(0) as u64;
                let raw: String = r.get(2)?;
                if let Ok(p) = serde_json::from_str::<CouncilProposePayload>(&raw) {
                    if loaded_rids.insert(event_id.clone()) {
                        out.push(CouncilEvent::Propose {
                            resolution_id: event_id,
                            proposer: key.clone(),
                            created_at,
                            network: p.network,
                            epoch: p.epoch,
                            add: p.add,
                            remove: p.remove,
                            reason: p.reason,
                            voting_secs: p.voting_secs,
                        });
                    }
                }
            }
        }
    }

    // 3. Pinned resolution IDs (pending / unfinalized / peer-reported / alarm recheck) via PRIMARY KEY.
    if !w.pinned_resolutions.is_empty() {
        let mut by_id = conn.prepare(
            "SELECT event_id, author, created_at, payload_json FROM events
             WHERE event_id = ?1 AND kind = 'council.propose'",
        )?;
        for rid in &w.pinned_resolutions {
            if loaded_rids.contains(rid) {
                continue;
            }
            if let Some(r) = by_id
                .query_row([rid], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, i64>(2)?.max(0) as u64,
                        r.get::<_, String>(3)?,
                    ))
                })
                .optional()?
            {
                if let Ok(p) = serde_json::from_str::<CouncilProposePayload>(&r.3) {
                    if loaded_rids.insert(r.0.clone()) {
                        out.push(CouncilEvent::Propose {
                            resolution_id: r.0,
                            proposer: r.1,
                            created_at: r.2,
                            network: p.network,
                            epoch: p.epoch,
                            add: p.add,
                            remove: p.remove,
                            reason: p.reason,
                            voting_secs: p.voting_secs,
                        });
                    }
                }
            }
        }
    }

    // 4. Explicit `council.vote` ballots for every loaded resolution authored by epoch members.
    if !loaded_rids.is_empty() && !w.members.is_empty() {
        let mut votes = conn.prepare(&vote_sql)?;
        for rid in &loaded_rids {
            for voter in &w.members {
                let mut rows = votes.query(rusqlite::params![rid, voter])?;
                while let Some(r) = rows.next()? {
                    let event_id: String = r.get(0)?;
                    let created_at = r.get::<_, i64>(1)?.max(0) as u64;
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
                }
            }
        }
    }

    Ok(out)
}

/// Load the complete epoch governance history (all proposals & member votes in `chain.epoch`)
/// for `/fed/v1/council?detail=1`, `bsb-mesh council list / show / stats`, and `/dashboard`.
pub fn load_council_history(
    conn: &Connection,
    rules: &CouncilRules,
    chain: &ChainState,
) -> Result<Vec<CouncilEvent>> {
    let mut pinned: BTreeSet<String> = chain.decided.iter().map(|s| s.resolution_id.clone()).collect();
    pinned.extend(chain.pending.keys().cloned());
    let w = crate::council::Wanted {
        network_id: rules.network_id.clone(),
        genesis_keys: rules.genesis_keys.clone(),
        epoch: chain.epoch,
        members: chain.member_keys(),
        min_created_at_ms: 0,
        pinned_resolutions: pinned,
    };
    load_council_wanted(conn, &w)
}

/// Compile the network-wide trust snapshot: the anchor nodes in force on this node
/// (docs/ANCHORS.md; this also brings the node's chain up to date with the records and the
/// clock) and what they have decided.
pub fn compile_trust(
    conn: &Connection,
    rules: &MembershipRules,
    now_ms: u64,
) -> Result<TrustSnapshot> {
    let council = rules
        .chain
        .advance(&rules.council, now_ms, |wanted| load_council_wanted(conn, wanted))?;
    let mut stmt = conn.prepare(
        "SELECT created_at, event_id, payload_json FROM events
         WHERE kind = 'trust.attest' AND author = ?1",
    )?;
    TrustSnapshot::compile_network(rules, now_ms, council, |author| {
        let mut rows = stmt.query([author])?;
        let mut out = Vec::new();
        while let Some(r) = rows.next()? {
            let raw: String = r.get(2)?;
            if let Ok(rule) = serde_json::from_str::<TrustAttestPayload>(&raw) {
                out.push(Attestation {
                    created_at: r.get::<_, i64>(0)?.max(0) as u64,
                    event_id: r.get(1)?,
                    rule,
                });
            }
        }
        Ok(out)
    })
}

/// The newest attestation `author` made about the public key `subject`: `(created_at, action)`.
pub fn latest_pubkey_attestation(
    conn: &Connection,
    author: &str,
    subject: &str,
) -> Result<Option<(u64, crate::protocol::TrustAction)>> {
    let mut stmt = conn.prepare(
        "SELECT created_at, event_id, payload_json FROM events
         WHERE kind = 'trust.attest' AND author = ?1",
    )?;
    let mut rows = stmt.query([author])?;
    let mut best: Option<(u64, String, crate::protocol::TrustAction)> = None;
    while let Some(r) = rows.next()? {
        let raw: String = r.get(2)?;
        let Ok(p) = serde_json::from_str::<TrustAttestPayload>(&raw) else {
            continue;
        };
        if p.subject_type != crate::protocol::TrustSubjectType::Pubkey
            || !p.subject_id.eq_ignore_ascii_case(subject)
        {
            continue;
        }
        let at = r.get::<_, i64>(0)?.max(0) as u64;
        let id: String = r.get(1)?;
        if best.as_ref().map(|(bat, bid, _)| (at, &id) > (*bat, bid)).unwrap_or(true) {
            best = Some((at, id, p.action));
        }
    }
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

/// Insert a batch of pre-verified events inside a single transaction, update the 65,536-bucket XOR
/// index, and incrementally rematerialize all touched segments.
///
/// Daily per-author quotas are a LOCAL admission policy: they are enforced only for
/// `IngestSource::DirectPost`, atomically against the unforgeable local `received_at`. Events pulled
/// from a peer are never quota-checked, because "how many of this author's events did *I* receive
/// in the last 24 hours" differs on every node and would make honest nodes reject each other's
/// history.
#[allow(clippy::too_many_arguments)]
pub fn ingest_batch_tx(
    conn: &mut Connection,
    events: &[(SignedEvent, u8, Vec<u8>)],
    source: IngestSource,
    reconcile_index: &Arc<RwLock<ReconcileIndex>>,
    trust_snapshot: &Arc<RwLock<TrustSnapshot>>,
    known_event_ids: &Arc<RwLock<HashSet<String>>>,
    known_segment_ids: &Arc<RwLock<crate::db::SegmentIdSet>>,
    known_keys: &Arc<RwLock<HashMap<String, (u8, Vec<u8>)>>>,
    latest_seq: &Arc<AtomicU64>,
    node_pubkey: &str,
    rules: &MembershipRules,
    mat: &MaterializeParams,
    max_daily_submits: u32,
    max_daily_votes: u32,
    now_ms: u64,
) -> Result<IngestOutcome> {
    let mut inserted = 0usize;
    let mut duplicates = 0usize;
    let mut quota_rejected = 0usize;
    let mut quota_errors = Vec::new();
    let mut new_event_ids = Vec::new();
    let mut new_segment_ids = Vec::new();
    let mut new_keys: Vec<(String, u8, Vec<u8>)> = Vec::new();
    let mut dirty_segments: HashSet<String> = HashSet::new();
    let mut dirty_cid_migrations: Vec<(String, CidMigratePayload)> = Vec::new();
    let mut trust_changed = false;
    let mut max_seq = latest_seq.load(Ordering::Relaxed);

    let since_24h = now_ms.saturating_sub(86_400_000) as i64;
    let mut trust_snap = trust_snapshot.read().unwrap().clone();
    let mut daily_counts_cache: HashMap<(String, &'static str), u32> = HashMap::new();

    let tx = conn.transaction()?;
    {
        let mut ins = tx.prepare(
            "INSERT OR IGNORE INTO events (
                event_id, v, kind, origin, author, created_at, received_at, bucket4,
                payload_json, pow_nonce, sig, target_uuid, video_id, legacy_user_hash
            ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14)",
        )?;
        let mut ins_key = tx.prepare(
            "INSERT OR IGNORE INTO keys (key_id, suite, pubkey) VALUES (?1, ?2, ?3)",
        )?;
        let mut cnt_stmt = tx.prepare(
            "SELECT COUNT(*) FROM events WHERE author = ?1 AND kind = ?2 AND received_at >= ?3",
        )?;

        for (ev, suite, pk_bytes) in events {
            let parsed = ev.parse_and_validate_payload()?;

            let quota_key = if source == IngestSource::DirectPost
                && !trust_snap.is_trusted(&ev.author)
                && ev.author != node_pubkey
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
                        let c: i64 = cnt_stmt.query_row(
                            rusqlite::params![ev.author, ev.kind.as_str(), since_24h],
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
                _ => None,
            };
            let payload_json = serde_json::to_string(&ev.payload)?;
            let bucket4 = event_bucket4(&ev.event_id);

            let changed = ins.execute(rusqlite::params![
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
                legacy_hash_of(&parsed, ev.origin),
            ])?;

            if changed == 0 {
                duplicates += 1;
                continue;
            }
            // Capture `events.ingest_seq` immediately after inserting into `events`, before
            // `ins_key.execute(...)` can overwrite `tx.last_insert_rowid()`.
            let rowid = tx.last_insert_rowid() as u64;
            if rowid > max_seq {
                max_seq = rowid;
            }
            // Invariant (`docs/SIGNATURES.md` §4): every stored author has a row in `keys`,
            // written in the same transaction as its first stored record.
            ins_key.execute(rusqlite::params![ev.author, *suite as i64, pk_bytes.as_slice()])?;
            new_keys.push((ev.author.clone(), *suite, pk_bytes.clone()));
            // Only events that were actually stored count against the quota.
            if let Some(key) = quota_key {
                *daily_counts_cache.entry(key).or_insert(0) += 1;
            }

            inserted += 1;
            new_event_ids.push(ev.event_id.clone());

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
                    // An anchor node's attestation can change what is decided. A statement about
                    // an anchor node by a key some anchor node signed for can change which unit
                    // that key belongs to. Anything else is kept without recomputing: it is read
                    // the moment its author becomes an anchor node, or an anchor node signs for
                    // its author (both of which recompile). So a stranger's statements cost
                    // storage and nothing else.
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
    }

    // An attestation that can change who or what counts arrived: recompile the network-wide snapshot inside the writer flow.
    let mut trust_diff = TrustDiff::default();
    let mut view_was_in_line = false;
    if trust_changed {
        let new_snap = compile_trust(&tx, rules, now_ms)?;
        trust_diff = trust_snap.diff_affected(&new_snap);
        if !trust_diff.is_empty() {
            // Was the view in line with the snapshot this batch started from? If an earlier
            // change is still waiting to be applied, this batch must not declare the view fine.
            view_was_in_line =
                get_view_trust_digest(&tx)?.as_deref() == Some(trust_snap.digest().as_str());
        }
        trust_snap = new_snap;
    }

    // A CID migration: recompute EVERY segment of that video. (Looking only at segments
    // that sit on `old_cid` right now would make the result depend on the order in which
    // competing migrations arrived: an earlier-dated one that arrives late finds nothing left to
    // move. Materialization replays all migrations of the video in their own order.)
    for (author, mig) in dirty_cid_migrations {
        if trust_snap.is_anchor(&author) {
            let mut stmt = tx.prepare("SELECT segment_id FROM segments_view WHERE video_id = ?1")?;
            let mut rows = stmt.query([&mig.video_id])?;
            while let Some(r) = rows.next()? {
                dirty_segments.insert(r.get::<_, String>(0)?);
            }
        }
    }

    // Materialize dirty segments inside same transaction (Read-Your-Own-Writes guarantee)
    for seg_id in &dirty_segments {
        materialize_one_segment(&tx, seg_id, &trust_snap, mat)?;
    }
    // The segments a trust change affects are recomputed after this commit, in short batches. The
    // marker is written in the same transaction as the attestation, so if the process dies in
    // between (or the recomputation fails), the next sweep or start sees it and repairs the view.
    if !trust_diff.is_empty() {
        set_view_trust_digest(&tx, VIEW_DIGEST_PENDING)?;
    }

    tx.commit()?;

    // Update shared in-memory state after successful commit
    if !new_keys.is_empty() {
        let mut kk = known_keys.write().unwrap();
        for (kid, suite, pk) in new_keys {
            kk.entry(kid).or_insert((suite, pk));
        }
    }
    if !new_event_ids.is_empty() {
        let mut r_idx = reconcile_index.write().unwrap();
        let mut k_ids = known_event_ids.write().unwrap();
        for eid in &new_event_ids {
            if let Ok(arr) = parse_hex_32(eid) {
                r_idx.insert(&arr);
            }
            k_ids.insert(eid.clone());
        }
        latest_seq.store(max_seq, Ordering::Relaxed);
    }
    if !new_segment_ids.is_empty() {
        let mut k_segs = known_segment_ids.write().unwrap();
        for sid in new_segment_ids {
            k_segs.insert(&sid);
        }
    }

    if trust_changed {
        *trust_snapshot.write().unwrap() = trust_snap.clone();
        if !trust_diff.is_empty() {
            let _ = rematerialize_dirty_from_trust_diff(conn, &trust_diff, &trust_snap, mat)?;
            if view_was_in_line {
                set_view_trust_digest(conn, &trust_snap.digest())?;
            }
            // Otherwise the marker stays `pending` and the next sweep repairs the whole view.
        }
    }

    Ok(IngestOutcome {
        inserted,
        duplicates,
        quota_rejected,
        quota_errors,
        new_event_ids,
        latest_seq: max_seq,
    })
}

fn materialize_in_batches(
    conn: &mut Connection,
    ids: Vec<String>,
    trust: &TrustSnapshot,
    mat: &MaterializeParams,
) -> Result<usize> {
    let total = ids.len();
    for chunk in ids.chunks(200) {
        let tx = conn.transaction()?;
        for seg_id in chunk {
            materialize_one_segment(&tx, seg_id, trust, mat)?;
        }
        tx.commit()?;
    }
    Ok(total)
}

/// Recompute every segment that any stored event refers to (used when the vote-weight config, the
/// bridge identity or the materialization rules changed, and after a genesis re-import).
pub fn rematerialize_all_event_targets(
    conn: &mut Connection,
    trust: &TrustSnapshot,
    mat: &MaterializeParams,
) -> Result<usize> {
    let mut ids = Vec::new();
    {
        let mut stmt = conn
            .prepare("SELECT DISTINCT target_uuid FROM events WHERE target_uuid IS NOT NULL")?;
        let mut rows = stmt.query([])?;
        while let Some(r) = rows.next()? {
            ids.push(r.get::<_, String>(0)?);
        }
    }
    materialize_in_batches(conn, ids, trust, mat)
}

/// `meta.view_trust_digest` while a trust change is committed but its segments are not yet recomputed.
pub const VIEW_DIGEST_PENDING: &str = "pending";

/// Record which trust snapshot `segments_view` is in line with (see `TrustSnapshot::digest`).
pub fn set_view_trust_digest(conn: &Connection, digest: &str) -> Result<()> {
    conn.execute(
        "INSERT INTO meta (key, value) VALUES ('view_trust_digest', ?1)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        [digest],
    )?;
    Ok(())
}

pub fn get_view_trust_digest(conn: &Connection) -> Result<Option<String>> {
    Ok(conn
        .query_row("SELECT value FROM meta WHERE key = 'view_trust_digest'", [], |r| r.get(0))
        .optional()?)
}

/// Bring `segments_view` in line with the stored records and the given snapshot without knowing
/// what it was computed from before: every segment an event points at, everything a current rule
/// is about, and every genesis segment that is not in its plain genesis state. Rows of submissions
/// whose event is no longer stored are removed. This is what a from-scratch recomputation would
/// change, at a fraction of the cost on a database that is mostly untouched genesis rows.
pub fn repair_view_fully(
    conn: &mut Connection,
    trust: &TrustSnapshot,
    mat: &MaterializeParams,
) -> Result<usize> {
    let orphans = conn.execute(
        "DELETE FROM segments_view
         WHERE origin != 'genesis'
           AND segment_id NOT IN (SELECT event_id FROM events WHERE kind = 'segment.submit')",
        [],
    )?;
    let mut n = orphans;
    n += rematerialize_all_event_targets(conn, trust, mat)?;
    let all_rule_subjects = TrustSnapshot::default().diff_affected(trust);
    n += rematerialize_dirty_from_trust_diff(conn, &all_rule_subjects, trust, mat)?;
    n += rematerialize_deviating_genesis_rows(conn, trust, mat)?;
    Ok(n)
}

const EVENT_COLUMNS: &str = "event_id, v, kind, origin, author, created_at, received_at, bucket4, \
     payload_json, pow_nonce, sig, target_uuid, video_id, legacy_user_hash";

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

/// Make the event log satisfy the network definition this node now works under. Only needed when
/// the rules or the network definition changed.
///
/// Stored events without the proof-of-work the network asks for are moved to `events_set_aside`:
/// earlier versions let a node waive proof-of-work for its own keys and for keys it trusted, and
/// let every node choose its own level; no other node of the network accepts such events, so
/// counting them would make this node differ for good. They are set aside, not deleted: if the
/// definition changes again (for instance the operator sets `[network] submit_pow_bits` to the
/// level the node always ran with), the ones that now qualify are put back.
/// With `set_aside_too = false` only the putting back is done (cheap: it reads the set-aside table
/// only); that runs at every start, so events never stay aside under a definition that allows them.
/// Returns `(set aside, put back)`.
pub fn align_events_with_network_pow(
    conn: &mut Connection,
    net: &crate::network::NetworkParams,
    set_aside_too: bool,
) -> Result<(usize, usize)> {
    let scan = |conn: &Connection, table: &str, want_ok: bool| -> Result<Vec<String>> {
        let mut stmt = conn.prepare(&format!("SELECT event_id, kind FROM {table}"))?;
        let mut rows = stmt.query([])?;
        let mut out = Vec::new();
        while let Some(r) = rows.next()? {
            let id: String = r.get(0)?;
            let kind: String = r.get(1)?;
            if event_meets_pow(net, &id, &kind) == want_ok {
                out.push(id);
            }
        }
        Ok(out)
    };
    let back = scan(conn, "events_set_aside", true)?;
    let aside = if set_aside_too {
        scan(conn, "events", false)?
    } else {
        Vec::new()
    };
    for (ids, from, to) in [
        (&back, "events_set_aside", "events"),
        (&aside, "events", "events_set_aside"),
    ] {
        for chunk in ids.chunks(500) {
            let tx = conn.transaction()?;
            {
                let mut copy = tx.prepare(&format!(
                    "INSERT OR IGNORE INTO {to} ({EVENT_COLUMNS})
                     SELECT {EVENT_COLUMNS} FROM {from} WHERE event_id = ?1"
                ))?;
                let mut del = tx.prepare(&format!("DELETE FROM {from} WHERE event_id = ?1"))?;
                for id in chunk {
                    copy.execute([id])?;
                    del.execute([id])?;
                }
            }
            tx.commit()?;
        }
    }
    Ok((aside.len(), back.len()))
}

/// Recompute every genesis segment whose materialized state is not its plain genesis state. After
/// the rules or the network definition changed, such a row may still carry the effect of something
/// that no longer applies (a hide or ban from a trust list an older version subscribed to, a key
/// that used to count on this node only), and nothing in the current rules points at it any more.
/// Without this, nodes with different pasts would keep serving different results.
pub fn rematerialize_deviating_genesis_rows(
    conn: &mut Connection,
    trust: &TrustSnapshot,
    mat: &MaterializeParams,
) -> Result<usize> {
    let mut ids = Vec::new();
    {
        let mut stmt = conn.prepare(
            "SELECT g.segment_id
             FROM genesis_segments g
             LEFT JOIN segments_view v ON v.segment_id = g.segment_id
             WHERE v.segment_id IS NULL
                OR v.votes != g.base_votes
                OR v.vote_score != g.base_votes
                OR v.category != g.category
                OR v.cid != g.cid
                OR v.locked != (g.base_locked != 0)
                OR v.hidden != (g.base_hidden != 0 OR g.base_shadow_hidden != 0)",
        )?;
        let mut rows = stmt.query([])?;
        while let Some(r) = rows.next()? {
            ids.push(r.get::<_, String>(0)?);
        }
    }
    materialize_in_batches(conn, ids, trust, mat)
}

/// Incrementally rematerialize only segments impacted by a trust-source update in short batches of 200.
pub fn rematerialize_dirty_from_trust_diff(
    conn: &mut Connection,
    diff: &TrustDiff,
    trust: &TrustSnapshot,
    mat: &MaterializeParams,
) -> Result<usize> {
    let mut dirty: HashSet<String> = diff.changed_segments.clone();
    let mut dirty_videos: HashSet<String> = diff.changed_videos.clone();

    if diff.weights_changed {
        // The caps on vote sums moved (the number of anchor nodes changed class): every segment
        // somebody voted on can come out differently.
        let mut stmt = conn.prepare(
            "SELECT DISTINCT target_uuid FROM events
             WHERE kind = 'segment.vote' AND target_uuid IS NOT NULL",
        )?;
        let mut rows = stmt.query([])?;
        while let Some(r) = rows.next()? {
            dirty.insert(r.get::<_, String>(0)?);
        }
    }

    if diff.majority_changed {
        // A cid migration counts once more than half of the anchor nodes signed it, and that
        // number moved: a migration can start or stop applying without any signer changing.
        let mut stmt = conn.prepare(
            "SELECT DISTINCT video_id FROM events
             WHERE kind = 'segment.cid_migrate' AND video_id IS NOT NULL",
        )?;
        let mut rows = stmt.query([])?;
        while let Some(r) = rows.next()? {
            dirty_videos.insert(r.get::<_, String>(0)?);
        }
    }

    for pk in &diff.changed_pubkeys {
        {
            let mut stmt = conn.prepare(
                "SELECT DISTINCT target_uuid FROM events WHERE author = ?1 AND target_uuid IS NOT NULL",
            )?;
            let mut rows = stmt.query([pk])?;
            while let Some(r) = rows.next()? {
                dirty.insert(r.get::<_, String>(0)?);
            }
        }
        // Also capture any videos touched by this pubkey's `segment.cid_migrate` events!
        {
            let mut stmt = conn.prepare(
                "SELECT DISTINCT video_id FROM events
                 WHERE author = ?1 AND kind = 'segment.cid_migrate' AND video_id IS NOT NULL",
            )?;
            let mut rows = stmt.query([pk])?;
            while let Some(r) = rows.next()? {
                dirty_videos.insert(r.get::<_, String>(0)?);
            }
        }
    }

    for lu in &diff.changed_legacy {
        // A namespaced ID (`bridge:<start of the bridge key>:<legacy id>`) names one bridge's
        // user: everything that bridge signed for that legacy ID.
        if let Some(rest) = lu.strip_prefix("bridge:") {
            if let Some((bridge_prefix, lh)) = rest.split_once(':') {
                let mut stmt = conn.prepare(
                    "SELECT DISTINCT target_uuid FROM events
                     WHERE legacy_user_hash = ?1 AND substr(author, 1, ?2) = ?3
                       AND target_uuid IS NOT NULL",
                )?;
                let mut rows =
                    stmt.query(rusqlite::params![lh, bridge_prefix.len() as i64, bridge_prefix])?;
                while let Some(r) = rows.next()? {
                    dirty.insert(r.get::<_, String>(0)?);
                }
            }
            continue;
        }
        let stripped = lu.strip_prefix("genesis:").unwrap_or(lu);
        {
            let mut stmt = conn.prepare(
                "SELECT segment_id FROM genesis_segments WHERE legacy_user_id = ?1",
            )?;
            let mut rows = stmt.query([stripped])?;
            while let Some(r) = rows.next()? {
                dirty.insert(r.get::<_, String>(0)?);
            }
        }
        // Every segment this legacy user submitted OR voted on through any bridge
        // (indexed `events.legacy_user_hash`; a submit event's target is its own segment).
        {
            let mut stmt = conn.prepare(
                "SELECT DISTINCT target_uuid FROM events
                 WHERE legacy_user_hash = ?1 AND target_uuid IS NOT NULL",
            )?;
            let mut rows = stmt.query([stripped])?;
            while let Some(r) = rows.next()? {
                dirty.insert(r.get::<_, String>(0)?);
            }
        }
    }

    for vid in &dirty_videos {
        let mut stmt = conn.prepare("SELECT segment_id FROM segments_view WHERE video_id = ?1")?;
        let mut rows = stmt.query([vid])?;
        while let Some(r) = rows.next()? {
            dirty.insert(r.get::<_, String>(0)?);
        }
    }

    materialize_in_batches(conn, dirty.into_iter().collect(), trust, mat)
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
///   a single anchor node there is no cap. One legacy user counts once per unit;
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
/// A locked `(video, category[, action])` hides every submission in it that is neither part of the
/// genesis snapshot nor (where there is a single anchor node) a native submission by that node's key,
/// whenever it was made.
pub fn materialize_one_segment(
    tx: &rusqlite::Transaction<'_>,
    segment_id: &str,
    trust: &TrustSnapshot,
    mat: &MaterializeParams,
) -> Result<()> {
    // 1. Load base segment either from genesis_segments or from segment.submit event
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

    let mut base: Option<BaseSeg> = tx
        .query_row(
            "SELECT video_id, cid, hash_full, hash_prefix4, start_ms, end_ms, video_duration_ms,
                    category, action_type, description, service, legacy_user_id,
                    base_votes, base_locked, base_hidden, base_shadow_hidden, base_views, time_submitted_ms
             FROM genesis_segments WHERE segment_id = ?1",
            [segment_id],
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
                    author: format!("genesis:{luid}"),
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
        )
        .optional()?;

    if base.is_none() {
        base = tx
            .query_row(
                "SELECT origin, author, created_at, payload_json
                 FROM events WHERE event_id = ?1 AND kind = 'segment.submit'",
                [segment_id],
                |r| {
                    let origin: String = r.get(0)?;
                    let author: String = r.get(1)?;
                    let created_at: i64 = r.get(2)?;
                    let payload_json: String = r.get(3)?;
                    Ok((origin, author, created_at, payload_json))
                },
            )
            .optional()?
            .and_then(|(origin, author, created_at, payload_json)| {
                let p: SegmentSubmitPayload = serde_json::from_str(&payload_json).ok()?;
                let hash_full = video_id_sha256_hex(&p.video_id);
                let hash_prefix4 = hash_full[..4].to_string();
                let contributor_id = match (&origin[..], p.legacy_user_hash.as_deref()) {
                    ("bridge", Some(lh)) if !lh.is_empty() && bridge_is_vouched(&author, trust) => {
                        lh.to_string()
                    }
                    // Bridges no anchor node answers for are namespaced so they cannot impersonate genesis users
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
        // Vote arrived for a segment we haven't synced yet; nothing to materialize yet.
        return Ok(());
    };

    let base_views = seg.base_views;

    // 2. Apply trusted CID migrations for this video_id
    {
        let mut stmt = tx.prepare(
            "SELECT author, payload_json FROM events
             WHERE kind = 'segment.cid_migrate' AND video_id = ?1
             ORDER BY created_at ASC, event_id ASC",
        )?;
        let mut rows = stmt.query([&seg.video_id])?;
        // A migration moves segments once more than half of the anchor nodes have signed the
        // same one; it takes its place in the order at the signature that completes that.
        let need = trust.majority();
        let mut signers: BTreeMap<(String, String), BTreeSet<String>> = BTreeMap::new();
        while let Some(r) = rows.next()? {
            let author: String = r.get(0)?;
            if !trust.is_anchor(&author) {
                continue;
            }
            let raw: String = r.get(1)?;
            if let Ok(mig) = serde_json::from_str::<CidMigratePayload>(&raw) {
                let set = signers.entry((mig.old_cid.clone(), mig.new_cid.clone())).or_default();
                let completes = set.insert(author) && set.len() == need;
                if completes && !seg.cid.is_empty() && seg.cid == mig.old_cid {
                    seg.cid = mig.new_cid;
                }
            }
        }
    }

    // 3. Deterministic LWW-CRDT per voter using `BTreeMap` + fixed-point milli-units (`i64`)
    //    Precedence: max(rev) > max(created_at) > lex_max(event_id)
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
    {
        let mut stmt = tx.prepare(
            "SELECT event_id, origin, author, created_at, payload_json
             FROM events WHERE kind = 'segment.vote' AND target_uuid = ?1",
        )?;
        let mut rows = stmt.query([segment_id])?;
        while let Some(r) = rows.next()? {
            let eid: String = r.get(0)?;
            let origin_s: String = r.get(1)?;
            let author: String = r.get(2)?;
            let created_at = r.get::<_, i64>(3)? as u64;
            let raw: String = r.get(4)?;
            let Ok(payload) = serde_json::from_str::<SegmentVotePayload>(&raw) else {
                continue;
            };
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
        }
    }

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
            // Once per unit: the same legacy ID at two anchor nodes is two votes (each inside its
            // unit's cap), so no anchor node can replace a vote that came in through another.
            let unit = trust.unit(&win.author).unwrap_or(win.author.as_str());
            let slot = format!("{unit}\u{0}{lh}");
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
    let mut vip_stmt =
        tx.prepare_cached("SELECT 1 FROM genesis_vip_users WHERE legacy_user_id = ?1 LIMIT 1")?;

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

        #[derive(Clone, Copy, PartialEq)]
        enum Bucket {
            Full,
            CrowdNative,
            CrowdBridge,
        }
        let (bucket, weight): (Bucket, i64) = match (standing, win.origin) {
            (AuthorStanding::Trusted, EventOrigin::Native) => (Bucket::Full, 2000),
            (AuthorStanding::Trusted, EventOrigin::Bridge) => {
                // An anchor node answers for the bridge, so its word on who this user is counts: a user on the
                // genesis VIP list keeps a moderator's weight.
                let is_vip = match legacy {
                    Some(lh) => vip_stmt.query_row([lh], |_| Ok(())).optional()?.is_some(),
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
    drop(vip_stmt);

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

    // 4. Visibility arbitration from TrustSnapshot + genesis_lock_categories
    let author_banned = if seg.is_genesis {
        trust.is_legacy_user_banned(&seg.author)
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
    // A locked (video, category) means moderators decided what belongs there: submissions that are
    // not part of the genesis snapshot and do not come from the single anchor node's own key are not served.
    let category_locked = trust.is_category_locked(&seg.video_id, &final_category)
        || tx
            .query_row(
                "SELECT 1 FROM genesis_lock_categories
                 WHERE video_id = ?1 AND category = ?2 AND action_type = ?3 LIMIT 1",
                rusqlite::params![seg.video_id, final_category, seg.action_type],
                |_| Ok(true),
            )
            .optional()?
            .unwrap_or(false);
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

    // The integer that is stored and served. Above zero it is rounded to the nearest vote. Below
    // zero it is rounded toward zero, so that `votes <= -2` (what every query filters on) holds
    // exactly when the score is -2000 milli-votes or lower, and a score of -1.5 does not pass
    // for -2.
    let votes_int = if vote_score_milli >= 0 {
        (vote_score_milli + 500) / 1000
    } else {
        vote_score_milli / 1000
    };
    let vote_score = vote_score_milli as f64 / 1000.0;

    tx.execute(
        "INSERT OR REPLACE INTO segments_view (
            segment_id, video_id, cid, hash_full, hash_prefix4,
            start_ms, end_ms, video_duration_ms, category, action_type,
            description, service, author, contributor_id, origin, votes, vote_score,
            locked, hidden, views, time_submitted_ms
        ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,?21)",
        rusqlite::params![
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

    Ok(())
}

fn service_matches(seg_service: &str, req_service: &str) -> bool {
    if seg_service.eq_ignore_ascii_case(req_service) {
        return true;
    }
    // Upstream BilibiliSponsorBlock database.zip stores `"YouTube"` in sponsorTimes.csv for legacy
    // compatibility while B站 extensions query `"Bilibili"` (or omit `service`).
    let is_bsb_default = |s: &str| {
        s.is_empty()
            || s.eq_ignore_ascii_case("bilibili")
            || s.eq_ignore_ascii_case("youtube")
    };
    is_bsb_default(seg_service) && is_bsb_default(req_service)
}

/// Query segments by 4..=32 hex hash prefix (k-anonymity), grouped by videoID.
pub fn query_by_hash_prefix(
    conn: &Connection,
    prefix: &str,
    categories: &[String],
    action_types: &[String],
    service: &str,
) -> Result<Vec<(String, String, Vec<BsbSegmentDto>)>> {
    let prefix4 = &prefix[..4];
    let mut stmt = conn.prepare(
        "SELECT segment_id, video_id, cid, hash_full, start_ms, end_ms, video_duration_ms,
                category, action_type, description, votes, vote_score, locked, service
         FROM segments_view
         WHERE hash_prefix4 = ?1 AND hidden = 0 AND votes > -2",
    )?;

    let mut by_video: HashMap<String, (String, Vec<ViewSegmentRow>)> = HashMap::new();
    let mut rows = stmt.query([prefix4])?;
    while let Some(r) = rows.next()? {
        let seg_service: String = r.get(13)?;
        if !service_matches(&seg_service, service) {
            continue;
        }
        let hash_full: String = r.get(3)?;
        if !hash_full.starts_with(prefix) {
            continue;
        }
        let cat: String = r.get(7)?;
        let act: String = r.get(8)?;
        if !categories.is_empty() && !categories.iter().any(|c| c == &cat) {
            continue;
        }
        if !action_types.is_empty() && !action_types.iter().any(|a| a == &act) {
            continue;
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
        };
        let entry = by_video
            .entry(row.video_id.clone())
            .or_insert_with(|| (hash_full, Vec::new()));
        entry.1.push(row);
    }

    let mut out = Vec::with_capacity(by_video.len());
    for (vid, (h, segs)) in by_video {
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
pub fn query_by_video_id(
    conn: &Connection,
    video_id: &str,
    cid: Option<&str>,
    categories: &[String],
    action_types: &[String],
    service: &str,
) -> Result<Vec<BsbSegmentDto>> {
    let mut stmt = conn.prepare(
        "SELECT segment_id, video_id, cid, hash_full, start_ms, end_ms, video_duration_ms,
                category, action_type, description, votes, vote_score, locked, service
         FROM segments_view
         WHERE video_id = ?1 AND hidden = 0 AND votes > -2",
    )?;
    let mut segs = Vec::new();
    let mut rows = stmt.query([video_id])?;
    while let Some(r) = rows.next()? {
        let seg_service: String = r.get(13)?;
        if !service_matches(&seg_service, service) {
            continue;
        }
        let seg_cid: String = r.get(2)?;
        if let Some(req_cid) = cid {
            if !seg_cid.is_empty() && seg_cid != req_cid {
                continue;
            }
        }
        let cat: String = r.get(7)?;
        let act: String = r.get(8)?;
        if !categories.is_empty() && !categories.iter().any(|c| c == &cat) {
            continue;
        }
        if !action_types.is_empty() && !action_types.iter().any(|a| a == &act) {
            continue;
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
        });
    }
    // When a single cid was requested, merge empty-cid genesis segments with that cid into one overlap group
    let chosen = select_best_overlapping(segs, cid.is_some());
    Ok(chosen.into_iter().map(|s| s.to_dto()).collect())
}

/// Deterministic overlap selection: group overlapping segments of the same (cid, category, action_type)
/// and pick the highest-ranked segment (locked > vote_score > segment_id).
/// Like mainline, at most ONE full-video label and ONE highlight are returned per cid scope.
fn select_best_overlapping(
    mut segs: Vec<ViewSegmentRow>,
    single_cid_scope: bool,
) -> Vec<ViewSegmentRow> {
    if segs.len() <= 1 {
        return segs;
    }
    let rank = |a: &ViewSegmentRow, b: &ViewSegmentRow| {
        b.locked
            .cmp(&a.locked)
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
fn collect_event_page(
    conn: &Connection,
    rows: &mut rusqlite::Rows<'_>,
    limit: usize,
    since_seq: u64,
) -> Result<EventPage> {
    let mut events = Vec::new();
    let mut seen_authors: HashSet<String> = HashSet::new();
    let mut key_stmt = conn.prepare("SELECT pubkey FROM keys WHERE key_id = ?1")?;
    let mut last_seq = since_seq;
    let mut bytes = 0usize;
    let mut consumed = 0usize;
    let mut has_more = false;
    let mut last_id: Option<String> = None;
    while let Some(r) = rows.next()? {
        if consumed >= limit || (consumed > 0 && bytes >= EVENT_PAGE_BYTE_BUDGET) {
            has_more = true;
            break;
        }
        consumed += 1;
        last_seq = r.get::<_, i64>(0)? as u64;
        last_id = Some(r.get::<_, String>(1)?);
        if let Some((mut ev, payload_len)) = row_to_event(r)? {
            if seen_authors.insert(ev.author.clone()) {
                if let Some(pk_blob) = key_stmt
                    .query_row([&ev.author], |kr| kr.get::<_, Vec<u8>>(0))
                    .optional()?
                {
                    ev.pubkey = Some(base64url_encode(&pk_blob));
                }
            }
            let sig_extra = ev.sig.len().saturating_sub(SIG_B64_LEN_S1);
            let pk_extra = ev.pubkey.as_ref().map(|p| p.len() + 14).unwrap_or(0);
            bytes += payload_len + 3750 + sig_extra + pk_extra;
            events.push(ev);
        }
    }
    Ok(EventPage {
        events,
        last_seq,
        last_id,
        has_more,
    })
}

pub fn query_events_since_seq(conn: &Connection, since_seq: u64, limit: usize) -> Result<EventPage> {
    let limit = limit.clamp(1, 500);
    let mut stmt = conn.prepare(
        "SELECT ingest_seq, event_id, v, kind, origin, author, created_at, payload_json, pow_nonce, sig
         FROM events
         WHERE ingest_seq > ?1
         ORDER BY ingest_seq ASC
         LIMIT ?2",
    )?;
    let mut rows = stmt.query(rusqlite::params![since_seq as i64, (limit + 1) as i64])?;
    collect_event_page(conn, &mut rows, limit, since_seq)
}

/// Query events matching a 1..=4 hex `bucket4` prefix (last 2 bytes of `event_id`),
/// with deterministic `(bucket4, event_id)` keyset pagination via `after_id`.
pub fn query_events_by_bucket(
    conn: &Connection,
    bucket_prefix: &str,
    after_id: Option<&str>,
    limit: usize,
) -> Result<EventPage> {
    let limit = limit.clamp(1, 500);
    let bp = &bucket_prefix[..bucket_prefix.len().min(4)];
    let lo = format!("{bp}{}", "0".repeat(4 - bp.len()));
    let hi = format!("{bp}{}", "f".repeat(4 - bp.len()));

    if let Some(aid) = after_id.filter(|s| s.len() == 64 && s.is_ascii()) {
        let ab4 = event_bucket4(aid);
        let mut stmt = conn.prepare(
            "SELECT ingest_seq, event_id, v, kind, origin, author, created_at, payload_json, pow_nonce, sig
             FROM events
             WHERE bucket4 >= ?1 AND bucket4 <= ?2
               AND (bucket4 > ?3 OR (bucket4 = ?3 AND event_id > ?4))
             ORDER BY bucket4 ASC, event_id ASC
             LIMIT ?5",
        )?;
        let mut rows = stmt.query(rusqlite::params![lo, hi, ab4, aid, (limit + 1) as i64])?;
        collect_event_page(conn, &mut rows, limit, 0)
    } else {
        let mut stmt = conn.prepare(
            "SELECT ingest_seq, event_id, v, kind, origin, author, created_at, payload_json, pow_nonce, sig
             FROM events
             WHERE bucket4 >= ?1 AND bucket4 <= ?2
             ORDER BY bucket4 ASC, event_id ASC
             LIMIT ?3",
        )?;
        let mut rows = stmt.query(rusqlite::params![lo, hi, (limit + 1) as i64])?;
        collect_event_page(conn, &mut rows, limit, 0)
    }
}

pub fn query_events_by_ids(conn: &Connection, ids: &[String]) -> Result<Vec<SignedEvent>> {
    let mut out = Vec::new();
    let mut seen_authors: HashSet<String> = HashSet::new();
    let mut bytes = 0usize;
    let mut stmt = conn.prepare(
        "SELECT ingest_seq, event_id, v, kind, origin, author, created_at, payload_json, pow_nonce, sig
         FROM events WHERE event_id = ?1",
    )?;
    let mut key_stmt = conn.prepare("SELECT pubkey FROM keys WHERE key_id = ?1")?;
    for id in ids.iter().take(100) {
        if bytes >= EVENT_PAGE_BYTE_BUDGET {
            break;
        }
        if let Some((mut ev, payload_len)) = stmt.query_row([id], |r| row_to_event(r)).optional()?.flatten() {
            if seen_authors.insert(ev.author.clone()) {
                if let Some(pk_blob) = key_stmt
                    .query_row([&ev.author], |kr| kr.get::<_, Vec<u8>>(0))
                    .optional()?
                {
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

/// What one voter currently has on record for one segment.
#[derive(Debug, Clone)]
pub struct VoterState {
    /// Revision to use for the voter's next vote (capped at the protocol maximum; at the cap the
    /// newer `created_at` decides).
    pub next_rev: u32,
    /// The voter's currently winning vote, if any.
    pub current: Option<(VoteType, Option<String>)>,
}

/// Look up a voter's vote history on one segment (served by `idx_ev_target_author`).
pub fn voter_state(
    conn: &Connection,
    author: &str,
    target_uuid: &str,
    legacy_user_hash: Option<&str>,
) -> Result<VoterState> {
    let mut stmt = conn.prepare(
        "SELECT event_id, created_at, payload_json FROM events
         WHERE target_uuid = ?1 AND author = ?2 AND kind = 'segment.vote'",
    )?;
    let mut best: Option<(u32, i64, String, SegmentVotePayload)> = None;
    let mut rows = stmt.query(rusqlite::params![target_uuid, author])?;
    while let Some(r) = rows.next()? {
        let eid: String = r.get(0)?;
        let created_at: i64 = r.get(1)?;
        let raw: String = r.get(2)?;
        let Ok(p) = serde_json::from_str::<SegmentVotePayload>(&raw) else {
            continue;
        };
        if p.legacy_user_hash.as_deref() != legacy_user_hash {
            continue;
        }
        let better = match &best {
            None => true,
            Some((rev, ts, id, _)) => (p.rev, created_at, &eid) > (*rev, *ts, id),
        };
        if better {
            best = Some((p.rev, created_at, eid, p));
        }
    }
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
}

pub fn segment_brief(conn: &Connection, segment_id: &str) -> Result<Option<SegmentBrief>> {
    Ok(conn
        .query_row(
            "SELECT video_id, category, contributor_id FROM segments_view WHERE segment_id = ?1",
            [segment_id],
            |r| {
                Ok(SegmentBrief {
                    video_id: r.get(0)?,
                    category: r.get(1)?,
                    contributor_id: r.get(2)?,
                })
            },
        )
        .optional()?)
}

/// Mainline rule for ordinary voters: the user must already have a visible submission in the same category.
/// `contributor_ids`: every identity the asking bridge knows this user under.
pub fn user_has_visible_submission(
    conn: &Connection,
    contributor_ids: &[&str],
    category: &str,
) -> Result<bool> {
    let mut stmt = conn.prepare_cached(
        "SELECT 1 FROM segments_view
         WHERE contributor_id = ?1 AND category = ?2 AND hidden = 0 AND votes > -2 LIMIT 1",
    )?;
    for id in contributor_ids {
        if stmt
            .query_row(rusqlite::params![id, category], |_| Ok(true))
            .optional()?
            .unwrap_or(false)
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// An identical visible segment (same video, cid, times, category and action), if one exists.
pub fn find_duplicate_segment(
    conn: &Connection,
    video_id: &str,
    cid: &str,
    start_ms: u64,
    end_ms: u64,
    category: &str,
    action_type: &str,
) -> Result<Option<String>> {
    Ok(conn
        .query_row(
            "SELECT segment_id FROM segments_view
             WHERE video_id = ?1 AND cid = ?2 AND start_ms = ?3 AND end_ms = ?4
               AND category = ?5 AND action_type = ?6 AND hidden = 0 AND votes > -2
             LIMIT 1",
            rusqlite::params![video_id, cid, start_ms as i64, end_ms as i64, category, action_type],
            |r| r.get(0),
        )
        .optional()?)
}

/// Whether moderators locked `(video, category)` (for the snapshot's locks: also the action type);
/// returns the lock reason (possibly empty).
pub fn category_lock_reason(
    conn: &Connection,
    trust: &TrustSnapshot,
    video_id: &str,
    category: &str,
    action_type: &str,
) -> Result<Option<String>> {
    let genesis: Option<String> = conn
        .query_row(
            "SELECT reason FROM genesis_lock_categories
             WHERE video_id = ?1 AND category = ?2 AND action_type = ?3 LIMIT 1",
            rusqlite::params![video_id, category, action_type],
            |r| r.get(0),
        )
        .optional()?;
    if genesis.is_some() {
        return Ok(genesis);
    }
    if trust.is_category_locked(video_id, category) {
        return Ok(Some(String::new()));
    }
    Ok(None)
}

#[allow(dead_code)]
pub fn count_recent_events_by_author(
    conn: &Connection,
    author: &str,
    kind: EventKind,
    since_ms: u64,
) -> Result<u32> {
    let cnt: i64 = conn.query_row(
        "SELECT COUNT(*) FROM events WHERE author = ?1 AND kind = ?2 AND received_at >= ?3",
        rusqlite::params![author, kind.as_str(), since_ms as i64],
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

pub fn query_network_breakdown(conn: &Connection) -> Result<DbNetworkBreakdown> {
    query_network_breakdown_with_baseline(conn, None)
}

pub fn query_network_breakdown_with_baseline(
    conn: &Connection,
    baseline: Option<&crate::db::stats::GenesisStatsBaseline>,
) -> Result<DbNetworkBreakdown> {
    let mut b = DbNetworkBreakdown::default();
    if let Some(base) = baseline {
        let _snap = crate::db::stats::ReadSnapshotGuard::enter(conn)?;
        let delta = crate::db::stats::collect_view_delta(conn)?;
        let total_segs = base.all_segments.saturating_add(delta.federated_total_count);
        let vis = (base.not_hidden_segments as i64 + delta.d_not_hidden_segments).max(0) as u64;
        b.visible_segments = vis;
        b.hidden_segments = total_segs.saturating_sub(vis);
        b.total_views = (base.all_base_views + delta.d_all_views).max(0) as u64;
        b.unique_videos = delta.adjust_all_videos(base);
        b.genesis_segments = base.all_segments;
        b.federated_segments = delta.federated_total_count;
    } else {
        let (vis, hid, views, vids): (i64, i64, i64, i64) = conn.query_row(
            "SELECT
                COALESCE(SUM(CASE WHEN hidden = 0 THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN hidden != 0 THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(views), 0),
                COUNT(DISTINCT video_id)
             FROM segments_view",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )?;
        b.visible_segments = vis as u64;
        b.hidden_segments = hid as u64;
        b.total_views = views as u64;
        b.unique_videos = vids as u64;

        let (gen_cnt, fed_cnt): (i64, i64) = conn.query_row(
            "SELECT
                COALESCE(SUM(CASE WHEN origin = 'genesis' THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN origin != 'genesis' THEN 1 ELSE 0 END), 0)
             FROM segments_view",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        b.genesis_segments = gen_cnt as u64;
        b.federated_segments = fed_cnt as u64;
    }

    let authors: i64 = conn.query_row("SELECT COUNT(DISTINCT author) FROM events", [], |r| r.get(0))?;
    b.unique_authors = authors as u64;

    {
        let mut stmt = conn.prepare("SELECT kind, COUNT(*) FROM events GROUP BY kind")?;
        let mut rows = stmt.query([])?;
        while let Some(r) = rows.next()? {
            b.events_by_kind
                .insert(r.get::<_, String>(0)?, r.get::<_, i64>(1)? as u64);
        }
    }
    {
        let mut stmt = conn.prepare("SELECT origin, COUNT(*) FROM events GROUP BY origin")?;
        let mut rows = stmt.query([])?;
        while let Some(r) = rows.next()? {
            b.events_by_origin
                .insert(r.get::<_, String>(0)?, r.get::<_, i64>(1)? as u64);
        }
    }

    Ok(b)
}

#[allow(dead_code)]
pub fn query_total_stats(conn: &Connection) -> Result<(u64, u64, u64)> {
    let (total_segments, total_views): (i64, i64) = conn.query_row(
        "SELECT COUNT(*), COALESCE(SUM(views), 0) FROM segments_view WHERE hidden = 0",
        [],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    let total_events: i64 = conn.query_row("SELECT COUNT(*) FROM events", [], |r| r.get(0))?;
    Ok((total_segments as u64, total_views as u64, total_events as u64))
}

pub fn load_peer_cursor(conn: &Connection, peer_url: &str) -> Result<(String, u64, u32, u32)> {
    let res = conn
        .query_row(
            "SELECT peer_pubkey, last_seq, fail_count, bad_score FROM peer_cursors WHERE peer_url = ?1",
            [peer_url],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, i64>(1)? as u64,
                    r.get::<_, i64>(2)? as u32,
                    r.get::<_, i64>(3)? as u32,
                ))
            },
        )
        .optional()?;
    Ok(res.unwrap_or((String::new(), 0, 0, 0)))
}

/// Decode one `events` row; also returns `payload_json.len()` for byte-budgeted paging.
fn row_to_event(r: &rusqlite::Row<'_>) -> rusqlite::Result<Option<(SignedEvent, usize)>> {
    let event_id: String = r.get(1)?;
    let v = r.get::<_, i64>(2)? as u32;
    let kind_s: String = r.get(3)?;
    let origin_s: String = r.get(4)?;
    let author: String = r.get(5)?;
    let created_at = r.get::<_, i64>(6)? as u64;
    let payload_json: String = r.get(7)?;
    let pow_nonce = r.get::<_, i64>(8)? as u64;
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
