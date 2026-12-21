//! Signed statements over HTTP (`crate::statements`) and the list of service addresses
//! (`crate::discovery`).

use crate::api::bsb::{
    check_local_node_api_auth, check_write_origin, client_ip_key, json_with_short_cache,
};
use crate::db::{profiles as db_profiles, statements as db_statements};
use crate::federation::{broadcast_statements, FedStatementsPage};
use crate::state::{AppState, MAX_BAD_SIGS_PER_IP_PER_MIN};
use crate::statements::{
    is_key_id, AnnouncementBody, AnnouncementLevel, AvatarBody, BioBody, ContactBody, HideBody,
    StatementBody,
    StatementKind, MAX_ANNOUNCEMENT_DAYS,
};
use axum::{
    extract::{ConnectInfo, Path, Query, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use tracing::error;

const MAX_STATEMENTS_PER_POST: usize = 20;
const MAX_AVATARS_AT_ONCE: usize = 50;
/// Statements (not requests) taken from one address per minute. Peers that send more at once lose
/// nothing: the rest is pulled with the next round.
const MAX_STATEMENTS_PER_IP_PER_MIN: u32 = 30;

fn internal_error(what: &str, e: impl std::fmt::Display) -> Response {
    error!("{what}: {e}");
    (StatusCode::INTERNAL_SERVER_ERROR, "internal server error").into_response()
}

fn no_store(body: impl Serialize) -> Response {
    let mut headers = HeaderMap::new();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    (StatusCode::OK, headers, Json(body)).into_response()
}

#[derive(Debug, Deserialize)]
pub struct FedStatementsQuery {
    #[serde(default)]
    since_seq: u64,
    limit: Option<usize>,
    /// The asking node's own fingerprint: when it is the same here, nothing is sent.
    if_root: Option<String>,
}

/// `GET /fed/v1/statements`: what this node holds, in the order it arrived here.
pub async fn get_fed_statements(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(q): Query<FedStatementsQuery>,
) -> Response {
    let ip_key = client_ip_key(&state, &headers, addr);
    if !state
        .fed_egress_limiter
        .allow(&ip_key, state.config.federation.max_outbound_pulls_per_ip_per_min)
    {
        state.metrics.egress_rate_limited.fetch_add(1, Ordering::Relaxed);
        return (StatusCode::TOO_MANY_REQUESTS, "Federation egress rate limit exceeded")
            .into_response();
    }
    let cache = state.db.statements_root.clone();
    let res = state
        .db
        .reader
        .with_db(move |conn| {
            use crate::db::backend::DbConnExt;
            conn.with_read_snapshot(|tx| {
                let root = cache.get(tx)?;
                if q.if_root.as_deref() == Some(root.as_str()) {
                    let latest_seq = db_statements::latest_seq(tx)?;
                    return Ok(FedStatementsPage {
                        root,
                        statements: Vec::new(),
                        last_seq: latest_seq,
                        latest_seq,
                        has_more: false,
                    });
                }
                let page =
                    db_statements::statements_since(tx, q.since_seq, q.limit.unwrap_or(200))?;
                Ok(FedStatementsPage {
                    root,
                    statements: page
                        .statements
                        .iter()
                        .map(serde_json::to_value)
                        .collect::<Result<_, _>>()?,
                    last_seq: page.last_seq,
                    latest_seq: page.latest_seq,
                    has_more: page.has_more,
                })
            })
        })
        .await;
    match res {
        Ok(page) => no_store(page),
        Err(e) => internal_error("get_fed_statements", e),
    }
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
pub enum StatementsPayload {
    Batch { statements: Vec<Value> },
    Array(Vec<Value>),
    Single(serde_json::Map<String, Value>),
}

/// Take in statements; `pass_on`: hand what was new to the peers (what peers themselves send is
/// not passed on again, they reach each other).
async fn take_statements(
    state: AppState,
    addr: SocketAddr,
    headers: HeaderMap,
    payload: StatementsPayload,
    pass_on: bool,
) -> Response {
    if !check_write_origin(&state, &headers) {
        return (StatusCode::FORBIDDEN, "cross-origin write forbidden").into_response();
    }
    let items = match payload {
        StatementsPayload::Batch { statements } => statements,
        StatementsPayload::Array(v) => v,
        StatementsPayload::Single(obj) => vec![Value::Object(obj)],
    };
    if items.is_empty() || items.len() > MAX_STATEMENTS_PER_POST {
        return (StatusCode::BAD_REQUEST, "between 1 and 20 statements at a time").into_response();
    }
    let ip_key = client_ip_key(&state, &headers, addr);
    if !state.bad_sig_ip_limiter.has_budget(&ip_key, MAX_BAD_SIGS_PER_IP_PER_MIN)
        || !state.statements_limiter.allow_n(
            &ip_key,
            items.len() as u32,
            MAX_STATEMENTS_PER_IP_PER_MIN,
        )
    {
        state.metrics.fed_ingress_rate_limited.fetch_add(1, Ordering::Relaxed);
        return (StatusCode::TOO_MANY_REQUESTS, "too many requests").into_response();
    }
    let copy = if pass_on { items.clone() } else { Vec::new() };
    // (`pass_on`: posted by a client, so this node's door policy is asked; `[risk]`.)
    match state.verify_and_merge_statements_from(items, pass_on).await {
        Ok(res) => {
            if res.invalid > 0 {
                state.bad_sig_ip_limiter.charge_n(
                    &ip_key,
                    res.invalid as u32,
                    MAX_BAD_SIGS_PER_IP_PER_MIN,
                );
            }
            if res.accepted > 0 {
                broadcast_statements(&state, copy);
            }
            if res.accepted + res.duplicates > 0 {
                (StatusCode::OK, Json(res)).into_response()
            } else if res.rate_limited > 0 {
                let retry = res.retry_after_secs;
                crate::api::bsb::too_many(Json(res), retry)
            } else {
                (StatusCode::BAD_REQUEST, Json(res)).into_response()
            }
        }
        Err(e) => internal_error("take_statements", e),
    }
}

/// `POST /fed/v1/statements`: from a peer.
pub async fn post_fed_statements(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(payload): Json<StatementsPayload>,
) -> Response {
    take_statements(state, addr, headers, payload, false).await
}

/// `POST /mesh/v1/statements`: from a client that signs for itself.
pub async fn post_mesh_statements(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(payload): Json<StatementsPayload>,
) -> Response {
    take_statements(state, addr, headers, payload, true).await
}

#[derive(Debug, Serialize)]
struct KeyStatementsDto {
    key_id: String,
    #[serde(flatten)]
    introduction: db_statements::Introduction,
    /// The revision in force per kind: the next statement needs a higher one.
    revs: BTreeMap<&'static str, u32>,
}

/// `GET /mesh/v1/statements/{key_id}`: what a key says about itself.
pub async fn get_mesh_key_statements(
    State(state): State<AppState>,
    Path(raw): Path<String>,
) -> Response {
    let key_id = raw.trim().to_ascii_lowercase();
    if !is_key_id(&key_id) {
        return (StatusCode::BAD_REQUEST, "key_id must be 64 hex characters").into_response();
    }
    let trust = state.db.current_trust();
    let res = state
        .db
        .reader
        .with_db(move |conn| {
            let introduction = db_statements::introduction_of(conn, &trust, &key_id)?;
            let mut revs = BTreeMap::new();
            for kind in StatementKind::ALL {
                if let Some(st) = db_statements::load_statement(conn, kind, &key_id)? {
                    revs.insert(kind.as_str(), st.rev);
                }
            }
            Ok(KeyStatementsDto { key_id, introduction, revs })
        })
        .await;
    match res {
        Ok(dto) => no_store(dto),
        Err(e) => internal_error("get_mesh_key_statements", e),
    }
}

#[derive(Debug, Deserialize)]
pub struct AvatarsQuery {
    keys: String,
}

/// `GET /mesh/v1/avatars?keys=<id>,<id>,...`: the pictures of up to 50 keys at once, for lists.
/// Keys without a picture to show are not in the answer.
pub async fn get_mesh_avatars(State(state): State<AppState>, Query(q): Query<AvatarsQuery>) -> Response {
    let keys: BTreeSet<String> =
        q.keys.split(',').filter(|k| !k.is_empty()).map(str::to_string).collect();
    if keys.is_empty() || keys.len() > MAX_AVATARS_AT_ONCE || !keys.iter().all(|k| is_key_id(k)) {
        return (StatusCode::BAD_REQUEST, "keys: 1 to 50 key ids, separated by commas")
            .into_response();
    }
    let trust = state.db.current_trust();
    match state.db.reader.with_db(move |c| db_statements::avatars_of(c, &trust, &keys)).await {
        Ok(avatars) => json_with_short_cache(&state, &json!({ "avatars": avatars })),
        Err(e) => internal_error("get_mesh_avatars", e),
    }
}

#[derive(Debug, Serialize)]
struct AnnouncementDto {
    level: AnnouncementLevel,
    title: String,
    text: String,
    link: String,
    updated_at: u64,
    expires_at: u64,
    anchor: String,
    anchor_name: String,
}

/// `GET /mesh/v1/announcements`: what the anchor nodes in force announce at the moment.
pub async fn get_mesh_announcements(State(state): State<AppState>) -> Response {
    let trust = state.db.current_trust();
    let now_ms = state.now_ms();
    let res = state
        .db
        .reader
        .with_db(move |conn| {
            let list = db_statements::current_announcements(conn, &trust, now_ms)?;
            let keys: Vec<String> = list.iter().map(|(s, _)| s.signer.clone()).collect();
            let names =
                db_profiles::load_display_profiles_for_subjects(conn, &trust, None, &keys, &[])?;
            Ok(list
                .into_iter()
                .map(|(s, a)| AnnouncementDto {
                    level: a.level,
                    title: a.title,
                    text: a.text,
                    link: a.link,
                    updated_at: s.updated_at,
                    expires_at: s.expires_at.unwrap_or(0),
                    anchor_name: names.resolve_node_name(&s.signer),
                    anchor: s.signer,
                })
                .collect::<Vec<_>>())
        })
        .await;
    match res {
        Ok(announcements) => {
            json_with_short_cache(&state, &json!({ "announcements": announcements }))
        }
        Err(e) => internal_error("get_mesh_announcements", e),
    }
}

/// `GET /mesh/v1/nodes`: addresses a client can use, as seen by this node just now.
pub async fn get_mesh_nodes(State(state): State<AppState>) -> Response {
    match crate::discovery::listing(&state).await {
        Ok(nodes) => json_with_short_cache(
            &state,
            &json!({
                "network_id": state.db.network.network_id,
                "checked_every_secs": crate::discovery::ROUND_SECS,
                "nodes": nodes,
            }),
        ),
        Err(e) => internal_error("get_mesh_nodes", e),
    }
}

#[derive(Debug, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase", deny_unknown_fields)]
pub enum NodeStatementBody {
    Bio {
        text: String,
    },
    /// Both empty: no picture any more.
    Avatar {
        palette: String,
        pixels: String,
    },
    Announcement {
        #[serde(default)]
        withdraw: bool,
        level: Option<AnnouncementLevel>,
        #[serde(default)]
        title: String,
        #[serde(default)]
        text: String,
        #[serde(default)]
        link: String,
        days: Option<u64>,
    },
    Hide {
        key: String,
        hidden: bool,
    },
    /// How to reach whoever runs this node (an e-mail address or an https:// page); empty: none.
    Contact {
        address: String,
    },
}

/// `POST /api/node/statement`: let this node say something, signed with its own key.
pub async fn post_node_statement(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<NodeStatementBody>,
) -> Response {
    if let Err(err) = check_local_node_api_auth(&state, addr, &headers) {
        return err.into_response();
    }
    let me = state.node_kp.pubkey_hex();
    let is_anchor = state.db.current_trust().is_anchor(&me);
    let not_an_anchor =
        || (StatusCode::FORBIDDEN, "only an anchor node in force can do this").into_response();
    let now_ms = state.now_ms();
    let day = 86_400_000;

    let (body, expires_at) = match req {
        NodeStatementBody::Bio { text } => {
            (StatementBody::Bio(BioBody { text: text.trim().to_string() }), None)
        }
        NodeStatementBody::Contact { address } => {
            (StatementBody::Contact(ContactBody { address: address.trim().to_string() }), None)
        }
        NodeStatementBody::Avatar { palette, pixels } => {
            let avatar = AvatarBody { palette, pixels };
            if avatar.looks_like_a_qr_code() {
                return (StatusCode::BAD_REQUEST, "pictures of QR codes are not shown")
                    .into_response();
            }
            (StatementBody::Avatar(avatar), None)
        }
        NodeStatementBody::Announcement { withdraw: true, .. } => (
            StatementBody::Announcement(AnnouncementBody {
                level: AnnouncementLevel::Info,
                title: String::new(),
                text: String::new(),
                link: String::new(),
            }),
            Some(now_ms + day),
        ),
        NodeStatementBody::Announcement { level, title, text, link, days, .. } => {
            if !is_anchor {
                return not_an_anchor();
            }
            let days = days.unwrap_or(7);
            if days == 0 || days > MAX_ANNOUNCEMENT_DAYS {
                return (StatusCode::BAD_REQUEST, "days must be 1 to 30").into_response();
            }
            (
                StatementBody::Announcement(AnnouncementBody {
                    level: level.unwrap_or(AnnouncementLevel::Info),
                    title: title.trim().to_string(),
                    text: text.trim().to_string(),
                    link: link.trim().to_string(),
                }),
                Some(now_ms + days * day),
            )
        }
        NodeStatementBody::Hide { key, hidden } => {
            if !is_anchor {
                return not_an_anchor();
            }
            let key = key.trim().to_ascii_lowercase();
            let me = me.clone();
            let current = state
                .db
                .reader
                .with_db(move |conn| db_statements::load_statement(conn, StatementKind::Hide, &me))
                .await;
            let mut keys = match current.map(|s| s.and_then(|s| s.body())) {
                Ok(Some(StatementBody::Hide(h))) => h.keys,
                Ok(_) => Vec::new(),
                Err(e) => return internal_error("post_node_statement", e),
            };
            keys.retain(|k| *k != key);
            if hidden {
                keys.push(key);
                keys.sort();
            }
            (StatementBody::Hide(HideBody { keys }), None)
        }
    };
    match state.publish_own_statement(body, expires_at, false).await {
        Ok((st, is_new)) => no_store(json!({
            "kind": st.kind,
            "rev": st.rev,
            "unchanged": !is_new,
            "expires_at": st.expires_at,
        })),
        Err(e) => (StatusCode::BAD_REQUEST, e.to_string()).into_response(),
    }
}
