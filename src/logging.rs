//! Lightweight, zero-PII, DoS-proof structured audit & slow-request logging module.
//!
//! Design guarantees for constrained 1C1G (`jp`) and 120-IOPS HDD (`pan`) mainnet nodes:
//! 1. **Zero sensitive data by type**: `AuditInput` accepts ONLY compile-time enums, `&'static str`
//!    templates/reasons/whitelisted site & table names, primitive numbers, and sanitized ASCII
//!    `User-Agent` (`<= 64 B`). Client IPs (raw or hashed), Bearer tokens, `userID`, `videoID`,
//!    `segment_id`, `key_id`, 4-hex prefixes, and raw query strings cannot enter this module.
//! 2. **Zero hot-path overhead**: 99.9% normal fast HTTP requests (`2xx`/`304`/`400`/`404` under
//!    `slow_request_ms`) exit before touching `AuditLogger`. Logs are NEVER written to SQLite/PG.
//! 3. **Constant O(1) memory & O(1) write rate under adversarial floods**:
//!    - Compile-time fixed 2D array `[[FoldSlot; KIND_COUNT]; ROUTE_COUNT]` (zero `HashMap`,
//!      zero external input used as a map key).
//!    - 60-second per-`(route, kind)` window: 1st event emits immediately; duplicates fold
//!      atomically into `suppressed=N`.
//!    - Global output hard cap `<= max_lines_per_min` (default `20` lines/min, `<= 10 KB/min`).
//!    - Bounded `256`-slot async channel (`try_send`, full -> drop & increment
//!      `bsb_mesh_logs_dropped_total`, never blocks Tokio workers) + fixed `200`-slot ring buffer
//!      exposed via `/api/localMonitor`.

use crate::config::LoggingConfig;
use crate::protocol::unix_ms_to_rfc3339_utc;
use axum::http::Method;
use serde::Serialize;
use std::collections::VecDeque;
use std::io::Write;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, Notify};

pub const AUDIT_CHANNEL_CAPACITY: usize = 256;
pub const AUDIT_RING_CAPACITY: usize = 200;
pub const MAX_LOG_LINE_BYTES: usize = 512;
pub const MAX_SANITIZED_UA_BYTES: usize = 64;

/// Zero-sized `Response` extension marking expected `GET /api/ota` `503` when `[bsb_api] ota_file`
/// is disabled, so neither `bsb_mesh_http_5xx_faults_total` nor `5xx` audit logs fire on routine
/// client startup probes.
#[derive(Debug, Clone, Copy)]
pub struct ExpectedOtaDisabled503;

/// Zero-allocation static reason attached to an HTTP `Response`'s extensions for precise audit tagging.
#[derive(Debug, Clone, Copy)]
pub struct AuditReason(pub &'static str);

/// A part of the time a request takes that is counted on its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestPart {
    /// Proof of work the node computes itself (waiting for a mining slot included). Mining is
    /// meant to take time, so the slow-request log leaves this time out.
    ServerPow = 0,
    /// Waiting for a turn to read the database: next to nothing as long as the node keeps up
    /// with what it is asked, and the first thing to grow when it does not.
    Queue = 1,
}

/// Microseconds per `RequestPart`.
type RequestClock = [AtomicU64; 2];

tokio::task_local! {
    /// The clock of the request being served.
    static REQUEST_CLOCK: Arc<RequestClock>;
}

/// What the `RequestTimer`s started inside one request counted.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CountedTime {
    pub server_pow: Duration,
    pub queue: Duration,
}

/// Runs `fut` (one HTTP request) with a fresh clock. Returns its output and what was counted.
pub async fn with_request_clock<F: std::future::Future>(fut: F) -> (F::Output, CountedTime) {
    let clock = Arc::new(RequestClock::default());
    let out = REQUEST_CLOCK.scope(clock.clone(), fut).await;
    let counted = |part: RequestPart| Duration::from_micros(clock[part as usize].load(Ordering::Relaxed));
    let time = CountedTime {
        server_pow: counted(RequestPart::ServerPow),
        queue: counted(RequestPart::Queue),
    };
    (out, time)
}

/// Counts the time from `start()` until it is dropped as this part of the request being served.
/// Started outside a request (background jobs, the command line), it counts nothing. It may be
/// moved into another thread (a query, mining): it keeps its own handle on the clock.
pub struct RequestTimer {
    since: Instant,
    part: RequestPart,
    clock: Option<Arc<RequestClock>>,
}

impl RequestTimer {
    pub fn start(part: RequestPart) -> Self {
        Self {
            since: Instant::now(),
            part,
            clock: REQUEST_CLOCK.try_with(Arc::clone).ok(),
        }
    }
}

impl Drop for RequestTimer {
    fn drop(&mut self) {
        if let Some(clock) = &self.clock {
            // At most ~49 days a timer: the sum cannot overflow.
            let us = self.since.elapsed().as_micros().min(u128::from(u32::MAX) * 1000) as u64;
            clock[self.part as usize].fetch_add(us, Ordering::Relaxed);
        }
    }
}

/// Compile-time normalized HTTP route templates (strips all path parameters such as `{prefix}`,
/// `{video_id}`, and `{key_id}` so user viewing behavior can never be correlated from logs).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum AuditRouteTemplate {
    ApiSkipSegmentsPrefix = 0,
    ApiSkipSegments = 1,
    ApiVideoLabelsPrefix = 2,
    ApiVideoLabels = 3,
    ApiLockCategoriesPrefix = 4,
    ApiLockCategories = 5,
    ApiLockReason = 6,
    ApiVote = 7,
    ApiViews = 8,
    ApiUserRead = 9,
    ApiUsername = 10,
    ApiStatsRead = 11,
    ApiStatusOrReady = 12,
    ApiOta = 13,
    ApiNodeAdmin = 14,
    ApiOther = 15,
    MeshNetwork = 16,
    MeshSegments = 17,
    MeshLocks = 18,
    MeshLockReasons = 19,
    MeshUsers = 20,
    MeshEvents = 21,
    MeshProfiles = 22,
    MeshViews = 23,
    MeshOther = 24,
    FedGenesisManifest = 25,
    FedGenesisChunk = 26,
    FedEvents = 27,
    FedReconcile = 28,
    FedProfiles = 29,
    FedRollups = 30,
    FedNodePresence = 31,
    FedCouncilOrNetDef = 32,
    FedOther = 33,
    UiOrMetrics = 34,
    InternalSystem = 35,
    UnknownRoute = 36,
}

impl AuditRouteTemplate {
    pub const COUNT: usize = 37;

    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ApiSkipSegmentsPrefix => "/api/skipSegments/{prefix}",
            Self::ApiSkipSegments => "/api/skipSegments",
            Self::ApiVideoLabelsPrefix => "/api/videoLabels/{prefix}",
            Self::ApiVideoLabels => "/api/videoLabels",
            Self::ApiLockCategoriesPrefix => "/api/lockCategories/{prefix}",
            Self::ApiLockCategories => "/api/lockCategories",
            Self::ApiLockReason => "/api/lockReason",
            Self::ApiVote => "/api/voteOnSponsorTime",
            Self::ApiViews => "/api/viewedVideoSponsorTime",
            Self::ApiUserRead => "/api/user*",
            Self::ApiUsername => "/api/*Username",
            Self::ApiStatsRead => "/api/stats*",
            Self::ApiStatusOrReady => "/api/status|ready",
            Self::ApiOta => "/api/ota",
            Self::ApiNodeAdmin => "/api/node/*",
            Self::ApiOther => "/api/*",
            Self::MeshNetwork => "/mesh/v1/network",
            Self::MeshSegments => "/mesh/v1/segments/{service}/{prefix}",
            Self::MeshLocks => "/mesh/v1/locks/{service}/{prefix}",
            Self::MeshLockReasons => "/mesh/v1/lock-reasons/{service}/{video_id}",
            Self::MeshUsers => "/mesh/v1/users/{key_id}",
            Self::MeshEvents => "/mesh/v1/events",
            Self::MeshProfiles => "/mesh/v1/profiles",
            Self::MeshViews => "/mesh/v1/views",
            Self::MeshOther => "/mesh/v1/*",
            Self::FedGenesisManifest => "/fed/v1/genesis/manifest",
            Self::FedGenesisChunk => "/fed/v1/genesis/chunk",
            Self::FedEvents => "/fed/v1/events",
            Self::FedReconcile => "/fed/v1/reconcile",
            Self::FedProfiles => "/fed/v1/profiles",
            Self::FedRollups => "/fed/v1/stats/*",
            Self::FedNodePresence => "/fed/v1/presence*",
            Self::FedCouncilOrNetDef => "/fed/v1/council|network*",
            Self::FedOther => "/fed/v1/*",
            Self::UiOrMetrics => "/ui|metrics",
            Self::InternalSystem => "internal/system",
            Self::UnknownRoute => "/*",
        }
    }

    /// What players ask about the videos in front of somebody: segments, labels, locks. (Sent as
    /// `POST`, `/api/skipSegments` is a submission.)
    pub const fn is_lookup(self) -> bool {
        matches!(
            self,
            Self::ApiSkipSegmentsPrefix
                | Self::ApiSkipSegments
                | Self::ApiVideoLabelsPrefix
                | Self::ApiVideoLabels
                | Self::ApiLockCategoriesPrefix
                | Self::ApiLockCategories
                | Self::ApiLockReason
                | Self::MeshSegments
                | Self::MeshLocks
                | Self::MeshLockReasons
        )
    }

    /// Map a raw or legacy-normalized URI path to a fixed compile-time template in O(1) with zero
    /// heap allocation.
    pub fn from_path(path: &str) -> Self {
        if let Some(rest) = path.strip_prefix("/mesh/v1/") {
            if rest == "network" {
                return Self::MeshNetwork;
            }
            if rest.starts_with("segments/") {
                return Self::MeshSegments;
            }
            if rest.starts_with("locks/") {
                return Self::MeshLocks;
            }
            if rest.starts_with("lock-reasons/") {
                return Self::MeshLockReasons;
            }
            if rest.starts_with("users/") {
                return Self::MeshUsers;
            }
            if rest == "events" {
                return Self::MeshEvents;
            }
            if rest == "profiles" {
                return Self::MeshProfiles;
            }
            if rest == "views" {
                return Self::MeshViews;
            }
            return Self::MeshOther;
        }

        if let Some(rest) = path.strip_prefix("/fed/v1/") {
            return match rest {
                "genesis/manifest" => Self::FedGenesisManifest,
                "genesis/chunk" => Self::FedGenesisChunk,
                "events" => Self::FedEvents,
                "reconcile" => Self::FedReconcile,
                "profiles" => Self::FedProfiles,
                "stats/rollups" | "stats/nodes" => Self::FedRollups,
                "info" | "node-challenge" | "node-heartbeat" | "announce" => Self::FedNodePresence,
                "council" | "network" | "network-definition" => Self::FedCouncilOrNetDef,
                _ => Self::FedOther,
            };
        }

        if let Some(rest) = path.strip_prefix("/api/") {
            if rest.starts_with("node/") || rest == "node" {
                return Self::ApiNodeAdmin;
            }
            if rest == "skipSegments" {
                return Self::ApiSkipSegments;
            }
            if rest.starts_with("skipSegments/") {
                return Self::ApiSkipSegmentsPrefix;
            }
            // (The batch asks by whole video ids, as `/api/videoLabels?videoID=` does.)
            if rest == "videoLabels" || rest == "videoLabels/batch" {
                return Self::ApiVideoLabels;
            }
            if rest.starts_with("videoLabels/") {
                return Self::ApiVideoLabelsPrefix;
            }
            if rest == "lockCategories" {
                return Self::ApiLockCategories;
            }
            if rest.starts_with("lockCategories/") {
                return Self::ApiLockCategoriesPrefix;
            }
            if rest == "lockReason" {
                return Self::ApiLockReason;
            }
            if rest == "voteOnSponsorTime" {
                return Self::ApiVote;
            }
            if rest == "viewedVideoSponsorTime" {
                return Self::ApiViews;
            }
            if matches!(
                rest,
                "userInfo"
                    | "getUserInfo"
                    | "userStats"
                    | "isUserVIP"
                    | "getViewsForUser"
                    | "getSavedTimeForUser"
                    | "userID"
            ) {
                return Self::ApiUserRead;
            }
            if rest == "getUsername" || rest == "setUsername" {
                return Self::ApiUsername;
            }
            if matches!(
                rest,
                "getTotalStats"
                    | "getDaysSavedFormatted"
                    | "overview"
                    | "leaderboard"
                    | "getTopUsers"
                    | "getTopCategoryUsers"
                    | "communityStats"
                    | "contributionStats"
                    | "nodeStats"
                    | "nodeContribution"
                    | "localMonitor"
            ) {
                return Self::ApiStatsRead;
            }
            if rest == "status" || rest == "ready" || rest.starts_with("status/") {
                return Self::ApiStatusOrReady;
            }
            if rest == "ota" {
                return Self::ApiOta;
            }
            return Self::ApiOther;
        }

        if matches!(
            path,
            "/"
                | "/dashboard"
                | "/stats"
                | "/stats/"
                | "/stats/overview"
                | "/stats/overview/"
                | "/stats/nodes"
                | "/stats/nodes/"
                | "/nodes"
                | "/nodes/"
                | "/council"
                | "/council/"
                | "/monitor"
                | "/monitor/"
                | "/install"
                | "/install/"
                | "/avatar"
                | "/docs"
                | "/docs/"
                | "/metrics"
                | "/openapi.json"
        ) {
            return Self::UiOrMetrics;
        }

        Self::UnknownRoute
    }
}

/// Compile-time audit event categories (second dimension of the O(1) folding array).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum AuditKind {
    GenesisManifest = 0,
    GenesisChunkStart = 1,
    GenesisChunkErrorOrLimit = 2,
    Http5xxFault = 3,
    Http503Gate = 4,
    Http429RateLimited = 5,
    SlowRequest = 6,
    NodeAdminAuthRejected = 7,
    SignatureOrPowRejected = 8,
    PeerQuarantined = 9,
    GovernanceTransition = 10,
}

impl AuditKind {
    pub const COUNT: usize = 11;

    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::GenesisManifest => "genesis_manifest",
            Self::GenesisChunkStart => "genesis_chunk_start",
            Self::GenesisChunkErrorOrLimit => "genesis_chunk_error",
            Self::Http5xxFault => "http_5xx_fault",
            Self::Http503Gate => "http_503_gate",
            Self::Http429RateLimited => "http_429_limited",
            Self::SlowRequest => "slow_request",
            Self::NodeAdminAuthRejected => "node_auth_rejected",
            Self::SignatureOrPowRejected => "sig_or_pow_rejected",
            Self::PeerQuarantined => "peer_quarantined",
            Self::GovernanceTransition => "governance_transition",
        }
    }

    #[inline]
    pub const fn level_str(self) -> &'static str {
        match self {
            Self::GenesisManifest | Self::GenesisChunkStart | Self::GovernanceTransition => "INFO",
            Self::Http5xxFault => "ERROR",
            _ => "WARN",
        }
    }
}

#[inline]
pub fn static_http_method(m: &Method) -> &'static str {
    match *m {
        Method::GET => "GET",
        Method::POST => "POST",
        Method::HEAD => "HEAD",
        Method::OPTIONS => "OPTIONS",
        Method::PUT => "PUT",
        Method::DELETE => "DELETE",
        Method::PATCH => "PATCH",
        _ => "OTHER",
    }
}

/// Sanitize an untrusted `User-Agent` header into safe printable ASCII (`0x20..=0x7E`, stripping
/// `\r`, `\n`, control bytes, `"`, and `\` to prevent log/JSON injection) and hard-truncate to
/// `<= 64` bytes.
pub fn sanitize_user_agent(raw: Option<&str>) -> String {
    let Some(s) = raw else {
        return String::new();
    };
    let mut out = String::with_capacity(s.len().min(MAX_SANITIZED_UA_BYTES));
    let mut prev_space = true;
    for b in s.bytes() {
        if out.len() >= MAX_SANITIZED_UA_BYTES {
            break;
        }
        let ch = match b {
            b'"' | b'\\' => '_',
            0x21..=0x7E => b as char,
            b' ' | b'\t' => {
                if prev_space {
                    continue;
                }
                prev_space = true;
                ' '
            }
            _ => continue,
        };
        if ch != ' ' {
            prev_space = false;
        }
        out.push(ch);
    }
    while out.ends_with(' ') {
        out.pop();
    }
    out
}

/// Type-safe zero-PII audit input. Every string field except pre-sanitized `ua` is `&'static str`.
#[derive(Debug, Clone, Copy)]
pub struct AuditInput<'a> {
    pub kind: AuditKind,
    pub route: AuditRouteTemplate,
    pub method: &'static str,
    pub status: u16,
    pub duration_ms: u64,
    pub bytes_out: u64,
    pub reason: &'static str,
    pub service: Option<&'static str>,
    pub table: Option<&'static str>,
    pub limit: Option<usize>,
    pub raw_user_agent: Option<&'a str>,
}

impl<'a> AuditInput<'a> {
    pub const fn http(
        kind: AuditKind,
        route: AuditRouteTemplate,
        method: &'static str,
        status: u16,
        duration_ms: u64,
        bytes_out: u64,
        reason: &'static str,
    ) -> Self {
        Self {
            kind,
            route,
            method,
            status,
            duration_ms,
            bytes_out,
            reason,
            service: None,
            table: None,
            limit: None,
            raw_user_agent: None,
        }
    }

    pub const fn system(kind: AuditKind, route: AuditRouteTemplate, reason: &'static str) -> Self {
        Self {
            kind,
            route,
            method: "-",
            status: 0,
            duration_ms: 0,
            bytes_out: 0,
            reason,
            service: None,
            table: None,
            limit: None,
            raw_user_agent: None,
        }
    }
}

/// Exposed in `/api/localMonitor` (`recent_audit_logs`, fixed `<= 200` entries, newest-first).
#[derive(Debug, Clone, Serialize)]
pub struct AuditLogEntryDto {
    pub seq: u64,
    pub timestamp: String,
    pub ts_ms: u64,
    pub last_seen_ms: u64,
    pub level: &'static str,
    pub kind: &'static str,
    pub method: &'static str,
    pub route: &'static str,
    pub status: u16,
    pub duration_ms: u64,
    pub bytes_out: u64,
    pub reason: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub service: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub table: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limit: Option<usize>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub ua: String,
    pub suppressed: u64,
}

#[derive(Clone, Copy, Default)]
struct FoldSlot {
    window_min: u64,
    emitted_in_window: bool,
    suppressed_in_window: u64,
    ring_seq: u64,
}

struct FoldAndRingState {
    next_seq: u64,
    global_window_min: u64,
    global_emitted_in_window: u32,
    slots: Box<[[FoldSlot; AuditKind::COUNT]; AuditRouteTemplate::COUNT]>,
    ring: VecDeque<AuditLogEntryDto>,
}

impl FoldAndRingState {
    fn new() -> Self {
        Self {
            next_seq: 1,
            global_window_min: u64::MAX,
            global_emitted_in_window: 0,
            slots: Box::new([[FoldSlot::default(); AuditKind::COUNT]; AuditRouteTemplate::COUNT]),
            ring: VecDeque::with_capacity(AUDIT_RING_CAPACITY),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditOutputFormat {
    Text,
    Json,
}

impl AuditOutputFormat {
    pub fn parse(raw: &str) -> Self {
        if raw.trim().eq_ignore_ascii_case("json") {
            Self::Json
        } else {
            Self::Text
        }
    }
}

pub struct AuditLogger {
    enabled: bool,
    format: AuditOutputFormat,
    pub slow_request_ms: u64,
    max_lines_per_min: u32,
    clock_offset_ms: Arc<AtomicU64>,
    dropped_counter: Arc<AtomicU64>,
    state: StdMutex<FoldAndRingState>,
    tx: mpsc::Sender<String>,
    stdout_enabled: Arc<AtomicBool>,
    pause_drain: Arc<AtomicBool>,
    resume_notify: Arc<Notify>,
    captured_for_test: Arc<StdMutex<Option<Vec<String>>>>,
}

impl AuditLogger {
    pub fn new(
        cfg: &LoggingConfig,
        clock_offset_ms: Arc<AtomicU64>,
        dropped_counter: Arc<AtomicU64>,
    ) -> Arc<Self> {
        let (tx, mut rx) = mpsc::channel::<String>(AUDIT_CHANNEL_CAPACITY);
        let stdout_enabled = Arc::new(AtomicBool::new(false));
        let pause_drain = Arc::new(AtomicBool::new(false));
        let resume_notify = Arc::new(Notify::new());
        let captured_for_test: Arc<StdMutex<Option<Vec<String>>>> = Arc::new(StdMutex::new(None));

        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let stdout_flag = stdout_enabled.clone();
            let pause_flag = pause_drain.clone();
            let notify = resume_notify.clone();
            let capture_buf = captured_for_test.clone();
            handle.spawn(async move {
                loop {
                    while pause_flag.load(Ordering::Acquire) {
                        notify.notified().await;
                    }
                    let Some(line) = rx.recv().await else {
                        break;
                    };
                    while pause_flag.load(Ordering::Acquire) {
                        notify.notified().await;
                    }
                    if let Some(ref mut vec) =
                        *capture_buf.lock().unwrap_or_else(|e| e.into_inner())
                    {
                        vec.push(line.clone());
                    }
                    if stdout_flag.load(Ordering::Relaxed) {
                        let mut out = std::io::stdout().lock();
                        let _ = writeln!(out, "{line}");
                        let _ = out.flush();
                    }
                }
            });
        }

        Arc::new(Self {
            enabled: cfg.audit_enabled,
            format: AuditOutputFormat::parse(&cfg.format),
            slow_request_ms: cfg.slow_request_ms,
            max_lines_per_min: cfg.max_lines_per_min,
            clock_offset_ms,
            dropped_counter,
            state: StdMutex::new(FoldAndRingState::new()),
            tx,
            stdout_enabled,
            pause_drain,
            resume_notify,
            captured_for_test,
        })
    }

    #[inline]
    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    /// Enable writing drained audit lines to process `stdout` (called by `bsb-mesh serve`).
    pub fn set_stdout_enabled(&self, enabled: bool) {
        self.stdout_enabled.store(enabled, Ordering::Relaxed);
    }

    /// Test helper: capture every line drained from the 256-slot async channel in memory.
    pub fn enable_test_capture(&self) {
        let mut g = self
            .captured_for_test
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        *g = Some(Vec::new());
    }

    /// Test helper: take all captured stdout lines drained so far.
    pub fn take_captured_lines(&self) -> Vec<String> {
        let mut g = self
            .captured_for_test
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        g.as_mut().map(std::mem::take).unwrap_or_default()
    }

    /// Test helper: pause or resume background channel draining to deterministically verify
    /// 256-slot non-blocking `try_send` drop & `bsb_mesh_logs_dropped_total` accounting.
    pub fn set_drain_paused_for_test(&self, paused: bool) {
        self.pause_drain.store(paused, Ordering::Release);
        if !paused {
            self.resume_notify.notify_waiters();
        }
    }

    #[inline]
    fn now_ms(&self) -> u64 {
        crate::protocol::now_unix_ms()
            .saturating_add(self.clock_offset_ms.load(Ordering::Relaxed))
    }

    /// Record a low-frequency security/export/fault/slow-request audit event with O(1) folding,
    /// global `<= max_lines_per_min` hard cap, `<= 512 B` line bound, and non-blocking `try_send`.
    pub fn record(&self, input: AuditInput<'_>) {
        if !self.enabled {
            return;
        }
        let now_ms = self.now_ms();
        let cur_min = now_ms / 60_000;
        let ua = sanitize_user_agent(input.raw_user_agent);

        let entry_to_emit = {
            let mut g = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let r_idx = input.route as usize;
            let k_idx = input.kind as usize;

            if g.slots[r_idx][k_idx].window_min == cur_min
                && g.slots[r_idx][k_idx].emitted_in_window
            {
                g.slots[r_idx][k_idx].suppressed_in_window =
                    g.slots[r_idx][k_idx].suppressed_in_window.saturating_add(1);
                let target_seq = g.slots[r_idx][k_idx].ring_seq;
                if let Some(existing) = g.ring.iter_mut().rev().find(|e| e.seq == target_seq) {
                    existing.suppressed = existing.suppressed.saturating_add(1);
                    existing.last_seen_ms = now_ms;
                }
                return;
            }

            let carried_suppressed = g.slots[r_idx][k_idx].suppressed_in_window;
            let seq = g.next_seq;
            g.next_seq = g.next_seq.saturating_add(1);
            g.slots[r_idx][k_idx] = FoldSlot {
                window_min: cur_min,
                emitted_in_window: true,
                suppressed_in_window: 0,
                ring_seq: seq,
            };

            let dto = AuditLogEntryDto {
                seq,
                timestamp: unix_ms_to_rfc3339_utc(now_ms),
                ts_ms: now_ms,
                last_seen_ms: now_ms,
                level: input.kind.level_str(),
                kind: input.kind.as_str(),
                method: input.method,
                route: input.route.as_str(),
                status: input.status,
                duration_ms: input.duration_ms,
                bytes_out: input.bytes_out,
                reason: input.reason,
                service: input.service,
                table: input.table,
                limit: input.limit,
                ua,
                suppressed: carried_suppressed,
            };

            if g.ring.len() >= AUDIT_RING_CAPACITY {
                g.ring.pop_front();
            }
            g.ring.push_back(dto.clone());

            if g.global_window_min != cur_min {
                g.global_window_min = cur_min;
                g.global_emitted_in_window = 0;
            }
            if self.max_lines_per_min > 0 && g.global_emitted_in_window >= self.max_lines_per_min {
                self.dropped_counter.fetch_add(1, Ordering::Relaxed);
                None
            } else {
                g.global_emitted_in_window = g.global_emitted_in_window.saturating_add(1);
                Some(dto)
            }
        };

        if let Some(dto) = entry_to_emit {
            let line = format_audit_line(&dto, self.format);
            if self.tx.try_send(line).is_err() {
                self.dropped_counter.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// Snapshot the fixed `<= 200`-slot in-memory audit ring buffer (newest-first) for
    /// `/api/localMonitor` with zero disk I/O.
    pub fn snapshot_recent(&self) -> Vec<AuditLogEntryDto> {
        let g = self.state.lock().unwrap_or_else(|e| e.into_inner());
        g.ring.iter().rev().cloned().collect()
    }
}

fn truncate_utf8_max(mut s: String, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s;
    }
    let mut cut = max_bytes;
    while cut > 0 && !s.is_char_boundary(cut) {
        cut -= 1;
    }
    s.truncate(cut);
    s
}

pub fn format_audit_line(dto: &AuditLogEntryDto, format: AuditOutputFormat) -> String {
    match format {
        AuditOutputFormat::Text => {
            let mut s = String::with_capacity(256);
            use std::fmt::Write as _;
            let _ = write!(
                s,
                "ts={} level={} kind={} method={} route={} status={} dur_ms={} bytes_out={} reason={}",
                dto.timestamp,
                dto.level,
                dto.kind,
                dto.method,
                dto.route,
                dto.status,
                dto.duration_ms,
                dto.bytes_out,
                dto.reason
            );
            if let Some(svc) = dto.service {
                let _ = write!(s, " service={svc}");
            }
            if let Some(tbl) = dto.table {
                let _ = write!(s, " table={tbl}");
            }
            if let Some(lim) = dto.limit {
                let _ = write!(s, " limit={lim}");
            }
            if !dto.ua.is_empty() {
                let _ = write!(s, " ua=\"{}\"", dto.ua);
            }
            if dto.suppressed > 0 {
                let _ = write!(s, " suppressed={}", dto.suppressed);
            }
            truncate_utf8_max(s, MAX_LOG_LINE_BYTES)
        }
        AuditOutputFormat::Json => {
            let encoded = serde_json::to_string(dto).unwrap_or_else(|_| {
                "{\"kind\":\"audit_serialize_error\"}".to_string()
            });
            if encoded.len() <= MAX_LOG_LINE_BYTES {
                encoded
            } else {
                let mut slim = dto.clone();
                slim.ua.clear();
                let fallback = serde_json::to_string(&slim).unwrap_or_else(|_| {
                    "{\"kind\":\"audit_truncated\"}".to_string()
                });
                truncate_utf8_max(fallback, MAX_LOG_LINE_BYTES)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn route_templates_strip_all_dynamic_ids_and_prefixes() {
        assert_eq!(
            AuditRouteTemplate::from_path("/api/skipSegments/a1b2").as_str(),
            "/api/skipSegments/{prefix}"
        );
        assert_eq!(
            AuditRouteTemplate::from_path("/api/videoLabels/deadbeef").as_str(),
            "/api/videoLabels/{prefix}"
        );
        assert_eq!(
            AuditRouteTemplate::from_path("/mesh/v1/segments/Bilibili/00ff").as_str(),
            "/mesh/v1/segments/{service}/{prefix}"
        );
        assert_eq!(
            AuditRouteTemplate::from_path("/mesh/v1/lock-reasons/Bilibili/BV1xx411c7mD").as_str(),
            "/mesh/v1/lock-reasons/{service}/{video_id}"
        );
        assert_eq!(
            AuditRouteTemplate::from_path(
                "/mesh/v1/users/0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
            )
            .as_str(),
            "/mesh/v1/users/{key_id}"
        );
        assert_eq!(
            AuditRouteTemplate::from_path("/random/scanner/secret_token_123").as_str(),
            "/*"
        );
        // The console's pages, the avatar maker and the API page among them, are one class.
        for page in ["/", "/dashboard", "/install", "/avatar", "/docs", "/docs/", "/metrics"] {
            assert_eq!(AuditRouteTemplate::from_path(page).as_str(), "/ui|metrics", "{page}");
        }
    }

    #[test]
    fn user_agent_sanitizer_strips_injection_and_caps_at_64_bytes() {
        let dirty = "  Mozilla/5.0\r\nFAKE_LOG=1\t\"quote\"\\slash\x00\x1b[31m非ASCII  ";
        let clean = sanitize_user_agent(Some(dirty));
        assert!(!clean.contains('\r'));
        assert!(!clean.contains('\n'));
        assert!(!clean.contains('"'));
        assert!(!clean.contains('\\'));
        assert!(clean.is_ascii());
        assert!(clean.len() <= MAX_SANITIZED_UA_BYTES);

        let huge = "A".repeat(500);
        let capped = sanitize_user_agent(Some(&huge));
        assert_eq!(capped.len(), MAX_SANITIZED_UA_BYTES);
    }

    #[tokio::test]
    async fn request_timers_count_only_inside_their_request_and_each_part_on_its_own() {
        let pause = Duration::from_millis(30);
        let untimed = Duration::from_millis(200);
        // Outside a request: counts nothing (and does not fail).
        drop(RequestTimer::start(RequestPart::ServerPow));

        let started = Instant::now();
        let ((), counted) = with_request_clock(async {
            // Waiting in the request itself counts.
            let waiting = RequestTimer::start(RequestPart::ServerPow);
            tokio::time::sleep(pause).await;
            drop(waiting);
            // So does a timer handed to a blocking mining thread.
            let mining = RequestTimer::start(RequestPart::ServerPow);
            tokio::task::spawn_blocking(move || {
                let _mining = mining;
                std::thread::sleep(pause);
            })
            .await
            .unwrap();
            // Standing in line is another part.
            let in_line = RequestTimer::start(RequestPart::Queue);
            tokio::time::sleep(pause).await;
            drop(in_line);
            // Time with no timer running does not count.
            tokio::time::sleep(untimed).await;
        })
        .await;
        let total = started.elapsed();
        let CountedTime { server_pow, queue } = counted;
        assert!(server_pow >= 2 * pause, "both timers counted: {counted:?}");
        assert!(queue >= pause, "the other part too: {counted:?}");
        assert!(
            server_pow + queue + untimed <= total,
            "the untimed pause is left out: {counted:?} of {total:?}"
        );

        let ((), none) = with_request_clock(async { tokio::time::sleep(pause).await }).await;
        assert_eq!(none, CountedTime::default(), "a request without either has none");
    }
}
