#!/usr/bin/env python3
"""
Daily upstream incremental segment sync for bsb-mesh.

Pulls newly added active segments from:
  - YouTube official SponsorBlock upstream (`database.json` + `rsync` delta on port 31111, prioritized first during off-peak hours)
  - Bilibili community upstream(s) configured via `BILIBILI_UPSTREAMS` (lightweight polite Keep-Alive + ETag sweep, runs after YouTube)

Pre-filters candidates against the local node's read-only database (SQLite or PostgreSQL,
`segments_view` and `genesis_lock_categories`) and submits only genuinely new segments to the
local bsb-mesh node via `POST /api/node/submitSegments`, signing them under the node's own
identity so they federate across the mesh automatically.

Zero external dependencies (Python 3.9+ stdlib only).
"""

from __future__ import annotations

import argparse
import collections
import concurrent.futures
import csv
import dataclasses
import datetime
import fcntl
import gzip
import hashlib
import http.client
import json
import logging
import math
import os
import re
import shlex
import shutil
import signal
import sqlite3
import ssl
import subprocess
import sys
import threading
import time
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

try:
    import tomllib  # Python 3.11+
except ImportError:  # pragma: no cover - Python 3.9/3.10 fallback
    tomllib = None  # type: ignore[assignment]


LOG = logging.getLogger("bsb-upstream-sync")

MAX_SEG_SECONDS = 86_400.0 * 7.0
MAX_DESCRIPTION_BYTES = 256
MAX_BATCH_SIZE = 25
YOUTUBE_OVERLAP_MS = 3_600_000  # 1 hour overlap safety window
YOUTUBE_DATABASE_JSON_URL = "https://sponsor.ajay.app/database.json?generate=false"
YOUTUBE_RSYNC_BASE = "rsync://rsync.sponsor.ajay.app:31111/sponsorblock"
YOUTUBE_RSYNC_TABLE = "sponsorTimesClean"
USER_AGENT = "bsb-mesh-upstream-sync/0.1"
BUCKET_COUNT = 65_536
CHECKPOINT_EVERY_BUCKETS = 256

_PLAIN_ID_RE = re.compile(r"^[A-Za-z0-9_-]*$")

# Exact mirror of `SiteSpec::allows_category_action` in `src/sites.rs`.
ALLOWED_CATEGORY_ACTIONS: Dict[str, Dict[str, Set[str]]] = {
    "Bilibili": {
        "sponsor": {"skip", "mute", "full"},
        "selfpromo": {"skip", "mute", "full"},
        "exclusive_access": {"full"},
        "aigc_voiceover": {"full"},
        "aigc_script": {"full"},
        "aigc_video": {"full"},
        "aigc_overall": {"full"},
        "interaction": {"skip", "mute"},
        "intro": {"skip", "mute"},
        "outro": {"skip", "mute"},
        "preview": {"skip", "mute"},
        "filler": {"skip", "mute"},
        "music_offtopic": {"skip"},
        "padding": {"skip"},
        "poi_highlight": {"poi"},
        "jumpscare": {"mute"},
        "chapter": {"chapter"},
    },
    "YouTube": {
        "sponsor": {"skip", "mute", "full"},
        "selfpromo": {"skip", "mute", "full"},
        "exclusive_access": {"full"},
        "interaction": {"skip", "mute"},
        "intro": {"skip", "mute"},
        "outro": {"skip", "mute"},
        "preview": {"skip", "mute"},
        "hook": {"skip", "mute"},
        "filler": {"skip", "mute"},
        "music_offtopic": {"skip"},
        "poi_highlight": {"poi"},
        "chapter": {"chapter"},
    },
}


class FatalSubmitError(RuntimeError):
    """Raised when local bsb-mesh submission fails unrecoverably."""


@dataclasses.dataclass(frozen=True)
class CandidateSegment:
    service: str
    video_id: str
    cid: str
    start_ms: int
    end_ms: int
    video_duration_ms: int
    category: str
    action_type: str
    description: str

    def dedup_key(self) -> Tuple[str, str, int, int, str, str]:
        return (
            self.video_id,
            self.cid,
            self.start_ms,
            self.end_ms,
            self.category,
            self.action_type,
        )

    def to_api_item(self) -> Dict[str, Any]:
        return {
            "segment": [self.start_ms / 1000.0, self.end_ms / 1000.0],
            "category": self.category,
            "actionType": self.action_type,
            "description": self.description,
        }


@dataclasses.dataclass
class NodeConfig:
    api_url: str
    db_path: str
    local_api_token: str
    storage_backend: str = "sqlite"
    storage_url: str = ""
    pg_cmd: str = ""


@dataclasses.dataclass
class SubmitStats:
    submitted_batches: int = 0
    created: int = 0
    duplicates: int = 0
    skipped_locked: int = 0
    rejected_400: int = 0


def utc_now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def is_plain_id(value: str, max_len: int) -> bool:
    return len(value) <= max_len and bool(_PLAIN_ID_RE.match(value))


def rust_round_ms(seconds: float) -> int:
    """Round non-negative seconds to milliseconds using round-half-away-from-zero like Rust f64::round."""
    return int(math.floor(seconds * 1000.0 + 0.5))


def sanitize_description(raw: Optional[str]) -> str:
    """Strip forbidden control chars (matching Rust char::is_control except \\n/\\t) and cap at 256 UTF-8 bytes."""
    if not raw:
        return ""
    cleaned_chars: List[str] = []
    for ch in str(raw):
        if ch == "\0":
            continue
        if ch not in ("\n", "\t") and unicodedata.category(ch) == "Cc":
            continue
        cleaned_chars.append(ch)
    text = "".join(cleaned_chars)
    encoded = text.encode("utf-8")
    if len(encoded) <= MAX_DESCRIPTION_BYTES:
        return text
    out: List[str] = []
    used = 0
    for ch in text:
        ch_bytes = len(ch.encode("utf-8"))
        if used + ch_bytes > MAX_DESCRIPTION_BYTES:
            break
        out.append(ch)
        used += ch_bytes
    return "".join(out)


def _safe_float(value: Any, default: float = 0.0) -> Optional[float]:
    if value is None or value == "":
        return default
    try:
        num = float(value)
    except (TypeError, ValueError):
        return None
    if not math.isfinite(num):
        return None
    return num


def _safe_int(value: Any, default: int = 0) -> int:
    if value is None or value == "":
        return default
    try:
        return int(value)
    except (TypeError, ValueError):
        try:
            num = float(value)
            if math.isfinite(num):
                return int(num)
        except (TypeError, ValueError):
            pass
    return default


def normalize_candidate(
    service: str,
    video_id: Any,
    cid: Any,
    start_s: Any,
    end_s: Any,
    video_duration_s: Any,
    category: Any,
    action_type: Any,
    description: Any = "",
    votes: Any = 0,
    hidden: Any = 0,
    shadow_hidden: Any = 0,
) -> Tuple[Optional[CandidateSegment], Optional[str]]:
    """Validate and normalize an upstream segment against bsb-mesh's exact submission rules."""
    if service not in ALLOWED_CATEGORY_ACTIONS:
        return None, "unsupported_service"

    if _safe_int(hidden, 0) != 0 or _safe_int(shadow_hidden, 0) != 0:
        return None, "hidden"
    if _safe_int(votes, 0) <= -2:
        return None, "low_votes"

    vid = str(video_id or "").strip()
    cid_str = str(cid or "").strip()

    if service == "YouTube":
        if len(vid) != 11 or not is_plain_id(vid, 11):
            return None, "invalid_video_id"
        if cid_str:
            return None, "cid_not_supported"
    else:
        if not vid or not is_plain_id(vid, 64):
            return None, "invalid_video_id"
        if not is_plain_id(cid_str, 64):
            return None, "invalid_cid"

    cat = str(category or "").strip()
    act = str(action_type or "skip").strip() or "skip"
    allowed_acts = ALLOWED_CATEGORY_ACTIONS[service].get(cat)
    if not allowed_acts or act not in allowed_acts:
        return None, "invalid_category_action"

    if act == "full":
        start_ms = 0
        end_ms = 0
    else:
        s_val = _safe_float(start_s, default=-1.0)
        e_val = _safe_float(end_s, default=-1.0)
        if s_val is None or s_val < 0.0 or s_val > MAX_SEG_SECONDS:
            return None, "invalid_times"
        if act == "poi":
            start_ms = rust_round_ms(s_val)
            end_ms = start_ms
        else:
            if e_val is None or e_val < s_val or e_val > MAX_SEG_SECONDS:
                return None, "invalid_times"
            start_ms = rust_round_ms(s_val)
            end_ms = rust_round_ms(e_val)
            if end_ms <= start_ms:
                return None, "zero_length_segment"

    dur_val = _safe_float(video_duration_s, default=0.0)
    if dur_val is not None and dur_val > 0.0:
        dur_ms = rust_round_ms(dur_val)
        # Match bsb-mesh's `end_ms > video_duration_ms + 1000` check strictly: if end exceeds duration,
        # pass 0 (unknown duration) so valid segments with stale upstream duration metadata are accepted.
        if end_ms > dur_ms:
            dur_ms = 0
    else:
        dur_ms = 0

    desc = sanitize_description(description)
    return (
        CandidateSegment(
            service=service,
            video_id=vid,
            cid=cid_str,
            start_ms=start_ms,
            end_ms=end_ms,
            video_duration_ms=dur_ms,
            category=cat,
            action_type=act,
            description=desc,
        ),
        None,
    )


def _parse_toml_sections_fallback(path: str, sections: Sequence[str]) -> Dict[str, Dict[str, str]]:
    """Minimal TOML string-key parser for Python 3.9/3.10 where tomllib is absent."""
    wanted = set(sections)
    result: Dict[str, Dict[str, str]] = {name: {} for name in wanted}
    current: Optional[str] = None
    with open(path, "r", encoding="utf-8") as fh:
        for raw_line in fh:
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith("[") and line.endswith("]"):
                sec_name = line.strip("[] \t")
                current = sec_name if sec_name in wanted else None
                continue
            if current is None or "=" not in line:
                continue
            key, val = line.split("=", 1)
            key = key.strip()
            val = val.strip()
            if val.startswith('"'):
                # Parse basic TOML double-quoted string up to closing unescaped quote.
                buf: List[str] = []
                escaped = False
                for ch in val[1:]:
                    if escaped:
                        buf.append(ch)
                        escaped = False
                    elif ch == "\\":
                        escaped = True
                    elif ch == '"':
                        break
                    else:
                        buf.append(ch)
                result[current][key] = "".join(buf)
            elif val.startswith("'"):
                end_q = val.find("'", 1)
                if end_q != -1:
                    result[current][key] = val[1:end_q]
    return result


def _parse_node_toml_fallback(path: str) -> Dict[str, str]:
    return _parse_toml_sections_fallback(path, ("node",))["node"]


def _listen_to_api_url(listen: str) -> str:
    addr = (listen or "127.0.0.1:8080").strip()
    if addr.startswith("http://") or addr.startswith("https://"):
        return addr.rstrip("/")
    if addr.startswith("0.0.0.0:"):
        addr = "127.0.0.1:" + addr.split(":", 1)[1]
    elif addr.startswith("[::]:"):
        addr = "127.0.0.1:" + addr[5:]
    elif addr.startswith(":::"):
        addr = "127.0.0.1:" + addr[3:]
    return "http://" + addr


def load_node_config(
    bsb_config_path: str,
    api_url_override: Optional[str] = None,
    db_path_override: Optional[str] = None,
    token_override: Optional[str] = None,
    db_backend_override: Optional[str] = None,
    pg_url_override: Optional[str] = None,
    pg_cmd_override: Optional[str] = None,
) -> NodeConfig:
    node_sec: Dict[str, Any] = {}
    storage_sec: Dict[str, Any] = {}
    if bsb_config_path and os.path.exists(bsb_config_path):
        if tomllib is not None:
            with open(bsb_config_path, "rb") as fh:
                parsed = tomllib.load(fh)
            if isinstance(parsed, dict):
                node_sec = parsed.get("node", {}) if isinstance(parsed.get("node"), dict) else {}
                storage_sec = parsed.get("storage", {}) if isinstance(parsed.get("storage"), dict) else {}
        else:
            secs = _parse_toml_sections_fallback(bsb_config_path, ("node", "storage"))
            node_sec = secs["node"]
            storage_sec = secs["storage"]

    cfg_dir = os.path.dirname(os.path.abspath(bsb_config_path)) if bsb_config_path else os.getcwd()

    listen = str(node_sec.get("listen") or "127.0.0.1:8080")
    api_url = (api_url_override or _listen_to_api_url(listen)).rstrip("/")

    raw_db = db_path_override or str(node_sec.get("db_path") or "/var/lib/bsb-mesh/bsb-mesh.db")
    db_path = raw_db if os.path.isabs(raw_db) else os.path.normpath(os.path.join(cfg_dir, raw_db))

    pg_cmd = (pg_cmd_override if pg_cmd_override is not None else os.environ.get("BSB_PG_CMD", "")).strip()
    storage_url = (
        pg_url_override
        if pg_url_override is not None
        else (os.environ.get("BSB_PG_URL") or str(storage_sec.get("url") or ""))
    ).strip()

    raw_backend = (db_backend_override or os.environ.get("BSB_DB_BACKEND") or "auto").strip().lower()
    if raw_backend in ("", "auto"):
        cfg_backend = str(storage_sec.get("backend") or "").strip().lower()
        if pg_cmd or (pg_url_override and pg_url_override.strip()):
            storage_backend = "postgres"
        elif cfg_backend in ("postgres", "postgresql", "pg"):
            storage_backend = "postgres"
        else:
            storage_backend = "sqlite"
    elif raw_backend in ("postgres", "postgresql", "pg"):
        storage_backend = "postgres"
    elif raw_backend == "sqlite":
        storage_backend = "sqlite"
    else:
        raise ValueError("Unsupported db backend: %s" % raw_backend)

    token = (token_override or os.environ.get("BSB_LOCAL_API_TOKEN") or str(node_sec.get("local_api_token") or "")).strip()
    if not token:
        raw_key_path = str(node_sec.get("node_key_path") or "")
        if raw_key_path:
            key_path = raw_key_path if os.path.isabs(raw_key_path) else os.path.normpath(os.path.join(cfg_dir, raw_key_path))
            sidecar = os.path.join(os.path.dirname(key_path), "local_api.token")
            if os.path.exists(sidecar):
                with open(sidecar, "r", encoding="utf-8") as fh:
                    token = fh.read().strip()

    return NodeConfig(
        api_url=api_url,
        db_path=db_path,
        local_api_token=token,
        storage_backend=storage_backend,
        storage_url=storage_url,
        pg_cmd=pg_cmd,
    )


def atomic_write_json(path: str, data: Any) -> None:
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, exist_ok=True)
    tmp_path = "%s.tmp.%d" % (path, os.getpid())
    with open(tmp_path, "w", encoding="utf-8") as fh:
        json.dump(data, fh, ensure_ascii=False, indent=2, sort_keys=True)
        fh.write("\n")
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp_path, path)


def default_state() -> Dict[str, Any]:
    return {
        "version": 1,
        "youtube": {
            "last_dump_id": 0,
            "watermark_ms": 0,
            "total_submitted": 0,
            "last_sync_at": None,
        },
        "bilibili": {
            "next_bucket_idx": 0,
            "etags_upstream": "",
            "completed_sweeps": 0,
            "total_submitted": 0,
            "last_sweep_completed_at": None,
        },
    }


def load_json_file(path: str, fallback: Any) -> Any:
    if not os.path.exists(path):
        return fallback
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def load_state(state_path: str) -> Dict[str, Any]:
    base = default_state()
    if not os.path.exists(state_path):
        return base
    raw = load_json_file(state_path, base)
    if not isinstance(raw, dict):
        return base
    for section in ("youtube", "bilibili"):
        if isinstance(raw.get(section), dict):
            base[section].update(raw[section])
    return base


class LocalDbPrefilter:
    """Read-only SQLite helper matching bsb-mesh's duplicate and genesis-lock queries."""

    def __init__(self, db_path: str) -> None:
        self.db_path = db_path
        self.conn: Optional[sqlite3.Connection] = None
        self.has_locks_table = False
        if db_path and os.path.exists(db_path):
            uri = "file:" + urllib.parse.quote(os.path.abspath(db_path)) + "?mode=ro"
            self.conn = sqlite3.connect(uri, uri=True, timeout=15.0)
            self.conn.execute("PRAGMA query_only = ON;")
            row = self.conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='genesis_lock_categories'"
            ).fetchone()
            self.has_locks_table = row is not None

    def close(self) -> None:
        if self.conn is not None:
            self.conn.close()
            self.conn = None

    def max_time_submitted_ms(self, service: str) -> int:
        if self.conn is None:
            return 0
        try:
            row = self.conn.execute(
                "SELECT time_submitted_ms FROM segments_view INDEXED BY idx_seg_submitted "
                "WHERE hidden = 0 AND votes > -2 AND service = ? "
                "ORDER BY time_submitted_ms DESC LIMIT 1",
                (service,),
            ).fetchone()
            if row and row[0] is not None:
                return int(row[0])
        except sqlite3.OperationalError:
            pass
        row = self.conn.execute(
            "SELECT COALESCE(MAX(time_submitted_ms), 0) FROM segments_view WHERE service = ?",
            (service,),
        ).fetchone()
        return int(row[0]) if row and row[0] is not None else 0

    def bilibili_bucket_state(
        self, prefix4: str, candidate_video_ids: Iterable[str]
    ) -> Tuple[Set[Tuple[str, str, int, int, str, str]], Set[Tuple[str, str, str]]]:
        if self.conn is None:
            return set(), set()
        existing: Set[Tuple[str, str, int, int, str, str]] = set()
        cur = self.conn.execute(
            "SELECT video_id, cid, start_ms, end_ms, category, action_type "
            "FROM segments_view "
            "WHERE service = 'Bilibili' AND hash_prefix4 = ? AND hidden = 0 AND votes > -2",
            (prefix4,),
        )
        for row in cur:
            existing.add((row[0], row[1], int(row[2]), int(row[3]), row[4], row[5]))

        locked: Set[Tuple[str, str, str]] = set()
        if self.has_locks_table:
            vids = list(dict.fromkeys(candidate_video_ids))
            for i in range(0, len(vids), 500):
                chunk = vids[i : i + 500]
                placeholders = ",".join("?" for _ in chunk)
                q = (
                    "SELECT video_id, category, action_type FROM genesis_lock_categories "
                    "WHERE scope = 'Bilibili' AND video_id IN (" + placeholders + ")"
                )
                for row in self.conn.execute(q, chunk):
                    locked.add((row[0], row[1], row[2]))
        return existing, locked

    def youtube_videos_state(
        self, video_ids: Iterable[str]
    ) -> Tuple[Set[Tuple[str, str, int, int, str, str]], Set[Tuple[str, str, str]]]:
        if self.conn is None:
            return set(), set()
        vids = list(dict.fromkeys(video_ids))
        if not vids:
            return set(), set()
        existing: Set[Tuple[str, str, int, int, str, str]] = set()
        locked: Set[Tuple[str, str, str]] = set()
        for i in range(0, len(vids), 500):
            chunk = vids[i : i + 500]
            placeholders = ",".join("?" for _ in chunk)
            cur = self.conn.execute(
                "SELECT video_id, cid, start_ms, end_ms, category, action_type "
                "FROM segments_view "
                "WHERE service = 'YouTube' AND video_id IN (" + placeholders + ") AND hidden = 0 AND votes > -2",
                chunk,
            )
            for row in cur:
                existing.add((row[0], row[1], int(row[2]), int(row[3]), row[4], row[5]))
            if self.has_locks_table:
                cur2 = self.conn.execute(
                    "SELECT video_id, category, action_type FROM genesis_lock_categories "
                    "WHERE scope = 'YouTube' AND video_id IN (" + placeholders + ")",
                    chunk,
                )
                for row in cur2:
                    locked.add((row[0], row[1], row[2]))
        return existing, locked

    def youtube_video_state(
        self, video_id: str
    ) -> Tuple[Set[Tuple[str, str, int, int, str, str]], Set[Tuple[str, str, str]]]:
        return self.youtube_videos_state((video_id,))


def _pg_sql_literal(value: str) -> str:
    if "\0" in value:
        raise ValueError("NUL byte not allowed in SQL literal")
    return "'" + value.replace("'", "''") + "'"


def _pg_env_from_url(pg_url: str) -> Dict[str, str]:
    """Translate a postgres:// URL into PG* env vars so passwords never appear in argv."""
    parsed = urllib.parse.urlparse(pg_url)
    if parsed.scheme not in ("postgres", "postgresql"):
        raise ValueError("Unsupported PostgreSQL URL scheme: %s" % parsed.scheme)
    env = os.environ.copy()
    if parsed.hostname:
        env["PGHOST"] = urllib.parse.unquote(parsed.hostname)
    if parsed.port:
        env["PGPORT"] = str(parsed.port)
    if parsed.username is not None:
        env["PGUSER"] = urllib.parse.unquote(parsed.username)
    if parsed.password is not None:
        env["PGPASSWORD"] = urllib.parse.unquote(parsed.password)
    db_name = urllib.parse.unquote(parsed.path.lstrip("/"))
    if db_name:
        env["PGDATABASE"] = db_name
    qs = urllib.parse.parse_qs(parsed.query)
    if "sslmode" in qs and qs["sslmode"]:
        env["PGSSLMODE"] = qs["sslmode"][0]
    return env


class PostgresDbPrefilter:
    """Read-only PostgreSQL prefilter matching bsb-mesh's duplicate and genesis-lock queries.

    Zero external Python dependencies: executes read-only batched SQL via `--pg-cmd` (e.g.
    `docker exec -i bsb-mesh-pg psql -U bsb_mesh -d bsb_mesh`) or host `psql` using PG* env vars,
    emitting strict JSON arrays per row so output parsing has no delimiter ambiguity.
    """

    def __init__(self, pg_url: str = "", pg_cmd: str = "", timeout: float = 60.0) -> None:
        self.pg_url = pg_url.strip()
        self.pg_cmd = pg_cmd.strip()
        self.timeout = timeout
        self.has_locks_table = False

        if self.pg_cmd:
            self._argv = shlex.split(self.pg_cmd) + ["-X", "-q", "-v", "ON_ERROR_STOP=1", "-t", "-A"]
            self._env: Optional[Dict[str, str]] = None
        elif self.pg_url:
            psql_bin = shutil.which("psql")
            if not psql_bin:
                raise RuntimeError(
                    "PostgreSQL backend requires host `psql` or --pg-cmd / BSB_PG_CMD "
                    "(e.g. 'docker exec -i bsb-mesh-pg psql -U bsb_mesh -d bsb_mesh')"
                )
            self._argv = [psql_bin, "-X", "-q", "-v", "ON_ERROR_STOP=1", "-t", "-A"]
            self._env = _pg_env_from_url(self.pg_url)
        else:
            raise RuntimeError("PostgreSQL backend requires [storage].url, --pg-url, or --pg-cmd")

        rows = self._run_json_queries(
            ["SELECT json_build_array('init', to_regclass('public.genesis_lock_categories') IS NOT NULL);"]
        )
        for row in rows:
            if len(row) >= 2 and row[0] == "init":
                self.has_locks_table = bool(row[1])
        LOG.info(
            "Connected PostgreSQL read-only prefilter via %s (locks_table=%s)",
            "pg_cmd" if self.pg_cmd else "psql",
            self.has_locks_table,
        )

    def close(self) -> None:
        pass

    def _run_json_queries(self, statements: Sequence[str]) -> List[List[Any]]:
        if not statements:
            return []
        sql_script = "SET default_transaction_read_only = on;\n" + "\n".join(statements) + "\n"
        proc = subprocess.run(
            self._argv,
            input=sql_script,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=self.timeout,
            env=self._env,
        )
        if proc.returncode != 0:
            err_tail = (proc.stderr or proc.stdout or "").strip()[-400:]
            raise RuntimeError("PostgreSQL prefilter query failed (exit %d): %s" % (proc.returncode, err_tail))
        out: List[List[Any]] = []
        for raw_line in proc.stdout.splitlines():
            line = raw_line.strip()
            if not line or not line.startswith("["):
                continue
            parsed = json.loads(line)
            if isinstance(parsed, list):
                out.append(parsed)
        return out

    def max_time_submitted_ms(self, service: str) -> int:
        svc_lit = _pg_sql_literal(service)
        rows = self._run_json_queries(
            [
                "SELECT json_build_array('max', COALESCE(("
                "SELECT time_submitted_ms FROM segments_view "
                "WHERE hidden = 0 AND votes > -2 AND service = " + svc_lit + " "
                "ORDER BY time_submitted_ms DESC LIMIT 1"
                "), 0));"
            ]
        )
        for row in rows:
            if len(row) >= 2 and row[0] == "max" and row[1] is not None:
                return int(row[1])
        return 0

    def bilibili_bucket_state(
        self, prefix4: str, candidate_video_ids: Iterable[str]
    ) -> Tuple[Set[Tuple[str, str, int, int, str, str]], Set[Tuple[str, str, str]]]:
        p4_lit = _pg_sql_literal(prefix4)
        stmts: List[str] = [
            "SELECT json_build_array('seg', video_id, cid, start_ms, end_ms, category, action_type) "
            "FROM segments_view "
            "WHERE service = 'Bilibili' AND hash_prefix4 = " + p4_lit + " AND hidden = 0 AND votes > -2;"
        ]
        if self.has_locks_table:
            vids = list(dict.fromkeys(candidate_video_ids))
            for i in range(0, len(vids), 1000):
                chunk = vids[i : i + 1000]
                in_list = ",".join(_pg_sql_literal(v) for v in chunk)
                stmts.append(
                    "SELECT json_build_array('lock', video_id, category, action_type) "
                    "FROM genesis_lock_categories "
                    "WHERE scope = 'Bilibili' AND video_id IN (" + in_list + ");"
                )
        existing: Set[Tuple[str, str, int, int, str, str]] = set()
        locked: Set[Tuple[str, str, str]] = set()
        for row in self._run_json_queries(stmts):
            if row and row[0] == "seg" and len(row) >= 7:
                existing.add((str(row[1]), str(row[2]), int(row[3]), int(row[4]), str(row[5]), str(row[6])))
            elif row and row[0] == "lock" and len(row) >= 4:
                locked.add((str(row[1]), str(row[2]), str(row[3])))
        return existing, locked

    def youtube_videos_state(
        self, video_ids: Iterable[str]
    ) -> Tuple[Set[Tuple[str, str, int, int, str, str]], Set[Tuple[str, str, str]]]:
        vids = list(dict.fromkeys(video_ids))
        if not vids:
            return set(), set()
        existing: Set[Tuple[str, str, int, int, str, str]] = set()
        locked: Set[Tuple[str, str, str]] = set()
        # Batch up to 5,000 video_ids (five 1,000-ID statements) per psql invocation.
        for batch_start in range(0, len(vids), 5000):
            batch_vids = vids[batch_start : batch_start + 5000]
            stmts: List[str] = []
            for i in range(0, len(batch_vids), 1000):
                chunk = batch_vids[i : i + 1000]
                in_list = ",".join(_pg_sql_literal(v) for v in chunk)
                stmts.append(
                    "SELECT json_build_array('seg', video_id, cid, start_ms, end_ms, category, action_type) "
                    "FROM segments_view "
                    "WHERE service = 'YouTube' AND video_id IN (" + in_list + ") AND hidden = 0 AND votes > -2;"
                )
                if self.has_locks_table:
                    stmts.append(
                        "SELECT json_build_array('lock', video_id, category, action_type) "
                        "FROM genesis_lock_categories "
                        "WHERE scope = 'YouTube' AND video_id IN (" + in_list + ");"
                    )
            for row in self._run_json_queries(stmts):
                if row and row[0] == "seg" and len(row) >= 7:
                    existing.add((str(row[1]), str(row[2]), int(row[3]), int(row[4]), str(row[5]), str(row[6])))
                elif row and row[0] == "lock" and len(row) >= 4:
                    locked.add((str(row[1]), str(row[2]), str(row[3])))
        return existing, locked

    def youtube_video_state(
        self, video_id: str
    ) -> Tuple[Set[Tuple[str, str, int, int, str, str]], Set[Tuple[str, str, str]]]:
        return self.youtube_videos_state((video_id,))


def open_local_prefilter(node_cfg: NodeConfig) -> Any:
    if node_cfg.storage_backend == "postgres":
        return PostgresDbPrefilter(pg_url=node_cfg.storage_url, pg_cmd=node_cfg.pg_cmd)
    return LocalDbPrefilter(node_cfg.db_path)


class LocalNodeSubmitter:
    """Keep-alive HTTP client for POST /api/node/submitSegments with retry, concurrency & 403 fallback."""

    def __init__(
        self,
        api_url: str,
        token: str,
        submit_delay_ms: int = 25,
        timeout: float = 120.0,
        workers: int = 1,
    ) -> None:
        parsed = urllib.parse.urlparse(api_url)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            raise ValueError("Invalid api_url: %s" % api_url)
        self.scheme = parsed.scheme
        self.host = parsed.hostname
        self.port = parsed.port or (443 if self.scheme == "https" else 80)
        self.base_path = parsed.path.rstrip("/")
        self.token = token
        self.submit_delay_s = max(0, submit_delay_ms) / 1000.0
        self.timeout = timeout
        self.workers = max(1, int(workers))
        self._ssl_ctx = ssl.create_default_context() if self.scheme == "https" else None
        self._tls = threading.local()
        self._conns_lock = threading.Lock()
        self._all_conns: List[http.client.HTTPConnection] = []

    def _connect(self) -> http.client.HTTPConnection:
        conn: Optional[http.client.HTTPConnection] = getattr(self._tls, "conn", None)
        if conn is None:
            if self.scheme == "https":
                conn = http.client.HTTPSConnection(
                    self.host, self.port, timeout=self.timeout, context=self._ssl_ctx
                )
            else:
                conn = http.client.HTTPConnection(self.host, self.port, timeout=self.timeout)
            self._tls.conn = conn
            with self._conns_lock:
                self._all_conns.append(conn)
        return conn

    def _close_thread_conn(self) -> None:
        conn: Optional[http.client.HTTPConnection] = getattr(self._tls, "conn", None)
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass
            self._tls.conn = None

    def close(self) -> None:
        self._close_thread_conn()
        with self._conns_lock:
            for conn in self._all_conns:
                try:
                    conn.close()
                except Exception:
                    pass
            self._all_conns.clear()

    def _post_raw(self, payload: Dict[str, Any]) -> Tuple[int, bytes]:
        body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        headers = {
            "Authorization": "Bearer " + self.token,
            "Content-Type": "application/json",
            "User-Agent": USER_AGENT,
            "Connection": "keep-alive",
        }
        path = self.base_path + "/api/node/submitSegments"
        backoffs = (0.5, 1.0, 2.0, 4.0)
        last_err: Optional[str] = None
        for attempt in range(len(backoffs) + 1):
            try:
                conn = self._connect()
                conn.request("POST", path, body=body, headers=headers)
                resp = conn.getresponse()
                data = resp.read()
                status = resp.status
                if status == 503:
                    last_err = "HTTP 503: %s" % data.decode("utf-8", errors="replace")[:160]
                    self._close_thread_conn()
                    if attempt < len(backoffs):
                        time.sleep(backoffs[attempt])
                        continue
                    raise FatalSubmitError(last_err)
                return status, data
            except FatalSubmitError:
                raise
            except (http.client.HTTPException, OSError, TimeoutError) as exc:
                last_err = repr(exc)
                self._close_thread_conn()
                if attempt < len(backoffs):
                    time.sleep(backoffs[attempt])
                    continue
                raise FatalSubmitError("Local submit transport error: %s" % last_err) from exc
        raise FatalSubmitError("Local submit exhausted retries: %s" % last_err)

    def _submit_chunk(
        self,
        service: str,
        video_id: str,
        cid: str,
        chunk: Sequence[CandidateSegment],
        stats: SubmitStats,
        stats_lock: Optional[threading.Lock] = None,
    ) -> None:
        max_end = max(s.end_ms for s in chunk)
        max_dur = max(s.video_duration_ms for s in chunk)
        video_dur_s = (max_dur / 1000.0) if (max_dur > 0 and max_dur >= max_end) else 0.0

        payload: Dict[str, Any] = {
            "service": service,
            "videoID": video_id,
            "videoDuration": video_dur_s,
            "segments": [s.to_api_item() for s in chunk],
        }
        if service == "Bilibili" and cid:
            payload["cid"] = cid

        status, data = self._post_raw(payload)

        def _add_stats(batches: int = 0, created: int = 0, dups: int = 0, locked: int = 0, r400: int = 0) -> None:
            if stats_lock is not None:
                with stats_lock:
                    stats.submitted_batches += batches
                    stats.created += created
                    stats.duplicates += dups
                    stats.skipped_locked += locked
                    stats.rejected_400 += r400
            else:
                stats.submitted_batches += batches
                stats.created += created
                stats.duplicates += dups
                stats.skipped_locked += locked
                stats.rejected_400 += r400

        if status == 200:
            created_here = 0
            dups_here = 0
            try:
                parsed = json.loads(data.decode("utf-8"))
            except ValueError as exc:
                raise FatalSubmitError("Invalid JSON in 200 submitSegments response") from exc
            if isinstance(parsed, list):
                for item in parsed:
                    if isinstance(item, dict) and item.get("duplicate"):
                        dups_here += 1
                    else:
                        created_here += 1
            else:
                created_here = len(chunk)
            _add_stats(batches=1, created=created_here, dups=dups_here)
            if created_here > 0 and self.submit_delay_s > 0:
                time.sleep(self.submit_delay_s)
            return

        _add_stats(batches=1)

        if status == 403:
            if len(chunk) > 1:
                for seg in chunk:
                    self._submit_chunk(service, video_id, cid, [seg], stats, stats_lock=stats_lock)
            else:
                _add_stats(locked=1)
            return

        if status == 400:
            if len(chunk) > 1:
                for seg in chunk:
                    self._submit_chunk(service, video_id, cid, [seg], stats, stats_lock=stats_lock)
            else:
                seg = chunk[0]
                snippet = data.decode("utf-8", errors="replace").strip()[:200]
                LOG.warning(
                    "Rejected 400: service=%s videoID=%s cid=%s cat=%s act=%s range=[%d,%d]ms msg=%s",
                    service,
                    video_id,
                    cid,
                    seg.category,
                    seg.action_type,
                    seg.start_ms,
                    seg.end_ms,
                    snippet,
                )
                _add_stats(r400=1)
            return

        snippet = data.decode("utf-8", errors="replace").strip()[:200]
        raise FatalSubmitError("Unexpected HTTP %d from /api/node/submitSegments: %s" % (status, snippet))

    def submit_candidates(
        self,
        candidates: Sequence[CandidateSegment],
        stats: SubmitStats,
        max_submits: int = 0,
        stop_check: Optional[Any] = None,
        progress_label: Optional[str] = None,
        progress_every: int = 500,
    ) -> bool:
        """Group by (service, video_id, cid), batch up to 25, and submit. Returns True if completed fully."""
        grouped: Dict[Tuple[str, str, str], List[CandidateSegment]] = collections.defaultdict(list)
        for cand in candidates:
            grouped[(cand.service, cand.video_id, cand.cid)].append(cand)

        total_candidates = len(candidates)
        t0 = time.monotonic()

        if self.workers <= 1:
            processed = 0
            next_log_at = progress_every
            for (service, video_id, cid), segs in grouped.items():
                for i in range(0, len(segs), MAX_BATCH_SIZE):
                    if stop_check is not None and stop_check():
                        return False
                    if max_submits > 0 and stats.created >= max_submits:
                        return False
                    batch = segs[i : i + MAX_BATCH_SIZE]
                    if max_submits > 0:
                        remaining = max_submits - stats.created
                        if remaining <= 0:
                            return False
                        if len(batch) > remaining:
                            batch = batch[:remaining]
                    self._submit_chunk(service, video_id, cid, batch, stats)
                    processed += len(batch)
                    if progress_label and progress_every > 0 and processed >= next_log_at:
                        elapsed = max(0.001, time.monotonic() - t0)
                        LOG.info(
                            "%s submit progress: processed=%d/%d created=%d dup=%d locked=%d rate=%.2f seg/s elapsed=%.1fs",
                            progress_label,
                            processed,
                            total_candidates,
                            stats.created,
                            stats.duplicates,
                            stats.skipped_locked,
                            stats.created / elapsed,
                            elapsed,
                        )
                        next_log_at = processed + progress_every
            return True

        # Concurrent submission across independent (service, video_id, cid) batches.
        work_items: List[Tuple[str, str, str, List[CandidateSegment]]] = []
        capped_early = False
        queued_segs = 0
        for (service, video_id, cid), segs in grouped.items():
            for i in range(0, len(segs), MAX_BATCH_SIZE):
                batch = segs[i : i + MAX_BATCH_SIZE]
                if max_submits > 0:
                    remaining = max_submits - stats.created - queued_segs
                    if remaining <= 0:
                        capped_early = True
                        break
                    if len(batch) > remaining:
                        batch = batch[:remaining]
                        capped_early = True
                work_items.append((service, video_id, cid, batch))
                queued_segs += len(batch)
                if capped_early:
                    break
            if capped_early:
                break

        stats_lock = threading.Lock()
        state = {"processed": 0, "next_log_at": progress_every, "aborted": False}
        err_holder: List[BaseException] = []
        idx_iter = iter(work_items)
        iter_lock = threading.Lock()

        def _worker() -> None:
            try:
                while True:
                    if stop_check is not None and stop_check():
                        with stats_lock:
                            state["aborted"] = True
                        return
                    with iter_lock:
                        if err_holder or state["aborted"]:
                            return
                        try:
                            service, video_id, cid, batch = next(idx_iter)
                        except StopIteration:
                            return
                    self._submit_chunk(service, video_id, cid, batch, stats, stats_lock=stats_lock)
                    with stats_lock:
                        state["processed"] += len(batch)
                        if progress_label and progress_every > 0 and state["processed"] >= state["next_log_at"]:
                            elapsed = max(0.001, time.monotonic() - t0)
                            LOG.info(
                                "%s submit progress: processed=%d/%d created=%d dup=%d locked=%d rate=%.2f seg/s elapsed=%.1fs",
                                progress_label,
                                state["processed"],
                                total_candidates,
                                stats.created,
                                stats.duplicates,
                                stats.skipped_locked,
                                stats.created / elapsed,
                                elapsed,
                            )
                            state["next_log_at"] = state["processed"] + progress_every
            except BaseException as exc:  # noqa: BLE001
                with iter_lock:
                    err_holder.append(exc)
            finally:
                self._close_thread_conn()

        n_workers = min(self.workers, max(1, len(work_items)))
        with concurrent.futures.ThreadPoolExecutor(max_workers=n_workers) as pool:
            futs = [pool.submit(_worker) for _ in range(n_workers)]
            for fut in futs:
                fut.result()

        if err_holder:
            raise err_holder[0]
        return not capped_early and not state["aborted"]


class UpstreamKeepAliveClient:
    """Persistent HTTP/1.1 Keep-Alive client for polite Bilibili bucket requests."""

    def __init__(self, base_url: str, timeout: float = 15.0) -> None:
        parsed = urllib.parse.urlparse(base_url.rstrip("/"))
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            raise ValueError("Invalid upstream URL: %s" % base_url)
        self.base_url = base_url.rstrip("/")
        self.scheme = parsed.scheme
        self.host = parsed.hostname
        self.port = parsed.port or (443 if self.scheme == "https" else 80)
        self.base_path = parsed.path.rstrip("/")
        self.timeout = timeout
        self._ssl_ctx = ssl.create_default_context() if self.scheme == "https" else None
        self.conn: Optional[http.client.HTTPConnection] = None

    def _connect(self) -> http.client.HTTPConnection:
        if self.conn is None:
            if self.scheme == "https":
                self.conn = http.client.HTTPSConnection(
                    self.host, self.port, timeout=self.timeout, context=self._ssl_ctx
                )
            else:
                self.conn = http.client.HTTPConnection(self.host, self.port, timeout=self.timeout)
        return self.conn

    def close(self) -> None:
        if self.conn is not None:
            try:
                self.conn.close()
            except Exception:
                pass
            self.conn = None

    def get_bucket(self, prefix4: str, etag: Optional[str] = None) -> Tuple[int, Optional[str], bytes]:
        path = self.base_path + "/api/skipSegments/" + prefix4
        headers = {
            "User-Agent": USER_AGENT,
            "Accept": "application/json",
            "Accept-Encoding": "gzip",
            "Connection": "keep-alive",
        }
        if etag:
            headers["If-None-Match"] = etag

        # Retry once immediately if an idle keep-alive socket was closed by the peer.
        for attempt in range(2):
            try:
                conn = self._connect()
                conn.request("GET", path, headers=headers)
                resp = conn.getresponse()
                raw = resp.read()
                status = resp.status
                resp_etag = resp.getheader("ETag")
                content_enc = (resp.getheader("Content-Encoding") or "").lower()
                if status == 200 and "gzip" in content_enc and raw:
                    raw = gzip.decompress(raw)
                if resp.will_close:
                    self.close()
                return status, resp_etag, raw
            except (http.client.RemoteDisconnected, http.client.BadStatusLine, BrokenPipeError, ConnectionResetError):
                self.close()
                if attempt == 0:
                    continue
                raise
            except (http.client.HTTPException, OSError, TimeoutError):
                self.close()
                raise
        raise RuntimeError("Unreachable")


def fetch_youtube_dump_id(timeout: float = 20.0) -> int:
    req = urllib.request.Request(
        YOUTUBE_DATABASE_JSON_URL,
        headers={"User-Agent": USER_AGENT, "Accept": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        payload = json.loads(resp.read().decode("utf-8"))
    dump_id = _safe_int(payload.get("lastUpdated"), 0)
    if dump_id <= 0:
        raise RuntimeError("Invalid lastUpdated in YouTube database.json: %r" % (payload,))
    return dump_id


def rsync_youtube_csv(
    dump_id: int,
    yt_dir: str,
    csv_path: str,
    table: str = YOUTUBE_RSYNC_TABLE,
) -> None:
    os.makedirs(yt_dir, exist_ok=True)
    remote = "%s/%s_%d.csv" % (YOUTUBE_RSYNC_BASE, table, dump_id)
    cmd = [
        "rsync",
        "-zt",
        "--no-W",
        "--stats",
        "--contimeout=20",
        "--timeout=300",
        "--temp-dir=" + yt_dir,
        remote,
        csv_path,
    ]
    LOG.info("Starting YouTube rsync delta: remote=%s_%d.csv", table, dump_id)
    t0 = time.monotonic()
    proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    if proc.returncode != 0:
        err_tail = (proc.stderr or proc.stdout or "").strip()[-400:]
        raise RuntimeError("YouTube rsync failed (exit %d): %s" % (proc.returncode, err_tail))
    size_mb = os.path.getsize(csv_path) / (1024.0 * 1024.0) if os.path.exists(csv_path) else 0.0
    stats_summary = ""
    if proc.stdout:
        rx_line = next((ln.strip() for ln in proc.stdout.splitlines() if "Total bytes received:" in ln), "")
        lit_line = next((ln.strip() for ln in proc.stdout.splitlines() if "Literal data:" in ln), "")
        parts = [p for p in (rx_line, lit_line) if p]
        if parts:
            stats_summary = " (" + "; ".join(parts) + ")"
    LOG.info("YouTube rsync finished in %.1fs (file=%.1f MiB)%s", time.monotonic() - t0, size_mb, stats_summary)


def scan_youtube_csv(
    csv_path: str,
    cutoff_ms: int,
    stop_check: Optional[Any] = None,
) -> Tuple[List[CandidateSegment], int, Dict[str, int]]:
    """Stream-scan sponsorTimes.csv with O(1) memory for rows strictly newer than cutoff_ms."""
    csv.field_size_limit(1024 * 1024)
    counters: Dict[str, int] = collections.Counter()
    seen_keys: Set[Tuple[str, str, int, int, str, str]] = set()
    candidates: List[CandidateSegment] = []
    max_seen_ts_ms = 0

    with open(csv_path, "r", encoding="utf-8", errors="replace", newline="") as fh:
        reader = csv.reader(fh)
        header = next(reader, None)
        if not header:
            raise RuntimeError("Empty YouTube CSV: %s" % csv_path)
        cols = {name.strip(): idx for idx, name in enumerate(header)}

        required = ("videoID", "startTime", "endTime", "timeSubmitted", "category")
        missing = [c for c in required if c not in cols]
        if missing:
            raise RuntimeError("YouTube CSV missing columns: %s" % ",".join(missing))

        idx_vid = cols["videoID"]
        idx_start = cols["startTime"]
        idx_end = cols["endTime"]
        idx_votes = cols.get("votes")
        idx_ts = cols["timeSubmitted"]
        idx_cat = cols["category"]
        idx_act = cols.get("actionType")
        idx_svc = cols.get("service")
        idx_dur = cols.get("videoDuration")
        idx_hidden = cols.get("hidden")
        idx_shadow = cols.get("shadowHidden")
        idx_desc = cols.get("description")

        for line_no, row in enumerate(reader, start=2):
            if stop_check is not None and (line_no & 0xFFFF) == 0 and stop_check():
                counters["aborted_early"] = 1
                break
            counters["rows_scanned"] += 1
            if idx_ts >= len(row):
                continue
            ts_raw = row[idx_ts]
            if not ts_raw:
                continue
            try:
                ts_ms = int(ts_raw)
            except ValueError:
                try:
                    ts_ms = int(float(ts_raw))
                except ValueError:
                    continue
            if ts_ms > max_seen_ts_ms:
                max_seen_ts_ms = ts_ms
            if ts_ms <= cutoff_ms:
                continue

            counters["rows_after_cutoff"] += 1
            svc_raw = row[idx_svc].strip() if (idx_svc is not None and idx_svc < len(row)) else ""
            if svc_raw and svc_raw != "YouTube":
                counters["skip_other_service"] += 1
                continue

            cand, reason = normalize_candidate(
                service="YouTube",
                video_id=row[idx_vid] if idx_vid < len(row) else "",
                cid="",
                start_s=row[idx_start] if idx_start < len(row) else "",
                end_s=row[idx_end] if idx_end < len(row) else "",
                video_duration_s=row[idx_dur] if (idx_dur is not None and idx_dur < len(row)) else 0.0,
                category=row[idx_cat] if idx_cat < len(row) else "",
                action_type=row[idx_act] if (idx_act is not None and idx_act < len(row)) else "skip",
                description=row[idx_desc] if (idx_desc is not None and idx_desc < len(row)) else "",
                votes=row[idx_votes] if (idx_votes is not None and idx_votes < len(row)) else 0,
                hidden=row[idx_hidden] if (idx_hidden is not None and idx_hidden < len(row)) else 0,
                shadow_hidden=row[idx_shadow] if (idx_shadow is not None and idx_shadow < len(row)) else 0,
            )
            if cand is None:
                counters["reject_" + (reason or "unknown")] += 1
                continue

            key = cand.dedup_key()
            if key in seen_keys:
                counters["csv_intra_dup"] += 1
                continue
            seen_keys.add(key)
            candidates.append(cand)

    return candidates, max_seen_ts_ms, dict(counters)


def sync_youtube(
    state: Dict[str, Any],
    state_path: str,
    state_dir: str,
    prefilter: LocalDbPrefilter,
    submitter: Optional[LocalNodeSubmitter],
    dry_run: bool,
    force_youtube: bool,
    max_submits: int,
    stop_check: Any,
) -> None:
    yt_state = state["youtube"]
    watermark_ms = _safe_int(yt_state.get("watermark_ms"), 0)
    if watermark_ms <= 0:
        seeded = prefilter.max_time_submitted_ms("YouTube")
        if seeded > 0:
            watermark_ms = seeded
            yt_state["watermark_ms"] = watermark_ms
            LOG.info("Auto-seeded YouTube watermark_ms=%d from local database", watermark_ms)
            if not dry_run:
                atomic_write_json(state_path, state)

    dump_id = fetch_youtube_dump_id()
    last_dump_id = _safe_int(yt_state.get("last_dump_id"), 0)
    yt_dir = os.path.join(state_dir, "youtube")
    csv_path = os.path.join(yt_dir, YOUTUBE_RSYNC_TABLE + ".csv")

    if not force_youtube and dump_id == last_dump_id and dump_id > 0:
        LOG.info("YouTube dump unchanged (lastUpdated=%d); skipping sync", dump_id)
        return

    if dump_id != last_dump_id or not os.path.exists(csv_path):
        rsync_youtube_csv(dump_id, yt_dir, csv_path)
    else:
        LOG.info("Re-scanning existing YouTube CSV (dump_id=%d, --force-youtube)", dump_id)

    cutoff_ms = max(0, watermark_ms - YOUTUBE_OVERLAP_MS)
    LOG.info(
        "Scanning YouTube CSV (dump_id=%d, watermark_ms=%d, cutoff_ms=%d)",
        dump_id,
        watermark_ms,
        cutoff_ms,
    )
    t0 = time.monotonic()
    candidates, max_seen_ts_ms, scan_counts = scan_youtube_csv(csv_path, cutoff_ms, stop_check=stop_check)
    if scan_counts.get("aborted_early"):
        LOG.warning("YouTube CSV scan interrupted by signal; state not advanced")
        return

    # Batch pre-filter against local read-only DB (SQLite or PostgreSQL)
    by_video: Dict[str, List[CandidateSegment]] = collections.defaultdict(list)
    for cand in candidates:
        by_video[cand.video_id].append(cand)

    to_submit: List[CandidateSegment] = []
    db_existing = 0
    db_locked = 0
    if by_video:
        if hasattr(prefilter, "youtube_videos_state"):
            existing_set, locked_set = prefilter.youtube_videos_state(by_video.keys())
            for segs in by_video.values():
                for seg in segs:
                    if seg.dedup_key() in existing_set:
                        db_existing += 1
                    elif (seg.video_id, seg.category, seg.action_type) in locked_set:
                        db_locked += 1
                    else:
                        to_submit.append(seg)
        else:
            for vid, segs in by_video.items():
                existing_set, locked_set = prefilter.youtube_video_state(vid)
                for seg in segs:
                    if seg.dedup_key() in existing_set:
                        db_existing += 1
                    elif (seg.video_id, seg.category, seg.action_type) in locked_set:
                        db_locked += 1
                    else:
                        to_submit.append(seg)

    LOG.info(
        "YouTube scan done in %.1fs: scanned=%d after_cutoff=%d valid=%d db_existing=%d db_locked=%d new=%d",
        time.monotonic() - t0,
        scan_counts.get("rows_scanned", 0),
        scan_counts.get("rows_after_cutoff", 0),
        len(candidates),
        db_existing,
        db_locked,
        len(to_submit),
    )

    if dry_run:
        LOG.info("YouTube dry-run complete; would submit %d segments (state unchanged)", len(to_submit))
        return

    stats = SubmitStats()
    completed = True
    if to_submit:
        assert submitter is not None
        completed = submitter.submit_candidates(
            to_submit,
            stats,
            max_submits=max_submits,
            stop_check=stop_check,
            progress_label="YouTube",
            progress_every=500,
        )

    yt_state["total_submitted"] = _safe_int(yt_state.get("total_submitted"), 0) + stats.created
    if completed and not stop_check() and (max_submits == 0 or stats.created < max_submits):
        yt_state["watermark_ms"] = max(watermark_ms, max_seen_ts_ms)
        yt_state["last_dump_id"] = dump_id
        yt_state["last_sync_at"] = utc_now_iso()
        atomic_write_json(state_path, state)
        LOG.info(
            "YouTube sync complete: created=%d dup=%d locked=%d rejected_400=%d new_watermark_ms=%d",
            stats.created,
            stats.duplicates,
            stats.skipped_locked,
            stats.rejected_400,
            yt_state["watermark_ms"],
        )
    else:
        atomic_write_json(state_path, state)
        LOG.warning(
            "YouTube sync ended early (created=%d, dup=%d, locked=%d); watermark held at %d",
            stats.created,
            stats.duplicates,
            stats.skipped_locked,
            watermark_ms,
        )


def parse_bilibili_bucket_payload(
    prefix4: str, raw_body: bytes
) -> Tuple[List[CandidateSegment], Dict[str, int]]:
    counters: Dict[str, int] = collections.Counter()
    parsed = json.loads(raw_body.decode("utf-8"))
    if not isinstance(parsed, list):
        return [], {"non_list_payload": 1}

    seen_keys: Set[Tuple[str, str, int, int, str, str]] = set()
    candidates: List[CandidateSegment] = []
    for entry in parsed:
        if not isinstance(entry, dict):
            continue
        vid = str(entry.get("videoID") or "").strip()
        if not vid:
            continue
        if hashlib.sha256(vid.encode("utf-8")).hexdigest()[:4] != prefix4:
            counters["prefix_mismatch"] += 1
            continue
        segs = entry.get("segments")
        if not isinstance(segs, list):
            continue
        for seg in segs:
            if not isinstance(seg, dict):
                continue
            pair = seg.get("segment")
            if isinstance(pair, (list, tuple)) and len(pair) >= 2:
                s_val, e_val = pair[0], pair[1]
            else:
                s_val, e_val = seg.get("startTime", 0.0), seg.get("endTime", 0.0)
            cand, reason = normalize_candidate(
                service="Bilibili",
                video_id=vid,
                cid=seg.get("cid", ""),
                start_s=s_val,
                end_s=e_val,
                video_duration_s=seg.get("videoDuration", 0.0),
                category=seg.get("category", ""),
                action_type=seg.get("actionType", "skip"),
                description=seg.get("description", ""),
                votes=seg.get("votes", 0),
                hidden=seg.get("hidden", 0),
                shadow_hidden=seg.get("shadowHidden", 0),
            )
            if cand is None:
                counters["reject_" + (reason or "unknown")] += 1
                continue
            key = cand.dedup_key()
            if key in seen_keys:
                continue
            seen_keys.add(key)
            candidates.append(cand)
    return candidates, dict(counters)


def _fetch_bilibili_bucket_with_failover(
    clients: Sequence[UpstreamKeepAliveClient],
    prefix4: str,
    cached_etag: Optional[str],
) -> Tuple[int, Optional[str], bytes, bool]:
    """Fetch one bucket; returns (status, resp_etag, body, from_primary)."""
    primary = clients[0]
    backoffs = (1.0, 2.0)
    last_exc: Optional[str] = None
    for attempt in range(len(backoffs) + 1):
        try:
            status, resp_etag, raw = primary.get_bucket(prefix4, etag=cached_etag)
            if status in (200, 304, 404):
                return status, resp_etag, raw, True
            last_exc = "HTTP %d" % status
            if status == 429 or status >= 500:
                if attempt < len(backoffs):
                    time.sleep(backoffs[attempt])
                    continue
            break
        except Exception as exc:
            last_exc = repr(exc)
            if attempt < len(backoffs):
                time.sleep(backoffs[attempt])
                continue

    for fallback in clients[1:]:
        try:
            status, resp_etag, raw = fallback.get_bucket(prefix4, etag=None)
            if status in (200, 404):
                return status, resp_etag, raw, False
            last_exc = "%s HTTP %d" % (fallback.base_url, status)
        except Exception as exc:
            last_exc = "%s %r" % (fallback.base_url, exc)

    raise RuntimeError("All Bilibili upstreams failed for bucket %s (%s)" % (prefix4, last_exc))


def sync_bilibili(
    upstreams: Sequence[str],
    rps: float,
    state: Dict[str, Any],
    state_path: str,
    etags_path: str,
    prefilter: LocalDbPrefilter,
    submitter: Optional[LocalNodeSubmitter],
    dry_run: bool,
    max_buckets: int,
    max_submits: int,
    start_bucket_override: Optional[int],
    stop_check: Any,
) -> None:
    bili_state = state["bilibili"]
    primary_url = upstreams[0].rstrip("/")
    etags: Dict[str, str] = {}
    if bili_state.get("etags_upstream") == primary_url:
        loaded_etags = load_json_file(etags_path, {})
        if isinstance(loaded_etags, dict):
            etags = {str(k): str(v) for k, v in loaded_etags.items()}
    else:
        LOG.info("Initializing Bilibili ETag cache for primary upstream")
        if not dry_run:
            bili_state["etags_upstream"] = primary_url

    if start_bucket_override is not None:
        start_idx = start_bucket_override % BUCKET_COUNT
    else:
        start_idx = _safe_int(bili_state.get("next_bucket_idx"), 0) % BUCKET_COUNT

    if max_buckets > 0:
        total_to_scan = min(max_buckets, BUCKET_COUNT)
    else:
        total_to_scan = (BUCKET_COUNT - start_idx) if start_idx > 0 else BUCKET_COUNT

    min_interval = (1.0 / rps) if rps > 0 else 0.0
    clients = [UpstreamKeepAliveClient(u) for u in upstreams]
    stats = SubmitStats()
    scanned = 0
    unchanged_304 = 0
    ok_200 = 0
    empty_404 = 0
    db_existing_total = 0
    db_locked_total = 0
    would_submit_total = 0
    consecutive_failures = 0
    run_created_persisted = 0
    last_req_ts = 0.0
    t0 = time.monotonic()

    LOG.info(
        "Starting Bilibili sweep: start=%04x count=%d rps=%.2f dry_run=%s",
        start_idx,
        total_to_scan,
        rps,
        dry_run,
    )

    try:
        for offset in range(total_to_scan):
            if stop_check():
                LOG.warning("Bilibili sweep interrupted by signal; checkpointing state")
                break
            if max_submits > 0 and stats.created >= max_submits:
                LOG.info("Reached --max-submits=%d during Bilibili sweep; stopping early", max_submits)
                break

            now = time.monotonic()
            wait_s = min_interval - (now - last_req_ts)
            if wait_s > 0:
                time.sleep(wait_s)
            last_req_ts = time.monotonic()

            bucket_idx = (start_idx + offset) % BUCKET_COUNT
            prefix4 = "%04x" % bucket_idx
            cached_etag = etags.get(prefix4)

            try:
                status, resp_etag, raw, from_primary = _fetch_bilibili_bucket_with_failover(
                    clients, prefix4, cached_etag
                )
                consecutive_failures = 0
            except RuntimeError as exc:
                consecutive_failures += 1
                LOG.error("%s (consecutive=%d)", exc, consecutive_failures)
                if consecutive_failures >= 3:
                    raise
                continue

            scanned += 1
            advance_cursor = True

            if status == 304:
                unchanged_304 += 1
            elif status == 404:
                empty_404 += 1
                if from_primary and not dry_run:
                    etags.pop(prefix4, None)
            elif status == 200:
                ok_200 += 1
                candidates, _ = parse_bilibili_bucket_payload(prefix4, raw)
                to_submit: List[CandidateSegment] = []
                if candidates:
                    existing_set, locked_set = prefilter.bilibili_bucket_state(
                        prefix4, (c.video_id for c in candidates)
                    )
                    for seg in candidates:
                        if seg.dedup_key() in existing_set:
                            db_existing_total += 1
                        elif (seg.video_id, seg.category, seg.action_type) in locked_set:
                            db_locked_total += 1
                        else:
                            to_submit.append(seg)

                if dry_run:
                    would_submit_total += len(to_submit)
                else:
                    completed_bucket = True
                    if to_submit:
                        assert submitter is not None
                        completed_bucket = submitter.submit_candidates(
                            to_submit, stats, max_submits=max_submits, stop_check=stop_check
                        )
                    if completed_bucket:
                        if from_primary and resp_etag:
                            etags[prefix4] = resp_etag
                    else:
                        advance_cursor = False

            if not dry_run and advance_cursor and start_bucket_override is None:
                next_idx = (bucket_idx + 1) % BUCKET_COUNT
                bili_state["next_bucket_idx"] = next_idx
                if bucket_idx == BUCKET_COUNT - 1:
                    bili_state["completed_sweeps"] = _safe_int(bili_state.get("completed_sweeps"), 0) + 1
                    bili_state["last_sweep_completed_at"] = utc_now_iso()

            if scanned % CHECKPOINT_EVERY_BUCKETS == 0:
                if not dry_run:
                    delta_created = stats.created - run_created_persisted
                    bili_state["total_submitted"] = _safe_int(bili_state.get("total_submitted"), 0) + delta_created
                    run_created_persisted = stats.created
                    atomic_write_json(etags_path, etags)
                    atomic_write_json(state_path, state)
                LOG.info(
                    "Bilibili progress: scanned=%d/%d (bucket=%s) 304=%d 200=%d 404=%d db_existing=%d "
                    "submitted_run=%d locked=%d elapsed=%.1fs",
                    scanned,
                    total_to_scan,
                    prefix4,
                    unchanged_304,
                    ok_200,
                    empty_404,
                    db_existing_total,
                    stats.created,
                    stats.skipped_locked + db_locked_total,
                    time.monotonic() - t0,
                )

            if not advance_cursor:
                break
    finally:
        for client in clients:
            client.close()
        if not dry_run:
            delta_created = stats.created - run_created_persisted
            bili_state["total_submitted"] = _safe_int(bili_state.get("total_submitted"), 0) + delta_created
            run_created_persisted = stats.created
            atomic_write_json(etags_path, etags)
            atomic_write_json(state_path, state)

    LOG.info(
        "Bilibili sweep finished in %.1fs: scanned=%d 304=%d 200=%d 404=%d db_existing=%d "
        "db_locked=%d submitted_run=%d submitted_total=%d dup=%d locked_403=%d rejected_400=%d would_submit=%d next=%04x",
        time.monotonic() - t0,
        scanned,
        unchanged_304,
        ok_200,
        empty_404,
        db_existing_total,
        db_locked_total,
        stats.created,
        bili_state.get("total_submitted", 0),
        stats.duplicates,
        stats.skipped_locked,
        stats.rejected_400,
        would_submit_total,
        _safe_int(bili_state.get("next_bucket_idx"), 0),
    )


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Upstream incremental segment sync for bsb-mesh (YouTube first, then Bilibili)."
    )
    parser.add_argument(
        "--bsb-config",
        default=os.environ.get("BSB_CONFIG", "/etc/bsb-mesh/config.toml"),
        help="Path to local bsb-mesh config.toml (default: /etc/bsb-mesh/config.toml)",
    )
    parser.add_argument("--api-url", default=os.environ.get("BSB_API_URL"), help="Override local node HTTP base URL")
    parser.add_argument("--db-path", default=os.environ.get("BSB_DB_PATH"), help="Override local bsb-mesh SQLite DB path")
    parser.add_argument(
        "--db-backend",
        choices=("auto", "sqlite", "postgres"),
        default=os.environ.get("BSB_DB_BACKEND", "auto"),
        help="Local DB prefilter backend (default: auto from config.toml [storage].backend)",
    )
    parser.add_argument(
        "--pg-url",
        default=os.environ.get("BSB_PG_URL"),
        help="Override PostgreSQL connection URL (defaults to [storage].url in config.toml)",
    )
    parser.add_argument(
        "--pg-cmd",
        default=os.environ.get("BSB_PG_CMD"),
        help="Optional psql command prefix for PostgreSQL prefilter (e.g. 'docker exec -i bsb-mesh-pg psql -U bsb_mesh -d bsb_mesh')",
    )
    parser.add_argument(
        "--state-dir",
        default=os.environ.get("SYNC_STATE_DIR", "/var/lib/bsb-upstream-sync"),
        help="Directory for sync lock, state.json, ETag cache, and YouTube rsync CSV",
    )
    parser.add_argument(
        "--site",
        choices=("all", "youtube", "bilibili"),
        default=os.environ.get("SYNC_SITE", "all"),
        help="Which site(s) to sync (default: all)",
    )
    parser.add_argument(
        "--bilibili-upstreams",
        default=os.environ.get("BILIBILI_UPSTREAMS", ""),
        help="Comma-separated Bilibili upstream base URLs (e.g. from /etc/bsb-mesh/upstream-sync.env)",
    )
    parser.add_argument(
        "--bilibili-rps",
        type=float,
        default=float(os.environ.get("BILIBILI_REQ_PER_SEC", "4.0")),
        help="Max requests per second to Bilibili upstream (default: 4.0)",
    )
    parser.add_argument(
        "--max-buckets",
        type=int,
        default=0,
        help="Scan at most N Bilibili prefix buckets (0 = complete current 65536-bucket cycle)",
    )
    parser.add_argument(
        "--start-bucket",
        default=None,
        help="Optional 4-hex Bilibili starting bucket override (e.g. 0000); does not advance cursor when set",
    )
    parser.add_argument(
        "--max-submits",
        type=int,
        default=0,
        help="Stop each site after creating at most N new segments (0 = unlimited)",
    )
    parser.add_argument(
        "--submit-delay-ms",
        type=int,
        default=int(os.environ.get("SUBMIT_DELAY_MS", "25")),
        help="Milliseconds to pause after a PoW-mining submission batch (default: 25)",
    )
    parser.add_argument(
        "--submit-workers",
        type=int,
        default=int(os.environ.get("SUBMIT_WORKERS", "1")),
        help="Concurrent local submission workers for multi-core PG/NVMe nodes (default: 1)",
    )
    parser.add_argument(
        "--force-youtube",
        action="store_true",
        help="Re-scan YouTube CSV even if lastUpdated matches last_dump_id",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Fetch, validate, and diff against local DB without submitting or updating state",
    )
    parser.add_argument("--verbose", action="store_true", help="Enable debug logging")
    return parser.parse_args(argv)


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = parse_args(argv)
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%SZ",
    )
    logging.Formatter.converter = time.gmtime

    os.makedirs(args.state_dir, exist_ok=True)
    lock_path = os.path.join(args.state_dir, "sync.lock")
    lock_fd = open(lock_path, "a+", encoding="utf-8")
    try:
        fcntl.flock(lock_fd.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        LOG.info("Another bsb-upstream-sync instance holds %s; exiting cleanly", lock_path)
        lock_fd.close()
        return 0

    stop_flag = {"requested": False}

    def _on_signal(signum: int, _frame: Any) -> None:
        LOG.warning("Received signal %d; finishing current unit of work and flushing state", signum)
        stop_flag["requested"] = True

    signal.signal(signal.SIGINT, _on_signal)
    signal.signal(signal.SIGTERM, _on_signal)
    stop_check = lambda: stop_flag["requested"]  # noqa: E731

    node_cfg = load_node_config(
        bsb_config_path=args.bsb_config,
        api_url_override=args.api_url,
        db_path_override=args.db_path,
        db_backend_override=args.db_backend,
        pg_url_override=args.pg_url,
        pg_cmd_override=args.pg_cmd,
    )
    if not args.dry_run and not node_cfg.local_api_token:
        LOG.error("Missing local_api_token (not found in %s, sidecar, or BSB_LOCAL_API_TOKEN)", args.bsb_config)
        lock_fd.close()
        return 2

    state_path = os.path.join(args.state_dir, "state.json")
    etags_path = os.path.join(args.state_dir, "bilibili_etags.json")
    state = load_state(state_path)

    prefilter: Optional[Any] = None
    submitter: Optional[LocalNodeSubmitter] = None
    exit_code = 0
    try:
        prefilter = open_local_prefilter(node_cfg)
        submitter = (
            None
            if args.dry_run
            else LocalNodeSubmitter(
                api_url=node_cfg.api_url,
                token=node_cfg.local_api_token,
                submit_delay_ms=args.submit_delay_ms,
                workers=args.submit_workers,
            )
        )
        if args.site in ("all", "youtube") and not stop_check():
            try:
                sync_youtube(
                    state=state,
                    state_path=state_path,
                    state_dir=args.state_dir,
                    prefilter=prefilter,
                    submitter=submitter,
                    dry_run=args.dry_run,
                    force_youtube=args.force_youtube,
                    max_submits=args.max_submits,
                    stop_check=stop_check,
                )
            except Exception as exc:
                LOG.error("YouTube sync failed: %s", exc)
                exit_code = 1

        if args.site in ("all", "bilibili") and not stop_check():
            bili_upstreams = [u.strip() for u in args.bilibili_upstreams.split(",") if u.strip()]
            if not bili_upstreams:
                if args.site == "bilibili":
                    LOG.error("BILIBILI_UPSTREAMS / --bilibili-upstreams is required for --site bilibili")
                    exit_code = 2
                else:
                    LOG.info("No BILIBILI_UPSTREAMS configured; skipping Bilibili sync")
            else:
                start_override: Optional[int] = None
                if args.start_bucket is not None:
                    start_override = int(args.start_bucket, 16)
                try:
                    sync_bilibili(
                        upstreams=bili_upstreams,
                        rps=args.bilibili_rps,
                        state=state,
                        state_path=state_path,
                        etags_path=etags_path,
                        prefilter=prefilter,
                        submitter=submitter,
                        dry_run=args.dry_run,
                        max_buckets=args.max_buckets,
                        max_submits=args.max_submits,
                        start_bucket_override=start_override,
                        stop_check=stop_check,
                    )
                except Exception as exc:
                    LOG.error("Bilibili sync failed: %s", exc)
                    exit_code = 1
    finally:
        if submitter is not None:
            submitter.close()
        if prefilter is not None:
            prefilter.close()
        try:
            fcntl.flock(lock_fd.fileno(), fcntl.LOCK_UN)
        except OSError:
            pass
        lock_fd.close()

    return exit_code


if __name__ == "__main__":
    sys.exit(main())
