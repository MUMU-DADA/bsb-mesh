#!/usr/bin/env python3
"""Unit tests for sync_upstream.py (Python 3.9+ stdlib unittest)."""

from __future__ import annotations

import http.server
import json
import os
import sqlite3
import tempfile
import threading
import unittest
from typing import Any, Dict, List

import sync_upstream as su


class NormalizeCandidateTests(unittest.TestCase):
    def test_full_segment_normalized_to_zero_zero(self) -> None:
        cand, reason = su.normalize_candidate(
            service="YouTube",
            video_id="dQw4w9WgXcQ",
            cid="",
            start_s=0.0,
            end_s=120.5,
            video_duration_s=120.5,
            category="sponsor",
            action_type="full",
            description="full sponsor",
            votes=0,
        )
        self.assertIsNone(reason)
        assert cand is not None
        self.assertEqual(cand.start_ms, 0)
        self.assertEqual(cand.end_ms, 0)
        self.assertEqual(cand.to_api_item()["segment"], [0.0, 0.0])

    def test_poi_segment_clamps_end_to_start(self) -> None:
        cand, reason = su.normalize_candidate(
            service="Bilibili",
            video_id="BV1smn1z6Eoz",
            cid="32744538759",
            start_s=15.234,
            end_s=15.900,
            video_duration_s=100.0,
            category="poi_highlight",
            action_type="poi",
            votes=-1,  # -1 must be ACCEPTED (no positive vote filter)
        )
        self.assertIsNone(reason)
        assert cand is not None
        self.assertEqual(cand.start_ms, 15234)
        self.assertEqual(cand.end_ms, 15234)
        self.assertEqual(cand.to_api_item()["segment"], [15.234, 15.234])

    def test_video_duration_smaller_than_end_clamped_to_zero(self) -> None:
        cand, reason = su.normalize_candidate(
            service="YouTube",
            video_id="abcDEF123_-",
            cid="",
            start_s=10.0,
            end_s=95.5,
            video_duration_s=90.0,
            category="intro",
            action_type="skip",
        )
        self.assertIsNone(reason)
        assert cand is not None
        self.assertEqual(cand.video_duration_ms, 0)

    def test_description_truncation_utf8_and_control_chars(self) -> None:
        raw = "abc\x00\x07\x1f\tline2\n" + ("中😀" * 80)
        cand, reason = su.normalize_candidate(
            service="Bilibili",
            video_id="BV1TestDesc01",
            cid="12345",
            start_s=1.0,
            end_s=2.0,
            video_duration_s=10.0,
            category="chapter",
            action_type="chapter",
            description=raw,
        )
        self.assertIsNone(reason)
        assert cand is not None
        self.assertNotIn("\x00", cand.description)
        self.assertNotIn("\x07", cand.description)
        self.assertNotIn("\x1f", cand.description)
        self.assertIn("\t", cand.description)
        self.assertIn("\n", cand.description)
        self.assertLessEqual(len(cand.description.encode("utf-8")), 256)
        # Ensure valid UTF-8 round-trip (no split multi-byte sequence)
        self.assertEqual(cand.description.encode("utf-8").decode("utf-8"), cand.description)

    def test_visibility_rules_accept_zero_and_minus_one_reject_hidden_or_minus_two(self) -> None:
        for votes in (0, -1, 5):
            cand, reason = su.normalize_candidate(
                service="Bilibili",
                video_id="BV1v2CAYnEJU",
                cid="27527613840",
                start_s=1.0,
                end_s=5.0,
                video_duration_s=60.0,
                category="sponsor",
                action_type="skip",
                votes=votes,
            )
            self.assertIsNotNone(cand, msg="votes=%d should be accepted" % votes)
            self.assertIsNone(reason)

        cand, reason = su.normalize_candidate(
            service="Bilibili",
            video_id="BV1v2CAYnEJU",
            cid="27527613840",
            start_s=1.0,
            end_s=5.0,
            video_duration_s=60.0,
            category="sponsor",
            action_type="skip",
            votes=-2,
        )
        self.assertIsNone(cand)
        self.assertEqual(reason, "low_votes")

        cand, reason = su.normalize_candidate(
            service="YouTube",
            video_id="dQw4w9WgXcQ",
            cid="",
            start_s=1.0,
            end_s=5.0,
            video_duration_s=60.0,
            category="sponsor",
            action_type="skip",
            hidden=1,
        )
        self.assertIsNone(cand)
        self.assertEqual(reason, "hidden")

        cand, reason = su.normalize_candidate(
            service="YouTube",
            video_id="dQw4w9WgXcQ",
            cid="",
            start_s=1.0,
            end_s=5.0,
            video_duration_s=60.0,
            category="sponsor",
            action_type="skip",
            shadow_hidden=1,
        )
        self.assertIsNone(cand)
        self.assertEqual(reason, "hidden")

    def test_site_specific_category_action_and_id_validation(self) -> None:
        # Bilibili aigc_overall + full -> accepted
        cand, reason = su.normalize_candidate(
            service="Bilibili",
            video_id="BV1aigc12345",
            cid="999",
            start_s=0.0,
            end_s=0.0,
            video_duration_s=100.0,
            category="aigc_overall",
            action_type="full",
        )
        self.assertIsNotNone(cand)
        self.assertIsNone(reason)

        # Invalid combinations -> rejected
        invalid_cases = [
            ("YouTube", "dQw4w9WgXcQ", "", "chapter", "skip"),
            ("Bilibili", "BV1aigc12345", "1", "hook", "skip"),
            ("YouTube", "dQw4w9WgXcQ", "", "padding", "skip"),
            ("YouTube", "shortID", "", "sponsor", "skip"),
            ("YouTube", "dQw4w9WgXcQ", "12345", "sponsor", "skip"),
        ]
        for service, vid, cid, cat, act in invalid_cases:
            cand, reason = su.normalize_candidate(
                service=service,
                video_id=vid,
                cid=cid,
                start_s=1.0,
                end_s=5.0,
                video_duration_s=60.0,
                category=cat,
                action_type=act,
            )
            self.assertIsNone(cand, msg="Expected rejection for %r" % ((service, vid, cid, cat, act),))
            self.assertIsNotNone(reason)


class LocalDbPrefilterTests(unittest.TestCase):
    def test_prefilter_works_with_spaces_in_path_and_filters_duplicates_and_locks(self) -> None:
        with tempfile.TemporaryDirectory(prefix="bsb sync dir ") as tmpdir:
            db_path = os.path.join(tmpdir, "bsb mesh test.db")
            conn = sqlite3.connect(db_path)
            conn.executescript(
                """
                CREATE TABLE segments_view (
                    segment_id TEXT PRIMARY KEY,
                    video_id TEXT NOT NULL,
                    cid TEXT NOT NULL DEFAULT '',
                    hash_prefix4 TEXT NOT NULL,
                    start_ms INTEGER NOT NULL,
                    end_ms INTEGER NOT NULL,
                    category TEXT NOT NULL,
                    action_type TEXT NOT NULL,
                    service TEXT NOT NULL,
                    votes INTEGER NOT NULL DEFAULT 0,
                    hidden INTEGER NOT NULL DEFAULT 0,
                    time_submitted_ms INTEGER NOT NULL DEFAULT 0
                );
                CREATE TABLE genesis_lock_categories (
                    scope TEXT NOT NULL,
                    video_id TEXT NOT NULL,
                    category TEXT NOT NULL,
                    action_type TEXT NOT NULL,
                    reason TEXT NOT NULL DEFAULT ''
                );
                INSERT INTO segments_view VALUES
                    ('s1', 'BV1existing', '100', '0002', 1000, 5000, 'sponsor', 'skip', 'Bilibili', 0, 0, 1796000000000),
                    ('s2', 'BV1hidden', '100', '0002', 1000, 5000, 'sponsor', 'skip', 'Bilibili', 0, 1, 1796000000000),
                    ('s3', 'dQw4w9WgXcQ', '', 'abcd', 2000, 8000, 'intro', 'skip', 'YouTube', 1, 0, 1797187373985);
                INSERT INTO genesis_lock_categories VALUES
                    ('Bilibili', 'BV1existing', 'selfpromo', 'skip', 'locked'),
                    ('YouTube', 'dQw4w9WgXcQ', 'outro', 'skip', 'locked');
                """
            )
            conn.commit()
            conn.close()

            pf = su.LocalDbPrefilter(db_path)
            try:
                self.assertEqual(pf.max_time_submitted_ms("YouTube"), 1797187373985)
                bili_existing, bili_locked = pf.bilibili_bucket_state("0002", ["BV1existing", "BV1hidden"])
                self.assertIn(("BV1existing", "100", 1000, 5000, "sponsor", "skip"), bili_existing)
                self.assertNotIn(("BV1hidden", "100", 1000, 5000, "sponsor", "skip"), bili_existing)
                self.assertIn(("BV1existing", "selfpromo", "skip"), bili_locked)

                yt_existing, yt_locked = pf.youtube_video_state("dQw4w9WgXcQ")
                self.assertIn(("dQw4w9WgXcQ", "", 2000, 8000, "intro", "skip"), yt_existing)
                self.assertIn(("dQw4w9WgXcQ", "outro", "skip"), yt_locked)

                yt_existing_batch, yt_locked_batch = pf.youtube_videos_state(["dQw4w9WgXcQ", "missing1234"])
                self.assertEqual(yt_existing_batch, yt_existing)
                self.assertEqual(yt_locked_batch, yt_locked)
            finally:
                pf.close()


class PostgresPrefilterAndConfigTests(unittest.TestCase):
    def test_load_node_config_detects_postgres_from_toml_and_fallback(self) -> None:
        from unittest import mock

        with tempfile.TemporaryDirectory() as tmpdir:
            cfg_path = os.path.join(tmpdir, "config.toml")
            with open(cfg_path, "w", encoding="utf-8") as fh:
                fh.write(
                    '[node]\n'
                    'listen = "0.0.0.0:9876"\n'
                    'local_api_token = "tok123"\n'
                    '[storage]\n'
                    'backend = "postgres"\n'
                    'url = "postgres://bsb_mesh:s3cr3t%21@bsb-mesh-pg:5432/bsb_mesh?sslmode=disable"\n'
                )
            cfg = su.load_node_config(cfg_path, pg_cmd_override="docker exec -i bsb-mesh-pg psql -U bsb_mesh -d bsb_mesh")
            self.assertEqual(cfg.api_url, "http://127.0.0.1:9876")
            self.assertEqual(cfg.storage_backend, "postgres")
            self.assertEqual(cfg.pg_cmd, "docker exec -i bsb-mesh-pg psql -U bsb_mesh -d bsb_mesh")
            self.assertEqual(cfg.local_api_token, "tok123")

            # Verify fallback parser (Python 3.9/3.10 path) parses both [node] and [storage]
            with mock.patch.object(su, "tomllib", None):
                cfg_fb = su.load_node_config(cfg_path)
            self.assertEqual(cfg_fb.storage_backend, "postgres")
            self.assertIn("bsb-mesh-pg:5432/bsb_mesh", cfg_fb.storage_url)

            env = su._pg_env_from_url(cfg_fb.storage_url)
            self.assertEqual(env["PGHOST"], "bsb-mesh-pg")
            self.assertEqual(env["PGPORT"], "5432")
            self.assertEqual(env["PGUSER"], "bsb_mesh")
            self.assertEqual(env["PGPASSWORD"], "s3cr3t!")
            self.assertEqual(env["PGDATABASE"], "bsb_mesh")
            self.assertEqual(env["PGSSLMODE"], "disable")

    def test_postgres_prefilter_queries_and_read_only_mode(self) -> None:
        import subprocess
        from unittest import mock

        seen_sql: List[str] = []

        def fake_run(argv: List[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
            sql = kwargs.get("input", "")
            seen_sql.append(sql)
            self.assertTrue(sql.startswith("SET default_transaction_read_only = on;\n"))
            if "to_regclass" in sql:
                stdout = '["init", true]\n'
            elif "ORDER BY time_submitted_ms DESC LIMIT 1" in sql:
                stdout = '["max", 1797400000123]\n'
            elif "service = 'YouTube'" in sql:
                stdout = (
                    '["seg", "dQw4w9WgXcQ", "", 2000, 8000, "intro", "skip"]\n'
                    '["lock", "dQw4w9WgXcQ", "outro", "skip"]\n'
                )
            elif "service = 'Bilibili'" in sql:
                stdout = (
                    '["seg", "BV1existing", "100", 1000, 5000, "sponsor", "skip"]\n'
                    '["lock", "BV1existing", "selfpromo", "skip"]\n'
                )
            else:
                stdout = ""
            return subprocess.CompletedProcess(argv, 0, stdout=stdout, stderr="")

        with mock.patch.object(su.subprocess, "run", side_effect=fake_run):
            pf = su.PostgresDbPrefilter(pg_cmd="docker exec -i bsb-mesh-pg psql -U bsb_mesh -d bsb_mesh")
            self.assertTrue(pf.has_locks_table)
            self.assertEqual(pf.max_time_submitted_ms("YouTube"), 1797400000123)

            yt_existing, yt_locked = pf.youtube_videos_state(["dQw4w9WgXcQ", "jNQXAC9IVRw"])
            self.assertIn(("dQw4w9WgXcQ", "", 2000, 8000, "intro", "skip"), yt_existing)
            self.assertIn(("dQw4w9WgXcQ", "outro", "skip"), yt_locked)

            bili_existing, bili_locked = pf.bilibili_bucket_state("0002", ["BV1existing"])
            self.assertIn(("BV1existing", "100", 1000, 5000, "sponsor", "skip"), bili_existing)
            self.assertIn(("BV1existing", "selfpromo", "skip"), bili_locked)
            pf.close()

        self.assertEqual(len(seen_sql), 4)
        self.assertEqual(su._pg_sql_literal("a'b"), "'a''b'")
        with self.assertRaises(ValueError):
            su._pg_sql_literal("bad\x00id")

    def test_postgres_prefilter_raises_on_nonzero_exit(self) -> None:
        import subprocess
        from unittest import mock

        def fake_fail(argv: List[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
            return subprocess.CompletedProcess(argv, 1, stdout="", stderr="FATAL: connection refused")

        with mock.patch.object(su.subprocess, "run", side_effect=fake_fail):
            with self.assertRaises(RuntimeError):
                su.PostgresDbPrefilter(pg_cmd="docker exec -i bsb-mesh-pg psql -U bsb_mesh -d bsb_mesh")


class LocalNodeSubmitterTests(unittest.TestCase):
    def test_batching_auth_and_403_single_segment_fallback(self) -> None:
        received_requests: List[Dict[str, Any]] = []
        received_auth: List[str] = []

        class MockHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                pass

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(length).decode("utf-8"))
                received_requests.append(body)
                received_auth.append(self.headers.get("Authorization", ""))

                segs = body.get("segments", [])
                if any(s.get("category") == "outro" for s in segs):
                    self.send_response(403)
                    self.send_header("Content-Type", "text/plain")
                    self.end_headers()
                    self.wfile.write(b"Category is locked for this video")
                    return

                resp = [{"UUID": "u-%d" % idx, "duplicate": False} for idx in range(len(segs))]
                raw = json.dumps(resp).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        server = http.server.HTTPServer(("127.0.0.1", 0), MockHandler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()

        try:
            submitter = su.LocalNodeSubmitter(
                api_url="http://127.0.0.1:%d" % port,
                token="test-secret-token",
                submit_delay_ms=0,
            )
            stats = su.SubmitStats()
            # 27 segments for video A (tests >25 chunking: 25 + 2)
            batch_a = [
                su.CandidateSegment("YouTube", "vidAAAAAAAA", "", i * 1000, i * 1000 + 500, 100000, "sponsor", "skip", "")
                for i in range(27)
            ]
            # 2 segments for video B: one unlocked (sponsor) and one locked (outro)
            batch_b = [
                su.CandidateSegment("Bilibili", "BV1lockedMix", "777", 1000, 5000, 60000, "sponsor", "skip", ""),
                su.CandidateSegment("Bilibili", "BV1lockedMix", "777", 50000, 58000, 60000, "outro", "skip", ""),
            ]
            ok = submitter.submit_candidates(batch_a + batch_b, stats)
            submitter.close()

            self.assertTrue(ok)
            self.assertEqual(stats.created, 28)  # 27 from vidAAAAAAAA + 1 unlocked from BV1lockedMix
            self.assertEqual(stats.skipped_locked, 1)  # outro locked on BV1lockedMix
            self.assertEqual(stats.rejected_400, 0)
            self.assertTrue(all(a == "Bearer test-secret-token" for a in received_auth))
            # Chunk sizes: 25, 2, then 2 (403) -> 1 (200) + 1 (403)
            self.assertEqual([len(r["segments"]) for r in received_requests], [25, 2, 2, 1, 1])

            # Also test concurrent submit_workers=2 with max_submits cap
            stats2 = su.SubmitStats()
            submitter2 = su.LocalNodeSubmitter(
                api_url="http://127.0.0.1:%d" % port,
                token="test-secret-token",
                submit_delay_ms=0,
                workers=2,
            )
            batch_c = [
                su.CandidateSegment("YouTube", "vidBBB%05d" % i, "", 1000, 5000, 60000, "sponsor", "skip", "")
                for i in range(6)
            ]
            ok2 = submitter2.submit_candidates(batch_c, stats2, max_submits=4)
            submitter2.close()
            self.assertFalse(ok2)
            self.assertEqual(stats2.created, 4)
        finally:
            server.shutdown()
            server.server_close()


class YoutubeCsvScanTests(unittest.TestCase):
    def test_scan_youtube_csv_respects_cutoff_and_normalization(self) -> None:
        # Matches sponsorTimesClean.csv header (without views/userID/incorrectVotes/userAgent)
        csv_content = (
            "videoID,startTime,endTime,votes,locked,UUID,timeSubmitted,category,actionType,description,service,videoDuration,hidden,reputation,shadowHidden,hashedVideoID\n"
            'oldVideo123,1.0,5.0,0,0,u1,1000000000000,sponsor,skip,"",YouTube,60,0,0,0,abcd\n'
            'newVideo123,0.0,60.0,0,0,u2,1797200000000,sponsor,full,"full ad",YouTube,60,0,0,0,abcd\n'
            'newVideo123,10.0,20.0,-1,0,u3,1797200005000,intro,skip,"",YouTube,15,0,0,0,abcd\n'
            'badVideo123,10.0,20.0,-2,0,u4,1797200006000,sponsor,skip,"",YouTube,60,0,0,0,abcd\n'
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            csv_path = os.path.join(tmpdir, "sponsorTimesClean.csv")
            with open(csv_path, "w", encoding="utf-8", newline="") as fh:
                fh.write(csv_content)
            cands, max_ts, counts = su.scan_youtube_csv(csv_path, cutoff_ms=1797190000000)
            self.assertEqual(max_ts, 1797200006000)
            self.assertEqual(counts["rows_scanned"], 4)
            self.assertEqual(counts["rows_after_cutoff"], 3)
            self.assertEqual(len(cands), 2)
            # full normalized to 0..0
            self.assertEqual((cands[0].start_ms, cands[0].end_ms, cands[0].action_type, cands[0].description), (0, 0, "full", "full ad"))
            # votes=-1 accepted and stale duration (15s < 20s) clamped to 0
            self.assertEqual((cands[1].start_ms, cands[1].end_ms, cands[1].video_duration_ms), (10000, 20000, 0))


class MainExecutionOrderTests(unittest.TestCase):
    def test_all_site_runs_youtube_before_bilibili(self) -> None:
        from unittest import mock

        call_order: List[str] = []
        with tempfile.TemporaryDirectory() as tmpdir:
            cfg_path = os.path.join(tmpdir, "config.toml")
            with open(cfg_path, "w", encoding="utf-8") as fh:
                fh.write('[node]\nlisten = "127.0.0.1:8080"\nlocal_api_token = "tok"\n')

            with mock.patch.object(
                su, "sync_bilibili", side_effect=lambda **_: call_order.append("bilibili")
            ), mock.patch.object(
                su, "sync_youtube", side_effect=lambda **_: call_order.append("youtube")
            ):
                rc = su.main(
                    [
                        "--bsb-config",
                        cfg_path,
                        "--state-dir",
                        tmpdir,
                        "--site",
                        "all",
                        "--bilibili-upstreams",
                        "https://bsb.prts.cc",
                        "--dry-run",
                    ]
                )
        self.assertEqual(rc, 0)
        self.assertEqual(call_order, ["youtube", "bilibili"])


if __name__ == "__main__":
    unittest.main()
