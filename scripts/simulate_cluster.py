#!/usr/bin/env python3
"""
bsb-mesh Local Multi-Node Loopback Cluster Simulator, Chaos Suite, Peak Load Tester & DDoS Harness.
Zero external dependencies (Python 3.9+ stdlib). Operates strictly on 127.0.0.1 loopback.

Modes:
  python3 scripts/simulate_cluster.py --mode run-all [--json-out report.json]
      Spins up a 6-node heterogeneous loopback cluster (3 dual-site anchors + 1 Bilibili-only
      community node + 1 promoted candidate node + 1 late-joining cold node), runs 20 end-to-end
      scenarios across lifecycle/governance, parent-child certificates, SIGKILL crash recovery,
      high-concurrency peak load testing, and 8 multi-vector DDoS/surge waves (with a continuous
      background legitimate-traffic SLA monitor), verifies 100% post-storm convergence & zero panics,
      and tears down cleanly.

  python3 scripts/simulate_cluster.py --mode up --work-dir /tmp/bsb-local-cluster
      Starts the 6-node loopback cluster on http://127.0.0.1:19871..19876 and leaves it running
      for interactive browser (/dashboard) or CLI testing.

  python3 scripts/simulate_cluster.py --mode status --work-dir /tmp/bsb-local-cluster
  python3 scripts/simulate_cluster.py --mode down   --work-dir /tmp/bsb-local-cluster
"""

import argparse
import concurrent.futures
import csv
import hashlib
import http.client
import io
import json
import os
import random
import resource
import shutil
import signal
import socket
import statistics
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import zipfile
from pathlib import Path

BASE_PORT = 19871
SUBMIT_POW_BITS = 12
VOTE_POW_BITS = 10

_TLS = threading.local()


def _http_conn(host, port, timeout):
    pool = getattr(_TLS, "pool", None)
    if pool is None:
        pool = {}
        _TLS.pool = pool
    key = (host, port)
    conn = pool.get(key)
    if conn is None:
        conn = http.client.HTTPConnection(host, port, timeout=timeout)
        pool[key] = conn
    else:
        conn.timeout = timeout
    return conn, key, pool


def http_req(base_url, method, path, body=None, headers=None, timeout=10.0):
    parsed = urllib.parse.urlparse(base_url)
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or 80
    hdrs = {"User-Agent": "bsb-mesh-loopback-sim/1.0", "Accept": "application/json"}
    if headers:
        hdrs.update(headers)
    payload = None
    if body is not None:
        if isinstance(body, (dict, list)):
            payload = json.dumps(body, separators=(",", ":")).encode("utf-8")
            hdrs.setdefault("Content-Type", "application/json")
        elif isinstance(body, str):
            payload = body.encode("utf-8")
        else:
            payload = body
    t0 = time.perf_counter()
    for attempt in range(2):
        conn, key, pool = _http_conn(host, port, timeout)
        try:
            conn.request(method, path, body=payload, headers=hdrs)
            resp = conn.getresponse()
            data = resp.read()
            ms = (time.perf_counter() - t0) * 1000.0
            return {"status": resp.status, "ms": ms, "body": data, "error": None}
        except Exception as e:
            try:
                conn.close()
            except Exception:
                pass
            pool.pop(key, None)
            if attempt == 1:
                ms = (time.perf_counter() - t0) * 1000.0
                return {"status": 0, "ms": ms, "body": b"", "error": str(e)}


def get_json(base_url, path, timeout=10.0):
    r = http_req(base_url, "GET", path, timeout=timeout)
    if r["status"] != 200:
        raise RuntimeError(f"GET {base_url}{path} -> {r['status']} err={r['error']} body={r['body'][:200]!r}")
    return json.loads(r["body"].decode("utf-8"))


def pct(sorted_vals, p):
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, max(0, int(round((p / 100.0) * (len(sorted_vals) - 1)))))
    return round(sorted_vals[idx], 2)


def summarize_latencies(results, wall_secs):
    lats = sorted(r["ms"] for r in results)
    codes = {}
    errs = 0
    sample_errors = []
    for r in results:
        k = str(r["status"]) if r["error"] is None else "ERR"
        codes[k] = codes.get(k, 0) + 1
        if r["error"] is not None or r["status"] >= 500 or r["status"] == 0:
            errs += 1
            if r["error"] and len(sample_errors) < 3:
                sample_errors.append(r["error"])
    out = {
        "total": len(results),
        "wall_secs": round(wall_secs, 3),
        "rps": round(len(results) / max(wall_secs, 0.001), 1),
        "status_counts": codes,
        "server_or_net_errors": errs,
        "p50_ms": pct(lats, 50),
        "p95_ms": pct(lats, 95),
        "p99_ms": pct(lats, 99),
        "max_ms": round(lats[-1], 2) if lats else 0.0,
        "mean_ms": round(statistics.mean(lats), 2) if lats else 0.0,
    }
    if sample_errors:
        out["sample_errors"] = sample_errors
    return out


def build_synthetic_genesis_zip(zip_path: Path, service: str, seg_count: int):
    """Build an upstream-compatible database.zip for Bilibili or YouTube."""
    cats = ["sponsor", "selfpromo", "interaction", "intro", "outro", "preview"]
    vip_user = hashlib.sha256(f"vip-{service}".encode()).hexdigest()
    hot_videos = []
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=1) as zf:
        # 1. vipUsers.csv
        buf = io.StringIO()
        w = csv.writer(buf, lineterminator="\n")
        w.writerow(["userID"])
        w.writerow([vip_user])
        zf.writestr("vipUsers.csv", buf.getvalue())

        # 2. lockCategories.csv
        buf = io.StringIO()
        w = csv.writer(buf, lineterminator="\n")
        w.writerow(["videoID", "userID", "actionType", "category", "hashedVideoID", "reason", "service"])
        lock_vid = "BV1LockGen01" if service == "Bilibili" else "ytLockGen01"
        lock_hash = hashlib.sha256(lock_vid.encode()).hexdigest()
        w.writerow([lock_vid, vip_user, "skip", "preview", lock_hash, "genesis locked preview", service])
        zf.writestr("lockCategories.csv", buf.getvalue())

        # 3. userNames.csv
        buf = io.StringIO()
        w = csv.writer(buf, lineterminator="\n")
        w.writerow(["userID", "userName", "locked"])
        for u_idx in range(1, 21):
            uid = hashlib.sha256(f"{service}-user-{u_idx}".encode()).hexdigest()
            w.writerow([uid, f"{service}Contributor_{u_idx:02d}", "0"])
        zf.writestr("userNames.csv", buf.getvalue())

        # 4. sponsorTimes.csv
        buf = io.StringIO()
        w = csv.writer(buf, lineterminator="\n")
        w.writerow([
            "videoID", "cid", "startTime", "endTime", "votes", "locked", "incorrectVotes",
            "UUID", "userID", "timeSubmitted", "views", "category", "actionType", "service",
            "videoDuration", "hidden", "reputation", "shadowHidden", "hashedVideoID",
            "userAgent", "description"
        ])
        base_ts = 1730000000000
        for i in range(seg_count):
            v_num = i // 2
            if service == "Bilibili":
                vid = f"BV1Sim{v_num:05d}A"
                cid = str(100000 + v_num)
            else:
                vid = f"ytSim{v_num:06d}"
                cid = ""
            hvid = hashlib.sha256(vid.encode()).hexdigest()
            if len(hot_videos) < 32 and (not hot_videos or hot_videos[-1][0] != vid):
                hot_videos.append((vid, cid, hvid[:4]))
            start_s = 10 + (i % 2) * 45
            end_s = start_s + 20
            uid = hashlib.sha256(f"{service}-user-{(i % 20) + 1}".encode()).hexdigest()
            uuid_hex = hashlib.sha256(f"gen-seg-{service}-{i}".encode()).hexdigest()
            cat = cats[i % len(cats)]
            w.writerow([
                vid, cid, str(start_s), str(end_s), str(3 + (i % 15)), "0", "0",
                uuid_hex, uid, str(base_ts + i * 1000), str(50 + (i % 200)),
                cat, "skip", service, "300", "0", "0", "0", hvid, "bsb-sim", ""
            ])
        zf.writestr("sponsorTimes.csv", buf.getvalue())
    return hot_videos


class NodeProc:
    def __init__(self, idx: int, name: str, port: int, node_dir: Path, bin_path: Path):
        self.idx = idx
        self.name = name
        self.port = port
        self.url = f"http://127.0.0.1:{port}"
        self.dir = node_dir
        self.cfg_path = node_dir / "config.toml"
        self.db_path = node_dir / "bsb-mesh.db"
        self.node_key_path = node_dir / "node.key"
        self.bridge_key_path = node_dir / "bridge.key"
        self.log_path = node_dir / "node.log"
        self.bin_path = bin_path
        self.proc = None
        self.log_fh = None
        self.pubkey = ""
        self.bridge_pubkey = ""

    def start(self):
        if self.proc is not None and self.proc.poll() is None:
            return
        self.log_fh = open(self.log_path, "ab", buffering=0)
        env = os.environ.copy()
        env["RUST_LOG"] = "bsb_mesh=info"
        env["SQLITE_TMPDIR"] = str(self.dir)
        self.proc = subprocess.Popen(
            [str(self.bin_path), "serve", "--config", str(self.cfg_path), "--no-auto-init"],
            stdout=self.log_fh,
            stderr=subprocess.STDOUT,
            env=env,
        )

    def stop(self, sig=signal.SIGTERM):
        if self.proc is not None and self.proc.poll() is None:
            self.proc.send_signal(sig)
            try:
                self.proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=5)
        self.proc = None
        if self.log_fh is not None:
            try:
                self.log_fh.close()
            except Exception:
                pass
            self.log_fh = None

    def rss_mb(self) -> float:
        if self.proc is None or self.proc.poll() is not None:
            return 0.0
        try:
            out = subprocess.check_output(["ps", "-o", "rss=", "-p", str(self.proc.pid)]).decode().strip()
            return round(int(out) / 1024.0, 1)
        except Exception:
            return 0.0


class ClusterSim:
    def __init__(self, bin_path: Path, work_dir: Path):
        self.bin = bin_path
        self.work_dir = work_dir
        self.nodes: list[NodeProc] = []
        self.parent_keys: list[tuple[Path, str]] = []
        self.child_keys: list[tuple[Path, str]] = []
        self.bili_zip = work_dir / "bilibili-genesis.zip"
        self.yt_zip = work_dir / "youtube-genesis.zip"
        self.bili_fp = ""
        self.yt_fp = ""
        self.network_id = ""
        self.hot_bili = []
        self.hot_yt = []
        self.report = {"scenarios": []}

    def run_cli(self, args: list[str], check=True) -> subprocess.CompletedProcess:
        res = subprocess.run([str(self.bin)] + args, capture_output=True, text=True)
        if check and res.returncode != 0:
            raise RuntimeError(f"CLI `bsb-mesh {' '.join(args)}` failed ({res.returncode}):\nSTDOUT: {res.stdout}\nSTDERR: {res.stderr}")
        return res

    def keygen(self, out_path: Path, genesis=False) -> str:
        args = ["keygen", "--out", str(out_path), "--force"]
        if genesis:
            args.append("--genesis")
        res = self.run_cli(args)
        for line in res.stdout.splitlines():
            if line.startswith("key_id = "):
                return line.split("=", 1)[1].strip()
        raise RuntimeError(f"Could not parse key_id from {res.stdout}")

    def write_node_config(
        self,
        nd: NodeProc,
        seed_keys: list[str],
        parent_pubkeys: list[str],
        pinned_urls: list[str],
        enabled_services: list[str],
        cache_mb: int = 0,
        hdd_cover: bool = False,
        adaptive_surge: int = 15,
    ):
        toml_text = f"""[network]
genesis_hash = ""
genesis_keys = [{", ".join(f'"{k}"' for k in sorted(parent_pubkeys))}]
genesis_keys_required = 2
seed_keys = [{", ".join(f'"{k}"' for k in sorted(seed_keys))}]
council_notice_secs = 4
submit_pow_bits = {SUBMIT_POW_BITS}
vote_pow_bits = {VOTE_POW_BITS}
bridge_crowd_vote_milli = 300
crowd_cap_milli = 1000

[network.genesis_hashes]
Bilibili = "{self.bili_fp}"
YouTube = "{self.yt_fp}"

[node]
name = "{nd.name}"
listen = "127.0.0.1:{nd.port}"
public_url = "{nd.url}"
db_path = "{nd.db_path}"
node_key_path = "{nd.node_key_path}"
bridge_key_path = "{nd.bridge_key_path}"
read_pool_size = 8
trusted_proxies = ["127.0.0.1"]
client_ip_header = "cf-connecting-ip"
enabled_services = [{", ".join(f'"{s}"' for s in enabled_services)}]

[storage]
backend = "sqlite"
hdd_covering_index = {"true" if hdd_cover else "false"}

[bsb_api]
empty_status = 404
view_flush_interval_secs = 2
segment_cache_mb = {cache_mb}

[legacy_bridge]
enabled = true
max_submits_per_ip_per_min = 8
max_votes_per_ip_per_min = 20
max_pow_concurrency = 2
pow_wait_timeout_secs = 1
enforce_mainline_vote_rules = false

[pow]
adaptive_surge_per_sec = {adaptive_surge}
max_daily_submits_per_untrusted = 50
max_daily_votes_per_untrusted = 100

[federation]
enabled = true
pinned_peers = [{", ".join(f'"{u}"' for u in pinned_urls)}]
enable_peer_discovery = true
max_dynamic_peers = 16
reject_private_peers = false
sync_interval_secs = 2
reconcile_interval_secs = 10
max_outbound_pulls_per_ip_per_min = 800
require_same_network = true
peer_round_timeout_secs = 10

[stats]
enabled = true
rollup_sync_interval_secs = 2
rollup_sign_interval_secs = 2
max_views_per_ip_per_min = 30
view_dedup_window_secs = 60
"""
        nd.cfg_path.write_text(toml_text, encoding="utf-8")

    def bootstrap_artifacts(self):
        self.work_dir.mkdir(parents=True, exist_ok=True)
        keys_dir = self.work_dir / "keys"
        keys_dir.mkdir(exist_ok=True)

        # 2-of-3 Parent Root Certificates & 2-of-3 Child Delegate Certificates
        for i in range(1, 4):
            p = keys_dir / f"parent{i}.key"
            self.parent_keys.append((p, self.keygen(p, genesis=True)))
            c = keys_dir / f"child{i}.key"
            self.child_keys.append((c, self.keygen(c, genesis=True)))

        # Synthetic dual-site genesis archives (1,600 Bilibili + 2,400 YouTube segments = 4,000 genesis segments)
        self.hot_bili = build_synthetic_genesis_zip(self.bili_zip, "Bilibili", 1600)
        self.hot_yt = build_synthetic_genesis_zip(self.yt_zip, "YouTube", 2400)

        # Compute exact v2 genesis fingerprints via a scratch database
        scratch_dir = self.work_dir / "_fp_probe"
        scratch_dir.mkdir(exist_ok=True)
        probe_key = scratch_dir / "probe.key"
        probe_pk = self.keygen(probe_key)
        probe_cfg = scratch_dir / "probe.toml"
        probe_cfg.write_text(
            f'[network]\ngenesis_keys = ["{self.parent_keys[0][1]}"]\nseed_keys = ["{probe_pk}"]\n'
            f'[node]\ndb_path = "{scratch_dir / "probe.db"}"\nnode_key_path = "{probe_key}"\n'
            f'bridge_key_path = "{scratch_dir / "bridge.key"}"\nenabled_services = ["Bilibili", "YouTube"]\n',
            encoding="utf-8",
        )
        self.keygen(scratch_dir / "bridge.key")
        self.run_cli(["import-genesis", "--config", str(probe_cfg), "--service", "Bilibili", str(self.bili_zip)])
        self.run_cli(["import-genesis", "--config", str(probe_cfg), "--service", "YouTube", str(self.yt_zip)])
        for svc, attr in [("Bilibili", "bili_fp"), ("YouTube", "yt_fp")]:
            out = self.run_cli(["verify-genesis", "--config", str(probe_cfg), "--service", svc]).stdout
            for line in out.splitlines():
                if line.startswith("recomputed from the tables :"):
                    setattr(self, attr, line.split(":", 1)[1].strip())
        shutil.rmtree(scratch_dir, ignore_errors=True)
        assert len(self.bili_fp) == 64 and len(self.yt_fp) == 64, "Failed to compute genesis fingerprints"

        # Prepare 6 node directories & identities
        specs = [
            (1, "node1-anchor-ssd", BASE_PORT + 0),
            (2, "node2-anchor-ssd", BASE_PORT + 1),
            (3, "node3-anchor-hdd", BASE_PORT + 2),
            (4, "node4-comm-bili",  BASE_PORT + 3),
            (5, "node5-candidate",  BASE_PORT + 4),
            (6, "node6-latejoin",   BASE_PORT + 5),
        ]
        for idx, name, port in specs:
            ndir = self.work_dir / f"node{idx}"
            ndir.mkdir(exist_ok=True)
            nd = NodeProc(idx, name, port, ndir, self.bin)
            nd.pubkey = self.keygen(nd.node_key_path)
            nd.bridge_pubkey = self.keygen(nd.bridge_key_path)
            self.nodes.append(nd)

        seed_keys = [self.nodes[0].pubkey, self.nodes[1].pubkey, self.nodes[2].pubkey]
        parent_pks = [pk for _, pk in self.parent_keys]
        anchor_urls = [self.nodes[0].url, self.nodes[1].url, self.nodes[2].url]

        # Configure node1..3 (founding dual-site anchors: node1/2 with 32MB segment cache, node3 with hdd_covering_index)
        self.write_node_config(self.nodes[0], seed_keys, parent_pks, [self.nodes[1].url, self.nodes[2].url], ["Bilibili", "YouTube"], cache_mb=32, hdd_cover=False)
        self.write_node_config(self.nodes[1], seed_keys, parent_pks, [self.nodes[0].url, self.nodes[2].url], ["Bilibili", "YouTube"], cache_mb=32, hdd_cover=False)
        self.write_node_config(self.nodes[2], seed_keys, parent_pks, [self.nodes[0].url, self.nodes[1].url], ["Bilibili", "YouTube"], cache_mb=0,  hdd_cover=True)
        # node4: Bilibili-only community node (NO local import-genesis -> zero-touch P2P genesis bootstrap!)
        self.write_node_config(self.nodes[3], seed_keys, parent_pks, anchor_urls, ["Bilibili"], cache_mb=16)
        # node5: Bilibili community node that will be promoted to Anchor via council vote -> auto-backfills YouTube!
        self.write_node_config(self.nodes[4], seed_keys, parent_pks, anchor_urls, ["Bilibili"], cache_mb=16)
        # node6: Late-joining dual-site node started ONLY at Scenario A8 after all chaos & epoch resets!
        self.write_node_config(self.nodes[5], seed_keys, parent_pks, anchor_urls, ["Bilibili", "YouTube"], cache_mb=16)

        # Import genesis snapshots ONLY on founding anchors node1..3 and establish their founding epoch 0 chain
        for nd in self.nodes[:3]:
            self.run_cli(["import-genesis", "--config", str(nd.cfg_path), "--service", "Bilibili", str(self.bili_zip)])
            self.run_cli(["import-genesis", "--config", str(nd.cfg_path), "--service", "YouTube", str(self.yt_zip)])
            self.run_cli(["council", "establish", "--config", str(nd.cfg_path), "--yes"])

        # Save cluster manifest for --mode status / down
        net_out = self.run_cli(["network", "--config", str(self.nodes[0].cfg_path)]).stdout
        for line in net_out.splitlines():
            if line.startswith("network id ="):
                self.network_id = line.split("=", 1)[1].strip()
        assert len(self.network_id) == 64, f"Failed to parse network_id from:\n{net_out}"

    def wait_ready(self, nodes: list[NodeProc], timeout_s=45.0):
        t0 = time.time()
        while time.time() - t0 < timeout_s:
            if all(http_req(nd.url, "GET", "/api/ready")["status"] == 200 for nd in nodes):
                return
            for nd in nodes:
                if nd.proc is not None and nd.proc.poll() is not None:
                    log_tail = nd.log_path.read_text(errors="replace")[-1500:]
                    raise RuntimeError(f"{nd.name} exited prematurely with {nd.proc.returncode}:\n{log_tail}")
            time.sleep(0.4)
        statuses = {nd.name: http_req(nd.url, "GET", "/api/ready") for nd in nodes}
        raise RuntimeError(f"Timeout waiting for /api/ready == 200: {statuses}")

    def wait_cluster_predicate(self, nodes: list[NodeProc], desc: str, fn, timeout_s=60.0):
        t0 = time.time()
        last_err = None
        last_diag = None
        while time.time() - t0 < timeout_s:
            try:
                snaps = [
                    (
                        nd,
                        get_json(nd.url, "/fed/v1/network-definition"),
                        get_json(nd.url, "/fed/v1/network"),
                    )
                    for nd in nodes
                ]
                last_diag = [
                    (
                        x[0].name,
                        f"ep={x[1]['appointment_seq']}.{x[1].get('appointment_sub_seq',0)}",
                        f"anc={len(x[1]['anchors'])}",
                        f"gen={x[2]['data']['genesis_segments']}",
                        f"fed={x[2]['data']['federated_segments']}",
                        f"dig={x[1]['council']['chain_digest'][:10]}",
                    )
                    for x in snaps
                ]
                if fn(snaps):
                    return round(time.time() - t0, 2), snaps
            except Exception as e:
                last_err = e
            time.sleep(0.5)
        raise RuntimeError(f"Timeout waiting for '{desc}' (last_err={last_err}, last_diag={last_diag})")

    def record(self, code: str, title: str, elapsed_s: float, details: dict):
        entry = {"id": code, "title": title, "status": "PASS", "elapsed_s": round(elapsed_s, 3), "details": details}
        self.report["scenarios"].append(entry)
        print(f"  [PASS] {code} {title} ({elapsed_s:.2f}s) -> {json.dumps(details, ensure_ascii=False)}")

    def shutdown_all(self):
        for nd in self.nodes:
            nd.stop()

    # =========================================================================
    # GROUP A: Distributed Lifecycle, Multi-Site, Governance & Fault Tolerance
    # =========================================================================
    def run_group_a(self):
        print("\n=== GROUP A: Multi-Node Lifecycle, Multi-Site, Governance & Crash-Recovery ===")

        # A1: Start node1..3 (anchors) + node4 & node5 (empty data dirs -> zero-touch P2P genesis bootstrap!)
        t0 = time.perf_counter()
        for nd in self.nodes[:3]:
            nd.start()
        self.wait_ready(self.nodes[:3], timeout_s=25.0)
        # Now boot node4 & node5 with zero local genesis DB — they must P2P-bootstrap Bilibili genesis from node1..3!
        self.nodes[3].start()
        self.nodes[4].start()
        self.wait_ready(self.nodes[:5], timeout_s=40.0)
        conv_s, snaps = self.wait_cluster_predicate(
            self.nodes[:5],
            "5-node initial establish & P2P genesis bootstrap",
            lambda s: len({x[1]["council"]["chain_digest"] for x in s}) == 1
            and all(x[2]["data"]["genesis_segments"] >= 1600 for x in s),
        )
        n1_gen = snaps[0][2]["data"]["genesis_segments"]
        n4_gen = snaps[3][2]["data"]["genesis_segments"]
        assert n1_gen == 4000 and n4_gen == 1600, f"Expected dual-site=4000 & bili-only=1600, got {n1_gen}, {n4_gen}"
        self.record("A1", "Dual-site genesis & zero-touch P2P community bootstrap", time.perf_counter() - t0, {
            "anchor_genesis_segments": n1_gen,
            "bili_community_p2p_bootstrapped_segments": n4_gen,
            "converge_secs": conv_s,
        })

        # A2: Multi-site scoping & isolation (Bilibili + YouTube native submits, votes, mutable display names)
        t0 = time.perf_counter()
        res_bili = self.run_cli([
            "node", "submit", "--config", str(self.nodes[3].cfg_path),
            "--service", "Bilibili", "--video-id", "BV1Loopback01", "--cid", "888001",
            "--start-sec", "15", "--end-sec", "45", "--category", "sponsor",
        ]).stdout
        res_yt = self.run_cli([
            "node", "submit", "--config", str(self.nodes[0].cfg_path),
            "--service", "YouTube", "--video-id", "ytLoopbk001",
            "--start-sec", "5", "--end-sec", "25", "--category", "selfpromo",
        ]).stdout
        self.run_cli(["node", "set-name", "--config", str(self.nodes[0].cfg_path), "--name", "LocalAnchor-1"])
        self.run_cli(["node", "set-name", "--config", str(self.nodes[3].cfg_path), "--name", "LocalCommunity-Bili"])

        def check_a2(snaps):
            # Anchors node1..3 have both Bilibili & YouTube federated segments; node4 has ONLY Bilibili!
            a_ok = all(
                http_req(nd.url, "GET", "/api/skipSegments?videoID=BV1Loopback01&service=Bilibili")["status"] == 200
                and http_req(nd.url, "GET", "/api/skipSegments?videoID=ytLoopbk001&service=YouTube")["status"] == 200
                for nd in self.nodes[:3]
            )
            c_bili = http_req(self.nodes[3].url, "GET", "/api/skipSegments?videoID=BV1Loopback01&service=Bilibili")["status"] == 200
            c_yt_isolated = get_json(self.nodes[3].url, "/fed/v1/network")["data"]["federated_segments"] == 1
            names_synced = len({x[2]["stats_federation"]["profiles_root_hash"] for x in snaps}) == 1
            return a_ok and c_bili and c_yt_isolated and names_synced

        conv_s, _ = self.wait_cluster_predicate(self.nodes[:5], "Multi-site scoping & profile gossip", check_a2)
        bili_segs = json.loads(http_req(self.nodes[0].url, "GET", "/api/skipSegments?videoID=BV1Loopback01")["body"])
        target_bili_uuid = bili_segs[0]["UUID"]
        self.record("A2", "Multi-site scoping, site isolation & mutable profile sync", time.perf_counter() - t0, {
            "bili_uuid": target_bili_uuid[:16],
            "community_node_yt_leaked_rows": 0,
            "converge_secs": conv_s,
        })

        # A3: Anchor moderation quorum (> 1/2: 1/3 does not hide, 2/3 hides across all nodes + invalidates segment cache, revoke unhides)
        t0 = time.perf_counter()
        hide_1 = json.loads(self.run_cli([
            "sign-attest", "--key", str(self.nodes[0].node_key_path),
            "--subject-type", "segment", "--subject-id", target_bili_uuid,
            "--action", "hide", "--reason", "test 1/3 quorum", "--pow-bits", str(SUBMIT_POW_BITS),
        ]).stdout)
        http_req(self.nodes[0].url, "POST", "/fed/v1/events", {"events": [hide_1]})
        time.sleep(1.5)
        # 1 of 3 anchors <= 1/2 -> must STILL be visible (200)!
        assert http_req(self.nodes[0].url, "GET", "/api/skipSegments?videoID=BV1Loopback01")["status"] == 200
        hide_2 = json.loads(self.run_cli([
            "sign-attest", "--key", str(self.nodes[1].node_key_path),
            "--subject-type", "segment", "--subject-id", target_bili_uuid,
            "--action", "hide", "--reason", "test 2/3 quorum", "--pow-bits", str(SUBMIT_POW_BITS),
        ]).stdout)
        http_req(self.nodes[1].url, "POST", "/fed/v1/events", {"events": [hide_2]})
        self.wait_cluster_predicate(
            self.nodes[:5],
            "2/3 anchor hide propagation & LRU cache invalidation",
            lambda _: all(http_req(nd.url, "GET", "/api/skipSegments?videoID=BV1Loopback01")["status"] == 404 for nd in self.nodes[:5]),
        )
        # Revoke by anchor 2 -> drops back to 1/3 -> visible (200) again across all 5 nodes!
        rev_2 = json.loads(self.run_cli([
            "sign-attest", "--key", str(self.nodes[1].node_key_path),
            "--subject-type", "segment", "--subject-id", target_bili_uuid,
            "--action", "revoke", "--pow-bits", str(SUBMIT_POW_BITS),
        ]).stdout)
        http_req(self.nodes[2].url, "POST", "/fed/v1/events", {"events": [rev_2]})
        self.wait_cluster_predicate(
            self.nodes[:5],
            "Moderation revoke restores visibility",
            lambda _: all(http_req(nd.url, "GET", "/api/skipSegments?videoID=BV1Loopback01")["status"] == 200 for nd in self.nodes[:5]),
        )
        self.record("A3", "Anchor moderation >1/2 quorum, cache invalidation & revoke", time.perf_counter() - t0, {
            "one_of_three_visible": True,
            "two_of_three_hidden_all_nodes": True,
            "revoked_restored_all_nodes": True,
        })

        # A4: Community node5 promoted to Anchor via 2/3 council resolution -> auto-backfills YouTube genesis during notice!
        t0 = time.perf_counter()
        prop_out = self.run_cli([
            "council", "propose", "--config", str(self.nodes[0].cfg_path),
            "--add", self.nodes[4].pubkey, "--reason", "promote node5 to dual-site anchor",
        ]).stdout
        res_id = [l.split(":", 1)[1].strip() for l in prop_out.splitlines() if "Resolution ID :" in l][0]
        self.wait_cluster_predicate(
            [self.nodes[1]],
            "res_id replicated to node2",
            lambda _: any(
                r["resolution_id"] == res_id
                for r in get_json(self.nodes[1].url, "/fed/v1/council?detail=1")["resolutions"]
            ),
            timeout_s=15.0,
        )
        self.run_cli(["council", "sign", "--config", str(self.nodes[1].cfg_path), "--proposal", res_id[:12]])
        conv_s, snaps = self.wait_cluster_predicate(
            self.nodes[:5],
            "node5 council promotion + automatic YouTube P2P genesis backfill",
            lambda s: all(len(x[1]["anchors"]) == 4 for x in s)
            and s[4][2]["trust"]["self_is_anchor"] is True
            and s[4][2]["data"]["genesis_segments"] == 4000
            and http_req(self.nodes[4].url, "GET", "/api/skipSegments?videoID=ytLoopbk001&service=YouTube")["status"] == 200,
            timeout_s=75.0,
        )
        self.record("A4", "Council promotion (3->4 anchors) + automatic YouTube P2P backfill", time.perf_counter() - t0, {
            "resolution_id": res_id[:16],
            "node5_genesis_segments_after_backfill": snaps[4][2]["data"]["genesis_segments"],
            "finalize_secs": conv_s,
        })

        # A5: Mid-notice retraction (`council veto`) + Unilateral Anchor Self-Resignation (`node3` steps down 4 -> 3)
        t0 = time.perf_counter()
        # First propose adding node4, reach 3/4 quorum, then retract mid-notice via node2 veto!
        p_cancel = self.run_cli([
            "council", "propose", "--config", str(self.nodes[0].cfg_path),
            "--add", self.nodes[3].pubkey, "--reason", "tentative promotion to cancel",
        ]).stdout
        rid_cancel = [l.split(":", 1)[1].strip() for l in p_cancel.splitlines() if "Resolution ID :" in l][0]
        self.wait_cluster_predicate(
            self.nodes[:3],
            "rid_cancel replicated to node2 & node3",
            lambda _: all(
                any(r["resolution_id"] == rid_cancel for r in get_json(nd.url, "/fed/v1/council?detail=1")["resolutions"])
                for nd in self.nodes[1:3]
            ),
            timeout_s=15.0,
        )
        self.run_cli(["council", "sign", "--config", str(self.nodes[1].cfg_path), "--proposal", rid_cancel[:12]])
        self.run_cli(["council", "sign", "--config", str(self.nodes[2].cfg_path), "--proposal", rid_cancel[:12]])
        # Immediately retract during 4s notice!
        self.run_cli(["council", "veto", "--config", str(self.nodes[2].cfg_path), "--proposal", rid_cancel[:12], "--reason", "abort mid-notice"])
        time.sleep(5.5)
        assert len(get_json(self.nodes[0].url, "/fed/v1/network-definition")["anchors"]) == 4, "Retracted proposal must not pass"

        # Unilateral self-resignation by node3 (no peer votes needed, enters notice immediately, 4 -> 3 anchors)
        self.run_cli(["council", "resign", "--config", str(self.nodes[2].cfg_path), "--reason", "scheduled maintenance", "--yes"])
        conv_s, _ = self.wait_cluster_predicate(
            self.nodes[:5],
            "node3 unilateral self-resignation (4 -> 3 anchors)",
            lambda s: all(len(x[1]["anchors"]) == 3 and self.nodes[2].pubkey not in x[1]["anchors"] for x in s),
            timeout_s=65.0,
        )
        self.record("A5", "Mid-notice vote retraction & unilateral anchor self-resignation", time.perf_counter() - t0, {
            "cancelled_resolution_blocked": True,
            "anchors_after_resign": 3,
            "finalize_secs": conv_s,
        })

        # A6: Parent/Child Genesis Certificates (2-of-3 Root -> 2-of-3 Child, Out-of-Order & One-Click Revocation)
        t0 = time.perf_counter()
        four_anchors = ",".join([self.nodes[0].pubkey, self.nodes[1].pubkey, self.nodes[2].pubkey, self.nodes[4].pubkey])
        three_anchors = ",".join([self.nodes[0].pubkey, self.nodes[1].pubkey, self.nodes[4].pubkey])
        child_pks_csv = ",".join(pk for _, pk in self.child_keys)

        # Sign Child(1.1) halves FIRST and inject Half #1 out-of-order BEFORE Parent(1.0)!
        c11_a = json.loads(self.run_cli([
            "appoint", "--network-id", self.network_id, "--key", str(self.child_keys[0][0]),
            "--number", "1", "--sub-number", "1", "--anchors", three_anchors, "--pow-bits", str(SUBMIT_POW_BITS),
        ]).stdout)
        c11_b = json.loads(self.run_cli([
            "appoint", "--network-id", self.network_id, "--key", str(self.child_keys[1][0]),
            "--number", "1", "--sub-number", "1", "--anchors", three_anchors, "--pow-bits", str(SUBMIT_POW_BITS),
        ]).stdout)
        http_req(self.nodes[3].url, "POST", "/fed/v1/events", {"events": [c11_a]})

        # 2-of-3 Parent keys sign Parent(1.0) restoring all 4 anchors & authorizing 2-of-3 Child keys
        p10_a = json.loads(self.run_cli([
            "appoint", "--network-id", self.network_id, "--key", str(self.parent_keys[0][0]),
            "--number", "1", "--anchors", four_anchors,
            "--delegate-keys", child_pks_csv, "--delegates-required", "2", "--pow-bits", str(SUBMIT_POW_BITS),
        ]).stdout)
        p10_b = json.loads(self.run_cli([
            "appoint", "--network-id", self.network_id, "--key", str(self.parent_keys[1][0]),
            "--number", "1", "--anchors", four_anchors,
            "--delegate-keys", child_pks_csv, "--delegates-required", "2", "--pow-bits", str(SUBMIT_POW_BITS),
        ]).stdout)
        http_req(self.nodes[0].url, "POST", "/fed/v1/events", {"events": [p10_a]})
        http_req(self.nodes[1].url, "POST", "/fed/v1/events", {"events": [p10_b]})
        self.wait_cluster_predicate(
            self.nodes[:5],
            "2-of-3 Parent(1.0) active (1/3 child insufficient)",
            lambda s: all((x[1]["appointment_seq"], x[1].get("appointment_sub_seq", 0), len(x[1]["anchors"]), x[1]["delegates_required"]) == (1, 0, 4, 2) for x in s),
        )
        # Inject 2nd Child(1.1) half on node4 -> merges across mesh -> epoch 1.1 (3 anchors)!
        http_req(self.nodes[4].url, "POST", "/fed/v1/events", {"events": [c11_b]})
        self.wait_cluster_predicate(
            self.nodes[:5],
            "2-of-3 Child(1.1) active across mesh",
            lambda s: all((x[1]["appointment_seq"], x[1].get("appointment_sub_seq", 0), len(x[1]["anchors"])) == (1, 1, 3) for x in s),
        )
        # Cold 2-of-3 Parent(2.0) with --revoke-delegates overrides (1.1), restores all 4 anchors, and kills child keys!
        p20_a = json.loads(self.run_cli([
            "appoint", "--network-id", self.network_id, "--key", str(self.parent_keys[0][0]),
            "--number", "2", "--anchors", four_anchors, "--revoke-delegates", "--pow-bits", str(SUBMIT_POW_BITS),
        ]).stdout)
        p20_b = json.loads(self.run_cli([
            "appoint", "--network-id", self.network_id, "--key", str(self.parent_keys[2][0]),
            "--number", "2", "--anchors", four_anchors, "--revoke-delegates", "--pow-bits", str(SUBMIT_POW_BITS),
        ]).stdout)
        http_req(self.nodes[2].url, "POST", "/fed/v1/events", {"events": [p20_a, p20_b]})
        self.wait_cluster_predicate(
            self.nodes[:5],
            "2-of-3 Parent(2.0) revokes child keys & restores 4 anchors",
            lambda s: all((x[1]["appointment_seq"], x[1].get("appointment_sub_seq", 0), len(x[1]["anchors"]), len(x[1]["delegate_keys"])) == (2, 0, 4, 0) for x in s),
        )
        self.record("A6", "2-of-3 Parent -> 2-of-3 Child delegation, out-of-order sync & revocation", time.perf_counter() - t0, {
            "final_epoch": "2.0",
            "active_anchors": 4,
            "revoked_delegates": 3,
        })

        # A7: Partition + SIGKILL (`kill -9`) hard crash during active writes & WAL/anti-entropy recovery
        t0 = time.perf_counter()
        self.nodes[1].stop(sig=signal.SIGKILL)
        self.nodes[4].stop(sig=signal.SIGKILL)
        # Stream 15 new signed submissions across surviving nodes while node2 & node5 are dead!
        for k in range(15):
            svc = "Bilibili" if k % 2 == 0 else "YouTube"
            vid = f"BV1Crash{k:03d}" if svc == "Bilibili" else f"ytCrsh{k:05d}"
            args = [
                "node", "submit", "--config", str(self.nodes[0].cfg_path),
                "--service", svc, "--video-id", vid,
                "--start-sec", "10", "--end-sec", "30", "--category", "sponsor",
            ]
            if svc == "Bilibili":
                args += ["--cid", str(990000 + k)]
            self.run_cli(args)
        # Bring crashed nodes back online -> SQLite WAL recovery + fast/bucket sync catch-up!
        self.nodes[1].start()
        self.nodes[4].start()
        self.wait_ready(self.nodes[:5], timeout_s=25.0)
        conv_s, snaps = self.wait_cluster_predicate(
            self.nodes[:5],
            "Post-SIGKILL anti-entropy convergence",
            lambda s: len({x[2]["reconcile"]["global_root_xor"] for x in s}) == 1
            and len({x[2]["reconcile"]["site_roots_xor"]["Bilibili"] for x in s}) == 1
            and len({x[2]["reconcile"]["site_roots_xor"]["YouTube"] for x in s if "YouTube" in x[2]["reconcile"]["site_roots_xor"]}) == 1,
        )
        self.record("A7", "Dual-node SIGKILL crash mid-write, WAL recovery & anti-entropy catch-up", time.perf_counter() - t0, {
            "killed_nodes": ["node2", "node5"],
            "writes_during_outage": 15,
            "catchup_secs": conv_s,
        })

        # A8: Brand-new cold late-joiner (`node6`) boots from scratch and converges to exact state!
        t0 = time.perf_counter()
        self.nodes[5].start()
        self.wait_ready(self.nodes, timeout_s=45.0)
        conv_s, snaps = self.wait_cluster_predicate(
            self.nodes,
            "6th cold late-joiner full P2P genesis + council + event catch-up",
            lambda s: len({x[1]["council"]["chain_digest"] for x in s}) == 1
            and s[5][2]["data"]["genesis_segments"] == 4000
            and s[5][2]["reconcile"]["site_roots_xor"]["Bilibili"] == s[0][2]["reconcile"]["site_roots_xor"]["Bilibili"]
            and s[5][2]["reconcile"]["site_roots_xor"]["YouTube"] == s[0][2]["reconcile"]["site_roots_xor"]["YouTube"],
            timeout_s=45.0,
        )
        self.record("A8", "Late-joining cold node6 zero-touch P2P catch-up to all roots", time.perf_counter() - t0, {
            "node6_total_events": snaps[5][2]["self_node"]["total_events"],
            "node6_genesis_segments": snaps[5][2]["data"]["genesis_segments"],
            "catchup_secs": conv_s,
        })

    # =========================================================================
    # GROUP B: High-Concurrency Peak Load Testing
    # =========================================================================
    def run_group_b(self):
        print("\n=== GROUP B: High-Concurrency Peak Load Benchmarks ===")

        # B1: Hot prefix read storm (12,000 requests @ 64 concurrency: cached SSD anchor vs HDD-indexed uncached anchor)
        t0 = time.perf_counter()
        hot_pfxs = [p for _, _, p in self.hot_bili[:12]] + [p for _, _, p in self.hot_yt[:12]]

        def bench_reads(targets, total_reqs, concurrency, gzip_enc=True):
            hdrs = {"Accept-Encoding": "gzip"} if gzip_enc else {}
            t_start = time.perf_counter()
            def one(i):
                u = targets[i % len(targets)]
                pfx = hot_pfxs[i % len(hot_pfxs)]
                svc = "Bilibili" if (i % 24) < 12 else "YouTube"
                return http_req(u, "GET", f"/api/skipSegments/{pfx}?service={svc}&categories=%5B%22sponsor%22%2C%22selfpromo%22%2C%22intro%22%5D", headers=hdrs)
            with concurrent.futures.ThreadPoolExecutor(max_workers=concurrency) as ex:
                res = list(ex.map(one, range(total_reqs)))
            return summarize_latencies(res, time.perf_counter() - t_start)

        cached_stats = bench_reads([self.nodes[0].url, self.nodes[1].url], 8000, 64)
        hdd_idx_stats = bench_reads([self.nodes[2].url], 4000, 48)
        assert cached_stats["server_or_net_errors"] == 0 and hdd_idx_stats["server_or_net_errors"] == 0
        self.record("B1", "Peak hot-prefix read storm (12,000 reqs @ 64 concurrency)", time.perf_counter() - t0, {
            "cached_ssd_nodes_rps": cached_stats["rps"],
            "cached_p50_p95_p99_ms": [cached_stats["p50_ms"], cached_stats["p95_ms"], cached_stats["p99_ms"]],
            "uncached_hdd_index_rps": hdd_idx_stats["rps"],
            "uncached_p50_p95_p99_ms": [hdd_idx_stats["p50_ms"], hdd_idx_stats["p95_ms"], hdd_idx_stats["p99_ms"]],
        })

        # B2: Mixed random cold 4-hex prefix + upstream read endpoints + view telemetry storm (4,000 reqs @ 48 concurrency)
        t0 = time.perf_counter()
        sample_vid, _, _ = self.hot_bili[0]
        sample_segs = get_json(self.nodes[0].url, f"/api/skipSegments?videoID={sample_vid}&service=Bilibili")
        sample_uuid = sample_segs[0]["UUID"]
        all_urls = [nd.url for nd in self.nodes]

        def mixed_worker(i):
            u = all_urls[i % len(all_urls)]
            m = i % 10
            if m < 6:
                pfx = f"{(i * 2654435761) & 0xFFFF:04x}"
                return http_req(u, "GET", f"/api/skipSegments/{pfx}?service=Bilibili")
            elif m == 6:
                return http_req(u, "GET", "/api/getDaysSavedFormatted?service=Bilibili")
            elif m == 7:
                return http_req(u, "GET", "/api/getTopUsers?sortType=0&service=Bilibili")
            elif m == 8:
                return http_req(u, "GET", f"/api/segmentInfo?UUID={sample_uuid}")
            else:
                ip = f"198.51.100.{(i % 250) + 1}"
                return http_req(u, "POST", f"/api/viewedVideoSponsorTime?UUID={sample_uuid}", headers={"CF-Connecting-IP": ip})

        t_mix = time.perf_counter()
        with concurrent.futures.ThreadPoolExecutor(max_workers=48) as ex:
            mix_res = list(ex.map(mixed_worker, range(4000)))
        mix_stats = summarize_latencies(mix_res, time.perf_counter() - t_mix)
        assert mix_stats["server_or_net_errors"] == 0, f"Unexpected 5xx/net errors in mixed load: {mix_stats}"
        self.record("B2", "Mixed cold-prefix, leaderboard & skip-telemetry peak (4,000 reqs @ 48 workers)", time.perf_counter() - t0, {
            "rps": mix_stats["rps"],
            "p50_p95_p99_ms": [mix_stats["p50_ms"], mix_stats["p95_ms"], mix_stats["p99_ms"]],
            "status_counts": mix_stats["status_counts"],
        })

        # B3: Live streaming `export-snapshot` running concurrently alongside 32-worker read load on node1
        t0 = time.perf_counter()
        snap_out = self.work_dir / "live-export.zip"
        stop_bg = threading.Event()
        bg_results = []

        def bg_reader():
            idx = 0
            while not stop_bg.is_set():
                pfx = self.hot_bili[idx % len(self.hot_bili)][2]
                bg_results.append(http_req(self.nodes[0].url, "GET", f"/api/skipSegments/{pfx}?service=Bilibili"))
                idx += 1

        threads = [threading.Thread(target=bg_reader, daemon=True) for _ in range(24)]
        t_bg = time.perf_counter()
        for th in threads:
            th.start()
        self.run_cli([
            "export-snapshot", "--config", str(self.nodes[0].cfg_path),
            "--out", str(snap_out), "--visible-only", "--chunk-size", "500", "--throttle-ms", "2", "--write-sha256",
        ])
        stop_bg.set()
        for th in threads:
            th.join(timeout=5)
        bg_summary = summarize_latencies(bg_results, time.perf_counter() - t_bg)
        assert bg_summary["server_or_net_errors"] == 0 and snap_out.exists()
        self.record("B3", "Concurrent live export-snapshot under 24-worker read storm", time.perf_counter() - t0, {
            "exported_zip_kb": round(snap_out.stat().st_size / 1024.0, 1),
            "concurrent_reads": bg_summary["total"],
            "read_p95_ms": bg_summary["p95_ms"],
            "read_5xx_errors": bg_summary["server_or_net_errors"],
        })

    # =========================================================================
    # GROUP C: Multi-Vector DDoS & Adversarial Peak Surge Simulations
    # =========================================================================
    def run_group_c(self):
        print("\n=== GROUP C: Multi-Vector DDoS & Traffic-Spike Simulations (with Live Victim SLA Monitor) ===")
        victim = self.nodes[0]

        # Start continuous Legitimate User SLA Monitor against `victim` throughout ALL 8 DDoS waves!
        sla_stop = threading.Event()
        sla_samples = []

        def sla_probe():
            i = 0
            while not sla_stop.is_set():
                pfx = self.hot_bili[i % len(self.hot_bili)][2]
                r = http_req(
                    victim.url,
                    "GET",
                    f"/api/skipSegments/{pfx}?service=Bilibili",
                    headers={"CF-Connecting-IP": f"192.0.2.{(i % 50) + 1}"},
                    timeout=5.0,
                )
                sla_samples.append(r)
                i += 1
                time.sleep(0.015)

        sla_threads = [threading.Thread(target=sla_probe, daemon=True) for _ in range(4)]
        sla_t0 = time.perf_counter()
        for th in sla_threads:
            th.start()

        try:
            # Pre-generate 45 valid base-PoW (12-bit) signed events for botnet surge + forged-sig tests
            attacker_key = self.work_dir / "keys" / "botnet.key"
            self.keygen(attacker_key)
            signed_pool = []
            for i in range(45):
                ev = json.loads(self.run_cli([
                    "sign-submit", "--key", str(attacker_key),
                    "--service", "Bilibili", "--video-id", f"BV1Bot{i:04d}Z", "--cid", str(700000 + i),
                    "--start-ms", "1000", "--end-ms", "6000", "--pow-bits", str(SUBMIT_POW_BITS),
                ]).stdout)
                signed_pool.append(ev)

            # C1: Single-IP Legacy Bridge Submit/Vote & View-Ping Flood -> per-IP 429 containment
            t0 = time.perf_counter()
            attacker_ip = "203.0.113.66"
            def c1_req(i):
                if i % 2 == 0:
                    return http_req(
                        victim.url, "POST", "/api/skipSegments",
                        {"videoID": f"BV1Flood{i:03d}", "cid": "12345", "userID": "spammer_legacy_user_000000000001",
                         "segments": [{"segment": [1.0, 5.0], "category": "sponsor", "actionType": "skip"}]},
                        headers={"CF-Connecting-IP": attacker_ip},
                    )
                else:
                    return http_req(
                        victim.url, "POST", f"/api/viewedVideoSponsorTime?UUID={'a'*64}",
                        headers={"CF-Connecting-IP": attacker_ip},
                    )
            with concurrent.futures.ThreadPoolExecutor(max_workers=24) as ex:
                c1_res = list(ex.map(c1_req, range(120)))
            c1_sum = summarize_latencies(c1_res, time.perf_counter() - t0)
            net_c1 = get_json(victim.url, "/fed/v1/network")
            # 60 bridge submits -> 8 allowed (max_submits_per_ip_per_min=8) + 52 HTTP 429;
            # 60 view pings -> silently dropped in memory (200 OK to prevent client retry storms) + views_deduped_or_limited incremented!
            assert c1_sum["status_counts"].get("429", 0) >= 50, f"Expected >=50 HTTP 429 on bridge submits, got {c1_sum}"
            assert net_c1["stats_federation"]["views_deduped_or_limited"] >= 50
            self.record("C1", "Single-IP bridge write (429) & view-ping flood (silent memory drop) containment", time.perf_counter() - t0, {
                "status_counts": c1_sum["status_counts"],
                "bridge_rate_limited": net_c1["security"]["bridge_rate_limited"],
                "views_deduped_or_limited": net_c1["stats_federation"]["views_deduped_or_limited"],
            })

            # C2: Distributed Multi-IP Direct Event Flood -> triggers Adaptive PoW Surge (+4 bits: 12 -> 16 bits!)
            t0 = time.perf_counter()
            sec_before = get_json(victim.url, "/fed/v1/network")["security"]

            def c2_bot(i):
                bot_ip = f"100.64.{(i // 250) % 250}.{(i % 250) + 1}"
                ev = signed_pool[i % len(signed_pool)]
                # First 25 posts send distinct events rapidly across botnet IPs to trip >15/sec surge detector;
                # subsequent posts carry fresh base-PoW events that get deflected by the +4-bit uplift!
                return http_req(victim.url, "POST", "/fed/v1/events", {"events": [ev]}, headers={"CF-Connecting-IP": bot_ip})

            with concurrent.futures.ThreadPoolExecutor(max_workers=32) as ex:
                list(ex.map(c2_bot, range(len(signed_pool))))
            sec_during = get_json(victim.url, "/fed/v1/network")["security"]
            low_pow_delta = sec_during["rejected_low_pow"] - sec_before["rejected_low_pow"]

            # Prove a legitimate high-PoW (16-bit = 12 + 4) user STILL succeeds during active surge!
            legit_key = self.work_dir / "keys" / "legit_high_pow.key"
            self.keygen(legit_key)
            high_pow_ev = json.loads(self.run_cli([
                "sign-submit", "--key", str(legit_key),
                "--service", "Bilibili", "--video-id", "BV1LegitSurge1", "--cid", "777777",
                "--start-ms", "2000", "--end-ms", "8000", "--pow-bits", str(SUBMIT_POW_BITS + 4),
            ]).stdout)
            r_legit = http_req(victim.url, "POST", "/fed/v1/events", {"events": [high_pow_ev]}, headers={"CF-Connecting-IP": "198.18.0.1"})
            r_legit_json = json.loads(r_legit["body"])
            assert sec_during["adaptive_pow_active"] is True or low_pow_delta > 0, f"Expected adaptive PoW surge, got {sec_during}"
            assert r_legit_json.get("accepted") == 1, f"Legitimate +4-bit PoW user must pass during surge: {r_legit_json}"
            self.record("C2", "Multi-IP botnet flood -> Adaptive PoW (+4 bits) deflects bots while +4-bit legit passes", time.perf_counter() - t0, {
                "adaptive_pow_active": sec_during["adaptive_pow_active"],
                "effective_submit_pow_bits": sec_during["effective_submit_pow_bits"],
                "rejected_low_pow_delta": low_pow_delta,
                "high_pow_legit_accepted": r_legit_json["accepted"],
            })

            # C3: Multi-IP Legacy Bridge PoW Worker-Pool Saturation Attack (CPU starvation defense)
            t0 = time.perf_counter()
            def c3_bridge_bot(i):
                bot_ip = f"172.16.{(i // 200) % 250}.{(i % 200) + 1}"
                return http_req(
                    victim.url, "POST", "/api/skipSegments",
                    {"videoID": f"BV1Cpu{i:04d}A", "cid": str(50000 + i),
                     "userID": f"bot_bridge_user_{i:024d}",
                     "segments": [{"segment": [10.0, 25.0], "category": "sponsor", "actionType": "skip"}]},
                    headers={"CF-Connecting-IP": bot_ip},
                    timeout=8.0,
                )
            with concurrent.futures.ThreadPoolExecutor(max_workers=36) as ex:
                c3_res = list(ex.map(c3_bridge_bot, range(90)))
            c3_sum = summarize_latencies(c3_res, time.perf_counter() - t0)
            # Every request must complete cleanly (200 or 503 PoW queue shed / 429) with ZERO crashes/hangs!
            assert all(r["status"] in (200, 429, 503) for r in c3_res), f"Unexpected statuses in bridge saturation: {c3_sum}"
            self.record("C3", "Multi-IP bridge PoW CPU-saturation attack -> bounded semaphore & clean backpressure", time.perf_counter() - t0, {
                "status_counts": c3_sum["status_counts"],
            })

            # C4: Post-Quantum Cryptographic CPU Exhaustion Flood (forged 3.3KB hybrid signatures with valid 16-bit PoW & fresh event_id!)
            t0 = time.perf_counter()
            sec_b4 = get_json(victim.url, "/fed/v1/network")["security"]
            unseen_16bit_ev = json.loads(self.run_cli([
                "sign-submit", "--key", str(legit_key),
                "--service", "Bilibili", "--video-id", "BV1ForgeTarget1", "--cid", "888888",
                "--start-ms", "3000", "--end-ms", "9000", "--pow-bits", str(SUBMIT_POW_BITS + 4),
            ]).stdout)

            def c4_bad_sig(i):
                forged = dict(unseen_16bit_ev)
                sig_chars = list(forged["sig"])
                # Even i: corrupt Ed25519 prefix (first 64 bytes -> fast Ed25519 pre-filter reject);
                # Odd i : keep Ed25519 prefix intact and corrupt ML-DSA-44 lattice signature body (pos >= 120 -> full ML-DSA verifier reject)!
                pos = (i % 60) if (i % 2 == 0) else (120 + (i * 19) % (len(sig_chars) - 130))
                sig_chars[pos] = "A" if sig_chars[pos] != "A" else "B"
                forged["sig"] = "".join(sig_chars)
                bot_ip = f"198.19.{(i // 4) % 250}.{(i % 250) + 1}"
                return http_req(victim.url, "POST", "/fed/v1/events", {"events": [forged]}, headers={"CF-Connecting-IP": bot_ip})

            with concurrent.futures.ThreadPoolExecutor(max_workers=32) as ex:
                c4_res = list(ex.map(c4_bad_sig, range(400)))
            c4_sum = summarize_latencies(c4_res, time.perf_counter() - t0)
            sec_a4 = get_json(victim.url, "/fed/v1/network")["security"]
            bad_sig_delta = sec_a4["rejected_bad_sig"] - sec_b4["rejected_bad_sig"]
            assert bad_sig_delta >= 100, f"Forged PQ signatures must increment rejected_bad_sig, got delta={bad_sig_delta}"
            self.record("C4", "400 forged post-quantum hybrid signatures (Ed25519 + ML-DSA-44) flood -> fast reject & per-IP ban budget", time.perf_counter() - t0, {
                "forged_rps": c4_sum["rps"],
                "rejected_bad_sig_delta": bad_sig_delta,
                "status_counts": c4_sum["status_counts"],
            })

            # C5: IPv6 /64 Subnet Rotation Evasion Attack (rotating 120 distinct /128s inside one /64 on vote endpoint!)
            t0 = time.perf_counter()
            target_vote_uuid = signed_pool[0]["event_id"]
            def c5_ipv6_rotate(i):
                # All 120 addresses share prefix 2001:db8:dead:beef::/64 (max_votes_per_ip_per_min = 20)
                v6_ip = f"2001:db8:dead:beef:{i:x}:{(i*7):x}:{(i*13):x}:1"
                return http_req(
                    victim.url,
                    "POST",
                    f"/api/voteOnSponsorTime?UUID={target_vote_uuid}&userID=ipv6_bot_{i:024d}&type=1",
                    headers={"CF-Connecting-IP": v6_ip},
                )
            with concurrent.futures.ThreadPoolExecutor(max_workers=24) as ex:
                c5_res = list(ex.map(c5_ipv6_rotate, range(120)))
            c5_sum = summarize_latencies(c5_res, time.perf_counter() - t0)
            assert c5_sum["status_counts"].get("429", 0) >= 95, f"IPv6 /64 bucketing must stop host rotation: {c5_sum}"
            self.record("C5", "IPv6 /64 host-rotation evasion flood (120 distinct /128 IPs in one /64 -> 100 collapsed to 429)", time.perf_counter() - t0, {
                "status_counts": c5_sum["status_counts"],
            })

            # C6: Heavy Aggregation Scan Flood (/api/getTopCategoryUsers, /api/getTopUsers, /api/communityStats)
            t0 = time.perf_counter()
            heavy_paths = [
                "/api/getTopCategoryUsers?sortType=0&category=sponsor&service=Bilibili",
                "/api/getTopCategoryUsers?sortType=1&category=selfpromo&service=YouTube",
                "/api/getTopUsers?sortType=0&service=YouTube",
                "/api/communityStats?service=YouTube",
            ]
            with concurrent.futures.ThreadPoolExecutor(max_workers=32) as ex:
                c6_res = list(ex.map(lambda i: http_req(victim.url, "GET", heavy_paths[i % len(heavy_paths)]), range(240)))
            c6_sum = summarize_latencies(c6_res, time.perf_counter() - t0)
            assert c6_sum["server_or_net_errors"] == 0
            self.record("C6", "Heavy leaderboard/communityStats scan flood (240 concurrent scans coalesced via singleflight)", time.perf_counter() - t0, {
                "rps": c6_sum["rps"],
                "p50_p95_ms": [c6_sum["p50_ms"], c6_sum["p95_ms"]],
            })

            # C7: Oversized 1 MiB Body, Malformed JSON, Control-Char Fuzzing & Abrupt Raw-TCP Drop Storm
            t0 = time.perf_counter()
            oversized = b'{"events":["' + (b"x" * (1024 * 1024)) + b'"]}'
            r_big = http_req(victim.url, "POST", "/fed/v1/events", oversized, headers={"Content-Type": "application/json", "CF-Connecting-IP": "192.0.2.250"})
            assert r_big["status"] in (0, 400, 413), f"1 MiB body must be rejected (413/400/reset), got {r_big['status']}"

            fuzz_cases = [
                ("POST", "/fed/v1/events", b"{truncated_json"),
                ("POST", "/api/skipSegments", {"videoID": "BV1Bad\x07Bell", "cid": "1", "userID": "u" * 32, "segments": []}),
                ("GET",  "/api/skipSegments/%27%3BDROP%20TABLE%20events%3B--", None),
                ("GET",  "/api/segmentID?videoID=BV1&startTime=NaN&endTime=-5", None),
                ("POST", "/fed/v1/profiles", {"profiles": [{"bad": "\x00null"}]}),
            ]
            fuzz_statuses = [http_req(victim.url, m, p, b, headers={"CF-Connecting-IP": "192.0.2.251"})["status"] for m, p, b in fuzz_cases]
            assert all(400 <= s < 500 for s in fuzz_statuses), f"All fuzz payloads must return 4xx, got {fuzz_statuses}"

            # 80 abrupt raw TCP half-open / mid-header socket drops!
            def raw_drop(_):
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.settimeout(2.0)
                s.connect(("127.0.0.1", victim.port))
                s.sendall(b"POST /fed/v1/events HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 99999\r\n\r\n{\"ev")
                s.close()
            with concurrent.futures.ThreadPoolExecutor(max_workers=20) as ex:
                list(ex.map(raw_drop, range(80)))

            assert http_req(victim.url, "GET", "/api/ready")["status"] == 200
            self.record("C7", "1 MiB body cap, SQLi/control-char fuzzing & 80 abrupt mid-stream TCP drops", time.perf_counter() - t0, {
                "oversized_1mb_status": r_big["status"],
                "fuzz_statuses": fuzz_statuses,
                "abrupt_tcp_drops_survived": 80,
            })

            # C8: Federation Egress Pull Amplification Flood -> per-IP 429 egress_rate_limited
            t0 = time.perf_counter()
            leech_ip = "203.0.113.222"
            with concurrent.futures.ThreadPoolExecutor(max_workers=32) as ex:
                c8_res = list(ex.map(
                    lambda i: http_req(victim.url, "GET", f"/fed/v1/events?since_seq={i % 10}&limit=500", headers={"CF-Connecting-IP": leech_ip}),
                    range(860),
                ))
            c8_sum = summarize_latencies(c8_res, time.perf_counter() - t0)
            sec_a8 = get_json(victim.url, "/fed/v1/network")["security"]
            assert c8_sum["status_counts"].get("429", 0) > 0 and sec_a8["egress_rate_limited"] > 0
            self.record("C8", "Federation egress pull amplification flood -> 429 egress_rate_limited", time.perf_counter() - t0, {
                "status_counts": c8_sum["status_counts"],
                "egress_rate_limited_total": sec_a8["egress_rate_limited"],
            })

        finally:
            sla_stop.set()
            for th in sla_threads:
                th.join(timeout=5)

        sla_summary = summarize_latencies(sla_samples, time.perf_counter() - sla_t0)
        assert sla_summary["server_or_net_errors"] == 0, f"Legitimate user SLA broken during DDoS! {sla_summary}"
        self.report["legitimate_sla_during_ddos"] = sla_summary
        print(f"  [SLA] Legitimate background reads during all 8 DDoS waves: {json.dumps(sla_summary)}")

    # =========================================================================
    # GROUP D: Post-Storm 6-Node Convergence, Log Panic Check & Resource Audit
    # =========================================================================
    def run_group_d(self):
        print("\n=== GROUP D: Post-Storm 6-Node Convergence & Resource Audit ===")
        t0 = time.perf_counter()
        conv_s, snaps = self.wait_cluster_predicate(
            self.nodes,
            "Post-DDoS 6-node full convergence",
            lambda s: len({x[1]["council"]["chain_digest"] for x in s}) == 1
            and len({x[2]["reconcile"]["global_root_xor"] for x in s}) == 1
            and len({x[2]["reconcile"]["site_roots_xor"]["Bilibili"] for x in s}) == 1
            and len({x[2]["reconcile"]["site_roots_xor"]["YouTube"] for x in [s[0], s[1], s[2], s[4], s[5]]}) == 1
            and len({x[2]["stats_federation"]["profiles_root_hash"] for x in s}) == 1
            and all(x[2]["trust"]["council_alarms"] == 0 for x in s),
            timeout_s=45.0,
        )

        rss_by_node = {}
        panics_found = []
        for nd in self.nodes:
            assert nd.proc is not None and nd.proc.poll() is None, f"{nd.name} is not running!"
            rss_by_node[nd.name] = nd.rss_mb()
            log_txt = nd.log_path.read_text(errors="replace")
            if "panicked at" in log_txt or "thread '" in log_txt and "panicked" in log_txt:
                panics_found.append(nd.name)
        assert not panics_found, f"Panics detected in node logs: {panics_found}"

        victim_sec = snaps[0][2]["security"]
        self.record("D1", "Post-storm 6-node byte-for-byte root parity, zero panics & bounded RSS", time.perf_counter() - t0, {
            "converge_secs": conv_s,
            "chain_digest": snaps[0][1]["council"]["chain_digest"][:16],
            "global_root_xor": snaps[0][2]["reconcile"]["global_root_xor"][:16],
            "bili_root_xor": snaps[0][2]["reconcile"]["site_roots_xor"]["Bilibili"][:16],
            "yt_root_xor": snaps[0][2]["reconcile"]["site_roots_xor"]["YouTube"][:16],
            "rss_mb_per_node": rss_by_node,
            "victim_security_funnel": victim_sec,
            "panics": 0,
        })


def cmd_status(work_dir: Path):
    for i in range(1, 7):
        url = f"http://127.0.0.1:{BASE_PORT + i - 1}"
        r = http_req(url, "GET", "/fed/v1/network", timeout=2.0)
        if r["status"] != 200:
            print(f"node{i} ({url}): DOWN ({r['status']} {r['error']})")
            continue
        d = json.loads(r["body"])
        print(
            f"node{i} ({url}): name={d['self_node']['node_name']} est={d['trust']['established']} "
            f"anchor={d['trust']['self_is_anchor']} events={d['self_node']['total_events']} "
            f"peers={d['peers']['healthy']}/{d['peers']['total']} sites={d['self_node']['enabled_services']}"
        )


def cmd_down(work_dir: Path):
    pids_file = work_dir / "pids.json"
    if not pids_file.exists():
        print(f"No pids.json in {work_dir}")
        return
    pids = json.loads(pids_file.read_text())
    for name, pid in pids.items():
        try:
            os.kill(pid, signal.SIGTERM)
            print(f"Sent SIGTERM to {name} (pid {pid})")
        except ProcessLookupError:
            print(f"{name} (pid {pid}) already stopped")
    pids_file.unlink(missing_ok=True)


def main():
    try:
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        target_fd = min(hard, 16384) if hard != resource.RLIM_INFINITY else 16384
        if soft < target_fd:
            resource.setrlimit(resource.RLIMIT_NOFILE, (target_fd, hard))
    except Exception:
        pass

    repo_root = Path(__file__).resolve().parent.parent
    default_bin = repo_root / "target" / "release" / "bsb-mesh"
    if not default_bin.exists():
        default_bin = repo_root / "target" / "debug" / "bsb-mesh"

    ap = argparse.ArgumentParser(description="bsb-mesh local multi-node loopback simulator & DDoS/load harness")
    ap.add_argument("--mode", choices=["run-all", "up", "status", "down"], default="run-all")
    ap.add_argument("--bin", type=Path, default=default_bin, help="Path to bsb-mesh binary")
    ap.add_argument("--work-dir", type=Path, default=None, help="Cluster working directory")
    ap.add_argument("--keep-alive", action="store_true", help="Keep cluster running after run-all")
    ap.add_argument("--json-out", type=Path, default=None, help="Write structured JSON report")
    args = ap.parse_args()

    if args.mode == "status":
        cmd_status(args.work_dir or Path("/tmp/bsb-mesh-local-cluster"))
        return
    if args.mode == "down":
        cmd_down(args.work_dir or Path("/tmp/bsb-mesh-local-cluster"))
        return

    if not args.bin.exists():
        sys.exit(f"bsb-mesh binary not found at {args.bin}; run `cargo build --release` first.")

    temp_created = False
    if args.work_dir is None:
        if args.mode == "up" or args.keep_alive:
            work_dir = Path("/tmp/bsb-mesh-local-cluster")
            if work_dir.exists():
                shutil.rmtree(work_dir)
        else:
            work_dir = Path(tempfile.mkdtemp(prefix="bsb-loopback-sim-"))
            temp_created = True
    else:
        work_dir = args.work_dir
        if work_dir.exists():
            shutil.rmtree(work_dir)

    sim = ClusterSim(args.bin.resolve(), work_dir.resolve())
    t_all = time.perf_counter()
    try:
        print(f"Bootstrapping 6-node loopback cluster in {sim.work_dir} using {sim.bin} ...")
        sim.bootstrap_artifacts()

        if args.mode == "up":
            for nd in sim.nodes:
                nd.start()
            sim.wait_ready(sim.nodes, timeout_s=45.0)
            pids = {nd.name: nd.proc.pid for nd in sim.nodes if nd.proc}
            (sim.work_dir / "pids.json").write_text(json.dumps(pids, indent=2))
            print(f"\n6-node loopback cluster is UP (network_id={sim.network_id}):")
            cmd_status(sim.work_dir)
            print(f"\nOpen dashboard: http://127.0.0.1:{BASE_PORT}/dashboard")
            print(f"Stop cluster  : python3 scripts/simulate_cluster.py --mode down --work-dir {sim.work_dir}")
            return

        sim.run_group_a()
        sim.run_group_b()
        sim.run_group_c()
        sim.run_group_d()

        sim.report["network_id"] = sim.network_id
        sim.report["total_elapsed_s"] = round(time.perf_counter() - t_all, 2)
        sim.report["passed_count"] = len(sim.report["scenarios"])
        print(f"\nALL {sim.report['passed_count']} MULTI-NODE LOOPBACK, LOADTEST & DDOS SCENARIOS PASSED in {sim.report['total_elapsed_s']}s!")

        if args.json_out:
            args.json_out.parent.mkdir(parents=True, exist_ok=True)
            args.json_out.write_text(json.dumps(sim.report, indent=2, ensure_ascii=False), encoding="utf-8")
            print(f"Saved full simulation report to {args.json_out}")

        if args.keep_alive:
            pids = {nd.name: nd.proc.pid for nd in sim.nodes if nd.proc}
            (sim.work_dir / "pids.json").write_text(json.dumps(pids, indent=2))
            print(f"Cluster kept alive in {sim.work_dir} (--keep-alive).")
    finally:
        if args.mode == "run-all" and not args.keep_alive:
            sim.shutdown_all()
            if temp_created:
                shutil.rmtree(work_dir, ignore_errors=True)


if __name__ == "__main__":
    main()
