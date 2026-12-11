#!/usr/bin/env python3
"""
bsb-mesh client simulator & multi-scenario stress-test tool.
Zero external dependencies (Python 3.9+ stdlib, keep-alive HTTPS per worker thread).

Examples:
  python3 scripts/loadtest.py --targets https://node1.example.com,https://node2.example.com --scenario read-hot
  python3 scripts/loadtest.py --targets https://node1.example.com,https://node2.example.com,https://node3.example.com,https://node4.example.com --scenario all --json-out loadtest-baseline.json
"""

import argparse
import collections
import concurrent.futures
import hashlib
import http.client
import json
import os
import random
import ssl
import statistics
import sys
import threading
import time
import urllib.parse

# Real prefixes verified present in the 2026-12-04 genesis snapshot + synthetic test video
HOT_PREFIXES = [
    "389c",  # BV15m42137cL
    "5759",  # locked category sample
    "0af2",  # BV1MeshTest01
    hashlib.sha256(b"BV1bY4y1v7Mb").hexdigest()[:4],
    hashlib.sha256(b"BV1SgTWzEEmF").hexdigest()[:4],
    hashlib.sha256(b"BV1ymux6BEFU").hexdigest()[:4],
    hashlib.sha256(b"BV1ZrmtYvE87").hexdigest()[:4],
    hashlib.sha256(b"BV1vrHSeyELY").hexdigest()[:4],
]

_TLS_LOCAL = threading.local()
_SSL_CTX = ssl.create_default_context()


def _get_conn(parsed, timeout):
    pool = getattr(_TLS_LOCAL, "pool", None)
    if pool is None:
        pool = {}
        _TLS_LOCAL.pool = pool
    key = (parsed.scheme, parsed.hostname, parsed.port or (443 if parsed.scheme == "https" else 80))
    conn = pool.get(key)
    if conn is None:
        if parsed.scheme == "https":
            conn = http.client.HTTPSConnection(
                parsed.hostname, key[2], timeout=timeout, context=_SSL_CTX
            )
        else:
            conn = http.client.HTTPConnection(parsed.hostname, key[2], timeout=timeout)
        pool[key] = conn
    else:
        conn.timeout = timeout
    return conn, key, pool


def http_request(base_url, method, path, body=None, headers=None, timeout=15.0):
    parsed = urllib.parse.urlparse(base_url)
    req_headers = {
        "User-Agent": "bsb-mesh-loadtest/1.0",
        "Accept": "application/json",
        "Connection": "keep-alive",
    }
    if headers:
        req_headers.update(headers)
    if body is not None and isinstance(body, str):
        body = body.encode("utf-8")

    t0 = time.perf_counter()
    for attempt in range(2):
        conn, key, pool = _get_conn(parsed, timeout)
        try:
            conn.request(method, path, body=body, headers=req_headers)
            resp = conn.getresponse()
            data = resp.read()
            dt_ms = (time.perf_counter() - t0) * 1000.0
            cf_cache = resp.getheader("cf-cache-status") or "-"
            return {
                "status": resp.status,
                "ms": dt_ms,
                "bytes": len(data),
                "cf_cache": cf_cache,
                "body": data,
                "error": None,
            }
        except Exception as e:
            try:
                conn.close()
            except Exception:
                pass
            pool.pop(key, None)
            if attempt == 0 and isinstance(
                e, (http.client.RemoteDisconnected, BrokenPipeError, ConnectionResetError)
            ):
                continue
            dt_ms = (time.perf_counter() - t0) * 1000.0
            return {
                "status": 0,
                "ms": dt_ms,
                "bytes": 0,
                "cf_cache": "-",
                "body": b"",
                "error": f"{type(e).__name__}: {e}",
            }


def percentile(sorted_vals, pct):
    if not sorted_vals:
        return 0.0
    k = (len(sorted_vals) - 1) * (pct / 100.0)
    f = int(k)
    c = min(f + 1, len(sorted_vals) - 1)
    if f == c:
        return sorted_vals[f]
    return sorted_vals[f] + (sorted_vals[c] - sorted_vals[f]) * (k - f)


def summarize(name, results, wall_s, extra=None):
    lat = sorted(r["ms"] for r in results)
    codes = collections.Counter(r["status"] for r in results)
    caches = collections.Counter(r["cf_cache"] for r in results)
    errs = collections.Counter(r["error"] for r in results if r["error"])
    total = len(results)
    rps = total / wall_s if wall_s > 0 else 0.0
    summary = {
        "scenario": name,
        "total": total,
        "wall_s": round(wall_s, 3),
        "rps": round(rps, 2),
        "status_codes": dict(sorted(codes.items())),
        "cf_cache": dict(sorted(caches.items())),
        "latency_ms": {
            "min": round(lat[0], 1) if lat else 0.0,
            "p50": round(percentile(lat, 50), 1),
            "p90": round(percentile(lat, 90), 1),
            "p95": round(percentile(lat, 95), 1),
            "p99": round(percentile(lat, 99), 1),
            "max": round(lat[-1], 1) if lat else 0.0,
            "mean": round(statistics.mean(lat), 1) if lat else 0.0,
        },
        "errors": dict(errs.most_common(5)),
    }
    if extra:
        summary["extra"] = extra

    print(f"\n=== [{name}] ===")
    print(
        f"  requests={total}  wall={wall_s:.2f}s  rps={rps:.1f}/s  "
        f"codes={summary['status_codes']}  cf_cache={summary['cf_cache']}"
    )
    lm = summary["latency_ms"]
    print(
        f"  latency(ms): min={lm['min']} p50={lm['p50']} p90={lm['p90']} "
        f"p95={lm['p95']} p99={lm['p99']} max={lm['max']}"
    )
    if errs:
        print(f"  errors: {summary['errors']}")
    if extra:
        print(f"  extra: {json.dumps(extra, ensure_ascii=False)}")
    return summary


def run_parallel(fn, count, concurrency):
    t0 = time.perf_counter()
    results = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=concurrency) as ex:
        futs = [ex.submit(fn, i) for i in range(count)]
        for f in concurrent.futures.as_completed(futs):
            results.append(f.result())
    return results, time.perf_counter() - t0


def scenario_read_hot(targets, concurrency, total_requests):
    def one(i):
        base = targets[i % len(targets)]
        pfx = HOT_PREFIXES[i % len(HOT_PREFIXES)]
        return http_request(
            base,
            "GET",
            f"/api/skipSegments/{pfx}?category=sponsor&category=intro&category=outro&category=selfpromo&actionType=skip&actionType=full",
        )

    res, wall = run_parallel(one, total_requests, concurrency)
    return summarize("read-hot", res, wall, {"targets": targets, "concurrency": concurrency})


def scenario_read_random(targets, concurrency, total_requests):
    rng = random.Random(42)
    prefixes = [f"{rng.randrange(0, 65536):04x}" for _ in range(total_requests)]

    def one(i):
        base = targets[i % len(targets)]
        return http_request(
            base,
            "GET",
            f"/api/skipSegments/{prefixes[i]}?category=sponsor&category=intro&category=outro",
        )

    res, wall = run_parallel(one, total_requests, concurrency)
    return summarize("read-random", res, wall, {"targets": targets, "concurrency": concurrency})


def scenario_stats_heavy(targets, concurrency, per_target=4):
    # Measure /api/overview & /api/leaderboard concurrency per target so we capture 1G vs 8G baseline clearly
    summaries = []
    for base in targets:
        def one(i):
            path = "/api/overview" if i % 2 == 0 else "/api/leaderboard?page=1&limit=20"
            return http_request(base, "GET", path, timeout=45.0)

        res, wall = run_parallel(one, per_target, min(concurrency, per_target))
        summaries.append(
            summarize(f"stats-heavy@{urllib.parse.urlparse(base).hostname}", res, wall)
        )
    return summaries


def scenario_bridge_write(target, burst=12):
    # Deliberately exceed max_submits_per_ip_per_min (6) to verify PoW concurrency + 429 rate limiting
    tag = int(time.time())

    def one(i):
        vid = f"BV1Load{tag}{i:02d}"
        payload = json.dumps(
            {
                "videoID": vid,
                "userID": f"loadtest-bridge-user-{tag}",
                "videoDuration": 240.0,
                "segments": [
                    {
                        "segment": [10.0 + i, 25.0 + i],
                        "category": "sponsor",
                        "actionType": "skip",
                    }
                ],
            }
        )
        return http_request(
            target,
            "POST",
            "/api/skipSegments",
            body=payload,
            headers={"Content-Type": "application/json"},
            timeout=25.0,
        )

    res, wall = run_parallel(one, burst, min(6, burst))
    created_uuids = []
    for r in res:
        if r["status"] == 200:
            try:
                arr = json.loads(r["body"])
                if arr and isinstance(arr, list) and "UUID" in arr[0]:
                    created_uuids.append(arr[0]["UUID"])
            except Exception:
                pass
    s1 = summarize(
        "bridge-submit-ratelimit",
        res,
        wall,
        {"target": target, "created_count": len(created_uuids), "expect_429_above_6": True},
    )

    # Also burst voteOnSponsorTime (limit 30/min) on first created UUID
    if created_uuids:
        target_uuid = created_uuids[0]

        def one_vote(i):
            return http_request(
                target,
                "POST",
                f"/api/voteOnSponsorTime?UUID={target_uuid}&userID=loadtest-bridge-user-{tag}&type=1",
                timeout=20.0,
            )

        vres, vwall = run_parallel(one_vote, 36, 6)
        s2 = summarize(
            "bridge-vote-ratelimit",
            vres,
            vwall,
            {"target": target, "uuid": target_uuid[:16], "expect_429_above_30": True},
        )
        return [s1, s2]
    return [s1]


def scenario_view_flood(target, total=145, concurrency=16):
    # Mix repeated UUID (dedup) and varied fake/real UUIDs to test 120/min view rate limiter
    real_uuid = "ef0d1298f2f180dfc083c190ceae1bdaef958d0ea84ccd5e336f0687c648c3527"

    def one(i):
        u = real_uuid if i % 2 == 0 else f"loadtest-fake-uuid-{i:04d}"
        return http_request(target, "POST", f"/api/viewedVideoSponsorTime?UUID={u}", timeout=15.0)

    res, wall = run_parallel(one, total, concurrency)
    return summarize(
        "view-flood-ratelimit",
        res,
        wall,
        {"target": target, "expect_429_above_120": True},
    )


def scenario_adversarial(target, concurrency=16, total=64):
    oversized = '{"events":[' + ('"x",' * 200000) + '"x"]}'  # > 600 KB (exceeds 512 KB cap)
    bad_sig_event = json.dumps(
        {
            "events": [
                {
                    "v": 2,
                    "event_id": "0000000000000000000000000000000000000000000000000000000000000001",
                    "kind": "segment.submit",
                    "author": "a" * 64,
                    "pubkey": "b" * 16,
                    "created_at": int(time.time() * 1000),
                    "origin": "native",
                    "payload": {
                        "video_id": "BV1EvilTest01",
                        "cid": "",
                        "start_ms": 1000,
                        "end_ms": 5000,
                        "video_duration_ms": 60000,
                        "category": "sponsor",
                        "action_type": "skip",
                        "description": "",
                    },
                    "pow_nonce": 0,
                    "sig": "AAAA",
                }
            ]
        }
    )

    attack_accepted = 0
    honest_ok = 0
    honest_total = 0
    lock = threading.Lock()

    def one(i):
        nonlocal attack_accepted, honest_ok, honest_total
        kind = i % 4
        if kind == 0:
            r = http_request(
                target,
                "POST",
                "/fed/v1/events",
                body=oversized,
                headers={"Content-Type": "application/json"},
                timeout=15.0,
            )
            r["kind"] = "oversized_600kb"
            return r
        elif kind == 1:
            r = http_request(
                target,
                "POST",
                "/fed/v1/events",
                body="{bad json",
                headers={"Content-Type": "application/json"},
                timeout=15.0,
            )
            r["kind"] = "malformed_json"
            return r
        elif kind == 2:
            r = http_request(
                target,
                "POST",
                "/fed/v1/events",
                body=bad_sig_event,
                headers={"Content-Type": "application/json"},
                timeout=15.0,
            )
            r["kind"] = "forged_event"
            if r["status"] == 200:
                try:
                    j = json.loads(r["body"])
                    with lock:
                        attack_accepted += int(j.get("accepted", 0))
                except Exception:
                    pass
            return r
        else:
            r = http_request(
                target,
                "GET",
                "/api/skipSegments/389c?category=sponsor&actionType=full&actionType=skip",
                timeout=15.0,
            )
            r["kind"] = "honest_read"
            with lock:
                honest_total += 1
                if r["status"] == 200:
                    honest_ok += 1
            return r

    res, wall = run_parallel(one, total, concurrency)
    by_kind = collections.defaultdict(collections.Counter)
    for r in res:
        by_kind[r["kind"]][r["status"]] += 1
    return summarize(
        "adversarial-mixed",
        res,
        wall,
        {
            "target": target,
            "by_kind": {k: dict(v) for k, v in by_kind.items()},
            "attack_accepted": attack_accepted,
            "honest_read_ok": f"{honest_ok}/{honest_total}",
        },
    )


def scenario_failover_consistency(targets):
    t0 = time.perf_counter()
    results = []
    mismatches = []
    for pfx in HOT_PREFIXES:
        per_node_hash = {}
        for base in targets:
            r = http_request(
                base,
                "GET",
                f"/api/skipSegments/{pfx}?category=sponsor&category=intro&category=outro&category=selfpromo&actionType=skip&actionType=full",
            )
            results.append(r)
            if r["status"] == 200:
                try:
                    arr = json.loads(r["body"])
                    # Canonicalize order by (videoID, UUID) to check semantic equivalence across nodes
                    norm = sorted(
                        [
                            (
                                v["videoID"],
                                sorted(
                                    (s["UUID"], s["category"], s["segment"], s["votes"])
                                    for s in v["segments"]
                                ),
                            )
                            for v in arr
                        ]
                    )
                    per_node_hash[base] = hashlib.sha256(
                        json.dumps(norm, sort_keys=True).encode()
                    ).hexdigest()[:16]
                except Exception as e:
                    per_node_hash[base] = f"parse_err:{e}"
            else:
                per_node_hash[base] = f"http_{r['status']}"
        if len(set(per_node_hash.values())) != 1:
            mismatches.append({"prefix": pfx, "per_node": per_node_hash})
    wall = time.perf_counter() - t0
    return summarize(
        "failover-consistency",
        results,
        wall,
        {
            "prefixes_checked": len(HOT_PREFIXES),
            "nodes": len(targets),
            "mismatches": mismatches,
            "consistent": len(mismatches) == 0,
        },
    )


def main():
    ap = argparse.ArgumentParser(description="bsb-mesh multi-scenario client stress-test simulator")
    ap.add_argument(
        "--targets",
        required=True,
        help="Comma-separated node base URLs (e.g. https://node1.example.com,https://node2.example.com)",
    )
    ap.add_argument(
        "--scenario",
        default="all",
        choices=[
            "all",
            "read-hot",
            "read-random",
            "stats-heavy",
            "bridge-write",
            "view-flood",
            "adversarial",
            "failover-consistency",
        ],
    )
    ap.add_argument("--concurrency", type=int, default=24)
    ap.add_argument("--requests", type=int, default=240)
    ap.add_argument("--write-target", default="", help="Single node URL for write/adversarial tests (default: first target)")
    ap.add_argument("--json-out", default="", help="Optional path to save JSON report")
    args = ap.parse_args()

    targets = [t.strip().rstrip("/") for t in args.targets.split(",") if t.strip()]
    write_target = args.write_target.strip().rstrip("/") if args.write_target else targets[0]
    report = {"started_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "targets": targets, "results": []}

    sc = args.scenario
    if sc in ("all", "failover-consistency"):
        report["results"].append(scenario_failover_consistency(targets))
    if sc in ("all", "read-hot"):
        report["results"].append(scenario_read_hot(targets, args.concurrency, args.requests))
    if sc in ("all", "read-random"):
        report["results"].append(scenario_read_random(targets, args.concurrency, args.requests))
    if sc in ("all", "stats-heavy"):
        report["results"].extend(scenario_stats_heavy(targets, min(args.concurrency, 4), per_target=4))
    if sc in ("all", "bridge-write"):
        report["results"].extend(scenario_bridge_write(write_target, burst=12))
    if sc in ("all", "view-flood"):
        report["results"].append(scenario_view_flood(write_target, total=145, concurrency=16))
    if sc in ("all", "adversarial"):
        report["results"].append(scenario_adversarial(write_target, concurrency=16, total=64))

    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2, ensure_ascii=False)
        print(f"\nSaved JSON report to {args.json_out}")


if __name__ == "__main__":
    main()
