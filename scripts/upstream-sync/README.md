**Language:** English | [简体中文](README.zh-CN.md)

# BSB-Mesh Daily Upstream Incremental Sync

Standalone, zero-third-party-Python-package service (`sync_upstream.py` using Python 3.9+ stdlib + host `rsync` / `psql`, scheduled via `systemd` oneshot/timer) that runs alongside an existing `bsb-mesh` node to incrementally import newly submitted segments from upstream YouTube and Bilibili sources under the local node's own identity.

## How It Works

1. **YouTube Incremental Sync (`rsync` delta + timestamp watermark)**
   - Checks `https://sponsor.ajay.app/database.json?generate=false` for the latest `lastUpdated` dump timestamp.
   - If changed, performs a delta `rsync` (`-zt --no-W`) from `rsync://rsync.sponsor.ajay.app:31111/sponsorblock/sponsorTimesClean_<DUMP_ID>.csv` into `<state-dir>/youtube/sponsorTimesClean.csv` (using `sponsorTimesClean` avoids daily `views`-counter churn across historical blocks and dramatically reduces rsync transfer volume).
   - Streams the CSV in constant memory, selecting active rows (`hidden == 0`, `shadowHidden == 0`, `votes > -2`) newer than `watermark_ms - 1h` (on first run, `watermark_ms` is auto-seeded from `MAX(time_submitted_ms)` in the local database).
2. **Bilibili Incremental Sync (polite Keep-Alive + `ETag` `304` bucket sweep)**
   - Sweeps the `65,536` 4-hex SHA-256 prefix buckets (`0000`–`ffff`) against `BILIBILI_UPSTREAMS` using persistent HTTP/1.1 Keep-Alive connections and `If-None-Match` (`304 Not Modified`) caching so unchanged buckets transfer zero payload.
   - Checkpoints cursor position and ETags atomically every 256 buckets for crash-safe resumption and automatic upstream mirror failover.
3. **Local Pre-Filter (SQLite & PostgreSQL) & Native Node Submission**
   - Automatically detects `[storage].backend` from `config.toml`:
     - **SQLite** (default): opens the local DB read-only (`?mode=ro`, `PRAGMA query_only = ON`).
     - **PostgreSQL**: runs batched read-only queries (`SET default_transaction_read_only = on`) via host `psql` using `PG*` environment variables (never exposing passwords in `argv`) or a custom `--pg-cmd` / `BSB_PG_CMD` (e.g. `docker exec -i bsb-mesh-pg psql -U bsb_mesh -d bsb_mesh`), with zero extra Python packages.
   - Pre-filters candidates against `segments_view` and `genesis_lock_categories`, and normalizes/validates every candidate against `bsb-mesh`'s `SiteSpec` rules (`full` -> `[0, 0]`, `poi` -> `[t, t]`, UTF-8 byte-safe description limit, stale `videoDuration` clamping).
   - Submits genuinely new segments via `POST http://127.0.0.1:<port>/api/node/submitSegments` authenticated with `local_api_token` (resolved from `config.toml`, `<node_key_dir>/local_api.token`, or `BSB_LOCAL_API_TOKEN`, with optional `--submit-workers` / `SUBMIT_WORKERS` concurrency for multi-core PostgreSQL/NVMe nodes). The local node signs native `SegmentSubmit` events with its own `node.key` and federates them to all peers automatically.

## Installation (Debian / Ubuntu with `systemd`)

```bash
sudo install -d -m 0755 /usr/local/lib/bsb-upstream-sync
sudo install -m 0755 sync_upstream.py /usr/local/lib/bsb-upstream-sync/sync_upstream.py

sudo install -m 0640 -o root -g bsb-mesh upstream-sync.env.example /etc/bsb-mesh/upstream-sync.env
# Edit /etc/bsb-mesh/upstream-sync.env and set real BILIBILI_UPSTREAMS URLs

sudo install -m 0644 bsb-upstream-sync.service /etc/systemd/system/bsb-upstream-sync.service
sudo install -m 0644 bsb-upstream-sync.timer /etc/systemd/system/bsb-upstream-sync.timer

sudo systemctl daemon-reload
sudo systemctl enable --now bsb-upstream-sync.timer
```

## Manual Testing & Operations

```bash
# Run local unit tests
python3 -m unittest discover -s scripts/upstream-sync -p "test_*.py" -v

# Dry-run bounded Bilibili smoke test (16 buckets, no writes)
sudo -u bsb-mesh bash -c 'set -a; source /etc/bsb-mesh/upstream-sync.env; set +a; \
  /usr/bin/python3 /usr/local/lib/bsb-upstream-sync/sync_upstream.py --site bilibili --max-buckets 16 --dry-run'

# Trigger a background run manually via systemd
sudo systemctl start --no-block bsb-upstream-sync.service
sudo journalctl -u bsb-upstream-sync.service -f
```
