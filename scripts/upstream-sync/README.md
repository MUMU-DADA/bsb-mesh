**Language:** English | [简体中文](README.zh-CN.md)

# BSB-Mesh Daily Upstream Incremental Sync

Standalone, zero-dependency Python 3 service (`sync_upstream.py` + `systemd` oneshot/timer) that runs alongside an existing `bsb-mesh` node to incrementally import newly submitted segments from upstream YouTube and Bilibili sources under the local node's own identity.

## How It Works

1. **YouTube Incremental Sync (`rsync` delta + timestamp watermark)**
   - Checks `https://sponsor.ajay.app/database.json?generate=false` for the latest `lastUpdated` dump timestamp.
   - If changed, performs a delta `rsync` (`--no-W --zc=lz4`) from `rsync://rsync.sponsor.ajay.app:31111/sponsorblock/sponsorTimes_<DUMP_ID>.csv` into `<state-dir>/youtube/sponsorTimes.csv`.
   - Streams the CSV in constant memory, selecting active rows (`hidden == 0`, `shadowHidden == 0`, `votes > -2`) newer than `watermark_ms - 1h` (on first run, `watermark_ms` is auto-seeded from `MAX(time_submitted_ms)` in the local `bsb-mesh.db`).
2. **Bilibili Incremental Sync (polite Keep-Alive + `ETag` `304` bucket sweep)**
   - Sweeps the `65,536` 4-hex SHA-256 prefix buckets (`0000`–`ffff`) against `BILIBILI_UPSTREAMS` using persistent HTTP/1.1 Keep-Alive connections and `If-None-Match` (`304 Not Modified`) caching so unchanged buckets transfer zero payload.
   - Checkpoints cursor position and ETags atomically every 256 buckets for crash-safe resumption.
3. **Local Pre-Filter & Native Node Submission**
   - Opens the node's local SQLite DB read-only (`?mode=ro`, `PRAGMA query_only = ON`) to skip segments already present in `segments_view` or locked in `genesis_lock_categories`.
   - Normalizes and validates every candidate against `bsb-mesh`'s `SiteSpec` rules (`full` -> `[0, 0]`, `poi` -> `[t, t]`, UTF-8 byte-safe description limit, stale `videoDuration` clamping).
   - Submits genuinely new segments via `POST http://127.0.0.1:<port>/api/node/submitSegments` authenticated with `local_api_token` from `/etc/bsb-mesh/config.toml`. The local node signs native `SegmentSubmit` events with its own `node.key` and federates them to all peers automatically.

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
