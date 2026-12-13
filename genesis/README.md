# Official `bsb-mesh-mainnet` Raw Genesis Archives / 官方主网原始创世数据归档

This directory documents (and locally stores, ignored from Git blobs via `.gitignore`) the exact, bit-for-bit pinned upstream CSV genesis archives used to bootstrap **`bsb-mesh-mainnet`** (`network_id = cc94bddaa6aa39c44479c3caba39b4cc69dbceae25680409ba1ce819101c927d`).

本目录记录了官方主网 **`bsb-mesh-mainnet`** 创世基线所锁定的原始 CSV 归档来源、采集/截止时间点与密码学指纹（大体积 `.zip` 原件已通过 `.gitignore` 排除在 Git 对象库之外，避免触发 GitHub 单文件 100 MB 限制；`README.md` 与 `SHA256SUMS` 纳入版本控制）。

---

## Snapshot Provenance & Fingerprints / 快照来源、时间点与指纹

| Site / 站点 | Archive Filename | Size | ZIP SHA-256 | `v2` Genesis Hash (`[network.genesis_hashes]`) | Upstream Source & Cut-off / 来源与采集时间 | Rows / 规模 |
|---|---|---:|---|---|---|---|
| **Bilibili** | `bilibili-genesis-20261203.zip` | 72.3 MiB (`75,831,132` B) | `9af81265bdab36681079e7fdb51952633f2aeb6a4283ba0c6de560d8a8646c9f` | `3c3423b266b4baef0b3b9f5398cd33fe31cd5666a6886905b98980c8296656b5` | Upstream `BilibiliSponsorBlock` (`bsbsb.top`) final pre-shutdown `database.zip` archive; cut-off `2026-12-03T21:10:58Z` (`2026-12-04 05:10:58 CST`, `max timeSubmitted = 1796332258911`, range `2024-02-07`–`2026-12-04`) | `480,801` segments (`472,108` visible), `19` locks, `1` VIP, `318,689` videos, `52,656` visible contributors |
| **YouTube** | `youtube-genesis-1797187380657.zip` | 3.32 GiB (`3,559,553,681` B) | `af946582cb7612826a80c6488e06ce5004f298db9260ccdf3445febeb156b40e` | `ecfcb56d666b30765487d3db96a7955e18f499c1bebf0ca630bbcb9cb84022c0` | Upstream official SponsorBlock public archive (`rsync://rsync.sponsor.ajay.app/sponsorblock` / `https://sponsor.ajay.app/database`); `latest.txt = 1797187380657` (`2026-12-13T18:43:00.657Z` / `2026-12-14 02:43:00.657 CST`, fetched `2026-12-13T19:30Z`, range `2019-07-26`–`2026-12-14`) | `22,723,178` segments (`18,951,153` visible), `187,955` unique locks, `132` VIPs, `356,053` usernames, `10,875,961` videos, `1,281,101` visible contributors |

---

## Verify & Offline Import / 校验与离线导入

Most community nodes do **not** need these ZIP files manually: `bsb-mesh join` automatically pulls and verifies the needed site(s) over P2P from mainnet peers. To rebuild an offline genesis database from these raw archives:

大多数社区节点无需手动下载这两个压缩包，直接运行 `bsb-mesh join` 即可按需 P2P 拉取并校验。如需从原始归档离线重建：

```bash
# 1. Verify ZIP integrity / 校验压缩包完整度
(cd genesis && shasum -a 256 -c SHA256SUMS)

# 2. Import Bilibili genesis / 导入 B 站创世数据
bsb-mesh import-genesis --config config.toml --service Bilibili \
  --expect 3c3423b266b4baef0b3b9f5398cd33fe31cd5666a6886905b98980c8296656b5 \
  genesis/bilibili-genesis-20261203.zip

# 3. Import YouTube genesis / 导入 YouTube 创世数据
bsb-mesh import-genesis --config config.toml --service YouTube \
  --expect ecfcb56d666b30765487d3db96a7955e18f499c1bebf0ca630bbcb9cb84022c0 \
  genesis/youtube-genesis-1797187380657.zip

# 4. Re-verify both sites / 复验双站创世指纹
bsb-mesh verify-genesis --config config.toml
```
