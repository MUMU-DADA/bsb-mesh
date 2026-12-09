# bsb-mesh

**天然去中心化、100% 兼容现有 BilibiliSponsorBlock（空降助手）数据格式与 REST API 的联邦节点**（Rust 单二进制）。

## 核心特性

1. **协议级去中心化（`bsb-mesh/v1`）**
   - **Ed25519 公私钥身份 + 域分离签名**：彻底摆脱单站 `globalSalt` 锁定，跨任意节点互认身份与信誉。
   - **零浮点规范事件信封（JCS + 整数毫秒 `u64`）**：`event_id = SHA-256(JCS(...))` 直接兼作 64-hex 全局 `UUID`，天然跨语言哈希确定、全网写幂等。
   - **防时钟锁死 LWW-CRDT 投票**：每对 `(author, target_uuid)` 引入显式单调版本号 `rev`（`1..=32`），乱序到达严格按 `max(rev) > max(created_at) > lex_max(event_id)` 收敛，并拒收未来偏移超 5 分钟的事件。
2. **千万级可扩展双通道 HTTP 联邦同步（`/fed/v1/*`）**
   - **快通道**：`GET /fed/v1/events?since_seq=...` 游标追平 + 轻量 `POST /fed/v1/announce`（仅推最多 64 个 ID 触发按需拉取，杜绝广播风暴）。
   - **慢通道对账**：内存中维护 **65,536 桶 2-byte XOR 索引（仅 2.3 MB RAM）**，通过 `GET /fed/v1/reconcile?prefix=...` 做 16 叉自适应前缀分裂对账（深度 `<= 4`、单轮 `<= 32` 请求），离线数周重连几秒自动愈合。
3. **uBlock 式可订阅签名审核源（Web of Trust）+ 5 层防 DoS 漏斗**
   - 非对称信任仲裁 `Score(P) = Σ W_s * (+1 trust, -2 ban)`，本地规则优先；审核源本地持久化容灾（上游 404 不清空），变更时仅对受影响脏集合增量微批重算，读写零阻塞。
   - 5 层入站漏斗：256 KB / 100 条硬截断 → 内存去重 → 时间窗 → 内存黑名单 → SHA-256 + 动态 PoW（提交 18 bits / 投票 14 bits，信任公钥免检）→ `ed25519-dalek` 批量验签。
4. **Drop-in 兼容现有空降助手生态（`/api/*` + 主线统计看板）**
   - 内置 `import-genesis` 流式导入原版 `database.zip`（48 万条公开历史快照及可选 `userNames.csv`，内存 `< 30 MB`），保留任意格式历史 UUID 与虚拟作者 `genesis:<old_user_id>`。
   - 暴露标准 `/api/skipSegments/:prefix`、`/api/skipSegments`、`/api/voteOnSponsorTime`、`/api/viewedVideoSponsorTime`、`/api/ready`、`/api/status`，以及完整主线兼容的统计接口 `/api/overview`、`/api/communityStats`、`/api/leaderboard`、`/api/contributionStats`、`/api/getTotalStats`。
5. **去中心化防作弊全网统计（CRDT 签名 Rollup）**
   - **强最终一致性 + 严格幂等性**：各节点按 `Asia/Shanghai` 日历天汇总本地跳过计数，签发带单调版本号 `rev` 的 `SignedStatsRollup`（域分离 `bsb-mesh:stats-rollup:v1:`），跨节点按确定性全序 `(rev, updated_at, rollup_hash)` 归并并生成 `stats_root_hash` 一致性根指纹，任意重放、乱序、多跳中继绝不重复计数。
   - **防恶意节点与防刷量**：`savedMs` 永不信任远端上报（全由本地 `segments_view` 确定性重算）；6 层 Rollup 安全漏斗（封禁检查 → `trusted_nodes_only` 抗女巫模式 → 时间窗校验 → JCS 规范结构验证 → 每日单片段/单节点刷量封顶 + Rollup PoW → Ed25519 批量验签）；发现恶意节点拉黑后其历史刷量计数**瞬间全网溯源清零**；本地 `/api/viewedVideoSponsorTime` 配备 IP 令牌桶 + `(IP, UUID)` 冷却去重。
6. **内置零依赖统计与监控页面**
   - `/dashboard`（网络拓扑、双一致性指纹、事件与统计双安全漏斗）
   - `/stats/overview`（对标原主线 `/stats/overview/`：全网 KPI、近 14 日趋势图、分类分布）
   - `/stats`（对标原主线 `/stats/`：今日热门片段 / 省时榜 / 提交榜 + 总贡献排行榜与个人明细查询）
7. **极简单二进制部署**
   - Rust + `rusqlite (bundled)`（单写者 Actor 零 `SQLITE_BUSY` + 只读池 + WAL Partial Index）+ `reqwest (rustls-tls)`，无 OpenSSL / PostgreSQL / Redis 依赖。

---

## 快速开始

```bash
# 1. 编译发布版单二进制
cargo build --release

# 2. 初始化配置文件与节点/桥接 Ed25519 密钥
./target/release/bsb-mesh init --config config.toml --listen 127.0.0.1:9876 --data-dir ./data

# 3. （可选）流式导入原版 2026-12-04 database.zip 创世历史快照
./target/release/bsb-mesh import-genesis --config config.toml /path/to/database.zip

# 4. 启动节点（同时提供 /api/* 兼容网关、/fed/v1/* 联邦同步与 /dashboard 监控看板）
./target/release/bsb-mesh serve --config config.toml

# 5. 查看分布式网络状况统计（浏览器打开 /dashboard 或命令行查询）
./target/release/bsb-mesh status --url http://127.0.0.1:9876
# Prometheus 指标导出：GET http://127.0.0.1:9876/metrics
# 完整遥测 JSON：GET http://127.0.0.1:9876/fed/v1/network
```

### 常用签名工具命令

```bash
# 生成独立用户/审核员 Ed25519 密钥
bsb-mesh keygen --out ./author.key

# 本地签名一条原生片段提交事件（带 18-bit PoW）
bsb-mesh sign-submit --key ./author.key --video-id BV14741127BN --cid 168885122 \
  --start-ms 177000 --end-ms 226000 --category sponsor --pow-bits 18 > event.json

# 推送至任意联邦节点
curl -X POST http://127.0.0.1:9876/fed/v1/events \
  -H 'Content-Type: application/json' -d @event.json

# 签发静态审核源 TrustList（可托管在 GitHub Pages / CF CDN 供全网节点订阅）
bsb-mesh sign-trust-list --key ./mod.key --subject-type segment \
  --subject-id <UUID> --action hide --reason "false positive" --out trust-list.json
```

详细协议规范见 [docs/PROTOCOL.md](docs/PROTOCOL.md)。

## 开源协议

本项目基于 [BSD 3-Clause License](LICENSE) 开源。
