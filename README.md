# bsb-mesh

**天然去中心化、兼容现有 BilibiliSponsorBlock（空降助手）数据格式与主要 REST API 的联邦节点**（Rust 单二进制）。兼容范围见下文“[与主线的兼容范围](#与主线的兼容范围)”。

## 核心特性

1. **协议级去中心化（`bsb-mesh/v1`）**
   - **Ed25519 公私钥身份 + 域分离签名**：彻底摆脱单站 `globalSalt` 锁定，跨任意节点互认身份与信誉。
   - **零浮点规范事件信封（JCS + 整数毫秒 `u64`）**：`event_id = SHA-256(JCS(...))` 直接兼作 64-hex 全局 `UUID`，天然跨语言哈希确定、全网写幂等。
   - **防时钟锁死 LWW-CRDT 投票**：每对 `(author, target_uuid)` 引入显式单调版本号 `rev`（`1..=32`），乱序到达严格按 `max(rev) > max(created_at) > lex_max(event_id)` 收敛，并拒收未来偏移超 5 分钟的事件。
2. **千万级可扩展双通道 HTTP 联邦同步（`/fed/v1/*`）**
   - **快通道**：`GET /fed/v1/events?since_seq=...` 游标追平 + 轻量 `POST /fed/v1/announce`（仅推最多 64 个 ID 触发按需拉取，杜绝广播风暴）。
   - **慢通道对账**：内存中维护 **65,536 桶 2-byte XOR 索引（仅 2.3 MB RAM）**，通过 `GET /fed/v1/reconcile?prefix=...` 做 16 叉自适应前缀分裂对账（深度 `<= 4`、单轮 `<= 64` 请求、每轮随机顺序），离线数周重连几秒自动愈合。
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

## 入库、投票与对端评分的规则（重要）

- **入库只看客观条件，本地策略不怪别人。** 事件被拒有两类：*无效*（事件哈希或签名对不上，任何诚实节点结论都一样；先于一切本地策略检查）和*未收*（本地封禁、每日配额、PoW 等级、时间窗、桥策略、不认识的载荷）。只有转发*无效*数据的对端才会被扣分；扣分每 10 分钟减半，达到 10 分隔离 30 分钟后自动恢复。无论本节点收不收，同步游标都会前进。
- **配额和浪涌加难只针对直接投递**（`POST /fed/v1/events`）。从对端拉来的历史不计配额、不触发也不受浪涌影响；没做 PoW 的垃圾事件不会触发浪涌。
- **单个事件规范化后不超过 4096 字节**（协议常量），各字段都有长度和取值限制；`legacy_user_hash` 必须是 64 位小写十六进制。分页同时按条数和字节数封顶，并带 `has_more`。
- **没人担保的身份，票是封顶的。** 受信任公钥 2 票、受信任桥背后的旧用户 1 票，照常计算。本节点自己桥上的旧用户每人 0.3 票，合计对单个片段最多 ±`votes.local_bridge_cap`（默认 2）。其余所有未受信任者（陌生签名密钥、未受信任的远端桥）合计最多 ±`votes.untrusted_remote_cap`（默认 1）：密钥可以无限生成，所以他们单独永远无法隐藏片段或改分类。一旦“快照分数 + 受信任票”已经让片段下线（≤ -2），未受信任的票不能把它拉回来。已锁定的片段只有受信任票能拉低或改分类，提交者本人也不行。
- **锁定分类的含义与主线一致**：被锁定的（视频，分类）不接受新提交。除创世快照里已有的片段和受信任公钥的原生提交外，该分类下的片段一律不下发（不论提交时间）；片段自身的 `locked` 标记只来自创世数据。
- **桥按主线规则收票**（`legacy_bridge.enforce_mainline_vote_rules`）：目标片段不存在回 404；普通用户必须在同分类已有可见提交、且同一客户端地址对同一片段只算一个用户，否则回 200 但不生效；提交者踩自己的片段即撤回，撤销投票可恢复；重复提交回 409；锁定分类的新提交回 403。
- **统计默认只计受信任节点**（`stats.trusted_nodes_only = true`）。
- **默认只和创世快照相同的节点同步**（`federation.require_genesis_match`）。

## 与主线的兼容范围

已对照主线服务端与当前插件源码核对：按哈希前缀拉取片段、提交、投票、上报跳过、`/api/ready`、`/api/userInfo`、`/api/getUsername`、`/api/lockCategories?videoID=`，以及用户 ID / 视频哈希算法。

尚未实现（插件调用时会得到 404 或空结果）：`/api/capabilities`、`/api/cidReplacement`、`/api/portVideo`、`/api/votePort`、`/api/updatePortedSegments`、`/api/segmentInfo`、`/api/userStats`、`/api/setUsername`、`/api/chapterNames`、`/api/ota`；`/api/lockCategories/<前缀>` 与 `/api/videoLabels/<前缀>` 目前恒返回空数组。

部署提示：节点只监听明文 HTTP，生产环境请放在 HTTPS 反向代理之后，并把代理地址写入 `node.trusted_proxies`（否则所有用户共用一个限流桶）；代理同时负责连接数与慢连接超时。

详细协议规范见 [docs/PROTOCOL.md](docs/PROTOCOL.md)。

## 开源协议

本项目基于 [BSD 3-Clause License](LICENSE) 开源。
