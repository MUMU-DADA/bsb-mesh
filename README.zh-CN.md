**[English](README.md) | 简体中文**

# bsb-mesh

**天然去中心化、兼容现有 BilibiliSponsorBlock（空降助手）与 SponsorBlock（内置 `Bilibili` / `YouTube` 多站点）数据格式与主要 REST API 的联邦节点**（Rust 单二进制）。兼容范围见下文“[与主线的兼容范围](#与主线的兼容范围)”。

## 核心特性

1. **协议级去中心化（`bsb-mesh/v1`）**
   - **抗量子混合公私钥身份 + 域分离签名（[docs/SIGNATURES.zh-CN.md](docs/SIGNATURES.zh-CN.md)）**：默认采用 `Ed25519 + ML-DSA-44`（Suite 1），创世密钥采用 `Ed25519 + ML-DSA-87`（Suite 2，`keygen --genesis`），全网统一以 64-hex `key_id = SHA-256("bsb-mesh:key-id:v2:" || pk)` 标识身份，批次内自携带公钥、双半段全过才有效，彻底摆脱单站 `globalSalt` 锁定。
   - **零浮点规范事件信封（JCS + 整数毫秒 `u64`）**：`event_id = SHA-256(JCS(...))` 直接兼作 64-hex 全局 `UUID`，天然跨语言哈希确定、全网写幂等。
   - **防时钟锁死 LWW-CRDT 投票**：每对 `(author, target_uuid)` 引入显式单调版本号 `rev`（`1..=32`），乱序到达严格按 `max(rev) > max(created_at) > lex_max(event_id)` 收敛，并拒收未来偏移超 5 分钟的事件。
2. **多站点单库逻辑分域 + 千万级可扩展双通道 HTTP 联邦同步（`RULES_VERSION = 8`，`/fed/v1/*`）**
   - **内置站点注册表（`Bilibili` / `YouTube`）与角色边界**：物理上始终保持单库（唯一 `bsb-mesh.db` / 唯一 PostgreSQL Database），逻辑上拆分为全网共享的 **`global` 域**（议会、信任/封禁、展示名、节点普查）与按站隔离的 **`site` 域**（事件、统计汇总与 65,536 桶 XOR 索引，拆出 `global_root_xor`、`site_roots_xor[service]`、`site_stats_roots[service]`）。**锚点节点**自动强制托管全部内置站点；**社区节点**通过 `[node] enabled_services` 按需选择至少 1 个站点（默认 `["Bilibili"]`），仅同步与落盘所选站点；当社区节点被议会提案晋升为锚点时，自动触发 `promotion_notice` 并在公示期内回卷游标预拉齐缺失站点历史数据。
   - **快通道**：`GET /fed/v1/events?since_seq=...&scopes=...` 按双方站点交集游标追平 + 签名且按对端去抖（`>= 5 s`）的轻量 `POST /fed/v1/announce`（仅推最多 64 个 ID 触发按需拉取，杜绝广播风暴与匿名拉取反射；`known_peers` 需先过 `/fed/v1/info` 握手才入表），并对因短暂未来时钟偏移被拒的对端拉取事件保留有界内存重试队列（最多 2,048 条，时钟追平后自动重试）。
   - **慢通道对账**：内存中维护按域拆分的 **65,536 桶 2-byte XOR 索引（`ScopedReconcileIndex`）**，通过 `GET /fed/v1/reconcile?prefix=...&scope=...` 做 16 叉自适应**字典序深度优先（DFS）**前缀分裂对账（跨轮次持久化游标续扫，深度 `<= 4`、单轮 `<= 64` 请求），大库离线数周重连也能稳步愈合。
3. **全网统一一个结果（网络定义）+ 5 层防 DoS 漏斗**
   - 创世数据、创世公钥、起始锚点节点、全部计票与统计规则合起来是一份“网络定义”，算出一个 `network_id`；只有 `network_id` 相同的节点才互相同步。同一个网络里，任何节点拿到同样的记录，算出的结果逐字节相同：结果不取决于节点自己的密钥、本地配置或记录到达的先后。详见下文“[全网统一一个结果](#全网统一一个结果)”。
   - 谁的话算数：**锚点节点**。起始锚点节点写在网络定义里；之后**锚点节点通过独立决议事件（`council.propose` / `council.vote`）自己改名单或升级网内规则**（可并行表决、支持自定义 3–30 天默认 7 天表决期，赞成达到法定多数——2 节点 `2/2`、3 节点 `2/3`、4 节点及以上严格超过三分之二 `floor(2n/3)+1`——即进入 3 天公示期，亦支持锚点单方自主退位，并自动统计每个锚点的历史履职率与超时缺席次数），该网络的**创世密钥（创世母证书 / 创世子证书）**只在出事时出面重新指定名单或激活网内规则升级（没有任何节点能自己指定自己）。程序本身不带任何私钥：每个人都可以用自己的创世密钥部署自己的网络，不同创世密钥的网络互不相干。变更时仅对受影响脏集合增量微批重算，读写零阻塞。图文说明见 [docs/GOVERNANCE.zh-CN.md](docs/GOVERNANCE.zh-CN.md)，完整规则见 [docs/ANCHORS.zh-CN.md](docs/ANCHORS.zh-CN.md)。
   - 多层入站漏斗（[docs/SIGNATURES.zh-CN.md](docs/SIGNATURES.zh-CN.md) §5）：512 KB / 25 条硬截断 + 单 IP 错签限流 → 形状校验（`v = 2`）→ 内存去重 → 信封哈希 → 时间窗与载荷 → PoW（提交 18 bits / 投票 14 bits，对所有人一视同仁）→ 公钥查表与绑定 → 先验 Ed25519（严格 RFC 8032）再验 ML-DSA（独立线程池 + `catch_unwind` + 1024 槽 LRU 缓存）。
4. **Drop-in 兼容现有空降助手生态（`/api/*` + 主线统计看板 + 节点直投）**
   - 内置 `import-genesis` 流式导入原版 `database.zip`（48 万条公开历史快照及可选 `userNames.csv`；采用 L1 索引瘦身 + L2 单表只读 `base_*` 合并存储，压缩约 51% 磁盘占用且 `genesis_hash` v2 逐字节不变；全新 SQLite 启用原子暂存极速导入，1C1G 实测 17 秒、零双倍 WAL 峰值；整个导入要么全部提交要么原子回滚），保留任意格式历史 UUID 与虚拟作者 `genesis:<old_user_id>`，并将 B 站创世中历史遗留的 `service="YouTube"` 别名行严格收口在 `Bilibili` 作用域内。创世数据是整个网络唯一不可变的根：导入后得到覆盖全部内容的指纹 `genesis_hash`，写进配置后，指纹不同的文件会被拒绝导入。
   - 暴露标准 `/api/skipSegments/:prefix`、`/api/skipSegments`、`/api/videoLabels/:prefix`、`/api/videoLabels`、`/api/voteOnSponsorTime`、`/api/viewedVideoSponsorTime`、`/api/lockCategories`、`/api/lockCategories/:prefix`、`/api/lockReason`、`/api/segmentInfo`、`/api/searchSegments`、`/api/userInfo`、`/api/userStats`、`/api/isUserVIP`、`/api/getViewsForUser`、`/api/getSavedTimeForUser`、`/api/userID`、`/api/getUsername`、`/api/setUsername`、`/api/capabilities`（通告 `supportedServices`/`enabledServices`/`promotionNotice`）、`/api/ota`（可选 `[bsb_api] ota_file`）、`/api/ready`、`/api/status`、`/api/status/:value`，以及支持 `?service=all|Bilibili|YouTube` 筛选的统计接口 `/api/overview`、`/api/communityStats`、`/api/leaderboard`（支持 `filter=all|users|nodes`）、`/api/contributionStats`、`/api/getTotalStats`。请求未启用或不支持的站点返回 `400` + `Cache-Control: no-store` 结构化 JSON 错误（`service_not_enabled` / `unsupported_service`）。
   - **可变展示名称叠加层（`display_profiles`，`profiles_root_hash`）**：节点与原生公钥可通过 `[node] name` / `POST /api/node/profile` / `bsb-mesh sign-profile` 随时设置或清空展示名称（自签名）；主线插件老用户可通过 `POST /api/setUsername` 改名（以 Lamport 哈希链证明 `SHA256^(5000 - rev)(privateUserID)` 避免向联邦泄露原始 `userID`，单账号最多 256 次改名）。因旧插件本身会把私有 `userID` 发给所连服务器，联邦侧仅采信**受信任锚点或绑定桥**签发的 `legacy_user` 名称（未背书社区节点仅本机生效不外传），底层按 `(subject_kind, subject_id, signer_pubkey)` 交换律分列存储，封禁作恶桥后另一可信桥的记录立即恢复。名称仅作界面展示，**绝不修改不可变创世表 `user_names` 与 `genesis_hash`，核心识别与权限仍严格以 `pubkey` / `publicUserID` 为准**。
   - **节点本机自动化直投（`/api/node/*` + `bsb-mesh node` CLI）**：面向无人值守/自动化视频打标场景，节点可使用自身 `node.key` 原生身份（`origin = "native"`）通过 `POST /api/node/submitSegments`、`POST /api/node/vote`、`POST /api/node/profile` 直接签名入库并广播（批内与库内自动幂等去重，返回 `duplicate: true/false`）。接口独立于公网 CORS 挂载，拒绝携带 `Origin` / 跨站 `Sec-Fetch-Site` 的浏览器请求（`403`），并**始终强制常量时间 Bearer 令牌鉴权（`401`）**（`init`/`join` 自动生成高熵 `[node] local_api_token`，旧配置留空时自动生成 `0600` 的 `local_api.token` 供本机 CLI 读取）。
5. **去中心化防作弊全网统计与五项一致性根指纹**
   - **跳过统计汇总（Stats Rollup，`stats_root_hash`）**：各节点按 `Asia/Shanghai` 日历天汇总本地跳过计数，签发带单调版本号 `rev` 的 `SignedStatsRollup`（`v = 3`，域分离 `bsb-mesh:stats-rollup:v3:`，混合签名），跨节点按确定性全序 `(rev, updated_at, rollup_hash)` 归并并生成跳过统计根指纹 `stats_root_hash`，任意重放、乱序、多跳中继绝不重复计数。`savedMs` 永不信任远端上报（全由本地 `segments_view` 确定性重算）；仅采信锚点节点上报并按每日单片段/单节点刷量封顶；节点不再是锚点节点后，其历史上报**在所有节点同时溯源清零**；本地 `/api/viewedVideoSponsorTime` 配备 IP 令牌桶 + `(IP, UUID)` 冷却去重。
   - **节点普查与贡献统计（Node Census Rollup，`nodes_root_hash`）**：通过 `NodeHeartbeatProof`（节点公钥 + 绑定桥接公钥双向联署与每日 PoW）、锚点节点实时挑战探活（区分 `公网可达` / `NAT 出站` 与子网女巫日限额）及 `/fed/v1/stats/nodes` 长期按日同步 `SignedNodeCensusRollup`，生成节点普查根指纹 `nodes_root_hash`；公开缓存接口 `/api/nodeStats`、`/api/nodeContribution` 展示全网节点规模历史曲线与各节点（锚点节点 / 曾任锚点 / 社区节点）的桥接与原生贡献总榜与明细。
   - **五项跨节点一致性根指纹**：全网任意节点（无论 SQLite 还是 PostgreSQL）可通过 `genesis_hash`、`events_root_xor`、`stats_root_hash`、`nodes_root_hash`、`profiles_root_hash`（以及锚点链 `chain_digest`）逐字节核验一致。
6. **内置零依赖 6 页 Web 控制台、SSH 全屏终端 TUI 向导与全栈中英双语（i18n）**
   - **全栈内置中英双语**：Web 控制台 6 页顶部提供一键语言切换器；SSH 全屏 TUI 内按 **`L`** 键即可实时切换英文/简体中文；CLI 与 TUI 支持 `--lang en|zh-CN` 参数或 `BSB_LANG` 环境变量（未指定时自动探测系统 locale）；全部文档与配置模板（[config.example.zh-CN.toml](config.example.zh-CN.toml) / [config.example.toml](config.example.toml)）均提供中英双语版本。
   - **命令行全屏 TUI 控制台（`./bsb-mesh` 无参数自动进入，或 `bsb-mesh tui`）**：面向 SSH 服务器与新手零门槛部署，内置 4 个分页——`[1 实时总览]`（节点在线状态、一致性根指纹、后台 P2P 创世引导实时磁盘进度条）、`[2 节点与流量]`（近 60 分钟请求趋势柱图、安全漏斗与对等节点状态）、`[3 议会治理]`（纪元/子证书、锚点履职率与决议明细）、`[4 部署与配置向导]`（选站、反代/Cloudflare 预设、一键 `systemd` 后台安装/热重启/在线改名）。
   - **入网前数据量探测与硬件智能预检（`bsb-mesh preflight`）**：在下载任何创世分片前先探测目标主网引导节点获取各站点实际体量，按稳态落盘 + 首次 P2P 暂存归并排序峰值磁盘与宿主机/容器 cgroup 内存进行预估；资源不足时提前拦截并自动推荐改跑单站 `Bilibili`（必要时可用 `--skip-preflight` 或 `BSB_SKIP_PREFLIGHT=1` 强制跳过）。
   - `/dashboard`（**本节点**：本机名称与身份、一致性根指纹、对等节点名称与状态、入站事件与统计上报双安全漏斗）
   - `/stats/overview`（**全网总览**，对标原主线 `/stats/overview/`：全网 KPI、近 14 天趋势图、片段分类分布）
   - `/stats`（**社区**，对标原主线 `/stats/`：今日社区动态、贡献总榜支持 **`全部 / 用户 / 节点`** 筛选、可读名称展示与可点击跳转节点详情的 `[锚点节点]`/`[曾任锚点]`/`[社区节点]` 徽章、个人历史明细）
   - `/stats/nodes`（**节点**，别名 `/nodes`：全网节点规模历史曲线、版本/签名套件分布、今日在线节点、节点贡献榜与单节点明细，含节点名称、桥接转发与原生签名直投拆分）
   - `/council`（**治理**：当前任命纪元与创世子证书状态、锚点节点可读名称与绑定桥、管理动作汇总、决议记录与逐票明细）
   - `/monitor`（**本机流量**，接入 `/api/localMonitor`：仅统计本机的分接口请求量、近 60 分钟环形趋势、缓存命中率、进程内存 / DB+WAL 与带可读作者名的最新签名事件流，不同步全网；接口默认公开只读，如需私有化请在反代侧加鉴权）
7. **灵活存储、原生 IPv6 双栈与生产级自愈（[docs/DEPLOYMENT.zh-CN.md](docs/DEPLOYMENT.zh-CN.md)）**
   - 默认零外置依赖单二进制：Rust + `rusqlite (bundled)`（单写者 Actor 零 `SQLITE_BUSY` + 只读池 + WAL Partial Index + 启动创世统计基线预计算 + 原子暂存极速 `import-genesis`），1C1G 低内存主机稳态仅约 70 MB RSS；亦内置可选多阶段 [Dockerfile](Dockerfile)、[docker-compose.yml](docker-compose.yml)（支持 SQLite / PostgreSQL / Cloudflare Tunnel 组合）与 GitHub Actions CI/多架构单二进制 Release 流水线。
   - 原生支持 `[storage]` 多数据库切换：通过抽象仓储层支持 `sqlite`（默认）与 `postgres`（纯 Rust `postgres` 驱动、零 OpenSSL 依赖、全列 `TEXT COLLATE "C"` 保证跨引擎五项根指纹逐字节一致、断线自动重连自愈、单连接 Prepared Statement 缓存与多行批量 `VALUES` 写入），高流量节点可直接接入 PostgreSQL 并配合 Cloudflare 边缘缓存横向扩展。
   - 原生 IPv6 双栈与运维自愈：监听 `[::]:9876` 时自动启用 `IPV6_V6ONLY = false` 同时服务 IPv4/IPv6，完备覆盖 IPv6 过渡/保留段 SSRF 拦截；议会链文件 `*.council.json` 自动镜像至数据库 `meta` 表兜底恢复；每 30 分钟后台自动清理早于 7 日且已签名归档的本机草稿行并对 SQLite 执行非阻塞 `wal_checkpoint(PASSIVE)` 与 `optimize`。

---

## 快速开始

> 完整配置项说明见 [config.example.zh-CN.toml](config.example.zh-CN.toml)。所有命令均支持 `--lang en|zh-CN` 或环境变量 `BSB_LANG` 切换输出语言。

```bash
# 1. 编译发布版单二进制
cargo build --release

# 2. 零门槛交互式部署与终端监控（推荐新手 / SSH 运维）：
#    a) 直接无参数运行（在交互式终端中自动启动全屏 TUI 控制台，按 L 键实时切换中英文：
#       先自动探测目标主网数据量并评估本机硬件，再引导配置托管站点、Cloudflare/Nginx 反代并一键注册启用 systemd 后台服务；
#       已有节点则直接进入实时监控面板）：
sudo ./target/release/bsb-mesh --lang zh-CN
#       （也可显式调用：bsb-mesh tui --config /etc/bsb-mesh/config.toml；非交互管道下无参数运行会直接输出帮助并退出）
#    b) 仅做入网前数据量预估与本机硬件检测（不改盘，支持 --json 输出与 --services all 评估全站）：
./target/release/bsb-mesh preflight --services Bilibili,YouTube

# 3. 命令行一键加入主网并启用节点（同样内置入网前容量与硬件预检；内置主网定义已填入 networks/mainnet.toml 时适用，开发构建可附 --network-file）：
#    a) Linux 一键加入并注册启用 systemd 后台服务（敲完即可直接关闭终端，缺省自动 P2P 拉取并校验创世数据）：
sudo ./target/release/bsb-mesh join --name "社区志愿节点" --services Bilibili
#       （也支持等价参数写法：sudo bsb-mesh init --mainnet --enable --name "社区志愿节点"）
#       （资源受限但需强行跳过预检时可加 --skip-preflight 或设置 BSB_SKIP_PREFLIGHT=1）
#       （查看生成的单元而不改盘：bsb-mesh join --network-file 某网络.toml --print-unit）
#       （卸载 systemd 服务但默认保留密钥与数据库：sudo bsb-mesh uninstall-service）
#
#    b) 前台 / Docker 一键自动初始化并直跑（缺少 config.toml 时 serve 自动按内置主网或 --network-file 初始化）：
./target/release/bsb-mesh serve --name "社区志愿节点" --services Bilibili
#       （指定外部网络文件，如仓库测试网：bsb-mesh serve --network-file networks/testnet.toml --name "测试节点"）
#       （或：bsb-mesh join --foreground --network-file 某网络.toml）
#
#    c) 手动分步初始化（或自建独立网络）：
#       - 加入主网或指定网络文件：
./target/release/bsb-mesh init --network-file 某网络.toml --config config.toml --data-dir ./data
#       - 自建一个网络（本节点是首个锚点节点；创世密钥请在离线可信机器用 bsb-mesh keygen --genesis 生成）：
./target/release/bsb-mesh init --new-network --genesis-key <创世 key_id> --config config.toml --data-dir ./data

# 4. 创世数据同步（两种方式任选其一）：
#    - 自动 P2P 创世引导（推荐）：加入已有网络后直接启动节点（join / serve），会自动从 pinned_peers
#      拉取所托管站点的创世快照并逐行 SHA-256 校验，无需手动找 database.zip（也可单独跑 bootstrap-genesis）。
#    - 离线导入（自建网络或本地已有快照时）：指纹和网络定义对不上的文件会被拒绝，什么都不会写入。
./target/release/bsb-mesh import-genesis --config config.toml /path/to/database.zip
#    查看本节点的网络定义和 network_id（两台节点的 network_id 相同才会互相同步）：
./target/release/bsb-mesh network --config config.toml

# 5. 启动节点（同时提供 /api/* 兼容网关、/fed/v1/* 联邦同步与 /dashboard 监控看板）
./target/release/bsb-mesh serve --config config.toml

# 6. 查看分布式网络状况统计（全屏 TUI、浏览器打开 /dashboard 或命令行查询）
./target/release/bsb-mesh status --url http://127.0.0.1:9876
# Prometheus 指标导出：GET http://127.0.0.1:9876/metrics
# 完整遥测 JSON：GET http://127.0.0.1:9876/fed/v1/network
```

### 常用签名工具命令

```bash
# 生成独立用户/审核员混合密钥（Suite 1: Ed25519 + ML-DSA-44）
bsb-mesh keygen --out ./author.key
# 生成网络创世密钥（Suite 2: Ed25519 + ML-DSA-87，离线保存）
bsb-mesh keygen --genesis --out ./genesis.key

# 本地签名一条原生片段提交事件（带 18-bit PoW）
bsb-mesh sign-submit --key ./author.key --video-id BV14741127BN --cid 168885122 \
  --start-ms 177000 --end-ms 226000 --category sponsor --pow-bits 18 > event.json

# 推送至任意联邦节点
curl -X POST http://127.0.0.1:9876/fed/v1/events \
  -H 'Content-Type: application/json' -d @event.json

# 用锚点节点的密钥签一条声明（隐藏片段 / 锁定分类 / 封禁旧用户或公钥 / 认领自己的桥 / 撤回）
# 有多个锚点节点时，要过半数的锚点节点签了同样的声明才生效
bsb-mesh sign-attest --key ./data/node.key --subject-type segment \
  --subject-id <UUID> --action hide --reason "false positive" --out attest.json
# 推送到任意一个节点即可，它会随普通事件同步到全网
curl -X POST http://127.0.0.1:9876/fed/v1/events \
  -H 'Content-Type: application/json' -d @attest.json

# 锚点节点改自己的名单（Rule Set 8 独立决议机制，日常人事变动不需要创世密钥）
bsb-mesh council status                                # 当前名单、进行中的决议、投票规则、告警与置顶节点一致性
bsb-mesh council propose --add <节点公钥> --voting-days 7 --reason "接纳新锚点"
                                                       # 发起独立决议（默认 7 天，主网 3–30 天；也可 --remove）
bsb-mesh council resign --yes --reason "主动卸任"       # 锚点单方自主退位（免他人投票，直接进 3 天公示期；最后 1 人禁退）
bsb-mesh council vote --resolution <决议编号> --choice approve|reject|abstain --reason "..."
                                                       # 针对指定决议投票或改票（快捷别名：council sign / council veto）
bsb-mesh council list --all                            # 查看全部独立决议（含已通过/否决/过期历史）
bsb-mesh council show <决议编号>                        # 查看单条决议详情与逐人投票/缺席明细
bsb-mesh council stats                                 # 查看各锚点节点治理参与率（赞成/反对/弃权/超时缺席）

# 节点展示名称与本机自动化直投（使用节点 node.key 原生身份，自动读取 local_api_token 或 local_api.token Bearer 鉴权；--service 可选 Bilibili/YouTube）
bsb-mesh node set-name --config config.toml --name "社区志愿节点"        # 运行期修改节点可读名称（--clear 可清空）
bsb-mesh node submit --config config.toml --service Bilibili --video-id BV14741127BN \
  --cid 168885122 --start-sec 177.0 --end-sec 226.0 --category sponsor   # 节点直投单个片段（也支持 --batch-json 批量）
bsb-mesh node vote --config config.toml --uuid <UUID> --vote-type up     # 节点直投投票（up|down|undo|category）
bsb-mesh sign-profile --key ./author.key --name "独立贡献者" --rev 1     # 离线签发独立公钥展示名称（POST /fed/v1/profiles）

# 离线低开销流式导出上游兼容 database.zip 快照（严格只读、分块限速，不阻塞线上 serve）
bsb-mesh export-snapshot --config config.toml --service Bilibili --out ./bilibili-database.zip --write-sha256

# 出事时用创世母证书/子证书重新指定锚点名单（在保管密钥的机器上执行，不需要联网；立即生效并压过此前决定）
# 1) 离线母证书指定名单并签发子证书（--delegate-keys 支持 1-of-1 或 M-of-N）：
bsb-mesh appoint --network-id <network_id> --key /安全冷存/genesis.key \
  --number 1 --anchors <节点公钥>,<节点公钥> \
  --delegate-keys <子证书公钥1>,<子证书公钥2> --delegates-required 1 --out parent-1.json
# 2) 日常由子证书代为行使创世救火权（--sub-number >= 1，禁止子生孙）：
bsb-mesh appoint --network-id <network_id> --key /温备/child1.key \
  --number 1 --sub-number 1 --anchors <节点公钥>,<新节点公钥> --out child-1-1.json
# 3) 若子证书泄露，用离线母证书签发下一期 --number 2 --revoke-delegates 即可一键吊销并覆盖：
bsb-mesh appoint --network-id <network_id> --key /安全冷存/genesis.key \
  --number 2 --anchors <节点公钥>,<新节点公钥> --revoke-delegates --out parent-2.json
# 推送到任意一个节点；各节点的 /fed/v1/network-definition 与 /fed/v1/council 会显示生效的纪元与活跃子证书
curl -X POST http://127.0.0.1:9876/fed/v1/events \
  -H 'Content-Type: application/json' -d @parent-1.json
```

## 全网统一一个结果

**目标**：同一个网络里，任何节点对同样的记录给出完全相同的结果；任何人都可以把两个节点的结果拿来对比核验。

**网络定义**（配置文件的 `[network]` 段，全网必须一致；`bsb-mesh network` 可打印它和由它算出的 `network_id`）：

| 项 | 含义 |
| --- | --- |
| `genesis_hash` | 创世数据的指纹。创世数据是唯一的根，所有节点都从它往后记。 |
| `genesis_hashes` | 可选的按站点独立创世指纹表（`[network.genesis_hashes]`），非空时计入 `network_id`。 |
| `genesis_keys` | 创世母证书公钥（支持多签）：离线保管，可在紧急情况下重设锚点名单、升级网内规则版本，以及签发/轮换/吊销日常创世子证书。 |
| `genesis_keys_required` | 一次指定需要几把创世密钥签同样的内容（默认 1；可以设成例如 3 把里签 2 把）。 |
| `seed_keys` | 起始锚点节点（节点公钥）。此后由锚点节点自己改名单。 |
| `council_notice_secs` | 锚点节点改名单的公示期（秒），默认 259200 即 3 天。0 表示不设公示期，只适合测试和密钥都在一个人手里的私网。 |
| `submit_pow_bits` / `vote_pow_bits` | 每条记录必须带的 PoW，对所有人一样。 |
| `bridge_crowd_vote_milli` / `crowd_cap_milli` | 匿名人群的票重和单个片段上的总封顶。 |

`[network]` 以外的配置只决定“我这台节点的门口收不收、跑多快”，不改变计算规则。旧版本里会让各节点算出不同结果的配置（`[[trust_sources]]`、`[votes]`、`pow.submit_bits`、`stats.trusted_nodes_only` 等）已经移除，配置文件里若还留着，启动时会提示。

需要知道的四个例外：
- **锚点名单是各节点和自己置顶的节点一起定下来的。** 名单的每一步变更要过公示期，各节点按自己的时钟计时、和置顶节点核对后记进自己的档案（数据库旁的 `*.council.json`），记下之后谁也改写不了；新节点向置顶节点询问并用记录核对。名单一旦确定，由名单和记录算出的一切结果仍然逐字节相同。各节点在 `/fed/v1/network-definition` 公开名单来历的指纹 `chain_digest`，可以互相比对。
- **时钟。** 带有效期的声明何时到期、未来时间的记录何时可收（固定容差 5 分钟），按各节点自己的时钟判断；清扫每分钟一次。所以在到期时刻前后，两个节点可能有一两分钟不一致；时钟错得离谱的节点会一直不一致。
- **不参与统计的节点**（`stats.enabled = false`）不收也不同步跳过上报，它的统计页不完整。
- **`federation.require_same_network = false`** 会把不同网络的记录混在一起，仅供实验。

另外，除议会治理记录（`council.appoint`、`council.propose`、`council.vote`）外，记录本身不带“属于哪个网络”的标记（这样换网络定义时历史记录才能保留）：一把节点公钥在哪个网络是锚点节点，它签的声明在那个网络就算数。**重要警告：主网严禁复用测试网的节点密钥、桥接密钥或创世密钥！** 议会治理记录写明是给哪个网络的，在别的网络里一律无效。

**谁的话算数**（图文说明见 [docs/GOVERNANCE.zh-CN.md](docs/GOVERNANCE.zh-CN.md)，完整规则见 [docs/ANCHORS.zh-CN.md](docs/ANCHORS.zh-CN.md)）：

- **锚点节点**是说话算数的节点。网络定义里写着起始锚点节点；之后**由锚点节点通过独立决议改名单或发起网内规则升级**：任一现任锚点节点可随时发起独立决议（`council.propose`，支持 `--add`/`--remove` 与 `--upgrade-rules-to <版本号>`，自定义 3–30 天、默认 7 天投票窗口，多条决议并行互不阻塞），其他锚点节点按决议编号显式投赞成/反对/弃权（`council.vote`）。投票截止前获得足够全体现任锚点赞成（2 个锚点需 `2/2`、3 个锚点需 `2/3`、4 个及以上需 `floor(2n/3)+1`）即立刻进入 3 天公示期（不投票和弃权不缩小分母，计票等同反对，但在历史审计与参与率统计中单独记为“超时缺席”）；投票与公示期内赞成者可改票撤回，**公示期满进入定案确认期后锁定不可再撤票**，再经约 1 小时确认后生效。生效之后才冒出来的旧名单凑票或超时倒签一律无效，节点会告警。
- **创世密钥（创世母证书 / 创世子证书）**负责在紧急情况下重新指定锚点名单（或激活网内规则升级，立即生效并压过锚点节点此前的决定），只用来救火：锚点节点多数串通、名单僵住、等不了公示期的紧急情况。写入网络定义的根创世密钥（**创世母证书**，离线冷存）还独家拥有签发、轮换与吊销日常**创世子证书**（`--delegate-keys`）的权力。它们不投票、不隐藏、不封禁、不上报统计，节点运行也不需要它们。每一次使用都是全网可见的记录。创世母证书公钥是网络定义的一部分：换一套创世母证书就是另一个网络，两个网络之间什么都不共享。
- **节点和它置顶的节点（`pinned_peers`）一起对名单变更下结论**：自己的公示期满、过半数置顶节点那边也期满才生效；离线期间错过的变更，回来后听过半数置顶节点的，且自己手里的签名记录对得上才采纳。新节点在弄清名单之前不对外提供片段（`/api/ready` 返回 503）。多节点的网络里每个节点都应置顶至少 3 个不同人运营的节点，最好是锚点节点（要过半数答得上来才会跟进变更）。没有置顶节点的节点只在“名单上只有它自己”时才自己做决定：网络的创建者在名单上有了第二个锚点节点之后必须配置置顶节点。
- 创世密钥重新指定名单时，所有正在运行的节点立刻以它为准，包括丢了档案、搞不清名单的节点。
- 是不是锚点节点，按“现在”算，对它签过的一切生效：新加入的节点以前签的声明立即算数；被换下的节点签过的一切同时失效（它隐藏的片段恢复、它上报的统计清零、它的绑定桥回到匿名人群）。
- **锚点节点共同行使权力**：隐藏片段、锁定分类、封禁旧用户或非锚点公钥、迁移 cid，都要**过半数**的锚点节点签了同样的声明才生效；任何一个可以撤回自己的那份。只有一个锚点节点时，它自己说了算（和单机服务器一样）。
- 锚点节点和它的绑定桥组成一个**单位**：节点为桥签一条 `trust`，桥也只为这一个节点签一条 `trust`，两边都签了才算。单位里旧用户的票才按全额计。锚点节点启动后会自动和自己的桥互签。
- 不属于任何单位的桥背后的某个用户，可以按排行榜上显示的 `bridge:…` 形式的 ID 单独封禁，不影响真正的那位旧用户。
- 同一作者对同一对象只算最新的一条声明（按声明自带的时间，再按 ID），与到达先后无关；最新的那条过期后，更早的那条不会“复活”。
- 针对锚点节点公钥或创世公钥的声明一律无效：锚点节点只能通过改名单换下，锚点节点也封禁不了创世密钥。
- 节点对自己没有任何特殊待遇：自己的节点密钥、自己的桥、自己统计到的跳过次数，都只有在它是锚点节点时才算数，和别的节点看它的方式完全一样。

**创世任命的编号只能往上加，每个编号只用一次**：母证书任命的母纪元编号（`--number`）每次比当前生效的母纪元大 1 即可，子证书任命在同一母纪元下的子编号（`--sub-number`）每次递增 1；同一个编号再签另一份名单会抹掉锚点节点此后的全部决定，命令行在能看到记录时会拒绝。

**创世密钥丢了或被盗怎么办**：如果日常使用的**创世子证书**丢失或疑似泄露，离线保管的**创世母证书**只需签发下一期母纪元（`--number <上一期+1> --revoke-delegates` 或换新子证书），即可在不改变 `network_id` 的前提下在网内一键吊销旧子证书并覆盖其一切任命。如果离线**创世母证书**本身丢了，日常运转不受影响（锚点节点照常改自己的名单，此前已授权的子证书仍可在当前母纪元履职），只是无法再轮换或吊销子证书；如果根创世母证书达到多签门槛的私钥全部被盗，网络内部无法作废写入 `[network] genesis_keys` 的根母证书，彻底的办法是各节点运营者一起换一份新的网络定义（新的创世母证书公钥，`seed_keys` 写上要继续用的锚点节点），数据库照旧保留；这一步靠运营者们同意，不靠旧密钥。因此生产主网强烈建议**创世母证书采用多签（`genesis_keys_required`，如 2-of-3）深度离线冷存，日常仅动用创世子证书**。

**为什么锚点节点不是用户选出来的**：目标仍然是由用户按公开规则产生锚点节点。为此做过两个设计（按在线率、按创世数据里的贡献），都经独立评审否决：在线率可以刷，先开一批常在线节点的人会拿走全网；按贡献选举需要用户自己持有密钥，而现在的旧插件没有。所以现阶段名单由在名单上的节点自己把关（新成员要超过三分之二的现任成员公开同意，靠多开服务器进不来），创世密钥只兜底；等客户端重写、用户有了自己的密钥，再用新的规则版本引入选举。详见 [docs/ANCHORS.zh-CN.md](docs/ANCHORS.zh-CN.md) 第 8 节。

## 入库、投票与对端评分的规则（重要）

- **从对端收什么，只取决于记录本身和网络定义。** 事件被拒有两类：*无效*（事件哈希或签名对不上，任何诚实节点结论都一样）和*未收*（时间窗、PoW 不足、不认识的载荷；以及只在本节点门口生效的每日配额、浪涌加难、被封禁者的直接投递）。只有转发*无效*数据的对端才会被扣分；扣分每 10 分钟减半，达到 10 分隔离 30 分钟后自动恢复。被封禁公钥的记录从对端来时照样保存，只是不计入结果，这样所有节点保存的记录是同一份。
- **配额和浪涌加难只针对直接投递**（`POST /fed/v1/events`）。从对端拉来的历史不计配额、不触发也不受浪涌影响；没做 PoW 的垃圾事件不会触发浪涌。
- **单个事件规范化后不超过 4096 字节**（协议常量），各字段都有长度和取值限制；`legacy_user_hash` 必须是 64 位小写十六进制。分页同时按条数和字节数封顶，并带 `has_more`。
- **票重**：锚点节点（及其单位里的绑定桥）自己的公钥 2 票；单位里的绑定桥背后的旧用户 1 票，其中创世 VIP 名单里的用户 2 票（桥属于某个锚点节点，它对“这个用户是谁”的说法才被全网采信）。全额票按单位合计，并且**每个单位的合计有上限**：有多个锚点节点时，任何一个单位单独都不能把片段投下线（2 到 6 个锚点节点时每个单位最多 ±1 票，要两个单位都投反对才下线；更多时见 [docs/ANCHORS.zh-CN.md](docs/ANCHORS.zh-CN.md) 的表）；只有一个锚点节点时没有上限。同一个旧用户在一个单位里只算一票。其余都是匿名人群：陌生公钥每个 1 票，不属于任何单位的桥背后的旧用户每人 0.3 票且每个桥合计最多 ±1 票，整个人群对单个片段合计最多 ±1 票（有多个锚点节点时最多为单位上限的一半）——密钥和桥都可以无限生成，所以人群单独永远无法改分类，也**永远不能让片段跨过“下线”这条线（-2 分）**：既不能把在线的片段投下线（创世数据里本来就是 -1 分的也不行，人群最多把它压到差一点下线），也不能把已下线的拉回来。有多个锚点节点时，要有规定数量的单位各自净投反对，片段才会下线；要把创世数据里已经下线的片段拉回来，同样要这么多单位各自净投赞成；改分类也要这么多单位支持同一个新分类，人群既凑不够数，也拦不住。已锁定的片段只有全额票能拉低或改分类，提交者本人也不行。
- **锁定分类的含义与主线一致**：被锁定的（视频，分类）不接受新提交。除创世快照里已有的片段外（网络只有一个锚点节点时，它自己公钥的原生提交也除外），该分类下的片段一律不下发（不论提交时间）；片段自身的 `locked` 标记只来自创世数据。
- **桥按主线规则收票**（`legacy_bridge.enforce_mainline_vote_rules`，只影响本节点的桥收不收）：目标片段不存在回 404；普通用户必须在同分类已有可见提交、且同一客户端地址对同一片段只算一个用户，否则回 200 但不生效；提交者踩自己的片段即撤回，撤销投票可恢复；重复提交回 409；锁定分类的新提交回 403。
- **统计**：提交数、贡献者等由签名记录算出，任何节点都能核验。跳过次数来自匿名观众，没有任何节点能核验别人的数字（原主线服务器也不能），所以规则是：只计锚点节点签名上报的数字（节点对自己也一样：只算自己已经签名公布的那部分，不多算），每个节点每天每片段有固定上限，节点不再是锚点节点则其数字全部清零。任何一天的上报都保留并同步，后加入的节点最终拿到同样的上报、显示同样的合计；`statsRootHash` 覆盖全部被计入的上报，用于互相核对。节点重建数据库（同一把节点密钥）后，会从对端拿回自己以前签过的上报并接着往下记。
- **只和同一网络的节点同步**（`network_id` 相同）。

## 与主线的兼容范围

已对照主线 `BilibiliSponsorBlock/server` 与 `ajayyy/SponsorBlockServer` 核对实现：按哈希前缀与直查拉取片段（`/api/skipSegments`、`/api/skipSegments/<前缀>`）、全视频标签（`/api/videoLabels`、`/api/videoLabels/<前缀>`，按锁定优先及主线 `sponsor > exclusive_access > selfpromo > aigc_*` 优先级挑选）、提交、投票、上报跳过、`/api/capabilities`、`/api/ota`（默认关闭返回 `503 ota_disabled`，可按需配置 `[bsb_api] ota_file` 提供静态 JSON）、`/api/ready`、`/api/status`、`/api/status/<字段>`、`/api/userInfo`（含旧别名 `/api/getUserInfo`）、`/api/userStats`、`/api/isUserVIP`、`/api/getViewsForUser`、`/api/getSavedTimeForUser`、`/api/userID`、`/api/segmentInfo`、`/api/segmentID`、`/api/chapterNames`、`/api/searchSegments`、`/api/getTotalStats`、`/api/getDaysSavedFormatted`、`/api/getTopUsers`、`/api/getTopCategoryUsers`（大站点超 50 万行分类自动返回上游同款 `503` 过载保护）、`/api/getUsername`、`/api/setUsername`（Lamport 哈希链证明避免泄露原始 `userID`，最多 256 次改名；联邦仅认受信任锚点/绑定桥签发，未背书社区节点本机立即可见）、`/api/lockCategories`、`/api/lockCategories/<前缀>`、`/api/lockReason`，以及用户 ID / 视频哈希算法；同时提供 `bsb-mesh export-snapshot` 离线低开销流式导出上游兼容 `database.zip`（含 `sponsorTimes.csv`、`lockCategories.csv`、`vipUsers.csv`、`userNames.csv`、`manifest.json` 与可选 `.sha256`）。

此外，节点还提供面向本机或授权自动化流水线的原生写接口：`POST /api/node/submitSegments`（自动幂等去重）、`POST /api/node/vote`、`POST /api/node/profile`。该组接口独立于公网 CORS 挂载，拒绝携带 `Origin` 或跨站 `Sec-Fetch-Site` 的浏览器请求（`403`），并始终要求常量时间 `Authorization: Bearer <token>` 鉴权（`401`，令牌来自 `[node] local_api_token` 或自动生成的 `0600` `local_api.token`；详见 [docs/DEPLOYMENT.zh-CN.md](docs/DEPLOYMENT.zh-CN.md) §5）。

节点是不是锚点节点，不影响插件的用法，只影响分量（`tests/suite/client_compat.rs` 按插件源码里的请求在两种节点上各走一遍）。在一个不是锚点节点的节点上：用户照常提交、拉取、投票、撤回，也能在“我的贡献”里看到自己经本节点的提交（只有本节点这样显示，全网的片段、票数、排行榜、合计不受影响）；但他们的票按匿名人群计（默认每票 0.3，整个人群合计封顶 1 票），本节点上报的跳过数不计入任何合计。节点成为锚点节点后，这些用户此前的提交和投票自动按完整分量重算。

刻意不支持的中心化抓取接口（需主站实时抓取 B 站 / YouTube 上游 API 与中心化锁，与去中心化多节点架构不兼容）：`GET/POST /api/cidReplacement` 显式返回 `501`（联邦内由锚点议会通过 `segment.cid_migrate` 签名事件完成 CID 迁移，且 `/api/capabilities` 已向插件声明 `cidReplacement.reporting = false`）；跨平台搬运读接口 `GET /api/portVideo` 与 `GET /api/portVideo/<前缀>` 返回 `404`（与主线无数据时行为一致，插件静默忽略），写接口 `POST /api/portVideo`、`POST /api/votePort`、`POST /api/updatePortedSegments` 显式返回 `501`。

部署提示：节点只监听明文 HTTP（支持 `[::]:9876` 原生 IPv4/IPv6 双栈监听），生产环境请放在 HTTPS 反向代理或 Cloudflare 橙色云之后，开启抗量子混合 TLS 密钥交换（`X25519MLKEM768`），并把代理地址写入 `node.trusted_proxies`（否则所有用户共用一个限流桶）；PostgreSQL 切换、1C1G 调优、原生 IPv6、节点直投鉴权、`systemd` 模板与 Cloudflare 边缘缓存规则详见 [docs/DEPLOYMENT.zh-CN.md](docs/DEPLOYMENT.zh-CN.md)，配置模板见 [config.example.zh-CN.toml](config.example.zh-CN.toml)。

详细协议与签名规范见 [docs/PROTOCOL.zh-CN.md](docs/PROTOCOL.zh-CN.md) 与 [docs/SIGNATURES.zh-CN.md](docs/SIGNATURES.zh-CN.md)。

## 开源协议

本项目基于 [BSD 3-Clause License](LICENSE) 开源。
