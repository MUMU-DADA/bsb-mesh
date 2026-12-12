# bsb-mesh 生产环境部署指南

本文覆盖 `bsb-mesh` 从单机轻量社区节点（1C1G VPS）到高并发 PostgreSQL 节点与 Cloudflare 边缘缓存的完整生产部署实践。

---

## 1. 存储引擎选择（`[storage]`：SQLite vs PostgreSQL）

`bsb-mesh` 通过抽象数据库执行层（`DbConn`）和 7 组领域仓储接口（含 `ProfileStore`）支持多种底层数据库，目前内置 **SQLite（默认，零外置依赖）** 与 **PostgreSQL（默认启用 `postgres` Cargo feature，纯 Rust 驱动，零 OpenSSL 依赖）**。

### 1.1 配置方式

```toml
[storage]
# "sqlite"（默认，使用 [node] db_path）或 "postgres"
backend = "sqlite"
# backend = "postgres" 时必填（标准 PostgreSQL 连接串）
url = ""
# 读连接池大小；0 表示自动（SQLite 复用 [node] read_pool_size，PostgreSQL 默认 16）
max_connections = 0
```

如需将某节点切换到 PostgreSQL：

```toml
[storage]
backend = "postgres"
url = "postgres://bsb_mesh:YOUR_PASSWORD@127.0.0.1:5432/bsb_mesh"
max_connections = 16
```

> **仅需 SQLite 的极简编译**：若希望移除 `postgres` 驱动依赖以进一步缩减二进制体积，可使用 `cargo build --release --no-default-features`。

PostgreSQL 后端内置以下生产级加固能力：
- **断线自动重连自愈**：`PgConn` 自动识别连接关闭、SQLSTATE `08xxx` / `57P01–57P03` 与底层 I/O 断开，在查询与事务 `BEGIN` 阶段自动重连恢复（服务端重启或连接超时不断服）。
- **单连接语句缓存与批量写入**：每条连接维护上限 256 条的 Prepared Statement 缓存（重连时自动清空），高频跳过汇总与节点普查写入采用 300–400 行批量 `VALUES` 落盘。

### 1.2 跨引擎共识一致性的关键保证（`TEXT COLLATE "C"`）

无论节点运行在 SQLite 还是 PostgreSQL 上，全网必须算出逐字节相同的五项一致性根指纹：

1. `genesis_hash`（不可变创世数据指纹）
2. `events_root_xor`（签名事件集合指纹）
3. `stats_root_hash`（每日跳过统计汇总根指纹）
4. `nodes_root_hash`（全网节点普查根指纹）
5. `profiles_root_hash`（可变展示名称叠加层根指纹）

PostgreSQL 默认可能受操作系统 locale（如 `en_US.UTF-8` / `zh_CN.UTF-8`）影响文本排序顺序；`bsb-mesh` 在初始化 PostgreSQL 表结构时为全部 `TEXT` 列显式声明 `COLLATE "C"`（UTF-8 二进制字节序），与 SQLite 的默认 `BINARY` 排序完全一致，因此跨引擎混合组网可直接互相同步，无需对数据库实例的全局 locale 做特殊要求。

> **议会链双重持久化（`council.json` + 数据库 `meta` 镜像）**：议会决议链档案默认保存在 `<db_path>.council.json`，同时会在启动与决议推进时**自动镜像写入数据库 `meta.council_chain_json`**（四张创世表零改动）。即使在容器重建或切换无状态节点时丢失本地 `.council.json`，只要连接的数据库仍在，节点重启即可按 `network_id` 校验并自动无损恢复 `established = true`；生产环境仍建议将 `node.key`、`bridge.key` 与 `.council.json` 纳入离线备份。

### 1.3 SQLite ↔ PostgreSQL 迁移方式

`bsb-mesh` 的状态由**不可变创世快照** + **可联邦同步的签名日志、CRDT 汇总与展示名称档案**构成，切换存储引擎无需停服导库或手写 SQL 转换脚本：

1. 备份原有 `node.key`、`bridge.key` 以及 `<db_path>.council.json`。
2. 在新配置中设置目标 `[storage]`（保留原密钥与 `council.json` 路径）。
3. 执行 `bsb-mesh import-genesis --config config.toml /path/to/database.zip` 导入创世数据，并用 `bsb-mesh verify-genesis --config config.toml` 核验指纹。
4. 启动节点后，快通道游标同步、65,536 桶前缀对账、跳过统计汇总、节点普查汇总与展示名称（`/fed/v1/profiles`）会在数秒内自动从对端追平至五项根指纹完全一致。

---

## 2. 1C1G 低内存主机调优与极速 `import-genesis`

### 2.1 低内存自动适配

当宿主机总内存 `<= 1536 MB` 时，`bsb-mesh` 启动时自动启用低内存档位：

- SQLite 只读连接池采用 `mmap_size = 0`、`temp_store = FILE`、`cache_size = -2048`（约 2 MB/连接），单写者 `cache_size = -4096`。
- 480,000+ 片段 ID 内存查重集使用紧凑 128-bit 截断哈希表（`SegmentIdSet`，仅约 ~9 MB RAM）。
- 1C1G 实测稳态常驻内存（RSS）约 **70 MB**，可同时承载全量 48 万条创世数据、联邦同步与 6 页 Web 控制台。

### 2.2 原子暂存极速创世导入（零 2x WAL 磁盘峰值）

对全新的 SQLite 数据库执行 `bsb-mesh import-genesis` 时，程序自动启用**原子暂存构建路径**：

1. 在同目录创建 `<db_path>.importing.<pid>` 临时文件，开启 `PRAGMA journal_mode = OFF; synchronous = OFF; locking_mode = EXCLUSIVE;`。
2. 仅建基础表与主键，先流式导入 48 万条创世数据并校验 `genesis_hash`（若 `--expect` 或配置中 `genesis_hash` 不匹配，自动删除临时文件，目标路径不留任何残留）。
3. 数据落盘后顺序构建 11 个二级索引与部分索引（利用 SQLite 排序 B-Tree 构建，大幅减少随机 I/O）。
4. 切回 `PRAGMA journal_mode = WAL; synchronous = NORMAL; wal_checkpoint(TRUNCATE);` 并原子 `rename` 至目标路径。

该机制将 1C1G 主机全量导入的峰值磁盘占用从 ~2.0x（曾产生 >600 MB `-wal` 峰值）压降至 **~1.0x**，且导入耗时缩短数倍。

### 2.3 运行期自动维护（防草稿膨胀与 SQLite WAL 清理）

节点每 **30 分钟**（启动 60 秒后执行首轮）自动运行一次轻量后台维护：

- 仅清理早于 **7 个 `Asia/Shanghai` 自然日** 且已在 `stats_rollups` / `node_census_rollups` 完成签名归档的本机草稿行（未签名草稿与全网长期历史统计表 100% 保留）。
- 在 SQLite 模式下额外执行非阻塞 `PRAGMA wal_checkpoint(PASSIVE); PRAGMA optimize;`，防止长期运行下 `-wal` 文件持续增长并保持查询规划器统计新鲜。

### 2.4 推荐 `systemd` 服务单元

```ini
[Unit]
Description=bsb-mesh decentralized BilibiliSponsorBlock node
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=bsb-mesh
Group=bsb-mesh
WorkingDirectory=/var/lib/bsb-mesh
ExecStart=/usr/local/bin/bsb-mesh serve --config /etc/bsb-mesh/config.toml
Restart=on-failure
RestartSec=3
LimitNOFILE=65535
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ReadWritePaths=/var/lib/bsb-mesh

[Install]
WantedBy=multi-user.target
```

---

## 3. 原生 IPv6 双栈、反向代理、Cloudflare 橙色云与抗量子 TLS

`bsb-mesh` 进程本身仅监听明文 HTTP（建议监听 `127.0.0.1:9876`、`[::1]:9876` 或双栈 `[::]:9876` 并配合防火墙仅对回源 IP 放行）。生产环境务必前置 HTTPS 反向代理或 Cloudflare 橙色云。

### 3.1 原生 IPv6 双栈监听与 SSRF 防护

- **双栈单监听套接字**：在 `[node]` 中配置 `listen = "[::]:9876"` 时，程序通过 `socket2` 显式设置 `IPV6_V6ONLY = false`，在 Linux 与 macOS 上均可用同一套接字同时接受 IPv4 与 IPv6 连接。
- **CLI 通配符自动映射**：当 `[node] listen` 为 `0.0.0.0:9876` 或 `[::]:9876` 时，`bsb-mesh council` 与 `bsb-mesh node` 子命令会自动连接本机回环地址（`http://127.0.0.1:9876` / `http://[::1]:9876`），无需手动指定 `--url`。
- **IPv6 SSRF 与限流分桶**：`[federation] reject_private_peers = true`（默认）除拦截私有 IPv4 外，同时拦截全部 IPv6 私有/链路本地/过渡与保留段（含 `::x.y.z.w`、`64:ff9b:1::/48`、6to4 `2002::/16`、Teredo `2001:0000::/32`、`100::/64`、`2001:2::/48`、`2001:db8::/32`、ORCHID/ORCHIDv2）；客户端 IPv6 限流与单 IP 投票去重按 `/64` 前缀分桶，避免用户切换同网段隐私地址绕过限流。

### 3.2 真实客户端 IP 与限流配置

务必在 `config.toml` 中正确配置代理信任链，否则全部客户端会共享代理 IP 的限流桶：

```toml
[node]
# 仅信任本机反代或 Cloudflare 回源网段；切勿在公网直连时放开 0.0.0.0/0
trusted_proxies = ["127.0.0.1/32", "::1/128"]
# 经 Cloudflare 橙色云代理时使用 cf-connecting-ip；纯 Nginx/Caddy 反代用 x-forwarded-for 或 x-real-ip
client_ip_header = "cf-connecting-ip"
```

### 3.3 抗量子混合 TLS（`X25519MLKEM768`）

- **Cloudflare 橙色云**：默认边缘 TLS 1.3 已原生支持 `X25519MLKEM768` 后量子混合密钥交换，无需额外配置；源站若无法占用 443 端口（例如共享 VPS），可通过 Cloudflare **Origin Rules** 将指定子域名回源路由至源站高位端口（或使用 **Cloudflare Tunnel** 实现零公网端口暴露）。
- **自建 Nginx / Caddy**：建议使用 OpenSSL 3.5+ 或 Go 1.24+（Caddy 2.9+），启用 `TLSv1.3` 并开启 `X25519MLKEM768:X25519` 密钥交换组。

### 3.4 防火墙最小权限

- 仅放行反向代理或 Cloudflare 回源网段访问源站 HTTP 端口（推荐启用 Cloudflare Authenticated Origin Pulls 或源站 IP 白名单）。
- 数据库端口（如 PostgreSQL `5432/tcp`）只监听 `127.0.0.1` 或内网私有网卡，严禁暴露公网。

---

## 4. Cloudflare 边缘缓存规则（Edge Cache Rule）模板

`bsb-mesh` 已为全部幂等公开读接口（`/api/skipSegments*`、`/api/videoLabels*`、`/api/lockCategories*`、`/api/lockReason`、`/api/overview`、`/api/leaderboard`、`/api/communityStats`、`/api/nodeStats`、`/api/nodeContribution` 等）设置短 TTL `Cache-Control: public, max-age=...` 响应头，同时为能力探测、实时监控与联邦接口设置 `Cache-Control: no-store`（`/api/ota` 在未配置 `[bsb_api] ota_file` 时返回 `503` + `no-store`，配置后返回 `200` + `public, max-age=300`）。

由于 Cloudflare 默认仅缓存静态文件扩展名，不会缓存无后缀的 JSON API，推荐在 Cloudflare **Rules → Cache Rules**（阶段 `http_request_cache_settings`）中配置一条精准白名单规则，只缓存指定域名的幂等 `GET /api/*` 读接口，**严禁缓存 `/fed/v1/*`、`/api/capabilities`、`/api/localMonitor`、`/api/ready`、`/api/status*`、`/metrics` 以及任何 `POST` 写请求**：

### 4.1 规则表达式（Expression）

```text
(
  http.host in {"node1.example.com" "node2.example.com"}
  and http.request.method eq "GET"
  and (
    starts_with(http.request.uri.path, "/api/skipSegments")
    or starts_with(http.request.uri.path, "/api/videoLabels")
    or starts_with(http.request.uri.path, "/api/lockCategories")
    or http.request.uri.path in {
      "/api/lockReason"
      "/api/overview"
      "/api/leaderboard"
      "/api/communityStats"
      "/api/nodeStats"
      "/api/nodeContribution"
      "/api/getTotalStats"
      "/api/segmentInfo"
      "/api/userInfo"
      "/api/userStats"
      "/api/contributionStats"
    }
  )
)
```

### 4.2 规则动作（Action Parameters）

- **Cache eligibility**: `Eligible for cache`（`"cache": true`）
- **Edge TTL**: `Use cache-control header if present, bypass cache if not`（`"edge_ttl": {"mode": "respect_origin"}`）
- **Browser TTL**: **务必设为 `Respect origin TTL`**（`"browser_ttl": {"mode": "respect_origin"}`）——Cloudflare Free 计划默认将浏览器缓存 TTL 改写为 4 小时（`max-age=14400`），若不显式尊重源站头，浏览器插件会长时间缓存旧的 `/api/skipSegments/*` 响应，导致新提交片段或投票变动无法及时可见。

完整的 Ruleset `action_parameters` JSON 示例：

```json
{
  "cache": true,
  "edge_ttl": { "mode": "respect_origin" },
  "browser_ttl": { "mode": "respect_origin" }
}
```

### 4.3 上线后验证清单

1. 对公开读接口连续请求两次，确认第二次响应头包含 `cf-cache-status: HIT`：
   ```bash
   curl -sI "https://node1.example.com/api/overview" | grep -iE 'cache-control|cf-cache-status'
   curl -sI "https://node1.example.com/api/overview" | grep -iE 'cache-control|cf-cache-status'
   ```
2. 确认联邦同步、健康检查与本机监控接口始终返回 `cf-cache-status: DYNAMIC`（绝不被边缘缓存）：
   ```bash
   for p in /fed/v1/info /fed/v1/network /api/localMonitor /api/ready; do
     echo "=== $p ==="
     curl -sI "https://node1.example.com$p" | grep -iE 'cache-control|cf-cache-status'
   done
   ```
3. 核验全网五项一致性根指纹在所有节点逐字节一致且无告警：
   ```bash
   curl -s "https://node1.example.com/fed/v1/network" | jq '{
     node_name: .self_node.node_name,
     established: .trust.established,
     appointment_seq: .trust.appointment_seq,
     council_steps: .trust.council_steps,
     alarms: .trust.council_alarms,
     genesis_hash: .self_node.genesis_hash,
     events_root: .reconcile.root_xor_hash,
     stats_root: .stats_federation.stats_root_hash,
     nodes_root: .stats_federation.nodes_root_hash,
     profiles_root: .stats_federation.profiles_root_hash
   }'
   ```
4. 确认公网经反向代理无法越权调用本机节点直投接口（未配置 `local_api_token` 时必须返回 `403`；已配置时未带令牌必须返回 `401`）：
   ```bash
   curl -s -o /dev/null -w "%{http_code}\n" -X POST "https://node1.example.com/api/node/submitSegments" \
     -H 'Content-Type: application/json' -d '{}'
   ```

---

## 5. 节点展示名称与本机自动化直投（`/api/node/*`）

### 5.1 配置与修改节点可读名称

展示名称仅用于控制台和排行榜的可读呈现，不影响底层唯一标识符 `node_pubkey`：

- **启动自动签发**：在 `config.toml` 的 `[node]` 段写入 `name = "社区节点-北京"`（≤ 64 字符 / ≤ 128 字节），节点启动后会自动签发并向全网广播 `SignedDisplayProfile`；若重启时名称未变则自动跳过，不浪费版本与 PoW。
- **运行期改名或清空**：
  ```bash
  bsb-mesh node set-name --config /etc/bsb-mesh/config.toml --name "社区节点-上海"
  bsb-mesh node set-name --config /etc/bsb-mesh/config.toml --clear
  ```

### 5.2 本机自动化直投安全边界与调用方式

`POST /api/node/submitSegments`、`POST /api/node/vote`、`POST /api/node/profile` 使用本节点的 `node.key`（`origin = "native"`）直接签名入库并广播全网，自动完成批内与库内幂等去重（返回 `duplicate: true/false`），适合作为无人值守视频分析流水线的入库出口。

- **默认安全策略（`[node] local_api_token = ""`）**：仅放行**直连本机回环（`127.0.0.1` / `[::1]`）且不携带任何反代转发头**（`X-Forwarded-For`、`CF-Connecting-IP`、`X-Real-IP`、`Forwarded`、`CF-Ray`、`True-Client-IP`）的请求。即便 Nginx / Caddy / `cloudflared` 运行在本机并反代到 `127.0.0.1:9876`，来自公网的请求仍会被严格拒绝（`403 Forbidden`）。
- **跨机授权调用**：如需让另一台机器上的自动化 Worker 调用本节点直投接口，请生成高熵随机密钥填入 `[node] local_api_token`（切勿使用弱口令，且仅经 HTTPS 访问）：
  ```toml
  [node]
  local_api_token = "replace-with-64-hex-random-secret"
  ```
  调用时携带 `Authorization: Bearer <local_api_token>`：
  ```bash
  # 使用 CLI 直投单个片段（默认读取 config.toml 的监听地址与 local_api_token）
  bsb-mesh node submit --config /etc/bsb-mesh/config.toml \
    --video-id BV14741127BN --cid 168885122 \
    --start-sec 177.0 --end-sec 226.0 --category sponsor

  # 或通过 HTTP API 批量直投（单次最多 25 条，支持幂等重试）
  curl -sS -X POST "http://127.0.0.1:9876/api/node/submitSegments" \
    -H "Content-Type: application/json" \
    -d '{
      "videoID": "BV14741127BN",
      "cid": "168885122",
      "videoDuration": 952.8,
      "segments": [
        {"segment": [177.0, 226.0], "category": "sponsor", "actionType": "skip"}
      ]
    }'
  ```

---

## 6. 容器部署（Docker / Compose）与多架构预编译包

对于 1C1G 低配 VPS，**裸机单二进制 + `systemd` 仍是内存最省、链路最直接的首选**。若需在 NAS、容器面板或需要快速编排 PostgreSQL / Cloudflare Tunnel 的环境部署，仓库内置了精简多阶段 [Dockerfile](../Dockerfile) 与 [docker-compose.yml](../docker-compose.yml)。

### 6.1 Docker Compose 快速部署

```bash
# 1. 准备数据目录（入口脚本会自动修正 `/data` 权限并降权至非 root UID/GID 10001 运行 `bsb-mesh`）
mkdir -p ./data

# 2. 初始化配置与密钥（容器内需监听 0.0.0.0:9876，宿主机映射仅绑定 127.0.0.1:9876）
docker compose run --rm bsb-mesh init \
  --config /data/config.toml --listen 0.0.0.0:9876 --data-dir /data

# 3. 将官方 database.zip 放入 ./data 后导入创世快照
docker compose run --rm bsb-mesh import-genesis --config /data/config.toml /data/database.zip

# 4. 启动默认 SQLite 单容器节点
docker compose up -d
```

可选组合 Profile：
- **高并发 PostgreSQL 16 组合**：在 `./data/config.toml` 中设置 `[storage] backend = "postgres"` 与 `url = "postgres://bsb_mesh:<密码>@postgres:5432/bsb_mesh"` 后启动：
  ```bash
  BSB_PG_PASSWORD='replace-with-strong-password' docker compose --profile postgres up -d
  ```
- **零公网端口 Cloudflare Tunnel 组合**：在 Cloudflare Zero Trust 中将 Public Hostname 指向 `http://bsb-mesh:9876`，并在 `config.toml` 的 `[node] trusted_proxies` 中加入 Docker 桥接网段（如 `172.16.0.0/12`）与 `client_ip_header = "cf-connecting-ip"`：
  ```bash
  CLOUDFLARE_TUNNEL_TOKEN='<tunnel-token>' docker compose --profile tunnel up -d
  ```
- **纯 SQLite 极简镜像构建**（移除 PostgreSQL 驱动）：
  ```bash
  docker build --build-arg CARGO_NO_DEFAULT_FEATURES=1 -t bsb-mesh:sqlite-only .
  ```

> **容器健康检查说明**：镜像内置 `HEALTHCHECK` 探测 `GET /api/status`（进程存活），避免新加入节点在等待置顶节点确立锚点链期间被编排器误杀；外部反向代理或负载均衡请使用 `GET /api/ready` 作为业务就绪探针。

### 6.2 CI 与多平台预编译发布（`.github/workflows/`）

- **[ci.yml](../.github/workflows/ci.yml)**：自动校验 `src/db/` 外零 `rusqlite` 引用、`--no-default-features` 纯 SQLite 零警告编译、全量单元/集成测试、真实 PostgreSQL 16 跨引擎对等/断线重连/展示名测试，以及 `Dockerfile` 构建验证。
- **[release.yml](../.github/workflows/release.yml)**：推送 `v*` 标签（或手动 `workflow_dispatch` 预演）时，在全量测试通过后自动交叉编译并打包 5 份单二进制发行包及 `SHA256SUMS.txt`：
  - `x86_64-unknown-linux-musl` / `aarch64-unknown-linux-musl`（全静态链接，跨发行版零 `glibc` 依赖）
  - `x86_64-unknown-linux-gnu` / `aarch64-unknown-linux-gnu`（基于 `glibc 2.31` 目标的高吞吐发行版，兼容 Debian 11+ / Ubuntu 20.04+ / RHEL 9+）
  - `aarch64-apple-darwin`（macOS Apple Silicon 原生构建）
  - 如需同时向 GHCR 推送 `linux/amd64` + `linux/arm64` 多架构容器镜像，可在仓库 Variables 中设置 `ENABLE_GHCR_PUBLISH = true`。
