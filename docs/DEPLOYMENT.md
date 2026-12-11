# bsb-mesh 生产环境部署指南

本文覆盖 `bsb-mesh` 从单机轻量社区节点（1C1G VPS）到高并发 PostgreSQL 节点与 Cloudflare 边缘缓存的完整生产部署实践。

---

## 1. 存储引擎选择（`[storage]`：SQLite vs PostgreSQL）

`bsb-mesh` 通过抽象数据库执行层（`DbConn`）和 6 组领域仓储接口支持多种底层数据库，目前内置 **SQLite（默认，零外置依赖）** 与 **PostgreSQL（默认启用 `postgres` Cargo feature，纯 Rust 驱动，零 OpenSSL 依赖）**。

### 1.1 配置方式

```toml
[storage]
# "sqlite"（默认，使用 [node] db_path）或 "postgres"
backend = "sqlite"
# backend = "postgres" 时必填（标准 PostgreSQL 连接串）
url = ""
# 读连接池大小；0 表示复用 [node] read_pool_size（至少 2）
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

### 1.2 跨引擎共识一致性的关键保证（`TEXT COLLATE "C"`）

无论节点运行在 SQLite 还是 PostgreSQL 上，全网必须算出逐字节相同的四项一致性根指纹：

1. `genesis_hash`（创世数据指纹）
2. `events_root_xor`（签名事件集合指纹）
3. `stats_root_hash`（每日跳过统计汇总根指纹）
4. `nodes_root_hash`（全网节点普查根指纹）

PostgreSQL 默认可能受操作系统 locale（如 `en_US.UTF-8` / `zh_CN.UTF-8`）影响文本排序顺序；`bsb-mesh` 在初始化 PostgreSQL 表结构时为全部 `TEXT` 列显式声明 `COLLATE "C"`（UTF-8 二进制字节序），与 SQLite 的默认 `BINARY` 排序完全一致，因此跨引擎混合组网可直接互相同步，无需对数据库实例的全局 locale 做特殊要求。

> 注意：议会决议链档案 `<db_path>.council.json` 仍保存在 `[node] db_path` 所在目录中，请确保该目录对服务账号可写并纳入备份。

### 1.3 SQLite ↔ PostgreSQL 迁移方式

`bsb-mesh` 的状态由**不可变创世快照** + **可联邦同步的签名日志与 CRDT 汇总**构成，切换存储引擎无需停服导库或手写 SQL 转换脚本：

1. 备份原有 `node.key`、`bridge.key` 以及 `<db_path>.council.json`。
2. 在新配置中设置目标 `[storage]`（保留原密钥与 `council.json` 路径）。
3. 执行 `bsb-mesh import-genesis --config config.toml /path/to/database.zip` 导入创世数据，并用 `bsb-mesh verify-genesis --config config.toml` 核验指纹。
4. 启动节点后，快通道游标同步、65,536 桶前缀对账、跳过统计汇总与节点普查汇总会在数秒内自动从对端追平至完全一致状态。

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

### 2.3 推荐 `systemd` 服务单元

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

## 3. 反向代理、Cloudflare 橙色云与抗量子 TLS

`bsb-mesh` 进程本身仅监听明文 HTTP（建议监听 `127.0.0.1:9876` 或经防火墙仅对回源 IP 放行高位端口）。生产环境务必前置 HTTPS 反向代理或 Cloudflare 橙色云。

### 3.1 真实客户端 IP 与限流配置

务必在 `config.toml` 中正确配置代理信任链，否则全部客户端会共享代理 IP 的限流桶：

```toml
[node]
# 仅信任本机反代或 Cloudflare 回源网段；切勿在公网直连时放开 0.0.0.0/0
trusted_proxies = ["127.0.0.1/32", "::1/128"]
# 经 Cloudflare 橙色云代理时使用 cf-connecting-ip；纯 Nginx/Caddy 反代用 x-forwarded-for 或 x-real-ip
client_ip_header = "cf-connecting-ip"
```

### 3.2 抗量子混合 TLS（`X25519MLKEM768`）

- **Cloudflare 橙色云**：默认边缘 TLS 1.3 已原生支持 `X25519MLKEM768` 后量子混合密钥交换，无需额外配置；源站若无法占用 443 端口（例如共享 VPS），可通过 Cloudflare **Origin Rules** 将指定子域名回源路由至源站高位端口（或使用 **Cloudflare Tunnel** 实现零公网端口暴露）。
- **自建 Nginx / Caddy**：建议使用 OpenSSL 3.5+ 或 Go 1.24+（Caddy 2.9+），启用 `TLSv1.3` 并开启 `X25519MLKEM768:X25519` 密钥交换组。

### 3.3 防火墙最小权限

- 仅放行反向代理或 Cloudflare 回源网段访问源站 HTTP 端口（推荐启用 Cloudflare Authenticated Origin Pulls 或源站 IP 白名单）。
- 数据库端口（如 PostgreSQL `5432/tcp`）只监听 `127.0.0.1` 或内网私有网卡，严禁暴露公网。

---

## 4. Cloudflare 边缘缓存规则（Edge Cache Rule）模板

`bsb-mesh` 已为全部幂等公开读接口（`/api/skipSegments*`、`/api/lockCategories*`、`/api/overview`、`/api/leaderboard`、`/api/communityStats`、`/api/nodeStats`、`/api/nodeContribution` 等）设置短 TTL `Cache-Control: public, max-age=...` 响应头，同时为实时监控与联邦接口设置 `Cache-Control: no-store`。

由于 Cloudflare 默认仅缓存静态文件扩展名，不会缓存无后缀的 JSON API，推荐在 Cloudflare **Rules → Cache Rules**（阶段 `http_request_cache_settings`）中配置一条精准白名单规则，只缓存指定域名的幂等 `GET /api/*` 读接口，**严禁缓存 `/fed/v1/*`、`/api/localMonitor`、`/api/ready`、`/api/status`、`/metrics` 以及任何 `POST` 写请求**：

### 4.1 规则表达式（Expression）

```text
(
  http.host in {"node1.example.com" "node2.example.com"}
  and http.request.method eq "GET"
  and (
    starts_with(http.request.uri.path, "/api/skipSegments")
    or starts_with(http.request.uri.path, "/api/lockCategories")
    or http.request.uri.path in {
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
3. 核验全网四项一致性根指纹在所有节点一致且无告警：
   ```bash
   curl -s "https://node1.example.com/fed/v1/network" | jq '{established, epoch: .council.epoch, alarms: (.council.alarms | length), events_root: .events.root_xor_hash, stats_root: .stats.stats_root_hash, nodes_root: .node_census.nodes_root_hash}'
   ```
