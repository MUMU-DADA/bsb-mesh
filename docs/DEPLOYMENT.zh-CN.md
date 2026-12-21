**[English](DEPLOYMENT.md) | 简体中文**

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
# 可选：为机械硬盘（HDD）存储节点开启 4-hex 前缀查询覆盖部分索引（默认 false）
hdd_covering_index = false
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

> **议会链双重持久化（`council.json` + 数据库 `meta` 镜像）**：议会决议链档案默认保存在 `<db_path>.council.json`，同时会在启动与决议推进时**自动镜像写入数据库 `meta.council_chain_json`**（四张创世表零改动）。当容器重建或切换无状态节点丢失本地 `.council.json` 时，节点会**先用本地已验证的事件日志与网络定义核验该镜像的每一步是否都有同时期法定票数支撑（`verify_mirrored_chain`）**，通过后才自动恢复 `established = true`；生产环境仍建议将 `node.key`、`bridge.key` 与 `.council.json` 纳入离线备份。
>
> **主网密钥隔离与启动防误建保护**：
> - **主网绝不要复用测试网的 `node.key`、`bridge.key` 或 `genesis.key`**（核心共识数据记录不绑定 `network_id`）。
> - 当 `config.toml` 已存在但 `node.key` 或 `bridge.key` 缺失时（例如数据卷未挂载），`bsb-mesh serve` 会**直接拒绝启动**而不会静默生成一套新密钥。
> - `bsb-mesh keygen --out <路径>` 默认拒绝覆盖已存在文件，防止误覆盖创世或锚点密钥（需显式加 `--force`）。
> - `serve`、`import-genesis`、`bootstrap-genesis` 在 SQLite 模式下共用 `<db_path>.active.lock` 排他锁，禁止在节点运行期间用离线工具覆盖正在写入的数据库文件。

### 1.3 SQLite ↔ PostgreSQL 迁移方式

`bsb-mesh` 的状态由**不可变创世快照** + **可联邦同步的签名日志、CRDT 汇总与展示名称档案**构成，切换存储引擎无需停服导库或手写 SQL 转换脚本：

1. 备份原有 `node.key`、`bridge.key` 以及 `<db_path>.council.json`。
2. 在新配置中设置目标 `[storage]`（保留原密钥与 `council.json` 路径）。
3. 执行 `bsb-mesh import-genesis --config config.toml /path/to/database.zip` 导入创世数据，并用 `bsb-mesh verify-genesis --config config.toml` 核验指纹。
4. 启动节点后，快通道游标同步、65,536 桶前缀对账、跳过统计汇总、节点普查汇总、展示名称（`/fed/v1/profiles`）与签名声明（`/fed/v1/statements`）会在数秒内自动从对端追平至五项根指纹完全一致。

### 1.4 从旧版 PostgreSQL 搬到 18

`bsb-mesh` 只支持 **PostgreSQL 18 及以上**，连到更旧的版本会直接拒绝启动，不改动任何数据。官方 `postgres:18` 镜像的数据目录也换了位置（挂载 `/var/lib/postgresql`，不再是 `/var/lib/postgresql/data`），遇到旧版数据同样拒绝启动。

用导出再导入的方式搬，旧库原样留着，随时可以切回去（下面假设旧容器名为 `bsb-pg-old`）：

```bash
# 1. 先停 bsb-mesh（不要停旧数据库）。<db_path>.council.json、node.key、bridge.key 留在原处，不要动。
# 2. 用一个全新的空数据卷启动 PostgreSQL 18，端口与旧库错开：
docker run -d --name bsb-pg18 --restart unless-stopped \
  -e POSTGRES_USER=bsb_mesh -e POSTGRES_PASSWORD='<密码>' -e POSTGRES_DB=bsb_mesh \
  -v bsb_pg18:/var/lib/postgresql -p 127.0.0.1:5433:5432 postgres:18-alpine
# 3. 从旧库导出到文件，再导入新库：
docker exec bsb-pg-old pg_dump -U bsb_mesh -d bsb_mesh -Fc -Z 1 > bsb-mesh.dump
docker cp bsb-mesh.dump bsb-pg18:/tmp/bsb-mesh.dump
docker exec bsb-pg18 pg_restore -U bsb_mesh -d bsb_mesh -j 4 --exit-on-error /tmp/bsb-mesh.dump
docker exec bsb-pg18 psql -U bsb_mesh -d bsb_mesh -c 'VACUUM ANALYZE'
docker exec bsb-pg18 rm /tmp/bsb-mesh.dump
# 4. 把 [storage] url 的端口改成 5433，核对创世数据，再启动 bsb-mesh：
bsb-mesh verify-genesis --config config.toml
```

启动后确认 `/fed/v1/info` 的事件数和根指纹与其他节点一致，`/fed/v1/council?detail=1` 里在途决议的 `ripe_at_ms` 与搬家前相同。稳定运行几天后再删旧库。

### 1.5 多站点单库逻辑分域、按需选站与 L1/L2 无损升级（`RULES_VERSION = 8`）

- **单库逻辑分域**：无论托管 1 个还是全部内置站点（当前内置 `Bilibili`、`YouTube`），节点始终只使用单一物理 SQLite 文件（`bsb-mesh.db`）或单一 PostgreSQL Database；数据库逻辑划分为全网共享的 **`global` 域**与按站隔离的 **`site` 域**。
- **社区节点按需选站（`[node] enabled_services`）**：
  ```toml
  [node]
  # 社区节点可按硬件与业务按需选择托管站点（至少 1 个，缺省 ["Bilibili"]）
  # 锚点节点无论此处如何配置，均自动强制托管二进制内置的全部站点（["Bilibili", "YouTube"]）
  enabled_services = ["Bilibili"]
  ```
  - 社区节点仅同步与落盘 `global` + 已选站点的事件与统计汇总；对未启用或不支持站点的 `/api/*` 请求返回 `400` + `Cache-Control: no-store` 结构化 JSON（`service_not_enabled` / `unsupported_service`），不会被 Cloudflare 误缓存。
  - 当单站社区节点被议会提案增补为锚点并进入表决/3 天公示期时，节点自动在日志、`/fed/v1/network`、`bsb-mesh status`、`/api/capabilities` 与 Web 控制台顶部发出 **`promotion_notice`** 告警，自动扩展有效站点至全站、回卷 peer 游标，并在后台在线执行 P2P 创世补齐；缺失站点的创世快照完成 SHA-256 校验前，该站点的 `/api/*` 请求会返回 `503 service_backfilling`（不向外提供不完整的片段数据）。
- **无损存储瘦身与旧库自动升级**：L1（删除冗余 64-hex 用户索引）+ L2（单表合并 `genesis_segments` 至 `segments_view` 只读 `base_*` 基准列）使磁盘占用下降约 51%，`genesis_hash` v2 逐字节不变；从 pre-v8 升级启动时，SQLite 与 PostgreSQL 均在事务/Savepoint 内自动补全 `events.scope`、规范化 B 站创世行活 `service` 并为统计表迁移前导 `service` 主键，无需手动重建库。

---

## 2. 1C1G 低内存主机调优与极速 `import-genesis`

### 2.1 低内存自动适配

当宿主机/容器可用内存 `<= 2048 MiB`（`2 GiB`，取宿主机总内存与 Linux cgroup v2 `memory.max` 的较小值）时，`bsb-mesh` 启动时自动启用低内存档位：

- 默认 SQLite `read_pool_size` 从 `8` 调降至 `4`；只读连接池采用 `mmap_size = 0`、`temp_store = FILE`、`cache_size = -2048`（约 2 MB/连接），单写者 `cache_size = -4096`。
- 480,000+ 片段 ID 内存查重集使用紧凑 128-bit 截断哈希表（`SegmentIdSet`，仅约 ~9 MB RAM）。
- 1C1G 实测稳态常驻内存（RSS）约 **70 MB**，可同时承载全量 48 万条创世数据、联邦同步与 6 页 Web 控制台。

### 2.2 原子暂存极速创世导入（零 2x WAL 磁盘峰值）

对全新的 SQLite 数据库执行 `bsb-mesh import-genesis` 时，程序自动启用**原子暂存构建路径**：

1. 在同目录创建 `<db_path>.importing.<pid>` 临时文件，开启 `PRAGMA journal_mode = OFF; synchronous = OFF; locking_mode = EXCLUSIVE;`。
2. 仅建基础表与主键，先流式导入 48 万条创世数据并校验 `genesis_hash`（若 `--expect` 或配置中 `genesis_hash` 不匹配，自动删除临时文件，目标路径不留任何残留）。
3. 数据落盘后顺序构建全部二级索引与部分索引（利用 SQLite 排序 B-Tree 构建，大幅减少随机 I/O）。
4. 切回 `PRAGMA journal_mode = WAL; synchronous = NORMAL; wal_checkpoint(TRUNCATE);`，对临时文件执行 `fsync`，原子 `rename` 至目标路径后再对父目录 `fsync`。
> 注意：运行 `import-genesis` 或 `bootstrap-genesis` 前请先停止 `bsb-mesh serve`（两者共用 `<db_path>.active.lock` 排他锁，运行期不会覆盖活跃库）。

该机制将 1C1G 主机全量导入的峰值磁盘占用从 ~2.0x（曾产生 >600 MB `-wal` 峰值）压降至 **~1.0x**，且导入耗时缩短数倍。

### 2.3 运行期自动维护（防草稿膨胀与 SQLite WAL 清理）

节点每 **30 分钟**（启动 60 秒后执行首轮）自动运行一次轻量后台维护：

- 仅清理早于 **7 个 `Asia/Shanghai` 自然日** 且已在 `stats_rollups` / `node_census_rollups` 完成签名归档的本机草稿行（未签名草稿与全网长期历史统计表 100% 保留）。
- 在 SQLite 模式下额外执行非阻塞 `PRAGMA wal_checkpoint(PASSIVE); PRAGMA optimize;`，防止长期运行下 `-wal` 文件持续增长并保持查询规划器统计新鲜。

### 2.4 一键注册启用 `systemd` 后台服务（推荐）与参考单元

在 Linux 主机上可直接用一条命令完成二进制安装（原子替换，避免运行期 `ETXTBSY`）、系统用户创建、配置与密钥初始化，并自动 `systemctl enable --now`（敲完即可关闭终端，节点在后台自动完成 P2P 创世拉取与上线）：

```bash
# 一键加入内置主网并后台启用（若使用外部网络文件可附加 --network-file <FILE>）
sudo ./bsb-mesh join --name "社区志愿节点" --services Bilibili --cache-mb 32
# 机械盘大存储节点可顺手开启覆盖索引：
# sudo ./bsb-mesh join --name "存储节点" --services all --hdd-index --cache-mb 64

# 仅预览生成的 systemd 单元文件（无需 root，不修改磁盘）
./bsb-mesh join --network-file networks/testnet.toml --print-unit

# 停止并卸载 systemd 服务（默认保留 /etc/bsb-mesh/config.toml 与 /var/lib/bsb-mesh 密钥和数据）
sudo bsb-mesh uninstall-service
```

参考 `systemd` 服务单元（`bsb-mesh join` 自动生成；务必保留 `SQLITE_TMPDIR=/var/lib/bsb-mesh` 防止小内存 VPS 的 `tmpfs` `/tmp` 在千万行排序时空间耗尽）：

```ini
[Unit]
Description=bsb-mesh decentralized SponsorBlock node (bsb-mesh)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=bsb-mesh
Group=bsb-mesh
WorkingDirectory=/var/lib/bsb-mesh
Environment="RUST_LOG=bsb_mesh=info,tower_http=info"
Environment="SQLITE_TMPDIR=/var/lib/bsb-mesh"
ExecStart="/usr/local/bin/bsb-mesh" serve --config "/etc/bsb-mesh/config.toml"
Restart=on-failure
RestartSec=3
LimitNOFILE=65535
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ReadWritePaths="/var/lib/bsb-mesh"

[Install]
WantedBy=multi-user.target
```

装新版本时（再次运行 `bsb-mesh join`，或在 TUI 里选“把服务换成这个版本”）会重写这个文件；原来的内容若不同，会留一份 `bsb-mesh.service.old`。自己加的限制或环境变量请写进 drop-in（`sudo systemctl edit bsb-mesh`），它不会被改动。

### 2.5 交互式终端 TUI 向导、控制台、硬件预检与内置双语（`bsb-mesh tui` / `preflight`）

为了避免社区志愿者在磁盘或内存不足的 VPS 上白白下载数 GB 创世快照后启动失败，`bsb-mesh` 内置了**两道入网前硬件预检闸门**和**全屏 SSH 终端控制台**：

- **终端界面**：在 SSH 终端里直接运行 `./bsb-mesh`，或者 `bsb-mesh tui --config /etc/bsb-mesh/config.toml`。要看日志、改设置、装服务，需要用 `sudo` 启动（要读配置文件里的本机令牌）。

  想先看看它长什么样，不需要节点：`bsb-mesh tui --demo`。节点和数据都是编的，可以随便按，不联网，也不会改动任何东西。

  Docker 部署在容器里打开：`docker exec -it bsb-mesh bsb-mesh tui`。

  | 按键 | 页面 | 内容 |
  | --- | --- | --- |
  | `1` | 监视 | 适合一直挂着：每秒请求的曲线、响应时间分布、内存 / 负载 / 缓存 / 硬盘、正在发生的提交和投票。空格暂停，`f` 只看曲线，`t` 在实时和最近一小时之间切换 |
  | `2` | 社区 | 今天的总数、贡献总榜（`s` 换排序，`f` 用户或节点，`w` 站点，`t` 今日榜单），开着时箭头标出谁升谁降 |
  | `3` | 节点 | 对等节点的状态，以及连不上的原因；`c` 和所有节点核对数据是否一致 |
  | `4` | 治理 | 锚点名单、决议和倒计时；`v` 投票（锚点节点） |
  | `5` | 搜索 | 用户和节点（名字的一部分、节点网址、公钥），视频的全部标注（BV 号、YouTube 视频号或链接，包括已隐藏的），片段编号。任何页面按 `/` 直接搜 |
  | `6` | 日志 | 慢请求、出错、限流；`f` 筛选 |
  | `7` | 设置 | 语言、鼠标；名字、简介、头像、公告；启动 / 重启 / 停止服务；改配置文件。还没有节点时，这里就是部署向导：先按这台机器的内存和硬盘评估带不带得动，再一键装成后台服务 |

  - 凡是显示用户或节点的地方，选中后按回车（或用鼠标再点一下）就能看详情，内容和网页上的一样。
  - 鼠标开着时想选中文字复制：iTerm2 按住 Option，Windows 终端按住 Shift；也可以在设置里关掉鼠标。
  - 「访客入口」只是告诉节点访客经过什么连进来，好认出真实地址。**它不会安装或连接 Cloudflare 隧道、Nginx、Caddy**，这些要自己准备（只有官方 Docker 镜像带了 `cloudflared`，见第 6 节）。
  - 会改动东西的操作都会先说明并等待确认。改配置只写入改过的项，自己写的其他设置保持原样。
  - 曲线里不包含界面自己发出的请求；颜色变橙表示有访客被限流，变红表示有请求出错。
  - 首次部署时，第 1 页显示创世数据的下载进度。按 `q` 退出界面，后台节点照常运行。
- **内置中英双语（i18n）**：
  - **CLI 与 TUI 语言**：可通过全局参数 `--lang en|zh-CN` 或环境变量 `BSB_LANG=en|zh-CN` 显式指定（未指定时自动按终端 locale 检测，回退英文）；在全屏 TUI 内可随时按 **`L`** 键实时切换中英文界面。
  - **Web 控制台**：6 页内置控制台顶部导航栏均提供一键语言切换器（English / 简体中文），自动记忆浏览器偏好，无需修改服务端配置。
- **独立预检与双闸门保护**：
  ```bash
  # 仅评估本机是否适合承载单站或全站（不改盘；加 --json 输出结构化报告）
  ./bsb-mesh preflight --services Bilibili
  ./bsb-mesh preflight --network-file networks/testnet.toml --services Bilibili,YouTube --json

  # join / init(入网) / bootstrap-genesis 与 serve(P2P 创世下载前) 均会自动执行预检；
  # 若磁盘不足以承载全站（含 YouTube 2270 万条首次归并排序峰值约 25 GiB），将提前拦截并推荐单站 Bilibili（峰值 < 1 GiB）。
  # 如已确认存储扩展或用于特殊测试，可显式放行：
  sudo ./bsb-mesh join --services all --skip-preflight
  # 或通过环境变量：BSB_SKIP_PREFLIGHT=1 bsb-mesh serve --config /etc/bsb-mesh/config.toml
  ```

### 2.6 零敏感有界审计与慢请求日志（`[logging]`）

`bsb-mesh` 内置零敏感、抗风暴的结构化审计日志器，保护 1C1G 与慢盘节点免受刷日志放大 DoS：

```toml
[logging]
format = "text"          # stdout 输出格式："text"（默认）或 "json"
audit_enabled = true     # 200 槽内存环形缓冲（经 /api/localMonitor 凭 Bearer 令牌读取）+ 非阻塞 stdout
slow_request_ms = 1000   # 慢请求告警阈值（毫秒；0 表示关闭）
max_lines_per_min = 20   # 全局每分钟最多输出的审计/HTTP 日志行数硬封顶
```

- **结构性零敏感信息**：绝不记录客户端 IP、`userID`、Bearer 令牌、视频 ID、查询哈希或用户 `key_id`；所有动态路径参数一律剥离为编译期固定的 Axum `MatchedPath` 路由模板（如 `/mesh/v1/segments/{service}/{prefix}`），`User-Agent` 清洗并截断至 `<= 64` 字节可见 ASCII。
- **抗风暴折叠与非阻塞输出**：60 秒窗口内相同 `(route, kind)` 的重复事件自动合并折叠（输出 `suppressed=N`），通过 256 槽有界非阻塞通道异步写出（超出部分累加 `bsb_mesh_logs_dropped_total` 指标，绝不阻塞业务线程）。

---

## 3. 原生 IPv6 双栈、反向代理、Cloudflare 橙色云与抗量子 TLS

`bsb-mesh` 进程本身仅监听明文 HTTP（建议监听 `127.0.0.1:9876`、`[::1]:9876` 或双栈 `[::]:9876` 并配合防火墙仅对回源 IP 放行）。生产环境务必前置 HTTPS 反向代理或 Cloudflare 橙色云。

### 3.1 原生 IPv6 双栈监听与 SSRF 防护

- **双栈单监听套接字**：在 `[node]` 中配置 `listen = "[::]:9876"` 时，程序通过 `socket2` 显式设置 `IPV6_V6ONLY = false`，在 Linux 与 macOS 上均可用同一套接字同时接受 IPv4 与 IPv6 连接。
- **CLI 通配符自动映射**：当 `[node] listen` 为 `0.0.0.0:9876` 或 `[::]:9876` 时，`bsb-mesh council` 与 `bsb-mesh node` 子命令会自动连接本机回环地址（`http://127.0.0.1:9876` / `http://[::1]:9876`），无需手动指定 `--url`。
- **IPv6 SSRF 与限流分桶**：`[federation] reject_private_peers = true`（默认）除拦截私有 IPv4 外，同时拦截全部 IPv6 私有/链路本地/过渡与保留段（含 `::x.y.z.w`、`64:ff9b:1::/48`、6to4 `2002::/16`、Teredo `2001:0000::/32`、`100::/64`、`2001:2::/48`、`2001:db8::/32`、ORCHID/ORCHIDv2）；客户端短窗口 IPv6 限流与单 IP 投票去重按 `/64` 分桶，每日跳过视图配额（`2,000`/日）与 NAT 节点普查准入按更粗的 **IPv4 `/24` 与 IPv6 `/48`** 分桶（防止单个 `/48` 网段刷出上万假节点或刷满锚点跳过配额）；对使用域名的 `Public` 节点探活改按可注册域名（`dom:<eTLD+1>`）分桶，避免经过 Cloudflare/CDN 共享出口 IP 的诚实节点互相误伤。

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

`bsb-mesh` 已为路径显式分站的原生 `/mesh/v1/*` 读接口（`/mesh/v1/segments/*`、`/mesh/v1/locks/*`、`/mesh/v1/lock-reasons/*`、`/mesh/v1/avatars`、`/mesh/v1/announcements`、`/mesh/v1/nodes` 及其别名 `/api/mirror/nodes`）及全部幂等公开 `/api/*` 读接口（`/api/skipSegments*`、`/api/videoLabels*`、`/api/lockCategories*`、`/api/lockReason`、`/api/overview`、`/api/leaderboard`、`/api/communityStats`、`/api/nodeStats`、`/api/nodeContribution` 等）设置短 TTL `Cache-Control: public, max-age=...` 响应头；对于未显式传 `?service=`、依靠请求头（`Origin` / `Referer` / `X-Client-Name` / `User-Agent`）推断站点的旧版 `/api/*` 读请求，源站会自动窄化为 `Cache-Control: private, max-age=...`，防止 `respect_origin` 的 CDN 边缘混串 Bilibili 与 YouTube 缓存。能力探测、实时监控、用户/声明明细与联邦同步接口统一设置 `Cache-Control: no-store`（`/api/ota` 在未配置 `[bsb_api] ota_file` 时返回 `503` + `no-store`，配置后返回 `200` + `public, max-age=300`）。

由于 Cloudflare 默认仅缓存静态文件扩展名，不会缓存无后缀的 JSON API，推荐在 Cloudflare **Rules → Cache Rules**（阶段 `http_request_cache_settings`）中配置一条精准白名单规则，只缓存指定域名的幂等 `GET /api/*` 与 `GET /mesh/v1/*` 公开读接口，**严禁缓存 `/fed/v1/*`、`/mesh/v1/network`、`/mesh/v1/users/*`、`/mesh/v1/statements*`、`/mesh/v1/profiles`、`/api/capabilities`、`/api/localMonitor`、`/api/ready`、`/api/status*`、`/metrics` 以及任何 `POST` 写请求**：

### 4.1 规则表达式（Expression）

```text
(
  http.host in {"node1.example.com" "node2.example.com"}
  and http.request.method eq "GET"
  and (
    starts_with(http.request.uri.path, "/api/skipSegments")
    or starts_with(http.request.uri.path, "/api/videoLabels")
    or starts_with(http.request.uri.path, "/api/lockCategories")
    or starts_with(http.request.uri.path, "/mesh/v1/segments/")
    or starts_with(http.request.uri.path, "/mesh/v1/locks/")
    or starts_with(http.request.uri.path, "/mesh/v1/lock-reasons/")
    or http.request.uri.path in {
      "/mesh/v1/avatars"
      "/mesh/v1/announcements"
      "/mesh/v1/nodes"
      "/api/mirror/nodes"
      "/api/lockReason"
      "/api/overview"
      "/api/leaderboard"
      "/api/communityStats"
      "/api/nodeStats"
      "/api/nodeContribution"
      "/api/getTotalStats"
      "/api/getDaysSavedFormatted"
      "/api/getTopUsers"
      "/api/getTopCategoryUsers"
      "/api/segmentInfo"
      "/api/segmentID"
      "/api/chapterNames"
      "/api/userInfo"
      "/api/getUserInfo"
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
   for p in /fed/v1/info /fed/v1/network /mesh/v1/network /api/localMonitor /api/ready; do
     echo "=== $p ==="
     curl -sI "https://node1.example.com$p" | grep -iE 'cache-control|cf-cache-status'
   done
   ```
3. 核验全网一致性根指纹（含全局事件根与分站点事件/统计根）在同站点节点间逐字节一致且无告警：
   ```bash
   curl -s "https://node1.example.com/fed/v1/network" | jq '{
     node_name: .self_node.node_name,
     enabled_services: .self_node.enabled_services,
     established: .trust.established,
     promotion_notice: .trust.promotion_notice,
     appointment_seq: .trust.appointment_seq,
     council_steps: .trust.council_steps,
     alarms: .trust.council_alarms,
     genesis_hash: .self_node.genesis_hash,
     global_root: .reconcile.global_root_xor,
     site_roots: .reconcile.site_roots_xor,
     events_root: .reconcile.root_xor_hash,
     stats_root: .stats_federation.stats_root_hash,
     site_stats_roots: .stats_federation.site_stats_roots,
     nodes_root: .stats_federation.nodes_root_hash,
     profiles_root: .stats_federation.profiles_root_hash
   }'
   ```
4. 确认公网经反向代理无法越权调用本机节点直投接口（未携带有效 Bearer 令牌必须返回 `401`，浏览器跨站 `Origin` / `Sec-Fetch-Site` 请求返回 `403`）：
   ```bash
   curl -s -o /dev/null -w "%{http_code}\n" -X POST "https://node1.example.com/api/node/submitSegments" \
     -H 'Content-Type: application/json' -d '{}'
   ```

> **关于 `/api/localMonitor` 与 `/monitor` 的访问控制**：`/api/localMonitor` 统计的是**仅本机的流量与进程指标**（不向全网同步），接口本身默认对外只读开放以方便看板展示；其中的最近审计日志（`recent_audit_logs`，含访问者 UA、签名被拒、节点被隔离等）只在请求带上 `Authorization: Bearer <local_api_token>` 时返回，否则为空列表且 `audit_logs_visible` 为 `false`。带同一令牌时还会返回 `extension_clients`：节点启动以来 bsb-mesh 浏览器扩展的请求数，按扩展写在 `Accept` 里的标记分别计数（`ch=` 安装来源：`cws`、`edge-store`、`amo`、`github`、`dev`；以及 `platform=`、`os=`、`v=`；不认识的词记为 `other`）。只保存这些计数，放在内存里，不会发给其他节点；`bsb-mesh tui` 的「日志」页会显示它们。如果运营者不希望公开本机流量与内存数据，请在 Nginx / Caddy 或 Cloudflare Access 中对 `/api/localMonitor` 与 `/monitor` 配置访问限制。

---

## 5. 节点展示名称、签名声明与本机自动化直投（`/api/node/*`）

### 5.1 配置节点可读名称、简介、像素头像与锚点公告

展示名称与签名声明仅用于控制台和客户端的可读展示，绝不改变底层唯一标识符 `node_pubkey` 或任何共识计算结果：

- **启动自动签发名称**：在 `config.toml` 的 `[node]` 段写入 `name = "社区节点-北京"`（≤ 64 字符 / ≤ 128 字节），节点启动后会自动签发并向全网广播 `SignedDisplayProfile`；若重启时名称未变则自动跳过，不浪费版本与 PoW。
- **运行期修改名称、简介、32×32 像素头像或发布锚点公告/治理屏蔽**：
  ```bash
  bsb-mesh node set-name --config /etc/bsb-mesh/config.toml --name "社区节点-上海"
  bsb-mesh node set-name --config /etc/bsb-mesh/config.toml --clear

  # 设置节点个性签名（简介，单行 <= 160 字符）与 32x32 像素头像（可在任意节点的 https://<节点地址>/avatar 纯本地生成代码）
  bsb-mesh node set-bio --config /etc/bsb-mesh/config.toml --text "7x24 双站社区镜像节点"
  bsb-mesh node set-avatar --config /etc/bsb-mesh/config.toml --code "<由 /avatar 页面生成的代码>"

  # 仅限现任锚点节点：发布/撤回全网公告（1..=30 天自动过期）或屏蔽违规简介与头像
  bsb-mesh node announce --config /etc/bsb-mesh/config.toml --level info --title "例行维护" --text "滚动升级预告" --days 3
  bsb-mesh node announce --config /etc/bsb-mesh/config.toml --withdraw
  bsb-mesh node hide-profile --config /etc/bsb-mesh/config.toml --key <64位十六进制key_id>
  ```

### 5.2 本机自动化直投安全边界与调用方式

`POST /api/node/submitSegments`、`POST /api/node/vote`、`POST /api/node/profile` 与 `POST /api/node/statement` 使用本节点的 `node.key`（`origin = "native"`）直接签名入库并广播全网，自动完成批内与库内幂等去重（返回 `duplicate: true/false`），适合作为无人值守视频分析流水线的入库出口。

- **强制常量时间 Bearer 鉴权 + 禁 CORS + 禁跨站浏览请求**：
  - `/api/node/*` 挂载在独立无 CORS 路由上；任何携带 `Origin` 头或非 `none` `Sec-Fetch-Site` 头的请求直接返回 **`403 Forbidden`**（阻断浏览器跨站与 DNS Rebinding 攻击）。
  - **不再提供免认证的本机回环放行**（避免不添加转发头的反向代理导致公网绕过）：每次调用都必须携带 `Authorization: Bearer <token>`（未带或错误一律返回 **`401 Unauthorized`**）。
  - 通过 `bsb-mesh init` / `bsb-mesh join` 初始化配置时会自动生成高熵随机 `[node] local_api_token`（并以 `0600` 权限落盘 `config.toml`）；若旧配置留空，节点启动时会自动在 `<node_key_dir>/local_api.token`（`0600`）生成并读取令牌，`bsb-mesh node ...` CLI 会自动加载该令牌，无需手工复制。
- **跨机授权调用**：如需让另一台机器上的自动化 Worker 调用本节点直投接口，请将高熵随机密钥写入 `[node] local_api_token`（仅经 HTTPS 访问）：
  ```toml
  [node]
  local_api_token = "replace-with-64-hex-random-secret"
  ```
  调用时携带 `Authorization: Bearer <local_api_token>`：
  ```bash
  # 使用 CLI 直投单个片段（默认读取 config.toml 或 local_api.token 中的令牌）
  bsb-mesh node submit --config /etc/bsb-mesh/config.toml \
    --video-id BV14741127BN --cid 168885122 \
    --start-sec 177.0 --end-sec 226.0 --category sponsor

  # 或通过 HTTP API 批量直投（单次最多 25 条，支持幂等重试）
  curl -sS -X POST "http://127.0.0.1:9876/api/node/submitSegments" \
    -H "Authorization: Bearer $(cat /var/lib/bsb-mesh/local_api.token)" \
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

### 5.3 控制台的“获取扩展”页面（`[clients]`，改完不用重启）

控制台有一页 `/install`（导航里的“获取扩展”，“全网总览”和“社区”两页顶部也各有一条入口），告诉访客去哪里安装本网络的浏览器扩展：认出访客用的浏览器，把对应商店的安装按钮放在最前；还没有上架的商店显示“审核中”，并给出眼下可用的办法；另有一块给离线安装的人，指向最新的安装包。

页面上的地址来自配置文件的 `[clients]`：

```toml
[clients]
show = true            # false：本节点不提供这一页，导航里也不出现
chrome_store = ""      # 留空 = 程序内置的地址；"none" = 这一处不提供
edge_store = ""        # 过审后填商店页面的地址
firefox_store = ""
releases = ""          # 离线安装包的下载页
guide = ""             # 讲解怎么安装的页面
```

- **这一段在节点运行期间会被重新读取**（最多每 5 秒看一次文件有没有变）：某个商店过审的当天，把地址填进去、保存，几秒后页面就会显示成安装按钮，不用重启，访客开着的页面也会在下一次自动刷新时更新。其余各段不会重新读取。
- 只接受普通的 `https://` 地址（不含空格、引号、尖括号）；填错的那一项不显示，并在日志里提示一次。文件保存到一半、暂时读不出来时，页面保持原样。
- 留空的项使用程序内置的地址，以后的版本更新内置地址时会自动跟上；所以平时不用写这一段，只在“商店过审了、新版本还没发”的这段时间里填。
- Docker 部署时配置文件在数据卷里（`/data/config.toml`），在宿主机上直接改这个文件即可。
- 可以这样核对：`curl -s http://127.0.0.1:8080/api/clients`。

---

## 6. 容器部署（Docker / Compose）与多架构预编译包

对于 1C1G 低配 VPS，**裸机单二进制 + `systemd` 仍是内存最省、链路最直接的首选**。若需在 NAS、容器面板或需要快速编排 PostgreSQL / Cloudflare Tunnel 的环境部署，仓库内置了精简多阶段 [Dockerfile](../Dockerfile) 与 [docker-compose.yml](../docker-compose.yml)。

### 6.1 Docker Compose 快速部署

```bash
# 方式 A：正式主网发布镜像（一条命令自动初始化 /data/config.toml 与密钥并 P2P 拉取创世数据）
docker compose up -d

# 方式 B：使用自定义网络文件（或开发版镜像的 networks/mainnet.toml 尚未填入时）
mkdir -p ./data
docker compose run --rm bsb-mesh init --network-file /data/network.toml \
  --config /data/config.toml --listen 0.0.0.0:9876 --data-dir /data
# （可选：若有本地离线 database.zip 可手动导入，否则直接 up -d 自动 P2P 引导）
# docker compose run --rm bsb-mesh import-genesis --config /data/config.toml /data/database.zip
docker compose up -d
```

可选容器运行模式与组合 Profile：
- **单容器零公网端口内置 Cloudflare Tunnel（无需 Compose 旁路容器）**：官方 `bsb-mesh` 镜像已内置固定版本的静态 `cloudflared`（`cloudflare/cloudflared:2026.12.0`）。未设置 `CLOUDFLARE_TUNNEL_TOKEN` 时，`docker-entrypoint.sh` 零开销直接 `exec bsb-mesh`；设置 `CLOUDFLARE_TUNNEL_TOKEN` 后（在 Cloudflare Zero Trust 中将 Public Hostname 指向 `http://127.0.0.1:9876`），入口脚本会自动将权限降至 `10001:10001`、从 `bsb-mesh` 子进程环境中剥离原始隧道密钥、自动写入本机回环 `trusted_proxies` 与 `client_ip_header = "cf-connecting-ip"`（并支持可选 `BSB_PUBLIC_URL` / `BSB_NODE_NAME`），同时在后台以指数退避自动重连守护 `cloudflared`（隧道抖动绝不会中断 `bsb-mesh` 主进程）：
  ```bash
  docker run -d --name bsb-mesh --init --restart unless-stopped \
    -v ./data:/data \
    -e CLOUDFLARE_TUNNEL_TOKEN='<tunnel-token>' \
    -e BSB_PUBLIC_URL='https://node.example.com' \
    ghcr.io/mumudada/bsb-mesh:latest
  ```
- **高并发 PostgreSQL 18 组合**：在 `./data/config.toml` 中设置 `[storage] backend = "postgres"` 与 `url = "postgres://bsb_mesh:<密码>@postgres:5432/bsb_mesh"` 后启动：
  ```bash
  BSB_PG_PASSWORD='replace-with-strong-password' docker compose --profile postgres up -d
  ```
- **旁路容器（Sidecar）Cloudflare Tunnel Compose 组合**：在 Cloudflare Zero Trust 中将 Public Hostname 指向 `http://bsb-mesh:9876`，并在 `config.toml` 的 `[node] trusted_proxies` 中加入 Docker 桥接网段（如 `172.16.0.0/12`）与 `client_ip_header = "cf-connecting-ip"`：
  ```bash
  CLOUDFLARE_TUNNEL_TOKEN='<tunnel-token>' docker compose --profile tunnel up -d
  ```
- **纯 SQLite 极简镜像构建**（移除 PostgreSQL 驱动）：
  ```bash
  docker build --build-arg CARGO_NO_DEFAULT_FEATURES=1 -t bsb-mesh:sqlite-only .
  ```

> **容器健康检查说明**：镜像内置 `HEALTHCHECK` 探测 `GET /api/status`（进程存活），避免新加入节点在等待置顶节点确立锚点链期间被编排器误杀；外部反向代理或负载均衡请使用 `GET /api/ready` 作为业务就绪探针。

### 6.2 CI 与多平台预编译发布（`.github/workflows/`）

- **[ci.yml](../.github/workflows/ci.yml)**：自动校验 `src/db/` 外零 `rusqlite` 引用、`--no-default-features` 纯 SQLite 零警告编译、全量单元/集成测试、真实 PostgreSQL 18 跨引擎对等/断线重连/因果乱序收敛/展示名/签名声明与服务发现测试，以及 `Dockerfile` 构建验证。
- **[release.yml](../.github/workflows/release.yml)**：所有第三方 GitHub Action 均锁定到完整 commit SHA；推送 `v*` 标签（或手动 `workflow_dispatch` 预演）时，在全量测试通过后自动交叉编译并打包 5 份单二进制发行包、`SHA256SUMS.txt` 以及 GitHub Sigstore **Build Provenance Attestation**（可通过 `gh attestation verify` 校验）：
  - `x86_64-unknown-linux-musl` / `aarch64-unknown-linux-musl`（全静态链接，跨发行版零 `glibc` 依赖）
  - `x86_64-unknown-linux-gnu` / `aarch64-unknown-linux-gnu`（基于 `glibc 2.31` 目标的高吞吐发行版，兼容 Debian 11+ / Ubuntu 20.04+ / RHEL 9+）
  - `aarch64-apple-darwin`（macOS Apple Silicon 原生构建）
  - 如需同时向 GHCR 推送 `linux/amd64` + `linux/arm64` 多架构容器镜像，可在仓库 Variables 中设置 `ENABLE_GHCR_PUBLISH = true`。

### 6.3 多台节点共用一个地址（负载均衡）

1. 每台节点保留**自己的** `public_url`。其他节点会核对该地址上应答的确实是本节点的密钥，所以它不能指向别的节点。
2. 所有节点写同一个 `service_url`，也就是客户端使用的共享地址（若某台节点不接待客户端，可设 `service_url = ""`）。
3. **同一个用户每次都要分到同一台**（会话保持）。规则集 8 下不同锚点节点分开计票：没有密钥的旧版用户换到另一台，就会被当成另一个投票人（锚点节点桥接的入口会拒绝这样的第二张票）。自规则集 9 起，这样的用户只算一个投票人，以最新一票为准。无论哪种情况，他都无法删除从前一台提交的片段。
4. 约 5 分钟后用 `curl https://<任一节点>/mesh/v1/nodes` 检查。

## 7. 启用规则集 9

规则集 9（老用户参与表决、一个旧版用户只算一票；见 [ANCHORS.zh-CN.md](ANCHORS.zh-CN.md) 第 4.3、4.6 节）不改变网络 ID。认识它的程序在锚点节点启用规则集 9 之前，仍然按规则集 8 运行：

1. **所有节点先升级。** 程序版本不认识当前生效规则集的节点会停止服务（`503`，告警 `unsupported_rules_upgrade`），直到升级；升级后第一次启动时，它会把所有被投过票的片段重新计算一遍，告警随之消失。在 `GET /mesh/v1/nodes` 里确认每个地址的 `max_supported_rules_version` 都不小于 9（`0` 表示那里的程序太旧、不报告；同一个数也在节点每个响应的 `X-Bsb-Mesh-Rules-Max` 头里，见 [PROTOCOL.zh-CN.md](PROTOCOL.zh-CN.md) 第 9.1 节），并提前发布公告（`bsb-mesh node announce`）。
2. **一个锚点节点提议，其余同意**：`bsb-mesh council propose --upgrade-rules-to 9 --reason "rule set 9"`，其余锚点节点执行 `bsb-mesh council sign --proposal <id>`。达到法定票数后，经过公示期（主网 3 天）和确认，每个节点自行切换，并把所有被投过票的片段重新计算一遍。
3. **当天之内，各锚点节点的结算会为老用户密钥签发声明**（`[settlement]`；`bsb-mesh node settle --dry-run` 可查看它将签发什么）。
4. 在此之前，用户不会感到任何变化，只有一处例外：新程序一运行，锚点节点桥接的入口就开始对反对片段的票更谨慎（`[legacy_bridge] guard_votes`）。

此后若需紧急任命，必须写明规则版本（`bsb-mesh appoint --rules-version 9 ...`）；命令拒绝省略它。

## 8. 节点自己的入口风控（`[risk]`）

每个节点自行决定一个贡献者、一个地址、一个视频各能经它提交多少。这是节点自己的策略，不是网络规则：别的节点已经存下的记录，不论这里怎么设置都照常接收，所以两个节点设置不同也不会对任何一条记录产生分歧。保护网络的是规则本身（陌生密钥的票合起来封顶；老用户密钥由超过半数的锚点节点认定）。入口风控保护的是节点自己：它的磁盘、算力，以及它的绑定桥替谁签名。

| 身份 | 片段 | 投票 | 其他 |
|---|---|---|---|
| 单元内的密钥（锚点节点、它担保的机器人）、节点自己 | 不限；每天 50,000 条时停下（密钥被盗的保险） | 不限 | |
| 创世数据里的 VIP | 每天 300 条 | 不限 | |
| 常规贡献者（5 个在服务中且各满 7 天的片段；或被锚点节点认定为老用户的密钥） | 每天 300 条 | 每天 100 张，其中反对片段的票 20 张，其中针对同一作者 3 张 | |
| 新人（其余所有人） | 10 分钟 10 条，每天 50 条 | 每天 30 张 | 每天改昵称、简介、头像 5 次 |
| 可疑（最新 50 个片段里至少 10 个被踩下线或被隐藏，且占一半以上） | 新人的一半 | 每天 30 张 | |

新人还会被合并计数：按地址（10 分钟 20 条、每天 150 条、每天最多 10 个不同的新人；一个地址 10 分钟内被拦 20 次，其后一小时限额减半），按视频（每天 10 条），以及整个节点（任意 10 分钟内，100 条以内一律放行，超出时按过去 7 天最忙的 10 分钟的 3 倍放行）。直接提交的片段或投票，自带日期早于当前 30 分钟以上的不接收；同一把密钥重复提交同一个片段也不接收。

所有数值都可以配置（`config.toml` 的 `[risk]`；填 0 表示关闭该项限额）。计数只在内存里，按节点自己的时钟，以 10 分钟窗口和 Asia/Shanghai 的自然日为单位；重启后重新计数。地址不落盘，也不传给别的节点。

**先观察。** 默认是 `mode = "observe"`，升级上来的节点也是如此：照常计数，但不拦截任何请求。先看一周左右“本会拦截多少”：

```bash
bsb-mesh node risk            # 每项限额：已拦截多少次，观察模式下本会拦截多少次
curl -s localhost:9876/metrics | grep bsb_mesh_door
```

然后改成 `mode = "enforce"` 并重启。超出限额的请求返回 `429`，并带 `Retry-After`（距离窗口或当天结束的秒数）。`mode = "off"` 不做任何计数。在 `enforce` 模式下，`[pow]` 里固定的每日配额（`max_daily_submits_per_untrusted`）不再用于常规贡献者，因为他们每天的额度比它大。

与 `[risk]` 无关、始终生效的一项：锚点节点绑定桥的入口对反对片段的票更谨慎（`[legacy_bridge] guard_votes`，见第 7 节）。

**未置顶的对等节点带来的东西**（`sync_mode`，有自己的开关，默认 `observe`）。任何人都能架设节点，而一个节点存下的记录，别的节点会从它那里拉取：这就绕过了所有入口。所以节点会统计未置顶的对等节点（不在 `[federation] pinned_peers` 里的）带来的、本节点不认识的作者（既不是单元内的密钥，也不是常规贡献者）的记录。`sync_mode = "enforce"` 时，每个未置顶节点每天只接收 300 条这类记录，所有未置顶节点合计 2,000 条；超出的留在对方那里，等某个置顶节点有了它、或者到明天再接收。认识的作者的记录、任命、决议和决议投票，以及置顶节点带来的一切，始终照常接收；对方不会因为被留下的记录而被追责。只有对本节点来说是新的记录才计入对方的额度；又因为每个节点各自计数，整个网络最多接收的数量是“这些限额 × 开启了限制且被别人置顶的节点数”（三个锚点节点时即三倍）。这是唯一一项会让节点不接收“别的节点已经存下的记录”的设置，所以：

- 请置顶你愿意直接采信的节点，通常就是锚点节点；锚点节点收下的记录会传到所有节点；
- 如果你运营的是有自己用户的社区节点，请让锚点节点的运营者置顶它，否则它的新人提交每天只能经每个锚点节点传出 300 条；
- `bsb-mesh node sources` 可以查看未置顶节点带来了什么（节点会记下一条陌生作者的记录最先来自哪个节点；这份记录不进账本，也不传给别人），`bsb-mesh node sources --peer <地址> --csv` 把这些作者输出成 `ban-list` 可用的表格。

**处理捣乱的人**（锚点节点）：

```bash
bsb-mesh node suspicious                  # 按本节点的记录，哪些贡献者可疑
bsb-mesh node suspicious --csv > list.csv # 同样的内容输出成表格；请过目并删去不该处理的行
bsb-mesh node ban-list --file list.csv --dry-run   # 预览这份清单的结果
bsb-mesh node ban-list --file list.csv             # 签发：每行一条声明
bsb-mesh node cosign --dry-run            # 其他锚点节点已签、还在等附议的封禁
bsb-mesh node cosign                      # 附议
```

表格第一行是列名，列为 `subject_type`（`pubkey`、`legacy_user`、`segment`）、`subject_id`，以及可选的 `action`（`ban`、`hide`、`revoke`）、`reason`、`expires_days`；其余的列会被忽略。一条声明要有超过半数的锚点节点作出同样表态才生效（[ANCHORS.zh-CN.md](ANCHORS.zh-CN.md) 第 4.1 节），所以三个锚点节点里只有一个签了清单时什么都不会改变，要等第二个也签发这份清单，或用 `cosign` 附议。本节点没有任何记录的对象默认不签，除非加上 `--include-unknown`。

**申诉联系方式**（可选）：封禁要撤回，签发 `revoke` 即可（同一张表，`action` 写 `revoke`）；但被误封的人得知道找谁。`bsb-mesh node set-contact --address <邮箱或 https:// 网页>`（或 TUI 设置页的「联系方式」）会把它公开成签名声明：本节点的页面上显示，锚点节点的还会出现在全网各节点「治理」页的锚点卡片上，扩展也能取到（`GET /mesh/v1/nodes` 的 `contact`）。申诉要找做决定的运营者，不是程序作者。也可以不公开，出于隐私不发很正常；一个网络的锚点都不公开时，页面会照实写明暂时没有申诉途径。`--clear` 撤回。
