**[English](README.md) | 简体中文**

<div align="center">

# bsb-mesh

**天然去中心化、兼容 [SponsorBlock](https://github.com/ajayyy/SponsorBlockServer) 与 [BilibiliSponsorBlock](https://github.com/BilibiliSponsorBlock/server) 的联邦服务端（Rust 单二进制，内置 `Bilibili` / `YouTube` 多站点）。**

![Rust](https://img.shields.io/badge/Rust-Single%20Binary-DEA584?style=flat-square&logo=rust&logoColor=white)
![Storage](https://img.shields.io/badge/Storage-SQLite%20%7C%20PostgreSQL%2018-336791?style=flat-square)
![PQ](https://img.shields.io/badge/Signatures-Ed25519%20%2B%20ML--DSA-2E7D32?style=flat-square)
![License](https://img.shields.io/badge/License-BSD--3--Clause-blue?style=flat-square)

[客户端](#兼容客户端) ·
[快速开始](#快速开始) ·
[全网统一一个结果](#全网统一一个结果) ·
[目录结构](#目录结构) ·
[文档](#文档导航) ·
[致谢](#致谢)

</div>

---

SponsorBlock 与 BilibiliSponsorBlock（空降助手）通过社区众包标记视频中的赞助广告、片头片尾与高能时刻实现自动跳过。**`bsb-mesh`** 是独立从零编写的 Rust 服务端，兼容上游主要 REST API 与 CSV 快照格式，并消除单一中心服务器瓶颈：独立运维者运行 P2P 联邦节点（`/fed/v1/*`），在同一网络内确定性收敛出逐字节一致的结果。

- **协议级去中心化**：抗量子混合身份（`Ed25519 + ML-DSA-44/87`）、JCS 规范信封、LWW-CRDT 投票与双通道 HTTP + 65,536 桶 DFS 对账。
- **多站点单库**：内置 `Bilibili` / `YouTube` 逻辑分域，支持内置 SQLite（1C1G 稳态约 70 MB RSS）或 PostgreSQL 18；锚点节点自动全站托管，社区节点按需选站。
- **零门槛入网与 TUI**：硬件 `preflight` 预检、P2P 自动引导创世数据、Linux 一键 `systemd` 入网与可以一直挂着看的终端监视界面（按 `L` 热切中英文）。
- **零依赖 Web 控制台**：内置 6 个核心页面（`/dashboard`、`/stats/overview`、`/stats`、`/stats/nodes`、`/council`、`/monitor`）、把访客引到对应浏览器商店安装扩展的“获取扩展”页（`/install`；Chrome 应用商店、Edge 加载项、Firefox 附加组件、给 Safari 用的油猴脚本，或离线安装）、纯前端像素头像制作页（`/avatar`）与可以当场试请求的接口文档页（`/docs`），顶栏一键切换 `EN / 中文`。
- **原生 `/mesh/v1/*` 接口与签名声明**：分站路径隔离客户端 API、自动服务发现（`/mesh/v1/nodes`）、主网公告、用户/节点个性签名、32×32 像素头像与密钥停用。
- **防作弊统计与五项根指纹**：签名按日跳过汇总与节点普查、Lamport 可变展示名称，跨引擎逐字节核验一致。
- **生产级特性**：原生 IPv6 双栈、5 层防 DoS 验签漏斗、零敏感抗风暴审计日志、独立鉴权 `/api/node/*` 自动化直投接口与多架构 Docker（内置可选单容器 Cloudflare Tunnel）/ CI 发布流水线。

> [!NOTE]
> 生产节点请部署在 HTTPS（Nginx / Caddy / Cloudflare）之后并通过 `systemd` 或 Docker Compose 运行（详见 [docs/DEPLOYMENT.zh-CN.md](docs/DEPLOYMENT.zh-CN.md)）；下文源码命令用于开发测试。

## 兼容客户端

| 站点与终端 | 支持客户端 | 上游与社区生态 |
| --- | --- | --- |
| **Bilibili + YouTube · 浏览器（推荐）** | **bsb-mesh-extension**，本项目自己的扩展：Chrome、Edge、Firefox 商店直装，Safari 用油猴脚本版 | [安装](https://mumu-dada.github.io/bsb-mesh-extension/) · [MUMU-DADA/bsb-mesh-extension](https://github.com/MUMU-DADA/bsb-mesh-extension) |
| **Bilibili · 浏览器** | BilibiliSponsorBlock / BiliFlashDrop（Chrome、Edge、Firefox、Safari）及油猴脚本 | [BilibiliSponsorBlock/plugin](https://github.com/BilibiliSponsorBlock/plugin) |
| **Bilibili · 移动 / 桌面 / TV** | PiliPlus、BiliPai | [PiliPlus](https://github.com/bggRGjQaUbCoE/PiliPlus) · [BiliPai](https://github.com/jay3-yy/BiliPai) |
| **YouTube · 浏览器** | SponsorBlock（Chrome、Firefox、Edge、Safari、Opera） | [ajayyy/SponsorBlock](https://github.com/ajayyy/SponsorBlock) |
| **YouTube / 双站 · 客户端与 CLI** | ReVanced Extended、FreeTube、Tubular（应该可以）、iSponsorBlockTV、mpv_sponsorblock、Kodi、`yt-dlp --sponsorblock-api` | [第三方移植列表](https://wiki.sponsor.ajay.app/w/3rd_Party_Ports) · [yt-dlp](https://github.com/yt-dlp/yt-dlp) |

**暂时接不进来**（服务器地址写死在程序里）：bilibili-linux、LibreTube、SmartTube、PipePipe。**没有空降功能**：pilipala、哔哩漫游（BiliRoamingX）。**还没核对**（没有源码或还没看过）：BiliRoaming、BBLL、BiliSB、BiliTV、ATV-Bilibili、iSponsorBlock（uYouPlus / YTLite）。

**接入方式**：客户端设置 → **服务器地址** → 填入任意 HTTPS `bsb-mesh` 节点根地址（如 `https://your-node.example.com`，不要带 `/dashboard`、`/monitor` 这类控制台页面的路径；服务端亦自动兼容末尾多余 `/`、附带 `/api` 后缀及缺省 `service` 参数的第三方客户端）；可通过 `GET /api/capabilities` 查看节点所托管站点。每个客户端在哪里改、填什么，以及哪几个客户端把地址写死在程序里、接不进来，见 [docs/CLIENTS.zh-CN.md](docs/CLIENTS.zh-CN.md)。

**开发者速查**：每个节点都有接口文档页 `/docs`（写明每个接口，查询类的可以当场试），并提供 `GET /openapi.json`（同样的内容，给工具读，OpenAPI 3.1）、`GET /api/capabilities`（这个节点托管哪些站点）和 `GET /mesh/v1/nodes`（这个网络当前的节点地址）。

**开放快照**：新节点自动 P2P 拉取并校验创世数据，亦可通过 `import-genesis` / `export-snapshot` 导入导出上游 `database.zip`。使用上游公开数据集（如 `https://sponsor.ajay.app/database`）请遵守其许可协议（[CC BY-NC-SA 4.0](https://creativecommons.org/licenses/by-nc-sa/4.0/)）。

## 快速开始

所有命令均支持 `--lang en|zh-CN` 或 `BSB_LANG`。完整配置见 [config.example.zh-CN.toml](config.example.zh-CN.toml) 与 `bsb-mesh --help`。

```bash
# 从源码编译（或从 Releases 下载预编译单二进制）
cargo build --release --locked

# 启动全屏交互式 SSH TUI 向导与实时监控（按 L 键切换中英文）
sudo ./target/release/bsb-mesh

# Linux 一键加入并启用 systemd 后台服务（内置硬件预检与 P2P 创世引导）
sudo ./target/release/bsb-mesh join --name "社区志愿节点" --services Bilibili
# 仅运行硬件预检：  bsb-mesh preflight --services Bilibili,YouTube
# 加入测试网直跑：  bsb-mesh serve --network-file networks/testnet.toml
# 查看节点状态：    bsb-mesh status --url http://127.0.0.1:9876

# Docker Compose（默认 SQLite；可选 `--profile postgres` / `--profile tunnel`）
docker compose up -d

# 运行测试套件（183 项单测 + 258 项集成测试；纯 SQLite 加 `--no-default-features`）
RUSTFLAGS="-D warnings" cargo test --locked
```

> 离线签名（`keygen`、`sign-*`）、`council` 议会命令、创世母子证书 `appoint` 及 PostgreSQL / Cloudflare 调优见 [docs/DEPLOYMENT.zh-CN.md](docs/DEPLOYMENT.zh-CN.md) 与 `bsb-mesh <子命令> --help`。

## 全网统一一个结果

同一网络内所有节点共享一致的 `[network]` 定义（`genesis_hash` / `genesis_hashes`、`genesis_keys`、`seed_keys`、PoW 与票重封顶）并算出 `network_id`。节点只与相同 `network_id` 的对端同步，算出逐字节一致的结果，并由五项根指纹（`genesis_hash`、`events_root_xor`、`stats_root_hash`、`nodes_root_hash`、`profiles_root_hash` 及 `chain_digest`）互验。

**锚点节点**通过并行独立决议（`council.propose` / `council.vote` + 3 天公示期，支持单方退位）管理名单与网内规则升级；离线**创世母证书 / 创世子证书**仅作紧急兜底。详见 [docs/GOVERNANCE.zh-CN.md](docs/GOVERNANCE.zh-CN.md) 与 [docs/ANCHORS.zh-CN.md](docs/ANCHORS.zh-CN.md)。主网严禁复用测试网密钥。

## 目录结构

| 路径 | 用途 |
| --- | --- |
| `src/` | 节点核心、抗量子密码学、线协议、议会与信任、联邦同步、TUI、预检、CLI 与国际化 |
| `src/api/` | 上游兼容 `/api/*`、原生 `/mesh/v1/*`、`/fed/v1/*`、`/api/node/*` 与内嵌 `dashboard.html` / `avatar.html` / `docs.html` / `openapi.json` |
| `src/db/` | 存储抽象层：内置 SQLite Actor/只读池、纯 Rust PostgreSQL 18、快照导入导出 |
| `networks/` | 内嵌 `mainnet.toml` 主网模板与 `testnet.toml` 测试网配置 |
| `docs/` | 中英双语指南、规范、12 张 SVG 架构图与测试向量 |
| `tests/` 与 `scripts/` | 258 项集成测试（`tests/suite.rs`）与 6 节点回环仿真器（`scripts/simulate_cluster.py`） |
| `Dockerfile` / `docker-compose.yml` | 多阶段容器构建 + SQLite / PostgreSQL 18 / Cloudflare Tunnel 编排 |
| `.github/workflows/` | CI + PostgreSQL 跨库检查（`ci.yml`）与多架构 `cargo-zigbuild` 发布（`release.yml`） |

## 文档导航

| 文档 / 资料 | 说明 |
| --- | --- |
| [docs/GOVERNANCE.zh-CN.md](docs/GOVERNANCE.zh-CN.md) | 锚点节点、议会决议与创世证书图文指南 |
| [docs/DEPLOYMENT.zh-CN.md](docs/DEPLOYMENT.zh-CN.md) | 生产部署：TUI、`systemd`、Docker、Nginx/Cloudflare、1C1G、PostgreSQL 18、IPv6 |
| [docs/CLIENTS.zh-CN.md](docs/CLIENTS.zh-CN.md) | 第三方客户端接入指南（B 站与 YouTube 各客户端菜单路径、地址格式与无法接入清单） |
| [docs/ANCHORS.zh-CN.md](docs/ANCHORS.zh-CN.md) | 锚点权威、议会机制、票重封顶与社区投票的完整规范（规则集 8 与 9） |
| [formal/](formal/README.zh-CN.md) | 由机器核对的规则模型（Lean 4），以及用来与节点程序逐条比对的用例 |
| [docs/PROTOCOL.zh-CN.md](docs/PROTOCOL.zh-CN.md) | 联邦线协议（`bsb-mesh/v1`）、JCS 信封、同步、DFS 对账与 CRDT 统计 |
| [docs/SIGNATURES.zh-CN.md](docs/SIGNATURES.zh-CN.md) | 抗量子混合签名（`Ed25519 + ML-DSA-44/87`）与 5 层防 DoS 验签漏斗 |
| [config.example.zh-CN.toml](config.example.zh-CN.toml) | 带中文注释的完整配置模板 |
| [src/api/openapi.json](src/api/openapi.json) | 面向客户端与工具的 HTTP 接口说明（OpenAPI 3.1；中文写在英文旁边的 `x-…-zh` 里）；每个节点都在 `GET /openapi.json` 提供 |
| [src/api/docs.html](src/api/docs.html) | 接口文档页 `/docs`，由 `openapi.json` 生成；页面里“指南”的文字就写在这个文件里，中英文各一份 Markdown |
| [SponsorBlock API](https://wiki.sponsor.ajay.app/w/API_Docs) · [BSB 服务端文档](https://github.com/BilibiliSponsorBlock/server/tree/master/doc) | 上游 REST API 参考（中心化抓取接口 `/api/cidReplacement` → `501`；`/api/portVideo` 与 `/api/branding` 读 → `404` / 写 → `501`） |

## 致谢

衷心感谢以下两个上游开源项目所开创的开放 API、数据格式与社区生态，没有它们就没有 `bsb-mesh`：

- **感谢 [ajayyy/SponsorBlockServer](https://github.com/ajayyy/SponsorBlockServer) 与 [ajayyy/SponsorBlock](https://github.com/ajayyy/SponsorBlock)**（[@ajayyy](https://github.com/ajayyy) 及全体贡献者）：开创了众包跳过视频赞助片段的模式、哈希前缀查询 API 与公开可下载数据库快照理念。
- **感谢 [BilibiliSponsorBlock/server](https://github.com/BilibiliSponsorBlock/server) 与 [BilibiliSponsorBlock/plugin](https://github.com/BilibiliSponsorBlock/plugin)**（原作者及全体社区维护者与贡献者）：将 SponsorBlock 生态引入 B 站，完善了 `BV`/`cid` 语义、全视频标签、分类配置与统计接口。

> [!NOTE]
> `bsb-mesh` 是基于 [BSD 3-Clause License](LICENSE) 独立从零编写的 Rust 实现，与上游官方中心化服务器、域名或浏览器扩展商店页面无任何隶属关系。

## 开源协议

本项目基于 [BSD 3-Clause License](LICENSE) 开源。
