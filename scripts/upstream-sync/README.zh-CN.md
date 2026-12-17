**语言:** [English](README.md) | 简体中文

# BSB-Mesh 每日上游增量同步工具

独立、零第三方 Python 包依赖的同步脚本（`sync_upstream.py`，基于 Python 3.9+ 标准库与宿主机 `rsync` / `psql` + `systemd` 定时任务），与运行中的 `bsb-mesh` 节点解耦部署，每日自动从 YouTube 与 Bilibili 上游同步新增片段，并以本节点自身身份签名入网、自动联邦广播到全网。

## 工作原理

1. **YouTube 增量同步（`rsync` 块级增量 + 时间戳水位线）**
   - 查询 `https://sponsor.ajay.app/database.json?generate=false` 获取最新导出的 `lastUpdated` 版本号。
   - 若上游有新快照，则通过 `rsync://rsync.sponsor.ajay.app:31111/sponsorblock/sponsorTimesClean_<DUMP_ID>.csv` 执行增量块同步（`-zt --no-W`，默认高压缩）到本地 `<state-dir>/youtube/sponsorTimesClean.csv`（采用不含 `views` 播放计数的 `sponsorTimesClean` 表，可大幅降低历史块失配与流量消耗）。
   - 常量内存流式扫描 CSV，筛选所有有效片段（`hidden == 0`、`shadowHidden == 0`、`votes > -2`，不附加额外点赞过滤门槛）且 `timeSubmitted > watermark_ms - 1小时` 的记录；首次运行自动从本地数据库的 `MAX(time_submitted_ms)` 初始化水位线。
2. **Bilibili 增量同步（Keep-Alive 复用 + `ETag` `304` 桶级增量扫描）**
   - 使用 HTTP/1.1 Keep-Alive 长连接与 `If-None-Match` 条件请求，以温和限速顺序扫描 `65,536` 个 4 位十六进制哈希前缀桶（`0000`–`ffff`）；未变化的桶直接返回 `304 Not Modified`（0 字节响应体）。
   - 每 256 个桶自动原子持久化游标进度和 ETag 缓存，支持断点续扫与上游故障自动回退。
3. **本地只读数据库预去重（SQLite & PostgreSQL）+ 节点原生提交**
   - 自动识别 `config.toml` 中的 `[storage].backend`：
     - **SQLite**（默认）：以只读模式（`?mode=ro` + `PRAGMA query_only = ON`）打开本地 `bsb-mesh.db`。
     - **PostgreSQL**：通过 `psql` 配合 `PG*` 环境变量（密码绝不进入命令行参数）或自定义 `--pg-cmd` / `BSB_PG_CMD`（如 `docker exec -i bsb-mesh-pg psql -U bsb_mesh -d bsb_mesh`）执行只读批量查询（`SET default_transaction_read_only = on`），保持零额外 Python 依赖。
   - 提前批量过滤 `segments_view` 已存在及 `genesis_lock_categories` 已锁定的片段，并严格按 `bsb-mesh` 的 `SiteSpec` 规则校验与规范化（`full` 归零为 `[0, 0]`、`poi` 对齐 `[t, t]`、UTF-8 字节安全截断描述、修正过期 `videoDuration`）。
   - 仅将真正新增的片段通过 `POST http://127.0.0.1:<port>/api/node/submitSegments`（自动从 `config.toml`、`<node_key_dir>/local_api.token` 或 `BSB_LOCAL_API_TOKEN` 读取令牌）提交给本地节点，多核 NVMe/PostgreSQL 节点可通过 `--submit-workers` / `SUBMIT_WORKERS` 开启并发提交，由节点使用 `node.key` 签名原生事件并自动广播到全网对等节点。

## 部署安装（Debian / Ubuntu `systemd`）

```bash
sudo install -d -m 0755 /usr/local/lib/bsb-upstream-sync
sudo install -m 0755 sync_upstream.py /usr/local/lib/bsb-upstream-sync/sync_upstream.py

sudo install -m 0640 -o root -g bsb-mesh upstream-sync.env.example /etc/bsb-mesh/upstream-sync.env
# 编辑 /etc/bsb-mesh/upstream-sync.env，填入实际可用的 BILIBILI_UPSTREAMS 上游地址

sudo install -m 0644 bsb-upstream-sync.service /etc/systemd/system/bsb-upstream-sync.service
sudo install -m 0644 bsb-upstream-sync.timer /etc/systemd/system/bsb-upstream-sync.timer

sudo systemctl daemon-reload
sudo systemctl enable --now bsb-upstream-sync.timer
```

## 常用测试与运维命令

```bash
# 运行本地单元测试
python3 -m unittest discover -s scripts/upstream-sync -p "test_*.py" -v

# Bilibili 限范围只读演练（扫描 16 个桶，不提交、不改状态）
sudo -u bsb-mesh bash -c 'set -a; source /etc/bsb-mesh/upstream-sync.env; set +a; \
  /usr/bin/python3 /usr/local/lib/bsb-upstream-sync/sync_upstream.py --site bilibili --max-buckets 16 --dry-run'

# 手动在后台立即触发一次同步并查看实时日志
sudo systemctl start --no-block bsb-upstream-sync.service
sudo journalctl -u bsb-upstream-sync.service -f
```
