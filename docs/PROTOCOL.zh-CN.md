# BSB-Mesh 协议规范（`bsb-mesh/v1`）

**[English](PROTOCOL.md) | 简体中文**

> 若中英文措辞存在歧义，以英文规范 [PROTOCOL.md](PROTOCOL.md) 为共识基准。

## 1. 设计原则

`bsb-mesh/v1` 是一个无主、联邦化、内容寻址的多站点视频片段跳过协议（兼容 SponsorBlock / BilibiliSponsorBlock，在 `RULES_VERSION = 8` 下内置 `Bilibili` 与 `YouTube` 站点注册表）：

1. **协议内零浮点数**：`SignedEvent.payload` 中的所有时间戳和时长均为无符号整数毫秒（`u64`）。与浮点秒数之间的换算严格限定在 `/api/*` BSB 兼容边界进行。
2. **规范化内容寻址**：每条事件均由 `event_id = SHA-256(JCS(unsigned_envelope))`（64 字符小写十六进制）唯一标识，保证跨语言哈希确定性与全局写入幂等性。
3. **后量子混合签名（[`docs/SIGNATURES.zh-CN.md`](SIGNATURES.zh-CN.md)）**：每把密钥均为 Ed25519 + ML-DSA 混合密钥（默认 `0x01`：Ed25519 + ML-DSA-44；创世密钥 `0x02`：Ed25519 + ML-DSA-87），在所有位置统一以 64 位十六进制 `key_id = SHA-256("bsb-mesh:key-id:v2:" || pk)` 标识。事件（`v = 2`）使用两半密钥共同对 `"bsb-mesh:event:v2:" || raw_32_bytes(event_id)` 签名；先执行 Ed25519 验签（严格 RFC 8032，规范 `A`），再执行 FIPS 204 `ML-DSA.Verify`（空上下文，`ml-dsa = "=0.1.2"`）。每个批次均自包含（对批次内每位不同作者至少在一条记录上附带 `pubkey`）。
4. **确定性 CRDT 收敛**：投票携带按 `(author, target_uuid)` 显式单调递增的修订号 `rev: u32`（`1..=32`），遵循确定性 LWW 优先级 `max(rev) > max(created_at) > lex_max(event_id)`，在 `BTreeMap` 中以定点数千分票（`i64`）累加，并具备确定性分类平票决胜规则。
5. **一网一结果**：创世数据指纹、创世密钥、起始锚点节点及下文规则的每一项参数共同构成*网络定义（network definition）*（第 5 节）。其哈希即为 `network_id`；节点只与 `network_id` 相同的节点交换数据。在同一个网络内，对于节点所托管的站点（社区节点为 `[node] enabled_services`；活跃锚点节点为全部内置站点），对外返回的结果是创世数据、已存储记录、生效中的锚点名单（[ANCHORS.zh-CN.md](ANCHORS.zh-CN.md) 第 3.4–3.5 节）以及网络定义的纯函数：不混入任何节点密钥或记录到达顺序。程序本身不内置任何密钥：使用另一把创世密钥部署即构成另一个网络。
   - **工作量证明（PoW）**：每条事件无论由谁签名都必须满足工作量证明（`submit_pow_bits` 默认 18；`vote_pow_bits` 默认 14）。它仅用于为存储定价，不能换取话语权。节点更换网络定义后，会将不满足新定义的已存储事件暂时搁置（不再计入结果，也不再向对端提供；若日后新定义重新接纳它们则会恢复）。
   - **时钟**：创建时间超前接收节点本地时钟超过 5 分钟（`MAX_FUTURE_SKEW_MS`，协议常量）的事件或汇总会被暂时拒收，直至其时间戳进入窗口（从对端拉取、超前不超过 24 小时的事件会暂存在容量上限 `<= 2,048` 的内存重试缓冲区中，待进入时间窗后自动重新入库）。连同带过期时间的声明及议会公示期计时，这是节点本地时钟介入结果的唯一之处；因此当两台节点的时钟在此类边界时刻存在偏差时，两者结果可能短暂不一致。
   - **记录不绑定网络**（共识层仅有一类例外，另加第 8 节仅影响展示的 `SignedStatement` 声明）。只要一条共识事件或统计汇总记录的签名与工作量证明有效，它在任何地方都合法；至于它是否算数，则取决于所在网络的定义。这一设计使网络能够在更改网络定义时保留历史数据；同时也意味着一把锚点节点密钥在它担任锚点节点的每一个网络中都会生效：**切勿在主网上复用测试网密钥（节点密钥、桥接密钥或创世密钥）**。共识层的例外是议会治理事件（`council.appoint`、`council.propose` 与 `council.vote`），它们显式写明了所属的 `network`，在其他任何网络中一律无效（但仍像普通记录一样存储和转发）。
   - **投票权重**（完整规则见 [ANCHORS.zh-CN.md](ANCHORS.zh-CN.md) 第 4 节）：锚点节点或其单元内绑定桥的密钥为 `2.0`；此类绑定桥背后的旧版用户为 `1.0`，若位于创世 VIP 名单中则为 `2.0`。完整票按单元（一个锚点节点及其绑定桥）汇总，并对每个单元的总和施加上限截断，从而在存在多个锚点节点时，没有任何单一单元能独自令片段下线（`votes <= -2`）；单个锚点节点时无截断。同一旧版用户在每个单元内只计票一次；自规则集 9 起全网只计一次（取其最新一票，计入收到它的单元）。自规则集 9 起，老用户密钥的票属于社区：三把老用户密钥反对一个片段（赞成票最多抵消其中两张），即可令它下线或改到另一个分类，除非该片段已锁定、由携带权威的密钥提交、或这样的密钥亲自为它投过赞成票（[ANCHORS.zh-CN.md](ANCHORS.zh-CN.md) 第 4.3、4.6 节）。其他所有投票者均归入匿名人群：未知原生密钥为 `1.0`，其他任意桥接背后的旧版用户为 `bridge_crowd_vote_milli / 1000`（默认 `0.3`），每座此类桥接总计截断于 `±1.0`，而整个匿名人群对同一片段的净贡献总和截断于 `±crowd_cap_milli / 1000`（默认 `1.0`；且绝不超过单单元上限的一半），因此新生成的密钥或桥接绝无法凭自身改变片段分类。匿名人群绝不会推动片段跨越服务线（`-2`）（无论向下还是向上）：它不能让片段下线（即便创世数据将其初始分数定为 `-1`），也不能拉起由快照初始分加完整票置于服务线以下的片段。当存在多个锚点节点时，必须凑足规定数量的单元才能令片段下线、恢复创世数据原本下线的片段或更改片段分类；匿名人群既不能促成也不能阻挡上述任何操作。提交者自己的反对票会撤回其片段，自己的分类投票立即生效，自己的赞成票则被忽略。已锁定的片段只能通过完整票被拉下线或重分类（连提交者本人也不例外）。
   - 旧版未签名 BSB 扩展写入采用主线 5,000 轮 `getHash(userID, 5000)`（强制 64 字符小写十六进制），并使用独立隔离的 `bridge_keypair` 显式标记为 `"origin": "bridge"`。旧版身份只能向用户直接连接的桥接证明，无法向全网证明；因此某座桥接的用户只有在桥接属于某个锚点节点的单元时才计为完整票（并以原始旧版 ID 显示），否则其标识会被置于命名空间 `bridge:<桥接 key_id 前 24 位十六进制>:<legacy id>` 下。唯一会穿透该命名空间的场景是桥接自身入口：当节点响应某旧版 ID 的 `/api/userInfo` 或 `/api/contributionStats` 时，会一并统计自己桥接为该 ID 提交的记录，因此使用非锚点节点的用户依然能在该节点看到自己的提交；其他节点不会为其做此映射，且全网数据（片段、投票、排行榜、总量）不受任何影响。
   - 每作者每日配额、峰值 PoW 上浮、拒收被封禁密钥以及拒收已主动停用密钥（`account` 声明 `{deactivated: true}`）的新直投 `segment.*` 记录均属于**节点自身入口针对直连写入的本地门控策略**，绝不应用于从对端拉取的事件，以确保所有节点保存完全相同的记录集合。`council.appoint`、`council.propose`、`council.vote` 不受配额和峰值上浮约束：任何节点的入口都不得妨碍创世密钥或锚点节点变更名单。
   - **节点自己的入口风控**（`[risk]`，见 [DEPLOYMENT.zh-CN.md](DEPLOYMENT.zh-CN.md) 第 8 节）：按节点的记录对贡献者的判断（新人、常规贡献者、可疑），决定一个贡献者、一个地址、一个视频各能经本节点提交多少。默认模式 `observe` 只计数、不拦截；`enforce` 模式下，超出限额的请求返回 `429` 并带以秒为单位的 `Retry-After`（已对浏览器脚本开放读取，JSON 应答里也有同样的数字 `retry_after_secs`），适用于旧版接口、`POST /fed/v1/events` 与 `POST /mesh/v1/events`（整批都未被接收时）以及 `POST /mesh/v1/statements`。客户端应当等待相应时间并提示用户，而不是立即重试。与其他入口策略一样，它绝不应用于从对端拉取的记录。
   - **属于某个锚点节点单元的绑定桥的入口**（`[legacy_bridge] guard_votes`，默认开启）。它的用户的票按完整票计，所以反对片段的票（反对票、改分类票）只接受常规贡献者的：有至少 5 个在服务中、且各自提交已满 7 天的片段的用户（VIP 和片段提交者本人除外）；每个用户每天最多 20 张，其中针对同一作者的片段每天最多 3 张（超出返回 `429`）。规则集 8 生效期间，如果用户已经经另一个锚点节点的绑定桥对同一片段投过票，这里不再接受他的票。与主线一致，未被接受的票仍回应 `200 OK`。被封禁的旧版用户，投票和提交一律返回 `403`。
6. **双通道 HTTP 联邦同步**：快速增量游标拉取（`/fed/v1/events?since_seq=...`，远端重建数据库时自动重置）+ 经签名、限流且按对端防抖的轻量级广播通知（`/fed/v1/announce`，对未知 URL 先经 `/fed/v1/info` 握手核验），并辅以基于 16 路自适应**字典序深度优先（lexicographic DFS）**分桶对账接口（`/fed/v1/reconcile?prefix=...`），具备**跨轮次持久化恢复游标**，按**末尾 2 字节**（`event_id[30..32]`，免疫 PoW 前导零导致的桶坍缩）建立索引并支持 `after_id` 叶节点分页。响应页同时受条数上限（500）与字节上限（约 1 MB）约束并携带 `has_more`；拉取端单次响应最多接受 2 MB，且对拉取的事件与汇总页逐条解码，确保尚未支持的未来事件类型、来源或更高格式版本被平稳跳过，既不阻塞游标、不扣罚中继节点，也不会丢失批次附带的作者公钥。从 `known_peers` 发现的对端必须先通过握手验证才会加入，且健康的动态对端绝不会被驱逐。节点严格区分**无效（invalid）**事件（`event_id` 与信封哈希不符或签名验签失败；优先检查，扣罚中继对端）与仅被**拒收（declined）**的事件（时钟超窗、缺少工作量证明、不支持的载荷，以及自身入口的配额、峰值与封禁策略：不扣罚任何节点，游标照常推进）。对端惩罚分每 10 分钟减半。
7. **从共享日志计算权威**：谁的话算数不由单个节点本地配置。*锚点节点*从网络定义中的起始名单开始；它们通过公开的独立决议事件（`council.propose` + `council.vote`，截止前达到 `n = 2` 时 `2/2`、`n = 3` 时 `2/3`、`n >= 4` 时 `> 2/3` 赞成票，并经过公示期）自行变更名单（亦可激活网内规则升级）；紧急情况下，创世密钥可通过 `council.appoint` 直接指定名单或升级规则；锚点节点共同作出的日常裁决则源自它们的 `trust.attest` 事件（[ANCHORS.zh-CN.md](ANCHORS.zh-CN.md)）。凡是基于锚点名单计算的一切，皆是名单与记录的纯函数；节点得出该名单的过程涉及自身时钟、记忆以及置顶节点（[ANCHORS.zh-CN.md](ANCHORS.zh-CN.md) 第 3.4、3.5 节）。原始事件不可变；每当计算结果变化时，物化视图（`segments_view`）仅针对受影响的脏片段集合增量重算。

## 2. `SignedEvent` 信封格式（`v = 2`）

```json
{
  "v": 2,
  "kind": "segment.submit",
  "origin": "native",
  "author": "<64-hex key_id>",
  "created_at": 1796835600000,
  "payload": {
    "video_id": "BV14741127BN",
    "cid": "168885122",
    "start_ms": 177000,
    "end_ms": 226000,
    "video_duration_ms": 952800,
    "category": "sponsor",
    "action_type": "skip",
    "description": "",
    "service": "Bilibili"
  },
  "pow_nonce": 249120,
  "event_id": "<64-hex sha256>",
  "sig": "<base64url no-pad: ed_sig(64) || pq_sig>",
  "pubkey": "<optional base64url no-pad: suite || ed_pk(32) || pq_pk>"
}
```

### 大小与字段限制（协议常量）

- 未签名信封的规范 JSON 最大为 **4096 字节**。
- `video_id`、`cid`、`old_cid`、`new_cid` ≤ 64 字节；`description`、`trust.attest.reason`、`council.vote.reason` ≤ 256 字节；`council.propose.reason` ≤ 512 字节；`service` ≤ 32 个 ASCII 字母/数字/`_`/`-`；`legacy_user_hash` 必须恰好为 64 个小写十六进制字符，且仅允许在 `origin = "bridge"` 时出现。**所有协议标识符与文本字段均拒绝控制字符（包括 `U+0000`）**，确保 SQLite 与 PostgreSQL 强制执行一致的字符合法性规则；批量入库会将每条独立事件包裹在各自事务保存点（savepoint）中，避免单条存储异常拖垮整页同步。
- `segment.vote.category` 仅在 `vote_type = "category"` 时允许出现。在 `trust.attest` 中，`video_category` 主体的 `category` 必须为已知分类；其他主体的该字段不被解释，仅限制长度。

### 事件类型

- `segment.submit`：创建一个全局 `UUID` 等于 `event_id` 的片段。载荷携带规范 `service`（`"Bilibili"` 或 `"YouTube"`）；`video_id`、`(category, action_type)`（含 YouTube 的 `hook`）与 `cid`（仅 Bilibili 具备 `uses_cid`）均依据内置站点注册表（`src/sites.rs`）校验。重叠片段排序的平票决胜顺序为 `locked > integer(vote_score) > has_genesis_base > earliest time_submitted_ms > vote_score > segment_id`，防止匿名人群投票（多锚点网络下为 `±0.5`）或 PoW ID 刷号挤掉真实片段。
- `segment.vote`：对任意 `target_uuid`（可为 `SignedEvent` ID 或旧版创世 UUID 字符串）投票。字段包括：`target_uuid`、`service`（规范站点名，默认 `"Bilibili"`）、`rev`、`vote_type`（`"up" | "down" | "undo" | "category"`）、可选 `category`（按 `service` 校验）。物化时忽略 `service` 与目标片段规范 `service` 不匹配的投票。直连写入（`POST /fed/v1/events` 或 `POST /mesh/v1/events`）中指向本地尚未存储（且未在同批次前序被接受）片段的投票将在入口被拒收。
- `segment.cid_migrate`：在具备 `uses_cid` 的站点（`service`，默认 `"Bilibili"`；在 `"YouTube"` 等非 CID 站点上被拒绝）上将 `video_id` 下的片段从 `old_cid` 迁移至 `new_cid`。超过半数锚点节点对同一迁移签名后生效。
- `trust.attest`：锚点节点发布的声明，或桥接针对其所属锚点节点发布的声明（`subject_type`：`"pubkey" | "legacy_user" | "segment" | "video_category"`，`subject_id`，`action`：`"trust" | "ban" | "hide" | "lock" | "revoke" | "regular"`，可选 `category`，可选 `service`——对 `video_category` 必填/默认 `"Bilibili"`，对全局的 `pubkey`、`legacy_user`、`segment` 主体严格禁止/必须省略，`reason`，`expires_at`）。针对 `(service, video_id, category)` 的 `lock`（以及创世快照中的锁定行，后者严格隔离在其主创世站点作用域内）含义与主线一致：该分类不再接受新提交，且其中凡不属于创世快照的片段无论何时提交均被隐藏（仅有一个锚点节点的网络中，该节点自身密钥的原生提交豁免）；片段自身的 `locked` 标志仅来源于创世快照。`regular`（规则集 9）表示某把密钥是老用户（常规贡献者）；针对密钥的 `regular` 或 `revoke` 声明可在 `subject_ids` 中再列出最多 50 把密钥（小写密钥编号，严格升序，不得重复 `subject_id`；为空时省略，因此不带它的记录与以前逐字节相同）。程序版本早于规则集 9 的节点会拒收带有 `regular` 或 `subject_ids` 的记录；在规则集 8 下，这样的记录在任何节点上都不计。声明何时生效见 [ANCHORS.zh-CN.md](ANCHORS.zh-CN.md) 第 4 节。
- `council.appoint`：紧急创世母/子证书锚点名单任命（及可选网内规则升级）：`network`（网络 ID）、`epoch`（`1 ..= 2^53 - 1`）、可选 `sub_epoch`（`0 ..= 2^53 - 1`，默认 `0`，为 `0` 时省略）、`seq`（必须为 `0`）、`anchors`（1 到 32 个节点密钥，小写十六进制、已排序、无重复；始终为完整名单）、可选 `rules_version`（`RULES_VERSION ..= 1000`），以及——仅限母任命（`sub_epoch == 0`）——可选 `delegate_keys`（`1 ..= 16` 个排序去重的 64 位十六进制创世子证书公钥，为空时省略）与 `delegates_required`（`1 ..= |delegate_keys|`）。仅允许 `origin = "native"`，适用 `submit_pow_bits`，绝不因时间戳而被拒收。见 [ANCHORS.zh-CN.md](ANCHORS.zh-CN.md) 第 3.1–3.2 节。
- `council.propose`：一条独立议会决议（`resolution_id = event_id`）：`network`（网络 ID）、`epoch`（`0 ..= 2^53 - 1`）、可选 `sub_epoch`（`0 ..= 2^53 - 1`，默认 `0`，为 `0` 时省略）、`add` 与 `remove`（互不相交、排序去重的 64 位十六进制节点密钥列表，各自 ≤ 32 个）、可选 `rules_version`（`RULES_VERSION + 1 ..= 1000`，用于网内规则升级；`add`、`remove`、`rules_version` 至少存在其一）、`reason`（≤ 512 字节）、`voting_secs`（默认 604800 = 7 天；允许区间 `[min_voting_secs, 2592000]`，主网即 3 天至 30 天；`deadline_ms = created_at + voting_secs * 1000`）。仅允许 `origin = "native"`，适用 `submit_pow_bits`，执行常规未来时钟偏移校验。发起人默认持有一张隐式赞成票（`approve`，`rev = 0`）。见 [ANCHORS.zh-CN.md](ANCHORS.zh-CN.md) 第 3.1 与 3.3 节。
- `council.vote`：针对特定决议的显式投票：`network`（网络 ID）、`resolution_id`（64 位十六进制 `council.propose` 事件 ID）、`choice`（`"approve" | "reject" | "abstain"`）、`rev`（`1 ..= 32`，按 `(author, resolution_id)` 规范化为单调的 `(rev, created_at)`）、可选 `reason`（≤ 256 字节）。仅允许 `origin = "native"`，适用 `vote_pow_bits`，执行常规未来时钟偏移校验。新的 `approve` 选票要求 `created_at <= deadline_ms`；`reject`/`abstain` 撤票在投票期与公示期内持续有效，公示期满（`decided`）后即锁定。见 [ANCHORS.zh-CN.md](ANCHORS.zh-CN.md) 第 3.1 与 3.3 节。

## 3. 联邦接口（`/fed/v1/*`）

- `GET /fed/v1/info` — 返回节点公钥、协议版本、`genesis_hash`、`network_id`、`event_count`、`latest_seq`、健康的 `known_peers`、`supported_services`、`enabled_services`、`global_root_xor` 以及各站点 `site_roots_xor`。`network_id` 不一致（或缺失）的对端不会进行同步。当携带 `?challenge=<16..64 位小写十六进制>[&target_url=<url>]`（每 IP 每分钟限流 60 次）调用时，节点校验 `target_url` 是否匹配其配置的 `public_url`（不匹配返回 `400`），并使用 `node_kp`（`DOMAIN_NODE_PING_V1`）对 `{bridge_pubkey, challenge, established, genesis_hash, network_id, node_pubkey[, target_url]}` 签名，使锚点节点能够实时见证 `public` 可达性并防范反向代理劫持。
- `GET /fed/v1/network` — 完整去中心化网络遥测：`self_node`（包含 `node_name`、`genesis_hash`、`supported_services`、`enabled_services`、`configured_services`）、`reconcile`（`root_xor_hash`、`global_root_xor`、`site_roots_xor`）、`stats_federation`（`stats_root_hash`、`site_stats_roots`、`nodes_root_hash`、`profiles_root_hash` 以及汇总/普查/档案计数）、各对端的 RTT/延迟/健康状态/创世匹配/`node_name`、5 层安全漏斗拦截明细，以及 `trust`（含各锚点节点及其 `node_name`、对应绑定桥，以及锚点晋升回填期间可选的 `promotion_notice`）。
- `GET /metrics` — Prometheus / OpenMetrics 文本指标导出。
- `GET /api/clients` — 去哪里安装本网络的客户端（浏览器扩展，以及给 Safari 用的油猴脚本版）：`{"show": bool, "extension": {"chromeStore", "edgeStore", "firefoxStore", "releases", "guide", "userscript"}}`。各个地址是固定在程序里的普通 `https://` 地址（同一版本的节点都一样）；`show` 来自本节点的 `[clients] show`，表示它的控制台有没有这个页面。这是展示内容，不是网络数据。控制台的 `/install` 页面由它绘制；回答可以缓存五分钟。
- `GET /dashboard`（以及 `/`、`/stats/overview`、`/stats`、`/stats/nodes`、`/nodes`、`/council`、`/monitor`、`/install`）、`GET /avatar` 与 `GET /docs` — 内置零依赖 6 页面 Web 控制台（`本节点` / `全网总览` / `社区` / `节点` / `治理` / `本机流量`，支持明暗主题、多站点切换器与晋升提示横幅）、纯浏览器端 32×32 像素头像制作页（`/avatar`），以及由 `/openapi.json` 生成的接口文档页（`/docs`；查询类请求可以在页面上发送，会写入的只给出命令）。注：`GET /api/localMonitor` 仅报告本机流量与进程指标（不同步至对端）；其中的 `recent_audit_logs` 审计日志和 `extension_clients` 计数（浏览器扩展的请求，按其 `Accept` 标记里的词分别计数）仅在请求携带 `Authorization: Bearer <local_api_token>` 时返回（否则 `audit_logs_visible: false`、`recent_audit_logs: []`，也没有 `extension_clients`）。
- `GET /fed/v1/reconcile?prefix=<0..4 hex>[&scope=global|<Site>]` — 从内存中的 `ScopedReconcileIndex`（每个逻辑作用域 65,536 个桶）返回最多 16 个子前缀桶 `{ prefix, count, xor_hash }`。
- `GET /fed/v1/events?since_seq=<u64>&limit=<1..500>[&scopes=global,<Site>,...]`、`?prefix=<1..4 hex bucket prefix>[&scope=global|<Site>]&after_id=<64 hex>&limit=<1..500>` 或 `?ids=<逗号分隔>` — 返回 `{ events, last_seq, has_more }`。快速同步请求 `scopes=global,<双方共同启用的站点>`，使选择性托管的社区节点绝不拉取未启用站点的流量。
  - **投票必须有父记录。** 节点只在本地已存有所投片段（且站点一致）时才存储 `segment.vote`，只在已存有所投提案 `council.propose` 时才存储 `council.vote`；同批次里的父记录要自身被接受后才算数。拉取到的投票找不到父记录时，节点向该对端反查（`?ids=`）；仍然没有，就不存这张票。不存这张票绝不算对端的过错（`bad_score` 不变），也不中止本轮同步：父记录可能是本节点自己拒收的（时钟、规则版本），也可能属于本节点没有托管的站点。父记录因本机时钟而暂存时，投票随它一起暂存。
- `POST /fed/v1/events` — 批量入库（上限 512 KB / 25 条事件，按 IP 执行坏签名限流）。先做一遍整批密钥预扫描，然后每条记录严格按 9 步顺序验证（[SIGNATURES.zh-CN.md](SIGNATURES.zh-CN.md) 第 5 节）：形态/长度（`v = 2`）→ 去重 → 信封哈希 → 时钟/封禁/载荷 → PoW → 密钥查找（`unknown_key`）→ 严格 Ed25519 → ML-DSA（`catch_unwind` + 1,024 条 LRU）→ 配额与连同 `keys` 原子入库（逐条保存点）。
- `POST /fed/v1/announce` — 签名轻量广播通知 `{ node_pubkey, public_url, latest_seq, event_ids[<=64], timestamp_ms, node_pubkey_b64, sig }`。每 IP 限流 `30/min`，按 `DOMAIN_FED_ANNOUNCE_V1` 在 `±5 min` 时间窗内验证，并按对端执行 `>= 5 s` 防抖。未知 `public_url` 必须先以所宣称的 `node_pubkey` 响应 `/fed/v1/info` 才会被加入对端列表。
- `GET /fed/v1/genesis/manifest` — 返回 `{ protocol, network_id, genesis_hash, site_hashes }`，通告本节点当前托管的各站点创世快照 SHA-256 v2 指纹，支持零干预 P2P 创世引导（客户端将 manifest 响应体限制在 `<= 1 MiB`）。
- `GET /fed/v1/genesis/chunk?service=<Site>&table=vips|locks|usernames|segments&cursor=<str>&limit=<1..100000>` — 流式返回 gzip 压缩二进制分块（`BSBGEN01` 头 + 行数 + `next_cursor` + 长度前缀编码的行数据），受专用有界并发信号量（`(read_pool_size / 3).clamp(1, 2)` 许可）与按 IP 限流保护，确保创世下载绝不会饿死 `/api/skipSegments` 读取请求。下载端强制执行硬上限（压缩体 `<= 32 MiB`，经 `Read::take` 限制解压后 `<= 128 MiB`，线缆字符串 `<= 64 KiB`，`row_count <= limit`），并拒绝任何重算 SHA-256 v2 指纹与固定哈希不匹配的站点。
- `GET /fed/v1/network-definition` — 返回本节点所运行的网络定义（`network_id`、`rules_version`、`active_rules_version`、`max_supported_rules_version`、`genesis_hash`、`genesis_hashes`、`genesis_keys`、`genesis_keys_required`、`seed_keys`、PoW 与投票参数、`council_notice_secs`）及其计算结果：`appointment_seq`、`appointment_sub_seq`、`appointment_signers`、`delegate_keys`、`delegates_required`、`council_steps`、`council`、`anchors`、`units`、`banned_pubkeys`，以及被封禁旧版用户、已隐藏片段和已锁定分类的计数。当 `active_rules_version > max_supported_rules_version` 时，节点触发 `unsupported_rules_upgrade` 告警并故障关闭（`/api/ready` 与业务接口返回 `503`）直至完成程序升级。
- `GET /fed/v1/council` — 返回本节点的治理链（[ANCHORS.zh-CN.md](ANCHORS.zh-CN.md) 第 3.4 节）：`network_id`、`established`、`epoch`、`sub_epoch`、`epoch_start`、`delegate_keys`、`delegates_required`、`active_rules_version`、`max_supported_rules_version`、`decided`（每步 `{seq, resolution_id, is_final}`；最终定案步骤排在前面）、`ripe`、`counts`，外加面向人工阅读的字段：`notice_secs`、`grace_secs`、`default_voting_secs`、`min_voting_secs`、`max_voting_secs`、`now_ms`、`step_in_progress`、`list`、`needed`、`anchors_in_force`、`member_names`、`pending`、`node_pubkey`、`on_its_own`、`fresh`、`alarms`、`pinned_peers`、`waiting`、`chain_digest`。附带 `?detail=1`（按事件拉取同等级限流）时额外返回 `resolutions`、`resolutions_total`、`member_stats`、`totals`；附带 `&voter=<node key>`（别名 `&signer=`）时返回 `voter_ballots`。该响应本身不签名：这正是节点信任其置顶节点的范围（[ANCHORS.zh-CN.md](ANCHORS.zh-CN.md) 第 3.8 节限制 4）。节点会直接忽略任何不可能由正常节点给出的畸形响应（非法 ID、步骤乱序、超过 65536 步、响应体超过 512 KB）。
- `GET /fed/v1/stats/rollups?since_date=YYYY-MM-DD&since_seq=<u64>&limit=<1..500>[&services=<Site>,...]` — 导出 `{ stats_root_hash, site_stats_roots, rollups: [SignedStatsRollup], last_seq, latest_seq, has_more, anchors_digest }`，按服务节点的本地接收序号分页（受字节上限控制），用于按站点每日跳过计数的多跳传递式 gossip 同步。
- `POST /fed/v1/stats/rollups` — 经签名、日期窗口与锚点策略校验的 `SignedStatsRollup` 批量入库（上限 25 条 / 512 KB）。
- `GET /fed/v1/node-challenge` — 签发无状态 60 秒 IP 绑定的 HMAC `challenge_token`（每 IP 限流 30/min），供位于 NAT 后的社区节点提交每日心跳。
- `POST /fed/v1/node-heartbeat` — 活跃锚点节点接收双向签名且携带 PoW 的 `NodeHeartbeatProof`（每 IP 限流 20/min + 坏签名预算）；对声明了 `public_url` 的节点执行实时回探（绑定 `target_url` 并按 `dom:<eTLD+1>` 对域名主机分桶），否则在 IPv4 `/24` / IPv6 `/48` 每日准入上限内验证 `challenge_token`。
- `GET /fed/v1/stats/nodes?since_date=YYYY-MM-DD&since_seq=<u64>&limit=<1..500>` — 沿本地 `recv_seq` 导出 `{ nodes_root_hash, rollups: [SignedNodeCensusRollup], last_seq, latest_seq, has_more, anchors_digest }`（单页字节上限低于 2 MB）。
- `POST /fed/v1/stats/nodes` — 经签名、日期窗口、桥接绑定与锚点策略校验的锚点签名 `SignedNodeCensusRollup` 批量入库（上限 25 条 / 512 KB）。
- `GET /fed/v1/profiles?since_seq=<u64>&limit=<1..500>` — 导出 `{ profiles_root_hash, profiles: [SignedDisplayProfile], last_seq, latest_seq, has_more }`，用于在对端之间同步可变显示名（导出规范自签名的 `pubkey` 档案与可信签名者的 `legacy_user` 档案）。
- `POST /fed/v1/profiles` — 经签名、PoW 与信任策略校验的 `SignedDisplayProfile` 批量入库（上限 50 条 / 512 KB，每 IP 限流 60/min + 坏签名预算；远端 `legacy_user` 档案要求 `trust.is_trusted(&signer_pubkey)`）。
- `GET /fed/v1/statements?since_seq=<u64>&limit=<1..500>[&if_root=<64-hex>]` 与 `POST /fed/v1/statements` — 仅影响展示的 `SignedStatement` 声明记录（第 8 节）的对端增量同步与批量入库（上限 20 条 / 512 KB，每 IP 限流 30/min + 坏签名预算）。

## 4. 锚点节点签名的跳过统计（`SignedStatsRollup`）

为了在无主联邦网络中以**强最终一致性（Strong Eventual Consistency）**、**严格幂等性**和**可归责的有界上报**复现主线 BilibiliSponsorBlock 的 `/api/overview`、`/api/communityStats`、`/api/leaderboard` 与 `/api/contributionStats`：

1. **基于状态的按站点累计汇总（线缆层不传输 `savedMs`）**：
   - 每个节点按 `(service, stat_date_cst, self_node_pubkey, segment_id)` 追踪本地跳过次数，并使用域前缀 `"bsb-mesh:stats-rollup:v3:"` 与按 `(service, node_pubkey, stat_date)` 严格单调递增的 `rev >= 1` 签署累计型按站点 `SignedStatsRollup`（`service` 默认 `"Bilibili"`）。汇总记录拥有独立格式版本 `v = 3`（任何其他 `v` 或尚未支持的未来 `service` 均会被干净拒收且 `bad_score == 0`）。对于默认站点（`"Bilibili"`），签名头省略 `"service"`（`SHA-256(JCS({v, node_pubkey, stat_date, rev, updated_at, entries_count, entries_hash, pow_nonce}))`），从而与 v3 测试向量及 v8 之前升级而来的数据库行保持逐字节兼容；对于所有非默认站点（如 `"YouTube"`），JCS 头部包含 `"service": service`，确保每个站点的哈希域严格不相交。`entries_hash = SHA-256(JCS(entries))`，每份 `(service, day)` 汇总最多 2,000 条目。
   - `savedMs` **绝不**在网络上传输；每个节点在本地依据已核验的 `segments_view`（`action_type == "skip"`、`hidden == 0`、`votes > -2`）确定性计算 `savedMs = skips * clamp(end_ms - start_ms, 0..=86_400_000)`，从根源消除时长/节省时间造假。
2. **收敛与幂等性**：
   - 针对每个 `(service, stat_date, node_pubkey)`，各对端按严格全序 `(rev, updated_at, rollup_hash)` 选出胜出汇总，并计算按站点哈希 `site_stats_roots[service]` 与合并哈希 `stats_root_hash`（严格按 `(service, stat_date, node_pubkey)` 排序）。
   - 重放、重试、多跳重复投递与陈旧乱序汇总均为空操作（零重复计数）。
3. **全网统一的跳过统计规则**：跳过次数来自匿名观众，因此没有任何节点能够核实另一节点的原始计数（主线中心服务器同样做不到）。每个节点都能核查的是上报者身份、签名、日期范围以及固定上限。全网所有节点执行的统一规则如下：
   - **仅限锚点节点且卸任物理清除**：仅当 `node_pubkey` 属于当前锚点节点时，其汇总才被保留并计入统计。一旦某节点不再是锚点节点，其数字会立即在所有节点上追溯性地从一切总数、排行榜与根哈希中剔除；且一旦节点处于已确立状态，定期数据库维护任务（`run_maintenance()`，每 30 分钟运行一次）会将该节点在 `stats_rollups`、`daily_skip_counters`、`node_census_rollups` 与 `daily_node_census` 中的数据行从磁盘物理删除（跨越多纪元短暂追赶期间会保留汇总，避免误删）。
   - **节点对自己只统计已公开签发的内容**：节点的原始计数器单独存放；进入其统计总数的只是它所签发的汇总内容，与对端所持内容完全一致。节点在签名时即按上限截断，因此它自己签发的汇总必然能被对端接受。
   - **固定上限**：单片段每日最多 50,000 次跳过，单节点每日最多 500,000 次跳过，单份汇总最多 2,000 条目。超出任一上限的汇总整份拒收。
   - **有界历史日期窗口**：每份 `SignedStatsRollup` 与 `SignedNodeCensusRollup` 必须同时满足 `stat_date >= "2025-01-01"` 且 `stat_date` 落于 `[cst_day(updated_at) - 7, cst_day(updated_at) + 1]` 区间内（以及 `updated_at <= now + 5 min` 且 `stat_date <= today + 1`）。在对应 `stat_date` 当日或 7 天内签发的合法历史汇总对后加入节点永久可同步，而跨越数十年的伪造回填（1970–2024）会被直接拒绝。当 `anchors_digest` 变化时，节点会从头重读对端汇总，平时则每日执行一次。
   - **对端回传节点自身汇总**：若对端返回的本节点汇总比本地已有版本更新（例如本节点重建或从旧备份恢复了数据库），本节点会采纳它，绝不使计数值低于自己曾公开签发过的数值，并从该修订号继续递增。
   - **时钟与结构保护**：严格 CST 日期边界、未来时钟偏移检查、排序去重的 `segment_id` 条目（禁止控制字符）、`skips > 0` 以及最大条目数上限。
   - **前后矛盾（Equivocation）检测**：同一修订号出现两份不同汇总，或更高修订号调低了仍列出的某片段计数，都会递增 `rollups_equivocations_detected`。这属于签发节点自身的行为；中继该汇总的对端不会受罚（仅中继哈希或签名验证失败的汇总才会受罚）。
   - **本地客户端防刷**：`POST /api/viewedVideoSponsorTime` 与 `POST /mesh/v1/views` 强制实施按 IP 令牌桶、`(IP, UUID)` 冷却去重以及每子网每日额度（IPv4 `/24` 或 IPv6 `/48` 每日 `2,000` 次观看计数）。
4. **可验证性边界**：由签名事件派生的统计（提交数、贡献者数、票数）任何人都可依据日志独立重算。跳过次数则具有*可归责性*（每个数字均由具名锚点节点签名并受上限约束）与*可复现性*（持有相同汇总的所有节点显示完全一致的总数；两节点可通过 `stats_root_hash` 互相确认），但在密码学上无法防范不诚实锚点节点在上限内虚报。

## 5. 网络定义、创世指纹与权威计算

### 5.1 网络 ID（`network_id`）

`network_id = SHA-256(text)`，其中 `text` 严格按以下格式拼接（每行一个 `key=value`，每行以 `\n` 结尾；密钥列表为小写十六进制、排序、去重、逗号分隔）：

```
bsb-mesh-network-v2
rules=8
genesis=<genesis fingerprint, or "none">
[genesis_hashes=<sorted canonical Site:hash pairs, omitted when empty>]
genesis_keys=<the key ids that can appoint anchor nodes>
genesis_keys_required=<u32>
seeds=<node key ids of the starting anchor nodes>
submit_pow_bits=<u32>
vote_pow_bits=<u32>
bridge_crowd_vote_milli=<u32>
crowd_cap_milli=<u32>
council_notice_secs=<u64>
```

`rules` 是本文档中将记录转化为结果的规则版本号；改动其中任一条规则都必须提升该版本号（`RULES_VERSION = 8` 引入了单数据库多站点逻辑作用域、内置站点注册表以及按角色区分的站点托管边界）。规则集 9 不是新的 `RULES_VERSION`：它在网络内部启用（`active_rules_version = 9`，由锚点节点的决议或一次任命生效），网络 ID 不变。它改动的内容在 [ANCHORS.zh-CN.md](ANCHORS.zh-CN.md) 中以“规则集 9”标明；程序版本不认识当前生效规则集的节点会停止服务，直到升级。

### 5.1.1 多站点逻辑作用域与角色服务边界（`RULES_VERSION = 8`）

- **单物理库、多逻辑作用域**：每个节点维护单个 SQLite 文件（`bsb-mesh.db`）或单个 PostgreSQL 数据库，在逻辑上划分为 `global`（`council.*`、全局 `trust.attest`、`display_profiles`、`node_census_rollups`）与各站点作用域（`"Bilibili"`、`"YouTube"` 等）。
- **锚点节点**：活跃锚点节点自动托管二进制内置的**全部**站点，避免任何站点出现零锚点治理或零跳过统计。
- **社区节点**：运营者通过 `[node] enabled_services` 选择托管站点（至少 1 个内置站点，默认 `["Bilibili"]`）。选择性托管节点仅同步并持久化 `global` 与其已启用站点的数据；未启用站点或未知未来站点的数据会被策略干净拒收（`bad_score == 0`，同时挽救线缆附带的公钥供同批次其他记录使用）；针对未启用或不支持站点的 `/api/*` 请求返回 `400`（`Cache-Control: no-store`）JSON（`service_not_enabled` / `unsupported_service`）。
- **严格部分固定（Strict partial pinning）**：当 `[network.genesis_hashes]` 非空时，任何未列入 `[network.genesis_hashes]` 的内置站点均隐式固定为 `"none"`（必须持有 0 行创世数据；无论是 `import-genesis` 还是节点启动时，都会拒绝导入任意未固定指纹的创世快照）。
- **平滑晋升与在线创世回填**：当某个选择性托管的社区节点出现在进行中的议会决议（`voting`/`notice`/`settling`）的 `add` 列表中时，它会立即发出 `promotion_notice`（见日志、`/fed/v1/network`、`/api/capabilities` 与 Web 控制台横幅），将实际托管站点范围扩展至全部内置站点，回退对端事件/汇总同步游标（`service_scope_epoch`），并针对任何缺失的固定站点快照启动后台在线 P2P 创世回填。在某站点固定创世快照验证完成之前，针对该站点的请求返回 `503 service_backfilling`，而不返回残缺结果。

### 5.2 创世指纹（第 2 版）

创世数据是网络中每个节点赖以续写的唯一根基。其指纹基于导入后的数据库表直接计算，因而与源文件的打包方式或行顺序无关，任何节点均可独立重算（`bsb-mesh verify-genesis`）：

对以下字节流计算 `SHA-256`：首先是 `"bsb-mesh-genesis-fingerprint-v2\n"`，随后依次遍历 `genesis_segments`、`genesis_vip_users`、`genesis_lock_categories`、`user_names` 四张表（按此顺序）：写入 `"table:" name "\n"`，按主键字节序遍历每一行，每列以 4 字节小端长度前缀后接列值写入（文本为 UTF-8，整数为十进制字符串），最后写入 `"rows:"` 及 8 字节小端行数。

各表列顺序：`genesis_segments(segment_id, video_id, cid, hash_full, hash_prefix4, start_ms, end_ms, video_duration_ms, category, action_type, description, service, legacy_user_id, time_submitted_ms, base_votes, base_locked, base_hidden, base_shadow_hidden, base_views)`、`genesis_vip_users(legacy_user_id)`、`genesis_lock_categories(video_id, category, action_type, reason, service)`、`user_names(public_user_id, user_name)`。

针对离线 SQLite 数据库，`import-genesis` 与 `bootstrap-genesis` 会先获取独占锁文件 `<db_path>.active.lock`（拒绝与正在运行的 `bsb-mesh serve` 并发竞争），通过分批事务在同级临时暂存库中构建数据，在建索引前校验精确的按站点 SHA-256 v2 指纹，对暂存库执行 `fsync`，原子 `rename` 替换到位，再对父目录执行 `fsync`。增量多站点导入（例如向已有 `Bilibili` 数据库执行 `--service YouTube`）会借助 `scope` 列保持各站点严格隔离，并拒绝任何指纹与 `[network.genesis_hashes]` 不一致（或未列入 `[network.genesis_hashes]`）的站点。若节点配置固定的创世数据与本地数据库不符，节点将拒绝启动。

### 5.3 权威计算

谁是锚点节点（起始名单、创世密钥任命）、它们共同决定什么（声明、单元、票数截断）以及创世密钥的用法详见 [ANCHORS.zh-CN.md](ANCHORS.zh-CN.md)。简而言之：

- 锚点节点是节点治理链所收敛出的名单（[ANCHORS.zh-CN.md](ANCHORS.zh-CN.md) 第 3 节）：起点为 `seed_keys`，被编号最高的完整创世任命覆盖，再由锚点节点自身一步步演进；
- `hide`、`lock`、`ban` 与 cid 迁移在超过半数锚点节点意见一致时生效；仅有一个锚点节点时由该节点决定；
- 一把密钥是否是锚点节点，适用于它历史上签过的一切记录：权限按计算当下判定，而非按签名当时判定。

针对每位作者与每个主体，按 `(created_at, event_id)` 排序最新的那条声明代表该作者对该主体的表态。若最新声明已过期（`expires_at`），则视为该作者对该主体无表态：已被取代的旧声明不会重新生效。任何更新的声明都会覆盖旧声明，无论其动作是什么（因此对该主体类型无意义的动作等同于撤回早先声明，效果与 `revoke` 一致）。

整个计算过程除网络定义、节点采用的锚点名单（[ANCHORS.zh-CN.md](ANCHORS.zh-CN.md) 第 3.4 节：节点无法仅凭记录独自得出的唯一项）、已存储记录以及（用于过期判断的）当前时间外，不依赖任何其他因素；因此只要名单、记录与时间相同，每个节点得出的答案都完全一致（`GET /fed/v1/network-definition` 展示全部信息；相同的 `chain_digest` 意味着相同的名单）。

节点会记录物化视图上次对齐至哪一份计算快照。如果在下次巡检或启动时两者不一致（例如进程在提交记录后、重算受影响视图前崩溃，或节点停机期间有声明过期），节点会自动重算视图。

## 6. 去中心化节点普查（`SignedNodeCensusRollup`，`v = 1`）

为了在不修改 `RULES_VERSION` 或 `network_id` 的前提下，跨全网统计网络规模（锚点节点 / 公网社区节点 / NAT 社区节点）、软件版本、签名套件及单节点贡献历史：

1. **双向心跳与锚点实时见证（`NodeHeartbeatProof`，`v = 1`）**：
   - 运行中的节点构造 `NodeHeartbeatProof`，包含 `v = 1`、`network_id`、`genesis_hash`、`stat_date`（`Asia/Shanghai`，需与 `timestamp_ms` 匹配）、`timestamp_ms`（在 `±MAX_FUTURE_SKEW_MS = 5 min` 内）、`node_pubkey` / `node_pubkey_b64`、互不相同的 `bridge_pubkey` / `bridge_pubkey_b64`、`version`、可选 `public_url`、可选 `challenge_token`，以及满足 `[network] submit_pow_bits` 的 `pow_nonce`。
   - `node_sig` 对 `"bsb-mesh:node-heartbeat:v1:" || heartbeat_hash`（`SHA-256(JCS(unsigned))`）签名；`bridge_sig` 对 `"bsb-mesh:node-bridge-bind:v1:" || SHA-256(JCS({bridge_pubkey, network_id, node_pubkey}))` 签名。两者共同证明对节点密钥与桥接密钥的双向控制权。
   - **公网（Public）与 NAT 可达性**：若 `public_url` 通过 SSRF 校验（屏蔽私有地址、回环地址、IPv6 过渡及保留 CIDR 段），锚点节点会主动请求 `GET {public_url}/fed/v1/info?challenge=<128-bit hex>&target_url=<urlencoded public_url>`，校验实时 `DOMAIN_NODE_PING_V1` 签名（该签名绑定 `target_url` 并拒绝与目标节点配置的 `public_url` 不匹配的情况）以及匹配的 `network_id`、`genesis_hash`、`established`、`node_pubkey`、`bridge_pubkey` 和 `bridge_bind_sig`，全部通过后方认证为 `reachability = "public"`。否则，节点必须出示从 `GET /fed/v1/node-challenge` 获取的 60 秒内新鲜 IP 绑定无状态 HMAC `challenge_token`，方可认证为 `reachability = "nat"`（且 `public_url` 为空）。
   - **反女巫准入上限与 CDN 公平性**（按每个锚点节点、每个 CST 自然日独立计）：最多 **2** 个 `public` 社区节点（`MAX_PUBLIC_NODES_PER_IP_DAY = 2`，对经核验的域名主机按可注册域名 `dom:<eTLD+1>` 分桶，从而位于 Cloudflare/CDN 共享出口 IP 后的无关节点不会互相撞桶；对 IP 字面量按 IPv4 `/24` 或 IPv6 `/48` 分桶）、**1** 个 `nat` 社区节点（`MAX_NAT_NODES_PER_IP_DAY = 1`，按 IPv4 `/24` / IPv6 `/48` 分桶），以及每份锚点汇总最多 **1,000** 条目（`CENSUS_MAX_ENTRIES = 1_000`）。已被见证节点仅发生 `version` 元数据变化时不会触发立即重签汇总。被封禁的 `node_pubkey` / `bridge_pubkey` 身份在全网范围内追溯剔除。
2. **每日节点普查 LWW-CRDT（`SignedNodeCensusRollup`，`v = 1`）**：
   - 每个锚点节点签署其当日见证到的节点列表（`entries` 按 `node_pubkey` 严格排序且唯一，非空且 `<= 1_000`，每条可选携带 `bridge_pubkey_b64` + `bridge_bind_sig`），计算 `rollup_hash = SHA-256(JCS({v, anchor_pubkey, stat_date, rev, updated_at, entries_count, entries_hash, pow_nonce}))` 并对 `"bsb-mesh:node-census:v1:" || rollup_hash` 执行混合签名。汇总同样强制要求 `stat_date >= "2025-01-01"` 且位于 `[cst_day(updated_at) - 7, cst_day(updated_at) + 1]`。
   - 对端沿 `recv_seq` 通过 `/fed/v1/stats/nodes` 同步，存在 `bridge_bind_sig` 证明时加以核验，按 `(stat_date, anchor_pubkey)` 依据确定性顺序 `(rev, updated_at, rollup_hash)` 合并，并执行与 `SignedStatsRollup` 相同的仅限锚点节点策略及卸任物理清除规则。
   - **确定性 `nodes_root_hash`**：对 `node_census_rollups` 中所有符合策略的行按 `(stat_date ASC, anchor_pubkey ASC)`（字节序 `COLLATE "C"`）排序后，对 `stat_date || "|" || anchor_pubkey || "|" || rev_i64_le || "|" || rollup_hash || "\n"` 拼接流计算 `SHA-256`。
   - **经密码学验证的单一所有者桥接归属**：在 `/api/nodeStats` 与 `/api/nodeContribution` 中，只有当某 `bridge_pubkey` 已在 `trust.unit_of` 中获得担保，或具备经过验证的 `DOMAIN_NODE_BRIDGE_BIND_V1` 证明（匹配 `network_id` 的 `bridge_pubkey_b64` + `bridge_bind_sig`）时，才会归属到对应的 `node_pubkey`，从而防止恶意锚点节点窃取他人的桥接贡献归属。

## 7. 可变显示名档案（`SignedDisplayProfile`，`v = 1`）

显示名是**严格仅用于界面展示的可变标签**，叠加在不可变的创世 `user_names` 与规范 64 位十六进制标识符（`pubkey` / `publicUserID`）之上。它们绝不改变 `genesis_hash`、四张不可变创世表、投票权重、信任权威或贡献者去重逻辑。

1. **信封格式（`SignedDisplayProfile`，`v = 1`）**：
   - 字段：`v = 1`、`subject_kind`（`"pubkey"` 或 `"legacy_user"`）、`subject_id`（64 位小写十六进制）、`display_name`（去除首尾空白后的 UTF-8，最多 `64` 个 Unicode 标量值、`<= 128` 字节、不含控制字符；`""` 表示显式清空自定义名称并回退至原始 ID）、`rev`、`updated_at`（`<= now_ms + MAX_FUTURE_SKEW_MS`）、`signer_pubkey`、`lamport_proof`（为空时省略）、`pow_nonce`、`profile_hash = SHA-256(JCS({v, subject_kind, subject_id, display_name, rev, updated_at, signer_pubkey, lamport_proof, pow_nonce}))`、`sig`（对 `"bsb-mesh:display-profile:v1:" || profile_hash` 的混合签名）以及可选 `pubkey`。
   - 所需 PoW：`min(vote_pow_bits, DISPLAY_PROFILE_MAX_POW_BITS)`（默认 `14` 位）。每位签名者存储上限为 `50,000` 条档案（`MAX_PROFILES_PER_SIGNER`），且档案签名者不会被插入核心 `keys` 表。
2. **所有权与信任边界**：
   - **`subject_kind = "pubkey"`**（节点与原生密钥对）：密码学自签名（`signer_pubkey == subject_id`），`lamport_proof == ""`，`rev` 范围 `1..=1_000_000`。
   - **`subject_kind = "legacy_user"`**（主线 BSB 插件 `POST /api/setUsername`）：由于主线插件会将其 `privateUserID` 发送给用户所连接的任意服务器，收到 `privateUserID` 的桥接可以计算哈希链的任意一步；因此**旧版用户显示名对所连桥接而言并非零信任**。为防止第三方重放/调包劫持 `lamport_proof` 以及流氓桥接恶意锁死修订号：
     - 接收桥接构造 Lamport 哈希链原像 `lamport_proof = SHA256^(5000 - rev)(privateUserID)`（`rev` 范围 `1..=256`，通过 `SHA256^rev(lamport_proof) == subject_id` 验证），从而绝不向对端泄露 `privateUserID`。
     - 联邦同步（`POST /fed/v1/profiles` 与对端拉取）**仅接受来自可信签名者**（锚点节点或已担保的绑定桥，`trust.is_trusted(&signer_pubkey)`）的 `legacy_user` 档案。未获担保的社区节点仍会在本地用自己的 `bridge_kp` 接受 `POST /api/setUsername`，使本地扩展用户立刻看到自己的名字（但读取优先级严格低于可信签名者，且不会向对端传播非可信签名者的档案）。
3. **可交换存储 `(subject_kind, subject_id, signer_pubkey)` 与读时胜出选择**：
   - 数据行以 `(subject_kind, subject_id, signer_pubkey)` 为主键，在同一签名者内严格按 `(rev, updated_at, profile_hash)` 更新，使写入 100% 满足交换律，不受到达顺序或瞬时信任状态影响。
   - 读取时，对某 `legacy_user` 的全部未被封禁合格记录按 `(trust.is_trusted(signer), rev, updated_at, profile_hash, signer_pubkey)` 排序。若曾获信任的恶意桥接发布了 `rev = 256` 后被议会封禁，其记录会立即被忽略，另一可信桥接较早发布的记录自动浮现生效。
   - **显示优先级**：未被封禁的动态 `display_profiles`（显式 `""` 亦会覆盖创世名称）`>` 不可变创世 `user_names` `>` 原始规范 ID。
   - **确定性 `profiles_root_hash`**：对所有未被封禁的规范记录（`pubkey`：`signer == subject_id`；`legacy_user`：`trust.is_trusted(signer)`）按 `(subject_kind ASC, subject_id ASC, signer_pubkey ASC)`（`COLLATE "C"`）排序后，对 `subject_kind || "|" || subject_id || "|" || signer_pubkey || "|" || rev_decimal || "|" || profile_hash || "\n"` 计算 `SHA-256`（为空时取 `SHA-256("empty-profiles-v1")`）。

## 8. 本地节点自动化 API（`/api/node/*`）

节点可作为一等原生贡献者接入服务端自动化片段入库流水线（无需依赖浏览器扩展），使用自身 `node.key` 签名（`origin = "native"`，`legacy_user_hash = null`）：

- **接口列表**：
  - `POST /api/node/submitSegments` — 接受单条或批量（`1..=25`）片段（`videoID`、`cid`、`videoDuration`、`service`、`segments` 或扁平字段 `startTime`/`endTime`/`category`/`actionType`/`description`）。强制执行分类锁定规则（本节点为唯一锚点节点时豁免），并对 `(videoID, cid, start_ms, end_ms, category, actionType)` 同时执行批内与数据库幂等去重，返回 `[{ UUID, duplicate, videoID, cid, category, actionType, segment, author, origin: "native" }]`。
  - `POST /api/node/vote` — 以 `node.key` 投出或更新原生投票（`up` / `down` / `undo` / `category`，或数字 `1` / `0` / `20`），自动递增 `rev` 并返回 `{ status: "ok", duplicate, rev, eventID?, author }`。
  - `POST /api/node/profile` — 更新或清空（`""`）本节点的可变显示名（`{ name }`），签名并广播一条 `SignedDisplayProfile`（返回 `{ nodePubkey, nodeName, rev, unchanged }`）；在锚点名单 `established` 之前即可调用。
  - `POST /api/node/settle` — 锚点节点的结算（规则集 9，[ANCHORS.zh-CN.md](ANCHORS.zh-CN.md) 第 4.6 节）：为符合条件的密钥签发 `regular`，对不再符合的签发 `revoke`。`{ "dry_run": true }` 只报告会有哪些变化（`{ dry_run, settlement: { qualify, grant, revoke, held, signed } }`）。对应命令 `bsb-mesh node settle [--dry-run]`。
  - `GET /api/node/risk` — 本节点入口风控的计数（`[risk]`，见 [DEPLOYMENT.zh-CN.md](DEPLOYMENT.zh-CN.md) 第 8 节）：`{ status: { mode, rules: [{ rule, refused, would_refuse }], surge_line_per_10min, surge_now, surge_windows_known, addresses_watched, identities_counted }, limits }`。对应命令 `bsb-mesh node risk`。
  - `GET /api/node/suspicious` — 按本节点的记录，最近提交的片段多数被踩下线或被隐藏的贡献者（`{ suspicious: [{ subject_type, subject_id, recent, recent_bad, standing, first_seen_ms, banned }] }`；加 `?format=csv` 则输出 `ban-list` 可直接读取的表格）。每次查询时现算，不保存。对应命令 `bsb-mesh node suspicious [--csv]`。
  - `POST /api/node/ban-list` — 仅限锚点节点。请求 `{ csv, dry_run?, include_unknown? }`：表格第一行是列名，列为 `subject_type`（`pubkey`、`legacy_user`、`segment`）、`subject_id`，以及可选的 `action`（`ban`、`hide`、`revoke`）、`reason`、`expires_days`；最多 2,000 行。返回 `{ dry_run, list: { rows, new, already_said, would_take_effect, unknown, invalid }, signed, left }`。每次调用最多签发 25 条声明（每行一条 `trust.attest`）；`left > 0` 时把同一张表格再提交一次即可。命令 `bsb-mesh node ban-list --file <csv> [--dry-run] [--include-unknown]` 会自动重复提交。
  - `POST /api/node/cosign` — 仅限锚点节点。其他锚点节点已签发、尚未生效、且本节点未表态的封禁和隐藏：`{ dry_run, pending, shown, signed, left }`。对应命令 `bsb-mesh node cosign [--dry-run]`。
  - `POST /api/node/list-impact` — 请求 `{ add?: [节点密钥], remove?: [节点密钥] }`：按本节点持有的记录，算出这样变更锚点名单会让哪些裁定失效或开始生效（`{ impact: { anchors_now, anchors_then, needed_now, needed_then, kinds: [{ kind, lost, gained, lost_shown, gained_shown }] } }`）。不签名、不保存。对应命令 `bsb-mesh node list-impact`。
  - `GET /api/node/sources` — 未置顶的对等节点带来了什么（`[risk] sync_mode`）：`{ peers: [{ peer_url, records, authors, last_ms, pinned }] }`；加 `?peer=<地址>` 列出作者（再加 `&format=csv` 输出成 `ban-list` 可用的表格）。这是本节点自己的记录，不传给别人。对应命令 `bsb-mesh node sources`。
  - `POST /api/node/statement` — 使用 `node.key` 签名并广播仅影响展示的 `SignedStatement`（请求 `{ kind: "bio" | "avatar" | "announcement" | "hide" | "contact", ... }`，返回 `{ kind, rev, unchanged, expires_at }`）；在 `established` 之前即可调用。
- **鉴权边界**：
  - 挂载在宽松的公共 CORS 层之外；任何携带 `Origin` 请求头或非 `none` 的 `Sec-Fetch-Site` 请求头的请求都会立即返回 `403 Forbidden`。
  - **始终要求恒定时间比对的 `Authorization: Bearer <token>`**（缺失或不匹配时返回 `401 Unauthorized`；不存在面向本地回环的无鉴权豁免）。令牌取自 `[node] local_api_token`（执行 `init`/`join` 时自动生成）；若旧配置文件中留空，则取自自动生成的 `0600` 权限文件 `<node_key_dir>/local_api.token`，并由 `bsb-mesh node` 自动读取。

### 签名声明与服务地址（只影响显示）

声明是一把密钥对自己的说明，或者锚点节点对所有人说的话。声明不参与投票、片段、锚点名单、封禁和统计总数，所以不认识它的节点算出的结果完全相同，以后增加新种类也不需要升级规则。

记录格式：`{v: 1, kind, network, signer, rev, updated_at, [expires_at], body, pow_nonce, hash, sig, pubkey}`。`hash` 是它前面所有字段的规范 JSON 的 SHA-256；`sig` 是对域前缀 `"bsb-mesh:statement:v1:"` 加 hash 的混合签名；工作量要求与投稿相同（见 `GET /mesh/v1/network` 的 `pow.statement_pow_bits`）。每个 `(kind, signer)` 只保留一条：`(rev, updated_at, hash)` 最大的那条。收不收与签名者当时的身份无关，显示时才判断身份。节点不认识的 `v` 或 `kind` 直接跳过，不算对方的过错。

| `kind` | `body` | 作用 |
|---|---|---|
| `bio` | `{text}`，最多 160 个字符，一行 | 显示在名称旁的简介；空表示没有 |
| `avatar` | `{palette, pixels}` | 32×32 像素、16 色的头像。`palette`：16 个颜色，每个 3 位十六进制（`rgb`）；`pixels`：512 字节的 base64url，每像素 4 位，逐行排列，左边的像素在高位。两者都为空表示没有。含二维码的图会存储但不显示 |
| `account` | `{deactivated}` | `true`：不再显示名称、简介和头像，不进排行榜，各节点也不再从自己的入口接收它的新片段记录。已签名的记录保留并照常计算，不会删除任何内容 |
| `service` | `{url}` | 节点在哪里接待客户端；空表示不接待。每 10 天重发一次，超过 45 天的不再采信 |
| `announcement` | `{level, title, text, link}`，`expires_at` 最多 30 天后 | 签名者是现任锚点节点时显示。`level`：`info`、`maintenance`、`critical`。标题和正文都为空表示撤回 |
| `hide` | `{keys}`，已排序，最多 100 个 | 签名者是现任锚点节点时，这些密钥的简介和头像不显示。对锚点节点自己的无效 |
| `contact` | `{address}`：邮箱地址（`name@example.org`，纯 ASCII，最多 254 字节），或 `https://` 开头的普通网页地址 | 怎样联系这个节点的运营者，例如对封禁（由锚点共同决定）或某个节点的限速提出申诉。申诉找做决定的运营者，不找程序作者。可以不公开：运营者出于隐私不发也很正常。空表示没有。和简介一起被 `hide` 隐藏 |

- `GET /fed/v1/statements?since_seq=&limit=&if_root=`、`POST /fed/v1/statements`：节点之间交换。旧版节点返回 404，不受影响。
- `POST /mesh/v1/statements`：自己签名的客户端提交。`GET /mesh/v1/statements/{key_id}`：简介、头像、`deactivated`、`hidden_by`，以及每类声明当前的版本号。
- `GET /mesh/v1/avatars?keys=<id>,<id>,...`：一次取最多 50 把密钥的头像。`GET /avatar`：头像制作页，图片只在浏览器里处理。
- `GET /mesh/v1/announcements`：当前公告，最紧急的在前。
- `GET /mesh/v1/nodes`：客户端可用的地址。每个节点每 5 分钟自己检查一遍：地址必须由锚点节点，或昨天以来被锚点节点见证在线的节点声明，并且那里确实有一个声明了该地址的本网节点应答。客户端从任何一个已知地址取得列表，某个地址失败就换下一个。`by_anchor: false` 表示只有社区节点为该地址担保；社区节点可以随意作答，不要在用户没有选择的情况下把人带过去。
- `POST /api/node/statement`（需要 `local_api_token`），或 `bsb-mesh node set-bio | set-contact | set-avatar | announce | hide-profile`：本节点自己的声明。
- `GET /api/mirror/nodes`：与 `GET /mesh/v1/nodes` 的回答完全相同，地址是其他旧接口客户端在“用户给出一个服务器、其余自动发现”时会请求的那个。

## 9. 原生去中心化客户端 API（`/mesh/v1/*`）

`/mesh/v1/*` 是面向本地持有混合密钥对的原生客户端（如 `bsb-mesh-extension`）的专用接口层，与旧版 `/api/*` 兼容层（不经过 `normalize_legacy_api_path`、绝不接受私密 `userID`、绝不根据浏览器请求头猜测 `service`）及节点间 `/fed/v1/*` 协议物理隔离：

- `GET /mesh/v1/network` — O(1) 零数据库 I/O 的节点与网络能力快照（`protocol`、`version`、`network_id`、`genesis_hash`、`node_pubkey`、`node_name`、`bridge_pubkey`、`public_url`、`service_url`、`established`、`rules_version`、`active_rules_version`、`max_supported_rules_version`、`rules_supported`、`supported_services`、`enabled_services`、`pow`、`capabilities`、`anchors`、`peers`、`recent_lookups`）；`Cache-Control: no-store`。其中 `recent_lookups` 说明节点有多忙（见 9.2 节）；`rules_version` 是程序自带的基础规则集，`active_rules_version` 是网络上现行的规则集，`max_supported_rules_version` 是这个程序最高能执行到的规则集，`rules_supported` 表示它能否执行现行的规则集。
- `GET /mesh/v1/segments/{service}/{prefix}` — 路径显式分站的片段与全片标签合并查询（`{service}` 按内置站点表校验，`{prefix}` 为 `4..=32` 位小写十六进制，可选 `category`/`categories` 与 `actionType`/`actionTypes`；受 `established` 门控）。共享进程内 `segment_cache` 与 8 KB `full_label` 前缀位图，始终返回 `200 OK`（空结果返回 `[]`）、`ETag`/`304`、预压缩 `gzip` 与 `Cache-Control: public`。
- `GET /mesh/v1/locks/{service}/{prefix}` 与 `GET /mesh/v1/lock-reasons/{service}/{video_id}` — 路径显式分站的锁定分类前缀查询（由 8 KB `genesis_lock` 前缀位图加速）与单视频锁定原因查询（受 `established` 门控；`Cache-Control: public`）。
- `GET /mesh/v1/users/{key_id}` — 原生 64 位十六进制混合公钥 `key_id` 的贡献统计、权威标记（`is_anchor`、`trusted`、`banned`）及扁平化 `Introduction`（`bio`、`avatar`、`deactivated`、`hidden_by`）；拒绝旧版 `userID` 字符串（`400`；受 `established` 门控；`Cache-Control: no-store`）。
- `POST /mesh/v1/events` — 原生客户端自签名事件批量提交（`1..=25` 条 `SignedEvent`，上限 `512 KB`，执行浏览器 `Origin` 校验与按 IP 坏签名预算）。
- `GET /mesh/v1/profiles` 与 `POST /mesh/v1/profiles` — 查询（`?since_seq=&limit=`）与提交（`1..=50` 条，上限 `512 KB`）自签名 `SignedDisplayProfile` 显示名档案。
- `POST /mesh/v1/views` — 原生匿名跳过上报（支持 JSON、表单或查询参数传入 `uuid`/`UUID`；共享按 IP 速率限制、`(IP, UUID)` 冷却去重与 `/24` / `/48` 每日子网配额；返回 `{ "ok": true, "recorded": bool }`，`Cache-Control: no-store`）。
- `POST /mesh/v1/statements`、`GET /mesh/v1/statements/{key_id}`、`GET /mesh/v1/avatars`、`GET /mesh/v1/announcements`、`GET /mesh/v1/nodes` — 签名声明与经核验的客户端服务地址发现（详见第 8 节）。

### 9.1 每个响应都标明节点身份

节点的每一个响应，不论哪个接口（`/mesh/v1/*`、`/api/*`、`/fed/v1/*`、节点自己的页面，包括报错），都带三个响应头：

| 响应头 | 含义 | 例子 |
| --- | --- | --- |
| `X-Bsb-Mesh-Version` | 节点程序的版本号 | `0.1.7` |
| `X-Bsb-Mesh-Rules` | 这个节点看到的、网络上现行的规则集 | `9` |
| `X-Bsb-Mesh-Rules-Max` | 这个程序最高能执行到的规则集 | `9` |

- `X-Bsb-Mesh-Rules-Max` 小于 `X-Bsb-Mesh-Rules` 的节点跟不上现行规则，在升级之前拒绝写入（`503`）。
- 这三个头已列入 `Access-Control-Expose-Headers`，网页里的脚本也能读到。
- 由边缘缓存返回的响应，带的是节点生成它那一刻的头。按节点默认设置的缓存时间（`max-age` 15 秒，`stale-while-revalidate` 60 秒），最多旧一分钟左右；这一分钟要紧时，请查询不会被缓存的接口（`GET /mesh/v1/network`，它带 `no-store`）。
- 看一个节点：`curl -sI https://<节点>/api/ready`。一次看全部：`GET /mesh/v1/nodes` 给每个地址列出 `version` 和 `max_supported_rules_version`（`0` 表示那里的程序没有报告，也就是比这几个响应头更早的版本）。

### 9.2 节点花了多长时间

客户端等待的时间由两部分组成：路上来回的时间，和节点自己处理的时间。为了能把两者分开，每个响应都说明它在节点里花了多少毫秒：

```
Server-Timing: node;dur=12, queue;dur=8
```

- `node`：从请求到达节点程序，到响应准备好为止（压缩和发送在这之后）。客户端自己量到的时间减去它，就是网络（以及中间的边缘缓存）花的时间。请按名字取值：节点和客户端之间的服务可能会往这个头里加自己的条目。
- `queue`：`node` 里面，排队等着读数据库的那一段。只要节点应付得过来，它几乎是 0；应付不过来时，最先变大的就是它。单看一次 `node` 看不出忙不忙：同一个查询，数据在内存里几乎不花时间，要从慢盘读就是几百毫秒。
- **缓存交出来的响应，带的是当初生成它那一刻的时间。** 有 `Age`，或者 `CF-Cache-Status` 是 `HIT`、`STALE`、`UPDATING` 时，不要采用它；整个请求花的时间比 `node` 还短时（浏览器自己的缓存）也不要采用。这三个头都已列入 `Access-Control-Expose-Headers`。
- 它放在响应头里，而不是内容的一个字段，所以缓存不受影响：内容相同，`ETag` 就相同；询问内容有没有变，照样得到 `304`。
- `GET /mesh/v1/network` 里的 `recent_lookups` 是最近五分钟的平均值，统计两套接口里观众关于视频的所有查询：`{"minutes": 5, "count": 2712, "avg_ms": 3.3, "avg_queue_ms": 0.1}`。判断一个节点忙不忙，看这个数。`GET /metrics` 里有启动以来排队时间的总和（`bsb_mesh_http_queue_ms_sum`）。
- 这些数字是节点自己说的，没有人核对。客户端挑选节点时，以自己量到的时间为准；可以避开自称很忙的节点，但不能因为哪个节点自称很快就优先用它。
- 没有这些数字的程序（0.2.3 及更早）既不发这个响应头，也没有这个字段。
