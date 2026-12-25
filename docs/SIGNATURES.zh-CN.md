# 后量子混合签名规范（`docs/SIGNATURES.md`）

**[English](SIGNATURES.md) | 简体中文**

> 若中英文措辞存在歧义，以英文规范 [SIGNATURES.md](SIGNATURES.md) 为共识基准。

状态：已在规则集 6–9 中实现（基础 `RULES_VERSION = 8`、`SignedEvent` `v = 2`、`SignedStatsRollup` `v = 3`、`NodeHeartbeatProof` 与 `SignedNodeCensusRollup` `v = 1`、`SignedDisplayProfile` `v = 1`、`SignedStatement` `v = 1`）。注：`docs/vectors/hybrid_test_vectors.json` 记录了 `rules_version = 6`，即 `v = 2` 事件与 `v = 3` 统计汇总签名格式冻结的规则集版本；其密码学传输格式在规则集 8 与 9 中保持逐字节不变。

> **主网密钥隔离警告**：虽然议会治理事件（`council.*`）与签名声明（`SignedStatement`）绑定 `network`（`network_id`），但核心共识数据记录（`segment.*`、`trust.attest`、`stats_rollup`、`display_profiles`）刻意省略 `network_id`，以使历史记录能够跨越未来的网络迁移得以保留。**切勿在主网上复用测试网密钥（节点密钥、桥接密钥或创世密钥）**——凡由主网某锚点节点密钥签名的记录，无论最初是为哪个网络创建的，在主网上都同样有效。

## 1. 套件（Suites）

`bsb-mesh` 中的每把密钥都是一把**混合密钥（hybrid key）**：由一把 Ed25519 密钥与一把 ML-DSA 密钥（FIPS 204）配对构成。只有当**两半签名**对完全相同的消息均验证通过时，签名才有效。伪造签名必须同时攻破 Ed25519 和 ML-DSA。

| 套件字节 | Ed25519 + | 线缆格式公钥（`s \|\| ed_pk \|\| pq_pk`） | 公钥 base64url 字符数 | 线缆格式签名（`ed_sig \|\| pq_sig`） | 签名 base64url 字符数 | 用途 |
| --- | --- | --- | --- | --- | --- | --- |
| `0x01` | ML-DSA-44 | `1 + 32 + 1312 = 1345` 字节 | `1794` | `64 + 2420 = 2484` 字节 | `3312` | 默认所有密钥（节点、桥接、原生作者） |
| `0x02` | ML-DSA-87 | `1 + 32 + 2592 = 2625` 字节 | `3500` | `64 + 4627 = 4691` 字节 | `6255` | 创世密钥（`bsb-mesh keygen --genesis`、`init --new-network`） |

验证器对任意密钥同时接受这两种套件；密钥属于哪个套件已承诺在 `pk` 中，因而也固化在其 `key_id` 内。（创世密钥是唯一一旦被伪造便无法在网内撤销的密钥，且在其整个生命周期中只签署屈指可数的紧急记录，因此采用最高强度参数集。）

- **ML-DSA**：采用纯 `ML-DSA.Sign` / `ML-DSA.Verify`（FIPS 204 算法 2 与算法 3），空上下文字符串 `""`。绝不使用 `_internal`，绝不使用 HashML-DSA。签名可以是对冲式（hedged）或确定性的；`bsb-mesh` 采用确定性签名（`rnd` = 32 个零字节），与公开的测试向量完全一致。
- **Ed25519**：严格遵循 RFC 8032 验证规则：`S < L`，`R` 与 `A` 按规范形式解码（`A` 满足 `y < 2^255 - 19`）且均非小阶点，采用无余因子（cofactorless）验证方程。每条签名单独验证（绝不使用批量验证，因其接受集合不同）。
- **FIPS 204 精确性**：ML-DSA 半部的接受规则严格与 FIPS 204 算法 3 逐字节一致：凡 `sigDecode`、`HintBitUnpack`（提示数量超过 `> omega`、索引非严格递增、非零填充）或 `z` 无穷范数检查（`>= GAMMA1 - BETA`）中任一项失败，一律拒绝。CI 中持续运行 C2SP Wycheproof ML-DSA-44 与 ML-DSA-87 验证测试套件，以及显式的提示（hint）、范数与 Ed25519 边界向量。
- **严格 base64url**：仅允许 RFC 4648 base64url 字母表（`A-Z`、`a-z`、`0-9`、`-`、`_`），不带 `=` 填充，且拒绝末尾未使用填充位非零的输入，以消除编码延展性。

## 2. 密钥与密钥 ID（Keys and Key IDs）

- **私钥文件**：
  - 第 1 行：精确 64 个**小写** ASCII 十六进制字符，表示 32 字节主种子 `m`（拒绝大写），末尾可选跟 `\n`。
  - 可选第 2 行：`suite=2` 标记套件 2（`Ed25519 + ML-DSA-87`）密钥；省略则表示套件 1（`Ed25519 + ML-DSA-44`）。任何其他第 2 行内容或多余行均会被拒绝。
- **确定性派生**（ASCII 标签，无空终止符；`s` 为单字节套件标识 `0x01` 或 `0x02`）：
  - `ed_seed = SHA-256("bsb-mesh:key:v2:ed25519:" || s || m)`
  - `pq_seed = SHA-256("bsb-mesh:key:v2:ml-dsa:" || s || m)`
  - Ed25519 密钥为以 `ed_seed` 作为种子的标准 Ed25519 签名密钥。
  - ML-DSA 密钥为对应套件参数集下的 `ML-DSA.KeyGen_internal(pq_seed)`（FIPS 204 算法 6）。
- **线缆格式公钥**：`pk = s || ed_pk (32 bytes) || pq_pk (1312 or 2592 bytes)`，采用无填充 base64url 编码（套件 1 为 `1794` 字符，套件 2 为 `3500` 字符）。
- **密钥 ID（Key ID）**：`SHA-256("bsb-mesh:key-id:v2:" || pk)`，格式化为 64 个小写十六进制字符。
  - 协议中所有标识密钥的字段、规则和配置项（`author`、`node_pubkey`、`genesis_keys`、`seed_keys`、`anchors`、`trust.attest` 目标主体、单元、封禁列表）均存储该 64 字符的 `key_id`。
  - `bsb-mesh keygen`（及 `bsb-mesh keygen --genesis`）会输出 `key_id`。节点启动时，若 `genesis_keys` 或 `seed_keys` 中有尚未见过对应公钥的 ID，节点会在日志中打印提示。
- **未绑定桥命名空间**：`bridge:<24 hex>:<legacy_user_hash>` 取桥接密钥 `key_id` 的前 **24** 个十六进制字符（由原 12 位加长以防止前缀碰撞刷号）。

## 3. 记录格式（Records）

### `SignedEvent`（`v = 2`）

```json
{
  "v": 2,
  "kind": "segment.submit",
  "origin": "native",
  "author": "<64-char lowercase hex key_id>",
  "created_at": 1796835600000,
  "payload": {},
  "pow_nonce": 0,
  "event_id": "<64-char lowercase hex sha256>",
  "sig": "<base64url no-pad: ed_sig (64) || pq_sig>",
  "pubkey": "<base64url no-pad: s || ed_pk (32) || pq_pk>"
}
```

- `event_id = SHA-256(JCS({v, kind, origin, author, created_at, payload, pow_nonce}))`，规范 JSON 最大 4096 字节。`sig` 与 `pubkey` 不参与 `event_id` 计算。
- 两半签名共同对 `"bsb-mesh:event:v2:" || event_id (32 raw bytes)` 签名。
- `pubkey` 在线缆格式中为可选字段：要么省略，要么为非空的有效 base64url 字符串（绝不能为 `null` 或 `""`）。出现时，其哈希必须等于 `author`。
- `sig` 必须精确匹配验证密钥所属套件的线缆长度（套件 1 为 `2484` 字节 / `3312` 字符；套件 2 为 `4691` 字节 / `6255` 字符）。
- `v = 1` 记录视为**无效（invalid）**。
- `pow_nonce` 保持 `u64` 类型（JavaScript 实现对超过 `2^53` 的值应使用 `BigInt`）。

### `SignedStatsRollup`（`v = 3`）

- 格式版本 `v = 3`；`node_pubkey` 保存上报锚点节点的 `key_id`（保留字段名以维持兼容性）。
- 两半签名共同对 `"bsb-mesh:stats-rollup:v3:" || rollup_hash (32 raw bytes)` 签名。
- `sig` 与可选字段 `pubkey` 遵循与 `SignedEvent` 相同的规则。

### `NodeHeartbeatProof` 与 `SignedNodeCensusRollup`（`v = 1`）

- **实时可达性探测（`GET /fed/v1/info?challenge=...&target_url=...`）**：`node_kp` 对 `"bsb-mesh:node-ping:v1:" || SHA-256(JCS({bridge_pubkey, challenge, established, genesis_hash, network_id, node_pubkey[, target_url]}))` 签名（提供 `target_url` 时，服务端会拒绝与其配置的 `public_url` 不匹配的请求，并将 `target_url` 绑定进签名摘要）。
- **双向桥接绑定**：`bridge_kp` 对 `"bsb-mesh:node-bridge-bind:v1:" || SHA-256(JCS({bridge_pubkey, network_id, node_pubkey}))` 签名（要求 `node_pubkey != bridge_pubkey`）。该证明（`bridge_pubkey_b64`、`bridge_bind_sig`）也会携带在 `NodeCensusEntry` 中，供对端在将桥接提交归属到某节点之前进行验证。
- **`NodeHeartbeatProof`（`v = 1`）**：同时携带对 `"bsb-mesh:node-heartbeat:v1:" || heartbeat_hash`（`32` 原始字节）的 `node_sig` 与 `bridge_sig`（双向桥接绑定），并内联附带 `node_pubkey_b64` 与 `bridge_pubkey_b64`。
- **`SignedNodeCensusRollup`（`v = 1`）**：`anchor_pubkey` 对 `"bsb-mesh:node-census:v1:" || rollup_hash (32 raw bytes)` 签名；`sig` 与可选字段 `pubkey` 遵循与 `SignedEvent` 相同的规则。
- **签名广播通知（`POST /fed/v1/announce`）**：`node_kp` 对 `"bsb-mesh:fed-announce:v1:" || SHA-256(JCS({event_ids, latest_seq, node_pubkey, public_url, timestamp_ms}))` 签名（`±5 min` 新鲜度时间窗）。

### `SignedDisplayProfile`（`v = 1`）

- 格式版本 `v = 1`；使用 `signer_pubkey` 对 `"bsb-mesh:display-profile:v1:" || profile_hash (32 raw bytes)` 签名。
- 当 `subject_kind = "pubkey"` 时，`signer_pubkey` 必须等于 `subject_id`（自签名）。
- 当 `subject_kind = "legacy_user"` 时，`signer_pubkey` 为签名的桥接/节点密钥，且 Lamport 哈希链原像 `lamport_proof = SHA256^(5000 - rev)(privateUserID)`（`rev` 取值 `1..=256`，通过 `SHA256^rev(lamport_proof) == subject_id` 验证）用于在不向对端暴露 `privateUserID` 的前提下证明原像持有权。由于旧版 BSB 客户端会将 `privateUserID` 发送给其所连接的桥接服务，因此联邦同步中**仅**接受来自可信签名者（锚点节点或已担保的绑定桥，即 `trust.is_trusted(&signer_pubkey)`）的 `legacy_user` 档案，并按 `(subject_kind, subject_id, signer_pubkey)` 分别存储记录行。

### `SignedStatement`（`v = 1`）

- 格式版本 `v = 1`；仅影响展示的自述/锚点声明信封 `{v: 1, kind, network, signer, rev, updated_at[, expires_at], body, pow_nonce, hash, sig, pubkey}`（`rev` 取值 `1..=1_000_000`；`expires_at` 仅在且必须在 `kind == "announcement"` 时出现）。
- `hash = SHA-256(JCS({v, kind, network, signer, rev, updated_at[, expires_at], body, pow_nonce}))`，要求 `hash` 满足 `submit_pow_bits` 前导零位工作量证明。
- 两半签名共同对 `"bsb-mesh:statement:v1:" || hash (32 raw bytes)` 签名。
- 每条 `SignedStatement` **必须始终内联携带 `pubkey`**（且其哈希必须等于 `signer`）；声明签名者绝不会写入核心 `keys` 表。

### 域分离注册表（Domain Separation Registry）

每处哈希派生与混合签名均使用显式、互不重叠的 ASCII 前缀（见 `src/crypto.rs`）：

| 常量 | ASCII 前缀 | 用途 |
| --- | --- | --- |
| `DOMAIN_KEY_ED25519_V2` | `bsb-mesh:key:v2:ed25519:` | Ed25519 种子派生 |
| `DOMAIN_KEY_MLDSA_V2` | `bsb-mesh:key:v2:ml-dsa:` | ML-DSA 种子派生 |
| `DOMAIN_KEY_ID_V2` | `bsb-mesh:key-id:v2:` | 64 位十六进制 `key_id` 哈希 |
| `DOMAIN_EVENT_V2` | `bsb-mesh:event:v2:` | `SignedEvent`（`v = 2`） |
| `DOMAIN_STATS_ROLLUP_V3` | `bsb-mesh:stats-rollup:v3:` | `SignedStatsRollup`（`v = 3`） |
| `DOMAIN_NODE_PING_V1` | `bsb-mesh:node-ping:v1:` | 实时 `/fed/v1/info?challenge=...&target_url=...` 探测 |
| `DOMAIN_NODE_BRIDGE_BIND_V1` | `bsb-mesh:node-bridge-bind:v1:` | 双向 `node_pubkey <-> bridge_pubkey` 绑定 |
| `DOMAIN_NODE_HEARTBEAT_V1` | `bsb-mesh:node-heartbeat:v1:` | `NodeHeartbeatProof`（`v = 1`） |
| `DOMAIN_NODE_CENSUS_V1` | `bsb-mesh:node-census:v1:` | `SignedNodeCensusRollup`（`v = 1`） |
| `DOMAIN_DISPLAY_PROFILE_V1` | `bsb-mesh:display-profile:v1:` | `SignedDisplayProfile`（`v = 1`） |
| `DOMAIN_FED_ANNOUNCE_V1` | `bsb-mesh:fed-announce:v1:` | 签名 `POST /fed/v1/announce` 通知 |
| `DOMAIN_STATEMENT_V1` | `bsb-mesh:statement:v1:` | `SignedStatement`（`v = 1`） |

## 4. 自包含公钥分发（Self-Contained Public Key Distribution）

每个节点维护一张本地数据库表 `keys(key_id TEXT PRIMARY KEY, suite INTEGER NOT NULL, pubkey BLOB/BYTEA NOT NULL)`（SQLite 与 PostgreSQL 语义完全一致）。

- **自包含批次**：每个对外分页响应（`/fed/v1/events*`、`/fed/v1/stats/rollups`、`/fed/v1/stats/nodes`、`/fed/v1/profiles`、`/mesh/v1/profiles`、`/fed/v1/statements`）与每次提交批次，都会在其中每位不同作者/签名者的至少一条记录（具体为第一条记录；`SignedStatement` 为每条记录）上附带 `pubkey`。协议不设单独的公钥拉取接口。
- **整批预扫描**：收到一个批次时，节点先扫描整个批次，收集所有能合法解码且哈希匹配其所属记录 `author`/`node_pubkey`/`anchor_pubkey`/`signer_pubkey` 的附带 `pubkey`，无论携带该公钥的记录后续是否重复或被拒收（如时钟超窗、PoW 不足、配额受限）。随后每条记录依次从自身附带的 `pubkey`、批次预扫描映射表或 `keys` 表中解析密钥。
- **原子持久化不变量**：公钥与该作者的首条入库记录（`events`、`events_set_aside`、`stats_rollups` 或 `node_census_rollups`）在**同一个数据库事务**中写入 `keys` 表。每条已入库事件/汇总的作者在 `keys` 表中必定存在对应行。（`display_profiles` 与 `statements` 则直接将签名者的 `pubkey` 嵌入其 `raw_json`，不将任意档案/声明签名者写入核心 `keys` 表。）
- **`unknown_key`**：若某记录的作者在当前批次和 `keys` 表中均找不到公钥，该记录会被*拒收（declined）*并返回机器可读原因 `unknown_key`。直连写入时，客户端附带 `pubkey` 重试即可；在对端拉取场景下，这属于服务规则违规（**惩罚 1 分**），因为诚实对端一定持有其所存储全部记录的公钥。

## 5. 验证顺序与防御机制（Verification Order and Defenses）

逐条事件记录按以下精确顺序验证（判定结果**绝不**按 `event_id` 缓存，因为 `sig` 与 `pubkey` 不在 `event_id` 计算范围内，缓存“无效”会带来审查攻击风险）：

1. 形态与长度检查（`v == 2`、十六进制 ID、严格 base64url 字母表与长度、若存在 `pubkey` 则非 `null` 且非空）：失败则判为*无效（invalid）*。
2. 已存储（或批内重复）：判为*重复（duplicate）*。
3. 信封 JCS 哈希等于 `event_id`：不匹配则判为*无效（invalid）*（若规范 JSON 超过 4096 字节则判为*拒收（declined）*）。
4. 时钟时间窗（`MAX_FUTURE_SKEW_MS = 5 min`，`council.appoint` 豁免）、载荷校验，以及（仅直连写入）封禁作者检查：失败则判为*拒收（declined）*。
5. 网络工作量证明（`submit_pow_bits = 18`、`vote_pow_bits = 14`，以及直连写入的峰值 PoW 上浮）：不足则判为*拒收（declined）*。
6. 密钥解析：附带的 `pubkey` 哈希不等于 `author` -> *无效（invalid）*；套件与签名长度不匹配 -> *无效（invalid）*；未找到密钥 -> *拒收（declined）*（`unknown_key`）。
7. **先验证 Ed25519 半部**（严格 RFC 8032，通过 `spawn_blocking` 移出异步工作线程执行）：失败则判为*无效（invalid）*（若 Ed25519 失败，绝不触发 ML-DSA 验证及其密钥缓存）。
8. **再验证 ML-DSA 半部**（置于 `catch_unwind` 保护内，使用按已验证 `key_id` 索引的 **1,024 条有界 LRU 缓存**保存已解析验证密钥）：验签失败 -> *无效（invalid）*；捕获到 ML-DSA 库内部 panic -> 判为*拒收（declined）*，记录告警日志，绝不扣罚中继对端。
9. 每日配额检查（仅直连写入）-> 原子化写入记录及（若为新密钥）对应的 `keys` 行。

- 直连写入接口（`POST /fed/v1/events`、`POST /mesh/v1/events`、`POST /fed/v1/stats/rollups`、`POST /fed/v1/stats/nodes`、`POST /fed/v1/profiles`、`POST /mesh/v1/profiles`、`POST /fed/v1/statements`、`POST /mesh/v1/statements`、`POST /fed/v1/node-heartbeat` 以及 `POST /api/skipSegments` 上的 `signed_event`）中，凡签名或密钥形态/绑定校验失败的请求，均会计入按 IP 限流的坏签名速率限制器（每分钟 `20` 次失败签名；合法写入不消耗该额度）。
- 验证器版本锁定：RustCrypto `ml-dsa` 精确锁定为 `=0.1.3`（传递依赖 crate 锁定为至少发布满两周的版本）。未来任何对 ML-DSA 验证器的升级均属于共识相关变更，必须使用负面测试向量集与上一版本进行差分测试。

## 6. 传输限制与预算（Wire Limits & Budgets）

- 分页字节计费按每条记录 `payload + 3750` 字节（套件 2 签名另加额外长度）再加上每份附带 `pubkey` 的实际线缆大小（约 `1808` / `3514` 字节）计算，从而将每页保持在 1 MB 软预算以内，并远低于拉取端 2 MB 上限。
- `POST /fed/v1/events` 与 `POST /mesh/v1/events`：单次请求最多 **25** 条记录，HTTP 请求体上限 **512 KB**（此前为 100 条 / 256 KB）。
- `POST /fed/v1/stats/rollups`：单次请求最多 **25** 条汇总记录，HTTP 请求体上限 **512 KB**。
- `POST /fed/v1/stats/nodes`：单次请求最多 **25** 条节点普查汇总记录，HTTP 请求体上限 **512 KB**。
- `POST /fed/v1/profiles` 与 `POST /mesh/v1/profiles`：单次请求最多 **50** 条显示名档案，HTTP 请求体上限 **512 KB**。
- `POST /fed/v1/statements` 与 `POST /mesh/v1/statements`：单次请求最多 **20** 条声明（每 IP 每分钟上限 **30** 条），HTTP 请求体上限 **512 KB**（`GET /fed/v1/statements` 分页响应软上限 **1.5 MB** / **500** 条）。

## 7. 签名方案之外的组件（Outside the Signature Scheme）

- **哈希函数**：SHA-256（用于 `event_id`、`rollup_hash`、`key_id`、`network_id`、创世指纹、PoW、旧版 `getHash(userID, 5000)`）在 Grover 算法下仍保有 128 位后量子抗碰撞/抗原像安全余量，无需更换。
- **工作量证明默认值**：保持 `submit_pow_bits = 18` 与 `vote_pow_bits = 14`，以维持旧版桥接与原生客户端的流畅响应体验。
- **传输层 TLS**：旧版扩展用户会通过 HTTPS 向 `bsb-mesh` 前端的反向代理发送私密 `userID`。运营者应在反向代理（Nginx / Caddy / Cloudflare / Envoy）上启用后量子混合 TLS 密钥交换（**`X25519MLKEM768`**）。

## 8. 公开测试向量（Published Test Vectors）

- 正面与负面混合测试向量：[`docs/vectors/hybrid_test_vectors.json`](vectors/hybrid_test_vectors.json)
  - 套件 1（`Ed25519 + ML-DSA-44`）与套件 2（`Ed25519 + ML-DSA-87`）：主种子 -> `ed_seed`、`pq_seed`、`pubkey_b64`、`key_id`，以及确定性的 `SignedEvent`（`v = 2`）和 `SignedStatsRollup`（`v = 3`）签名。
  - 显式负面向量：非规范 Ed25519 公钥 `A`（`y >= 2^255 - 19`，包括 ZIP-215 会接受的曲线点）、小阶 `A`、小阶 `R`、`S >= L`、ML-DSA 提示解包违规（数量 `> omega`、索引乱序、非零填充）、`z` 无穷范数溢出、半部损坏的混合签名，以及末尾填充位非零的 base64url 编码。
- 上游 C2SP Wycheproof ML-DSA-44 与 ML-DSA-87 验证测试套件：[`tests/vectors/wycheproof_mldsa.zip`](../tests/vectors/wycheproof_mldsa.zip)，由 `cargo test --locked` 完整执行（覆盖每一条空上下文测试向量）。
