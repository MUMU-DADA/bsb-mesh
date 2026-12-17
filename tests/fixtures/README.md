# Test-Only Keys (`tests/fixtures/`) — DO NOT USE IN PRODUCTION

> **WARNING / 警告**：本目录中的私钥均为**公开提交在仓库内的自动化测试专用密钥**，仅供 CI 与本地联调配合 [networks/testnet.toml](../../networks/testnet.toml) 使用，**绝不可用于主网或任何生产网络**。主网定义 [networks/mainnet.toml](../../networks/mainnet.toml) 仅记录公开的主网参数与公钥 ID（绝不包含任何私钥），生产创世私钥须在离线可信机器上单独生成并冷存（`bsb-mesh keygen --genesis --out genesis.key`）。

| File | Suite | Algorithm | Key ID (`SHA-256("bsb-mesh:key-id:v2:" \|\| pk)`) |
| --- | --- | --- | --- |
| `test_genesis.key` | `0x02` (`suite=2`) | Ed25519 + ML-DSA-87 | `4761af5139a4d22c6a8e0e8f4942d0ca582fbc1ec91186b05d7f0f11ab182405` |
| `test_anchor.key` | `0x01` (default) | Ed25519 + ML-DSA-44 | `f986d69e1eb1da4547133a2633b19247e49c6555a0cc7b5494f4d6cd53a90a19` |

Deterministic seed origins (for reproducibility only):
- `test_genesis.key`: `SHA-256("bsb-mesh:test-only:genesis-seed:v1")`
- `test_anchor.key`: `SHA-256("bsb-mesh:test-only:seed-anchor:v1")`

Example local test usage:
```bash
bsb-mesh init --network-file networks/testnet.toml --config /tmp/testnet.toml --data-dir /tmp/testnet-data
bsb-mesh appoint --config /tmp/testnet.toml --key tests/fixtures/test_genesis.key --number 1 --anchors <anchor_key_id>
```
