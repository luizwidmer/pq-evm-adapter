# PQ EVM Adapter

Research prototype that verifies **ML-DSA-87 directly in the EVM** and authorizes a tiny ADD/SUB state machine. No new precompile, off-chain proof, or classical signature fallback is used. ML-DSA-44 remains a separate benchmark, not an option in the 87 adapter.

## Run on Windows

Requires Node 26 and Python 3. On Windows x64:

```powershell
npm ci --ignore-scripts
npm test
```

The tests start a disposable Anvil Osaka node on loopback with chain ID 31337. They use temporary OpenSSL ML-DSA keys, not wallets or funds. The contracts refuse other chain IDs as an accidental-deployment guard, not proof of network identity. The test script uses a V8 flag to avoid a solc.js WASM tiering fault observed on Node 26.

## Measured locally

| Profile | ADD | SUB |
|---|---:|---:|
| ML-DSA-87, raw public key | 12,520,189 | 12,486,067 |
| ML-DSA-44, expanded key | 1,417,563 | 1,383,519 |

These are sample gas receipts for full transactions, including calldata and state updates. Key publication and deployment are separate. This is **not** a clean parameter-only comparison: the 44 reference publishes expanded key data, while the 87 path derives it on each verification. Both 87 samples fit beneath the 16,777,216 gas cap on the local chain. They do not establish a worst-case bound. The 87 tests reject tampering, the wrong key, 44 signatures and nonce replay.

See [design](docs/design.md) for wire encoding, trust assumptions, and upstream pins. Do not deploy this research code with funds.
