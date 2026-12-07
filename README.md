# PQ EVM Adapter

Research framework for comparing post-quantum verifier profiles directly in the EVM. A common authorization kernel runs the same state-machine workload with expanded ML-DSA-44, raw ML-DSA-65, raw or registered ML-DSA-87, or hash-based SLH-DSA-SHA2-128s. Each deployment pins its chosen verifier and key, with no fallback. The framework has no global gas budget or chosen signature standard.

See [framework and benchmarks](docs/framework.md) and [the unchanged-EVM design and registration benchmark](docs/evm-boundary.md). See the [cross-family benchmark](docs/primitive-comparison.md) for the SLH-DSA comparison. The original standalone adapters remain as references; their earlier gas measurements are listed below.

A separate [key-establishment prototype](docs/key-establishment.md) uses the EVM to authenticate public ML-KEM key commitments; the actual exchange stays off-chain.

Run the [deep-vault workload](docs/deep-vault-demo.md) with `npm run demo:vault`: make one deposit and authorize three partial withdrawals with the same PQ key.

Run the [deposit-and-claim demo](docs/escrow-demo.md) with `npm run demo:escrow`: X deposits 1.25 test ETH, and Z claims the exact amount with post-quantum authorization.

Run the [end-to-end adapter demo](docs/adapter-demo.md) with `npm run demo`: publish a signed key commitment on a stock EVM, encrypt off-chain, then rotate and revoke the key.

A [curve-free proof prototype](docs/proof-transitions.md) checks a public Merkle state transition independently of the signing profile.

See [canonical calldata packing](docs/calldata-packing.md) and the [EVM repricing study](docs/evm-repricing-study.md) for the no-new-opcode path.

## Run on Windows

Requires Node 26 and Python 3. On Windows x64:

```powershell
npm ci --ignore-scripts
npm test
```

The tests start a disposable Anvil Osaka node on loopback with chain ID 31337. They use temporary OpenSSL ML-DSA, SLH-DSA and ML-KEM keys, not wallets or funds. The contracts refuse other chain IDs as an accidental-deployment guard, not proof of network identity. The test script uses a V8 flag to avoid a solc.js WASM tiering fault observed on Node 26.

## Measured locally

| Profile | ADD | SUB |
|---|---:|---:|
| ML-DSA-87, raw public key | 12,520,189 | 12,486,067 |
| ML-DSA-44, expanded key | 1,417,563 | 1,383,519 |

These are sample gas receipts for full transactions, including calldata and state updates. Key publication and deployment are separate. This is **not** a clean parameter-only comparison: the 44 reference publishes expanded key data, while the 87 path derives it on each verification. Both 87 samples fit beneath the 16,777,216 gas cap on the local chain. They do not establish a worst-case bound. The 87 tests reject tampering, the wrong key, 44 signatures and nonce replay.

See [design](docs/design.md) for wire encoding, trust assumptions, and upstream pins. Do not deploy this research code with funds.

## License

The original project code and documentation are available under the [MIT License](LICENSE).
Third-party material, including code in `vendor/`, retains its own licenses and notices.
