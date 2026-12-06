# Keep the EVM boundary small

**Design decision:** this framework targets the EVM as shipped. Do not require a hard fork, a new opcode, a native post-quantum verifier, or a discount on existing opcodes. The project's concern is the extra consensus-critical native surface, not the choice of ML-DSA itself.

| Layer | Owns | Does not own |
|---|---|---|
| Ethereum | Execution, gas and settlement under the active fork | Choosing a signature profile for the guest service |
| Framework | Signed message format, nonce, expiry, immutable verifier/key bindings | Native verification, upgrade authority, key recovery, or a service-wide gas target |
| Verifier profile | Deterministic signature checks using existing EVM instructions | A weaker fallback profile or mutable verifier routing |
| Service | State transitions, atomic batches, and its budget | Repricing network work or changing consensus |

Keeping this dependency at the contract layer makes failures easier to isolate and compare, but does not make the verifier audited or Ethereum post-quantum. A deployment must select the expected code, not simply accept a label reported by an arbitrary contract. Code hashes pin bytecode, not mutable external dependencies; reviewed non-upgradeable modules and their dependencies are part of the trust boundary.

## Registered ML-DSA-87

The profile pins the exact SKALE factory bytecode. It reads a raw public key from the already-pinned key blob and resolves its precomputed data by that key's hash. The benchmark uses the factory's split registration path, where the EVM computes all parts from the raw key. Anyone can pay to register identical data; no submitter gets to choose the precomputed bytes. The upstream factory can also store externally computed matrix parts, but only against commitments it computed on-chain. This framework's registered profile does not accept a cache as a call argument and does not fall back to the raw path during incomplete registration.

The release gate for any future candidate is equivalence with an independent signer, rejection of malformed or mismatched inputs without changing service state, deterministic execution on multiple clients, and worst-case resource measurement. The current benchmark uses one local client and ephemeral keys only. No mainnet deployment, chain change, or standards submission was made.

## Measured on local Anvil

| Workload | Raw ML-DSA-87 | Registered ML-DSA-87 |
|---|---:|---:|
| Single signed ADD | 12,595,921 gas | 5,495,577 gas |
| Eight-action signed batch | 12,785,797 gas | 5,688,187 gas |

The measured one-time public-key registration took 22,128,966 gas over three transactions (4,117,964 for T, 9,003,169 for A0 and 9,007,833 for A1). That is about four recurring signed calls to break even for this sample, excluding shared factory deployment, raw-key publication common to both paths, and fee-rate differences. Registration is not beneficial for every service. This is a gas measurement, not a worst-case bound or a cross-client audit.
