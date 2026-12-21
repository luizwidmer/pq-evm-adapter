# Framework and benchmark method

The framework is a research bench, not a proposed chain standard. It separates an immutable authorization kernel, a verifier module, and service-owned state transition rules. `CounterService` is one example; it runs the same workload with any of the tested ML-DSA profiles.

## Boundaries

- **Kernel** binds protocol domain, chain, contract, verifier profile, instance salt, nonce, expiry and exact action bytes in a single ABI-encoded signing message. Every instance selects one verifier and key at deployment and pins their code hashes. There is no negotiation, mutable registry, or fallback to another profile.
- **Verifier** supplies a profile ID, expected key-blob length, and a read-only signature check. Select a reviewed, non-upgradeable implementation. A code hash alone cannot establish whether arbitrary module behavior is trustworthy or whether a supplied key is the intended one. The shared benchmark uses [parallel ML-DSA-44](mldsa44-parallel.md) and SKALE ML-DSA-65 and ML-DSA-87 with raw keys. The original Fireblocks verifier and the row-packed profile remain available for comparison.
- **Service** defines its actions, state, and gas budget. The kernel does not impose a gas-price target or verification gas allowance. Chain transaction limits still apply. A relayer may submit a signed action but cannot alter it. There is no custody, real funds, or public network deployment.

## Atomic batching

The counter encodes a batch as concatenated 64-byte ABI pairs: one opcode word and one operand word per instruction. Both a single instruction and a batch use the same entry point. The signature covers the entire ordered payload. One nonce is consumed per accepted batch; an invalid instruction rejects the whole batch and leaves state unchanged. The counter writes its final state once. This amortizes one signer's signature; it does not combine signatures from different users.

Run `npm test` on Windows. The benchmark takes an Anvil snapshot, measures eight operations in a single signed transaction, then rolls back and measures eight independently signed transactions from the same starting state. Verify the same final service value and record full-transaction gas. Counts include calldata and state changes but exclude registration/deployment. These are workload samples, not worst-case bounds.

## Windows / Anvil results

| Profile | Eight signed transactions | One signed batch | Reduction |
|---|---:|---:|---:|
| ML-DSA-44 / expanded | 11,443,329 gas | 1,559,328 gas | 86.4% |
| ML-DSA-44 / packed key | 11,418,607 gas | 1,554,714 gas | 86.4% |
| ML-DSA-44 / parallel | 7,123,206 gas | 951,023 gas | 86.6% |
| ML-DSA-65 / raw | 66,307,765 gas | 8,514,300 gas | 87.2% |
| ML-DSA-87 / raw | 100,539,231 gas | 12,791,033 gas | 87.3% |

The raw ML-DSA-65 test accepted OpenSSL-generated [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) signatures on stock Osaka. A single signed ADD used 8,322,209 gas and SUB used 8,288,691. It rejects other parameter sets, a different ML-DSA-65 key, changed actions and replay.

ML-DSA-87 averaged about 1.60M gas per operation in the eight-operation batch, versus 12.57M per separately signed operation. This does not reduce the cost of an isolated action or provide multisigner aggregation.

## Standard-setting criteria

Choose defaults only after comparing false-accept behavior, security target, full gas at relevant message and batch sizes, key setup and rotation, bytecode size, and independent implementation evidence. The [registered ML-DSA-87 candidate](evm-boundary.md) reports enrollment separately from recurring verification. Next measure cross-client equivalence and worst-case workload behavior. No profile has been selected as a framework-wide standard.
