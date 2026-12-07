# Registered ML-DSA post-transform optimization

This opt-in experiment targets the hint packer and inverse transform in the existing fused registered verifier. It uses ordinary EVM instructions and leaves the default verifier, vendor sources, signing domains, and cache formats unchanged. No new opcode or precompile is required.

- **Hint packer:** emit two corrected coefficients per byte and accumulate 32 bytes before writing a word. The first coefficient occupies the low nibble, matching the stock encoding.
- **Inverse transform:** defer modular reduction for the two unscaled pure sums in each of the first three merged layers. Twiddle products remain canonical. The unreduced sums are below 256q; the final scaled layer still reduces every output.

## Local Osaka receipts

The sweep replaces the factory runtime in fresh Anvil snapshots and replays identical signed calldata against the same registered state. A sample from the width-8 sweep:

| Workload | Fused width 8 | Post-transform width 8 | Saved |
|---|---:|---:|---:|
| One signed ADD | 4,242,653 | 4,099,520 | 143,133 |
| One signed batch of 8 ADDs | 4,434,666 | 4,291,511 | 143,155 |

Across three fresh keys the integrated sweep saved 142,629 to 143,514 gas per transaction (~3.4%). The two changes were measured separately as well. Runtime code is 23,807 bytes at width 8 (769 bytes below the EIP-170 limit); width 4 uses 23,146 bytes and trades some gas for 1,430 bytes of headroom. These numbers exclude key registration. They are local execution receipts, not a Mainnet fee quote or a deployment audit.

## Reproduce

Run on Anvil with the repository compiler settings (solc 0.8.30 via IR, 10,000 optimizer runs). The corpus check additionally downloads pinned public [C2SP Wycheproof vectors](https://github.com/C2SP/wycheproof/tree/c0cfeee0654850a5f407628a00381e6e685227cd/testvectors_v1) and checks their Git blob hashes before parsing.

```sh
PQ_OPTIMIZATION_LOOPS=1 PQ_POST_TRANSFORM=1 PQ_POST_CORPUS=1 \
  node --no-liftoff \
  --test --test-isolation=none test/adapter.test.mjs test/envelope.test.mjs
```

The sweep compares event logs, storage, accepted signatures and negative controls on three fresh ML-DSA-87 keys. The independent corpus checks 14 valid ML-DSA-65/-87 vectors and 14 changed-message controls on each of the stock and combined runtimes (56 verification calls). This is targeted regression coverage, not a claim of full conformance.
