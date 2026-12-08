# Packed inverse NTT on stock Osaka

The experimental width-four registered verifier compresses each scalar row
in place during the first two inverse NTT layers, then works on four
coefficients per EVM word. It keeps the existing twiddle table and registered
key cache. Later layers use the [vendored Fireblocks lane-local Barrett
reduction](../vendor/fireblocks/src/InvNtt.sol) in a compact radix-four
schedule. The fused entry leaves each lane below 2q. Products in all remaining
layers and the final scale stay below 128q² before Barrett. The final pass
returns canonical residues, which go straight to the packed hints for ML-DSA-65
and -87. ML-DSA-44 expands the packed row backward for its existing 6-bit
hint encoder. The vendor sources and default verifier are unchanged.

## Identical registered ML-DSA-87 transactions

| Frozen workload | Width four, before | Width eight, before | Width four + packed inverse | Saved vs fastest prior |
| --- | ---: | ---: | ---: | ---: |
| One signed ADD | 3,986,421 | 3,967,477 | 3,722,407 | 245,070 |
| One signature, eight ADDs | 4,180,024 | 4,161,080 | 3,916,010 | 245,070 |

Candidate runtime: **24,208 bytes**, 368 bytes under the EIP-170 cap. These
are receipts on unmodified Anvil 1.7.1 Osaka using the frozen replay and local
runtime substitution to hold registered state and transaction bytes identical.
They exclude registration and are not fees or shielded-spend proof costs.
A separate normal deployment verified ML-DSA-44 and -65 and rejected changed
messages; the pinned independent corpus matched stock on 7 valid -65 and 8
valid -87 signatures (including Wycheproof 240) and 15 changed messages.
The full 16-test suite passed, and the 245,070-gas saving repeated across
three fresh keys for both workloads.

## Reproduce

```sh
PQ_OPTIMIZATION_LOOPS=1 PQ_SWAR_HINT=1 PQ_FROZEN_SWAR=verify PQ_PACKED_INVERSE=1 \
  node --no-liftoff --test --test-name-pattern='registered ML-DSA-87 optimization sweep' test/adapter.test.mjs
PQ_POST_CORPUS=1 PQ_PACKED_INVERSE=1 \
  node --no-liftoff --test --test-name-pattern='published ML-DSA hint boundary' test/adapter.test.mjs
```

Node 26+, solc 0.8.30, and Anvil 1.7.1. On Windows, `PQ_SOLC_BIN`
can point to native solc 0.8.30 if the WASM runtime is unstable. The second
command fetches the two pinned, blob-checked Wycheproof files.
