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

## Fresh ML-DSA-87 deployments and break-even

The separate lifecycle test deploys the packed factory normally, checks the
deployed runtime, pins its code hash in the registered profile, and enrolls
three fresh ML-DSA-87 keys. It never replaces runtime code. The raw and
registered counters use the same public-key blob and match in state and
events. Signatures are generated separately because each signs its own
counter's address. Incomplete enrollment and a changed action are rejected.

| Setup transaction on Osaka | Gas used |
| --- | ---: |
| Registered factory (shared) | 5,244,074 |
| Registered profile (shared) | 313,931 |
| Raw profile (shared) | 3,225,832 |
| Public-key blob (same on both paths) | 613,735–613,867 |
| Counter deployment (raw / registered) | 583,827 / 583,675 |
| Enrollment, three transactions per key (T / A0 / A1) | ~4.12M / ~9.01M / ~9.01M |
| Total enrollment per key | 22,131,885–22,133,046 |

| Workload | Raw gas (first call) | Registered gas (first call) | Raw gas (calls 2–5) | Registered gas (calls 2–5) |
| --- | ---: | ---: | ---: | ---: |
| One ADD per signature | 12.596M–12.601M | 3.723M–3.725M | 12.562M–12.570M | 3.688M–3.693M |
| Eight ADDs per signature | 12.826M–12.829M | 3.950M–3.952M | 12.789M–12.794M | 3.914M–3.917M |

**The third signed transaction broke even in all six comparisons**, whether
the shared factory and profiles already existed or each path paid its own
full setup. Including setup, the registered path cost 6.71M–6.72M more gas
after two transactions and saved 2.16M–2.17M by the third. Each comparison
totals mined receipts for five consecutive transactions at the same batch
size, rather than multiplying the first receipt. Break-even counts signatures,
not individual ADDs. It applies to the raw stored-key counter on this Osaka
configuration, not the hash-witness profile, other forks, or mainnet fees.

## Forward NTT on Osaka

The final pair of forward NTT layers has one butterfly per block. The
`forward-ntt` variant processes each block with fixed offsets and advances
through the same twiddles at indices `64+b`, `128+2b` and `129+2b`.
It combines the packed inverse with bulk clearing of the sampler workspace
and the fused Keccak iota step. The registered factory runtime is **24,311
bytes**, leaving 265 bytes under the code size limit.

| Matched signed transaction | Packed inverse gas | Forward NTT build gas | Saved |
| --- | ---: | ---: | ---: |
| One ADD | 3,722,407 | 3,653,664 | 68,743 |
| Eight ADDs | 3,916,010 | 3,847,042 | 68,968 |

The savings repeated with three fresh keys on stock Anvil Osaka. The replay
held signed bytes, events and final state fixed. A separate deployment
measured 5,266,331 gas for the shared factory. The third transaction broke
even against the original raw profile in all six fresh comparisons. The
ML-DSA-44 and -65 registration checks and the independent ML-DSA-65 and
-87 corpus passed.

The same build works with raw keys. Direct ML-DSA-87 verification saved
about 699,000 gas against the original raw probe for messages of 0, 64 and
320 bytes. Set `PQ_PACKED_INVERSE=1` for this variant in `npm run demo`,
`npm run demo:escrow` and `npm run demo:vault`.

## Reproduce

```sh
PQ_OPTIMIZATION_LOOPS=1 PQ_SWAR_HINT=1 PQ_FROZEN_SWAR=verify PQ_PACKED_INVERSE=1 \
  node --no-liftoff --test --test-name-pattern='registered ML-DSA-87 optimization sweep' test/adapter.test.mjs
PQ_POST_CORPUS=1 PQ_PACKED_INVERSE=1 \
  node --no-liftoff --test --test-name-pattern='published ML-DSA hint boundary' test/adapter.test.mjs
PQ_PACKED_LIFECYCLE=1 \
  node --no-liftoff --test --test-name-pattern='packed inverse ML-DSA-87 lifecycle' test/adapter.test.mjs
PQ_PACKED_INVERSE=1 PQ_PACKED_LIFECYCLE=1 PQ_MLDSA_HOTSPOTS=1 \
  node --no-liftoff --test --test-name-pattern='packed inverse ML-DSA-87 lifecycle|ML-DSA-87 stages' test/adapter.test.mjs
```

Node 26+, solc 0.8.30, and Anvil 1.7.1. On Windows, `PQ_SOLC_BIN`
can point to native solc 0.8.30 if the WASM runtime is unstable. The second
command fetches the two pinned, blob-checked Wycheproof files.
