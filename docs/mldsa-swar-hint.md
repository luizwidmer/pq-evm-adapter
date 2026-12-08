# Four-lane registered ML-DSA hint packing

This opt-in experiment replaces only the hint encoder after the existing scalar
inverse NTT. It does not change the default verifier, vendor files, wire format,
registered key data, or EVM rules.

Each EVM word carries four canonical residues in 64-bit lanes. Writing
`r = hi * 2^19 + low` and using `523776 = 2^19 - 512` leaves at most one
quotient correction. Guard bits then give the exact rounding and hint direction.
The temporary fields remain below 2^21, leaving ample separation between lanes.
The low nibble of each output byte still comes from the earlier coefficient.

## Stock Osaka receipts

| Workload | Previous fused width 8 | Four-lane hint, width 8 | Saved |
| --- | ---: | ---: | ---: |
| One signed ADD | 4,098,801 | 3,969,067 | 129,734 |
| One signed batch of 8 ADDs | 4,293,191 | 4,162,811 | 130,380 |

Across three fresh keys, width 8 saved 129,462–130,380 gas for the same
signed transactions. The runtime is 24,116 bytes (460 bytes below EIP-170).
Width 4 uses 23,455 bytes and still saved 110,518–111,436 gas against the
previous width-8 implementation. Receipts exclude key registration.
They are not mainnet fee quotes or hidden-spend proof costs.

## Reproduce

```sh
node research/mldsa-swar-hint-model.mjs
PQ_OPTIMIZATION_LOOPS=1 PQ_SWAR_HINT=1 \
  node --no-liftoff --test --test-isolation=none test/adapter.test.mjs test/envelope.test.mjs
```

Use solc 0.8.30; `PQ_SOLC_BIN` can point to a native binary if the Windows
WASM build is unstable. The arithmetic model checks every canonical residue
under both hint values and 160,000 mixed boundary words. The transaction test
uses identical serialized transactions, registered state and addresses in
Anvil snapshots. It compares receipts, state, events and failure cases. It
also deploys both candidate runtimes normally and checks ML-DSA-65 compatibility.
