# Registered ML-DSA-87 optimization loops

The best variant saved **985,456 gas per signed counter transaction** on
stock Osaka. The absolute saving was identical for all three fresh signing
keys, both for the first ADD and for an eight-ADD batch. This is an
experimental build of the registered verifier, not a change to the default.

| Registered factory build | First ADD | Eight-ADD batch | Gas saved vs stock per transaction | Runtime bytes |
|---|---:|---:|---:|---:|
| Stock | 5,494,351 | 5,686,577 | 0 | 21,735 |
| Four packed coefficients per load | 4,774,471 | 4,966,697 | 719,880 | 21,813 |
| Eight packed coefficients per load | 4,756,663 | 4,948,889 | 737,688 | 21,934 |
| Four coefficients, two matrix columns per accumulator update | 4,581,087 | 4,773,313 | 913,264 | 22,053 |
| Paired columns plus four packed key coefficients per load | **4,508,895** | **4,701,121** | **985,456** | **22,140** |

The table shows the same trial across all builds. Saving versus stock was
17.9% on the first ADD and 17.3% on the batch. The best build adds 405
runtime bytes and leaves 2,436 bytes of headroom under the 24,576-byte cap.
The batch is the second transaction after the first ADD; setup gas is not
included. The earlier 805,800-gas result used a different entry point,
the [standalone probe](mldsa-hotspots.md), not the factory and counter.

## What's different

Wider loads unpack more 24-bit matrix coefficients from each memory word.
Pairing adjacent columns goes further: add two products before writing back
to the accumulator, with one leftover column for ML-DSA-87. The existing
bound on the sum of the nonnegative products is unchanged. Finally, load
four packed transformed-key coefficients together during the subtraction
step instead of reloading an overlapping word per coefficient. The layout,
modular arithmetic, signed format, and opcode prices stay the same.

## Reproduce

From the repository root on Windows, with the dependencies installed:

```powershell
$env:PQ_OPTIMIZATION_LOOPS='1'
node --no-wasm-tier-up --no-wasm-lazy-compilation --test test/*.test.mjs
Remove-Item Env:PQ_OPTIMIZATION_LOOPS
```

The benchmark uses solc 0.8.30 (via IR, 10,000 runs) and Anvil 1.7.1 Osaka
on chain 31337. Eager Wasm compilation worked around an intermittent solc
runtime error on this Node installation. The test registers each synthetic
key with the stock factory, snapshots prestate and, for each variant, swaps
only the factory code on this disposable chain. It deploys fresh verifier
bindings at the same addresses with the correct code hashes, signs once per
action, and checks identical signed messages and transaction calldata.
The test verifies identical logs, counter and nonce values, and rejection
of altered actions, bad signatures, wrong signing keys and replays.

This validates registered ML-DSA-87 against the stock implementation on
these fixtures. It is not an audit, an enrollment or raw-path benchmark,
a test of the modified factory with other parameter sets, or a repricing
experiment. No defaults, vendored sources, or EVM rules were changed.
