# Fused row verification for registered ML-DSA-87

**4.24M gas for a full signed ADD on stock Osaka**, 267,065 below the prior
packed build (5.9%), and 1,252,521 below stock (22.8%). The measured absolute
savings were identical across three fresh keys, for both workloads.

| Registered factory build | First ADD | Eight-ADD batch | Gas saved vs prior packed build | Runtime bytes |
|---|---:|---:|---:|---:|
| Stock | 5,494,935 | 5,688,454 | -985,456 | 21,735 |
| Prior packed build | 4,509,479 | 4,702,998 | 0 | 22,140 |
| Fused, 2 coefficients per load | 4,302,318 | 4,495,837 | 207,161 | 22,623 |
| Fused, 4 coefficients per load | 4,261,358 | 4,454,877 | 248,121 | 22,955 |
| Fused, 8 coefficients per load | **4,242,414** | **4,435,933** | **267,065** | 23,631 |

These are paired receipts from one trial; the second transaction is the
eight-action batch. Setup is excluded. The fastest batch comes to
**~554,500 gas per action** with one signer and one signature, not eight
independent verifications. The 4-coefficient version costs another 18,944
gas but saves 676 bytes of runtime, leaving 1,621 bytes of headroom versus
945 bytes in the 8-coefficient build.

## What changed

For each coefficient in a registered ML-DSA-87 row, accumulate the same
seven products, subtract the same challenge times transformed public-key
coefficient and reduce mod q before storing the result once. The inverse NTT
gets the same reduced coefficients as before. The unreduced sum retains the
original bound; the representation, registration format, signature format
and EVM gas schedule are unchanged. Other parameter sets retain the prior
packed implementation in the generated build. Only registered ML-DSA-87
was tested through the new fused path.

## Reproduce

On Windows, run the default tests and the opt-in differential benchmark
separately (solc 0.8.30 via IR, 10,000 runs; Anvil 1.7.1 Osaka, chain 31337):

```powershell
npm test
$env:PQ_OPTIMIZATION_LOOPS='1'
$env:PQ_FUSED_MATRIX='1'
node --no-wasm-tier-up --no-wasm-lazy-compilation --test --test-isolation=none --test-name-pattern="optimization sweep" test/adapter.test.mjs
Remove-Item Env:PQ_OPTIMIZATION_LOOPS,Env:PQ_FUSED_MATRIX
```

The test uses the same signed bytes, key cache, contract addresses, and
prestate for each variant. It compares counter/nonce values and exact logs
and checks that changed actions, corrupt/truncated signatures, wrong keys
and replays are rejected. The synthetic cloned state is local only.
The profile remains opt-in research, not an audited or default verifier.
