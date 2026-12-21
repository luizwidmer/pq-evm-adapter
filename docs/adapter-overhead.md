# Where the adapter spends gas

**The generic adapter is not the main bottleneck.** On the tested first signed
ADD, the direct verifier path accounts for around 99.6% of the raw ML-DSA-87
receipt. The gap is roughly 50,000 gas across profiles, including necessary
state writes, not 50,000 gas of removable framework glue.

| Profile | Full ADD | Direct profile tx | Receipt delta | After-intrinsic delta | Receipt delta share |
|---|---:|---:|---:|---:|---:|
| ML-DSA-44 expanded | 1,465,267 | 1,416,337 | 48,930 | 51,658 | 3.34% |
| [ML-DSA-44 packed key](mldsa44-osaka.md) | 1,461,772 | 1,412,806 | 48,966 | 51,658 | 3.35% |
| [ML-DSA-44 parallel](mldsa44-parallel.md) | 923,609 | 874,492 | 49,117 | 51,833 | 5.32% |
| ML-DSA-65 raw | 8,323,850 | 8,274,739 | 49,111 | 51,839 | 0.59% |
| ML-DSA-87 raw | 12,602,695 | 12,553,312 | 49,383 | 52,111 | 0.39% |
| ML-DSA-87 registered | 5,492,198 | 5,442,803 | 49,395 | 52,111 | 0.90% |
| SLH-DSA-SHA2-128s | 938,027 | 887,947 | 50,080 | 52,808 | 5.34% |

## Reproduce on stock Osaka

```powershell
$env:PQ_ADAPTER_COST = '1'
npm test
Remove-Item Env:PQ_ADAPTER_COST
```

Windows runs used Anvil 1.7.1 and the existing Solidity settings.
The current shared counter benchmarks the parallel profile for ML-DSA-44.
The expanded and row-packed results come from earlier runs.
For each profile the harness first executes a signed ADD into an empty
counter, then sends a distinct test transaction directly to the same
profile with the exact key, message and signature. It checks the verifier's
boolean with a read-only call and checks the counter and nonce after the
authorized transaction. The direct call is only a measurement, not an
authorization path or a substitute for the adapter.

The direct test transaction carries the already encoded signing message,
so its calldata is 256 bytes longer. Both receipts are above the
[EIP-7623 calldata floor](https://eips.ethereum.org/EIPS/eip-7623).
The after-intrinsic column subtracts 21,000 base gas and the regular
4/16 gas per zero/nonzero calldata byte from both receipts. It includes
the difference between calling the boundary directly and through the
adapter: call and code-hash checks, signing-message construction, nonce
and counter writes, and the event. It is not a function-attribution trace.

## What to optimize next

Keep the kernel's security checks and state semantics. Benchmark lower-level
SHAKE/Keccak-f, polynomial transforms and modular arithmetic **inside** the
same-parameter verifier first. Isolation benchmarks should tell us which to
rewrite; this comparison alone does not assign costs to individual routines.
Registration and batching already remove more repeated work than an
assembly rewrite of the outer adapter could plausibly save in this workload.
