# ML-DSA-87 verifier hotspots

This research compares the pinned SKALE implementation with two alternative
builds on **stock Anvil Osaka**. It changes neither the authorization kernel
nor the deployed profile defaults. The build recipes modify an in-memory
copy of the MIT-licensed verifier; the vendored source remains untouched.

## What the measurements say

For the 64-byte sample, the **matrix stage was the largest** on both paths.
Raw streams and samples the public-key matrix with SHAKE128 while
accumulating products. Registered reads a precomputed matrix and multiplies
it by the signature vector. Their matrix stages therefore do different work.

| Instrumented stage (64-byte message) | Raw gas | Registered gas |
|---|---:|---:|
| Decode + forward NTT | 894,765 | 905,802 |
| Message SHAKE | 1,556,542 | 84,166 |
| Sample challenge + NTT | 136,921 | 118,172 |
| Stream matrix / multiply cached matrix | 6,627,619 | 1,882,026 |
| Subtract product + key NTT when needed | 1,098,482 | 261,984 |
| Inverse NTT + pack hints | 1,243,686 | 1,243,686 |
| Final SHAKE + compare | 664,370 | 664,370 |

| Path | Message | Stock gas | Fused iota gas | Packed matrix gas | Packed matrix saved |
|---|---:|---:|---:|---:|---:|
| raw | 0 B | 12,366,101 | 12,358,601 | 12,366,101 | 0 |
| registered | 0 B | 5,294,730 | 5,293,980 | 4,488,930 | 805,800 |
| raw | 64 B | 12,364,605 | 12,357,105 | 12,364,605 | 0 |
| registered | 64 B | 5,296,877 | 5,296,127 | 4,491,077 | 805,800 |
| raw | 320 B | 12,519,114 | 12,511,464 | 12,519,114 | 0 |
| registered | 320 B | 5,450,864 | 5,449,964 | 4,645,064 | 805,800 |

The registered matrix candidate saved **805,800 gas** in all three measured
cases (**14.8–15.2%**). Raw gas was unchanged by this candidate. The fused
Keccak change saved **7,500–7,650 gas** raw and **750–900 gas** registered.
The standalone probe runtimes measured **15,839 B** stock,
**15,832 B** fused-iota, and **15,920 B** with
the packed matrix. These sizes are for the probes, not full factory deployment.
Next, isolate the raw SHAKE128 sampling and accumulation loop if optimizing
the no-enrollment route. The packed candidate is a research build, not the default.

## Reproduce

```powershell
$env:PQ_MLDSA_HOTSPOTS = '1'
npm test
Remove-Item Env:PQ_MLDSA_HOTSPOTS
```

The optional test runs baseline and both candidates with identical calldata,
three independently generated OpenSSL ML-DSA-87 keys, and messages of 0, 64,
and 320 bytes. The registered route shares a single stock factory and cache
for each key across candidates. All variants accept valid signatures and reject
altered messages, corrupted signatures and truncated signatures. Nine
SHAKE256 cases with 64-byte outputs also match the independent Node/OpenSSL hash,
including lengths on either side of its 136-byte rate boundary
([FIPS 202](https://csrc.nist.gov/pubs/fips/202/final)).

- **Fused iota:** apply the round constant when writing lane zero, rather
  than writing the lane and then loading and storing it again. The order and
  constants of all 24 Keccak-f rounds stay the same.
- **Four coefficients per load:** the registered path reads four 24-bit
  coefficients from one packed word and runs the same four multiply-adds.
  Each polynomial has 256 coefficients, so there is no tail to handle.
  No key registration format, parameters, or proof rules change.

The stage profiler is separately instrumented and returns its checkpoint
measurements via a deliberate test-only revert after verification.
Those checkpoint deltas locate work but include small instrumentation and
compiler effects; they are not additive transaction receipts. Gas savings
are separately measured as transaction receipts of **uninstrumented** builds
with identical calldata. These are direct verifier probes, not full adapter
calls or measured enrollment savings, and do not establish worst-case bounds.
