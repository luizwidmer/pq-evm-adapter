---
title: Reprice existing EVM Boolean instructions
description: Evaluate a smaller fixed gas charge for AND, OR, XOR, and NOT without changing the instruction set.
status: Unsubmitted research draft
type: Standards Track candidate
category: Core
---

**Review packet:** [two-engine replay, compatibility checks and timing evidence](eip-bitwise-validation.md). Both engines ran exactly the same signed candidate calls. This closes the local functional gate, not the network activation gate.

## Abstract

Consider reducing the static gas price of `AND` (0x16), `OR` (0x17),
`XOR` (0x18) and `NOT` (0x19) from 3 to 2. Keep the full 256-bit operation
semantics. The rates are a specific benchmark proposal, not a claim that
client teams should activate them before the tests below are complete.

## Motivation

Post-quantum verification should remain implementable as ordinary EVM
bytecode. Ethereum should not need a protocol change each time a signature
family or its parameter sets change. Repricing an existing primitive, if
supported by resource measurements, helps independent cryptographic
implementations while preserving the instruction set, width and semantics.
It does not make validators maintain a new native signature implementation,
a separate word-size mode, or any additional opcode.

ML-DSA illustrates the difference between hot arithmetic in theory and hot
instructions in an actual verifier. The first adapter study modeled a cut
to modular arithmetic and found only 6,146 gas of headroom on a 1.46M-gas
expanded ML-DSA-44 call, and none on the sampled SLH-DSA path. The bitwise
workload is different and worth measuring, especially when SHAKE and
polynomial processing are implemented as Solidity rather than a protocol
precompile. SLH-DSA using the existing SHA-256 precompile is a control, not
an example expected to gain much. See the [first study](evm-repricing-study.md).

## Specification candidate

| Opcode | Current static gas | Candidate | Stack effect |
|---|---:|---:|---|
| AND | 3 | 2 | unchanged |
| OR | 3 | 2 | unchanged |
| XOR | 3 | 2 | unchanged |
| NOT | 3 | 2 | unchanged |

At the selected fork boundary, replace only those four table entries in the
[execution gas schedule](https://github.com/ethereum/execution-specs/blob/master/src/ethereum/forks/osaka/vm/gas.py).
Apply uniformly independent of contract, operand, compiler or usage.
No new instructions, widths, execution modes, precompiles, special crypto
subsidies, or state/memory/calldata repricing. Arithmetic `MOD` etc. are not
part of this proposal.

Hold `SHL`, `SHR`, `SAR` and `BYTE` at their existing prices. In
particular, the [historical gas-cost report](https://eips.ethereum.org/assets/eip-7904/gas-cost-estimator-report.pdf#page=7)
flagged shifts as more expensive than the nominal rate in its measurements.
That is not a finding about the newest clients, but it argues against
bundling them into this first candidate. The same report generally found
ordinary logical operations near nominal pricing, not clear spare capacity.
[EIP-7904's current proposal](https://eips.ethereum.org/EIPS/eip-7904)
does not independently establish headroom for these four cuts. Treat both
as reasons to remeasure rather than as support for immediate repricing.

## Rationale and alternatives

The 3-to-2 candidate is the smallest nonzero integer reduction; a zero-priced
operation is out of scope. Narrowing to only `AND` and `XOR` is a fallback
if the broader set is unsupported by evidence. A candidate must never charge
less merely because operands are small.

This is an alternative to growing an instruction family such as the
[draft 64-bit opcodes in EIP-8442](https://eips.ethereum.org/EIPS/eip-8442)
or mandating a signature implementation through
[draft EIP-8355](https://eips.ethereum.org/EIPS/eip-8355).
Those proposals may achieve different levels of acceleration. A gas-table
change does not try to match algorithm-specific native throughput; it
preserves existing bytecode and keeps verifier choice at application level.
The adapter's unchanged-EVM code work continues even if the proposal fails.

## Adapter evidence

| Profile | Full tx gas | AND | OR | XOR | NOT | Modeled gas saved | Share of receipt |
|---|---:|---:|---:|---:|---:|---:|---:|
| Expanded ML-DSA-44 | 1,463,726 | 26,013 | 17,088 | 22,662 | 2,596 | 68,359 | 4.67% |
| Registered ML-DSA-87 | 5,495,999 | 42,903 | 16,782 | 25,510 | 9,380 | 94,575 | 1.72% |
| SLH-DSA-SHA2-128s | 980,252 | 1,745 | 1,018 | 0 | 996 | 3,759 | 0.38% |

One equal-workload signed ADD per profile. For registered ML-DSA-87 the
three enrollment calls ran separately and are excluded. The prepared local
chain was cloned before submitting the same signed action to a trace-enabled
Anvil; the traced and ordinary receipts both used 5,495,999 gas. Same fixed-path
model with the previously rejected modular-arithmetic price candidates would
save 54,652 gas in that registered path, so the Boolean candidate has more
leverage in both measured ML-DSA implementations. It is still modest,
particularly for category 5. Raw ML-DSA-87 was not included in this earlier opcode census. In the later exact signed replay it saved 638,276 gas (5.06%) identically in Geth and REVM; see the review packet for the measured results and controls.

```powershell
$env:PQ_OPCODE_CENSUS='1'
$env:PQ_OPCODE_87='1'
node --no-wasm-tier-up --test --test-name-pattern='registered ML-DSA-87|hash-based SLH-DSA' test/adapter.test.mjs
Remove-Item Env:PQ_OPCODE_CENSUS,Env:PQ_OPCODE_87
```

Numbers are fixed-path estimates from local Anvil Osaka opcode traces,
not receipts under a modified gas schedule. Execution behavior, dynamic
charges, and calldata floors can limit real savings. The shortlist does
not change the price to publish a proof, and there is no estimate for the
native-only private proof benchmark. Scope this evidence to the tested
verifier and application versions.

## Requirements before submission

- Application evidence: expand the existing two-engine replays to additional circuits and workloads. Continue to run old and candidate tables on the same fixtures
  for raw and registered ML-DSA-87, expanded ML-DSA-44, SLH-DSA and at
  least one independent software cryptography implementation. Report
  receipts, call completion and state equality; trace counts alone are
  not enough.
- Client evidence: with EEST fixtures and Benchmarkoor or an equivalent
  cross-client harness, measure operation-level and whole-block results
  on worst-performing supported clients and representative validator
  hardware. Include Boolean-only and mixed workloads and keep the same
  gas throughput target as the gas-schedule study. A 3-to-2 cut permits
  50% more such instructions per equal gas budget; at the same per-op
  cost, an isolated 100M gas/s current result would become about 67M
  gas/s. Require at least 150M gas/s at current prices for these isolated
  loops to retain 100M gas/s after the cut, plus headroom and mixed-block
  measurements. Do not infer safety from a mean or from one client.
- Prover evidence: test proving cycles, memory and high-percentile block
  proof generation under the same gas envelopes. Cheap CPU operations
  need not be cheap in every zkEVM.
- Compatibility: add fork-boundary tests for all four return values over
  full-width operands, exact gas deltas, and gas-sensitive behavior in
  real bytecode, including GAS, out-of-gas edges and EIP-150 forwarding.
  Arithmetic and opcode semantics are unchanged, but gas-visible code
  can behave differently. Do not activate a cut without this evidence.

## Security and decision

A lower charge expands how much work fits in a block. If client or prover
benchmarks do not support the rate, retain 3 gas; if only a subset qualifies,
narrow the proposal. No EIP number assigned and no external submission.
