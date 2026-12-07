# Research draft: reprice existing modular arithmetic

Status: local research note, not a submitted EIP. No change to the adapter's
default settings, no Ethereum client patch, and no live deployment.

See the [follow-up Boolean opcode EIP draft](eip-bitwise-repricing.md) for per-opcode counts, including a successful registered ML-DSA-87 trace.

## Motivation

**Post-quantum cryptography should run as ordinary EVM bytecode without
changing the structure of the native EVM.** Making general-purpose operations
cheaper when benchmarks justify it preserves the instruction set, operation
semantics and client architecture. It also benefits contracts independently
of which cryptographic scheme they use. This rules out an ML-DSA precompile
as the proposal itself, although [EIP-8355](https://eips.ethereum.org/EIPS/eip-8355)
is a useful performance comparator. Repricing is still a consensus gas-rule
change: the gas observable by contracts is not unchanged.

## Narrow experiment

Use Osaka as the local baseline. Model only the following flat costs:

| Operation | Osaka | Candidate | Static saving per occurrence |
|---|---:|---:|---:|
| DIV, SDIV, MOD, SMOD | 5 | 4 | 1 |
| ADDMOD, MULMOD | 8 | 6 | 2 |

No new opcodes, precompiles, instruction semantics, crypto-specific discounts,
state charges, memory expansion changes or calldata discounts. These values
are **benchmark candidates**, not recommended network prices. The existing
[EIP-7904](https://eips.ethereum.org/EIPS/eip-7904#specification) is informational:
it applies no repricing and explicitly leaves cuts out of scope. Its
worst-client modeled prices at a 100M gas/s target are 2–3 for the four
division/remainder operations, 3 for ADDMOD and 4 for MULMOD. That provides
a starting hypothesis, not a safety result for a lower schedule.

Do not start with a blanket cut to bitwise instructions or memory accesses.
All contracts use these heavily, and EIP-7904 does not establish a price for
the exact bitwise/memory profile here. Leave SHA-256 and native KECCAK256
unchanged. They do not perform the same byte interface as SHAKE, so cutting
the KECCAK256 opcode's price does not make a software Keccak permutation
cheaper. [EIP-7667](https://eips.ethereum.org/EIPS/eip-7667) argues the opposite
direction for hashes when considering zkEVM prover cost; it is not active.

## What the adapter data says

Two first-action Osaka test transactions were traced with Anvil 1.7.1 and
the repository-pinned Solidity build. Models use the gas receipts and counts,
not the sum of trace `gasCost` values (which can double-count nested calls).

| Profile | Full receipt | DIV/SDIV/MOD/SMOD | ADDMOD/MULMOD | Modeled arithmetic reduction | Receipt share |
|---|---:|---:|---:|---:|---:|
| SLH-DSA-SHA2-128s | 1,003,610 | 0 | 0 | 0 | 0.00% |
| ML-DSA-44 expanded | 1,464,867 | 1,026 | 2,560 | 6,146 gas | 0.42% |

**Do not advance this arithmetic repricing as an adapter optimization.**
SLH-DSA makes repeated calls into the existing SHA-256 precompile; the trace
recorded 2,132 STATICCALL instructions and no arithmetic of the candidate types.
Expanded ML-DSA-44 uses far more bitwise instructions (106,700 in this trace),
but their relative CPU/proving cost across clients is not established here.
A one-gas cut to that group would model about 7.3% in that sample, not a
validated price or a safe protocol proposal. The first full instruction trace
of registered ML-DSA-87 timed out; no savings claim is made for it.

```powershell
$env:PQ_OPCODE_CENSUS='1'
node --no-wasm-tier-up --test --test-name-pattern='hash-based SLH-DSA' test/adapter.test.mjs
Remove-Item Env:PQ_OPCODE_CENSUS
```

### Calldata reads versus bytes

`CALLDATALOAD`, `CALLDATASIZE` and `CALLDATACOPY` are execution charges.
They are distinct from gas for publishing transaction bytes. The
[Osaka calldata instructions](https://github.com/ethereum/execution-specs/blob/master/src/ethereum/forks/osaka/vm/instructions/environment.py)
charge for copy length and memory growth separately. Cutting a read charge
cannot lower the byte floor. The traces saw 542 combined calldata read/copy
instructions for SLH-DSA and 91 for expanded ML-DSA-44. Even one gas off each
instruction's base charge would model at most 542 and 91 gas, respectively.
This does not model changing the per-word copy price. For the application
action stream, reducing
those bytes first is practical: [canonical packing](calldata-packing.md)
cut a representative eight-action receipt from 1.59M to 1.43M gas and
the full calldata from 3,140 to 2,660 bytes, without touching Ethereum.
It does not shrink the proof or the signature.

A transaction-level saving cannot exceed the static census model. The EVM
trace runs today’s behavior; a true repricing requires replay under modified
pricing, because gas-dependent calls and paths can change. The computed
difference is an upper bound for a receipt **if the path stays identical**
and the calldata floor can bind. It is not a production prediction.

The native private proof benchmark has no EVM verifier yet, so it cannot
support an opcode-discount claim. Lowering compute costs cannot lower the
transaction’s calldata floor. The measured 8-update proof is 295,696 bytes
at FRI rate 3 and the 16-update proof is 342,880 bytes at rate 2. Under
[EIP-7976](https://eips.ethereum.org/EIPS/eip-7976)'s 64-gas-per-byte floor, they
would require about **18.95M** and **21.97M** gas for the proof bytes plus
base transaction cost alone, before authorization, other inputs or verifier
execution. Neither fits a single transaction at the
[EIP-7825](https://eips.ethereum.org/EIPS/eip-7825) cap of 16,777,216. That is
conditional on the 64-calldata schedule and the cap, not a current Anvil
receipt. The [Dec 1 Ethereum Foundation update](https://blog.ethereum.org/en/2026/12/01/glamsterdam-hoodi-reschedule)
lists the upcoming Hoodi fork and leaves mainnet timing TBD.

## Proposal gate

1. Compare unchanged and candidate gas schedules on representative contract
   mixes and compute-heavy workloads across Geth, Besu, Nethermind, Reth,
   Erigon and ethrex. Measure whole-block execution time on typical validator
   hardware, not only mean per-op time on one machine. Use worst-client
   margins, repeat runs, and also measure zkEVM proving time and memory.
2. Replay live-chain samples offline and run consensus fixtures at the old
   and new schedules. Check zero divisors, max-width operands, identical
   arithmetic results, and gas-sensitive behavior: out-of-gas boundaries,
   GAS/gasleft(), call forwarding under EIP-150, and tightly budgeted
   subcalls. Never claim bytecode compatibility implies identical gas-visible
   execution.
3. Publish candidate prices only if application receipts show a useful saving
   across real workloads and no common client or prover is pushed beyond
   its block budget. Scope a future change to compute only. If the adapter
   benefit is negligible, don't propose it on the adapter's behalf; improve
   contract/circuit implementations instead. Address proof data size and
   verification as a separate layer.
