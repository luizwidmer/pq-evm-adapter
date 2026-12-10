# Boolean repricing: two-engine validation packet

Status: **validated locally; not submitted, not ready for activation**. This
packet supports the [unsubmitted Boolean repricing draft](eip-bitwise-repricing.md).
It asks for controlled client review of a 3-to-2 change to existing `AND`,
`OR`, `XOR` and `NOT` charges. No new opcode, word size, precompile or
algorithm is introduced. No production-client code or live chain was changed.

## Exact signed replays

We exported the public prestate and signed calldata of four **disposable
chain 31337** test transactions from [Anvil 1.7.1](https://github.com/foundry-rs/foundry/releases/tag/v1.7.1).
They were single first-counter ADDs, not key enrollment or full batch
flows. Each exact fixture ran under stock and the local 3-to-2 candidate in
**Geth 1.17.10** and **REVM 34.0.0**, using Osaka. Baseline gas matched the
Anvil receipt. Both patched engines agreed on the candidate gas, service
nonce, counter value and application event. No costs are extrapolated from
the earlier opcode census.

| Verifier profile | Stock gas in both engines | Candidate gas in both | Saved | Saving |
|---|---:|---:|---:|---:|
| Raw ML-DSA-87 | 12,603,825 | 11,965,549 | 638,276 | 5.06% |
| Registered ML-DSA-87 | 5,496,317 | 5,401,724 | 94,593 | 1.72% |
| Expanded ML-DSA-44 | 1,465,055 | 1,396,663 | 68,392 | 4.67% |
| SLH-DSA-SHA2-128s | 970,838 | 967,079 | 3,759 | 0.39% |

Geth replays use `runtime.Call` directly, restore each committed prestate,
and reconcile execution gas with both the intrinsic calldata cost and
[EIP-7623](https://eips.ethereum.org/EIPS/eip-7623)'s floor for these
non-refunding transactions. REVM independently runs transactions with
matching caller, target, calldata, chain ID and timestamp. These are local
gas figures, not token costs or estimates for mainnet blocks.

## Synthetic conformance and compatibility

Independent JavaScript-generated 256-bit vectors exercise each of the four
operations and a mixed workload at 8,192 and 32,768 operations; empty and
unchanged `SHL` loops are controls. The **14** fixtures returned the same
values on stock Anvil and both Geth and REVM price tables. Both patched
engines charged exactly one gas less per repriced operation (zero change
for both controls). At the new exact gas boundary the candidate succeeds,
stock fails for affected cases, and one gas below the new boundary the
candidate also fails. The Geth harness separately verifies that `GAS`
reports the extra unit and that [EIP-150](https://eips.ethereum.org/EIPS/eip-150)
still caps forwarding correctly: 128 extra units available at the caller
yielded 126 more in the probed subcall.

This is not a claim that gas-dependent code behaves identically after a
repricing. The tests explicitly show the opposite. The lab adapters
install the four price constants only in local tables; they are not
production fork patches. Geth uses its table interpreter for `ExtraEips`,
so the performance table below uses the unmodified fast path.

## Stock interpreter timing pilot

Five runs per fixture on the same Windows x64 / i9-13900K host, with
Go 1.27.4 and Rust 1.95.0 release builds. Geth uses Go's benchmark runner
with a 100 ms target per repeat (`GOMAXPROCS=6`); REVM uses 300
in-process calls per sample, rotating case order. The table is the median
of the larger cases, less the median of that engine's same-loop empty
control, divided by 32,768 operation slots. Binary cases include the
required stack operand duplication. Times include local interpreter
effects, not P2P, storage I/O, block execution or zk proving. Do not
compare Geth's and REVM's absolute latencies as if their wrappers matched.

| Workload | Geth incremental ns/slot | REVM incremental ns/slot |
|---|---:|---:|
| AND | 4.88 | 2.51 |
| OR | 7.16 | 2.54 |
| XOR | 6.27 | 2.55 |
| NOT | 2.10 | 1.18 |
| Mixed Boolean | 4.34 | 2.20 |
| SHL (unchanged control) | 6.59 | 3.81 |

The 20 ns budget at 2 gas per operation is the arithmetic equivalent of
a 100M gas/sec target under this simplified metric. The pilot is
consistent with enough local headroom, but it does not prove headroom on
slower hardware or every supported client. Neither constant operands nor
a warm in-memory workload are enough to establish a protocol price.
See [Geth samples](../research/boolean-eip/geth-win-stock.csv) and
[REVM samples](../research/boolean-eip/revm-win-stock.csv).

## Review gate

These replays predate the packed inverse verifier. Rerun that path under
both gas tables and measure it separately rather than extrapolating the
older registered verifier's 1.72% result. The Osaka enrollment receipts
also do not include Amsterdam state-creation pricing.

- **Closed in the lab:** reproducible stock-vs-candidate execution, exact
  gas deltas, representative adapter calls in two independent engines,
  and gas-visible compatibility fixtures. No evidence requires adding
  instructions or changing what Boolean operations calculate.
- **Open before activation:** full-block benchmarks across major clients
  and validator hardware, zkEVM proving-tail measurements, and complete
  fork-boundary/state-test coverage in production implementations. Test
  realistic transaction mixes and CPU, memory and proving limits with
  independent inputs. The price change allows up to 50% more of these
  operations for the same instruction-only budget; local timings do not
  substitute for those checks. [EIP-7904's methodology](https://eips.ethereum.org/EIPS/eip-7904)
  is the starting point, not a certification of this cut.
- **Recommendation:** circulate as a reproducible research draft when
  ready for review. Do not ask to schedule a mainnet price change on
  these results alone. Do not bundle shifts, calldata, precompiles or a
  new 64-bit mode into this candidate.

## Reproduce

In PowerShell 7.3+, use the existing Node dependencies, a trusted Go
1.27.4 executable and the pinned Geth source acquired by the runner:

```powershell
pwsh -File research/boolean-eip/run-geth.ps1 -GoExe C:\path\to\go.exe
```

The runner prints its temporary directory after producing `cases.json`
and the generated `replays` folder. Replay data is synthetic and is not
committed. Re-run the independent engines pointed at that directory:

```powershell
node research/boolean-eip/anvil-check.mjs <temp-dir>/cases.json
cargo +1.95.0 run --locked --release --manifest-path research/boolean-eip/revm-lab/Cargo.toml -- <temp-dir>/cases.json <temp-dir>/replays
```

Use `-SkipAdapterReplay` if only generating the conformance and timing
fixtures. Omit the last REVM argument to check just those fixtures.
