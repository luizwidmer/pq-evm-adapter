# PQ EVM Adapter

Post-quantum signature verification in Solidity on the **stock Osaka EVM**.
The same authorization kernel runs with pinned ML-DSA-44, -65, -87 or
SLH-DSA profiles. No new opcodes, precompiles or verifier fallback.

**All 22 default adapter tests passed.** The app demos, native proof
experiments and two-engine gas-repricing tests are reported separately below.
Research only: no independent audit, mainnet deployment or production funds.

The [universal bridge](demo/UniversalBridge44.sol) shares one gateway
across private ledger users. Its inline ML-DSA-44 profile verifies the
expanded key supplied with each action. The sibling ledger binds that
key to the private owner's ML-DSA-87 authorization. See the
[windowed bridge demo](../pq-private-ledger/demo/private-ledger/bridge/window.md)
in the adjacent private ledger checkout. The same file contains
`BatchBridge44`, which verifies each signed action before forwarding
it to the [batched ledger](../pq-private-ledger/demo/private-ledger/bridge/batch.md).

The [local wallet interface](../pq-private-ledger/demo/private-ledger/app/README.md)
uses `SharedBridge44` from the same file. The gateway checks signed
deposits. The [shared ledger](../pq-private-ledger/demo/private-ledger/bridge/shared.md)
verifies private spends, returns encrypted change and pays withdrawals
in 0.1 ETH increments. Its ML-DSA-87 policy explicitly delegates direct
withdrawals to the vault's ML-DSA-44 key. On stock Osaka the ledger paid
[21- and 23-note withdrawals](../pq-private-ledger/demo/private-ledger/bridge/lanes-receipts.json)
in one transaction each. The adapter only handles deposits on this route.

The [parallel ML-DSA-44 profile](docs/mldsa44-parallel.md) brought single
counter actions and eight-action batches below **1M gas** on stock Geth Osaka.
Setup with one standard counter cost about **8.99M gas**. The public key
still occupies 14,785 bytes. The relayer appends checked SHAKE checkpoints
to the original signature.

**Authorization boundary:** Adapter actions require the selected PQ signature
profile; an ordinary Ethereum signature cannot substitute for it. The stock
Ethereum outer transaction envelope is separate and is not made post-quantum
by this adapter. The native hash-based and public Merkle experiments below
are research controls, not alternative signature authorization paths.

[Run the suite](#run-locally) · [Adapter tests](#adapter-tests) ·
[Signature gas](#signature-gas) · [Application demos](#application-demos) ·
[Packing and proofs](#packing-and-proofs) · [EIP experiment](#eip-experiment)

## Research status

| Track | Verified | Still open |
|---|---|---|
| Stock-EVM authorization | Four profiles in the default Osaka suite. The optimized registered ML-DSA-87 verifier used **3,653,664 gas** for one ADD and **3,847,042 gas** for eight ADDs under one signature in the [matched replay](docs/mldsa-packed-inverse.md#forward-ntt-on-osaka). | Measure the complete raw and registered lifecycle on a pinned Amsterdam client before carrying over the Osaka break-even. |
| [Boolean repricing](docs/eip-bitwise-validation.md) | Four exact signed replays and 14 opcode fixtures across local Geth and REVM. No new instructions or precompiles. | Latest packed verifier, full-block client benchmarks, and zkEVM proving costs. Draft is unsubmitted. |
| [Proof experiments](#packing-and-proofs) | Public Merkle transition on Osaka and separate native Binius64 controls. | No stock-EVM shielded-spend proof or drop-in BN254 replacement is demonstrated here. |

## Run locally

Install Node 26 and Python 3 for ML-DSA-44 public key preparation.
The lockfile provides Anvil 1.7.1 on Windows x64, Linux x64 and Apple Silicon.

```sh
npm ci --ignore-scripts
npm test
npm run demo
npm run demo -- ml-dsa-44
npm run demo:escrow
npm run demo:vault
npm run demo:accounts
```

On other hosts, or if you install with `--omit=optional`, put Anvil 1.7.1
on PATH or set `ANVIL_BIN` to its executable. Set `PYTHON_BIN` to override
`python` on Windows or `python3` on macOS and Linux.

The suite boots disposable Anvil 1.7.1 Osaka nodes on loopback (chain ID 31337)
and uses temporary keys and test ETH. The demos and tests keep up to 64
recent states in memory with disk history disabled. Anvil binds a free port
directly. The supervisor checks the chain ID and hard fork before returning
the endpoint and keeps Anvil's account banner out of logs. Each run waits
for its own node to exit, including on startup failure. A supervisor stops
that node if the runner exits unexpectedly.
The directory, escrow and vault default
to raw ML-DSA-87. Append `-- ml-dsa-44` or `-- slh-dsa-sha2-128s` to choose
another profile for those demos. The three-account demo uses ML-DSA-44.
The native Binius64 and Geth/REVM research runners have separate setup below.

## Adapter tests

The Node runner counts **17 top-level cases plus 5 nested checks**.

| Coverage | What passed |
|---|---|
| [Disposable Osaka node](test/anvil.test.mjs) (1) | Checked the replay timestamp, chain settings, empty account list and listener shutdown. |
| [ML-DSA-44 accounts](docs/accounts44.md) (5, including nested checks) | Checked compact and original payments, domain and deadline binding, rollback, nonce use and all three withdrawals. |
| [Parallel ML-DSA-44](docs/mldsa44-parallel.md) (1) | Checked the transforms, Keccak lanes, checkpoint encoding, signature results and full transaction gas for three clients. |
| [Packed ML-DSA-44](test/packed44.mjs) (1) | Checked all 5,120 coefficients, signature results against the original verifier, deployment costs with the same key, helper and key bindings, single actions and batches. |
| Standalone ML-DSA-44 (3, including nested checks) | Direct signature verification and relayed ADD/SUB; wrong key, short signature, tampered instruction, cross-contract replay and expired/consumed authorization rejected. |
| Standalone ML-DSA-87 (1) | Direct verification and relayed ADD/SUB; wrong key, changed action, replay and a 44 signature rejected. |
| Shared counter: ML-DSA-44, -65 and -87 (1) | All three profiles ran the same ADD/SUB and atomic batch; bad profile bindings, cross-parameter signatures, a wrong 65 key, changed order, invalid tail, expiry and replay rejected. |
| Registered ML-DSA-87 (1) | Partial enrollment rejected; the same authorized state transition and batch worked after all three registration transactions. |
| Hash-based signature (1) | SLH-DSA-SHA2-128s passed two NIST ACVP cases and the shared counter workload; invalid inputs rejected. |
| ML-KEM-1024 directory (1) | Signed publish, rotate and revoke; wrong public key commitment rejected; independent parties derived the same secret off-chain. |
| Public Merkle transition (1) | Exact one-leaf increment accepted; wrong roots, invalid witness, bad signature and stale state rejected. |
| Hash-only ML-DSA-87 key (1) | Same single and batch outcomes as the stored raw key; wrong and short keys, cross-mode signatures, changed actions and replay rejected. |
| Packed counter (1) | Same results and signing semantics as ABI words; malformed and noncanonical encodings rejected. |
| Off-chain envelope (3) | Empty, binary and max-size round trips, fresh encapsulation, recipient and record binding; damaged fields and invalid message sizes rejected. |

See the [integration suite](test/adapter.test.mjs) and [envelope suite](test/envelope.test.mjs).

## Signature gas

**Full transactions, not verifier-only estimates.** Values are sample receipts
on stock Osaka; setup is excluded unless stated. Samples from different runs
can differ with the key, signature and calldata. The parameter sets and
implementations differ: these are not equal-security or worst-case comparisons.

| Profile | Signed ADD | Signed SUB | 8 signed separately | 8 actions, one signature |
|---|---:|---:|---:|---:|
| ML-DSA-44 expanded | 1,465,088 | 1,430,061 | 11,443,329 | 1,559,328 |
| [ML-DSA-44 packed key](docs/mldsa44-osaka.md) | 1,461,772 | 1,429,076 | 11,418,607 | 1,554,714 |
| [ML-DSA-44 parallel](docs/mldsa44-parallel.md) | 923,609 | 890,174 | 7,123,206 | 951,023 |
| ML-DSA-65 raw | 8,322,209 | 8,288,691 | 66,307,765 | 8,514,300 |
| ML-DSA-87 raw | 12,602,520 | 12,564,757 | 100,539,231 | 12,791,033 |
| ML-DSA-87 registered | 5,495,577 | — | — | 5,688,187 |
| SLH-DSA-SHA2-128s | 1,008,197 | — | — | 964,584 |

Batching amortizes **one signer's** verification, not multiple signatures.
Registered 87 cost **22,128,966 gas** to enroll across three transactions.
It breaks even around the fourth signed counter call in the recorded
[same-run comparison](docs/evm-boundary.md#measured-on-local-anvil),
excluding shared setup. The standalone reference contracts measured
**1,417,563 / 1,383,519** gas for 44 ADD/SUB and
**12,520,189 / 12,486,067** for 87 ADD/SUB in earlier runs.
See [method](docs/framework.md), [standalone design](docs/design.md) and
[signature/calldata sizes](docs/primitive-comparison.md).

The [adapter overhead benchmark](docs/adapter-overhead.md) compared a full
first ADD with a direct verifier call on identical signed bytes: the gap was
**49–50k gas** across all five profiles, including state writes and the event.
For raw 87 that was **0.39%** of the transaction.

The [ML-DSA-87 hotspot experiment](docs/mldsa-hotspots.md) found matrix
work dominant on both paths. A four-coefficient load saved **805,800 gas
(14.8–15.2%)** on registered verifier probes with identical inputs.
The opt-in run passed **14 tests** (13 default + 1 differential benchmark);
production profiles and the stock EVM are unchanged.

The [raw sampler follow-up](docs/mldsa-raw-sampler.md) saved **20,482 gas
(~0.16%)** with bulk workspace clearing. Keeping Keccak theta state on the
stack regressed by **3.48–3.55M gas** and was rejected. Defaults are unchanged.

The [full-transaction optimization sweep](docs/mldsa-optimization-loops.md)
then tested four registered factory variants with the same signed inputs.
The best, pairing matrix columns and loading transformed-key coefficients
four at a time, cut a first ADD from **5,494,351 to 4,508,895 gas (17.9%)**.
All three keys saved **985,456 gas** for both a first ADD and an eight-action
batch; the opt-in tests also checked identical state and events.

The [fused-row follow-up](docs/mldsa-fused-rows.md) combined the matrix
multiply and public-key subtraction. It cut the matched first ADD further,
from **4.51M to 4.24M gas** (another **267,065 gas**, **22.8%** below stock).
An eight-action batch cost **4.44M gas total**, about **554,500 per action**
with one signature. The fused verifier is still opt-in.

The optional [four-lane hint packer](docs/mldsa-swar-hint.md) reduces the
same registered ML-DSA-87 ADD to **3.97M gas** and a signed batch of eight
to **4.16M** on stock Osaka, saving about **130k gas** per transaction.
The [packed inverse follow-up](docs/mldsa-packed-inverse.md) brings the same
frozen workload to **3.72M / 3.92M gas** (one ADD / eight ADDs).
Specializing the final pair of forward NTT layers and combining the SHAKE
optimizations saves a further **68,743 / 68,968 gas**.
In a [separate fresh-deployment test](docs/mldsa-packed-inverse.md#fresh-ml-dsa-87-deployments-and-break-even),
packed enrollment cost **22.13M gas per key** and paid for itself by the
**third signed transaction** against the raw stored-key counter on Osaka,
even when each path paid its own full deployment costs.

The opt-in [post-transform pass](docs/mldsa-post-transform.md) takes the fused
registered ML-DSA-87 verifier from **4.24M to 4.10M gas** for a signed ADD
and from **4.43M to 4.29M** for a signed batch of eight. The local benchmark
replays identical signed transactions. An independent ML-DSA-65/-87 corpus
agrees with the stock verifier on all 56 checks. The full run with both
opt-in checks passed 16 tests; the default is unchanged.

The [hash-only ML-DSA-87 key option](docs/mldsa-key-witness.md) uses the same
raw verifier without deploying the public-key blob. A fresh key saved
**626,610 gas up front** (excluding shared verifier deployment); a first ADD
cost **34,958 gas more**. The modeled crossover from measured single and batch
receipts is **15–18 verification transactions** with a fresh blob. Reusing a
blob is cheaper after the first call in these samples. Existing modes are unchanged.

## Application demos

The [three-account simulation](docs/accounts44.md) moves 10 test ETH through
three accounts with distinct ML-DSA-44 keys. A withdraws 6 ETH, B and C each
withdraw 2 ETH, and the three account balances return to zero. Across three
fresh stock Geth runs, the median cost including all eight deployments was
22,351,254 gas. Each signed payment used 3,447 transaction bytes.

[BridgeAccount44](demo/BridgeAccount44.sol) also supports funding the
private ledger with native test ETH. Its typed deposit action binds the
amount, ledger address and complete individual or pooled funding call to the
account's ML-DSA-44 signature. The [bridge instructions](docs/accounts44.md#private-ledger-bridge)
cover the same 10 ETH scenario with four private transfers.

Set `PQ_PACKED_INVERSE=1` to use the optimized raw ML-DSA-87 verifier in
the directory, escrow and vault demos. The raw profile verifies the complete
public key on each call. [Compiler settings and tests](docs/mldsa-packed-inverse.md#forward-ntt-on-osaka)

The directory, escrow and vault passed with raw ML-DSA-87, SLH-DSA and
[parallel ML-DSA-44](docs/mldsa44-parallel.md#application-demos). The relayer
uses an ordinary EVM account to pay gas.

| Demo | Verified result | Full transaction gas, raw 87 / SLH-DSA |
|---|---|---|
| [ML-KEM key directory](docs/adapter-demo.md) | A 50-byte message encrypted off-chain to a 1,646-byte envelope; substituted key, stale record and revoked record rejected. | Publish **12.64M / 1.04M**; rotate **12.57M / 0.96M**; revoke **12.56M / 0.94M**. |
| [Escrow](docs/escrow-demo.md) | X funded 1.25 test ETH; only Z could claim it once. An expired claim refunded only to X. | Deposit **45,268** and refund **34,825** for both; claim **12.59M / 1.01M**. |
| [Fractional vault](docs/deep-vault-demo.md) | One 1.25 test ETH deposit funded payouts of 0.20, 0.35 and 0.70. Wrong recipients/amounts, overdraws and replays rejected. | Deposit **67,289** for both; withdrawals **12.58–12.60M / 0.93–1.00M** each. |

The [ML-KEM layer](docs/key-establishment.md) authenticates a recipient's key
commitment. Encryption stays off-chain; it does not authenticate senders
or make the Ethereum transaction private.

## Packing and proofs

| Experiment | Result | What it does not prove |
|---|---|---|
| [Compact calldata](docs/calldata-packing.md) | Eight actions: **3,140 → 2,660 B** full calldata, **1,591,637 → 1,431,680 gas** (~10%). A later decoder change saved **1,379 gas** on decoder-only preview. | Not a chain gas-price change; decoder preview is not a receipt saving. |
| [Public Merkle update](docs/proof-transitions.md) | Accepted a signed single-leaf change on stock EVM: **256 B witness**, **1,036,781 gas**. No pairings or trusted setup in this path. | Witness is public. Not ZK, a general proof system, or a drop-in BN254 replacement. |
| [Private Binius64 proof](docs/private-counter-proof.md) | Native verification accepted the right roots/index and rejected mutations. Baseline **301,680 B**, **273–276 ms** to prove, **84–85 ms** to verify. Smallest one-update sample: **284,368 B** at another FRI rate. | No on-chain verifier, receipt or claim about equivalent Groth16 security. |
| [Private proof batch](docs/private-counter-batching.md) | **16 ordered updates** in one **342,880 B** proof. Estimated stock calldata floor **13.69M gas total / 0.86M each**, before verification. | Native only; calldata floor is modeled, not transaction admission or measured execution gas. |

<details>
<summary>Native proof sizes and timings</summary>

The [batch sweep](docs/private-counter-batching.md) measured the following at
FRI rate 2. Proving and verification are native timings, not EVM timings.

| Updates | Proof bytes | Prove / verify | Estimated calldata floor |
|---:|---:|---:|---:|
| 1 | 301,680 | 274 / 83 ms | 12.05M gas |
| 2 | 306,288 | 322 / 92 ms | 12.24M gas |
| 4 | 310,896 | 420 / 104 ms | 12.42M gas |
| 8 | 315,504 | 612 / 132 ms | 12.60M gas |
| 16 | 342,880 | 1,037 / 175 ms | 13.69M gas |

An eight-update rate-3 run reached **295,696 B**, at **920 / 130 ms** and
an estimated **11.81M gas** calldata floor. The [single-update rate sweep](docs/private-counter-proof.md)
shows why smallest and fastest are different choices.

</details>

## EIP experiment

The [draft](docs/eip-bitwise-repricing.md) changes only the static price of
`AND`, `OR`, `XOR` and `NOT` from 3 to 2. In the
[two-engine validation](docs/eip-bitwise-validation.md), **14 opcode fixtures**
matched, and **four exact signed ADD replays** agreed in local Geth 1.17.10
and REVM 34.0.0 on gas, state and events.

| Signed replay | Stock → candidate gas | Saved |
|---|---:|---:|
| ML-DSA-44 expanded | 1,465,055 → 1,396,663 | 4.67% |
| ML-DSA-87 raw | 12,603,825 → 11,965,549 | 5.06% |
| ML-DSA-87 registered | 5,496,317 → 5,401,724 | 1.72% |
| SLH-DSA-SHA2-128s | 970,838 → 967,079 | 0.39% |

ML-DSA-65 is covered by the stock-EVM suite, **not** by this repricing replay.
The [earlier arithmetic/calldata price study](docs/evm-repricing-study.md)
modeled only **0.42%** arithmetic savings for expanded 44 and zero for
SLH-DSA in the sampled calls. That result is not a patched receipt.
The draft is **not submitted or ready for activation**. Full-block cross-client
and validator-hardware tests and zkEVM proving measurements remain open. The local mixed-Boolean timing pilot
measured **4.34 ns/slot in stock Geth** and **2.20 ns/slot in stock REVM** on
one Windows machine; it does not establish a whole-block safety margin.

## License

Original project code and documentation: [MIT](LICENSE). Third-party material,
including code in `vendor/`, retains its own licenses and notices.
