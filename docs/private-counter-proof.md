# Private counter transition: native proof benchmark

This is the exact relation from [our public EVM reference](proof-transitions.md).
The previous and next 256-bit Keccak roots and 8-bit leaf index are public.
The old 64-bit counter and its eight sibling hashes are private witness data.
The circuit computes both roots using the same path and rejects uint64 overflow.
The reference protocol's tags, byte order and full-width roots are unchanged.
The EVM authorization kernel is unchanged; the existing Solidity reference
still accepts a **public** Merkle witness. No private backend has been enabled there.

## Measured on the Windows workstation

Three release-mode runs on Windows x64 under Rust 1.95.0, excluding compilation:

| Metric | Measured |
|---|---:|
| Deterministic circuit setup | 54–55 ms |
| Prove | 273–276 ms |
| Native verification | 84–85 ms |
| Proof size | 301,680 bytes |
| Nonzero bytes | 300,502–300,537 |

The raw proof alone would impose a roughly **12.05M gas transaction floor** as
uncompressed calldata under [EIP-7623](https://eips.ethereum.org/EIPS/eip-7623).
This is an estimate from the byte distribution, including base transaction
cost but not any inputs, ABI or signature bytes. The floor is a maximum-based
pricing rule, not a surcharge to add to execution. No Solidity verification
or calldata submission was tested. No Groth16 numbers are reported.

The verifier's inputs contain fixed circuit constants, the roots, and the index,
not the old value or siblings. Tests reject a changed previous root, a changed
next root, a changed index, and a changed proof byte. `fixture.mjs` calculates
both roots independently with ethers; no circuit hint provides or authenticates
a Keccak digest. Proof sizes are transcript bytes, not hypothetical EVM receipts.
Nothing was sent to a blockchain. The fixture values are public test data.
A ZK proof does not hide what can be guessed from public roots and external
knowledge of a low-entropy state. In particular, if the starting counters are known, public indices let an observer reconstruct values by counting increments. Production privacy would need hiding
commitments for a fresh tree, a private index where the use case requires it, and
an independently reviewed circuit. The private calldata must accept only the
public claim and opaque proof. If signers need authority over a hidden target,
bind the signature to the proof or to a hiding commitment to that target.

## Proof-size sweep

The exact same statement and witness were benchmarked on the same Windows
workstation with eight Rayon threads. Only the FRI log inverse rate changed;
the pinned library continues to use its fixed nominal soundness target to
derive the query count and masking parameters. See [verifier setup](https://github.com/binius-zk/binius64/blob/c924b32d5ed3ae0162373ce365374b427e9503ae/crates/verifier/src/zk_config.rs)
and [the security target constant](https://github.com/binius-zk/binius64/blob/c924b32d5ed3ae0162373ce365374b427e9503ae/crates/verifier/src/verify.rs).
This is neither a security audit nor proof that all parameterizations have
identical concrete or post-quantum security.

| FRI log inverse rate | Proof bytes | Prove (ms) | Native verify (ms) |
|---:|---:|---:|---:|
| 1 | 385,072 | 189 | 84 |
| 2 (baseline) | 301,680 | 276 | 86 |
| 3 (smallest) | 284,368 | 458 | 84 |
| 4 | 295,504 | 822 | 86 |
| 5 | 313,072 | 1,539 | 86 |
| 6 | 339,568 | 2,993 | 105 |

All six runs accepted the correct proof and rejected the same altered inputs
and proof. Rate 3 is **5.7% smaller** than the baseline, at **1.66× proving
time**; a repeat produced the same byte count in 452 ms. One rate-3 proof
compressed to 277,084 bytes with gzip level 9, 276,254 bytes with Node's
default Brotli settings, and 283,565 bytes with default Zstandard settings.
Brotli saved another 2.9% on that sample, excluding decompression cost.

The raw rate-3 proof's [EIP-7623](https://eips.ethereum.org/EIPS/eip-7623)
calldata floor is about 11.36M gas before other transaction bytes. Even the
compressed sample exceeds [Geth's 128 KiB transaction-pool size policy](https://github.com/ethereum/go-ethereum/blob/master/core/txpool/legacypool/legacypool.go);
that is an admission policy, not a consensus rule. We did not submit a
transaction. Keep rate 2 for the native baseline. The measured gains don't
justify porting this transcript directly. For EVM use, benchmark a more
compact curve-free protocol or a single proof amortized over a batch of
transitions, counting all verification and data costs.

To reproduce rate 3, set `$env:PQ_BINIUS_LOG_INV_RATE = '3'` before running
`research/private-counter/run.ps1` (optionally set `$env:RAYON_NUM_THREADS = '8'`).

See the [ordered batch benchmark](private-counter-batching.md) for proof-cost amortization.

## What this rules in and out

- **Exact private relation:** [Binius64](https://github.com/binius-zk/binius64/tree/c924b32d5ed3ae0162373ce365374b427e9503ae)
  proved and verified it natively with a zero-knowledge, hash-based proof.
  Binius64 is a binary-field proof system, not the promised direct STARK backend.
  Its benchmark configuration is not an audited or assessed PQ security profile.
- **Do not port this transcript naively:** a separate [experimental Binius Solidity port](https://github.com/hooperben/binius-solidity-verifier)
  reports ~2.48 billion gas for on-chain verification of its own single preimage
  example. It is not this circuit or a timing result for our project.
- **Direct STARK:** use an explicitly hiding configuration. A conventional
  STARK/Cairo validity proof does not necessarily hide the witness; the
  [Stone-style Ethereum verifier specification](https://zksecurity.github.io/RFCs/rfcs/starknet/stark.html)
  explicitly does not promise zero knowledge. The [Plonky3 hiding FRI example](https://github.com/Plonky3/Plonky3/blob/main/poseidon2-air/examples/prove_poseidon2_baby_bear_keccak_zk.rs)
  is a candidate for the prover; it is not an EVM verifier for this relation.
  [One native Solidity Circle STARK port](https://upd.io/docs/privacy/circle-stark-verifier)
  reports ~20M gas for its withdrawal circuit even with three FRI queries and
  ten proof-of-work bits. Those are not our workload or an accepted security level.
  It exceeds the [16,777,216 per-transaction cap](https://eips.ethereum.org/EIPS/eip-7825)
  as a standalone transaction and is not a drop-in backend.
- **Next acceptance test:** implement a direct masked STARK verifier for the
  exact claim. If verification is split, bind all stages to the same statement,
  transcript commitment and pinned algorithm; expose a valid result only once
  all stages finish. Compare against an equivalent BN254/Groth16 circuit
  with the same public data and authorization. Measure total gas across all
  stages, largest transaction, proof data, and prover time. No pairing wrapper
  on the curve-free path. No like-for-like EVM result has been measured yet.

## Reproduce the native experiment

From the root, with the existing Node dependencies and Rust 1.95.0 MSVC installed,
use PowerShell 7.3 or later:

```powershell
node research/private-counter/fixture.mjs
pwsh -File research/private-counter/run.ps1
```

The runner fetches the pinned upstream source into a new temp directory, resolves
dependencies and prints the lockfile hash before the bench. It does not replace the
repo's dependencies or change the default test suite. The upstream revision does
not track its Cargo.lock; future resolutions can differ.
