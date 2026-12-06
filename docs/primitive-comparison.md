# Comparing signature families on an unchanged EVM

This is a research benchmark, not a profile recommendation. All signatures authorize the same
`CounterService` actions through the same nonce, expiry, domain and verifier-pinning logic.
No change to EVM instructions, precompiles, or gas pricing. Each service explicitly chooses one
profile; there is no fallback and no framework-wide gas budget.

## Stateless hash-based profile

`SLHDSASHA2_128sProfile` verifies FIPS 205 Pure SLH-DSA-SHA2-128s with empty context. The
framework's exact signing bytes carry the action domain; the verifier supplies the Pure prefix.
The 32-byte public key is stored as `STOP || key` in a pinned 33-byte runtime blob; signatures
are exactly 7,856 bytes. The wrapper separately pins the standalone verifier's runtime code hash.
It uses the existing SHA-256 precompile; no expanded key or registration steps are needed
beyond publishing the public key.

The verifier is [Glaux v0.1.1](https://github.com/bernalli/glaux/tree/be3e928928a849cc0bb67c262fbd21151a486602),
MIT and unaudited. The vendored source changes only its compiler pragma from 0.8.28 to 0.8.30
to use the same compiler and settings as the adapter. The test uses two NIST ACVP sample cases
(group 19, cases 253 and 258, respectively reject and accept, with nonempty contexts); these are
from the upstream fixtures derived from [NIST ACVP-Server](https://github.com/usnistgov/ACVP-Server/tree/975de31eb83d87039ec88934fdc47d8c312b892d).
The actual service tests independently use OpenSSL-generated keys and signatures with empty
context, and check changed payload, wrong key, shortened signature, and nonce replay. This is
interoperability evidence, not conformance certification or an audit.

## Benchmark

Full transaction receipts on local Anvil 1.7.1, Osaka, compiled with solc 0.8.30 (via IR,
optimizer runs: 10,000). Same first ADD from zero and same subsequent eight-action mixed batch.
Calldata counts include the four-byte function selector and ABI padding. Key/code deployment
is separate. Both profiles are category 1, but that does not equate all security assumptions.

| Profile | Key runtime bytes | Signature bytes | ADD gas | ADD calldata | 8-action batch gas | Batch calldata |
|---|---:|---:|---:|---:|---:|---:|
| SLH-DSA-SHA2-128s | 33 | 7,856 | 1,008,197 | 8,132 B | 964,584 | 8,580 B |
| ML-DSA-44 expanded | 20,545 | 2,420 | 1,464,088 | 2,692 B | 1,557,565 | 3,140 B |

In this run SLH used about 31% less gas on the single action and 38% less on the batch
despite roughly three times the ADD calldata. These are samples, not worst-case bounds:
signature bytes and hash-chain work can vary, and the second transaction updates
already-nonzero storage slots instead of writing them for the first time. The batch must only be compared across profiles in its own column.
Run `npm test` on the Windows checkout to reproduce the measurements with fresh keys.

## Candidates still to measure

- **Category 5 stateless:** ML-DSA-87 remains the lattice reference. [FIPS 205](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.205.pdf#page=56)
  requires both SHA-256 and SHA-512 for SHA2-256s verification, not just the SHA-256 precompile.
  The SHAKE-256s variant instead needs SHAKE256; Ethereum's KECCAK256 is not a drop-in substitute.
  Both use 29,792-byte signatures, so neither can inherit the 128s gas result. Benchmark each
  with its actual Solidity hashing path, ACVP vectors and complete transaction receipts.
- **Stateful hash-based (LMS/HSS):** [NIST SP 800-208](https://csrc.nist.gov/pubs/sp/800/208/final)
  is worth testing for managed, infrequently used keys. The signer must never reuse an
  authentication leaf, including after failover or backup restore. An EVM application nonce
  does not enforce this off-chain invariant. Track leaf capacity and rotation separately
  from gas. Do not put it behind an automatic fallback.
- **Aggregation:** an atomic service batch carries one signature for multiple actions. It does
  not aggregate independent signers. Any proof-based aggregation should be measured separately,
  and a verifier relying on a quantum-vulnerable proof alone would change the security claim.

This code is for a disposable local chain only. No production or real-funds deployment.
