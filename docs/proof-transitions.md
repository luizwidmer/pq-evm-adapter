# Curve-free state transitions

This proof lane builds on the existing signature kernel rather than replacing it.
A signature answers whether the request was authorized. A transition verifier
answers whether the requested result follows the application's rules. The
key-establishment service remains separate.

## What runs today

`ProofCounterService` updates an authenticated commitment to 256 unsigned
64-bit counters. It uses the existing signature profile, nonce, deadline and
domain unchanged. Its additional verifier is pinned by address and runtime
code hash. The signed action includes the old root, new root, index, old value
and exact witness bytes. An update is accepted only if the old root is current,
the witness establishes the exact one-leaf increment and the signature is
valid. There is no fallback. Use only immutable, reviewed verifier modules;
code hashes alone do not establish what a module or its dependencies do.

`MerkleCounterVerifier` uses Keccak-256 with separate leaf and node tags.
It computes both roots from the same eight sibling hashes, changing only the
counter at the signed index. The 256-byte witness is public; this is a narrow
Merkle transition proof, **not zero knowledge, not a SNARK and not a STARK**.
It makes no pairing or other external calls, needs no trusted setup and makes
no numerical post-quantum security claim. The integration test uses SLH-DSA
authorization: no BN254 in that acceptance path, and no EVM changes.

One local Anvil Osaka sample used 1,036,781 gas and 8,516 calldata bytes for a full
signed update, including the SLH signature and 256-byte witness. This is not a
gas bound or a measured comparison against Groth16. The test checks independently
computed roots, rejects wrong roots, altered and short witnesses, bad signatures,
and replay against a stale state.

## What would make a replacement superior?

For this public workload the reference removes the BN254 and trusted-setup
dependencies outright. That is a security/design improvement for this use,
not a claim about all proof systems, comparable security levels, or cheaper
verification. It reveals the old counter value and is not a general proof
system. Neither the transport layer nor Ethereum consensus changes.

For a private or more general workload, the next benchmark must replace this
reference with a direct STARK verification path, keeping the same statement,
signature policy and state-transition rules. [Stone and its existing EVM
verification route](https://github.com/zksecurity/stark-evm-adapter) are a
candidate to evaluate, not integrated here. The example is split across
transactions; count the entire acceptance path, including preparation,
data and any prerequisite fact registration. A final Groth16/BN254 wrapper is
out of scope. Compare against BN254 on equivalent public inputs and properties:
execution and publication gas, proof bytes, prover time, setup and security
assumptions. Do not compare the public Merkle witness with a private proof and
call that a like-for-like win. See the [Ethereum Foundation BN254 warning](https://blog.ethereum.org/en/2026/12/06/bn254-security-warning).

See the [native private proof benchmark](private-counter-proof.md) for the same transition with the counter value and path hidden from the verifier.
