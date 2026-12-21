# Adapter design

## Signed instruction

Pure ML-DSA-87 signs the raw bytes returned by `signingMessage` with the empty FIPS 204 context. The ABI tuple is `(bytes32 domain, uint256 chainId, address instance, bytes32 salt, uint256 nonce, uint256 deadline, uint8 opcode, uint256 operand)`. The signed domain is `keccak256("PQAdapter.MLDSA87.v1")`. The distinct 44 benchmark uses its own domain. No ECDSA or lower-profile fallback is available.

`PQAdapter87` pins a code blob containing a STOP byte and the 2,592-byte raw public key. It authenticates 4,627-byte signatures by executing the pinned SKALE ML-DSA library as EVM bytecode. The provisioner must supply the intended key/blob hash; there is no admin, key rotation, external execution, or custody. Any caller can relay a signed instruction but cannot change its operands or authorize a new one. Nonces prevent replay after execution; contract address, chain and instance salt isolate signatures across deployments.

`PQAdapter` selects its ML-DSA-44 key format and signing domain once at
deployment. The original 20,545-byte expanded key keeps
`keccak256("PQAdapter.MLDSA44.v1")`. The [14,785-byte row format](mldsa44-osaka.md)
requires the packed profile ID and uses `keccak256("PQAdapter.MLDSA44.rows-23.v1")`.
The [parallel column format](mldsa44-parallel.md) also uses 14,785 bytes
and has a separate profile ID and domain `keccak256("PQAdapter.MLDSA44.parallel.v1")`.
Derive and pin the correct blob for the selected profile. All three require
a 2,420-byte ML-DSA-44 signature on the bytes from `signingMessage`. The
parallel profile also checks public SHAKE checkpoints sent after the signature.
The standalone contract accepts one instruction per signature. The shared
counter services also accept ordered batches.

## Limits and next benchmark

This is a two-instruction demonstration, not a general VM, wallet or audited verifier. The guest authorization logic does not change Ethereum's base-chain consensus or finality. The 87 path is expensive. Preserve the 87 requirement and benchmark authenticated key precomputation as a separate experiment; account for key enrollment, per-call costs, and worst-case gas before considering anything other than development use.

## Pinned upstream

- [NIST FIPS 204](https://csrc.nist.gov/pubs/fips/204/final).
- [SKALE ML-DSA implementation](https://github.com/skalenetwork/mldsa-solidity/tree/088fee22dcacfc788fbf79bcc1b62daf4f26a5cf), MIT. Only the verifier library, key factory, and required interface are vendored. Our local builds use the repo-pinned Solidity 0.8.30, not a claim of reproducing upstream's published bytecode.
- [OpenZeppelin IERC165](https://github.com/OpenZeppelin/openzeppelin-contracts/tree/acd4ff74de833399287ed6b31b4debf6b2b35527), the dependency revision pinned by the SKALE tree, MIT.
- [Fireblocks ML-DSA-44 benchmark verifier](https://github.com/fireblocks-labs/evm-ml-dsa-verifier/tree/cca262b537a5ac2ee55efb427e5c61de0308e566), MIT research code. The packed profile reuses its signature decoding, hash and transform routines. Tests deploy the original verifier for comparison.
