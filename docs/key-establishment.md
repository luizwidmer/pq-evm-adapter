# Key establishment without changing the EVM

The signature profile answers "who authorized this update?". A separate KEM profile answers
"how can two endpoints establish a shared secret?". [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final)
standardizes ML-KEM, derived from Kyber. A KEM does not authenticate its peers by itself,
and is not a drop-in replacement for any signature verifier.

## Local prototype

- **On-chain:** `KEMKeyDirectory` is a service under the existing authorization kernel.
  A signed 96-byte ABI action sets the suite ID, Keccak-256 commitment to the exact raw
  encapsulation key bytes, and a Unix expiry. The authorization nonce also versions the
  directory. A subsequent signed update rotates the record; an all-zero update revokes it.
  The `activeKey` view treats an expired record as inactive. No KEM code, keys for decapsulation,
  shared secrets, or plaintext go on-chain. The suite ID is opaque to the directory; endpoints
  must enforce their own suite allowlist and key validation.
- **Off-chain:** the test reads the authenticated record from a known directory, checks suite,
  expiry and the public key bytes before importing them into Node/OpenSSL, then uses its
  existing ML-KEM-1024 API for encapsulation and decapsulation. The public key and encapsulation
  ciphertext are each 1,568 bytes. The 32-byte shared secret remains at the endpoints and
  is not logged. Tests cover substitution, replay, wrong decapsulation key, rotation
  and revocation. Wrong-key decapsulation yields a different value, not authenticated
  success; an application needs authenticated key confirmation or a vetted handshake.

This is a directory and KEM integration test, **not** a complete secure channel. Before
using it with application traffic, bind peers, suite, directory/network identity, current
record version and the handshake transcript using a reviewed authenticated protocol.
Pin the expected directory and a trusted finalized chain view; a key hash proves neither
peer identity on its own nor key availability. A long-lived recipient key does not give
forward secrecy for recorded ciphertexts if that private key is later compromised. The
test uses disposable keys. It does not make Ethereum consensus, transaction signatures or
all transport quantum resistant, and does not enable private contract execution.

Local Anvil Osaka sample, including SLH-DSA-SHA2-128s signature verification: first
registration 1,044,411 gas; rotation 1,022,047; revocation 965,466. Off-chain encapsulation
and decapsulation use no EVM gas. These are samples, not limits.
