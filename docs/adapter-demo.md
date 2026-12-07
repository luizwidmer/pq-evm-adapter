# Local end-to-end adapter demo

From the repository on Windows x64 with Node 26:

```powershell
npm ci --ignore-scripts
npm run demo
npm run demo -- slh-dsa-sha2-128s
npm test
```

Both commands boot a fresh, stock Anvil Osaka node on loopback (chain ID 31337),
deploy the same Solidity directory, and exercise the same off-chain envelope.
The default demo uses the raw ML-DSA-87 implementation; the other uses the
hash-based SLH-DSA-SHA2-128s implementation. The profile is pinned per directory,
not selected by an incoming message and not a fallback. These profiles have
different NIST security categories. Gas measurements are local samples, not
bounds or an apples-to-apples security comparison. To use an existing compatible
Anvil binary, set ANVIL_BIN to its executable path. No Python is needed for the
demo; the full suite uses it for the ML-DSA-44 fixture.

1. The directory authority signs an ML-KEM-1024 key commitment. A separate local
   account relays it, and Solidity verifies the signature before updating state.
2. A sender reads the active record from the directory and hashes downloaded
   public-key bytes before using them. Neither the transport nor a key
   distribution service is implemented: the demo simulates the download.
3. The sender encapsulates and encrypts a synthetic payload off-chain. The
   recipient reads the active record and decrypts the envelope off-chain.
4. The demo checks key substitution, rotation, and revocation. It rejects the
   old envelope under the new version, and confirms the new key can receive.

## Example gas receipts on stock Anvil

| Directory authorization | Publish | Rotate | Revoke |
|---|---:|---:|---:|
| Raw ML-DSA-87 | 12,644,125 | 12,569,907 | 12,557,956 |
| SLH-DSA-SHA2-128s | 1,039,734 | 961,114 | 941,802 |

Includes the relayer transaction and the on-chain signature check. Deployment
is separate. The sample's 50-byte message produced a 1,646-byte off-chain
envelope. None of those envelope bytes incurs calldata gas in this workflow.
## Wire and scope

The wire is a fixed 1,568-byte ML-KEM ciphertext, 12-byte GCM IV, 16-byte
GCM tag, then zero to 65,536 encrypted payload bytes. Directory metadata is
not in this wire: the caller reads the current tuple from the pinned directory.
An ABI-encoded transcript binds the protocol domain, chain ID, directory address,
record version, suite, commitment, expiry, and then the KEM ciphertext and IV.
The transcript digest (SHA-384) goes into HKDF-SHA-384; the full transcript is AES-256-GCM associated data.
Decryption returns no plaintext unless the tag verifies. Only the public record,
signature, and transaction metadata go on-chain. See [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final)
and [NIST SP 800-227](https://csrc.nist.gov/pubs/sp/800/227/final) for the KEM
primitive and its security assumptions; this envelope is an unaudited PoC, not
a standardized protocol or a NIST-validated implementation.

The directory authenticates a commitment under a **known** authority and local
chain. It does not authenticate the sender: anyone who has the public key can
send an envelope. There is no forward secrecy, sender key confirmation,
same-version replay protection, or production RPC/finality policy. Rotation and
revocation stop acceptance by the demo's current-record policy; they do not make
old ciphertexts undecryptable with old keys. The EVM transaction envelope still
uses ordinary local EVM accounts; this is not a quantum-safe Ethereum stack.
Never deploy with funds or use this demo to protect real messages.
