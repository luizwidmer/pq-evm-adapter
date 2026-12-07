# Optional hash-only ML-DSA-87 public key

The opt-in counter stores an immutable 32-byte commitment to the compressed
FIPS 204 public key instead of deploying its bytes. Each verification supplies
the 2,592-byte public key, checks its length and hash, then uses the same raw
SKALE ML-DSA-87 verifier as the blob-backed baseline. No private key goes on
chain. This is not the separate registered verifier cache, and neither path
changes the EVM. The existing framework, defaults and vendor code are unchanged.

| Full transaction on Osaka | Stored public key | Hash-only key witness |
|---|---:|---:|
| Shared verifier profile deployment | 3,225,832 gas | 3,205,619 gas |
| Counter deployment | 583,827 gas | 571,024 gas |
| New key blob deployment (omit if reused) | 613,807 gas | None |
| First signed ADD | 12,604,804 gas | 12,639,762 gas |
| Eight ADDs, one signature | 12,792,239 gas | 12,835,666 gas |
| First ADD calldata | 4,900 B | 7,556 B |
| Eight-ADD calldata | 5,348 B | 8,004 B |

**Decision:** Excluding the shared verifier profiles, hash-only saves **626,610
gas up front** with a fresh key blob and adds **34,958 gas** on this first
ADD or **43,427 gas** for this eight-action batch. At those sample rates,
storing a fresh key pays for itself around **15–18 verification transactions**.
This is an extrapolation, not a measured run at the crossover. If an existing
blob can be reused, the initial difference shrinks to **12,803 gas** and the
stored mode is cheaper after one verification at either sample rate. The
extra 2,656 bytes include 64 bytes of ABI overhead; exact data gas and
execution vary by signature. This is a deployment optimization for infrequent
keys, not a lower-cost verifier.

The fixture uses one key, the identical action bytes and matching initial
state, with separate contract and profile domains and therefore separate
signatures. The test checks identical counter values, nonces and event data;
wrong/short keys, short signatures, changed actions, cross-mode signatures,
and replay are rejected. There is no automatic fallback. Local chain only;
no audit or production deployment.

Run the default Windows suite with `npm test`, or isolate this case with:

```powershell
node --no-flush-liftoff-code --no-wasm-tier-up --no-wasm-lazy-compilation --test --test-isolation=none --test-name-pattern="key witness" test/adapter.test.mjs
```
