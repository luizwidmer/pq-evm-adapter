# ML-DSA-44 on stock Osaka

These are the row-packed baseline results. The current ML-DSA-44 demo
uses the [parallel profile](mldsa44-parallel.md) with a different key layout.

Five fresh ML-DSA-44 keys, five isolated chains and **70 successful transactions**
on stock Geth 1.17.10. The [receipt summaries](mldsa44-osaka.json) include
the transaction and block hashes, pool admission, deployed code hashes and
sizes, gas, event checks and final state after each action.

## What changed

- [MLDSA44PackedProfile](../contracts/framework/MLDSA44PackedProfile.sol)
  implements the profile interface directly. This removes the wrapper
  deployment and its call into a second verifier. It retains the pinned
  Keccak helper and the vendor signature decoding, sampling and NTT routines.
- [Key preparation](../scripts/mldsa44.mjs) packs each public coefficient
  into 23 bits. The verifier copies one row at a time and reads the packed
  coefficients during multiplication. This cuts the deployed key from
  20,545 to **14,785 bytes**, a 28% reduction.

The fifth run included a separate Anvil 1.7.1 control using the same public
key, helper, initcode builder, salt and standard counter. The original
expanded verifier and wrapper required 15,201,124 gas for setup. The packed
profile required 13,424,048 on both Anvil and Geth, **saving 1,777,076 gas
(11.7%)**. The key saved 1,184,297 gas and the verifier plus profile saved
592,863. The remaining difference comes from the counter's deployment calldata.

## Deployment gas on Geth

Each component was deployed by its own signed transaction. The helper and
profile can be reused across keys. All three clients in a run used the same
key and profile. The setup column counts the helper, profile and key once
plus the selected client.

| Component | Runtime bytes | Deployment gas | Setup with one client |
|---|---:|---:|---:|
| Keccak helper | 21,622 | 4,716,316 | |
| ML-DSA-44 profile | 22,602 | 4,873,751 | |
| Packed public key | 14,785 | 3,250,138–3,250,222 | |
| CounterService | 2,394 | 583,747–583,759 | 13,423,952–13,424,048 |
| PackedCounterService | 2,530 | 613,511–613,523 | 13,453,716–13,453,812 |
| PQAdapter | 2,250 | 554,838–554,850 | 13,395,043–13,395,139 |

Deploying **all six contracts** took 14,592,301–14,592,421 gas in total.

## Signed actions on Geth

These ranges include calldata, verification, events and state writes.
The two counter services differ in instruction encoding. Both use the same
packed public key. Each batch has one signer, one signature and one nonce.

| Client | ADD 7 | SUB 3 | Eight actions in one transaction | Signed bytes, single / batch |
|---|---:|---:|---:|---:|
| CounterService, ABI | 1,459,059–1,461,765 | 1,426,973–1,429,124 | 1,554,135–1,556,650 | 2,807 / 3,255 |
| PackedCounterService | 1,419,605–1,422,479 | 1,384,604–1,387,721 | 1,390,659–1,393,341 | 2,775 / 2,775 |
| Standalone PQAdapter | 1,418,458–1,420,461 | 1,383,824–1,385,124 | Single instructions only | 2,743 / — |

Each client started at zero. ADD and SUB yielded 7 and 4. The two batch
clients then executed four ordered ADD/SUB pairs and ended at value 20,
nonce 3. The packed batch averaged 173,832–174,168 gas per instruction.
These samples include a first write to an empty counter for ADD. The batch
starts from a populated counter. Gas varies with state and signed bytes.

## Key provisioning and authorization

Generate an ML-DSA-44 key pair and supply its public KeyObject to
`packedKey44`. Only the 1,312-byte public key goes to the pinned Fireblocks
Python expander. The packer checks that each coefficient is below 8,380,417.
The resulting runtime starts with STOP and the 64-byte public key digest
`tr`. Each of the four 3,680-byte rows contains four matrix polynomials
followed by the corresponding transformed public vector polynomial. Each
polynomial contains 32 big-endian groups of eight 23-bit coefficients,
with lane zero in the least significant bits.

Deploy the bytes returned by `helper44()` and `packedKey44(publicKey)` using
`runtimeInitcode`. Deploy the profile with the helper address. Pin the
profile ID `keccak256("ML-DSA-44/Fireblocks/rows-23/v1")`, the reviewed
profile's runtime hash and the key blob hash in the service. Provisioners
must derive the blob from the intended public key. The contract checks
length and code identity but does not redo key expansion.

The standalone [PQAdapter](../contracts/PQAdapter.sol) fixes the key format
and [signing domain](design.md) at construction. New services authorize
only pure ML-DSA-44 with empty context and a 2,420-byte signature over
`signingMessage`. A separate Ethereum account relays the transaction and
pays gas. Its ordinary transaction signature confers no action authority.
This is a public, unaudited adapter workload on local chain 31337.

## Reproduce

Use Node 26, Python 3, the repository lockfile, stock Geth v1.17.10 and
the matching source tree. Set `GETH` to the executable and `GETH_SRC` to
the source directory. Run from the repository root in a POSIX shell.

```sh
npm ci --ignore-scripts
mkdir -p out
run=$(mktemp -d out/ml-dsa-44.XXXXXX)
PQ_44_REPLAY="$run/transactions.json" npm test
python3 -B scripts/geth-44.py --geth "$GETH" \
  --geth-params "$GETH_SRC/params/protocol_params.go" \
  "$run/transactions.json" > "$run/geth.json"
```

The [integration test](../test/packed44.mjs) compiles with solc 0.8.30,
via IR, 10,000 optimizer runs and Osaka. It checks all 5,120 coefficients
and compares signature results with the original verifier at nine message
lengths. Additional Anvil checks cover incorrect keys, helper changes,
malformed signatures, mismatched configurations and replay. The optional
fixture contains signed local transactions and expected public results.
Each run needs a new output path.

The [Geth runner](../scripts/geth-44.py) checks the client version and
source file digest, starts a disposable node and submits the same signed
bytes through its transaction pool. It checks one pending transaction per
block, successful inclusion, identical gas and logs, runtime hashes and
the two counter storage slots. The genesis funds the test accounts and
installs standard system contracts. All application code arrives through
the pool. Replaying the fourth and fifth fixtures on clean chains reproduced
both reports byte for byte. The five-run totals exclude those repeats.

## Application demos

The directory, escrow and vault also passed with the packed profile on
local Anvil Osaka. These are separate from the 70 Geth receipts. The
commands below now run the parallel profile.

```sh
npm run demo -- ml-dsa-44
npm run demo:escrow -- ml-dsa-44
npm run demo:vault -- ml-dsa-44
```

See the [directory](adapter-demo.md), [escrow](escrow-demo.md) and
[vault](deep-vault-demo.md) for their individual gas measurements.
