# ML-DSA-44 below 1M gas on Osaka

Stock Geth v1.17.10 admitted and mined **18 single actions, six signed
batches and 18 deployment transactions** across three fresh ML-DSA-44 keys.
The most expensive single action used **925,183 gas**. Each action and batch
had a signed gas limit of 999,999. These are full receipts including calldata,
verification, events and storage updates. See the [three Geth reports](mldsa44-parallel-optimized.json).
The [three-account simulation](accounts44.md) measures native ETH payments separately.

## Gas by transaction

| Client | ADD 7 | SUB 3 | Eight instructions | Signed bytes, single / batch |
|---|---:|---:|---:|---:|
| CounterService | 924,597–925,183 | 890,357–892,079 | 949,420–950,766 | 3,671 / 4,119 |
| PackedCounterService | 915,906–918,750 | 882,918–884,247 | 888,912–889,512 | 3,447 / 3,447 |
| Standalone PQAdapter | 916,086–917,591 | 883,830–884,839 | Single instructions only | 3,415 / — |

Each client started with an empty counter. The first ADD set it to 7.
SUB brought it to 4. Each batch then applied four ordered ADD/SUB pairs
under one ML-DSA-44 signature, ending at value 20 and nonce 3. The packed
batch used **111,114–111,189 gas per instruction**.

State matters. In a separate Anvil test, the ABI batch was the first
transaction on an empty counter and used 985,159 gas. Its packed counterpart
used 922,302. These measurements apply to the tested payloads and starting
states. Longer messages and other services can exceed 1M.

## Deployment

| Component | Runtime bytes | Gas to deploy | Setup with one client |
|---|---:|---:|---:|
| Parallel helper | 6,897 | 1,528,547 | |
| MLDSA44ParallelProfile | 12,921 | 2,806,368 | |
| Packed public key | 14,785 | 3,250,210–3,250,318 | |
| CounterService | 2,394 | 583,691 | 8,168,816–8,168,924 |
| PackedCounterService | 2,530 | 613,455 | 8,198,580–8,198,688 |
| PQAdapter | 2,280 | 561,991 | 8,147,116–8,147,224 |

Setup includes the helper, verifier, key and one client across four deployment
transactions. The first three cost **7,585,125–7,585,233 gas** together.
Sharing them across all three clients brings the six-deployment total to
**9,344,262–9,344,370 gas**. The helper and verifier can also serve multiple keys.

The [previous parallel helper](mldsa44-parallel.json) occupied 10,748 bytes
and cost 2,349,826 gas to deploy. The new helper saves **821,279 gas** by
storing one copy of each round constant, computing reciprocals per group
and retaining repeated constants on the stack. Compared with the
[row-packed baseline](mldsa44-osaka.md), standard counter setup now saves
about **5.26M gas (39%)**. The comparisons use different fresh keys.

## Integration

The [profile](../contracts/framework/MLDSA44ParallelProfile.sol) verifies pure
ML-DSA-44 with the empty context. Its ID is
`keccak256("ML-DSA-44/Fireblocks/parallel/v1")`. Deploy the bytes from
`kernel44()` with `runtimeInitcode`, then deploy the profile with that
helper address. The profile checks the helper's runtime hash during
construction and verification. Use the reviewed profile code hash, profile
ID, key address, expected key hash and a fresh salt when constructing a service.

Call [prepareParallel44](../scripts/parallel44.mjs) once per public key.
It uses the pinned Fireblocks expander, folds the inverse transform's scale
into the public coefficients and packs each group of five into 115 bits.
The previous profile and this one both use 14,785 bytes, but their layouts
differ. Derive a new blob from the intended public key and pin its exact
hash. Length alone cannot establish the key's identity or encoding.

```js
const prepared = prepareParallel44(publicKey)
// Deploy prepared.key as runtime with the leading STOP included.
const message = getBytes(await service.signingMessage(nonce, deadline, action))
const signature = sign(null, message, privateKey)
const authorization = prepared.envelope(message, signature)
await (await service.connect(relayer).execute(nonce, deadline, action, authorization)).wait()
```

The signer can send the standard signature to a relayer that has the public
key and message. The relayer can compute every checkpoint without the
private key. Its Ethereum account pays gas and has no signature authority.
For the standalone adapter, use its opcode and operand arguments and the
domain `keccak256("PQAdapter.MLDSA44.parallel.v1")`.

## What the verifier checks

The [helper generator](../scripts/runtime44.mjs) emits ordinary Osaka EVM
bytecode. Its only operations are a four-state Keccak-f permutation and
two batched number-theoretic transforms. The forward transform uses five
51-bit lanes for the four response polynomials and the challenge. The
inverse uses four 64-bit lanes for the resulting rows. The profile checks
the response norm and hint encoding, computes the matrix product, applies
the hints and compares the reconstructed challenge with the signed one.

SHAKE256 absorption is split into groups that can run concurrently. The
relayer supplies intermediate states so the verifier can start each group
immediately. The verifier recomputes each boundary, including all 25 lanes
of every full state. It checks the prescribed digest lengths for the message
representative and final challenge. A different checkpoint invalidates the
authorization. The first 2,420 bytes are the unchanged ML-DSA-44 signature.

| Authorization byte offsets, end exclusive | Contents |
|---|---|
| 0–2,420 | Standard ML-DSA-44 signature |
| 2,420–2,620 | First SHAKE state for sampling the challenge |
| 2,620–2,684 | 64-byte message representative |
| 2,684–2,884 | State after three blocks of the final hash |
| 2,884–3,084 | State after six blocks of the final hash |
| 3,084–3,284 | Message prefix state, required only for messages of at least 342 bytes |

Checkpoints encode each Keccak lane as a big-endian 64-bit integer. The
extra 664 or 864 bytes increase calldata costs. They let the verifier
process the tested single actions in three rounds of four parallel
permutations. Every permutation runs all 24 Keccak-f rounds. The longer
ABI batch uses four groups of parallel permutations.

## Reproduce

Use Node 26, Python 3, stock Geth v1.17.10 and its matching source tree.
Set `GETH` to the executable path and `GETH_SRC` to the source directory.
From the repository root in a POSIX shell, run

```sh
npm ci --ignore-scripts
mkdir -p out
run=$(mktemp -d out/parallel-44.XXXXXX)
PQ_44_FAST_REPLAY="$run/transactions.json" npm test
python3 -B scripts/geth-44.py --geth "$GETH" \
  --geth-params "$GETH_SRC/params/protocol_params.go" \
  "$run/transactions.json" > "$run/geth.json"
```

To compare saved counter receipts offline, run

```sh
python3 -B scripts/geth-44.py --costs docs/mldsa44-parallel-optimized.json
python3 -B test/test_costs44.py
```

`actionCosts` excludes deployment. Each row reports the full mined gas,
signed size and pool headroom for one transaction. A batch of eight shares
that receipt, so `gasPerAction` is its full gas divided by eight. New Geth
runs include the fee in wei at the block's effective gas price. Historical
receipts without a recorded gas price omit the fee.

The tests compile with solc 0.8.30, via IR, 10,000 optimizer runs and Osaka.
[Kernel tests](../test/kernel44.mjs) compare the packed lanes against Keccak
and scalar transform references. [Integration tests](../test/packed44.mjs)
check 5,120 key coefficients, compare signatures against the original
Fireblocks verifier across 23 message lengths and exercise altered
checkpoints, signatures, messages, key bindings and replay rejection.

The [Geth runner](../scripts/geth-44.py) starts a disposable Osaka chain
with standard system contracts and funded local accounts. It submits each
signed transaction through the pool, checks pending admission and mines it
as the only transaction in its block. It verifies gas, deployment hashes,
events, nonces and values against the Anvil run. This public test adapter
has not had an independent audit.

## Application demos

The ML-DSA-44 demo option uses this profile. These separate Anvil Osaka
runs are excluded from the Geth totals.

```sh
npm run demo -- ml-dsa-44
npm run demo:escrow -- ml-dsa-44
npm run demo:vault -- ml-dsa-44
```

The [directory](adapter-demo.md) used 970,221 gas for publication. The
[escrow](escrow-demo.md) claim used 916,341. The [vault](deep-vault-demo.md)
withdrawals used 898,294–922,864 gas.
