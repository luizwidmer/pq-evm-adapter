# Three ML-DSA-44 accounts on local Osaka

A deposited 10 test ETH and withdrew 6. B and C each withdrew 2. The
three accounts ended at zero. Stock Geth v1.17.10 admitted and mined all
16 transactions in each of three fresh runs, including eight deployments
per run. The table shows the median run by total gas, the first entry in
the [final receipt reports](accounts44-rounds.json). All three produced the
same balances. These accounts hold public native ETH on local chain 31337.

## Private ledger bridge

[BridgeAccount44](../demo/BridgeAccount44.sol) adds one signed action to
[Account44](../demo/Account44.sol). Its 128-byte action encodes the funding
tag, pinned ledger address, amount in wei and hash of the complete ledger
call. Deposits and regular payments share a nonce and deadline
checks. A failed ledger call reverts the payment and nonce change.

The original `depositETH` call carries an individual ML-DSA-87 signature.
The pool uses `fundPairLeg(bytes32)` with the same batch digest for both
10 ETH payers. Two registered owners separately approve the entire batch
with ML-DSA-87. The ledger accepts each leg only while collecting its
authorized pair. See `demo/private-ledger/bridge/pool.md` in the ledger
checkout for the scope of the privacy guarantee and the Geth replay.

Keep `pq-private-ledger` and `pq-evm-adapter` in the same directory.
After the PQLJ 46 build described in the ledger's
`demo/private-ledger/bridge/README.md`, run the following from the ledger
repository with a fresh output path.

```sh
npm run demo:bridge -- out/bridge/abc.json
python3 -B demo/private-ledger/bridge/geth.py --geth "$GETH" --geth-params "$GETH_PARAMS" out/bridge/abc.json
```

The ledger holds 10 native test ETH through four private spends. Each
exit requires ML-DSA-87 approval and a private ML-DSA-44 proof for each
redeemed note. The adapters then pay out 6, 2 and 2 ETH with ordinary
ML-DSA-44 payment actions. The public-account measurements below apply
to the original simulation.

## Optimization rounds

| Build | All deployments | Seven signed payments | Deposit | Total |
|---|---:|---:|---:|---:|
| [Original](accounts44.json) | 16,756,993 | 6,449,823 | 22,479 | 23,229,295 |
| Compact payments | 16,826,140 | 6,399,494 | 22,479 | 23,248,113 |
| Compact payments and smaller helper | 16,004,897 | 6,323,878 | 22,479 | 22,351,254 |

The final median saved **878,041 gas (3.78%)**. The original and final
figures each use the median of three fresh key sets. The intermediate
row uses one run. Keys, signatures and calldata vary between runs.

1. A 20-byte recipient followed by a 12-byte amount in wei fits one word.
   The signed message shrank from 352 to 320 bytes, below the verifier's
   342-byte checkpoint boundary. This saves one 200-byte checkpoint.
   Each signed transaction fell from 3,671 to 3,447 bytes including ABI padding.
   The original 64-byte ABI payment remains valid and the encoder uses it
   above the uint96 maximum. The extra decoder raised setup costs enough
   that this change alone cost 18,818 more gas over the full run.
2. The [helper](../scripts/runtime44.mjs) stores each transform coefficient
   once and computes its reciprocal once per group. It broadcasts each
   64-bit round constant across four lanes and reuses stack values.
   Deployment fell from 2,349,826 to 1,528,547 gas. The 2,420-byte ML-DSA-44
   signature and the verification checks are unchanged.

Across the three final runs, the total ranged from 22,348,946 to 22,354,201
gas. All 21 signed payments used 888,189–914,441 gas, with a transaction
gas limit of 999,999. The earlier single trial of the new helper and a
repeat of the median fixture are excluded from these ranges.

## Median run

| Action | A held | B held | C held | Total withdrawn | Gas |
|---|---:|---:|---:|---:|---:|
| Deploy the shared verifier and three accounts | 0 | 0 | 0 | 0 | 16,004,897 |
| A deposits 10 ETH | 10 | 0 | 0 | 0 | 22,479 |
| A sends B 3 ETH | 7 | 3 | 0 | 0 | 904,636 |
| A sends C 3 ETH | 4 | 3 | 3 | 0 | 890,510 |
| B sends C 1 ETH | 4 | 2 | 4 | 0 | 906,734 |
| C sends A 2 ETH | 6 | 2 | 2 | 0 | 906,771 |
| A withdraws 6 ETH | 0 | 2 | 2 | 6 | 888,189 |
| B withdraws 2 ETH | 0 | 0 | 2 | 8 | 913,224 |
| C withdraws 2 ETH | 0 | 0 | 0 | 10 | 913,814 |

## Who paid

The deployer paid for the shared helper and verifier (4,334,915 gas) and
three key blobs and account contracts (11,669,982 gas). A's funding wallet
paid for the deposit. A separate relayer paid for the four transfers and
three withdrawals. Gas never came out of the deposited principal.

| Payer | Gas used | Fee in local test ETH |
|---|---:|---:|
| Deployer | 16,004,897 | 0.025997252358209206 |
| A | 22,479 | 0.000030330446282598 |
| Relayer | 6,323,878 | 0.007692768873852829 |
| Total | 22,351,254 | 0.033720351678344633 |

Fees use the effective gas price of each local Geth receipt. The deposit,
transfers and withdrawals together used 6,346,357 gas.

## Defensive review

### Authorization and verification

Each [demo account](../demo/Account44.sol) has a distinct ML-DSA-44 key,
salt and nonce. The accounts share the [parallel verifier](mldsa44-parallel.md).
Every debit requires its own ML-DSA-44 authorization covering the account,
recipient, amount, nonce and deadline. Ordinary Ethereum accounts submit
deployments, fund the initial deposit and relay signed actions.

The [account tests](../test/accounts44.mjs) independently encode the
authorization and check two accounts with the same key and salt. Changing
the account address, amount, deadline or wire encoding invalidated the
signature. Both encodings worked when signed individually. Tests also
covered expiry, replay, the uint96 boundary and invalid payment lengths.
The [simulation](../demo/accounts.mjs) checks wrong-key, changed-recipient
and insufficient-funds rejection. The [kernel tests](../test/kernel44.mjs)
compare outputs to scalar transforms and an independent Keccak implementation.
The [profile tests](../test/packed44.mjs) check the key layout, helper pin,
checkpoint bytes and signature decisions against the original verifier.

### Accounting and rollback

On Anvil, a signed payment to a contract without a payable receiver reverted
with no logs. The account retained its balance and nonce. A valid payment
then used that nonce exactly once. On Geth the [runner](../scripts/geth-44.py)
decoded each mined payment independently, checked admission, deployed code,
events, gas and nonces, and reconciled balances and fees down to the wei.
Replaying the median fixture on another fresh node produced an identical report.

These are local functional and regression checks. They rely on provisioning
the intended key, verifier and code hashes. They do not establish production
readiness or cover key custody. There has been no independent audit.
Use only test ETH.

## Reproduce

From the adapter root with Node 26 and Python 3, run

```sh
npm ci --ignore-scripts
npm test
npm run demo:accounts
```

The local demo reports signed transaction sizes, minimum pool headroom
and exact network fees in wei for the deployer, A and the relay. A's
10 ETH deposit is separate from the fees. At each checkpoint the demo
reads balances and nonces together at the same mined block and reconciles
them with the receipt fees. Local gas prices are specific to this test chain.

For the Geth replay, set `GETH` to the v1.17.10 binary and `GETH_SRC` to its
matching source tree. Use a fresh output path for the local signed transactions.

```sh
mkdir -p out
run=$(mktemp -d out/accounts44.XXXXXX)
PQ_44_ACCOUNTS_REPLAY="$run/transactions.json" npm run demo:accounts
python3 -B scripts/geth-44.py --geth "$GETH" \
  --geth-params "$GETH_SRC/params/protocol_params.go" \
  "$run/transactions.json" > "$run/geth.json"
```
