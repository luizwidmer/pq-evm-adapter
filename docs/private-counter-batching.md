# Private ordered counter batches

The batch proves multiple applications of the [same private counter transition](private-counter-proof.md).
Each step verifies the old leaf and its replacement using the same sibling
path, then feeds the computed next root to the following step. The public claim
is the initial root, final root and ordered indices. Values, paths, and
intermediate roots are not public inputs. When a leaf is updated twice the
second witness must reflect the first update and every intervening write.
This preserves the existing hash encoding and the no-overflow constraint.
It is not a batch of individual proofs, nor an aggregation of user signatures.

## Native benchmark

Release-mode Windows samples, eight Rayon threads, same pinned Binius64
revision, same nominal soundness target. Gas is the **estimated raw proof
calldata floor** under [EIP-7623](https://eips.ethereum.org/EIPS/eip-7623),
including base transaction gas but excluding the public inputs, application
signature and ABI overhead. EVM verification and transaction submission were
not measured.

| Ordered updates | FRI rate (log inverse) | Proof bytes | Prove | Native verify | Calldata floor total | Per update |
|---:|---:|---:|---:|---:|---:|---:|
| 1 | 2 | 301,680 | 274 ms | 83 ms | 12.05M | 12.05M |
| 2 | 2 | 306,288 | 322 ms | 92 ms | 12.24M | 6.12M |
| 4 | 2 | 310,896 | 420 ms | 104 ms | 12.42M | 3.11M |
| 8 | 2 | 315,504 | 612 ms | 132 ms | 12.60M | 1.58M |
| 16 | 2 | 342,880 | 1,037 ms | 175 ms | 13.69M | 0.86M |
| 8 | 3 | 295,696 | 920 ms | 130 ms | 11.81M | 1.48M |

At the baseline rate, one 16-update proof is 13.7% bigger than one update's
proof, but the floor **per update is about 93% lower** than sending 16 separate
proofs. This does not mean it can execute on Ethereum. The proof still exceeds
[Geth's 128 KiB ordinary transaction-pool limit](https://github.com/ethereum/go-ethereum/blob/master/core/txpool/legacypool/legacypool.go),
and no on-chain verifier for this transcript is integrated. Do not add the floor
to execution gas; the fee rule takes the greater of the floor and the usual
execution-plus-data calculation. The floor does not estimate verifier gas.

All samples passed. The tests reject a wrong final root, reordered indices,
and corrupted proof data. When the same index recurs, the circuit test rejects
using its old value and path again. The independent ethers fixture generator
recomputes the entire tree at every step. Public indices are not proof of
private application state if observers know the starting values. A future EVM
wire format must sign the exact ordered claim, use a pinned verifier, exclude
witness data, and commit the final root only after the entire proof is verified.
No mainnet or testnet changes were made.

## Reproduce

From the project root with the normal Node dependencies and Rust 1.95.0 installed:

```powershell
$env:PQ_BINIUS_BATCH_SIZE = '8'
$env:PQ_BINIUS_LOG_INV_RATE = '2'
$env:RAYON_NUM_THREADS = '8'
pwsh -File research/private-counter/run.ps1
```

Supported batch sizes: 1, 2, 4, 8, 16. Unset `PQ_BINIUS_BATCH_SIZE` to run
the original single-transition case without the optional batch benchmark.
