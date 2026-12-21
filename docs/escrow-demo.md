# X deposits, Z claims

```powershell
npm ci --ignore-scripts
npm run demo:escrow
npm run demo:escrow -- ml-dsa-44
npm run demo:escrow -- slh-dsa-sha2-128s
```

On a disposable, stock Anvil Osaka chain, **X deposits 1.25 test ETH; Z
claims exactly 1.25 test ETH**. The claim uses the same Solidity adapter as
the key-directory demo. No EVM changes, deployed network, or real funds.

1. The demo deploys a one-payment escrow with the expected X, Z, amount Y,
   refund time, and X's chosen post-quantum authorization key pinned. In a
   real flow X would verify the full deployment configuration before funding.
2. X calls `deposit()` with exactly Y. A separate PQ key, held for X in
   this demo, signs the claim. The signed bytes bind the chain, escrow
   address, verifier profile, instance salt, nonce and signature deadline,
   plus X, Z, Y and the refund time.
3. Z submits the signed claim. The escrow checks the caller and the
   signature, then transfers exactly Y to Z. The demo reconciles balances
   including transaction fees, not just events. Z pays the claim's gas.
4. A second funded escrow demonstrates the other outcome: if the claim
   window expires, only X can refund it. At the cutoff the claim window
   is closed and the refund window opens.

The runner checks that funding by another account, a wrong deposit amount,
a claim without funding, altered signed terms, a wrong claimant, signature
reuse on another escrow, a second claim, and refund by another account
are rejected. The state is finalized before the ETH transfer; a failed
transfer reverts so the contract can be retried where appropriate.

## Local gas receipts

| Claim authorization | Deposit | Claim | Timeout refund |
|---|---:|---:|---:|
| Raw ML-DSA-87 | 45,268 | 12,593,596 | 34,825 |
| [Packed ML-DSA-44](mldsa44-osaka.md) | 45,268 | 1,451,872 | 34,825 |
| [Parallel ML-DSA-44](mldsa44-parallel.md) | 45,268 | 916,341 | 34,825 |
| SLH-DSA-SHA2-128s | 45,268 | 1,009,297 | 34,825 |

Sample receipts include transaction and verifier costs but not deployment.
The signature profiles target different NIST security categories; this
is not a comparison at equal security.
This is **public escrow with PQ claim authorization**, not an anonymous
transfer or a quantum-safe Ethereum account. X, Z, Y and the claim are
visible on-chain; normal Ethereum transactions still authorize the X and Z
account actions. Neither ML-KEM nor a ZK proof is needed for this flow.
The contract is unaudited and intentionally limited to chain ID 31337.
