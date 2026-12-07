# Deep vault: one deposit, multiple withdrawals

```powershell
npm ci --ignore-scripts
npm run demo:vault
npm run demo:vault -- slh-dsa-sha2-128s
```

This is an adapter test workload on a disposable, stock Anvil Osaka chain.
X deposits **1.25 test ETH once**. The pinned PQ key can authorize any
positive amount up to the remaining deposit, in wei, and name a different
recipient for each payment. The demo pays **0.20 to Z, 0.35 to W, and 0.70 to Z**.
The tracked balance goes **1.25 → 1.05 → 0.70 → 0**.

The signed action binds the amount and recipient. The shared adapter binds that
action to the vault, verifier profile, chain, instance salt, nonce and deadline.
A separate account can relay the signature and pay gas, but cannot redirect the
payout. The vault deducts the amount before transferring it; if the transfer
fails, the entire withdrawal, including the nonce update, reverts. The runner
checks on-chain payout balances, remaining funds, expired signatures, wrong-key
signatures, altered amounts or recipients, overdraws, and replay rejection.

**Scope:** Public test transfers, not a privacy system or custody product.
There is deliberately no depositor override, key rotation, recovery, or timeout
refund: a lost signing key strands the balance. Authorizations consume one
ordered nonce each; this does not issue transferable shares or independent
bearer notes. Do not use real funds. The original single-payout escrow is
unchanged and remains available as a separate test.
