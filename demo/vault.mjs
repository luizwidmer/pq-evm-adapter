import assert from 'node:assert/strict';
import { generateKeyPairSync, sign } from 'node:crypto';
import { ZeroAddress, formatEther, getBytes, parseEther } from 'ethers';

export async function demoVault({ provider, deployVault, authority, mode, gas }) {
  const x = await provider.getSigner(2);
  const z = await provider.getSigner(3);
  const w = await provider.getSigner(4);
  const relayer = await provider.getSigner(1);
  const [from, zAddr, wAddr, relayAddr] = await Promise.all(
    [x, z, w, relayer].map(account => account.getAddress())
  );
  assert.equal(new Set([from, zAddr, wAddr, relayAddr]).size, 4);
  const value = parseEther('1.25');
  const vault = (await deployVault(from)).connect(relayer);
  const deadline = BigInt((await provider.getBlock('latest')).timestamp) + 600n;
  const signFor = async (nonce, action, key = authority, expiry = deadline) =>
    sign(null, getBytes(await vault.signingMessage(nonce, expiry, action)), key);
  const reject = (promise, name) => assert.rejects(promise, e => e.revert?.name === name);
  const balance = async address => BigInt(await provider.send('eth_getBalance', [address, 'latest']));
  const first = parseEther('0.2');
  const firstAction = await vault.withdrawalAction(zAddr, first);
  const firstSignature = await signFor(0n, firstAction);
  await reject(vault.execute.staticCall(0n, deadline, firstAction, firstSignature, gas), 'InsufficientFunds');
  await reject(vault.deposit.staticCall({ value }), 'InvalidDeposit');
  await reject(vault.connect(x).deposit.staticCall({ value: 0n }), 'InvalidDeposit');
  const deposit = await (await vault.connect(x).deposit({ value })).wait();
  assert.equal(deposit.status, 1);
  assert.equal(await balance(vault.target), value);
  assert.equal(await vault.remaining(), value);
  await reject(vault.connect(x).deposit.staticCall({ value }), 'InvalidDeposit');

  const invalidTerms = [[zAddr, 0n, 'InvalidWithdrawal'], [ZeroAddress, 1n, 'InvalidWithdrawal'],
    [vault.target, 1n, 'InvalidWithdrawal'], [zAddr, value + 1n, 'InsufficientFunds']];
  for (const [to, amount, expected] of invalidTerms) {
    const action = await vault.withdrawalAction(to, amount);
    await reject(vault.execute.staticCall(0n, deadline, action, await signFor(0n, action), gas), expected);
  }
  const wrongKey = generateKeyPairSync(mode).privateKey;
  await reject(vault.connect(x).execute.staticCall(
    0n, deadline, firstAction, await signFor(0n, firstAction, wrongKey), gas), 'InvalidSignature');
  for (const action of [
    await vault.withdrawalAction(wAddr, first), await vault.withdrawalAction(zAddr, first + 1n)
  ]) {
    await reject(vault.execute.staticCall(0n, deadline, action, firstSignature, gas), 'InvalidSignature');
  }
  const expired = BigInt((await provider.getBlock('latest')).timestamp) - 1n;
  await reject(vault.execute.staticCall(0n, expired, firstAction,
    await signFor(0n, firstAction, authority, expired), gas), 'Expired');
  assert.equal(await vault.remaining(), value);
  assert.equal(await vault.nonce(), 0n);

  const plan = [[zAddr, first], [wAddr, parseEther('0.35')], [zAddr, parseEther('0.70')]];
  const withdrawals = [];
  let rest = value;
  for (const [index, [to, amount]] of plan.entries()) {
    const nonce = BigInt(index);
    const action = await vault.withdrawalAction(to, amount);
    const signature = await signFor(nonce, action);
    const [before, feeBefore] = await Promise.all([balance(to), balance(relayAddr)]);
    const receipt = await (await vault.execute(nonce, deadline, action, signature, gas)).wait();
    assert.equal(receipt.status, 1);
    assert.equal(await balance(to) - before, amount);
    assert.equal(feeBefore - await balance(relayAddr), receipt.fee);
    rest -= amount;
    assert.equal(await balance(vault.target), rest);
    assert.equal(await vault.remaining(), rest);
    assert.equal(await vault.nonce(), nonce + 1n);
    await reject(vault.execute.staticCall(nonce, deadline, action, signature, gas), 'InvalidNonce');
    if (index === 0) {
      const oversized = await vault.withdrawalAction(zAddr, rest + 1n);
      await reject(vault.execute.staticCall(1n, deadline, oversized, await signFor(1n, oversized), gas),
        'InsufficientFunds');
      assert.equal(await vault.remaining(), rest);
      assert.equal(await vault.nonce(), 1n);
    }
    withdrawals.push({ to, amountETH: formatEther(amount), remainingETH: formatEther(rest),
      gas: Number(receipt.gasUsed) });
  }
  assert.equal(rest, 0n);
  const afterDrain = await vault.withdrawalAction(zAddr, 1n);
  await reject(vault.execute.staticCall(3n, deadline, afterDrain, await signFor(3n, afterDrain), gas),
    'InsufficientFunds');
  console.log(JSON.stringify({
    flow: 'one deposit, multiple PQ-authorized withdrawals', chainId: 31337, authorization: mode,
    X: from, relayer: relayAddr, vault: vault.target, depositETH: formatEther(value),
    depositGas: Number(deposit.gasUsed), withdrawals
  }, null, 2));
}
