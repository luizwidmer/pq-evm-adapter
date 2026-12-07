import assert from 'node:assert/strict';
import { sign } from 'node:crypto';
import { AbiCoder, formatEther, getBytes, parseEther } from 'ethers';

export async function demoEscrow({ provider, deployEscrow, authority, mode, gas }) {
  const x = await provider.getSigner(2);
  const z = await provider.getSigner(3);
  const other = await provider.getSigner(4);
  const from = await x.getAddress();
  const to = await z.getAddress();
  const amount = parseEther('1.25');
  const cutoff = BigInt((await provider.getBlock('latest')).timestamp) + 600n;
  const escrow = await deployEscrow(from, to, amount, cutoff);
  const deadline = cutoff - 1n;
  const action = await escrow.claimAction();
  const authorization = async (contract, bytes) => sign(null,
    getBytes(await contract.signingMessage(0n, deadline, bytes)), authority);
  const signature = await authorization(escrow, action);
  const reject = (promise, name) => assert.rejects(promise, e => e.revert?.name === name);
  const balance = async address => BigInt(await provider.send('eth_getBalance', [address, 'latest']));
  const mine = async promise => {
    const receipt = await (await promise).wait();
    assert.equal(receipt.status, 1);
    return receipt;
  };
  const deposit = contract => contract.connect(x).deposit({ value: amount });

  await reject(escrow.connect(z).execute.staticCall(0n, deadline, action, signature, gas), 'WrongState');
  await reject(escrow.connect(other).deposit.staticCall({ value: amount }), 'WrongCaller');
  await reject(escrow.connect(x).deposit.staticCall({ value: amount - 1n }), 'WrongAmount');

  const xBefore = await balance(from);
  const deposited = await mine(deposit(escrow));
  assert.equal(xBefore - await balance(from) - deposited.fee, amount);
  assert.equal(await balance(escrow.target), amount);
  await reject(escrow.connect(x).deposit.staticCall({ value: amount }), 'WrongState');
  await reject(escrow.connect(x).refund.staticCall(), 'OutsideWindow');
  await reject(escrow.connect(other).execute.staticCall(0n, deadline, action, signature, gas), 'WrongCaller');

  const wrongAmount = AbiCoder.defaultAbiCoder().encode(
    ['bytes32', 'address', 'address', 'uint256', 'uint64'],
    [await escrow.CLAIM(), from, to, amount - 1n, cutoff]);
  await reject(escrow.connect(z).execute.staticCall(0n, deadline, wrongAmount,
    await authorization(escrow, wrongAmount), gas), 'WrongAction');

  const second = await deployEscrow(from, to, amount, cutoff);
  await mine(deposit(second));
  await reject(second.connect(z).execute.staticCall(0n, deadline, action, signature, gas), 'InvalidSignature');

  const zBefore = await balance(to);
  const claimed = await mine(escrow.connect(z).execute(0n, deadline, action, signature, gas));
  assert.equal(await balance(to) - zBefore + claimed.fee, amount);
  assert.equal(await balance(escrow.target), 0n);
  assert.equal(await escrow.state(), 2n);
  assert.equal(await escrow.nonce(), 1n);
  await reject(escrow.connect(z).execute.staticCall(0n, deadline, action, signature, gas), 'InvalidNonce');

  const secondSignature = await authorization(second, action);
  await provider.send('evm_setNextBlockTimestamp', [Number(cutoff)]);
  await provider.send('evm_mine', []);
  await reject(second.connect(z).execute.staticCall(0n, deadline, action, secondSignature, gas), 'Expired');
  await reject(second.connect(z).execute.staticCall(0n, cutoff, action, secondSignature, gas), 'OutsideWindow');
  await reject(second.connect(other).refund.staticCall(), 'WrongCaller');
  const refundBefore = await balance(from);
  const refunded = await mine(second.connect(x).refund());
  assert.equal(await balance(from) - refundBefore + refunded.fee, amount);
  assert.equal(await balance(second.target), 0n);
  assert.equal(await second.state(), 3n);
  await reject(second.connect(x).refund.staticCall(), 'WrongState');

  console.log(JSON.stringify({
    flow: 'deposit → PQ-authorized claim', chainId: 31337, authorization: mode,
    X: from, Z: to, escrow: escrow.target, depositedETH: formatEther(amount),
    receivedETHBeforeFees: formatEther(await balance(to) - zBefore + claimed.fee),
    escrowBalanceAfterClaimETH: formatEther(await balance(escrow.target)),
    gas: { deposit: Number(deposited.gasUsed), claim: Number(claimed.gasUsed), refund: Number(refunded.gasUsed) },
    checks: ['exact funding', 'recipient only', 'exact signed terms', 'no cross-escrow signature reuse',
      'no double claim', 'timeout refund only to X']
  }, null, 2));
}
