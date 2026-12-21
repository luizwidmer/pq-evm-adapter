// SPDX-License-Identifier: MIT
import assert from 'node:assert/strict';
import { randomBytes, sign } from 'node:crypto';
import { AbiCoder, Contract, ContractFactory, ZeroAddress, getBytes, hexlify, id, keccak256 } from 'ethers';
import { accountFile, payment } from '../demo/accounts.mjs';
import { fast44File, fast44Id, kernel44, prepareParallel44 } from '../scripts/parallel44.mjs';
import { mlKey } from './packed44.mjs';

const abi = AbiCoder.defaultAbiCoder();
const full = (to, amount) => abi.encode(['address', 'uint256'], [to, amount]);
const rejects = (name) => (error) => error.revert?.name === name;
const limit = { gasLimit: 999_999n };

export async function checkAccount44(t, provider, contracts, deployRuntime) {
  const owner = await provider.getSigner(0);
  const relay = await provider.getSigner(1);
  const to = (await provider.getSigner(2)).address;
  const { publicKey, privateKey } = mlKey('ml-dsa-44');
  const prepared = prepareParallel44(publicKey);
  const key = await deployRuntime(owner, hexlify(prepared.key));
  const kernel = await deployRuntime(owner, hexlify(kernel44()));
  const deploy = async (file, name, ...args) => {
    const { abi, evm } = contracts[file][name];
    const factory = new ContractFactory(abi, '0x' + evm.bytecode.object, owner);
    const instance = await factory.deploy(...args);
    await instance.waitForDeployment();
    return new Contract(instance.target, abi, relay);
  };
  const profile = await deploy(fast44File, 'MLDSA44ParallelProfile', kernel);
  const salt = hexlify(randomBytes(32));
  const config = [
    profile.target,
    keccak256(await provider.getCode(profile.target)),
    key,
    keccak256(prepared.key),
    salt
  ];
  const account = await deploy(accountFile, 'Account44', ...config);
  const address = await account.getAddress();
  const deadline = BigInt((await provider.getBlock('latest')).timestamp + 3600);
  const initial = await provider.getBalance(to);
  await (await owner.sendTransaction({ to: address, value: 10n })).wait();
  const state = async (nonce, paid) => {
    assert.equal(await account.nonce(), nonce);
    assert.equal(await provider.getBalance(address), 10n - paid);
    assert.equal(await provider.getBalance(to), initial + paid);
  };

  // Construct the signed bytes independently of the contract's encoder.
  async function authorize(nonce, action, expiry = deadline) {
    const msg = abi.encode(
      ['bytes32', 'uint256', 'address', 'bytes32', 'bytes32', 'uint256', 'uint256', 'bytes'],
      [id('PQFramework.instruction.v1'), 31337, address, fast44Id, salt, nonce, expiry, action]
    );
    assert.equal(await account.signingMessage(nonce, expiry, action), msg);
    return prepared.envelope(msg, sign(null, getBytes(msg), privateKey));
  }

  const compact = payment(to, 3n);
  const legacy = full(to, 3n);
  const auth = await authorize(0n, compact);
  const attempt = (action, sig = auth) => account.execute.staticCall(0n, deadline, action, sig, limit);
  await t.test('signed action bytes, account domain, nonce and deadline', async () => {
    assert.equal(auth.length, 3084);
    assert.equal(compact, to.toLowerCase() + '0'.repeat(23) + '3');
    await attempt(compact);
    await assert.rejects(attempt(legacy), rejects('InvalidSignature'));
    await assert.rejects(attempt(payment(to, 4n)), rejects('InvalidSignature'));
    await assert.rejects(
      account.execute.staticCall(0n, deadline + 1n, compact, auth, limit),
      rejects('InvalidSignature')
    );
    await assert.rejects(
      account.execute.staticCall(0n, 0n, compact, await authorize(0n, compact, 0n), limit),
      rejects('Expired')
    );
    await assert.rejects(
      account.execute.staticCall(1n, deadline, compact, auth, limit),
      rejects('InvalidNonce')
    );
    // Hold key, salt, action and nonce constant. Only the account address changes.
    const other = await deploy(accountFile, 'Account44', ...config);
    await (await owner.sendTransaction({ to: other.target, value: 10n })).wait();
    await assert.rejects(
      other.execute.staticCall(0n, deadline, compact, auth, limit),
      rejects('InvalidSignature')
    );
    assert.equal(await other.nonce(), 0n);
    await state(0n, 0n);
  });

  await t.test('32-byte payments, original ABI and the uint96 boundary', async () => {
    const max = (1n << 96n) - 1n;
    assert.equal(payment(to, max), to.toLowerCase() + 'f'.repeat(24));
    assert.equal(payment(to, max + 1n), full(to, max + 1n));
    for (const action of [payment(to, max), payment(to, max + 2n)]) {
      await assert.rejects(attempt(action), rejects('InsufficientFunds'));
    }
    for (const len of [0, 31, 33, 63, 65]) {
      await assert.rejects(attempt(hexlify(Buffer.alloc(len, 1))), rejects('InvalidPayment'));
    }
    for (const encode of [payment, full]) {
      for (const action of [encode(ZeroAddress, 1n), encode(address, 1n), encode(to, 0n)]) {
        await assert.rejects(attempt(action), rejects('InvalidPayment'));
      }
    }
    await state(0n, 0n);
  });

  await t.test('a failed payout rolls back the nonce, ETH and events', async () => {
    // The verifier has no payable receive function.
    const action = payment(profile.target, 2n);
    const sig = await authorize(0n, action);
    await assert.rejects(attempt(action, sig), rejects('PaymentFailed'));
    const failed = await account.execute(0n, deadline, action, sig, limit);
    const receipt = await provider.getTransactionReceipt(failed.hash);
    assert.equal(receipt.status, 0);
    assert.equal(receipt.logs.length, 0);
    assert.equal(await provider.getBalance(profile.target), 0n);
    await state(0n, 0n);
    for (const { nonce, data, signature } of [
      { nonce: 0n, data: compact, signature: auth },
      { nonce: 1n, data: legacy, signature: await authorize(1n, legacy) }
    ]) {
      assert.equal(signature.length, nonce === 0n ? 3084 : 3284);
      const args = [nonce, deadline, data, signature, limit];
      const ok = await (await account.execute(...args)).wait();
      assert.equal(ok.status, 1);
      assert.ok(ok.gasUsed < 1_000_000n);
      assert.equal(ok.logs.length, 1);
      const paid = account.interface.parseLog(ok.logs[0]);
      assert.ok(paid);
      assert.equal(paid.name, 'Paid');
      assert.deepEqual(Array.from(paid.args), [nonce, to, 3n]);
      await assert.rejects(account.execute.staticCall(...args), rejects('InvalidNonce'));
      await state(nonce + 1n, 3n * (nonce + 1n));
    }
  });
}
