// SPDX-License-Identifier: MIT
import assert from 'node:assert/strict';
import { randomBytes, sign } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import {
  AbiCoder,
  Contract,
  ContractFactory,
  Transaction,
  Wallet,
  dataLength,
  formatEther,
  getBytes,
  hexlify,
  keccak256,
  parseEther,
  solidityPacked
} from 'ethers';
import { runtimeInitcode } from '../scripts/mldsa44.mjs';
import { fast44File, fast44Id, kernel44, prepareParallel44 } from '../scripts/parallel44.mjs';

export const accountFile = 'demo/Account44.sol';
const names = ['A', 'B', 'C'];
const eth = (amount) => parseEther(String(amount));
export function payment(recipient, amount) {
  return amount < (1n << 96n)
    ? solidityPacked(['address', 'uint96'], [recipient, amount])
    : AbiCoder.defaultAbiCoder().encode(['address', 'uint256'], [recipient, amount]);
}
const rejects = (name) => (e) => e.revert?.name === name;

export async function demoAccounts({ provider, owner, relayer, contracts, createKeys, replayPath = '' }) {
  const start = (await provider.getBlock('latest')).timestamp;
  const deadline = BigInt(start + 3600);
  const funder = await provider.getSigner(2);
  const wallets = { A: funder.address, B: Wallet.createRandom().address, C: Wallet.createRandom().address };
  /** @type {Record<string, Contract>} */
  const accounts = Object.create(null);
  /** @type {Record<string, (message:string) => Buffer>} */
  const signers = Object.create(null);
  const steps = new Array(),
    balances = new Array();
  const balance = async (address, block = 'latest') =>
    BigInt(await provider.send('eth_getBalance', [address, block]));
  const [initial, deployerStart, relayStart] = await Promise.all([
    Promise.all(names.map((k) => balance(wallets[k]))),
    balance(owner.address),
    balance(relayer.address)
  ]);
  const fees = { deployer: 0n, A: 0n, relay: 0n };
  const signedBytes = {};
  let checkpoint;
  const deployment = { gasLimit: 5_000_000n };
  const limit = { gasLimit: 999_999n };

  async function record(name, tx, payer, expectedCode) {
    const r = await tx.wait();
    assert.equal(r.status, 1);
    assert.equal(r.from, payer.address);
    const raw = await provider.send('eth_getRawTransactionByHash', [r.hash]);
    const signed = Transaction.from(raw);
    assert.equal(signed.hash, r.hash);
    assert.equal(signed.from, payer.address);
    assert.equal(signed.chainId, 31337n);
    const role = r.contractAddress ? 'deployer' : name === 'deposit-A' ? 'A' : 'relay';
    fees[role] += r.fee;
    signedBytes[name] = dataLength(raw);
    assert.ok(signedBytes[name] <= 127 * 1024);
    checkpoint = r.blockNumber;
    const address = (r.contractAddress ?? r.to).toLowerCase();
    const logs = r.logs.map(({ address, topics, data }) => ({
      address: address.toLowerCase(),
      topics,
      data
    }));
    const step = { name, raw, hash: r.hash, gas: Number(r.gasUsed), address, logs };
    if (r.contractAddress) {
      const code = await provider.getCode(r.contractAddress);
      if (expectedCode) assert.equal(code, hexlify(expectedCode));
      Object.assign(step, { codeHash: keccak256(code), codeBytes: getBytes(code).length });
      assert.equal(logs.length, 0);
    }
    steps.push(step);
    return r;
  }
  async function deployBytes(name, bytes) {
    const tx = await owner.sendTransaction({ data: runtimeInitcode(bytes), ...deployment });
    const r = await record(name, tx, owner, bytes);
    return r.contractAddress;
  }
  async function deploy(file, type, name, args) {
    const artifact = contracts[file][type];
    const factory = new ContractFactory(artifact.abi, '0x' + artifact.evm.bytecode.object, owner);
    const instance = await factory.deploy(...args, deployment);
    await record(name, instance.deploymentTransaction(), owner);
    return new Contract(instance.target, artifact.abi, relayer);
  }
  const kernel = await deployBytes('ParallelKernel', kernel44());
  const type = 'MLDSA44ParallelProfile';
  const profile = await deploy(fast44File, type, type, [kernel]);
  assert.equal(await profile.profileId(), fast44Id);
  const profileHash = keccak256(await provider.getCode(profile.target));
  for (const who of names) {
    const { publicKey, privateKey } = createKeys();
    const prepared = prepareParallel44(publicKey);
    const key = await deployBytes('Key' + who, prepared.key);
    const acct = await deploy(accountFile, 'Account44', 'Account' + who, [
      profile.target,
      profileHash,
      key,
      keccak256(prepared.key),
      randomBytes(32)
    ]);
    assert.equal(await acct.keyCodeHash(), keccak256(prepared.key));
    assert.equal(await acct.profileId(), fast44Id);
    accounts[who] = acct;
    signers[who] = (msg) => prepared.envelope(msg, sign(null, getBytes(msg), privateKey));
  }
  assert.equal(new Set(await Promise.all(names.map((k) => accounts[k].keyCodeHash()))).size, 3);
  const addresses = Object.fromEntries(names.map((k) => [k, accounts[k].target]));
  assert.equal(
    new Set([owner.address, relayer.address, ...Object.values(wallets), ...Object.values(addresses)]).size,
    8
  );
  const nonces = { A: 0n, B: 0n, C: 0n };
  const paid = [0n, 0n, 0n];
  async function check(step, expected) {
    // Queue all independent reads together, pinned to the same mined block.
    const block = '0x' + checkpoint.toString(16);
    const [held, observed, payouts, deployerNow, relayNow] = await Promise.all([
      Promise.all(names.map((k) => balance(addresses[k], block))),
      Promise.all(names.map((k) => accounts[k].nonce({ blockTag: block }))),
      Promise.all(names.map((k) => balance(wallets[k], block))),
      balance(owner.address, block),
      balance(relayer.address, block)
    ]);
    assert.equal(deployerNow, deployerStart - fees.deployer);
    assert.equal(relayNow, relayStart - fees.relay);
    assert.deepEqual(held, expected.map(eth));
    for (const [i, k] of names.entries()) {
      assert.equal(observed[i], nonces[k]);
      const adjustment = k === 'A' && step !== 'created' ? eth(10) + fees.A : 0n;
      assert.equal(payouts[i], initial[i] - adjustment + paid[i]);
    }
    assert.equal(
      [...held, ...paid].reduce((a, b) => a + b, 0n),
      step === 'created' ? 0n : eth(10)
    );
    balances.push({ step, heldETH: held.map(formatEther), paidOutETH: paid.map(formatEther) });
  }
  function event(log, address, name, args) {
    assert.equal(log.address, address);
    const decoded = accounts.A.interface.parseLog(log);
    assert.equal(decoded.name, name);
    assert.deepEqual(Array.from(decoded.args), args);
  }
  await check('created', [0, 0, 0]);
  const deposit = await record(
    'deposit-A',
    await funder.sendTransaction({ to: addresses.A, value: eth(10), gasLimit: 60_000n }),
    funder
  );
  assert.equal(deposit.logs.length, 1);
  event(deposit.logs[0], addresses.A, 'Received', [wallets.A, eth(10)]);
  await check('deposit-A', [10, 0, 0]);

  async function pay(from, to, units, expected) {
    const account = accounts[from],
      nonce = nonces[from];
    const withdrawing = to === null;
    const recipient = withdrawing ? wallets[from] : addresses[to];
    const amount = eth(units);
    const label = withdrawing ? 'withdraw-' + from : from + '-' + to;
    if (withdrawing) assert.equal(await balance(account.target), amount);
    const action = payment(recipient, amount);
    const message = await account.signingMessage(nonce, deadline, action);
    const authorization = signers[from](message);
    assert.equal(getBytes(action).length, 32);
    assert.equal(getBytes(message).length, 320);
    assert.equal(authorization.length, 3084);
    const args = [nonce, deadline, action, authorization];
    if (label === 'A-B') {
      const attempt = (a, s) => account.execute.staticCall(nonce, deadline, a, s, limit);
      await assert.rejects(attempt(action, signers.B(message)), rejects('InvalidSignature'));
      await assert.rejects(attempt(payment(addresses.C, amount), authorization), rejects('InvalidSignature'));
      await assert.rejects(attempt(payment(recipient, eth(11)), authorization), rejects('InsufficientFunds'));
    }
    const receipt = await record(label, await account.execute(...args, limit), relayer);
    assert.ok(receipt.gasUsed < 1_000_000n);
    assert.equal(receipt.logs.length, withdrawing ? 1 : 2);
    event(receipt.logs[0], account.target, 'Paid', [nonce, recipient, amount]);
    if (withdrawing) paid[names.indexOf(from)] += amount;
    else event(receipt.logs[1], recipient, 'Received', [account.target, amount]);
    nonces[from]++;
    await assert.rejects(account.execute.staticCall(...args, limit), rejects('InvalidNonce'));
    await check(label, expected);
  }
  await pay('A', 'B', 3, [7, 3, 0]);
  await pay('A', 'C', 3, [4, 3, 3]);
  await pay('B', 'C', 1, [4, 2, 4]);
  await pay('C', 'A', 2, [6, 2, 2]);
  await pay('A', null, 6, [0, 2, 2]);
  await pay('B', null, 2, [0, 0, 2]);
  await pay('C', null, 2, [0, 0, 0]);
  assert.deepEqual(paid, [eth(6), eth(2), eth(2)]);
  if (replayPath) {
    writeFileSync(
      replayPath,
      JSON.stringify({
        scenario: 'accounts44',
        start,
        owner: owner.address,
        relay: relayer.address,
        wallets,
        steps
      }),
      { flag: 'wx', mode: 0o600 }
    );
  }
  return {
    chainId: 31337,
    authorization: 'ML-DSA-44',
    addressOrder: names,
    addresses,
    balances,
    gas: Object.fromEntries(steps.map((s) => [s.name, s.gas])),
    signedBytes,
    minHeadroomBytes: 128 * 1024 - Math.max(...Object.values(signedBytes)),
    feesWei: Object.fromEntries(Object.entries(fees).map(([payer, fee]) => [payer, fee.toString()])),
    totalFeeWei: (fees.deployer + fees.A + fees.relay).toString(),
    depositFeeWei: fees.A.toString()
  };
}
