// SPDX-License-Identifier: MIT
import assert from 'node:assert/strict';
import { generateKeyPairSync, randomBytes, sign, verify } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import {
  AbiCoder,
  Contract,
  ContractFactory,
  Transaction,
  concat,
  dataLength,
  getBytes,
  hexlify,
  id,
  isError,
  keccak256
} from 'ethers';
import {
  expandedKey44,
  helper44,
  packed44Bytes,
  packed44File,
  packed44Id,
  packedKey44,
  runtimeInitcode
} from '../scripts/mldsa44.mjs';
import { fast44File, fast44Id, kernel44, prepareParallel44 } from '../scripts/parallel44.mjs';
import { checkKernel44 } from './kernel44.mjs';

const abi = AbiCoder.defaultAbiCoder();
const encode = (op, n) => abi.encode(['uint256', 'uint256'], [op, n]);
const deployGas = { gasLimit: 6_000_000n };
const actionGas = { gasLimit: 2_000_000n };
const reverts = (name) => (e) => isError(e, 'CALL_EXCEPTION') && e.revert?.name === name;

export function mlKey(algorithm) {
  const pair = generateKeyPairSync(algorithm);
  assert.equal(pair.publicKey.asymmetricKeyType, algorithm);
  return pair;
}

// Read the row format independently, including the reversed lanes in
// each 23-byte group. Check every coefficient against the pinned expander.
function compareKey(blob, expanded) {
  assert.equal(blob.length, packed44Bytes);
  assert.deepEqual(blob.subarray(0, 65), expanded.subarray(0, 65));
  for (let row = 0; row < 4; row++) {
    for (let col = 0; col < 5; col++) {
      const index = col === 4 ? row : 4 + 4 * row + col;
      for (let j = 0; j < 32; j++) {
        const p = 65 + 3680 * row + 736 * col + 23 * j;
        const word = BigInt(hexlify(blob.subarray(p, p + 23)));
        for (let lane = 0; lane < 8; lane++) {
          const coeff = Number((word >> BigInt(23 * lane)) & 0x7fffffn);
          assert.equal(coeff, expanded.readUInt32BE(65 + 1024 * index + 32 * j + 4 * (7 - lane)));
        }
      }
    }
  }
}

function checkParallelKey(key, expanded) {
  assert.equal(key.length, packed44Bytes);
  assert.deepEqual(key.subarray(0, 65), expanded.subarray(0, 65));
  const padded = Buffer.concat([key, Buffer.alloc(1)]);
  for (let i = 0; i < 256; i++) {
    for (let r = 0; r < 4; r++) {
      for (let c = 0; c < 5; c++) {
        const index = c === 4 ? r : 4 + 4 * r + c;
        const expected = expanded.readUInt32BE(65 + 1024 * index + 32 * (i >> 3) + 4 * (7 - (i % 8)));
        const pos = ((i * 4 + r) * 5 + c) * 23;
        const coeff = (padded.readUInt32BE(65 + (pos >> 3)) >>> (9 - (pos % 8))) & 0x7fffff;
        assert.ok(coeff < 8380417);
        assert.equal((coeff * 256) % 8380417, c === 4 ? (8380417 - expected) % 8380417 : expected);
      }
    }
  }
}

export async function exercisePacked44(t, provider, contracts, { parallel = false } = {}) {
  const owner = await provider.getSigner(0);
  const relay = await provider.getSigner(1);
  assert.notEqual(owner.address, relay.address);
  const { publicKey, privateKey } = mlKey('ml-dsa-44');
  assert.throws(() => packedKey44(privateKey), /public key/);
  assert.throws(() => packedKey44(mlKey('ml-dsa-65').publicKey), /ML-DSA-44/);
  const expanded = expandedKey44(publicKey);
  const prepared = parallel ? prepareParallel44(publicKey) : undefined;
  const key = prepared?.key ?? packedKey44(publicKey);
  if (parallel) checkParallelKey(key, expanded);
  else compareKey(key, expanded);
  const profileFile = parallel ? fast44File : packed44File;
  const profileName = parallel ? 'MLDSA44ParallelProfile' : 'MLDSA44PackedProfile';
  const authorize = (msg, s) => (prepared ? prepared.envelope(msg, s) : s);
  /** @type {{name:string, gas:number, codeBytes?:number}[]} */
  const steps = new Array();
  const actionCosts = {};
  const deploymentGas = new Map();
  const start = (await provider.getBlock('latest')).timestamp;
  const deadline = BigInt(start + 3600);
  const codeHash = async (address) => keccak256(await provider.getCode(address));
  const messageSignature = (msg) => {
    const s = sign(null, getBytes(msg), privateKey);
    assert.equal(s.length, 2420);
    assert.ok(verify(null, getBytes(msg), publicKey, s));
    return s;
  };
  async function record(name, receipt, state, actions = 0) {
    assert.equal(receipt.status, 1);
    const raw = await provider.send('eth_getRawTransactionByHash', [receipt.hash]);
    const tx = Transaction.from(raw);
    assert.equal(tx.hash, receipt.hash);
    assert.equal(tx.chainId, 31337n);
    assert.equal(tx.from, state ? relay.address : owner.address);
    const signedBytes = dataLength(raw);
    assert.ok(signedBytes <= 127 * 1024);
    assert.equal(receipt.logs.length, state ? 1 : 0);
    const logs = receipt.logs.map(({ address, topics, data }) => ({
      address: address.toLowerCase(),
      topics,
      data
    }));
    const address = (receipt.contractAddress ?? tx.to).toLowerCase();
    let result = state;
    if (state) {
      assert.ok(actions === 1 || actions === 8);
      actionCosts[name] = {
        actions, gasPerAction: Number(receipt.gasUsed) / actions, signedBytes,
        headroomBytes: 128 * 1024 - signedBytes, feeWei: receipt.fee.toString()
      };
    } else {
      const code = await provider.getCode(address);
      result = { codeHash: keccak256(code), codeBytes: dataLength(code) };
    }
    steps.push({ name, raw, hash: tx.hash, gas: Number(receipt.gasUsed), address, logs, ...result });
  }
  async function dataContract(name, bytes) {
    const receipt = await (
      await owner.sendTransaction({ data: runtimeInitcode(bytes), ...deployGas })
    ).wait();
    assert.ok(receipt && receipt.status === 1 && receipt.contractAddress);
    assert.equal(await provider.getCode(receipt.contractAddress), hexlify(bytes));
    deploymentGas.set(receipt.contractAddress, Number(receipt.gasUsed));
    if (name) await record(name, receipt, undefined);
    return receipt.contractAddress;
  }
  async function deploy(file, name, args, capture = true) {
    const c = contracts[file][name];
    const factory = new ContractFactory(c.abi, '0x' + c.evm.bytecode.object, owner);
    const contract = await factory.deploy(...args, deployGas);
    const receipt = await contract.deploymentTransaction()?.wait();
    assert.ok(receipt && receipt.status === 1);
    deploymentGas.set(contract.target, Number(receipt.gasUsed));
    if (capture) await record(name, receipt, undefined);
    return new Contract(contract.target, c.abi, relay);
  }

  const helper = await dataContract(
    parallel ? 'ParallelKernel' : 'KeccakHelper',
    parallel ? kernel44() : helper44()
  );
  if (parallel) await checkKernel44(provider, helper);
  const profile = await deploy(profileFile, profileName, [helper]);
  const expectedId = parallel ? fast44Id : packed44Id;
  assert.equal(await profile.profileId(), expectedId);
  assert.equal(await profile.keyCodeLength(), BigInt(packed44Bytes));
  const blob = await dataContract('PackedKey', key);
  const pin = await codeHash(profile.target);
  const salt = hexlify(randomBytes(32));
  const config = [profile.target, expectedId, pin, blob, keccak256(key), salt];
  const counter = await deploy('contracts/framework/PQFramework.sol', 'CounterService', config);
  const packed = await deploy('contracts/framework/PackedCounterService.sol', 'PackedCounterService', config);
  const adapter = await deploy('contracts/PQAdapter.sol', 'PQAdapter', [
    profile.target,
    blob,
    keccak256(key),
    salt
  ]);
  assert.equal(
    await adapter.DOMAIN(),
    id(parallel ? 'PQAdapter.MLDSA44.parallel.v1' : 'PQAdapter.MLDSA44.rows-23.v1')
  );
  assert.equal(await adapter.verifierCodeHash(), pin);
  assert.equal(await adapter.keyCodeHash(), keccak256(key));
  const setup = steps.slice(0, 4).reduce((sum, step) => sum + step.gas, 0);
  assert.ok(setup < 14_000_000, 'packed setup including one counter exceeds 14M');
  assert.ok(steps[1].codeBytes && steps[1].codeBytes <= 24_576);
  assert.equal(steps[2].codeBytes, packed44Bytes);
  assert.ok(steps[2].gas < 3_300_000);
  if (parallel) {
    assert.ok(steps[0].codeBytes && steps[0].codeBytes < 7000);
    assert.ok(steps.slice(0, 6).reduce((sum, d) => sum + d.gas, 0) < 9_500_000);
  }

  // All three applications pin the same signer. Each application has
  // its own signing domain, and each batch consumes exactly one nonce.
  for (const [name, service] of Object.entries({ abi: counter, packed, standalone: adapter })) {
    const single = name === 'standalone';
    const [add, sub] = name === 'packed' ? ['0x010107', '0x020103'] : [encode(1, 7), encode(2, 3)];
    const calls = single
      ? [
          [1, 7],
          [2, 3]
        ]
      : [[add], [sub], [concat(Array(4).fill([add, sub]).flat())]];
    for (const [nonce, fields] of calls.entries()) {
      const args = [nonce, deadline, ...fields];
      const message = await service.signingMessage(...args);
      const raw = messageSignature(message);
      const sig = authorize(message, raw);
      assert.deepEqual(sig.subarray(0, 2420), raw);
      if (parallel && nonce === 0) {
        const damaged = Buffer.from(sig);
        damaged[damaged.length - 1] ^= 1;
        for (const invalid of [raw, damaged, randomBytes(65)]) {
          await assert.rejects(
            service.execute.staticCall(...args, invalid, actionGas),
            reverts('InvalidSignature')
          );
        }
        assert.equal(await service.nonce(), 0n);
        assert.equal(await service.value(), 0n);
      }
      const tx = await service.execute(...args, sig, parallel ? { gasLimit: 999_999n } : actionGas);
      const receipt = await tx.wait();
      if (parallel) assert.ok(receipt.gasUsed < 1_000_000n);
      const value = [7, 4, 20][nonce];
      const event = service.interface.parseLog(receipt.logs[0]);
      assert.ok(event && event.name === 'Applied');
      assert.deepEqual(
        Array.from(event.args),
        single
          ? [BigInt(nonce), ...fields.map(BigInt), BigInt(value)]
          : [BigInt(nonce), nonce === 2 ? 8n : 1n, BigInt(value)]
      );
      assert.equal(await service.value(), BigInt(value));
      assert.equal(await service.nonce(), BigInt(nonce + 1));
      await record(
        name + '-' + ['add', 'sub', 'batch8'][nonce], receipt, { nonce: nonce + 1, value },
        single ? 1 : Number(event.args[1])
      );
      await assert.rejects(service.execute.staticCall(...args, sig, actionGas), reverts('InvalidNonce'));
    }
  }
  t.diagnostic(
    profileName +
      ' setup ' +
      setup +
      ' gas. Receipts ' +
      JSON.stringify(Object.fromEntries(steps.map((s) => [s.name, s.gas])))
  );
  t.diagnostic(profileName + ' signed actions ' + JSON.stringify(actionCosts));

  // Anvil-only control. Use the same signer, helper, initcode builder, salt
  // and service. Charge the shared helper once to each complete setup.
  const originalKey = await dataContract(null, expanded);
  const originalHelper = parallel ? await dataContract(null, helper44()) : helper;
  const reference = await deploy(
    'vendor/fireblocks/src/MLDSA44Verifier.sol',
    'MLDSA44Verifier',
    [originalHelper],
    false
  );
  const wrapper = await deploy(
    'contracts/framework/MLDSAProfiles.sol',
    'MLDSA44ExpandedProfile',
    [reference.target],
    false
  );
  const original = await deploy(
    'contracts/framework/PQFramework.sol',
    'CounterService',
    [
      wrapper.target,
      await wrapper.profileId(),
      await codeHash(wrapper.target),
      originalKey,
      keccak256(expanded),
      salt
    ],
    false
  );
  const first = [0, deadline, encode(1, 7)];
  const originalSig = messageSignature(await original.signingMessage(...first));
  const originalReceipt = await (await original.execute(...first, originalSig, actionGas)).wait();
  assert.equal(originalReceipt.status, 1);
  assert.equal(await original.value(), 7n);
  assert.equal(await original.nonce(), 1n);
  const originalSetup = [
    originalHelper,
    reference.target,
    wrapper.target,
    originalKey,
    original.target
  ].reduce((sum, address) => sum + deploymentGas.get(address), 0);
  const keySaved = deploymentGas.get(originalKey) - deploymentGas.get(blob);
  const profileSaved =
    deploymentGas.get(reference.target) +
    deploymentGas.get(wrapper.target) -
    deploymentGas.get(profile.target);
  assert.ok(keySaved > 1_150_000 && profileSaved > 0 && originalSetup > setup);
  t.diagnostic(
    'ML-DSA-44 same-key deployment gas ' +
      JSON.stringify({
        originalSetup,
        packedSetup: setup,
        saved: originalSetup - setup,
        keySaved,
        profileSaved
      })
  );

  // Check the packed verifier against the upstream implementation.
  const shortKey = await dataContract(null, key.subarray(0, -1));
  const longKey = await dataContract(null, Buffer.concat([key, Buffer.of(0)]));
  const sizes = [0, 1, 64, 256, 320, 733, 734, 735, 1024];
  if (parallel) sizes.push(69, 70, 71, 205, 206, 341, 342, 343, 477, 478, 614, 800, 885, 886);
  for (const size of sizes) {
    const message = randomBytes(size);
    const raw = messageSignature(message);
    const sig = authorize(message, raw);
    assert.equal(await reference.verify(originalKey, message, raw), true);
    assert.equal(await profile.verify(blob, message, sig), true);
    const changed = Buffer.from(sig);
    changed[0] ^= 1;
    assert.equal(await reference.verify(originalKey, message, changed.subarray(0, 2420)), false);
    assert.equal(await profile.verify(blob, message, changed), false);
    if (parallel && [320, 342, 800, 1024].includes(size)) {
      const altered = Buffer.from(message);
      altered[0] ^= 1;
      assert.equal(await profile.verify(blob, altered, sig), false);
      for (const offset of [32, 2335, 2420, 2619, 2620, 2683, 2684, 2883, 2884, 3083, 3084, 3283]) {
        if (offset >= sig.length) continue;
        const bad = Buffer.from(sig);
        bad[offset] ^= 1;
        assert.equal(await profile.verify(blob, message, bad), false);
      }
    }
  }
  const msg = randomBytes(32),
    sig = authorize(msg, messageSignature(msg));
  const wrong = sign(null, msg, mlKey('ml-dsa-44').privateKey);
  assert.equal(await profile.verify(blob, msg, Buffer.concat([wrong, sig.subarray(2420)])), false);
  assert.equal(await profile.verify(blob, msg, randomBytes(65)), false);
  for (const bad of [shortKey, longKey, originalKey])
    assert.equal(await profile.verify(bad, msg, sig), false);
  const badHints = Buffer.from(sig),
    badZ = Buffer.from(sig);
  badHints[2419] = 81;
  badZ.fill(0, 32, 35);
  for (const bad of [badHints, badZ, sig.subarray(1), Buffer.concat([sig, Buffer.of(0)])]) {
    if (!parallel || bad === badZ || bad === badHints)
      assert.equal(
        await reference.verify(originalKey, msg, bad.subarray(0, parallel ? 2420 : bad.length)),
        false
      );
    assert.equal(await profile.verify(blob, msg, bad), false);
  }
  await assert.rejects(deploy(profileFile, profileName, [blob], false));
  await assert.rejects(
    deploy(
      'contracts/PQAdapter.sol',
      'PQAdapter',
      [profile.target, originalKey, keccak256(expanded), salt],
      false
    )
  );
  await assert.rejects(
    deploy('contracts/PQAdapter.sol', 'PQAdapter', [reference.target, blob, keccak256(key), salt], false)
  );
  await assert.rejects(
    deploy('contracts/PQAdapter.sol', 'PQAdapter', [profile.target, blob, keccak256(expanded), salt], false)
  );
  // Replace only the test node's helper after deployment to exercise its pin.
  await provider.send('anvil_setCode', [helper, '0x00']);
  await assert.rejects(profile.verify(blob, msg, sig), reverts(parallel ? 'BadKernel' : 'BadHelper'));
  const exportPath = parallel ? process.env.PQ_44_FAST_REPLAY : process.env.PQ_44_REPLAY;
  if (exportPath) {
    // Only signed local transactions and expected public outputs are exported.
    writeFileSync(exportPath, JSON.stringify({ start, owner: owner.address, relay: relay.address, steps }), {
      flag: 'wx',
      mode: 0o600
    });
  }
}
