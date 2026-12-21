import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, createPublicKey, decapsulate, encapsulate, generateKeyPairSync, randomBytes, sign, verify } from 'node:crypto';
import { spawn, spawnSync } from 'node:child_process';
import { createServer } from 'node:net';
import { readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { gunzipSync } from 'node:zlib';
import { setTimeout as sleep } from 'node:timers/promises';
import { AbiCoder, Contract, ContractFactory, Interface, JsonRpcProvider, getBytes, hexlify, keccak256, recoverAddress, Wallet } from 'ethers';
import solc from 'solc';
import { anvilBin } from '../scripts/anvil-bin.mjs';
import { expandedKey44, packed44File } from '../scripts/mldsa44.mjs';
import { exercisePacked44, mlKey } from './packed44.mjs';
import { accountFile, demoAccounts } from '../demo/accounts.mjs';
import { checkAccount44 } from './accounts44.mjs';
import { fast44File, fast44Id, kernel44, prepareParallel44 } from '../scripts/parallel44.mjs';
import { packedInverseMode, specializeMLDSA, stages } from '../research/mldsa-hotspots.mjs';

const root = new URL('../', import.meta.url);
const packedInverse = process.env.PQ_PACKED_INVERSE === '1';
const packedModes = packedInverse ? [packedInverseMode, 'forward-ntt'] : [];
const frozenSwar = process.env.PQ_FROZEN_SWAR;
if (packedInverse && frozenSwar === 'capture') {
  throw new Error('Use verify, not capture, when extending the frozen SWAR replay');
}
if (frozenSwar && (!['capture', 'verify'].includes(frozenSwar) ||
  process.env.PQ_OPTIMIZATION_LOOPS !== '1' || process.env.PQ_SWAR_HINT !== '1')) {
  throw new Error('PQ_FROZEN_SWAR=capture|verify requires PQ_OPTIMIZATION_LOOPS=1 and PQ_SWAR_HINT=1');
}
const frozenTime = 1_800_000_000;
const frozenPath = 'test/fixtures/mldsa87-swar-replay.json';
const read = (p) => {
  const source = readFileSync(new URL(p, root), 'utf8');
  return frozenSwar ? source.replaceAll('\r\n', '\n') : source;
};
const artifactPath = 'vendor/fireblocks/src/';
const localChain = 31337;

let compiled;
function compile(variant, target) {
  if (!variant && compiled) return compiled;
  const entries = ['contracts/PQAdapter.sol', 'contracts/PQAdapter87.sol', packed44File, fast44File, accountFile,
    'contracts/framework/PackedCounterService.sol', 'contracts/framework/PQFramework.sol', 'contracts/framework/KEMKeyDirectory.sol', 'contracts/framework/ProofCounterService.sol', 'contracts/framework/MLDSAProfiles.sol',
    'contracts/framework/MLDSA87WitnessCounter.sol',
    'contracts/framework/SLHDSASHA2_128sProfile.sol', 'vendor/glaux/src/GlauxSlhVerifier.sol', 'contracts/framework/MLDSA87RegisteredProfile.sol', 'vendor/skale/src/MLDSAKeyFactory.sol',
    'test/fixtures/PackedCounterBefore.sol', 'test/fixtures/PackedCounterAfter.sol', 'vendor/skale/src/MLDSA.sol', 'vendor/skale/src/IMLDSAVerifier.sol', ...readdirSync(new URL(artifactPath, root))
    .filter(name => name.endsWith('.sol')).map(name => artifactPath + name)];
  const probe = 'test/fixtures/MLDSAHotspotProbe.sol';
  if (variant) entries.push(probe);
  const input = {
    language: 'Solidity', sources: Object.fromEntries(entries.map(path => [path, { content: read(path) }]).concat([[
      "@openzeppelin/contracts/utils/introspection/IERC165.sol",
      { content: read("vendor/openzeppelin/contracts/utils/introspection/IERC165.sol") }
    ]])),
    settings: {
      optimizer: { enabled: true, runs: 10000 }, viaIR: true, evmVersion: 'osaka',
      outputSelection: variant ? { [target ?? probe]: { '*': ['abi', 'evm.bytecode.object', 'evm.deployedBytecode.object'] } }
        : { '*': { '*': ['abi', 'evm.bytecode.object'] } }
    }
  };
  if (variant) {
    const upstream = input.sources['vendor/skale/src/MLDSA.sol'];
    upstream.content = specializeMLDSA(upstream.content.replaceAll('\r\n', '\n'), variant);
  }
  const inputJson = JSON.stringify(input);
  let output;
  if (process.env.PQ_SOLC_BIN) {
    const child = spawnSync(process.env.PQ_SOLC_BIN, ['--standard-json'],
      {input:inputJson, encoding:'utf8', windowsHide:true, maxBuffer:32*1024*1024});
    assert.equal(child.status, 0, child.stderr || child.error?.message || child.signal || 'native solc failed');
    output = child.stdout;
  } else if (process.platform === 'win32' || process.env.PQ_SWAR_HINT === '1') {
    // Isolate solc-js on Windows. A failed WASM invocation otherwise leaves
    // the in-process compiler stack active for every remaining test.
    const isolated = flags => spawnSync(process.execPath, ['--liftoff-only', ...flags, '-e',
      "const fs=require('node:fs'); const solc=require('solc'); process.stdout.write(solc.compile(fs.readFileSync(0,'utf8')));"],
      {input:inputJson, encoding:'utf8', windowsHide:true, maxBuffer:32*1024*1024});
    let child = isolated(process.platform === 'win32' ? ['--no-wasm-lazy-compilation'] : []);
    if (process.platform === 'win32' && child.status === 1 &&
        child.stderr.includes('TypeError: getWasmTableEntry(...) is not a function')) {
      // Retry only this Node 26 WASM error once. Solidity diagnostics and test
      // failures are never retried. The compiler input and settings stay identical.
      console.warn(child.stderr, 'Retrying solc-js once with JS optimization disabled.');
      child = isolated(['--no-wasm-lazy-compilation', '--no-opt', '--no-maglev']);
    }
    assert.equal(child.status, 0, child.stderr || child.error?.message || child.signal || 'isolated solc failed');
    output = child.stdout;
  } else {
    output = solc.compile(inputJson);
  }
  const result = JSON.parse(output);
  assert.equal((result.errors ?? []).filter(e => e.severity === 'error').map(e => e.formattedMessage).join('\n'), '');
  if (variant) return result.contracts;
  return (compiled = result.contracts);
}

function keyBlobFor(publicKey) {
  return hexlify(expandedKey44(publicKey));
}

async function deployRuntime(signer, runtime) {
  const raw = runtime.trim().replace(/^0x/i, '');
  const size = (raw.length / 2).toString(16).padStart(4, '0');
  const receipt = await (await signer.sendTransaction({
    data: '0x61' + size + '600e60003961' + size + '6000f3' + raw, gasLimit: 8_000_000
  })).wait();
  assert.equal(receipt.status, 1);
  assert.equal(keccak256(await signer.provider.getCode(receipt.contractAddress)), keccak256('0x' + raw));
  return receipt.contractAddress;
}

async function freePort() {
  const server = createServer();
  await new Promise((resolve, reject) => server.once('error', reject).listen(0, '127.0.0.1', resolve));
  const {port} = server.address();
  await new Promise((resolve, reject) => server.close(e => e ? reject(e) : resolve()));
  return port;
}

async function localEvm(t, wantsSteps = false) {
  const port = await freePort();
  const proc = spawn(anvilBin(), [
    '--host', '127.0.0.1', '--port', String(port), '--chain-id', String(localChain),
    '--hardfork', 'osaka', '--silent', ...(frozenSwar ? ['--timestamp', String(frozenTime)] : []), ...((wantsSteps && process.env.PQ_OPCODE_CENSUS === '1') ? ['--steps-tracing'] : [])
  ], { windowsHide: true, stdio: ['ignore', 'ignore', 'pipe'] });
  let failure;
  let stderr = '';
  proc.on('error', e => { failure = e; });
  proc.stderr.on('data', buf => { stderr += buf; });
  // Local automining and snapshots do not need public-RPC polling or cached block heights.
  const provider = new JsonRpcProvider('http://127.0.0.1:' + port, localChain, {
    staticNetwork: true, pollingInterval: 100, cacheTimeout: -1
  });
  t.after(() => { provider.destroy(); if (proc.exitCode === null) proc.kill(); });
  let chain;
  let connectionError;
  for (let i=0; i<80; i++) {
    if (failure) throw failure;
    if (proc.exitCode !== null) throw Error('Anvil exited: ' + stderr);
    try { chain = await provider.send('eth_chainId', []); break; } catch (error) { connectionError=error; await sleep(125); }
  }
  assert.equal(Number(chain), localChain, stderr || connectionError?.message);
  return provider;
}



// Exports only public synthetic state from the disposable 31337 test chain.
async function replayPrestate(provider) {
  if (!process.env.PQ_EIP_REPLAY_DIR) return null;
  assert.equal(await provider.send('eth_chainId', []), '0x7a69');
  const compressed = getBytes(await provider.send('anvil_dumpState', []));
  const state = JSON.parse(gunzipSync(compressed).toString('utf8'));
  assert(state.accounts, 'Anvil export must contain account state');
  return state.accounts;
}

async function writeReplay(provider, name, accounts, receipt) {
  if (accounts === null) return;
  const tx = await provider.getTransaction(receipt.hash);
  const block = await provider.getBlock(receipt.blockNumber);
  const hex = n => '0x' + BigInt(n).toString(16);
  const alloc = Object.fromEntries(Object.entries(accounts).map(([address,a]) => [
    address,
    {balance:hex(a.balance),nonce:hex(a.nonce ?? 0),code:a.code ?? '0x',storage:a.storage ?? {}}
  ]));
  writeFileSync(join(process.env.PQ_EIP_REPLAY_DIR, name + '.json'), JSON.stringify({
    alloc, from:tx.from, to:tx.to, data:tx.data,
    timestamp:block.timestamp, gasLimit:Number(tx.gasLimit), anvilGas:Number(receipt.gasUsed)
  },null,2));
}

// Optional stock-EVM gas comparison. Direct verification is a measurement, not an authorization path.
async function verifierCost(t, label, service, relayer, nonce, deadline, action, signature, fullReceipt, gas) {
  if (process.env.PQ_ADAPTER_COST !== '1') return;
  const provider = relayer.provider;
  const profile = new Contract(await service.verifier(), [
    'function verify(address keyBlob, bytes message, bytes signature) view returns (bool)'
  ], relayer);
  const args = [await service.keyBlob(), await service.signingMessage(nonce, deadline, action), signature];
  assert.equal(await profile.verify.staticCall(...args, gas), true);
  const directTx = await profile.verify.send(...args, gas);
  const directReceipt = await directTx.wait();
  assert.equal(directReceipt.status, 1);
  const fullTx = await provider.getTransaction(fullReceipt.hash);
  function measure(data, receipt) {
    const bytes = getBytes(data);
    const tokens = bytes.reduce((n, byte) => n + (byte === 0 ? 1n : 4n), 0n);
    const intrinsic = 21_000n + 4n * tokens;
    const floor = 21_000n + 10n * tokens;
    assert(receipt.gasUsed > floor, 'Measurement requires both routes to execute above calldata floor');
    return { bytes: bytes.length, total: Number(receipt.gasUsed),
      afterIntrinsic: Number(receipt.gasUsed - intrinsic) };
  }
  const direct = measure(directTx.data, directReceipt);
  const full = measure(fullTx.data, fullReceipt);
  assert.equal(await service.nonce(), BigInt(nonce) + 1n);
  assert.equal(await service.value(), 7n);
  t.diagnostic('adapter-cost ' + JSON.stringify({
    label, full, direct, receiptDelta: full.total - direct.total,
    executionDelta: full.afterIntrinsic - direct.afterIntrinsic
  }));
}

// Optional local opcode census. Count instructions; do not sum nested CALL gas costs.
async function opcodeCensus(t, provider, receipt, profile) {
  if (process.env.PQ_OPCODE_CENSUS !== '1') return;
  const trace = await provider.send('debug_traceTransaction', [receipt.hash, {
    disableStorage: true, disableStack: true, enableMemory: false, enableReturnData: false
  }]);
  assert.equal(trace.failed, false);
  assert(trace.structLogs.length > 100);
  const groups = {
    divmod: ['DIV','SDIV','MOD','SMOD'],
    modwide: ['ADDMOD','MULMOD'],
    bitwise: ['AND','OR','XOR','NOT','SHL','SHR','SAR','BYTE'],
    memory: ['MLOAD','MSTORE','MSTORE8'],
    keccak: ['KECCAK256','SHA3'],
    staticcall: ['STATICCALL'],
    calldata: ['CALLDATALOAD','CALLDATASIZE','CALLDATACOPY']
  };
  const count = Object.create(null);
  for (const {op} of trace.structLogs) count[op] = (count[op] ?? 0) + 1;
  const byGroup = Object.fromEntries(Object.entries(groups)
    .map(([name,ops]) => [name,ops.reduce((n,op) => n + (count[op] ?? 0), 0)]));
  const arithmetic = Object.fromEntries([...groups.divmod,...groups.modwide].map(op => [op,count[op] ?? 0]));
  t.diagnostic('opcode-census ' + JSON.stringify({
    profile, steps: trace.structLogs.length, gasUsed: Number(receipt.gasUsed), byGroup, arithmetic,
    bitwiseOps: Object.fromEntries(groups.bitwise.map(op => [op,count[op] ?? 0])),
    illustrativeSavings: byGroup.divmod + 2 * byGroup.modwide
  }));
}

test('Account44 payment authorization, encoding and failed-payment rollback', { timeout: 180000 }, async t => {
  const contracts = compile();
  await checkAccount44(t, await localEvm(t), contracts, deployRuntime);
});

test('Account44 reconciles the A/B/C transfers and full withdrawals on Osaka', { timeout: 180000 }, async t => {
  const contracts = compile();
  const provider = await localEvm(t);
  const {balances, gas} = await demoAccounts({
    provider, contracts, owner: await provider.getSigner(0), relayer: await provider.getSigner(1),
    createKeys: () => mlKey('ml-dsa-44')
  });
  assert.deepEqual(balances.at(-1).paidOutETH, ['6.0', '2.0', '2.0']);
  assert.equal(Object.keys(gas).length, 16);
  assert.ok(gas.ParallelKernel + gas.MLDSA44ParallelProfile < 4_400_000);
  assert.ok(Object.values(gas).reduce((a, b) => a + b, 0) < 22_500_000);
});

test('parallel ML-DSA-44 single actions below 1M and atomic batches on Osaka', { timeout: 180000 }, async t => {
  const contracts = compile();
  await exercisePacked44(t, await localEvm(t), contracts, {parallel:true});
});

test('packed ML-DSA-44 deployment, signed actions and atomic batches on Osaka', { timeout: 180000 }, async t => {
  const contracts = compile();
  await exercisePacked44(t, await localEvm(t), contracts);
});

test('ML-DSA-44 verifier and signed guest instructions run directly in the EVM', { timeout: 120000 }, async (t) => {
  const contracts = compile();
  const provider = await localEvm(t);
  const deployer = await provider.getSigner(0);
  const relayer = await provider.getSigner(1);
  assert.notEqual(await deployer.getAddress(), await relayer.getAddress());
  const helper = await deployRuntime(deployer, read('vendor/fireblocks/helpers/f1600_170.hex'));
  const {publicKey, privateKey} = generateKeyPairSync('ml-dsa-44');
  const blobBytes = keyBlobFor(publicKey);
  const blob = await deployRuntime(deployer, blobBytes);

  async function deploy(path, name, ...args) {
    const artifact = contracts[path][name];
    const factory = new ContractFactory(artifact.abi, '0x' + artifact.evm.bytecode.object, deployer);
    return (await factory.deploy(...args)).waitForDeployment();
  }

  const verifier = await deploy(artifactPath + 'MLDSA44Verifier.sol', 'MLDSA44Verifier', helper);
  const createGuest = () => deploy('contracts/PQAdapter.sol', 'PQAdapter',
    verifier.target, blob, keccak256(blobBytes), hexlify(randomBytes(32)));
  const guest = await createGuest();
  const otherGuest = await createGuest();
  const deadline = BigInt((await provider.getBlock('latest')).timestamp + 600);

  async function signed(nonce, expiry, opcode, operand, key=privateKey) {
    const message = getBytes(await guest.signingMessage(nonce, expiry, opcode, operand));
    return hexlify(sign(null, message, key));
  }
  const valid = await signed(0, deadline, 1, 7);
  const message = await guest.signingMessage(0, deadline, 1, 7);
  assert(verify(null, getBytes(message), publicKey, getBytes(valid)));
  assert(await verifier.verify(blob, message, valid));
  const gas = {gasLimit: 5_000_000};
  async function rejects(fn, name) {
    await assert.rejects(fn, e => e.revert?.name === name, name);
  }

  await t.test('wrong key, tampered instruction, short signature and cross-contract replay fail', async () => {
    const wrongKey = generateKeyPairSync('ml-dsa-44').privateKey;
    const wrongSignature = await signed(0, deadline, 1, 7, wrongKey);
    await rejects(() => guest.execute.staticCall(0, deadline, 1, 7, wrongSignature, gas), 'InvalidSignature');
    await rejects(() => guest.execute.staticCall(0, deadline, 1, 8, valid, gas), 'InvalidSignature');
    await rejects(() => guest.execute.staticCall(0, deadline, 1, 7, '0x', gas), 'InvalidSignature');
    await rejects(() => otherGuest.execute.staticCall(0, deadline, 1, 7, valid, gas), 'InvalidSignature');
    assert.equal(await guest.nonce(), 0n);
    assert.equal(await guest.value(), 0n);
  });

  await t.test('independent relayer can apply ADD then SUB; consumed nonce and expired request fail', async () => {
    const tx = await guest.connect(relayer).execute(0, deadline, 1, 7, valid, gas);
    const receipt = await tx.wait();
    assert.equal(receipt.status, 1);
    t.diagnostic('ADD transaction gas: ' + receipt.gasUsed.toString());
    assert.equal(await guest.value(), 7n);
    assert.equal(await guest.nonce(), 1n);
    await rejects(() => guest.execute.staticCall(0, deadline, 1, 7, valid, gas), 'InvalidNonce');
    const stale = await signed(1, 1, 2, 3);
    await rejects(() => guest.execute.staticCall(1, 1, 2, 3, stale, gas), 'Expired');
    const underflow = await signed(1, deadline, 2, 8);
    await rejects(() => guest.execute.staticCall(1, deadline, 2, 8, underflow, gas), 'InvalidInstruction');
    const sub = await signed(1, deadline, 2, 3);
    const second = await (await guest.connect(relayer).execute(1, deadline, 2, 3, sub, gas)).wait();
    assert.equal(second.status, 1);
    t.diagnostic('SUB transaction gas: ' + second.gasUsed.toString());
    assert.equal(await guest.value(), 4n);
    assert.equal(await guest.nonce(), 2n);
  });
});
test('ML-DSA-87 is the direct EVM baseline with no downgrade', {timeout: 120000}, async (t) => {
  const a = compile()['contracts/PQAdapter87.sol'].PQAdapter87;
  const provider = await localEvm(t);
  const deployer = await provider.getSigner(0);
  const relayer = await provider.getSigner(1);
  const { publicKey, privateKey } = generateKeyPairSync('ml-dsa-87');
  const raw = publicKey.export({format: 'raw-public'});
  assert.equal(raw.length, 2592);
  const blobBytes = '0x00' + raw.toString('hex');
  const blob = await deployRuntime(deployer, blobBytes);
  const factory = new ContractFactory(a.abi, '0x' + a.evm.bytecode.object, deployer);
  const guest = await (await factory.deploy(blob, keccak256(blobBytes), hexlify(randomBytes(32)))).waitForDeployment();
  const deadline = BigInt((await provider.getBlock('latest')).timestamp + 600);
  const cap = 16_777_216n;
  const opts = {gasLimit: cap};
  async function signature(nonce, opcode, operand, key=privateKey) {
    const message = getBytes(await guest.signingMessage(nonce, deadline, opcode, operand));
    return hexlify(sign(null, message, key));
  }
  const add = await signature(0, 1, 7);
  assert.equal(getBytes(add).length, 4627);
  assert(verify(null, getBytes(await guest.signingMessage(0, deadline, 1, 7)), publicKey, getBytes(add)));
  const wrongKey = generateKeyPairSync('ml-dsa-87').privateKey;
  const wrong = await signature(0, 1, 7, wrongKey);
  const downgrade = await signature(0, 1, 7, generateKeyPairSync('ml-dsa-44').privateKey);
  // An Ethereum account can relay the call but its conventional signature
  // cannot authorize an adapter action, even over the correct action digest.
  const legacy = new Wallet(hexlify(randomBytes(32)));
  const digest = keccak256(await guest.signingMessage(0, deadline, 1, 7));
  const classical = legacy.signingKey.sign(digest).serialized;
  assert.equal(recoverAddress(digest, classical), legacy.address);
  for (const [operand, sig] of [[7, wrong], [8, add], [7, downgrade], [7, classical]]) {
    await assert.rejects(guest.execute.staticCall(0, deadline, 1, operand, sig, opts),
      e => e.revert?.name === 'InvalidSignature');
  }
  const connected = guest.connect(relayer);
  const first = await (await connected.execute(0, deadline, 1, 7, add, opts)).wait();
  assert.equal(first.status, 1);
  assert(first.gasUsed < cap);
  await assert.rejects(guest.execute.staticCall(0, deadline, 1, 7, add, opts),
    e => e.revert?.name === 'InvalidNonce');
  const second = await (await connected.execute(1, deadline, 2, 3, await signature(1, 2, 3), opts)).wait();
  assert.equal(second.status, 1);
  assert(second.gasUsed < cap);
  assert.equal(await guest.value(), 4n);
  assert.equal(await guest.nonce(), 2n);
  t.diagnostic('ML-DSA-87 ADD transaction gas: ' + first.gasUsed);
  t.diagnostic('ML-DSA-87 SUB transaction gas: ' + second.gasUsed);
});

test('one EVM service runs unchanged with all three pinned ML-DSA parameter sets', {timeout: 120000}, async (t) => {
  const c = compile();
  const provider = await localEvm(t);
  const owner = await provider.getSigner(0);
  const relayer = await provider.getSigner(1);
  const deploy = async (file, name, ...args) => {
    const a = c[file][name];
    return (await new ContractFactory(a.abi, '0x' + a.evm.bytecode.object, owner).deploy(...args))
      .waitForDeployment();
  };
  const profileFile = 'contracts/framework/MLDSAProfiles.sol';
  const frameworkFile = 'contracts/framework/PQFramework.sol';
  const helper = await deployRuntime(owner, hexlify(kernel44()));
  const v44 = await deploy(fast44File, 'MLDSA44ParallelProfile', helper);
  const v65 = await deploy(profileFile, 'MLDSA65RawProfile');
  const v87 = await deploy(profileFile, 'MLDSA87RawProfile');
  const key44 = generateKeyPairSync('ml-dsa-44');
  const key65 = generateKeyPairSync('ml-dsa-65');
  const key87 = generateKeyPairSync('ml-dsa-87');
  const prepared44 = prepareParallel44(key44.publicKey);
  const data44 = hexlify(prepared44.key);
  const raw65 = key65.publicKey.export({format:'raw-public'});
  assert.equal(raw65.length, 1952);
  const data65 = '0x00' + raw65.toString('hex');
  const data87 = '0x00' + key87.publicKey.export({format:'raw-public'}).toString('hex');
  const blob44 = await deployRuntime(owner, data44);
  const blob65 = await deployRuntime(owner, data65);
  const blob87 = await deployRuntime(owner, data87);
  const id44 = await v44.profileId();
  assert.equal(id44, fast44Id);
  const id65 = await v65.profileId();
  const id87 = await v87.profileId();
  assert.equal(new Set([id44, id65, id87]).size, 3);
  const backendHash44 = keccak256(await provider.getCode(v44.target));
  const backendHash65 = keccak256(await provider.getCode(v65.target));
  const backendHash87 = keccak256(await provider.getCode(v87.target));
  const salt = hexlify(randomBytes(32));
  const newService = (backend, id, backendHash, key, keyHash) =>
    deploy(frameworkFile, 'CounterService', backend.target, id, backendHash, key, keyHash, salt);
  await assert.rejects(() => newService(v44, id87, backendHash44, blob44, keccak256(data44)));
  await assert.rejects(() => newService(v87, id87, backendHash44, blob87, keccak256(data87)));
  await assert.rejects(() => newService(v87, id87, backendHash87, blob44, keccak256(data44)));
  await assert.rejects(() => newService(v87, id87, backendHash87, blob87, keccak256(data44)));
  const service44 = await newService(v44, id44, backendHash44, blob44, keccak256(data44));
  await assert.rejects(() => newService(v65, id65, backendHash65, blob87, keccak256(data87)));
  const service65 = await newService(v65, id65, backendHash65, blob65, keccak256(data65));
  const service87 = await newService(v87, id87, backendHash87, blob87, keccak256(data87));
  assert.equal(await service44.profileId(), id44);
  assert.equal(await service65.profileId(), id65);
  assert.equal(await service87.profileId(), id87);
  const deadline = BigInt((await provider.getBlock('latest')).timestamp + 600);
  const add = AbiCoder.defaultAbiCoder().encode(['uint8','uint256'], [1,7]);
  const sub = AbiCoder.defaultAbiCoder().encode(['uint8','uint256'], [2,3]);
  assert.notEqual(await service44.signingMessage(0, deadline, add), await service87.signingMessage(0, deadline, add));
  const gas = {gasLimit: 16_777_216n}; // Local chain limit, not a framework policy.
  const signed = async (service, pair, nonce, action, expiry=deadline) => {
    const message = getBytes(await service.signingMessage(nonce, expiry, action));
    const raw = sign(null, message, pair.privateKey);
    return hexlify(service === service44 ? prepared44.envelope(message, raw) : raw);
  };
  const wrongProfile = await signed(service87, key44, 0, add);
  await assert.rejects(service87.execute.staticCall(0, deadline, add, wrongProfile, gas),
    e => e.revert?.name === 'InvalidSignature');
  const profile65Signature = await signed(service65, key65, 0, add);
  assert.equal(getBytes(profile65Signature).length, 3309);
  for (const wrongKey of [key44, key87, generateKeyPairSync('ml-dsa-65')]) {
    await assert.rejects(service65.execute.staticCall(0, deadline, add,
      await signed(service65, wrongKey, 0, add), gas), e => e.revert?.name === 'InvalidSignature');
  }
  await assert.rejects(service87.execute.staticCall(0, deadline, add,
    await signed(service87, key65, 0, add), gas), e => e.revert?.name === 'InvalidSignature');
  for (const [label, service, pair] of [['44',service44,key44], ['65',service65,key65], ['87',service87,key87]]) {
    const forged = await signed(service, pair, 0, sub);
    await assert.rejects(service.execute.staticCall(0, deadline, add, forged, gas),
      e => e.revert?.name === 'InvalidSignature');
    const stale = await signed(service, pair, 0, add, 1);
    await assert.rejects(service.execute.staticCall(0, 1, add, stale, gas),
      e => e.revert?.name === 'Expired');
    assert.equal(await service.nonce(), 0n);
    assert.equal(await service.value(), 0n);
    const a = await signed(service, pair, 0, add);
    const connected = service.connect(relayer);
    const first = await (await connected.execute(0, deadline, add, a, gas)).wait();
    assert.equal(first.status, 1);
    await assert.rejects(service.execute.staticCall(0, deadline, add, a, gas),
      e => e.revert?.name === 'InvalidNonce');
    await verifierCost(t, 'ml-dsa-' + label, service, relayer, 0, deadline, add, a, first, gas);
    const b = await signed(service, pair, 1, sub);
    const second = await (await connected.execute(1, deadline, sub, b, gas)).wait();
    assert.equal(second.status, 1);
    assert.equal(await service.value(), 4n);
    assert.equal(await service.nonce(), 2n);
    t.diagnostic('Framework ML-DSA-' + label + ' full-tx gas ADD/SUB: ' + first.gasUsed + '/' + second.gasUsed);
    const batch = '0x' + (add.slice(2) + sub.slice(2)).repeat(4);
    const reordered = '0x' + (sub.slice(2) + add.slice(2)).repeat(4);
    const batchSig = await signed(service, pair, 2, batch);
    await assert.rejects(service.execute.staticCall(2, deadline, reordered, batchSig, gas),
      e => e.revert?.name === 'InvalidSignature');
    const badTail = AbiCoder.defaultAbiCoder().encode(['uint8','uint256'], [2,100]);
    const bad = batch + badTail.slice(2);
    await assert.rejects(service.execute.staticCall(2, deadline, bad, await signed(service, pair, 2, bad), gas),
      e => e.revert?.name === 'InvalidInstruction');
    assert.equal(await service.value(), 4n);
    assert.equal(await service.nonce(), 2n);
    const snapshot = await provider.send("evm_snapshot", []);
    const receipt = await (await connected.execute(2, deadline, batch, batchSig, gas)).wait();
    assert.equal(receipt.status, 1);
    assert.equal(await service.value(), 20n);
    assert.equal(await service.nonce(), 3n);
    assert.equal(await provider.send("evm_revert", [snapshot]), true);
    let separate = 0n;
    for (let i=0; i<8; i++) {
      const nonce = i + 2;
      const op = i % 2 === 0 ? add : sub;
      const single = await signed(service, pair, nonce, op);
      const cost = await (await connected.execute(nonce, deadline, op, single, gas)).wait();
      assert.equal(cost.status, 1);
      separate += cost.gasUsed;
    }
    assert.equal(await service.value(), 20n);
    assert.equal(await service.nonce(), 10n);
    assert(receipt.gasUsed < separate);
    t.diagnostic('Framework ML-DSA-' + label + ' eight actions: batched gas ' +
      receipt.gasUsed + ', separate actual ' + separate);

  }
});

test('registered ML-DSA-87 is fail-closed and keeps verification in Solidity', {timeout: process.env.PQ_OPCODE_87 === '1' ? 240000 : 120000}, async (t) => {
  const contracts = compile();
  const provider = await localEvm(t);
  const deployer = await provider.getSigner(0);
  const other = await provider.getSigner(1);
  const cap = {gasLimit: 16_777_216n};
  async function deploy(file, name, ...args) {
    const a = contracts[file][name];
    const f = new ContractFactory(a.abi, '0x' + a.evm.bytecode.object, deployer);
    return (await f.deploy(...args, cap)).waitForDeployment();
  }
  const factory = await deploy('vendor/skale/src/MLDSAKeyFactory.sol', 'MLDSAKeyFactory');
  const factoryHash = keccak256(await provider.getCode(factory.target));
  const profileFile = 'contracts/framework/MLDSA87RegisteredProfile.sol';
  await assert.rejects(() => deploy(profileFile, 'MLDSA87RegisteredProfile', factory.target, '0x' + '00'.repeat(32)));
  const optimized = await deploy(profileFile, 'MLDSA87RegisteredProfile', factory.target, factoryHash);
  const rawProfile = await deploy('contracts/framework/MLDSAProfiles.sol','MLDSA87RawProfile');
  const { publicKey, privateKey } = generateKeyPairSync('ml-dsa-87');
  const pk = hexlify(publicKey.export({format:'raw-public'}));
  const keyData = '0x00' + pk.slice(2);
  const keyBlob = await deployRuntime(deployer, keyData);
  const pkHash = keccak256(pk);
  const createService = async v => deploy('contracts/framework/PQFramework.sol', 'CounterService',
    v.target, await v.profileId(), keccak256(await provider.getCode(v.target)),
    keyBlob, keccak256(keyData), hexlify(randomBytes(32)));
  const raw = await createService(rawProfile);
  const registered = await createService(optimized);
  const deadline = BigInt((await provider.getBlock('latest')).timestamp + 600);
  const action = AbiCoder.defaultAbiCoder().encode(['uint256','uint256'], [1,7]);
  const signFor = async wrapped => hexlify(sign(null,
    getBytes(await wrapped.signingMessage(0, deadline, action)), privateKey));
  const sig = await signFor(registered);
  const registration = factory.connect(other);
  const tryRegistered = () => registered.execute.staticCall(0, deadline, action, sig, cap);
  const rejectsIncomplete = () => assert.rejects(tryRegistered, e => e.revert?.name === 'InvalidSignature');
  await rejectsIncomplete();
  const regT = await (await registration.registerT(2, pk, cap)).wait();
  assert.equal(regT.status, 1);
  const regA0 = await (await registration.registerAPart(2, pk, 0, cap)).wait();
  assert.equal(regA0.status, 1);
  assert.equal(await factory.isRegistered(2, pkHash), false);
  await rejectsIncomplete();
  const regA1 = await (await registration.registerAPart(2, pk, 1, cap)).wait();
  assert.equal(regA1.status, 1);
  assert.equal(await factory.isRegistered(2, pkHash), true);
  assert.equal(await factory.isRegistered(2, keccak256(hexlify(randomBytes(32)))), false);
  const altered = AbiCoder.defaultAbiCoder().encode(['uint256','uint256'], [1,8]);
  await assert.rejects(registered.execute.staticCall(0, deadline, altered, sig, cap),
    e => e.revert?.name === 'InvalidSignature');
  const rawPrestate = await replayPrestate(provider);
  const rawReceipt = await (await raw.connect(other).execute(0, deadline, action, await signFor(raw), cap)).wait();
  await writeReplay(provider, 'raw-ml-dsa-87', rawPrestate, rawReceipt);
  if (process.env.PQ_OPCODE_87 === '1') {
    // Clone the prepared local state so step tracing does not record the 3 expensive registrations.
    const traced = await localEvm(t, true);
    const dump = await provider.send('anvil_dumpState', []);
    assert.equal(await traced.send('anvil_loadState', [dump]), true);
    const tracedService = registered.connect(await traced.getSigner(1));
    const ran = await (await tracedService.execute(0, deadline, action, sig, cap)).wait();
    assert.equal(ran.status, 1);
    await opcodeCensus(t, traced, ran, 'registered-ml-dsa-87');
  }
  const registeredPrestate = await replayPrestate(provider);
  const optReceipt = await (await registered.connect(other).execute(0, deadline, action, sig, cap)).wait();
  assert.equal(rawReceipt.status, 1);
  assert.equal(optReceipt.status, 1);
  await writeReplay(provider, 'registered-ml-dsa-87', registeredPrestate, optReceipt);
  await verifierCost(t, 'registered-ml-dsa-87', registered, other, 0, deadline, action, sig, optReceipt, cap);
  assert.equal(await raw.value(), 7n);
  assert.equal(await registered.value(), 7n);
  assert.equal(await registered.nonce(), 1n);
  assert(optReceipt.gasUsed < rawReceipt.gasUsed);
  t.diagnostic('ML-DSA-87 key enrollment gas T/A0/A1: ' +
    [regT.gasUsed,regA0.gasUsed,regA1.gasUsed].join('/'));
  t.diagnostic('Framework ML-DSA-87 raw vs registered full-tx ADD gas: ' +
    rawReceipt.gasUsed + '/' + optReceipt.gasUsed);
  const sub = AbiCoder.defaultAbiCoder().encode(['uint256','uint256'], [2,3]);
  const mixed = '0x' + (action.slice(2) + sub.slice(2)).repeat(4);
  const submitBatch = async service => {
    const msg = await service.signingMessage(1, deadline, mixed);
    const signature = hexlify(sign(null, getBytes(msg), privateKey));
    return (await service.connect(other).execute(1, deadline, mixed, signature, cap)).wait();
  };
  const rawBatch = await submitBatch(raw);
  const registeredBatch = await submitBatch(registered);
  assert.equal(rawBatch.status, 1);
  assert.equal(registeredBatch.status, 1);
  assert.equal(await raw.value(), 23n);
  assert.equal(await registered.value(), 23n);
  assert(registeredBatch.gasUsed < rawBatch.gasUsed);
  t.diagnostic('Framework ML-DSA-87 raw vs registered eight-action batch gas: ' +
    rawBatch.gasUsed + '/' + registeredBatch.gasUsed);

});

test('hash-based SLH-DSA and ML-DSA-44 authorize the same workload', {timeout: 120000}, async (t) => {
  const contracts = compile();
  const provider = await localEvm(t, true);
  const owner = await provider.getSigner(0);
  const relayer = await provider.getSigner(1);
  const gas = {gasLimit: 16_777_216n};
  async function deploy(file, name, ...args) {
    const a = contracts[file][name];
    return (await new ContractFactory(a.abi, '0x' + a.evm.bytecode.object, owner)
      .deploy(...args, gas)).waitForDeployment();
  }
  const slh = await deploy('vendor/glaux/src/GlauxSlhVerifier.sol', 'GlauxSlhVerifier');
  const vectors = JSON.parse(read('test/vectors/slh-sha2-128s-acvp.json'));
  assert.deepEqual(vectors.map(v => v.testPassed), [false, true]);
  for (const v of vectors) {
    assert.equal(await slh.verifyPure(v.pk, v.context, v.message, v.signature, gas), v.testPassed, v.id);
  }
  const profilePath = 'contracts/framework/SLHDSASHA2_128sProfile.sol';
  await assert.rejects(() => deploy(profilePath, 'SLHDSASHA2_128sProfile', slh.target, '0x' + '00'.repeat(32)));
  const hashBased = await deploy(profilePath, 'SLHDSASHA2_128sProfile', slh.target,
    keccak256(await provider.getCode(slh.target)));
  const shake = await deployRuntime(owner, read('vendor/fireblocks/helpers/f1600_170.hex'));
  const latticeVerifier = await deploy(artifactPath + 'MLDSA44Verifier.sol', 'MLDSA44Verifier', shake);
  const latticeBased = await deploy('contracts/framework/MLDSAProfiles.sol', 'MLDSA44ExpandedProfile',
    latticeVerifier.target);
  const deadline = BigInt((await provider.getBlock('latest')).timestamp + 600);
  const encode = (op, value) => AbiCoder.defaultAbiCoder().encode(['uint256','uint256'], [op, value]);
  const single = encode(1, 7);
  const batch = '0x' + (single.slice(2) + encode(2,3).slice(2)).repeat(4);
  for (const [algorithm, profile, expectedBytes] of [
    ['slh-dsa-sha2-128s', hashBased, 7856], ['ml-dsa-44', latticeBased, 2420]
  ]) {
    const pair = generateKeyPairSync(algorithm);
    const keyCode = profile === hashBased
      ? '0x00' + Buffer.from(pair.publicKey.export({format:'raw-public'})).toString('hex')
      : keyBlobFor(pair.publicKey);
    const keyBlob = await deployRuntime(owner, keyCode);
    const service = (await deploy('contracts/framework/PQFramework.sol','CounterService',
      profile.target, await profile.profileId(), keccak256(await provider.getCode(profile.target)),
      keyBlob, keccak256(keyCode), hexlify(randomBytes(32)))).connect(relayer);
    const execute = async (nonce, action) => {
      const msg = getBytes(await service.signingMessage(nonce, deadline, action));
      const sig = sign(null, msg, pair.privateKey);
      assert.equal(sig.length, expectedBytes);
      assert.equal(verify(null, msg, pair.publicKey, sig), true);
      if (profile === hashBased && nonce === 0) {
        await assert.rejects(service.execute.staticCall(nonce, deadline, encode(1,8), sig, gas),
          e => e.revert?.name === 'InvalidSignature');
        await assert.rejects(service.execute.staticCall(nonce, deadline, action, sig.subarray(1), gas),
          e => e.revert?.name === 'InvalidSignature');
        const wrong = generateKeyPairSync(algorithm);
        await assert.rejects(service.execute.staticCall(nonce, deadline, action, sign(null, msg, wrong.privateKey), gas),
          e => e.revert?.name === 'InvalidSignature');
        assert.equal(await service.nonce(), 0n);
        assert.equal(await service.value(), 0n);
      }
      const replay = nonce === 0 ? await replayPrestate(provider) : null;
      const tx = await service.execute(nonce, deadline, action, sig, gas);
      const receipt = await tx.wait();
      assert.equal(receipt.status, 1);
      await assert.rejects(service.execute.staticCall(nonce, deadline, action, sig, gas),
        e => e.revert?.name === 'InvalidNonce');
      if (nonce === 0) await opcodeCensus(t, provider, receipt, algorithm);
      if (nonce === 0 && profile === hashBased) {
        await verifierCost(t, algorithm, service, relayer, nonce, deadline, action, sig, receipt, gas);
      }
      await writeReplay(provider, algorithm, replay, receipt);
      return [receipt.gasUsed, getBytes(tx.data).length];
    };
    const add = await execute(0, single);
    assert.equal(await service.value(), 7n);
    const mixed = await execute(1, batch);
    assert.equal(await service.value(), 23n);
    assert.equal(await service.nonce(), 2n);
    const profileLabel = profile === hashBased ? algorithm : algorithm + ' expanded control';
    t.diagnostic(profileLabel + ' category 1: ADD ' + add.join(' gas / ') +
      ' calldata bytes, batch ' + mixed.join(' gas / ') + ' calldata bytes');
  }
});

test('a PQ-authorized directory binds an off-chain ML-KEM-1024 key', {timeout: 120000}, async (t) => {
  const cs = compile();
  const provider = await localEvm(t);
  const owner = await provider.getSigner(0);
  const relayer = await provider.getSigner(1);
  const gas = {gasLimit: 16_777_216n};
  async function deploy(path, name, ...args) {
    const a = cs[path][name];
    return (await new ContractFactory(a.abi, '0x' + a.evm.bytecode.object, owner)
      .deploy(...args, gas)).waitForDeployment();
  }
  const signer = generateKeyPairSync('slh-dsa-sha2-128s');
  const signerCode = '0x00' + Buffer.from(signer.publicKey.export({format:'raw-public'})).toString('hex');
  const keyBlob = await deployRuntime(owner, signerCode);
  const slh = await deploy('vendor/glaux/src/GlauxSlhVerifier.sol', 'GlauxSlhVerifier');
  const profile = await deploy('contracts/framework/SLHDSASHA2_128sProfile.sol', 'SLHDSASHA2_128sProfile',
    slh.target, keccak256(await provider.getCode(slh.target)));
  const directory = (await deploy('contracts/framework/KEMKeyDirectory.sol','KEMKeyDirectory',
    profile.target, await profile.profileId(), keccak256(await provider.getCode(profile.target)),
    keyBlob, keccak256(signerCode), hexlify(randomBytes(32)))).connect(relayer);
  const suite = keccak256(Buffer.from('ML-KEM-1024/FIPS203/raw/v1'));
  const zero = '0x' + '00'.repeat(32);
  const pair = generateKeyPairSync('ml-kem-1024');
  const other = generateKeyPairSync('ml-kem-1024');
  const raw = key => Buffer.from(key.export({format:'raw-public'}));
  const first = raw(pair.publicKey);
  const second = raw(other.publicKey);
  assert.equal(first.length, 1568);
  const now = BigInt((await provider.getBlock('latest')).timestamp);
  const ttl = now + 600n;
  const encode = (id, hash, expiry) => AbiCoder.defaultAbiCoder().encode(
    ['bytes32','bytes32','uint64'], [id,hash,expiry]);
  const record = encode(suite, keccak256(first), ttl);
  const substitute = encode(suite, keccak256(second), ttl);
  const signed = async (nonce, action) => sign(null,
    getBytes(await directory.signingMessage(nonce, ttl, action)), signer.privateKey);
  assert.deepEqual(Array.from(await directory.activeKey()), [0n,zero,zero,0n]);
  const sig = await signed(0, record);
  await assert.rejects(directory.execute.staticCall(0, ttl, substitute, sig, gas),
    e => e.revert?.name === 'InvalidSignature');
  const receipt = await (await directory.execute(0, ttl, record, sig, gas)).wait();
  assert.equal(receipt.status, 1);
  await assert.rejects(directory.execute.staticCall(0, ttl, record, sig, gas),
    e => e.revert?.name === 'InvalidNonce');
  const [version, learnedSuite, commitment, expiry] = await directory.activeKey();
  assert.equal(version, 1n);
  assert.equal(learnedSuite, suite);
  assert.equal(expiry, ttl);
  assert.notEqual(keccak256(second), commitment);
  assert.equal(keccak256(first), commitment);
  const downloaded = createPublicKey({key:first,format:'raw-public',asymmetricKeyType:'ml-kem-1024'});
  const {ciphertext, sharedKey} = encapsulate(downloaded);
  assert.equal(ciphertext.length, 1568);
  assert.equal(sharedKey.length, 32);
  assert.deepEqual(decapsulate(pair.privateKey, ciphertext), sharedKey);
  assert.notDeepEqual(decapsulate(other.privateKey, ciphertext), sharedKey);
  const rotation = await (await directory.execute(1, ttl, substitute, await signed(1, substitute), gas)).wait();
  assert.equal(rotation.status, 1);
  assert.deepEqual(Array.from(await directory.activeKey()), [2n,suite,keccak256(second),ttl]);
  const revoked = encode(zero,zero,0);
  const revokeReceipt = await (await directory.execute(2, ttl, revoked, await signed(2, revoked), gas)).wait();
  assert.equal(revokeReceipt.status, 1);
  assert.deepEqual(Array.from(await directory.activeKey()), [3n,zero,zero,0n]);
  t.diagnostic('KEM directory register / rotate / revoke gas (includes SLH signature): ' +
    [receipt.gasUsed, rotation.gasUsed, revokeReceipt.gasUsed].join('/'));
});

test('signed transitions can use a curve-free public proof on the existing EVM', {timeout: 120000}, async (t) => {
  const cs = compile();
  const provider = await localEvm(t);
  const owner = await provider.getSigner(0);
  const relayer = await provider.getSigner(1);
  const gas = {gasLimit: 16_777_216n};
  async function deploy(file, name, ...args) {
    const a = cs[file][name];
    return (await new ContractFactory(a.abi, '0x' + a.evm.bytecode.object, owner)
      .deploy(...args, gas)).waitForDeployment();
  }
  const path = 'contracts/framework/ProofCounterService.sol';
  const signer = generateKeyPairSync('slh-dsa-sha2-128s');
  const keyData = '0x00' + Buffer.from(signer.publicKey.export({format:'raw-public'})).toString('hex');
  const keyBlob = await deployRuntime(owner, keyData);
  const slh = await deploy('vendor/glaux/src/GlauxSlhVerifier.sol', 'GlauxSlhVerifier');
  const hashCode = async c => keccak256(await provider.getCode(c.target));
  const profile = await deploy('contracts/framework/SLHDSASHA2_128sProfile.sol', 'SLHDSASHA2_128sProfile',
    slh.target, await hashCode(slh));
  const verifier = await deploy(path, 'MerkleCounterVerifier');
  const index = 173;
  const values = Array.from({length:256}, (_, i) => BigInt(i * 3));
  const value = values[index];
  function tree(vs) {
    let layer = vs.map(v => keccak256('0x00' + v.toString(16).padStart(16,'0')));
    let cursor = index;
    const path = [];
    while (layer.length > 1) {
      path.push(layer[cursor ^ 1].slice(2));
      cursor = Math.floor(cursor / 2);
      layer = Array.from({length:layer.length / 2}, (_,i) =>
        keccak256('0x01' + layer[i*2].slice(2) + layer[i*2 + 1].slice(2)));
    }
    return [layer[0], '0x' + path.join('')];
  }
  const [before, witness] = tree(values);
  values[index]++;
  const [after] = tree(values);
  const args = [profile.target, await profile.profileId(), await hashCode(profile), keyBlob,
    keccak256(keyData), hexlify(randomBytes(32)), verifier.target];
  await assert.rejects(() => deploy(path, 'ProofCounterService', ...args, '0x' + '00'.repeat(32), before));
  const service = (await deploy(path, 'ProofCounterService', ...args, await hashCode(verifier), before)).connect(relayer);
  const expiry = BigInt((await provider.getBlock('latest')).timestamp) + 600n;
  const action = (out, proof) => AbiCoder.defaultAbiCoder().encode(
    ['bytes32','bytes32','uint8','uint64','bytes'], [before,out,index,value,proof]);
  const signFor = async (n, a) => sign(null, getBytes(await service.signingMessage(n,expiry,a)), signer.privateKey);
  const valid = action(after,witness);
  const signBad = async bad => assert.rejects(service.execute.staticCall(0, expiry, bad, await signFor(0,bad), gas),
    e => e.revert?.name === 'InvalidTransition');
  await signBad(action(keccak256(after),witness));
  await signBad(action(after,witness.slice(0,-2)));
  const changed = (parseInt(witness.slice(2,4),16) ^ 1).toString(16).padStart(2,'0');
  await signBad(action(after,'0x' + changed + witness.slice(4)));
  assert.equal(await service.stateRoot(), before);
  assert.equal(await service.nonce(), 0n);
  const authorized = await signFor(0,valid);
  await assert.rejects(service.execute.staticCall(0,expiry,valid,Buffer.alloc(7856),gas),
    e => e.revert?.name === 'InvalidSignature');
  const tx = await service.execute(0,expiry,valid,authorized,gas);
  const receipt = await tx.wait();
  assert.equal(receipt.status, 1);
  assert.equal(await service.stateRoot(), after);
  assert.equal(await service.nonce(), 1n);
  await assert.rejects(service.execute.staticCall(1,expiry,valid,await signFor(1,valid),gas),
    e => e.revert?.name === 'InvalidTransition');
  t.diagnostic('Hash-only proof update including SLH authorization: ' + receipt.gasUsed +
    ' gas; ' + getBytes(tx.data).length + ' calldata bytes (256-byte witness)');
});

test('canonical packed actions retain the existing counter range and authorization', {timeout: 120000}, async (t) => {
  const cs = compile();
  const provider = await localEvm(t);
  const owner = await provider.getSigner(0);
  const relayer = await provider.getSigner(1);
  const gas = {gasLimit: 16_777_216n};
  const deploy = async (file, name, ...args) => {
    const a = cs[file][name];
    return (await new ContractFactory(a.abi, '0x' + a.evm.bytecode.object, owner)
      .deploy(...args, gas)).waitForDeployment();
  };
  const signer = generateKeyPairSync('ml-dsa-44');
  const prepared = prepareParallel44(signer.publicKey);
  const keyData = hexlify(prepared.key);
  const keyBlob = await deployRuntime(owner, keyData);
  const kernel = await deployRuntime(owner, hexlify(kernel44()));
  const profile = await deploy(fast44File, 'MLDSA44ParallelProfile', kernel);
  const args = [profile.target, await profile.profileId(), keccak256(await provider.getCode(profile.target)),
    keyBlob, keccak256(keyData)];
  const salt = hexlify(randomBytes(32));
  const normal = (await deploy('contracts/framework/PQFramework.sol', 'CounterService', ...args, salt)).connect(relayer);
  const packed = (await deploy('contracts/framework/PackedCounterService.sol', 'PackedCounterService', ...args, salt)).connect(relayer);
  const expiry = BigInt((await provider.getBlock('latest')).timestamp) + 600n;
  const word = (op,v) => AbiCoder.defaultAbiCoder().encode(['uint256','uint256'],[op,v]).slice(2);
  const pack = (op,v) => {
    let hex = BigInt(v).toString(16);
    if (hex.length % 2) hex = '0' + hex;
    return op.toString(16).padStart(2,'0') + (hex.length/2).toString(16).padStart(2,'0') + hex;
  };
  const classicalBytes = '0x' + (word(1,7) + word(2,3)).repeat(4);
  const packedBytes = '0x' + (pack(1,7) + pack(2,3)).repeat(4);
  const beforeDecoder = await deploy('test/fixtures/PackedCounterBefore.sol','PackedCounterBefore', ...args, salt);
  const afterDecoder = await deploy('test/fixtures/PackedCounterAfter.sol','PackedCounterAfter', ...args, salt);
  const estimate = (c, payload) => c.preview.estimateGas(payload);
  const boundaryWidths = [1, 30, 31, 32];
  const edge = '0x' + boundaryWidths.map(n => {
    const v = (1n << BigInt(8 * (n-1))) + 1n;
    return pack(1,v) + pack(2,v);
  }).join('');
  assert.equal(await beforeDecoder.preview(edge), await afterDecoder.preview(edge));
  assert.equal(await beforeDecoder.preview(packedBytes), await afterDecoder.preview(packedBytes));
  t.diagnostic('Packed decoder preview transaction estimate (old/new, same bytes): ' +
    [await estimate(beforeDecoder,packedBytes),await estimate(afterDecoder,packedBytes)].join('/'));
  const signFor = async (service, nonce, action) => {
    const message = getBytes(await service.signingMessage(nonce,expiry,action));
    return prepared.envelope(message, sign(null, message, signer.privateKey));
  };
  for (const rejected of ['0x','0x0100ff','0x01020007','0x0102ff','0x030107','0x01010700']) {
    await assert.rejects(packed.execute.staticCall(0,expiry,rejected,await signFor(packed,0,rejected),gas),
      e => e.revert?.name === 'InvalidInstruction');
  }
  await assert.rejects(packed.execute.staticCall(0,expiry,packedBytes,await signFor(normal,0,packedBytes),gas),
    e => e.revert?.name === 'InvalidSignature');
  assert.equal(await packed.nonce(), 0n);
  const send = async (c, n, payload) => {
    const tx = await c.execute(n,expiry,payload,await signFor(c,n,payload),gas);
    const r = await tx.wait();
    assert.equal(r.status, 1);
    return [getBytes(tx.data).length, r.gasUsed];
  };
  const full = await send(normal,0,classicalBytes);
  const compact = await send(packed,0,packedBytes);
  assert.equal(await normal.value(),16n);
  assert.equal(await packed.value(),16n);
  // 480 bytes of padded action data plus 192 bytes of padded checkpoint
  // data saved when the shorter message fits in three SHAKE rate blocks.
  assert.equal(full[0], 4 + 6*32 + 512 + 3296);
  assert.equal(compact[0], 4 + 6*32 + 32 + 3104);
  assert.equal(full[0]-compact[0], 480 + 192);
  const big = (1n << 256n) - 17n;
  await send(packed,1,'0x' + pack(1,big));
  assert.equal(await packed.value(),(1n << 256n) - 1n);
  const overflow = '0x' + pack(1,1);
  await assert.rejects(packed.execute.staticCall(2,expiry,overflow,await signFor(packed,2,overflow),gas),
    e => e.revert?.name === 'InvalidInstruction');
  assert.equal(await packed.nonce(),2n);
  t.diagnostic('8 actions ABI vs packed (calldata bytes / gas): ' + full.join('/') + ' vs ' + compact.join('/'));
});

if (process.env.PQ_MLDSA_HOTSPOTS === '1') {
  test('ML-DSA-87 stages and low-level candidates agree with the pinned verifier', { timeout: 240_000 }, async (t) => {
    const provider = await localEvm(t);
    const deployer = await provider.getSigner(0);
    const relayer = await provider.getSigner(1);
    const gas = { gasLimit: 16_777_216n };
    const baseline = compile();
    const factoryFile = 'vendor/skale/src/MLDSAKeyFactory.sol';
    const probeFile = 'test/fixtures/MLDSAHotspotProbe.sol';
    const probeName = 'MLDSAHotspotProbe';
    const deploy = async (contracts, file, name) => {
      const a = contracts[file][name];
      return (await new ContractFactory(a.abi, '0x' + a.evm.bytecode.object, deployer)
        .deploy(gas)).waitForDeployment();
    };
    const factory = await deploy(baseline, factoryFile, 'MLDSAKeyFactory');
    const stock = await deploy(compile('stock'), probeFile, probeName);
    const instrumented = await deploy(compile('profile'), probeFile, probeName);
    const choices = process.env.PQ_RAW_SAMPLER === '1'
      ? { stackTheta: 'stack-theta', zeroCopy: 'sampler-zero-copy' }
      : { fusedIota: 'fused-iota', packedMatrix: 'packed-matrix4' };
    if (packedInverse) {
      choices.packedInverse = packedInverseMode;
      choices.forward = 'forward-ntt';
    }
    const variants = { stock };
    for (const [label, mode] of Object.entries(choices)) {
      variants[label] = await deploy(compile(mode), probeFile, probeName);
    }
    const sizes = {};
    for (const [label, probe] of Object.entries(variants)) {
      sizes[label] = getBytes(await provider.getCode(probe.target)).length;
    }
    t.diagnostic('mldsa-probe-bytes ' + JSON.stringify(sizes));
    for (const length of [0, 1, 63, 64, 135, 136, 137, 272, 1024]) {
      const input = Buffer.from(Array.from({length}, (_, i) => (i * 113 + 41) & 255));
      const expected = createHash('shake256', { outputLength: 64 }).update(input).digest('hex');
      for (const probe of Object.values(variants)) {
        const [first, second] = await probe.shake(input);
        assert.equal(first.slice(2) + second.slice(2), expected);
      }
    }

    const stageInterface = new Interface(['error StageGas(uint256[8] checkpoints, bool accepted)']);
    const receipts = [];
    for (const length of [0, 64, 320]) {
      const { publicKey, privateKey } = generateKeyPairSync('ml-dsa-87');
      const pk = publicKey.export({ format:'raw-public' });
      const hash = keccak256(pk);
      for (const tx of [
        () => factory.registerT(2, pk, gas),
        () => factory.registerAPart(2, pk, 0, gas),
        () => factory.registerAPart(2, pk, 1, gas)
      ]) assert.equal((await (await tx()).wait()).status, 1);
      assert.equal(await factory.isRegistered(2, hash), true);
      const message = Buffer.from(Array.from({length}, (_, i) => i & 255));
      const signature = sign(null, message, privateKey);
      assert.equal(verify(null, message, publicKey, signature), true);
      const damaged = Buffer.from(signature);
      damaged[0] ^= 1;
      for (const lane of ['raw','registered']) {
        const prefix = lane === 'raw' ? [pk] : [factory.target, hash];
        const inputs = [...prefix, message, signature];
        for (const probe of Object.values(variants)) {
          assert.equal(await probe[lane].staticCall(...inputs, gas), true);
          assert.equal(await probe[lane].staticCall(...prefix, message, damaged, gas), false);
          assert.equal(await probe[lane].staticCall(...prefix, Buffer.concat([message, Buffer.from([1])]),
            signature, gas), false);
          assert.equal(await probe[lane].staticCall(...prefix, message, signature.subarray(1), gas), false);
        }
        let measured;
        await assert.rejects(instrumented[lane].staticCall(...inputs, gas), e => {
          const parsed = stageInterface.parseError(e.data ?? '0x');
          if (parsed?.name !== 'StageGas') return false;
          const [checkpoints, accepted] = parsed.args;
          assert.equal(accepted, true);
          measured = Object.fromEntries(stages.map((stage, i) => {
            const delta = Number(checkpoints[i] - checkpoints[i + 1]);
            assert(delta > 0);
            return [stage, delta];
          }));
          return true;
        });
        let calldata;
        const txGas = {};
        for (const [label, probe] of Object.entries(variants)) {
          const tx = await probe.connect(relayer)[lane].send(...inputs, gas);
          calldata ??= tx.data;
          assert.equal(tx.data, calldata);
          const receipt = await tx.wait();
          assert.equal(receipt.status, 1);
          txGas[label] = Number(receipt.gasUsed);
        }
        const savings = Object.fromEntries(Object.keys(choices).map(label => [label, txGas.stock - txGas[label]]));
        if (packedInverse) {
          assert(txGas.forward < txGas.packedInverse && txGas.packedInverse < txGas.stock,
            lane + ' verification gas ' + JSON.stringify(txGas));
        }
        const row = { lane, length, stages: measured, txGas, savings };
        receipts.push(row);
        t.diagnostic('mldsa-hotspot ' + JSON.stringify(row));
      }
    }
    assert.equal(receipts.length, 6);
  });
}

if (process.env.PQ_PACKED_LIFECYCLE === '1') {
  test('packed inverse ML-DSA-87 lifecycle on stock Osaka', { timeout: 300_000 }, async t => {
    const baseline = compile();
    const factoryFile = 'vendor/skale/src/MLDSAKeyFactory.sol';
    const candidate = compile(packedInverse ? 'forward-ntt' : packedInverseMode, factoryFile);
    const provider = await localEvm(t);
    const deployer = await provider.getSigner(0);
    const relayer = await provider.getSigner(1);
    const gas = { gasLimit: 16_777_216n };
    const code = target => provider.send('eth_getCode', [target, 'latest']);
    const hashCode = async target => keccak256(await code(target));
    async function confirmed(tx) {
      const receipt = await (await tx).wait();
      assert.equal(receipt.status, 1);
      return receipt;
    }
    async function deploy(contracts, file, name, ...args) {
      const a = contracts[file][name];
      const c = await new ContractFactory(a.abi, '0x' + a.evm.bytecode.object, deployer)
        .deploy(...args, gas);
      const receipt = await confirmed(c.deploymentTransaction());
      return [c.connect(relayer), Number(receipt.gasUsed)];
    }

    const [factory, factoryDeploy] = await deploy(candidate, factoryFile, 'MLDSAKeyFactory');
    const factoryCode = await code(factory.target);
    assert.equal(factoryCode, '0x' + candidate[factoryFile].MLDSAKeyFactory.evm.deployedBytecode.object);
    const runtimeBytes = getBytes(factoryCode).length;
    assert(runtimeBytes <= 24_576);
    const [registeredProfile, registeredProfileDeploy] = await deploy(baseline,
      'contracts/framework/MLDSA87RegisteredProfile.sol', 'MLDSA87RegisteredProfile',
      factory.target, keccak256(factoryCode));
    const [rawProfile, rawProfileDeploy] = await deploy(baseline,
      'contracts/framework/MLDSAProfiles.sol', 'MLDSA87RawProfile');
    const setup = {
      raw: { profile: rawProfileDeploy },
      registered: { factory: factoryDeploy, profile: registeredProfileDeploy },
    };
    t.diagnostic('lifecycle shared setup ' + JSON.stringify({ runtimeBytes, ...setup }));
    const one = AbiCoder.defaultAbiCoder().encode(['uint256', 'uint256'], [1, 7]);
    const batch = '0x' + one.slice(2).repeat(8);
    const invalid = error => error.revert?.name === 'InvalidSignature';
    for (let sample = 0; sample < 3; sample++) {
      const { publicKey, privateKey } = generateKeyPairSync('ml-dsa-87');
      const pk = publicKey.export({ format: 'raw-public' });
      assert.equal(pk.length, 2592);
      const pkHash = keccak256(pk);
      const keyData = '0x00' + pk.toString('hex');
      const blob = await confirmed(deployer.sendTransaction({
        data: '0x610a21600e600039610a216000f3' + keyData.slice(2), gasLimit: 1_000_000n,
      }));
      assert.equal(await code(blob.contractAddress), keyData);
      const makeCounter = async profile => deploy(baseline, 'contracts/framework/PQFramework.sol',
        'CounterService', profile.target, await profile.profileId(), await hashCode(profile.target),
        blob.contractAddress, keccak256(keyData), keccak256('0x0107'));
      const [raw, rawDeploy] = await makeCounter(rawProfile);
      const [registered, registeredDeploy] = await makeCounter(registeredProfile);
      const deadline = (await provider.getBlock('latest')).timestamp + 600;
      const signFor = async (service, nonce, action) => sign(null,
        getBytes(await service.signingMessage(nonce, deadline, action)), privateKey);
      const first = await signFor(registered, 0, one);
      assert.equal(await factory.isRegistered(2, pkHash), false);
      await assert.rejects(registered.execute.staticCall(0, deadline, one, first, gas), invalid);
      const tReceipt = await confirmed(factory.registerT(2, pk, gas));
      const a0 = await confirmed(factory.registerAPart(2, pk, 0, gas));
      assert.equal(await factory.isRegistered(2, pkHash), false);
      await assert.rejects(registered.execute.staticCall(0, deadline, one, first, gas), invalid);
      const a1 = await confirmed(factory.registerAPart(2, pk, 1, gas));
      assert.equal(await factory.isRegistered(2, pkHash), true);
      await assert.rejects(registered.execute.staticCall(0, deadline, batch, first, gas), invalid);
      const enrollment = [tReceipt, a0, a1].map(r => Number(r.gasUsed));
      const enrollGas = enrollment.reduce((sum, n) => sum + n, 0);
      assert.equal(await code(factory.target), factoryCode);
      for (const [actionCount, action] of [[1, one], [8, batch]]) {
        // Reset only between workloads. Within each workload, use consecutive mined transactions.
        const snapshot = await provider.send('evm_snapshot', []);
        let existingDelta = rawDeploy - registeredDeploy - enrollGas;
        let dedicatedDelta = existingDelta + rawProfileDeploy - registeredProfileDeploy - factoryDeploy;
        const rows = [];
        for (let nonce = 0; nonce < 5; nonce++) {
          const rawSig = await signFor(raw, nonce, action);
          const registeredSig = await signFor(registered, nonce, action);
          const rawReceipt = await confirmed(raw.execute(nonce, deadline, action, rawSig, gas));
          const registeredReceipt = await confirmed(registered.execute(nonce, deadline, action, registeredSig, gas));
          const rawGas = Number(rawReceipt.gasUsed), registeredGas = Number(registeredReceipt.gasUsed);
          assert(rawGas > registeredGas);
          assert.deepEqual(rawReceipt.logs.map(l => [l.data, l.topics]),
            registeredReceipt.logs.map(l => [l.data, l.topics]));
          for (const service of [raw, registered]) {
            assert.equal(await service.nonce(), BigInt(nonce + 1));
            assert.equal(await service.value(), BigInt((nonce + 1) * 7 * actionCount));
          }
          existingDelta += rawGas - registeredGas;
          dedicatedDelta += rawGas - registeredGas;
          rows.push({ call: nonce + 1, rawGas, registeredGas, existingDelta, dedicatedDelta });
        }
        const firstNonnegative = key => rows.find(row => row[key] >= 0)?.call ?? null;
        t.diagnostic('lifecycle measurement ' + JSON.stringify({ sample: sample + 1, actionCount,
          keyBlobDeploy: Number(blob.gasUsed), rawCounterDeploy: rawDeploy, registeredCounterDeploy: registeredDeploy,
          enrollment, rows, breakEven: { existing: firstNonnegative('existingDelta'),
            dedicated: firstNonnegative('dedicatedDelta') } }));
        assert.equal(await provider.send('evm_revert', [snapshot]), true);
      }
    }
  });
}

if (process.env.PQ_OPTIMIZATION_LOOPS === '1') {
  test('registered ML-DSA-87 optimization sweep compares identical signed counter transactions',
    { timeout: 300_000 }, async (t) => {
      const provider = await localEvm(t);
      const deployer = await provider.getSigner(0);
      const relayer = await provider.getSigner(1);
      const gas = { gasLimit: 16_777_216n };
      const factoryFile = 'vendor/skale/src/MLDSAKeyFactory.sol';
      const factoryName = 'MLDSAKeyFactory';
      const profileFile = 'contracts/framework/MLDSA87RegisteredProfile.sol';
      const counterFile = 'contracts/framework/PQFramework.sol';
      const baseline = compile();
      async function deploy(file, name, ...args) {
        const a = baseline[file][name];
        return (await new ContractFactory(a.abi, '0x' + a.evm.bytecode.object, deployer)
          .deploy(...args, gas)).waitForDeployment();
      }

      const factory = await deploy(factoryFile, factoryName);
      const stock = await provider.send('eth_getCode', [factory.target, 'latest']);
      const fused = process.env.PQ_FUSED_MATRIX === '1';
      const post = process.env.PQ_POST_TRANSFORM === '1';
      const swar = process.env.PQ_SWAR_HINT === '1';
      const modes = swar ? ['stock', 'fused-row4-post-both', 'fused-row8-post-both', 'fused-row4-post-both-swar-hint', 'fused-row8-post-both-swar-hint']
        : post ? ['stock', 'fused-row4', 'fused-row4-post-hint', 'fused-row4-post-ntt', 'fused-row4-post-both',
        'fused-row8', 'fused-row8-post-hint', 'fused-row8-post-ntt', 'fused-row8-post-both']
        : fused ? ['stock', 'packed-pair4-t4', 'fused-row2', 'fused-row4', 'fused-row8']
        : ['stock', 'packed-matrix4', 'packed-matrix8', 'packed-pair4', 'packed-pair4-t4'];
      if (packedInverse) {
        assert(swar);
        modes.push(...packedModes);
      }
      const code = { stock };
      const artifacts = {};
      const sizes = {};
      for (const mode of modes) {
        if (mode !== 'stock') {
          artifacts[mode] = compile(mode, factoryFile)[factoryFile][factoryName];
          code[mode] = '0x' + artifacts[mode].evm.deployedBytecode.object;
        }
        sizes[mode] = getBytes(code[mode]).length;
        assert(sizes[mode] <= 24_576, mode + ' exceeds runtime code limit: ' + sizes[mode]);
      }
      t.diagnostic('optimization runtime bytes ' + JSON.stringify(sizes));
      if (swar) {
        const message = getBytes(keccak256('0x6508'));
        const {publicKey, privateKey} = generateKeyPairSync('ml-dsa-65');
        const pk = publicKey.export({format:'raw-public'});
        const ph = keccak256(pk);
        const signature = sign(null, message, privateKey);
        for (const mode of modes.filter(mode => mode.endsWith('-swar-hint') || packedModes.includes(mode))) {
          const candidate = packedModes.includes(mode);
          const snapshot = candidate ? await provider.send('evm_snapshot', []) : null;
          const a = artifacts[mode];
          const deployed = await (await new ContractFactory(a.abi,'0x'+a.evm.bytecode.object,deployer)
            .deploy(gas)).waitForDeployment();
          assert.equal(await provider.getCode(deployed.target), code[mode]);
          await (await deployed.registerT(1,pk,gas)).wait();
          await (await deployed.registerAPart(1,pk,0,gas)).wait();
          assert.equal(await deployed.verify(1,ph,message,signature,gas),true);
          assert.equal(await deployed.verify(1,ph,keccak256('0x6509'),signature,gas),false);
          if (candidate) {
            const dsa44 = generateKeyPairSync('ml-dsa-44');
            const pk44 = dsa44.publicKey.export({ format:'raw-public' });
            const sig44 = sign(null, message, dsa44.privateKey);
            await (await deployed.registerT(0,pk44,gas)).wait();
            await (await deployed.registerAPart(0,pk44,0,gas)).wait();
            assert.equal(await deployed.verify(0,keccak256(pk44),message,sig44,gas),true);
            assert.equal(await deployed.verify(0,keccak256(pk44),keccak256('0x6509'),sig44,gas),false);
            assert.equal(await provider.send('evm_revert', [snapshot]), true);
          }
        }
      }

      const one = AbiCoder.defaultAbiCoder().encode(['uint256', 'uint256'], [1,7]);
      const batch = '0x' + one.slice(2).repeat(8);
      const salt = keccak256('0x0107');
      const wrongSigner = generateKeyPairSync('ml-dsa-87').privateKey;
      const fixture = frozenSwar === 'verify' ? JSON.parse(read(frozenPath)) : null;
      if (frozenSwar) {
        let version = solc.version();
        if (process.env.PQ_SOLC_BIN) {
          const cmd = spawnSync(process.env.PQ_SOLC_BIN, ['--version'], { encoding: 'utf8', windowsHide: true });
          assert.equal(cmd.status, 0, cmd.error?.message ?? cmd.stderr);
          version = cmd.stdout;
        }
        assert.match(version, /0\.8\.30\+commit\.73712a01/, 'frozen benchmark compiler');
      }
      for (let trial = 0; trial < (frozenSwar ? 1 : 3); ++trial) {
        const keys = fixture ? null : generateKeyPairSync('ml-dsa-87');
        const pk = fixture ? Buffer.from(getBytes(fixture.publicKey)) : keys.publicKey.export({format: 'raw-public'});
        const privateKey = keys?.privateKey;
        const keyData = '0x00' + pk.toString('hex');
        const keyBlob = await deployRuntime(deployer, keyData);
        for (const registration of [
          () => factory.registerT(2, pk, gas), () => factory.registerAPart(2, pk, 0, gas),
          () => factory.registerAPart(2, pk, 1, gas)
        ]) assert.equal((await (await registration()).wait()).status, 1);

        const deadline = BigInt(frozenSwar ? frozenTime + 86_400 : (await provider.getBlock('latest')).timestamp + 600);
        const receipts = {};
        const signed = [];
        for (const mode of modes) {
          const snapshot = await provider.send('evm_snapshot', []);
          try {
            // Local fixture only. All variants see exactly the same registered cache,
            // addresses, nonce, signer and transaction bytes. Deploy fresh bindings
            // after the substitution so actual production code-hash checks still run.
            if (mode !== 'stock') await provider.send('anvil_setCode', [factory.target, code[mode]]);
            assert.equal(await provider.send('eth_getCode', [factory.target, 'latest']), code[mode]);
            assert.equal(await factory.isRegistered(2, keccak256(pk)), true);
            const profile = await deploy(profileFile, 'MLDSA87RegisteredProfile', factory.target, keccak256(code[mode]));
            const service = (await deploy(counterFile, 'CounterService', profile.target, await profile.profileId(),
              keccak256(await provider.send('eth_getCode', [profile.target, 'latest'])),
              keyBlob, keccak256(keyData), salt)).connect(relayer);
            const measured = [];
            for (const [index, action] of [one, batch].entries()) {
              const nonce = BigInt(index);
              const message = await service.signingMessage(nonce, deadline, action);
              const expected = index === 0 ? 7n : 63n;
              if (mode === 'stock') {
                signed[index] = fixture ? { ...fixture.calls[index] }
                  : { message, signature: hexlify(sign(null, getBytes(message), privateKey)) };
              }
              assert.equal(message, signed[index].message);
              const signature = signed[index].signature;
              const args = [nonce, deadline, action, signature];
              const data = service.interface.encodeFunctionData('execute', args);
              if (mode === 'stock') signed[index].data = data;
              assert.equal(data, signed[index].data);
              if (index === 0) {
                const damaged = getBytes(signature);
                damaged[0] ^= 1;
                for (const [badAction, badSig] of [[batch, signature], [action, damaged],
                  [action, sign(null, getBytes(message), wrongSigner)], [action, damaged.subarray(1)]]) {
                  await assert.rejects(service.execute.staticCall(nonce, deadline, badAction, badSig, gas),
                    e => e.revert?.name === 'InvalidSignature');
                }
              }
              if (frozenSwar) await provider.send('evm_setNextBlockTimestamp', [frozenTime + 600 + index]);
              const tx = await service.execute(...args, swar ? { ...gas, gasPrice: 2_000_000_000n } : gas);
              if (frozenSwar && mode === 'stock') {
                signed[index].service = service.target;
                signed[index].txHash = tx.hash;
              }
              if (swar) {
                const raw = await provider.send('eth_getRawTransactionByHash', [tx.hash]);
                assert(typeof raw === 'string');
                if (mode === 'stock') signed[index].raw = raw;
                assert.equal(raw, signed[index].raw);
              }
              const receipt = await tx.wait();
              assert.equal(receipt.status, 1);
              if (frozenSwar) assert.equal((await provider.getBlock(receipt.blockNumber)).timestamp, frozenTime + 600 + index);
              assert.equal(BigInt(await provider.send('eth_getStorageAt', [service.target, '0x0', 'latest'])), nonce + 1n);
              assert.equal(BigInt(await provider.send('eth_getStorageAt', [service.target, '0x1', 'latest'])), expected);
              assert.equal(receipt.logs.length, 1);
              if (mode === 'stock') signed[index].log = [receipt.logs[0].data, ...receipt.logs[0].topics];
              assert.deepEqual([receipt.logs[0].data, ...receipt.logs[0].topics], signed[index].log);
              await assert.rejects(service.execute.staticCall(...args, gas), e => e.revert?.name === 'InvalidNonce');
              measured.push(Number(receipt.gasUsed));
            }
            receipts[mode] = measured;
          } finally {
            assert.equal(await provider.send('evm_revert', [snapshot]), true);
          }
        }
        const comparisons = swar ? modes.filter(mode => receipts[mode] && mode.endsWith('-swar-hint')).map(mode => [mode, 'fused-row8-post-both'])
          : post
          ? modes.filter(mode => mode.includes('-post-')).map(mode => [mode, mode.split('-post-')[0]])
          : modes.slice(1).map((mode, i) => [mode, modes[i]]);
        const savings = Object.fromEntries(comparisons.map(([mode, prior]) => {
          for (const index of [0, 1]) {
            assert(receipts[mode][index] < receipts[prior][index],
              mode + ' must save gas over ' + prior + ' for both workloads');
          }
          return [mode, receipts[prior].map((gas, i) => gas - receipts[mode][i])];
        }));
        if (packedInverse) {
          for (const index of [0, 1]) {
            assert(receipts[packedInverseMode][index] <
              receipts['fused-row4-post-both-swar-hint'][index], 'packed inverse must improve width-four gas');
            assert(receipts['forward-ntt'][index] < receipts[packedInverseMode][index],
              'forward NTT must improve packed inverse gas ' + JSON.stringify(receipts));
          }
        }
        if (post && !swar) {
          for (const width of [4, 8]) {
            const prefix = 'fused-row' + width + '-post-';
            for (const index of [0, 1]) {
              assert(receipts[prefix + 'both'][index] < receipts[prefix + 'hint'][index]);
              assert(receipts[prefix + 'both'][index] < receipts[prefix + 'ntt'][index]);
            }
          }
        }
        t.diagnostic('optimization trial ' + JSON.stringify({trial, receipts, savings}));
        if (frozenSwar) {
          const replay = {
            format: 'mldsa87-registered-osaka-replay-v1',
            setup: 'stock registration and snapshots with local runtime substitution',
            compiler: '0.8.30+commit.73712a01',
            settings: { evmVersion: 'osaka', viaIR: true, optimizerRuns: 10_000 },
            client: await provider.send('web3_clientVersion', []),
            chainId: localChain, genesisTimestamp: frozenTime, deadline: Number(deadline),
            factory: factory.target, keyBlob, relayer: await relayer.getAddress(),
            publicKey: hexlify(pk), registered: true,
            runtime: Object.fromEntries(modes.map(mode => [mode, { bytes: sizes[mode], hash: keccak256(code[mode]) }])),
            calls: signed.map(({ message, signature, service, txHash, data, raw }, index) => {
              const bytes = getBytes(data), zeroBytes = bytes.filter(byte => byte === 0).length;
              assert.equal(keccak256(raw), txHash);
              return { message, signature, service, txHash, calldataHash: keccak256(data),
                zeroBytes, nonzeroBytes: bytes.length - zeroBytes, timestamp: frozenTime + 600 + index, status: 1 };
            }),
            receipts,
          };
          if (fixture) {
            for (const name of packedModes) {
              t.diagnostic(name + ' ' + JSON.stringify({ runtime: replay.runtime[name], gas: replay.receipts[name] }));
              delete replay.runtime[name];
              delete replay.receipts[name];
            }
            assert.deepEqual(replay, fixture);
          }
          else writeFileSync(new URL(frozenPath, root), JSON.stringify(replay, null, 2) + '\n', { flag: 'wx' });
          t.diagnostic('frozen signed replay ' + frozenSwar + ' completed');
        }
      }
    });
}

test('optional ML-DSA-87 key witness matches the raw stored-key counter', {timeout: 180_000}, async t => {
  const provider = await localEvm(t);
  const deployer = await provider.getSigner(0);
  const relayer = await provider.getSigner(1);
  const gas = {gasLimit: 16_777_216n};
  const baseline = compile();
  const witnessFile = 'contracts/framework/MLDSA87WitnessCounter.sol';
  async function deploy(file, name, ...args) {
    const a = baseline[file][name];
    const c = await new ContractFactory(a.abi, '0x' + a.evm.bytecode.object, deployer).deploy(...args, gas);
    const receipt = await c.deploymentTransaction().wait();
    assert.equal(receipt.status, 1);
    return [c.connect(relayer), Number(receipt.gasUsed)];
  }
  const hashCode = async c => keccak256(await provider.getCode(c.target));
  const [rawProfile, rawProfileGas] = await deploy('contracts/framework/MLDSAProfiles.sol', 'MLDSA87RawProfile');
  const [witnessProfile, witnessProfileGas] = await deploy(witnessFile, 'MLDSA87WitnessProfile');
  const {publicKey, privateKey} = generateKeyPairSync('ml-dsa-87');
  const pk = publicKey.export({format: 'raw-public'});
  assert.equal(pk.length, 2592);
  const keyData = '0x00' + pk.toString('hex');
  const keyInit = '0x610a21600e600039610a216000f3' + keyData.slice(2);
  const blobReceipt = await (await deployer.sendTransaction({data:keyInit, gasLimit:1_000_000n})).wait();
  assert.equal(blobReceipt.status, 1);
  assert.equal(await provider.getCode(blobReceipt.contractAddress), keyData);
  const salt = keccak256('0x0107');
  const [stored, storedDeploy] = await deploy('contracts/framework/PQFramework.sol', 'CounterService',
    rawProfile.target, await rawProfile.profileId(), await hashCode(rawProfile),
    blobReceipt.contractAddress, keccak256(keyData), salt);
  const [witness, witnessDeploy] = await deploy(witnessFile, 'MLDSA87WitnessCounter',
    witnessProfile.target, await hashCode(witnessProfile), keccak256(pk), salt);
  assert.notEqual(await stored.profileId(), await witness.profileId());
  const one = AbiCoder.defaultAbiCoder().encode(['uint256','uint256'], [1,7]);
  const batch = '0x' + one.slice(2).repeat(8);
  const deadline = BigInt((await provider.getBlock('latest')).timestamp + 600);
  const rows = [];
  for (const [index, action] of [one, batch].entries()) {
    const nonce = BigInt(index);
    const rawMessage = await stored.signingMessage(nonce, deadline, action);
    const witnessMessage = await witness.signingMessage(nonce, deadline, action);
    assert.notEqual(rawMessage, witnessMessage);
    const rawSig = sign(null, getBytes(rawMessage), privateKey);
    const witnessSig = sign(null, getBytes(witnessMessage), privateKey);
    const invalid = error => error.revert?.name === 'InvalidSignature';
    if (!index) {
      const wrongKey = generateKeyPairSync('ml-dsa-87').publicKey.export({format: 'raw-public'});
      for (const [sig, key, data] of [
        [witnessSig, wrongKey, action], [witnessSig, pk.subarray(1), action],
        [witnessSig, pk, batch], [rawSig, pk, action], [witnessSig.subarray(1), pk, action],
      ]) await assert.rejects(witness.execute.staticCall(nonce, deadline, data, sig, key, gas), invalid);
      await assert.rejects(stored.execute.staticCall(nonce, deadline, action, witnessSig, gas), invalid);
      assert.equal(await witness.nonce(), 0n);
      assert.equal(await witness.value(), 0n);
    }
    const receipts = [];
    for (const [service, args] of [
      [stored, [nonce, deadline, action, rawSig]], [witness, [nonce, deadline, action, witnessSig, pk]],
    ]) {
      const tx = await service.execute(...args, gas);
      const receipt = await tx.wait();
      assert.equal(receipt.status, 1);
      assert.equal(await service.nonce(), nonce + 1n);
      assert.equal(await service.value(), index === 0 ? 7n : 63n);
      assert.equal(receipt.logs.length, 1);
      const data = getBytes(tx.data);
      const tokens = data.reduce((sum,b) => sum + (b === 0 ? 1 : 4), 0);
      receipts.push({used:Number(receipt.gasUsed), bytes:data.length, calldataGas:4*tokens,
        log:[receipt.logs[0].data, ...receipt.logs[0].topics]});
      await assert.rejects(service.execute.staticCall(...args, gas), e => e.revert?.name === 'InvalidNonce');
    }
    assert.deepEqual(receipts[0].log, receipts[1].log);
    assert.equal(receipts[1].bytes - receipts[0].bytes, 2656);
    rows.push({actions:index === 0 ? 1 : 8,
      stored:receipts[0].used, witness:receipts[1].used,
      storedBytes:receipts[0].bytes, witnessBytes:receipts[1].bytes,
      extraDataGas:receipts[1].calldataGas - receipts[0].calldataGas});
  }
  t.diagnostic('key witness receipts ' + JSON.stringify({
    profileDeploy:{stored:rawProfileGas,witness:witnessProfileGas},
    serviceDeploy:{stored:storedDeploy,witness:witnessDeploy},
    blobDeploy:Number(blobReceipt.gasUsed),rows
  }));
});

if (process.env.PQ_POST_CORPUS === '1') {
  test('published ML-DSA hint boundary corpus agrees with registered optimized factory', {timeout: 180_000}, async t => {
    const revision = 'c0cfeee0654850a5f407628a00381e6e685227cd';
    const specs = [
      {dsa:65,set:1,parts:1,pk:1952,sig:3309,blob:'fa871a3c8c76b0cf871879243ad34fa2cbd79000',
        ids:[140,141,143,144,148,149,161]},
      {dsa:87,set:2,parts:2,pk:2592,sig:4627,blob:'a36d36421cf441440624446d2b8419646609b077',
        ids:[153,155,157,158,161,162,174,240]},
    ];
    const corpora = await Promise.all(specs.map(async spec => {
      const url = 'https://raw.githubusercontent.com/C2SP/wycheproof/' + revision +
        '/testvectors_v1/mldsa_' + spec.dsa + '_verify_test.json';
      const response = await fetch(url, {signal:AbortSignal.timeout(20_000), redirect:'error'});
      assert.equal(response.status, 200);
      const data = Buffer.from(await response.arrayBuffer());
      assert.equal(createHash('sha1').update('blob ' + data.length + '\0').update(data).digest('hex'), spec.blob);
      const fixture = JSON.parse(data.toString('utf8'));
      assert.equal(fixture.algorithm, 'ML-DSA-' + spec.dsa);
      const rows = fixture.testGroups.flatMap(group => group.tests.filter(c => spec.ids.includes(c.tcId))
        .map(c => ({...c, publicKey:group.publicKey})));
      assert.deepEqual(rows.map(c => c.tcId).sort((a,b) => a-b), spec.ids);
      assert.equal(new Set(rows.map(c => c.publicKey)).size, spec.dsa === 87 ? 3 : 2);
      return rows;
    }));
    const provider = await localEvm(t);
    const deployer = await provider.getSigner(0);
    const cap = {gasLimit:16_777_216n};
    const f = 'vendor/skale/src/MLDSAKeyFactory.sol';
    const name = 'MLDSAKeyFactory';
    const base = compile()[f][name];
    const factory = await (await new ContractFactory(base.abi, '0x' + base.evm.bytecode.object, deployer)
      .deploy(cap)).waitForDeployment();
    const variants = { stock: await provider.getCode(factory.target) };
    for (const mode of packedInverse ? packedModes : ['fused-row8-post-both']) {
      const opt = compile(mode, f)[f][name];
      variants[mode] = '0x' + opt.evm.deployedBytecode.object;
      assert(getBytes(variants[mode]).length <= 24_576);
    }
    for (const [i,spec] of specs.entries()) {
      const rows = corpora[i];
      const keys = [...new Set(rows.map(c => c.publicKey))];
      for (const key of keys) {
        assert.equal(key.length, 2 * spec.pk);
        const pk = '0x' + key;
        const ph = keccak256(pk);
        assert.equal((await (await factory.registerT(spec.set, pk, cap)).wait()).status,1);
        for (let p=0;p<spec.parts;p++) {
          assert.equal((await (await factory.registerAPart(spec.set, pk, p, cap)).wait()).status,1);
        }
        assert.equal(await factory.isRegistered(spec.set, ph), true);
      }
      for (const [kind,code] of Object.entries(variants)) {
        const snapshot = await provider.send('evm_snapshot',[]);
        try {
          if (kind !== 'stock') await provider.send('anvil_setCode',[factory.target,code]);
          assert.equal(await provider.send('eth_getCode',[factory.target,'latest']),code);
          for (const c of rows) {
            assert.equal(c.result,'valid');
            assert.equal(c.sig.length,2*spec.sig);
            const pkHash = keccak256('0x' + c.publicKey);
            assert.equal(await factory.verify(spec.set,pkHash,'0x'+c.msg,'0x'+c.sig,cap),
              true, kind+' '+spec.dsa+' case '+c.tcId);
            assert.equal(await factory.verify(spec.set,pkHash,'0x'+c.msg+'a5','0x'+c.sig,cap),
              false, kind+' '+spec.dsa+' altered case '+c.tcId);
          }
        } finally {
          assert.equal(await provider.send('evm_revert',[snapshot]),true);
        }
      }
      t.diagnostic('Wycheproof ML-DSA-'+spec.dsa+': '+rows.length+
        ' positives and '+rows.length+' changed messages matched on '+Object.keys(variants).join(', ')+
        ' ('+keys.length+' cached keys)');
    }
  });
}
