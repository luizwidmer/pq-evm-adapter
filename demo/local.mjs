import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createPublicKey, generateKeyPairSync, randomBytes, sign } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { createServer } from 'node:net';
import { setTimeout as sleep } from 'node:timers/promises';
import { anvilBin } from '../scripts/anvil-bin.mjs';
import { runtimeInitcode } from '../scripts/mldsa44.mjs';
import { fast44File, fast44Id, kernel44, prepareParallel44 } from '../scripts/parallel44.mjs';
import { specializeMLDSA } from '../research/mldsa-hotspots.mjs';
import { AbiCoder, ContractFactory, JsonRpcProvider, ZeroHash, getBytes, hexlify, keccak256 } from 'ethers';
import solc from 'solc';
import { KEM_SUITE, open, seal } from './envelope.mjs';
import { demoEscrow } from './escrow.mjs';
import { demoVault } from './vault.mjs';
import { accountFile, demoAccounts } from './accounts.mjs';

const chainId = 31337n;
const root = new URL('../', import.meta.url);
const gas = { gasLimit: 16_777_216n };
const abi = AbiCoder.defaultAbiCoder();
const slhFile = 'contracts/framework/SLHDSASHA2_128sProfile.sol';
const rawFile = 'contracts/framework/MLDSAProfiles.sol';
const verifierFile = 'vendor/glaux/src/GlauxSlhVerifier.sol';
const dirFile = 'contracts/framework/KEMKeyDirectory.sol';
const escrowFile = 'contracts/framework/PQEscrow.sol';
const vaultFile = 'contracts/framework/PQDeepVault.sol';
const modes = ['ml-dsa-87', 'ml-dsa-44', 'slh-dsa-sha2-128s'];
const args = process.argv.slice(2);
const flow = ['escrow', 'vault', 'accounts'].includes(args[0]) ? args.shift() : 'directory';
const mode = args[0] ?? (flow === 'accounts' ? 'ml-dsa-44' : modes[0]);
if (flow === 'accounts' && mode !== 'ml-dsa-44') throw new Error('The accounts demo uses ML-DSA-44.');
const packedMLDSA = mode === 'ml-dsa-87' && process.env.PQ_PACKED_INVERSE === '1';
if (args.length > 1 || !modes.includes(mode)) {
  throw new Error('Usage: npm run demo, npm run demo:escrow or npm run demo:vault -- [' + modes.join('|') + ']');
}

function compile() {
  const read = file => readFileSync(new URL(file, root), 'utf8');
  const profiles = mode === 'ml-dsa-44' ? [fast44File] : [slhFile, rawFile, verifierFile];
  const sources = Object.fromEntries([{ directory: dirFile, escrow: escrowFile, vault: vaultFile, accounts: accountFile }[flow], ...profiles].map(
    file => [file, { content: read(file) }]
  ));
  if (packedMLDSA) {
    const file = 'vendor/skale/src/MLDSA.sol';
    sources[file] = { content: specializeMLDSA(read(file).replaceAll('\r\n', '\n'), 'forward-ntt') };
  }
  const result = JSON.parse(solc.compile(JSON.stringify({
    language: 'Solidity', sources,
    settings: {
      optimizer: { enabled: true, runs: 10000 }, viaIR: true, evmVersion: 'osaka',
      outputSelection: { '*': { '*': ['abi', 'evm.bytecode.object'] } }
    }
  }), {
    import: file => {
      try {
        if (file.startsWith('@openzeppelin/')) file = 'vendor/openzeppelin/' + file.slice(14);
        return { contents: read(file) };
      } catch {
        return { error: 'Missing source: ' + file };
      }
    }
  }));
  assert.equal((result.errors ?? []).filter(e => e.severity === 'error')
    .map(e => e.formattedMessage).join('\n'), '');
  return result.contracts;
}

async function unusedPort() {
  const server = createServer();
  await new Promise((resolve, reject) => server.once('error', reject).listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  await new Promise((resolve, reject) => server.close(error => error ? reject(error) : resolve()));
  return port;
}

async function waitForChain(provider, node) {
  let failure;
  node.on('error', e => { failure = e; });
  let lastError;
  for (let i = 0; i < 80; i++) {
    if (failure) throw failure;
    if (node.exitCode !== null) throw new Error('Disposable Anvil exited during startup');
    try {
      const id = await provider.send('eth_chainId', []);
      assert.equal(BigInt(id), chainId);
      return;
    } catch (error) {
      lastError = error;
      await sleep(125);
    }
  }
  throw lastError;
}

async function activeRecord(provider, directory) {
  const block = await provider.send('eth_getBlockByNumber', ['latest', false]);
  const [version, suite, commitment, expiry] = await directory.activeKey({ blockTag: block.number });
  if (suite !== KEM_SUITE || commitment === ZeroHash || expiry <= BigInt(block.timestamp)) {
    throw new Error('No active supported directory key');
  }
  return { chainId, directory: directory.target, version, suite, commitment, expiry };
}

const contracts = compile();
const port = await unusedPort();
const node = spawn(anvilBin(), [
  '--host', '127.0.0.1', '--port', String(port), '--chain-id', String(chainId),
  '--hardfork', 'osaka', '--silent'
], { windowsHide: true, stdio: ['ignore', 'ignore', 'inherit'] });
const provider = new JsonRpcProvider('http://127.0.0.1:' + port, Number(chainId), { staticNetwork: true });

async function runDemo() {
  const owner = await provider.getSigner(0);
  const relayer = await provider.getSigner(1);
  assert.notEqual(await owner.getAddress(), await relayer.getAddress());
  if (flow === 'accounts') {
    const report = await demoAccounts({
      provider, owner, relayer, contracts, createKeys: () => generateKeyPairSync(mode),
      replayPath: process.env.PQ_44_ACCOUNTS_REPLAY
    });
    console.log(JSON.stringify(report, null, 2));
    return;
  }
  async function deploy(file, name, ...args) {
    const { abi, evm } = contracts[file][name];
    return (await new ContractFactory(abi, '0x' + evm.bytecode.object, owner)
      .deploy(...args, gas)).waitForDeployment();
  }

  const authority = generateKeyPairSync(mode);
  const prepared = mode === 'ml-dsa-44' ? prepareParallel44(authority.publicKey) : undefined;
  const code = prepared?.key ?? Buffer.concat([Buffer.from([0]), authority.publicKey.export({ format: 'raw-public' })]);
  function authorize(message, signingKey = authority.privateKey) {
    const sig = sign(null, message, signingKey);
    if (!prepared) return sig;
    const publicData = signingKey === authority.privateKey ? prepared : prepareParallel44(createPublicKey(signingKey));
    return publicData.envelope(message, sig);
  }
  async function deployBytes(bytes) {
    const receipt = await (await owner.sendTransaction({data: runtimeInitcode(bytes), ...gas})).wait();
    assert.ok(receipt && receipt.status === 1 && receipt.contractAddress);
    assert.equal(await provider.getCode(receipt.contractAddress), hexlify(bytes));
    return receipt.contractAddress;
  }
  const key = await deployBytes(code);

  let profile;
  if (mode === 'ml-dsa-44') {
    profile = await deploy(fast44File, 'MLDSA44ParallelProfile', await deployBytes(kernel44()));
    assert.equal(await profile.profileId(), fast44Id);
    assert.equal(await profile.keyCodeLength(), BigInt(code.length));
  } else if (mode === 'ml-dsa-87') {
    profile = await deploy(rawFile, 'MLDSA87RawProfile');
  } else {
    const engine = await deploy(verifierFile, 'GlauxSlhVerifier');
    profile = await deploy(slhFile, 'SLHDSASHA2_128sProfile',
      engine.target, keccak256(await provider.getCode(engine.target)));
  }
  async function configuration() {
    return [profile.target, await profile.profileId(), keccak256(await provider.getCode(profile.target)),
      key, keccak256(code), hexlify(randomBytes(32))];
  }
  if (flow === 'vault') {
    await demoVault({
      provider, gas, mode, authorize,
      deployVault: async (from) => deploy(vaultFile, 'PQDeepVault', ...await configuration(), from)
    });
  } else if (flow === 'escrow') {
    await demoEscrow({
      provider, gas, mode, authorize,
      deployEscrow: async (...terms) => deploy(escrowFile, 'PQEscrow', ...await configuration(), ...terms)
    });
  } else {
    const directory = (await deploy(dirFile, 'KEMKeyDirectory', ...await configuration())).connect(relayer);

    const raw = pair => Buffer.from(pair.publicKey.export({ format: 'raw-public' }));
    const record = (suite, commitment, expiry) =>
      abi.encode(['bytes32', 'bytes32', 'uint64'], [suite, commitment, expiry]);
    const first = generateKeyPairSync('ml-kem-1024');
    const next = generateKeyPairSync('ml-kem-1024');
    const deadline = BigInt((await provider.getBlock('latest')).timestamp) + 600n;
    async function submit(nonce, action) {
      const preimage = getBytes(await directory.signingMessage(nonce, deadline, action));
      const signature = authorize(preimage);
      const receipt = await (await directory.execute(nonce, deadline, action, signature, gas)).wait();
      assert.equal(receipt.status, 1);
      return receipt;
    }

    await assert.rejects(activeRecord(provider, directory), /No active/);
    const registered = await submit(0n, record(KEM_SUITE, keccak256(raw(first)), deadline));
    const context = await activeRecord(provider, directory);
    assert.equal(context.version, 1n);
    const payload = Buffer.from('A synthetic message, encrypted entirely off-chain.');
    assert.throws(() => seal(context, raw(next), payload), /commitment/);
    const wire = seal(context, raw(first), payload);
    assert.deepEqual(open(await activeRecord(provider, directory), first.privateKey, wire), payload);

    const rotated = await submit(1n, record(KEM_SUITE, keccak256(raw(next)), deadline));
    const current = await activeRecord(provider, directory);
    assert.equal(current.version, 2n);
    assert.throws(() => seal(current, raw(first), payload), /commitment/);
    // Isolate context rejection from wrong-key rejection by using the original private key.
    assert.throws(() => open(current, first.privateKey, wire), /authentication failed/);
    assert.deepEqual(open(current, next.privateKey, seal(current, raw(next), payload)), payload);
    const revoked = await submit(2n, record(ZeroHash, ZeroHash, 0n));
    assert.equal((await directory.activeKey())[0], 3n);
    await assert.rejects(activeRecord(provider, directory), /No active/);

    console.log(JSON.stringify({
      authorization: mode, chainId: Number(chainId), evm: 'unmodified Anvil Osaka',
      versions: [1, 2, 3], payloadBytes: payload.length, offChainEnvelopeBytes: wire.length,
      gas: { publish: Number(registered.gasUsed), rotate: Number(rotated.gasUsed), revoke: Number(revoked.gasUsed) },
      checks: ['recipient decrypted', 'substituted key rejected', 'stale envelope rejected under current record',
        'new recipient key decrypted', 'revoked record unavailable']
    }, null, 2));
  }
}

try {
  await waitForChain(provider, node);
  await runDemo();
} finally {
  provider.destroy();
  if (node.exitCode === null) node.kill();
}
