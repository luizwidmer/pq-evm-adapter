import { test } from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { ZeroHash, keccak256 } from 'ethers';
import { KEM_SUITE, open, seal } from '../demo/envelope.mjs';

const recipient = generateKeyPairSync('ml-kem-1024');
const other = generateKeyPairSync('ml-kem-1024');
const raw = recipient.publicKey.export({ format: 'raw-public' });
const context = {
  chainId: 31337n, directory: '0x' + '01'.repeat(20), version: 1n,
  suite: KEM_SUITE, commitment: keccak256(raw), expiry: 1_800_000_000n
};
const payload = Buffer.from('local binary envelope\x00\xff', 'latin1');

test('one-shot envelope handles empty and binary plaintext and uses fresh encapsulation', () => {
  for (const message of [Buffer.alloc(0), payload, Buffer.alloc(65536, 0xff)]) {
    const wire = seal(context, raw, message);
    assert.equal(wire.length, 1596 + message.length);
    assert.deepEqual(open(context, recipient.privateKey, wire), message);
    assert.notDeepEqual(wire.subarray(0, 1568), seal(context, raw, message).subarray(0, 1568));
  }
});

test('envelope rejects inconsistent directory metadata and nonlocal/unsupported records', () => {
  const wire = seal(context, raw, payload);
  for (const change of [
    { version: 2n }, { directory: '0x' + '02'.repeat(20) }, { expiry: context.expiry + 1n },
    { commitment: '0x' + 'ab'.repeat(32) }
  ]) {
    assert.throws(() => open({ ...context, ...change }, recipient.privateKey, wire), /authentication failed/);
  }
  for (const change of [{ chainId: 1n }, { suite: ZeroHash }, { version: 0n }]) {
    assert.throws(() => open({ ...context, ...change }, recipient.privateKey, wire), /No active/);
  }
  assert.throws(() => seal(context, other.publicKey.export({ format: 'raw-public' }), payload), /commitment/);
});

test('envelope rejects wrong recipient, damaged fields, and out-of-range sizes', () => {
  const wire = seal(context, raw, payload);
  assert.throws(() => open(context, other.privateKey, wire), /authentication failed/);
  for (const i of [0, 1568, 1580, 1596]) {
    const damaged = Buffer.from(wire);
    damaged[i] ^= 1;
    assert.throws(() => open(context, recipient.privateKey, damaged), /authentication failed/);
  }
  for (const damaged of [wire.subarray(0, 1595), Buffer.alloc(1596 + 65537)]) {
    assert.throws(() => open(context, recipient.privateKey, damaged), /Invalid envelope size/);
  }
  assert.throws(() => seal(context, raw, Buffer.alloc(65537)), /Message too large/);
});
