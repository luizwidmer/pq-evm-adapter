// SPDX-License-Identifier: MIT
// Only the raw public key crosses the Python boundary. Provision the resulting
// blob from the intended public key, never from an unverified expanded table.
import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { hexlify, id, keccak256 } from 'ethers';

export const packed44File = 'contracts/framework/MLDSA44PackedProfile.sol';
export const packed44Id = id('ML-DSA-44/Fireblocks/rows-23/v1');
export const packed44Bytes = 14_785;
const prepare = fileURLToPath(new URL('../vendor/fireblocks/prepare/prepare.py', import.meta.url));
const helper = new URL('../vendor/fireblocks/helpers/f1600_170.hex', import.meta.url);

export function helper44() {
  const bytes = Buffer.from(readFileSync(helper, 'utf8').trim().replace(/^0x/, ''), 'hex');
  if (keccak256(bytes) !== '0x4afb4435879cdf8e50474c7aab2bc3a679caed432550ad6dba64f509309a817b')
    throw new Error('Unexpected Keccak helper');
  return bytes;
}

export function expandedKey44(publicKey) {
  if (publicKey.type !== 'public' || publicKey.asymmetricKeyType !== 'ml-dsa-44')
    throw new TypeError('Expected an ML-DSA-44 public key');
  const raw = publicKey.export({ format: 'raw-public' });
  if (raw.length !== 1312) throw new Error('Unexpected ML-DSA-44 key length');
  const python = process.env.PYTHON_BIN || (process.platform === 'win32' ? 'python' : 'python3');
  const result = spawnSync(python, [prepare], {
    encoding: 'utf8', input: raw.toString('hex') + '\n', windowsHide: true
  });
  if (result.error) throw result.error;
  if (result.status !== 0) throw new Error(result.stderr || 'ML-DSA-44 key expansion failed');
  const text = result.stdout.trim().replace(/^0x/i, '');
  if (text.length !== 2 * 20_545 || !/^00[0-9a-f]+$/i.test(text)) throw new Error('Invalid expanded key');
  return Buffer.from(text, 'hex');
}

// The upstream words contain eight 32-bit lanes, in big-endian byte order.
// Keep the lane order and store each group's eight residues in 23 bytes.
export function packedKey44(publicKey) {
  const expanded = expandedKey44(publicKey);
  const out = Buffer.alloc(packed44Bytes);
  expanded.copy(out, 0, 0, 65); // STOP || tr
  let pos = 65;
  function polynomial(index) {
    for (let offset = 65 + index * 1024, end = offset + 1024; offset < end; offset += 32) {
      let group = 0n;
      for (let j = 0; j < 32; j += 4) {
        const coefficient = expanded.readUInt32BE(offset + j);
        if (coefficient >= 8_380_417) throw new Error('Noncanonical ML-DSA-44 coefficient');
        group = (group << 23n) | BigInt(coefficient);
      }
      pos += out.write(group.toString(16).padStart(46, '0'), pos, 23, 'hex');
    }
  }
  // The upstream layout is t1hat[4] then A[4][4]. Read one A row and
  // its t1hat polynomial together with a single EXTCODECOPY per row.
  for (let row = 0; row < 4; row++) {
    for (let j = 0; j < 4; j++) polynomial(4 + 4 * row + j);
    polynomial(row);
  }
  if (pos !== packed44Bytes) throw new Error('Incomplete packed key');
  return out;
}

// Return the exact bytes as runtime code, including the key's initial STOP.
export function runtimeInitcode(bytes) {
  if (bytes.length === 0 || bytes.length > 24_576) throw new RangeError('Invalid runtime size');
  const size = bytes.length.toString(16).padStart(4, '0');
  return '0x61' + size + '80600a5f395ff3' + hexlify(bytes).slice(2);
}
