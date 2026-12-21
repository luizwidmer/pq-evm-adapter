// SPDX-License-Identifier: MIT
import assert from 'node:assert/strict';
import { keccakP } from '@noble/hashes/sha3';
import { getBytes } from 'ethers';

const q = 8380417n;
// Deliberately scalar reference. No precomputed reciprocals or packed fields.
const zeta = Array.from(
  { length: 256 },
  (_, i) => 1753n ** BigInt(parseInt(i.toString(2).padStart(8, '0').split('').reverse().join(''), 2)) % q
);

function reference(input, inverse) {
  const w = Array.from(input, BigInt);
  let k = inverse ? 256 : 0;
  for (let layer = 0; layer < 8; layer++) {
    const d = 1 << (inverse ? layer : 7 - layer);
    for (let start = 0; start < 256; start += 2 * d) {
      const s = inverse ? -zeta[--k] : zeta[++k];
      for (let j = start; j < start + d; j++) {
        const a = w[j],
          b = w[j + d];
        w[j] = (((inverse ? a + b : a + b * s) % q) + q) % q;
        w[j + d] = (((inverse ? (a - b) * s : a - b * s) % q) + q) % q;
      }
    }
  }
  return w;
}

async function callLanes(provider, to, inputs, width) {
  const size = inputs[0].length;
  const data = Buffer.alloc(size * 32 + Number(size === 256 && width === 64));
  for (let i = 0; i < size; i++) {
    const word = inputs.reduceRight((w, lane) => (w << BigInt(width)) | lane[i], 0n);
    data.write(word.toString(16).padStart(64, '0'), 32 * i, 32, 'hex');
  }
  const output = Buffer.from(getBytes(await provider.call({ to, data })));
  assert.equal(output.length, 32 * size);
  return inputs.map((_, k) =>
    Array.from({ length: size }, (_, j) => {
      const word = BigInt('0x' + output.subarray(32 * j, 32 * j + 32).toString('hex'));
      if (width === 51) assert.equal(word >> 255n, 0n);
      return (word >> BigInt(width * k)) & ((1n << BigInt(width)) - 1n);
    })
  );
}

export async function checkKernel44(provider, address) {
  // Exercise simultaneous zero, all-ones and unrelated Keccak states.
  const states = [0n, 0xffffffffffffffffn, 0x13371337n, 0x8000000000000001n].map((value, k) =>
    Array.from({ length: 25 }, (_, i) => (k < 2 ? value : BigInt.asUintN(64, value * BigInt(5 + i))))
  );
  const hashes = await callLanes(provider, address, states, 64);
  for (const [i, state] of states.entries()) {
    const buffer = Buffer.alloc(200);
    state.forEach((v, k) => buffer.writeBigUInt64LE(v, 8 * k));
    const words = Uint32Array.from({ length: 50 }, (_, j) => buffer.readUInt32LE(j * 4));
    keccakP(words);
    words.forEach((v, k) => buffer.writeUInt32LE(v, 4 * k));
    assert.deepEqual(
      hashes[i],
      Array.from({ length: 25 }, (_, k) => buffer.readBigUInt64LE(8 * k))
    );
  }
  for (const inverse of [false, true]) {
    const n = inverse ? 4 : 5,
      max = (inverse ? q : 2n * q) - 1n;
    for (const saturated of [false, true]) {
      const columns = Array.from({ length: n }, (_, k) =>
        Array.from({ length: 256 }, (_, i) =>
          saturated ? max : [0n, max, BigInt(i % 2) * max, BigInt(i) ** 5n % q, q][k]
        )
      );
      const result = await callLanes(provider, address, columns, inverse ? 64 : 51);
      for (const [k, lane] of result.entries()) {
        assert.ok(lane.every((value) => value < (inverse ? q : 6n * q)));
        assert.deepEqual(
          lane.map((v) => v % q),
          reference(columns[k], inverse)
        );
      }
    }
  }
}
