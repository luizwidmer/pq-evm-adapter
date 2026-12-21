// SPDX-License-Identifier: MIT
// Public preprocessing only. The original ML-DSA-44 signature stays intact.
import { verify } from 'node:crypto';
import { keccakP } from '@noble/hashes/sha3';
import { getBytes, id, keccak256 } from 'ethers';
import { expandedKey44 } from './mldsa44.mjs';
import { parallelRuntime44 } from './runtime44.mjs';

export const fast44File = 'contracts/framework/MLDSA44ParallelProfile.sol';
export const fast44Id = id('ML-DSA-44/Fireblocks/parallel/v1');
export const fast44Bytes = 14_785;
export const kernelHash44 = '0x308a85a0036db31739493d0849717dd61644b679d3ea7719f3c85657744520ff';
export function kernel44() {
  const code = parallelRuntime44();
  if (keccak256(code) !== kernelHash44) throw new Error('ML-DSA-44 helper mismatch');
  return code;
}

const q = 8380417;
const zetas = Array.from({ length: 256 }, (_, i) => {
  let x = 1;
  for (let j = 0; j < 8; j++, i >>= 1) x = (((x * x) % q) * (i & 1 ? 1753 : 1)) % q;
  return x;
});

// The key absorbs 256^-1, so the final inverse here and on chain is unscaled.
// The largest product sums fewer than six q^2 terms, exact in JS integers.
export function transform(w, inverse = false) {
  let t = inverse ? 256 : 0;
  for (let stage = 0; stage < 8; stage++) {
    const d = 1 << (inverse ? stage : 7 - stage);
    for (let base = 0; base < 256; base += 2 * d) {
      const s = inverse ? q - zetas[--t] : zetas[++t];
      for (let j = base; j < base + d; j++) {
        const a = w[j],
          b = w[j + d];
        const v = inverse ? b : (b * s) % q;
        w[j] = (a + v) % q;
        w[j + d] = ((a + q - v) * (inverse ? s : 1)) % q;
      }
    }
  }
  return w;
}

function permute(state) {
  const words = new Uint32Array(50);
  for (let j = 0; j < 50; j++) words[j] = state.readUInt32LE(j * 4);
  keccakP(words);
  for (let j = 0; j < 50; j++) state.writeUInt32LE(words[j], j * 4);
}

// Emit only the required public checkpoints of a SHAKE256 absorb.
function absorb(input, split) {
  const bytes = Buffer.alloc(136 * (1 + Math.floor(input.length / 136)));
  input.copy(bytes);
  bytes[input.length] = 0x1f;
  bytes[bytes.length - 1] |= 128;
  const state = Buffer.alloc(200);
  /** @type {Buffer[]} */
  const checkpoints = new Array();
  for (let i = 0; i < bytes.length; i += 136) {
    for (let j = 0; j < 136; j++) state[j] ^= bytes[i + j];
    permute(state);
    if (split((i + 136) / 136, bytes.length / 136)) checkpoints.push(Buffer.from(state));
  }
  return { state, checkpoints };
}

function recoverW1(columns, sig, sample) {
  const c = Array(256).fill(0),
    stream = Buffer.from(sample);
  let signs = stream.readBigUInt64LE(),
    pos = 8;
  for (let i = 217; i < 256; i++) {
    let j;
    do {
      if (pos === 136) {
        permute(stream);
        pos = 0;
      }
      j = stream[pos++];
    } while (j > i);
    c[i] = c[j];
    c[j] = signs & 1n ? q - 1 : 1;
    signs >>= 1n;
  }
  const v = Array.from({ length: 4 }, (_, p) =>
    transform(
      Array.from({ length: 256 }, (_, i) => {
        const offset = 32 + p * 576 + Math.floor((i * 18) / 8);
        const a = (sig.readUIntLE(offset, 3) >> (i * 18) % 8) & 0x3ffff;
        return (q + 131072 - a) % q;
      })
    )
  );
  v.push(transform(c));
  const w1 = Buffer.alloc(768);
  let hint = 0;
  for (let row = 0; row < 4; row++) {
    const poly = transform(
      Array.from(
        { length: 256 },
        (_, i) => columns[i * 4 + row].reduce((sum, a, k) => sum + a * v[k][i], 0) % q
      ),
      true
    );
    for (let i = 0; i < 256; i++) {
      const r = poly[i];
      let high = Math.floor((r + 95231) / 190464);
      const low = r - high * 190464;
      if (hint < sig[2416 + row] && sig[2336 + hint] === i) {
        high += low > 0 ? 1 : 43;
        hint++;
      }
      const offset = row * 192 + Math.floor((6 * i) / 8);
      const bits = high % 44 << (6 * i) % 8;
      w1[offset] |= bits & 255;
      if (bits > 255) w1[offset + 1] |= bits >> 8;
    }
  }
  return w1;
}

export function prepareParallel44(publicKey) {
  const original = expandedKey44(publicKey);
  const key = Buffer.alloc(fast44Bytes);
  original.copy(key, 0, 0, 65);
  let block = 0n;
  const columns = Array.from({ length: 1024 }, (_, j) => {
    const i = j >> 2,
      row = j & 3;
    const col = Array.from({ length: 5 }, (_, k) => {
      const p = k === 4 ? row : 4 + 4 * row + k;
      const a = original.readUInt32BE(65 + p * 1024 + (i ^ 7) * 4);
      if (a >= q) throw new Error('Invalid expanded coefficient');
      return ((k === 4 ? q - a : a) * 8347681) % q;
    });
    // Eight five-residue columns occupy exactly 115 bytes.
    block = col.reduce((w, a) => (w << 23n) | BigInt(a), block);
    if ((j & 7) === 7) {
      key.write(block.toString(16).padStart(230, '0'), 65 + 115 * (j >> 3), 115, 'hex');
      block = 0n;
    }
    return col;
  });
  function envelope(message, signature) {
    const msg = Buffer.from(getBytes(message)),
      sig = Buffer.from(getBytes(signature));
    if (sig.length !== 2420 || !verify(null, msg, publicKey, sig))
      throw new Error('Invalid ML-DSA-44 signature');
    const challenge = sig.subarray(0, 32);
    const sample = absorb(challenge, () => false).state;
    const w1 = recoverW1(columns, sig, sample);
    const m = absorb(Buffer.concat([key.subarray(1, 65), Buffer.alloc(2), msg]), (i, n) => i === n - 3);
    const mu = m.state.subarray(0, 64);
    const h = absorb(Buffer.concat([mu, w1]), (i) => i === 3 || i === 6);
    if (!challenge.equals(h.state.subarray(0, 32))) throw new Error('ML-DSA-44 public checkpoint mismatch');
    const states = [sample, mu, ...h.checkpoints, ...m.checkpoints];
    return Buffer.concat([sig, ...states.map((state) => Buffer.from(state).swap64())]);
  }
  return { key, envelope };
}
