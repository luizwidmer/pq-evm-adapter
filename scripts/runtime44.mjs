// SPDX-License-Identifier: MIT
// Deterministic Osaka runtime. No link addresses, storage or external calls.
// Four separate 64-bit Keccak states per word, or one column of 4/5 NTTs.
import assert from 'node:assert/strict';

const q = 8380417n;
const lanes = (bits, count) => ((1n << BigInt(bits * count)) - 1n) / ((1n << BigInt(bits)) - 1n);
const roundConstants = [
  0x1,
  0x8082,
  0x800000000000808an,
  0x8000000080008000n,
  0x808b,
  0x80000001,
  0x8000000080008081n,
  0x8000000000008009n,
  0x8a,
  0x88,
  0x80008009,
  0x8000000a,
  0x8000808b,
  0x800000000000008bn,
  0x8000000000008089n,
  0x8000000000008003n,
  0x8000000000008002n,
  0x8000000000000080n,
  0x800a,
  0x800000008000000an,
  0x8000000080008081n,
  0x8000000000008080n,
  0x80000001,
  0x8000000080008008n
];
const rho = [0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14];
const ops = {
  add: 1,
  mul: 2,
  sub: 3,
  div: 4,
  lt: 0x10,
  eq: 0x14,
  and: 0x16,
  or: 0x17,
  xor: 0x18,
  not: 0x19,
  shl: 0x1b,
  shr: 0x1c,
  calldatasize: 0x36,
  calldatacopy: 0x37,
  codecopy: 0x39,
  pop: 0x50,
  mload: 0x51,
  mstore: 0x52,
  jumpi: 0x57,
  jumpdest: 0x5b,
  mcopy: 0x5e,
  ret: 0xf3,
  revert: 0xfd
};

function bytes(n, width) {
  const hex = BigInt(n).toString(16);
  assert.ok(hex.length <= width * 2 && n >= 0);
  return Buffer.from(hex.padStart(width * 2, '0'), 'hex');
}

// Stack effects are explicit in the kernels below. Forward label references
// are two-byte PUSH operands, resolved once after appending the tables.
export function parallelRuntime44() {
  /** @type {number[]} */
  const code = new Array();
  const labels = new Map();
  /** @type {[number, string][]} */
  const refs = new Array();
  function emit(...items) {
    for (const item of items) {
      if (typeof item === 'string') {
        assert.ok(Object.prototype.hasOwnProperty.call(ops, item), item);
        code.push(ops[item]);
      } else {
        const n = BigInt(item);
        const width = n === 0n ? 0 : Math.ceil(n.toString(16).length / 2);
        assert.ok(width <= 32);
        code.push(0x5f + width);
        if (width) code.push(...bytes(n, width));
      }
    }
  }
  function label(name, dest = true) {
    assert.ok(!labels.has(name));
    labels.set(name, code.length);
    if (dest) emit('jumpdest');
  }
  function ref(name) {
    refs.push([code.length + 1, name]);
    code.push(0x61, 0, 0);
  }
  function dup(n) {
    assert.ok(n > 0 && n <= 16);
    code.push(0x7f + n);
  }
  function swap(n) {
    assert.ok(n > 0 && n <= 16);
    code.push(0x8f + n);
  }
  function branch(name) {
    ref(name);
    emit('jumpi');
  }
  function table(name, size, offset) {
    emit(size);
    ref(name);
    emit(offset, 'codecopy');
  }
  function input(size) {
    emit(size, 0, 0, 'calldatacopy');
  }
  function result(size) {
    emit(size, 0, 'ret');
  }
  for (const [size, id] of [
    [800, 'keccak'],
    [8192, 'forward'],
    [8193, 'inverse']
  ]) {
    emit('calldatasize', size, 'eq');
    branch(id);
  }
  emit(0, 0, 'revert');

  // Keccak-f[1600]. Rotate in each 64-bit lane independently, selecting
  // the wrapped low bits from the right shift and all others from the left.
  const ones = lanes(64, 4);
  function rol(k) {
    if (!k) return;
    dup(1);
    emit(k, 'shl');
    swap(1);
    emit(64 - k, 'shr');
    dup(2);
    emit('xor', ones * ((1n << BigInt(k)) - 1n), 'and', 'xor');
  }
  label('keccak');
  input(800);
  // Store each 64-bit round constant once, then broadcast it to all four lanes.
  table('rc', roundConstants.length * 8, 1600);
  emit(1600);
  label('round');
  // Stack from bottom to top: round-constant pointer, C[0..4], D[0..4].
  for (let x = 0; x < 5; x++) {
    emit(32 * x, 'mload');
    for (let y = 1; y < 5; y++) emit(32 * (x + 5 * y), 'mload', 'xor');
  }
  for (let x = 0; x < 5; x++) {
    dup(5 + x - ((x + 1) % 5));
    rol(1);
    dup(6 + x - ((x + 4) % 5));
    emit('xor');
  }
  for (let x = 0; x < 5; x++) {
    swap(5);
    emit('pop');
  } // discard C, retaining D in order
  for (let y = 0; y < 5; y++) {
    // Pull the five rho/pi inputs for the current chi row from bank 0.
    // Store B[0..1] results first. Then consume B[2] and B[3] in turn,
    // leaving B[4], B[1], B[0] in stack order for the final output.
    const order = [4, 1, 0, 3, 2];
    for (const [held, x] of order.entries()) {
      const sx = (x + 3 * y) % 5; // inverse of (x,y) -> (y,2x+3y)
      const i = sx + 5 * x;
      dup(5 + held - sx);
      emit(32 * i, 'mload', 'xor');
      rol(rho[i]);
    }
    for (let x = 0; x < 5; x++) {
      if (x < 4) {
        const at = (i) => order.length - order.indexOf(i % 5);
        dup(at(x + 1));
        emit('not');
        dup(1 + at(x + 2));
        emit('and');
        if (x < 2) dup(1 + at(x));
        else assert.equal(order.pop(), x);
        emit('xor');
      } else {
        assert.deepEqual(order, [4, 1, 0]);
        emit('not', 'and', 'xor');
      }
      if (x + y === 0) {
        dup(12);
        emit('mload', 192, 'shr', ones, 'mul', 'xor');
      }
      emit(800 + 32 * (x + 5 * y), 'mstore');
    }
  }
  for (let x = 0; x < 5; x++) emit('pop');
  emit(800, 800, 0, 'mcopy', 8, 'add');
  dup(1);
  emit(1600 + roundConstants.length * 8, 'eq', 0, 'eq');
  branch('round');
  result(800);

  // One transform per lane. A forward word has five 51-bit lanes and
  // an inverse word four 64-bit lanes. Each pass fuses two stages.
  /** @type {[string, number[]][]} */
  const tables = new Array();
  for (const inverse of [false, true]) {
    const tag = inverse ? 'inverse' : 'forward';
    const w = inverse ? 64 : 51,
      n = inverse ? 4 : 5,
      shift = inverse ? 32 : 26;
    const unit = lanes(w, n),
      mask = unit * ((1n << BigInt(w - shift)) - 1n);
    /** @type {number[]} */
    const tw = new Array();
    for (let level = 0; level < 8; level += 2) {
      const depth = inverse ? 6 - level : level,
        count = 1 << depth;
      for (let group = 0; group < count; group++) {
        for (const i of [count + group, 2 * (count + group), 2 * (count + group) + 1]) {
          // Forward zeta[i] and the matching inverse at the same tree node.
          let k = i,
            z = 1n;
          for (let j = 0; j < 8; j++, k >>= 1) z = (z * z * (k & 1 ? 1753n : 1n)) % q;
          if (inverse) {
            let base = z;
            z = 1n;
            for (let e = q - 2n; e; e >>= 1n) {
              if (e & 1n) z = (z * base) % q;
              base = (base * base) % q;
            }
          }
          tw.push(...bytes(z, 3));
        }
      }
    }
    tables.push([tag + 'Table', tw]);
    label(tag);
    input(8192);
    table(tag + 'Table', tw.length, 8192);
    emit(8192); // pointer to the next three twiddles
    for (let pass = 0; pass < 4; pass++) {
      const stride = 32 << (inverse ? 2 * pass : 6 - 2 * pass);
      const name = tag + pass;
      // Load large constants once per pass, below the two moving pointers.
      // Their depths below the three pairs are 11, 10 and 9 respectively.
      const first = unit * q * (inverse ? 1n << BigInt(2 * pass) : 2n);
      emit(mask);
      swap(1);
      emit(first);
      swap(1);
      if (inverse) emit(2n * first);
      else dup(2);
      swap(1);
      emit(0);
      label(name);
      // Stack: table pointer, data pointer, three (reciprocal,zeta) pairs.
      for (let j = 0; j < 3; j++) {
        dup(2 + 2 * j);
        // Only zeta is stored. Compute the identical floor(zeta * 2^shift / q)
        // once per group outside the butterfly loop.
        if (j) emit(j * 3, 'add');
        emit('mload', 232, 'shr', q);
        dup(2);
        emit(shift, 'shl', 'div');
        swap(1);
      }
      label(name + 'inner');
      function load(i, held) {
        dup(7 + held);
        if (i) emit(i * stride, 'add');
        emit('mload');
      }
      function store(i, held) {
        if (!inverse && pass < 3) {
          // A value < 6q reduces to < q + 6*8191 < 2q.
          dup(1);
          emit(23, 'shr', unit * 7n, 'and', q, 'mul');
          swap(1);
          emit('sub');
        }
        if (inverse && pass === 3) {
          // Entry below 256q. The first subtraction leaves < 1.25q,
          // the second subtracts q exactly on the upper interval.
          dup(1);
          emit(23, 'shr', unit * 255n, 'and', q, 'mul');
          swap(1);
          emit('sub');
          dup(1);
          emit(unit * 8191n, 'add', 23, 'shr', unit, 'and', q, 'mul');
          swap(1);
          emit('sub');
        }
        dup(7 + held);
        if (i) emit(i * stride, 'add');
        emit('mstore');
      }
      function pair(j, held, second) {
        // (a,b) -> (a+v,a+offset-v). Inverse multiplies the difference.
        const combine = () => {
          dup(2);
          dup(2);
          emit('add');
          swap(2);
          dup(held + 3 + (second ? 9 : 10));
          emit('add', 'sub');
        };
        if (inverse) combine();
        // Shoup multiplication: x*s - floor(x*floor(s*B/q)/B)*q.
        // Forward x < 4q, B=2^26. Inverse x < 256q, B=2^32.
        // Neither x*s nor x*floor(s*B/q) crosses the lane boundary.
        dup(1);
        dup(held + 3 + 6 - 2 * j);
        emit('mul', shift, 'shr');
        dup(held + 3 + 11);
        emit('and', q, 'mul');
        swap(1);
        dup(held + 3 + 5 - 2 * j);
        emit('mul', 'sub');
        if (!inverse) combine();
      }
      // Compute the high pair first. A single swap interleaves the sums
      // and differences for the second stage.
      load(inverse ? 2 : 1, 0);
      load(3, 1);
      pair(inverse ? 2 : 0, 0, false);
      load(0, 2);
      load(inverse ? 1 : 2, 3);
      pair(inverse ? 1 : 0, 2, false);
      swap(3);
      pair(inverse ? 0 : 1, 2, true);
      store(inverse ? 2 : 1, 4);
      store(0, 3);
      pair(inverse ? 0 : 2, 0, true);
      store(3, 2);
      store(inverse ? 1 : 2, 1);
      dup(7);
      emit(32, 'add');
      swap(7);
      emit('pop');
      if (stride > 32) {
        dup(7);
        emit(stride - 1, 'and');
        branch(name + 'inner');
      }
      for (let j = 0; j < 6; j++) emit('pop');
      emit(3 * stride, 'add');
      swap(1);
      emit(9, 'add');
      swap(1);
      if (stride < 2048) {
        dup(1);
        emit(8192, 'eq', 0, 'eq');
        branch(name);
      }
      emit('pop');
      swap(3);
      emit('pop', 'pop', 'pop');
    }
    result(8192);
  }
  for (const [name, data] of tables) {
    label(name, false);
    code.push(...data);
  }
  label('rc', false);
  for (const rc of roundConstants) code.push(...bytes(rc, 8));
  for (const [i, name] of refs) {
    assert.ok(labels.has(name), name);
    [code[i], code[i + 1]] = bytes(labels.get(name), 2);
  }
  return Buffer.from(code);
}
