import assert from 'node:assert/strict';
import { keccak256 } from 'ethers';

const index = 173;
const value = 0x123456789abcdeffn;
const bytes = v => v.toString(16).padStart(2, '0');

function root(v) {
  let h = keccak256('0x00' + v.toString(16).padStart(16, '0')).slice(2);
  for (let i = 0; i < 8; i++) {
    const sibling = bytes(i + 1).repeat(32);
    h = keccak256('0x01' + ((index >> i) & 1 ? sibling + h : h + sibling)).slice(2);
  }
  return h;
}

const words = hash => hash.match(/.{16}/g).map(word =>
  '0x' + Buffer.from(word, 'hex').reverse().toString('hex'));

const prior = words(root(value));
const next = words(root(value + 1n));
assert.deepEqual(prior, ['0x52541cc3f3e004a8','0x2f512190b57a474d','0xd2681109514afea1','0x820d15f2dcf74f60']);
assert.deepEqual(next, ['0x1c8e69e58b0c3006','0x8a9f9aab07144a03','0xcac7928441899f04','0xc72587b4c0281f46']);
console.log(JSON.stringify({ priorRoot: '0x' + root(value), nextRoot: '0x' + root(value + 1n), index }));
