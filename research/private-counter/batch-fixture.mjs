import { keccak256 } from 'ethers';

const word = v => v.toString(16).padStart(16, '0');
const leaf = v => keccak256('0x00' + word(v)).slice(2);
const parent = (l, r) => keccak256('0x01' + l + r).slice(2);
const words = hashes => hashes.flatMap(h => h.match(/.{16}/g).map(s =>
  Buffer.from(s, 'hex').reverse().toString('hex')));

function tree(values) {
  const layers = [values.map(leaf)];
  while (layers.at(-1).length > 1) {
    const src = layers.at(-1);
    layers.push(Array.from({ length: src.length / 2 }, (_, i) => parent(src[2*i], src[2*i+1])));
  }
  return layers;
}

const values = Array.from({ length: 256 }, (_, i) => BigInt(i * 3));
const indices = [173, 5, 173, 200, 5, 7, 173, 99, 0, 255, 7, 99, 128, 200, 128, 173];
let layers = tree(values);
console.log(words(layers.at(-1)).join(' '));
for (const index of indices) {
  const siblings = Array.from({ length: 8 }, (_, i) => layers[i][(index >> i) ^ 1]);
  const oldValue = values[index];
  values[index]++;
  layers = tree(values);
  console.log([index, word(oldValue), ...words(siblings), ...words(layers.at(-1))].join(' '));
}
