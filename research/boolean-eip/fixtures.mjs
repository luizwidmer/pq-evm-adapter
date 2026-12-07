import {writeFileSync} from 'node:fs';

// Bounded, local-only fixtures. Inputs cover multiple limbs of a 256-bit word.
const word = x => x.toString(16).padStart(64, '0');
const u16 = n => n.toString(16).padStart(4, '0');
const MASK = (1n << 256n) - 1n;
const A = BigInt('0x12fe900cbab1e204ff0007abc934014802fa3252bb013416734f9f43d89c12fa');
const B = BigInt('0xaa124b5240e93ac23af1394307af4cf9ff01afb7422e185ef81358130ad110b9');
const kinds = {
  AND: ['8216', x => x & B],
  OR: ['8217', x => x | B],
  XOR: ['8218', x => x ^ B],
  NOT: ['19', x => MASK ^ x],
  SHL: ['60011b', x => (x << 1n) & MASK]
};
const layouts = {
  EMPTY: [], AND: ['AND'], OR: ['OR'], XOR: ['XOR'], NOT: ['NOT'],
  MIX: ['AND','OR','XOR','NOT'], SHL: ['SHL']
};
const slotCount = 64;
const cases = [];
for (const loops of [128, 512]) {
  for (const [group, set] of Object.entries(layouts)) {
    const slots = set.length ? Array.from({length:slotCount}, (_,i)=>set[i % set.length]) : [];
    const prefix = '7f'+word(B)+'7f'+word(A)+'61'+u16(loops);
    const body = slots.map(op=>kinds[op][0]).join('');
    // Loop holds [mask, accumulator, iterations]; body operates on accumulator.
    const code = prefix + '5b90'+body+'90600190038061'+u16(prefix.length/2)+'57505f5260205ff3';
    let expected = A;
    for(let i=0;i<loops;i++) for(const op of slots) expected = kinds[op][1](expected);
    cases.push({
      name:group+'_'+loops, group, loops, slots:slots.length*loops,
      target:group==='EMPTY'||group==='SHL' ? 0 : slots.length*loops,
      code:'0x'+code, expected:'0x'+word(expected)
    });
  }
}
const output = JSON.stringify(cases, null, 2) + '\n';
if (process.argv[2]) writeFileSync(process.argv[2],output);
else process.stdout.write(output);
