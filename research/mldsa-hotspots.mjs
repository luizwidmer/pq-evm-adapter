import assert from 'node:assert/strict';

export const packedInverseMode = 'fused-row4-post-both-swar-hint-packed-inverse';

// In-memory variants only. Leave the pinned MIT-licensed SKALE source untouched.
export function specializeMLDSA(source, mode) {
  if (mode === 'stock') return source;
  function replaceOnce(from, to) {
    assert.equal(source.split(from).length, 2, 'Upstream source changed: ' + from.slice(0, 80));
    source = source.replace(from, to);
  }
  if (mode === 'forward-ntt') {
    for (const step of [packedInverseMode, 'sampler-zero-copy', 'fused-iota']) {
      source = specializeMLDSA(source, step);
    }
    const loop = '            for { let l := 0 } lt(l, 8) { l := add(l, 2) } {';
    const ntt = source.indexOf('    function ntt(');
    const start = source.indexOf(loop, ntt);
    const end = source.indexOf('\n        }\n    }', start);
    assert(ntt >= 0 && start > ntt && end > start && end < source.indexOf('    function invNtt('),
      'Expected the radix-four forward NTT');
    // The last pair consists of 64 independent four-coefficient blocks.
    // Inline its single butterfly with fixed offsets and walk the same zetas
    // at indices 64+b, 128+2b and 129+2b as the general loop.
    const firstLayers = source.slice(start, end).replace('lt(l, 8)', 'lt(l, 6)');
    return source.slice(0, start) + firstLayers + `
            let z := add(zp, 256)
            let pair := add(zp, 512)
            for { let j := p } lt(j, add(p, 8192)) { j := add(j, 128) z := add(z, 4) pair := add(pair, 8) } {
                let a := mload(j)
                let b := mload(add(j, 32))
                let root := shr(224, mload(z))
                let c := mulmod(root, mload(add(j, 64)), Q)
                let d := mulmod(root, mload(add(j, 96)), Q)
                let lo := add(a, c)
                let hi := sub(add(a, Q), c)
                let u := mulmod(shr(224, mload(pair)), add(b, d), Q)
                let v := mulmod(shr(224, mload(add(pair, 4))), sub(add(b, Q), d), Q)
                mstore(j, add(lo, u))
                mstore(add(j, 32), sub(add(lo, Q), u))
                mstore(add(j, 64), add(hi, v))
                mstore(add(j, 96), sub(add(hi, Q), v))
            }` + source.slice(end);
  }
  if (mode === packedInverseMode) {
    source = specializeMLDSA(source, 'fused-row4-post-both-swar-hint');
    const i = source.indexOf('            invNtt(acc, zp);', source.indexOf('function _finishRows('));
    const j = source.indexOf('\n        }', i);
    assert(i >= 0 && j > i);
    source = source.slice(0, i) + `            uint256 dest = w1Out + i * w1PolyBytes;
            _invNttPackedBridge(acc, zp);
            if (w1Nibbles) {
                _useHintPack65(acc, hints[i], dest);
            } else {
                assembly ("memory-safe") {
                    for { let wordIndex := 64 } gt(wordIndex, 0) {} {
                        wordIndex := sub(wordIndex, 1)
                        let x := mload(add(acc, shl(5, wordIndex)))
                        let d := add(acc, shl(7, wordIndex))
                        mstore(d, and(x, 0xffffffffffffffff))
                        mstore(add(d, 32), and(shr(64, x), 0xffffffffffffffff))
                        mstore(add(d, 64), and(shr(128, x), 0xffffffffffffffff))
                        mstore(add(d, 96), shr(192, x))
                    }
                }
                useHintPack(false, acc, hints[i], dest);
            }` + source.slice(j);
    replaceOnce(`                for { let end := add(w, 2048) } lt(w, end) { w := add(w, 128) } {
                    let a := or(or(mload(w), shl(64, mload(add(w, 32)))),
                                or(shl(128, mload(add(w, 64))), shl(192, mload(add(w, 96)))))
                    word := or(shl(16, word), four(a, hintBits))`, `                for { let end := add(w, 512) } lt(w, end) { w := add(w, 32) } {
                    word := or(shl(16, word), four(mload(w), hintBits))`);
    replaceOnce('    function invNtt(', `    // Experimental canonical scalar input, canonical packed output. Reuse the
    // existing 32-bit twiddle table; lanes follow the radix-4 scalar order.
    function _invNttPackedBridge(uint256 p, uint256 zp) private pure {
        assembly ("memory-safe") {
            function red(w) -> r {
                // Fireblocks two-step lane-local Barrett. Products are <128q^2.
                let mask := 0x7fffffff000000007fffffff000000007fffffff000000007fffffff
                r := sub(w, mul(and(shr(33, mul(w, 1025)), mask), Q))
                r := sub(r, mul(and(shr(23, r), mask), Q))
            }
            let end := add(p, 2048)
            // First merged pair consumes canonical scalar coefficients. The
            // sum-sum lane is reduced so every output lane starts below 2q.
            {
                let z12 := add(zp, 1020)
                let z3 := add(zp, 508)
                let s := p
                for { let d := p } lt(d, end) { d := add(d, 32) s := add(s, 128) z12 := sub(z12, 8) z3 := sub(z3, 4) } {
                    let a0 := mload(s)
                    let a1 := mload(add(s, 32))
                    let a2 := mload(add(s, 64))
                    let a3 := mload(add(s, 96))
                    let d0 := mulmod(shr(224, mload(z12)), sub(add(a1, Q), a0), Q)
                    let d1 := mulmod(shr(224, mload(sub(z12, 4))), sub(add(a3, Q), a2), Q)
                    let s0 := add(a0, a1)
                    let s1 := add(a2, a3)
                    let z := shr(224, mload(z3))
                    let x := or(addmod(s0, s1, Q), shl(64, add(d0, d1)))
                    x := or(x, shl(128, mulmod(z, sub(add(s1, 16760834), s0), Q)))
                    x := or(x, shl(192, mulmod(z, sub(add(d1, Q), d0), Q)))
                    mstore(d, x)
                }
            }
            for { let l := 2 } lt(l, 8) { l := add(l, 2) } {
                let b := shr(l, 128)
                let h := shl(3, shl(l, 1))
                let z12 := add(zp, shl(2, sub(shl(1, b), 1)))
                let z3 := add(zp, shl(2, sub(b, 1)))
                let bias := mul(shl(sub(l, 1), Q), 0x1000000000000000100000000000000010000000000000001)
                let f := 1
                if eq(l, 6) { f := 8347681 }
                for { let s := p } lt(s, end) { s := add(s, shl(2, h)) z12 := sub(z12, 8) z3 := sub(z3, 4) } {
                    let z1 := shr(224, mload(z12))
                    let z2 := shr(224, mload(sub(z12, 4)))
                    let z := mulmod(shr(224, mload(z3)), f, Q)
                    for { let j := s } lt(j, add(s, h)) { j := add(j, 32) } {
                        let p1 := add(j, h)
                        let p2 := add(p1, h)
                        let p3 := add(p2, h)
                        let a0 := mload(j)
                        let a1 := mload(p1)
                        let a2 := mload(p2)
                        let a3 := mload(p3)
                        let d0 := red(mul(z1, sub(add(a1, bias), a0)))
                        let d1 := red(mul(z2, sub(add(a3, bias), a2)))
                        let s0 := add(a0, a1)
                        let s1 := add(a2, a3)
                        mstore(p2, red(mul(z, sub(add(s1, shl(1, bias)), s0))))
                        mstore(p3, red(mul(z, sub(add(d1, shl(1, bias)), d0))))
                        let out0 := add(s0, s1)
                        let out1 := add(d0, d1)
                        if gt(f, 1) {
                            out0 := red(mul(out0, f))
                            out1 := red(mul(out1, f))
                        }
                        mstore(j, out0)
                        mstore(p1, out1)
                    }
                }
            }
            // Barrett leaves [0, 2q), so one lane-local subtraction is enough.
            let guard := 0x1000000000000000100000000000000010000000000000001000000
            let bias := sub(guard, 0x7fe00100000000007fe00100000000007fe00100000000007fe001)
            for { let d := p } lt(d, end) { d := add(d, 32) } {
                let w := mload(d)
                mstore(d, sub(w, mul(Q, shr(24, and(add(w, bias), guard)))))
            }
        }
    }

    function invNtt(`);
    return source;
  }
  const swar = /^(fused-row[48]-post-both)-swar-hint$/.exec(mode);
  if (swar) {
    source = specializeMLDSA(source, swar[1]);
    const from = source.indexOf('    function _useHintPack65(');
    const to = source.indexOf('\n    }', from) + '\n    }'.length;
    assert(from >= 0 && to > from);
    return source.slice(0,from) + `    function _useHintPack65(uint256 w, uint256 hintBits, uint256 out) private pure {
        assembly ("memory-safe") {
            function four(r, h) -> bytes2be {
                // All four canonical residues are < 2^23 and enter in disjoint 64-bit lanes.
                let hi := and(shr(19, r), 0xf000000000000000f000000000000000f000000000000000f)
                let u := add(and(r, 0x7ffff000000000007ffff000000000007ffff000000000007ffff), shl(9, hi))
                let guard := 0x200000000000000020000000000000002000000000000000200000
                let corr := shr(21, and(add(u, 0x180200000000000018020000000000001802000000000000180200), guard))
                let lo := sub(u, mul(corr, 523776))
                let roundUp := shr(21, and(add(lo, 0x1c00ff00000000001c00ff00000000001c00ff00000000001c00ff), guard))
                let positive := sub(shr(21, and(add(lo, 0x1fffff00000000001fffff00000000001fffff00000000001fffff), guard)), roundUp)
                let hints := and(mul(and(h, 15), 0x200000000000000040000000000000008000000000000001), 0x1000000000000000100000000000000010000000000000001)
                let n := and(add(add(add(hi, corr), roundUp), add(mul(hints, 15), shl(1, and(hints, positive)))), 0xf000000000000000f000000000000000f000000000000000f)
                bytes2be := and(65535, shr(192, mul(n, 0x100000000000000100000000000000000010000000000000010)))
            }
            let outEnd := add(out, 128)
            for {} lt(out, outEnd) { out := add(out, 32) } {
                let word := 0
                for { let end := add(w, 2048) } lt(w, end) { w := add(w, 128) } {
                    let a := or(or(mload(w), shl(64, mload(add(w, 32)))),
                                or(shl(128, mload(add(w, 64))), shl(192, mload(add(w, 96)))))
                    word := or(shl(16, word), four(a, hintBits))
                    hintBits := shr(4, hintBits)
                }
                mstore(out, word)
            }
        }
    }` + source.slice(to);
  }

  const variant = /^(fused-row[48])-(post-hint|post-ntt|post-both)$/.exec(mode);
  if (variant) {
    const [, base, part] = variant;
    source = specializeMLDSA(source, base);
    if (part !== 'post-ntt') {
      const from = source.indexOf('    function _useHintPack65(');
      const close = source.indexOf('\n    }', from);
      assert(from >= 0 && close > from, 'Upstream hint packer changed');
      const to = close + '\n    }'.length;
      source = source.slice(0, from) + `    function _useHintPack65(uint256 w, uint256 hintBits, uint256 out) private pure {
        assembly ("memory-safe") {
            function nibble(r, hint) -> n {
                let lo := mod(r, 523776)
                n := add(div(r, 523776), gt(lo, 261888))
                if hint {
                    // Unsigned subtraction wraps at zero, excluding it from 1..261888.
                    n := add(n, sub(shl(1, lt(sub(lo, 1), 261888)), 1))
                }
                n := and(n, 15)
            }
            let outEnd := add(out, 128)
            for {} lt(out, outEnd) { out := add(out, 32) } {
                let word := 0
                for { let end := add(w, 2048) } lt(w, end) { w := add(w, 64) } {
                    let low := nibble(mload(w), and(hintBits, 1))
                    let high := nibble(mload(add(w, 32)), and(hintBits, 2))
                    word := or(shl(8, word), or(low, shl(4, high)))
                    hintBits := shr(2, hintBits)
                }
                mstore(out, word)
            }
        }
    }` + source.slice(to);
    }
    if (part !== 'post-hint') {
      const inv = source.indexOf('    function invNtt(');
      const from = source.indexOf('            function quad(j, e, h, z1, z2, z3, f) {', inv);
      const to = source.indexOf('\n            let end := add(p, 0x2000)', from);
      assert(inv >= 0 && from > inv && to > from);
      const scaledQuad = source.slice(from, to);
      // Only pure sums stay lazy before the final scale; twiddle products stay canonical.
      // The lazy values remain below 256q.
      const lazyQuad = scaledQuad.replace('quad(j, e, h, z1, z2, z3, f)', 'quadLazy(j, e, h, z1, z2, z3)')
        .replace('mulmod(add(a0, a2), f, Q)', 'add(a0, a2)')
        .replace('mulmod(add(a1, a3), f, Q)', 'add(a1, a3)');
      assert(!/\bf\b/.test(lazyQuad));
      source = source.slice(0, to) + '\n' + lazyQuad + source.slice(to);
      const start = source.indexOf('                    quad(\n', to);
      const end = source.indexOf('\n                    z12 :=', start);
      assert(start >= 0 && end > start);
      const call = source.slice(start, end);
      replaceOnce(call, `                    switch f
                    case 1 {
                        quadLazy(s, add(s, h), h, shr(224, mload(z12)), shr(224, mload(sub(z12, 4))), shr(224, mload(z3)))
                    }
                    default {
${call.split('\n').map(line => '    ' + line).join('\n')}
                    }`);
    }
    return source;
  }
  if (mode === 'fused-iota') {
    replaceOnce('function round(a, o, dp) {','function round(a, o, dp, rc) {');
    replaceOnce('mstore(o, xor(b0, and(not(b1), b2)))','mstore(o, xor(rc, xor(b0, and(not(b1), b2))))');
    replaceOnce('round(ks, b, dp)','round(ks, b, dp, mload(add(rcp, r)))');
    replaceOnce('round(b, ks, dp)','round(b, ks, dp, mload(add(rcp, add(r, 0x20))))');
    const iota = source.match(/^\s*mstore\((?:b|ks), xor\(mload\((?:b|ks)\), mload\(add\(rcp,[^\n]+$/gm);
    assert.equal(iota?.length, 2);
    return source.replace(/^\s*mstore\((?:b|ks), xor\(mload\((?:b|ks)\), mload\(add\(rcp,[^\n]+$/gm, '');
  }
  if (/^fused-row[248]$/.test(mode)) {
    // Keep the existing implementation for the other parameter sets. The branch
    // is selected by the internal, fixed ML-DSA-87 parameter L=7, not calldata.
    source = specializeMLDSA(source, 'packed-pair4-t4');
    const width = Number(mode.at(-1));
    replaceOnce('            mulPackedA(_ptr(blob) + A_HAT_OFFSET, zHat, accs, k, l);', [
      '            if (l == 7) {',
      '                uint256 a = _ptr(blob) + A_HAT_OFFSET;',
      '                mulPackedA87Complete(a, zHat, accs, cHat, a + p.aHatBytes);',
      '            } else {',
      '                mulPackedA(_ptr(blob) + A_HAT_OFFSET, zHat, accs, k, l);',
      '            }'
    ].join('\n'));
    replaceOnce('                _subProductPacked(acc, cHat, _ptr(blob) + A_HAT_OFFSET + p.aHatBytes + i * 768);',
      '                if (l != 7) _subProductPacked(acc, cHat, _ptr(blob) + A_HAT_OFFSET + p.aHatBytes + i * 768);');
    const off = (p, n) => n ? 'add(' + p + ', ' + n + ')' : p;
    const coef = (p, n) => n ? 'and(shr(' + (232 - n * 24) + ', ' + p + '), 0xffffff)' : 'shr(232, ' + p + ')';
    const work = Array.from({length: width}, (_, n) => {
      const terms = Array.from({length: 7}, (_, j) =>
        'mul(' + coef('a' + j, n) + ', mload(' + off('z', 8192 * j + 32 * n) + '))');
      const sum = terms.reduce((a, b) => 'add(' + a + ', ' + b + ')');
      return 'mstore(' + off('d', 32 * n) + ', addmod(' + sum + ', sub(Q, mulmod(mload(' +
        off('c', 32 * n) + '), ' + coef('tk', n) + ', Q)), Q))';
    });
    const helper = [
      // Each sum is unreduced and bounded as in _verifyCore. Subtraction and
      // reduction use the original ADDMOD/MULMOD formula before inverse NTT.
      '    function mulPackedA87Complete(uint256 a, uint256 zp, uint256 out, uint256 cp, uint256 t)',
      '        private pure {',
      '        assembly ("memory-safe") {',
      '            for { let i := 0 } lt(i, 8) { i := add(i, 1) } {',
      '                let d := add(out, mul(i, ACC_STRIDE))',
      '                let end := add(d, 8192)',
      '                let z := zp',
      '                let c := cp',
      '                for {} lt(d, end) {} {',
      ...Array.from({length: 7}, (_, j) => '                    let a' + j + ' := mload(' + off('a', j * 768) + ')'),
      '                    let tk := mload(t)',
      ...work.map(op => '                    ' + op),
      '                    d := add(d, ' + width * 32 + ')',
      '                    z := add(z, ' + width * 32 + ')',
      '                    c := add(c, ' + width * 32 + ')',
      '                    a := add(a, ' + width * 3 + ')',
      '                    t := add(t, ' + width * 3 + ')',
      '                }',
      '                a := add(a, 4608)', // The inner loop already advanced 768 bytes.
      '            }',
      '        }',
      '    }',
      ''
    ].join('\n');
    replaceOnce('    function _subProductPacked(', helper + '\n    function _subProductPacked(');
    return source;
  }
  if (mode === 'packed-matrix8' || mode === 'packed-pair4' || mode === 'packed-pair4-t4') {
    const pair = mode.startsWith('packed-pair');
    const width = pair ? 4 : 8;
    const offset = (p, n) => n ? 'add(' + p + ', ' + n + ')' : p;
    const field = (w, n) => n ? 'and(shr(' + (232 - n * 24) + ', ' + w + '), 0xffffff)' : 'shr(232, ' + w + ')';
    const loop = (fused) => {
      const ops = Array.from({length: width}, (_, n) => {
        const a = offset('pa', n * 32);
        const product = 'mul(' + field('word', n) + ', mload(' + offset('pz', n * 32) + '))';
        const next = 'mul(' + field('word2', n) + ', mload(' + offset('pz', 8192 + n * 32) + '))';
        return 'mstore(' + a + ', add(mload(' + a + '), ' + (fused ? 'add(' + product + ', ' + next + ')' : product) + '))';
      });
      return 'let pz := add(zHat, shl(13, j))\n' +
        'let psrc := src\n' +
        'for { let pa := acc } lt(pa, end) { pa := add(pa, ' + (width * 32) + ') pz := add(pz, ' + (width * 32) + ') psrc := add(psrc, ' + (width * 3) + ') } {\n' +
        'let word := mload(psrc)\n' +
        (fused ? 'let word2 := mload(add(psrc, 768))\n' : '') + ops.join('\n') + '\n}';
    };
    const begin = source.indexOf('                for { let j := 0 } lt(j, l)', source.indexOf('function mulPackedA('));
    const end = source.indexOf('\n            }\n        }\n    }', begin);
    assert(begin >= 0 && end > begin);
    const single = 'for {} lt(j, l) { j := add(j, 1) src := add(src, 768) } {\n' + loop(false) + '\n}';
    // Adjacent columns share accumulator loads and stores. Keep the odd tail for ML-DSA-65/-87.
    const pairs = pair ? 'for {} lt(add(j, 1), l) { j := add(j, 2) src := add(src, 1536) } {\n' + loop(true) + '\n}\n' : '';
    source = source.slice(0, begin) + 'let end := add(acc, 0x2000)\nlet j := 0\n' + pairs + single + source.slice(end);
    if (mode === 'packed-pair4-t4') {
      const a = source.indexOf('            for {} lt(acc, end)', source.indexOf('function _subProductPacked('));
      const b = source.indexOf('\n        }\n    }', a);
      assert(a >= 0 && b > a);
      const ops = Array.from({length: 4}, (_, n) => {
        const d = offset('acc', n * 32);
        return 'mstore(' + d + ', addmod(mload(' + d + '), sub(Q, mulmod(mload(' +
          offset('c', n * 32) + '), ' + field('word', n) + ', Q)), Q))';
      });
      source = source.slice(0, a) + 'for {} lt(acc, end) { acc := add(acc, 128) c := add(c, 128) t := add(t, 12) } {\n' +
        'let word := mload(t)\n' + ops.join('\n') + '\n}' + source.slice(b);
    }
    return source;
  }
  if (mode === 'packed-matrix4') {
    // Four 24-bit coefficients come from one word instead of four overlapping loads.
    // There are exactly 256 coefficients per polynomial, so no tail path is needed.
    replaceOnce(
      'for { let n := 0 } lt(n, 0x2000) { n := add(n, 0x20) } {\n' +
      '                        let pa := add(acc, n)\n' +
      '                        mstore(pa, add(mload(pa), mul(shr(232, mload(src)), mload(add(z, n)))))\n' +
      '                        src := add(src, 3)\n' +
      '                    }',
      `let end := add(acc, 0x2000)
                    let pz := z
                    for { let pa := acc } lt(pa, end) { pa := add(pa, 0x80) pz := add(pz, 0x80) } {
                        let word := mload(src)
                        mstore(pa, add(mload(pa), mul(shr(232, word), mload(pz))))
                        mstore(add(pa, 0x20), add(mload(add(pa, 0x20)),
                            mul(and(shr(208, word), 0xffffff), mload(add(pz, 0x20)))))
                        mstore(add(pa, 0x40), add(mload(add(pa, 0x40)),
                            mul(and(shr(184, word), 0xffffff), mload(add(pz, 0x40)))))
                        mstore(add(pa, 0x60), add(mload(add(pa, 0x60)),
                            mul(and(shr(160, word), 0xffffff), mload(add(pz, 0x60)))))
                        src := add(src, 12)
                    }`
    );
    return source;
  }
  if (mode === 'stack-theta') {
    const from = source.indexOf('            function round(a, o, dp) {');
    const to = source.indexOf('            let b := add(ks, 0x320)', from);
    assert(from >= 0 && to > from);
    let round = source.slice(from, to);
    const start = round.indexOf('                let c0 :=');
    const stores = round.indexOf('                mstore(\n                    dp,', start);
    const end = round.indexOf('                let b0 :=', stores);
    assert(start > 0 && stores > start && end > stores);
    const theta = round.slice(stores, end);
    const expressions = [...theta.matchAll(/mstore\(\s*(?:dp|add\(dp, 0x[0-9a-f]+\)),\s*(xor\([\s\S]*?^                    \))\s*^                \)/gm)];
    assert.equal(expressions.length, 5);
    const declarations = Array.from({length: 5}, (_, i) => '                let d' + i + '\n').join('');
    const assignments = expressions.map((m, i) => '                    d' + i + ' := ' + m[1]).join('\n');
    round = round.slice(0, start) + declarations + '                {\n' +
      round.slice(start, stores) + assignments + '\n                }\n' + round.slice(end);
    round = round.replace('function round(a, o, dp)', 'function round(a, o)');
    const offsets = ['','0x20','0x40','0x60','0x80'];
    offsets.forEach((offset, i) => {
      const needle = offset ? 'mload(add(dp, ' + offset + '))' : 'mload(dp)';
      assert.equal(round.split(needle).length, 6);
      round = round.replaceAll(needle, 'd' + i);
    });
    source = source.slice(0, from) + round + source.slice(to);
    replaceOnce('            let dp := add(ks, 0x940)\n', '');
    replaceOnce('round(ks, b, dp)', 'round(ks, b)');
    replaceOnce('round(b, ks, dp)', 'round(b, ks)');
    return source;
  }
  if (mode === 'sampler-zero-copy') {
    const from = source.indexOf('    function _initBatch(');
    const to = source.indexOf('    function _drainSlot(', from);
    assert(from >= 0 && to > from);
    const section = source.slice(from, to);
    const loop = 'for { let o := 0 } lt(o, 0x320) { o := add(o, 0x20) } { mstore(add(ks, o), 0) }';
    assert.equal(section.split(loop).length, 2);
    // Reads entirely past calldata are zero-padded. The destination is the same 25-word workspace.
    return source.slice(0, from) + section.replace(loop, 'calldatacopy(ks, calldatasize(), 0x320)') + source.slice(to);
  }
  assert.equal(mode, 'profile');
  replaceOnce('library MLDSA {','library MLDSA {\n    error StageGas(uint256[8] checkpoints, bool accepted);');
  replaceOnce(') private pure returns (bool) {\n        if (signature.length != p.sigBytes)',
    ') private view returns (bool) {\n        uint256[8] memory checkpoints;\n        checkpoints[0] = gasleft();\n        if (signature.length != p.sigBytes)');
  const marks = [
    '        uint256 ks = newKeccakWorkspace();\n        // tr',
    '        uint256 cHat = _allocWords(256);',
    '        uint256 accs = _allocStrided(k);',
    '        uint256 t1Hat = pre ? 0 : _allocWords(256);',
    '        _finishRows(p, accs, zp, hints, _ptr(w1Buf) + 64);',
    '        (bytes32 c0, bytes32 c1) = shake256To64(ks, _ptr(w1Buf), w1Len);'
  ];
  for (const [i, anchor] of marks.entries()) {
    replaceOnce(anchor, '        checkpoints[' + (i + 1) + '] = gasleft();\n' + anchor);
  }
  replaceOnce('        return same;\n    }','        checkpoints[7] = gasleft();\n        revert StageGas(checkpoints, same);\n    }');
  return source;
}

export const stages = ['decodeForwardNtt','messageShake','sampleChallengeNtt','matrixOrCachedMultiply',
  'subtractAndKeyNtt','inverseNttAndHints','finalShakeAndCompare'];
