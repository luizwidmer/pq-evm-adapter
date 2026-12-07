import assert from 'node:assert/strict';

// In-memory variants only. Leave the pinned MIT-licensed SKALE source untouched.
export function specializeMLDSA(source, mode) {
  if (mode === 'stock') return source;
  function replaceOnce(from, to) {
    assert.equal(source.split(from).length, 2, 'Upstream source changed: ' + from.slice(0, 80));
    source = source.replace(from, to);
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
