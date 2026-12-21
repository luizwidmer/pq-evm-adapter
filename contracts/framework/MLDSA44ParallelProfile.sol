// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {IPQVerifierProfile} from "./PQFramework.sol";
import {MLDSA44_PARALLEL_ID, MLDSA44_ROWS_BYTES} from "../PQAdapter.sol";
import {unpackHFast, useHintSwar} from "../../vendor/fireblocks/src/Decode.sol";

/// @notice Pure ML-DSA-44, empty context. Public SHAKE checkpoints follow
/// the standard signature. Each edge is recomputed, including the final hash.
/// @dev Use prepareParallel44 to derive the column layout from the real public
/// key. Its length matches the older row blob, but the two formats differ.
abstract contract MLDSA44ParallelCore {
    bytes32 public constant KERNEL_HASH = 0x308a85a0036db31739493d0849717dd61644b679d3ea7719f3c85657744520ff;
    address private immutable kernel;
    error BadKernel();

    constructor(address engine) {
        if (engine.codehash != KERNEL_HASH) revert BadKernel();
        kernel = engine;
    }

    function _verify(address pk, uint256 offset, bytes calldata message, bytes calldata sig)
        internal view returns (bool)
    {
        if (kernel.codehash != KERNEL_HASH) revert BadKernel();
        // tr || context || message needs a fourth SHAKE block at 342 bytes.
        if (sig.length != (message.length >= 342 ? 3284 : 3084)) return false;
        (bool ok, uint256[4] memory hints, uint256 weight) = unpackHFast(sig[2336:2420]);
        if (!ok || weight > 80) return false;
        uint256[] memory x = _sample(sig[2420:2620]);
        if (!_decode(x, sig[32:2336])) return false;
        _transform(x, false);
        _product(pk, offset, x);
        _transform(x, true);
        bytes memory w1 = useHintSwar(hints, _rows(x));
        return _hash(pk, offset, message, sig, w1);
    }

    function _permute(uint256[25] memory a) private view {
        address target = kernel;
        assembly ("memory-safe") {
            if iszero(staticcall(gas(), target, a, 800, a, 800)) { revert(0, 0) }
            if iszero(eq(returndatasize(), 800)) { revert(0, 0) }
        }
    }

    function _transform(uint256[] memory x, bool inverse) private view {
        address target = kernel;
        assembly ("memory-safe") {
            let p := add(x, 32)
            if iszero(staticcall(gas(), target, p, add(8192, inverse), p, 8192)) { revert(0, 0) }
            if iszero(eq(returndatasize(), 8192)) { revert(0, 0) }
        }
    }

    // The first challenge state is verified in _hash. Continue squeezing
    // with the same permutation if the rejection sampler needs more bytes.
    function _sample(bytes calldata state) private view returns (uint256[] memory x) {
        x = new uint256[](257); // extra word for the inverse dispatch byte
        uint256 signs;
        uint256 i = 217;
        uint256 pos = 8;
        uint256[25] memory a;
        assembly ("memory-safe") {
            signs := shr(192, calldataload(state.offset))
            for { let j := 0 } lt(j, 25) { j := add(j, 1) } {
                mstore(add(a, shl(5, j)), shr(192, calldataload(add(state.offset, shl(3, j)))))
            }
        }
        while (true) {
            assembly ("memory-safe") {
                let p := add(x, 32)
                for {} and(lt(i, 256), lt(pos, 136)) {} {
                    let lane := mload(add(a, shl(5, shr(3, pos))))
                    let j := and(shr(shl(3, and(pos, 7)), lane), 255)
                    pos := add(pos, 1)
                    if iszero(gt(j, i)) {
                        let src := add(p, shl(5, j))
                        mstore(add(p, shl(5, i)), mload(src))
                        mstore(src, shl(204, add(1, mul(and(signs, 1), 8380415))))
                        i := add(i, 1)
                        signs := shr(1, signs)
                    }
                }
            }
            if (i == 256) return x;
            _permute(a);
            pos = 0;
        }
    }

    // Reverse the little-endian z input, then read each group of four
    // 18-bit values once per polynomial. Lane 4 already holds the challenge.
    function _decode(uint256[] memory x, bytes calldata z) private pure returns (bool valid) {
        assembly ("memory-safe") {
            function reverse(v) -> r {
                let a := and(v, 0xff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00)
                v := or(shr(8, a), shl(8, xor(v, a)))
                a := and(v, 0xffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000)
                v := or(shr(16, a), shl(16, xor(v, a)))
                a := and(v, 0xffffffff00000000ffffffff00000000ffffffff00000000ffffffff00000000)
                v := or(shr(32, a), shl(32, xor(v, a)))
                a := and(v, 0xffffffffffffffff0000000000000000ffffffffffffffff0000000000000000)
                v := or(shr(64, a), shl(64, xor(v, a)))
                r := or(shr(128, v), shl(128, v))
            }
            let buf := add(mload(0x40), 32)
            let end := add(buf, 2304)
            mstore(0x40, end)
            // The prefix also accommodates the last unaligned load.
            for { let j := 0 } lt(j, 2304) { j := add(j, 32) } {
                mstore(sub(sub(end, 32), j), reverse(calldataload(add(z.offset, j))))
            }
            let marker := 0x10000000000002000000000000400000000000080000
            let checks := marker
            let p := add(x, 32)
            // Four coefficients per 9-byte group. All four polynomial
            // streams advance together. Every encoded value must be in
            // [79, 262065], equivalent to |z| < 2^17 - 78.
            for { let off := sub(end, 32) } gt(off, sub(end, 608)) { off := sub(off, 9) p := add(p, 128) } {
                let z0 := mload(off)
                let z1 := mload(sub(off, 576))
                let z2 := mload(sub(off, 1152))
                let z3 := mload(sub(off, 1728))
                {
                    let v := or(
                        or(and(z0, 0x3ffff), shl(51, and(z1, 0x3ffff))),
                        or(shl(102, and(z2, 0x3ffff)), shl(153, and(z3, 0x3ffff)))
                    )
                    checks := and(checks, and(add(v, 0xfff6200000001ffec400000003ffd8800000007ffb1), sub(0x17ff6200000002ffec400000005ffd880000000bffb1, v)))
                    mstore(p, or(mload(p), sub(0x103c002000000207800400000040f000800000081e001, v)))
                }
                {
                    let v := or(
                        or(and(shr(18, z0), 0x3ffff), shl(51, and(shr(18, z1), 0x3ffff))),
                        or(shl(102, and(shr(18, z2), 0x3ffff)), shl(153, and(shr(18, z3), 0x3ffff)))
                    )
                    checks := and(checks, and(add(v, 0xfff6200000001ffec400000003ffd8800000007ffb1), sub(0x17ff6200000002ffec400000005ffd880000000bffb1, v)))
                    mstore(add(p, 32), or(mload(add(p, 32)), sub(0x103c002000000207800400000040f000800000081e001, v)))
                }
                {
                    let v := or(
                        or(and(shr(36, z0), 0x3ffff), shl(51, and(shr(36, z1), 0x3ffff))),
                        or(shl(102, and(shr(36, z2), 0x3ffff)), shl(153, and(shr(36, z3), 0x3ffff)))
                    )
                    checks := and(checks, and(add(v, 0xfff6200000001ffec400000003ffd8800000007ffb1), sub(0x17ff6200000002ffec400000005ffd880000000bffb1, v)))
                    mstore(add(p, 64), or(mload(add(p, 64)), sub(0x103c002000000207800400000040f000800000081e001, v)))
                }
                {
                    let v := or(
                        or(and(shr(54, z0), 0x3ffff), shl(51, and(shr(54, z1), 0x3ffff))),
                        or(shl(102, and(shr(54, z2), 0x3ffff)), shl(153, and(shr(54, z3), 0x3ffff)))
                    )
                    checks := and(checks, and(add(v, 0xfff6200000001ffec400000003ffd8800000007ffb1), sub(0x17ff6200000002ffec400000005ffd880000000bffb1, v)))
                    mstore(add(p, 96), or(mload(add(p, 96)), sub(0x103c002000000207800400000040f000800000081e001, v)))
                }
            }
            valid := eq(checks, marker)
        }
    }

    // Each column contains 5 residues in 115 bits. Spread them into
    // 51-bit slots in reversed order. The middle convolution coefficient
    // is the dot product. Even 5 * (q-1) * 6q < 2^51, so no inter-slot carry.
    function _product(address pk, uint256 offset, uint256[] memory x) private view {
        assembly ("memory-safe") {
            let low := 0xfffffffffffffffffffffff
            let pairs := 0xfffffffffffc00000000000003fffffffffff
            let mask := 0xfffffe0000001fffffc0000003fffff80000007fffff
            let a := mload(0x40)
            mstore(0x40, add(a, 14752))
            switch pk
            case 0 { calldatacopy(a, add(offset, 65), 14720) }
            default { extcodecopy(pk, a, 65, 14720) }
            let end := add(a, 14720)
            let p := add(x, 32)
            // Eight columns span exactly 115 bytes. Split each 92-bit low
            // part into two pairs, then into four lanes, and add lane 5.
            for {} lt(a, end) { a := add(a, 115) p := add(p, 64) } {
                {
                    let v := shl(1, mload(p))
                    let x0 := shr(141, mload(a))
                    let u0 := and(or(and(x0, low), shl(56, x0)), pairs)
                    let w0 := or(and(or(u0, shl(28, u0)), mask), shl(204, and(shr(92, x0), 0x7fffff)))
                    let r0 := mod(shr(205, mul(w0, v)), 8380417)
                    let x1 := shr(138, mload(add(a, 14)))
                    let u1 := and(or(and(x1, low), shl(56, x1)), pairs)
                    let w1 := or(and(or(u1, shl(28, u1)), mask), shl(204, and(shr(92, x1), 0x7fffff)))
                    let r1 := mod(shr(205, mul(w1, v)), 8380417)
                    let x2 := shr(135, mload(add(a, 28)))
                    let u2 := and(or(and(x2, low), shl(56, x2)), pairs)
                    let w2 := or(and(or(u2, shl(28, u2)), mask), shl(204, and(shr(92, x2), 0x7fffff)))
                    let r2 := mod(shr(205, mul(w2, v)), 8380417)
                    let x3 := shr(140, mload(add(a, 43)))
                    let u3 := and(or(and(x3, low), shl(56, x3)), pairs)
                    let w3 := or(and(or(u3, shl(28, u3)), mask), shl(204, and(shr(92, x3), 0x7fffff)))
                    let r3 := mod(shr(205, mul(w3, v)), 8380417)
                    mstore(p, or(or(r0, shl(64, r1)), or(shl(128, r2), shl(192, r3))))
                }
                {
                    let v := shl(1, mload(add(p, 32)))
                    let x0 := shr(137, mload(add(a, 57)))
                    let u0 := and(or(and(x0, low), shl(56, x0)), pairs)
                    let w0 := or(and(or(u0, shl(28, u0)), mask), shl(204, and(shr(92, x0), 0x7fffff)))
                    let r0 := mod(shr(205, mul(w0, v)), 8380417)
                    let x1 := shr(134, mload(add(a, 71)))
                    let u1 := and(or(and(x1, low), shl(56, x1)), pairs)
                    let w1 := or(and(or(u1, shl(28, u1)), mask), shl(204, and(shr(92, x1), 0x7fffff)))
                    let r1 := mod(shr(205, mul(w1, v)), 8380417)
                    let x2 := shr(139, mload(add(a, 86)))
                    let u2 := and(or(and(x2, low), shl(56, x2)), pairs)
                    let w2 := or(and(or(u2, shl(28, u2)), mask), shl(204, and(shr(92, x2), 0x7fffff)))
                    let r2 := mod(shr(205, mul(w2, v)), 8380417)
                    let x3 := shr(136, mload(add(a, 100)))
                    let u3 := and(or(and(x3, low), shl(56, x3)), pairs)
                    let w3 := or(and(or(u3, shl(28, u3)), mask), shl(204, and(shr(92, x3), 0x7fffff)))
                    let r3 := mod(shr(205, mul(w3, v)), 8380417)
                    mstore(add(p, 32), or(or(r0, shl(64, r1)), or(shl(128, r2), shl(192, r3))))
                }
            }
        }
    }

    // Convert four simultaneous inverse transforms to the row layout
    // consumed by the original UseHint implementation.
    function _rows(uint256[] memory x) private pure returns (uint256[][] memory rows) {
        rows = new uint256[][](4);
        assembly ("memory-safe") {
            let dest := mload(0x40)
            mstore(0x40, add(dest, 8320))
            for { let i := 0 } lt(i, 4) { i := add(i, 1) } {
                let row := add(dest, mul(i, 2080))
                mstore(add(add(rows, 32), shl(5, i)), row)
                mstore(row, 64)
            }
            dest := add(dest, 32)
            let p := add(x, 32)
            for { let limit := add(p, 8192) } lt(p, limit) { p := add(p, 128) dest := add(dest, 32) } {
                let a := mload(p)
                let b := mload(add(p, 32))
                let c := mload(add(p, 64))
                let d := mload(add(p, 96))
                let mask := 0xffffffffffffffff0000000000000000ffffffffffffffff
                let e := or(and(a, mask), shl(64, and(b, mask)))
                let f := or(and(c, mask), shl(64, and(d, mask)))
                let g := or(and(shr(64, a), mask), and(b, not(mask)))
                let h := or(and(shr(64, c), mask), and(d, not(mask)))
                let lo := 0xffffffffffffffffffffffffffffffff
                mstore(dest, or(and(e, lo), shl(128, f)))
                mstore(add(dest, 2080), or(and(g, lo), shl(128, h)))
                mstore(add(dest, 4160), or(shr(128, e), and(f, not(lo))))
                mstore(add(dest, 6240), or(shr(128, g), and(h, not(lo))))
            }
        }
    }
    // The helper evaluates four independent Keccak-f permutations in
    // parallel. Lane 0 completes mu, lane 1 finishes its optional prefix,
    // samples c and checks the final challenge, lanes 2 and 3 absorb the
    // first and second groups of three blocks of mu || w1.
    function _hash(address pk, uint256 keyOffset, bytes calldata message, bytes calldata sig, bytes memory w1)
        private view returns (bool ok)
    {
        uint256 n = (message.length + 66) / 136 + 1;
        bytes memory m = new bytes(136 * (n < 3 ? 3 : n) + 32);
        bytes memory h = new bytes(992);
        uint256[25] memory s;
        address target = kernel;
        assembly ("memory-safe") {
            function swap64(v) -> r {
                let a := and(v, 0xff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00)
                v := or(shr(8, a), shl(8, xor(v, a)))
                a := and(v, 0xffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000)
                v := or(shr(16, a), shl(16, xor(v, a)))
                a := and(v, 0xffffffff00000000ffffffff00000000ffffffff00000000ffffffff00000000)
                r := or(shr(32, a), shl(32, xor(v, a)))
            }
            function flip(p, size) {
                for { let e := add(p, size) } lt(p, e) { p := add(p, 32) } {
                    mstore(p, swap64(mload(p)))
                }
            }
            function lane(p) -> v { v := shr(192, mload(p)) }
            function witness(p) -> v { v := shr(192, calldataload(p)) }
            function permute(a, engine) {
                if iszero(staticcall(gas(), engine, a, 800, a, 800)) { revert(0, 0) }
                if iszero(eq(returndatasize(), 800)) { revert(0, 0) }
            }
            function compare(a, data, shift, len) -> bad {
                for { let j := 0 } lt(j, sub(len, 8)) { j := add(j, 32) } {
                    let p := add(a, shl(2, j))
                    let mask := 0xffffffffffffffff
                    let w := or(shl(192, shr(shift, mload(p))), shl(128, and(shr(shift, mload(add(p, 32))), mask)))
                    w := or(w, or(shl(64, and(shr(shift, mload(add(p, 64))), mask)), and(shr(shift, mload(add(p, 96))), mask)))
                    bad := or(bad, xor(w, calldataload(add(data, j))))
                }
                if eq(len, 200) {
                    let v := and(shr(shift, mload(add(a, 768))), 0xffffffffffffffff)
                    bad := or(bad, xor(v, witness(add(data, 192))))
                }
            }
            function inject(a, data, shift) {
                for { let j := 0 } lt(j, 128) { j := add(j, 32) } {
                    let dst := add(a, shl(2, j))
                    let w := mload(add(data, j))
                    mstore(dst, xor(mload(dst), shl(shift, shr(192, w))))
                    let p := add(dst, 32)
                    mstore(p, xor(mload(p), shl(shift, and(shr(128, w), 0xffffffffffffffff))))
                    p := add(dst, 64)
                    mstore(p, xor(mload(p), shl(shift, and(shr(64, w), 0xffffffffffffffff))))
                    p := add(dst, 96)
                    mstore(p, xor(mload(p), shl(shift, and(w, 0xffffffffffffffff))))
                }
                let tail := add(a, 512)
                mstore(tail, xor(mload(tail), shl(shift, lane(add(data, 128)))))
            }
            function large(sponge, engine, messagePtr, hashPtr, start, count, signaturePtr) -> diff {
                // For 5+ message blocks, keep the prefix in lane 1 through
                // step four. Lane 2 finishes its three blocks then samples c.
                let ptr := add(signaturePtr, 2420)
                let boundary := add(ptr, 664)
                for { let k := 0 } lt(k, 4) { k := add(k, 1) } {
                    let off := mul(k, 136)
                    if lt(k, count) { inject(sponge, add(start, off), 64) }
                    inject(sponge, add(add(hashPtr, 408), off), 192)
                    switch k
                    case 3 {
                        for { let j := 0 } lt(j, 800) { j := add(j, 32) } {
                            let p := add(sponge, j)
                            mstore(p, and(mload(p), not(shl(128, 0xffffffffffffffff))))
                        }
                        challengeInput(sponge, signaturePtr, 128)
                    }
                    default {
                        inject(sponge, add(messagePtr, off), 0)
                        inject(sponge, add(hashPtr, off), 128)
                    }
                    permute(sponge, engine)
                    if eq(add(k, 1), count) { diff := or(diff, compare(sponge, boundary, 64, 200)) }
                    if eq(k, 2) {
                        diff := or(diff, compare(sponge, add(ptr, 200), 0, 64))
                        diff := or(diff, compare(sponge, add(ptr, 264), 128, 200))
                        diff := or(diff, compare(sponge, add(ptr, 464), 192, 200))
                    }
                }
                diff := or(diff, compare(sponge, ptr, 128, 200))
                diff := or(diff, checkDigest(sponge, signaturePtr, 192))
            }
            function challengeInput(a, src, shift) {
                let challenge := swap64(calldataload(src))
                for { let j := 0 } lt(j, 4) { j := add(j, 1) } {
                    let p := add(a, shl(5, j))
                    let v := shr(192, shl(shl(6, j), challenge))
                    mstore(p, or(mload(p), shl(shift, v)))
                }
                mstore(add(a, 128), or(mload(add(a, 128)), shl(shift, 31)))
                mstore(add(a, 512), or(mload(add(a, 512)), shl(add(shift, 63), 1)))
            }
            function checkDigest(a, src, shift) -> diff {
                let digest := 0
                for { let j := 0 } lt(j, 4) { j := add(j, 1) } {
                    let v := and(shr(shift, mload(add(a, shl(5, j)))), 0xffffffffffffffff)
                    digest := or(shl(64, digest), v)
                }
                diff := xor(swap64(digest), calldataload(src))
            }
            // Checkpoints follow the 2420-byte signature. Each lane is
            // encoded as a big-endian uint64, including capacity words.
            let sample := add(sig.offset, 2420)
            let mu := add(sample, 200)
            let first := add(mu, 64)
            let second := add(first, 200)
            let prefix := add(second, 200)
            m := add(m, 32)
            h := add(h, 32)
            switch pk
            case 0 { calldatacopy(m, add(keyOffset, 1), 64) }
            default { extcodecopy(pk, m, 1, 64) }
            calldatacopy(add(m, 66), message.offset, message.length)
            mstore8(add(add(m, 66), message.length), 31)
            let end := sub(add(m, mul(136, n)), 1)
            mstore8(end, or(128, byte(0, mload(end))))
            flip(m, mul(136, n))
            calldatacopy(h, mu, 64)
            mcopy(add(h, 64), add(w1, 32), 768)
            mstore8(add(h, 832), 31)
            mstore8(add(h, 951), 128)
            flip(add(h, 64), 888)

            // Longer messages process all but the final seven blocks first.
            let rest := n
            for {} gt(rest, 7) {} {
                inject(s, m, 64)
                permute(s, target)
                m := add(m, 136)
                rest := sub(rest, 1)
            }
            let hasPrefix := gt(n, 3)
            let start := m
            if hasPrefix {
                if eq(n, 4) { inject(s, m, 64) }
                m := add(m, mul(136, sub(rest, 3)))
            }
            for { let j := 0 } lt(j, 200) { j := add(j, 8) } {
                let p := add(s, shl(2, j))
                let init := shl(192, witness(add(first, j)))
                if hasPrefix { init := or(init, witness(add(prefix, j))) }
                mstore(p, or(and(mload(p), 0xffffffffffffffff0000000000000000), init))
            }
            switch gt(n, 4)
            case 1 { ok := iszero(large(s, target, m, h, start, sub(rest, 3), sig.offset)) }
            default {
                let bad := 0
                let steps := sub(rest, hasPrefix)
                for { let k := 0 } lt(k, 3) { k := add(k, 1) } {
                    let offset := mul(k, 136)
                    inject(s, add(m, offset), 0)
                    inject(s, add(h, offset), 128)
                    inject(s, add(add(h, 408), offset), 192)
                    if k {
                        let last := eq(k, 2)
                        for { let j := 0 } lt(j, 200) { j := add(j, 8) } {
                            let p := add(s, shl(2, j))
                            let v := and(mload(p), not(0xffffffffffffffff0000000000000000))
                            if last { v := or(v, shl(64, witness(add(second, j)))) }
                            mstore(p, v)
                        }
                        switch last
                        case 0 { challengeInput(s, sig.offset, 64) }
                        default { inject(s, add(h, 816), 64) }
                    }
                    permute(s, target)
                    if eq(steps, add(k, 1)) { bad := or(bad, compare(s, mu, 0, 64)) }
                    if and(iszero(k), hasPrefix) { bad := or(bad, compare(s, prefix, 64, 200)) }
                    if eq(k, 1) { bad := or(bad, compare(s, sample, 64, 200)) }
                }
                bad := or(bad, compare(s, first, 128, 200))
                bad := or(bad, compare(s, second, 192, 200))
                ok := iszero(or(bad, checkDigest(s, sig.offset, 64)))
            }
        }
    }
}

// Compile each transport separately to keep the original per-user
// deployment small. Both profiles run the identical signature checks.
contract MLDSA44ParallelProfile is MLDSA44ParallelCore, IPQVerifierProfile {
    bytes32 public constant override profileId = MLDSA44_PARALLEL_ID;
    uint256 public constant override keyCodeLength = MLDSA44_ROWS_BYTES;

    constructor(address engine) MLDSA44ParallelCore(engine) {}

    function verify(address pk, bytes calldata message, bytes calldata sig)
        external view override returns (bool)
    {
        if (pk == address(0) || pk.code.length != keyCodeLength) return false;
        return _verify(pk, 0, message, sig);
    }
}

contract MLDSA44InlineProfile is MLDSA44ParallelCore {
    bytes32 public constant profileId = keccak256("ML-DSA-44/Fireblocks/parallel-inline/v1");

    constructor(address engine) MLDSA44ParallelCore(engine) {}

    // The caller binds the complete expanded public key hash to the
    // authorized action, just as a deployed key is pinned by its code hash.
    function verifyInline(bytes calldata key, bytes calldata message, bytes calldata sig)
        external view returns (bool)
    {
        if (key.length != MLDSA44_ROWS_BYTES || key[0] != 0) return false;
        uint256 offset;
        assembly ("memory-safe") { offset := key.offset }
        return _verify(address(0), offset, message, sig);
    }
}
