// SPDX-License-Identifier: MIT
// Adapted from vendor/fireblocks/src/MLDSA44Verifier.sol and Decode.sol.
// Copyright (c) 2026 Fireblocks Ltd. See vendor/fireblocks/LICENSE.
pragma solidity 0.8.30;

import {IPQVerifierProfile} from "./PQFramework.sol";
import {MLDSA44_ROWS_BYTES, MLDSA44_ROWS_ID} from "../PQAdapter.sol";
import {shake256Batch170, shake256Fast170} from "../../vendor/fireblocks/src/FastKeccak170.sol";
import {
    unpackHFast, unpackZPacked, sampleInBallPacked, useHintSwar,
    MV_L0, MV_L1, MV_L2, MV_L3, MV_KQ28REP
} from "../../vendor/fireblocks/src/Decode.sol";
import {nttFwV3, nttFwTable} from "../../vendor/fireblocks/src/Ntt.sol";
import {nttInvV3, nttInvTable} from "../../vendor/fireblocks/src/InvNtt.sol";

/// @notice Pure ML-DSA-44 with empty context and a row-packed public key.
/// @dev Provision from the intended raw key via scripts/mldsa44.mjs and pin
/// that exact code hash in the service. A length check cannot prove key provenance.
contract MLDSA44PackedProfile is IPQVerifierProfile {
    bytes32 public constant override profileId = MLDSA44_ROWS_ID;
    uint256 public constant override keyCodeLength = MLDSA44_ROWS_BYTES;
    bytes32 private constant F1600_CODEHASH =
        0x4afb4435879cdf8e50474c7aab2bc3a679caed432550ad6dba64f509309a817b;
    address private immutable F1600;

    error BadHelper();

    constructor(address helper) {
        if (helper.codehash != F1600_CODEHASH) revert BadHelper();
        F1600 = helper;
    }

    function verify(address pk, bytes calldata message, bytes calldata sig)
        external view override returns (bool)
    {
        if (F1600.codehash != F1600_CODEHASH) revert BadHelper();
        if (sig.length != 2420 || pk.code.length != keyCodeLength) return false;
        (bool hOk, uint256[4] memory masks, uint256 weight) = unpackHFast(sig[2336:2420]);
        if (!hOk || weight > 80) return false;
        (uint256[][] memory z, bool normOk) = unpackZPacked(sig[32:2336]);
        if (!normOk) return false;
        bytes32 challenge = bytes32(sig[:32]);
        bytes memory mu = _mu(pk, message);
        bytes memory w1 = useHintSwar(masks, _rows(pk, challenge, z));
        return _finalHash(mu, w1) == challenge;
    }

    function _mu(address pk, bytes calldata message) private view returns (bytes memory) {
        // STOP || tr[64] || four rows. Hash tr || 0x00 || 0x00 || message.
        bytes memory input = new bytes(66 + message.length);
        assembly ("memory-safe") {
            extcodecopy(pk, add(input, 32), 1, 64)
            calldatacopy(add(input, 98), message.offset, message.length)
        }
        // The helper reserves 800-byte inputs for the raw permutation.
        return input.length == 800
            ? shake256Fast170(input, 64, F1600)
            : shake256Batch170(input, 64, F1600);
    }

    function _rows(address pk, bytes32 challenge, uint256[][] memory z)
        private view returns (uint256[][] memory rows)
    {
        uint256 forward = nttFwTable();
        uint256 inverse = nttInvTable();
        // The pinned forward and inverse routines write up to five gas snapshots.
        uint256[] memory snapshots = new uint256[](5);
        uint256[] memory c = nttFwV3(sampleInBallPacked(challenge, F1600), snapshots, forward);
        for (uint256 j; j < 4; ++j) z[j] = nttFwV3(z[j], snapshots, forward);

        // Each row contains A[i][0..3] followed by t1hat[i]. The final
        // 32-byte load of a 23-byte group has nine unused bytes of padding.
        uint256 scratch;
        assembly ("memory-safe") {
            scratch := mload(0x40)
            mstore(0x40, add(scratch, 3712))
        }
        rows = new uint256[][](4);
        for (uint256 i; i < 4; ++i) {
            assembly ("memory-safe") {
                extcodecopy(pk, scratch, add(65, mul(3680, i)), 3680)
            }
            rows[i] = _product(scratch, z, c);
            nttInvV3(rows[i], snapshots, inverse);
        }
    }

    // The same lane bounds and multiple-of-q offset as Fireblocks matvecRow.
    // Each key coefficient occupies 23 bits, each lazy NTT lane is below
    // 17q, and the full sum fits in 53 bits. No carry crosses a 64-bit lane.
    function _product(uint256 row, uint256[][] memory z, uint256[] memory c)
        private pure returns (uint256[] memory acc)
    {
        assembly ("memory-safe") {
            // All 64 result words are written before the inverse transform.
            acc := mload(0x40)
            mstore(acc, 64)
            mstore(0x40, add(acc, 2080))
            let p0 := mload(add(z, 32))
            let p1 := mload(add(z, 64))
            let p2 := mload(add(z, 96))
            let p3 := mload(add(z, 128))
            for { let j := 32 } lt(j, 2080) { j := add(j, 64) row := add(row, 23) } {
                // Inline the five columns. Calling a helper for each four-lane
                // half adds more than 50k gas per signature in solc 0.8.30.
                let a, b
                {
                    let w := shr(72, mload(row))
                    let x := mload(add(p0, j))
                    a := add(
                        add(mul(and(w, 0x7fffff), and(x, MV_L0)), mul(and(shr(23, w), 0x7fffff), and(x, MV_L1))),
                        add(mul(and(shr(46, w), 0x7fffff), and(x, MV_L2)), mul(and(shr(69, w), 0x7fffff), and(x, MV_L3)))
                    )
                    x := mload(add(add(p0, j), 32))
                    b := add(
                        add(mul(and(shr(92, w), 0x7fffff), and(x, MV_L0)), mul(and(shr(115, w), 0x7fffff), and(x, MV_L1))),
                        add(mul(and(shr(138, w), 0x7fffff), and(x, MV_L2)), mul(shr(161, w), and(x, MV_L3)))
                    )
                }
                {
                    let w := shr(72, mload(add(row, 736)))
                    let x := mload(add(p1, j))
                    a := add(a, add(
                        add(mul(and(w, 0x7fffff), and(x, MV_L0)), mul(and(shr(23, w), 0x7fffff), and(x, MV_L1))),
                        add(mul(and(shr(46, w), 0x7fffff), and(x, MV_L2)), mul(and(shr(69, w), 0x7fffff), and(x, MV_L3)))
                    ))
                    x := mload(add(add(p1, j), 32))
                    b := add(b, add(
                        add(mul(and(shr(92, w), 0x7fffff), and(x, MV_L0)), mul(and(shr(115, w), 0x7fffff), and(x, MV_L1))),
                        add(mul(and(shr(138, w), 0x7fffff), and(x, MV_L2)), mul(shr(161, w), and(x, MV_L3)))
                    ))
                }
                {
                    let w := shr(72, mload(add(row, 1472)))
                    let x := mload(add(p2, j))
                    a := add(a, add(
                        add(mul(and(w, 0x7fffff), and(x, MV_L0)), mul(and(shr(23, w), 0x7fffff), and(x, MV_L1))),
                        add(mul(and(shr(46, w), 0x7fffff), and(x, MV_L2)), mul(and(shr(69, w), 0x7fffff), and(x, MV_L3)))
                    ))
                    x := mload(add(add(p2, j), 32))
                    b := add(b, add(
                        add(mul(and(shr(92, w), 0x7fffff), and(x, MV_L0)), mul(and(shr(115, w), 0x7fffff), and(x, MV_L1))),
                        add(mul(and(shr(138, w), 0x7fffff), and(x, MV_L2)), mul(shr(161, w), and(x, MV_L3)))
                    ))
                }
                {
                    let w := shr(72, mload(add(row, 2208)))
                    let x := mload(add(p3, j))
                    a := add(a, add(
                        add(mul(and(w, 0x7fffff), and(x, MV_L0)), mul(and(shr(23, w), 0x7fffff), and(x, MV_L1))),
                        add(mul(and(shr(46, w), 0x7fffff), and(x, MV_L2)), mul(and(shr(69, w), 0x7fffff), and(x, MV_L3)))
                    ))
                    x := mload(add(add(p3, j), 32))
                    b := add(b, add(
                        add(mul(and(shr(92, w), 0x7fffff), and(x, MV_L0)), mul(and(shr(115, w), 0x7fffff), and(x, MV_L1))),
                        add(mul(and(shr(138, w), 0x7fffff), and(x, MV_L2)), mul(shr(161, w), and(x, MV_L3)))
                    ))
                }
                // The last polynomial contributes -c * t1hat, modulo q.
                {
                    let w := shr(72, mload(add(row, 2944)))
                    let x := mload(add(c, j))
                    a := add(a, sub(MV_KQ28REP, add(
                        add(mul(and(w, 0x7fffff), and(x, MV_L0)), mul(and(shr(23, w), 0x7fffff), and(x, MV_L1))),
                        add(mul(and(shr(46, w), 0x7fffff), and(x, MV_L2)), mul(and(shr(69, w), 0x7fffff), and(x, MV_L3)))
                    )))
                    x := mload(add(add(c, j), 32))
                    b := add(b, sub(MV_KQ28REP, add(
                        add(mul(and(shr(92, w), 0x7fffff), and(x, MV_L0)), mul(and(shr(115, w), 0x7fffff), and(x, MV_L1))),
                        add(mul(and(shr(138, w), 0x7fffff), and(x, MV_L2)), mul(shr(161, w), and(x, MV_L3)))
                    )))
                }
                mstore(add(acc, j), a)
                mstore(add(add(acc, j), 32), b)
            }
        }
    }

    function _finalHash(bytes memory mu, bytes memory w1) private view returns (bytes32) {
        bytes memory input;
        assembly ("memory-safe") {
            input := mload(0x40)
            mstore(0x40, add(input, 864))
            mstore(input, 832)
            mcopy(add(input, 32), add(mu, 32), 64)
            mcopy(add(input, 96), add(w1, 32), 768)
        }
        return bytes32(shake256Batch170(input, 32, F1600));
    }
}
