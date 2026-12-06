// SPDX-License-Identifier: UNLICENSED
pragma solidity 0.8.30;

import {IPQVerifierProfile} from "./PQFramework.sol";

interface ISLHDSASHA2_128s {
    function verifyPure(bytes calldata key, bytes calldata context, bytes calldata message, bytes calldata signature)
        external view returns (bool);
}

/// Opt-in experimental FIPS 205 Pure profile, with a fixed empty context.
/// The framework encodes its own action domain in the signed message.
contract SLHDSASHA2_128sProfile is IPQVerifierProfile {
    bytes32 public constant override profileId = keccak256("SLH-DSA-SHA2-128s/Glaux/pure/empty-context/v1");
    uint256 public constant override keyCodeLength = 33;
    ISLHDSASHA2_128s public immutable underlying;
    bytes32 public immutable underlyingCodeHash;

    constructor(ISLHDSASHA2_128s verifier, bytes32 expectedVerifierCodeHash) {
        require(address(verifier).code.length != 0 && address(verifier).codehash == expectedVerifierCodeHash,
            "unexpected verifier");
        underlying = verifier;
        underlyingCodeHash = expectedVerifierCodeHash;
    }

    function verify(address keyBlob, bytes calldata message, bytes calldata signature)
        external view override returns (bool)
    {
        if (signature.length != 7856 || keyBlob.code.length != keyCodeLength ||
            address(underlying).codehash != underlyingCodeHash) return false;
        bytes memory publicKey = new bytes(32);
        assembly ("memory-safe") {
            extcodecopy(keyBlob, add(publicKey, 32), 1, 32)
        }
        return underlying.verifyPure(publicKey, "", message, signature);
    }
}
