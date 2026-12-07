// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {IPQVerifierProfile} from "./PQFramework.sol";
import {IMLDSA44} from "../PQAdapter.sol";
import {MLDSA} from "../../vendor/skale/src/MLDSA.sol";
import {ML_DSA_65, ML_DSA_87} from "../../vendor/skale/src/IMLDSAVerifier.sol";

contract MLDSA44ExpandedProfile is IPQVerifierProfile {
    bytes32 public constant override profileId = keccak256("ML-DSA-44/Fireblocks/expanded/v1");
    uint256 public constant override keyCodeLength = 20_545;
    IMLDSA44 public immutable underlying;
    bytes32 public immutable underlyingCodeHash;

    constructor(IMLDSA44 verifier) {
        require(address(verifier).code.length != 0, "missing verifier");
        underlying = verifier;
        underlyingCodeHash = address(verifier).codehash;
    }

    function verify(address keyBlob, bytes calldata message, bytes calldata signature)
        external view override returns (bool)
    {
        return signature.length == 2420 && keyBlob.code.length == keyCodeLength &&
            address(underlying).codehash == underlyingCodeHash &&
            underlying.verify(keyBlob, message, signature);
    }
}

/// Raw FIPS 204 ML-DSA-65 key (1,952 bytes), prefixed by STOP in its code blob.
contract MLDSA65RawProfile is IPQVerifierProfile {
    bytes32 public constant override profileId = keccak256("ML-DSA-65/SKALE/raw/v1");
    uint256 public constant override keyCodeLength = 1_953;

    function verify(address keyBlob, bytes calldata message, bytes calldata signature)
        external view override returns (bool)
    {
        if (signature.length != 3309 || keyBlob.code.length != keyCodeLength) return false;
        bytes memory publicKey = new bytes(1952);
        assembly ("memory-safe") {
            extcodecopy(keyBlob, add(publicKey, 0x20), 1, 1952)
        }
        return MLDSA.verify(ML_DSA_65, publicKey, message, signature);
    }
}

contract MLDSA87RawProfile is IPQVerifierProfile {
    bytes32 public constant override profileId = keccak256("ML-DSA-87/SKALE/raw/v1");
    uint256 public constant override keyCodeLength = 2_593;

    function verify(address keyBlob, bytes calldata message, bytes calldata signature)
        external view override returns (bool)
    {
        if (signature.length != 4627 || keyBlob.code.length != keyCodeLength) return false;
        bytes memory publicKey = new bytes(2592);
        assembly ("memory-safe") {
            extcodecopy(keyBlob, add(publicKey, 0x20), 1, 2592)
        }
        return MLDSA.verify(ML_DSA_87, publicKey, message, signature);
    }
}
