// SPDX-License-Identifier: UNLICENSED
pragma solidity 0.8.30;

import {IPQVerifierProfile} from "./PQFramework.sol";
import {ML_DSA_87} from "../../vendor/skale/src/IMLDSAVerifier.sol";
import {MLDSAKeyFactory} from "../../vendor/skale/src/MLDSAKeyFactory.sol";

/// Uses only precomputation registered by the pinned, non-upgradeable factory.
/// An incomplete registration fails closed; callers cannot supply a cache to verify().
contract MLDSA87RegisteredProfile is IPQVerifierProfile {
    bytes32 public constant override profileId = keccak256("ML-DSA-87/SKALE/registered/v1");
    uint256 public constant override keyCodeLength = 2_593;
    MLDSAKeyFactory public immutable factory;
    bytes32 public immutable factoryCodeHash;

    constructor(MLDSAKeyFactory factory_, bytes32 expectedCodeHash) {
        require(address(factory_).code.length != 0 && address(factory_).codehash == expectedCodeHash, "wrong factory");
        factory = factory_;
        factoryCodeHash = expectedCodeHash;
    }

    function verify(address keyBlob, bytes calldata message, bytes calldata signature)
        external view override returns (bool)
    {
        if (signature.length != 4627 || keyBlob.code.length != keyCodeLength ||
            address(factory).codehash != factoryCodeHash) return false;
        bytes memory publicKey = new bytes(2592);
        assembly ("memory-safe") {
            extcodecopy(keyBlob, add(publicKey, 0x20), 1, 2592)
        }
        return factory.verify(ML_DSA_87, keccak256(publicKey), message, signature);
    }
}
