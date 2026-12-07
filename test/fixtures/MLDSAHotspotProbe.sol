// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;
import {MLDSA} from "../../vendor/skale/src/MLDSA.sol";
import {MLDSAKeys} from "../../vendor/skale/src/MLDSAKeyFactory.sol";
import {ML_DSA_87} from "../../vendor/skale/src/IMLDSAVerifier.sol";

/// Local benchmark entry points, never a service authorization interface.
contract MLDSAHotspotProbe {
    function raw(bytes memory key, bytes memory message, bytes memory signature) external view returns (bool) {
        return MLDSA.verify(ML_DSA_87, key, message, signature);
    }

    function registered(address factory, bytes32 keyHash, bytes memory message, bytes memory signature)
        external view returns (bool)
    {
        return MLDSA.verifyPrecomputed(ML_DSA_87, MLDSAKeys.load(factory, ML_DSA_87, keyHash), message, signature);
    }

    function shake(bytes memory data) external pure returns (bytes32, bytes32) {
        uint256 ptr;
        assembly ("memory-safe") { ptr := add(data, 32) }
        return MLDSA.shake256To64(MLDSA.newKeccakWorkspace(), ptr, data.length);
    }
}
