// SPDX-License-Identifier: UNLICENSED
pragma solidity 0.8.30;

import {IPQVerifierProfile, PQFramework} from "./PQFramework.sol";

/// Local prototype: authenticate a public KEM key commitment, never a shared secret.
contract KEMKeyDirectory is PQFramework {
    error InvalidKeyRecord();

    bytes32 public kemProfile;
    bytes32 public publicKeyHash;
    uint64 public validUntil;
    event KeyRecordUpdated(uint256 indexed version, bytes32 indexed kemProfile, bytes32 publicKeyHash, uint64 validUntil);

    constructor(
        IPQVerifierProfile backend, bytes32 profile, bytes32 backendHash,
        address key, bytes32 keyHash, bytes32 salt
    ) PQFramework(backend, profile, backendHash, key, keyHash, salt) {}

    /// The all-zero record revokes the current key. The framework nonce is also the directory version.
    function _prepareAction(bytes calldata action) internal view override returns (bytes memory) {
        if (action.length != 96) revert InvalidKeyRecord();
        (bytes32 suite, bytes32 commitment, uint64 until) = abi.decode(action, (bytes32, bytes32, uint64));
        bool revoke = suite == 0 && commitment == 0 && until == 0;
        if (!revoke && (suite == 0 || commitment == 0 || until <= block.timestamp)) revert InvalidKeyRecord();
        return action;
    }

    function _applyAction(bytes calldata, bytes memory transition) internal override {
        (kemProfile, publicKeyHash, validUntil) = abi.decode(transition, (bytes32, bytes32, uint64));
        emit KeyRecordUpdated(nonce, kemProfile, publicKeyHash, validUntil);
    }

    function activeKey() external view returns (uint256 version, bytes32 suite, bytes32 commitment, uint64 expiry) {
        if (validUntil <= block.timestamp) return (nonce, 0, 0, 0);
        return (nonce, kemProfile, publicKeyHash, validUntil);
    }
}
