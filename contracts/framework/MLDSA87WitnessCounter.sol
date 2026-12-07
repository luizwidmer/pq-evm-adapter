// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {MLDSA} from "../../vendor/skale/src/MLDSA.sol";
import {ML_DSA_87} from "../../vendor/skale/src/IMLDSAVerifier.sol";

/// Research-only witness profile. The account, not the verifier, binds the key.
contract MLDSA87WitnessProfile {
    bytes32 public constant profileId = keccak256("ML-DSA-87/SKALE/raw/witness/v1");

    function verify(bytes calldata key, bytes calldata message, bytes calldata signature)
        external view returns (bool)
    {
        return key.length == 2592 && signature.length == 4627 &&
            MLDSA.verify(ML_DSA_87, key, message, signature);
    }
}

/// Opt-in counter benchmark. The existing blob-backed framework is unchanged.
contract MLDSA87WitnessCounter {
    error LocalChainOnly();
    error InvalidConfiguration();
    error InvalidNonce();
    error Expired();
    error InvalidSignature();
    error InvalidInstruction();

    event Applied(uint256 indexed nonce, uint256 instructionCount, uint256 value);

    bytes32 public constant DOMAIN = keccak256("PQFramework.instruction.v1");
    MLDSA87WitnessProfile public immutable verifier;
    bytes32 public immutable verifierCodeHash;
    bytes32 public immutable profileId;
    bytes32 public immutable publicKeyHash;
    bytes32 public immutable instanceSalt;
    uint256 public nonce;
    uint256 public value;

    constructor(MLDSA87WitnessProfile backend, bytes32 backendHash, bytes32 keyHash, bytes32 salt) {
        if (block.chainid != 31337) revert LocalChainOnly();
        bytes32 expectedProfile = keccak256("ML-DSA-87/SKALE/raw/witness/v1");
        if (
            address(backend).code.length == 0 || address(backend).codehash != backendHash ||
            backend.profileId() != expectedProfile || keyHash == bytes32(0) || salt == bytes32(0)
        ) revert InvalidConfiguration();
        verifier = backend;
        verifierCodeHash = backendHash;
        profileId = expectedProfile;
        publicKeyHash = keyHash;
        instanceSalt = salt;
    }

    function signingMessage(uint256 expectedNonce, uint256 deadline, bytes calldata action)
        public view returns (bytes memory)
    {
        return abi.encode(
            DOMAIN, block.chainid, address(this), profileId, instanceSalt, expectedNonce, deadline, action
        );
    }

    function execute(
        uint256 expectedNonce, uint256 deadline, bytes calldata action, bytes calldata signature, bytes calldata key
    ) external {
        if (expectedNonce != nonce) revert InvalidNonce();
        if (block.timestamp > deadline) revert Expired();
        if (action.length == 0 || action.length % 64 != 0) revert InvalidInstruction();
        uint256 result = value;
        for (uint256 i; i < action.length; i += 64) {
            (uint256 opcode, uint256 operand) = abi.decode(action[i:i + 64], (uint256, uint256));
            if (operand == 0) revert InvalidInstruction();
            if (opcode == 1 && operand <= type(uint256).max - result) {
                result += operand;
            } else if (opcode == 2 && operand <= result) {
                result -= operand;
            } else {
                revert InvalidInstruction();
            }
        }
        if (
            address(verifier).codehash != verifierCodeHash || key.length != 2592 ||
            keccak256(key) != publicKeyHash ||
            !verifier.verify(key, signingMessage(expectedNonce, deadline, action), signature)
        ) revert InvalidSignature();
        nonce = expectedNonce + 1;
        value = result;
        emit Applied(expectedNonce, action.length / 64, result);
    }
}
