// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

interface IPQVerifierProfile {
    function profileId() external view returns (bytes32);
    function keyCodeLength() external view returns (uint256);
    function verify(address keyBlob, bytes calldata message, bytes calldata signature)
        external view returns (bool);
}

/// A local research kernel; a deployment selects one reviewed, non-upgradeable verifier.
abstract contract PQFramework {
    error LocalChainOnly();
    error InvalidConfiguration();
    error InvalidNonce();
    error Expired();
    error InvalidSignature();

    bytes32 public constant DOMAIN = keccak256("PQFramework.instruction.v1");
    IPQVerifierProfile public immutable verifier;
    bytes32 public immutable profileId;
    bytes32 public immutable verifierCodeHash;
    address public immutable keyBlob;
    bytes32 public immutable keyCodeHash;
    bytes32 public immutable instanceSalt;
    uint256 public nonce;

    constructor(
        IPQVerifierProfile backend, bytes32 expectedProfile, bytes32 expectedVerifierCodeHash,
        address key, bytes32 expectedKeyCodeHash, bytes32 salt
    ) {
        if (block.chainid != 31337) revert LocalChainOnly();
        if (
            address(backend).code.length == 0 || address(backend).codehash != expectedVerifierCodeHash ||
            expectedProfile == bytes32(0) || backend.profileId() != expectedProfile ||
            key.code.length == 0 || key.code.length != backend.keyCodeLength() ||
            key.codehash != expectedKeyCodeHash || salt == bytes32(0)
        ) revert InvalidConfiguration();
        verifier = backend;
        profileId = expectedProfile;
        verifierCodeHash = expectedVerifierCodeHash;
        keyBlob = key;
        keyCodeHash = expectedKeyCodeHash;
        instanceSalt = salt;
    }

    function signingMessage(uint256 expectedNonce, uint256 deadline, bytes calldata action)
        public view returns (bytes memory)
    {
        return abi.encode(
            DOMAIN, block.chainid, address(this), profileId, instanceSalt, expectedNonce, deadline, action
        );
    }

    modifier currentAuthorization(uint256 expectedNonce, uint256 deadline) {
        if (expectedNonce != nonce) revert InvalidNonce();
        if (block.timestamp > deadline) revert Expired();
        _;
    }

    function execute(uint256 expectedNonce, uint256 deadline, bytes calldata action, bytes calldata signature)
        external currentAuthorization(expectedNonce, deadline)
    {
        bytes memory transition = _prepareAction(action);
        _consumeAuthorization(expectedNonce, deadline, action, signature);
        _applyAction(action, transition);
    }

    // Called by entry points with currentAuthorization, before any external payment.
    function _consumeAuthorization(
        uint256 expectedNonce, uint256 deadline, bytes calldata action, bytes calldata signature
    ) internal {
        if (
            address(verifier).codehash != verifierCodeHash || keyBlob.codehash != keyCodeHash ||
            !verifier.verify(keyBlob, signingMessage(expectedNonce, deadline, action), signature)
        ) revert InvalidSignature();
        nonce = expectedNonce + 1;
    }

    function _prepareAction(bytes calldata action) internal view virtual returns (bytes memory);
    function _applyAction(bytes calldata action, bytes memory transition) internal virtual;
}

contract CounterService is PQFramework {
    error InvalidInstruction();
    event Applied(uint256 indexed nonce, uint256 instructionCount, uint256 value);

    uint256 public value;

    constructor(
        IPQVerifierProfile backend, bytes32 profile, bytes32 backendHash,
        address key, bytes32 keyHash, bytes32 salt
    ) PQFramework(backend, profile, backendHash, key, keyHash, salt) {}

    // Concatenated ABI words (opcode, operand). One nonce and one signature per atomic batch.
    function _prepareAction(bytes calldata action) internal view override returns (bytes memory) {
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
        return abi.encode(result);
    }

    function _applyAction(bytes calldata action, bytes memory transition) internal override {
        value = abi.decode(transition, (uint256));
        emit Applied(nonce - 1, action.length / 64, value);
    }
}
