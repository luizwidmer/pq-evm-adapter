// SPDX-License-Identifier: UNLICENSED
pragma solidity 0.8.30;

interface IMLDSA44 {
    function verify(address keyBlob, bytes calldata message, bytes calldata signature)
        external view returns (bool);
}

/// Research prototype: executes a deliberately small instruction set in the EVM.
contract PQAdapter {
    error LocalChainOnly();
    error InvalidConfiguration();
    error InvalidNonce();
    error Expired();
    error InvalidInstruction();
    error InvalidSignature();

    // Include chain, contract and a unique instance salt; never accept an unsigned opcode.
    bytes32 public constant DOMAIN = keccak256("PQAdapter.MLDSA44.v1");
    uint8 public constant ADD = 1;
    uint8 public constant SUB = 2;
    uint256 public constant MAX_OPERAND = 1_000_000;
    IMLDSA44 public immutable verifier;
    address public immutable keyBlob;
    bytes32 public immutable instanceSalt;
    bytes32 public immutable keyCodeHash;
    bytes32 public immutable verifierCodeHash;
    uint256 public nonce;
    uint256 public value;

    event Applied(uint256 indexed nonce, uint8 opcode, uint256 operand, uint256 value);

    constructor(IMLDSA44 verifier_, address keyBlob_, bytes32 keyCodeHash_, bytes32 instanceSalt_) {
        if (block.chainid != 31337) revert LocalChainOnly();
        if (
            address(verifier_).code.length == 0 || keyBlob_.code.length != 20_545 ||
            keyBlob_.codehash != keyCodeHash_ || instanceSalt_ == bytes32(0)
        ) revert InvalidConfiguration();
        verifier = verifier_;
        keyBlob = keyBlob_;
        keyCodeHash = keyCodeHash_;
        verifierCodeHash = address(verifier_).codehash;
        instanceSalt = instanceSalt_;
    }

    function signingMessage(uint256 expectedNonce, uint256 deadline, uint8 opcode, uint256 operand)
        public view returns (bytes memory)
    {
        return abi.encode(
            DOMAIN, block.chainid, address(this), instanceSalt, expectedNonce, deadline, opcode, operand
        );
    }

    // Any caller may relay a signed instruction; msg.sender does not authorize it.
    function execute(uint256 expectedNonce, uint256 deadline, uint8 opcode, uint256 operand, bytes calldata signature)
        external returns (uint256 result)
    {
        if (expectedNonce != nonce) revert InvalidNonce();
        if (block.timestamp > deadline) revert Expired();
        if (operand == 0 || operand > MAX_OPERAND) revert InvalidInstruction();
        if (opcode == ADD) {
            if (operand > type(uint256).max - value) revert InvalidInstruction();
            result = value + operand;
        } else if (opcode == SUB && operand <= value) {
            result = value - operand;
        } else {
            revert InvalidInstruction();
        }
        if (
            signature.length != 2420 || address(verifier).codehash != verifierCodeHash ||
            keyBlob.codehash != keyCodeHash ||
            !verifier.verify(keyBlob, signingMessage(expectedNonce, deadline, opcode, operand), signature)
        ) revert InvalidSignature();
        nonce = expectedNonce + 1;
        value = result;
        emit Applied(expectedNonce, opcode, operand, result);
    }
}
