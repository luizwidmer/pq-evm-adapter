// SPDX-License-Identifier: UNLICENSED
pragma solidity 0.8.30;

import {MLDSA} from "../vendor/skale/src/MLDSA.sol";
import {ML_DSA_87} from "../vendor/skale/src/IMLDSAVerifier.sol";

/// Research prototype: executes a deliberately small instruction set in the EVM.
contract PQAdapter87 {
    error LocalChainOnly();
    error InvalidConfiguration();
    error InvalidNonce();
    error Expired();
    error InvalidInstruction();
    error InvalidSignature();

    // Include chain, contract and a unique instance salt; never accept an unsigned opcode.
    bytes32 public constant DOMAIN = keccak256("PQAdapter.MLDSA87.v1");
    uint8 public constant ADD = 1;
    uint8 public constant SUB = 2;
    uint256 public constant MAX_OPERAND = 1_000_000;
    address public immutable keyBlob;
    bytes32 public immutable instanceSalt;
    bytes32 public immutable keyCodeHash;
    uint256 public nonce;
    uint256 public value;

    event Applied(uint256 indexed nonce, uint8 opcode, uint256 operand, uint256 value);

    constructor(address keyBlob_, bytes32 keyCodeHash_, bytes32 instanceSalt_) {
        if (block.chainid != 31337) revert LocalChainOnly();
        if (
            keyBlob_.code.length != 2593 ||
            keyBlob_.codehash != keyCodeHash_ || instanceSalt_ == bytes32(0)
        ) revert InvalidConfiguration();
        keyBlob = keyBlob_;
        keyCodeHash = keyCodeHash_;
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
        if (signature.length != 4627 || keyBlob.codehash != keyCodeHash) revert InvalidSignature();
        // Code contains a STOP prefix followed by the raw FIPS 204 public key.
        bytes memory publicKey = new bytes(2592);
        address blob = keyBlob;
        assembly ("memory-safe") {
            extcodecopy(blob, add(publicKey, 0x20), 1, 2592)
        }
        if (!MLDSA.verify(ML_DSA_87, publicKey, signingMessage(expectedNonce, deadline, opcode, operand), signature)) {
            revert InvalidSignature();
        }
        nonce = expectedNonce + 1;
        value = result;
        emit Applied(expectedNonce, opcode, operand, result);
    }
}
