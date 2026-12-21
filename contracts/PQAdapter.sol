// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {IPQVerifierProfile} from "./framework/PQFramework.sol";

bytes32 constant MLDSA44_ROWS_ID = keccak256("ML-DSA-44/Fireblocks/rows-23/v1");
bytes32 constant MLDSA44_PARALLEL_ID = keccak256("ML-DSA-44/Fireblocks/parallel/v1");
uint256 constant MLDSA44_ROWS_BYTES = 14_785;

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
    bytes32 public immutable DOMAIN;
    uint256 private immutable authorizationBytes;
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
            address(verifier_).code.length == 0 ||
            keyBlob_.codehash != keyCodeHash_ || instanceSalt_ == bytes32(0)
        ) revert InvalidConfiguration();
        // Choose once at deployment. The original expanded verifier has
        // no profile interface and retains its original signing domain.
        if (keyBlob_.code.length == MLDSA44_ROWS_BYTES) {
            IPQVerifierProfile profile = IPQVerifierProfile(address(verifier_));
            if (profile.keyCodeLength() != MLDSA44_ROWS_BYTES) revert InvalidConfiguration();
            bytes32 id = profile.profileId();
            if (id == MLDSA44_PARALLEL_ID) {
                // The fixed 256-byte instruction uses the short checkpoint layout.
                authorizationBytes = 3084;
                DOMAIN = keccak256("PQAdapter.MLDSA44.parallel.v1");
            } else if (id == MLDSA44_ROWS_ID) {
                authorizationBytes = 2420;
                DOMAIN = keccak256("PQAdapter.MLDSA44.rows-23.v1");
            } else {
                revert InvalidConfiguration();
            }
        } else if (keyBlob_.code.length == 20_545) {
            // Reject a packed profile paired with an old key even before
            // the first call. The legacy bare verifier has no size getter.
            (bool ok, bytes memory size) = address(verifier_).staticcall(
                abi.encodeCall(IPQVerifierProfile.keyCodeLength, ())
            );
            if (ok && abi.decode(size, (uint256)) != 20_545) revert InvalidConfiguration();
            DOMAIN = keccak256("PQAdapter.MLDSA44.v1");
            authorizationBytes = 2420;
        } else {
            revert InvalidConfiguration();
        }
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
            signature.length != authorizationBytes || address(verifier).codehash != verifierCodeHash ||
            keyBlob.codehash != keyCodeHash ||
            !verifier.verify(keyBlob, signingMessage(expectedNonce, deadline, opcode, operand), signature)
        ) revert InvalidSignature();
        nonce = expectedNonce + 1;
        value = result;
        emit Applied(expectedNonce, opcode, operand, result);
    }
}
