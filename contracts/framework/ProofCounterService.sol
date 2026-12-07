// SPDX-License-Identifier: UNLICENSED
pragma solidity 0.8.30;

import {IPQVerifierProfile, PQFramework} from "./PQFramework.sol";

interface ICounterTransitionVerifier {
    function verifyTransition(bytes32 priorRoot, bytes32 nextRoot, uint8 index, uint64 value, bytes calldata witness)
        external view returns (bool);
}

/// Public witness for the statement: increment exactly one leaf in a depth-8 counter tree.
contract MerkleCounterVerifier is ICounterTransitionVerifier {
    function verifyTransition(bytes32 priorRoot, bytes32 nextRoot, uint8 index, uint64 value, bytes calldata witness)
        external pure override returns (bool)
    {
        if (witness.length != 256 || value == type(uint64).max) return false;
        bytes32 beforeHash = keccak256(abi.encodePacked(bytes1(0x00), value));
        bytes32 afterHash = keccak256(abi.encodePacked(bytes1(0x00), value + 1));
        for (uint256 i; i < 8; ++i) {
            bytes32 sibling = bytes32(witness[i * 32:(i + 1) * 32]);
            if ((index & 1) == 0) {
                beforeHash = node(beforeHash, sibling);
                afterHash = node(afterHash, sibling);
            } else {
                beforeHash = node(sibling, beforeHash);
                afterHash = node(sibling, afterHash);
            }
            index >>= 1;
        }
        return priorRoot == beforeHash && nextRoot == afterHash;
    }

    function node(bytes32 left, bytes32 right) private pure returns (bytes32) {
        return keccak256(abi.encodePacked(bytes1(0x01), left, right));
    }
}

/// Separates authorization to request a transition from proof that it follows the state rules.
contract ProofCounterService is PQFramework {
    error InvalidTransition();

    ICounterTransitionVerifier public immutable transitionVerifier;
    bytes32 public immutable transitionVerifierCodeHash;
    bytes32 public stateRoot;
    event RootUpdated(uint256 indexed nonce, bytes32 indexed oldRoot, bytes32 indexed newRoot);

    constructor(
        IPQVerifierProfile signer, bytes32 profile, bytes32 signerHash, address key, bytes32 keyHash, bytes32 salt,
        ICounterTransitionVerifier proofBackend, bytes32 proofHash, bytes32 genesis
    ) PQFramework(signer, profile, signerHash, key, keyHash, salt) {
        if (address(proofBackend).code.length == 0 || address(proofBackend).codehash != proofHash || genesis == 0)
            revert InvalidConfiguration();
        transitionVerifier = proofBackend;
        transitionVerifierCodeHash = proofHash;
        stateRoot = genesis;
    }

    function _prepareAction(bytes calldata action) internal view override returns (bytes memory) {
        (bytes32 oldRoot, bytes32 newRoot, uint8 index, uint64 value, bytes memory witness) =
            abi.decode(action, (bytes32, bytes32, uint8, uint64, bytes));
        if (oldRoot != stateRoot || newRoot == oldRoot ||
            address(transitionVerifier).codehash != transitionVerifierCodeHash ||
            !transitionVerifier.verifyTransition(oldRoot, newRoot, index, value, witness)) revert InvalidTransition();
        return abi.encode(newRoot);
    }

    function _applyAction(bytes calldata, bytes memory transition) internal override {
        bytes32 oldRoot = stateRoot;
        stateRoot = abi.decode(transition, (bytes32));
        emit RootUpdated(nonce - 1, oldRoot, stateRoot);
    }
}
