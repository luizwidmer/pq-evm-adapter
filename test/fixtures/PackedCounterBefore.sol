// SPDX-License-Identifier: UNLICENSED
pragma solidity 0.8.30;

import {IPQVerifierProfile, PQFramework} from "../../contracts/framework/PQFramework.sol";

/// An opt-in service wire format: opcode, byte count, minimal big-endian nonzero uint256.
contract PackedCounterBefore is PQFramework {
    error InvalidInstruction();
    event Applied(uint256 indexed nonce, uint256 instructionCount, uint256 value);
    uint256 public value;

    constructor(
        IPQVerifierProfile backend, bytes32 profile, bytes32 backendHash,
        address key, bytes32 keyHash, bytes32 salt
    ) PQFramework(backend, profile, backendHash, key, keyHash, salt) {}

    function _prepareAction(bytes calldata action) internal view override returns (bytes memory) {
        if (action.length == 0) revert InvalidInstruction();
        uint256 result = value;
        uint256 count;
        for (uint256 i; i < action.length; ++count) {
            if (action.length - i < 3) revert InvalidInstruction();
            uint256 op = uint8(action[i]);
            uint256 size = uint8(action[i + 1]);
            i += 2;
            if (size == 0 || size > 32 || action.length - i < size || action[i] == 0)
                revert InvalidInstruction();
            uint256 operand;
            assembly ("memory-safe") {
                operand := shr(mul(sub(32, size), 8), calldataload(add(action.offset, i)))
            }
            if (op == 1 && operand <= type(uint256).max - result) result += operand;
            else if (op == 2 && operand <= result) result -= operand;
            else revert InvalidInstruction();
            i += size;
        }
        return abi.encode(result, count);
    }

    function preview(bytes calldata action) external view returns (bytes memory) {
        return _prepareAction(action);
    }

    function _applyAction(bytes calldata, bytes memory transition) internal override {
        uint256 count;
        (value, count) = abi.decode(transition, (uint256, uint256));
        emit Applied(nonce - 1, count, value);
    }
}
