// SPDX-License-Identifier: UNLICENSED
pragma solidity 0.8.30;

import {IPQVerifierProfile, PQFramework} from "./PQFramework.sol";

/// A local research vault. The pinned PQ key alone controls withdrawals.
contract PQDeepVault is PQFramework {
    error InvalidDeposit();
    error InvalidWithdrawal();
    error InsufficientFunds();
    error TransferFailed();
    error WithdrawalInProgress();

    bytes32 public constant WITHDRAW = keccak256("PQDeepVault.withdraw.v1");
    address public immutable depositor;
    bool public funded;
    uint256 public remaining;
    bool private paying;

    event Deposited(address indexed depositor, uint256 amount);
    event Withdrawn(uint256 indexed authorizationNonce, address indexed recipient, uint256 amount, uint256 remaining);

    constructor(
        IPQVerifierProfile backend, bytes32 profile, bytes32 backendHash,
        address key, bytes32 keyHash, bytes32 salt, address from
    ) PQFramework(backend, profile, backendHash, key, keyHash, salt) {
        if (from == address(0) || from == address(this)) revert InvalidDeposit();
        depositor = from;
    }

    function deposit() external payable {
        if (msg.sender != depositor || funded || msg.value == 0) revert InvalidDeposit();
        funded = true;
        remaining = msg.value;
        emit Deposited(msg.sender, msg.value);
    }

    function withdrawalAction(address recipient, uint256 amount) public pure returns (bytes memory) {
        return abi.encode(WITHDRAW, recipient, amount);
    }

    function _prepareAction(bytes calldata action) internal view override returns (bytes memory) {
        if (paying) revert WithdrawalInProgress();
        if (action.length != 96) revert InvalidWithdrawal();
        (bytes32 tag, address recipient, uint256 amount) = abi.decode(action, (bytes32, address, uint256));
        if (tag != WITHDRAW || recipient == address(0) || recipient == address(this) || amount == 0) {
            revert InvalidWithdrawal();
        }
        if (amount > remaining) revert InsufficientFunds();
        return abi.encode(recipient, amount);
    }

    function _applyAction(bytes calldata, bytes memory transition) internal override {
        (address recipient, uint256 amount) = abi.decode(transition, (address, uint256));
        remaining -= amount;
        paying = true;
        (bool success,) = payable(recipient).call{value: amount}("");
        if (!success) revert TransferFailed();
        paying = false;
        emit Withdrawn(nonce - 1, recipient, amount, remaining);
    }
}
