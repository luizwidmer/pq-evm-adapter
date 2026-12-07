// SPDX-License-Identifier: UNLICENSED
pragma solidity 0.8.30;

import {IPQVerifierProfile, PQFramework} from "./PQFramework.sol";

/// Disposable one-payment demo. Never deploy with real funds.
contract PQEscrow is PQFramework {
    enum State { Empty, Funded, Claimed, Refunded }

    error InvalidTerms();
    error WrongCaller();
    error WrongAmount();
    error WrongState();
    error OutsideWindow();
    error WrongAction();
    error TransferFailed();

    event Deposited(address indexed depositor, uint256 amount);
    event Claimed(address indexed recipient, uint256 amount);
    event Refunded(address indexed depositor, uint256 amount);

    bytes32 public constant CLAIM = keccak256("PQEscrow.claim.v1");
    address payable public immutable depositor;
    address payable public immutable recipient;
    uint256 public immutable amount;
    uint64 public immutable refundAt;
    State public state;

    constructor(
        IPQVerifierProfile backend, bytes32 profile, bytes32 backendHash,
        address key, bytes32 keyHash, bytes32 salt,
        address payable from, address payable to, uint256 value, uint64 cutoff
    ) PQFramework(backend, profile, backendHash, key, keyHash, salt) {
        if (from == address(0) || to == address(0) || from == to ||
            from == address(this) || to == address(this) ||
            value == 0 || cutoff <= block.timestamp) revert InvalidTerms();
        depositor = from;
        recipient = to;
        amount = value;
        refundAt = cutoff;
    }

    function deposit() external payable {
        if (msg.sender != depositor) revert WrongCaller();
        if (state != State.Empty) revert WrongState();
        if (block.timestamp >= refundAt) revert OutsideWindow();
        if (msg.value != amount) revert WrongAmount();
        state = State.Funded;
        emit Deposited(depositor, amount);
    }

    function claimAction() public view returns (bytes memory) {
        return abi.encode(CLAIM, depositor, recipient, amount, refundAt);
    }

    function refund() external {
        if (msg.sender != depositor) revert WrongCaller();
        if (state != State.Funded) revert WrongState();
        if (block.timestamp < refundAt) revert OutsideWindow();
        state = State.Refunded;
        _pay(depositor);
        emit Refunded(depositor, amount);
    }

    function _prepareAction(bytes calldata action) internal view override returns (bytes memory) {
        if (msg.sender != recipient) revert WrongCaller();
        if (state != State.Funded) revert WrongState();
        if (block.timestamp >= refundAt) revert OutsideWindow();
        if (keccak256(action) != keccak256(claimAction())) revert WrongAction();
        return "";
    }

    function _applyAction(bytes calldata, bytes memory) internal override {
        state = State.Claimed;
        _pay(recipient);
        emit Claimed(recipient, amount);
    }

    function _pay(address payable to) private {
        // Pay the immutable amount, not the balance: force-sent funds do not change the terms.
        (bool success,) = to.call{value: amount}("");
        if (!success) revert TransferFailed();
    }
}
