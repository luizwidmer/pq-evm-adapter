// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {IPQVerifierProfile, PQFramework} from "../contracts/framework/PQFramework.sol";
import {MLDSA44_PARALLEL_ID} from "../contracts/PQAdapter.sol";

/// Local, public test account. The EVM's native ETH balance is the ledger.
/// The same signed payment can fund another account or pay out to a wallet.
contract Account44 is PQFramework {
    error InvalidPayment();
    error InsufficientFunds();
    error PaymentFailed();

    event Received(address indexed sender, uint256 amount);
    event Paid(uint256 indexed authorizationNonce, address indexed recipient, uint256 amount);

    constructor(IPQVerifierProfile profile, bytes32 profileHash, address key, bytes32 keyHash, bytes32 salt)
        PQFramework(profile, MLDSA44_PARALLEL_ID, profileHash, key, keyHash, salt) {}

    receive() external payable {
        emit Received(msg.sender, msg.value);
    }

    function _prepareAction(bytes calldata action) internal view override returns (bytes memory) {
        address recipient;
        uint256 amount;
        if (action.length == 32) {
            // One signed word: a 20-byte recipient followed by 12 bytes of wei.
            uint256 word = uint256(bytes32(action));
            recipient = address(uint160(word >> 96));
            amount = uint96(word);
        } else if (action.length == 64) {
            (recipient, amount) = abi.decode(action, (address, uint256));
        } else {
            revert InvalidPayment();
        }
        if (recipient == address(0) || recipient == address(this) || amount == 0) revert InvalidPayment();
        if (amount > address(this).balance) revert InsufficientFunds();
        return abi.encode(recipient, amount);
    }

    function _applyAction(bytes calldata, bytes memory transition) internal override {
        (address recipient, uint256 amount) = abi.decode(transition, (address, uint256));
        // PQFramework consumes the authorization before the external payment.
        emit Paid(nonce - 1, recipient, amount);
        (bool sent,) = payable(recipient).call{value: amount}("");
        if (!sent) revert PaymentFailed();
    }
}
