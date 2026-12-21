// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {Account44} from "./Account44.sol";
import {IPQVerifierProfile} from "../contracts/framework/PQFramework.sol";

/// Native-ETH account with a single additional, typed ledger deposit action.
contract BridgeAccount44 is Account44 {
    bytes32 public constant FUND = keccak256("Account44.fundOsakaLedger.v1");
    bytes4 private constant DEPOSIT =
        bytes4(keccak256("depositETH(bytes,uint64,uint64,uint64,bytes32,bytes,bytes)"));
    bytes4 private constant FUND_PAIR = bytes4(keccak256("fundPairLeg(bytes32)"));
    address public immutable ledger;
    bytes32 public immutable ledgerCodeHash;

    constructor(IPQVerifierProfile profile, bytes32 profileHash, address key, bytes32 keyHash,
                bytes32 salt, address bridge, bytes32 bridgeHash)
        Account44(profile, profileHash, key, keyHash, salt)
    {
        if (bridge.code.length == 0 || bridge.codehash != bridgeHash) revert InvalidConfiguration();
        ledger = bridge;
        ledgerCodeHash = bridgeHash;
    }

    // 128 bytes is disjoint from the 32/64-byte ordinary payments. The ML-DSA-44
    // message binds the entire ledger call. For a pool it signs the common
    // pair digest, with the two ML-DSA-87 approvals checked on the ledger.
    function fundLedger(uint256 expectedNonce, uint256 deadline, bytes calldata action,
                        bytes calldata authorization, bytes calldata deposit)
        external currentAuthorization(expectedNonce, deadline)
    {
        if (action.length != 128 || deposit.length < 4) revert InvalidPayment();
        if (bytes4(deposit) != DEPOSIT && (bytes4(deposit) != FUND_PAIR || deposit.length != 36)) {
            revert InvalidPayment();
        }
        (bytes32 tag, address target, uint64 amount, bytes32 digest) =
            abi.decode(action, (bytes32, address, uint64, bytes32));
        if (tag != FUND || target != ledger || target.codehash != ledgerCodeHash ||
            digest != keccak256(deposit) || amount == 0) revert InvalidPayment();
        if (amount > address(this).balance) revert InsufficientFunds();
        _consumeAuthorization(expectedNonce, deadline, action, authorization);
        emit Paid(expectedNonce, target, amount);
        (bool sent,) = target.call{value: amount}(deposit);
        if (!sent) revert PaymentFailed();
    }
}
