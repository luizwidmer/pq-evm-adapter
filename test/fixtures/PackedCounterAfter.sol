// SPDX-License-Identifier: UNLICENSED
pragma solidity 0.8.30;

import {IPQVerifierProfile} from "../../contracts/framework/PQFramework.sol";
import {PackedCounterService} from "../../contracts/framework/PackedCounterService.sol";

/// Test-only wrapper for measuring the production decoder without signature verification.
contract PackedCounterAfter is PackedCounterService {
    constructor(IPQVerifierProfile v, bytes32 p, bytes32 h, address k, bytes32 kh, bytes32 s)
        PackedCounterService(v, p, h, k, kh, s) {}

    function preview(bytes calldata input) external view returns (bytes memory) {
        return _prepareAction(input);
    }
}
