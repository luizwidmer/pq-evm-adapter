// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

interface IInline44 {
    function profileId() external view returns (bytes32);
    function verifyInline(bytes calldata key, bytes calldata message, bytes calldata signature)
        external view returns (bool);
}

interface IWindowLedger {
    function adapter() external view returns (address);
    function UNIT() external view returns (uint64);
    function fund(bytes32, bytes calldata, uint64, uint64, uint64, bytes32, bytes calldata, bytes calldata) external payable;
    function approve(bytes32, bytes calldata, bytes32, bytes32, bytes32, address, bytes32, bytes calldata) external;
}

/// Local, shared ML-DSA-44 gateway. Never pools customer balances. Every
/// payment forwards exactly msg.value. The ledger checks an independent
/// one-use ML-DSA-87 authorization covering the *same* 44 key and action.
abstract contract UniversalBridgeCore44 {
    bytes32 public constant DOMAIN = keccak256("pql/universal-bridge/mldsa44/v1");
    address public immutable ledger;
    bytes32 public immutable ledgerHash;
    IInline44 public immutable profile;
    bytes32 public immutable profileHash;
    bytes32 public immutable instance;
    uint64 public immutable unit;

    error InvalidConfiguration();
    error InvalidAction();
    error InvalidSignature();
    error Expired();

    constructor(IWindowLedger target, bytes32 targetHash, IInline44 backend, bytes32 backendHash, bytes32 salt) {
        if (block.chainid != 31337 || address(target).codehash != targetHash ||
            address(backend).codehash != backendHash ||
            backend.profileId() != keccak256("ML-DSA-44/Fireblocks/parallel-inline/v1") ||
            target.adapter() != address(this) || salt == bytes32(0)) revert InvalidConfiguration();
        ledger = address(target);
        ledgerHash = targetHash;
        profile = backend;
        profileHash = backendHash;
        instance = salt;
        unit = target.UNIT();
    }

    function signingMessage(uint256 deadline, bytes32 keyHash, bytes calldata action)
        public view returns (bytes memory)
    {
        return _message(deadline, keyHash, keccak256(action));
    }

    function _message(uint256 deadline, bytes32 keyHash, bytes32 actionHash)
        internal view returns (bytes memory)
    {
        return abi.encode(DOMAIN, block.chainid, address(this), instance, ledger, unit, deadline, keyHash, actionHash);
    }

    function _checkRoute(uint256 deadline) internal view {
        if (block.timestamp > deadline) revert Expired();
        if (ledger.codehash != ledgerHash || address(profile).codehash != profileHash) revert InvalidConfiguration();
    }

    function _forward(uint256 deadline, bytes calldata key, bytes calldata action, bytes calldata signature)
        internal
    {
        _checkRoute(deadline);
        if (action.length < 36) revert InvalidAction();
        bytes32 keyHash = keccak256(key);
        if (bytes32(action[4:36]) != keyHash) revert InvalidAction();
        if (!profile.verifyInline(key, signingMessage(deadline, keyHash, action), signature)) revert InvalidSignature();
        // The ledger enforces one-use funding keys, permits and nullifiers.
        (bool ok, bytes memory reason) = ledger.call{value: msg.value}(action);
        if (!ok) assembly ("memory-safe") { revert(add(reason, 32), mload(reason)) }
    }
}

contract UniversalBridge44 is UniversalBridgeCore44 {
    constructor(IWindowLedger target, bytes32 pin, IInline44 backend, bytes32 backendHash, bytes32 salt)
        UniversalBridgeCore44(target, pin, backend, backendHash, salt) {}

    function route(uint256 deadline, bytes calldata key, bytes calldata action, bytes calldata signature)
        external payable
    {
        bytes4 kind = bytes4(action);
        if (kind == IWindowLedger.fund.selector) {
            if (msg.value != unit) revert InvalidAction();
        } else if (kind != IWindowLedger.approve.selector || msg.value != 0) revert InvalidAction();
        _forward(deadline, key, action, signature);
    }
}

interface IBatchLedger {
    function fundNote(bytes32, address, bytes32, bytes32, bytes32, bytes calldata) external payable;
    function stage(bytes32, bytes32, bytes32, bytes32, bytes32, address, bytes32) external;
}

interface ILadderLedger {
    function fundNote(bytes32, address, bytes32, bytes32, bytes32, uint64, bytes calldata) external payable;
    function stage(bytes32, bytes32, bytes32, bytes32, bytes32, address, bytes32, uint64) external;
}

interface ITreasuryNotes {
    function prepareTreasuryNote(bytes32, bytes32, bytes32, bytes calldata) external;
}

interface ISharedFunding is ILadderLedger {
    function authorizeFunding(address payer, bytes calldata key, bytes32[3] calldata keys,
        bytes32 tag, bytes32[] calldata requests, bytes calldata signature) external;
}

/// Only fixed-size deposits and zero-value treasury preparations cross the gateway. Private sends and direct
/// withdrawals both use the ledger's pinned ML-DSA-44 spend verifier.
contract SharedBridge44 is UniversalBridgeCore44 {
    bytes32 private constant DEPOSIT_LIST = keccak256("pql/shared/deposit-list/mldsa44/v1");
    bytes32 private constant BATCH_GRANT = keccak256("pql/shared/fund-batch/v1");
    bytes32 private constant SPEND_CLAIM = keccak256("pql/osaka/multi/mldsa44/v5");
    bytes32 private constant WITHDRAW = keccak256("pql/shared/withdraw/v1");

    struct FundingApproval {
        bytes key;
        bytes32[3] keys;
        bytes32 tag;
        bytes signature;
    }
    struct DepositNote {
        uint64 units;
        bytes32 commitment;
        bytes delivery;
    }

    constructor(IWindowLedger target, bytes32 pin, IInline44 backend, bytes32 backendHash, bytes32 salt)
        UniversalBridgeCore44(target, pin, backend, backendHash, salt) {
        if (unit != 0.1 ether) revert InvalidConfiguration();
    }

    /// The payer, ordered requests and exact total are covered by the 44
    /// signature. The ledger independently verifies the 87 grant before
    /// issuing any credits. A failure rolls back the entire list.
    function depositBatch(uint256 deadline, bytes calldata key, bytes calldata signature,
        FundingApproval calldata approval, DepositNote[] calldata notes) external payable
    {
        _checkRoute(deadline);
        if (notes.length == 0 || notes.length > 10) revert InvalidAction();
        bytes32 authority = keccak256(key);
        bytes32[] memory requests = new bytes32[](notes.length);
        uint256 total;
        for (uint256 i; i < notes.length; ++i) {
            DepositNote calldata n = notes[i];
            if (n.delivery.length != 1636 || n.commitment == 0 ||
                (n.units != 1 && n.units != 10 && n.units != 100 && n.units != 1000)) revert InvalidAction();
            total += uint256(n.units) * unit;
            requests[i] = keccak256(abi.encode(authority, n.units, n.commitment, keccak256(n.delivery)));
        }
        if (total != msg.value) revert InvalidAction();
        bytes32 account = keccak256(abi.encode(approval.keys[2], approval.keys[0], approval.keys[1]));
        bytes32 grant = keccak256(abi.encode(BATCH_GRANT, block.chainid, ledger, SPEND_CLAIM, WITHDRAW,
            address(this), msg.sender, account, approval.keys, approval.tag, requests));
        bytes32 action = keccak256(abi.encode(DEPOSIT_LIST, authority, grant, total));
        if (!profile.verifyInline(key, _message(deadline, authority, action), signature)) revert InvalidSignature();
        ISharedFunding target = ISharedFunding(ledger);
        target.authorizeFunding(msg.sender, approval.key, approval.keys, approval.tag, requests, approval.signature);
        for (uint256 i; i < notes.length; ++i) {
            DepositNote calldata n = notes[i];
            target.fundNote{value: uint256(n.units) * unit}(authority, msg.sender, grant, account,
                n.commitment, n.units, n.delivery);
        }
    }

    function route(uint256 deadline, bytes calldata key, bytes calldata action, bytes calldata signature)
        external payable
    {
        if (bytes4(action) == ITreasuryNotes.prepareTreasuryNote.selector) {
            if (msg.value != 0) revert InvalidAction();
            _forward(deadline, key, action, signature);
            return;
        }
        if (action.length < 196 || bytes4(action) != ILadderLedger.fundNote.selector ||
            address(bytes20(action[48:68])) != msg.sender) revert InvalidAction();
        uint256 units = uint256(bytes32(action[164:196]));
        if ((units != 1 && units != 10 && units != 100 && units != 1000) ||
            msg.value != units * unit) revert InvalidAction();
        _forward(deadline, key, action, signature);
    }
}

contract BatchBridge44 is UniversalBridgeCore44 {
    struct SignedAction {
        uint256 deadline;
        bytes key;
        bytes action;
        bytes signature;
    }

    constructor(IWindowLedger target, bytes32 pin, IInline44 backend, bytes32 backendHash, bytes32 salt)
        UniversalBridgeCore44(target, pin, backend, backendHash, salt) {}

    function route(uint256 deadline, bytes calldata key, bytes calldata action, bytes calldata signature)
        external payable
    {
        if (action.length < 68 || address(bytes20(action[48:68])) != msg.sender) revert InvalidAction();
        if (unit == 0.1 ether) {
            // Signed argument 6 is the number of 0.1 ETH units. Widen
            // before multiplying so the 100 ETH tier fits exactly.
            if (action.length < 196 || bytes4(action) != ILadderLedger.fundNote.selector) revert InvalidAction();
            uint256 units = uint256(bytes32(action[164:196]));
            if ((units != 1 && units != 10 && units != 100 && units != 1000) ||
                msg.value != units * unit) revert InvalidAction();
        } else if (msg.value != unit || bytes4(action) != IBatchLedger.fundNote.selector) revert InvalidAction();
        _forward(deadline, key, action, signature);
    }

    function stageBatch(SignedAction[] calldata entries) external {
        if (entries.length == 0 || entries.length > 4) revert InvalidAction();
        for (uint256 i; i < entries.length; ++i) {
            SignedAction calldata a = entries[i];
            if (bytes4(a.action) != (unit == 0.1 ether ? ILadderLedger.stage.selector : IBatchLedger.stage.selector))
                revert InvalidAction();
            _forward(a.deadline, a.key, a.action, a.signature);
        }
    }
}
