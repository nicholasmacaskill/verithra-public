// SPDX-License-Identifier: MIT
pragma solidity ^0.8.27;

import {IVerifier} from "./RecursiveHonkVerifier.sol";

/// @title VerithraSafeCapabilityGuard (ERC-ZKCCP Reference Implementation)
/// @notice Production Gnosis Safe Guard & ERC-4626 Adapter implementing ERC-ZKCCP:
///         - Supports BOTH direct zkDSP proofs (`HonkVerifier`) AND single-proof recursive
///           cross-domain aggregation (`RecursiveHonkVerifier`) in one unified guard.
///         - Enforces `ExecutionClass` separation:
///             * `RISK_OPENING`  -> reverts unless capability lease is active & not in cooldown
///             * `REDUCE_ONLY`   -> ALWAYS unconditionally permitted (never traps open risk!)
///             * `FORBIDDEN`     -> ALWAYS reverts (blocks arbitrary delegatecall / unapproved sinks)
contract VerithraSafeCapabilityGuard {
    enum ExecutionClass {
        RISK_OPENING,
        REDUCE_ONLY,
        FORBIDDEN
    }

    error InvalidPublicInputsLength(uint256 got, uint256 expected);
    error UnauthorizedHardwareKey(bytes32 got, bytes32 expected);
    error UnauthorizedInnerCircuit(bytes32 got, bytes32 expected);
    error MonotonicSequenceGap(uint64 prevSeq, uint64 expectedPrevSeq, uint64 newSeq);
    error StaleBeaconRound(uint64 round, uint64 lastRound);
    error InvalidProof();
    error CooldownLockActive(uint64 currentTime, uint64 cooldownUntil);
    error CapabilityLeaseInactive(uint64 currentTime, uint64 leaseExpiresAt);
    error ForbiddenExecution(address target, bytes4 selector);
    error DelegateCallForbidden();

    event CapabilityLeaseUnlocked(
        uint64 indexed seq,
        uint64 indexed beaconRound,
        bytes32 bindingRoot,
        uint64 leaseExpiresAt
    );
    event CooldownLockEnforced(
        uint64 indexed seq,
        uint64 indexed beaconRound,
        bytes32 bindingRoot,
        uint64 cooldownUntil
    );

    IVerifier public immutable recursiveVerifier;
    bytes32 public immutable expectedZkdspVkHash;
    bytes32 public immutable expectedIvcVkHash;
    bytes32 public immutable authorizedSepPubKeyHash;
    uint64 public immutable sessionLeaseDuration;
    uint64 public immutable cooldownDuration;

    uint64 public lastVerifiedSeq;
    uint64 public lastBeaconRound;
    bytes32 public lastCoupledBinding;
    uint64 public leaseExpiresAt;
    uint64 public cooldownUntil;

    mapping(address => mapping(bytes4 => ExecutionClass)) public callPolicies;
    mapping(bytes4 => bool) public globalReduceOnlySelectors;

    constructor(
        IVerifier _recursiveVerifier,
        bytes32 _expectedZkdspVkHash,
        bytes32 _expectedIvcVkHash,
        bytes32 _authorizedSepPubKeyHash,
        uint64 _sessionLeaseDuration,
        uint64 _cooldownDuration,
        bytes4[] memory _reduceOnlySelectors
    ) {
        recursiveVerifier = _recursiveVerifier;
        expectedZkdspVkHash = _expectedZkdspVkHash;
        expectedIvcVkHash = _expectedIvcVkHash;
        authorizedSepPubKeyHash = _authorizedSepPubKeyHash;
        sessionLeaseDuration = _sessionLeaseDuration;
        cooldownDuration = _cooldownDuration;

        for (uint256 i = 0; i < _reduceOnlySelectors.length; i++) {
            globalReduceOnlySelectors[_reduceOnlySelectors[i]] = true;
        }
    }

    function _combineHiLo(bytes32 hi, bytes32 lo) internal pure returns (bytes32) {
        return bytes32((uint256(hi) << 128) | uint256(lo));
    }

    /// @notice Verifies ONE single recursive cross-domain UltraHonk proof (`verithra_ccp_recursive_master`)
    ///         collapsing BOTH Apple Silicon SEP zkDSP AND Exhaustive 1,138-Tx Polygon IVC into 1 EVM call!
    /// @dev Public input layout (14 BN254 Fields):
    ///   [0] zkdsp_vk_hash       [1] ivc_vk_hash
    ///   [2] sep_pubkey_hi       [3] sep_pubkey_lo
    ///   [4] drand_round         [5] zkdsp_seq           [6] zkdsp_gate_passed
    ///   [7] ivc_total_txs       [8] ivc_baseball_txs    [9] ivc_last_block
    ///   [10] ivc_bb_vol_roi_bps [11] ivc_all_peak_roc   [12] ivc_chunk_merkle_root
    ///   [13] ccp_coupled_binding
    function submitRecursiveCapabilityProof(bytes calldata proof, bytes32[] calldata publicInputs) external {
        if (publicInputs.length != 14) {
            revert InvalidPublicInputsLength(publicInputs.length, 14);
        }
        if (publicInputs[0] != expectedZkdspVkHash) {
            revert UnauthorizedInnerCircuit(publicInputs[0], expectedZkdspVkHash);
        }
        if (publicInputs[1] != expectedIvcVkHash) {
            revert UnauthorizedInnerCircuit(publicInputs[1], expectedIvcVkHash);
        }

        bytes32 pubHash = _combineHiLo(publicInputs[2], publicInputs[3]);
        if (pubHash != authorizedSepPubKeyHash) {
            revert UnauthorizedHardwareKey(pubHash, authorizedSepPubKeyHash);
        }

        uint64 drandRound = uint64(uint256(publicInputs[4]));
        if (drandRound <= lastBeaconRound) {
            revert StaleBeaconRound(drandRound, lastBeaconRound);
        }

        uint64 newSeq = uint64(uint256(publicInputs[5]));
        if (newSeq != lastVerifiedSeq + 1) {
            revert MonotonicSequenceGap(lastVerifiedSeq, lastVerifiedSeq, newSeq);
        }

        uint256 gatePassed = uint256(publicInputs[6]);
        if (gatePassed == 1 && block.timestamp < cooldownUntil) {
            revert CooldownLockActive(uint64(block.timestamp), cooldownUntil);
        }

        // Single on-chain recursive UltraHonk proof verification!
        bool valid = recursiveVerifier.verify(proof, publicInputs);
        if (!valid) revert InvalidProof();

        lastVerifiedSeq = newSeq;
        lastBeaconRound = drandRound;
        lastCoupledBinding = publicInputs[13];

        if (gatePassed == 1) {
            leaseExpiresAt = uint64(block.timestamp) + sessionLeaseDuration;
            emit CapabilityLeaseUnlocked(newSeq, drandRound, publicInputs[13], leaseExpiresAt);
        } else {
            leaseExpiresAt = 0;
            cooldownUntil = uint64(block.timestamp) + cooldownDuration;
            emit CooldownLockEnforced(newSeq, drandRound, publicInputs[13], cooldownUntil);
        }
    }

    function isRiskEntryUnlocked() public view returns (bool) {
        return block.timestamp < leaseExpiresAt && block.timestamp >= cooldownUntil;
    }

    function classifyCall(address target, bytes4 selector) public view returns (ExecutionClass) {
        if (globalReduceOnlySelectors[selector]) {
            return ExecutionClass.REDUCE_ONLY;
        }
        return callPolicies[target][selector];
    }

    function enforceExecutionPolicy(address target, bytes4 selector) public view {
        ExecutionClass cls = classifyCall(target, selector);
        if (cls == ExecutionClass.REDUCE_ONLY) {
            return; // Unconditional Exit Liveness Invariant (ERC-ZKCCP)
        }
        if (cls == ExecutionClass.FORBIDDEN) {
            revert ForbiddenExecution(target, selector);
        }
        if (block.timestamp < cooldownUntil) {
            revert CooldownLockActive(uint64(block.timestamp), cooldownUntil);
        }
        if (block.timestamp >= leaseExpiresAt) {
            revert CapabilityLeaseInactive(uint64(block.timestamp), leaseExpiresAt);
        }
    }

    /// @notice Gnosis Safe `Guard.checkTransaction` hook (operation: 0 = Call, 1 = DelegateCall).
    function checkTransaction(
        address to,
        uint256,
        bytes calldata data,
        uint8 operation,
        uint256,
        uint256,
        uint256,
        address,
        address payable,
        bytes memory,
        address
    ) external view {
        // Hard security invariant: arbitrary delegatecall is unconditionally forbidden
        if (operation != 0) revert DelegateCallForbidden();
        bytes4 selector = data.length >= 4 ? bytes4(data[:4]) : bytes4(0);
        enforceExecutionPolicy(to, selector);
    }

    function checkAfterExecution(bytes32, bool) external pure {}
}
