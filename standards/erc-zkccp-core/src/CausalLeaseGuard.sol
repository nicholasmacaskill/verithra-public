// SPDX-License-Identifier: MIT
pragma solidity ^0.8.27;

import {ICausalLeaseGuard, ILeaseVerifier} from "./ICausalLeaseGuard.sol";

/// @title CausalLeaseGuard (ERC-ZKCCP Pure Core Reference Implementation)
/// @notice Domain-agnostic, non-reentrant forward capability lease guard:
///         1. RISK_OPENING calls revert unless a valid, fresh, monotonically chained ZK lease is active.
///         2. REDUCE_ONLY calls ALWAYS bypass proof, expiry, and cooldown checks (zero exit deadlock).
///         3. DelegateCall (operation != 0) ALWAYS reverts unconditionally (protects guard storage).
///         4. Pluggable ILeaseVerifier supports Universal PLONK, Direct UltraHonk, or Recursive UltraHonk.
contract CausalLeaseGuard is ICausalLeaseGuard {
    uint256 private constant _UNLOCKED = 1;
    uint256 private constant _LOCKED = 2;
    uint256 private _reentrancyLock = _UNLOCKED;

    ILeaseVerifier public immutable leaseVerifier;
    bytes32 public immutable expectedPolicyVkHash;
    bytes32 public immutable authorizedSignerRoot;
    uint64 public immutable sessionLeaseDuration;
    uint64 public immutable cooldownDuration;

    uint64 public lastVerifiedSeq;
    uint64 public lastBeaconRound;
    bytes32 public lastChainHead;
    uint64 public leaseExpiresAt;
    uint64 public cooldownUntil;

    uint64 public totalUnlockedLeases;
    uint64 public totalCooldownLocks;

    mapping(address => mapping(bytes4 => ExecutionClass)) public callPolicies;
    mapping(bytes4 => bool) public globalReduceOnlySelectors;
    mapping(bytes4 => bool) public globalForbiddenSelectors;

    modifier nonReentrant() {
        if (_reentrancyLock == _LOCKED) revert ReentrancyBlocked();
        _reentrancyLock = _LOCKED;
        _;
        _reentrancyLock = _UNLOCKED;
    }

    constructor(
        ILeaseVerifier _leaseVerifier,
        bytes32 _expectedPolicyVkHash,
        bytes32 _authorizedSignerRoot,
        uint64 _sessionLeaseDuration,
        uint64 _cooldownDuration,
        bytes4[] memory _reduceOnlySelectors,
        bytes4[] memory _forbiddenSelectors
    ) {
        if (address(_leaseVerifier) == address(0)) revert ZeroAddress();
        if (_expectedPolicyVkHash == bytes32(0) || _authorizedSignerRoot == bytes32(0)) {
            revert ZeroCommitment();
        }
        if (_sessionLeaseDuration == 0 || _cooldownDuration == 0) revert ZeroDuration();

        leaseVerifier = _leaseVerifier;
        expectedPolicyVkHash = _expectedPolicyVkHash;
        authorizedSignerRoot = _authorizedSignerRoot;
        sessionLeaseDuration = _sessionLeaseDuration;
        cooldownDuration = _cooldownDuration;

        for (uint256 i = 0; i < _reduceOnlySelectors.length; i++) {
            globalReduceOnlySelectors[_reduceOnlySelectors[i]] = true;
        }
        for (uint256 i = 0; i < _forbiddenSelectors.length; i++) {
            bytes4 sel = _forbiddenSelectors[i];
            if (globalReduceOnlySelectors[sel]) revert ConflictingSelectorPolicy(sel);
            globalForbiddenSelectors[sel] = true;
        }
    }

    /// @inheritdoc ICausalLeaseGuard
    function submitLeaseProof(bytes calldata proof, LeaseEnvelope calldata env) external nonReentrant {
        if (env.policyVkHash != expectedPolicyVkHash) {
            revert UnauthorizedPolicyCircuit(env.policyVkHash, expectedPolicyVkHash);
        }
        if (env.signerRoot != authorizedSignerRoot) {
            revert UnauthorizedSignerRoot(env.signerRoot, authorizedSignerRoot);
        }
        if (env.beaconRound <= lastBeaconRound) {
            revert StaleBeaconRound(env.beaconRound, lastBeaconRound);
        }
        uint64 expectedSeq = lastVerifiedSeq + 1;
        if (env.seq != expectedSeq) {
            revert MonotonicSequenceGap(expectedSeq, env.seq);
        }
        if (env.prevChain != lastChainHead) {
            revert BrokenChainContinuity(lastChainHead, env.prevChain);
        }
        if (env.newChain == bytes32(0) || env.newChain == env.prevChain) {
            revert InvalidChainTransition(env.newChain);
        }
        if (env.gatePassed && uint64(block.timestamp) < cooldownUntil) {
            revert CooldownLockActive(uint64(block.timestamp), cooldownUntil);
        }

        bool valid = leaseVerifier.verifyLease(proof, env);
        if (!valid) revert InvalidProof();

        lastVerifiedSeq = env.seq;
        lastBeaconRound = env.beaconRound;
        lastChainHead = env.newChain;

        if (env.gatePassed) {
            uint64 expiry = uint64(block.timestamp) + sessionLeaseDuration;
            leaseExpiresAt = expiry;
            totalUnlockedLeases += 1;
            emit CapabilityLeaseUnlocked(env.seq, env.beaconRound, env.newChain, expiry);
        } else {
            uint64 coolEnd = uint64(block.timestamp) + cooldownDuration;
            leaseExpiresAt = 0;
            cooldownUntil = coolEnd;
            totalCooldownLocks += 1;
            emit CooldownLockEnforced(env.seq, env.beaconRound, env.newChain, coolEnd);
        }
    }

    /// @inheritdoc ICausalLeaseGuard
    function isRiskEntryUnlocked() public view returns (bool) {
        uint64 nowTs = uint64(block.timestamp);
        return nowTs < leaseExpiresAt && nowTs >= cooldownUntil;
    }

    /// @inheritdoc ICausalLeaseGuard
    function classifyCall(address target, bytes4 selector) public view returns (ExecutionClass) {
        if (globalReduceOnlySelectors[selector]) {
            return ExecutionClass.REDUCE_ONLY;
        }
        if (globalForbiddenSelectors[selector]) {
            return ExecutionClass.FORBIDDEN;
        }
        return callPolicies[target][selector];
    }

    /// @inheritdoc ICausalLeaseGuard
    function enforceExecutionPolicy(address target, bytes4 selector) public view {
        ExecutionClass cls = classifyCall(target, selector);
        if (cls == ExecutionClass.REDUCE_ONLY) {
            return; // Theorem 3: Unconditional Exit Liveness Invariant (zero deadlock)
        }
        if (cls == ExecutionClass.FORBIDDEN) {
            revert ForbiddenExecution(target, selector);
        }
        uint64 nowTs = uint64(block.timestamp);
        if (nowTs < cooldownUntil) {
            revert CooldownLockActive(nowTs, cooldownUntil);
        }
        if (nowTs >= leaseExpiresAt) {
            revert CapabilityLeaseInactive(nowTs, leaseExpiresAt);
        }
    }

    /// @inheritdoc ICausalLeaseGuard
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
        if (operation != 0) revert DelegateCallForbidden();
        bytes4 selector = data.length >= 4 ? bytes4(data[:4]) : bytes4(0);
        enforceExecutionPolicy(to, selector);
    }

    /// @inheritdoc ICausalLeaseGuard
    function checkAfterExecution(bytes32, bool) external pure {}
}
