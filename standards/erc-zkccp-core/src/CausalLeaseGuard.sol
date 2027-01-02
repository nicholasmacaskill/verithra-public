// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.27;

import {IERC165, ICausalLeaseGuard, ILeaseVerifier} from "./ICausalLeaseGuard.sol";

/// @title CausalLeaseGuard (ERC-ZKCCP Pure Core Reference Implementation v1.2)
/// @notice Domain-agnostic, ERC-165-compliant, non-reentrant forward capability lease guard:
///         1. RISK_OPENING calls revert unless a valid, fresh, beacon-anchored, domain-separated,
///            monotonically chained ZK lease is active.
///         2. Beacon-anchored expiry (`leaseExpiresAt = beaconTime + sessionLeaseDuration`) closes
///            withheld-proof replay attacks in O(1) gas with zero external timestamp oracles.
///         3. REDUCE_ONLY calls are strictly scoped to explicit audited non-zero `(target, selector)` pairs
///            with `value == 0` and ALWAYS bypass proof, expiry, and cooldown checks (zero exit deadlock).
///         4. DelegateCall (`operation != 0`) and Safe gas refunds (`gasPrice`, `gasToken`, `refundReceiver`)
///            ALWAYS revert unconditionally (eliminating Safe.handlePayment drain during lockdown).
///         5. ERC-165 `supportsInterface` supports `IERC165` (0x01ffc9a7), Safe `ITransactionGuard`
///            (0xe6d7a83a, required by Safe v1.4.1/v1.5.0 `GuardManager.setGuard`), and `ICausalLeaseGuard`.
contract CausalLeaseGuard is ICausalLeaseGuard {
    bytes4 public constant SAFE_TRANSACTION_GUARD_INTERFACE_ID = 0xe6d7a83a;
    uint64 public constant MAX_LEASE_DURATION = 365 days;
    uint64 public constant MAX_COOLDOWN_DURATION = 365 days;
    uint64 public constant MAX_BEACON_PERIOD = 1 days;
    uint64 public constant MAX_CLOCK_SKEW = 1 hours;

    uint256 private constant _UNLOCKED = 1;
    uint256 private constant _LOCKED = 2;
    uint256 private _reentrancyLock = _UNLOCKED;

    ILeaseVerifier public immutable leaseVerifier;
    bytes32 public immutable expectedPolicyVkHash;
    bytes32 public immutable authorizedSignerRoot;
    uint64 public immutable sessionLeaseDuration;
    uint64 public immutable cooldownDuration;
    uint64 public immutable beaconGenesis;
    uint64 public immutable beaconPeriod;
    uint64 public immutable maxClockSkew;

    uint64 public lastVerifiedSeq;
    uint64 public lastBeaconRound;
    bytes32 public lastChainHead;
    uint64 public leaseExpiresAt;
    uint64 public cooldownUntil;

    uint64 public totalUnlockedLeases;
    uint64 public totalCooldownLocks;

    /// @notice Primary (target, selector)-scoped execution policy table.
    ///         Defaults to ExecutionClass.RISK_OPENING (0) for all unregistered calls (fail-closed).
    mapping(address => mapping(bytes4 => ExecutionClass)) public callPolicies;

    /// @notice Global FORBIDDEN selectors blocked across ALL targets (e.g., sweep, multicall, Safe admin).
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
        BeaconConfig memory _beacon,
        PolicyEntry[] memory _initialPolicies,
        bytes4[] memory _globalForbiddenSelectors
    ) {
        if (address(_leaseVerifier) == address(0)) revert ZeroAddress();
        if (_expectedPolicyVkHash == bytes32(0) || _authorizedSignerRoot == bytes32(0)) {
            revert ZeroCommitment();
        }
        if (_sessionLeaseDuration == 0 || _cooldownDuration == 0) revert ZeroDuration();
        if (_sessionLeaseDuration > MAX_LEASE_DURATION || _cooldownDuration > MAX_COOLDOWN_DURATION) {
            revert DurationOutOfBounds();
        }
        if (_beacon.period == 0 || _beacon.period > MAX_BEACON_PERIOD || _beacon.maxClockSkew > MAX_CLOCK_SKEW) {
            revert InvalidBeaconConfig();
        }

        leaseVerifier = _leaseVerifier;
        expectedPolicyVkHash = _expectedPolicyVkHash;
        authorizedSignerRoot = _authorizedSignerRoot;
        sessionLeaseDuration = _sessionLeaseDuration;
        cooldownDuration = _cooldownDuration;
        beaconGenesis = _beacon.genesis;
        beaconPeriod = _beacon.period;
        maxClockSkew = _beacon.maxClockSkew;

        for (uint256 i = 0; i < _globalForbiddenSelectors.length; i++) {
            globalForbiddenSelectors[_globalForbiddenSelectors[i]] = true;
        }
        for (uint256 i = 0; i < _initialPolicies.length; i++) {
            PolicyEntry memory entry = _initialPolicies[i];
            if (entry.target == address(0)) revert ZeroTarget();
            // Reject duplicate (target, selector) entries and redundant explicit RISK_OPENING (default = 0)
            if (
                entry.executionClass == ExecutionClass.RISK_OPENING ||
                callPolicies[entry.target][entry.selector] != ExecutionClass.RISK_OPENING
            ) {
                revert DuplicatePolicyEntry(entry.target, entry.selector);
            }
            if (entry.executionClass == ExecutionClass.REDUCE_ONLY) {
                if (entry.selector == bytes4(0)) revert ZeroSelectorReduceOnly(entry.target);
                if (globalForbiddenSelectors[entry.selector]) {
                    revert ConflictingSelectorPolicy(entry.target, entry.selector);
                }
            }
            callPolicies[entry.target][entry.selector] = entry.executionClass;
        }
    }

    /// @inheritdoc IERC165
    function supportsInterface(bytes4 interfaceId) external pure returns (bool) {
        return
            interfaceId == type(IERC165).interfaceId ||
            interfaceId == SAFE_TRANSACTION_GUARD_INTERFACE_ID ||
            interfaceId == type(ICausalLeaseGuard).interfaceId;
    }

    /// @inheritdoc ICausalLeaseGuard
    function submitLeaseProof(bytes calldata proof, LeaseEnvelope calldata env) external nonReentrant {
        if (block.timestamp > type(uint64).max - MAX_LEASE_DURATION - MAX_CLOCK_SKEW) {
            revert DurationOutOfBounds();
        }
        if (env.chainId != block.chainid) {
            revert WrongChainId(env.chainId, block.chainid);
        }
        if (env.guardAddress != address(this)) {
            revert WrongGuardAddress(env.guardAddress, address(this));
        }
        if (env.policyVkHash != expectedPolicyVkHash) {
            revert UnauthorizedPolicyCircuit(env.policyVkHash, expectedPolicyVkHash);
        }
        if (env.signerRoot != authorizedSignerRoot) {
            revert UnauthorizedSignerRoot(env.signerRoot, authorizedSignerRoot);
        }
        if (env.beaconRound <= lastBeaconRound) {
            revert StaleBeaconRound(env.beaconRound, lastBeaconRound);
        }

        uint256 beaconTime256 = uint256(beaconGenesis) + uint256(env.beaconRound) * uint256(beaconPeriod);
        uint256 maxAllowed256 = block.timestamp + uint256(maxClockSkew);
        if (beaconTime256 > maxAllowed256) {
            uint64 cappedBeacon = beaconTime256 > type(uint64).max ? type(uint64).max : uint64(beaconTime256);
            revert BeaconRoundInFuture(cappedBeacon, uint64(maxAllowed256));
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

        uint64 nowTs = uint64(block.timestamp);
        uint64 beaconExpiry = uint64(beaconTime256 + uint256(sessionLeaseDuration));
        if (env.gatePassed) {
            if (nowTs < cooldownUntil) {
                revert CooldownLockActive(nowTs, cooldownUntil);
            }
            if (beaconExpiry <= nowTs) {
                revert StaleBeaconProof(beaconExpiry, nowTs);
            }
        }

        bool valid = leaseVerifier.verifyLease(proof, env);
        if (!valid) revert InvalidProof();

        lastVerifiedSeq = env.seq;
        lastBeaconRound = env.beaconRound;
        lastChainHead = env.newChain;

        if (env.gatePassed) {
            leaseExpiresAt = beaconExpiry;
            totalUnlockedLeases += 1;
            emit CapabilityLeaseUnlocked(env.seq, env.beaconRound, env.newChain, beaconExpiry);
        } else {
            uint64 coolEnd = nowTs + cooldownDuration;
            leaseExpiresAt = 0;
            cooldownUntil = coolEnd;
            totalCooldownLocks += 1;
            emit CooldownLockEnforced(env.seq, env.beaconRound, env.newChain, coolEnd);
        }
    }

    /// @inheritdoc ICausalLeaseGuard
    function isRiskEntryUnlocked() public view returns (bool) {
        return block.timestamp < uint256(leaseExpiresAt) && block.timestamp >= uint256(cooldownUntil);
    }

    /// @inheritdoc ICausalLeaseGuard
    function classifyCall(address target, bytes4 selector) public view returns (ExecutionClass) {
        if (globalForbiddenSelectors[selector]) {
            return ExecutionClass.FORBIDDEN;
        }
        return callPolicies[target][selector];
    }

    /// @inheritdoc ICausalLeaseGuard
    function enforceExecutionPolicy(address target, bytes4 selector) public view {
        ExecutionClass cls = classifyCall(target, selector);
        if (cls == ExecutionClass.REDUCE_ONLY) {
            return; // Theorem 3: Unconditional Target-Scoped Exit Liveness Invariant
        }
        if (cls == ExecutionClass.FORBIDDEN) {
            revert ForbiddenExecution(target, selector);
        }
        uint64 nowTs = block.timestamp > type(uint64).max ? type(uint64).max : uint64(block.timestamp);
        if (block.timestamp < uint256(cooldownUntil)) {
            revert CooldownLockActive(nowTs, cooldownUntil);
        }
        if (block.timestamp >= uint256(leaseExpiresAt)) {
            revert CapabilityLeaseInactive(nowTs, leaseExpiresAt);
        }
    }

    /// @inheritdoc ICausalLeaseGuard
    function checkTransaction(
        address to,
        uint256 value,
        bytes calldata data,
        uint8 operation,
        uint256,
        uint256,
        uint256 gasPrice,
        address gasToken,
        address payable refundReceiver,
        bytes memory,
        address
    ) external view {
        if (operation != 0) revert DelegateCallForbidden();
        if (gasPrice != 0 || gasToken != address(0) || refundReceiver != payable(address(0))) {
            revert GasRefundForbidden();
        }
        bytes4 selector = data.length >= 4 ? bytes4(data[:4]) : bytes4(0);
        ExecutionClass cls = classifyCall(to, selector);
        if (cls == ExecutionClass.REDUCE_ONLY) {
            if (value != 0) revert NonZeroValueOnReduceOnly();
            return;
        }
        enforceExecutionPolicy(to, selector);
    }

    /// @inheritdoc ICausalLeaseGuard
    function checkAfterExecution(bytes32, bool) external pure {}
}
