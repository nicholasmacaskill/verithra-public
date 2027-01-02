// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.27;

import {IERC165, ICausalLeaseGuard, IExposureOracle, ILeaseVerifier} from "./ICausalLeaseGuard.sol";

/// @title CausalLeaseGuard (ERC-ZKCCP Pure Core Reference Implementation v2.2)
/// @notice Domain-agnostic, ERC-165-compliant, non-reentrant forward capability lease guard:
///         1. RISK_OPENING calls revert unless a valid, fresh, beacon-anchored, domain-separated,
///            monotonically chained ZK lease is active.
///         2. Beacon-anchored expiry (`leaseExpiresAt = beaconTime + sessionLeaseDuration`) and
///            beacon-anchored monotonic cooldown (`max(cooldownUntil, beaconTime + cooldownDuration)`)
///            close withheld-proof replay and relayer cooldown-stretching attacks in O(1) gas.
///         3. Safe self-calls (`to == msg.sender || to == guardedAccount`) ALWAYS revert with
///            `SelfCallForbidden`, blocking active-lease `setGuard(0)` / `enableModule` / owner takeovers.
///         4. REDUCE_ONLY calls are scoped to explicit audited non-zero `(target, selector)` pairs with
///            `value == 0` and optional O(1) exact calldata-length + multi-word `uint16 pinnedWordMask`
///            clean-bits address pinning (e.g., `0x0006` pins BOTH `receiver` and `owner` on raw
///            ERC-4626 `withdraw`/`redeem`). In Mode A (`exposureOracle == address(0)`), REDUCE_ONLY
///            exits remain unconditionally live regardless of expiry, cooldown, or prover outage.
///         5. Mode B (`exposureOracle != address(0)`) enforces `postExposure <= preExposure` in
///            `checkAfterExecution` / `checkAfterModuleExecution` via Cancun EIP-1153 transient storage
///            (`tload`/`tstore`), eliminating cross-transaction storage lockup while blocking nested calls.
///         6. DelegateCall (`operation != 0`) and Safe gas refunds (`gasPrice`, `gasToken`, `refundReceiver`)
///            ALWAYS revert unconditionally.
///         7. ERC-165 `supportsInterface` supports `IERC165` (0x01ffc9a7), Safe `ITransactionGuard`
///            (0xe6d7a83a), Safe v1.5.0 `IModuleGuard` (0x58401ed8), and `ICausalLeaseGuard`.
contract CausalLeaseGuard is ICausalLeaseGuard {
    bytes4 public constant SAFE_TRANSACTION_GUARD_INTERFACE_ID = 0xe6d7a83a;
    bytes4 public constant SAFE_MODULE_GUARD_INTERFACE_ID = 0x58401ed8;
    uint64 public constant MAX_LEASE_DURATION = 365 days;
    uint64 public constant MAX_COOLDOWN_DURATION = 365 days;
    uint64 public constant MAX_BEACON_PERIOD = 1 days;
    uint64 public constant MAX_CLOCK_SKEW = 1 hours;

    // EIP-1153 transient storage slots for Mode B semantic monotonicity (auto-cleared at tx end):
    //   keccak256("erc-zkccp.v2.pendingMonotonicCheck") - 1
    //   keccak256("erc-zkccp.v2.preExposureSnapshot") - 1
    uint256 private constant _TRANSIENT_PENDING_SLOT =
        0x09501fb141aa2e9e3bc3acf33373515d16b3467a81c7c4a09b35366672e9b7723;
    uint256 private constant _TRANSIENT_PRE_EXPOSURE_SLOT =
        0x0ceb38c811ac060738d14660729e84e887f2fddd0e9b3d213cd716f2e87f2317e;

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
    address public immutable guardedAccount;
    IExposureOracle public immutable exposureOracle;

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

    /// @notice Optional O(1) ABI calldata-length and multi-word clean-bits address-pinning constraints.
    mapping(address => mapping(bytes4 => ReduceOnlyConstraint)) internal _reduceOnlyConstraints;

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
        SemanticConfig memory _semantic,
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
        if (
            _beacon.period == 0 ||
            _beacon.period > MAX_BEACON_PERIOD ||
            _beacon.maxClockSkew > MAX_CLOCK_SKEW ||
            _beacon.genesis > type(uint64).max - MAX_LEASE_DURATION - MAX_CLOCK_SKEW
        ) {
            revert InvalidBeaconConfig();
        }
        if (address(_semantic.exposureOracle) != address(0) && _semantic.guardedAccount == address(0)) {
            revert ZeroGuardedAccount();
        }

        leaseVerifier = _leaseVerifier;
        expectedPolicyVkHash = _expectedPolicyVkHash;
        authorizedSignerRoot = _authorizedSignerRoot;
        sessionLeaseDuration = _sessionLeaseDuration;
        cooldownDuration = _cooldownDuration;
        beaconGenesis = _beacon.genesis;
        beaconPeriod = _beacon.period;
        maxClockSkew = _beacon.maxClockSkew;
        guardedAccount = _semantic.guardedAccount;
        exposureOracle = _semantic.exposureOracle;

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
            ReduceOnlyConstraint memory c = entry.constraint;
            bool hasConstraint =
                c.exactCalldataLength != 0 || c.pinnedWordMask != 0 || c.pinnedAddress != address(0);
            if (entry.executionClass != ExecutionClass.REDUCE_ONLY) {
                if (hasConstraint) revert ConstraintOnNonReduceOnly(entry.target, entry.selector);
            } else {
                if (entry.selector == bytes4(0)) revert ZeroSelectorReduceOnly(entry.target);
                if (globalForbiddenSelectors[entry.selector]) {
                    revert ConflictingSelectorPolicy(entry.target, entry.selector);
                }
                if (c.exactCalldataLength != 0 && c.exactCalldataLength < 4) {
                    revert InvalidPinOffset(entry.target, entry.selector);
                }
                if (c.pinnedWordMask != 0) {
                    if (c.pinnedAddress == address(0)) {
                        revert ZeroPinnedAddress(entry.target, entry.selector);
                    }
                    uint256 maxIdx = 0;
                    uint16 tmpMask = c.pinnedWordMask;
                    for (uint256 bit = 0; tmpMask != 0; bit++) {
                        if ((tmpMask & 1) != 0) maxIdx = bit;
                        tmpMask >>= 1;
                    }
                    uint256 requiredLen = 4 + (maxIdx + 1) * 32;
                    if (uint256(c.exactCalldataLength) < requiredLen) {
                        revert InvalidPinOffset(entry.target, entry.selector);
                    }
                } else if (c.pinnedAddress != address(0)) {
                    // Reject silent-disable misconfiguration where pinnedAddress is set with mask == 0
                    revert InvalidPinOffset(entry.target, entry.selector);
                }
                _reduceOnlyConstraints[entry.target][entry.selector] = c;
            }
            callPolicies[entry.target][entry.selector] = entry.executionClass;
        }
    }

    /// @inheritdoc IERC165
    function supportsInterface(bytes4 interfaceId) external pure returns (bool) {
        return
            interfaceId == type(IERC165).interfaceId ||
            interfaceId == SAFE_TRANSACTION_GUARD_INTERFACE_ID ||
            interfaceId == SAFE_MODULE_GUARD_INTERFACE_ID ||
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
            // Beacon-anchored monotonic cooldown: immune to relayer withholding/stretching
            uint64 beaconCoolEnd = uint64(beaconTime256 + uint256(cooldownDuration));
            leaseExpiresAt = 0;
            if (beaconCoolEnd > cooldownUntil) {
                cooldownUntil = beaconCoolEnd;
            }
            totalCooldownLocks += 1;
            emit CooldownLockEnforced(env.seq, env.beaconRound, env.newChain, cooldownUntil);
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
    function getReduceOnlyConstraint(address target, bytes4 selector)
        external
        view
        returns (ReduceOnlyConstraint memory)
    {
        return _reduceOnlyConstraints[target][selector];
    }

    /// @inheritdoc ICausalLeaseGuard
    function enforceExecutionPolicy(address target, bytes4 selector) public view {
        ExecutionClass cls = classifyCall(target, selector);
        if (cls == ExecutionClass.REDUCE_ONLY) {
            return; // Theorem 3 (Mode A): Unconditional Target-Scoped Exit Liveness Invariant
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

    function _enforceReduceOnlyCalldata(
        address to,
        bytes4 selector,
        bytes calldata data
    ) internal view {
        ReduceOnlyConstraint memory c = _reduceOnlyConstraints[to][selector];
        if (c.exactCalldataLength != 0 && data.length != uint256(c.exactCalldataLength)) {
            revert CalldataLengthMismatch(data.length, c.exactCalldataLength);
        }
        uint16 mask = c.pinnedWordMask;
        if (mask != 0) {
            for (uint256 idx = 0; mask != 0; idx++) {
                if ((mask & 1) != 0) {
                    uint256 offset = 4 + idx * 32;
                    uint256 word = uint256(bytes32(data[offset:offset + 32]));
                    if ((word >> 160) != 0) revert DirtyAddressBits();
                    address actualAddr = address(uint160(word));
                    if (actualAddr != c.pinnedAddress) {
                        revert UnauthorizedRecipient(actualAddr, c.pinnedAddress);
                    }
                }
                mask >>= 1;
            }
        }
    }

    function _checkExecution(
        address to,
        uint256 value,
        bytes calldata data,
        uint8 operation
    ) internal {
        if (operation != 0) revert DelegateCallForbidden();
        if (guardedAccount != address(0) && msg.sender != guardedAccount) {
            revert UnauthorizedGuardCaller(msg.sender, guardedAccount);
        }

        bytes4 selector = data.length >= 4 ? bytes4(data[:4]) : bytes4(0);
        // Unconditionally block Safe self-admin takeovers (setGuard, setModuleGuard, enableModule, owner changes)
        if (to == msg.sender || (guardedAccount != address(0) && to == guardedAccount)) {
            revert SelfCallForbidden(to, selector);
        }

        bool hasOracle = address(exposureOracle) != address(0);
        if (hasOracle) {
            uint256 pending;
            assembly {
                pending := tload(_TRANSIENT_PENDING_SLOT)
            }
            if (pending != 0) revert NestedExecutionBlocked();
        }

        ExecutionClass cls = classifyCall(to, selector);
        if (cls == ExecutionClass.REDUCE_ONLY) {
            if (value != 0) revert NonZeroValueOnReduceOnly();
            _enforceReduceOnlyCalldata(to, selector, data);
            if (hasOracle) {
                uint256 preExp = exposureOracle.currentExposure(guardedAccount);
                assembly {
                    tstore(_TRANSIENT_PRE_EXPOSURE_SLOT, preExp)
                    tstore(_TRANSIENT_PENDING_SLOT, 1)
                }
            }
            return;
        }
        enforceExecutionPolicy(to, selector);
    }

    function _checkAfterExecution() internal {
        if (address(exposureOracle) == address(0)) {
            return;
        }
        if (msg.sender != guardedAccount) {
            revert UnauthorizedGuardCaller(msg.sender, guardedAccount);
        }
        uint256 pending;
        uint256 preExp;
        assembly {
            pending := tload(_TRANSIENT_PENDING_SLOT)
            preExp := tload(_TRANSIENT_PRE_EXPOSURE_SLOT)
        }
        if (pending == 0) {
            return;
        }
        assembly {
            tstore(_TRANSIENT_PENDING_SLOT, 0)
        }
        uint256 postExposure = exposureOracle.currentExposure(guardedAccount);
        if (postExposure > preExp) {
            revert ExposureIncreased(preExp, postExposure);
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
    ) external {
        if (operation != 0) revert DelegateCallForbidden();
        if (gasPrice != 0 || gasToken != address(0) || refundReceiver != payable(address(0))) {
            revert GasRefundForbidden();
        }
        _checkExecution(to, value, data, operation);
    }

    /// @inheritdoc ICausalLeaseGuard
    function checkAfterExecution(bytes32, bool) external {
        _checkAfterExecution();
    }

    /// @inheritdoc ICausalLeaseGuard
    function checkModuleTransaction(
        address to,
        uint256 value,
        bytes calldata data,
        uint8 operation,
        address
    ) external returns (bytes32) {
        _checkExecution(to, value, data, operation);
        return bytes32(0);
    }

    /// @inheritdoc ICausalLeaseGuard
    function checkAfterModuleExecution(bytes32, bool) external {
        _checkAfterExecution();
    }
}
