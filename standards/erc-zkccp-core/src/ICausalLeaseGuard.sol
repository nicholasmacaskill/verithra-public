// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.27;

interface IERC165 {
    function supportsInterface(bytes4 interfaceId) external view returns (bool);
}

/// @title ILeaseVerifier (Pluggable Zero-Knowledge Capability Lease Verifier Interface)
/// @notice Verifies a zero-knowledge proof binding all 9 fields of the domain-separated LeaseEnvelope.
///         Adapters MUST enforce canonical field-element bounds (rejecting non-canonical >= field modulus)
///         and validate proof framing so permissionless mempool relayers cannot malleate envelope fields.
interface ILeaseVerifier {
    function verifyLease(
        bytes calldata proof,
        ICausalLeaseGuard.LeaseEnvelope calldata env
    ) external view returns (bool);
}

/// @title IExposureOracle (Optional Semantic Risk-Monotonicity Oracle)
/// @notice Reports an account's aggregate gross risk exposure before and after a REDUCE_ONLY Safe
///         transaction so `checkAfterExecution` can enforce semantic risk monotonicity (`post <= pre`).
interface IExposureOracle {
    function currentExposure(address account) external view returns (uint256);
}

/// @title ICausalLeaseGuard (Domain-Agnostic Causal Capability Lease Guard Interface v2.0)
/// @notice Pure, application-agnostic capability lease guard for Gnosis Safe (>= v1.3.0, including
///         ERC-165 GuardManager enforcement on Safe v1.4.1 / v1.5.0) and tokenized ERC-4626 vaults.
///         v2.0 adds O(1) on-chain ABI calldata length + clean-bits recipient pinning (supporting raw
///         ERC-4626 `withdraw`/`redeem` directly without wrapper contracts) and optional post-execution
///         `IExposureOracle` semantic risk-monotonicity enforcement in `checkAfterExecution`.
interface ICausalLeaseGuard is IERC165 {
    enum ExecutionClass {
        RISK_OPENING,
        REDUCE_ONLY,
        FORBIDDEN
    }

    /// @notice O(1) ABI calldata constraint enforced on REDUCE_ONLY calls in `checkTransaction`.
    ///         - `exactCalldataLength`: 0 disables length check; >0 enforces `data.length == exactCalldataLength`
    ///           (blocking dynamic multicall payloads and trailing-byte smuggling).
    ///         - `pinAddressWord`: if true, 32-byte ABI word at `4 + pinnedWordIndex * 32` MUST have
    ///           zero upper 96 bits (`word >> 160 == 0`) and equal `pinnedAddress` (e.g., ERC-4626 receiver == Safe).
    struct ReduceOnlyConstraint {
        uint32 exactCalldataLength;
        bool pinAddressWord;
        uint8 pinnedWordIndex;
        address pinnedAddress;
    }

    /// @notice Explicit (target, selector) policy entry with optional O(1) ABI calldata constraint.
    struct PolicyEntry {
        address target;
        bytes4 selector;
        ExecutionClass executionClass;
        ReduceOnlyConstraint constraint;
    }

    /// @notice Optional semantic exposure-monotonicity configuration (Mode A: oracle == address(0) ->
    ///         zero-storage unconditional liveness; Mode B: oracle != address(0) -> enforces `post <= pre`
    ///         in `checkAfterExecution` for calls from `guardedAccount`).
    struct SemanticConfig {
        address guardedAccount;
        IExposureOracle exposureOracle;
    }

    /// @notice Deterministic-cadence randomness beacon parameters (e.g., Drand Quicknet 3s rounds)
    ///         used to compute wall-clock beacon timestamps in O(1) gas with zero external oracles.
    struct BeaconConfig {
        uint64 genesis;
        uint64 period;
        uint64 maxClockSkew;
    }

    /// @notice Canonical 9-field domain-separated lease transition envelope.
    ///         Explicit chainId and guardAddress prevent cross-chain, cross-fork, and cross-vault replay.
    struct LeaseEnvelope {
        uint256 chainId;
        address guardAddress;
        bytes32 policyVkHash;
        bytes32 signerRoot;
        uint64 beaconRound;
        uint64 seq;
        bytes32 prevChain;
        bytes32 newChain;
        bool gatePassed;
    }

    // Deployment / Configuration Errors
    error ZeroAddress();
    error ZeroTarget();
    error ZeroDuration();
    error DurationOutOfBounds();
    error InvalidBeaconConfig();
    error ZeroCommitment();
    error ZeroSelectorReduceOnly(address target);
    error DuplicatePolicyEntry(address target, bytes4 selector);
    error ConflictingSelectorPolicy(address target, bytes4 selector);
    error ConstraintOnNonReduceOnly(address target, bytes4 selector);
    error ZeroPinnedAddress(address target, bytes4 selector);
    error InvalidPinOffset(address target, bytes4 selector);
    error ZeroGuardedAccount();

    // Runtime State-Machine & Guard Errors
    error ReentrancyBlocked();
    error WrongChainId(uint256 got, uint256 expected);
    error WrongGuardAddress(address got, address expected);
    error UnauthorizedPolicyCircuit(bytes32 got, bytes32 expected);
    error UnauthorizedSignerRoot(bytes32 got, bytes32 expected);
    error StaleBeaconRound(uint64 round, uint64 lastRound);
    error BeaconRoundInFuture(uint64 beaconTime, uint64 maxAllowedTime);
    error StaleBeaconProof(uint64 beaconExpiry, uint64 currentTime);
    error MonotonicSequenceGap(uint64 expectedSeq, uint64 gotSeq);
    error BrokenChainContinuity(bytes32 expectedPrev, bytes32 gotPrev);
    error InvalidChainTransition(bytes32 newChain);
    error InvalidProof();
    error CooldownLockActive(uint64 currentTime, uint64 cooldownUntil);
    error CapabilityLeaseInactive(uint64 currentTime, uint64 leaseExpiresAt);
    error ForbiddenExecution(address target, bytes4 selector);
    error DelegateCallForbidden();
    error GasRefundForbidden();
    error NonZeroValueOnReduceOnly();
    error CalldataLengthMismatch(uint256 gotLength, uint32 expectedLength);
    error DirtyAddressBits();
    error UnauthorizedRecipient(address got, address expected);
    error UnauthorizedGuardCaller(address caller, address expectedAccount);
    error NestedExecutionBlocked();
    error ExposureIncreased(uint256 preExposure, uint256 postExposure);

    event CapabilityLeaseUnlocked(
        uint64 indexed seq,
        uint64 indexed beaconRound,
        bytes32 indexed chainHead,
        uint64 leaseExpiresAt
    );

    event CooldownLockEnforced(
        uint64 indexed seq,
        uint64 indexed beaconRound,
        bytes32 indexed chainHead,
        uint64 cooldownUntil
    );

    // Standard Read Getters for Off-Chain Provers & Relayers
    function leaseVerifier() external view returns (ILeaseVerifier);
    function expectedPolicyVkHash() external view returns (bytes32);
    function authorizedSignerRoot() external view returns (bytes32);
    function sessionLeaseDuration() external view returns (uint64);
    function cooldownDuration() external view returns (uint64);
    function beaconGenesis() external view returns (uint64);
    function beaconPeriod() external view returns (uint64);
    function maxClockSkew() external view returns (uint64);
    function guardedAccount() external view returns (address);
    function exposureOracle() external view returns (IExposureOracle);
    function lastVerifiedSeq() external view returns (uint64);
    function lastBeaconRound() external view returns (uint64);
    function lastChainHead() external view returns (bytes32);
    function leaseExpiresAt() external view returns (uint64);
    function cooldownUntil() external view returns (uint64);

    // Core Capability State Machine & Policy Inspection
    function submitLeaseProof(bytes calldata proof, LeaseEnvelope calldata env) external;
    function isRiskEntryUnlocked() external view returns (bool);
    function classifyCall(address target, bytes4 selector) external view returns (ExecutionClass);
    function getReduceOnlyConstraint(address target, bytes4 selector)
        external
        view
        returns (ReduceOnlyConstraint memory);
    function enforceExecutionPolicy(address target, bytes4 selector) external view;

    /// @notice Gnosis Safe ITransactionGuard.checkTransaction hook (selector 0x75f0bb52; operation: 0 = Call, 1 = DelegateCall).
    function checkTransaction(
        address to,
        uint256 value,
        bytes calldata data,
        uint8 operation,
        uint256 safeTxGas,
        uint256 baseGas,
        uint256 gasPrice,
        address gasToken,
        address payable refundReceiver,
        bytes memory signatures,
        address msgSender
    ) external;

    /// @notice Gnosis Safe ITransactionGuard.checkAfterExecution hook (selector 0x93271368).
    function checkAfterExecution(bytes32 txHash, bool success) external;
}
