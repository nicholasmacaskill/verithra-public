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

/// @title ICausalLeaseGuard (Domain-Agnostic Causal Capability Lease Guard Interface)
/// @notice Pure, application-agnostic capability lease guard for Gnosis Safe (>= v1.3.0, including
///         ERC-165 GuardManager enforcement on Safe v1.4.1 / v1.5.0) and tokenized vaults.
///         Zero domain-specific telemetry is coupled into the core interface.
interface ICausalLeaseGuard is IERC165 {
    enum ExecutionClass {
        RISK_OPENING,
        REDUCE_ONLY,
        FORBIDDEN
    }

    /// @notice Explicit (target, selector) policy entry to eliminate target-blind selector spoofing.
    struct PolicyEntry {
        address target;
        bytes4 selector;
        ExecutionClass executionClass;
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
    function lastVerifiedSeq() external view returns (uint64);
    function lastBeaconRound() external view returns (uint64);
    function lastChainHead() external view returns (bytes32);
    function leaseExpiresAt() external view returns (uint64);
    function cooldownUntil() external view returns (uint64);

    // Core Capability State Machine & Policy Inspection
    function submitLeaseProof(bytes calldata proof, LeaseEnvelope calldata env) external;
    function isRiskEntryUnlocked() external view returns (bool);
    function classifyCall(address target, bytes4 selector) external view returns (ExecutionClass);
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
    ) external view;

    /// @notice Gnosis Safe ITransactionGuard.checkAfterExecution hook (selector 0x93271368).
    function checkAfterExecution(bytes32 txHash, bool success) external;
}
