// SPDX-License-Identifier: MIT
pragma solidity ^0.8.27;

/// @title ICausalLeaseGuard (ERC-ZKCCP Domain-Agnostic Core Interface)
/// @notice Pure, application-agnostic capability lease guard for Gnosis Safe smart accounts,
///         ERC-4626 vaults, autonomous AI agents, and institutional treasuries.
///         Zero domain-specific telemetry is coupled into the core interface.
interface ILeaseVerifier {
    /// @notice Verifies a zero-knowledge proof binding the canonical 7-field LeaseEnvelope.
    function verifyLease(
        bytes calldata proof,
        ICausalLeaseGuard.LeaseEnvelope calldata env
    ) external view returns (bool);
}

interface ICausalLeaseGuard {
    enum ExecutionClass {
        RISK_OPENING,
        REDUCE_ONLY,
        FORBIDDEN
    }

    /// @notice Canonical 7-field domain-agnostic lease transition envelope.
    struct LeaseEnvelope {
        bytes32 policyVkHash;
        bytes32 signerRoot;
        uint64 beaconRound;
        uint64 seq;
        bytes32 prevChain;
        bytes32 newChain;
        bool gatePassed;
    }

    error ZeroAddress();
    error ZeroDuration();
    error ZeroCommitment();
    error ConflictingSelectorPolicy(bytes4 selector);
    error ReentrancyBlocked();
    error UnauthorizedPolicyCircuit(bytes32 got, bytes32 expected);
    error UnauthorizedSignerRoot(bytes32 got, bytes32 expected);
    error StaleBeaconRound(uint64 round, uint64 lastRound);
    error MonotonicSequenceGap(uint64 expectedSeq, uint64 gotSeq);
    error BrokenChainContinuity(bytes32 expectedPrev, bytes32 gotPrev);
    error InvalidChainTransition(bytes32 newChain);
    error InvalidProof();
    error CooldownLockActive(uint64 currentTime, uint64 cooldownUntil);
    error CapabilityLeaseInactive(uint64 currentTime, uint64 leaseExpiresAt);
    error ForbiddenExecution(address target, bytes4 selector);
    error DelegateCallForbidden();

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

    function submitLeaseProof(bytes calldata proof, LeaseEnvelope calldata env) external;
    function isRiskEntryUnlocked() external view returns (bool);
    function classifyCall(address target, bytes4 selector) external view returns (ExecutionClass);
    function enforceExecutionPolicy(address target, bytes4 selector) external view;

    /// @notice Gnosis Safe Guard.checkTransaction hook (operation: 0 = Call, 1 = DelegateCall).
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

    function checkAfterExecution(bytes32 txHash, bool success) external pure;
}
