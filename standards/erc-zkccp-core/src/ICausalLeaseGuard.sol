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
///         transaction so `checkAfterExecution` / `checkAfterModuleExecution` can enforce semantic
///         risk monotonicity (`post <= pre`). Mode B deployments MUST use a non-reverting,
///         share/unit-denominated oracle whose value cannot rise during an honest exit.
interface IExposureOracle {
    function currentExposure(address account) external view returns (uint256);
}

/// @title ICausalLeaseGuard (Domain-Agnostic Causal Capability Lease Guard Interface v2.2)
/// @notice Pure, application-agnostic capability lease guard for Gnosis Safe (>= v1.3.0, including
///         ERC-165 GuardManager `ITransactionGuard` 0xe6d7a83a and Safe v1.5.0 `IModuleGuard`
///         0x58401ed8) and tokenized ERC-4626 vaults.
///         v2.2 enforces unconditional Safe self-call blocking (`SelfCallForbidden`), Safe v1.5.0
///         `IModuleGuard` parity, EIP-1153 transient Mode B snapshots (zero cross-tx lockup),
///         beacon-anchored monotonic cooldowns, and multi-word `uint16 pinnedWordMask` ABI pinning
///         (e.g., `0x0006` pinning both `receiver` and `owner` on raw ERC-4626 `withdraw`/`redeem`).
interface ICausalLeaseGuard is IERC165 {
    enum ExecutionClass {
        RISK_OPENING,
        REDUCE_ONLY,
        FORBIDDEN
    }

    /// @notice O(1) multi-word ABI calldata constraint enforced on REDUCE_ONLY calls.
    ///         - `exactCalldataLength`: 0 disables length check; >0 enforces `data.length == exactCalldataLength`
    ///           (blocking dynamic multicall payloads and trailing-byte smuggling).
    ///         - `pinnedWordMask`: bit `i` (0..15) == 1 requires the 32-byte ABI word at `4 + i * 32`
    ///           to have zero upper 96 bits (`word >> 160 == 0`) and equal `pinnedAddress`
    ///           (e.g., `0x0006` pins BOTH word 1 `receiver` and word 2 `owner` on ERC-4626).
    struct ReduceOnlyConstraint {
        uint32 exactCalldataLength;
        uint16 pinnedWordMask;
        address pinnedAddress;
    }

    /// @notice Explicit (target, selector) policy entry with optional O(1) ABI calldata constraint.
    struct PolicyEntry {
        address target;
        bytes4 selector;
        ExecutionClass executionClass;
        ReduceOnlyConstraint constraint;
    }

    /// @notice Optional account-binding & semantic exposure-monotonicity configuration:
    ///         - Mode A (`exposureOracle == address(0)`): zero-storage unconditional exit liveness;
    ///           if `guardedAccount != address(0)`, callers are restricted to `guardedAccount`.
    ///         - Mode B (`exposureOracle != address(0)`): requires `guardedAccount != address(0)` and
    ///           enforces `post <= pre` in `checkAfterExecution` / `checkAfterModuleExecution` using
    ///           EIP-1153 transient storage.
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
    error SelfCallForbidden(address target, bytes4 selector);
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

    /// @notice Gnosis Safe v1.5.0 IModuleGuard.checkModuleTransaction hook (selector 0x728c2972).
    function checkModuleTransaction(
        address to,
        uint256 value,
        bytes calldata data,
        uint8 operation,
        address module
    ) external returns (bytes32 moduleTxHash);

    /// @notice Gnosis Safe v1.5.0 IModuleGuard.checkAfterModuleExecution hook (selector 0x2acc37aa).
    function checkAfterModuleExecution(bytes32 txHash, bool success) external;
}
