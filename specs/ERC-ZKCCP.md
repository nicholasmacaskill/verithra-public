---
title: Causal Capability Lease Guard
description: Time-bounded ZK capability lease guard with domain separation, beacon-anchored expiry, ABI-pinned reduce-only liveness, semantic exposure monotonicity, and DelegateCall rejection
author: Nicholas Alexander MacAskill (@nicholasmacaskill)
status: Draft
type: Standards Track
category: ERC
created: 2027-01-01
requires: 165
---

## Abstract

This specification defines a minimal, domain-agnostic smart-account transaction guard interface (`ICausalLeaseGuard`) and pluggable zero-knowledge verifier adapter (`ILeaseVerifier`) compatible with [ERC-165](./eip-165.md) and Safe Smart Account transaction guards (`checkTransaction` / `checkAfterExecution`). Rather than relying on retroactive self-reported logs from an unprivileged execution host, a compliant guard enforces forward, time-bounded capability leases directly on-chain. Risk-opening calls revert unless an unexpired capability lease was unlocked by a zero-knowledge proof binding explicit chain- and contract-scoped domain separation (`chainId`, `guardAddress`), authorized circuit and signer commitments (`policyVkHash`, `signerRoot`), a strictly increasing deterministic-cadence public randomness beacon round (`beaconRound`) whose wall-clock timestamp anchors lease expiry, a non-deletable monotonic sequence chain (`seq`, `prevChain`, `newChain`), and a deterministic policy verdict (`gatePassed`). Failed policy proofs advance the chain, revoke active leases, and trigger a mandatory cooldown lock. Risk-reducing calls (`REDUCE_ONLY`) are scoped strictly to explicit audited non-zero `(target, selector)` pairs with zero native value and zero gas refunds, remaining unconditionally executable regardless of lease expiry, prover outage, or cooldown lock.

## Motivation

Autonomous AI agents, institutional multisigs, and tokenized vaults (such as [ERC-4626](./eip-4626.md) vaults) routinely authorize capital transactions from unprivileged cloud or consumer hosts. Existing smart-account guards face two structural limits:

1. **Retroactive Log Forgery:** Post-hoc zero-knowledge proofs over local host transcripts prove arithmetic consistency over committed bytes, not that failed checks or compromised states were not omitted or fabricated before hashing.
2. **Per-Transaction Proving vs. Exit Deadlock:** Requiring an online zero-knowledge proof on every transaction breaks execution latency and gas budgets, while naive fail-closed guards trap open positions during prover outages, key loss, or beacon partitions.

This ERC resolves both failure modes via amortized, beacon-anchored capability leases (`O(1)` hot-path `checkTransaction`) paired with target-scoped unconditional `REDUCE_ONLY` exit liveness, unconditional `DelegateCall` rejection, and unconditional Safe gas-refund blocking during guarded execution.

## Specification

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in RFC 2119 and RFC 8174.

### Core Interfaces (`IERC165`, `ILeaseVerifier`, `IExposureOracle`, and `ICausalLeaseGuard` v2.0)

```solidity
// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.27;

interface IERC165 {
    function supportsInterface(bytes4 interfaceId) external view returns (bool);
}

interface ILeaseVerifier {
    /// @notice Verifies a ZK proof binding all 9 fields of LeaseEnvelope.
    /// @dev Implementations MUST reject non-canonical scalar-field encodings (>= curve scalar modulus)
    ///      and invalid proof lengths so mempool relayers cannot malleate envelope fields.
    function verifyLease(
        bytes calldata proof,
        ICausalLeaseGuard.LeaseEnvelope calldata env
    ) external view returns (bool);
}

interface IExposureOracle {
    /// @notice Reports an account's aggregate gross risk exposure for post-execution monotonicity (`post <= pre`).
    function currentExposure(address account) external view returns (uint256);
}

interface ICausalLeaseGuard is IERC165 {
    enum ExecutionClass {
        RISK_OPENING,
        REDUCE_ONLY,
        FORBIDDEN
    }

    struct ReduceOnlyConstraint {
        uint32 exactCalldataLength; // 0 = unconstrained; >0 = MUST equal data.length (anti-smuggling)
        bool pinAddressWord;        // true = ABI word at 4 + pinnedWordIndex*32 MUST equal pinnedAddress with clean upper 96 bits
        uint8 pinnedWordIndex;      // e.g., 1 for ERC-4626 withdraw(assets, receiver, owner)
        address pinnedAddress;      // Required beneficiary (e.g., guarded Safe)
    }

    struct PolicyEntry {
        address target;
        bytes4 selector;
        ExecutionClass executionClass;
        ReduceOnlyConstraint constraint;
    }

    struct SemanticConfig {
        address guardedAccount;
        IExposureOracle exposureOracle;
    }

    struct BeaconConfig {
        uint64 genesis;
        uint64 period;
        uint64 maxClockSkew;
    }

    struct LeaseEnvelope {
        uint256 chainId;        // MUST equal block.chainid
        address guardAddress;   // MUST equal address(this)
        bytes32 policyVkHash;   // Authorized ZK circuit / policy commitment
        bytes32 signerRoot;     // Enrolled hardware or MPC signer root (crypto-agile)
        uint64  beaconRound;    // Strictly increasing public randomness beacon round
        uint64  seq;            // Strictly monotonic anti-deletion sequence counter
        bytes32 prevChain;      // Previous verified chain head
        bytes32 newChain;       // New non-zero chain head != prevChain
        bool    gatePassed;     // true -> unlock beacon-anchored lease; false -> revoke & cooldown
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

    function submitLeaseProof(bytes calldata proof, LeaseEnvelope calldata env) external;
    function isRiskEntryUnlocked() external view returns (bool);
    function classifyCall(address target, bytes4 selector) external view returns (ExecutionClass);
    function getReduceOnlyConstraint(address target, bytes4 selector) external view returns (ReduceOnlyConstraint memory);
    function enforceExecutionPolicy(address target, bytes4 selector) external view;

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

    function checkAfterExecution(bytes32 txHash, bool success) external;
}
```

### ERC-165 Interface Detection

Compliant implementations MUST implement [ERC-165](./eip-165.md) `supportsInterface(bytes4)` and MUST return:
- `true` for `0x01ffc9a7` (`type(IERC165).interfaceId`),
- `true` for `0xe6d7a83a` (Safe `ITransactionGuard`: `0x75f0bb52 ^ 0x93271368`),
- `true` for `0xfbc86f80` (`type(ICausalLeaseGuard).interfaceId` v2.0), and
- `false` for `0xffffffff`.

### Initial State & Configuration Requirements

Upon deployment, a compliant guard MUST initialize `lastVerifiedSeq == 0`, `lastBeaconRound == 0`, `lastChainHead == bytes32(0)`, `leaseExpiresAt == 0`, and `cooldownUntil == 0` (fail-closed genesis). Deployment MUST revert if `leaseVerifier == address(0)` (`ZeroAddress`), `expectedPolicyVkHash == bytes32(0)` or `authorizedSignerRoot == bytes32(0)` (`ZeroCommitment`), `sessionLeaseDuration == 0` or `cooldownDuration == 0` (`ZeroDuration`), durations exceed safe upper bounds (`DurationOutOfBounds`, `<= 365 days`), `beaconPeriod == 0`, `beaconPeriod > 1 days`, or `maxClockSkew > 1 hours` (`InvalidBeaconConfig`), any policy entry targets `address(0)` (`ZeroTarget`), any policy entry duplicates an existing `(target, selector)` or explicitly sets `RISK_OPENING` (`DuplicatePolicyEntry`), any `REDUCE_ONLY` entry sets `selector == bytes4(0)` (`ZeroSelectorReduceOnly`), or any `REDUCE_ONLY` entry collides with a globally forbidden selector (`ConflictingSelectorPolicy`).

### State-Machine Transition Rules (`submitLeaseProof`)

`submitLeaseProof(bytes calldata proof, LeaseEnvelope calldata env)` is **permissionless** (any relayer or watchdog may submit valid passing or failing proofs), MUST enforce non-reentrancy (reverting with `ReentrancyBlocked()` on re-entry), MUST guard `block.timestamp` against `uint64` arithmetic overflow (`DurationOutOfBounds()`), and MUST validate the following conditions before mutating state:

1. **Domain & Identity Checks:**
   - Revert `WrongChainId` if `env.chainId != block.chainid`.
   - Revert `WrongGuardAddress` if `env.guardAddress != address(this)`.
   - Revert `UnauthorizedPolicyCircuit` if `env.policyVkHash != expectedPolicyVkHash`.
   - Revert `UnauthorizedSignerRoot` if `env.signerRoot != authorizedSignerRoot`.
2. **Monotonicity, Anti-Deletion & Beacon-Anchored Freshness:**
   - Revert `StaleBeaconRound` if `env.beaconRound <= lastBeaconRound`.
   - Compute `beaconTime = beaconGenesis + env.beaconRound * beaconPeriod` using overflow-safe 256-bit arithmetic. Revert `BeaconRoundInFuture` if `beaconTime > block.timestamp + maxClockSkew`.
   - Revert `MonotonicSequenceGap` if `env.seq != lastVerifiedSeq + 1`.
   - Revert `BrokenChainContinuity` if `env.prevChain != lastChainHead`.
   - Revert `InvalidChainTransition` if `env.newChain == bytes32(0)` or `env.newChain == env.prevChain`.
   - Compute `beaconExpiry = beaconTime + sessionLeaseDuration`. If `env.gatePassed == true`:
     - Revert `CooldownLockActive` if `block.timestamp < cooldownUntil`.
     - Revert `StaleBeaconProof` if `beaconExpiry <= block.timestamp` (closing withheld-proof replay attacks).
3. **Cryptographic Proof Verification:**
   - Invoke `ILeaseVerifier(leaseVerifier).verifyLease(proof, env)`. If it returns `false`, revert `InvalidProof()` with zero state mutation.
   - `ILeaseVerifier` adapters MUST cryptographically bind all 9 fields of `LeaseEnvelope` into verified ZK proof public inputs and MUST reject non-canonical prime-field elements (`>= scalarModulus`) and malformed proof lengths by returning `false`.
   - To prevent a compromised host from pre-minting proofs for future `beaconRound` values before their publication time, either the plugged ZK circuit or the stateful policy-coupled hardware attestor MUST cryptographically authenticate the threshold randomness beacon signature (e.g., Drand BLS12-381) for `env.beaconRound` (or pair with an on-chain beacon root).
4. **Atomic State Commit & Event Emission:**
   - Set `lastVerifiedSeq = env.seq`, `lastBeaconRound = env.beaconRound`, and `lastChainHead = env.newChain`.
   - If `env.gatePassed == true`: set `leaseExpiresAt = beaconExpiry` and emit `CapabilityLeaseUnlocked(env.seq, env.beaconRound, env.newChain, beaconExpiry)`.
   - If `env.gatePassed == false`: set `leaseExpiresAt = 0`, set `cooldownUntil = block.timestamp + cooldownDuration` (intentional fail-safe circuit-breaker revocation/extension even during an active lease or cooldown), and emit `CooldownLockEnforced(env.seq, env.beaconRound, env.newChain, cooldownUntil)`.

### View & Execution Enforcement Rules

1. **`isRiskEntryUnlocked()`:** MUST return `true` if and only if `block.timestamp < leaseExpiresAt && block.timestamp >= cooldownUntil`.
2. **`classifyCall(address target, bytes4 selector)`:** MUST return `ExecutionClass.FORBIDDEN` if `selector` is globally forbidden (global `FORBIDDEN` overrides all target entries); otherwise MUST return `callPolicies[target][selector]` (defaulting to `ExecutionClass.RISK_OPENING`).
3. **`enforceExecutionPolicy(address target, bytes4 selector)`:**
   - If `classifyCall(target, selector) == ExecutionClass.REDUCE_ONLY`, MUST return cleanly without reading `leaseExpiresAt` or `cooldownUntil`.
   - If `FORBIDDEN`, MUST revert `ForbiddenExecution(target, selector)`.
   - Otherwise (`RISK_OPENING`), MUST revert `CooldownLockActive` if `block.timestamp < cooldownUntil`, and MUST revert `CapabilityLeaseInactive` if `block.timestamp >= leaseExpiresAt`.
4. **`checkTransaction(...)`:**
   - MUST revert `DelegateCallForbidden()` unconditionally whenever `operation != 0`.
   - MUST revert `GasRefundForbidden()` unconditionally whenever `gasPrice != 0 || gasToken != address(0) || refundReceiver != payable(address(0))` (blocking `Safe.handlePayment` native/[ERC-20](./eip-20.md) treasury drain even during lockdown or `REDUCE_ONLY` exits).
   - If `exposureOracle != address(0)` (Mode B), MUST revert `UnauthorizedGuardCaller` if `msg.sender != guardedAccount`, and MUST revert `NestedExecutionBlocked` if a prior `REDUCE_ONLY` execution has not completed `checkAfterExecution`.
   - MUST derive `selector = data.length >= 4 ? bytes4(data[:4]) : bytes4(0)`.
   - If `classifyCall(to, selector) == ExecutionClass.REDUCE_ONLY`:
     - MUST revert `NonZeroValueOnReduceOnly()` if `value != 0`.
     - If `constraint.exactCalldataLength != 0`, MUST revert `CalldataLengthMismatch` unless `data.length == constraint.exactCalldataLength` (closing trailing-byte and dynamic multicall smuggling).
     - If `constraint.pinAddressWord == true`, MUST extract the 32-byte ABI word at `4 + constraint.pinnedWordIndex * 32`, revert `DirtyAddressBits()` if `(word >> 160) != 0`, and revert `UnauthorizedRecipient` if `address(uint160(word)) != constraint.pinnedAddress` (enabling raw [ERC-4626](./eip-4626.md) `withdraw`/`redeem` pinned to the Safe without wrapper contracts).
     - If `exposureOracle != address(0)`, MUST snapshot `_preExposureSnapshot = exposureOracle.currentExposure(guardedAccount)` and set `_pendingMonotonicCheck = true`.
     - Otherwise MUST return cleanly (never reverting due to expiry, cooldown, or prover outage).
   - Otherwise MUST invoke `enforceExecutionPolicy(to, selector)`.
5. **`checkAfterExecution(bytes32 txHash, bool success)`:**
   - In Mode A (`exposureOracle == address(0)`), returns immediately with zero storage writes.
   - In Mode B (`exposureOracle != address(0)`), MUST verify `msg.sender == guardedAccount`, clear `_pendingMonotonicCheck = false` if active, read `postExposure = exposureOracle.currentExposure(guardedAccount)`, and revert `ExposureIncreased(_preExposureSnapshot, postExposure)` if `postExposure > _preExposureSnapshot`.
6. **Deployer Policy Constraints (`MUST NOT`):** Deployers MUST NOT classify generic batch/router selectors (`multicall`, `batch`, `execute`, `multiSend`) or token `approve`/`permit` as `REDUCE_ONLY`. Raw [ERC-4626](./eip-4626.md) `withdraw(uint256,address,address)` / `redeem(uint256,address,address)` selectors MUST either configure a v2.0 `ReduceOnlyConstraint` (`exactCalldataLength = 100`, `pinAddressWord = true`, `pinnedWordIndex = 1`, `pinnedAddress = safe`) or route through an audited recipient-locked wrapper.

## Rationale

- **Explicit Chain- and Contract-Scoped Domain Separation:** Binding `chainId` and `guardAddress` at both the guard and `ILeaseVerifier` adapter layers eliminates cross-chain, hard-fork, and cross-vault proof replay even when one hardware key administers multiple accounts.
- **Beacon-Anchored Lease Expiry (`beaconTime + sessionLeaseDuration`):** Anchoring expiry to a deterministic-cadence randomness beacon (e.g., League of Entropy drand Quicknet) bounds withheld-proof exposure strictly to lease duration plus beacon propagation delay and finality lag in `O(1)` gas without trusting an external timestamp oracle.
- **Strict Canonical Field Checks in Prime-Field Adapters:** Silently reducing 256-bit `bytes32` commitments modulo `BN254_R` allows permissionless mempool front-runners to add multiples of `BN254_R` to `env.newChain`, poisoning `lastChainHead`. Rejecting non-canonical inputs (`>= BN254_R`) eliminates field-aliasing malleability completely.
- **Unconditional Safe Gas-Refund & Payable-Value Blocking:** Safe's `execTransaction` executes `handlePayment` whenever `gasPrice > 0`, even if the inner call reverts. Rejecting non-zero `gasPrice`, `gasToken`, `refundReceiver`, and `value > 0` on `REDUCE_ONLY` calls closes treasury-drain bypasses during lockdown while keeping standard `0`-refund exits live.
- **Immutable Policy Tables & Crypto-Agility:** Keeping `callPolicies` and `globalForbiddenSelectors` immutable eliminates guard-admin hijack vectors (policy rotation occurs via Safe multisig `setGuard`), while delegating proof verification to `ILeaseVerifier` supports Groth16, Universal PLONK, UltraHonk, and future post-quantum verifiers without changing guard semantics.

## Backwards Compatibility

- **Safe Smart Accounts (`>= v1.3.0`, including `v1.4.1` and `v1.5.0`):** `checkTransaction` (`0x75f0bb52`) and `checkAfterExecution` (`0x93271368`) match Safe's `ITransactionGuard` ABI verbatim (`uint8 operation` is ABI-identical to Safe's `Enum.Operation`; `bytes memory signatures` matches Safe's stack-safe signature encoding). Implementing [ERC-165](./eip-165.md) `supportsInterface(0xe6d7a83a)` ensures `Safe.setGuard(address(guard))` passes the `GS300` guard check on Safe `v1.4.0+` and `v1.5.0`.
- **Safe `MultiSend` Trade-Off:** Because `DelegateCall` (`operation != 0`) is unconditionally rejected to protect guard storage, Safe `MultiSend` / `MultiSendCallOnly` delegate-call batching is intentionally unsupported; atomic batching should be routed through dedicated audited call-only wrapper contracts.
- **Safe Modules (`IModuleGuard`):** Safe Modules (`execTransactionFromModule`) bypass `ITransactionGuard` on Safe `v1.3.0`/`v1.4.1`. Deployments using Safe Modules should disable unvetted modules or pair this guard with a Safe `v1.5.0` `IModuleGuard` (`0x58401ed8`).

## Test Cases

Normative test vectors verifying all state transitions, [ERC-165](./eip-165.md) Safe `v1.5.0` `setGuard` acceptance, Safe `gasPrice`/`gasToken`/`refundReceiver` and payable `value` drain rejection, withheld/future beacon rejection, constructor boundary checks, non-canonical `>= BN254_R` adapter rejection, v2.0 ABI calldata length/clean-bits recipient pinning, Mode B `checkAfterExecution` exposure monotonicity and anti-nesting, stateful adversarial invariant fuzzing (`128,000` calls), and `17/17` symbolic Z3 proofs over a 1–2 transaction horizon from `setUp()` with unbounded 256-bit symbolic inputs (`bounds: []`) are provided alongside the reference contracts in `standards/erc-zkccp-core/test/` (`CausalLeaseGuard.t.sol`, `CausalLeaseGuardInvariant.t.sol`, and `CausalLeaseGuardSymbolic.t.sol`). Unbounded trace-induction formal proofs (`25/25` theorems over arbitrary finite traces, `0` `sorry`, `0` custom axioms) are machine-checked in Lean 4 (`v4.14.0`) under `standards/erc-zkccp-core/formal/` (`ErcZkccp/Model.lean`, `ErcZkccp/Theorems.lean`, and `ErcZkccp/VerifyAxioms.lean`).

## Reference Implementation

The `CC0-1.0` reference contracts (`ICausalLeaseGuard.sol`, `CausalLeaseGuard.sol`, `PlonkLeaseAdapter.sol`, and `UltraHonkLeaseAdapter.sol`) are maintained in `standards/erc-zkccp-core/src/` (and are structured for direct inclusion under `../assets/erc-XXXX/` upon EIP number assignment).

## Security Considerations

1. **Safe Governance & Self-Call Separation:** Because unregistered calls default to `RISK_OPENING`, a compromised execution host holding Safe signing authority during an active lease could invoke `to == safe` with Safe admin selectors (`setGuard`, `setModuleGuard`, `enableModule`, `setFallbackHandler`, `addOwnerWithThreshold`, `removeOwner`, `swapOwner`, `changeThreshold`) unless Safe self-calls are included in `globalForbiddenSelectors` or gated behind cold governance signers / timelocks separate from the hot execution host.
2. **Safe Modules Bypass `ITransactionGuard`:** Any enabled Safe Module can bypass `checkTransaction` on Safe `v1.3.0`/`v1.4.1`. Production deployments MUST audit or disable Safe Modules and enforce `IModuleGuard` on Safe `v1.5.0+`.
3. **Multicall, Router & Arbitrary-Recipient Withdrawal Smuggling:** Because `checkTransaction` inspects `(to, data[0:4])` rather than arbitrary nested calldata, deployers MUST NOT whitelist multicall/router/approval selectors or unconstrained [ERC-4626](./eip-4626.md) `withdraw`/`redeem` targets as `REDUCE_ONLY`.
4. **Adapter & Underlying Circuit Soundness:** Guard state-machine proofs abstract `ILeaseVerifier` as a sound boolean oracle. Deployers MUST independently audit both the concrete `ILeaseVerifier` adapter and the underlying ZK circuit to verify that all 9 `LeaseEnvelope` fields are constrained with zero under-constrained public inputs.
5. **Hardware Signer Equivocation & Sensor Boundaries:** Under full host user-space compromise, preventing equivocation on a failed sequence index `seq = k` requires a stateful, monotonic, policy-coupled hardware attestor / TEE; stateless signing enclaves (such as consumer Secure Enclave APIs without custom policy execution) protect against key extraction and post-signing log forgery rather than arbitrary live signing-oracle misuse. Similarly, this guard bounds unauthorized on-chain risk-opening to lease duration plus beacon propagation delay and finality lag, and does not defend against physical enclave decapping, microarchitectural side-channels, or synthetic sensor spoofing prior to hardware signing.

## Copyright

Copyright and related rights waived via [CC0](../LICENSE.md).
