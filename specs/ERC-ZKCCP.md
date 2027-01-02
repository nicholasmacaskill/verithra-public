---
eip: 0000
title: Causal Capability Lease Guard
description: Time-bounded ZK capability lease guard with domain separation, beacon-anchored expiry, ABI-pinned exits, and Safe v1.5 module guard support
author: Nicholas Alexander MacAskill (@nicholasmacaskill)
discussions-to: https://ethereum-magicians.org/t/erc-zkccp-causal-capability-lease-guard/0
status: Draft
type: Standards Track
category: ERC
created: 2027-01-01
requires: 20, 165, 1153, 4626
---

## Abstract

This specification defines a minimal, domain-agnostic smart-account transaction and module guard interface (`ICausalLeaseGuard`) and pluggable zero-knowledge verifier adapter (`ILeaseVerifier`) compatible with [ERC-165](./erc-165.md) and Safe Smart Account `ITransactionGuard` (`0xe6d7a83a`) and `v1.5.0` `IModuleGuard` (`0x58401ed8`) hooks. Rather than relying on retroactive self-reported logs from an unprivileged execution host, a compliant guard enforces forward, time-bounded capability leases directly on-chain. Risk-opening calls revert unless an unexpired capability lease was unlocked by a zero-knowledge proof binding explicit chain- and contract-scoped domain separation (`chainId`, `guardAddress`), authorized circuit and signer commitments (`policyVkHash`, `signerRoot`), a strictly increasing deterministic-cadence public randomness beacon round (`beaconRound`) whose wall-clock timestamp anchors both lease expiry and monotonic cooldowns, a non-deletable sequence chain (`seq`, `prevChain`, `newChain`), and a deterministic policy verdict (`gatePassed`). Failed policy proofs advance the chain, revoke active leases, and enforce a beacon-anchored monotonic cooldown without relayer stretching. Safe self-calls (`to == msg.sender || to == guardedAccount`), `DelegateCall`, and Safe gas refunds unconditionally revert. Risk-reducing calls (`REDUCE_ONLY`) are scoped strictly to explicit audited non-zero `(target, selector)` pairs with zero native value and optional `O(1)` multi-word ABI calldata pinning (`uint16 pinnedWordMask`, pinning both `receiver` and `owner` on raw [ERC-4626](./erc-4626.md) exits); in Mode A (`exposureOracle == address(0)`), `REDUCE_ONLY` exits remain unconditionally live regardless of lease expiry, prover outage, or cooldown lock, while optional Mode B adds post-execution exposure monotonicity (`post <= pre`) using [EIP-1153](./eip-1153.md) transient storage.

## Motivation

Autonomous AI agents, institutional multisigs, and tokenized vaults (such as [ERC-4626](./erc-4626.md) vaults) routinely authorize capital transactions from unprivileged cloud or consumer hosts. Existing smart-account guards face three structural limits:

1. **Retroactive Log Forgery:** Post-hoc zero-knowledge proofs over local host transcripts prove arithmetic consistency over committed bytes, not that failed checks or compromised states were not omitted or fabricated before hashing.
2. **Per-Transaction Proving vs. Exit Deadlock:** Requiring an online zero-knowledge proof on every transaction breaks execution latency and gas budgets, while naive fail-closed guards trap open positions during prover outages, key loss, or beacon partitions.
3. **Self-Admin & Module Bypasses:** Guards that treat Safe self-calls (`setGuard(0)`, `enableModule`) as ordinary transactions or omit Safe `v1.5.0` `IModuleGuard` (`0x58401ed8`) allow guard removal or module-path bypass during any active session.

This ERC resolves all three failure modes via amortized, beacon-anchored capability leases (`O(1)` hot-path `checkTransaction` / `checkModuleTransaction`), unconditional Safe self-call, `DelegateCall`, and Safe gas-refund rejection, multi-word ABI calldata pinning for raw [ERC-4626](./erc-4626.md) exits, Mode A unconditional `REDUCE_ONLY` exit liveness, and optional EIP-1153 transient Mode B exposure monotonicity.

## Specification

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in RFC 2119 and RFC 8174.

### Core Interfaces (`IERC165`, `ILeaseVerifier`, `IExposureOracle`, and `ICausalLeaseGuard` v2.2)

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
    /// @notice Reports an account's aggregate gross risk exposure for Mode B monotonicity (`post <= pre`).
    /// @dev Mode B deployments MUST use a non-reverting share/unit-denominated oracle.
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
        uint16 pinnedWordMask;      // bit i (0..15) == 1 -> word at 4 + i*32 MUST have clean upper 96 bits & equal pinnedAddress (e.g., 0x0006 pins receiver + owner)
        address pinnedAddress;      // Required beneficiary/owner (e.g., guarded Safe)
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
        bool    gatePassed;     // true -> unlock beacon-anchored lease; false -> revoke & beacon-anchored cooldown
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

    function checkModuleTransaction(
        address to,
        uint256 value,
        bytes calldata data,
        uint8 operation,
        address module
    ) external returns (bytes32 moduleTxHash);

    function checkAfterModuleExecution(bytes32 txHash, bool success) external;
}
```

### ERC-165 Interface Detection

Compliant implementations MUST implement [ERC-165](./erc-165.md) `supportsInterface(bytes4)` and MUST return:
- `true` for `0x01ffc9a7` (`type(IERC165).interfaceId`),
- `true` for `0xe6d7a83a` (Safe `ITransactionGuard`: `0x75f0bb52 ^ 0x93271368`),
- `true` for `0x58401ed8` (Safe `v1.5.0` `IModuleGuard`: `0x728c2972 ^ 0x2acc37aa`),
- `true` for `0xa3887158` (`type(ICausalLeaseGuard).interfaceId` v2.2), and
- `false` for `0xffffffff`.

### Initial State & Configuration Requirements

Upon deployment, a compliant guard MUST initialize `lastVerifiedSeq == 0`, `lastBeaconRound == 0`, `lastChainHead == bytes32(0)`, `leaseExpiresAt == 0`, and `cooldownUntil == 0` (fail-closed genesis). Deployment MUST revert if ANY of the following hold:

1. `leaseVerifier == address(0)` (`ZeroAddress`), or `expectedPolicyVkHash == bytes32(0)` or `authorizedSignerRoot == bytes32(0)` (`ZeroCommitment`).
2. `sessionLeaseDuration == 0` or `cooldownDuration == 0` (`ZeroDuration`), or either exceeds `MAX_LEASE_DURATION = MAX_COOLDOWN_DURATION = 365 days` (`DurationOutOfBounds`).
3. `beaconPeriod == 0`, `beaconPeriod > 1 days`, `maxClockSkew > MAX_CLOCK_SKEW = 1 hours`, or `beaconGenesis > type(uint64).max - MAX_LEASE_DURATION - MAX_CLOCK_SKEW` (`InvalidBeaconConfig`).
4. `exposureOracle != address(0)` while `guardedAccount == address(0)` (`ZeroGuardedAccount`).
5. Any policy entry sets `target == address(0)` (`ZeroTarget`), duplicates a `(target, selector)` pair, or explicitly configures `RISK_OPENING` (`DuplicatePolicyEntry`).
6. Any non-`REDUCE_ONLY` policy entry sets any non-zero field of `ReduceOnlyConstraint` (`exactCalldataLength != 0 || pinnedWordMask != 0 || pinnedAddress != address(0)`) (`ConstraintOnNonReduceOnly`).
7. Any `REDUCE_ONLY` policy entry sets `selector == bytes4(0)` (`ZeroSelectorReduceOnly`) or collides with `globalForbiddenSelectors` (`ConflictingSelectorPolicy`).
8. Any `REDUCE_ONLY` policy entry sets `0 < exactCalldataLength < 4` (`InvalidPinOffset`).
9. Any `REDUCE_ONLY` policy entry sets `pinnedWordMask != 0` with `pinnedAddress == address(0)` (`ZeroPinnedAddress`), OR sets `pinnedWordMask != 0` with `exactCalldataLength < 4 + (maxSetBitIndex + 1) * 32` (`InvalidPinOffset`), OR sets `pinnedWordMask == 0` with `pinnedAddress != address(0)` (`InvalidPinOffset`, eliminating silent-disable misconfiguration).

### State-Machine Transition Rules (`submitLeaseProof`)

`submitLeaseProof(bytes calldata proof, LeaseEnvelope calldata env)` is **permissionless** (any relayer or watchdog MAY submit valid passing or failing proofs), MUST enforce non-reentrancy (reverting `ReentrancyBlocked()` on re-entry), MUST guard `block.timestamp <= type(uint64).max - MAX_LEASE_DURATION - MAX_CLOCK_SKEW` against `uint64` arithmetic overflow (`DurationOutOfBounds()`), and MUST validate the following conditions before mutating state:

1. **Domain & Identity Checks:**
   - MUST revert `WrongChainId` if `env.chainId != block.chainid`.
   - MUST revert `WrongGuardAddress` if `env.guardAddress != address(this)`.
   - MUST revert `UnauthorizedPolicyCircuit` if `env.policyVkHash != expectedPolicyVkHash`.
   - MUST revert `UnauthorizedSignerRoot` if `env.signerRoot != authorizedSignerRoot`.
2. **Monotonicity, Anti-Deletion & Beacon-Anchored Freshness:**
   - MUST revert `StaleBeaconRound` if `env.beaconRound <= lastBeaconRound`.
   - MUST compute `beaconTime = beaconGenesis + env.beaconRound * beaconPeriod` using overflow-safe 256-bit arithmetic and MUST revert `BeaconRoundInFuture` if `beaconTime > block.timestamp + maxClockSkew`.
   - MUST revert `MonotonicSequenceGap` if `env.seq != lastVerifiedSeq + 1`.
   - MUST revert `BrokenChainContinuity` if `env.prevChain != lastChainHead`.
   - MUST revert `InvalidChainTransition` if `env.newChain == bytes32(0)` or `env.newChain == env.prevChain`.
   - MUST compute `beaconExpiry = beaconTime + sessionLeaseDuration`. If `env.gatePassed == true`:
     - MUST revert `CooldownLockActive` if `block.timestamp < cooldownUntil`.
     - MUST revert `StaleBeaconProof` if `beaconExpiry <= block.timestamp` (closing withheld-proof replay attacks).
3. **Cryptographic Proof Verification:**
   - MUST invoke `ILeaseVerifier(leaseVerifier).verifyLease(proof, env)` and MUST revert `InvalidProof()` with zero state mutation if it returns `false`.
   - `ILeaseVerifier` adapters MUST cryptographically bind all 9 fields of `LeaseEnvelope` into verified ZK proof public inputs and MUST reject non-canonical prime-field elements (`>= scalarModulus`) and malformed proof lengths by returning `false`.
   - To prevent a compromised host from pre-minting proofs for future `beaconRound` values before their publication time, either the plugged ZK circuit or the stateful policy-coupled hardware attestor MUST cryptographically authenticate the threshold randomness beacon signature (e.g., Drand BLS12-381) for `env.beaconRound` (or pair with an on-chain beacon root).
4. **Atomic State Commit & Event Emission:**
   - MUST set `lastVerifiedSeq = env.seq`, `lastBeaconRound = env.beaconRound`, and `lastChainHead = env.newChain`.
   - If `env.gatePassed == true`: MUST set `leaseExpiresAt = beaconExpiry` and MUST emit `CapabilityLeaseUnlocked(env.seq, env.beaconRound, env.newChain, beaconExpiry)`.
   - If `env.gatePassed == false`: MUST compute `beaconCoolEnd = beaconTime + cooldownDuration`, MUST set `leaseExpiresAt = 0`, MUST update `cooldownUntil = max(cooldownUntil, beaconCoolEnd)` (beacon-anchored monotonic cooldown preventing relayer withholding/stretching), and MUST emit `CooldownLockEnforced(env.seq, env.beaconRound, env.newChain, cooldownUntil)`.

### View & Execution Enforcement Rules

1. **`isRiskEntryUnlocked()`:** MUST return `true` if and only if `block.timestamp < leaseExpiresAt && block.timestamp >= cooldownUntil`.
2. **`classifyCall(address target, bytes4 selector)`:** MUST return `ExecutionClass.FORBIDDEN` if `selector` is globally forbidden; otherwise MUST return `callPolicies[target][selector]` (defaulting to `ExecutionClass.RISK_OPENING`).
3. **`enforceExecutionPolicy(address target, bytes4 selector)`:**
   - If `classifyCall(target, selector) == ExecutionClass.REDUCE_ONLY`, MUST return cleanly without reading `leaseExpiresAt` or `cooldownUntil`.
   - If `FORBIDDEN`, MUST revert `ForbiddenExecution(target, selector)`.
   - Otherwise (`RISK_OPENING`), MUST revert `CooldownLockActive` if `block.timestamp < cooldownUntil`, and MUST revert `CapabilityLeaseInactive` if `block.timestamp >= leaseExpiresAt`.
4. **`checkTransaction(...)` & `checkModuleTransaction(...)`:**
   - MUST revert `DelegateCallForbidden()` unconditionally whenever `operation != 0`.
   - `checkTransaction` MUST revert `GasRefundForbidden()` unconditionally whenever `gasPrice != 0 || gasToken != address(0) || refundReceiver != payable(address(0))` (blocking `Safe.handlePayment` native/[ERC-20](./erc-20.md) treasury drain).
   - If `guardedAccount != address(0)` (in BOTH Mode A and Mode B), MUST revert `UnauthorizedGuardCaller` if `msg.sender != guardedAccount`.
   - MUST derive `selector = data.length >= 4 ? bytes4(data[:4]) : bytes4(0)`.
   - MUST revert `SelfCallForbidden(to, selector)` unconditionally whenever `to == msg.sender || (guardedAccount != address(0) && to == guardedAccount)` (blocking Safe self-admin takeovers such as `setGuard(0)`, `setModuleGuard(0)`, `enableModule`, and owner rotation even during an active lease).
   - If `exposureOracle != address(0)` (Mode B), MUST revert `NestedExecutionBlocked()` if the EIP-1153 transient pending flag is non-zero.
   - If `classifyCall(to, selector) == ExecutionClass.REDUCE_ONLY`:
     - MUST revert `NonZeroValueOnReduceOnly()` if `value != 0`.
     - If `constraint.exactCalldataLength != 0`, MUST revert `CalldataLengthMismatch` unless `data.length == constraint.exactCalldataLength`.
     - For every bit `i` (`0..15`) set in `constraint.pinnedWordMask`, MUST extract the 32-byte ABI word at `4 + i * 32`, MUST revert `DirtyAddressBits()` if `(word >> 160) != 0`, and MUST revert `UnauthorizedRecipient` if `address(uint160(word)) != constraint.pinnedAddress`.
     - If `exposureOracle != address(0)` (Mode B), MUST read `preExposure = exposureOracle.currentExposure(guardedAccount)` and store `(preExposure, pending = 1)` in EIP-1153 transient storage (`tstore`).
     - MUST return cleanly (in Mode A, never reverting due to expiry, cooldown, or prover outage).
   - Otherwise MUST invoke `enforceExecutionPolicy(to, selector)`.
   - On success, `checkModuleTransaction` returns `bytes32(0)` (Mode B state is carried via EIP-1153 transient storage rather than `moduleTxHash`).
5. **`checkAfterExecution(bytes32 txHash, bool success)` & `checkAfterModuleExecution(bytes32 txHash, bool success)`:**
   - In Mode A (`exposureOracle == address(0)`), MUST return immediately with zero storage reads or writes.
   - In Mode B (`exposureOracle != address(0)`), MUST verify `msg.sender == guardedAccount` (`UnauthorizedGuardCaller`); if the EIP-1153 transient pending flag is `0` (e.g., after a `RISK_OPENING` call), MUST return immediately without calling `exposureOracle`; otherwise MUST clear the transient pending flag to `0`, read `postExposure = exposureOracle.currentExposure(guardedAccount)`, and MUST revert `ExposureIncreased(preExposure, postExposure)` if `postExposure > preExposure`.
6. **Deployer Policy Requirements:** Deployers MUST NOT classify generic batch/router selectors (`multicall`, `batch`, `execute`, `multiSend`) or [ERC-20](./erc-20.md) `approve`/`permit` as `REDUCE_ONLY`. Raw [ERC-4626](./erc-4626.md) `withdraw(uint256,address,address)` and `redeem(uint256,address,address)` selectors MUST either configure a v2.2 `ReduceOnlyConstraint` with `exactCalldataLength = 100`, `pinnedWordMask = 0x0006` (pinning BOTH `receiver` at word 1 AND `owner` at word 2), and `pinnedAddress = safe`, or route through an audited recipient-locked wrapper. Production Safe `v1.5.0+` deployments with enabled modules MUST attach the guard to BOTH `setGuard` and `setModuleGuard`.

## Rationale

- **Unconditional Safe Self-Call Blocking & Safe `v1.5.0` `IModuleGuard`:** Blocking `to == msg.sender || to == guardedAccount` prevents a compromised hot signer from calling `setGuard(address(0))` or `enableModule` during an active lease window, while implementing `IModuleGuard` (`0x58401ed8`) closes module-path bypasses on Safe `v1.5.0`. (Deployments requiring emergency guard rotation should route ownership through a dedicated external governance timelock or Safe migration module rather than self-calls from the hot session.)
- **EIP-1153 Transient Storage for Mode B:** Storing Mode B's pending lock and pre-exposure snapshot in Cancun `tload`/`tstore` transient slots eliminates persistent cross-transaction `NestedExecutionBlocked` lockups even if a non-Safe wrapper omits `checkAfterExecution`, while cutting Mode B exit gas by ~25,000 gas.
- **Beacon-Anchored Monotonic Cooldowns (`max(cooldownUntil, beaconTime + cooldownDuration)`):** Eliminates permissionless relayer cooldown-stretching griefing (withholding failed proofs cannot push `cooldownUntil` arbitrarily into the future) while ensuring older failed proofs cannot shorten an active longer cooldown.
- **Multi-Word `uint16 pinnedWordMask` (`0x0006` for ERC-4626):** Pinning word 1 (`receiver`) alone leaves word 2 (`owner`) unvalidated, allowing third-party share-allowance liquidations during lockdown. A 16-bit word mask fits in the same 32-byte slot as `uint32 exactCalldataLength` + `address pinnedAddress` and pins both `receiver` and `owner` in `O(1)` gas.
- **Strict Canonical 7-Input Adapters (`PlonkLeaseAdapter` & `UltraHonkLeaseAdapter`):** Packing `(DOMAIN_TAG, chainId, guardAddress, policyVkHash)` via `keccak256(...) >> 3` supports arbitrary 256-bit `policyVkHash` commitments (eliminating `81.1%` silent modulus-bricking probability) while enforcing `< BN254_R` on `signerRoot`, `prevChain`, and `newChain`.

## Backwards Compatibility

- **Safe Smart Accounts (`>= v1.3.0`, including `v1.4.1` and `v1.5.0`):** `checkTransaction` (`0x75f0bb52`) and `checkAfterExecution` (`0x93271368`) match Safe's `ITransactionGuard` ABI verbatim (`0xe6d7a83a`), and `checkModuleTransaction` (`0x728c2972`) and `checkAfterModuleExecution` (`0x2acc37aa`) match Safe `v1.5.0`'s `IModuleGuard` ABI verbatim (`0x58401ed8`), passing both `GS300` and `GS301` checks.
- **Cancun EVM Requirement (Mode B):** Mode B uses EIP-1153 `TLOAD`/`TSTORE` opcodes (active on Ethereum Mainnet, Base, Polygon PoS, Arbitrum, and Optimism since Cancun). Mode A never touches `TLOAD`/`TSTORE`.
- **Safe `MultiSend` Trade-Off:** Because `DelegateCall` (`operation != 0`) is unconditionally rejected, Safe `MultiSend` delegate-call batching is unsupported; atomic batching should use audited call-only wrapper contracts.

## Test Cases

Normative test vectors verifying all state transitions, [ERC-165](./erc-165.md) Safe `v1.5.0` `setGuard` (`0xe6d7a83a`) and `setModuleGuard` (`0x58401ed8`) acceptance, Safe self-call blocking (`SelfCallForbidden`), Safe gas-refund and payable-value drain rejection, withheld/future beacon rejection, beacon-anchored monotonic cooldown immunity to relayer stretching, constructor boundary checks, 7-input non-canonical `>= BN254_R` adapter rejection, v2.2 multi-word ABI pinning (`receiver` + `owner`), EIP-1153 transient Mode B monotonicity & lock reset, stateful adversarial invariant fuzzing (`128,000` calls / `512,000` checks), and `21/21` symbolic Halmos Z3 proofs (`INV-1..21`, including arbitrary-state `vm.store` bytecode induction `INV-18..21` over Slots `0..3` with `bounds: []`) are provided in `standards/erc-zkccp-core/test/` (`CausalLeaseGuard.t.sol`, `CausalLeaseGuardInvariant.t.sol`, and `CausalLeaseGuardSymbolic.t.sol`). Unified unbounded trace-induction formal proofs (`29/29` theorems over arbitrary mixed finite traces, `0` `sorry`, `0` custom axioms) are machine-checked in Lean 4 (`v4.14.0`) under `standards/erc-zkccp-core/formal/` (`ErcZkccp/Model.lean`, `ErcZkccp/Theorems.lean`, and `ErcZkccp/VerifyAxioms.lean`).

## Reference Implementation

The `CC0-1.0` reference core contracts (`ICausalLeaseGuard.sol` and `CausalLeaseGuard.sol`) are maintained in `standards/erc-zkccp-core/src/`, and the reference pluggable verifier adapters (`PlonkLeaseAdapter.sol` and `UltraHonkLeaseAdapter.sol`) are maintained in `standards/erc-zkccp-core/src/adapters/` (structured for direct inclusion under `../assets/erc-XXXX/` upon EIP number assignment).

## Security Considerations

1. **Unconditional Self-Call Lockout & Guard Rotation Planning:** Because `to == msg.sender || to == guardedAccount` reverts with `SelfCallForbidden`, installing `CausalLeaseGuard` permanently prevents self-calls (`setGuard(0)`, `setModuleGuard(0)`, `enableModule`, owner rotation) through guarded paths. Deployers intending future guard upgrades or Safe owner rotation should verify their recovery architecture before installation (e.g., an audited timelock recovery architecture or finite-lifetime vault migration).
2. **Legacy Safe `v1.3.0`/`v1.4.1` Module Risk:** Safe `v1.3.0` and `v1.4.1` lack `IModuleGuard` (`0x58401ed8`), so enabled modules bypass `ITransactionGuard` on pre-`v1.5.0` Safes. Deployments on Safe `< v1.5.0` should disable all Safe Modules prior to attaching the guard.
3. **v2.2 Multi-Word [ERC-4626](./erc-4626.md) Calldata Pinning Residual Risks:** Pinning `exactCalldataLength = 100` and `pinnedWordMask = 0x0006` guarantees `receiver == safe` and `owner == safe` with clean upper 96 bits, closing arbitrary-recipient drains, trailing-byte smuggling, and third-party share-allowance liquidations. However, word 0 (`assets`/`shares`) remains unpinned, target vaults are assumed non-malicious and non-upgradeable (no [ERC-777](./erc-777.md)/callback drain), and a compromised hot signer may still grief exits via repeated sub-optimal/MEV-sandwiched `REDUCE_ONLY` withdrawals during lockdown.
4. **Mode B `IExposureOracle` Liveness & Manipulation Trade-Off:** Unconditional exit liveness (Theorem 3) holds strictly in **Mode A** (`exposureOracle == address(0)`). In Mode B, every `REDUCE_ONLY` exit invokes `exposureOracle.currentExposure(guardedAccount)` twice; if an immutable oracle reverts (e.g., stale price feed or paused protocol) or ticks upward by even 1 wei during an exit (e.g., lazy interest/funding accrual or spot-price donation), emergency exits revert during lockdown. Mode B deployments should use non-reverting, share/unit-denominated exposure oracles rather than USD spot-price or lazily-accrued debt feeds.
5. **Adapter & Underlying Circuit Soundness:** Guard state-machine proofs abstract `ILeaseVerifier` as a sound boolean oracle. Deployers should independently audit both the concrete `ILeaseVerifier` adapter and the underlying ZK circuit to confirm all 9 `LeaseEnvelope` fields, policy ceilings, and threshold beacon signatures are cryptographically constrained with zero under-constrained public inputs.
6. **Hardware Signer Equivocation & Sensor Boundaries:** Under full host user-space compromise, preventing equivocation on a failed sequence index `seq = k` requires a stateful, monotonic, policy-coupled hardware attestor / TEE; stateless signing enclaves protect against key extraction and post-signing log forgery rather than arbitrary live signing-oracle misuse. Similarly, this guard bounds unauthorized on-chain risk-opening to lease duration plus beacon propagation delay, finality lag, and `maxClockSkew`, and does not defend against physical enclave decapping, microarchitectural side-channels, or synthetic sensor spoofing prior to hardware signing.

## Copyright

Copyright and related rights waived via [CC0](../LICENSE.md).
