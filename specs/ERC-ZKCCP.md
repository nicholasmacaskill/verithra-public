---
title: Proof-Gated Execution Capability Guard for Autonomous Vaults and Agents
description: Pre-execution zero-knowledge capability leases with monotonic anti-deletion chaining, mandatory cooldown locks, and unconditional reduce-only exit liveness.
author: Nicholas Alexander MacAskill (@nicholasmacaskill)
status: Draft
type: Standards Track
category: ERC
created: 2027-01-01
requires: 165, 4626
---

## Abstract

This ERC defines a standard smart-contract interface (`IERC_ZKCCP_Guard`) and Gnosis Safe / ERC-4626 guard adapter for **Causal Capability Proofs (ZK-CCP)**. Instead of relying on retroactive self-reported logs from an unconstrained trading workstation or AI-agent host, a ZK-CCP guard enforces **pre-execution cryptographic capability leases** directly in EVM bytecode outside the host OS. Risk-opening transactions revert unless an unexpired session lease was unlocked by a verified zero-knowledge proof binding (1) a registered hardware attestation key (e.g., Secure Enclave / TEE), (2) an unpredictable public randomness beacon round (e.g., Drand League of Entropy), (3) a strict non-deletable monotonic sequence chain, and (4) deterministic in-circuit policy compliance. Failed policy proofs advance the monotonic chain and trigger a mandatory cooldown lock revoking risk-opening authority. Crucially, **risk-reducing and withdrawal calls (`reduceOnly`) MUST remain unconditionally executable** regardless of lease expiry, prover downtime, or active cooldown.

## Motivation

Autonomous trading systems, AI agents, and quantitative vaults increasingly hold signing authority over on-chain capital. Existing governance patterns fail under two well-known adversarial limits:

1. **The Continuous-Host Impossibility Limit:** General-purpose operating systems cannot cryptographically prove the absence of tampering across multi-week windows; even hardware enclave quotes attest point-in-time state rather than continuous execution.
2. **The Selective-Omission / Curation Limit:** Retroactive zero-knowledge proofs over local logs prove internal arithmetic consistency, not that failed safety checks, breached host states, or stressed operator captures were not silently deleted prior to hashing.

This standard inverts verification from **retroactive logging** to **forward cryptographic capability gating**:

- **Zero-Authority Host Containment:** The host OS cannot unilaterally open new risk; the EVM guard rejects unauthorized risk-opening calls even if the workstation is fully compromised.
- **Zero Per-Order Execution Latency:** A single pre-session proof unlocks a time-bounded capability lease (e.g., 4 hours), reducing runtime order gating to an `O(1)` timestamp check (~24K gas, zero per-order ZK proving latency).
- **Anti-Deletion Accountability:** Because `prevSeq == lastVerifiedSeq` and `prevChainHash == lastChainHash` are enforced in EVM storage, failed policy checks cannot be hidden—they advance the chain and enforce a mandatory cooldown window.
- **Unconditional Exit Liveness:** Separating risk-opening selectors from risk-reducing/withdrawal selectors prevents a proof failure or cooldown from ever trapping open capital.

## Specification

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in RFC 2119 and RFC 8174.

### Core Interface (`IERC_ZKCCP_Guard`)

```solidity
// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.21;

interface IERC_ZKCCP_Guard {
    enum ExecutionClass {
        RISK_OPENING,
        REDUCE_ONLY,
        FORBIDDEN
    }

    event CapabilityLeaseUnlocked(
        uint64 indexed seq,
        uint64 indexed beaconRound,
        bytes32 chainHead,
        uint64 leaseExpiresAt
    );

    event CooldownLockEnforced(
        uint64 indexed seq,
        uint64 indexed beaconRound,
        bytes32 chainHead,
        uint64 cooldownUntil
    );

    /// @notice Verifies a fresh ZK-CCP proof and advances the monotonic anti-deletion chain.
    /// @dev MUST revert if `seq != lastVerifiedSeq + 1`, `beaconRound <= lastBeaconRound`,
    ///      hardware key commitment mismatches, or underlying ZK verifier returns false.
    ///      If the circuit verdict is `passed == true`, MUST revert while `block.timestamp < cooldownUntil`,
    ///      otherwise sets `leaseExpiresAt = block.timestamp + sessionLeaseDuration`.
    ///      If `passed == false`, MUST advance the monotonic chain, set `leaseExpiresAt = 0`,
    ///      and set `cooldownUntil = block.timestamp + cooldownDuration`.
    function submitCapabilityProof(bytes calldata proof, bytes32[] calldata publicInputs) external;

    /// @notice Returns true iff an active risk-opening capability lease is currently valid.
    function isRiskEntryUnlocked() external view returns (bool);

    /// @notice Classifies a target contract call (`target`, `selector`) as RISK_OPENING, REDUCE_ONLY, or FORBIDDEN.
    function classifyCall(address target, bytes4 selector) external view returns (ExecutionClass);

    /// @notice Enforces capability gating prior to execution.
    /// @dev MUST NEVER revert for calls classified as `ExecutionClass.REDUCE_ONLY`.
    ///      MUST revert for `ExecutionClass.RISK_OPENING` when `!isRiskEntryUnlocked()`.
    ///      MUST ALWAYS revert for `ExecutionClass.FORBIDDEN`.
    function enforceExecutionPolicy(address target, bytes4 selector) external view;

    function lastVerifiedSeq() external view returns (uint64);
    function lastChainHash() external view returns (bytes32);
    function lastBeaconRound() external view returns (uint64);
    function leaseExpiresAt() external view returns (uint64);
    function cooldownUntil() external view returns (uint64);
}
```

### Gnosis Safe Guard Compatibility

Implementations targeting Safe smart accounts SHOULD implement Safe's `checkTransaction` and `checkAfterExecution` hooks by extracting `bytes4 selector` from `data[0:4]` and delegating directly to `enforceExecutionPolicy(to, selector)`. Empty calldata (`data.length < 4`) transferring native value MUST default to `ExecutionClass.RISK_OPENING` unless the target is an explicitly allowlisted treasury/withdrawal sink.

### ERC-4626 Vault Compatibility

Vaults implementing ERC-4626 MAY bind deposit/strategy-deployment hooks (`allocate`, `openPosition`, `swap`) to `ExecutionClass.RISK_OPENING` while binding `withdraw`, `redeem`, and `closePosition` unconditionally to `ExecutionClass.REDUCE_ONLY`.

## Rationale

- **Session Leases vs. Per-Transaction Proofs:** High-frequency or latency-sensitive execution cannot wait 1–10 seconds per order for ZK proof generation. Time-bounded capability leases bound to a public randomness beacon preserve zero runtime execution overhead while strictly bounding worst-case exposure window `T_lease`.
- **On-Chain Recording of Failed Proofs:** Allowing provers to discard failing proofs enables silent cherry-picking. Recording `gatePassed == 0` transitions on-chain with mandatory cooldown locks converts policy failures into publicly auditable discipline.
- **Unconditional Reduce-Only Escape:** A safety mechanism that traps open risk during a network outage, prover bug, or operator stress event increases systemic risk rather than reducing it. Hard-coding `REDUCE_ONLY` bypass in immutable guard logic eliminates liveness deadlocks.

## Backwards Compatibility

This standard is fully backwards compatible with existing ERC-4626 vaults, ERC-4337 smart accounts, and Safe (`>=1.3.0`) guard modules without requiring changes to underlying token or DEX protocols.

## Reference Implementation

Reference implementations using Noir 1.0 + Barretenberg 6.0 UltraHonk (`HonkVerifier.sol`, `RecursiveHonkVerifier.sol`, `VerithraCapabilityGuard.sol`, and `VerithraSafeCapabilityGuard.sol`) with full Foundry adversarial suites and reproducible GitHub Actions Sigstore CI audits are published in `nicholasmacaskill/verithra-public`.

## Security Considerations

1. **Beacon Freshness Bounds:** Guards SHOULD enforce both strict monotonicity (`beaconRound > lastBeaconRound`) and optional maximum wall-clock staleness when an on-chain beacon oracle is available.
2. **Selector Classification Immutability:** `REDUCE_ONLY` selector allowlists MUST be carefully audited so that no risk-opening function (e.g., leverage increase or arbitrary `delegatecall`) is misclassified as `REDUCE_ONLY`. `delegatecall` operations MUST be classified as `FORBIDDEN` unless explicitly approved via timelocked governance.
3. **Key Revocation & Recovery:** Compromised hardware attestation keys SHOULD be rotatable only through a public timelock (e.g., 7 days) so an attacker cannot instantaneously swap the authorized hardware key commitment.
4. **Honest Scope of Biometric/Policy Oracles:** A ZK-CCP guard proves unbypassable compliance with deterministic in-circuit checks over hardware-signed, beacon-fresh inputs; it does not claim mathematical omniscience over unmeasured external off-chain state.

## Copyright

Copyright and related rights waived via CC0.
