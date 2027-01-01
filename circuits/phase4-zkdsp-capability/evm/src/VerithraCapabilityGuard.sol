// SPDX-License-Identifier: MIT
pragma solidity ^0.8.27;

import {IVerifier} from "./HonkVerifier.sol";

/// @title VerithraCapabilityGuard
/// @notice Zero-Authority Execution Capability Guard enforced strictly in EVM bytecode outside macOS.
/// @dev Moves the enforcement lock out of the trading workstation:
///      1. Risk-opening calls revert unless a fresh Apple Silicon Secure Enclave P-256 + live Drand
///         in-circuit zkDSP UltraHonk proof (`HonkVerifier.sol`) unlocked an active session lease.
///      2. Enforces strict anti-deletion monotonic chaining (`prevSeq == lastVerifiedSeq`, `prevChain == lastChainHash`)
///         and Drand round progression (`drandRound > lastDrandRound`).
///      3. Failed acoustic stress checks (`gatePassed == 0`) advance the chain AND trigger a mandatory
///         cooldown lock that revokes active risk-opening authority.
///      4. Risk-reducing / flatten exits (`reduceOrFlattenPosition`) are ALWAYS unconditionally allowed
///         so a cryptographic guardrail can never trap an open trade.
contract VerithraCapabilityGuard {
    error InvalidPublicInputsLength(uint256 got, uint256 expected);
    error UnauthorizedHardwareKey(bytes32 got, bytes32 expected);
    error MonotonicSequenceGap(uint64 prevSeq, uint64 expectedPrevSeq, uint64 newSeq);
    error ChainHashMismatch(bytes32 prevChain, bytes32 expectedPrevChain);
    error StaleDrandRound(uint64 round, uint64 lastRound);
    error PolicyMismatch();
    error InvalidGateVerdict(uint256 verdict);
    error InvalidUltraHonkProof();
    error CooldownLockActive(uint64 currentTime, uint64 cooldownUntil);
    error CapabilityLeaseInactive(uint64 currentTime, uint64 leaseExpiresAt);

    event CapabilityLeaseUnlocked(
        uint64 indexed seq,
        uint64 indexed drandRound,
        bytes32 chainHead,
        uint64 leaseExpiresAt
    );
    event StressCooldownTriggered(
        uint64 indexed seq,
        uint64 indexed drandRound,
        bytes32 chainHead,
        uint64 cooldownUntil
    );
    event RiskPositionOpened(bytes32 indexed orderDigest, uint64 indexed activeSeq, uint256 openCount);
    event PositionReducedOrFlattened(bytes32 indexed orderDigest, uint256 remainingOpenCount);

    IVerifier public immutable verifier;
    bytes32 public immutable authorizedSepPubKeyHash;
    uint32 public immutable policyMaxRms;
    uint32 public immutable policyMaxJitter;
    uint32 public immutable policyMaxZcrVar;
    uint32 public immutable policyMinVoicedFrames;
    uint64 public immutable sessionLeaseDuration;
    uint64 public immutable stressCooldownDuration;

    uint64 public lastVerifiedSeq;
    bytes32 public lastChainHash;
    uint64 public lastDrandRound;
    uint64 public leaseExpiresAt;
    uint64 public cooldownUntil;

    uint256 public totalPassedSessions;
    uint256 public totalCooldownLocks;
    uint256 public openRiskPositions;

    constructor(
        IVerifier _verifier,
        bytes32 _authorizedSepPubKeyHash,
        uint32 _policyMaxRms,
        uint32 _policyMaxJitter,
        uint32 _policyMaxZcrVar,
        uint32 _policyMinVoicedFrames,
        uint64 _sessionLeaseDuration,
        uint64 _stressCooldownDuration
    ) {
        verifier = _verifier;
        authorizedSepPubKeyHash = _authorizedSepPubKeyHash;
        policyMaxRms = _policyMaxRms;
        policyMaxJitter = _policyMaxJitter;
        policyMaxZcrVar = _policyMaxZcrVar;
        policyMinVoicedFrames = _policyMinVoicedFrames;
        sessionLeaseDuration = _sessionLeaseDuration;
        stressCooldownDuration = _stressCooldownDuration;
    }

    function _combineHiLo(bytes32 hi, bytes32 lo) internal pure returns (bytes32) {
        return bytes32((uint256(hi) << 128) | uint256(lo));
    }

    /// @notice Verifies an Apple Silicon Secure Enclave + live Drand + in-circuit zkDSP UltraHonk proof.
    /// @dev Public input layout (16 fields, matching `verithra_zkdsp_gate/src/main.nr`):
    ///   [0,1]   sep_pubkey_sha256 (hi, lo)
    ///   [2]     drand_round
    ///   [3,4]   drand_randomness (hi, lo)
    ///   [5]     prev_seq
    ///   [6]     new_seq
    ///   [7,8]   prev_chain_hash (hi, lo)
    ///   [9,10]  new_chain_hash (hi, lo)
    ///   [11]    gate_passed (0 = stress spike cooldown, 1 = calm pass unlock)
    ///   [12..15] policy bounds (max_rms, max_jitter, max_zcr_var, min_voiced_frames)
    function submitCapabilityProof(bytes calldata proof, bytes32[] calldata publicInputs) external {
        if (publicInputs.length != 16) {
            revert InvalidPublicInputsLength(publicInputs.length, 16);
        }

        bytes32 pubKeyHash = _combineHiLo(publicInputs[0], publicInputs[1]);
        if (pubKeyHash != authorizedSepPubKeyHash) {
            revert UnauthorizedHardwareKey(pubKeyHash, authorizedSepPubKeyHash);
        }

        uint64 drandRound = uint64(uint256(publicInputs[2]));
        if (drandRound <= lastDrandRound) {
            revert StaleDrandRound(drandRound, lastDrandRound);
        }

        uint64 prevSeq = uint64(uint256(publicInputs[5]));
        uint64 newSeq = uint64(uint256(publicInputs[6]));
        if (prevSeq != lastVerifiedSeq || newSeq != lastVerifiedSeq + 1) {
            revert MonotonicSequenceGap(prevSeq, lastVerifiedSeq, newSeq);
        }

        bytes32 prevChain = _combineHiLo(publicInputs[7], publicInputs[8]);
        if (prevChain != lastChainHash) {
            revert ChainHashMismatch(prevChain, lastChainHash);
        }
        bytes32 newChain = _combineHiLo(publicInputs[9], publicInputs[10]);

        uint256 gatePassed = uint256(publicInputs[11]);
        if (gatePassed > 1) revert InvalidGateVerdict(gatePassed);

        if (
            uint256(publicInputs[12]) != policyMaxRms ||
            uint256(publicInputs[13]) != policyMaxJitter ||
            uint256(publicInputs[14]) != policyMaxZcrVar ||
            uint256(publicInputs[15]) != policyMinVoicedFrames
        ) {
            revert PolicyMismatch();
        }

        // If trying to unlock a lease while a mandatory stress cooldown is still active, reject early unlock
        if (gatePassed == 1 && block.timestamp < cooldownUntil) {
            revert CooldownLockActive(uint64(block.timestamp), cooldownUntil);
        }

        // Full on-chain UltraHonk ZK verification (Sumcheck + Shplemini + BN254 pairing precompiles)
        bool valid = verifier.verify(proof, publicInputs);
        if (!valid) revert InvalidUltraHonkProof();

        // Advance anti-deletion monotonic chain state
        lastVerifiedSeq = newSeq;
        lastChainHash = newChain;
        lastDrandRound = drandRound;

        if (gatePassed == 1) {
            leaseExpiresAt = uint64(block.timestamp) + sessionLeaseDuration;
            totalPassedSessions += 1;
            emit CapabilityLeaseUnlocked(newSeq, drandRound, newChain, leaseExpiresAt);
        } else {
            // Stress spike permanently recorded in chain: revoke risk-opening lease & enforce cooldown
            leaseExpiresAt = 0;
            cooldownUntil = uint64(block.timestamp) + stressCooldownDuration;
            totalCooldownLocks += 1;
            emit StressCooldownTriggered(newSeq, drandRound, newChain, cooldownUntil);
        }
    }

    /// @notice Risk-opening execution call — cryptographically blocked unless capability lease is active.
    /// @dev Zero extra latency during active 4-hour lease (single timestamp check, O(1) gas).
    function openRiskPosition(bytes32 orderDigest) external {
        if (block.timestamp < cooldownUntil) {
            revert CooldownLockActive(uint64(block.timestamp), cooldownUntil);
        }
        if (block.timestamp >= leaseExpiresAt) {
            revert CapabilityLeaseInactive(uint64(block.timestamp), leaseExpiresAt);
        }
        openRiskPositions += 1;
        emit RiskPositionOpened(orderDigest, lastVerifiedSeq, openRiskPositions);
    }

    /// @notice Risk-reducing / flatten exit — ALWAYS unconditionally allowed even when guard is locked.
    function reduceOrFlattenPosition(bytes32 orderDigest) external {
        if (openRiskPositions > 0) {
            openRiskPositions -= 1;
        }
        emit PositionReducedOrFlattened(orderDigest, openRiskPositions);
    }

    function isRiskEntryUnlocked() external view returns (bool) {
        return block.timestamp < leaseExpiresAt && block.timestamp >= cooldownUntil;
    }
}
