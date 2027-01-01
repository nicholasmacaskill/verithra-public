// SPDX-License-Identifier: MIT
pragma solidity ^0.8.27;

import {HonkVerifier, IVerifier} from "../src/HonkVerifier.sol";
import {VerithraCapabilityGuard} from "../src/VerithraCapabilityGuard.sol";

interface Vm {
    function warp(uint256 newTimestamp) external;
    function readFile(string calldata path) external view returns (string memory);
    function parseJsonBytes(string calldata json, string calldata key) external pure returns (bytes memory);
    function parseJsonString(string calldata json, string calldata key) external pure returns (string memory);
    function parseJsonStringArray(string calldata json, string calldata key) external pure returns (string[] memory);
    function parseBytes(string calldata s) external pure returns (bytes memory);
    function parseBytes32(string calldata s) external pure returns (bytes32);
    function expectRevert(bytes4 selector) external;
    function expectRevert(bytes calldata revertData) external;
    function expectRevert() external;
}

contract VerithraCapabilityGuardTest {
    Vm constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    HonkVerifier internal verifier;
    VerithraCapabilityGuard internal guard;

    string internal bundleJson;
    bytes32 internal sepPubHash;

    bytes internal proof1;
    bytes32[] internal pub1;
    bytes internal proof2;
    bytes32[] internal pub2;
    bytes internal proof3;
    bytes32[] internal pub3;

    function _loadHexFieldArray(string memory key) internal view returns (bytes32[] memory out) {
        string[] memory raw = vm.parseJsonStringArray(bundleJson, key);
        out = new bytes32[](raw.length);
        for (uint256 i = 0; i < raw.length; i++) {
            out[i] = vm.parseBytes32(string.concat("0x", raw[i]));
        }
    }

    function _stripShaPrefix(string memory prefixed) internal pure returns (bytes32) {
        bytes memory b = bytes(prefixed);
        // Strip "sha256:" (7 chars)
        bytes memory hexOnly = new bytes(64);
        for (uint256 i = 0; i < 64; i++) {
            hexOnly[i] = b[i + 7];
        }
        return vm.parseBytes32(string.concat("0x", string(hexOnly)));
    }

    function setUp() public {
        vm.warp(1_800_000_000);
        bundleJson = vm.readFile("../verithra-zkdsp-capability-ultrahonk.json");

        sepPubHash = _stripShaPrefix(vm.parseJsonString(bundleJson, ".hardware_attestation.sep_pubkey_sha256"));
        proof1 = vm.parseBytes(string.concat("0x", vm.parseJsonString(bundleJson, ".sessions[0].proof_hex")));
        pub1 = _loadHexFieldArray(".sessions[0].public_inputs_hex");

        proof2 = vm.parseBytes(string.concat("0x", vm.parseJsonString(bundleJson, ".sessions[1].proof_hex")));
        pub2 = _loadHexFieldArray(".sessions[1].public_inputs_hex");

        proof3 = vm.parseBytes(string.concat("0x", vm.parseJsonString(bundleJson, ".sessions[2].proof_hex")));
        pub3 = _loadHexFieldArray(".sessions[2].public_inputs_hex");

        verifier = new HonkVerifier();
        guard = new VerithraCapabilityGuard(
            IVerifier(address(verifier)),
            sepPubHash,
            7500, // policyMaxRms
            1800, // policyMaxJitter
            120,  // policyMaxZcrVar
            24,   // policyMinVoicedFrames
            4 hours,
            2 hours
        );
    }

    function test_RevertOpenPositionBeforeAnyProof() public {
        require(!guard.isRiskEntryUnlocked(), "guard must start locked");
        vm.expectRevert(
            abi.encodeWithSelector(
                VerithraCapabilityGuard.CapabilityLeaseInactive.selector,
                uint64(1_800_000_000),
                uint64(0)
            )
        );
        guard.openRiskPosition(keccak256("unauthorized-mac-order"));
    }

    function test_FullThreeSessionLifecycle_Pass_StressLock_Cooldown_Recovery() public {
        // 1. Submit real Apple Silicon SEP + Drand seq=1 calm proof -> unlocks 4-hour capability lease
        guard.submitCapabilityProof(proof1, pub1);
        require(guard.isRiskEntryUnlocked(), "seq=1 must unlock lease");
        require(guard.lastVerifiedSeq() == 1, "seq must be 1");
        require(guard.totalPassedSessions() == 1, "passed count must be 1");

        // Risk-opening order now executes with O(1) zero-overhead timestamp check
        guard.openRiskPosition(keccak256("order-001"));
        require(guard.openRiskPositions() == 1, "position must open");

        // 2. Submit real seq=2 reactive stress spike proof (gate_passed = 0) -> IMMEDIATELY locks risk entry
        guard.submitCapabilityProof(proof2, pub2);
        require(!guard.isRiskEntryUnlocked(), "seq=2 stress spike must revoke lease");
        require(guard.lastVerifiedSeq() == 2, "seq must advance to 2");
        require(guard.totalCooldownLocks() == 1, "cooldown count must be 1");

        // Opening new risk during cooldown MUST revert
        vm.expectRevert(
            abi.encodeWithSelector(
                VerithraCapabilityGuard.CooldownLockActive.selector,
                uint64(1_800_000_000),
                uint64(1_800_000_000 + 2 hours)
            )
        );
        guard.openRiskPosition(keccak256("tilt-revenge-order"));

        // CRITICAL SAFETY INVARIANT: Flattening / reducing open position MUST ALWAYS SUCCEED even in cooldown!
        guard.reduceOrFlattenPosition(keccak256("flatten-order-001"));
        require(guard.openRiskPositions() == 0, "flatten must always succeed");

        // Attempting to submit seq=3 recovery BEFORE the 2-hour cooldown expires MUST revert
        vm.warp(block.timestamp + 30 minutes);
        vm.expectRevert(
            abi.encodeWithSelector(
                VerithraCapabilityGuard.CooldownLockActive.selector,
                uint64(1_800_000_000 + 30 minutes),
                uint64(1_800_000_000 + 2 hours)
            )
        );
        guard.submitCapabilityProof(proof3, pub3);

        // 3. After mandatory 2-hour cooldown elapses, real seq=3 recovery proof re-unlocks session lease
        vm.warp(block.timestamp + 2 hours);
        guard.submitCapabilityProof(proof3, pub3);
        require(guard.isRiskEntryUnlocked(), "seq=3 recovery must re-unlock lease");
        require(guard.lastVerifiedSeq() == 3, "seq must advance to 3");
        require(guard.totalPassedSessions() == 2, "passed count must be 2");

        guard.openRiskPosition(keccak256("post-cooldown-order-002"));
        require(guard.openRiskPositions() == 1, "post-cooldown entry must succeed");
    }

    function test_RevertSelectiveDeletionOfStressSession() public {
        guard.submitCapabilityProof(proof1, pub1);
        // Attacker tries to delete failed seq=2 stress session and skip straight from seq=1 -> seq=3
        vm.expectRevert(
            abi.encodeWithSelector(
                VerithraCapabilityGuard.MonotonicSequenceGap.selector,
                uint64(2),
                uint64(1),
                uint64(3)
            )
        );
        guard.submitCapabilityProof(proof3, pub3);
    }

    function test_RevertForgedGatePassedOnStressSession() public {
        guard.submitCapabilityProof(proof1, pub1);

        // Attacker mutates gate_passed from 0 -> 1 on seq=2 stress session
        bytes32[] memory forgedPub2 = new bytes32[](16);
        for (uint256 i = 0; i < 16; i++) {
            forgedPub2[i] = pub2[i];
        }
        forgedPub2[11] = bytes32(uint256(1));

        // Real on-chain HonkVerifier MUST reject the forged public signal!
        vm.expectRevert();
        guard.submitCapabilityProof(proof2, forgedPub2);
    }

    function test_RevertDrandReplay() public {
        guard.submitCapabilityProof(proof1, pub1);
        uint64 round1 = uint64(uint256(pub1[2]));
        vm.expectRevert(
            abi.encodeWithSelector(
                VerithraCapabilityGuard.StaleDrandRound.selector,
                round1,
                round1
            )
        );
        guard.submitCapabilityProof(proof1, pub1);
    }

    function test_RevertUnauthorizedHardwareKey() public {
        bytes32 wrongKey = keccak256("different-mac-or-attacker-key");
        VerithraCapabilityGuard wrongHwGuard = new VerithraCapabilityGuard(
            IVerifier(address(verifier)),
            wrongKey,
            7500,
            1800,
            120,
            24,
            4 hours,
            2 hours
        );
        vm.expectRevert(
            abi.encodeWithSelector(
                VerithraCapabilityGuard.UnauthorizedHardwareKey.selector,
                sepPubHash,
                wrongKey
            )
        );
        wrongHwGuard.submitCapabilityProof(proof1, pub1);
    }

    function test_RevertPolicyDowngrade() public {
        VerithraCapabilityGuard stricterGuard = new VerithraCapabilityGuard(
            IVerifier(address(verifier)),
            sepPubHash,
            5000, // stricter maxRms than proof's 7500
            1800,
            120,
            24,
            4 hours,
            2 hours
        );
        vm.expectRevert(VerithraCapabilityGuard.PolicyMismatch.selector);
        stricterGuard.submitCapabilityProof(proof1, pub1);
    }

    function test_ReduceOnlyAlwaysAllowedEvenWhenLocked() public {
        require(!guard.isRiskEntryUnlocked(), "guard starts locked");
        guard.reduceOrFlattenPosition(keccak256("emergency-flatten"));
        require(guard.openRiskPositions() == 0, "emergency flatten always allowed");
    }
}
