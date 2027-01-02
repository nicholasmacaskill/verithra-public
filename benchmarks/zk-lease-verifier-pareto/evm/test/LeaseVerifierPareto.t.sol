// SPDX-License-Identifier: MIT
pragma solidity ^0.8.27;

import {Groth16LeaseVerifier} from "../src/Groth16LeaseVerifier.sol";
import {PlonkLeaseVerifier} from "../src/PlonkLeaseVerifier.sol";
import {CanonicalHonkLeaseVerifier} from "../src/CanonicalHonkLeaseVerifier.sol";
import {HonkVerifier} from "../src/HonkVerifier.sol";
import {RecursiveHonkVerifier} from "../src/RecursiveHonkVerifier.sol";

interface VmPareto {
    function readFile(string calldata path) external view returns (string memory);
    function parseJsonString(string calldata json, string calldata key) external pure returns (string memory);
    function parseJsonStringArray(string calldata json, string calldata key) external pure returns (string[] memory);
    function parseUint(string calldata s) external pure returns (uint256);
    function parseBytes(string calldata s) external pure returns (bytes memory);
    function parseBytes32(string calldata s) external pure returns (bytes32);
    function expectRevert() external;
}

/// @title LeaseVerifierParetoTest
/// @notice Apples-to-apples Foundry EVM gas, bytecode, and soundness benchmark across FIVE real
///         Solidity 0.8.27 ZK verifiers for ERC-ZKCCP forward capability leases:
///           [Strict Identical 7-Input Canonical Lease Circuit — Exact Same 7 Public Inputs]
///           1. Groth16 (BN254, circuit-specific Phase-2 gas-floor reference)
///           2. Universal BN254 PLONK (EF PSE Round-80 MPC, zero circuit-specific toxic waste)
///           3. Canonical 7-Input Noir UltraHonk (`CanonicalHonkLeaseVerifier.sol`, 2,789 gates)
///           [Rich Non-Native & Cross-Domain Recursive Workload Frontier]
///           4. Direct Noir UltraHonk (`HonkVerifier.sol`, 97,496-gate Apple SEP P-256 + Drand zkDSP)
///           5. Recursive UltraHonk-in-UltraHonk (`RecursiveHonkVerifier.sol`, 1,468,855-gate master)
contract LeaseVerifierParetoTest {
    VmPareto constant vm = VmPareto(address(uint160(uint256(keccak256("hevm cheat code")))));

    Groth16LeaseVerifier internal g16;
    PlonkLeaseVerifier internal plonk;
    CanonicalHonkLeaseVerifier internal canonicalHonk;
    HonkVerifier internal honk;
    RecursiveHonkVerifier internal recHonk;

    uint256[2] internal g16A;
    uint256[2][2] internal g16B;
    uint256[2] internal g16C;
    uint256[7] internal g16Pub;

    uint256[24] internal plonkProof;
    uint256[7] internal plonkPub;

    bytes internal canonicalHonkProof;
    bytes32[] internal canonicalHonkPub;

    bytes internal honkProof;
    bytes32[] internal honkPub;

    bytes internal recProof;
    bytes32[] internal recPub;

    function setUp() public {
        g16 = new Groth16LeaseVerifier();
        plonk = new PlonkLeaseVerifier();
        canonicalHonk = new CanonicalHonkLeaseVerifier();
        honk = new HonkVerifier();
        recHonk = new RecursiveHonkVerifier();

        // 1 & 2. Load Groth16 + Universal PLONK canonical 7-input proofs
        string memory pareto = vm.readFile("../pareto-proofs.json");
        string[] memory pArr = vm.parseJsonStringArray(pareto, ".plonk.proof_uint256_array");
        for (uint256 i = 0; i < 24; i++) plonkProof[i] = vm.parseUint(pArr[i]);
        string[] memory pPub = vm.parseJsonStringArray(pareto, ".plonk.pub_signals_uint256_array");
        for (uint256 i = 0; i < 7; i++) plonkPub[i] = vm.parseUint(pPub[i]);

        string[] memory aArr = vm.parseJsonStringArray(pareto, ".groth16.pA");
        g16A[0] = vm.parseUint(aArr[0]);
        g16A[1] = vm.parseUint(aArr[1]);
        string[] memory b0 = vm.parseJsonStringArray(pareto, ".groth16.pB[0]");
        string[] memory b1 = vm.parseJsonStringArray(pareto, ".groth16.pB[1]");
        g16B[0][0] = vm.parseUint(b0[0]);
        g16B[0][1] = vm.parseUint(b0[1]);
        g16B[1][0] = vm.parseUint(b1[0]);
        g16B[1][1] = vm.parseUint(b1[1]);
        string[] memory cArr = vm.parseJsonStringArray(pareto, ".groth16.pC");
        g16C[0] = vm.parseUint(cArr[0]);
        g16C[1] = vm.parseUint(cArr[1]);
        string[] memory gPub = vm.parseJsonStringArray(pareto, ".groth16.pubSignals");
        for (uint256 i = 0; i < 7; i++) g16Pub[i] = vm.parseUint(gPub[i]);

        // 3. Load Canonical 7-Input Noir UltraHonk proof (exact same 7 public inputs!)
        string memory cNoir = vm.readFile("../canonical-noir-ultrahonk-proof.json");
        canonicalHonkProof = vm.parseBytes(string.concat("0x", vm.parseJsonString(cNoir, ".proof_hex")));
        string[] memory cPub = vm.parseJsonStringArray(cNoir, ".public_inputs_hex");
        canonicalHonkPub = new bytes32[](cPub.length);
        for (uint256 i = 0; i < cPub.length; i++) {
            canonicalHonkPub[i] = vm.parseBytes32(string.concat("0x", cPub[i]));
            // Enforce exact bit-for-bit public input parity across all 3 identical-circuit backends
            require(uint256(canonicalHonkPub[i]) == g16Pub[i], "Noir vs Groth16 pub mismatch");
            require(uint256(canonicalHonkPub[i]) == plonkPub[i], "Noir vs PLONK pub mismatch");
        }

        // 4. Load Direct Noir UltraHonk proof (Phase 4 zkDSP: 97,496 gates)
        string memory zkdsp = vm.readFile("../../../circuits/phase4-zkdsp-capability/verithra-zkdsp-capability-ultrahonk.json");
        honkProof = vm.parseBytes(string.concat("0x", vm.parseJsonString(zkdsp, ".sessions[0].proof_hex")));
        string[] memory hPub = vm.parseJsonStringArray(zkdsp, ".sessions[0].public_inputs_hex");
        honkPub = new bytes32[](hPub.length);
        for (uint256 i = 0; i < hPub.length; i++) honkPub[i] = vm.parseBytes32(string.concat("0x", hPub[i]));

        // 5. Load Recursive UltraHonk-in-UltraHonk proof (Phase 6 Master: 1,468,855 gates)
        string memory rec = vm.readFile("../../../circuits/ccp-recursive-master/verithra-ccp-recursive-master.json");
        recProof = vm.parseBytes(string.concat("0x", vm.parseJsonString(rec, ".proof_hex")));
        string[] memory rPub = vm.parseJsonStringArray(rec, ".public_inputs_hex");
        recPub = new bytes32[](rPub.length);
        for (uint256 i = 0; i < rPub.length; i++) recPub[i] = vm.parseBytes32(string.concat("0x", rPub[i]));
    }

    function test_01_Groth16_VerifyGenuineAndRejectTamper() public view {
        require(address(g16).code.length < 24576, "EIP-170");
        require(g16.verifyProof(g16A, g16B, g16C, g16Pub), "genuine Groth16 must pass");

        uint256[7] memory forged = g16Pub;
        forged[6] = 0; // flip gatePassed
        require(!g16.verifyProof(g16A, g16B, g16C, forged), "forged Groth16 must fail");
    }

    function test_02_UniversalPlonk_VerifyGenuineAndRejectTamper() public view {
        require(address(plonk).code.length < 24576, "EIP-170");
        require(plonk.verifyProof(plonkProof, plonkPub), "genuine Universal PLONK must pass");

        uint256[7] memory forged = plonkPub;
        forged[6] = 0; // flip gatePassed
        require(!plonk.verifyProof(plonkProof, forged), "forged Universal PLONK must fail");
    }

    function test_03_CanonicalNoirUltraHonk_VerifyGenuineAndRejectTamper() public {
        require(address(canonicalHonk).code.length < 24576, "EIP-170");
        require(canonicalHonk.verify(canonicalHonkProof, canonicalHonkPub), "genuine Canonical Noir UltraHonk must pass");

        bytes32[] memory forged = new bytes32[](canonicalHonkPub.length);
        for (uint256 i = 0; i < canonicalHonkPub.length; i++) forged[i] = canonicalHonkPub[i];
        forged[6] = bytes32(uint256(0)); // flip gatePassed
        vm.expectRevert();
        canonicalHonk.verify(canonicalHonkProof, forged);
    }

    function test_04_DirectUltraHonk_VerifyGenuineAndRejectTamper() public {
        require(address(honk).code.length < 24576, "EIP-170");
        require(honk.verify(honkProof, honkPub), "genuine Direct UltraHonk must pass");

        bytes32[] memory forged = new bytes32[](honkPub.length);
        for (uint256 i = 0; i < honkPub.length; i++) forged[i] = honkPub[i];
        forged[11] = bytes32(uint256(0)); // flip gate_passed
        vm.expectRevert();
        honk.verify(honkProof, forged);
    }

    function test_05_RecursiveUltraHonk_VerifyGenuineAndRejectTamper() public {
        require(address(recHonk).code.length < 24576, "EIP-170");
        require(recHonk.verify(recProof, recPub), "genuine Recursive UltraHonk must pass");

        bytes32[] memory forged = new bytes32[](recPub.length);
        for (uint256 i = 0; i < recPub.length; i++) forged[i] = recPub[i];
        forged[11] = bytes32(uint256(9999)); // inflate ROC
        vm.expectRevert();
        recHonk.verify(recProof, forged);
    }

    /// @notice Dedicated single-call gas measurement functions (clean isolated median gas in --gas-report)
    function test_Bench_01_Groth16_SingleVerify() public view {
        require(g16.verifyProof(g16A, g16B, g16C, g16Pub));
    }

    function test_Bench_02_UniversalPlonk_SingleVerify() public view {
        require(plonk.verifyProof(plonkProof, plonkPub));
    }

    function test_Bench_03_CanonicalNoirUltraHonk_SingleVerify() public view {
        require(canonicalHonk.verify(canonicalHonkProof, canonicalHonkPub));
    }

    function test_Bench_04_DirectUltraHonk_SingleVerify() public view {
        require(honk.verify(honkProof, honkPub));
    }

    function test_Bench_05_RecursiveUltraHonk_SingleVerify() public view {
        require(recHonk.verify(recProof, recPub));
    }
}
