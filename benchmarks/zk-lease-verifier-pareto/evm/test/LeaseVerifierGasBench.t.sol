// SPDX-License-Identifier: MIT
pragma solidity ^0.8.27;

import {Groth16LeaseVerifier} from "../src/Groth16LeaseVerifier.sol";
import {PlonkLeaseVerifier} from "../src/PlonkLeaseVerifier.sol";
import {CanonicalHonkLeaseVerifier} from "../src/CanonicalHonkLeaseVerifier.sol";
import {HonkVerifier} from "../src/HonkVerifier.sol";
import {RecursiveHonkVerifier} from "../src/RecursiveHonkVerifier.sol";

interface VmBench {
    function readFile(string calldata path) external view returns (string memory);
    function parseJsonString(string calldata json, string calldata key) external pure returns (string memory);
    function parseJsonStringArray(string calldata json, string calldata key) external pure returns (string[] memory);
    function parseUint(string calldata s) external pure returns (uint256);
    function parseBytes(string calldata s) external pure returns (bytes memory);
    function parseBytes32(string calldata s) external pure returns (bytes32);
}

/// @title LeaseVerifierGasBench
/// @notice Pure valid-only single-call gas benchmark contract across all FIVE Solidity 0.8.27 ZK verifiers.
///         Kept strictly separate from reverting negative tests so `forge test --match-contract LeaseVerifierGasBench --gas-report`
///         produces unpolluted min == avg == median == max genuine verification gas measurements.
contract LeaseVerifierGasBench {
    VmBench constant vm = VmBench(address(uint160(uint256(keccak256("hevm cheat code")))));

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

        string memory cNoir = vm.readFile("../canonical-noir-ultrahonk-proof.json");
        canonicalHonkProof = vm.parseBytes(string.concat("0x", vm.parseJsonString(cNoir, ".proof_hex")));
        string[] memory cPub = vm.parseJsonStringArray(cNoir, ".public_inputs_hex");
        canonicalHonkPub = new bytes32[](cPub.length);
        for (uint256 i = 0; i < cPub.length; i++) canonicalHonkPub[i] = vm.parseBytes32(string.concat("0x", cPub[i]));

        string memory zkdsp = vm.readFile("../../../circuits/phase4-zkdsp-capability/verithra-zkdsp-capability-ultrahonk.json");
        honkProof = vm.parseBytes(string.concat("0x", vm.parseJsonString(zkdsp, ".sessions[0].proof_hex")));
        string[] memory hPub = vm.parseJsonStringArray(zkdsp, ".sessions[0].public_inputs_hex");
        honkPub = new bytes32[](hPub.length);
        for (uint256 i = 0; i < hPub.length; i++) honkPub[i] = vm.parseBytes32(string.concat("0x", hPub[i]));

        string memory rec = vm.readFile("../../../circuits/ccp-recursive-master/verithra-ccp-recursive-master.json");
        recProof = vm.parseBytes(string.concat("0x", vm.parseJsonString(rec, ".proof_hex")));
        string[] memory rPub = vm.parseJsonStringArray(rec, ".public_inputs_hex");
        recPub = new bytes32[](rPub.length);
        for (uint256 i = 0; i < rPub.length; i++) recPub[i] = vm.parseBytes32(string.concat("0x", rPub[i]));
    }

    function test_Gas_01_Groth16_VerifyOnly() public view {
        require(g16.verifyProof(g16A, g16B, g16C, g16Pub));
    }

    function test_Gas_02_UniversalPlonk_VerifyOnly() public view {
        require(plonk.verifyProof(plonkProof, plonkPub));
    }

    function test_Gas_03_CanonicalNoirUltraHonk_VerifyOnly() public view {
        require(canonicalHonk.verify(canonicalHonkProof, canonicalHonkPub));
    }

    function test_Gas_04_DirectUltraHonk_VerifyOnly() public view {
        require(honk.verify(honkProof, honkPub));
    }

    function test_Gas_05_RecursiveUltraHonk_VerifyOnly() public view {
        require(recHonk.verify(recProof, recPub));
    }
}
