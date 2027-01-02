// SPDX-License-Identifier: MIT
pragma solidity ^0.8.27;

import {Groth16LeaseVerifier} from "../src/Groth16LeaseVerifier.sol";
import {PlonkLeaseVerifier} from "../src/PlonkLeaseVerifier.sol";
import {CanonicalHonkLeaseVerifier} from "../src/CanonicalHonkLeaseVerifier.sol";
import {HonkVerifier} from "../src/HonkVerifier.sol";
import {RecursiveHonkVerifier} from "../src/RecursiveHonkVerifier.sol";
import {ICausalLeaseGuard} from "@zkccp/ICausalLeaseGuard.sol";
import {PlonkLeaseAdapter, IRawSnarkPlonkVerifier} from "@zkccp/adapters/PlonkLeaseAdapter.sol";
import {UltraHonkLeaseAdapter, IRawUltraHonkVerifier} from "@zkccp/adapters/UltraHonkLeaseAdapter.sol";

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
/// @notice Comprehensive soundness, EIP-170, tamper, and BN254-aliasing test suite across FIVE real
///         Solidity 0.8.27 ZK verifiers + ERC-ZKCCP v2.2 adapters:
///           [Tier A — Strict Identical 7-Input 110-Round MiMC-5 Canonical Lease Circuit]
///           1. Groth16 (BN254, circuit-specific Phase-2 gas-floor reference)
///           2. Universal BN254 PLONK (EF PSE Round-80 MPC, zero circuit-specific toxic waste)
///           3. Canonical 7-Input Noir UltraHonk (`CanonicalHonkLeaseVerifier.sol`)
///           [Tier B — Rich Non-Native & Cross-Domain Recursive Workload Frontier]
///           4. Direct Noir UltraHonk (`HonkVerifier.sol`, 97,496-gate Apple SEP P-256 + Drand zkDSP)
///           5. Recursive UltraHonk-in-UltraHonk (`RecursiveHonkVerifier.sol`, 1.48M-gate 24-input master)
contract LeaseVerifierParetoTest {
    VmPareto constant vm = VmPareto(address(uint160(uint256(keccak256("hevm cheat code")))));

    uint256 internal constant BN254_R =
        21888242871839275222246405745257275088548364400416034343698204186575808495617;

    Groth16LeaseVerifier internal g16;
    PlonkLeaseVerifier internal plonk;
    CanonicalHonkLeaseVerifier internal canonicalHonk;
    HonkVerifier internal honk;
    RecursiveHonkVerifier internal recHonk;

    PlonkLeaseAdapter internal plonkAdapter;
    UltraHonkLeaseAdapter internal honkAdapter;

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
        plonkAdapter = new PlonkLeaseAdapter(IRawSnarkPlonkVerifier(address(plonk)));
        honkAdapter = new UltraHonkLeaseAdapter(IRawUltraHonkVerifier(address(canonicalHonk)));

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
        for (uint256 i = 0; i < cPub.length; i++) {
            canonicalHonkPub[i] = vm.parseBytes32(string.concat("0x", cPub[i]));
            // Enforce exact bit-for-bit public input parity across all 3 Tier-A MiMC-5 backends
            require(uint256(canonicalHonkPub[i]) == g16Pub[i], "Noir vs Groth16 pub mismatch");
            require(uint256(canonicalHonkPub[i]) == plonkPub[i], "Noir vs PLONK pub mismatch");
        }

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

    function _flipByte(bytes memory src, uint256 idx) internal pure returns (bytes memory out) {
        out = new bytes(src.length);
        for (uint256 i = 0; i < src.length; i++) out[i] = src[i];
        out[idx] = bytes1(uint8(out[idx]) ^ 0x01);
    }

    function test_01_Groth16_VerifyGenuineAndRejectAllTampers() public view {
        require(address(g16).code.length < 24576, "EIP-170");
        require(g16.verifyProof(g16A, g16B, g16C, g16Pub), "genuine Groth16 must pass");

        // 1. Public-input tamper
        uint256[7] memory forgedPub = g16Pub;
        forgedPub[6] = 0;
        require(!g16.verifyProof(g16A, g16B, g16C, forgedPub), "forged Groth16 pub must fail");

        // 2. Proof-coordinate tamper
        uint256[2] memory forgedA = g16A;
        forgedA[0] = forgedA[0] ^ 1;
        require(!g16.verifyProof(forgedA, g16B, g16C, g16Pub), "forged Groth16 proof must fail");

        // 3. Non-canonical >= BN254_R public input aliasing rejection
        uint256[7] memory aliasedPub = g16Pub;
        aliasedPub[3] = g16Pub[3] + BN254_R;
        require(!g16.verifyProof(g16A, g16B, g16C, aliasedPub), "aliased >= BN254_R Groth16 pub must fail");
    }

    function test_02_UniversalPlonk_VerifyGenuineAndRejectAllTampers() public view {
        require(address(plonk).code.length < 24576, "EIP-170");
        require(plonk.verifyProof(plonkProof, plonkPub), "genuine Universal PLONK must pass");

        // 1. Public-input tamper
        uint256[7] memory forgedPub = plonkPub;
        forgedPub[6] = 0;
        require(!plonk.verifyProof(plonkProof, forgedPub), "forged PLONK pub must fail");

        // 2. Proof-scalar tamper (eval_a at index 18)
        uint256[24] memory forgedProof = plonkProof;
        forgedProof[18] = (forgedProof[18] + 1) % BN254_R;
        require(!plonk.verifyProof(forgedProof, plonkPub), "forged PLONK proof must fail");

        // 3. Non-canonical >= BN254_R public input aliasing rejection
        uint256[7] memory aliasedPub = plonkPub;
        aliasedPub[3] = plonkPub[3] + BN254_R;
        require(!plonk.verifyProof(plonkProof, aliasedPub), "aliased >= BN254_R PLONK pub must fail");
    }

    function test_03_CanonicalNoirUltraHonk_VerifyGenuineAndRejectAllTampers() public {
        require(address(canonicalHonk).code.length < 24576, "EIP-170");
        require(canonicalHonk.verify(canonicalHonkProof, canonicalHonkPub), "genuine Canonical Noir UltraHonk must pass");

        // 1. Public-input tamper
        bytes32[] memory forgedPub = new bytes32[](canonicalHonkPub.length);
        for (uint256 i = 0; i < canonicalHonkPub.length; i++) forgedPub[i] = canonicalHonkPub[i];
        forgedPub[6] = bytes32(uint256(0));
        vm.expectRevert();
        canonicalHonk.verify(canonicalHonkProof, forgedPub);

        // 2. Proof-byte tamper
        bytes memory forgedProof = _flipByte(canonicalHonkProof, canonicalHonkProof.length - 1);
        vm.expectRevert();
        canonicalHonk.verify(forgedProof, canonicalHonkPub);

        // 3. Non-canonical >= BN254_R public input rejection via UltraHonkLeaseAdapter + raw verifier
        bytes32[] memory aliasedPub = new bytes32[](canonicalHonkPub.length);
        for (uint256 i = 0; i < canonicalHonkPub.length; i++) aliasedPub[i] = canonicalHonkPub[i];
        aliasedPub[3] = bytes32(uint256(canonicalHonkPub[3]) + BN254_R);
        vm.expectRevert();
        canonicalHonk.verify(canonicalHonkProof, aliasedPub);
    }

    function test_04_DirectUltraHonk_VerifyGenuineAndRejectAllTampers() public {
        require(address(honk).code.length < 24576, "EIP-170");
        require(honk.verify(honkProof, honkPub), "genuine Direct UltraHonk must pass");

        // 1. Public-input tamper
        bytes32[] memory forgedPub = new bytes32[](honkPub.length);
        for (uint256 i = 0; i < honkPub.length; i++) forgedPub[i] = honkPub[i];
        forgedPub[11] = bytes32(uint256(0));
        vm.expectRevert();
        honk.verify(honkProof, forgedPub);

        // 2. Proof-byte tamper
        bytes memory forgedProof = _flipByte(honkProof, honkProof.length - 1);
        vm.expectRevert();
        honk.verify(forgedProof, honkPub);

        // 3. Non-canonical >= BN254_R public input rejection
        bytes32[] memory aliasedPub = new bytes32[](honkPub.length);
        for (uint256 i = 0; i < honkPub.length; i++) aliasedPub[i] = honkPub[i];
        aliasedPub[6] = bytes32(uint256(honkPub[6]) + BN254_R);
        vm.expectRevert();
        honk.verify(honkProof, aliasedPub);
    }

    function test_05_RecursiveUltraHonk_VerifyGenuineAndRejectAllTampers() public {
        require(address(recHonk).code.length < 24576, "EIP-170");
        require(recPub.length == 24, "expected 24 hardened recursive public inputs");
        require(recHonk.verify(recProof, recPub), "genuine Recursive UltraHonk must pass");

        // 1. Public-input tamper (inflate ivc_all_peak_roc_bps at index 22)
        bytes32[] memory forgedPub = new bytes32[](recPub.length);
        for (uint256 i = 0; i < recPub.length; i++) forgedPub[i] = recPub[i];
        forgedPub[22] = bytes32(uint256(9999));
        vm.expectRevert();
        recHonk.verify(recProof, forgedPub);

        // 2. Proof-byte tamper
        bytes memory forgedProof = _flipByte(recProof, recProof.length - 1);
        vm.expectRevert();
        recHonk.verify(forgedProof, recPub);

        // 3. Non-canonical >= BN254_R public input rejection
        bytes32[] memory aliasedPub = new bytes32[](recPub.length);
        for (uint256 i = 0; i < recPub.length; i++) aliasedPub[i] = recPub[i];
        aliasedPub[7] = bytes32(uint256(recPub[7]) + BN254_R);
        vm.expectRevert();
        recHonk.verify(recProof, aliasedPub);
    }

    function test_06_Adapters_RejectAliasingAndWrongDomain() public {
        // Prove BOTH PlonkLeaseAdapter and UltraHonkLeaseAdapter accept arbitrary 256-bit policyVkHash (>= BN254_R)
        // without modulus bricking, while strictly rejecting >= BN254_R aliasing on signerRoot/prevChain/newChain!
        bytes32 highPolicyHash = bytes32(type(uint256).max - 7); // >= BN254_R
        ICausalLeaseGuard.LeaseEnvelope memory aliasedEnv = ICausalLeaseGuard.LeaseEnvelope({
            chainId: block.chainid,
            guardAddress: address(this),
            policyVkHash: highPolicyHash,
            signerRoot: bytes32(BN254_R), // invalid >= BN254_R
            beaconRound: 35343304,
            seq: 1,
            prevChain: bytes32(0),
            newChain: bytes32(uint256(1)),
            gatePassed: true
        });
        bytes memory plonkBytes = abi.encode(plonkProof);
        require(!plonkAdapter.verifyLease(plonkBytes, aliasedEnv), "PlonkLeaseAdapter must reject >= BN254_R");
        require(!honkAdapter.verifyLease(canonicalHonkProof, aliasedEnv), "UltraHonkLeaseAdapter must reject >= BN254_R");

        // Valid < BN254_R envelope with high 256-bit policyVkHash reaches underlying verifier cleanly
        // (and reverts/returns false only because domainPolicyDigest != benchmark policyVkHash, proving 7-input wiring!)
        ICausalLeaseGuard.LeaseEnvelope memory wrongDomainEnv = ICausalLeaseGuard.LeaseEnvelope({
            chainId: block.chainid,
            guardAddress: address(this),
            policyVkHash: highPolicyHash,
            signerRoot: canonicalHonkPub[1],
            beaconRound: 35343304,
            seq: 1,
            prevChain: canonicalHonkPub[4],
            newChain: canonicalHonkPub[5],
            gatePassed: true
        });
        require(!plonkAdapter.verifyLease(plonkBytes, wrongDomainEnv), "PlonkLeaseAdapter domain mismatch must return false");
        vm.expectRevert();
        honkAdapter.verifyLease(canonicalHonkProof, wrongDomainEnv);
    }
}
