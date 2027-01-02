// SPDX-License-Identifier: MIT
pragma solidity ^0.8.27;

import {IVerifier, RecursiveHonkVerifier} from "../src/RecursiveHonkVerifier.sol";
import {VerithraSafeCapabilityGuard} from "../src/VerithraSafeCapabilityGuard.sol";

interface VmSafe {
    function warp(uint256 newTimestamp) external;
    function readFile(string calldata path) external view returns (string memory);
    function parseJsonString(string calldata json, string calldata key) external pure returns (string memory);
    function parseJsonStringArray(string calldata json, string calldata key) external pure returns (string[] memory);
    function parseBytes(string calldata s) external pure returns (bytes memory);
    function parseBytes32(string calldata s) external pure returns (bytes32);
    function expectRevert(bytes calldata revertData) external;
    function expectRevert() external;
}

contract VerithraSafeCapabilityGuardTest {
    VmSafe constant vm = VmSafe(address(uint160(uint256(keccak256("hevm cheat code")))));

    RecursiveHonkVerifier internal recVerifier;
    VerithraSafeCapabilityGuard internal safeGuard;

    bytes internal recProof;
    bytes32[] internal recPub;

    bytes4 constant SEL_OPEN_POSITION = bytes4(keccak256("openPosition(bytes32,uint256)"));
    bytes4 constant SEL_CLOSE_POSITION = bytes4(keccak256("closePosition(bytes32)"));
    bytes4 constant SEL_WITHDRAW = bytes4(keccak256("withdraw(uint256,address,address)"));
    bytes4 constant SEL_SET_GUARD = bytes4(keccak256("setGuard(address)"));

    function setUp() public {
        vm.warp(1_800_000_000);
        string memory json = vm.readFile("../verithra-ccp-recursive-master.json");
        recProof = vm.parseBytes(string.concat("0x", vm.parseJsonString(json, ".proof_hex")));
        string[] memory rawPub = vm.parseJsonStringArray(json, ".public_inputs_hex");
        recPub = new bytes32[](rawPub.length);
        for (uint256 i = 0; i < rawPub.length; i++) {
            recPub[i] = vm.parseBytes32(string.concat("0x", rawPub[i]));
        }
        require(recPub.length == 24, "expected 24 outer recursive public inputs");

        bytes32 sepPubHash = bytes32((uint256(recPub[2]) << 128) | uint256(recPub[3]));
        bytes4[] memory reduceOnly = new bytes4[](2);
        reduceOnly[0] = SEL_CLOSE_POSITION;
        reduceOnly[1] = SEL_WITHDRAW;

        recVerifier = new RecursiveHonkVerifier();
        safeGuard = new VerithraSafeCapabilityGuard(
            IVerifier(address(recVerifier)),
            recPub[0],
            recPub[1],
            sepPubHash,
            recPub[13],
            uint64(uint256(recPub[14])),
            recPub[15],
            4 hours,
            2 hours,
            reduceOnly
        );
    }

    function _safeCheck(address to, bytes memory callData, uint8 op) internal view {
        bytes memory emptySig = "";
        safeGuard.checkTransaction(
            to,
            0,
            callData,
            op,
            0,
            0,
            0,
            address(0),
            payable(address(0)),
            emptySig,
            address(this)
        );
    }

    function test_SafeGuardBlocksRiskOpeningBeforeRecursiveProof() public {
        bytes memory openCall = abi.encodeWithSelector(SEL_OPEN_POSITION, keccak256("order"), uint256(100));
        vm.expectRevert(
            abi.encodeWithSelector(
                VerithraSafeCapabilityGuard.CapabilityLeaseInactive.selector,
                uint64(1_800_000_000),
                uint64(0)
            )
        );
        _safeCheck(address(0xBEEF), openCall, 0);
    }

    function test_SafeGuardUnconditionallyAllowsReduceOnlyBeforeProof() public view {
        bytes memory closeCall = abi.encodeWithSelector(SEL_CLOSE_POSITION, keccak256("order"));
        _safeCheck(address(0xBEEF), closeCall, 0);

        bytes memory withdrawCall = abi.encodeWithSelector(SEL_WITHDRAW, uint256(100), address(this), address(this));
        _safeCheck(address(0xBEEF), withdrawCall, 0);
    }

    function test_SingleCallRecursiveProofUnlocksSafeExecution() public {
        safeGuard.submitRecursiveCapabilityProof(recProof, recPub);
        require(safeGuard.isRiskEntryUnlocked(), "recursive proof must unlock Safe lease");
        require(safeGuard.lastVerifiedSeq() == 1, "seq must advance to 1");
        require(safeGuard.lastCoupledBinding() == recPub[23], "coupled binding must match");

        bytes memory openCall = abi.encodeWithSelector(SEL_OPEN_POSITION, keccak256("order"), uint256(100));
        _safeCheck(address(0xBEEF), openCall, 0);

        vm.expectRevert(abi.encodeWithSelector(VerithraSafeCapabilityGuard.DelegateCallForbidden.selector));
        _safeCheck(address(0xBEEF), openCall, 1);

        // Safe self-call (e.g., setGuard(0)) MUST revert unconditionally even with active lease!
        bytes memory selfAdmin = abi.encodeWithSelector(SEL_SET_GUARD, address(0));
        vm.expectRevert(
            abi.encodeWithSelector(VerithraSafeCapabilityGuard.SelfCallForbidden.selector, address(this), SEL_SET_GUARD)
        );
        _safeCheck(address(this), selfAdmin, 0);
    }

    function test_RevertForgedRecursiveAllWalletRoc() public {
        bytes32[] memory forged = new bytes32[](24);
        for (uint256 i = 0; i < 24; i++) forged[i] = recPub[i];
        forged[22] = bytes32(uint256(9999));

        vm.expectRevert();
        safeGuard.submitRecursiveCapabilityProof(recProof, forged);
    }

    function test_RevertUnauthorizedInnerCircuitVkHash() public {
        bytes32[] memory forged = new bytes32[](24);
        for (uint256 i = 0; i < 24; i++) forged[i] = recPub[i];
        bytes32 fakeVk = keccak256("rogue-circuit");
        forged[0] = fakeVk;

        vm.expectRevert(
            abi.encodeWithSelector(
                VerithraSafeCapabilityGuard.UnauthorizedInnerCircuit.selector,
                fakeVk,
                recPub[0]
            )
        );
        safeGuard.submitRecursiveCapabilityProof(recProof, forged);
    }

    function test_RevertForgedZkdspPolicyHash() public {
        bytes32[] memory forged = new bytes32[](24);
        for (uint256 i = 0; i < 24; i++) forged[i] = recPub[i];
        bytes32 relaxedPolicy = keccak256("relaxed-u32-max-policy");
        forged[13] = relaxedPolicy;

        vm.expectRevert(
            abi.encodeWithSelector(
                VerithraSafeCapabilityGuard.PolicyHashMismatch.selector,
                relaxedPolicy,
                recPub[13]
            )
        );
        safeGuard.submitRecursiveCapabilityProof(recProof, forged);
    }

    function test_RevertForgedIvcPrevStateCommit() public {
        bytes32[] memory forged = new bytes32[](24);
        for (uint256 i = 0; i < 24; i++) forged[i] = recPub[i];
        bytes32 fakePrevCommit = keccak256("forged-chunk-7-commit");
        forged[15] = fakePrevCommit;

        vm.expectRevert(
            abi.encodeWithSelector(
                VerithraSafeCapabilityGuard.IvcAnchorMismatch.selector,
                uint64(uint256(recPub[14])),
                uint64(uint256(recPub[14])),
                fakePrevCommit,
                recPub[15]
            )
        );
        safeGuard.submitRecursiveCapabilityProof(recProof, forged);
    }

    function test_RevertRecursiveProofReplay() public {
        safeGuard.submitRecursiveCapabilityProof(recProof, recPub);
        uint64 round = uint64(uint256(recPub[4]));
        vm.expectRevert(
            abi.encodeWithSelector(VerithraSafeCapabilityGuard.StaleBeaconRound.selector, round, round)
        );
        safeGuard.submitRecursiveCapabilityProof(recProof, recPub);
    }
}
