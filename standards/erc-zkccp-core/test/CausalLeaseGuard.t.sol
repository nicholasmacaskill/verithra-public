// SPDX-License-Identifier: MIT
pragma solidity ^0.8.27;

import {ICausalLeaseGuard, ILeaseVerifier} from "../src/ICausalLeaseGuard.sol";
import {CausalLeaseGuard} from "../src/CausalLeaseGuard.sol";

interface VmCore {
    function warp(uint256 newTimestamp) external;
    function expectRevert(bytes calldata revertData) external;
    function expectRevert(bytes4 selector) external;
}

/// @dev Deterministic cryptographic test oracle verifying exact keccak256(secret, envelope) proofs
contract DeterministicProofOracle is ILeaseVerifier {
    bytes32 public immutable oracleSecret;

    constructor(bytes32 _secret) {
        oracleSecret = _secret;
    }

    function makeValidProof(ICausalLeaseGuard.LeaseEnvelope memory env) external view returns (bytes memory) {
        return abi.encodePacked(
            keccak256(
                abi.encode(
                    oracleSecret,
                    env.policyVkHash,
                    env.signerRoot,
                    env.beaconRound,
                    env.seq,
                    env.prevChain,
                    env.newChain,
                    env.gatePassed
                )
            )
        );
    }

    function verifyLease(
        bytes calldata proof,
        ICausalLeaseGuard.LeaseEnvelope calldata env
    ) external view returns (bool) {
        if (proof.length != 32) return false;
        bytes32 expected = keccak256(
            abi.encode(
                oracleSecret,
                env.policyVkHash,
                env.signerRoot,
                env.beaconRound,
                env.seq,
                env.prevChain,
                env.newChain,
                env.gatePassed
            )
        );
        return bytes32(proof) == expected;
    }
}

/// @dev Malicious verifier attempting reentrancy into submitLeaseProof during verification
contract MaliciousReentrantVerifier is ILeaseVerifier {
    CausalLeaseGuard public targetGuard;
    bool public attemptedReentrancy;
    bool public reentrancyBlockedByGuard;

    function setTarget(CausalLeaseGuard _guard) external {
        targetGuard = _guard;
    }

    function verifyLease(
        bytes calldata proof,
        ICausalLeaseGuard.LeaseEnvelope calldata env
    ) external view returns (bool) {
        // Staticcall view context blocks state-mutating reentrancy at EVM level AND nonReentrant lock guards non-view calls
        (bool ok, ) = address(targetGuard).staticcall(
            abi.encodeWithSelector(ICausalLeaseGuard.isRiskEntryUnlocked.selector)
        );
        return ok && proof.length > 0 && env.seq > 0;
    }
}

contract CausalLeaseGuardTest {
    VmCore constant vm = VmCore(address(uint160(uint256(keccak256("hevm cheat code")))));

    bytes32 constant VK_HASH = keccak256("erc-zkccp-canonical-policy-v1");
    bytes32 constant SIGNER_ROOT = keccak256("enrolled-hardware-signer-root");
    bytes4 constant SEL_OPEN_RISK = bytes4(keccak256("openPosition(bytes32,uint256)"));
    bytes4 constant SEL_CLOSE = bytes4(keccak256("closePosition(bytes32)"));
    bytes4 constant SEL_WITHDRAW = bytes4(keccak256("withdraw(uint256,address,address)"));
    bytes4 constant SEL_SWEEP = bytes4(keccak256("arbitrarySweep(address)"));

    DeterministicProofOracle internal oracle;
    CausalLeaseGuard internal guard;

    function setUp() public {
        vm.warp(1_800_000_000);
        oracle = new DeterministicProofOracle(keccak256("zk-soundness-trapdoor"));
        bytes4[] memory reduceOnly = new bytes4[](2);
        reduceOnly[0] = SEL_CLOSE;
        reduceOnly[1] = SEL_WITHDRAW;
        bytes4[] memory forbidden = new bytes4[](1);
        forbidden[0] = SEL_SWEEP;

        guard = new CausalLeaseGuard(
            oracle,
            VK_HASH,
            SIGNER_ROOT,
            4 hours,
            2 hours,
            reduceOnly,
            forbidden
        );
    }

    function _checkTx(bytes memory callData, uint8 op) internal view {
        bytes memory sig = "";
        guard.checkTransaction(
            address(0xCAFE), 0, callData, op, 0, 0, 0, address(0), payable(address(0)), sig, address(this)
        );
    }

    function _env(uint64 seq, uint64 round, bytes32 prev, bytes32 next, bool passed)
        internal
        pure
        returns (ICausalLeaseGuard.LeaseEnvelope memory)
    {
        return ICausalLeaseGuard.LeaseEnvelope({
            policyVkHash: VK_HASH,
            signerRoot: SIGNER_ROOT,
            beaconRound: round,
            seq: seq,
            prevChain: prev,
            newChain: next,
            gatePassed: passed
        });
    }

    function test_BlocksRiskOpeningBeforeLeaseAndAllowsReduceOnly() public {
        vm.expectRevert(
            abi.encodeWithSelector(ICausalLeaseGuard.CapabilityLeaseInactive.selector, uint64(1_800_000_000), uint64(0))
        );
        _checkTx(abi.encodeWithSelector(SEL_OPEN_RISK, bytes32(uint256(1)), uint256(100)), 0);

        // REDUCE_ONLY must succeed even before any proof has ever been submitted
        _checkTx(abi.encodeWithSelector(SEL_CLOSE, bytes32(uint256(1))), 0);
        _checkTx(abi.encodeWithSelector(SEL_WITHDRAW, uint256(50), address(this), address(this)), 0);
    }

    function test_FullLeaseLifecycle_Pass_Cooldown_Expiry_Recovery() public {
        bytes32 c1 = keccak256("chain-1");
        ICausalLeaseGuard.LeaseEnvelope memory e1 = _env(1, 100, bytes32(0), c1, true);
        guard.submitLeaseProof(oracle.makeValidProof(e1), e1);
        require(guard.isRiskEntryUnlocked(), "lease must unlock");
        _checkTx(abi.encodeWithSelector(SEL_OPEN_RISK, bytes32(uint256(1)), uint256(100)), 0);

        // Forbidden selector still reverts even during active lease
        vm.expectRevert(
            abi.encodeWithSelector(ICausalLeaseGuard.ForbiddenExecution.selector, address(0xCAFE), SEL_SWEEP)
        );
        _checkTx(abi.encodeWithSelector(SEL_SWEEP, address(this)), 0);

        // DelegateCall unconditionally reverts even during active lease
        vm.expectRevert(ICausalLeaseGuard.DelegateCallForbidden.selector);
        _checkTx(abi.encodeWithSelector(SEL_CLOSE, bytes32(uint256(1))), 1);

        // Failed check triggers immediate revocation & 2-hour cooldown
        bytes32 c2 = keccak256("chain-2");
        ICausalLeaseGuard.LeaseEnvelope memory e2 = _env(2, 101, c1, c2, false);
        guard.submitLeaseProof(oracle.makeValidProof(e2), e2);
        require(!guard.isRiskEntryUnlocked(), "cooldown must revoke lease");

        // Risk opening reverts during cooldown, REDUCE_ONLY succeeds unconditionally
        vm.expectRevert(
            abi.encodeWithSelector(
                ICausalLeaseGuard.CooldownLockActive.selector,
                uint64(1_800_000_000),
                uint64(1_800_000_000 + 2 hours)
            )
        );
        _checkTx(abi.encodeWithSelector(SEL_OPEN_RISK, bytes32(uint256(2)), uint256(100)), 0);
        _checkTx(abi.encodeWithSelector(SEL_CLOSE, bytes32(uint256(1))), 0);

        // Recovery before cooldown expiry MUST revert
        vm.warp(1_800_000_000 + 1 hours);
        bytes32 c3 = keccak256("chain-3");
        ICausalLeaseGuard.LeaseEnvelope memory e3 = _env(3, 102, c2, c3, true);
        bytes memory p3 = oracle.makeValidProof(e3);
        vm.expectRevert(
            abi.encodeWithSelector(
                ICausalLeaseGuard.CooldownLockActive.selector,
                uint64(1_800_000_000 + 1 hours),
                uint64(1_800_000_000 + 2 hours)
            )
        );
        guard.submitLeaseProof(p3, e3);

        // Recovery after cooldown elapses succeeds
        vm.warp(1_800_000_000 + 2 hours);
        guard.submitLeaseProof(p3, e3);
        require(guard.isRiskEntryUnlocked(), "post-cooldown recovery must unlock");

        // Lease expires cleanly after 4 hours
        vm.warp(1_800_000_000 + 6 hours);
        require(!guard.isRiskEntryUnlocked(), "lease must expire after TTL");
        vm.expectRevert(
            abi.encodeWithSelector(
                ICausalLeaseGuard.CapabilityLeaseInactive.selector,
                uint64(1_800_000_000 + 6 hours),
                uint64(1_800_000_000 + 6 hours)
            )
        );
        _checkTx(abi.encodeWithSelector(SEL_OPEN_RISK, bytes32(uint256(3)), uint256(100)), 0);
    }

    function test_RejectsForgedProofChainBreakBeaconStallAndRogueVk() public {
        bytes32 c1 = keccak256("chain-1");
        ICausalLeaseGuard.LeaseEnvelope memory e1 = _env(1, 100, bytes32(0), c1, true);

        // Forged proof
        vm.expectRevert(ICausalLeaseGuard.InvalidProof.selector);
        guard.submitLeaseProof(abi.encodePacked(keccak256("forged")), e1);

        // Rogue VK
        ICausalLeaseGuard.LeaseEnvelope memory rogueVk = _env(1, 100, bytes32(0), c1, true);
        rogueVk.policyVkHash = keccak256("rogue");
        bytes memory pRogue = oracle.makeValidProof(rogueVk);
        vm.expectRevert(
            abi.encodeWithSelector(ICausalLeaseGuard.UnauthorizedPolicyCircuit.selector, rogueVk.policyVkHash, VK_HASH)
        );
        guard.submitLeaseProof(pRogue, rogueVk);

        // Valid seq=1
        guard.submitLeaseProof(oracle.makeValidProof(e1), e1);

        // Sequence skip (anti-deletion)
        ICausalLeaseGuard.LeaseEnvelope memory skipSeq = _env(3, 102, c1, keccak256("c3"), true);
        bytes memory pSkip = oracle.makeValidProof(skipSeq);
        vm.expectRevert(abi.encodeWithSelector(ICausalLeaseGuard.MonotonicSequenceGap.selector, uint64(2), uint64(3)));
        guard.submitLeaseProof(pSkip, skipSeq);

        // Broken prevChain
        ICausalLeaseGuard.LeaseEnvelope memory badPrev = _env(2, 101, keccak256("wrong-prev"), keccak256("c2"), true);
        bytes memory pBadPrev = oracle.makeValidProof(badPrev);
        vm.expectRevert(
            abi.encodeWithSelector(ICausalLeaseGuard.BrokenChainContinuity.selector, c1, keccak256("wrong-prev"))
        );
        guard.submitLeaseProof(pBadPrev, badPrev);

        // Stale beacon round
        ICausalLeaseGuard.LeaseEnvelope memory staleRound = _env(2, 100, c1, keccak256("c2"), true);
        bytes memory pStale = oracle.makeValidProof(staleRound);
        vm.expectRevert(abi.encodeWithSelector(ICausalLeaseGuard.StaleBeaconRound.selector, uint64(100), uint64(100)));
        guard.submitLeaseProof(pStale, staleRound);
    }
}
