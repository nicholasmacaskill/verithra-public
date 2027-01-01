// SPDX-License-Identifier: MIT
pragma solidity ^0.8.27;

import {ICausalLeaseGuard, ILeaseVerifier} from "../src/ICausalLeaseGuard.sol";
import {CausalLeaseGuard} from "../src/CausalLeaseGuard.sol";

interface VmSymbolic {
    function warp(uint256 newTimestamp) external;
    function assume(bool condition) external;
}

/// @dev Symbolic verifier oracle for Z3 SMT proofs:
///      proof[0] == 0x01 models a cryptographically valid SNARK verification;
///      any other proof models an invalid/forged proof rejected by the verifier.
contract SymbolicLeaseVerifier is ILeaseVerifier {
    function verifyLease(
        bytes calldata proof,
        ICausalLeaseGuard.LeaseEnvelope calldata
    ) external pure returns (bool) {
        return proof.length == 1 && proof[0] == 0x01;
    }
}

/// @title CausalLeaseGuardSymbolicTest (a16z Halmos Z3 SMT Formal Verification Suite)
/// @notice Mathematically proves 7 core ERC-ZKCCP safety, liveness, replay-resistance,
///         and anti-griefing invariants across the entire symbolic 256-bit state space
///         using Z3 SMT solving (zero random sampling).
contract CausalLeaseGuardSymbolicTest {
    VmSymbolic constant vm = VmSymbolic(address(uint160(uint256(keccak256("hevm cheat code")))));

    bytes32 constant VK_HASH = keccak256("erc-zkccp-canonical-policy-v1");
    bytes32 constant SIGNER_ROOT = keccak256("enrolled-hardware-signer-root");
    bytes4 constant SEL_CLOSE = bytes4(keccak256("closePosition(bytes32)"));
    bytes4 constant SEL_WITHDRAW = bytes4(keccak256("withdraw(uint256,address,address)"));
    bytes4 constant SEL_SWEEP = bytes4(keccak256("arbitrarySweep(address)"));
    uint64 constant LEASE_DURATION = 4 hours;
    uint64 constant COOLDOWN_DURATION = 2 hours;

    SymbolicLeaseVerifier internal verifier;
    CausalLeaseGuard internal guard;

    function setUp() public {
        verifier = new SymbolicLeaseVerifier();
        bytes4[] memory reduceOnly = new bytes4[](2);
        reduceOnly[0] = SEL_CLOSE;
        reduceOnly[1] = SEL_WITHDRAW;
        bytes4[] memory forbidden = new bytes4[](1);
        forbidden[0] = SEL_SWEEP;

        guard = new CausalLeaseGuard(
            verifier,
            VK_HASH,
            SIGNER_ROOT,
            LEASE_DURATION,
            COOLDOWN_DURATION,
            reduceOnly,
            forbidden
        );
    }

    function _validProof() internal pure returns (bytes memory) {
        return hex"01";
    }

    function _invalidProof() internal pure returns (bytes memory) {
        return hex"00";
    }

    function _callCheckTx(address target, uint256 value, bytes memory data, uint8 op) internal view returns (bool ok, bytes memory ret) {
        (ok, ret) = address(guard).staticcall(
            abi.encodeWithSelector(
                ICausalLeaseGuard.checkTransaction.selector,
                target,
                value,
                data,
                op,
                0,
                0,
                0,
                address(0),
                payable(address(0)),
                bytes(""),
                address(this)
            )
        );
    }

    /// @notice INV-1 (Unconditional REDUCE_ONLY Exit Liveness):
    ///         Under ANY symbolic lease transition (unlocked OR cooldown-locked) and ANY future timestamp,
    ///         a REDUCE_ONLY exit call (operation == 0) NEVER reverts and NEVER panics.
    function check_INV1_ReduceOnlyExitLiveness(
        address target,
        uint256 value,
        uint64 t1,
        uint64 t2,
        uint64 round1,
        bytes32 chain1,
        bool gate1
    ) public {
        vm.assume(t1 > 0 && t1 <= type(uint64).max - LEASE_DURATION);
        vm.assume(t2 >= t1);
        vm.assume(round1 > 0);
        vm.assume(chain1 != bytes32(0));

        vm.warp(t1);
        guard.submitLeaseProof(
            _validProof(),
            ICausalLeaseGuard.LeaseEnvelope({
                policyVkHash: VK_HASH,
                signerRoot: SIGNER_ROOT,
                beaconRound: round1,
                seq: 1,
                prevChain: bytes32(0),
                newChain: chain1,
                gatePassed: gate1
            })
        );

        vm.warp(t2);
        (bool okClose, ) = _callCheckTx(target, value, abi.encodeWithSelector(SEL_CLOSE), 0);
        (bool okWithdraw, ) = _callCheckTx(target, value, abi.encodeWithSelector(SEL_WITHDRAW), 0);
        assert(okClose);
        assert(okWithdraw);
    }

    /// @notice INV-2 (Fail-Closed RISK_OPENING Enforcement):
    ///         For ANY non-REDUCE_ONLY selector, whenever timestamp >= leaseExpiresAt OR timestamp < cooldownUntil,
    ///         checkTransaction ALWAYS reverts.
    function check_INV2_RiskOpeningFailsClosed(
        address target,
        uint256 value,
        bytes4 sel,
        uint64 t1,
        uint64 t2,
        uint64 round1,
        bytes32 chain1,
        bool gate1
    ) public {
        vm.assume(sel != SEL_CLOSE && sel != SEL_WITHDRAW);
        vm.assume(t1 > 0 && t1 <= type(uint64).max - LEASE_DURATION);
        vm.assume(t2 >= t1);
        vm.assume(round1 > 0);
        vm.assume(chain1 != bytes32(0));

        vm.warp(t1);
        guard.submitLeaseProof(
            _validProof(),
            ICausalLeaseGuard.LeaseEnvelope({
                policyVkHash: VK_HASH,
                signerRoot: SIGNER_ROOT,
                beaconRound: round1,
                seq: 1,
                prevChain: bytes32(0),
                newChain: chain1,
                gatePassed: gate1
            })
        );

        vm.warp(t2);
        bool inactiveOrCooling = (t2 >= guard.leaseExpiresAt()) || (t2 < guard.cooldownUntil());
        vm.assume(inactiveOrCooling);

        (bool ok, ) = _callCheckTx(target, value, abi.encodeWithSelector(sel), 0);
        assert(!ok);
    }

    /// @notice INV-3 (Unconditional DelegateCall Ban):
    ///         Any operation != 0 ALWAYS reverts with DelegateCallForbidden(), EVEN for REDUCE_ONLY
    ///         selectors AND EVEN while a fresh valid capability lease is active.
    function check_INV3_DelegateCallUnconditionallyBanned(
        address target,
        uint256 value,
        bytes4 sel,
        uint8 op,
        uint64 t1,
        uint64 round1,
        bytes32 chain1
    ) public {
        vm.assume(op != 0);
        vm.assume(t1 > 0 && t1 <= type(uint64).max - LEASE_DURATION);
        vm.assume(round1 > 0);
        vm.assume(chain1 != bytes32(0));

        vm.warp(t1);
        guard.submitLeaseProof(
            _validProof(),
            ICausalLeaseGuard.LeaseEnvelope({
                policyVkHash: VK_HASH,
                signerRoot: SIGNER_ROOT,
                beaconRound: round1,
                seq: 1,
                prevChain: bytes32(0),
                newChain: chain1,
                gatePassed: true
            })
        );

        (bool ok, bytes memory ret) = _callCheckTx(target, value, abi.encodeWithSelector(sel), op);
        assert(!ok);
        assert(ret.length == 4 && bytes4(ret) == ICausalLeaseGuard.DelegateCallForbidden.selector);
    }

    /// @notice INV-4 (FORBIDDEN Selectors Always Blocked Even Under Active Lease):
    ///         Any globally forbidden selector reverts even immediately after unlocking a valid lease.
    function check_INV4_ForbiddenSelectorAlwaysBlocked(
        address target,
        uint256 value,
        uint64 t1,
        uint64 round1,
        bytes32 chain1
    ) public {
        vm.assume(t1 > 0 && t1 <= type(uint64).max - LEASE_DURATION);
        vm.assume(round1 > 0);
        vm.assume(chain1 != bytes32(0));

        vm.warp(t1);
        guard.submitLeaseProof(
            _validProof(),
            ICausalLeaseGuard.LeaseEnvelope({
                policyVkHash: VK_HASH,
                signerRoot: SIGNER_ROOT,
                beaconRound: round1,
                seq: 1,
                prevChain: bytes32(0),
                newChain: chain1,
                gatePassed: true
            })
        );
        assert(guard.isRiskEntryUnlocked());

        (bool ok, ) = _callCheckTx(target, value, abi.encodeWithSelector(SEL_SWEEP), 0);
        assert(!ok);
    }

    /// @notice INV-5 (Stale Beacon, Sequence Gap, and Chain Replay Always Revert):
    ///         Zero off-by-one or replay bypasses on beaconRound, seq, prevChain, or trivial newChain.
    function check_INV5_StaleBeaconAndReplayAlwaysRevert(
        uint64 t1,
        uint64 r1,
        bytes32 c1,
        uint64 r2,
        uint64 seq2,
        bytes32 prev2,
        bytes32 c2,
        bool gate2
    ) public {
        vm.assume(t1 > 0 && t1 <= type(uint64).max - LEASE_DURATION);
        vm.assume(r1 > 0);
        vm.assume(c1 != bytes32(0));

        vm.warp(t1);
        guard.submitLeaseProof(
            _validProof(),
            ICausalLeaseGuard.LeaseEnvelope({
                policyVkHash: VK_HASH,
                signerRoot: SIGNER_ROOT,
                beaconRound: r1,
                seq: 1,
                prevChain: bytes32(0),
                newChain: c1,
                gatePassed: true
            })
        );

        bool violatesMonotonicity = (r2 <= r1) || (seq2 != 2) || (prev2 != c1) || (c2 == bytes32(0)) || (c2 == prev2);
        vm.assume(violatesMonotonicity);

        (bool ok, ) = address(guard).call(
            abi.encodeWithSelector(
                ICausalLeaseGuard.submitLeaseProof.selector,
                _validProof(),
                ICausalLeaseGuard.LeaseEnvelope({
                    policyVkHash: VK_HASH,
                    signerRoot: SIGNER_ROOT,
                    beaconRound: r2,
                    seq: seq2,
                    prevChain: prev2,
                    newChain: c2,
                    gatePassed: gate2
                })
            )
        );
        assert(!ok);
    }

    /// @notice INV-6 (Anti-Griefing: Wrong VK, Wrong Signer Root, or Invalid Proof Never Mutates State):
    ///         An attacker cannot forge a cooldown lock or advance seq/beaconRound without a valid proof.
    function check_INV6_InvalidProofCannotMutateOrGriefState(
        uint64 t1,
        bytes32 vk,
        bytes32 signer,
        uint64 r1,
        bytes32 c1,
        bool gate1,
        bool proofValid
    ) public {
        vm.assume(t1 > 0 && t1 <= type(uint64).max - LEASE_DURATION);
        vm.assume(r1 > 0);
        vm.assume(c1 != bytes32(0));
        vm.assume(vk != VK_HASH || signer != SIGNER_ROOT || !proofValid);

        vm.warp(t1);
        bytes memory proof = proofValid ? _validProof() : _invalidProof();
        (bool ok, ) = address(guard).call(
            abi.encodeWithSelector(
                ICausalLeaseGuard.submitLeaseProof.selector,
                proof,
                ICausalLeaseGuard.LeaseEnvelope({
                    policyVkHash: vk,
                    signerRoot: signer,
                    beaconRound: r1,
                    seq: 1,
                    prevChain: bytes32(0),
                    newChain: c1,
                    gatePassed: gate1
                })
            )
        );
        assert(!ok);
        assert(guard.lastVerifiedSeq() == 0);
        assert(guard.lastBeaconRound() == 0);
        assert(guard.lastChainHead() == bytes32(0));
        assert(guard.leaseExpiresAt() == 0);
        assert(guard.cooldownUntil() == 0);
    }

    /// @notice INV-7 (Cooldown Lock Prevents Premature Risk Unlock):
    ///         After a failed gate locks cooldownUntil = t1 + COOLDOWN_DURATION, ANY valid gatePassed == true
    ///         proof submitted while t2 < cooldownUntil ALWAYS reverts with CooldownLockActive.
    function check_INV7_CooldownLockPreventsPrematureUnlock(
        uint64 t1,
        uint64 t2,
        uint64 r1,
        uint64 r2,
        bytes32 c1,
        bytes32 c2
    ) public {
        vm.assume(t1 > 0 && t1 <= type(uint64).max - LEASE_DURATION);
        vm.assume(r1 > 0 && r2 > r1);
        vm.assume(c1 != bytes32(0) && c2 != bytes32(0) && c2 != c1);

        vm.warp(t1);
        guard.submitLeaseProof(
            _validProof(),
            ICausalLeaseGuard.LeaseEnvelope({
                policyVkHash: VK_HASH,
                signerRoot: SIGNER_ROOT,
                beaconRound: r1,
                seq: 1,
                prevChain: bytes32(0),
                newChain: c1,
                gatePassed: false
            })
        );

        uint64 coolEnd = guard.cooldownUntil();
        vm.assume(t2 >= t1 && t2 < coolEnd);
        vm.warp(t2);

        (bool ok, bytes memory ret) = address(guard).call(
            abi.encodeWithSelector(
                ICausalLeaseGuard.submitLeaseProof.selector,
                _validProof(),
                ICausalLeaseGuard.LeaseEnvelope({
                    policyVkHash: VK_HASH,
                    signerRoot: SIGNER_ROOT,
                    beaconRound: r2,
                    seq: 2,
                    prevChain: c1,
                    newChain: c2,
                    gatePassed: true
                })
            )
        );
        assert(!ok);
        assert(ret.length >= 4 && bytes4(ret) == ICausalLeaseGuard.CooldownLockActive.selector);
        assert(!guard.isRiskEntryUnlocked());
    }
}
