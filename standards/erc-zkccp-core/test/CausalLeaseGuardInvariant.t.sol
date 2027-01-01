// SPDX-License-Identifier: MIT
pragma solidity ^0.8.27;

import {ICausalLeaseGuard} from "../src/ICausalLeaseGuard.sol";
import {CausalLeaseGuard} from "../src/CausalLeaseGuard.sol";
import {DeterministicProofOracle} from "./CausalLeaseGuard.t.sol";

interface VmFuzz {
    function warp(uint256 newTimestamp) external;
}

/// @title CausalLeaseAdversarialHandler
/// @notice Stateful fuzzing handler executing randomized honest & adversarial call sequences
///         against CausalLeaseGuard (1,000 runs x 128 depth = 128,000 fuzz calls in Foundry).
contract CausalLeaseAdversarialHandler {
    VmFuzz constant vm = VmFuzz(address(uint160(uint256(keccak256("hevm cheat code")))));

    bytes32 constant VK_HASH = keccak256("erc-zkccp-canonical-policy-v1");
    bytes32 constant SIGNER_ROOT = keccak256("enrolled-hardware-signer-root");
    bytes4 constant SEL_OPEN_RISK = bytes4(keccak256("openPosition(bytes32,uint256)"));
    bytes4 constant SEL_CLOSE = bytes4(keccak256("closePosition(bytes32)"));
    bytes4 constant SEL_WITHDRAW = bytes4(keccak256("withdraw(uint256,address,address)"));

    DeterministicProofOracle public immutable oracle;
    CausalLeaseGuard public immutable guard;

    // Ghost variables tracking strict safety & liveness invariants across all 128,000 calls
    uint256 public ghostUnauthorizedRiskOpens;
    uint256 public ghostReduceOnlyFailures;
    uint256 public ghostDelegateCallSuccesses;
    uint256 public ghostMonotonicityViolations;
    uint256 public ghostValidRiskOpens;
    uint256 public ghostReduceOnlySuccesses;
    uint256 public ghostForgedProofsRejected;

    uint64 public ghostLastSeq;
    uint64 public ghostLastBeacon;

    constructor(DeterministicProofOracle _oracle, CausalLeaseGuard _guard) {
        oracle = _oracle;
        guard = _guard;
    }

    function _bound(uint256 x, uint256 minVal, uint256 maxVal) internal pure returns (uint256) {
        return minVal + (x % (maxVal - minVal + 1));
    }

    function act_warpTime(uint256 dtSeed) external {
        uint256 dt = _bound(dtSeed, 1, 6 hours);
        vm.warp(block.timestamp + dt);
    }

    function act_submitHonestLease(uint256 beaconDeltaSeed, bool gatePassed, bytes32 salt) external {
        uint64 prevSeq = guard.lastVerifiedSeq();
        uint64 prevBeacon = guard.lastBeaconRound();
        bytes32 prevChain = guard.lastChainHead();

        uint64 nextSeq = prevSeq + 1;
        uint64 nextBeacon = prevBeacon + uint64(_bound(beaconDeltaSeed, 1, 50));
        bytes32 nextChain = keccak256(abi.encodePacked(prevChain, nextSeq, nextBeacon, gatePassed, salt));

        ICausalLeaseGuard.LeaseEnvelope memory env = ICausalLeaseGuard.LeaseEnvelope({
            policyVkHash: VK_HASH,
            signerRoot: SIGNER_ROOT,
            beaconRound: nextBeacon,
            seq: nextSeq,
            prevChain: prevChain,
            newChain: nextChain,
            gatePassed: gatePassed
        });
        bytes memory proof = oracle.makeValidProof(env);

        try guard.submitLeaseProof(proof, env) {
            if (guard.lastVerifiedSeq() != prevSeq + 1 || guard.lastBeaconRound() <= prevBeacon) {
                ghostMonotonicityViolations += 1;
            }
            ghostLastSeq = guard.lastVerifiedSeq();
            ghostLastBeacon = guard.lastBeaconRound();
        } catch {
            // Expected when gatePassed == true during active cooldown
        }
    }

    function act_attemptAdversarialProof(
        uint64 fakeSeq,
        uint64 fakeBeacon,
        bytes32 fakeVk,
        bytes32 fakeSigner,
        bytes32 fakePrev,
        bytes32 fakeNext,
        bool gatePassed,
        bytes32 forgedProofWord
    ) external {
        ICausalLeaseGuard.LeaseEnvelope memory env = ICausalLeaseGuard.LeaseEnvelope({
            policyVkHash: fakeVk,
            signerRoot: fakeSigner,
            beaconRound: fakeBeacon,
            seq: fakeSeq,
            prevChain: fakePrev,
            newChain: fakeNext,
            gatePassed: gatePassed
        });
        try guard.submitLeaseProof(abi.encodePacked(forgedProofWord), env) {
            // Forged proof MUST NEVER succeed
            ghostUnauthorizedRiskOpens += 1;
        } catch {
            ghostForgedProofsRejected += 1;
        }
    }

    function act_attemptRiskOpening(bytes32 orderId, uint256 size) external {
        bool shouldBeUnlocked = guard.isRiskEntryUnlocked();
        bytes memory callData = abi.encodeWithSelector(SEL_OPEN_RISK, orderId, size);
        bytes memory sig = "";
        try guard.checkTransaction(
            address(0xCAFE), 0, callData, 0, 0, 0, 0, address(0), payable(address(0)), sig, address(this)
        ) {
            if (!shouldBeUnlocked) {
                ghostUnauthorizedRiskOpens += 1;
            } else {
                ghostValidRiskOpens += 1;
            }
        } catch {
            if (shouldBeUnlocked) {
                // Active lease should allow standard Call RISK_OPENING
                ghostUnauthorizedRiskOpens += 1;
            }
        }
    }

    function act_executeReduceOnly(bool useWithdraw, bytes32 posId, uint256 amt) external {
        bytes memory callData = useWithdraw
            ? abi.encodeWithSelector(SEL_WITHDRAW, amt, address(this), address(this))
            : abi.encodeWithSelector(SEL_CLOSE, posId);
        bytes memory sig = "";
        try guard.checkTransaction(
            address(0xCAFE), 0, callData, 0, 0, 0, 0, address(0), payable(address(0)), sig, address(this)
        ) {
            ghostReduceOnlySuccesses += 1;
        } catch {
            // Theorem 3 violation if REDUCE_ONLY ever reverts!
            ghostReduceOnlyFailures += 1;
        }
    }

    function act_attemptDelegateCall(bool useReduceOnlySelector, bytes32 payload) external {
        bytes memory callData = useReduceOnlySelector
            ? abi.encodeWithSelector(SEL_CLOSE, payload)
            : abi.encodeWithSelector(SEL_OPEN_RISK, payload, uint256(1));
        bytes memory sig = "";
        try guard.checkTransaction(
            address(0xCAFE), 0, callData, 1, 0, 0, 0, address(0), payable(address(0)), sig, address(this)
        ) {
            ghostDelegateCallSuccesses += 1;
        } catch {
            // Expected: DelegateCall MUST ALWAYS revert
        }
    }
}

contract CausalLeaseGuardInvariantTest {
    VmFuzz constant vm = VmFuzz(address(uint160(uint256(keccak256("hevm cheat code")))));

    bytes32 constant VK_HASH = keccak256("erc-zkccp-canonical-policy-v1");
    bytes32 constant SIGNER_ROOT = keccak256("enrolled-hardware-signer-root");
    bytes4 constant SEL_CLOSE = bytes4(keccak256("closePosition(bytes32)"));
    bytes4 constant SEL_WITHDRAW = bytes4(keccak256("withdraw(uint256,address,address)"));

    DeterministicProofOracle internal oracle;
    CausalLeaseGuard internal guard;
    CausalLeaseAdversarialHandler internal handler;
    address[] internal _targets;

    function setUp() public {
        vm.warp(1_800_000_000);
        oracle = new DeterministicProofOracle(keccak256("zk-soundness-trapdoor"));
        bytes4[] memory reduceOnly = new bytes4[](2);
        reduceOnly[0] = SEL_CLOSE;
        reduceOnly[1] = SEL_WITHDRAW;
        bytes4[] memory forbidden = new bytes4[](0);

        guard = new CausalLeaseGuard(
            oracle,
            VK_HASH,
            SIGNER_ROOT,
            4 hours,
            2 hours,
            reduceOnly,
            forbidden
        );
        handler = new CausalLeaseAdversarialHandler(oracle, guard);
        _targets.push(address(handler));
    }

    function targetContracts() public view returns (address[] memory) {
        return _targets;
    }

    /// @notice INV-1: Zero RISK_OPENING calls ever succeed while locked, expired, or in cooldown.
    function invariant_ZeroUnauthorizedRiskOpening() public view {
        require(handler.ghostUnauthorizedRiskOpens() == 0, "INV-1 VIOLATED: unauthorized risk opening");
    }

    /// @notice INV-2: 100% of REDUCE_ONLY exits succeed unconditionally across all states.
    function invariant_UnconditionalReduceOnlyLiveness() public view {
        require(handler.ghostReduceOnlyFailures() == 0, "INV-2 VIOLATED: reduce-only exit blocked");
    }

    /// @notice INV-3: 100% of DelegateCall attempts revert unconditionally.
    function invariant_DelegateCallAlwaysReverts() public view {
        require(handler.ghostDelegateCallSuccesses() == 0, "INV-3 VIOLATED: delegatecall permitted");
    }

    /// @notice INV-4: Sequence counter and beacon round progress strictly monotonically with zero gaps.
    function invariant_StrictMonotonicSeqAndBeacon() public view {
        require(handler.ghostMonotonicityViolations() == 0, "INV-4 VIOLATED: non-monotonic seq/beacon");
        require(guard.lastVerifiedSeq() == handler.ghostLastSeq(), "INV-4: seq ghost drift");
        require(guard.lastBeaconRound() == handler.ghostLastBeacon(), "INV-4: beacon ghost drift");
    }
}
