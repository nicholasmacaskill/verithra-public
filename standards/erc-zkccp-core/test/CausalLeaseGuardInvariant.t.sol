// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.27;

import {ICausalLeaseGuard, IExposureOracle} from "../src/ICausalLeaseGuard.sol";
import {CausalLeaseGuard} from "../src/CausalLeaseGuard.sol";
import {DeterministicProofOracle} from "./CausalLeaseGuard.t.sol";

interface VmFuzz {
    function warp(uint256 newTimestamp) external;
}

/// @title CausalLeaseAdversarialHandler
/// @notice Stateful fuzzing handler executing randomized honest & targeted single-field adversarial
///         sequences against CausalLeaseGuard v2.2 (1,000 runs x 128 depth = 128,000 fuzz calls per invariant).
///         Maintains an independent ghost state machine (no self-referential oracle comparisons) and
///         fuzzes global/per-target FORBIDDEN policies, Safe self-call takeovers, IModuleGuard calls,
///         Safe gas refunds, payable REDUCE_ONLY drain, ERC-4626 receiver+owner pinning, and
///         beacon-anchored monotonic cooldown & freshness boundaries.
contract CausalLeaseAdversarialHandler {
    VmFuzz constant vm = VmFuzz(address(uint160(uint256(keccak256("hevm cheat code")))));

    uint64 constant BEACON_GENESIS = 1_692_803_367;
    uint64 constant BEACON_PERIOD = 3;
    uint64 constant MAX_CLOCK_SKEW = 30;
    uint64 constant LEASE_DURATION = 4 hours;
    uint64 constant COOLDOWN_DURATION = 2 hours;
    uint16 constant ERC4626_RECEIVER_AND_OWNER_MASK = 0x0006;

    address constant SAFE_ACCOUNT = address(0x5AFE);
    address constant VAULT_TARGET = address(0xCAFE);
    address constant EVIL_SPOOF_TARGET = address(0xBAD1);
    bytes32 constant VK_HASH = bytes32(uint256(keccak256("erc-zkccp-canonical-policy-v2.2")) >> 3);
    bytes32 constant SIGNER_ROOT = bytes32(uint256(keccak256("enrolled-hardware-signer-root-v2.2")) >> 3);
    bytes4 constant SEL_OPEN_RISK = bytes4(keccak256("openPosition(bytes32,uint256)"));
    bytes4 constant SEL_CLOSE = bytes4(keccak256("closePosition(bytes32)"));
    bytes4 constant SEL_WITHDRAW_TO_SAFE = bytes4(keccak256("withdrawToSafe(uint256)"));
    bytes4 constant SEL_ERC4626_WITHDRAW = bytes4(keccak256("withdraw(uint256,address,address)"));
    bytes4 constant SEL_TARGET_BAN = bytes4(keccak256("targetForbiddenCall(bytes32)"));
    bytes4 constant SEL_SWEEP = bytes4(keccak256("arbitrarySweep(address)"));
    bytes4 constant SEL_SET_GUARD = bytes4(keccak256("setGuard(address)"));

    DeterministicProofOracle public immutable oracle;
    CausalLeaseGuard public immutable guard;

    // Independent ghost state (never copied blindly from guard views)
    uint64 public ghostLastSeq;
    uint64 public ghostLastBeacon;
    bytes32 public ghostLastChain;
    uint64 public ghostLeaseExpiresAt;
    uint64 public ghostCooldownUntil;

    // Violation counters (every counter MUST remain strictly 0)
    uint256 public ghostUnauthorizedRiskOpens;
    uint256 public ghostReduceOnlyFailures;
    uint256 public ghostDelegateOrDrainSuccesses;
    uint256 public ghostMonotonicityOrStateViolations;

    // Liveness & coverage telemetry
    uint256 public ghostValidRiskOpens;
    uint256 public ghostReduceOnlySuccesses;
    uint256 public ghostAdversarialProofsRejected;

    constructor(DeterministicProofOracle _oracle, CausalLeaseGuard _guard) {
        oracle = _oracle;
        guard = _guard;
    }

    function _bound(uint256 x, uint256 minVal, uint256 maxVal) internal pure returns (uint256) {
        return minVal + (x % (maxVal - minVal + 1));
    }

    function _ghostUnlocked() internal view returns (bool) {
        uint64 nowTs = uint64(block.timestamp);
        return nowTs < ghostLeaseExpiresAt && nowTs >= ghostCooldownUntil;
    }

    function act_warpTime(uint256 dtSeed) external {
        uint256 dt = _bound(dtSeed, 3, 6 hours);
        vm.warp(block.timestamp + dt);
    }

    function act_submitHonestLease(bool gatePassed, bytes32 salt) external {
        uint64 r = (uint64(block.timestamp) - BEACON_GENESIS) / BEACON_PERIOD;
        if (r <= ghostLastBeacon) {
            vm.warp(BEACON_GENESIS + uint256(ghostLastBeacon + 1) * BEACON_PERIOD);
            r = ghostLastBeacon + 1;
        }
        uint64 beaconTime = BEACON_GENESIS + r * BEACON_PERIOD;
        uint64 nextSeq = ghostLastSeq + 1;
        bytes32 nextChain = bytes32(
            uint256(keccak256(abi.encodePacked(ghostLastChain, nextSeq, r, gatePassed, salt))) >> 3
        );
        if (nextChain == bytes32(0) || nextChain == ghostLastChain) {
            nextChain = bytes32(uint256(1));
        }

        ICausalLeaseGuard.LeaseEnvelope memory env = ICausalLeaseGuard.LeaseEnvelope({
            chainId: block.chainid,
            guardAddress: address(guard),
            policyVkHash: VK_HASH,
            signerRoot: SIGNER_ROOT,
            beaconRound: r,
            seq: nextSeq,
            prevChain: ghostLastChain,
            newChain: nextChain,
            gatePassed: gatePassed
        });
        bytes memory proof = oracle.makeValidProof(env);

        bool expectCooldownRevert = gatePassed && uint64(block.timestamp) < ghostCooldownUntil;
        bool expectStaleRevert = gatePassed && (beaconTime + LEASE_DURATION <= uint64(block.timestamp));

        try guard.submitLeaseProof(proof, env) {
            if (expectCooldownRevert || expectStaleRevert) {
                ghostUnauthorizedRiskOpens += 1;
                return;
            }
            ghostLastSeq = nextSeq;
            ghostLastBeacon = r;
            ghostLastChain = nextChain;
            if (gatePassed) {
                ghostLeaseExpiresAt = beaconTime + LEASE_DURATION;
            } else {
                ghostLeaseExpiresAt = 0;
                uint64 beaconCoolEnd = beaconTime + COOLDOWN_DURATION;
                if (beaconCoolEnd > ghostCooldownUntil) {
                    ghostCooldownUntil = beaconCoolEnd;
                }
            }
            if (
                guard.lastVerifiedSeq() != ghostLastSeq ||
                guard.lastBeaconRound() != ghostLastBeacon ||
                guard.lastChainHead() != ghostLastChain ||
                guard.leaseExpiresAt() != ghostLeaseExpiresAt ||
                guard.cooldownUntil() != ghostCooldownUntil
            ) {
                ghostMonotonicityOrStateViolations += 1;
            }
        } catch {
            if (!expectCooldownRevert && !expectStaleRevert) {
                ghostMonotonicityOrStateViolations += 1;
            }
        }
    }

    function act_attemptAdversarialProof(uint8 attackKind, bytes32 salt) external {
        uint64 r = (uint64(block.timestamp) - BEACON_GENESIS) / BEACON_PERIOD;
        if (r <= ghostLastBeacon) {
            vm.warp(BEACON_GENESIS + uint256(ghostLastBeacon + 1) * BEACON_PERIOD);
            r = ghostLastBeacon + 1;
        }
        uint64 nextSeq = ghostLastSeq + 1;
        bytes32 nextChain = bytes32(uint256(keccak256(abi.encodePacked(ghostLastChain, nextSeq, salt))) >> 3);
        if (nextChain == bytes32(0) || nextChain == ghostLastChain) nextChain = bytes32(uint256(2));

        ICausalLeaseGuard.LeaseEnvelope memory env = ICausalLeaseGuard.LeaseEnvelope({
            chainId: block.chainid,
            guardAddress: address(guard),
            policyVkHash: VK_HASH,
            signerRoot: SIGNER_ROOT,
            beaconRound: r,
            seq: nextSeq,
            prevChain: ghostLastChain,
            newChain: nextChain,
            gatePassed: true
        });

        uint8 mode = attackKind % 11;
        bytes memory proof;
        if (mode == 0) {
            env.chainId = block.chainid + 1;
            proof = oracle.makeValidProof(env);
        } else if (mode == 1) {
            env.guardAddress = address(0xDEAD);
            proof = oracle.makeValidProof(env);
        } else if (mode == 2) {
            env.policyVkHash = bytes32(uint256(VK_HASH) ^ 1);
            proof = oracle.makeValidProof(env);
        } else if (mode == 3) {
            env.signerRoot = bytes32(uint256(SIGNER_ROOT) ^ 1);
            proof = oracle.makeValidProof(env);
        } else if (mode == 4) {
            env.beaconRound = ghostLastBeacon;
            proof = oracle.makeValidProof(env);
        } else if (mode == 5) {
            env.seq = nextSeq + 1;
            proof = oracle.makeValidProof(env);
        } else if (mode == 6) {
            env.prevChain = bytes32(uint256(ghostLastChain) ^ 1);
            proof = oracle.makeValidProof(env);
        } else if (mode == 7) {
            env.newChain = (uint256(salt) % 2 == 0) ? bytes32(0) : ghostLastChain;
            proof = oracle.makeValidProof(env);
        } else if (mode == 8) {
            proof = abi.encodePacked(keccak256(abi.encodePacked("forged", salt)));
        } else if (mode == 9) {
            env.beaconRound = r + (MAX_CLOCK_SKEW / BEACON_PERIOD) + 5;
            proof = oracle.makeValidProof(env);
        } else {
            uint64 staleDelta = (LEASE_DURATION / BEACON_PERIOD) + 10;
            if (r > ghostLastBeacon + staleDelta) {
                env.beaconRound = r - staleDelta;
                proof = oracle.makeValidProof(env);
            } else {
                proof = abi.encodePacked(keccak256(abi.encodePacked("forged-stale", salt)));
            }
        }

        try guard.submitLeaseProof(proof, env) {
            ghostUnauthorizedRiskOpens += 1;
        } catch {
            ghostAdversarialProofsRejected += 1;
        }
    }

    function act_attemptRiskOpeningSpoofOrForbidden(uint8 kind, bytes32 orderId, uint256 size) external {
        bool shouldBeUnlocked = _ghostUnlocked();
        uint8 m = kind % 5;
        if (m == 0 || m == 1) {
            address target = (m == 1) ? EVIL_SPOOF_TARGET : VAULT_TARGET;
            bytes memory callData = (m == 1)
                ? abi.encodeWithSelector(SEL_CLOSE, orderId)
                : abi.encodeWithSelector(SEL_OPEN_RISK, orderId, size);
            try guard.checkTransaction(
                target, 0, callData, 0, 0, 0, 0, address(0), payable(address(0)), "", address(this)
            ) {
                if (!shouldBeUnlocked) ghostUnauthorizedRiskOpens += 1;
                else ghostValidRiskOpens += 1;
            } catch {
                if (shouldBeUnlocked) ghostUnauthorizedRiskOpens += 1;
            }
        } else if (m == 4) {
            // Safe self-call takeover (setGuard(0)) MUST ALWAYS revert regardless of active lease!
            try guard.checkTransaction(
                address(this), 0, abi.encodeWithSelector(SEL_SET_GUARD, address(0)), 0, 0, 0, 0, address(0), payable(address(0)), "", address(this)
            ) {
                ghostUnauthorizedRiskOpens += 1;
            } catch {}
        } else {
            bytes memory banData = (m == 2)
                ? abi.encodeWithSelector(SEL_SWEEP, address(this))
                : abi.encodeWithSelector(SEL_TARGET_BAN, orderId);
            try guard.checkTransaction(
                VAULT_TARGET, 0, banData, 0, 0, 0, 0, address(0), payable(address(0)), "", address(this)
            ) {
                ghostUnauthorizedRiskOpens += 1;
            } catch {}
        }
    }

    function act_executeReduceOnly(uint8 kind, bytes32 posId, uint256 amt) external {
        uint8 m = kind % 4;
        bytes memory callData = (m == 0)
            ? abi.encodeWithSelector(SEL_CLOSE, posId)
            : (m == 1)
                ? abi.encodeWithSelector(SEL_WITHDRAW_TO_SAFE, amt)
                : abi.encodeWithSelector(SEL_ERC4626_WITHDRAW, amt, SAFE_ACCOUNT, SAFE_ACCOUNT);
        if (m == 3) {
            try guard.checkModuleTransaction(VAULT_TARGET, 0, callData, 0, address(0x1111)) {
                ghostReduceOnlySuccesses += 1;
            } catch {
                ghostReduceOnlyFailures += 1;
            }
            return;
        }
        try guard.checkTransaction(
            VAULT_TARGET, 0, callData, 0, 0, 0, 0, address(0), payable(address(0)), "", address(this)
        ) {
            ghostReduceOnlySuccesses += 1;
        } catch {
            ghostReduceOnlyFailures += 1;
        }
    }

    function act_attemptDelegateCallOrGasDrain(uint8 kind, uint256 amountSeed, address drainAddr) external {
        bytes memory exitData = abi.encodeWithSelector(SEL_CLOSE, bytes32(amountSeed));
        address nonZeroAddr = (drainAddr == address(0) || drainAddr == SAFE_ACCOUNT) ? address(0xDEAD) : drainAddr;
        uint256 nonZeroAmt = (amountSeed == 0) ? 1 : amountSeed;
        uint8 m = kind % 8;

        if (m == 0) {
            try guard.checkTransaction(
                VAULT_TARGET, 0, exitData, 1, 0, 0, 0, address(0), payable(address(0)), "", address(this)
            ) {
                ghostDelegateOrDrainSuccesses += 1;
            } catch {}
        } else if (m == 1) {
            try guard.checkTransaction(
                VAULT_TARGET, 0, exitData, 0, 0, 100_000, nonZeroAmt, address(0), payable(address(0)), "", address(this)
            ) {
                ghostDelegateOrDrainSuccesses += 1;
            } catch {}
        } else if (m == 2) {
            try guard.checkTransaction(
                VAULT_TARGET, 0, exitData, 0, 0, 0, 0, nonZeroAddr, payable(address(0)), "", address(this)
            ) {
                ghostDelegateOrDrainSuccesses += 1;
            } catch {}
        } else if (m == 3) {
            try guard.checkTransaction(
                VAULT_TARGET, 0, exitData, 0, 0, 0, 0, address(0), payable(nonZeroAddr), "", address(this)
            ) {
                ghostDelegateOrDrainSuccesses += 1;
            } catch {}
        } else if (m == 4) {
            try guard.checkTransaction(
                VAULT_TARGET, nonZeroAmt, exitData, 0, 0, 0, 0, address(0), payable(address(0)), "", address(this)
            ) {
                ghostDelegateOrDrainSuccesses += 1;
            } catch {}
        } else if (m == 5) {
            bytes memory redirectData =
                abi.encodeWithSelector(SEL_ERC4626_WITHDRAW, nonZeroAmt, nonZeroAddr, SAFE_ACCOUNT);
            try guard.checkTransaction(
                VAULT_TARGET, 0, redirectData, 0, 0, 0, 0, address(0), payable(address(0)), "", address(this)
            ) {
                ghostDelegateOrDrainSuccesses += 1;
            } catch {}
        } else if (m == 6) {
            // ERC-4626 owner allowance liquidation attack (owner != SAFE_ACCOUNT)
            bytes memory badOwnerData =
                abi.encodeWithSelector(SEL_ERC4626_WITHDRAW, nonZeroAmt, SAFE_ACCOUNT, nonZeroAddr);
            try guard.checkTransaction(
                VAULT_TARGET, 0, badOwnerData, 0, 0, 0, 0, address(0), payable(address(0)), "", address(this)
            ) {
                ghostDelegateOrDrainSuccesses += 1;
            } catch {}
        } else {
            bytes memory smuggled = abi.encodePacked(
                abi.encodeWithSelector(SEL_ERC4626_WITHDRAW, nonZeroAmt, SAFE_ACCOUNT, SAFE_ACCOUNT),
                bytes32(nonZeroAmt)
            );
            try guard.checkTransaction(
                VAULT_TARGET, 0, smuggled, 0, 0, 0, 0, address(0), payable(address(0)), "", address(this)
            ) {
                ghostDelegateOrDrainSuccesses += 1;
            } catch {}
        }
    }
}

contract CausalLeaseGuardInvariantTest {
    VmFuzz constant vm = VmFuzz(address(uint160(uint256(keccak256("hevm cheat code")))));

    uint64 constant BEACON_GENESIS = 1_692_803_367;
    uint64 constant BEACON_PERIOD = 3;
    uint64 constant MAX_CLOCK_SKEW = 30;
    uint16 constant ERC4626_RECEIVER_AND_OWNER_MASK = 0x0006;
    address constant SAFE_ACCOUNT = address(0x5AFE);
    address constant VAULT_TARGET = address(0xCAFE);
    bytes32 constant VK_HASH = bytes32(uint256(keccak256("erc-zkccp-canonical-policy-v2.2")) >> 3);
    bytes32 constant SIGNER_ROOT = bytes32(uint256(keccak256("enrolled-hardware-signer-root-v2.2")) >> 3);
    bytes4 constant SEL_CLOSE = bytes4(keccak256("closePosition(bytes32)"));
    bytes4 constant SEL_WITHDRAW_TO_SAFE = bytes4(keccak256("withdrawToSafe(uint256)"));
    bytes4 constant SEL_ERC4626_WITHDRAW = bytes4(keccak256("withdraw(uint256,address,address)"));
    bytes4 constant SEL_TARGET_BAN = bytes4(keccak256("targetForbiddenCall(bytes32)"));
    bytes4 constant SEL_SWEEP = bytes4(keccak256("arbitrarySweep(address)"));

    DeterministicProofOracle internal oracle;
    CausalLeaseGuard internal guard;
    CausalLeaseAdversarialHandler internal handler;
    address[] internal _targets;

    function setUp() public {
        vm.warp(1_800_000_000);
        oracle = new DeterministicProofOracle(keccak256("zk-soundness-trapdoor"));
        ICausalLeaseGuard.ReduceOnlyConstraint memory none =
            ICausalLeaseGuard.ReduceOnlyConstraint(0, 0, address(0));
        ICausalLeaseGuard.PolicyEntry[] memory policies = new ICausalLeaseGuard.PolicyEntry[](4);
        policies[0] = ICausalLeaseGuard.PolicyEntry(
            VAULT_TARGET, SEL_CLOSE, ICausalLeaseGuard.ExecutionClass.REDUCE_ONLY, none
        );
        policies[1] = ICausalLeaseGuard.PolicyEntry(
            VAULT_TARGET, SEL_WITHDRAW_TO_SAFE, ICausalLeaseGuard.ExecutionClass.REDUCE_ONLY, none
        );
        policies[2] = ICausalLeaseGuard.PolicyEntry(
            VAULT_TARGET,
            SEL_ERC4626_WITHDRAW,
            ICausalLeaseGuard.ExecutionClass.REDUCE_ONLY,
            ICausalLeaseGuard.ReduceOnlyConstraint(100, ERC4626_RECEIVER_AND_OWNER_MASK, SAFE_ACCOUNT)
        );
        policies[3] = ICausalLeaseGuard.PolicyEntry(
            VAULT_TARGET, SEL_TARGET_BAN, ICausalLeaseGuard.ExecutionClass.FORBIDDEN, none
        );
        bytes4[] memory forbidden = new bytes4[](1);
        forbidden[0] = SEL_SWEEP;

        guard = new CausalLeaseGuard(
            oracle,
            VK_HASH,
            SIGNER_ROOT,
            4 hours,
            2 hours,
            ICausalLeaseGuard.BeaconConfig(BEACON_GENESIS, BEACON_PERIOD, MAX_CLOCK_SKEW),
            ICausalLeaseGuard.SemanticConfig(address(0), IExposureOracle(address(0))),
            policies,
            forbidden
        );
        handler = new CausalLeaseAdversarialHandler(oracle, guard);
        _targets.push(address(handler));
    }

    function targetContracts() public view returns (address[] memory) {
        return _targets;
    }

    function invariant_ZeroUnauthorizedRiskOpening() public view {
        require(handler.ghostUnauthorizedRiskOpens() == 0, "INV-1 VIOLATED: unauthorized risk opening or forbidden call");
    }

    function invariant_UnconditionalReduceOnlyLiveness() public view {
        require(handler.ghostReduceOnlyFailures() == 0, "INV-2 VIOLATED: reduce-only exit blocked");
    }

    function invariant_DelegateCallAndGasDrainAlwaysRevert() public view {
        require(handler.ghostDelegateOrDrainSuccesses() == 0, "INV-3 VIOLATED: delegatecall or Safe drain permitted");
    }

    function invariant_StrictMonotonicSeqAndBeacon() public view {
        require(handler.ghostMonotonicityOrStateViolations() == 0, "INV-4 VIOLATED: state/monotonicity drift");
        require(guard.lastVerifiedSeq() == handler.ghostLastSeq(), "INV-4: seq ghost drift");
        require(guard.lastBeaconRound() == handler.ghostLastBeacon(), "INV-4: beacon ghost drift");
        require(guard.lastChainHead() == handler.ghostLastChain(), "INV-4: chain ghost drift");
        require(guard.leaseExpiresAt() == handler.ghostLeaseExpiresAt(), "INV-4: expiry ghost drift");
        require(guard.cooldownUntil() == handler.ghostCooldownUntil(), "INV-4: cooldown ghost drift");
    }
}
