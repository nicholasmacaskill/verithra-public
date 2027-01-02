// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.27;

import {IERC165, ICausalLeaseGuard, IExposureOracle, ILeaseVerifier} from "../src/ICausalLeaseGuard.sol";
import {CausalLeaseGuard} from "../src/CausalLeaseGuard.sol";
import {PlonkLeaseAdapter, IRawSnarkPlonkVerifier} from "../src/adapters/PlonkLeaseAdapter.sol";
import {UltraHonkLeaseAdapter, IRawUltraHonkVerifier} from "../src/adapters/UltraHonkLeaseAdapter.sol";

interface VmCore {
    function warp(uint256 newTimestamp) external;
    function expectRevert(bytes calldata revertData) external;
    function expectRevert(bytes4 selector) external;
}

/// @dev Deterministic cryptographic test oracle verifying exact keccak256(secret, domain-separated envelope) proofs.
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
                    env.chainId,
                    env.guardAddress,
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
                env.chainId,
                env.guardAddress,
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

/// @dev Mirrors Safe Smart Account v1.5.0 GuardManager `setGuard` (`GS300`) & `setModuleGuard` (`GS301`).
contract MockSafeV150GuardManager {
    bytes4 internal constant SAFE_TX_GUARD_ID = 0xe6d7a83a;
    bytes4 internal constant SAFE_MOD_GUARD_ID = 0x58401ed8;
    address public guard;
    address public moduleGuard;

    function setGuard(address _guard) external {
        if (_guard != address(0)) {
            require(IERC165(_guard).supportsInterface(SAFE_TX_GUARD_ID), "GS300");
        }
        guard = _guard;
    }

    function setModuleGuard(address _guard) external {
        if (_guard != address(0)) {
            require(IERC165(_guard).supportsInterface(SAFE_MOD_GUARD_ID), "GS301");
        }
        moduleGuard = _guard;
    }
}

contract MockAlwaysTruePlonkVerifier is IRawSnarkPlonkVerifier {
    function verifyProof(uint256[24] calldata, uint256[7] calldata) external pure returns (bool) {
        return true;
    }
}

contract MockAlwaysTrueHonkVerifier is IRawUltraHonkVerifier {
    function verify(bytes calldata, bytes32[] calldata publicInputs) external pure returns (bool) {
        return publicInputs.length == 7;
    }
}

contract MutableMockExposureOracle is IExposureOracle {
    uint256 public exposure;

    function setExposure(uint256 _exp) external {
        exposure = _exp;
    }

    function currentExposure(address) external view returns (uint256) {
        return exposure;
    }
}

contract ExternalCallerHelper {
    function callCheckTx(CausalLeaseGuard g, address target, bytes calldata data) external {
        g.checkTransaction(target, 0, data, 0, 0, 0, 0, address(0), payable(address(0)), "", address(this));
    }
}

/// @dev Executes Mode B pre-check, inner state mutation, and post-check inside ONE atomic EVM transaction
///      so EIP-1153 transient storage persists across the full Safe lifecycle even under `forge --isolate`/`--gas-report`.
contract ModeBSafeAtomicSimulator {
    function execNestedAttack(CausalLeaseGuard g, address target, bytes calldata data) external {
        g.checkTransaction(target, 0, data, 0, 0, 0, 0, address(0), payable(address(0)), "", address(this));
        g.checkTransaction(target, 0, data, 0, 0, 0, 0, address(0), payable(address(0)), "", address(this));
    }

    function execMonotonicAndModuleFollowUp(
        CausalLeaseGuard g,
        MutableMockExposureOracle expOracle,
        address target,
        bytes calldata data,
        uint256 midExposure,
        uint256 finalExposure
    ) external {
        g.checkTransaction(target, 0, data, 0, 0, 0, 0, address(0), payable(address(0)), "", address(this));
        expOracle.setExposure(midExposure);
        g.checkAfterExecution(bytes32(uint256(1)), true);

        // Immediate follow-up inside the SAME tx proves checkAfterExecution cleared EIP-1153 transient lock
        g.checkModuleTransaction(target, 0, data, 0, address(0x1111));
        expOracle.setExposure(finalExposure);
        g.checkAfterModuleExecution(bytes32(uint256(2)), true);
    }

    function execModuleExposureIncrease(
        CausalLeaseGuard g,
        MutableMockExposureOracle expOracle,
        address target,
        bytes calldata data,
        uint256 spikedExposure
    ) external {
        g.checkModuleTransaction(target, 0, data, 0, address(0x1111));
        expOracle.setExposure(spikedExposure);
        g.checkAfterModuleExecution(bytes32(uint256(3)), true);
    }
}

contract CausalLeaseGuardTest {
    VmCore constant vm = VmCore(address(uint160(uint256(keccak256("hevm cheat code")))));

    uint256 constant BN254_R =
        21888242871839275222246405745257275088548364400416034343698204186575808495617;

    // Realistic Drand Quicknet beacon cadence (genesis 1692803367, 3s period, 30s skew)
    uint64 constant BEACON_GENESIS = 1_692_803_367;
    uint64 constant BEACON_PERIOD = 3;
    uint64 constant MAX_CLOCK_SKEW = 30;
    uint64 constant START_TIME = 1_800_000_000;
    uint64 constant LEASE_DURATION = 4 hours;
    uint64 constant COOLDOWN_DURATION = 2 hours;

    // Bitmask 0x0006 = bit 1 (word 1 = receiver) | bit 2 (word 2 = owner) on raw ERC-4626 withdraw/redeem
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
    bytes4 constant SEL_ENABLE_MODULE = bytes4(keccak256("enableModule(address)"));

    DeterministicProofOracle internal oracle;
    CausalLeaseGuard internal guard;

    function _canon(string memory label) internal pure returns (bytes32) {
        return bytes32(uint256(keccak256(bytes(label))) >> 3);
    }

    function _roundAt(uint64 ts) internal pure returns (uint64) {
        return (ts - BEACON_GENESIS) / BEACON_PERIOD;
    }

    function _beaconTime(uint64 round) internal pure returns (uint64) {
        return BEACON_GENESIS + round * BEACON_PERIOD;
    }

    function _noConstraint() internal pure returns (ICausalLeaseGuard.ReduceOnlyConstraint memory) {
        return ICausalLeaseGuard.ReduceOnlyConstraint(0, 0, address(0));
    }

    function _noSemantic() internal pure returns (ICausalLeaseGuard.SemanticConfig memory) {
        return ICausalLeaseGuard.SemanticConfig(address(0), IExposureOracle(address(0)));
    }

    function setUp() public {
        vm.warp(START_TIME);
        oracle = new DeterministicProofOracle(keccak256("zk-soundness-trapdoor"));
        ICausalLeaseGuard.PolicyEntry[] memory policies = new ICausalLeaseGuard.PolicyEntry[](4);
        policies[0] = ICausalLeaseGuard.PolicyEntry(
            VAULT_TARGET, SEL_CLOSE, ICausalLeaseGuard.ExecutionClass.REDUCE_ONLY, _noConstraint()
        );
        policies[1] = ICausalLeaseGuard.PolicyEntry(
            VAULT_TARGET, SEL_WITHDRAW_TO_SAFE, ICausalLeaseGuard.ExecutionClass.REDUCE_ONLY, _noConstraint()
        );
        policies[2] = ICausalLeaseGuard.PolicyEntry(
            VAULT_TARGET,
            SEL_ERC4626_WITHDRAW,
            ICausalLeaseGuard.ExecutionClass.REDUCE_ONLY,
            ICausalLeaseGuard.ReduceOnlyConstraint(100, ERC4626_RECEIVER_AND_OWNER_MASK, SAFE_ACCOUNT)
        );
        policies[3] = ICausalLeaseGuard.PolicyEntry(
            VAULT_TARGET, SEL_TARGET_BAN, ICausalLeaseGuard.ExecutionClass.FORBIDDEN, _noConstraint()
        );
        bytes4[] memory forbidden = new bytes4[](1);
        forbidden[0] = SEL_SWEEP;

        guard = new CausalLeaseGuard(
            oracle,
            VK_HASH,
            SIGNER_ROOT,
            LEASE_DURATION,
            COOLDOWN_DURATION,
            ICausalLeaseGuard.BeaconConfig(BEACON_GENESIS, BEACON_PERIOD, MAX_CLOCK_SKEW),
            _noSemantic(),
            policies,
            forbidden
        );
    }

    function _checkTx(address target, bytes memory callData, uint8 op) internal {
        guard.checkTransaction(
            target, 0, callData, op, 0, 0, 0, address(0), payable(address(0)), "", address(this)
        );
    }

    function _env(uint64 seq, uint64 round, bytes32 prev, bytes32 next, bool passed)
        internal
        view
        returns (ICausalLeaseGuard.LeaseEnvelope memory)
    {
        return ICausalLeaseGuard.LeaseEnvelope({
            chainId: block.chainid,
            guardAddress: address(guard),
            policyVkHash: VK_HASH,
            signerRoot: SIGNER_ROOT,
            beaconRound: round,
            seq: seq,
            prevChain: prev,
            newChain: next,
            gatePassed: passed
        });
    }

    function test_SafeV141AndV150GuardManagerERC165Support() public {
        bytes4 txGuardId = ICausalLeaseGuard.checkTransaction.selector ^ ICausalLeaseGuard.checkAfterExecution.selector;
        require(txGuardId == 0xe6d7a83a, "Safe ITransactionGuard XOR mismatch");
        bytes4 modGuardId =
            ICausalLeaseGuard.checkModuleTransaction.selector ^ ICausalLeaseGuard.checkAfterModuleExecution.selector;
        require(modGuardId == 0x58401ed8, "Safe v1.5.0 IModuleGuard XOR mismatch");
        bytes4 v22IfaceId = type(ICausalLeaseGuard).interfaceId;
        require(v22IfaceId == 0xa3887158, "ICausalLeaseGuard v2.2 interfaceId mismatch");

        require(guard.supportsInterface(0x01ffc9a7), "must support IERC165");
        require(guard.supportsInterface(0xe6d7a83a), "must support Safe ITransactionGuard");
        require(guard.supportsInterface(0x58401ed8), "must support Safe v1.5.0 IModuleGuard");
        require(guard.supportsInterface(v22IfaceId), "must support ICausalLeaseGuard v2.2");
        require(!guard.supportsInterface(0xffffffff), "must reject 0xffffffff per ERC-165");
        require(!guard.supportsInterface(0xdeadbeef), "must reject unknown interface");

        MockSafeV150GuardManager safe = new MockSafeV150GuardManager();
        safe.setGuard(address(guard));
        safe.setModuleGuard(address(guard));
        require(safe.guard() == address(guard), "Safe v1.5.0 setGuard must succeed");
        require(safe.moduleGuard() == address(guard), "Safe v1.5.0 setModuleGuard must succeed");
    }

    function test_BlocksSafeGasRefundAndPayableValueDrainDuringLockdown() public {
        bytes memory exitData = abi.encodeWithSelector(SEL_CLOSE, bytes32(uint256(1)));

        vm.expectRevert(ICausalLeaseGuard.GasRefundForbidden.selector);
        guard.checkTransaction(
            VAULT_TARGET, 0, exitData, 0, 0, 100_000, 1 gwei, address(0), payable(address(0)), "", address(this)
        );

        vm.expectRevert(ICausalLeaseGuard.GasRefundForbidden.selector);
        guard.checkTransaction(
            VAULT_TARGET, 0, exitData, 0, 0, 0, 0, address(0xA0b8), payable(address(0)), "", address(this)
        );

        vm.expectRevert(ICausalLeaseGuard.GasRefundForbidden.selector);
        guard.checkTransaction(
            VAULT_TARGET, 0, exitData, 0, 0, 0, 0, address(0), payable(address(0xDEAD)), "", address(this)
        );

        vm.expectRevert(ICausalLeaseGuard.NonZeroValueOnReduceOnly.selector);
        guard.checkTransaction(
            VAULT_TARGET, 1 ether, exitData, 0, 0, 0, 0, address(0), payable(address(0)), "", address(this)
        );
    }

    function test_BlocksWithheldStaleAndFutureBeaconProofs() public {
        uint64 r0 = _roundAt(START_TIME);
        uint64 t0 = _beaconTime(r0);
        bytes32 c1 = _canon("chain-withheld");
        ICausalLeaseGuard.LeaseEnvelope memory e1 = _env(1, r0, bytes32(0), c1, true);
        bytes memory p1 = oracle.makeValidProof(e1);

        uint64 futureRound = _roundAt(START_TIME + MAX_CLOCK_SKEW + 60);
        ICausalLeaseGuard.LeaseEnvelope memory eFuture = _env(1, futureRound, bytes32(0), c1, true);
        bytes memory pFuture = oracle.makeValidProof(eFuture);
        vm.expectRevert(
            abi.encodeWithSelector(
                ICausalLeaseGuard.BeaconRoundInFuture.selector,
                _beaconTime(futureRound),
                START_TIME + MAX_CLOCK_SKEW
            )
        );
        guard.submitLeaseProof(pFuture, eFuture);

        vm.warp(t0 + LEASE_DURATION);
        vm.expectRevert(
            abi.encodeWithSelector(
                ICausalLeaseGuard.StaleBeaconProof.selector,
                t0 + LEASE_DURATION,
                t0 + LEASE_DURATION
            )
        );
        guard.submitLeaseProof(p1, e1);

        vm.warp(t0 + 1 hours);
        guard.submitLeaseProof(p1, e1);
        require(guard.leaseExpiresAt() == t0 + LEASE_DURATION, "expiry must anchor to beaconTime");
    }

    function test_BlocksRiskOpeningSpoofAndPlainEthWhileAllowingScopedReduceOnly() public {
        vm.expectRevert(
            abi.encodeWithSelector(ICausalLeaseGuard.CapabilityLeaseInactive.selector, START_TIME, uint64(0))
        );
        _checkTx(VAULT_TARGET, abi.encodeWithSelector(SEL_OPEN_RISK, bytes32(uint256(1)), uint256(100)), 0);

        vm.expectRevert(
            abi.encodeWithSelector(ICausalLeaseGuard.CapabilityLeaseInactive.selector, START_TIME, uint64(0))
        );
        _checkTx(EVIL_SPOOF_TARGET, abi.encodeWithSelector(SEL_CLOSE, bytes32(uint256(1))), 0);

        vm.expectRevert(
            abi.encodeWithSelector(ICausalLeaseGuard.CapabilityLeaseInactive.selector, START_TIME, uint64(0))
        );
        _checkTx(VAULT_TARGET, hex"abcd", 0);

        vm.expectRevert(
            abi.encodeWithSelector(ICausalLeaseGuard.ForbiddenExecution.selector, VAULT_TARGET, SEL_TARGET_BAN)
        );
        _checkTx(VAULT_TARGET, abi.encodeWithSelector(SEL_TARGET_BAN, bytes32(0)), 0);

        _checkTx(VAULT_TARGET, abi.encodeWithSelector(SEL_CLOSE, bytes32(uint256(1))), 0);
        _checkTx(VAULT_TARGET, abi.encodeWithSelector(SEL_WITHDRAW_TO_SAFE, uint256(50)), 0);
    }

    function test_FullLeaseLifecycle_Pass_Cooldown_Expiry_Recovery() public {
        uint64 r1 = _roundAt(START_TIME);
        bytes32 c1 = _canon("chain-1");
        ICausalLeaseGuard.LeaseEnvelope memory e1 = _env(1, r1, bytes32(0), c1, true);
        guard.submitLeaseProof(oracle.makeValidProof(e1), e1);
        require(guard.isRiskEntryUnlocked(), "lease must unlock");
        _checkTx(VAULT_TARGET, abi.encodeWithSelector(SEL_OPEN_RISK, bytes32(uint256(1)), uint256(100)), 0);

        // Safe self-call takeover (setGuard(0) / enableModule) MUST revert SelfCallForbidden even during active lease!
        vm.expectRevert(
            abi.encodeWithSelector(ICausalLeaseGuard.SelfCallForbidden.selector, address(this), SEL_SET_GUARD)
        );
        _checkTx(address(this), abi.encodeWithSelector(SEL_SET_GUARD, address(0)), 0);

        vm.expectRevert(
            abi.encodeWithSelector(ICausalLeaseGuard.SelfCallForbidden.selector, address(this), SEL_ENABLE_MODULE)
        );
        guard.checkModuleTransaction(
            address(this), 0, abi.encodeWithSelector(SEL_ENABLE_MODULE, address(0xDEAD)), 0, address(0x1111)
        );

        vm.expectRevert(
            abi.encodeWithSelector(ICausalLeaseGuard.ForbiddenExecution.selector, VAULT_TARGET, SEL_SWEEP)
        );
        _checkTx(VAULT_TARGET, abi.encodeWithSelector(SEL_SWEEP, address(this)), 0);

        vm.expectRevert(ICausalLeaseGuard.DelegateCallForbidden.selector);
        _checkTx(VAULT_TARGET, abi.encodeWithSelector(SEL_CLOSE, bytes32(uint256(1))), 1);

        // Failed check triggers immediate revocation & beacon-anchored 2-hour cooldown
        vm.warp(START_TIME + 30);
        uint64 r2 = _roundAt(START_TIME + 30);
        uint64 bt2 = _beaconTime(r2);
        bytes32 c2 = _canon("chain-2");
        ICausalLeaseGuard.LeaseEnvelope memory e2 = _env(2, r2, c1, c2, false);
        guard.submitLeaseProof(oracle.makeValidProof(e2), e2);
        require(!guard.isRiskEntryUnlocked(), "cooldown must revoke lease");

        uint64 coolEnd = bt2 + COOLDOWN_DURATION;
        require(guard.cooldownUntil() == coolEnd, "cooldown must anchor to beaconTime");
        vm.expectRevert(
            abi.encodeWithSelector(ICausalLeaseGuard.CooldownLockActive.selector, START_TIME + 30, coolEnd)
        );
        _checkTx(VAULT_TARGET, abi.encodeWithSelector(SEL_OPEN_RISK, bytes32(uint256(2)), uint256(100)), 0);
        _checkTx(VAULT_TARGET, abi.encodeWithSelector(SEL_CLOSE, bytes32(uint256(1))), 0);
        _checkTx(VAULT_TARGET, abi.encodeWithSelector(SEL_WITHDRAW_TO_SAFE, uint256(10)), 0);

        // Recovery before cooldown expiry MUST revert
        vm.warp(bt2 + 1 hours);
        uint64 r3 = _roundAt(bt2 + 1 hours);
        bytes32 c3 = _canon("chain-3");
        ICausalLeaseGuard.LeaseEnvelope memory e3 = _env(3, r3, c2, c3, true);
        bytes memory p3 = oracle.makeValidProof(e3);
        vm.expectRevert(
            abi.encodeWithSelector(ICausalLeaseGuard.CooldownLockActive.selector, bt2 + 1 hours, coolEnd)
        );
        guard.submitLeaseProof(p3, e3);

        // Recovery after cooldown elapses with fresh beacon succeeds
        vm.warp(coolEnd);
        uint64 r4 = _roundAt(coolEnd);
        uint64 t4 = _beaconTime(r4);
        ICausalLeaseGuard.LeaseEnvelope memory e4 = _env(3, r4, c2, c3, true);
        guard.submitLeaseProof(oracle.makeValidProof(e4), e4);
        require(guard.isRiskEntryUnlocked(), "post-cooldown recovery must unlock");
        require(guard.leaseExpiresAt() == t4 + LEASE_DURATION, "must anchor recovery to beaconTime");

        vm.warp(t4 + LEASE_DURATION);
        require(!guard.isRiskEntryUnlocked(), "lease must expire after TTL");
        vm.expectRevert(
            abi.encodeWithSelector(
                ICausalLeaseGuard.CapabilityLeaseInactive.selector, t4 + LEASE_DURATION, t4 + LEASE_DURATION
            )
        );
        _checkTx(VAULT_TARGET, abi.encodeWithSelector(SEL_OPEN_RISK, bytes32(uint256(3)), uint256(100)), 0);
    }

    function test_BeaconAnchoredCooldownBlocksRelayerStretching() public {
        uint64 rFail = _roundAt(START_TIME);
        uint64 btFail = _beaconTime(rFail);
        bytes32 c1 = _canon("chain-fail-withheld");
        ICausalLeaseGuard.LeaseEnvelope memory eFail = _env(1, rFail, bytes32(0), c1, false);
        bytes memory pFail = oracle.makeValidProof(eFail);

        // Relayer withholds failed proof for 5 hours — MUST anchor cooldown to btFail + 2h (already expired), NOT nowTs + 2h!
        vm.warp(btFail + 5 hours);
        guard.submitLeaseProof(pFail, eFail);
        require(guard.cooldownUntil() == btFail + COOLDOWN_DURATION, "withheld fail proof must not stretch cooldown");
        require(block.timestamp >= guard.cooldownUntil(), "already-elapsed cooldown must not re-lock honest recovery");

        // Honest operator can immediately recover with fresh passing proof seq=2
        uint64 rRec = _roundAt(uint64(block.timestamp));
        bytes32 c2 = _canon("chain-immediate-recovery");
        ICausalLeaseGuard.LeaseEnvelope memory eRec = _env(2, rRec, c1, c2, true);
        guard.submitLeaseProof(oracle.makeValidProof(eRec), eRec);
        require(guard.isRiskEntryUnlocked(), "honest recovery must succeed without relayer griefing");
    }

    function test_RejectsCrossChainCrossVaultForgedProofChainBreakBeaconStallAndRogueSigner() public {
        uint64 r1 = _roundAt(START_TIME);
        bytes32 c1 = _canon("chain-1");
        ICausalLeaseGuard.LeaseEnvelope memory e1 = _env(1, r1, bytes32(0), c1, true);

        {
            ICausalLeaseGuard.LeaseEnvelope memory wrongChain = _env(1, r1, bytes32(0), c1, true);
            wrongChain.chainId = 137;
            bytes memory pWrongChain = oracle.makeValidProof(wrongChain);
            vm.expectRevert(
                abi.encodeWithSelector(ICausalLeaseGuard.WrongChainId.selector, uint256(137), block.chainid)
            );
            guard.submitLeaseProof(pWrongChain, wrongChain);
        }

        {
            ICausalLeaseGuard.LeaseEnvelope memory wrongGuard = _env(1, r1, bytes32(0), c1, true);
            wrongGuard.guardAddress = address(0xDEAD);
            bytes memory pWrongGuard = oracle.makeValidProof(wrongGuard);
            vm.expectRevert(
                abi.encodeWithSelector(ICausalLeaseGuard.WrongGuardAddress.selector, address(0xDEAD), address(guard))
            );
            guard.submitLeaseProof(pWrongGuard, wrongGuard);
        }

        vm.expectRevert(ICausalLeaseGuard.InvalidProof.selector);
        guard.submitLeaseProof(abi.encodePacked(keccak256("forged")), e1);

        {
            ICausalLeaseGuard.LeaseEnvelope memory rogueVk = _env(1, r1, bytes32(0), c1, true);
            rogueVk.policyVkHash = _canon("rogue");
            bytes memory pRogue = oracle.makeValidProof(rogueVk);
            vm.expectRevert(
                abi.encodeWithSelector(ICausalLeaseGuard.UnauthorizedPolicyCircuit.selector, rogueVk.policyVkHash, VK_HASH)
            );
            guard.submitLeaseProof(pRogue, rogueVk);
        }

        {
            ICausalLeaseGuard.LeaseEnvelope memory badSigner = _env(1, r1, bytes32(0), c1, true);
            badSigner.signerRoot = _canon("rogue-signer");
            bytes memory pBadSigner = oracle.makeValidProof(badSigner);
            vm.expectRevert(
                abi.encodeWithSelector(
                    ICausalLeaseGuard.UnauthorizedSignerRoot.selector, badSigner.signerRoot, SIGNER_ROOT
                )
            );
            guard.submitLeaseProof(pBadSigner, badSigner);
        }

        {
            ICausalLeaseGuard.LeaseEnvelope memory zeroChain = _env(1, r1, bytes32(0), bytes32(0), true);
            bytes memory pZero = oracle.makeValidProof(zeroChain);
            vm.expectRevert(abi.encodeWithSelector(ICausalLeaseGuard.InvalidChainTransition.selector, bytes32(0)));
            guard.submitLeaseProof(pZero, zeroChain);
        }

        guard.submitLeaseProof(oracle.makeValidProof(e1), e1);
        vm.warp(START_TIME + 30);
        uint64 r2 = _roundAt(START_TIME + 30);

        {
            ICausalLeaseGuard.LeaseEnvelope memory skipSeq = _env(3, r2, c1, _canon("c3"), true);
            bytes memory pSkip = oracle.makeValidProof(skipSeq);
            vm.expectRevert(abi.encodeWithSelector(ICausalLeaseGuard.MonotonicSequenceGap.selector, uint64(2), uint64(3)));
            guard.submitLeaseProof(pSkip, skipSeq);
        }

        {
            ICausalLeaseGuard.LeaseEnvelope memory badPrev = _env(2, r2, _canon("wrong-prev"), _canon("c2"), true);
            bytes memory pBadPrev = oracle.makeValidProof(badPrev);
            vm.expectRevert(
                abi.encodeWithSelector(ICausalLeaseGuard.BrokenChainContinuity.selector, c1, _canon("wrong-prev"))
            );
            guard.submitLeaseProof(pBadPrev, badPrev);
        }

        {
            ICausalLeaseGuard.LeaseEnvelope memory sameChain = _env(2, r2, c1, c1, true);
            bytes memory pSame = oracle.makeValidProof(sameChain);
            vm.expectRevert(abi.encodeWithSelector(ICausalLeaseGuard.InvalidChainTransition.selector, c1));
            guard.submitLeaseProof(pSame, sameChain);
        }

        {
            ICausalLeaseGuard.LeaseEnvelope memory staleRound = _env(2, r1, c1, _canon("c2"), true);
            bytes memory pStale = oracle.makeValidProof(staleRound);
            vm.expectRevert(abi.encodeWithSelector(ICausalLeaseGuard.StaleBeaconRound.selector, r1, r1));
            guard.submitLeaseProof(pStale, staleRound);
        }
    }

    function test_ConstructorValidationRejectsAllBadConfigs() public {
        ICausalLeaseGuard.PolicyEntry[] memory emptyP = new ICausalLeaseGuard.PolicyEntry[](0);
        bytes4[] memory emptyF = new bytes4[](0);
        ICausalLeaseGuard.BeaconConfig memory okBeacon =
            ICausalLeaseGuard.BeaconConfig(BEACON_GENESIS, BEACON_PERIOD, MAX_CLOCK_SKEW);

        vm.expectRevert(ICausalLeaseGuard.ZeroAddress.selector);
        new CausalLeaseGuard(
            ILeaseVerifier(address(0)), VK_HASH, SIGNER_ROOT, 1 hours, 1 hours, okBeacon, _noSemantic(), emptyP, emptyF
        );

        vm.expectRevert(ICausalLeaseGuard.DurationOutOfBounds.selector);
        new CausalLeaseGuard(oracle, VK_HASH, SIGNER_ROOT, 366 days, 1 hours, okBeacon, _noSemantic(), emptyP, emptyF);

        vm.expectRevert(ICausalLeaseGuard.InvalidBeaconConfig.selector);
        new CausalLeaseGuard(
            oracle,
            VK_HASH,
            SIGNER_ROOT,
            1 hours,
            1 hours,
            ICausalLeaseGuard.BeaconConfig(BEACON_GENESIS, 0, 30),
            _noSemantic(),
            emptyP,
            emptyF
        );

        // Overflowing beaconGenesis rejected
        vm.expectRevert(ICausalLeaseGuard.InvalidBeaconConfig.selector);
        new CausalLeaseGuard(
            oracle,
            VK_HASH,
            SIGNER_ROOT,
            1 hours,
            1 hours,
            ICausalLeaseGuard.BeaconConfig(type(uint64).max, 3, 30),
            _noSemantic(),
            emptyP,
            emptyF
        );

        MutableMockExposureOracle mockOracle = new MutableMockExposureOracle();
        vm.expectRevert(ICausalLeaseGuard.ZeroGuardedAccount.selector);
        new CausalLeaseGuard(
            oracle,
            VK_HASH,
            SIGNER_ROOT,
            1 hours,
            1 hours,
            okBeacon,
            ICausalLeaseGuard.SemanticConfig(address(0), mockOracle),
            emptyP,
            emptyF
        );

        ICausalLeaseGuard.PolicyEntry[] memory zeroSel = new ICausalLeaseGuard.PolicyEntry[](1);
        zeroSel[0] = ICausalLeaseGuard.PolicyEntry(
            VAULT_TARGET, bytes4(0), ICausalLeaseGuard.ExecutionClass.REDUCE_ONLY, _noConstraint()
        );
        vm.expectRevert(abi.encodeWithSelector(ICausalLeaseGuard.ZeroSelectorReduceOnly.selector, VAULT_TARGET));
        new CausalLeaseGuard(oracle, VK_HASH, SIGNER_ROOT, 1 hours, 1 hours, okBeacon, _noSemantic(), zeroSel, emptyF);

        ICausalLeaseGuard.PolicyEntry[] memory dup = new ICausalLeaseGuard.PolicyEntry[](2);
        dup[0] = ICausalLeaseGuard.PolicyEntry(
            VAULT_TARGET, SEL_CLOSE, ICausalLeaseGuard.ExecutionClass.FORBIDDEN, _noConstraint()
        );
        dup[1] = ICausalLeaseGuard.PolicyEntry(
            VAULT_TARGET, SEL_CLOSE, ICausalLeaseGuard.ExecutionClass.REDUCE_ONLY, _noConstraint()
        );
        vm.expectRevert(abi.encodeWithSelector(ICausalLeaseGuard.DuplicatePolicyEntry.selector, VAULT_TARGET, SEL_CLOSE));
        new CausalLeaseGuard(oracle, VK_HASH, SIGNER_ROOT, 1 hours, 1 hours, okBeacon, _noSemantic(), dup, emptyF);

        ICausalLeaseGuard.PolicyEntry[] memory confP = new ICausalLeaseGuard.PolicyEntry[](1);
        confP[0] = ICausalLeaseGuard.PolicyEntry(
            VAULT_TARGET, SEL_SWEEP, ICausalLeaseGuard.ExecutionClass.REDUCE_ONLY, _noConstraint()
        );
        bytes4[] memory confF = new bytes4[](1);
        confF[0] = SEL_SWEEP;
        vm.expectRevert(
            abi.encodeWithSelector(ICausalLeaseGuard.ConflictingSelectorPolicy.selector, VAULT_TARGET, SEL_SWEEP)
        );
        new CausalLeaseGuard(oracle, VK_HASH, SIGNER_ROOT, 1 hours, 1 hours, okBeacon, _noSemantic(), confP, confF);

        {
            ICausalLeaseGuard.PolicyEntry[] memory badNonRed = new ICausalLeaseGuard.PolicyEntry[](1);
            badNonRed[0] = ICausalLeaseGuard.PolicyEntry(
                VAULT_TARGET,
                SEL_TARGET_BAN,
                ICausalLeaseGuard.ExecutionClass.FORBIDDEN,
                ICausalLeaseGuard.ReduceOnlyConstraint(100, ERC4626_RECEIVER_AND_OWNER_MASK, SAFE_ACCOUNT)
            );
            vm.expectRevert(
                abi.encodeWithSelector(ICausalLeaseGuard.ConstraintOnNonReduceOnly.selector, VAULT_TARGET, SEL_TARGET_BAN)
            );
            new CausalLeaseGuard(oracle, VK_HASH, SIGNER_ROOT, 1 hours, 1 hours, okBeacon, _noSemantic(), badNonRed, emptyF);
        }
        {
            ICausalLeaseGuard.PolicyEntry[] memory zeroPin = new ICausalLeaseGuard.PolicyEntry[](1);
            zeroPin[0] = ICausalLeaseGuard.PolicyEntry(
                VAULT_TARGET,
                SEL_ERC4626_WITHDRAW,
                ICausalLeaseGuard.ExecutionClass.REDUCE_ONLY,
                ICausalLeaseGuard.ReduceOnlyConstraint(100, ERC4626_RECEIVER_AND_OWNER_MASK, address(0))
            );
            vm.expectRevert(
                abi.encodeWithSelector(ICausalLeaseGuard.ZeroPinnedAddress.selector, VAULT_TARGET, SEL_ERC4626_WITHDRAW)
            );
            new CausalLeaseGuard(oracle, VK_HASH, SIGNER_ROOT, 1 hours, 1 hours, okBeacon, _noSemantic(), zeroPin, emptyF);
        }
        {
            ICausalLeaseGuard.PolicyEntry[] memory badOff = new ICausalLeaseGuard.PolicyEntry[](1);
            badOff[0] = ICausalLeaseGuard.PolicyEntry(
                VAULT_TARGET,
                SEL_ERC4626_WITHDRAW,
                ICausalLeaseGuard.ExecutionClass.REDUCE_ONLY,
                ICausalLeaseGuard.ReduceOnlyConstraint(68, ERC4626_RECEIVER_AND_OWNER_MASK, SAFE_ACCOUNT)
            );
            vm.expectRevert(
                abi.encodeWithSelector(ICausalLeaseGuard.InvalidPinOffset.selector, VAULT_TARGET, SEL_ERC4626_WITHDRAW)
            );
            new CausalLeaseGuard(oracle, VK_HASH, SIGNER_ROOT, 1 hours, 1 hours, okBeacon, _noSemantic(), badOff, emptyF);
        }
        {
            // Silent-disable footgun (mask == 0 with non-zero pinnedAddress) MUST revert InvalidPinOffset
            ICausalLeaseGuard.PolicyEntry[] memory silentFootgun = new ICausalLeaseGuard.PolicyEntry[](1);
            silentFootgun[0] = ICausalLeaseGuard.PolicyEntry(
                VAULT_TARGET,
                SEL_ERC4626_WITHDRAW,
                ICausalLeaseGuard.ExecutionClass.REDUCE_ONLY,
                ICausalLeaseGuard.ReduceOnlyConstraint(100, 0, SAFE_ACCOUNT)
            );
            vm.expectRevert(
                abi.encodeWithSelector(ICausalLeaseGuard.InvalidPinOffset.selector, VAULT_TARGET, SEL_ERC4626_WITHDRAW)
            );
            new CausalLeaseGuard(
                oracle, VK_HASH, SIGNER_ROOT, 1 hours, 1 hours, okBeacon, _noSemantic(), silentFootgun, emptyF
            );
        }
    }

    function test_V22MultiWordCalldataPinningBlocksReceiverOwnerDirtyBitsAndSmuggling() public {
        bytes memory goodExit = abi.encodeWithSelector(SEL_ERC4626_WITHDRAW, uint256(500), SAFE_ACCOUNT, SAFE_ACCOUNT);
        require(goodExit.length == 100, "ERC-4626 withdraw must be 100 B");
        _checkTx(VAULT_TARGET, goodExit, 0);

        address attacker = address(0xDEAD);
        // Word 1 (receiver) redirect MUST revert UnauthorizedRecipient
        bytes memory badReceiver = abi.encodeWithSelector(SEL_ERC4626_WITHDRAW, uint256(500), attacker, SAFE_ACCOUNT);
        vm.expectRevert(
            abi.encodeWithSelector(ICausalLeaseGuard.UnauthorizedRecipient.selector, attacker, SAFE_ACCOUNT)
        );
        _checkTx(VAULT_TARGET, badReceiver, 0);

        // Word 2 (owner) third-party allowance liquidation MUST revert UnauthorizedRecipient
        bytes memory badOwner = abi.encodeWithSelector(SEL_ERC4626_WITHDRAW, uint256(500), SAFE_ACCOUNT, attacker);
        vm.expectRevert(
            abi.encodeWithSelector(ICausalLeaseGuard.UnauthorizedRecipient.selector, attacker, SAFE_ACCOUNT)
        );
        _checkTx(VAULT_TARGET, badOwner, 0);

        // Dirty upper 96 bits on word 1 (receiver) OR word 2 (owner) MUST revert DirtyAddressBits
        uint256 dirtyWord = (uint256(1) << 160) | uint256(uint160(SAFE_ACCOUNT));
        bytes memory dirtyReceiver =
            abi.encodePacked(SEL_ERC4626_WITHDRAW, uint256(500), dirtyWord, uint256(uint160(SAFE_ACCOUNT)));
        vm.expectRevert(ICausalLeaseGuard.DirtyAddressBits.selector);
        _checkTx(VAULT_TARGET, dirtyReceiver, 0);

        bytes memory dirtyOwner =
            abi.encodePacked(SEL_ERC4626_WITHDRAW, uint256(500), uint256(uint160(SAFE_ACCOUNT)), dirtyWord);
        vm.expectRevert(ICausalLeaseGuard.DirtyAddressBits.selector);
        _checkTx(VAULT_TARGET, dirtyOwner, 0);

        // Trailing smuggled bytes (132 B != 100 B) and truncated (68 B) MUST revert CalldataLengthMismatch
        bytes memory smuggled = abi.encodePacked(goodExit, bytes32(uint256(0x1337)));
        vm.expectRevert(abi.encodeWithSelector(ICausalLeaseGuard.CalldataLengthMismatch.selector, 132, uint32(100)));
        _checkTx(VAULT_TARGET, smuggled, 0);

        bytes memory truncated = abi.encodePacked(SEL_ERC4626_WITHDRAW, uint256(500), uint256(uint160(SAFE_ACCOUNT)));
        vm.expectRevert(abi.encodeWithSelector(ICausalLeaseGuard.CalldataLengthMismatch.selector, 68, uint32(100)));
        _checkTx(VAULT_TARGET, truncated, 0);
    }

    function test_V22TransientModeBAndModuleGuardEnforceMonotonicityAndResetCleanly() public {
        MutableMockExposureOracle expOracle = new MutableMockExposureOracle();
        ModeBSafeAtomicSimulator safeSim = new ModeBSafeAtomicSimulator();
        ICausalLeaseGuard.PolicyEntry[] memory policies = new ICausalLeaseGuard.PolicyEntry[](1);
        policies[0] = ICausalLeaseGuard.PolicyEntry(
            VAULT_TARGET,
            SEL_ERC4626_WITHDRAW,
            ICausalLeaseGuard.ExecutionClass.REDUCE_ONLY,
            ICausalLeaseGuard.ReduceOnlyConstraint(100, ERC4626_RECEIVER_AND_OWNER_MASK, address(safeSim))
        );
        bytes4[] memory forbidden = new bytes4[](0);

        CausalLeaseGuard semGuard = new CausalLeaseGuard(
            oracle,
            VK_HASH,
            SIGNER_ROOT,
            LEASE_DURATION,
            COOLDOWN_DURATION,
            ICausalLeaseGuard.BeaconConfig(BEACON_GENESIS, BEACON_PERIOD, MAX_CLOCK_SKEW),
            ICausalLeaseGuard.SemanticConfig(address(safeSim), expOracle),
            policies,
            forbidden
        );

        bytes memory goodExit =
            abi.encodeWithSelector(SEL_ERC4626_WITHDRAW, uint256(100), address(safeSim), address(safeSim));

        // 1. Nested checkTransaction inside a single EVM transaction MUST revert NestedExecutionBlocked
        expOracle.setExposure(100);
        vm.expectRevert(ICausalLeaseGuard.NestedExecutionBlocked.selector);
        safeSim.execNestedAttack(semGuard, VAULT_TARGET, goodExit);

        // 2. Monotonic decrease (100 -> 40) clears EIP-1153 transient lock so same-tx ModuleGuard (40 -> 20) succeeds
        safeSim.execMonotonicAndModuleFollowUp(semGuard, expOracle, VAULT_TARGET, goodExit, 40, 20);

        // 3. ModuleGuard exposure increase (20 -> 90) MUST revert ExposureIncreased(20, 90)
        vm.expectRevert(abi.encodeWithSelector(ICausalLeaseGuard.ExposureIncreased.selector, 20, 90));
        safeSim.execModuleExposureIncrease(semGuard, expOracle, VAULT_TARGET, goodExit, 90);

        // 4. Mode A with non-zero guardedAccount enforces UnauthorizedGuardCaller (closes L-01)
        CausalLeaseGuard boundModeA = new CausalLeaseGuard(
            oracle,
            VK_HASH,
            SIGNER_ROOT,
            LEASE_DURATION,
            COOLDOWN_DURATION,
            ICausalLeaseGuard.BeaconConfig(BEACON_GENESIS, BEACON_PERIOD, MAX_CLOCK_SKEW),
            ICausalLeaseGuard.SemanticConfig(address(safeSim), IExposureOracle(address(0))),
            policies,
            forbidden
        );
        ExternalCallerHelper outsider = new ExternalCallerHelper();
        vm.expectRevert(
            abi.encodeWithSelector(
                ICausalLeaseGuard.UnauthorizedGuardCaller.selector, address(outsider), address(safeSim)
            )
        );
        outsider.callCheckTx(boundModeA, VAULT_TARGET, goodExit);
    }

    function test_ConcretePlonkAndUltraHonkAdaptersRejectAliasesAndAcceptRawKeccakVk() public {
        PlonkLeaseAdapter plonk = new PlonkLeaseAdapter(new MockAlwaysTruePlonkVerifier());
        UltraHonkLeaseAdapter honk = new UltraHonkLeaseAdapter(new MockAlwaysTrueHonkVerifier());

        uint256[24] memory dummyWords;
        bytes memory goodPlonkProof = abi.encode(dummyWords);
        require(goodPlonkProof.length == 768, "PLONK proof must be 768 B");

        bytes32 c1 = _canon("canon-1");
        ICausalLeaseGuard.LeaseEnvelope memory env = _env(1, _roundAt(START_TIME), bytes32(0), c1, true);
        // Explicitly test a raw 256-bit policyVkHash >= BN254_R (must PASS both 7-input adapters with zero 81.1% bricking!)
        env.policyVkHash = bytes32(BN254_R + 777);

        require(plonk.verifyLease(goodPlonkProof, env), "PLONK canonical must pass raw policyVkHash");
        require(honk.verifyLease(hex"01", env), "Honk 7-input adapter must pass raw policyVkHash");

        require(!plonk.verifyLease(hex"01", env), "PLONK short proof must fail");
        require(!plonk.verifyLease(abi.encodePacked(goodPlonkProof, bytes1(0x00)), env), "PLONK 769B proof must fail");
        require(!honk.verifyLease(hex"", env), "Honk empty proof must fail");

        ICausalLeaseGuard.LeaseEnvelope memory aliased = env;
        aliased.newChain = bytes32(uint256(c1) + BN254_R);
        require(!plonk.verifyLease(goodPlonkProof, aliased), "PLONK must reject newChain + BN254_R alias");
        require(!honk.verifyLease(hex"01", aliased), "Honk must reject newChain + BN254_R alias");

        ICausalLeaseGuard.LeaseEnvelope memory zeroAlias = env;
        zeroAlias.newChain = bytes32(BN254_R);
        require(!plonk.verifyLease(goodPlonkProof, zeroAlias), "PLONK must reject BN254_R");
        require(!honk.verifyLease(hex"01", zeroAlias), "Honk must reject BN254_R");
    }
}
