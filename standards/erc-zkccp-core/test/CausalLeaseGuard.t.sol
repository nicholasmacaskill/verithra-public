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

/// @dev Mirrors Safe Smart Account v1.4.1 / v1.5.0 GuardManager.setGuard ERC-165 check (`GS300`).
contract MockSafeV150GuardManager {
    bytes4 internal constant SAFE_TX_GUARD_ID = 0xe6d7a83a;
    address public guard;

    function setGuard(address _guard) external {
        if (_guard != address(0)) {
            require(IERC165(_guard).supportsInterface(SAFE_TX_GUARD_ID), "GS300");
        }
        guard = _guard;
    }
}

contract MockAlwaysTruePlonkVerifier is IRawSnarkPlonkVerifier {
    function verifyProof(uint256[24] calldata, uint256[7] calldata) external pure returns (bool) {
        return true;
    }
}

contract MockAlwaysTrueHonkVerifier is IRawUltraHonkVerifier {
    function verify(bytes calldata, bytes32[] calldata) external pure returns (bool) {
        return true;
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

    address constant SAFE_ACCOUNT = address(0x5AFE);
    address constant VAULT_TARGET = address(0xCAFE);
    address constant EVIL_SPOOF_TARGET = address(0xBAD1);
    bytes32 constant VK_HASH = bytes32(uint256(keccak256("erc-zkccp-canonical-policy-v2.0")) >> 3);
    bytes32 constant SIGNER_ROOT = bytes32(uint256(keccak256("enrolled-hardware-signer-root-v2.0")) >> 3);
    bytes4 constant SEL_OPEN_RISK = bytes4(keccak256("openPosition(bytes32,uint256)"));
    bytes4 constant SEL_CLOSE = bytes4(keccak256("closePosition(bytes32)"));
    bytes4 constant SEL_WITHDRAW_TO_SAFE = bytes4(keccak256("withdrawToSafe(uint256)"));
    bytes4 constant SEL_ERC4626_WITHDRAW = bytes4(keccak256("withdraw(uint256,address,address)"));
    bytes4 constant SEL_TARGET_BAN = bytes4(keccak256("targetForbiddenCall(bytes32)"));
    bytes4 constant SEL_SWEEP = bytes4(keccak256("arbitrarySweep(address)"));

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
        return ICausalLeaseGuard.ReduceOnlyConstraint(0, false, 0, address(0));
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
            ICausalLeaseGuard.ReduceOnlyConstraint(100, true, 1, SAFE_ACCOUNT)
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
        bytes4 v2IfaceId = type(ICausalLeaseGuard).interfaceId;
        require(v2IfaceId == 0xfbc86f80, "ICausalLeaseGuard v2 interfaceId mismatch");
        require(guard.supportsInterface(0x01ffc9a7), "must support IERC165");
        require(guard.supportsInterface(0xe6d7a83a), "must support Safe ITransactionGuard");
        require(guard.supportsInterface(v2IfaceId), "must support ICausalLeaseGuard v2");
        require(!guard.supportsInterface(0xffffffff), "must reject 0xffffffff per ERC-165");
        require(!guard.supportsInterface(0xdeadbeef), "must reject unknown interface");

        MockSafeV150GuardManager safe = new MockSafeV150GuardManager();
        safe.setGuard(address(guard));
        require(safe.guard() == address(guard), "Safe v1.5.0 setGuard must succeed");
    }

    function test_BlocksSafeGasRefundAndPayableValueDrainDuringLockdown() public {
        bytes memory exitData = abi.encodeWithSelector(SEL_CLOSE, bytes32(uint256(1)));

        // Non-zero gasPrice on REDUCE_ONLY during lockdown MUST revert
        vm.expectRevert(ICausalLeaseGuard.GasRefundForbidden.selector);
        guard.checkTransaction(
            VAULT_TARGET, 0, exitData, 0, 0, 100_000, 1 gwei, address(0), payable(address(0)), "", address(this)
        );

        // Non-zero gasToken (ERC-20 Safe.handlePayment drain) MUST revert
        vm.expectRevert(ICausalLeaseGuard.GasRefundForbidden.selector);
        guard.checkTransaction(
            VAULT_TARGET, 0, exitData, 0, 0, 0, 0, address(0xA0b8), payable(address(0)), "", address(this)
        );

        // Non-zero refundReceiver MUST revert
        vm.expectRevert(ICausalLeaseGuard.GasRefundForbidden.selector);
        guard.checkTransaction(
            VAULT_TARGET, 0, exitData, 0, 0, 0, 0, address(0), payable(address(0xDEAD)), "", address(this)
        );

        // Non-zero native ETH value on REDUCE_ONLY MUST revert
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

        // Future beacon round (> block.timestamp + maxClockSkew) MUST revert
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

        // Withhold passing proof past beaconTime + LEASE_DURATION -> MUST revert with StaleBeaconProof
        vm.warp(t0 + LEASE_DURATION);
        vm.expectRevert(
            abi.encodeWithSelector(
                ICausalLeaseGuard.StaleBeaconProof.selector,
                t0 + LEASE_DURATION,
                t0 + LEASE_DURATION
            )
        );
        guard.submitLeaseProof(p1, e1);

        // Withholding by 1 hour leaves only 3 hours (never extends past beaconTime + LEASE_DURATION)
        vm.warp(t0 + 1 hours);
        guard.submitLeaseProof(p1, e1);
        require(guard.leaseExpiresAt() == t0 + LEASE_DURATION, "expiry must anchor to beaconTime");
    }

    function test_BlocksRiskOpeningSpoofAndPlainEthWhileAllowingScopedReduceOnly() public {
        vm.expectRevert(
            abi.encodeWithSelector(ICausalLeaseGuard.CapabilityLeaseInactive.selector, START_TIME, uint64(0))
        );
        _checkTx(VAULT_TARGET, abi.encodeWithSelector(SEL_OPEN_RISK, bytes32(uint256(1)), uint256(100)), 0);

        // Unregistered contract spoofing SEL_CLOSE MUST fail closed
        vm.expectRevert(
            abi.encodeWithSelector(ICausalLeaseGuard.CapabilityLeaseInactive.selector, START_TIME, uint64(0))
        );
        _checkTx(EVIL_SPOOF_TARGET, abi.encodeWithSelector(SEL_CLOSE, bytes32(uint256(1))), 0);

        // Plain ETH / short 0..3 byte calldata MUST fail closed even on VAULT_TARGET
        vm.expectRevert(
            abi.encodeWithSelector(ICausalLeaseGuard.CapabilityLeaseInactive.selector, START_TIME, uint64(0))
        );
        _checkTx(VAULT_TARGET, hex"abcd", 0);

        // Per-target FORBIDDEN reverts with ForbiddenExecution
        vm.expectRevert(
            abi.encodeWithSelector(ICausalLeaseGuard.ForbiddenExecution.selector, VAULT_TARGET, SEL_TARGET_BAN)
        );
        _checkTx(VAULT_TARGET, abi.encodeWithSelector(SEL_TARGET_BAN, bytes32(0)), 0);

        // Registered (VAULT_TARGET, SEL_CLOSE / SEL_WITHDRAW_TO_SAFE) succeed unconditionally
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

        // Global and per-target FORBIDDEN selectors still revert during active lease
        vm.expectRevert(
            abi.encodeWithSelector(ICausalLeaseGuard.ForbiddenExecution.selector, VAULT_TARGET, SEL_SWEEP)
        );
        _checkTx(VAULT_TARGET, abi.encodeWithSelector(SEL_SWEEP, address(this)), 0);

        // DelegateCall unconditionally reverts even on registered REDUCE_ONLY during active lease
        vm.expectRevert(ICausalLeaseGuard.DelegateCallForbidden.selector);
        _checkTx(VAULT_TARGET, abi.encodeWithSelector(SEL_CLOSE, bytes32(uint256(1))), 1);

        // Failed check triggers immediate revocation & 2-hour cooldown
        vm.warp(START_TIME + 30);
        uint64 r2 = _roundAt(START_TIME + 30);
        bytes32 c2 = _canon("chain-2");
        ICausalLeaseGuard.LeaseEnvelope memory e2 = _env(2, r2, c1, c2, false);
        guard.submitLeaseProof(oracle.makeValidProof(e2), e2);
        require(!guard.isRiskEntryUnlocked(), "cooldown must revoke lease");

        // Risk opening reverts during cooldown, scoped REDUCE_ONLY succeeds unconditionally
        uint64 coolEnd = START_TIME + 30 + COOLDOWN_DURATION;
        vm.expectRevert(
            abi.encodeWithSelector(ICausalLeaseGuard.CooldownLockActive.selector, START_TIME + 30, coolEnd)
        );
        _checkTx(VAULT_TARGET, abi.encodeWithSelector(SEL_OPEN_RISK, bytes32(uint256(2)), uint256(100)), 0);
        _checkTx(VAULT_TARGET, abi.encodeWithSelector(SEL_CLOSE, bytes32(uint256(1))), 0);
        _checkTx(VAULT_TARGET, abi.encodeWithSelector(SEL_WITHDRAW_TO_SAFE, uint256(10)), 0);

        // Recovery before cooldown expiry MUST revert
        vm.warp(START_TIME + 30 + 1 hours);
        uint64 r3 = _roundAt(START_TIME + 30 + 1 hours);
        bytes32 c3 = _canon("chain-3");
        ICausalLeaseGuard.LeaseEnvelope memory e3 = _env(3, r3, c2, c3, true);
        bytes memory p3 = oracle.makeValidProof(e3);
        vm.expectRevert(
            abi.encodeWithSelector(
                ICausalLeaseGuard.CooldownLockActive.selector, START_TIME + 30 + 1 hours, coolEnd
            )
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

        // Lease expires cleanly at beaconTime + 4 hours
        vm.warp(t4 + LEASE_DURATION);
        require(!guard.isRiskEntryUnlocked(), "lease must expire after TTL");
        vm.expectRevert(
            abi.encodeWithSelector(
                ICausalLeaseGuard.CapabilityLeaseInactive.selector, t4 + LEASE_DURATION, t4 + LEASE_DURATION
            )
        );
        _checkTx(VAULT_TARGET, abi.encodeWithSelector(SEL_OPEN_RISK, bytes32(uint256(3)), uint256(100)), 0);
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

        // Valid seq=1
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

        // Zero verifier
        vm.expectRevert(ICausalLeaseGuard.ZeroAddress.selector);
        new CausalLeaseGuard(
            ILeaseVerifier(address(0)), VK_HASH, SIGNER_ROOT, 1 hours, 1 hours, okBeacon, _noSemantic(), emptyP, emptyF
        );

        // Duration out of bounds (> 365 days)
        vm.expectRevert(ICausalLeaseGuard.DurationOutOfBounds.selector);
        new CausalLeaseGuard(oracle, VK_HASH, SIGNER_ROOT, 366 days, 1 hours, okBeacon, _noSemantic(), emptyP, emptyF);

        // Invalid beacon config (period == 0)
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

        // ZeroGuardedAccount when exposureOracle != address(0)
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

        // ZeroSelectorReduceOnly
        ICausalLeaseGuard.PolicyEntry[] memory zeroSel = new ICausalLeaseGuard.PolicyEntry[](1);
        zeroSel[0] = ICausalLeaseGuard.PolicyEntry(
            VAULT_TARGET, bytes4(0), ICausalLeaseGuard.ExecutionClass.REDUCE_ONLY, _noConstraint()
        );
        vm.expectRevert(abi.encodeWithSelector(ICausalLeaseGuard.ZeroSelectorReduceOnly.selector, VAULT_TARGET));
        new CausalLeaseGuard(oracle, VK_HASH, SIGNER_ROOT, 1 hours, 1 hours, okBeacon, _noSemantic(), zeroSel, emptyF);

        // DuplicatePolicyEntry
        ICausalLeaseGuard.PolicyEntry[] memory dup = new ICausalLeaseGuard.PolicyEntry[](2);
        dup[0] = ICausalLeaseGuard.PolicyEntry(
            VAULT_TARGET, SEL_CLOSE, ICausalLeaseGuard.ExecutionClass.FORBIDDEN, _noConstraint()
        );
        dup[1] = ICausalLeaseGuard.PolicyEntry(
            VAULT_TARGET, SEL_CLOSE, ICausalLeaseGuard.ExecutionClass.REDUCE_ONLY, _noConstraint()
        );
        vm.expectRevert(abi.encodeWithSelector(ICausalLeaseGuard.DuplicatePolicyEntry.selector, VAULT_TARGET, SEL_CLOSE));
        new CausalLeaseGuard(oracle, VK_HASH, SIGNER_ROOT, 1 hours, 1 hours, okBeacon, _noSemantic(), dup, emptyF);

        // ConflictingSelectorPolicy (REDUCE_ONLY vs globalForbiddenSelectors)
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

        // v2.0 Constraint validation: ConstraintOnNonReduceOnly, ZeroPinnedAddress, InvalidPinOffset
        {
            ICausalLeaseGuard.PolicyEntry[] memory badNonRed = new ICausalLeaseGuard.PolicyEntry[](1);
            badNonRed[0] = ICausalLeaseGuard.PolicyEntry(
                VAULT_TARGET,
                SEL_TARGET_BAN,
                ICausalLeaseGuard.ExecutionClass.FORBIDDEN,
                ICausalLeaseGuard.ReduceOnlyConstraint(100, true, 1, SAFE_ACCOUNT)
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
                ICausalLeaseGuard.ReduceOnlyConstraint(100, true, 1, address(0))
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
                ICausalLeaseGuard.ReduceOnlyConstraint(68, true, 2, SAFE_ACCOUNT)
            );
            vm.expectRevert(
                abi.encodeWithSelector(ICausalLeaseGuard.InvalidPinOffset.selector, VAULT_TARGET, SEL_ERC4626_WITHDRAW)
            );
            new CausalLeaseGuard(oracle, VK_HASH, SIGNER_ROOT, 1 hours, 1 hours, okBeacon, _noSemantic(), badOff, emptyF);
        }
    }

    function test_V2CalldataPinningBlocksRedirectDirtyBitsAndTrailingSmuggling() public {
        // Exact 100 B ERC-4626 withdraw(assets, SAFE_ACCOUNT, SAFE_ACCOUNT) succeeds in genesis lockdown
        bytes memory goodExit = abi.encodeWithSelector(SEL_ERC4626_WITHDRAW, uint256(500), SAFE_ACCOUNT, SAFE_ACCOUNT);
        require(goodExit.length == 100, "ERC-4626 withdraw must be 100 B");
        _checkTx(VAULT_TARGET, goodExit, 0);

        // Redirect receiver to attacker MUST revert UnauthorizedRecipient
        address attacker = address(0xDEAD);
        bytes memory badRecipient = abi.encodeWithSelector(SEL_ERC4626_WITHDRAW, uint256(500), attacker, SAFE_ACCOUNT);
        vm.expectRevert(
            abi.encodeWithSelector(ICausalLeaseGuard.UnauthorizedRecipient.selector, attacker, SAFE_ACCOUNT)
        );
        _checkTx(VAULT_TARGET, badRecipient, 0);

        // Dirty upper 96 bits on receiver ABI word MUST revert DirtyAddressBits
        uint256 dirtyWord = (uint256(1) << 160) | uint256(uint160(SAFE_ACCOUNT));
        bytes memory dirtyCalldata =
            abi.encodePacked(SEL_ERC4626_WITHDRAW, uint256(500), dirtyWord, uint256(uint160(SAFE_ACCOUNT)));
        vm.expectRevert(ICausalLeaseGuard.DirtyAddressBits.selector);
        _checkTx(VAULT_TARGET, dirtyCalldata, 0);

        // Trailing smuggled bytes (132 B != 100 B) MUST revert CalldataLengthMismatch
        bytes memory smuggled = abi.encodePacked(goodExit, bytes32(uint256(0x1337)));
        vm.expectRevert(abi.encodeWithSelector(ICausalLeaseGuard.CalldataLengthMismatch.selector, 132, uint32(100)));
        _checkTx(VAULT_TARGET, smuggled, 0);

        // Truncated calldata (68 B != 100 B) MUST revert CalldataLengthMismatch
        bytes memory truncated = abi.encodePacked(SEL_ERC4626_WITHDRAW, uint256(500), uint256(uint160(SAFE_ACCOUNT)));
        vm.expectRevert(abi.encodeWithSelector(ICausalLeaseGuard.CalldataLengthMismatch.selector, 68, uint32(100)));
        _checkTx(VAULT_TARGET, truncated, 0);
    }

    function test_V2SemanticExposureOracleEnforcesMonotonicityAndBlocksNesting() public {
        MutableMockExposureOracle expOracle = new MutableMockExposureOracle();
        ICausalLeaseGuard.PolicyEntry[] memory policies = new ICausalLeaseGuard.PolicyEntry[](1);
        policies[0] = ICausalLeaseGuard.PolicyEntry(
            VAULT_TARGET,
            SEL_ERC4626_WITHDRAW,
            ICausalLeaseGuard.ExecutionClass.REDUCE_ONLY,
            ICausalLeaseGuard.ReduceOnlyConstraint(100, true, 1, address(this))
        );
        bytes4[] memory forbidden = new bytes4[](0);

        CausalLeaseGuard semGuard = new CausalLeaseGuard(
            oracle,
            VK_HASH,
            SIGNER_ROOT,
            LEASE_DURATION,
            COOLDOWN_DURATION,
            ICausalLeaseGuard.BeaconConfig(BEACON_GENESIS, BEACON_PERIOD, MAX_CLOCK_SKEW),
            ICausalLeaseGuard.SemanticConfig(address(this), expOracle),
            policies,
            forbidden
        );

        bytes memory goodExit =
            abi.encodeWithSelector(SEL_ERC4626_WITHDRAW, uint256(100), address(this), address(this));

        // 1. Monotonic reduction (100 -> 40) succeeds cleanly
        expOracle.setExposure(100);
        semGuard.checkTransaction(
            VAULT_TARGET, 0, goodExit, 0, 0, 0, 0, address(0), payable(address(0)), "", address(this)
        );
        // Nested checkTransaction before checkAfterExecution MUST revert NestedExecutionBlocked
        vm.expectRevert(ICausalLeaseGuard.NestedExecutionBlocked.selector);
        semGuard.checkTransaction(
            VAULT_TARGET, 0, goodExit, 0, 0, 0, 0, address(0), payable(address(0)), "", address(this)
        );
        expOracle.setExposure(40);
        semGuard.checkAfterExecution(bytes32(uint256(1)), true);

        // 2. Sneaky exposure increase (40 -> 90) MUST revert ExposureIncreased(40, 90)
        semGuard.checkTransaction(
            VAULT_TARGET, 0, goodExit, 0, 0, 0, 0, address(0), payable(address(0)), "", address(this)
        );
        expOracle.setExposure(90);
        vm.expectRevert(abi.encodeWithSelector(ICausalLeaseGuard.ExposureIncreased.selector, 40, 90));
        semGuard.checkAfterExecution(bytes32(uint256(2)), true);
    }

    function test_ConcretePlonkAndUltraHonkAdaptersRejectAliasesAndBadProofLength() public {
        PlonkLeaseAdapter plonk = new PlonkLeaseAdapter(new MockAlwaysTruePlonkVerifier());
        UltraHonkLeaseAdapter honk = new UltraHonkLeaseAdapter(new MockAlwaysTrueHonkVerifier());

        uint256[24] memory dummyWords;
        bytes memory goodPlonkProof = abi.encode(dummyWords);
        require(goodPlonkProof.length == 768, "PLONK proof must be 768 B");

        bytes32 c1 = _canon("canon-1");
        ICausalLeaseGuard.LeaseEnvelope memory env = _env(1, _roundAt(START_TIME), bytes32(0), c1, true);

        // Valid canonical envelope passes both adapters
        require(plonk.verifyLease(goodPlonkProof, env), "PLONK canonical must pass");
        require(honk.verifyLease(hex"01", env), "Honk canonical must pass");

        // Wrong proof lengths rejected cleanly (return false)
        require(!plonk.verifyLease(hex"01", env), "PLONK short proof must fail");
        require(!plonk.verifyLease(abi.encodePacked(goodPlonkProof, bytes1(0x00)), env), "PLONK 769B proof must fail");
        require(!honk.verifyLease(hex"", env), "Honk empty proof must fail");

        // Mempool front-run alias: env.newChain = c1 + BN254_R MUST fail on BOTH adapters
        ICausalLeaseGuard.LeaseEnvelope memory aliased = env;
        aliased.newChain = bytes32(uint256(c1) + BN254_R);
        require(!plonk.verifyLease(goodPlonkProof, aliased), "PLONK must reject newChain + BN254_R alias");
        require(!honk.verifyLease(hex"01", aliased), "Honk must reject newChain + BN254_R alias");

        // Exact BN254_R alias of 0 MUST fail on BOTH adapters
        ICausalLeaseGuard.LeaseEnvelope memory zeroAlias = env;
        zeroAlias.newChain = bytes32(BN254_R);
        require(!plonk.verifyLease(goodPlonkProof, zeroAlias), "PLONK must reject BN254_R");
        require(!honk.verifyLease(hex"01", zeroAlias), "Honk must reject BN254_R");
    }
}
