// SPDX-License-Identifier: MIT
pragma solidity ^0.8.27;

import {IVerifier} from "./RecursiveHonkVerifier.sol";

/// @title VerithraSafeCapabilityGuard v2.2 (ERC-ZKCCP Recursive Showcase Guard)
/// @notice Gnosis Safe Guard supporting single-proof recursive cross-domain aggregation
///         (`RecursiveHonkVerifier`, 24 public inputs constraining all 26/26 inner zkDSP + Polygon IVC inputs):
///         - Pins `expectedZkdspVkHash`, `expectedIvcVkHash`, `authorizedSepPubKeyHash`,
///           `expectedZkdspPolicyHash`, `expectedIvcChunkIndex`, and `expectedIvcPrevStateCommit`.
///         - Enforces continuous zkDSP hash-chain continuity (`prevChain == lastChainHead`).
///         - Enforces unconditional Safe self-call blocking (`to == msg.sender`), DelegateCall
///           blocking, Safe gas-refund blocking (`gasPrice > 0`), and `ExecutionClass` separation.
contract VerithraSafeCapabilityGuard {
    enum ExecutionClass {
        RISK_OPENING,
        REDUCE_ONLY,
        FORBIDDEN
    }

    error InvalidPublicInputsLength(uint256 got, uint256 expected);
    error UnauthorizedHardwareKey(bytes32 got, bytes32 expected);
    error UnauthorizedInnerCircuit(bytes32 got, bytes32 expected);
    error PolicyHashMismatch(bytes32 got, bytes32 expected);
    error IvcAnchorMismatch(uint64 gotChunk, uint64 expectedChunk, bytes32 gotPrev, bytes32 expectedPrev);
    error ChainHeadMismatch(bytes32 gotPrevChain, bytes32 expectedChainHead);
    error MonotonicSequenceGap(uint64 prevSeq, uint64 expectedPrevSeq, uint64 newSeq);
    error StaleBeaconRound(uint64 round, uint64 lastRound);
    error InvalidProof();
    error CooldownLockActive(uint64 currentTime, uint64 cooldownUntil);
    error CapabilityLeaseInactive(uint64 currentTime, uint64 leaseExpiresAt);
    error ForbiddenExecution(address target, bytes4 selector);
    error SelfCallForbidden(address target, bytes4 selector);
    error DelegateCallForbidden();
    error GasRefundForbidden(uint256 gasPrice);

    event CapabilityLeaseUnlocked(
        uint64 indexed seq,
        uint64 indexed beaconRound,
        bytes32 bindingRoot,
        uint64 leaseExpiresAt
    );
    event CooldownLockEnforced(
        uint64 indexed seq,
        uint64 indexed beaconRound,
        bytes32 bindingRoot,
        uint64 cooldownUntil
    );

    IVerifier public immutable recursiveVerifier;
    bytes32 public immutable expectedZkdspVkHash;
    bytes32 public immutable expectedIvcVkHash;
    bytes32 public immutable authorizedSepPubKeyHash;
    bytes32 public immutable expectedZkdspPolicyHash;
    uint64 public immutable expectedIvcChunkIndex;
    bytes32 public immutable expectedIvcPrevStateCommit;
    uint64 public immutable sessionLeaseDuration;
    uint64 public immutable cooldownDuration;

    uint64 public lastVerifiedSeq;
    uint64 public lastBeaconRound;
    bytes32 public lastChainHead;
    bytes32 public lastCoupledBinding;
    uint64 public leaseExpiresAt;
    uint64 public cooldownUntil;

    mapping(address => mapping(bytes4 => ExecutionClass)) public callPolicies;
    mapping(bytes4 => bool) public globalReduceOnlySelectors;

    constructor(
        IVerifier _recursiveVerifier,
        bytes32 _expectedZkdspVkHash,
        bytes32 _expectedIvcVkHash,
        bytes32 _authorizedSepPubKeyHash,
        bytes32 _expectedZkdspPolicyHash,
        uint64 _expectedIvcChunkIndex,
        bytes32 _expectedIvcPrevStateCommit,
        uint64 _sessionLeaseDuration,
        uint64 _cooldownDuration,
        bytes4[] memory _reduceOnlySelectors
    ) {
        recursiveVerifier = _recursiveVerifier;
        expectedZkdspVkHash = _expectedZkdspVkHash;
        expectedIvcVkHash = _expectedIvcVkHash;
        authorizedSepPubKeyHash = _authorizedSepPubKeyHash;
        expectedZkdspPolicyHash = _expectedZkdspPolicyHash;
        expectedIvcChunkIndex = _expectedIvcChunkIndex;
        expectedIvcPrevStateCommit = _expectedIvcPrevStateCommit;
        sessionLeaseDuration = _sessionLeaseDuration;
        cooldownDuration = _cooldownDuration;

        for (uint256 i = 0; i < _reduceOnlySelectors.length; i++) {
            globalReduceOnlySelectors[_reduceOnlySelectors[i]] = true;
        }
    }

    function _combineHiLo(bytes32 hi, bytes32 lo) internal pure returns (bytes32) {
        return bytes32((uint256(hi) << 128) | uint256(lo));
    }

    /// @notice Verifies ONE single recursive cross-domain UltraHonk proof (`verithra_ccp_recursive_master` v2.2)
    ///         collapsing BOTH Apple Silicon SEP zkDSP AND Exhaustive 1,138-Tx Polygon IVC into 1 EVM call,
    ///         with all 26/26 inner public inputs bound via 24 outer BN254 public inputs.
    /// @dev Public input layout (24 BN254 Fields):
    ///   [0]  zkdsp_vk_hash         [1]  ivc_vk_hash
    ///   [2]  sep_pubkey_hi         [3]  sep_pubkey_lo
    ///   [4]  drand_round           [5]  drand_rand_hi         [6]  drand_rand_lo
    ///   [7]  zkdsp_seq             [8]  zkdsp_prev_chain_hi   [9]  zkdsp_prev_chain_lo
    ///   [10] zkdsp_new_chain_hi    [11] zkdsp_new_chain_lo    [12] zkdsp_gate_passed
    ///   [13] zkdsp_policy_hash     [14] ivc_chunk_index       [15] ivc_prev_state_commit
    ///   [16] ivc_next_state_commit [17] ivc_chunk_merkle_root [18] ivc_total_txs
    ///   [19] ivc_baseball_txs      [20] ivc_last_block        [21] ivc_bb_vol_roi_bps
    ///   [22] ivc_all_peak_roc_bps  [23] ccp_coupled_binding
    function submitRecursiveCapabilityProof(bytes calldata proof, bytes32[] calldata publicInputs) external {
        if (publicInputs.length != 24) {
            revert InvalidPublicInputsLength(publicInputs.length, 24);
        }
        if (publicInputs[0] != expectedZkdspVkHash) {
            revert UnauthorizedInnerCircuit(publicInputs[0], expectedZkdspVkHash);
        }
        if (publicInputs[1] != expectedIvcVkHash) {
            revert UnauthorizedInnerCircuit(publicInputs[1], expectedIvcVkHash);
        }

        bytes32 pubHash = _combineHiLo(publicInputs[2], publicInputs[3]);
        if (pubHash != authorizedSepPubKeyHash) {
            revert UnauthorizedHardwareKey(pubHash, authorizedSepPubKeyHash);
        }

        if (publicInputs[13] != expectedZkdspPolicyHash) {
            revert PolicyHashMismatch(publicInputs[13], expectedZkdspPolicyHash);
        }

        uint64 ivcChunk = uint64(uint256(publicInputs[14]));
        if (ivcChunk != expectedIvcChunkIndex || publicInputs[15] != expectedIvcPrevStateCommit) {
            revert IvcAnchorMismatch(ivcChunk, expectedIvcChunkIndex, publicInputs[15], expectedIvcPrevStateCommit);
        }

        uint64 drandRound = uint64(uint256(publicInputs[4]));
        if (drandRound <= lastBeaconRound) {
            revert StaleBeaconRound(drandRound, lastBeaconRound);
        }

        uint64 newSeq = uint64(uint256(publicInputs[7]));
        if (newSeq != lastVerifiedSeq + 1) {
            revert MonotonicSequenceGap(lastVerifiedSeq, lastVerifiedSeq, newSeq);
        }

        bytes32 prevChain = _combineHiLo(publicInputs[8], publicInputs[9]);
        if (prevChain != lastChainHead) {
            revert ChainHeadMismatch(prevChain, lastChainHead);
        }

        uint256 gatePassed = uint256(publicInputs[12]);
        if (gatePassed == 1 && block.timestamp < cooldownUntil) {
            revert CooldownLockActive(uint64(block.timestamp), cooldownUntil);
        }

        bool valid = recursiveVerifier.verify(proof, publicInputs);
        if (!valid) revert InvalidProof();

        lastVerifiedSeq = newSeq;
        lastBeaconRound = drandRound;
        lastChainHead = _combineHiLo(publicInputs[10], publicInputs[11]);
        lastCoupledBinding = publicInputs[23];

        if (gatePassed == 1) {
            leaseExpiresAt = uint64(block.timestamp) + sessionLeaseDuration;
            emit CapabilityLeaseUnlocked(newSeq, drandRound, publicInputs[23], leaseExpiresAt);
        } else {
            leaseExpiresAt = 0;
            cooldownUntil = uint64(block.timestamp) + cooldownDuration;
            emit CooldownLockEnforced(newSeq, drandRound, publicInputs[23], cooldownUntil);
        }
    }

    function isRiskEntryUnlocked() public view returns (bool) {
        return block.timestamp < leaseExpiresAt && block.timestamp >= cooldownUntil;
    }

    function classifyCall(address target, bytes4 selector) public view returns (ExecutionClass) {
        if (globalReduceOnlySelectors[selector]) {
            return ExecutionClass.REDUCE_ONLY;
        }
        return callPolicies[target][selector];
    }

    function enforceExecutionPolicy(address target, bytes4 selector) public view {
        ExecutionClass cls = classifyCall(target, selector);
        if (cls == ExecutionClass.REDUCE_ONLY) {
            return; // Unconditional Exit Liveness Invariant (ERC-ZKCCP)
        }
        if (cls == ExecutionClass.FORBIDDEN) {
            revert ForbiddenExecution(target, selector);
        }
        if (block.timestamp < cooldownUntil) {
            revert CooldownLockActive(uint64(block.timestamp), cooldownUntil);
        }
        if (block.timestamp >= leaseExpiresAt) {
            revert CapabilityLeaseInactive(uint64(block.timestamp), leaseExpiresAt);
        }
    }

    /// @notice Gnosis Safe `Guard.checkTransaction` hook (operation: 0 = Call, 1 = DelegateCall).
    function checkTransaction(
        address to,
        uint256,
        bytes calldata data,
        uint8 operation,
        uint256,
        uint256,
        uint256 gasPrice,
        address,
        address payable,
        bytes memory,
        address
    ) external view {
        if (operation != 0) revert DelegateCallForbidden();
        if (gasPrice != 0) revert GasRefundForbidden(gasPrice);
        bytes4 selector = data.length >= 4 ? bytes4(data[:4]) : bytes4(0);
        if (to == msg.sender) revert SelfCallForbidden(to, selector);
        enforceExecutionPolicy(to, selector);
    }

    function checkAfterExecution(bytes32, bool) external pure {}
}
