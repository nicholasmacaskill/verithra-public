// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.27;

import {ICausalLeaseGuard, ILeaseVerifier} from "../ICausalLeaseGuard.sol";

interface IRawUltraHonkVerifier {
    function verify(bytes calldata proof, bytes32[] calldata publicInputs) external view returns (bool);
}

/// @title UltraHonkLeaseAdapter
/// @notice Pluggable ERC-ZKCCP adapter binding Barretenberg UltraHonk (Direct or Recursive)
///         verifiers to the domain-separated 9-field ICausalLeaseGuard envelope.
///         Enforces non-empty proof payload and strict canonical BN254 scalar bounds (`< BN254_R`)
///         on all field-encoded public inputs to prevent silent modular aliasing.
contract UltraHonkLeaseAdapter is ILeaseVerifier {
    error ZeroVerifier();

    uint256 public constant BN254_R =
        21888242871839275222246405745257275088548364400416034343698204186575808495617;

    IRawUltraHonkVerifier public immutable honkVerifier;

    constructor(IRawUltraHonkVerifier _honkVerifier) {
        if (address(_honkVerifier) == address(0)) revert ZeroVerifier();
        honkVerifier = _honkVerifier;
    }

    function verifyLease(
        bytes calldata proof,
        ICausalLeaseGuard.LeaseEnvelope calldata env
    ) external view returns (bool) {
        if (proof.length == 0) return false;
        if (
            env.chainId >= BN254_R ||
            uint256(env.policyVkHash) >= BN254_R ||
            uint256(env.signerRoot) >= BN254_R ||
            uint256(env.prevChain) >= BN254_R ||
            uint256(env.newChain) >= BN254_R
        ) {
            return false;
        }
        bytes32[] memory pubInputs = new bytes32[](9);
        pubInputs[0] = bytes32(env.chainId);
        pubInputs[1] = bytes32(uint256(uint160(env.guardAddress)));
        pubInputs[2] = env.policyVkHash;
        pubInputs[3] = env.signerRoot;
        pubInputs[4] = bytes32(uint256(env.beaconRound));
        pubInputs[5] = bytes32(uint256(env.seq));
        pubInputs[6] = env.prevChain;
        pubInputs[7] = env.newChain;
        pubInputs[8] = bytes32(uint256(env.gatePassed ? 1 : 0));
        return honkVerifier.verify(proof, pubInputs);
    }
}
