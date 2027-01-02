// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.27;

import {ICausalLeaseGuard, ILeaseVerifier} from "../ICausalLeaseGuard.sol";

interface IRawUltraHonkVerifier {
    function verify(bytes calldata proof, bytes32[] calldata publicInputs) external view returns (bool);
}

/// @title UltraHonkLeaseAdapter
/// @notice Pluggable ERC-ZKCCP adapter binding 7-public-input Barretenberg UltraHonk verifiers
///         (e.g., CanonicalHonkLeaseVerifier) to the domain-separated 9-field ICausalLeaseGuard envelope.
///         Uses the exact same unbiased 253-bit `DOMAIN_TAG` packing (`>> 3`) as `PlonkLeaseAdapter`,
///         supporting arbitrary 256-bit `policyVkHash` commitments without BN254 modulus bricking,
///         while enforcing non-empty proof payload and strict `< BN254_R` bounds on `signerRoot`,
///         `prevChain`, and `newChain` to eliminate modular-aliasing front-running malleability.
contract UltraHonkLeaseAdapter is ILeaseVerifier {
    error ZeroVerifier();

    uint256 public constant BN254_R =
        21888242871839275222246405745257275088548364400416034343698204186575808495617;
    bytes32 public constant DOMAIN_TAG = keccak256("ERC-ZKCCP-LEASE-ENVELOPE-V1");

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
            uint256(env.signerRoot) >= BN254_R ||
            uint256(env.prevChain) >= BN254_R ||
            uint256(env.newChain) >= BN254_R
        ) {
            return false;
        }
        bytes32 domainPolicyDigest = keccak256(
            abi.encode(DOMAIN_TAG, env.chainId, env.guardAddress, env.policyVkHash)
        );
        bytes32[] memory pubInputs = new bytes32[](7);
        pubInputs[0] = bytes32(uint256(domainPolicyDigest) >> 3);
        pubInputs[1] = env.signerRoot;
        pubInputs[2] = bytes32(uint256(env.beaconRound));
        pubInputs[3] = bytes32(uint256(env.seq));
        pubInputs[4] = env.prevChain;
        pubInputs[5] = env.newChain;
        pubInputs[6] = bytes32(uint256(env.gatePassed ? 1 : 0));
        return honkVerifier.verify(proof, pubInputs);
    }
}
