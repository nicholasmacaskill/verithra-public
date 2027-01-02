// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.27;

import {ICausalLeaseGuard, ILeaseVerifier} from "../ICausalLeaseGuard.sol";

interface IRawSnarkPlonkVerifier {
    function verifyProof(uint256[24] calldata proof, uint256[7] calldata pubSignals) external view returns (bool);
}

/// @title PlonkLeaseAdapter
/// @notice Pluggable ERC-ZKCCP adapter binding Universal BN254 PLONK (snarkjs / EF PSE Round-80)
///         verifiers to the domain-separated 9-field ICausalLeaseGuard envelope.
///         Enforces exact 768-byte proof length, domain-tagged 253-bit unbiased digest (`>> 3`),
///         and strict canonical BN254 scalar bounds (`< BN254_R`) on signerRoot, prevChain, and
///         newChain to eliminate mempool field-aliasing front-running malleability.
contract PlonkLeaseAdapter is ILeaseVerifier {
    error ZeroVerifier();

    uint256 public constant BN254_R =
        21888242871839275222246405745257275088548364400416034343698204186575808495617;
    bytes32 public constant DOMAIN_TAG = keccak256("ERC-ZKCCP-LEASE-ENVELOPE-V1");

    IRawSnarkPlonkVerifier public immutable plonkVerifier;

    constructor(IRawSnarkPlonkVerifier _plonkVerifier) {
        if (address(_plonkVerifier) == address(0)) revert ZeroVerifier();
        plonkVerifier = _plonkVerifier;
    }

    function verifyLease(
        bytes calldata proof,
        ICausalLeaseGuard.LeaseEnvelope calldata env
    ) external view returns (bool) {
        if (proof.length != 768) return false;
        if (
            uint256(env.signerRoot) >= BN254_R ||
            uint256(env.prevChain) >= BN254_R ||
            uint256(env.newChain) >= BN254_R
        ) {
            return false;
        }
        uint256[24] memory p = abi.decode(proof, (uint256[24]));
        bytes32 domainPolicyDigest = keccak256(
            abi.encode(DOMAIN_TAG, env.chainId, env.guardAddress, env.policyVkHash)
        );
        uint256[7] memory sigs;
        sigs[0] = uint256(domainPolicyDigest) >> 3; // Unbiased 253-bit field element (< BN254_R)
        sigs[1] = uint256(env.signerRoot);
        sigs[2] = uint256(env.beaconRound);
        sigs[3] = uint256(env.seq);
        sigs[4] = uint256(env.prevChain);
        sigs[5] = uint256(env.newChain);
        sigs[6] = env.gatePassed ? 1 : 0;
        return plonkVerifier.verifyProof(p, sigs);
    }
}
