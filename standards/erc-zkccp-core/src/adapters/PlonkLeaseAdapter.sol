// SPDX-License-Identifier: MIT
pragma solidity ^0.8.27;

import {ICausalLeaseGuard, ILeaseVerifier} from "../ICausalLeaseGuard.sol";

interface IRawSnarkPlonkVerifier {
    function verifyProof(uint256[24] calldata proof, uint256[7] calldata pubSignals) external view returns (bool);
}

/// @title PlonkLeaseAdapter
/// @notice Pluggable ERC-ZKCCP adapter binding Universal BN254 PLONK (snarkjs / EF PSE Round-80)
///         verifiers to the domain-agnostic ICausalLeaseGuard envelope.
contract PlonkLeaseAdapter is ILeaseVerifier {
    uint256 internal constant BN254_R =
        21888242871839275222246405745257275088548364400416034343698204186575808495617;

    IRawSnarkPlonkVerifier public immutable plonkVerifier;

    constructor(IRawSnarkPlonkVerifier _plonkVerifier) {
        plonkVerifier = _plonkVerifier;
    }

    function verifyLease(
        bytes calldata proof,
        ICausalLeaseGuard.LeaseEnvelope calldata env
    ) external view returns (bool) {
        uint256[24] memory p = abi.decode(proof, (uint256[24]));
        uint256[7] memory sigs;
        sigs[0] = uint256(env.policyVkHash) % BN254_R;
        sigs[1] = uint256(env.signerRoot) % BN254_R;
        sigs[2] = uint256(env.beaconRound);
        sigs[3] = uint256(env.seq);
        sigs[4] = uint256(env.prevChain) % BN254_R;
        sigs[5] = uint256(env.newChain) % BN254_R;
        sigs[6] = env.gatePassed ? 1 : 0;
        return plonkVerifier.verifyProof(p, sigs);
    }
}
