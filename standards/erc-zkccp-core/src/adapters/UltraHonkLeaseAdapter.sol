// SPDX-License-Identifier: MIT
pragma solidity ^0.8.27;

import {ICausalLeaseGuard, ILeaseVerifier} from "../ICausalLeaseGuard.sol";

interface IRawUltraHonkVerifier {
    function verify(bytes calldata proof, bytes32[] calldata publicInputs) external view returns (bool);
}

/// @title UltraHonkLeaseAdapter
/// @notice Pluggable ERC-ZKCCP adapter binding Barretenberg UltraHonk (Direct or Recursive)
///         verifiers to the domain-agnostic ICausalLeaseGuard envelope.
contract UltraHonkLeaseAdapter is ILeaseVerifier {
    IRawUltraHonkVerifier public immutable honkVerifier;

    constructor(IRawUltraHonkVerifier _honkVerifier) {
        honkVerifier = _honkVerifier;
    }

    function verifyLease(
        bytes calldata proof,
        ICausalLeaseGuard.LeaseEnvelope calldata env
    ) external view returns (bool) {
        bytes32[] memory pubInputs = new bytes32[](7);
        pubInputs[0] = env.policyVkHash;
        pubInputs[1] = env.signerRoot;
        pubInputs[2] = bytes32(uint256(env.beaconRound));
        pubInputs[3] = bytes32(uint256(env.seq));
        pubInputs[4] = env.prevChain;
        pubInputs[5] = env.newChain;
        pubInputs[6] = bytes32(uint256(env.gatePassed ? 1 : 0));
        return honkVerifier.verify(proof, pubInputs);
    }
}
