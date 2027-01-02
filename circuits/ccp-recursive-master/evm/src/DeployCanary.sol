// SPDX-License-Identifier: MIT
pragma solidity ^0.8.27;

import {IVerifier, RecursiveHonkVerifier} from "../src/RecursiveHonkVerifier.sol";
import {VerithraSafeCapabilityGuard} from "../src/VerithraSafeCapabilityGuard.sol";

/// @title DeployCanary
/// @notice Isolated Polygon Mainnet / Amoy Canary Deployment Script for ERC-ZKCCP.
/// @dev Strictly air-gapped from any live trading keys or bankroll. Use ONLY a fresh,
///      dedicated burner wallet funded with ~$2–$5 POL for public Polygonscan verification.
contract DeployCanary {
    struct DeploymentResult {
        address recursiveVerifier;
        address safeCapabilityGuard;
    }

    function deploy(
        bytes32 expectedZkdspVkHash,
        bytes32 expectedIvcVkHash,
        bytes32 authorizedSepPubKeyHash,
        bytes32 expectedZkdspPolicyHash,
        uint64 expectedIvcChunkIndex,
        bytes32 expectedIvcPrevStateCommit,
        uint64 sessionLeaseDuration,
        uint64 cooldownDuration
    ) external returns (DeploymentResult memory res) {
        RecursiveHonkVerifier verifier = new RecursiveHonkVerifier();

        bytes4[] memory reduceOnly = new bytes4[](3);
        reduceOnly[0] = bytes4(keccak256("closePosition(bytes32)"));
        reduceOnly[1] = bytes4(keccak256("flattenAll()"));
        reduceOnly[2] = bytes4(keccak256("withdraw(uint256,address,address)"));

        VerithraSafeCapabilityGuard guard = new VerithraSafeCapabilityGuard(
            IVerifier(address(verifier)),
            expectedZkdspVkHash,
            expectedIvcVkHash,
            authorizedSepPubKeyHash,
            expectedZkdspPolicyHash,
            expectedIvcChunkIndex,
            expectedIvcPrevStateCommit,
            sessionLeaseDuration,
            cooldownDuration,
            reduceOnly
        );

        res = DeploymentResult({
            recursiveVerifier: address(verifier),
            safeCapabilityGuard: address(guard)
        });
    }
}
