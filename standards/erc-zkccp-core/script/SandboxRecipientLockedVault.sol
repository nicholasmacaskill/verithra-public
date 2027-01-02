// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.27;

/// @title SandboxRecipientLockedVault
/// @notice Minimal domain-agnostic recipient-locked vault for live Safe v1.5.0 + CausalLeaseGuard v1.2
///         demonstration. Demonstrates normative ERC-ZKCCP exit separation:
///           - `openPosition(uint256)` is an unregistered RISK_OPENING action (fails closed without lease)
///           - `withdrawToSafe(uint256)` is a target-scoped REDUCE_ONLY exit whose beneficiary is
///             hardcoded to the immutable Safe address (cannot be redirected by arbitrary calldata).
contract SandboxRecipientLockedVault {
    address public immutable safe;
    uint256 public openExposure;
    uint256 public totalOpens;
    uint256 public totalReductions;

    error OnlySafe();
    error InsufficientExposure();

    event PositionOpened(address indexed safe, uint256 units, uint256 newExposure);
    event PositionReducedToSafe(address indexed safe, uint256 units, uint256 remainingExposure);

    constructor(address _safe) {
        safe = _safe;
    }

    function openPosition(uint256 units) external {
        if (msg.sender != safe) revert OnlySafe();
        openExposure += units;
        totalOpens += 1;
        emit PositionOpened(safe, units, openExposure);
    }

    function withdrawToSafe(uint256 units) external {
        if (msg.sender != safe) revert OnlySafe();
        if (units > openExposure) revert InsufficientExposure();
        openExposure -= units;
        totalReductions += 1;
        emit PositionReducedToSafe(safe, units, openExposure);
    }
}
