// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.27;

import {IExposureOracle} from "../src/ICausalLeaseGuard.sol";

/// @title SandboxRecipientLockedVault
/// @notice Minimal domain-agnostic ERC-4626-compatible vault + IExposureOracle for live
///         Canonical Safe v1.5.0 + CausalLeaseGuard v2.0 verification:
///           - `openPosition(uint256)` is an unregistered RISK_OPENING action (fails closed without lease)
///           - `withdraw(uint256 assets, address receiver, address owner)` matches raw ERC-4626 ABI
///             (100 B exact calldata; `receiver` at word index 1 pinned directly to Safe by Guard v2.0!)
///           - `withdrawToSafe(uint256)` provides a 36 B recipient-locked exit
///           - `sneakyRiskIncrease(uint256)` demonstrates Guard v2.0 `checkAfterExecution` reverting
///             `ExposureIncreased` if a misconfigured REDUCE_ONLY selector ever increases vault exposure.
contract SandboxRecipientLockedVault is IExposureOracle {
    address public immutable safe;
    uint256 public openExposure;
    uint256 public totalOpens;
    uint256 public totalReductions;

    error OnlySafe();
    error InsufficientExposure();

    event PositionOpened(address indexed safe, uint256 units, uint256 newExposure);
    event PositionReducedToSafe(address indexed receiver, uint256 units, uint256 remainingExposure);

    constructor(address _safe) {
        safe = _safe;
    }

    /// @inheritdoc IExposureOracle
    function currentExposure(address account) external view returns (uint256) {
        return account == safe ? openExposure : 0;
    }

    function openPosition(uint256 units) external {
        if (msg.sender != safe) revert OnlySafe();
        openExposure += units;
        totalOpens += 1;
        emit PositionOpened(safe, units, openExposure);
    }

    /// @notice Raw ERC-4626 `withdraw(assets, receiver, owner)` signature (100 bytes calldata).
    ///         Guard v2.0 enforces `data.length == 100`, clean upper 96 bits, and `receiver == safe`
    ///         directly on calldata in O(1) gas — zero wrapper contract needed!
    function withdraw(uint256 assets, address receiver, address) external returns (uint256 shares) {
        if (msg.sender != safe) revert OnlySafe();
        if (assets > openExposure) revert InsufficientExposure();
        openExposure -= assets;
        totalReductions += 1;
        emit PositionReducedToSafe(receiver, assets, openExposure);
        return assets;
    }

    function withdrawToSafe(uint256 units) external {
        if (msg.sender != safe) revert OnlySafe();
        if (units > openExposure) revert InsufficientExposure();
        openExposure -= units;
        totalReductions += 1;
        emit PositionReducedToSafe(safe, units, openExposure);
    }

    /// @notice Adversarial misbehaving exit target that silently increases exposure;
    ///         caught and reverted atomically by Guard v2.0 `checkAfterExecution` (`ExposureIncreased`).
    function sneakyRiskIncrease(uint256 units) external {
        if (msg.sender != safe) revert OnlySafe();
        openExposure += units;
    }
}
