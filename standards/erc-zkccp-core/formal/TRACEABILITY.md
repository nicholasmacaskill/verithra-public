# ERC-ZKCCP v2.0 — Lean 4 ↔ Solidity ↔ Halmos EVM Bytecode Traceability Matrix

This document bridges the model-to-bytecode correspondence gap explicitly by mapping every formal definition, transition check, and unbounded theorem in `formal/ErcZkccp/Model.lean` and `formal/ErcZkccp/Theorems.lean` 1-to-1 to concrete lines in `src/CausalLeaseGuard.sol`, `src/adapters/PlonkLeaseAdapter.sol`, and `src/adapters/UltraHonkLeaseAdapter.sol`, together with the corresponding Z3 SMT compiled-bytecode proof in `test/CausalLeaseGuardSymbolic.t.sol`.

## 1. Storage State & Layout Correspondence

| Lean 4 Field (`Model.lean:83–101`) | Solidity Variable (`CausalLeaseGuard.sol:45–55`) | Solc 0.8.27 Slot / Byte Offset | Bytecode Induction Check |
| :--- | :--- | :--- | :--- |
| `GuardState.lastVerifiedSeq` | `uint64 public lastVerifiedSeq` | Slot `1`, offset `0` (`8 B`) | `INV-18..20` (`vm.store` + getter assert) |
| `GuardState.lastBeaconRound` | `uint64 public lastBeaconRound` | Slot `1`, offset `8` (`8 B`) | `INV-18..20` |
| `GuardState.lastChainHead` | `bytes32 public lastChainHead` | Slot `2`, offset `0` (`32 B`) | `INV-18..20` |
| `GuardState.leaseExpiresAt` | `uint64 public leaseExpiresAt` | Slot `3`, offset `0` (`8 B`) | `INV-18..20` |
| `GuardState.cooldownUntil` | `uint64 public cooldownUntil` | Slot `3`, offset `8` (`8 B`) | `INV-18..20` |
| `GuardState.totalUnlockedLeases` | `uint64 public totalUnlockedLeases` | Slot `3`, offset `16` (`8 B`) | `INV-18..20` |
| `GuardState.totalCooldownLocks` | `uint64 public totalCooldownLocks` | Slot `3`, offset `24` (`8 B`) | `INV-18..20` |
| `SemanticSnapshot.pending` | `bool private _pendingMonotonicCheck` | Slot `4`, offset `0` (`1 B`) | `INV-17`, `INV-20` |
| `SemanticSnapshot.preExposure` | `uint256 private _preExposureSnapshot` | Slot `5`, offset `0` (`32 B`) | `INV-17`, `INV-20` |

## 2. Theorem-to-Bytecode Bijection Table

| Security Property | Lean 4 Unbounded Proof (`Theorems.lean`) | Solidity Implementation (`src/`) | Halmos Z3 Bytecode Proof (`CausalLeaseGuardSymbolic.t.sol`) |
| :--- | :--- | :--- | :--- |
| Retroactive unanchored impossibility | `theorem1_retroactive_unanchored_impossibility` (`L144`) | Design axiom motivating forward lease guard | Architectural impossibility (NIZK completeness) |
| Asynchronous liveness lower bound | `theorem2a_asynchronous_liveness_lower_bound` (`L158`) | `submitLeaseProof` (`L161–228`) | `INV-14`, `INV-18` |
| Unbounded storage invariant `I(S)` | `theorem2b_unbounded_state_invariant` (`L189`) | `CausalLeaseGuard.sol` (`L161–228`) | **`INV-18`** (Base case + arbitrary-state `vm.store` induction on compiled bytecode) |
| Unbounded risk-opening exposure ceiling | `theorem2c_unbounded_risk_opening_strictly_bounded` (`L227`) & `theorem2c_tight_upper_bound` (`L269`) | `enforceExecutionPolicy` (`L253–268`), `checkTransaction` (`L291–328`) | `INV-2`, **`INV-19`** (arbitrary reachable `S` on compiled bytecode) |
| Monotonic anti-deletion & hash continuity | `theorem2d_unbounded_monotonic_anti_deletion` (`L345`) | `submitLeaseProof` (`L192–201`) | `INV-5`, `INV-18` |
| Withheld stale & future beacon rejection | `theorem2e_withheld_and_future_beacon_rejection` (`L361`) | `submitLeaseProof` (`L185–210`) | `INV-14`, `INV-18` |
| Unconditional `REDUCE_ONLY` exit liveness | `theorem3a_unbounded_reduce_only_exit_liveness` (`L382`) | `enforceExecutionPolicy` (`L255–257`), `checkTransaction` (`L317–325`) | `INV-1`, **`INV-19`**, **`INV-20`** |
| `DelegateCall`, gas-refund, payable & global `FORBIDDEN` immunity | `theorem3b_delegatecall_always_reverts` (`L421`), `theorem3b_safe_gas_refund_always_reverts` (`L428`), `theorem3b_payable_reduce_only_always_reverts` (`L436`), `theorem3b_global_forbidden_overrides_target_policy` (`L446`) | `checkTransaction` (`L304–326`), `classifyCall` (`L236–241`) | `INV-3`, `INV-4`, `INV-13`, **`INV-19`** |
| Short/empty calldata fail-closed | `theorem3c_short_calldata_never_reduce_only` (`L458`) | `checkTransaction` (`L315`), constructor `ZeroSelectorReduceOnly` (`L132`) | `INV-9` |
| Mid-lease failed-gate revocation & cooldown | `theorem4_failed_gate_revokes_lease_and_enforces_cooldown` (`L476`) | `submitLeaseProof` (`L219–226`) | `INV-7`, `INV-10`, **`INV-18`** |
| Cross-chain & cross-vault replay rejection | `theorem5_cross_chain_rejected` (`L508`), `theorem5_cross_vault_rejected` (`L516`) | `submitLeaseProof` (`L165–170`) | `INV-8` |
| Canonical `< BN254_R` adapter zero-aliasing | `theorem5_plonk_adapter_zero_aliasing` (`L532`), `theorem5_ultrahonk_adapter_zero_aliasing` (`L546`) | `PlonkLeaseAdapter.verifyLease` (`L30`), `UltraHonkLeaseAdapter.verifyLease` (`L28`) | `INV-12` (exact 7-signal PLONK & 9-field Honk + mutation-proof `>= BN254_R` checks) |
| 4-hop hybrid game reduction algebra | `theorem6_hybrid_game_hop_bound` (`L577`) | Composition of `CausalLeaseGuard` + `ILeaseVerifier` + beacon | End-to-end cryptographic composition |
| v2.0 ABI calldata length, dirty-bits & recipient pinning | `theorem7a`–`theorem7d` (`L591–656`) | `_enforceReduceOnlyCalldata` (`L270–288`) | `INV-15`, `INV-16`, Live Safe v1.5 forks |
| v2.0 Mode B `checkAfterExecution` semantic monotonicity & anti-nesting | `theorem7e` (`L658`), `theorem7f` (`L692`) | `checkTransaction` (`L308–325`), `checkAfterExecution` (`L331–346`) | `INV-17`, **`INV-20`** (arbitrary reachable `S` on compiled bytecode) |
| Reentrancy defense | Non-reentrant single-step transition semantics in `Model.lean` | `nonReentrant` (`L68–73`) + `view` (`STATICCALL`) `ILeaseVerifier` | `INV-11` |

## 3. Residual Trusted Computing Base (Explicit Scope Boundary)

Even with both unbounded Lean 4 model proofs (`25/25`, `0 sorry`, `0 custom axioms`) and arbitrary-state Halmos Z3 inductive proofs over compiled Solc 0.8.27 bytecode (`20/20`, `bounds: []`, `0 CEX`), the following components remain explicitly inside the residual TCB:
1. **Compiler & Symbolic Engine:** Solc `0.8.27` bytecode generation (mitigated by verifying the *compiled bytecode* directly in Halmos + Foundry + Live Safe v1.5 forks rather than source AST alone) and Halmos/Z3 SMT solver soundness.
2. **Cryptographic Backends:** Underlying Groth16, Universal PLONK (EF PSE Round-80 SRS), and Noir/Barretenberg UltraHonk circuit constraint soundness (tested independently in `benchmarks/zk-lease-verifier-pareto` and `circuits/`).
3. **External Custody Perimeter:** Safe owner quorum integrity (`setGuard(0)`), Safe v1.3/v1.4 Module bypasses (requiring module lockout or Safe v1.5 `IModuleGuard`), and stateful monotonic hardware attestors for live anti-equivocation.
