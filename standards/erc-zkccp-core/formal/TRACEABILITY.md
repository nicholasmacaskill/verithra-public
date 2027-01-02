# ERC-ZKCCP v2.2 — Lean 4 ↔ Solidity ↔ Halmos EVM Bytecode Traceability Matrix

This document bridges the model-to-bytecode correspondence gap explicitly by mapping every formal definition, persistent & transient storage slot, transition check, and unbounded theorem in `formal/ErcZkccp/Model.lean` and `formal/ErcZkccp/Theorems.lean` 1-to-1 to concrete lines in `src/CausalLeaseGuard.sol`, `src/adapters/PlonkLeaseAdapter.sol`, and `src/adapters/UltraHonkLeaseAdapter.sol`, together with the corresponding Z3 SMT compiled-bytecode proof in `test/CausalLeaseGuardSymbolic.t.sol`.

## 1. Storage State & Layout Correspondence (`forge inspect CausalLeaseGuard storage-layout`)

| Lean 4 Field (`Model.lean:106–117`) | Solidity Variable (`CausalLeaseGuard.sol:38–75`) | Solc 0.8.27 Cancun Storage Location | Bytecode Induction Check |
| :--- | :--- | :--- | :--- |
| Non-reentrant transition axiom | `uint256 private _reentrancyLock` (`L45`) | Persistent Slot `0`, offset `0` (`32 B`, `_UNLOCKED = 1`) | `INV-11`, `INV-18..21` (`vm.load(slot 0) == 1`) |
| `GuardState.lastVerifiedSeq` | `uint64 public lastVerifiedSeq` (`L58`) | Persistent Slot `1`, offset `0` (`8 B`) | `INV-18..21` (`vm.store` + getter assert) |
| `GuardState.lastBeaconRound` | `uint64 public lastBeaconRound` (`L59`) | Persistent Slot `1`, offset `8` (`8 B`) | `INV-18..21` |
| `GuardState.lastChainHead` | `bytes32 public lastChainHead` (`L60`) | Persistent Slot `2`, offset `0` (`32 B`) | `INV-18..21` |
| `GuardState.leaseExpiresAt` | `uint64 public leaseExpiresAt` (`L61`) | Persistent Slot `3`, offset `0` (`8 B`) | `INV-18..21` |
| `GuardState.cooldownUntil` | `uint64 public cooldownUntil` (`L62`) | Persistent Slot `3`, offset `8` (`8 B`) | `INV-18..21` |
| `GuardState.totalUnlockedLeases` | `uint64 public totalUnlockedLeases` (`L64`) | Persistent Slot `3`, offset `16` (`8 B`) | `INV-18..21` |
| `GuardState.totalCooldownLocks` | `uint64 public totalCooldownLocks` (`L65`) | Persistent Slot `3`, offset `24` (`8 B`) | `INV-18..21` |
| `Config.callPolicies` (immutable post-ctor) | `mapping(...) public callPolicies` (`L69`) | Persistent Slot `4` (mapping root) | Constructor + `INV-1..21` |
| `Config.reduceOnlyConstraints` (immutable post-ctor) | `mapping(...) internal _reduceOnlyConstraints` (`L72`) | Persistent Slot `5` (mapping root) | Constructor + `INV-15..20` |
| `Config.globalForbidden` (immutable post-ctor) | `mapping(bytes4 => bool) public globalForbiddenSelectors` (`L75`) | Persistent Slot `6` (mapping root) | Constructor + `INV-4`, `INV-19` |
| `GuardState.pendingMonotonicCheck` | `_TRANSIENT_PENDING_SLOT` (`L38`, `tload`/`tstore`) | **EIP-1153 Transient** (`keccak256("erc-zkccp.v2.pendingMonotonicCheck") - 1`) | `INV-17`, `INV-20` (incl. 2nd-call reset proof) |
| `GuardState.preExposure` | `_TRANSIENT_PRE_EXPOSURE_SLOT` (`L40`, `tload`/`tstore`) | **EIP-1153 Transient** (`keccak256("erc-zkccp.v2.preExposureSnapshot") - 1`) | `INV-17`, `INV-20` |

## 2. Theorem-to-Bytecode Bijection Table (`30/30` Lean 4 ↔ `21/21` Halmos Z3)

| Security Property | Lean 4 Unbounded Proof (`Theorems.lean`) | Solidity Implementation (`src/`) | Halmos Z3 Bytecode Proof (`CausalLeaseGuardSymbolic.t.sol`) |
| :--- | :--- | :--- | :--- |
| Retroactive unanchored impossibility | `theorem1_retroactive_unanchored_impossibility` (`L222`) | Design axiom motivating forward lease guard | Architectural impossibility (NIZK completeness) |
| Asynchronous liveness lower bound | `theorem2a_asynchronous_liveness_lower_bound` (`L233`) | `submitLeaseProof` (`L186–256`) | `INV-14`, `INV-18` |
| Unified unbounded storage invariant `I(S)` | `theorem2b_unbounded_state_invariant` (`L278`) | `CausalLeaseGuard.sol` (`L186–430`) | **`INV-18`** (Base case + arbitrary-state `vm.store` Slots `0..3` induction on compiled bytecode) |
| Unbounded `RISK_OPENING` exposure ceiling | `theorem2c_unbounded_risk_opening_strictly_bounded` (`L313`), `theorem2c_tight_upper_bound` (`L360`) | `enforceExecutionPolicy` (`L281–296`), `_checkExecution` (`L324–364`) | `INV-2`, **`INV-19`** (arbitrary reachable `S` on compiled bytecode) |
| Monotonic anti-deletion & hash continuity | `theorem2d_unbounded_monotonic_anti_deletion` (`L443`) | `submitLeaseProof` (`L202–223`) | `INV-5`, `INV-18` |
| Withheld stale & future beacon rejection | `theorem2e_withheld_and_future_beacon_rejection` (`L459`) | `submitLeaseProof` (`L206–234`) | `INV-14`, `INV-18` |
| Mode A unconditional `REDUCE_ONLY` exit liveness | `theorem3a_unbounded_reduce_only_exit_liveness` (`L479`) | `enforceExecutionPolicy` (`L283–285`), `_checkExecution` (`L349–361`) | `INV-1`, **`INV-19`** (Mode A unconditional) |
| `DelegateCall`, gas-refund, payable & global `FORBIDDEN` immunity | `theorem3b_*` (`L512–568`) | `checkTransaction` (`L392–412`), `_checkExecution` (`L324–364`), `classifyCall` (`L264–269`) | `INV-3`, `INV-4`, `INV-13`, **`INV-19`** |
| Short/empty calldata fail-closed | `theorem3c_short_calldata_never_reduce_only` (`L570`) | `_checkExecution` (`L335`), constructor `ZeroSelectorReduceOnly` (`L145`) | `INV-9`, `INV-19` |
| Failed-gate revocation & beacon-anchored monotonic cooldown | `theorem4_failed_gate_revokes_lease_and_enforces_cooldown` (`L587`), `theorem4b_beacon_anchored_cooldown_immune_to_withholding` (`L618`) | `submitLeaseProof` (`L246–254`) | `INV-7`, `INV-10`, **`INV-18`** |
| Cross-chain & cross-vault replay rejection | `theorem5_cross_chain_rejected` (`L631`), `theorem5_cross_vault_rejected` (`L638`) | `submitLeaseProof` (`L190–195`) | `INV-8` |
| Canonical 7-input `< BN254_R` adapter zero-aliasing & `>> 3` packing | `theorem5_plonk_adapter_zero_aliasing` (`L651`), `theorem5_ultrahonk_adapter_zero_aliasing` (`L665`), `theorem5_domain_shift_canonical` (`L682`) | `PlonkLeaseAdapter.verifyLease` (`L30–55`), `UltraHonkLeaseAdapter.verifyLease` (`L31–55`) | `INV-12` (7-signal PLONK & 7-input Honk + raw `policyVkHash >= BN254_R` + `>= BN254_R` alias rejection) |
| Hybrid game-hop telescoping algebra | `theorem6_hybrid_game_hop_bound` (`L697`, arithmetic lemma over external game-hop bounds) | Composition of `CausalLeaseGuard` + `ILeaseVerifier` + beacon | Paper-level cryptographic composition |
| v2.2 multi-word ABI pinning (`receiver` + `owner`, `0x0006`) & anti-smuggling | `theorem7a`–`theorem7d` (`L733–814`) | `_enforceReduceOnlyCalldata` (`L298–322`), constructor (`L137–168`) | `INV-15`, `INV-16`, Live Safe v1.5 forks |
| v2.2 EIP-1153 transient Mode B monotonicity, lock reset & oracle-revert trade-off | `theorem7e` (`L816`), `theorem7f` (`L852`), `theorem7g` (`L869`) | `_checkExecution` (`L340–360`), `_checkAfterExecution` (`L366–388`) | `INV-17`, **`INV-20`** (arbitrary reachable `S` + 2nd-call reset proof) |
| Safe self-call takeover immunity & Safe v1.5 `IModuleGuard` parity | `theorem8a_unbounded_self_call_always_reverts` (`L897`), `theorem8b_module_guard_execution_parity` (`L916`) | `_checkExecution` (`L337–339`), `checkModuleTransaction` (`L418–426`), `checkAfterModuleExecution` (`L430–432`) | **`INV-21`** (arbitrary reachable `S` on compiled bytecode) |
| Reentrancy defense | Non-reentrant single-step transition semantics in `Model.lean` | `nonReentrant` (`L77–82`) + `view` (`STATICCALL`) `ILeaseVerifier` | `INV-11`, `INV-18` (Slot `0 == 1`) |

## 3. Residual Trusted Computing Base (Explicit Scope Boundary)

Even with both unified unbounded Lean 4 model proofs (`30/30`, `0 sorry`, `0 custom axioms`) and arbitrary-state Halmos Z3 inductive proofs over compiled Solc `0.8.27` Cancun bytecode (`21/21`, `bounds: []`, `0 CEX`), the following components remain explicitly inside the residual TCB:
1. **Compiler, Symbolic Engine & Deployment Parameters:** Solc `0.8.27` Cancun bytecode generation, Halmos/Z3 SMT solver soundness, and fixed concrete immutable durations verified in `CausalLeaseGuardSymbolic.t.sol` (while Lean 4 quantifies universally over all `Config.WellFormed`).
2. **Cryptographic Backends:** Underlying Groth16, Universal PLONK (EF PSE Round-80 SRS), and Noir/Barretenberg UltraHonk circuit constraint soundness and threshold randomness beacon authentication (audited independently per circuit backend).
3. **Mode B Oracle & External Custody Perimeter:** Mode B exit liveness depends on `IExposureOracle.currentExposure()` being non-reverting and non-increasing across honest exits (Mode A avoids this dependency entirely). Stateful monotonic hardware attestors remain required for live anti-equivocation under full user-space compromise.
