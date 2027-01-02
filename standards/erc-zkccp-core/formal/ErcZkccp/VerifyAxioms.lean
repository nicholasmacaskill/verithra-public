import ErcZkccp.Theorems

/-!
# Axiom Verification Harness

Prints the exact foundational axiom set of every machine-checked theorem in `ErcZkccp`.
CI asserts that ZERO theorems depend on `sorryAx` or any custom `axiom`.
-/

#print axioms ErcZkccp.theorem1_retroactive_unanchored_impossibility
#print axioms ErcZkccp.theorem2a_asynchronous_liveness_lower_bound
#print axioms ErcZkccp.theorem2b_unbounded_state_invariant
#print axioms ErcZkccp.theorem2c_unbounded_risk_opening_strictly_bounded
#print axioms ErcZkccp.theorem2c_tight_upper_bound
#print axioms ErcZkccp.theorem2d_unbounded_monotonic_anti_deletion
#print axioms ErcZkccp.theorem2e_withheld_and_future_beacon_rejection
#print axioms ErcZkccp.theorem3a_unbounded_reduce_only_exit_liveness
#print axioms ErcZkccp.theorem3b_delegatecall_always_reverts
#print axioms ErcZkccp.theorem3b_safe_gas_refund_always_reverts
#print axioms ErcZkccp.theorem3b_payable_reduce_only_always_reverts
#print axioms ErcZkccp.theorem3b_global_forbidden_overrides_target_policy
#print axioms ErcZkccp.theorem3c_short_calldata_never_reduce_only
#print axioms ErcZkccp.theorem4_failed_gate_revokes_lease_and_enforces_cooldown
#print axioms ErcZkccp.theorem5_cross_chain_rejected
#print axioms ErcZkccp.theorem5_cross_vault_rejected
#print axioms ErcZkccp.theorem5_plonk_adapter_zero_aliasing
#print axioms ErcZkccp.theorem5_ultrahonk_adapter_zero_aliasing
#print axioms ErcZkccp.theorem6_hybrid_game_hop_bound
