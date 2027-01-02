import ErcZkccp.Model

/-!
# ERC-ZKCCP (`CausalLeaseGuard` v2.2) — Machine-Checked Unbounded Formal Proofs

Proves all 29 protocol theorems across **arbitrary unbounded mixed execution traces**
(`submitLeaseProof`, `checkTransaction`, `checkAfterExecution`, `checkModuleTransaction`,
`checkAfterModuleExecution`):

- **Theorem 1:** Impossibility of retroactive unanchored provenance under host write corruption.
- **Theorem 2A–2E:** Asynchronous liveness lower bound, unified unbounded storage invariant across
  ALL guard entrypoints, unbounded `RISK_OPENING` exposure ceiling, monotonic anti-deletion chain,
  and withheld/future beacon rejection.
- **Theorem 3A–3C:** Mode A unconditional target-scoped `REDUCE_ONLY` exit liveness across all
  reachable states, unconditional `DelegateCall` / gas-refund / payable / global `FORBIDDEN`
  immunity, and empty/short calldata fail-closed safety.
- **Theorem 4A–4B:** Mid-lease failed-gate revocation & beacon-anchored monotonic cooldown
  (proving immunity to relayer cooldown stretching).
- **Theorem 5:** Explicit domain separation & 7-input `< BN254_R` adapter injectivity.
- **Lemma 6:** Arithmetic telescoping bound algebra (`Game_0 → Game_4`; external cryptographic
  reduction hops are stated as explicit hypotheses, NOT claimed to be cryptographically derived in Lean).
- **Theorem 7A–7G:** v2.2 multi-word ABI calldata pinning (`receiver` + `owner`), anti-smuggling,
  Mode B EIP-1153 semantic monotonicity + lock reset, and explicit Mode B oracle-revert trade-off.
- **Theorem 8A–8B:** Unconditional Safe self-call takeover blocking (`SelfCallForbidden`) and
  Safe v1.5.0 `IModuleGuard` (`0x58401ed8`) full execution parity across all reachable states.

Zero `sorry`. Zero custom axioms.
-/

namespace ErcZkccp

/-! ## Helper Extraction Lemmas -/

structure AcceptedTransition
    (cfg : Config)
    (verifier : VerifierOracle)
    (nowTs : Nat)
    (st st' : GuardState)
    (proof : ProofPayload)
    (env : LeaseEnvelope) : Prop where
  ts_ok : nowTs ≤ UINT64_MAX - MAX_LEASE_DURATION - MAX_CLOCK_SKEW
  chain_eq : env.chainId = cfg.chainId
  guard_eq : env.guardAddress = cfg.guardAddress
  vk_eq : env.policyVkHash = cfg.expectedPolicyVkHash
  signer_eq : env.signerRoot = cfg.authorizedSignerRoot
  round_gt : st.lastBeaconRound < env.beaconRound
  beacon_not_future : beaconTime cfg env.beaconRound ≤ nowTs + cfg.maxClockSkew
  seq_succ : env.seq = st.lastVerifiedSeq + 1
  prev_eq : env.prevChain = st.lastChainHead
  new_nonzero : env.newChain ≠ 0
  new_diff : env.newChain ≠ env.prevChain
  verifier_ok : verifier proof env = true
  seq_updated : st'.lastVerifiedSeq = env.seq
  round_updated : st'.lastBeaconRound = env.beaconRound
  head_updated : st'.lastChainHead = env.newChain
  gate_branch :
    (env.gatePassed = true ∧
      st.cooldownUntil ≤ nowTs ∧
      nowTs < beaconTime cfg env.beaconRound + cfg.sessionLeaseDuration ∧
      st'.leaseExpiresAt = beaconTime cfg env.beaconRound + cfg.sessionLeaseDuration ∧
      st'.cooldownUntil = st.cooldownUntil)
    ∨
    (env.gatePassed = false ∧
      st'.leaseExpiresAt = 0 ∧
      st'.cooldownUntil = max st.cooldownUntil (beaconTime cfg env.beaconRound + cfg.cooldownDuration))

theorem submitLeaseProof_ok_elim
    {cfg : Config} {verifier : VerifierOracle} {nowTs : Nat}
    {st st' : GuardState} {proof : ProofPayload} {env : LeaseEnvelope}
    (h : submitLeaseProof cfg verifier nowTs st proof env = .ok st') :
    AcceptedTransition cfg verifier nowTs st st' proof env := by
  unfold submitLeaseProof at h
  by_cases h1 : nowTs > UINT64_MAX - MAX_LEASE_DURATION - MAX_CLOCK_SKEW
  · rw [if_pos h1] at h; cases h
  rw [if_neg h1] at h
  by_cases h2 : env.chainId ≠ cfg.chainId
  · rw [if_pos h2] at h; cases h
  rw [if_neg h2] at h
  by_cases h3 : env.guardAddress ≠ cfg.guardAddress
  · rw [if_pos h3] at h; cases h
  rw [if_neg h3] at h
  by_cases h4 : env.policyVkHash ≠ cfg.expectedPolicyVkHash
  · rw [if_pos h4] at h; cases h
  rw [if_neg h4] at h
  by_cases h5 : env.signerRoot ≠ cfg.authorizedSignerRoot
  · rw [if_pos h5] at h; cases h
  rw [if_neg h5] at h
  by_cases h6 : env.beaconRound ≤ st.lastBeaconRound
  · rw [if_pos h6] at h; cases h
  rw [if_neg h6] at h
  by_cases h7 : beaconTime cfg env.beaconRound > nowTs + cfg.maxClockSkew
  · rw [if_pos h7] at h; cases h
  rw [if_neg h7] at h
  by_cases h8 : env.seq ≠ st.lastVerifiedSeq + 1
  · rw [if_pos h8] at h; cases h
  rw [if_neg h8] at h
  by_cases h9 : env.prevChain ≠ st.lastChainHead
  · rw [if_pos h9] at h; cases h
  rw [if_neg h9] at h
  by_cases h10 : env.newChain = 0 ∨ env.newChain = env.prevChain
  · rw [if_pos h10] at h; cases h
  rw [if_neg h10] at h
  by_cases h11 : env.gatePassed = true ∧ nowTs < st.cooldownUntil
  · rw [if_pos h11] at h; cases h
  rw [if_neg h11] at h
  by_cases h12 : env.gatePassed = true ∧ beaconTime cfg env.beaconRound + cfg.sessionLeaseDuration ≤ nowTs
  · rw [if_pos h12] at h; cases h
  rw [if_neg h12] at h
  by_cases h13 : verifier proof env = false
  · rw [if_pos h13] at h; cases h
  rw [if_neg h13] at h
  have hVerTrue : verifier proof env = true := by
    cases hv : verifier proof env with
    | true => rfl
    | false => exact False.elim (h13 hv)
  have hNewNz : env.newChain ≠ 0 := fun hz => h10 (Or.inl hz)
  have hNewDiff : env.newChain ≠ env.prevChain := fun heq => h10 (Or.inr heq)
  by_cases h14 : env.gatePassed = true
  · rw [if_pos h14] at h
    cases h
    have hCool : st.cooldownUntil ≤ nowTs := by
      if hle : st.cooldownUntil ≤ nowTs then exact hle
      else exact False.elim (h11 ⟨h14, by omega⟩)
    have hFresh : nowTs < beaconTime cfg env.beaconRound + cfg.sessionLeaseDuration := by
      if hlt : nowTs < beaconTime cfg env.beaconRound + cfg.sessionLeaseDuration then exact hlt
      else exact False.elim (h12 ⟨h14, by omega⟩)
    exact ⟨by omega, by omega, by omega, by omega, by omega, by omega, by omega,
           by omega, by omega, hNewNz, hNewDiff, hVerTrue, rfl, rfl, rfl,
           Or.inl ⟨h14, hCool, hFresh, rfl, rfl⟩⟩
  · rw [if_neg h14] at h
    cases h
    have hGateFalse : env.gatePassed = false := by
      cases hg : env.gatePassed with
      | true => exact False.elim (h14 hg)
      | false => rfl
    exact ⟨by omega, by omega, by omega, by omega, by omega, by omega, by omega,
           by omega, by omega, hNewNz, hNewDiff, hVerTrue, rfl, rfl, rfl,
           Or.inr ⟨hGateFalse, rfl, rfl⟩⟩

private theorem checkExecution_preserves_lease_fields
    {cfg : Config} {nowTs : Nat} {preExpOpt : Option Nat} {st st' : GuardState} {tx : SafeTxCall}
    (h : checkExecution cfg nowTs preExpOpt st tx = .ok st') :
    st'.lastVerifiedSeq = st.lastVerifiedSeq ∧
    st'.lastBeaconRound = st.lastBeaconRound ∧
    st'.lastChainHead = st.lastChainHead ∧
    st'.leaseExpiresAt = st.leaseExpiresAt ∧
    st'.cooldownUntil = st.cooldownUntil := by
  unfold checkExecution at h
  split at h; · cases h
  split at h; · cases h
  split at h; · cases h
  split at h; · cases h
  dsimp only at h
  cases hCls : classifyCall cfg tx.to (effectiveSelector tx) with
  | reduceOnly =>
      rw [hCls] at h
      dsimp only at h
      split at h; · cases h
      cases hC : enforceReduceOnlyCalldata (cfg.reduceOnlyConstraints tx.to (effectiveSelector tx)) tx with
      | error _ => rw [hC] at h; cases h
      | ok _ =>
          rw [hC] at h
          dsimp only at h
          split at h
          · cases preExpOpt with
            | none => cases h
            | some _ => cases h; exact ⟨rfl, rfl, rfl, rfl, rfl⟩
          · cases h; exact ⟨rfl, rfl, rfl, rfl, rfl⟩
  | riskOpening =>
      rw [hCls] at h
      dsimp only at h
      cases hE : enforceExecutionPolicy cfg nowTs st tx.to (effectiveSelector tx) with
      | error _ => rw [hE] at h; cases h
      | ok _ => rw [hE] at h; cases h; exact ⟨rfl, rfl, rfl, rfl, rfl⟩
  | forbidden =>
      rw [hCls] at h
      dsimp only at h
      cases hE : enforceExecutionPolicy cfg nowTs st tx.to (effectiveSelector tx) with
      | error _ => rw [hE] at h; cases h
      | ok _ => rw [hE] at h; cases h; exact ⟨rfl, rfl, rfl, rfl, rfl⟩

private theorem checkTransaction_preserves_lease_fields
    {cfg : Config} {nowTs : Nat} {preExpOpt : Option Nat} {st st' : GuardState} {tx : SafeTxCall}
    (h : checkTransaction cfg nowTs preExpOpt st tx = .ok st') :
    st'.lastVerifiedSeq = st.lastVerifiedSeq ∧
    st'.lastBeaconRound = st.lastBeaconRound ∧
    st'.lastChainHead = st.lastChainHead ∧
    st'.leaseExpiresAt = st.leaseExpiresAt ∧
    st'.cooldownUntil = st.cooldownUntil := by
  unfold checkTransaction at h
  split at h; · cases h
  split at h; · cases h
  exact checkExecution_preserves_lease_fields h

private theorem checkAfterExecution_preserves_lease_fields
    {cfg : Config} {caller : Nat} {postExpOpt : Option Nat} {st st' : GuardState}
    (h : checkAfterExecution cfg caller postExpOpt st = .ok st') :
    st'.lastVerifiedSeq = st.lastVerifiedSeq ∧
    st'.lastBeaconRound = st.lastBeaconRound ∧
    st'.lastChainHead = st.lastChainHead ∧
    st'.leaseExpiresAt = st.leaseExpiresAt ∧
    st'.cooldownUntil = st.cooldownUntil := by
  unfold checkAfterExecution at h
  split at h; · cases h; exact ⟨rfl, rfl, rfl, rfl, rfl⟩
  split at h; · cases h
  split at h; · cases h; exact ⟨rfl, rfl, rfl, rfl, rfl⟩
  cases postExpOpt with
  | none => cases h
  | some p =>
      dsimp only at h
      split at h; · cases h
      cases h; exact ⟨rfl, rfl, rfl, rfl, rfl⟩

/-! ## Theorem 1 — Impossibility of Retroactive Unanchored Provenance -/

structure CompleteNizk (Statement Witness Proof : Type) where
  relation : Statement → Witness → Bool
  prove : Statement → Witness → Proof
  verify : Statement → Proof → Bool
  completeness : ∀ x w, relation x w = true → verify x (prove x w) = true

theorem theorem1_retroactive_unanchored_impossibility
    {Statement Witness Proof : Type}
    (nizk : CompleteNizk Statement Witness Proof)
    (xFake : Statement)
    (wFake : Witness)
    (hSat : nizk.relation xFake wFake = true) :
    nizk.verify xFake (nizk.prove xFake wFake) = true :=
  nizk.completeness xFake wFake hSat

/-! ## Theorem 2 — Tight Beacon-Anchored Exposure Bound & Unbounded Anti-Deletion -/

theorem theorem2a_asynchronous_liveness_lower_bound
    (t0 deltaLease deltaBeacon deltaFinality leaseExpiry : Nat)
    (hUsableAfterFinality : t0 + deltaBeacon + deltaFinality + deltaLease ≤ leaseExpiry) :
    t0 + (deltaLease + deltaBeacon + deltaFinality) ≤ leaseExpiry := by
  omega

/-- Inductive invariant holding across EVERY reachable state of `CausalLeaseGuard` v2.2
    across arbitrary unbounded interleaved sequences of ALL guard entrypoints. -/
structure StateInv (cfg : Config) (verifier : VerifierOracle) (tr : List LeaseStep) (st : GuardState) : Prop where
  seq_eq_len : st.lastVerifiedSeq = tr.length
  nonzero_head_after_step : tr.length > 0 → st.lastChainHead ≠ 0
  round_pos_after_step : tr.length > 0 → st.lastBeaconRound > 0
  active_lease_is_beacon_anchored :
    st.leaseExpiresAt = 0 ∨
    (st.leaseExpiresAt = beaconTime cfg st.lastBeaconRound + cfg.sessionLeaseDuration ∧
     st.lastBeaconRound > 0 ∧
     st.lastVerifiedSeq > 0 ∧
     st.lastChainHead ≠ 0 ∧
     ∃ proof env,
       verifier proof env = true ∧
       env.chainId = cfg.chainId ∧
       env.guardAddress = cfg.guardAddress ∧
       env.policyVkHash = cfg.expectedPolicyVkHash ∧
       env.signerRoot = cfg.authorizedSignerRoot ∧
       env.beaconRound = st.lastBeaconRound ∧
       env.seq = st.lastVerifiedSeq ∧
       env.newChain = st.lastChainHead ∧
       env.gatePassed = true)

private theorem stateInv_transport
    {cfg : Config} {verifier : VerifierOracle} {tr : List LeaseStep} {st st' : GuardState}
    (ih : StateInv cfg verifier tr st)
    (hEq : st'.lastVerifiedSeq = st.lastVerifiedSeq ∧
           st'.lastBeaconRound = st.lastBeaconRound ∧
           st'.lastChainHead = st.lastChainHead ∧
           st'.leaseExpiresAt = st.leaseExpiresAt ∧
           st'.cooldownUntil = st.cooldownUntil) :
    StateInv cfg verifier tr st' := by
  rcases hEq with ⟨hS, hR, hH, hE, _⟩
  refine ⟨?_, ?_, ?_, ?_⟩
  · rw [hS]; exact ih.seq_eq_len
  · rw [hH]; exact ih.nonzero_head_after_step
  · rw [hR]; exact ih.round_pos_after_step
  · rw [hE, hR, hS, hH]; exact ih.active_lease_is_beacon_anchored

theorem theorem2b_unbounded_state_invariant
    {cfg : Config} {verifier : VerifierOracle} {tr : List LeaseStep} {st : GuardState}
    (hReach : Reachable cfg verifier tr st) :
    StateInv cfg verifier tr st := by
  induction hReach with
  | genesis =>
      refine ⟨rfl, ?_, ?_, Or.inl rfl⟩
      · intro h; cases h
      · intro h; cases h
  | @submitStep tr st st' s _ hStep ih =>
      have hAcc := submitLeaseProof_ok_elim hStep
      have hLen : (tr ++ [s]).length = tr.length + 1 := by simp
      refine ⟨?_, ?_, ?_, ?_⟩
      · rw [hAcc.seq_updated, hAcc.seq_succ, ih.seq_eq_len, hLen]
      · intro _; rw [hAcc.head_updated]; exact hAcc.new_nonzero
      · intro _; rw [hAcc.round_updated]; have := hAcc.round_gt; omega
      · cases hAcc.gate_branch with
        | inl hPass =>
            rcases hPass with ⟨hGate, _, _, hExp, _⟩
            refine Or.inr ⟨?_, ?_, ?_, ?_, s.proof, s.env, hAcc.verifier_ok,
              hAcc.chain_eq, hAcc.guard_eq, hAcc.vk_eq, hAcc.signer_eq,
              hAcc.round_updated.symm, hAcc.seq_updated.symm, hAcc.head_updated.symm, hGate⟩
            · rw [hExp, hAcc.round_updated]
            · rw [hAcc.round_updated]; have := hAcc.round_gt; omega
            · rw [hAcc.seq_updated, hAcc.seq_succ]; omega
            · rw [hAcc.head_updated]; exact hAcc.new_nonzero
        | inr hFail =>
            exact Or.inl hFail.2.1
  | @checkTxStep _ _ _ _ _ _ _ hStep ih =>
      exact stateInv_transport ih (checkTransaction_preserves_lease_fields hStep)
  | @checkModStep _ _ _ _ _ _ _ hStep ih =>
      exact stateInv_transport ih (checkExecution_preserves_lease_fields hStep)
  | @afterExecStep _ _ _ _ _ _ hStep ih =>
      exact stateInv_transport ih (checkAfterExecution_preserves_lease_fields hStep)

theorem theorem2c_unbounded_risk_opening_strictly_bounded
    {cfg : Config} {verifier : VerifierOracle} {tr : List LeaseStep} {st st' : GuardState}
    {nowTs : Nat} {preExpOpt : Option Nat} {tx : SafeTxCall}
    (hReach : Reachable cfg verifier tr st)
    (hRisk : classifyCall cfg tx.to (effectiveSelector tx) = .riskOpening)
    (hAllowed : checkTransaction cfg nowTs preExpOpt st tx = .ok st') :
    nowTs < beaconTime cfg st.lastBeaconRound + cfg.sessionLeaseDuration ∧
    st.cooldownUntil ≤ nowTs ∧
    st.lastVerifiedSeq > 0 ∧
    st.lastBeaconRound > 0 ∧
    ∃ proof env,
      verifier proof env = true ∧
      env.chainId = cfg.chainId ∧
      env.guardAddress = cfg.guardAddress ∧
      env.policyVkHash = cfg.expectedPolicyVkHash ∧
      env.signerRoot = cfg.authorizedSignerRoot ∧
      env.beaconRound = st.lastBeaconRound ∧
      env.seq = st.lastVerifiedSeq ∧
      env.gatePassed = true := by
  have hInv := theorem2b_unbounded_state_invariant hReach
  unfold checkTransaction at hAllowed
  split at hAllowed; · cases hAllowed
  split at hAllowed; · cases hAllowed
  unfold checkExecution at hAllowed
  split at hAllowed; · cases hAllowed
  split at hAllowed; · cases hAllowed
  split at hAllowed; · cases hAllowed
  split at hAllowed; · cases hAllowed
  simp only [hRisk] at hAllowed
  cases hE : enforceExecutionPolicy cfg nowTs st tx.to (effectiveSelector tx) with
  | error _ => rw [hE] at hAllowed; cases hAllowed
  | ok _ =>
      unfold enforceExecutionPolicy at hE
      simp only [hRisk] at hE
      split at hE; · cases hE
      split at hE; · cases hE
      rename_i hNotCool hNotExp
      have hCool : st.cooldownUntil ≤ nowTs := by omega
      have hLtExp : nowTs < st.leaseExpiresAt := by omega
      cases hInv.active_lease_is_beacon_anchored with
      | inl hZero => omega
      | inr hAct =>
          rcases hAct with ⟨hExpEq, hRoundPos, hSeqPos, _, proof, env,
            hVer, hChain, hGuard, hVk, hSigner, hRound, hSeq, _, hGate⟩
          refine ⟨?_, hCool, hSeqPos, hRoundPos, proof, env, hVer, hChain, hGuard, hVk, hSigner, hRound, hSeq, hGate⟩
          omega

theorem theorem2c_tight_upper_bound
    {cfg : Config} {verifier : VerifierOracle} {tr : List LeaseStep} {st st' : GuardState}
    {nowTs deltaLease deltaBeacon deltaFinality : Nat} {preExpOpt : Option Nat} {tx : SafeTxCall}
    (hReach : Reachable cfg verifier tr st)
    (hDur : cfg.sessionLeaseDuration = deltaLease + deltaBeacon + deltaFinality)
    (hRisk : classifyCall cfg tx.to (effectiveSelector tx) = .riskOpening)
    (hAllowed : checkTransaction cfg nowTs preExpOpt st tx = .ok st') :
    nowTs < beaconTime cfg st.lastBeaconRound + (deltaLease + deltaBeacon + deltaFinality) := by
  have h := (theorem2c_unbounded_risk_opening_strictly_bounded hReach hRisk hAllowed).1
  omega

def TraceWellChained : List LeaseStep → Nat → Nat → Nat → Prop
  | [], _, _, _ => True
  | s :: rest, prevSeq, prevRound, prevHead =>
      s.env.seq = prevSeq + 1 ∧
      prevRound < s.env.beaconRound ∧
      s.env.prevChain = prevHead ∧
      s.env.newChain ≠ 0 ∧
      s.env.newChain ≠ s.env.prevChain ∧
      TraceWellChained rest s.env.seq s.env.beaconRound s.env.newChain

private theorem traceWellChained_append
    {tr : List LeaseStep} {s : LeaseStep} {pSeq pRound pHead eSeq eRound eHead : Nat}
    (hTr : TraceWellChained tr pSeq pRound pHead)
    (hEnd : match tr.getLast? with
            | none => eSeq = pSeq ∧ eRound = pRound ∧ eHead = pHead
            | some last => eSeq = last.env.seq ∧ eRound = last.env.beaconRound ∧ eHead = last.env.newChain)
    (hStep : s.env.seq = eSeq + 1 ∧ eRound < s.env.beaconRound ∧
             s.env.prevChain = eHead ∧ s.env.newChain ≠ 0 ∧ s.env.newChain ≠ s.env.prevChain) :
    TraceWellChained (tr ++ [s]) pSeq pRound pHead := by
  induction tr generalizing pSeq pRound pHead with
  | nil =>
      simp only [List.getLast?_nil] at hEnd
      rcases hEnd with ⟨rfl, rfl, rfl⟩
      exact ⟨hStep.1, hStep.2.1, hStep.2.2.1, hStep.2.2.2.1, hStep.2.2.2.2, trivial⟩
  | cons x xs ih =>
      rcases hTr with ⟨hxSeq, hxRound, hxPrev, hxNz, hxDiff, hRest⟩
      refine ⟨hxSeq, hxRound, hxPrev, hxNz, hxDiff, ?_⟩
      apply ih hRest
      cases xs with
      | nil => simp only [List.getLast?_singleton] at hEnd; exact hEnd
      | cons y ys => simp only [List.getLast?_cons_cons] at hEnd; exact hEnd

private theorem getLast?_append_singleton {α : Type} (xs : List α) (a : α) :
    (xs ++ [a]).getLast? = some a := by
  induction xs with
  | nil => rfl
  | cons x xs ih =>
      cases xs with
      | nil => rfl
      | cons y ys => simpa using ih

private theorem reachable_last_matches
    {cfg : Config} {verifier : VerifierOracle} {tr : List LeaseStep} {st : GuardState}
    (hReach : Reachable cfg verifier tr st) :
    match tr.getLast? with
    | none => st.lastVerifiedSeq = 0 ∧ st.lastBeaconRound = 0 ∧ st.lastChainHead = 0
    | some last =>
        st.lastVerifiedSeq = last.env.seq ∧
        st.lastBeaconRound = last.env.beaconRound ∧
        st.lastChainHead = last.env.newChain := by
  induction hReach with
  | genesis => exact ⟨rfl, rfl, rfl⟩
  | @submitStep _ _ _ _ _ hStep _ =>
      have hAcc := submitLeaseProof_ok_elim hStep
      rw [getLast?_append_singleton]
      exact ⟨hAcc.seq_updated, hAcc.round_updated, hAcc.head_updated⟩
  | @checkTxStep tr' _ _ _ _ _ _ hStep ih =>
      rcases checkTransaction_preserves_lease_fields hStep with ⟨hS, hR, hH, _, _⟩
      cases hL : tr'.getLast? with
      | none => rw [hL] at ih; rw [hS, hR, hH]; exact ih
      | some last => rw [hL] at ih; rw [hS, hR, hH]; exact ih
  | @checkModStep tr' _ _ _ _ _ _ hStep ih =>
      rcases checkExecution_preserves_lease_fields hStep with ⟨hS, hR, hH, _, _⟩
      cases hL : tr'.getLast? with
      | none => rw [hL] at ih; rw [hS, hR, hH]; exact ih
      | some last => rw [hL] at ih; rw [hS, hR, hH]; exact ih
  | @afterExecStep tr' _ _ _ _ _ hStep ih =>
      rcases checkAfterExecution_preserves_lease_fields hStep with ⟨hS, hR, hH, _, _⟩
      cases hL : tr'.getLast? with
      | none => rw [hL] at ih; rw [hS, hR, hH]; exact ih
      | some last => rw [hL] at ih; rw [hS, hR, hH]; exact ih

theorem theorem2d_unbounded_monotonic_anti_deletion
    {cfg : Config} {verifier : VerifierOracle} {tr : List LeaseStep} {st : GuardState}
    (hReach : Reachable cfg verifier tr st) :
    TraceWellChained tr 0 0 0 ∧ st.lastVerifiedSeq = tr.length := by
  refine ⟨?_, (theorem2b_unbounded_state_invariant hReach).seq_eq_len⟩
  induction hReach with
  | genesis => trivial
  | @submitStep tr st st' s hPrev hStep ih =>
      have hAcc := submitLeaseProof_ok_elim hStep
      have hLast := reachable_last_matches hPrev
      exact traceWellChained_append ih hLast
        ⟨hAcc.seq_succ, hAcc.round_gt, hAcc.prev_eq, hAcc.new_nonzero, hAcc.new_diff⟩
  | checkTxStep _ _ ih => exact ih
  | checkModStep _ _ ih => exact ih
  | afterExecStep _ _ ih => exact ih

theorem theorem2e_withheld_and_future_beacon_rejection
    {cfg : Config} {verifier : VerifierOracle} {nowTs : Nat}
    {st st' : GuardState} {proof : ProofPayload} {env : LeaseEnvelope}
    (hOk : submitLeaseProof cfg verifier nowTs st proof env = .ok st') :
    beaconTime cfg env.beaconRound ≤ nowTs + cfg.maxClockSkew ∧
    (env.gatePassed = true → nowTs < beaconTime cfg env.beaconRound + cfg.sessionLeaseDuration) := by
  have hAcc := submitLeaseProof_ok_elim hOk
  refine ⟨hAcc.beacon_not_future, ?_⟩
  intro hGate
  cases hAcc.gate_branch with
  | inl hPass => exact hPass.2.2.1
  | inr hFail => rw [hGate] at hFail; cases hFail.1

/-! ## Theorem 3 — Mode A Unconditional `REDUCE_ONLY` Exit Liveness & Safe Drain Immunity -/

/-- Theorem 3A (Mode A Unconditional `REDUCE_ONLY` Exit Liveness):
    Explicitly scoped to Mode A (`cfg.hasExposureOracle = false`). Across ALL unbounded reachable
    states, any non-self, caller-authorized, non-delegate, zero-value, zero-gas-refund `REDUCE_ONLY`
    call satisfying its `ReduceOnlyConstraint` unconditionally succeeds regardless of expiry,
    cooldown, or verifier outage. (Mode B's oracle-liveness trade-off is proved in Theorem 7G.) -/
theorem theorem3a_unbounded_reduce_only_exit_liveness
    {cfg : Config} {verifier : VerifierOracle} {tr : List LeaseStep} {st : GuardState}
    {nowTs : Nat} {preExpOpt : Option Nat} {tx : SafeTxCall}
    (hWf : cfg.WellFormed)
    (_hReach : Reachable cfg verifier tr st)
    (hModeA : cfg.hasExposureOracle = false)
    (hCallerOk : cfg.guardedAccount = 0 ∨ tx.caller = cfg.guardedAccount)
    (hNotSelf : tx.to ≠ tx.caller ∧ (cfg.guardedAccount = 0 ∨ tx.to ≠ cfg.guardedAccount))
    (hOp : tx.operation = 0)
    (hVal : tx.value = 0)
    (hGas : tx.gasPrice = 0 ∧ tx.gasToken = 0 ∧ tx.refundReceiver = 0)
    (hData : tx.dataLen ≥ 4)
    (hReduce : cfg.callPolicies tx.to tx.rawSelector = .reduceOnly)
    (hCalldataOk : enforceReduceOnlyCalldata (cfg.reduceOnlyConstraints tx.to tx.rawSelector) tx = .ok ()) :
    checkTransaction cfg nowTs preExpOpt st tx = .ok st := by
  have hNotForb : cfg.globalForbidden tx.rawSelector = false :=
    hWf.reduce_only_not_globally_forbidden tx.to tx.rawSelector hReduce
  have hNotBadCaller : ¬ (cfg.guardedAccount ≠ 0 ∧ tx.caller ≠ cfg.guardedAccount) := by
    intro h; cases hCallerOk with | inl hz => exact h.1 hz | inr heq => exact h.2 heq
  have hNotSelfCond : ¬ (tx.to = tx.caller ∨ (cfg.guardedAccount ≠ 0 ∧ tx.to = cfg.guardedAccount)) := by
    intro h
    cases h with
    | inl h1 => exact hNotSelf.1 h1
    | inr h2 =>
        cases hNotSelf.2 with
        | inl hz => exact h2.1 hz
        | inr hne => exact hne h2.2
  unfold checkTransaction checkExecution effectiveSelector classifyCall
  simp only [hOp, ne_eq, not_true_eq_false, ↓reduceIte, hGas.1, hGas.2.1, hGas.2.2, or_self,
             hNotBadCaller, hNotSelfCond, hModeA, false_and, hData, hNotForb, hReduce, hVal]
  rw [hCalldataOk]
  simp

theorem theorem3b_delegatecall_always_reverts
    {cfg : Config} {nowTs : Nat} {preExpOpt : Option Nat} {st : GuardState} {tx : SafeTxCall}
    (hOp : tx.operation ≠ 0) :
    checkTransaction cfg nowTs preExpOpt st tx = .error .delegateCallForbidden := by
  unfold checkTransaction; simp [hOp]

theorem theorem3b_safe_gas_refund_always_reverts
    {cfg : Config} {nowTs : Nat} {preExpOpt : Option Nat} {st : GuardState} {tx : SafeTxCall}
    (hOp : tx.operation = 0)
    (hRefund : tx.gasPrice ≠ 0 ∨ tx.gasToken ≠ 0 ∨ tx.refundReceiver ≠ 0) :
    checkTransaction cfg nowTs preExpOpt st tx = .error .gasRefundForbidden := by
  unfold checkTransaction; simp [hOp, hRefund]

theorem theorem3b_payable_reduce_only_always_reverts
    {cfg : Config} {nowTs : Nat} {preExpOpt : Option Nat} {st : GuardState} {tx : SafeTxCall}
    (hOp : tx.operation = 0)
    (hGas : tx.gasPrice = 0 ∧ tx.gasToken = 0 ∧ tx.refundReceiver = 0)
    (hCallerOk : cfg.guardedAccount = 0 ∨ tx.caller = cfg.guardedAccount)
    (hNotSelf : tx.to ≠ tx.caller ∧ (cfg.guardedAccount = 0 ∨ tx.to ≠ cfg.guardedAccount))
    (hNotPending : cfg.hasExposureOracle = false ∨ st.pendingMonotonicCheck = false)
    (hCls : classifyCall cfg tx.to (effectiveSelector tx) = .reduceOnly)
    (hVal : tx.value ≠ 0) :
    checkTransaction cfg nowTs preExpOpt st tx = .error .nonZeroValueOnReduceOnly := by
  have hNotBadCaller : ¬ (cfg.guardedAccount ≠ 0 ∧ tx.caller ≠ cfg.guardedAccount) := by
    intro h; cases hCallerOk with | inl hz => exact h.1 hz | inr heq => exact h.2 heq
  have hNotSelfCond : ¬ (tx.to = tx.caller ∨ (cfg.guardedAccount ≠ 0 ∧ tx.to = cfg.guardedAccount)) := by
    intro h
    cases h with
    | inl h1 => exact hNotSelf.1 h1
    | inr h2 => cases hNotSelf.2 with | inl hz => exact h2.1 hz | inr hne => exact hne h2.2
  have hNotNest : ¬ (cfg.hasExposureOracle = true ∧ st.pendingMonotonicCheck = true) := by
    intro h; cases hNotPending with | inl hf => rw [hf] at h; cases h.1 | inr hp => rw [hp] at h; cases h.2
  unfold checkTransaction checkExecution
  simp [hOp, hGas.1, hGas.2.1, hGas.2.2, hNotBadCaller, hNotSelfCond, hNotNest, hCls, hVal]

theorem theorem3b_global_forbidden_overrides_target_policy
    {cfg : Config} {nowTs : Nat} {preExpOpt : Option Nat} {st : GuardState} {tx : SafeTxCall}
    (hOp : tx.operation = 0)
    (hGas : tx.gasPrice = 0 ∧ tx.gasToken = 0 ∧ tx.refundReceiver = 0)
    (hCallerOk : cfg.guardedAccount = 0 ∨ tx.caller = cfg.guardedAccount)
    (hNotSelf : tx.to ≠ tx.caller ∧ (cfg.guardedAccount = 0 ∨ tx.to ≠ cfg.guardedAccount))
    (hNotPending : cfg.hasExposureOracle = false ∨ st.pendingMonotonicCheck = false)
    (hForb : cfg.globalForbidden (effectiveSelector tx) = true) :
    checkTransaction cfg nowTs preExpOpt st tx = .error .forbiddenExecution := by
  have hCls : classifyCall cfg tx.to (effectiveSelector tx) = .forbidden := by
    unfold classifyCall; simp [hForb]
  have hNotBadCaller : ¬ (cfg.guardedAccount ≠ 0 ∧ tx.caller ≠ cfg.guardedAccount) := by
    intro h; cases hCallerOk with | inl hz => exact h.1 hz | inr heq => exact h.2 heq
  have hNotSelfCond : ¬ (tx.to = tx.caller ∨ (cfg.guardedAccount ≠ 0 ∧ tx.to = cfg.guardedAccount)) := by
    intro h
    cases h with
    | inl h1 => exact hNotSelf.1 h1
    | inr h2 => cases hNotSelf.2 with | inl hz => exact h2.1 hz | inr hne => exact hne h2.2
  have hNotNest : ¬ (cfg.hasExposureOracle = true ∧ st.pendingMonotonicCheck = true) := by
    intro h; cases hNotPending with | inl hf => rw [hf] at h; cases h.1 | inr hp => rw [hp] at h; cases h.2
  unfold checkTransaction checkExecution enforceExecutionPolicy
  simp [hOp, hGas.1, hGas.2.1, hGas.2.2, hNotBadCaller, hNotSelfCond, hNotNest, hCls]

theorem theorem3c_short_calldata_never_reduce_only
    {cfg : Config} {tx : SafeTxCall}
    (hWf : cfg.WellFormed)
    (hShort : tx.dataLen < 4) :
    classifyCall cfg tx.to (effectiveSelector tx) ≠ .reduceOnly := by
  have hEff : effectiveSelector tx = 0 := by
    unfold effectiveSelector
    have hNot : ¬ (tx.dataLen ≥ 4) := by omega
    simp [hNot]
  rw [hEff]
  unfold classifyCall
  split
  · intro h; cases h
  · intro hEq; exact (hWf.reduce_only_nonzero_sel tx.to 0 hEq) rfl

/-! ## Theorem 4 — Mid-Lease Failed-Gate Revocation & Beacon-Anchored Monotonic Cooldown -/

theorem theorem4_failed_gate_revokes_lease_and_enforces_cooldown
    {cfg : Config} {verifier : VerifierOracle} {nowTs tQuery : Nat}
    {st st' : GuardState} {proof : ProofPayload} {env : LeaseEnvelope}
    (hFailGate : env.gatePassed = false)
    (hStep : submitLeaseProof cfg verifier nowTs st proof env = .ok st') :
    st'.leaseExpiresAt = 0 ∧
    st'.cooldownUntil = max st.cooldownUntil (beaconTime cfg env.beaconRound + cfg.cooldownDuration) ∧
    st.cooldownUntil ≤ st'.cooldownUntil ∧
    isRiskEntryUnlocked tQuery st' = false ∧
    (∀ proof2 env2,
      env2.gatePassed = true →
      tQuery < st'.cooldownUntil →
      ∀ st2, submitLeaseProof cfg verifier tQuery st' proof2 env2 ≠ .ok st2) := by
  have hAcc := submitLeaseProof_ok_elim hStep
  have hBranch : st'.leaseExpiresAt = 0 ∧
      st'.cooldownUntil = max st.cooldownUntil (beaconTime cfg env.beaconRound + cfg.cooldownDuration) := by
    cases hAcc.gate_branch with
    | inl hPass => rw [hFailGate] at hPass; cases hPass.1
    | inr hF => exact hF.2
  refine ⟨hBranch.1, hBranch.2, ?_, ?_, ?_⟩
  · rw [hBranch.2]; exact Nat.le_max_left _ _
  · unfold isRiskEntryUnlocked; rw [hBranch.1]; simp
  · intro proof2 env2 hGate2 hInCool st2 hOk2
    have hAcc2 := submitLeaseProof_ok_elim hOk2
    cases hAcc2.gate_branch with
    | inl hPass2 => omega
    | inr hFail2 => rw [hGate2] at hFail2; cases hFail2.1

/-- Theorem 4B (Immunity to Relayer Cooldown Stretching):
    Withholding a failed proof to an arbitrarily late `nowTs` NEVER stretches `cooldownUntil`
    beyond `max(st.cooldownUntil, beaconTime(round) + cooldownDuration)`. -/
theorem theorem4b_beacon_anchored_cooldown_immune_to_withholding
    {cfg : Config} {verifier : VerifierOracle} {nowTs1 nowTs2 : Nat}
    {st st1 st2 : GuardState} {proof : ProofPayload} {env : LeaseEnvelope}
    (hFailGate : env.gatePassed = false)
    (hStep1 : submitLeaseProof cfg verifier nowTs1 st proof env = .ok st1)
    (hStep2 : submitLeaseProof cfg verifier nowTs2 st proof env = .ok st2) :
    st1.cooldownUntil = st2.cooldownUntil := by
  have h1 := (theorem4_failed_gate_revokes_lease_and_enforces_cooldown (tQuery := 0) hFailGate hStep1).2.1
  have h2 := (theorem4_failed_gate_revokes_lease_and_enforces_cooldown (tQuery := 0) hFailGate hStep2).2.1
  rw [h1, h2]

/-! ## Theorem 5 — Explicit Domain Separation & 7-Input `< BN254_R` Adapter Injectivity -/

theorem theorem5_cross_chain_rejected
    {cfg : Config} {verifier : VerifierOracle} {nowTs : Nat}
    {st st' : GuardState} {proof : ProofPayload} {env : LeaseEnvelope}
    (hWrongChain : env.chainId ≠ cfg.chainId) :
    submitLeaseProof cfg verifier nowTs st proof env ≠ .ok st' := by
  intro hOk; exact hWrongChain (submitLeaseProof_ok_elim hOk).chain_eq

theorem theorem5_cross_vault_rejected
    {cfg : Config} {verifier : VerifierOracle} {nowTs : Nat}
    {st st' : GuardState} {proof : ProofPayload} {env : LeaseEnvelope}
    (hWrongGuard : env.guardAddress ≠ cfg.guardAddress) :
    submitLeaseProof cfg verifier nowTs st proof env ≠ .ok st' := by
  intro hOk; exact hWrongGuard (submitLeaseProof_ok_elim hOk).guard_eq

theorem canonical_mod_injective {x y : Nat}
    (hx : x < BN254_R) (hy : y < BN254_R)
    (hMod : x % BN254_R = y % BN254_R) : x = y := by
  rw [Nat.mod_eq_of_lt hx, Nat.mod_eq_of_lt hy] at hMod
  exact hMod

theorem theorem5_plonk_adapter_zero_aliasing
    {p1 p2 : ProofPayload} {e1 e2 : LeaseEnvelope}
    (h1 : plonkAdapterCanonicalGate p1 e1 = true)
    (h2 : plonkAdapterCanonicalGate p2 e2 = true)
    (hS : e1.signerRoot % BN254_R = e2.signerRoot % BN254_R)
    (hP : e1.prevChain % BN254_R = e2.prevChain % BN254_R)
    (hN : e1.newChain % BN254_R = e2.newChain % BN254_R) :
    e1.signerRoot = e2.signerRoot ∧ e1.prevChain = e2.prevChain ∧ e1.newChain = e2.newChain := by
  unfold plonkAdapterCanonicalGate at h1 h2
  simp only [decide_eq_true_eq] at h1 h2
  exact ⟨canonical_mod_injective h1.2.1 h2.2.1 hS,
         canonical_mod_injective h1.2.2.1 h2.2.2.1 hP,
         canonical_mod_injective h1.2.2.2 h2.2.2.2 hN⟩

theorem theorem5_ultrahonk_adapter_zero_aliasing
    {p1 p2 : ProofPayload} {e1 e2 : LeaseEnvelope}
    (h1 : ultraHonkAdapterCanonicalGate p1 e1 = true)
    (h2 : ultraHonkAdapterCanonicalGate p2 e2 = true)
    (hS : e1.signerRoot % BN254_R = e2.signerRoot % BN254_R)
    (hP : e1.prevChain % BN254_R = e2.prevChain % BN254_R)
    (hN : e1.newChain % BN254_R = e2.newChain % BN254_R) :
    e1.signerRoot = e2.signerRoot ∧ e1.prevChain = e2.prevChain ∧ e1.newChain = e2.newChain := by
  unfold ultraHonkAdapterCanonicalGate at h1 h2
  simp only [decide_eq_true_eq] at h1 h2
  exact ⟨canonical_mod_injective h1.2.1 h2.2.1 hS,
         canonical_mod_injective h1.2.2.1 h2.2.2.1 hP,
         canonical_mod_injective h1.2.2.2 h2.2.2.2 hN⟩

/-- Every 256-bit Keccak `DOMAIN_TAG` digest shifted right by 3 bits (`>> 3`) is strictly
    canonical (`< BN254_R`), eliminating the 81.1% raw `policyVkHash >= BN254_R` rejection class
    across the 7-input packed tuple `packAdapterSignals7`. -/
theorem theorem5_domain_shift_canonical
    (rawDigest256 : Nat) (hBound : rawDigest256 < 2 ^ 256) (env : LeaseEnvelope) :
    packAdapterDomain rawDigest256 < BN254_R ∧ (packAdapterSignals7 rawDigest256 env).length = 7 := by
  unfold packAdapterDomain packAdapterSignals7 BN254_R
  constructor
  · omega
  · rfl

/-! ## Lemma 6 — Arithmetic Telescoping Bound for Hybrid Game-Hop Composition -/

/-- Pure arithmetic telescoping inequality composing external cryptographic game-hop advantage
    bounds (`g0 ≤ g1 + adv1`, ..., `g4 = 0`). The individual cryptographic hop reductions
    (SE-NIZK `Q`-query extraction, key-commitment binding, 253-bit domain collision resistance,
    stateful hardware EUF-CMA, hash-chain collision resistance, and threshold beacon unpredictability)
    are paper-level assumptions instantiated as hypotheses here, not cryptographically derived in Lean. -/
theorem theorem6_hybrid_game_hop_bound
    (g0 g1 g2 g3 g4 advSnark advBind advDom advSig advCr advBcn : Nat)
    (hHop01 : g0 ≤ g1 + advSnark + advBind + advDom)
    (hHop12 : g1 ≤ g2 + advSig)
    (hHop23 : g2 ≤ g3 + advCr)
    (hHop34 : g3 ≤ g4 + advBcn)
    (hGame4Zero : g4 = 0) :
    g0 ≤ advSnark + advBind + advDom + advSig + advCr + advBcn := by
  omega

/-! ## Theorem 7 (v2.2) — Multi-Word ERC-4626 Calldata Pinning & EIP-1153 Transient Mode B -/

/-- Exact evaluation of `checkPinnedWords` for ERC-4626 bitmask `0x0006` (word 1 = `receiver`, word 2 = `owner`). -/
private theorem checkPinnedWords_erc4626_eval (wordAt : Nat → Nat) (pinned : Nat) :
    checkPinnedWords 6 0 wordAt pinned =
      (if wordAt 1 / (2 ^ 160) ≠ 0 then .error .dirtyAddressBits
       else if wordAt 1 % (2 ^ 160) ≠ pinned then .error .unauthorizedRecipient
       else if wordAt 2 / (2 ^ 160) ≠ 0 then .error .dirtyAddressBits
       else if wordAt 2 % (2 ^ 160) ≠ pinned then .error .unauthorizedRecipient
       else .ok ()) := by
  unfold checkPinnedWords
  simp only [show (5 + 1) % 2 ≠ 1 by decide, ↓reduceIte, show (5 + 1) / 2 = 3 by decide, Nat.zero_add]
  unfold checkPinnedWords
  simp only [show (2 + 1) % 2 = 1 by decide, ↓reduceIte, show (2 + 1) / 2 = 1 by decide, show 1 + 1 = 2 by decide]
  split
  · rfl
  · split
    · rfl
    · unfold checkPinnedWords
      simp only [show (0 + 1) % 2 = 1 by decide, ↓reduceIte, show (0 + 1) / 2 = 0 by decide]
      split
      · rfl
      · split
        · rfl
        · unfold checkPinnedWords; rfl

theorem theorem7a_calldata_length_smuggling_always_reverts
    {cfg : Config} {nowTs : Nat} {preExpOpt : Option Nat} {st : GuardState} {tx : SafeTxCall}
    (hOp : tx.operation = 0)
    (hGas : tx.gasPrice = 0 ∧ tx.gasToken = 0 ∧ tx.refundReceiver = 0)
    (hCallerOk : cfg.guardedAccount = 0 ∨ tx.caller = cfg.guardedAccount)
    (hNotSelf : tx.to ≠ tx.caller ∧ (cfg.guardedAccount = 0 ∨ tx.to ≠ cfg.guardedAccount))
    (hNotPending : cfg.hasExposureOracle = false ∨ st.pendingMonotonicCheck = false)
    (hVal : tx.value = 0)
    (hCls : classifyCall cfg tx.to (effectiveSelector tx) = .reduceOnly)
    (hLenPos : (cfg.reduceOnlyConstraints tx.to (effectiveSelector tx)).exactCalldataLength ≠ 0)
    (hLenMis : tx.dataLen ≠ (cfg.reduceOnlyConstraints tx.to (effectiveSelector tx)).exactCalldataLength) :
    checkTransaction cfg nowTs preExpOpt st tx = .error .calldataLengthMismatch := by
  have hNotBadCaller : ¬ (cfg.guardedAccount ≠ 0 ∧ tx.caller ≠ cfg.guardedAccount) := by
    intro h; cases hCallerOk with | inl hz => exact h.1 hz | inr heq => exact h.2 heq
  have hNotSelfCond : ¬ (tx.to = tx.caller ∨ (cfg.guardedAccount ≠ 0 ∧ tx.to = cfg.guardedAccount)) := by
    intro h; cases h with | inl h1 => exact hNotSelf.1 h1 | inr h2 => cases hNotSelf.2 with | inl hz => exact h2.1 hz | inr hne => exact hne h2.2
  have hNotNest : ¬ (cfg.hasExposureOracle = true ∧ st.pendingMonotonicCheck = true) := by
    intro h; cases hNotPending with | inl hf => rw [hf] at h; cases h.1 | inr hp => rw [hp] at h; cases h.2
  unfold checkTransaction checkExecution enforceReduceOnlyCalldata
  simp [hOp, hGas.1, hGas.2.1, hGas.2.2, hNotBadCaller, hNotSelfCond, hNotNest, hCls, hVal, hLenPos, hLenMis]

theorem theorem7b_dirty_address_bits_always_reverts
    {c : ReduceOnlyConstraint} {tx : SafeTxCall}
    (hLenOk : c.exactCalldataLength = 0 ∨ tx.dataLen = c.exactCalldataLength)
    (hMask : c.pinnedWordMask = 6)
    (hDirty : tx.wordAt 1 / (2 ^ 160) ≠ 0 ∨
              (tx.wordAt 1 / (2 ^ 160) = 0 ∧ tx.wordAt 1 % (2 ^ 160) = c.pinnedAddress ∧ tx.wordAt 2 / (2 ^ 160) ≠ 0)) :
    enforceReduceOnlyCalldata c tx = .error .dirtyAddressBits := by
  unfold enforceReduceOnlyCalldata
  have hNotLen : ¬ (c.exactCalldataLength ≠ 0 ∧ tx.dataLen ≠ c.exactCalldataLength) := by
    intro h; cases hLenOk with | inl hz => exact h.1 hz | inr heq => exact h.2 heq
  rw [if_neg hNotLen, hMask, checkPinnedWords_erc4626_eval]
  cases hDirty with
  | inl h1 => simp [h1]
  | inr h2 => rcases h2 with ⟨h1c, h1a, h2d⟩; simp [h1c, h1a, h2d]

theorem theorem7c_unauthorized_recipient_or_owner_always_reverts
    {c : ReduceOnlyConstraint} {tx : SafeTxCall}
    (hLenOk : c.exactCalldataLength = 0 ∨ tx.dataLen = c.exactCalldataLength)
    (hMask : c.pinnedWordMask = 6)
    (hClean1 : tx.wordAt 1 / (2 ^ 160) = 0)
    (hClean2 : tx.wordAt 2 / (2 ^ 160) = 0)
    (hBad : tx.wordAt 1 % (2 ^ 160) ≠ c.pinnedAddress ∨ tx.wordAt 2 % (2 ^ 160) ≠ c.pinnedAddress) :
    enforceReduceOnlyCalldata c tx = .error .unauthorizedRecipient := by
  unfold enforceReduceOnlyCalldata
  have hNotLen : ¬ (c.exactCalldataLength ≠ 0 ∧ tx.dataLen ≠ c.exactCalldataLength) := by
    intro h; cases hLenOk with | inl hz => exact h.1 hz | inr heq => exact h.2 heq
  rw [if_neg hNotLen, hMask, checkPinnedWords_erc4626_eval]
  cases hBad with
  | inl h1 => simp [hClean1, h1]
  | inr h2 =>
      by_cases h1 : tx.wordAt 1 % (2 ^ 160) = c.pinnedAddress
      · simp [hClean1, h1, hClean2, h2]
      · simp [hClean1, h1]

theorem theorem7d_pinned_erc4626_exit_unconditionally_live
    {cfg : Config} {verifier : VerifierOracle} {tr : List LeaseStep} {st : GuardState}
    {nowTs : Nat} {preExpOpt : Option Nat} {tx : SafeTxCall}
    (hWf : cfg.WellFormed)
    (hReach : Reachable cfg verifier tr st)
    (hModeA : cfg.hasExposureOracle = false)
    (hCallerOk : cfg.guardedAccount = 0 ∨ tx.caller = cfg.guardedAccount)
    (hNotSelf : tx.to ≠ tx.caller ∧ (cfg.guardedAccount = 0 ∨ tx.to ≠ cfg.guardedAccount))
    (hOp : tx.operation = 0)
    (hVal : tx.value = 0)
    (hGas : tx.gasPrice = 0 ∧ tx.gasToken = 0 ∧ tx.refundReceiver = 0)
    (hReduce : cfg.callPolicies tx.to tx.rawSelector = .reduceOnly)
    (hMask : (cfg.reduceOnlyConstraints tx.to tx.rawSelector).pinnedWordMask = 6)
    (hLenExact : tx.dataLen = (cfg.reduceOnlyConstraints tx.to tx.rawSelector).exactCalldataLength)
    (hLenPos : (cfg.reduceOnlyConstraints tx.to tx.rawSelector).exactCalldataLength ≠ 0)
    (hClean1 : tx.wordAt 1 / (2 ^ 160) = 0)
    (hRec1 : tx.wordAt 1 % (2 ^ 160) = (cfg.reduceOnlyConstraints tx.to tx.rawSelector).pinnedAddress)
    (hClean2 : tx.wordAt 2 / (2 ^ 160) = 0)
    (hOwn2 : tx.wordAt 2 % (2 ^ 160) = (cfg.reduceOnlyConstraints tx.to tx.rawSelector).pinnedAddress) :
    checkTransaction cfg nowTs preExpOpt st tx = .ok st := by
  have hLenGe4 : tx.dataLen ≥ 4 := by
    rw [hLenExact]; exact hWf.exact_len_ge_4 tx.to tx.rawSelector hLenPos
  have hCd : enforceReduceOnlyCalldata (cfg.reduceOnlyConstraints tx.to tx.rawSelector) tx = .ok () := by
    unfold enforceReduceOnlyCalldata
    rw [if_neg (by intro h; exact h.2 hLenExact), hMask, checkPinnedWords_erc4626_eval]
    simp [hClean1, hRec1, hClean2, hOwn2]
  exact theorem3a_unbounded_reduce_only_exit_liveness hWf hReach hModeA hCallerOk hNotSelf hOp hVal hGas hLenGe4 hReduce hCd

theorem theorem7e_semantic_exposure_increase_and_nesting_blocked
    {cfg : Config} {preExp postExp nowTs : Nat}
    {st stPre : GuardState} {tx : SafeTxCall}
    (hWf : cfg.WellFormed)
    (hOracle : cfg.hasExposureOracle = true)
    (hOp : tx.operation = 0)
    (hGas : tx.gasPrice = 0 ∧ tx.gasToken = 0 ∧ tx.refundReceiver = 0)
    (hCallerOk : tx.caller = cfg.guardedAccount)
    (hNotSelf : tx.to ≠ tx.caller)
    (hIdle : st.pendingMonotonicCheck = false)
    (hCls : classifyCall cfg tx.to (effectiveSelector tx) = .reduceOnly)
    (hVal : tx.value = 0)
    (hCd : enforceReduceOnlyCalldata (cfg.reduceOnlyConstraints tx.to (effectiveSelector tx)) tx = .ok ())
    (hPreStep : checkTransaction cfg nowTs (some preExp) st tx = .ok stPre)
    (hInc : postExp > preExp) :
    (∀ badCaller, badCaller ≠ cfg.guardedAccount →
      checkTransaction cfg nowTs (some preExp) st { tx with caller := badCaller } = .error .unauthorizedGuardCaller) ∧
    (checkTransaction cfg nowTs (some preExp) stPre tx = .error .nestedExecutionBlocked) ∧
    (checkAfterExecution cfg tx.caller (some postExp) stPre = .error .exposureIncreased) := by
  have hAccNz : cfg.guardedAccount ≠ 0 := hWf.oracle_requires_account hOracle
  have hNotSelfG : tx.to ≠ cfg.guardedAccount := by rw [← hCallerOk]; exact hNotSelf
  have hStPre : stPre = { st with pendingMonotonicCheck := true, preExposure := preExp } := by
    unfold checkTransaction checkExecution at hPreStep
    simp [hOp, hGas.1, hGas.2.1, hGas.2.2, hAccNz, hCallerOk, hNotSelf, hNotSelfG, hOracle, hIdle, hCls, hVal, hCd] at hPreStep
    exact hPreStep.symm
  refine ⟨?_, ?_, ?_⟩
  · intro badCaller hNe
    unfold checkTransaction checkExecution
    simp [hOp, hGas.1, hGas.2.1, hGas.2.2, hAccNz, hNe]
  · rw [hStPre]
    unfold checkTransaction checkExecution
    simp [hOp, hGas.1, hGas.2.1, hGas.2.2, hAccNz, hCallerOk, hNotSelf, hNotSelfG, hOracle]
  · rw [hStPre]
    unfold checkAfterExecution
    simp [hOracle, hCallerOk, hInc]

theorem theorem7f_semantic_monotonic_exit_succeeds_and_clears_lock
    {cfg : Config} {caller postExp : Nat} {st : GuardState}
    (hOracle : cfg.hasExposureOracle = true)
    (hCallerOk : caller = cfg.guardedAccount)
    (hPending : st.pendingMonotonicCheck = true)
    (hMono : postExp ≤ st.preExposure) :
    checkAfterExecution cfg caller (some postExp) st =
      .ok { st with pendingMonotonicCheck := false } := by
  unfold checkAfterExecution
  have hNotGt : ¬ (postExp > st.preExposure) := by omega
  simp [hOracle, hCallerOk, hPending, hNotGt]

/-- Theorem 7G (Explicit Mode B Oracle-Revert Trade-Off & Idle Early-Return Safety):
    (1) When `exposureOracle` reverts (`none`), Mode B `REDUCE_ONLY` exits revert `.error .oracleReverted`
        (explicitly proving why unconditional Theorem 3A exit liveness requires Mode A);
    (2) When `pendingMonotonicCheck = false` (e.g. after a `RISK_OPENING` call), Mode B
        `checkAfterExecution` early-returns `.ok st` without calling `exposureOracle`. -/
theorem theorem7g_mode_b_oracle_revert_and_idle_early_return
    {cfg : Config} {nowTs : Nat} {st : GuardState} {tx : SafeTxCall}
    (hWf : cfg.WellFormed)
    (hOracle : cfg.hasExposureOracle = true)
    (hOp : tx.operation = 0)
    (hGas : tx.gasPrice = 0 ∧ tx.gasToken = 0 ∧ tx.refundReceiver = 0)
    (hCallerOk : tx.caller = cfg.guardedAccount)
    (hNotSelf : tx.to ≠ tx.caller)
    (hIdle : st.pendingMonotonicCheck = false)
    (hCls : classifyCall cfg tx.to (effectiveSelector tx) = .reduceOnly)
    (hVal : tx.value = 0)
    (hCd : enforceReduceOnlyCalldata (cfg.reduceOnlyConstraints tx.to (effectiveSelector tx)) tx = .ok ()) :
    checkTransaction cfg nowTs none st tx = .error .oracleReverted ∧
    checkAfterExecution cfg tx.caller none st = .ok st := by
  have hAccNz : cfg.guardedAccount ≠ 0 := hWf.oracle_requires_account hOracle
  have hNotSelfG : tx.to ≠ cfg.guardedAccount := by rw [← hCallerOk]; exact hNotSelf
  refine ⟨?_, ?_⟩
  · unfold checkTransaction checkExecution
    simp [hOp, hGas.1, hGas.2.1, hGas.2.2, hAccNz, hCallerOk, hNotSelf, hNotSelfG, hOracle, hIdle, hCls, hVal, hCd]
  · unfold checkAfterExecution
    simp [hOracle, hCallerOk, hIdle]

/-! ## Theorem 8 (v2.2) — Safe Self-Call Takeover Immunity & Safe v1.5.0 `IModuleGuard` Parity -/

/-- Theorem 8A (Unconditional Safe Self-Call Blocking Across All Reachable States):
    Even during an active unlocked lease, calling `to == caller` or `to == guardedAccount`
    (e.g., `setGuard(0)`, `setModuleGuard(0)`, `enableModule`, `addOwnerWithThreshold`)
    ALWAYS reverts `.error .selfCallForbidden` on BOTH `checkTransaction` and `checkModuleTransaction`. -/
theorem theorem8a_unbounded_self_call_always_reverts
    {cfg : Config} {nowTs : Nat} {preExpOpt : Option Nat} {st : GuardState} {tx : SafeTxCall}
    (hOp : tx.operation = 0)
    (hGas : tx.gasPrice = 0 ∧ tx.gasToken = 0 ∧ tx.refundReceiver = 0)
    (hCallerOk : cfg.guardedAccount = 0 ∨ tx.caller = cfg.guardedAccount)
    (hSelf : tx.to = tx.caller ∨ (cfg.guardedAccount ≠ 0 ∧ tx.to = cfg.guardedAccount)) :
    checkTransaction cfg nowTs preExpOpt st tx = .error .selfCallForbidden ∧
    checkModuleTransaction cfg nowTs preExpOpt st tx = .error .selfCallForbidden := by
  have hNotBadCaller : ¬ (cfg.guardedAccount ≠ 0 ∧ tx.caller ≠ cfg.guardedAccount) := by
    intro h; cases hCallerOk with | inl hz => exact h.1 hz | inr heq => exact h.2 heq
  refine ⟨?_, ?_⟩
  · unfold checkTransaction checkExecution
    simp [hOp, hGas.1, hGas.2.1, hGas.2.2, hNotBadCaller, hSelf]
  · unfold checkModuleTransaction checkExecution
    simp [hOp, hNotBadCaller, hSelf]

/-- Theorem 8B (Safe v1.5.0 `IModuleGuard` Full Execution Parity):
    For every zero-gas-refund call across ALL reachable states, Safe v1.5.0 `checkModuleTransaction`
    yields the exact same accept/reject outcome and post-state as `checkTransaction`. -/
theorem theorem8b_module_guard_execution_parity
    {cfg : Config} {nowTs : Nat} {preExpOpt : Option Nat} {st : GuardState} {tx : SafeTxCall}
    (hGas : tx.gasPrice = 0 ∧ tx.gasToken = 0 ∧ tx.refundReceiver = 0) :
    checkModuleTransaction cfg nowTs preExpOpt st tx =
      checkTransaction cfg nowTs preExpOpt st tx := by
  unfold checkModuleTransaction checkTransaction
  by_cases hOp : tx.operation = 0
  · simp [hOp, hGas.1, hGas.2.1, hGas.2.2]
  · unfold checkExecution
    simp [hOp]

end ErcZkccp
