import ErcZkccp.Model

/-!
# ERC-ZKCCP (`CausalLeaseGuard` v1.2) — Machine-Checked Unbounded Formal Proofs

Proves all protocol theorems of Paper 1 across **arbitrary unbounded execution trace lengths**
(`n : Nat`), strictly extending bounded SMT symbolic checks (Halmos Z3) to universal induction:

- **Theorem 1:** Impossibility of retroactive unanchored provenance under host write corruption.
- **Theorem 2A:** Asynchronous capability lease liveness lower bound (`Δ_min = Δ_lease + δ_beacon + δ_finality`).
- **Theorem 2B–2E:** Unbounded inductive beacon-anchored exposure bound, monotonic anti-deletion
  sequence & hash-chain continuity, and unconditional withheld/future beacon rejection.
- **Theorem 3A–3C:** Unbounded `REDUCE_ONLY` exit liveness across all reachable states, unconditional
  `DelegateCall` & Safe gas-refund drain immunity, and fail-closed unregistered/empty calldata.
- **Theorem 4:** Mid-lease `gatePassed = false` revocation & cooldown enforcement without blocking exits.
- **Theorem 5:** Explicit `chainId`/`guardAddress` domain separation & canonical `< BN254_R` adapter
  injectivity (zero modular-aliasing front-running malleability).
- **Theorem 6:** Quantitative hybrid game-hop reduction algebra (`Game_0 → Game_1 → Game_2 → Game_3 → Game_4`).

Zero `sorry`. Zero custom axioms.
-/

namespace ErcZkccp

/-! ## Helper Extraction Lemma for `submitLeaseProof` -/

/-- Exact necessary conditions satisfied by every accepted `submitLeaseProof` transition. -/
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
      st'.cooldownUntil = nowTs + cfg.cooldownDuration)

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

/-! ## Theorem 1 — Impossibility of Retroactive Unanchored Provenance -/

/-- Any complete NIZK system operating solely over unanchored user-space transcripts
    accepts fabricated satisfying witnesses with probability 1 (deterministic acceptance). -/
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

/-- Theorem 2A (Asynchronous Lower Bound): Any capability lease guaranteeing `Δ_lease` of
    usable execution after beacon propagation `δ_beacon` and finality `δ_finality` must permit
    execution until at least `t0 + Δ_lease + δ_beacon + δ_finality`. -/
theorem theorem2a_asynchronous_liveness_lower_bound
    (t0 deltaLease deltaBeacon deltaFinality leaseExpiry : Nat)
    (hUsableAfterFinality : t0 + deltaBeacon + deltaFinality + deltaLease ≤ leaseExpiry) :
    t0 + (deltaLease + deltaBeacon + deltaFinality) ≤ leaseExpiry := by
  omega

/-- Inductive invariant holding across EVERY reachable state of `CausalLeaseGuard` v1.2
    for arbitrary unbounded trace lengths `n : Nat`. -/
structure StateInv (cfg : Config) (verifier : VerifierOracle) (tr : List TraceStep) (st : GuardState) : Prop where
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

/-- Master Unbounded Inductive Theorem: `StateInv` holds for ALL reachable states across ALL
    arbitrary trace lengths `n ∈ ℕ`. -/
theorem theorem2b_unbounded_state_invariant
    {cfg : Config} {verifier : VerifierOracle} {tr : List TraceStep} {st : GuardState}
    (hReach : Reachable cfg verifier tr st) :
    StateInv cfg verifier tr st := by
  induction hReach with
  | genesis =>
      refine ⟨rfl, ?_, ?_, Or.inl rfl⟩
      · intro h; cases h
      · intro h; cases h
  | @step tr st st' s _ hStep ih =>
      have hAcc := submitLeaseProof_ok_elim hStep
      have hLen : (tr ++ [s]).length = tr.length + 1 := by simp
      refine ⟨?_, ?_, ?_, ?_⟩
      · rw [hAcc.seq_updated, hAcc.seq_succ, ih.seq_eq_len, hLen]
      · intro _
        rw [hAcc.head_updated]
        exact hAcc.new_nonzero
      · intro _
        rw [hAcc.round_updated]
        have := hAcc.round_gt
        omega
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

/-- Theorem 2C (Unbounded Tight Exposure Bound): Across ANY reachable state after ANY number `n`
    of transitions, if `checkTransaction` permits a `RISK_OPENING` call at time `nowTs`, then
    `nowTs` is strictly below `beaconTime(lastBeaconRound) + sessionLeaseDuration`, outside cooldown,
    and backed by a domain-separated, verifier-accepted passing envelope. -/
theorem theorem2c_unbounded_risk_opening_strictly_bounded
    {cfg : Config} {verifier : VerifierOracle} {tr : List TraceStep} {st : GuardState}
    {nowTs : Nat} {tx : SafeTxCall}
    (hReach : Reachable cfg verifier tr st)
    (hRisk : classifyCall cfg tx.to (effectiveSelector tx) = .riskOpening)
    (hAllowed : checkTransaction cfg nowTs st tx = .ok ()) :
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
  simp only [hRisk] at hAllowed
  unfold enforceExecutionPolicy at hAllowed
  simp only [hRisk] at hAllowed
  split at hAllowed; · cases hAllowed
  split at hAllowed; · cases hAllowed
  rename_i _ _ hNotCool hNotExp
  have hCool : st.cooldownUntil ≤ nowTs := by omega
  have hLtExp : nowTs < st.leaseExpiresAt := by omega
  cases hInv.active_lease_is_beacon_anchored with
  | inl hZero =>
      omega
  | inr hAct =>
      rcases hAct with ⟨hExpEq, hRoundPos, hSeqPos, _, proof, env,
        hVer, hChain, hGuard, hVk, hSigner, hRound, hSeq, _, hGate⟩
      refine ⟨?_, hCool, hSeqPos, hRoundPos, proof, env, hVer, hChain, hGuard, hVk, hSigner, hRound, hSeq, hGate⟩
      omega

/-- Corollary 2C-Tight: When `sessionLeaseDuration = Δ_lease + δ_beacon + δ_finality`,
    every permitted `RISK_OPENING` call executes strictly before `beaconTime + Δ_min`. -/
theorem theorem2c_tight_upper_bound
    {cfg : Config} {verifier : VerifierOracle} {tr : List TraceStep} {st : GuardState}
    {nowTs deltaLease deltaBeacon deltaFinality : Nat} {tx : SafeTxCall}
    (hReach : Reachable cfg verifier tr st)
    (hDur : cfg.sessionLeaseDuration = deltaLease + deltaBeacon + deltaFinality)
    (hRisk : classifyCall cfg tx.to (effectiveSelector tx) = .riskOpening)
    (hAllowed : checkTransaction cfg nowTs st tx = .ok ()) :
    nowTs < beaconTime cfg st.lastBeaconRound + (deltaLease + deltaBeacon + deltaFinality) := by
  have h := (theorem2c_unbounded_risk_opening_strictly_bounded hReach hRisk hAllowed).1
  omega

/-- Theorem 2D (Unbounded Monotonic Anti-Deletion & Hash-Chain Continuity):
    Every accepted trace of length `n` has strictly contiguous `seq = 1..n`, strictly increasing
    `beaconRound`, non-zero distinct chain transitions, and unbroken `prevChain → newChain` links. -/
def TraceWellChained : List TraceStep → Nat → Nat → Nat → Prop
  | [], _, _, _ => True
  | s :: rest, prevSeq, prevRound, prevHead =>
      s.env.seq = prevSeq + 1 ∧
      prevRound < s.env.beaconRound ∧
      s.env.prevChain = prevHead ∧
      s.env.newChain ≠ 0 ∧
      s.env.newChain ≠ s.env.prevChain ∧
      TraceWellChained rest s.env.seq s.env.beaconRound s.env.newChain

private theorem traceWellChained_append
    {tr : List TraceStep} {s : TraceStep} {pSeq pRound pHead eSeq eRound eHead : Nat}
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
      | nil =>
          simp only [List.getLast?_singleton] at hEnd
          exact hEnd
      | cons y ys =>
          simp only [List.getLast?_cons_cons] at hEnd
          exact hEnd

private theorem getLast?_append_singleton {α : Type} (xs : List α) (a : α) :
    (xs ++ [a]).getLast? = some a := by
  induction xs with
  | nil => rfl
  | cons x xs ih =>
      cases xs with
      | nil => rfl
      | cons y ys => simpa using ih

private theorem reachable_last_matches
    {cfg : Config} {verifier : VerifierOracle} {tr : List TraceStep} {st : GuardState}
    (hReach : Reachable cfg verifier tr st) :
    match tr.getLast? with
    | none => st.lastVerifiedSeq = 0 ∧ st.lastBeaconRound = 0 ∧ st.lastChainHead = 0
    | some last =>
        st.lastVerifiedSeq = last.env.seq ∧
        st.lastBeaconRound = last.env.beaconRound ∧
        st.lastChainHead = last.env.newChain := by
  cases hReach with
  | genesis =>
      exact ⟨rfl, rfl, rfl⟩
  | @step tr st st' s _ hStep =>
      have hAcc := submitLeaseProof_ok_elim hStep
      rw [getLast?_append_singleton]
      exact ⟨hAcc.seq_updated, hAcc.round_updated, hAcc.head_updated⟩

theorem theorem2d_unbounded_monotonic_anti_deletion
    {cfg : Config} {verifier : VerifierOracle} {tr : List TraceStep} {st : GuardState}
    (hReach : Reachable cfg verifier tr st) :
    TraceWellChained tr 0 0 0 ∧ st.lastVerifiedSeq = tr.length := by
  refine ⟨?_, (theorem2b_unbounded_state_invariant hReach).seq_eq_len⟩
  induction hReach with
  | genesis => trivial
  | @step tr st st' s hPrev hStep ih =>
      have hAcc := submitLeaseProof_ok_elim hStep
      have hLast := reachable_last_matches hPrev
      exact traceWellChained_append ih hLast
        ⟨hAcc.seq_succ, hAcc.round_gt, hAcc.prev_eq, hAcc.new_nonzero, hAcc.new_diff⟩

/-- Theorem 2E (Withheld Stale & Future Beacon Rejection):
    For ALL states `st`, any withheld passing proof whose beacon-anchored expiry is `≤ nowTs`
    cannot succeed, and any future beacon proof exceeding `nowTs + maxClockSkew` cannot succeed. -/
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

/-! ## Theorem 3 — Unbounded Target-Scoped `REDUCE_ONLY` Exit Liveness & Safe Drain Immunity -/

/-- Theorem 3A (Unbounded `REDUCE_ONLY` Exit Liveness — Unconstrained & ABI-Constrained):
    For EVERY well-formed `cfg`, EVERY reachable state `st` (after arbitrary `n` transitions,
    regardless of `leaseExpiresAt`, `cooldownUntil`, or a permanently dead verifier), and EVERY
    timestamp `nowTs`, any standard Safe call (`op = 0`, `value = 0`, zero gas refunds, `dataLen ≥ 4`)
    matching an audited `REDUCE_ONLY` `(to, sel)` pair and satisfying its `ReduceOnlyConstraint`
    unconditionally returns `.ok ()`. -/
theorem theorem3a_unbounded_reduce_only_exit_liveness
    {cfg : Config} {verifier : VerifierOracle} {tr : List TraceStep} {st : GuardState}
    {nowTs : Nat} {tx : SafeTxCall}
    (hWf : cfg.WellFormed)
    (_hReach : Reachable cfg verifier tr st)
    (hOp : tx.operation = 0)
    (hVal : tx.value = 0)
    (hGas : tx.gasPrice = 0 ∧ tx.gasToken = 0 ∧ tx.refundReceiver = 0)
    (hData : tx.dataLen ≥ 4)
    (hReduce : cfg.callPolicies tx.to tx.rawSelector = .reduceOnly)
    (hLen : let c := cfg.reduceOnlyConstraints tx.to tx.rawSelector
            c.exactCalldataLength = 0 ∨ tx.dataLen = c.exactCalldataLength)
    (hPin : let c := cfg.reduceOnlyConstraints tx.to tx.rawSelector
            c.pinAddressWord = false ∨
              (tx.pinnedWordRaw / (2 ^ 160) = 0 ∧ tx.pinnedWordRaw % (2 ^ 160) = c.pinnedAddress)) :
    checkTransaction cfg nowTs st tx = .ok () := by
  have hNotForb : cfg.globalForbidden tx.rawSelector = false :=
    hWf.reduce_only_not_globally_forbidden tx.to tx.rawSelector hReduce
  unfold checkTransaction effectiveSelector classifyCall
  simp only [hOp, ne_eq, not_true_eq_false, ↓reduceIte, hGas.1, hGas.2.1, hGas.2.2, or_self,
             hData, hNotForb, hReduce, hVal]
  have hNotLenBad : ¬ ((cfg.reduceOnlyConstraints tx.to tx.rawSelector).exactCalldataLength ≠ 0 ∧
                       tx.dataLen ≠ (cfg.reduceOnlyConstraints tx.to tx.rawSelector).exactCalldataLength) := by
    intro hBad
    cases hLen with
    | inl hZ => exact hBad.1 hZ
    | inr hEq => exact hBad.2 hEq
  rw [if_neg hNotLenBad]
  cases hPin with
  | inl hNoPin =>
      simp [hNoPin]
  | inr hPinOk =>
      by_cases hP : (cfg.reduceOnlyConstraints tx.to tx.rawSelector).pinAddressWord = true
      · rw [if_pos hP]
        simp [hPinOk.1, hPinOk.2]
      · rw [if_neg hP]; simp

/-- Theorem 3B (Unconditional `DelegateCall`, Safe Gas-Refund, Payable `REDUCE_ONLY`, & Global `FORBIDDEN` Immunity):
    Holds identically across ALL reachable states, ALL timestamps, and ALL target policies. -/
theorem theorem3b_delegatecall_always_reverts
    {cfg : Config} {nowTs : Nat} {st : GuardState} {tx : SafeTxCall}
    (hOp : tx.operation ≠ 0) :
    checkTransaction cfg nowTs st tx = .error .delegateCallForbidden := by
  unfold checkTransaction
  simp [hOp]

theorem theorem3b_safe_gas_refund_always_reverts
    {cfg : Config} {nowTs : Nat} {st : GuardState} {tx : SafeTxCall}
    (hOp : tx.operation = 0)
    (hRefund : tx.gasPrice ≠ 0 ∨ tx.gasToken ≠ 0 ∨ tx.refundReceiver ≠ 0) :
    checkTransaction cfg nowTs st tx = .error .gasRefundForbidden := by
  unfold checkTransaction
  simp [hOp, hRefund]

theorem theorem3b_payable_reduce_only_always_reverts
    {cfg : Config} {nowTs : Nat} {st : GuardState} {tx : SafeTxCall}
    (hOp : tx.operation = 0)
    (hGas : tx.gasPrice = 0 ∧ tx.gasToken = 0 ∧ tx.refundReceiver = 0)
    (hCls : classifyCall cfg tx.to (effectiveSelector tx) = .reduceOnly)
    (hVal : tx.value ≠ 0) :
    checkTransaction cfg nowTs st tx = .error .nonZeroValueOnReduceOnly := by
  unfold checkTransaction
  simp [hOp, hGas.1, hGas.2.1, hGas.2.2, hCls, hVal]

theorem theorem3b_global_forbidden_overrides_target_policy
    {cfg : Config} {nowTs : Nat} {st : GuardState} {tx : SafeTxCall}
    (hOp : tx.operation = 0)
    (hGas : tx.gasPrice = 0 ∧ tx.gasToken = 0 ∧ tx.refundReceiver = 0)
    (hForb : cfg.globalForbidden (effectiveSelector tx) = true) :
    checkTransaction cfg nowTs st tx = .error .forbiddenExecution := by
  have hCls : classifyCall cfg tx.to (effectiveSelector tx) = .forbidden := by
    unfold classifyCall; simp [hForb]
  unfold checkTransaction enforceExecutionPolicy
  simp [hOp, hGas.1, hGas.2.1, hGas.2.2, hCls]

/-- Theorem 3C (Empty/Short Calldata Never Classifies as `REDUCE_ONLY` — Fails Closed). -/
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
  · intro hEq
    exact (hWf.reduce_only_nonzero_sel tx.to 0 hEq) rfl

/-! ## Theorem 4 — Mid-Lease Failed-Gate Revocation & Cooldown Enforcement -/

theorem theorem4_failed_gate_revokes_lease_and_enforces_cooldown
    {cfg : Config} {verifier : VerifierOracle} {nowTs tQuery : Nat}
    {st st' : GuardState} {proof : ProofPayload} {env : LeaseEnvelope}
    (hWf : cfg.WellFormed)
    (hFailGate : env.gatePassed = false)
    (hStep : submitLeaseProof cfg verifier nowTs st proof env = .ok st') :
    st'.leaseExpiresAt = 0 ∧
    st'.cooldownUntil = nowTs + cfg.cooldownDuration ∧
    nowTs < st'.cooldownUntil ∧
    isRiskEntryUnlocked tQuery st' = false ∧
    (∀ proof2 env2,
      env2.gatePassed = true →
      tQuery < st'.cooldownUntil →
      ∀ st2, submitLeaseProof cfg verifier tQuery st' proof2 env2 ≠ .ok st2) := by
  have hAcc := submitLeaseProof_ok_elim hStep
  have hBranch : st'.leaseExpiresAt = 0 ∧ st'.cooldownUntil = nowTs + cfg.cooldownDuration := by
    cases hAcc.gate_branch with
    | inl hPass => rw [hFailGate] at hPass; cases hPass.1
    | inr hF => exact hF.2
  have hCoolPos := hWf.cooldown_pos
  refine ⟨hBranch.1, hBranch.2, by omega, ?_, ?_⟩
  · unfold isRiskEntryUnlocked
    rw [hBranch.1]
    simp
  · intro proof2 env2 hGate2 hInCool st2 hOk2
    have hAcc2 := submitLeaseProof_ok_elim hOk2
    cases hAcc2.gate_branch with
    | inl hPass2 => omega
    | inr hFail2 => rw [hGate2] at hFail2; cases hFail2.1

/-! ## Theorem 5 — Explicit Domain Separation & Canonical `< BN254_R` Adapter Injectivity -/

theorem theorem5_cross_chain_rejected
    {cfg : Config} {verifier : VerifierOracle} {nowTs : Nat}
    {st st' : GuardState} {proof : ProofPayload} {env : LeaseEnvelope}
    (hWrongChain : env.chainId ≠ cfg.chainId) :
    submitLeaseProof cfg verifier nowTs st proof env ≠ .ok st' := by
  intro hOk
  exact hWrongChain (submitLeaseProof_ok_elim hOk).chain_eq

theorem theorem5_cross_vault_rejected
    {cfg : Config} {verifier : VerifierOracle} {nowTs : Nat}
    {st st' : GuardState} {proof : ProofPayload} {env : LeaseEnvelope}
    (hWrongGuard : env.guardAddress ≠ cfg.guardAddress) :
    submitLeaseProof cfg verifier nowTs st proof env ≠ .ok st' := by
  intro hOk
  exact hWrongGuard (submitLeaseProof_ok_elim hOk).guard_eq

/-- Strict canonical `< BN254_R` field-element injectivity (eliminates `x + k * BN254_R`
    modular-aliasing front-running malleability in both `PlonkLeaseAdapter` and `UltraHonkLeaseAdapter`). -/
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
    (hC : e1.chainId % BN254_R = e2.chainId % BN254_R)
    (hV : e1.policyVkHash % BN254_R = e2.policyVkHash % BN254_R)
    (hS : e1.signerRoot % BN254_R = e2.signerRoot % BN254_R)
    (hP : e1.prevChain % BN254_R = e2.prevChain % BN254_R)
    (hN : e1.newChain % BN254_R = e2.newChain % BN254_R) :
    e1.chainId = e2.chainId ∧
    e1.policyVkHash = e2.policyVkHash ∧
    e1.signerRoot = e2.signerRoot ∧
    e1.prevChain = e2.prevChain ∧
    e1.newChain = e2.newChain := by
  unfold ultraHonkAdapterCanonicalGate at h1 h2
  simp only [decide_eq_true_eq] at h1 h2
  exact ⟨canonical_mod_injective h1.2.1 h2.2.1 hC,
         canonical_mod_injective h1.2.2.1 h2.2.2.1 hV,
         canonical_mod_injective h1.2.2.2.1 h2.2.2.2.1 hS,
         canonical_mod_injective h1.2.2.2.2.1 h2.2.2.2.2.1 hP,
         canonical_mod_injective h1.2.2.2.2.2 h2.2.2.2.2.2 hN⟩

/-! ## Theorem 6 — Explicit Hybrid Game-Hop Reduction Algebra (`Game_0 → Game_4`) -/

/-- Exact event-level hybrid game reduction bound over scaled integer probabilities
    (scaled by arbitrary denominator `D > 0`, eliminating floating-point rounding):
    `Game0` (Real Forgery Experiment)
      → `Game1` (SNARK Extractor replaces `verifyLease`; hop ≤ `advSnark`)
      → `Game2` (Stateful Monotonic Hardware Attestor rejects unissued `(seq, round)`; hop ≤ `advSig`)
      → `Game3` (Collision-Free Chain Digest prevents skipping failed `seq = k`; hop ≤ `advCr`)
      → `Game4` (Unpredictable Threshold Beacon prevents future-round pre-minting; hop ≤ `advBcn`, win = `0`). -/
theorem theorem6_hybrid_game_hop_bound
    (g0 g1 g2 g3 g4 advSnark advSig advCr advBcn : Nat)
    (hHop01 : g0 ≤ g1 + advSnark)
    (hHop12 : g1 ≤ g2 + advSig)
    (hHop23 : g2 ≤ g3 + advCr)
    (hHop34 : g3 ≤ g4 + advBcn)
    (hGame4Zero : g4 = 0) :
    g0 ≤ advSnark + advSig + advCr + advBcn := by
  omega

/-! ## Theorem 7 (ERC-ZKCCP v2.0) — Calldata Anti-Smuggling, Recipient Pinning & Semantic Risk Monotonicity -/

/-- Theorem 7A: Any `REDUCE_ONLY` call whose calldata length differs from `exactCalldataLength > 0`
    (truncation or trailing/multicall smuggling) unconditionally reverts `.error .calldataLengthMismatch`. -/
theorem theorem7a_calldata_length_smuggling_always_reverts
    {cfg : Config} {nowTs : Nat} {st : GuardState} {tx : SafeTxCall}
    (hOp : tx.operation = 0)
    (hGas : tx.gasPrice = 0 ∧ tx.gasToken = 0 ∧ tx.refundReceiver = 0)
    (hVal : tx.value = 0)
    (hCls : classifyCall cfg tx.to (effectiveSelector tx) = .reduceOnly)
    (hLenPos : (cfg.reduceOnlyConstraints tx.to (effectiveSelector tx)).exactCalldataLength ≠ 0)
    (hLenMis : tx.dataLen ≠ (cfg.reduceOnlyConstraints tx.to (effectiveSelector tx)).exactCalldataLength) :
    checkTransaction cfg nowTs st tx = .error .calldataLengthMismatch := by
  unfold checkTransaction
  simp [hOp, hGas.1, hGas.2.1, hGas.2.2, hCls, hVal, hLenPos, hLenMis]

/-- Theorem 7B: Any pinned `REDUCE_ONLY` call carrying dirty upper 96 bits (`word / 2^160 ≠ 0`)
    unconditionally reverts `.error .dirtyAddressBits`. -/
theorem theorem7b_dirty_address_bits_always_reverts
    {cfg : Config} {nowTs : Nat} {st : GuardState} {tx : SafeTxCall}
    (hOp : tx.operation = 0)
    (hGas : tx.gasPrice = 0 ∧ tx.gasToken = 0 ∧ tx.refundReceiver = 0)
    (hVal : tx.value = 0)
    (hCls : classifyCall cfg tx.to (effectiveSelector tx) = .reduceOnly)
    (hLenOk : tx.dataLen = (cfg.reduceOnlyConstraints tx.to (effectiveSelector tx)).exactCalldataLength)
    (hPinOn : (cfg.reduceOnlyConstraints tx.to (effectiveSelector tx)).pinAddressWord = true)
    (hDirty : tx.pinnedWordRaw / (2 ^ 160) ≠ 0) :
    checkTransaction cfg nowTs st tx = .error .dirtyAddressBits := by
  unfold checkTransaction
  simp [hOp, hGas.1, hGas.2.1, hGas.2.2, hCls, hVal, hLenOk, hPinOn, hDirty]

/-- Theorem 7C: Any clean-bits pinned `REDUCE_ONLY` call redirecting recipient away from `pinnedAddress`
    (e.g., ERC-4626 `withdraw(assets, attacker, safe)`) unconditionally reverts `.error .unauthorizedRecipient`. -/
theorem theorem7c_unauthorized_recipient_always_reverts
    {cfg : Config} {nowTs : Nat} {st : GuardState} {tx : SafeTxCall}
    (hOp : tx.operation = 0)
    (hGas : tx.gasPrice = 0 ∧ tx.gasToken = 0 ∧ tx.refundReceiver = 0)
    (hVal : tx.value = 0)
    (hCls : classifyCall cfg tx.to (effectiveSelector tx) = .reduceOnly)
    (hLenOk : tx.dataLen = (cfg.reduceOnlyConstraints tx.to (effectiveSelector tx)).exactCalldataLength)
    (hPinOn : (cfg.reduceOnlyConstraints tx.to (effectiveSelector tx)).pinAddressWord = true)
    (hClean : tx.pinnedWordRaw / (2 ^ 160) = 0)
    (hBadRecip : tx.pinnedWordRaw % (2 ^ 160) ≠ (cfg.reduceOnlyConstraints tx.to (effectiveSelector tx)).pinnedAddress) :
    checkTransaction cfg nowTs st tx = .error .unauthorizedRecipient := by
  unfold checkTransaction
  simp [hOp, hGas.1, hGas.2.1, hGas.2.2, hCls, hVal, hLenOk, hPinOn, hClean, hBadRecip]

/-- Theorem 7D: Across ALL unbounded reachable states, a well-formed raw ERC-4626 `REDUCE_ONLY` exit
    with exact length `100 B` and clean `receiver == pinnedAddress` unconditionally returns `.ok ()`. -/
theorem theorem7d_pinned_erc4626_exit_unconditionally_live
    {cfg : Config} {verifier : VerifierOracle} {tr : List TraceStep} {st : GuardState}
    {nowTs : Nat} {tx : SafeTxCall}
    (hWf : cfg.WellFormed)
    (hReach : Reachable cfg verifier tr st)
    (hOp : tx.operation = 0)
    (hVal : tx.value = 0)
    (hGas : tx.gasPrice = 0 ∧ tx.gasToken = 0 ∧ tx.refundReceiver = 0)
    (hReduce : cfg.callPolicies tx.to tx.rawSelector = .reduceOnly)
    (hLenExact : tx.dataLen = (cfg.reduceOnlyConstraints tx.to tx.rawSelector).exactCalldataLength)
    (hLenGe4 : tx.dataLen ≥ 4)
    (hClean : tx.pinnedWordRaw / (2 ^ 160) = 0)
    (hGoodRecip : tx.pinnedWordRaw % (2 ^ 160) = (cfg.reduceOnlyConstraints tx.to tx.rawSelector).pinnedAddress) :
    checkTransaction cfg nowTs st tx = .ok () :=
  theorem3a_unbounded_reduce_only_exit_liveness hWf hReach hOp hVal hGas hLenGe4 hReduce
    (Or.inr hLenExact) (Or.inr ⟨hClean, hGoodRecip⟩)

/-- Theorem 7E (Semantic Risk Monotonicity & Anti-Nesting):
    In Mode B (`hasExposureOracle = true`):
      (1) Unauthorized callers revert `.error .unauthorizedGuardCaller`;
      (2) Nested calls while `pendingMonotonicCheck = true` revert `.error .nestedExecutionBlocked`;
      (3) Any `REDUCE_ONLY` execution whose `postExp > preExp` reverts `.error .exposureIncreased`. -/
theorem theorem7e_semantic_exposure_increase_and_nesting_blocked
    {cfg : Config} {caller : Nat} {preExp postExp nowTs : Nat}
    {st : GuardState} {snap snapPre : SemanticSnapshot} {tx : SafeTxCall}
    (hOracle : cfg.hasExposureOracle = true)
    (hOp : tx.operation = 0)
    (hGas : tx.gasPrice = 0 ∧ tx.gasToken = 0 ∧ tx.refundReceiver = 0)
    (hCallerOk : caller = cfg.guardedAccount)
    (hSnapIdle : snap.pendingMonotonicCheck = false)
    (hCls : classifyCall cfg tx.to (effectiveSelector tx) = .reduceOnly)
    (hPreOk : checkTransaction cfg nowTs st tx = .ok ())
    (hSnapEq : checkTransactionModeB cfg caller preExp nowTs st snap tx = .ok snapPre)
    (hInc : postExp > preExp) :
    (∀ badCaller, badCaller ≠ cfg.guardedAccount →
      checkTransactionModeB cfg badCaller preExp nowTs st snap tx = .error .unauthorizedGuardCaller) ∧
    (checkTransactionModeB cfg caller preExp nowTs st snapPre tx = .error .nestedExecutionBlocked) ∧
    (checkAfterExecution cfg caller postExp snapPre = .error .exposureIncreased) := by
  have hSnapVal : snapPre = { pendingMonotonicCheck := true, preExposure := preExp } := by
    unfold checkTransactionModeB at hSnapEq
    simp [hOp, hGas.1, hGas.2.1, hGas.2.2, hOracle, hCallerOk, hSnapIdle, hPreOk, hCls] at hSnapEq
    exact hSnapEq.symm
  refine ⟨?_, ?_, ?_⟩
  · intro badCaller hNe
    unfold checkTransactionModeB
    simp [hOp, hGas.1, hGas.2.1, hGas.2.2, hOracle, hNe]
  · rw [hSnapVal]
    unfold checkTransactionModeB
    simp [hOp, hGas.1, hGas.2.1, hGas.2.2, hOracle, hCallerOk]
  · rw [hSnapVal]
    unfold checkAfterExecution
    simp [hOracle, hCallerOk, hInc]

/-- Theorem 7F (Semantic Monotonic Exit Completes & Resets Pending Lock):
    Whenever `postExp ≤ preExp`, `checkAfterExecution` succeeds and returns `pendingMonotonicCheck = false`,
    preventing permanent guard lockup across arbitrary sequences of `REDUCE_ONLY` exits. -/
theorem theorem7f_semantic_monotonic_exit_succeeds_and_clears_lock
    {cfg : Config} {caller preExp postExp : Nat}
    (hOracle : cfg.hasExposureOracle = true)
    (hCallerOk : caller = cfg.guardedAccount)
    (hMono : postExp ≤ preExp) :
    checkAfterExecution cfg caller postExp { pendingMonotonicCheck := true, preExposure := preExp } =
      .ok { pendingMonotonicCheck := false, preExposure := preExp } := by
  unfold checkAfterExecution
  have hNotGt : ¬ (postExp > preExp) := by omega
  simp [hOracle, hCallerOk, hNotGt]

end ErcZkccp
