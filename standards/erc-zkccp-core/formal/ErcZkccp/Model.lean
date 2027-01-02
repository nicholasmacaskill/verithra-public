/-!
# ERC-ZKCCP (`CausalLeaseGuard` v1.2) — Pure Core Formal Model (Lean 4)

Machine-checked 1-to-1 mathematical model of `CausalLeaseGuard.sol` v1.2,
`PlonkLeaseAdapter.sol`, and `UltraHonkLeaseAdapter.sol` (`CC0-1.0`).

Zero external dependencies (pure Lean 4 core). Zero `sorry`. Zero custom axioms.
-/

namespace ErcZkccp

/-- BN254 scalar field prime modulus `r` (identical to `PlonkLeaseAdapter.BN254_R` and `UltraHonkLeaseAdapter.BN254_R`). -/
def BN254_R : Nat :=
  21888242871839275222246405745257275088548364400416034343698204186575808495617

/-- `uint64.max` bound enforced by `CausalLeaseGuard.sol`. -/
def UINT64_MAX : Nat := 18446744073709551615
def MAX_LEASE_DURATION : Nat := 31536000    -- 365 days
def MAX_COOLDOWN_DURATION : Nat := 31536000 -- 365 days
def MAX_BEACON_PERIOD : Nat := 86400        -- 1 day
def MAX_CLOCK_SKEW : Nat := 3600            -- 1 hour

/-- Mirror of `ICausalLeaseGuard.ExecutionClass`. -/
inductive ExecutionClass where
  | riskOpening
  | reduceOnly
  | forbidden
  deriving DecidableEq, Repr

/-- Mirror of `ICausalLeaseGuard.ReduceOnlyConstraint` (ERC-ZKCCP v2.0). -/
structure ReduceOnlyConstraint where
  exactCalldataLength : Nat
  pinAddressWord : Bool
  pinnedWordIndex : Nat
  pinnedAddress : Nat
  deriving DecidableEq, Repr

def ReduceOnlyConstraint.none : ReduceOnlyConstraint :=
  { exactCalldataLength := 0, pinAddressWord := false, pinnedWordIndex := 0, pinnedAddress := 0 }

/-- Mirror of immutable constructor configuration of `CausalLeaseGuard.sol` v2.0. -/
structure Config where
  chainId : Nat
  guardAddress : Nat
  expectedPolicyVkHash : Nat
  authorizedSignerRoot : Nat
  sessionLeaseDuration : Nat
  cooldownDuration : Nat
  beaconGenesis : Nat
  beaconPeriod : Nat
  maxClockSkew : Nat
  guardedAccount : Nat
  hasExposureOracle : Bool
  globalForbidden : Nat → Bool
  callPolicies : Nat → Nat → ExecutionClass
  reduceOnlyConstraints : Nat → Nat → ReduceOnlyConstraint

/-- Constructor validation invariants enforced at deployment (`CausalLeaseGuard.constructor` v2.0). -/
structure Config.WellFormed (cfg : Config) : Prop where
  vk_nonzero : cfg.expectedPolicyVkHash ≠ 0
  signer_nonzero : cfg.authorizedSignerRoot ≠ 0
  lease_pos : 0 < cfg.sessionLeaseDuration
  lease_bounded : cfg.sessionLeaseDuration ≤ MAX_LEASE_DURATION
  cooldown_pos : 0 < cfg.cooldownDuration
  cooldown_bounded : cfg.cooldownDuration ≤ MAX_COOLDOWN_DURATION
  period_pos : 0 < cfg.beaconPeriod
  period_bounded : cfg.beaconPeriod ≤ MAX_BEACON_PERIOD
  skew_bounded : cfg.maxClockSkew ≤ MAX_CLOCK_SKEW
  oracle_requires_account : cfg.hasExposureOracle = true → cfg.guardedAccount ≠ 0
  reduce_only_nonzero_sel :
    ∀ target sel, cfg.callPolicies target sel = .reduceOnly → sel ≠ 0
  reduce_only_not_globally_forbidden :
    ∀ target sel, cfg.callPolicies target sel = .reduceOnly → cfg.globalForbidden sel = false
  pin_well_formed :
    ∀ target sel,
      let c := cfg.reduceOnlyConstraints target sel
      c.pinAddressWord = true →
        cfg.callPolicies target sel = .reduceOnly ∧
        c.pinnedAddress ≠ 0 ∧
        4 + (c.pinnedWordIndex + 1) * 32 ≤ c.exactCalldataLength

/-- Mirror of mutable on-chain storage state of `CausalLeaseGuard.sol` v1.2. -/
structure GuardState where
  lastVerifiedSeq : Nat
  lastBeaconRound : Nat
  lastChainHead : Nat
  leaseExpiresAt : Nat
  cooldownUntil : Nat
  totalUnlockedLeases : Nat
  totalCooldownLocks : Nat
  deriving DecidableEq, Repr

/-- Genesis deployment state (fail-closed, zero active lease, zero cooldown). -/
def GuardState.genesis : GuardState :=
  { lastVerifiedSeq := 0
    lastBeaconRound := 0
    lastChainHead := 0
    leaseExpiresAt := 0
    cooldownUntil := 0
    totalUnlockedLeases := 0
    totalCooldownLocks := 0 }

/-- Canonical 9-field domain-separated `ICausalLeaseGuard.LeaseEnvelope`. -/
structure LeaseEnvelope where
  chainId : Nat
  guardAddress : Nat
  policyVkHash : Nat
  signerRoot : Nat
  beaconRound : Nat
  seq : Nat
  prevChain : Nat
  newChain : Nat
  gatePassed : Bool
  deriving DecidableEq, Repr

/-- Abstract proof payload carrying byte length and opaque bytes identifier. -/
structure ProofPayload where
  byteLength : Nat
  digest : Nat
  deriving DecidableEq, Repr

/-- Abstract `ILeaseVerifier.verifyLease` oracle. -/
abbrev VerifierOracle := ProofPayload → LeaseEnvelope → Bool

/-- Runtime custom errors matching `ICausalLeaseGuard.sol`. -/
inductive GuardError where
  | durationOutOfBounds
  | wrongChainId
  | wrongGuardAddress
  | unauthorizedPolicyCircuit
  | unauthorizedSignerRoot
  | staleBeaconRound
  | beaconRoundInFuture
  | monotonicSequenceGap
  | brokenChainContinuity
  | invalidChainTransition
  | cooldownLockActive
  | staleBeaconProof
  | invalidProof
  | capabilityLeaseInactive
  | forbiddenExecution
  | delegateCallForbidden
  | gasRefundForbidden
  | nonZeroValueOnReduceOnly
  | calldataLengthMismatch
  | dirtyAddressBits
  | unauthorizedRecipient
  | unauthorizedGuardCaller
  | nestedExecutionBlocked
  | exposureIncreased
  deriving DecidableEq, Repr

/-- Deterministic O(1) wall-clock beacon timestamp (`beaconGenesis + round * beaconPeriod`). -/
def beaconTime (cfg : Config) (round : Nat) : Nat :=
  cfg.beaconGenesis + round * cfg.beaconPeriod

/-- Exact mirror of `CausalLeaseGuard.submitLeaseProof`. -/
def submitLeaseProof
    (cfg : Config)
    (verifier : VerifierOracle)
    (nowTs : Nat)
    (st : GuardState)
    (proof : ProofPayload)
    (env : LeaseEnvelope) : Except GuardError GuardState :=
  if nowTs > UINT64_MAX - MAX_LEASE_DURATION - MAX_CLOCK_SKEW then
    .error .durationOutOfBounds
  else if env.chainId ≠ cfg.chainId then
    .error .wrongChainId
  else if env.guardAddress ≠ cfg.guardAddress then
    .error .wrongGuardAddress
  else if env.policyVkHash ≠ cfg.expectedPolicyVkHash then
    .error .unauthorizedPolicyCircuit
  else if env.signerRoot ≠ cfg.authorizedSignerRoot then
    .error .unauthorizedSignerRoot
  else if env.beaconRound ≤ st.lastBeaconRound then
    .error .staleBeaconRound
  else
    let bTime := beaconTime cfg env.beaconRound
    if bTime > nowTs + cfg.maxClockSkew then
      .error .beaconRoundInFuture
    else if env.seq ≠ st.lastVerifiedSeq + 1 then
      .error .monotonicSequenceGap
    else if env.prevChain ≠ st.lastChainHead then
      .error .brokenChainContinuity
    else if env.newChain = 0 ∨ env.newChain = env.prevChain then
      .error .invalidChainTransition
    else
      let bExpiry := bTime + cfg.sessionLeaseDuration
      if env.gatePassed = true ∧ nowTs < st.cooldownUntil then
        .error .cooldownLockActive
      else if env.gatePassed = true ∧ bExpiry ≤ nowTs then
        .error .staleBeaconProof
      else if verifier proof env = false then
        .error .invalidProof
      else if env.gatePassed = true then
        .ok {
          lastVerifiedSeq := env.seq
          lastBeaconRound := env.beaconRound
          lastChainHead := env.newChain
          leaseExpiresAt := bExpiry
          cooldownUntil := st.cooldownUntil
          totalUnlockedLeases := st.totalUnlockedLeases + 1
          totalCooldownLocks := st.totalCooldownLocks
        }
      else
        .ok {
          lastVerifiedSeq := env.seq
          lastBeaconRound := env.beaconRound
          lastChainHead := env.newChain
          leaseExpiresAt := 0
          cooldownUntil := nowTs + cfg.cooldownDuration
          totalUnlockedLeases := st.totalUnlockedLeases
          totalCooldownLocks := st.totalCooldownLocks + 1
        }

/-- Exact mirror of `CausalLeaseGuard.isRiskEntryUnlocked`. -/
def isRiskEntryUnlocked (nowTs : Nat) (st : GuardState) : Bool :=
  decide (nowTs < st.leaseExpiresAt ∧ nowTs ≥ st.cooldownUntil)

/-- Exact mirror of `CausalLeaseGuard.classifyCall` (global `FORBIDDEN` overrides target table). -/
def classifyCall (cfg : Config) (target sel : Nat) : ExecutionClass :=
  if cfg.globalForbidden sel = true then
    .forbidden
  else
    cfg.callPolicies target sel

/-- Exact mirror of `CausalLeaseGuard.enforceExecutionPolicy`. -/
def enforceExecutionPolicy
    (cfg : Config)
    (nowTs : Nat)
    (st : GuardState)
    (target sel : Nat) : Except GuardError Unit :=
  match classifyCall cfg target sel with
  | .reduceOnly => .ok ()
  | .forbidden => .error .forbiddenExecution
  | .riskOpening =>
      if nowTs < st.cooldownUntil then
        .error .cooldownLockActive
      else if nowTs ≥ st.leaseExpiresAt then
        .error .capabilityLeaseInactive
      else
        .ok ()

/-- Parameters of Safe `ITransactionGuard.checkTransaction` (v2.0 includes pinned ABI word). -/
structure SafeTxCall where
  to : Nat
  value : Nat
  dataLen : Nat
  rawSelector : Nat
  pinnedWordRaw : Nat
  operation : Nat
  gasPrice : Nat
  gasToken : Nat
  refundReceiver : Nat
  deriving DecidableEq, Repr

/-- Exact mirror of `data.length >= 4 ? bytes4(data[:4]) : bytes4(0)`. -/
def effectiveSelector (tx : SafeTxCall) : Nat :=
  if tx.dataLen ≥ 4 then tx.rawSelector else 0

/-- Exact mirror of `CausalLeaseGuard.checkTransaction` Mode A (zero-storage ABI-constrained v2.0). -/
def checkTransaction
    (cfg : Config)
    (nowTs : Nat)
    (st : GuardState)
    (tx : SafeTxCall) : Except GuardError Unit :=
  if tx.operation ≠ 0 then
    .error .delegateCallForbidden
  else if tx.gasPrice ≠ 0 ∨ tx.gasToken ≠ 0 ∨ tx.refundReceiver ≠ 0 then
    .error .gasRefundForbidden
  else
    let sel := effectiveSelector tx
    match classifyCall cfg tx.to sel with
    | .reduceOnly =>
        if tx.value ≠ 0 then
          .error .nonZeroValueOnReduceOnly
        else
          let c := cfg.reduceOnlyConstraints tx.to sel
          if c.exactCalldataLength ≠ 0 ∧ tx.dataLen ≠ c.exactCalldataLength then
            .error .calldataLengthMismatch
          else if c.pinAddressWord = true then
            if tx.pinnedWordRaw / (2 ^ 160) ≠ 0 then
              .error .dirtyAddressBits
            else if tx.pinnedWordRaw % (2 ^ 160) ≠ c.pinnedAddress then
              .error .unauthorizedRecipient
            else
              .ok ()
          else
            .ok ()
    | _ => enforceExecutionPolicy cfg nowTs st tx.to sel

/-- Mode B Semantic Exposure-Monotonicity transient lock & snapshot (`CausalLeaseGuard` v2.0). -/
structure SemanticSnapshot where
  pendingMonotonicCheck : Bool
  preExposure : Nat
  deriving DecidableEq, Repr

def SemanticSnapshot.idle : SemanticSnapshot :=
  { pendingMonotonicCheck := false, preExposure := 0 }

/-- Exact mirror of Mode B `checkTransaction` pre-check (when `cfg.hasExposureOracle = true`). -/
def checkTransactionModeB
    (cfg : Config)
    (caller : Nat)
    (preExp : Nat)
    (nowTs : Nat)
    (st : GuardState)
    (snap : SemanticSnapshot)
    (tx : SafeTxCall) : Except GuardError SemanticSnapshot :=
  if tx.operation ≠ 0 then
    .error .delegateCallForbidden
  else if tx.gasPrice ≠ 0 ∨ tx.gasToken ≠ 0 ∨ tx.refundReceiver ≠ 0 then
    .error .gasRefundForbidden
  else if cfg.hasExposureOracle = true ∧ caller ≠ cfg.guardedAccount then
    .error .unauthorizedGuardCaller
  else if cfg.hasExposureOracle = true ∧ snap.pendingMonotonicCheck = true then
    .error .nestedExecutionBlocked
  else
    match checkTransaction cfg nowTs st tx with
    | .error e => .error e
    | .ok () =>
        let sel := effectiveSelector tx
        match classifyCall cfg tx.to sel with
        | .reduceOnly =>
            if cfg.hasExposureOracle = true then
              .ok { pendingMonotonicCheck := true, preExposure := preExp }
            else
              .ok snap
        | _ => .ok snap

/-- Exact mirror of `CausalLeaseGuard.checkAfterExecution` (v2.0 semantic exposure monotonicity). -/
def checkAfterExecution
    (cfg : Config)
    (caller : Nat)
    (postExp : Nat)
    (snap : SemanticSnapshot) : Except GuardError SemanticSnapshot :=
  if cfg.hasExposureOracle = false then
    .ok snap
  else if caller ≠ cfg.guardedAccount then
    .error .unauthorizedGuardCaller
  else if snap.pendingMonotonicCheck = false then
    .ok snap
  else if postExp > snap.preExposure then
    .error .exposureIncreased
  else
    .ok { pendingMonotonicCheck := false, preExposure := snap.preExposure }

/-- Exact canonical scalar-field & length gate of `PlonkLeaseAdapter.verifyLease`. -/
def plonkAdapterCanonicalGate (proof : ProofPayload) (env : LeaseEnvelope) : Bool :=
  decide (
    proof.byteLength = 768 ∧
    env.signerRoot < BN254_R ∧
    env.prevChain < BN254_R ∧
    env.newChain < BN254_R
  )

/-- Exact canonical scalar-field & length gate of `UltraHonkLeaseAdapter.verifyLease`. -/
def ultraHonkAdapterCanonicalGate (proof : ProofPayload) (env : LeaseEnvelope) : Bool :=
  decide (
    proof.byteLength > 0 ∧
    env.chainId < BN254_R ∧
    env.policyVkHash < BN254_R ∧
    env.signerRoot < BN254_R ∧
    env.prevChain < BN254_R ∧
    env.newChain < BN254_R
  )

/-- A single accepted transition record in an execution trace. -/
structure TraceStep where
  nowTs : Nat
  proof : ProofPayload
  env : LeaseEnvelope
  deriving DecidableEq, Repr

/-- Unbounded inductive reachability relation over arbitrary finite traces `List TraceStep`.
    Every constructor step represents a valid accepted `submitLeaseProof` execution. -/
inductive Reachable (cfg : Config) (verifier : VerifierOracle) :
    List TraceStep → GuardState → Prop where
  | genesis :
      Reachable cfg verifier [] GuardState.genesis
  | step {tr : List TraceStep} {st st' : GuardState} {s : TraceStep} :
      Reachable cfg verifier tr st →
      submitLeaseProof cfg verifier s.nowTs st s.proof s.env = .ok st' →
      Reachable cfg verifier (tr ++ [s]) st'

end ErcZkccp
