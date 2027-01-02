/-!
# ERC-ZKCCP (`CausalLeaseGuard` v2.2) — Pure Core Formal Model (Lean 4)

Machine-checked 1-to-1 mathematical model of `CausalLeaseGuard.sol` v2.2,
`PlonkLeaseAdapter.sol`, and `UltraHonkLeaseAdapter.sol` (`CC0-1.0`).

Key v2.2 unifications:
- Mode B EIP-1153 transient lock/snapshot (`pendingMonotonicCheck`, `preExposure`) is unified
  directly inside `GuardState` and the unbounded `Reachable` transition relation (covering
  mixed traces of `submitLeaseProof`, `checkTransaction`, `checkAfterExecution`,
  `checkModuleTransaction`, and `checkAfterModuleExecution`).
- Mode B `IExposureOracle` is modeled as a partial function (`Option Nat`), explicitly
  capturing the Theorem 3 trade-off: unconditional exit liveness holds in Mode A, whereas
  Mode B exit liveness is conditional on a non-reverting monotone exposure oracle.
- Multi-word `pinnedWordMask` ABI pinning (e.g. `0x0006` for ERC-4626 `receiver` + `owner`),
  unconditional Safe self-call blocking (`selfCallForbidden`), Safe v1.5.0 `IModuleGuard`
  parity, and beacon-anchored monotonic cooldowns (`max cooldownUntil (bTime + cooldownDuration)`).

Zero external dependencies (pure Lean 4 core). Zero `sorry`. Zero custom axioms.
-/

namespace ErcZkccp

/-- BN254 scalar field prime modulus `r` (identical to `PlonkLeaseAdapter.BN254_R` and `UltraHonkLeaseAdapter.BN254_R`). -/
def BN254_R : Nat :=
  21888242871839275222246405745257275088548364400416034343698204186575808495617

/-- `uint64.max` and safety bounds enforced by `CausalLeaseGuard.sol` v2.2. -/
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

/-- Mirror of `ICausalLeaseGuard.ReduceOnlyConstraint` (ERC-ZKCCP v2.2 multi-word bitmask). -/
structure ReduceOnlyConstraint where
  exactCalldataLength : Nat
  pinnedWordMask : Nat
  pinnedAddress : Nat
  deriving DecidableEq, Repr

def ReduceOnlyConstraint.none : ReduceOnlyConstraint :=
  { exactCalldataLength := 0, pinnedWordMask := 0, pinnedAddress := 0 }

/-- Mirror of immutable constructor configuration of `CausalLeaseGuard.sol` v2.2. -/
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

/-- Constructor validation invariants enforced at deployment (`CausalLeaseGuard.constructor` v2.2). -/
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
  genesis_bounded : cfg.beaconGenesis ≤ UINT64_MAX - MAX_LEASE_DURATION - MAX_CLOCK_SKEW
  oracle_requires_account : cfg.hasExposureOracle = true → cfg.guardedAccount ≠ 0
  reduce_only_nonzero_sel :
    ∀ target sel, cfg.callPolicies target sel = .reduceOnly → sel ≠ 0
  reduce_only_not_globally_forbidden :
    ∀ target sel, cfg.callPolicies target sel = .reduceOnly → cfg.globalForbidden sel = false
  non_reduce_only_no_constraint :
    ∀ target sel, cfg.callPolicies target sel ≠ .reduceOnly →
      cfg.reduceOnlyConstraints target sel = ReduceOnlyConstraint.none
  exact_len_ge_4 :
    ∀ target sel,
      let c := cfg.reduceOnlyConstraints target sel
      c.exactCalldataLength ≠ 0 → 4 ≤ c.exactCalldataLength
  pin_bijective :
    ∀ target sel,
      let c := cfg.reduceOnlyConstraints target sel
      c.pinnedWordMask < 65536 ∧
      (c.pinnedWordMask ≠ 0 →
        cfg.callPolicies target sel = .reduceOnly ∧
        c.pinnedAddress ≠ 0 ∧
        ∀ i, i < 16 → (c.pinnedWordMask / (2 ^ i)) % 2 = 1 → 4 + (i + 1) * 32 ≤ c.exactCalldataLength) ∧
      (c.pinnedWordMask = 0 → c.pinnedAddress = 0)

/-- Unified on-chain state of `CausalLeaseGuard.sol` v2.2:
    - Persistent storage Slots 1..3: `lastVerifiedSeq..totalCooldownLocks`
    - Cancun EIP-1153 transient slots (Mode B only): `pendingMonotonicCheck`, `preExposure`. -/
structure GuardState where
  lastVerifiedSeq : Nat
  lastBeaconRound : Nat
  lastChainHead : Nat
  leaseExpiresAt : Nat
  cooldownUntil : Nat
  totalUnlockedLeases : Nat
  totalCooldownLocks : Nat
  pendingMonotonicCheck : Bool
  preExposure : Nat
  deriving DecidableEq, Repr

/-- Genesis deployment state (fail-closed, zero active lease, zero cooldown, transient idle). -/
def GuardState.genesis : GuardState :=
  { lastVerifiedSeq := 0
    lastBeaconRound := 0
    lastChainHead := 0
    leaseExpiresAt := 0
    cooldownUntil := 0
    totalUnlockedLeases := 0
    totalCooldownLocks := 0
    pendingMonotonicCheck := false
    preExposure := 0 }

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

/-- Runtime custom errors matching `ICausalLeaseGuard.sol` v2.2 (plus `oracleReverted` modeling external Mode B revert). -/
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
  | selfCallForbidden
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
  | oracleReverted
  deriving DecidableEq, Repr

/-- Deterministic O(1) wall-clock beacon timestamp (`beaconGenesis + round * beaconPeriod`). -/
def beaconTime (cfg : Config) (round : Nat) : Nat :=
  cfg.beaconGenesis + round * cfg.beaconPeriod

/-- Exact mirror of `CausalLeaseGuard.submitLeaseProof` v2.2 (beacon-anchored monotonic cooldown). -/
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
        .ok { st with
          lastVerifiedSeq := env.seq
          lastBeaconRound := env.beaconRound
          lastChainHead := env.newChain
          leaseExpiresAt := bExpiry
          totalUnlockedLeases := st.totalUnlockedLeases + 1
        }
      else
        let beaconCoolEnd := bTime + cfg.cooldownDuration
        let nextCool := max st.cooldownUntil beaconCoolEnd
        .ok { st with
          lastVerifiedSeq := env.seq
          lastBeaconRound := env.beaconRound
          lastChainHead := env.newChain
          leaseExpiresAt := 0
          cooldownUntil := nextCool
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

/-- Parameters of Safe `ITransactionGuard.checkTransaction` / `IModuleGuard.checkModuleTransaction` v2.2.
    `wordAt i` returns the 32-byte ABI word at byte offset `4 + i * 32` (`wordAt 1` = ERC-4626 `receiver`,
    `wordAt 2` = ERC-4626 `owner`). -/
structure SafeTxCall where
  caller : Nat
  to : Nat
  value : Nat
  dataLen : Nat
  rawSelector : Nat
  wordAt : Nat → Nat
  operation : Nat
  gasPrice : Nat
  gasToken : Nat
  refundReceiver : Nat

/-- Exact mirror of `data.length >= 4 ? bytes4(data[:4]) : bytes4(0)`. -/
def effectiveSelector (tx : SafeTxCall) : Nat :=
  if tx.dataLen ≥ 4 then tx.rawSelector else 0

/-- Recursive mirror of `CausalLeaseGuard._enforceReduceOnlyCalldata` multi-word bitmask loop. -/
def checkPinnedWords : Nat → Nat → (Nat → Nat) → Nat → Except GuardError Unit
  | 0, _, _, _ => .ok ()
  | mask + 1, idx, wordAt, pinnedAddr =>
      let m := mask + 1
      if m % 2 = 1 then
        let w := wordAt idx
        if w / (2 ^ 160) ≠ 0 then
          .error .dirtyAddressBits
        else if w % (2 ^ 160) ≠ pinnedAddr then
          .error .unauthorizedRecipient
        else
          checkPinnedWords (m / 2) (idx + 1) wordAt pinnedAddr
      else
        checkPinnedWords (m / 2) (idx + 1) wordAt pinnedAddr
termination_by m => m

/-- Exact mirror of `CausalLeaseGuard._enforceReduceOnlyCalldata` v2.2. -/
def enforceReduceOnlyCalldata (c : ReduceOnlyConstraint) (tx : SafeTxCall) : Except GuardError Unit :=
  if c.exactCalldataLength ≠ 0 ∧ tx.dataLen ≠ c.exactCalldataLength then
    .error .calldataLengthMismatch
  else
    checkPinnedWords c.pinnedWordMask 0 tx.wordAt c.pinnedAddress

/-- Exact unified mirror of `CausalLeaseGuard._checkExecution` v2.2 (shared by `checkTransaction` & `checkModuleTransaction`).
    `preExpOpt` is `none` if the external Mode B oracle reverts, or `some preExp` if it returns cleanly. -/
def checkExecution
    (cfg : Config)
    (nowTs : Nat)
    (preExpOpt : Option Nat)
    (st : GuardState)
    (tx : SafeTxCall) : Except GuardError GuardState :=
  if tx.operation ≠ 0 then
    .error .delegateCallForbidden
  else if cfg.guardedAccount ≠ 0 ∧ tx.caller ≠ cfg.guardedAccount then
    .error .unauthorizedGuardCaller
  else if tx.to = tx.caller ∨ (cfg.guardedAccount ≠ 0 ∧ tx.to = cfg.guardedAccount) then
    .error .selfCallForbidden
  else if cfg.hasExposureOracle = true ∧ st.pendingMonotonicCheck = true then
    .error .nestedExecutionBlocked
  else
    let sel := effectiveSelector tx
    match classifyCall cfg tx.to sel with
    | .reduceOnly =>
        if tx.value ≠ 0 then
          .error .nonZeroValueOnReduceOnly
        else
          match enforceReduceOnlyCalldata (cfg.reduceOnlyConstraints tx.to sel) tx with
          | .error e => .error e
          | .ok () =>
              if cfg.hasExposureOracle = true then
                match preExpOpt with
                | none => .error .oracleReverted
                | some preExp => .ok { st with pendingMonotonicCheck := true, preExposure := preExp }
              else
                .ok st
    | _ =>
        match enforceExecutionPolicy cfg nowTs st tx.to sel with
        | .error e => .error e
        | .ok () => .ok st

/-- Exact mirror of `CausalLeaseGuard.checkTransaction` v2.2. -/
def checkTransaction
    (cfg : Config)
    (nowTs : Nat)
    (preExpOpt : Option Nat)
    (st : GuardState)
    (tx : SafeTxCall) : Except GuardError GuardState :=
  if tx.operation ≠ 0 then
    .error .delegateCallForbidden
  else if tx.gasPrice ≠ 0 ∨ tx.gasToken ≠ 0 ∨ tx.refundReceiver ≠ 0 then
    .error .gasRefundForbidden
  else
    checkExecution cfg nowTs preExpOpt st tx

/-- Exact mirror of `CausalLeaseGuard.checkModuleTransaction` v2.2 (Safe v1.5.0 `IModuleGuard` 0x58401ed8). -/
def checkModuleTransaction
    (cfg : Config)
    (nowTs : Nat)
    (preExpOpt : Option Nat)
    (st : GuardState)
    (tx : SafeTxCall) : Except GuardError GuardState :=
  checkExecution cfg nowTs preExpOpt st tx

/-- Exact mirror of `CausalLeaseGuard._checkAfterExecution` (shared by `checkAfterExecution` & `checkAfterModuleExecution`). -/
def checkAfterExecution
    (cfg : Config)
    (caller : Nat)
    (postExpOpt : Option Nat)
    (st : GuardState) : Except GuardError GuardState :=
  if cfg.hasExposureOracle = false then
    .ok st
  else if caller ≠ cfg.guardedAccount then
    .error .unauthorizedGuardCaller
  else if st.pendingMonotonicCheck = false then
    .ok st
  else
    match postExpOpt with
    | none => .error .oracleReverted
    | some postExp =>
        if postExp > st.preExposure then
          .error .exposureIncreased
        else
          .ok { st with pendingMonotonicCheck := false }

/-- Right-shift 256-bit `DOMAIN_TAG` Keccak digest by 3 bits (`>> 3`), matching both
    `PlonkLeaseAdapter.sol` and `UltraHonkLeaseAdapter.sol` (`uint256(digest) >> 3`). -/
def packAdapterDomain (rawDigest256 : Nat) : Nat :=
  rawDigest256 / 8

/-- Exact 7-input packed public signal tuple emitted by BOTH `PlonkLeaseAdapter` and `UltraHonkLeaseAdapter` v2.2. -/
def packAdapterSignals7 (rawDigest256 : Nat) (env : LeaseEnvelope) : List Nat :=
  [ packAdapterDomain rawDigest256
  , env.signerRoot
  , env.beaconRound
  , env.seq
  , env.prevChain
  , env.newChain
  , if env.gatePassed then 1 else 0 ]

/-- Exact canonical scalar-field & length gate of `PlonkLeaseAdapter.verifyLease` (7 inputs + 253-bit `DOMAIN_TAG >> 3`). -/
def plonkAdapterCanonicalGate (proof : ProofPayload) (env : LeaseEnvelope) : Bool :=
  decide (
    proof.byteLength = 768 ∧
    env.signerRoot < BN254_R ∧
    env.prevChain < BN254_R ∧
    env.newChain < BN254_R
  )

/-- Exact canonical scalar-field & length gate of `UltraHonkLeaseAdapter.verifyLease` v2.2 (7 inputs + 253-bit `DOMAIN_TAG >> 3`). -/
def ultraHonkAdapterCanonicalGate (proof : ProofPayload) (env : LeaseEnvelope) : Bool :=
  decide (
    proof.byteLength > 0 ∧
    env.signerRoot < BN254_R ∧
    env.prevChain < BN254_R ∧
    env.newChain < BN254_R
  )

/-- A single accepted lease transition record in an execution trace. -/
structure LeaseStep where
  nowTs : Nat
  proof : ProofPayload
  env : LeaseEnvelope
  deriving DecidableEq, Repr

/-- Unified unbounded inductive reachability relation over ALL guard entrypoints
    (`submitLeaseProof`, `checkTransaction`, `checkAfterExecution`, `checkModuleTransaction`,
    and `checkAfterModuleExecution`). `tr` records every accepted `submitLeaseProof` step. -/
inductive Reachable (cfg : Config) (verifier : VerifierOracle) :
    List LeaseStep → GuardState → Prop where
  | genesis :
      Reachable cfg verifier [] GuardState.genesis
  | submitStep {tr : List LeaseStep} {st st' : GuardState} {s : LeaseStep} :
      Reachable cfg verifier tr st →
      submitLeaseProof cfg verifier s.nowTs st s.proof s.env = .ok st' →
      Reachable cfg verifier (tr ++ [s]) st'
  | checkTxStep {tr : List LeaseStep} {st st' : GuardState} {nowTs : Nat} {preExpOpt : Option Nat} {tx : SafeTxCall} :
      Reachable cfg verifier tr st →
      checkTransaction cfg nowTs preExpOpt st tx = .ok st' →
      Reachable cfg verifier tr st'
  | checkModStep {tr : List LeaseStep} {st st' : GuardState} {nowTs : Nat} {preExpOpt : Option Nat} {tx : SafeTxCall} :
      Reachable cfg verifier tr st →
      checkModuleTransaction cfg nowTs preExpOpt st tx = .ok st' →
      Reachable cfg verifier tr st'
  | afterExecStep {tr : List LeaseStep} {st st' : GuardState} {caller : Nat} {postExpOpt : Option Nat} :
      Reachable cfg verifier tr st →
      checkAfterExecution cfg caller postExpOpt st = .ok st' →
      Reachable cfg verifier tr st'

end ErcZkccp
