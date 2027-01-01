# Causal Capability Proofs (ZK-CCP): Inverting Continuous-Host and Biometric-Telemetry Impossibility Barriers for Autonomous Vaults and AI Agents

**Category:** Cryptography / Zero-Knowledge / Execution Security / Standards (`ERC-ZKCCP`)  
**Code & Reproducible CI Audits:** https://github.com/nicholasmacaskill/verithra-public  
**Live Interactive Reference Ledger:** https://www.nicholasmacaskill.com/ledger  

---

## TL;DR

Retroactive zero-knowledge proofs over trading logs or agent execution traces run headfirst into two fundamental impossibility limits:
1. **Continuous-Host Impossibility:** A general-purpose OS cannot cryptographically prove nothing tampered with execution across a multi-week window; even Secure Enclave/TPM quotes are point-in-time.
2. **Selective-Omission / Curation Impossibility:** Proving that a local biometric/policy witness satisfied a threshold cannot prevent an operator or compromised host from pre-recording, backdating, or silently deleting failed safety checks before hashing.

We propose **Causal Capability Proofs (`ZK-CCP`)** and a draft standard (**`ERC-ZKCCP`**) that **invert verification from retroactive self-reporting to unbypassable pre-execution capability gating** enforced outside the host OS in EVM bytecode (`HonkVerifier.sol` / `RecursiveHonkVerifier.sol` + `VerithraSafeCapabilityGuard.sol`):

- **Zero-Authority Host Containment:** The trading workstation / AI-agent host holds zero unconditional signing authority to open new risk. Even under full root compromise of macOS/Linux, risk-opening transactions revert on-chain unless an unexpired capability lease was unlocked.
- **Hardware-Signed Live `zkDSP` + Drand Monotonic Anti-Deletion:** Before opening a 4-hour lease (`O(1)` runtime check, `4,319` median gas on Safe `checkTransaction`, **0 ms per-order proving latency**), an unprivileged Apple Silicon Secure Enclave `P-256` key signs raw PCM commitments bound to an unpredictable live **Drand League of Entropy (`quicknet`)** round and a strict monotonic chain (`prev_seq -> prev_seq + 1`, `prev_chain -> new_chain`). Deterministic fixed-point acoustic stability is computed directly inside Noir `1.0.0` (`97,496` gates, zero audio exposed). Failed stress checks (`gate_passed = 0`) advance the on-chain sequence and enforce a mandatory cooldown lock rather than permitting silent deletion.
- **Unconditional `reduceOnly` Exit Liveness:** Selectors classified as `REDUCE_ONLY` (`closePosition`, `withdraw`, `redeem`) **never** revert—even before any proof or during an active stress cooldown—guaranteeing the guardrail can never trap open capital. Arbitrary `delegatecall` (`operation != 0`) unconditionally reverts even under an active lease.
- **Single-Proof Cross-Domain Recursive Aggregation:** Using Noir `1.0.0` + Barretenberg `6.0.0` (`-t noir-recursive` inner -> `-t evm` outer), we recursively verify BOTH the hardware `zkDSP` proof AND the final chunk of a 9-chunk exhaustive `1,138`-transaction Polygon Mainnet MiMC-5 IVC accounting proof inside **one single `10,688 B` EVM proof** (`1,468,855` outer gates), verified in **one single `RecursiveHonkVerifier.verify()` call (`2,787,677` gas; `18,716 B` deploy size < EIP-170 `24,576 B` limit)**.

---

## Empirical Benchmarks (Reproducible on GitHub Actions `ubuntu-latest` x86_64)

| Component | Proving System / Runtime | Size / Gates | Verification Cost | Independent CI / Audit |
|---|---|---|---|---|
| 5-Domain Coupled Integrity | Universal BN254 PLONK (EF PSE Round 80) | `2,739` gates (`12` exact outputs) | `~80 ms` pure-TS browser KZG | Run `#53179349678` (bit-exact VK) |
| Polygon Sample + Finalized Head State | Noir `1.0` + BB `6.0` UltraHonk | `4,094,372` gates (`64`-block set) | `4.9 ms` native (`11.1 KB`) | Run `#53184349246` (`65/65` live blocks) |
| Domain-Blind Institutional zkTLS | Noir `1.0` + BB `6.0` UltraHonk | `104,605` gates (`16`-venue allowlist) | `7.1 ms` native (`9.2 KB`) | Run `#53184349246` (live TLS 1.3) |
| Hardware `zkDSP` Capability Gate | Apple SEP `P-256` + Drand + Noir `1.0` | `97,496` gates (`16` pub inputs) | `2.53M` EVM gas (`18,905 B` verifier) | Run `#53191573984` (`8/8` Foundry) |
| Exhaustive `1,138`-Tx Polygon IVC + Drand MPT | `9 × 232K` MiMC-5 IVC + `8 × 1.01M` MPT | `1,138` txs (`256` live blocks) | `5.9 ms` IVC / `6.1 ms` MPT | Run `#53195694410` (`256/256` live blocks) |
| **Single-Proof Recursive Master + Safe Guard** | **Noir `1.0` UltraHonk-in-UltraHonk** | **`1,468,855` gates (`10,688 B`)** | **`2.79M` EVM gas (`18,716 B` verifier; `4,319` gas/tx Safe check)** | **`14/14` Foundry EVM tests PASS** |

---

## Open Questions for Reviewers & Researchers

1. **Multi-Account / Shadow-Account Exclusion:** Pre-execution capability guards bound `100%` of capital inside the guarded Safe/vault, while off-vault personal survivorship bias requires commit-before-trade forward pre-registration (`Epoch_t` scope root committed prior to market open). Are there cleaner economic or cryptographic mechanisms for cross-venue completeness without doxxing venues?
2. **Hardware Enclave Diversity:** Our reference signer uses unprivileged Apple Silicon `CryptoKit.SecureEnclave.P256` (zero kernel extensions). Adding parallel attestation verifiers for Intel TDX / AWS Nitro (`PCR0`) and Android StrongBox / YubiKey PIV inside the same `ERC-ZKCCP` interface is straightforward—what attestation root-of-trust hierarchy does the community prefer for EIP standardization?
3. **Selector Misclassification Audits:** `REDUCE_ONLY` liveness is critical for real trading safety, but misclassifying a leverage-increasing selector as `REDUCE_ONLY` breaks containment. Should `ERC-ZKCCP` mandate immutable constructor-only `REDUCE_ONLY` registries or timelocked multi-sig rotation?

All circuits, Solidity verifiers, Foundry tests, Swift Secure Enclave signer, and GitHub Actions Sigstore receipts are open-source (MIT/CC0) in `nicholasmacaskill/verithra-public`. Feedback and adversarial break attempts welcome.
