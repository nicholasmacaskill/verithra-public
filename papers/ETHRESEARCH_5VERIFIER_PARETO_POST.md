# Empirical EVM Gas, Calldata & EIP-4844 Blob DA Benchmarks Across 5 Real Solidity Verifiers (Groth16 vs. Universal PLONK vs. Noir UltraHonk)

> **Benchmark Repo (`CC0-1.0`):** [`benchmarks/zk-lease-verifier-pareto`](https://github.com/nicholasmacaskill/verithra-public/tree/main/benchmarks/zk-lease-verifier-pareto)  
> **Ubuntu CI Receipt (`github-actions[bot]`):** [Run `#53334405389`](https://github.com/nicholasmacaskill/verithra-public/actions/runs/53334405389) (`17ecd1e2eeb3`, `11/11` Foundry tests, bit-exact ARM64/x86_64 VK parity)  
> **Short Paper (PDF + LaTeX):** [`Amortizing_Recursive_ZK_EVM_Verifier_Pareto_Flocano_Labs_2027.pdf`](https://github.com/nicholasmacaskill/verithra-public/blob/main/papers/Amortizing_Recursive_ZK_EVM_Verifier_Pareto_Flocano_Labs_2027.pdf) · [`evm_zk_verifier_pareto_5way.tex`](https://github.com/nicholasmacaskill/verithra-public/blob/main/papers/latex/evm_zk_verifier_pareto_5way.tex)

---

## Why We Ran This

Most informal EVM ZK verifier comparisons mix tiny Groth16 circuits against large recursive UltraHonk workloads, ignore intrinsic tx gas and EIP-2028 calldata pricing, or mix early-reverting negative tests into Foundry gas reports—making it impossible to separate **intrinsic proof-system overhead** from **circuit complexity** and **EIP-4844 L1 blob DA fees**.

We compiled five real Solidity `0.8.27` verifiers (`evm_version = cancun`, `optimizer = true`, `runs = 200`, `via_ir = false`) inside one Foundry workspace (`Circom 2.1.6` / `snarkjs 0.8.1` / `Noir 1.0.0` / `Barretenberg 6.0.0`), isolating genuine-only gas inside `LeaseVerifierGasBench` (`min == median == max`) while `LeaseVerifierParetoTest` enforces public-input tamper, proof-byte tamper, and `>= BN254_R` aliasing rejection across all 5 backends and both ERC-ZKCCP adapters:
- **Tier A (Identical 7-Public-Input 110-Round BN254 MiMC-5 Circuit with 16-bit/64-bit range checks, bit-for-bit identical 7 BN254 public inputs asserted in Solidity):** `Groth16` vs. `Universal BN254 PLONK` (EF PSE Round-80 SRS) vs. `Canonical 7-Input Noir UltraHonk` (`4,219` gates).
- **Tier B (Rich Non-Native & Recursive Scaling Frontier):** `Direct Noir UltraHonk` (`97,496` gates, in-circuit P-256 ECDSA + DSP) vs. `Recursive UltraHonk-in-UltraHonk` (`1,477,871` outer gates binding all `26/26` inner public inputs across `24` outer inputs).

---

## Measured Foundry EVM Table (`Solc 0.8.27`, Isolated Valid-Only Benchmarks)

| Tier | Solidity Verifier Backend | Deploy Size | Deploy Gas | Proof / Tx Calldata | Verify Gas (Exact) | EIP-4844 Blob DA / Lease (1 / 20 / 100 gwei) | Base L2 + 100g Blob (N=1 → 1000) |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| **A (7-in)** | Groth16 (MiMC-5 CRS floor) | 1,937 B | 465,886 | 256 B / 484 B | **228,804** (`1.00×`) | `$0.0020 / $0.0399 / $0.199` | `$0.215 → $0.00047` |
| **A (7-in)** | Universal PLONK (EF PSE R80) | 7,012 B | 1,563,336 | 768 B / 996 B | **265,536** (`1.16×`) | `$0.0036 / $0.0716 / $0.358` | `$0.376 → $0.00064` |
| **A (7-in)** | **Canonical Noir UltraHonk (4,219g)** | 18,463 B | 3,973,509 | 7,616 B / 7,972 B | **2,269,992** (`9.92×`) | `$0.0252 / $0.504 / $2.52` | `$2.66 → $0.00292` |
| **B (Rich)** | Direct Noir UltraHonk (97.5Kg P-256) | 18,905 B | 4,068,817 | 9,152 B / 9,796 B | **2,526,938** (`11.04×`) | `$0.0308 / $0.617 / $3.08` | `$3.25 → $0.00350` |
| **B (Rich)** | Recursive UltraHonk (1.48Mg, 24-in) | 18,716 B | 4,027,955 | 10,688 B / 11,588 B | **2,801,845** (`12.25×`) | `$0.0364 / $0.728 / $3.64` | `$3.82 → $0.00408` |

*EIP-4844 L1 blob DA uses full ABI tx calldata + `160 B` L2 RLP framing scaled by the exact BLS12-381 usable-byte ratio (`131,072 / 126,976`) at `ETH = $3,000` (uncompressed conservative bound). Execution curves include `21,000` intrinsic tx gas, exact EIP-2028 zero (`4g`) / non-zero (`16g`) tx calldata gas, and `4,319` warm guard gas/action.*

---

## Three Sharp Empirical Takeaways

1. **Intrinsic UltraHonk EVM floor is `8.55×` Universal PLONK on the exact same 7-input 110-round MiMC-5 circuit.** Even at `4,219` gates, Barretenberg 6.0 EVM UltraHonk (`2,269,992` gas, `7,616 B` proof / `7,972 B` tx calldata) costs `8.55×` Universal PLONK (`265,536` gas, `768 B` / `996 B`) due to Keccak Sumcheck + Shplemini folding rounds. For small L1 scalar-field predicates, Universal PLONK over EF PSE Round-80 strictly dominates (zero local toxic waste for only `+16.1%` over Groth16).
2. **UltraHonk scales sub-logarithmically once you cross into non-native/recursive workloads:** Growing the Noir circuit **23.1×** (`4,219 → 97,496` gates, adding native P-256 ECDSA + DSP) adds only **`+11.3%`** verify gas (`2.27M → 2.53M`). Growing **350×** (`1,477,871` outer recursive gates verifying 2 heterogeneous inner domains and constraining all `26/26` inner public inputs) adds only **`+23.4%`** over the 7-input UltraHonk floor while cutting 2-domain execution cost by **`-44.6%`** vs. two Direct UltraHonk calls (`2.80M` vs. `5.05M`).
3. **During EIP-4844 blob-fee spikes (`100 gwei`), L1 DA dominates L2 execution by `>20×`:** Posting a `11,588 B` Recursive UltraHonk tx (`12,127` effective blob bytes) costs **`$3.64/lease`** in L1 blob DA versus only `$0.180` in Base L2 execution (`$3.82` combined). Under `100 gwei` blob congestion, Universal PLONK (`$0.376/lease` combined) is **`10.1×` cheaper per lease on L2s** than Recursive UltraHonk; session amortization (`N >= 100` actions/lease) brings Recursive UltraHonk's combined L2 cost down to `$0.038/action` (`$0.0041` at `N = 1,000`), while an outer Groth16/PLONK wrapper remains optimal for low-`N` L1 or high-DA-fee leases.

---

## 1-Command Local Reproduction

```bash
git clone https://github.com/nicholasmacaskill/verithra-public.git
cd verithra-public/benchmarks/zk-lease-verifier-pareto/evm
forge test -vv && forge test --match-contract LeaseVerifierGasBench --gas-report
```

Curious whether anyone has benchmarked Barretenberg `evm-no-zk` or Honk-wrapped-in-Groth16 (`gnark` / `rapidsnark` outer wrapper) on this same 7-input MiMC-5 vs. 1.48M-gate frontier—happy to add a Row 6 PR if someone wants to contribute an outer-Groth16 wrapper measurement.
