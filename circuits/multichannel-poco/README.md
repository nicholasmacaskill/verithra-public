# Verithra Multi-Channel Coupled Integrity (`ZK-PoCO v2.0` — Universal PLONK)

Independent, open-source zero-knowledge verification kit for the live **[Verified ZK Proof Ledger](https://www.nicholasmacaskill.com/ledger)**.

## Three-Layer Trust Architecture

| Layer | Status | How to Independently Audit |
|---|---|---|
| **1. Trusted Setup (Zero Local Toxic Waste)** | **Trustless Universal MPC** | Compiled with Universal BN254 PLONK directly over the **Ethereum Foundation PSE Perpetual Powers of Tau (Round 80)** (`ppot_0080_12.ptau`, 80+ independent global MPC contributors). Zero prover-controlled circuit setup trapdoor. |
| **2. Open Circuit & Verifying Key Auditability** | **Bit-Exact Reproducible** | Full 450-line [`verithra_multichannel.circom`](./verithra_multichannel.circom) (`1,603` R1CS constraints / `2,739` PLONK gates) is published in full. Recompiling from source against `ppot_0080_12.ptau` reproduces `verifying_key` SHA-256 bit-for-bit on GitHub Actions CI. |
| **3. Per-Channel Data Origin** | **Mixed · Honestly Scoped** | **13 GitHub Actions Sigstore CI receipts** are independently fetched from GitHub across 4 public repositories and re-hashed directly against `public_signals[10]`. Off-chain prop trades (224 trades, 45d) and N=1 GlassMetric vocal observations enter via local hash-chained exports (**zkTLS / TLSNotary** broker notarization and **Polygon block-header Merkle proofs** are Phase-2 origin upgrades). |

## 12 Exact Realized Public Signals

| Index | Signal | Value | Meaning |
|---:|---|---|---|
| `0` | `master_root` | `bn254fr:0136035b...` | Cubic-sponge commitment across all 82 private witness fields |
| `1` | `prop_trade_count` | `224` | Unbroken monotonic closed prop trades (45-day post-hardening epoch, Dec 21 `-11.56R` week preserved intact) |
| `2` | `prop_net_milli_r` | `75397` | Exact realized net expectancy (`+75.40R` normalized to median loss) |
| `3` | `prop_pf_bps` | `16400` | Exact nearest-0.01 realized Profit Factor (`1.64x`, hurdle `>= 1.50x`) |
| `4` | `prop_max_dd_limit_mr` | `35000` | Weekly drawdown corridor ceiling (`<= 35.00R`) |
| `5` | `baseball_markets` | `429` | 2026 MLB + KBO on-chain settled markets (`135W-294L`, `1,037` Polygon CLOB fills, `0.0%` drift) |
| `6` | `baseball_roc_bps` | `11870` | Exact realized return on peak deployed capital (`+118.7%`) |
| `7` | `glassmetric_observer_bps` | `8000` | Exact December Detached Observer share (`80.0%`, `>= 75.0%` floor) |
| `8` | `glassmetric_reactive_bps` | `800` | Exact December Reactive share (`8.0%`, `<= 10.0%` cap) |
| `9` | `hostperimeter_mutants` | `54` | Exact Tier-8 Fleet Crucible mutants killed (`54/54`, `>= 50` floor) |
| `10` | `ci_receipts_digest` | `4434418321...` | SHA-256 -> BN254 `Fr` anchor of 13 live GitHub Actions Sigstore receipts |
| `11` | `coupled_clean_weeks` | `7` | Cross-channel temporal coupling (`7/7` weeks with Host x Mind x Code active; 0 unguarded trades) |

## Reproduce Independently (Zero Trust in Operator)

```bash
git clone https://github.com/nicholasmacaskill/verithra-public.git
cd verithra-public/circuits/multichannel-poco
npm install

# 1. Verify published proof + 13 live external GitHub CI receipts + 6 tamper rejections
node verify.mjs

# 2. Full from-source VK reproducibility check against EF PSE Round 80 PTAU
curl -fsSL https://pse-trusted-setup-ppot.s3.eu-central-1.amazonaws.com/pot28_0080/ppot_0080_12.ptau -o /tmp/ppot_0080_12.ptau
circom verithra_multichannel.circom --prime bn128 --r1cs -o /tmp
npx snarkjs plonk setup /tmp/verithra_multichannel.r1cs /tmp/ppot_0080_12.ptau /tmp/recomputed.zkey
npx snarkjs zkey export verificationkey /tmp/recomputed.zkey /tmp/recomputed_vk.json
node verify.mjs --recomputed-vk /tmp/recomputed_vk.json
```
