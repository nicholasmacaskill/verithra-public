# Verithra Phase 3 — Noir UltraHonk On-Chain Origin & Domain-Blind zkTLS Proofs

Two open-source **Noir 1.0 + Barretenberg UltraHonk (`bb v0.82.2`)** circuits closing the **Data Origin (Oracle)** boundary with **zero local circuit-specific toxic waste**:

## Phase 3A · Polygon Mainnet Receipt-MPT & Account State-MPT (`polygon-mpt-ultrahonk`)
- **What it proves on-chain without revealing the live wallet address, tx hashes, or exact fill blocks:**
  1. **Single Veiled Wallet Pre-Registration Commitment:** `keccak256(veiled_wallet || wallet_salt) == wallet_commitment`.
  2. **Finalized Head Account-State MPT Proof (`eth_getProof`, depth 9):** Walks all 9 real Keccak-256 Ethereum state-trie nodes up to finalized Polygon Mainnet Block `100081938` `stateRoot`, binding `keccak256(veiled_wallet)` trailing key bytes and asserting `codeHash != EMPTY_CODE_HASH` (authentic deployed Polymarket proxy contract).
  3. **Four Multi-Month Polymarket Receipt MPT Proofs (March, April, May, June 2026):**
     - Proves private inclusion of each fill block inside a **64-block public Polygon Anonymity-Set Merkle Tree** (`4` real fill blocks blended with `60` real neighboring blocks, all `65` blocks independently verified live against Polygon RPCs in GitHub Actions!).
     - Enforces strict chronological progression across the 2026 baseball season (`block[0] < block[1] < block[2] < block[3]`).
     - Walks full 3-level Keccak-256 RLP receipt MPT branches up to each block's finalized `receiptsRoot`.
     - Asserts EIP-1559 succeeded status (`0x01`), official Polymarket CTF/Exchange emitter (`0x94 || contract`), and indexed log topic (`0xa0 || 12x0x00 || veiled_wallet`) inside the same log.

## Phase 3B · Domain-Blind Institutional zkTLS (`zktls-venue-blind-ultrahonk`)
- **Research Contribution:** Standard TLSNotary proofs leak the broker API hostname (`CN/SAN`), violating prop-desk / institutional OpSec. This circuit verifies the Notary's **secp256k1 ECDSA** signature over the canonical selectively-redacted TLS transcript inside UltraHonk while proving `sha256(server_hostname)` belongs to a public **16-venue SHA-256 Merkle Allowlist** without revealing *which* venue matched.
- **Honest Provenance Scope:** Currently verified end-to-end against a real live TLS 1.3 X.509 handshake using a reproducible CI test Notary key; swaps directly to a live third-party TLSNotary (`tlsn`) prop-broker session via `--mode operator-broker --attestation <tlsn.json>` with zero circuit modifications.

## Reproduce Independently (Zero Trust in Operator)

```bash
git clone https://github.com/nicholasmacaskill/verithra-public.git
cd verithra-public/circuits/phase3-ultrahonk
npm install
node verify-phase3.mjs
```
