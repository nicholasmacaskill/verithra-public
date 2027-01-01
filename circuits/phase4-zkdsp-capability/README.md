# Verithra Phase 4 — Causal Capability Gate (`verithra_zkdsp_gate` + EVM `VerithraCapabilityGuard`)

Inverts the retroactive continuous-OS and human-telemetry verification barrier into **unbypassable pre-execution cryptographic capability gating**:

1. **Apple Silicon Secure Enclave (`P-256 / secp256r1`) Hardware Signing (`sep_drand_signer.swift`):** Ordinary unprivileged user-space CryptoKit CLI (zero kernel touch, zero `sudo`, zero Keychain persistence) that signs 64 short-time acoustic frames + full raw PCM SHA-256 commitment directly in M-series hardware silicon.
2. **Live Drand League of Entropy (`quicknet`) Causal Freshness:** Binds every capture to an unpredictable public BLS12-381 randomness beacon round, defeating pre-recording and backdating.
3. **Anti-Deletion Monotonic Chain + Cooldown Lock:** Enforces `new_seq == prev_seq + 1` and `prev_chain -> new_chain` inside Noir `1.0.0` AND on-chain Solidity. Failed acoustic stress checks (`gate_passed == 0`) advance the chain and trigger a mandatory cooldown lock rather than allowing silent deletion.
4. **In-Circuit Fixed-Point `zkDSP` (`97,496` UltraHonk gates):** Computes RMS ceiling, inter-frame RMS jitter, voice-activity floor enforcement (`voiced == (rms >= 600)`), and voiced pitch-proxy ZCR variance directly inside Noir `1.0.0` — zero raw audio leaves the host.
5. **EVM Bytecode Enforcement (`HonkVerifier.sol` + `VerithraCapabilityGuard.sol`):** Real Barretenberg `6.0.0` Solidity verifier (`18,905 B`, `< 24 KB` EIP-170 deployable) wired into a zero-authority guard contract where risk-opening orders revert without an active capability lease, replays/skipped sequences revert, and `reduceOrFlattenPosition` always succeeds even under cooldown.

## Reproduce Independently (Noir 1.0.0 + Barretenberg 6.0.0 + Foundry)

```bash
cd circuits/phase4-zkdsp-capability
nargo compile
mkdir -p /tmp/recomp_zkdsp_vk
bb write_vk -t evm -b target/verithra_zkdsp_gate.json -o /tmp/recomp_zkdsp_vk
bb write_solidity_verifier -t evm -k /tmp/recomp_zkdsp_vk/vk -o /tmp/recomp_zkdsp_vk/HonkVerifier.sol
(cd evm && forge test -v && forge test --json > /tmp/phase4_forge.json)
node verify-phase4.mjs \
  --recomputed-vk /tmp/recomp_zkdsp_vk/vk \
  --recomputed-sol /tmp/recomp_zkdsp_vk/HonkVerifier.sol \
  --forge-summary /tmp/phase4_forge.json
```
