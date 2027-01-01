# Live Polygon Mainnet Canary Deployment & Adversarial Challenge Runbook

> **Strict Trading Isolation Rule:** NEVER reuse any live trading wallet or Polymarket proxy key.
> Fund a brand-new, isolated burner EOA with ~$5 POL strictly for public Polygonscan verification.

## 1. Estimated Polygon Mainnet Deployment & Verification Cost
- `RecursiveHonkVerifier.sol` (`18,716 B`): `~4,027,979` gas (~$0.06 at 30 gwei POL)
- `VerithraSafeCapabilityGuard.sol` (`5,297 B`): `~1,027,894` gas (~$0.015)
- `submitRecursiveCapabilityProof(...)` (1-call recursive verification of BOTH Apple Silicon SEP `zkDSP` + `1,138`-tx Polygon IVC): `~3,056,120` gas (~$0.045)
- `checkTransaction(...)` runtime Safe Guard check: `~4,319` median gas (~$0.00006)
- **Total full live mainnet deploy + demonstration cost: < $0.25.**

## 2. Deploy & Verify on Polygon Mainnet (or Polygon Amoy Testnet First)

```bash
export CANARY_PRIVATE_KEY="0x..." # Brand-new isolated burner key ONLY
export POLYGON_RPC_URL="https://polygon-bor-rpc.publicnode.com"
export POLYGONSCAN_API_KEY="..."

cd scripts/verithra-ultrahonk/capability-guard-evm

# 1. Deploy RecursiveHonkVerifier
forge create src/RecursiveHonkVerifier.sol:RecursiveHonkVerifier \
  --rpc-url "$POLYGON_RPC_URL" \
  --private-key "$CANARY_PRIVATE_KEY" \
  --verify --etherscan-api-key "$POLYGONSCAN_API_KEY"

# 2. Deploy VerithraSafeCapabilityGuard pointing at the verified RecursiveHonkVerifier
#    (using exact zkdsp_vk_hash, ivc_vk_hash, and sep_pubkey_sha256 from verithra-ccp-recursive-master.json)
```

## 3. Public Mainnet Proof Sequence (Produces Permanent Polygonscan Tx Hashes)
1. **Before Proof:** Call `enforceExecutionPolicy(target, openPosition)` -> reverts on-chain (`CapabilityLeaseInactive`).
2. **Unconditional Exit Liveness:** Call `enforceExecutionPolicy(target, closePosition)` -> succeeds on-chain even while locked!
3. **Single-Call Recursive Unlock:** Submit `public/zk/verithra-ccp-recursive-master.json` (`10,688 B` proof + `14` public inputs) to `submitRecursiveCapabilityProof(...)` -> emits `CapabilityLeaseUnlocked` on Polygonscan!
4. **Post-Unlock Execution:** Call `enforceExecutionPolicy(target, openPosition)` -> succeeds (`~4.3K` gas).
5. **DelegateCall Containment:** Attempt `checkTransaction(..., operation=1)` -> reverts (`DelegateCallForbidden`).
