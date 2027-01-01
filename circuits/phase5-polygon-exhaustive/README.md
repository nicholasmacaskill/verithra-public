# Verithra Phase 5 — Exhaustive 1,138-Tx Polygon IVC Accounting + Live Drand-Seeded Random MPT Audit (`SZK-MPT`)

Closes the "4-fill sample vs. full season" and "what about non-baseball trades in the same wallet?" objections without exposing raw dollar amounts, live wallet addresses, or transaction hashes:

1. **Phase 5A — 9-Chunk Exhaustive Chained IVC Accounting (`baseball-ivc`, `232,746` UltraHonk gates):**
   - Covers `100%` of all `1,138` unique finalized Polygon Mainnet transactions (`962` MLB+KBO + `176` non-baseball in the exact same proxy wallet; `1,317` fill+redeem events across blocks `#83,913,240–#88,635,392`).
   - Chains private `MiMC-5` state commitments across chunks `0 → 8` (zero dollar amounts leaked), proving strict chronological block ordering, `+5.23%` MLB+KBO volume ROI, and `+31.27%` full-wallet peak-outlay ROC across all sports combined.
   - Outputs 9 proven depth-7 `MiMC-5` chunk roots that aggregate bit-exact into the `2,048`-leaf `season_merkle_root`.
2. **Phase 5B — Live Drand-Seeded Unpredictable Random Polygon Mainnet Receipt-MPT Audit (`drand-mpt`, `1,009,939` UltraHonk gates):**
   - Draws a live League of Entropy `quicknet` randomness beacon (`round #35343873`) *after* `season_merkle_root` is frozen to deterministically select `K = 8` unpredictable transactions (`SHA256(drand_randomness : season_merkle_root : nonce) % 1138`).
   - Proves full 3-level Keccak-256 RLP `receiptsRoot` MPT inclusion inside a `256`-block public Polygon anonymity set (all 256 blocks verified live on Polygon RPCs in CI) AND exact depth-11 `MiMC-5` inclusion at the Drand-demanded leaf index inside `season_merkle_root`.

## Reproduce Independently (Noir 1.0.0 + Barretenberg 6.0.0)

```bash
cd circuits/phase5-polygon-exhaustive
(cd baseball-ivc && nargo compile && mkdir -p /tmp/recomp_ivc_vk && bb write_vk -t evm -b target/verithra_baseball_ivc.json -o /tmp/recomp_ivc_vk)
(cd drand-mpt && nargo compile && mkdir -p /tmp/recomp_mpt_vk && bb write_vk -t evm -b target/verithra_drand_mpt_audit.json -o /tmp/recomp_mpt_vk)
npm install
node verify-phase5.mjs --ivc-recomputed-vk /tmp/recomp_ivc_vk/vk --mpt-recomputed-vk /tmp/recomp_mpt_vk/vk
```
