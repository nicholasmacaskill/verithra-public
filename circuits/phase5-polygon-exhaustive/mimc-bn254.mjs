// Verithra MiMC-5 (110 rounds, Miyaguchi-Preneel over BN254 Fr) — bit-exact mirror of mimc.nr
import crypto from "node:crypto";

export const BN254_FR = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;
export const MIMC_ROUNDS = 110;

export const MIMC_C = Array.from({ length: MIMC_ROUNDS }, (_, i) => {
  const h = crypto.createHash("sha256").update(`VERITHRA_MIMC5_BN254_ROUND_${i}`).digest("hex");
  return BigInt("0x" + h) % BN254_FR;
});

function modFr(x) {
  const r = x % BN254_FR;
  return r >= 0n ? r : r + BN254_FR;
}

export function mimcPermute(xIn, k) {
  let x = modFr(xIn);
  const key = modFr(k);
  for (let i = 0; i < MIMC_ROUNDS; i++) {
    const t = modFr(x + key + MIMC_C[i]);
    const t2 = modFr(t * t);
    const t4 = modFr(t2 * t2);
    x = modFr(t4 * t);
  }
  return modFr(x + key);
}

export function mimcHash2(a, b) {
  return modFr(mimcPermute(a, b) + modFr(a) + modFr(b));
}

export function mimcHashMany(arr) {
  let acc = BigInt(arr.length);
  for (const x of arr) {
    acc = mimcHash2(acc, BigInt(x));
  }
  return acc;
}

export function txLeafField(txHashHex, blockNumber, txIndex, buyMicro, proceedsMicro, isBaseball) {
  const clean = txHashHex.replace(/^0x/, "");
  const txHi = BigInt("0x" + clean.slice(0, 32));
  const txLo = BigInt("0x" + clean.slice(32, 64));
  const txId = mimcHash2(txHi, txLo);
  const meta1 = (BigInt(blockNumber) << 20n) + (BigInt(txIndex) << 4n) + (isBaseball ? 1n : 0n);
  const meta2 = (BigInt(buyMicro) << 64n) + BigInt(proceedsMicro);
  const metaId = mimcHash2(meta1, meta2);
  return mimcHash2(txId, metaId);
}

export function buildMimcMerkle(leaves, depth) {
  const size = 1 << depth;
  const level0 = Array.from({ length: size }, (_, i) => (i < leaves.length ? BigInt(leaves[i]) : 0n));
  const levels = [level0];
  for (let d = 0; d < depth; d++) {
    const prev = levels[d];
    const next = [];
    for (let i = 0; i < prev.length; i += 2) {
      next.push(mimcHash2(prev[i], prev[i + 1]));
    }
    levels.push(next);
  }
  return { root: levels[depth][0], levels };
}
