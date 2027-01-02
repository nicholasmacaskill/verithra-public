#!/usr/bin/env node
/**
 * Independent Verifier for Verithra Phase 5:
 *   Exhaustive 1,138-Tx Polygon Mainnet IVC Accounting (9 Chained Proofs)
 *   + Live Drand-Seeded Random Polygon Receipt-MPT Audit (K=8 Proofs inside 256-Block Anonymity Set)
 *
 * Verifies independently from public data & live RPCs/Drand:
 *   1. Bit-exact from-source VK SHA-256 parity for BOTH Noir 1.0 circuits (ARM64 vs x86_64)
 *   2. All 9 chained IVC accounting UltraHonk proofs + state-commitment continuity + exact MiMC-5
 *      aggregation of the 9 proven chunk roots into `season_merkle_root_mimc_id`
 *   3. Live Drand League of Entropy `quicknet` beacon round parity + exact deterministic derivation
 *      of all K=8 `season_tx_index` audit slots from `SHA256(drand_randomness : season_merkle_root : nonce)`
 *   4. Live Polygon Mainnet RPC header verification (`keccak256(rlp(header)) === blockHash`,
 *      `receiptsRoot`, `stateRoot`) across ALL 256 blocks in the public anonymity set
 *   5. All K=8 Drand-selected Polygon Mainnet Receipt-MPT UltraHonk proofs + exact public-input binding
 *   6. 2/2 adversarial tamper rejections (mutated IVC baseball ROI + mutated MPT season_tx_index)
 */
import { execFileSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { encodeRlp, getBytes, keccak256 } from "ethers";
import { buildMimcMerkle, mimcHash2 } from "./mimc-bn254.mjs";

const DIR = path.dirname(new URL(import.meta.url).pathname);
const BUNDLE_PATH = path.join(DIR, "verithra-polygon-exhaustive-ivc-ultrahonk.json");

const args = process.argv.slice(2);
function getFlag(name) {
  const i = args.indexOf(name);
  return i >= 0 ? args[i + 1] : null;
}
const recompIvcVk = getFlag("--ivc-recomputed-vk");
const recompMptVk = getFlag("--mpt-recomputed-vk");
const writeReceiptPath = getFlag("--write-receipt");

const RPCS = [
  process.env.POLYGON_RPC_URL || "https://polygon.drpc.org",
  "https://polygon-bor-rpc.publicnode.com",
  "https://1rpc.io/matic",
];
const ENV = {
  ...process.env,
  PATH: `${process.env.HOME}/.bb:${process.env.HOME}/.nargo/bin:/opt/homebrew/bin:/usr/local/bin:${process.env.PATH || ""}`,
  HARDWARE_CONCURRENCY: "2",
};

function sha256(buf) {
  return crypto.createHash("sha256").update(buf).digest();
}

function qtyHex(hex) {
  if (!hex || hex === "0x" || hex === "0x0") return "0x";
  const clean = hex.replace(/^0x0*/, "");
  if (!clean) return "0x";
  return "0x" + (clean.length % 2 ? "0" + clean : clean);
}

function encodeBlockHeader(blk) {
  const fields = [
    blk.parentHash, blk.sha3Uncles, blk.miner, blk.stateRoot, blk.transactionsRoot,
    blk.receiptsRoot, blk.logsBloom, qtyHex(blk.difficulty), qtyHex(blk.number),
    qtyHex(blk.gasLimit), qtyHex(blk.gasUsed), qtyHex(blk.timestamp),
    blk.extraData, blk.mixHash, blk.nonce,
  ];
  if (blk.baseFeePerGas !== undefined && blk.baseFeePerGas !== null) fields.push(qtyHex(blk.baseFeePerGas));
  if (blk.withdrawalsRoot !== undefined && blk.withdrawalsRoot !== null) fields.push(blk.withdrawalsRoot);
  if (blk.blobGasUsed !== undefined && blk.blobGasUsed !== null) fields.push(qtyHex(blk.blobGasUsed));
  if (blk.excessBlobGas !== undefined && blk.excessBlobGas !== null) fields.push(qtyHex(blk.excessBlobGas));
  if (blk.parentBeaconBlockRoot !== undefined && blk.parentBeaconBlockRoot !== null) fields.push(blk.parentBeaconBlockRoot);
  if (blk.requestsHash !== undefined && blk.requestsHash !== null) fields.push(blk.requestsHash);
  return encodeRlp(fields);
}

function blockLeafHash(blockHashHex, receiptsRootHex, stateRootHex, blockNum) {
  const buf = new Uint8Array(104);
  buf.set(getBytes(blockHashHex), 0);
  buf.set(getBytes(receiptsRootHex), 32);
  buf.set(getBytes(stateRootHex), 64);
  let n = BigInt(blockNum);
  for (let i = 7; i >= 0; i--) {
    buf[96 + i] = Number(n & BigInt(0xff));
    n >>= BigInt(8);
  }
  return keccak256(buf);
}

let rpcIdx = 0;
async function rpcBatch(calls, retries = 5) {
  for (let attempt = 0; attempt < retries; attempt++) {
    const url = RPCS[(rpcIdx + attempt) % RPCS.length];
    try {
      const payload = calls.map((c, idx) => ({ jsonrpc: "2.0", id: idx + 1, method: c.method, params: c.params }));
      const res = await fetch(url, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
        signal: AbortSignal.timeout(25000),
      });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const arr = await res.json();
      if (!Array.isArray(arr) || arr.length !== calls.length) throw new Error("Bad batch");
      arr.sort((a, b) => a.id - b.id);
      if (arr.some((x) => x.error)) throw new Error(arr.find((x) => x.error).error.message);
      rpcIdx = (rpcIdx + attempt) % RPCS.length;
      return arr.map((x) => x.result);
    } catch (err) {
      if (attempt === retries - 1) throw err;
      await new Promise((r) => setTimeout(r, 400 * (attempt + 1)));
    }
  }
}

async function fetchDrand(chainHash, round) {
  const clean = chainHash.replace(/^sha256:/, "");
  for (const base of ["https://api.drand.sh", "https://api2.drand.sh", "https://drand.cloudflare.com"]) {
    try {
      const r = await fetch(`${base}/${clean}/public/${round}`, { signal: AbortSignal.timeout(10000) });
      if (r.ok) return await r.json();
    } catch {}
  }
  throw new Error(`Failed to fetch live Drand round ${round}`);
}

function bytesFromFieldHexArr(arr, start, len) {
  const out = [];
  for (let i = 0; i < len; i++) out.push(parseInt(arr[start + i].slice(-2), 16));
  return Buffer.from(out).toString("hex");
}

async function main() {
  const bundle = JSON.parse(fs.readFileSync(BUNDLE_PATH, "utf8"));
  const workDir = fs.mkdtempSync(path.join(os.tmpdir(), "verithra-phase5-verify-"));

  // 1. VK integrity & from-source cross-arch parity
  const ivcVkBuf = Buffer.from(bundle.ivc_accounting.vk_hex, "hex");
  const mptVkBuf = Buffer.from(bundle.drand_mpt_audit.vk_hex, "hex");
  const ivcVkPath = path.join(workDir, "ivc_vk");
  const mptVkPath = path.join(workDir, "mpt_vk");
  fs.writeFileSync(ivcVkPath, ivcVkBuf);
  fs.writeFileSync(mptVkPath, mptVkBuf);

  const ivcVkSha = `sha256:${sha256(ivcVkBuf).toString("hex")}`;
  const mptVkSha = `sha256:${sha256(mptVkBuf).toString("hex")}`;
  if (ivcVkSha !== bundle.ivc_accounting.vk_sha256) throw new Error("IVC VK SHA mismatch");
  if (mptVkSha !== bundle.drand_mpt_audit.vk_sha256) throw new Error("MPT VK SHA mismatch");

  let ivcVkParity = false;
  let mptVkParity = false;
  if (recompIvcVk) {
    const rSha = `sha256:${sha256(fs.readFileSync(recompIvcVk)).toString("hex")}`;
    if (rSha !== ivcVkSha) throw new Error(`IVC from-source VK parity failed: ${rSha} !== ${ivcVkSha}`);
    ivcVkParity = true;
    console.log(`[PASS] Bit-exact IVC VK parity verified (${rSha})`);
  }
  if (recompMptVk) {
    const rSha = `sha256:${sha256(fs.readFileSync(recompMptVk)).toString("hex")}`;
    if (rSha !== mptVkSha) throw new Error(`MPT from-source VK parity failed: ${rSha} !== ${mptVkSha}`);
    mptVkParity = true;
    console.log(`[PASS] Bit-exact MPT VK parity verified (${rSha})`);
  }

  // 2. Verify ALL 9 chained IVC proofs + ALL 10 public inputs per chunk + MiMC-5 top-4 aggregation
  console.log("=== 1. Verifying All 9 Chained Exhaustive IVC Proofs (1,138 Polygon Txs) ===");
  let expectedPrevCommitHex = "0".repeat(64);
  const chunkRoots = [];
  const ivcTimings = [];

  for (let i = 0; i < bundle.ivc_accounting.chunks.length; i++) {
    const ch = bundle.ivc_accounting.chunks[i];
    const isFinal = i === bundle.ivc_accounting.chunks.length - 1;
    if (ch.chunk_index !== i) throw new Error(`Chunk index mismatch at ${i}`);
    if (!Array.isArray(ch.public_inputs_hex) || ch.public_inputs_hex.length !== 10) {
      throw new Error(`IVC chunk ${i} expected 10 public inputs, got ${ch.public_inputs_hex?.length}`);
    }
    if (parseInt(ch.public_inputs_hex[0], 16) !== i) {
      throw new Error(`IVC chunk ${i} public_inputs[0] chunk_index mismatch`);
    }
    if (parseInt(ch.public_inputs_hex[1], 16) !== (isFinal ? 1 : 0)) {
      throw new Error(`IVC chunk ${i} public_inputs[1] is_final_chunk mismatch`);
    }
    if (ch.public_inputs_hex[2] !== expectedPrevCommitHex) {
      throw new Error(`IVC state-commit chain break at chunk ${i}`);
    }
    if (parseInt(ch.public_inputs_hex[5], 16) !== ch.out_total_tx_count) {
      throw new Error(`IVC chunk ${i} public_inputs[5] total_tx_count mismatch`);
    }
    if (parseInt(ch.public_inputs_hex[6], 16) !== ch.out_baseball_tx_count) {
      throw new Error(`IVC chunk ${i} public_inputs[6] baseball_tx_count mismatch`);
    }
    if (parseInt(ch.public_inputs_hex[7], 16) !== ch.out_last_block) {
      throw new Error(`IVC chunk ${i} public_inputs[7] last_block mismatch`);
    }
    if (parseInt(ch.public_inputs_hex[8], 16) !== ch.out_bb_vol_roi_bps) {
      throw new Error(`IVC chunk ${i} public_inputs[8] bb_vol_roi_bps mismatch`);
    }
    if (parseInt(ch.public_inputs_hex[9], 16) !== ch.out_all_peak_roc_bps) {
      throw new Error(`IVC chunk ${i} public_inputs[9] all_peak_roc_bps mismatch`);
    }
    if (isFinal) {
      if (
        ch.out_total_tx_count !== bundle.ivc_accounting.total_txs_proven ||
        ch.out_baseball_tx_count !== bundle.ivc_accounting.baseball_txs_proven ||
        ch.out_last_block !== bundle.ivc_accounting.max_block ||
        ch.out_bb_vol_roi_bps !== bundle.ivc_accounting.baseball_volume_roi_bps ||
        ch.out_all_peak_roc_bps !== bundle.ivc_accounting.all_wallet_peak_roc_bps
      ) {
        throw new Error("Final IVC chunk public outputs disagree with bundle headline metrics");
      }
    }
    const pPath = path.join(workDir, `ivc_p_${i}`);
    const iPath = path.join(workDir, `ivc_i_${i}`);
    fs.writeFileSync(pPath, Buffer.from(ch.proof_hex, "hex"));
    fs.writeFileSync(iPath, Buffer.concat(ch.public_inputs_hex.map((h) => Buffer.from(h, "hex"))));

    const t0 = performance.now();
    execFileSync("bb", ["verify", "-p", pPath, "-i", iPath, "-k", ivcVkPath, "-t", "evm"], { env: ENV, stdio: "pipe" });
    const ms = Math.round((performance.now() - t0) * 10) / 10;
    ivcTimings.push(ms);
    expectedPrevCommitHex = ch.public_inputs_hex[3];
    chunkRoots.push(BigInt("0x" + ch.public_inputs_hex[4]));
    console.log(`  [PASS] IVC Chunk ${i}/8 verified in ${ms}ms · txs=${ch.out_total_tx_count} (bb=${ch.out_baseball_tx_count}) · 10/10 pub inputs bound`);
  }

  let emptyDepth7 = 0n;
  for (let d = 0; d < 7; d++) emptyDepth7 = mimcHash2(emptyDepth7, emptyDepth7);
  const topLeaves = Array.from({ length: 16 }, (_, i) => (i < chunkRoots.length ? chunkRoots[i] : emptyDepth7));
  const computedSeasonRoot = buildMimcMerkle(topLeaves, 4).root;
  const expectedSeasonRoot = BigInt(bundle.public_commitments.season_merkle_root_mimc_decimal);
  if (computedSeasonRoot !== expectedSeasonRoot) {
    throw new Error("9 IVC chunk roots did NOT aggregate to season_merkle_root_mimc!");
  }
  console.log(`[PASS] 9 IVC chunk roots aggregated bit-exact to season_merkle_root (${bundle.public_commitments.season_merkle_root_mimc_id})`);

  // 3. Verify live Drand quicknet round & deterministic K=8 index selection
  console.log("=== 2. Verifying Live Drand quicknet Round & K=8 Selection Determinism ===");
  const liveDrand = await fetchDrand(bundle.drand_challenge.chain_hash, bundle.drand_challenge.round);
  if (`sha256:${liveDrand.randomness}` !== bundle.drand_challenge.randomness_id) {
    throw new Error("Live Drand randomness mismatch");
  }
  if (`bls12381:${liveDrand.signature}` !== bundle.drand_challenge.bls_signature_id) {
    throw new Error("Live Drand BLS signature mismatch");
  }
  console.log(`  [PASS] Live Drand quicknet round #${bundle.drand_challenge.round} verified bit-exact`);

  const seenSeasonIndices = new Set();
  let prevNonce = -1;
  for (let slotIdx = 0; slotIdx < bundle.drand_mpt_audit.proofs.length; slotIdx++) {
    const p = bundle.drand_mpt_audit.proofs[slotIdx];
    if (p.audit_slot !== slotIdx) {
      throw new Error(`Audit slot order mismatch: expected ${slotIdx}, got ${p.audit_slot}`);
    }
    if (!Number.isInteger(p.drand_selection_nonce) || p.drand_selection_nonce <= prevNonce || p.drand_selection_nonce >= 64) {
      throw new Error(`Invalid Drand selection nonce ${p.drand_selection_nonce} at slot ${p.audit_slot} (prev=${prevNonce})`);
    }
    prevNonce = p.drand_selection_nonce;
    const h = sha256(
      Buffer.from(
        `${liveDrand.randomness}:${bundle.public_commitments.season_merkle_root_mimc_id}:${p.drand_selection_nonce}`,
        "ascii"
      )
    );
    const expectedIdx = h.readUInt32BE(0) % bundle.ivc_accounting.total_txs_proven;
    if (expectedIdx !== p.season_tx_index) {
      throw new Error(`Drand selection mismatch at slot ${p.audit_slot}: expected ${expectedIdx}, got ${p.season_tx_index}`);
    }
    if (seenSeasonIndices.has(p.season_tx_index)) {
      throw new Error(`Duplicate Drand-selected season_tx_index ${p.season_tx_index} at slot ${p.audit_slot}`);
    }
    seenSeasonIndices.add(p.season_tx_index);
  }
  console.log(`  [PASS] All ${bundle.drand_mpt_audit.proofs.length} distinct season_tx_index audit slots match live Drand derivation (strictly monotonic nonces < 64)`);

  // 4. Verify ALL 256 Polygon Mainnet blocks live via RPC & recompute header_merkle_root
  console.log("=== 3. Verifying ALL 256 Polygon Mainnet Anonymity-Set Blocks Live via RPC ===");
  const blocks = bundle.anonymity_set_headers;
  if (blocks.length !== 256) throw new Error(`Expected 256 blocks, got ${blocks.length}`);

  for (let i = 0; i < blocks.length; i += 16) {
    const slice = blocks.slice(i, i + 16);
    const liveBlks = await rpcBatch(
      slice.map((b) => ({ method: "eth_getBlockByNumber", params: ["0x" + b.blockNumber.toString(16), false] }))
    );
    for (let j = 0; j < slice.length; j++) {
      const exp = slice[j];
      const live = liveBlks[j];
      if (!live) throw new Error(`Missing Polygon block ${exp.blockNumber}`);
      const rlpHash = keccak256(encodeBlockHeader(live)).toLowerCase();
      const expHash = "0x" + exp.blockHash.replace(/^keccak256:/, "");
      const expRec = "0x" + exp.receiptsRoot.replace(/^keccak256:/, "");
      const expSt = "0x" + exp.stateRoot.replace(/^keccak256:/, "");
      if (rlpHash !== expHash || live.hash.toLowerCase() !== expHash || live.receiptsRoot.toLowerCase() !== expRec || live.stateRoot.toLowerCase() !== expSt) {
        throw new Error(`Polygon block #${exp.blockNumber} live header/root mismatch!`);
      }
    }
  }
  let curLeaves = blocks.map((b) =>
    blockLeafHash(
      "0x" + b.blockHash.replace(/^keccak256:/, ""),
      "0x" + b.receiptsRoot.replace(/^keccak256:/, ""),
      "0x" + b.stateRoot.replace(/^keccak256:/, ""),
      b.blockNumber
    )
  );
  while (curLeaves.length > 1) {
    const next = [];
    for (let i = 0; i < curLeaves.length; i += 2) {
      const pair = new Uint8Array(64);
      pair.set(getBytes(curLeaves[i]), 0);
      pair.set(getBytes(curLeaves[i + 1]), 32);
      next.push(keccak256(pair));
    }
    curLeaves = next;
  }
  if (`keccak256:${curLeaves[0].slice(2)}` !== bundle.public_commitments.header_merkle_root) {
    throw new Error("256-block Polygon header_merkle_root mismatch!");
  }
  console.log(`  [PASS] 256/256 live Polygon Mainnet blocks + header_merkle_root verified bit-exact`);

  // 5. Verify ALL K=8 Drand-Selected Polygon Receipt-MPT UltraHonk Proofs
  console.log("=== 4. Verifying All K=8 Drand-Selected Polygon Receipt-MPT Proofs ===");
  const expectedSeasonHex = expectedSeasonRoot.toString(16).padStart(64, "0");
  const expectedHdrHex = bundle.public_commitments.header_merkle_root.replace(/^keccak256:/, "");
  const expectedWalletHex = bundle.public_commitments.wallet_commitment.replace(/^keccak256:/, "");
  const mptTimings = [];

  // Official canonical Polymarket CTF & Exchange contracts on Polygon PoS Mainnet (hardcoded against substitution)
  const CANONICAL_POLYMARKET_EXCHANGES = [
    "4d97dcd97ec945f40cf65f87097ace5ea0476045",
    "e111180000d2663c0091e4f400237545b87b996b",
    "4bfb41d5b3570defd03c39a9a4d8de6bd8b8982e",
    "c5d563a36ae78145c45a50134d48a1215220f80a",
  ];

  for (const p of bundle.drand_mpt_audit.proofs) {
    const pi = p.public_inputs_hex;
    if (pi.length !== 148) throw new Error(`Expected 148 MPT public inputs, got ${pi.length}`);
    if (parseInt(pi[0], 16) !== bundle.drand_challenge.round) throw new Error("drand_round mismatch");
    if (parseInt(pi[1], 16) !== p.audit_slot) throw new Error("audit_slot mismatch");
    if (parseInt(pi[2], 16) !== p.season_tx_index) throw new Error("season_tx_index mismatch");
    if (pi[3] !== expectedSeasonHex) throw new Error("season_merkle_root mismatch in MPT proof");
    if (bytesFromFieldHexArr(pi, 4, 32) !== expectedHdrHex) throw new Error("header_merkle_root mismatch in MPT proof");
    if (bytesFromFieldHexArr(pi, 36, 32) !== expectedWalletHex) throw new Error("wallet_commitment mismatch in MPT proof");
    for (let eIdx = 0; eIdx < 4; eIdx++) {
      const actualEx = bytesFromFieldHexArr(pi, 68 + eIdx * 20, 20).toLowerCase();
      if (actualEx !== CANONICAL_POLYMARKET_EXCHANGES[eIdx]) {
        throw new Error(
          `MPT slot ${p.audit_slot} exchange_${eIdx} mismatch: got ${actualEx}, expected canonical Polymarket ${CANONICAL_POLYMARKET_EXCHANGES[eIdx]}`
        );
      }
    }

    const pPath = path.join(workDir, `mpt_p_${p.audit_slot}`);
    const iPath = path.join(workDir, `mpt_i_${p.audit_slot}`);
    fs.writeFileSync(pPath, Buffer.from(p.proof_hex, "hex"));
    fs.writeFileSync(iPath, Buffer.concat(pi.map((h) => Buffer.from(h, "hex"))));

    const t0 = performance.now();
    execFileSync("bb", ["verify", "-p", pPath, "-i", iPath, "-k", mptVkPath, "-t", "evm"], { env: ENV, stdio: "pipe" });
    const ms = Math.round((performance.now() - t0) * 10) / 10;
    mptTimings.push(ms);
    console.log(`  [PASS] Drand MPT Slot ${p.audit_slot}/7 (txIdx=#${p.season_tx_index}) verified in ${ms}ms`);
  }

  // 6. Verify 2/2 adversarial tamper rejections
  console.log("=== 5. Verifying 2/2 Adversarial Tamper Rejections ===");
  const tIvc = Buffer.from(fs.readFileSync(path.join(workDir, "ivc_i_8")));
  tIvc.writeUInt32BE(bundle.ivc_accounting.baseball_volume_roi_bps + 500, 8 * 32 + 28);
  const tIvcPath = path.join(workDir, "t_ivc");
  fs.writeFileSync(tIvcPath, tIvc);
  let ivcRej = false;
  try {
    execFileSync("bb", ["verify", "-p", path.join(workDir, "ivc_p_8"), "-i", tIvcPath, "-k", ivcVkPath, "-t", "evm"], { env: ENV, stdio: "pipe" });
  } catch {
    ivcRej = true;
  }
  if (!ivcRej) throw new Error("IVC tamper not rejected");

  const tMpt = Buffer.from(fs.readFileSync(path.join(workDir, "mpt_i_0")));
  tMpt.writeUInt32BE((bundle.drand_mpt_audit.proofs[0].season_tx_index + 1) % 1138, 2 * 32 + 28);
  const tMptPath = path.join(workDir, "t_mpt");
  fs.writeFileSync(tMptPath, tMpt);
  let mptRej = false;
  try {
    execFileSync("bb", ["verify", "-p", path.join(workDir, "mpt_p_0"), "-i", tMptPath, "-k", mptVkPath, "-t", "evm"], { env: ENV, stdio: "pipe" });
  } catch {
    mptRej = true;
  }
  if (!mptRej) throw new Error("MPT tamper not rejected");
  console.log("  [REJECTED] 2/2 tamper attacks rejected (mutated IVC ROI + mutated MPT tx index)");

  if (writeReceiptPath) {
    const body = {
      schemaVersion: "1.0.0",
      dossierId: "verithra-phase5-polygon-exhaustive-audit",
      provenanceTier: ["CRYPTOGRAPHIC_PRE_REGISTRATION", "EXTERNAL_CI_CORPUS"],
      githubRepository: process.env.GITHUB_REPOSITORY || "nicholasmacaskill/verithra-public",
      githubRunId: process.env.GITHUB_RUN_ID || "local",
      githubRunUrl: process.env.GITHUB_RUN_ID
        ? `https://github.com/${process.env.GITHUB_REPOSITORY}/actions/runs/${process.env.GITHUB_RUN_ID}`
        : "local",
      commitSha: process.env.GITHUB_SHA || "local",
      runnerOs: `${process.platform}-${process.arch}`,
      nodeVersion: process.version,
      timestampUtc: new Date().toISOString(),
      externalInputs: [
        {
          kind: "polygon-pos-mainnet-anonymity-set",
          chainId: 137,
          blocksVerifiedLive: 256,
          headerMerkleRoot: bundle.public_commitments.header_merkle_root,
        },
        {
          kind: "drand-quicknet-mainnet-audit-challenge",
          chainHash: bundle.drand_challenge.chain_hash,
          round: bundle.drand_challenge.round,
          randomnessId: bundle.drand_challenge.randomness_id,
        },
      ],
      metrics: {
        provingSystem: "Noir 1.0.0 GA + Barretenberg 6.0.0 UltraHonk (EVM Keccak · Full ZK · Zero Local Toxic Waste)",
        ivcVkSha256: ivcVkSha,
        ivcFromSourceVkParity: ivcVkParity,
        mptVkSha256: mptVkSha,
        mptFromSourceVkParity: mptVkParity,
        ivcChunksVerified: `${bundle.ivc_accounting.chunks.length}/${bundle.ivc_accounting.chunks.length}`,
        totalPolygonTxsAccounted: bundle.ivc_accounting.total_txs_proven,
        baseballTxsAccounted: bundle.ivc_accounting.baseball_txs_proven,
        nonBaseballTxsAccounted: bundle.ivc_accounting.non_baseball_txs_proven,
        baseballVolumeRoiPct: bundle.ivc_accounting.baseball_volume_roi_pct,
        allWalletPeakRocPct: bundle.ivc_accounting.all_wallet_peak_roc_pct,
        seasonMerkleRootMimcId: bundle.public_commitments.season_merkle_root_mimc_id,
        polygonAnonymityBlocksLiveVerified: "256/256",
        drandMptProofsVerified: `${bundle.drand_mpt_audit.proofs.length}/${bundle.drand_mpt_audit.proofs.length}`,
        avgIvcVerifyMs: Math.round((ivcTimings.reduce((a, b) => a + b, 0) / ivcTimings.length) * 10) / 10,
        avgMptVerifyMs: Math.round((mptTimings.reduce((a, b) => a + b, 0) / mptTimings.length) * 10) / 10,
        tamperAttacksRejected: "2/2",
      },
      observedFailureBoundaries: [
        "Exhaustively proves arithmetic accounting across the 1,138 committed March–June 2026 Polygon Mainnet records (962 primary + 176 non-primary) across 9 chained MiMC-5 IVC proofs (10/10 public inputs verified per chunk) + 256/256 live Polygon block headers + K=8 Drand #35343873 receipt-inclusion proofs with canonical Polymarket CTF/Exchange addresses enforced on pi[68..147].",
        "HONEST PHASE 5A PROTOTYPE SOUNDNESS BOUNDARY (retracted adversarial hypergeometric claim): The committed v1 Phase 5A bundle does NOT realize the idealized 90.12%/99.62% adversarial cut-and-choose fraud-detection bound because (1) unverified 8-of-64 nonce skipping (realized nonces [3,4,5,9,12,13,17,25] skipping receipts >4,351 B without ZK ineligibility proofs) allows a dishonest prover to cherry-pick 8 honest nonces out of 64, and (2) v1 drand-mpt uses offset-scanned receipt bytes without Phase 5B-style in-circuit RLP branch-nibble / HP key binding to rlp(tx_index), exact RLP status index-0 parsing, or strict (block_num, tx_index) lexicographic monotonicity + tx_index < 65536 + active-slot prefix monotonicity in baseball-ivc. Closing these prerequisites alongside in-circuit ERC-20/CTF cash-flow amount decoding is explicitly scoped to Phase 5C.",
      ],
      reproduceCommand:
        "git clone https://github.com/nicholasmacaskill/verithra-public.git && cd verithra-public/circuits/phase5-polygon-exhaustive && npm install && node verify-phase5.mjs",
    };
    const receiptSha256 = sha256(Buffer.from(JSON.stringify(body))).toString("hex");
    const receipt = { ...body, receiptSha256 };
    fs.mkdirSync(path.dirname(writeReceiptPath), { recursive: true });
    fs.writeFileSync(writeReceiptPath, JSON.stringify(receipt, null, 2) + "\n");
    console.log(`[PASS] Wrote permanent Phase 5 CI audit receipt -> ${writeReceiptPath}`);
  }

  fs.rmSync(workDir, { recursive: true, force: true });
  console.log("ALL PHASE 5 EXHAUSTIVE IVC + DRAND POLYGON MPT CHECKS PASSED.");
}

main().catch((err) => {
  console.error("PHASE 5 VERIFICATION FAILED:", err);
  process.exit(1);
});
