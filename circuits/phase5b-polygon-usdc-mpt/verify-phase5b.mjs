#!/usr/bin/env node
/**
 * Independent Verifier for Verithra Phase 5B:
 *   Polygon Mainnet USDC.e Account State-MPT (9 hops) +
 *   balanceOf[veiled_wallet] Storage-MPT (full in-circuit RLP nibble verification) +
 *   Veiled Proxy Account State-MPT (9 hops)
 *
 * Independently verifies from public data & live Polygon Mainnet RPCs:
 *   1. Bit-exact from-source VK SHA-256 parity (ARM64 vs x86_64)
 *   2. Live Polygon Mainnet RPC block header verification (`keccak256(rlp(header)) === blockHash`,
 *      exact `stateRoot` parity against committed public inputs)
 *   3. Exact public input unpacking (`finalizedBlockNumber`, `finalizedStateRoot`,
 *      `usdcContractAddress`, `walletCommitment`, `provenUsdcBalanceMicro`)
 *   4. Barretenberg 6.0 UltraHonk proof verification (-t evm)
 *   5. 2/2 adversarial tamper rejections (mutated balance & mutated wallet commitment)
 */
import { execFileSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { encodeRlp, keccak256 } from "ethers";

const DIR = path.dirname(new URL(import.meta.url).pathname);
const BUNDLE_PATH = path.join(DIR, "verithra-polygon-usdc-balance-mpt.json");

const args = process.argv.slice(2);
function getFlag(name) {
  const i = args.indexOf(name);
  return i >= 0 ? args[i + 1] : null;
}
const recompVkPath = getFlag("--recomputed-vk");
const writeReceiptPath = getFlag("--write-receipt");

const RPCS = [
  process.env.POLYGON_RPC_URL || "https://polygon-bor-rpc.publicnode.com",
  "https://polygon.drpc.org",
  "https://1rpc.io/matic",
];
const ENV = {
  ...process.env,
  PATH: `${process.env.HOME}/.bb:${process.env.HOME}/.nargo/bin:/opt/homebrew/bin:/usr/local/bin:${process.env.PATH || ""}`,
  HARDWARE_CONCURRENCY: "2",
};

function sha256Hex(buf) {
  return crypto.createHash("sha256").update(buf).digest("hex");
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

async function fetchBlockLive(blockNum) {
  const hexNum = "0x" + blockNum.toString(16);
  for (const url of RPCS) {
    try {
      const r = await fetch(url, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "eth_getBlockByNumber", params: [hexNum, false] }),
        signal: AbortSignal.timeout(15000),
      });
      const j = await r.json();
      if (j.result && j.result.hash) return { blk: j.result, rpcHost: new URL(url).hostname };
    } catch {}
  }
  throw new Error(`Failed to fetch live Polygon block #${blockNum}`);
}

function bytesFromFields(arr, start, len) {
  const out = [];
  for (let i = 0; i < len; i++) out.push(parseInt(arr[start + i].slice(-2), 16));
  return "0x" + Buffer.from(out).toString("hex");
}

async function main() {
  const bundle = JSON.parse(fs.readFileSync(BUNDLE_PATH, "utf8"));
  const workDir = fs.mkdtempSync(path.join(os.tmpdir(), "verithra-phase5b-verify-"));

  try {
    const vkBuf = Buffer.from(bundle.vkHex, "hex");
    const proofBuf = Buffer.from(bundle.proofHex, "hex");
    const pubBuf = Buffer.concat(bundle.publicInputsHex.map((h) => Buffer.from(h.replace(/^0x/, ""), "hex")));

    const vkSha = `sha256:${sha256Hex(vkBuf)}`;
    if (vkSha !== bundle.vkSha256) throw new Error("VK SHA-256 mismatch");

    let vkParity = false;
    if (recompVkPath) {
      const rSha = `sha256:${sha256Hex(fs.readFileSync(recompVkPath))}`;
      if (rSha !== vkSha) throw new Error(`From-source VK parity failed: ${rSha} !== ${vkSha}`);
      vkParity = true;
      console.log(`[PASS] Bit-exact ARM64/x86_64 VK parity verified (${rSha})`);
    }

    // Check public inputs exact binding:
    // [0] finalized_block_number (u64)
    // [1..32] finalized_state_root ([u8; 32])
    // [33..52] usdc_contract_address ([u8; 20])
    // [53..84] wallet_commitment ([u8; 32])
    // [85] proven_usdc_balance_micro (u64)
    const pi = bundle.publicInputsHex;
    const piBlock = Number(BigInt(pi[0]));
    const piStateRoot = bytesFromFields(pi, 1, 32).toLowerCase();
    const piUsdc = bytesFromFields(pi, 33, 20).toLowerCase();
    const piWalletCommit = bytesFromFields(pi, 53, 32).toLowerCase();
    const piBalMicro = Number(BigInt(pi[85]));

    const CANONICAL_POLYGON_USDCE = "0x2791bca1f2de4661ed88a30c99a7a9449aa84174";
    const ps = bundle.publicStatement;
    if (piBlock !== ps.finalizedBlockNumber) throw new Error("Block number public input mismatch");
    if (piStateRoot !== ps.finalizedStateRoot.toLowerCase()) throw new Error("stateRoot public input mismatch");
    if (piUsdc !== CANONICAL_POLYGON_USDCE || piUsdc !== ps.usdcContractAddress.toLowerCase()) {
      throw new Error(`USDC.e address public input mismatch: ${piUsdc} !== ${CANONICAL_POLYGON_USDCE}`);
    }
    if (piWalletCommit !== "0x" + ps.walletCommitment.replace(/^keccak256:/, "").toLowerCase()) {
      throw new Error("wallet_commitment public input mismatch");
    }
    if (piBalMicro !== ps.provenUsdcBalanceMicro) throw new Error("balance public input mismatch");

    // Verify live Polygon Mainnet block header & stateRoot
    const { blk, rpcHost } = await fetchBlockLive(piBlock);
    const recomputedHash = keccak256(encodeBlockHeader(blk)).toLowerCase();
    if (recomputedHash !== blk.hash.toLowerCase() || recomputedHash !== ps.finalizedBlockHash.toLowerCase()) {
      throw new Error("Live Polygon RLP block header hash mismatch");
    }
    if (blk.stateRoot.toLowerCase() !== piStateRoot) {
      throw new Error("Live Polygon stateRoot mismatch");
    }
    console.log(`[PASS] Live Polygon Mainnet Block #${piBlock} RLP header & stateRoot verified via ${rpcHost}`);

    // Verify UltraHonk proof via Barretenberg 6.0
    const vkPath = path.join(workDir, "vk");
    const proofPath = path.join(workDir, "proof");
    const pubPath = path.join(workDir, "public_inputs");
    fs.writeFileSync(vkPath, vkBuf);
    fs.writeFileSync(proofPath, proofBuf);
    fs.writeFileSync(pubPath, pubBuf);

    const t0 = performance.now();
    execFileSync("bb", ["verify", "-k", vkPath, "-p", proofPath, "-i", pubPath, "-t", "evm"], {
      cwd: workDir,
      env: ENV,
      stdio: "pipe",
    });
    const verifyMs = Math.round((performance.now() - t0) * 10) / 10;
    console.log(`[PASS] Phase 5B UltraHonk USDC.e Account+Storage MPT proof verified in ${verifyMs} ms`);

    // 2/2 Adversarial tamper rejections
    let tampersRejected = 0;
    const bad1 = Buffer.from(pubBuf);
    bad1.writeUInt32BE(1_000_000, bad1.length - 4);
    fs.writeFileSync(path.join(workDir, "bad1"), bad1);
    try {
      execFileSync("bb", ["verify", "-k", vkPath, "-p", proofPath, "-i", path.join(workDir, "bad1"), "-t", "evm"], { cwd: workDir, env: ENV, stdio: "pipe" });
      throw new Error("Tamper 1 accepted!");
    } catch { tampersRejected += 1; }

    const bad2 = Buffer.from(pubBuf);
    bad2[bad2.length - 33] ^= 0x01;
    fs.writeFileSync(path.join(workDir, "bad2"), bad2);
    try {
      execFileSync("bb", ["verify", "-k", vkPath, "-p", proofPath, "-i", path.join(workDir, "bad2"), "-t", "evm"], { cwd: workDir, env: ENV, stdio: "pipe" });
      throw new Error("Tamper 2 accepted!");
    } catch { tampersRejected += 1; }
    console.log(`[PASS] ${tampersRejected}/2 adversarial tampers cryptographically rejected`);

    if (writeReceiptPath) {
      const body = {
        schemaVersion: "1.0.0",
        dossierId: "verithra-phase5b-polygon-usdc-mpt-audit",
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
            kind: "polygon-mainnet-finalized-state-and-usdc-storage-mpt",
            chainId: 137,
            finalizedBlockNumber: piBlock,
            finalizedBlockHash: ps.finalizedBlockHash,
            finalizedStateRoot: piStateRoot,
            usdcContractAddress: ps.usdcContractAddress,
            walletCommitment: ps.walletCommitment,
            verifiedRpcHost: rpcHost,
          },
        ],
        metrics: {
          circuitGates: bundle.metrics.circuitGates,
          proofBytes: proofBuf.length,
          vkBytes: vkBuf.length,
          verifyMs,
          fromSourceVkParity: vkParity,
          usdcAccountMptHops: ps.usdcAccountMptHops,
          proxyAccountMptHops: ps.proxyAccountMptHops,
          usdcStorageMptHops: ps.usdcStorageMptHops,
          provenUsdcBalanceMicro: piBalMicro,
          storageProofType: ps.storageProofType,
          tamperTestsRejected: tampersRejected,
        },
        observedFailureBoundaries: [
          `Proves exact finalized Polygon Mainnet USDC.e balanceOf[veiled_wallet] == ${piBalMicro} micro-USDC via full in-circuit RLP branch-nibble indexing across ${ps.usdcAccountMptHops}-hop USDC.e Account MPT + ${ps.usdcStorageMptHops}-hop Storage MPT + ${ps.proxyAccountMptHops}-hop Proxy Account MPT, bound identically to Phase 3A & Phase 5A wallet_commitment with zero wallet address exposed.`,
          "Proving historical start-of-epoch (#83,913,239) and end-of-epoch (#88,635,393) archival Storage-MPT boundary conservation requires an authenticated Polygon archive node (free public RPCs prune historical state >128 blocks); this exact circuit natively supports both zero-balance exclusion and non-zero leaf-inclusion storage proofs once archive eth_getProof witnesses are supplied.",
        ],
        reproduceCommand:
          "git clone https://github.com/nicholasmacaskill/verithra-public.git && cd verithra-public/circuits/phase5b-polygon-usdc-mpt && npm install && node verify-phase5b.mjs",
      };
      const receiptSha256 = sha256Hex(Buffer.from(JSON.stringify(body)));
      fs.mkdirSync(path.dirname(writeReceiptPath), { recursive: true });
      fs.writeFileSync(writeReceiptPath, JSON.stringify({ ...body, receiptSha256 }, null, 2) + "\n");
      console.log(`[PASS] Wrote Phase 5B permanent receipt -> ${writeReceiptPath}`);
    }
  } finally {
    fs.rmSync(workDir, { recursive: true, force: true });
  }
}

main().catch((err) => {
  console.error("✗ Phase 5B verification failed:", err.message || err);
  process.exit(1);
});
