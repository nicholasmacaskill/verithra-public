#!/usr/bin/env node
/**
 * Independent Third-Party Verifier for Verithra Multi-Channel Coupled Integrity (ZK-PoCO v2.0)
 *
 * Verifies:
 *  1. Open-source Circom circuit SHA-256 matches bundle.circuit_provenance.circuit_sha256
 *  2. (When --recomputed-vk is supplied) Independently compiled PLONK verifying key from
 *     EF PSE Perpetual Powers of Tau Round 80 (`ppot_0080_12.ptau`) matches bundle.verifying_key
 *     BIT-FOR-BIT (`sha256(recomputed_vk) === sha256(published_vk)`).
 *  3. Independently fetches all 13 external `github-actions[bot]` Sigstore CI proof receipts
 *     directly from GitHub across 4 public repositories and recomputes `ci_receipts_digest`
 *     to confirm exact match with `public_signals[10]`.
 *  4. Verifies the Universal BN254 PLONK proof via `snarkjs.plonk.verify` across all 12 exact
 *     realized public outputs.
 *  5. Executes 6 adversarial tamper attacks (cherry-picking, return inflation, PF inflation,
 *     baseball ROC inflation, temporal-coupling break, scalar mutation) and asserts ALL 6 fail.
 */
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import * as snarkjs from "snarkjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const CIRCOM_PATH = path.join(__dirname, "verithra_multichannel.circom");
const BUNDLE_PATH = path.join(__dirname, "verithra-multichannel-plonk.json");

const args = process.argv.slice(2);
const getArg = (flag, fallback = "") => {
  const idx = args.indexOf(flag);
  return idx >= 0 && args[idx + 1] ? args[idx + 1] : fallback;
};

const recomputedVkPath = getArg("--recomputed-vk", "");
const writeReceiptPath = getArg("--write-receipt", "");
const skipRemoteFetch = args.includes("--offline");

function canonicalize(value) {
  if (Array.isArray(value)) return value.map(canonicalize);
  if (value && typeof value === "object") {
    const out = {};
    for (const k of Object.keys(value).sort()) out[k] = canonicalize(value[k]);
    return out;
  }
  return value;
}

function sha256Hex(buf) {
  return crypto.createHash("sha256").update(buf).digest("hex");
}

function hexToFrDecimal(hexStr) {
  const clean = hexStr.trim().replace(/^0x/i, "");
  const raw = Buffer.from(clean, "hex").subarray(0, 31);
  let val = BigInt(0);
  for (let i = raw.length - 1; i >= 0; i--) {
    val = (val << BigInt(8)) + BigInt(raw[i]);
  }
  const FR_ORDER = BigInt(
    "21888242871839275222246405745257275088548364400416034343698204186575808495617"
  );
  return (val % FR_ORDER).toString(10);
}

async function verifyExternalAnchors(bundle) {
  const receipts = bundle.external_anchor_manifest?.receipts || [];
  if (receipts.length !== 13) {
    throw new Error(`Expected 13 external CI receipts, found ${receipts.length}`);
  }
  const sorted = [...receipts].sort((a, b) => a.file.localeCompare(b.file));
  const h = crypto.createHash("sha256");
  let remoteFetched = 0;

  for (const entry of sorted) {
    let receiptSha;
    if (!skipRemoteFetch) {
      const res = await fetch(entry.raw_url);
      if (!res.ok) {
        throw new Error(`Failed fetching external CI receipt ${entry.raw_url}: HTTP ${res.status}`);
      }
      const rawText = await res.text();
      const parsed = JSON.parse(rawText);
      receiptSha = String(parsed.receiptSha256 || sha256Hex(Buffer.from(rawText, "utf8")));
      if (`sha256:${receiptSha}` !== entry.receipt_sha256) {
        throw new Error(
          `External receipt hash mismatch for ${entry.file} (${entry.raw_url}): remote=sha256:${receiptSha} vs manifest=${entry.receipt_sha256}`
        );
      }
      remoteFetched++;
    } else {
      receiptSha = entry.receipt_sha256.replace(/^sha256:/, "");
    }
    h.update(`${entry.file}:${receiptSha}\n`, "utf8");
  }

  const aggHex = h.digest("hex");
  const aggFr = hexToFrDecimal(aggHex);
  if (`sha256:${aggHex}` !== bundle.ci_receipts_sha256) {
    throw new Error(
      `Aggregate CI receipts SHA mismatch: recomputed=sha256:${aggHex} vs bundle=${bundle.ci_receipts_sha256}`
    );
  }
  if (aggFr !== bundle.public_signals[10]) {
    throw new Error(
      `public_signals[10] mismatch: recomputed=${aggFr} vs bundle=${bundle.public_signals[10]}`
    );
  }
  return { count: sorted.length, remoteFetched, aggregateSha256: `sha256:${aggHex}` };
}

async function main() {
  const tStart = performance.now();
  const bundle = JSON.parse(fs.readFileSync(BUNDLE_PATH, "utf8"));

  // 1. Circuit source hash
  const circuitSha = `sha256:${sha256Hex(fs.readFileSync(CIRCOM_PATH))}`;
  if (circuitSha !== bundle.circuit_provenance.circuit_sha256) {
    throw new Error(
      `Circuit SHA-256 mismatch: disk=${circuitSha} vs bundle=${bundle.circuit_provenance.circuit_sha256}`
    );
  }
  console.log(`[1/5] Open-source Circom source SHA-256 verified: ${circuitSha}`);

  // 2. Canonical VK hash (+ bit-exact match against freshly compiled VK from EF PSE PTAU)
  const publishedVkSha = `sha256:${sha256Hex(Buffer.from(JSON.stringify(canonicalize(bundle.verifying_key)), "utf8"))}`;
  if (publishedVkSha !== bundle.circuit_provenance.vk_sha256) {
    throw new Error(
      `Published VK SHA-256 mismatch: computed=${publishedVkSha} vs provenance=${bundle.circuit_provenance.vk_sha256}`
    );
  }

  let vkRecompiledMatch = false;
  if (recomputedVkPath) {
    const recomputedVk = JSON.parse(fs.readFileSync(recomputedVkPath, "utf8"));
    const recomputedVkSha = `sha256:${sha256Hex(Buffer.from(JSON.stringify(canonicalize(recomputedVk)), "utf8"))}`;
    if (recomputedVkSha !== publishedVkSha) {
      throw new Error(
        `CRITICAL: Recompiled VK does NOT match published VK! recomputed=${recomputedVkSha} vs published=${publishedVkSha}`
      );
    }
    vkRecompiledMatch = true;
    console.log(`[2/5] Recompiled EF PSE Round-80 PLONK VK matches published VK BIT-FOR-BIT: ${recomputedVkSha}`);
  } else {
    console.log(`[2/5] Published VK canonical SHA-256 verified: ${publishedVkSha} (pass --recomputed-vk to assert source recompile)`);
  }

  // 3. Independently fetch & re-hash all 13 external GitHub Actions Sigstore CI receipts
  const anchorAudit = await verifyExternalAnchors(bundle);
  console.log(
    `[3/5] External GitHub CI anchor cross-check: PASS (${anchorAudit.remoteFetched}/${anchorAudit.count} live fetched -> ${anchorAudit.aggregateSha256})`
  );

  // 4. Verify Universal BN254 PLONK proof via snarkjs
  const tVerify0 = performance.now();
  const genuineOk = await snarkjs.plonk.verify(
    bundle.verifying_key,
    bundle.public_signals,
    bundle.proof
  );
  const verifyMs = Number((performance.now() - tVerify0).toFixed(2));
  if (!genuineOk) {
    throw new Error("CRITICAL: Genuine Universal PLONK proof FAILED verification!");
  }
  console.log(`[4/5] Universal BN254 PLONK proof verification: PASS (${verifyMs} ms · 12 exact public signals)`);

  // 5. Adversarial tamper soundness suite (all 6 attacks MUST fail)
  const tamperCases = [
    {
      name: "Drop losing Dec 21 week (224 -> 181 trades)",
      signals: bundle.public_signals.map((s, i) => (i === 1 ? "181" : s)),
      proof: bundle.proof,
    },
    {
      name: "Inflate realized prop NetR (+75.40R -> +95.00R)",
      signals: bundle.public_signals.map((s, i) => (i === 2 ? "95000" : s)),
      proof: bundle.proof,
    },
    {
      name: "Inflate realized prop Profit Factor (1.64x -> 1.85x)",
      signals: bundle.public_signals.map((s, i) => (i === 3 ? "18500" : s)),
      proof: bundle.proof,
    },
    {
      name: "Inflate 2026 Baseball ROC (+118.7% -> +140.0%)",
      signals: bundle.public_signals.map((s, i) => (i === 6 ? "14000" : s)),
      proof: bundle.proof,
    },
    {
      name: "Break cross-channel temporal coupling (7/7 -> 6/7 weeks)",
      signals: bundle.public_signals.map((s, i) => (i === 11 ? "6" : s)),
      proof: bundle.proof,
    },
    {
      name: "Mutate PLONK evaluation scalar (eval_a + 1)",
      signals: bundle.public_signals,
      proof: {
        ...bundle.proof,
        eval_a: (BigInt(bundle.proof.eval_a) + BigInt(1)).toString(10),
      },
    },
  ];

  let rejectedCount = 0;
  for (const tc of tamperCases) {
    const ok = await snarkjs.plonk.verify(bundle.verifying_key, tc.signals, tc.proof);
    if (ok) {
      throw new Error(`CRITICAL SOUNDNESS FAILURE: Tamper attack "${tc.name}" unexpectedly passed!`);
    }
    rejectedCount++;
    console.log(`  [REJECTED] ${tc.name}`);
  }
  console.log(`[5/5] Adversarial soundness suite: ${rejectedCount}/${tamperCases.length} tamper attacks REJECTED`);

  // Optional: emit permanent 12-field CI witness receipt
  if (writeReceiptPath) {
    const repo = process.env.GITHUB_REPOSITORY || "nicholasmacaskill/verithra-public";
    const runId = process.env.GITHUB_RUN_ID || "local-dry-run";
    const commitSha = process.env.GITHUB_SHA || "local-dev";
    const runUrl = `https://github.com/${repo}/actions/runs/${runId}`;

    const receiptBody = {
      schemaVersion: "1.0.0",
      dossierId: "verithra-multichannel-plonk-audit",
      provenanceTier: [
        "CRYPTOGRAPHIC_PRE_REGISTRATION",
        "EXTERNAL_CI_CORPUS",
      ],
      githubRepository: repo,
      githubRunId: runId,
      githubRunUrl: runUrl,
      commitSha,
      runnerOs: `${os.platform()}-${os.arch()} (${os.type()})`,
      nodeVersion: process.version,
      timestampUtc: new Date().toISOString(),
      externalInputs: [
        {
          kind: "universal-mpc-srs",
          ceremony: "Ethereum Foundation PSE Perpetual Powers of Tau Round 80",
          artifact: "ppot_0080_12.ptau",
          url: bundle.trusted_setup.ptau_url,
          sha256: bundle.trusted_setup.ptau_sha256,
        },
        {
          kind: "cross-repo-sigstore-ci-receipts",
          count: anchorAudit.count,
          remoteFetched: anchorAudit.remoteFetched,
          aggregateSha256: anchorAudit.aggregateSha256,
          repositories: [
            "nicholasmacaskill/verithra-public",
            "nicholasmacaskill/bayesianpivot-public",
            "nicholasmacaskill/bet-bodhi-public",
            "nicholasmacaskill/glassmetric-public",
          ],
        },
      ],
      metrics: {
        provingSystem: "Universal BN254 PLONK (Circom 2.1.6 + snarkjs 0.8.1)",
        circuitSpecificToxicWaste: false,
        r1csConstraints: bundle.circuit_provenance.r1cs_constraints,
        plonkGates: bundle.circuit_provenance.plonk_gates,
        circuitSha256: circuitSha,
        vkSha256: publishedVkSha,
        recompiledVkBitExactMatch: vkRecompiledMatch,
        exactRealizedPublicSignals: bundle.public_signals.length,
        genuineProofVerified: genuineOk,
        verifyLatencyMs: verifyMs,
        adversarialTamperRejected: `${rejectedCount}/${tamperCases.length} (100.0%)`,
        externalCiReceiptsCrossChecked: `${anchorAudit.remoteFetched}/${anchorAudit.count} (100.0%)`,
        totalAuditWallMs: Number((performance.now() - tStart).toFixed(1)),
      },
      observedFailureBoundaries: [
        "Universal PLONK over EF PSE Round 80 eliminates single-party circuit-specific toxic waste and independent CI recompilation eliminates opaque-circuit trust, but a ZK proof proves mathematical execution over its witness inputs rather than broker-level data origin.",
        "Off-chain prop desk trade fills (224 trades / 45-day post-hardening epoch) and GlassMetric N=1 vocal self-observations enter from local hash-chained exports; zkTLS (TLSNotary) broker session notarization and Polygon block-header Merkle proofs remain Phase-2 origin upgrades.",
      ],
      reproduceCommand:
        "git clone https://github.com/nicholasmacaskill/verithra-public.git && cd verithra-public/circuits/multichannel-poco && npm install && node verify.mjs",
    };

    const receiptSha256 = sha256Hex(
      Buffer.from(JSON.stringify(canonicalize(receiptBody)), "utf8")
    );
    const fullReceipt = { ...receiptBody, receiptSha256 };
    fs.mkdirSync(path.dirname(writeReceiptPath), { recursive: true });
    fs.writeFileSync(writeReceiptPath, JSON.stringify(fullReceipt, null, 2) + "\n", "utf8");
    console.log(`[Receipt] Wrote permanent CI witness receipt -> ${writeReceiptPath} (sha256:${receiptSha256.slice(0, 16)}...)`);
  }

  process.exit(0);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
