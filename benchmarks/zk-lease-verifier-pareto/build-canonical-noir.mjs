#!/usr/bin/env node
/**
 * Compiles `canonical_lease_noir` (1-to-1 Noir 1.0 mirror of `canonical_lease.circom`),
 * proves the exact same 7-public-input canonical ERC-ZKCCP witness with Barretenberg 6.0.0
 * EVM UltraHonk, exports `evm/src/CanonicalHonkLeaseVerifier.sol`, and writes
 * `canonical-noir-ultrahonk-proof.json` for strict apples-to-apples 5-verifier Pareto testing.
 */
import { execFileSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

const DIR = path.dirname(new URL(import.meta.url).pathname);
const NOIR_DIR = path.join(DIR, "canonical_lease_noir");
const EVM_SRC = path.join(DIR, "evm/src");
const NARGO_BIN = process.env.NARGO_BIN || path.join(process.env.HOME || "", ".nargo/bin/nargo");
const BB_BIN = process.env.BB_BIN || path.join(process.env.HOME || "", ".bb/bb");

function sha256Buf(buf) {
  return crypto.createHash("sha256").update(buf).digest("hex");
}

function sha256File(p) {
  return sha256Buf(fs.readFileSync(p));
}

function run(cmd, args, cwd = NOIR_DIR) {
  return execFileSync(cmd, args, {
    cwd,
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"],
  });
}

function normalizeSolidity(rawSol) {
  return rawSol
    .replace(/\blibrary HonkVerificationKey\b/g, "library CanonicalHonkVerificationKey")
    .replace(/\bHonkVerificationKey\./g, "CanonicalHonkVerificationKey.")
    .replace(/\bcontract HonkVerifier\b/g, "contract CanonicalHonkLeaseVerifier");
}

function main() {
  run(NARGO_BIN, ["test"]);
  run(NARGO_BIN, ["execute", "witness"]);
  const gatesOut = run(BB_BIN, ["gates", "-b", "target/canonical_lease_noir.json"]);
  const jsonStart = gatesOut.indexOf("{");
  const jsonEnd = gatesOut.lastIndexOf("}");
  const gatesJson = JSON.parse(gatesOut.slice(jsonStart, jsonEnd + 1));
  const fnMeta = gatesJson.functions?.[0] || {};

  const vkDir = path.join(NOIR_DIR, "target/vk");
  const proofDir = path.join(NOIR_DIR, "target/proof");
  fs.mkdirSync(vkDir, { recursive: true });
  fs.mkdirSync(proofDir, { recursive: true });

  run(BB_BIN, ["write_vk", "-t", "evm", "-b", "target/canonical_lease_noir.json", "-o", vkDir]);
  const t0 = performance.now();
  run(BB_BIN, [
    "prove",
    "-t",
    "evm",
    "-b",
    "target/canonical_lease_noir.json",
    "-w",
    "target/witness.gz",
    "-k",
    path.join(vkDir, "vk"),
    "-o",
    proofDir,
    "--verify",
  ]);
  const proveMs = Math.round((performance.now() - t0) * 10) / 10;

  const rawSolPath = path.join(NOIR_DIR, "target/RawCanonicalHonkVerifier.sol");
  run(BB_BIN, ["write_solidity_verifier", "-t", "evm", "-k", path.join(vkDir, "vk"), "-o", rawSolPath]);

  const normalizedSol = normalizeSolidity(fs.readFileSync(rawSolPath, "utf8"));
  const outSolPath = path.join(EVM_SRC, "CanonicalHonkLeaseVerifier.sol");
  fs.writeFileSync(outSolPath, normalizedSol);

  const proofBuf = fs.readFileSync(path.join(proofDir, "proof"));
  const pubBuf = fs.readFileSync(path.join(proofDir, "public_inputs"));
  if (pubBuf.length !== 7 * 32) {
    throw new Error(`Expected 7x32=224 bytes of public inputs, got ${pubBuf.length}`);
  }
  const pubHex = [];
  const pubDec = [];
  for (let i = 0; i < 7; i++) {
    const chunk = pubBuf.subarray(i * 32, (i + 1) * 32).toString("hex");
    pubHex.push(chunk);
    pubDec.push(BigInt("0x" + chunk).toString(10));
  }

  // Assert exact 7-input numerical parity with canonical_lease.circom
  const pareto = JSON.parse(fs.readFileSync(path.join(DIR, "pareto-proofs.json"), "utf8"));
  for (let i = 0; i < 7; i++) {
    if (pubDec[i] !== pareto.groth16.pubSignals[i] || pubDec[i] !== pareto.plonk.pub_signals_uint256_array[i]) {
      throw new Error(
        `Public input [${i}] mismatch: noir=${pubDec[i]}, groth16=${pareto.groth16.pubSignals[i]}, plonk=${pareto.plonk.pub_signals_uint256_array[i]}`
      );
    }
  }

  const artifact = {
    schema_version: "1.0.0",
    circuit: "canonical_lease_noir/src/main.nr",
    circuit_sha256: `sha256:${sha256File(path.join(NOIR_DIR, "src/main.nr"))}`,
    mirrors_circom_circuit: "canonical_lease.circom",
    mirrors_circom_sha256: pareto.circuit_sha256,
    toolchain: {
      nargo: "1.0.0",
      barretenberg: "6.0.0",
      verifier_target: "evm",
    },
    acir_opcodes: Number(fnMeta.acir_opcodes || 0),
    ultrahonk_gates: Number(fnMeta.circuit_size || 0),
    public_inputs_count: 7,
    prove_ms: proveMs,
    vk_sha256: `sha256:${sha256File(path.join(vkDir, "vk"))}`,
    raw_verifier_sol_sha256: `sha256:${sha256File(rawSolPath)}`,
    verifier_sol_sha256: `sha256:${sha256File(outSolPath)}`,
    proof_bytes: proofBuf.length,
    pub_calldata_bytes: pubBuf.length,
    public_inputs_dec: pubDec,
    public_inputs_hex: pubHex,
    proof_hex: proofBuf.toString("hex"),
  };

  const outJson = path.join(DIR, "canonical-noir-ultrahonk-proof.json");
  fs.writeFileSync(outJson, JSON.stringify(artifact, null, 2) + "\n");
  console.log(`[PASS] Built Canonical 7-Input Noir UltraHonk Verifier & Proof -> ${outJson}`);
  console.log(
    `       gates=${artifact.ultrahonk_gates} (acir=${artifact.acir_opcodes}) · prove=${proveMs}ms · proof=${artifact.proof_bytes} B · 7/7 exact public-input parity with Groth16 & PLONK`
  );
}

main();
