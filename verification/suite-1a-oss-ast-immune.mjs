#!/usr/bin/env node
/**
 * Suite 1A — External OSS AST Immune & One-Way Glass Purity Verification (v0.5.1)
 * Uses the EXACT InvarLoop AST engine (`./engine/{ast,antiunify,immune}.mjs`) over 6 uncurated
 * external public OSS TypeScript repositories:
 *   - Evaluates all 4 structural AST detectors via real `evaluateAstQuery` (including AST-only
 *     `ts_suppression_comment` so string literals mentioning `@ts-ignore` never trigger).
 *   - Extracts real AST call/expression nodes containing actual OSS repository identifiers,
 *     projects them through `astToTerm` (One-Way Glass alpha-normalization) + `scrubAndValidateAntibody`,
 *     and verifies 0% OSS private identifier survival across the distilled structural terms.
 */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { performance } from "node:perf_hooks";
import ts from "typescript";
import { evaluateAstQuery, parseSourceAst } from "./engine/ast.mjs";
import { astToTerm } from "./engine/antiunify.mjs";
import { scrubAndValidateAntibody } from "./engine/immune.mjs";
import { writePermanentReceipt } from "./receipt-lib.mjs";

const EXTERNAL_REPOS = [
  "honojs/hono",
  "trpc/trpc",
  "colinhacks/zod",
  "vercel/swr",
  "stripe/stripe-node",
  "vercel/ai",
];

const IGNORE_RX =
  /(?:^|\/)(?:node_modules|\.next[^/]*|dist|build|out|\.git|coverage|__tests__|tests?|spec|fixtures|mocks|examples?|docs|scripts|benchmarks?)\/|\.(?:test|spec|d)\.(?:ts|tsx|js|jsx|mjs)$/i;

const CLONE_BASE = path.join(os.tmpdir(), "verithra-oss-ast-proof");
fs.rmSync(CLONE_BASE, { recursive: true, force: true });
fs.mkdirSync(CLONE_BASE, { recursive: true });

const AST_QUERIES = {
  unprotected_json_parse: {
    kind: "ast_unify",
    targetTerm: {
      kind: "Call",
      callee: { kind: "Member", object: { kind: "Symbol", name: "JSON" }, prop: "parse" },
      args: [{ kind: "MetaVar", id: "$0" }],
    },
    requiredEnclosingKind: "TryStatement",
  },
  unbounded_fetch_timeout: {
    kind: "call_missing_option",
    callee: "fetch",
    requiredProps: ["signal", "timeout"],
    requiredIdents: ["AbortSignal", "AbortController"],
  },
  ts_suppression_prod: {
    kind: "ts_suppression_comment",
    commentPattern: "@ts-(?:nocheck|ignore)\\b",
  },
  shell_template_interpolation: {
    kind: "call_template_arg",
    calleeAny: ["exec", "execSync"],
    argIndex: 0,
  },
};

function analyzeAstFile(relPath, content, repoSamples, repoQuota = 7) {
  const sf = parseSourceAst(relPath, content);
  const hits = {
    unprotected_json_parse: 0,
    unbounded_fetch_timeout: 0,
    ts_suppression_prod: 0,
    shell_template_interpolation: 0,
  };

  for (const [key, query] of Object.entries(AST_QUERIES)) {
    if (evaluateAstQuery(relPath, content, query, sf)) {
      hits[key] += 1;
    }
  }

  // Extract REAL OSS AST call expressions containing repo-specific identifiers stratified per repository
  // (up to `repoQuota` per repo across all 6 repos -> 42 stratified live OSS distillations), running
  // actual `astToTerm` + `scrubAndValidateAntibody` to measure authentic One-Way Glass purity!
  if (repoSamples.length < repoQuota) {
    function collect(n) {
      if (repoSamples.length >= repoQuota) return;
      if (ts.isCallExpression(n) && n.arguments.length >= 1) {
        const arg0 = n.arguments[0];
        if (ts.isIdentifier(arg0) && /^[a-z][a-zA-Z0-9]{6,28}$/.test(arg0.text) && /[A-Z]/.test(arg0.text)) {
          // Only sample identifiers that are genuinely repo-private (rejected by Purity Scrubber pre-normalization)
          if (scrubAndValidateAntibody({ title: "Probe", pattern: arg0.text }).ok) return;
          const term = astToTerm(n, sf);
          const candidate = {
            title: "Distilled OSS AST Pattern",
            category: "learned-invariant",
            severity: "WARN",
            fileInclude: "\\.(?:ts|tsx|js|mjs)$",
            astQuery: { kind: "ast_unify", targetTerm: term },
          };
          const scrub = scrubAndValidateAntibody(candidate);
          repoSamples.push({
            identifier: arg0.text,
            leakedInTerm: JSON.stringify(term).includes(arg0.text),
            scrubberPassed: scrub.ok,
          });
        }
      }
      ts.forEachChild(n, collect);
    }
    collect(sf);
  }

  return hits;
}

const t0 = performance.now();
const externalInputs = [];
const perRepo = [];
const aggregate = {
  unprotected_json_parse: 0,
  unbounded_fetch_timeout: 0,
  ts_suppression_prod: 0,
  shell_template_interpolation: 0,
};
let totalFilesScanned = 0;
const sampledDistillations = [];

for (const repo of EXTERNAL_REPOS) {
  const dir = path.join(CLONE_BASE, repo.replace("/", "__"));
  const cl = spawnSync("git", ["clone", "--depth=1", "--no-tags", "--quiet", `https://github.com/${repo}.git`, dir], {
    timeout: 45000,
  });
  if (cl.status !== 0) continue;
  const headSha = spawnSync("git", ["rev-parse", "HEAD"], { cwd: dir, encoding: "utf8" }).stdout.trim();
  const files = spawnSync("git", ["ls-files"], { cwd: dir, encoding: "utf8" })
    .stdout.split("\n")
    .filter((f) => /\.(?:ts|tsx|js|jsx|mjs)$/.test(f) && !IGNORE_RX.test(f))
    .slice(0, 150);

  const repoHits = {
    unprotected_json_parse: 0,
    unbounded_fetch_timeout: 0,
    ts_suppression_prod: 0,
    shell_template_interpolation: 0,
  };
  let repoScanned = 0;
  const repoSamples = [];

  for (const rel of files) {
    const abs = path.join(dir, rel);
    let st;
    try {
      st = fs.statSync(abs);
    } catch {
      continue;
    }
    if (!st.isFile() || st.size > 180 * 1024) continue;
    const content = fs.readFileSync(abs, "utf8");
    const h = analyzeAstFile(rel, content, repoSamples, 7);
    repoScanned += 1;
    totalFilesScanned += 1;
    for (const k of Object.keys(repoHits)) {
      repoHits[k] += h[k];
      aggregate[k] += h[k];
    }
  }
  for (const s of repoSamples) {
    sampledDistillations.push({ repo, ...s });
  }

  externalInputs.push({ repo, pinnedCommitSha: headSha, filesScanned: repoScanned });
  const totalRepoFindings = Object.values(repoHits).reduce((a, b) => a + b, 0);
  perRepo.push({
    repo,
    headSha: headSha.slice(0, 12),
    filesScanned: repoScanned,
    findings: totalRepoFindings,
    liveOssDistilled: repoSamples.length,
    byRule: repoHits,
  });
  console.log(`  [AST] ${repo}@${headSha.slice(0, 8)} | files=${repoScanned} | findings=${totalRepoFindings} | distilled=${repoSamples.length}`);
  fs.rmSync(dir, { recursive: true, force: true });
}

const purityLeaks = sampledDistillations.filter((d) => d.leakedInTerm).length;
const scrubberPassedAll = sampledDistillations.filter((d) => d.scrubberPassed).length;
const purityPassPct = sampledDistillations.length > 0 && purityLeaks === 0 ? 100.0 : 0.0;
const totalFindings = Object.values(aggregate).reduce((a, b) => a + b, 0);
const elapsedMs = Number((performance.now() - t0).toFixed(1));

if (externalInputs.length < 4 || totalFilesScanned < 400 || sampledDistillations.length < 20 || purityLeaks !== 0 || scrubberPassedAll !== sampledDistillations.length) {
  console.error("FAIL: External OSS AST proof threshold or live alpha-normalization purity invariant violated.", {
    repos: externalInputs.length,
    totalFilesScanned,
    sampled: sampledDistillations.length,
    purityLeaks,
    scrubberPassedAll,
  });
  process.exit(1);
}

writePermanentReceipt("invarloop-cross-repo-immune-memory.json", {
  dossierId: "invarloop-cross-repo-immune-memory",
  provenanceTier: ["EXTERNAL_CI_CORPUS", "HOSTILE_CHAOS_SIMULATION"],
  externalInputs,
  metrics: {
    externalReposScanned: externalInputs.length,
    totalProductionAstFilesScanned: totalFilesScanned,
    totalStructuralFindings: totalFindings,
    reposWithFindings: perRepo.filter((r) => r.findings > 0).length,
    findingsByRule: aggregate,
    oneWayGlassPurityPassPct: purityPassPct,
    liveOssAstExpressionsDistilled: sampledDistillations.length,
    liveOssTermsPassingScrubber: scrubberPassedAll,
    reposContributingLiveOssSamples: new Set(sampledDistillations.map((d) => d.repo)).size,
    purityLeaksDetected: purityLeaks,
    elapsedMs,
    perRepoSummary: perRepo,
  },
  observedFailureBoundaries: [
    "Intra-procedural AST scope: JSON.parse calls guarded by an outer caller try/catch across function boundaries can produce context-dependent false positives unless inter-procedural call-graph propagation is enabled.",
    "Evaluates all four detectors (including AST-only ts_suppression_comment) via the exact InvarLoop TypeScript AST engine, counting per-file structural hits; live One-Way Glass purity runs real astToTerm alpha-normalization + scrubAndValidateAntibody on actual OSS call expressions.",
    "Auto-generated SDK modules (e.g., Stainless-generated clients) intentionally emit TypeScript suppression comments on wire-compatibility shims; production triage separates hand-authored vs generated directories.",
  ],
  reproduceCommand:
    "git clone https://github.com/nicholasmacaskill/verithra-public.git && cd verithra-public/verification && npm ci && npm run verify:oss-ast",
});
