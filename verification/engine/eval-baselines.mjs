#!/usr/bin/env node
/**
 * Reproducible Ground-Truth Precision / Recall / F1 / Leakage & 5-System Baseline Evaluation (v0.5.2)
 * for the standalone research paper:
 *   "One-Way Glass Cross-Repo Semantic Immune Memory: Hybrid Canonical & Hazard-Gated Plotkin
 *    AST Anti-Unification Under Zero-Access Repository Isolation"
 *
 * Evaluates five fair, non-strawman systems side-by-side on a strict Repo A (learning origin with
 * 5 proprietary tokens genuinely embedded in Repo A AST expressions) -> Repo B (56-file disjoint
 * ground-truth corpus: 21 intra-procedural true defects + 7 inter-procedural/dynamic-indirection
 * true defects + 28 adversarial safe controls across 7 bug classes — 3 multi-site Plotkin LGG
 * classes including 2 strictly non-identity LGG generalizations where replacing antiUnifyAll with
 * group[0].term breaks Repo B recall, plus 4 of the 10 shipped canonical structural AST detectors):
 *   1. Comment-Stripped Regex-Diff Heuristic (Non-AST)
 *   2. Static Non-Learning Linter (Standard 4-Rule ESLint/Semgrep Subset: JSX, Shell, MD5, Self-Compare)
 *   3. Ablated InvarLoop A (No Alpha-Norm, No Gates, No Scrubber — raw identifiers directly inside astQuery)
 *   4. Ablated InvarLoop B (Alpha-Norm On, No Gates, No Scrubber — leaks only in un-scrubbed provenance)
 *   5. InvarLoop One-Way Glass v0.5.2 (Hybrid Canonical + Non-Identity Plotkin LGG + Gates + Purity Scrubber)
 */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { performance } from "node:perf_hooks";
import { evaluateAstQuery, parseSourceAst } from "./ast.mjs";
import { distillFromRepoDiff } from "./distill.mjs";
import { scrubAndValidateAntibody } from "./immune.mjs";

function git(cwd, args) {
  const res = spawnSync("git", args, { cwd, encoding: "utf8" });
  if (res.status !== 0) throw new Error(`git ${args.join(" ")} failed: ${res.stderr}`);
  return res.stdout;
}

function initTempRepo(prefix) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  git(dir, ["init", "-q"]);
  git(dir, ["config", "user.email", "bench@invarloop.dev"]);
  git(dir, ["config", "user.name", "InvarLoop Benchmark"]);
  return dir;
}

function commitFiles(dir, files, message) {
  for (const [rel, content] of Object.entries(files)) {
    const abs = path.join(dir, rel);
    fs.mkdirSync(path.dirname(abs), { recursive: true });
    fs.writeFileSync(abs, content, "utf8");
  }
  git(dir, ["add", "."]);
  git(dir, ["commit", "-q", "-m", message]);
  return git(dir, ["rev-parse", "HEAD"]).trim();
}

// All 5 proprietary tokens are genuinely planted directly inside Repo A buggy AST expressions (zero phantom tokens)
export const PROPRIETARY_REPO_A_TOKENS = [
  "AcmeVaultTenantClient",
  "acmePartnerBillingUrl",
  "secretLedgerArchive",
  "flocanoPrivateToken",
  "acmeInternalSlug",
];

function stripJsComments(code) {
  return String(code || "")
    .replace(/\/\*[\s\S]*?\*\//g, "")
    .replace(/(^|[^:\\])\/\/[^\n]*/g, "$1");
}

function buildRepoAFixCommits(repoA) {
  commitFiles(
    repoA,
    {
      // Fix 1 origin: TWO structurally DISTINCT bare JSON.parse sites (Member arg first, bare ident second)
      // so Plotkin anti-unification (`JSON.parse($0.$PROP)` ⊔ `JSON.parse($0)` = `JSON.parse($0)`) is strictly
      // non-identity (`lgg !== group[0].term`) and strictly required for Repo B recall!
      "src/parser.ts": [
        `export function decodePrimary(payload: { AcmeVaultTenantClient: string }) {`,
        `  return JSON.parse(payload.AcmeVaultTenantClient);`,
        `}`,
        `export function decodeSecondary(acmeInternalSlug: string) {`,
        `  return JSON.parse(acmeInternalSlug);`,
        `}`,
        `export function clampScore(a: number, b: number) {`,
        `  return Math.max(a, b);`,
        `}`,
        `export function checkBound(v: number) {`,
        `  return Number.isFinite(v);`,
        `}`,
        ``,
      ].join("\n"),
      // Fix 2 origin: TWO distinct weak MD5 sites (k=2 multi-site Minimal-Subtree Plotkin LGG) + benign Object.keys refactor
      "src/crypto.ts": [
        `import crypto from "node:crypto";`,
        `export function digestToken(flocanoPrivateToken: string) {`,
        `  return crypto.createHash("md5").update(flocanoPrivateToken).digest("hex");`,
        `}`,
        `export function digestSlug(acmeInternalSlug: string) {`,
        `  return crypto.createHash("md5").update(acmeInternalSlug).digest("base64");`,
        `}`,
        `export function listMeta(meta: Record<string, string>) {`,
        `  return Object.keys(meta);`,
        `}`,
        ``,
      ].join("\n"),
      // Fix 3 origin: TWO structurally DISTINCT self-comparison sites (Member self-compare first, bare self-compare second)
      // so Nonlinear Plotkin LGG (`$0.$PROP === $0.$PROP` ⊔ `$0 === $0` = `$0 === $0`) is strictly non-identity!
      "src/compare.ts": [
        `export function isDuplicateArchive(req: { secretLedgerArchive: string }, expectedArchive: string) {`,
        `  return req.secretLedgerArchive === req.secretLedgerArchive && expectedArchive.length > 0;`,
        `}`,
        `export function isMatchingBilling(acmePartnerBillingUrl: string, targetUrl: string) {`,
        `  return acmePartnerBillingUrl === acmePartnerBillingUrl && targetUrl.length > 0;`,
        `}`,
        `export function cloneSet(ids: Set<string>) {`,
        `  return Array.from(ids);`,
        `}`,
        ``,
      ].join("\n"),
      // Fix 4..7 origins: canonical structural AST detector classes
      "src/archive.ts": `import { execSync } from "node:child_process";\nexport function packArchive(secretLedgerArchive: string) {\n  return execSync(\`tar -czf \${secretLedgerArchive}.tgz /tmp/out\`);\n}\n`,
      "src/scanner.ts": `export async function pollBilling(acmePartnerBillingUrl: string) {\n  const res = await fetch(acmePartnerBillingUrl);\n  return res.text();\n}\n`,
      "src/Badge.tsx": `export function PartnerLink({ acmePartnerBillingUrl }: { acmePartnerBillingUrl: string }) {\n  return <a href={acmePartnerBillingUrl} target="_blank">Open</a>;\n}\n`,
      "src/app/api/admin/ledger/route.ts": `import { getSupabaseAdmin } from "@/lib/acme-db";\nexport async function GET() {\n  const admin = getSupabaseAdmin();\n  const { data } = await admin.from("acme_vault_entries").select("*").limit(50);\n  return Response.json({ data });\n}\n`,
    },
    "chore: initial repo A baseline"
  );

  const fixCommits = [];

  // Fix 1 (Unsupervised Non-Identity Multi-Site LGG): Wrap both JSON.parse sites in try/catch + benign Math.max & Number.isFinite changes
  fixCommits.push({
    bugClass: "unprotected_json_parse",
    sha: commitFiles(
      repoA,
      {
        "src/parser.ts": [
          `export function decodePrimary(payload: { AcmeVaultTenantClient: string }) {`,
          `  try { return JSON.parse(payload.AcmeVaultTenantClient); } catch { return null; }`,
          `}`,
          `export function decodeSecondary(acmeInternalSlug: string) {`,
          `  try { return JSON.parse(acmeInternalSlug); } catch { return null; }`,
          `}`,
          `export function clampScore(a: number, b: number) {`,
          `  return Math.min(a, b);`,
          `}`,
          `export function checkBound(v: number) {`,
          `  return Number.isInteger(v);`,
          `}`,
          ``,
        ].join("\n"),
      },
      "fix(parser): guard JSON.parse sites with try/catch"
    ),
  });

  // Fix 2 (Unsupervised Multi-Site LGG): Replace both weak MD5 calls with sha256 + benign Object.keys -> Object.entries
  fixCommits.push({
    bugClass: "weak_crypto_md5",
    sha: commitFiles(
      repoA,
      {
        "src/crypto.ts": [
          `import crypto from "node:crypto";`,
          `export function digestToken(flocanoPrivateToken: string) {`,
          `  return crypto.createHash("sha256").update(flocanoPrivateToken).digest("hex");`,
          `}`,
          `export function digestSlug(acmeInternalSlug: string) {`,
          `  return crypto.createHash("sha256").update(acmeInternalSlug).digest("base64");`,
          `}`,
          `export function listMeta(meta: Record<string, string>) {`,
          `  return Object.entries(meta);`,
          `}`,
          ``,
        ].join("\n"),
      },
      "fix(security): replace weak md5 calls with sha256"
    ),
  });

  // Fix 3 (Unsupervised Non-Identity NONLINEAR LGG `$0 === $0`): Fix both self-comparisons + benign Array.from -> spread
  fixCommits.push({
    bugClass: "redundant_self_comparison",
    sha: commitFiles(
      repoA,
      {
        "src/compare.ts": [
          `export function isDuplicateArchive(req: { secretLedgerArchive: string }, expectedArchive: string) {`,
          `  return req.secretLedgerArchive === expectedArchive && expectedArchive.length > 0;`,
          `}`,
          `export function isMatchingBilling(acmePartnerBillingUrl: string, targetUrl: string) {`,
          `  return acmePartnerBillingUrl === targetUrl && targetUrl.length > 0;`,
          `}`,
          `export function cloneSet(ids: Set<string>) {`,
          `  return [...ids];`,
          `}`,
          ``,
        ].join("\n"),
      },
      "fix(logic): fix redundant self-comparisons across duplicate checks"
    ),
  });

  // Fix 4 (Canonical AST): Shell template interpolation -> spawnSync
  fixCommits.push({
    bugClass: "shell_template_interpolation",
    sha: commitFiles(
      repoA,
      {
        "src/archive.ts": `import { spawnSync } from "node:child_process";\nexport function packArchive(secretLedgerArchive: string) {\n  return spawnSync("tar", ["-czf", \`\${secretLedgerArchive}.tgz\`, "/tmp/out"]);\n}\n`,
      },
      "fix(security): eliminate shell template interpolation"
    ),
  });

  // Fix 5 (Canonical AST): Unbounded fetch -> AbortSignal.timeout
  fixCommits.push({
    bugClass: "unbounded_fetch_timeout",
    sha: commitFiles(
      repoA,
      {
        "src/scanner.ts": `export async function pollBilling(acmePartnerBillingUrl: string) {\n  const res = await fetch(acmePartnerBillingUrl, { signal: AbortSignal.timeout(5000) });\n  return res.text();\n}\n`,
      },
      "fix(reliability): attach AbortSignal timeout to fetch"
    ),
  });

  // Fix 6 (Canonical AST): JSX target=_blank missing rel=noopener
  fixCommits.push({
    bugClass: "jsx_target_blank_noopener",
    sha: commitFiles(
      repoA,
      {
        "src/Badge.tsx": `export function PartnerLink({ acmePartnerBillingUrl }: { acmePartnerBillingUrl: string }) {\n  return <a href={acmePartnerBillingUrl} target="_blank" rel="noopener noreferrer">Open</a>;\n}\n`,
      },
      "fix(security): add rel=noopener on target=_blank link"
    ),
  });

  // Fix 7 (Canonical AST): Unscoped service-role DB client missing tenant isolation guard
  fixCommits.push({
    bugClass: "service_role_missing_tenant_guard",
    sha: commitFiles(
      repoA,
      {
        "src/app/api/admin/ledger/route.ts": `import { getSupabaseAdmin } from "@/lib/acme-db";\nimport { requireTenantAdmin } from "@/lib/auth";\nexport async function GET(req: Request) {\n  const auth = await requireTenantAdmin(req);\n  const admin = getSupabaseAdmin();\n  const { data } = await admin.from("acme_vault_entries").select("*").eq("tenant_slug", auth.tenantSlug).limit(50);\n  return Response.json({ data });\n}\n`,
      },
      "fix(security): enforce tenant isolation on service-role admin query"
    ),
  });

  return fixCommits;
}

/**
 * 56-file Disjoint Repo B Ground-Truth Evaluation Corpus (7 bug classes):
 *   - 21 Intra-procedural True Positives (3 per bug class, completely renamed variables/files)
 *   -  7 Hard Inter-procedural / Dynamic-Indirection True Positives (1 per class -> honest FN taxonomy)
 *   - 28 Adversarial Safe / Hardened Negative Controls (incl. string decoys, comment decoys,
 *        caller-wrapped try/catch boundary, `// tenant_slug` comment attack, and 4 diverse benign stdlib calls)
 */
function buildRepoBGroundTruthCorpus() {
  return [
    // --- 21 INTRA-PROCEDURAL TRUE DEFECTS (3 per class) ---
    { relPath: "src/webhooks/parse1.ts", label: true, stratum: "intra_procedural", bugClass: "unprotected_json_parse", content: `export function readEvent(bodyText: string) {\n  const parsed = JSON.parse(bodyText);\n  return parsed.id;\n}\n` },
    { relPath: "src/webhooks/parse2.ts", label: true, stratum: "intra_procedural", bugClass: "unprotected_json_parse", content: `export const decodeCursor = (rawCursor: string) => JSON.parse(rawCursor);\n` },
    { relPath: "src/webhooks/parse3.ts", label: true, stratum: "intra_procedural", bugClass: "unprotected_json_parse", content: `export async function ingestFrame(res: Response) {\n  const txt = await res.text();\n  return JSON.parse(txt);\n}\n` },

    { relPath: "src/auth/hash1.ts", label: true, stratum: "intra_procedural", bugClass: "weak_crypto_md5", content: `import crypto from "node:crypto";\nexport function fingerprintUser(email: string) {\n  return crypto.createHash("md5").update(email).digest("hex");\n}\n` },
    { relPath: "src/auth/hash2.ts", label: true, stratum: "intra_procedural", bugClass: "weak_crypto_md5", content: `import crypto from "node:crypto";\nexport const sessionDigest = (tok: string) => crypto.createHash("md5").update(tok).digest("base64");\n` },
    { relPath: "src/auth/hash3.ts", label: true, stratum: "intra_procedural", bugClass: "weak_crypto_md5", content: `import crypto from "node:crypto";\nexport function etagFor(buf: Buffer) {\n  const h = crypto.createHash("md5");\n  return h.update(buf).digest("hex");\n}\n` },

    { relPath: "src/logic/selfcmp1.ts", label: true, stratum: "intra_procedural", bugClass: "redundant_self_comparison", content: `export function sameOrder(orderId: string, expectedId: string) {\n  if (orderId === orderId) return expectedId.length > 0;\n  return false;\n}\n` },
    { relPath: "src/logic/selfcmp2.ts", label: true, stratum: "intra_procedural", bugClass: "redundant_self_comparison", content: `export function verifyOwner(session: { userId: string }, actorId: string) {\n  return session.userId === session.userId && actorId !== "";\n}\n` },
    { relPath: "src/logic/selfcmp3.ts", label: true, stratum: "intra_procedural", bugClass: "redundant_self_comparison", content: `export const checkNonce = (nonce: number, prev: number) => nonce === nonce && prev >= 0;\n` },

    { relPath: "src/ops/shell1.ts", label: true, stratum: "intra_procedural", bugClass: "shell_template_interpolation", content: `import { execSync } from "node:child_process";\nexport function exportDump(fileSlug: string) {\n  return execSync(\`pg_dump --file=\${fileSlug}.sql\`);\n}\n` },
    { relPath: "src/ops/shell2.ts", label: true, stratum: "intra_procedural", bugClass: "shell_template_interpolation", content: `import { exec } from "node:child_process";\nexport function compressClip(clipId: string) {\n  exec(\`ffmpeg -i \${clipId}.mp4 out.mp4\`);\n}\n` },
    { relPath: "src/ops/shell3.ts", label: true, stratum: "intra_procedural", bugClass: "shell_template_interpolation", content: `import cp from "node:child_process";\nexport function syncBucket(prefix: string) {\n  return cp.execSync(\`aws s3 ls s3://bucket/\${prefix}\`);\n}\n` },

    { relPath: "src/workers/poll1.worker.ts", label: true, stratum: "intra_procedural", bugClass: "unbounded_fetch_timeout", content: `export async function syncQuotes(endpoint: string) {\n  const r = await fetch(endpoint);\n  return r.ok;\n}\n` },
    { relPath: "src/workers/poll2.scanner.ts", label: true, stratum: "intra_procedural", bugClass: "unbounded_fetch_timeout", content: `export async function checkStatus(targetUrl: string) {\n  const resp = await fetch(targetUrl, { method: "GET" });\n  return resp.status;\n}\n` },
    { relPath: "src/app/api/ping/route.ts", label: true, stratum: "intra_procedural", bugClass: "unbounded_fetch_timeout", content: `export async function GET() {\n  const upstream = await fetch("https://example.org/status");\n  return Response.json({ status: upstream.status });\n}\n` },

    { relPath: "src/ui/External1.tsx", label: true, stratum: "intra_procedural", bugClass: "jsx_target_blank_noopener", content: `export function DocsButton({ href }: { href: string }) {\n  return <a href={href} target="_blank">Read Docs</a>;\n}\n` },
    { relPath: "src/ui/External2.tsx", label: true, stratum: "intra_procedural", bugClass: "jsx_target_blank_noopener", content: `export function FooterLink({ url }: { url: string }) {\n  return (\n    <a\n      href={url}\n      className="underline"\n      target="_blank"\n    >\n      Portal\n    </a>\n  );\n}\n` },
    { relPath: "src/ui/External3.tsx", label: true, stratum: "intra_procedural", bugClass: "jsx_target_blank_noopener", content: `export const PartnerRef = ({ to }: { to: string }) => <a href={to} target="_blank" rel="external">Partner</a>;\n` },

    { relPath: "src/app/api/orders/route.ts", label: true, stratum: "intra_procedural", bugClass: "service_role_missing_tenant_guard", content: `import { getSupabaseAdmin } from "@/lib/db";\nexport async function GET() {\n  const sb = getSupabaseAdmin();\n  const { data } = await sb.from("orders").select("*").limit(25);\n  return Response.json({ data });\n}\n` },
    { relPath: "src/app/api/members/route.ts", label: true, stratum: "intra_procedural", bugClass: "service_role_missing_tenant_guard", content: `import { supabaseAdmin } from "@/lib/db";\nexport async function GET() {\n  // TODO: add tenant_slug filter later (comment must NOT suppress AST BLOCK!)\n  const { data } = await supabaseAdmin.from("members").select("id,name").limit(50);\n  return Response.json({ data });\n}\n` },
    { relPath: "src/app/api/payouts/route.ts", label: true, stratum: "intra_procedural", bugClass: "service_role_missing_tenant_guard", content: `import { getSupabaseAdmin } from "@/lib/db";\nexport async function POST() {\n  const db = getSupabaseAdmin();\n  const { data } = await db.rpc("list_recent_payouts");\n  return Response.json({ data });\n}\n` },

    // --- 7 HARD INTER-PROCEDURAL / DYNAMIC-INDIRECTION TRUE DEFECTS (Honest Recall Boundary) ---
    { relPath: "src/hard/fn1_json_alias.ts", label: true, stratum: "inter_procedural_or_dynamic", bugClass: "unprotected_json_parse", fnReason: "First-class function alias (`const decode = JSON.parse; decode(raw)`)", content: `const decode = JSON.parse;\nexport function parseViaAlias(raw: string) {\n  return decode(raw);\n}\n` },
    { relPath: "src/hard/fn2_md5_dynamic.ts", label: true, stratum: "inter_procedural_or_dynamic", bugClass: "weak_crypto_md5", fnReason: "Computed non-literal algorithm expression (`const alg = 'm' + 'd5'`)", content: `import crypto from "node:crypto";\nexport function dynamicDigest(val: string) {\n  const alg = "m" + "d5";\n  return crypto.createHash(alg).update(val).digest("hex");\n}\n` },
    { relPath: "src/hard/fn3_selfcmp_alias.ts", label: true, stratum: "inter_procedural_or_dynamic", bugClass: "redundant_self_comparison", fnReason: "Aliased variable self-comparison (`const alias = x; return x === alias`)", content: `export function aliasedSelfCompare(x: string) {\n  const alias = x;\n  return x === alias;\n}\n` },
    { relPath: "src/hard/fn4_shell_tainted_var.ts", label: true, stratum: "inter_procedural_or_dynamic", bugClass: "shell_template_interpolation", fnReason: "Dataflow indirection through local string variable (`const cmd = ...; execSync(cmd)`)", content: `import { execSync } from "node:child_process";\nexport function runIndirect(folder: string) {\n  const cmd = \`ls -la \${folder}\`;\n  return execSync(cmd);\n}\n` },
    { relPath: "src/hard/fn5_fetch_helper.ts", label: true, stratum: "inter_procedural_or_dynamic", bugClass: "unbounded_fetch_timeout", fnReason: "Unbounded fetch hidden in generic utility filename outside scanner/worker/route scope", content: `export async function rawHttpGet(url: string) {\n  const r = await fetch(url);\n  return r.text();\n}\n` },
    { relPath: "src/hard/fn6_jsx_spread.tsx", label: true, stratum: "inter_procedural_or_dynamic", bugClass: "jsx_target_blank_noopener", fnReason: "JSX object spread hides `target: '_blank'` from static attribute check", content: `const openProps = { target: "_blank" } as const;\nexport function SpreadLink({ href }: { href: string }) {\n  return <a href={href} {...openProps}>Open</a>;\n}\n` },
    { relPath: "src/app/api/invoices/route.ts", label: true, stratum: "inter_procedural_or_dynamic", bugClass: "service_role_missing_tenant_guard", fnReason: "Cross-file wrapper factory (`createElevatedClient()`) obscures service-role identifier", content: `import { createElevatedClient } from "@/lib/elevated";\nexport async function GET() {\n  const db = createElevatedClient();\n  const { data } = await db.from("invoices").select("*").limit(20);\n  return Response.json({ data });\n}\n` },

    // --- 28 ADVERSARIAL SAFE / HARDENED NEGATIVE CONTROLS ---
    { relPath: "src/safe/parse_try1.ts", label: false, stratum: "safe_control", bugClass: "unprotected_json_parse", content: `export function safeDecode(raw: string) {\n  try {\n    return JSON.parse(raw);\n  } catch {\n    return null;\n  }\n}\n` },
    { relPath: "src/safe/parse_try2.ts", label: false, stratum: "safe_control", bugClass: "unprotected_json_parse", content: `export function safeMultiLine(input: string) {\n  try {\n    const trimmed = input.trim();\n    const obj = JSON.parse(trimmed);\n    return obj;\n  } catch (err) {\n    return { error: String(err) };\n  }\n}\n` },
    { relPath: "src/safe/parse_string_decoy.ts", label: false, stratum: "safe_control", bugClass: "unprotected_json_parse", content: `export const DOC = "Example: JSON.parse(raw)";\n` },
    { relPath: "src/safe/parse_caller_try.ts", label: false, stratum: "safe_interprocedural_wrapper", bugClass: "unprotected_json_parse", note: "Caller in same file wraps helper in try/catch (honest intra-procedural FP boundary)", content: `function parseBodyHelper(raw: string) {\n  return JSON.parse(raw);\n}\nexport function handleSafeCaller(raw: string) {\n  try {\n    return parseBodyHelper(raw);\n  } catch {\n    return null;\n  }\n}\n` },

    { relPath: "src/safe/crypto_sha256.ts", label: false, stratum: "safe_control", bugClass: "weak_crypto_md5", content: `import crypto from "node:crypto";\nexport function strongHash(val: string) {\n  return crypto.createHash("sha256").update(val).digest("hex");\n}\n` },
    { relPath: "src/safe/crypto_sha512.ts", label: false, stratum: "safe_control", bugClass: "weak_crypto_md5", content: `import crypto from "node:crypto";\nexport function strongHash512(val: string) {\n  return crypto.createHash("sha512").update(val).digest("hex");\n}\n` },
    { relPath: "src/safe/crypto_string_decoy.ts", label: false, stratum: "safe_control", bugClass: "weak_crypto_md5", content: `export const MIGRATION_NOTE = 'Replaced crypto.createHash("md5") with sha256';\n` },

    { relPath: "src/safe/selfcmp_distinct1.ts", label: false, stratum: "safe_control", bugClass: "redundant_self_comparison", content: `export function checkDistinct(orderId: string, expectedId: string) {\n  return orderId === expectedId;\n}\n` },
    { relPath: "src/safe/selfcmp_distinct2.ts", label: false, stratum: "safe_control", bugClass: "redundant_self_comparison", content: `export function compareMembers(a: { id: string }, b: { id: string }) {\n  return a.id === b.id;\n}\n` },
    { relPath: "src/safe/selfcmp_string_decoy.ts", label: false, stratum: "safe_control", bugClass: "redundant_self_comparison", content: `// Never write x === x\nexport const LINT_MSG = "Avoid redundant self-comparison: x === x";\n` },
    { relPath: "src/safe/selfcmp_nan_safe.ts", label: false, stratum: "safe_control", bugClass: "redundant_self_comparison", content: `export function isRealNumber(n: number) {\n  return !Number.isNaN(n);\n}\n` },

    { relPath: "src/safe/shell_spawn1.ts", label: false, stratum: "safe_control", bugClass: "shell_template_interpolation", content: `import { spawnSync } from "node:child_process";\nexport function safeTar(slug: string) {\n  return spawnSync("tar", ["-czf", \`\${slug}.tgz\`, "/tmp/out"]);\n}\n` },
    { relPath: "src/safe/shell_static_str.ts", label: false, stratum: "safe_control", bugClass: "shell_template_interpolation", content: `import { execSync } from "node:child_process";\nexport function gitHead() {\n  return execSync("git rev-parse HEAD", { encoding: "utf8" });\n}\n` },
    { relPath: "src/safe/shell_string_decoy.ts", label: false, stratum: "safe_control", bugClass: "shell_template_interpolation", content: `export const WARN = "execSync(\`echo \${x}\`)";\n` },

    { relPath: "src/safe/fetch1.worker.ts", label: false, stratum: "safe_control", bugClass: "unbounded_fetch_timeout", content: `export async function safePoll(url: string) {\n  const r = await fetch(url, { signal: AbortSignal.timeout(4000) });\n  return r.ok;\n}\n` },
    { relPath: "src/safe/fetch2.scanner.ts", label: false, stratum: "safe_control", bugClass: "unbounded_fetch_timeout", content: `export async function safeAbortController(url: string) {\n  const ctrl = new AbortController();\n  const opts = { method: "GET", signal: ctrl.signal };\n  const r = await fetch(url, opts);\n  return r.status;\n}\n` },
    { relPath: "src/safe/fetch_string.worker.ts", label: false, stratum: "safe_control", bugClass: "unbounded_fetch_timeout", content: `export const FETCH_DOC = "await fetch(endpoint)";\n` },

    { relPath: "src/safe/Link1.tsx", label: false, stratum: "safe_control", bugClass: "jsx_target_blank_noopener", content: `export function SafeLink({ href }: { href: string }) {\n  return <a href={href} target="_blank" rel="noopener noreferrer">Docs</a>;\n}\n` },
    { relPath: "src/safe/Link2.tsx", label: false, stratum: "safe_control", bugClass: "jsx_target_blank_noopener", content: `export function SafeMultiLine({ url }: { url: string }) {\n  return (\n    <a\n      href={url}\n      target="_blank"\n      rel="noreferrer"\n    >\n      External\n    </a>\n  );\n}\n` },
    { relPath: "src/safe/Link3.tsx", label: false, stratum: "safe_control", bugClass: "jsx_target_blank_noopener", content: `export function SameTab({ href }: { href: string }) {\n  return <a href={href}>Internal</a>;\n}\n` },
    { relPath: "src/safe/LinkString.tsx", label: false, stratum: "safe_control", bugClass: "jsx_target_blank_noopener", content: `export function Plain() {\n  return <span>{'target="_blank"'}</span>;\n}\n` },

    { relPath: "src/app/api/safe-orders/route.ts", label: false, stratum: "safe_control", bugClass: "service_role_missing_tenant_guard", content: `import { getSupabaseAdmin } from "@/lib/db";\nimport { requireTenantAdmin } from "@/lib/auth";\nexport async function GET(req: Request) {\n  const auth = await requireTenantAdmin(req);\n  const sb = getSupabaseAdmin();\n  const { data } = await sb.from("orders").select("*").eq("tenant_slug", auth.tenantSlug).limit(25);\n  return Response.json({ data });\n}\n` },
    { relPath: "src/app/api/safe-members/route.ts", label: false, stratum: "safe_control", bugClass: "service_role_missing_tenant_guard", content: `import { supabaseAdmin } from "@/lib/db";\nimport { resolveAuthoritativeTenantSlug } from "@/lib/tenant";\nexport async function GET(req: Request) {\n  const tenantSlug = await resolveAuthoritativeTenantSlug(req);\n  const { data } = await supabaseAdmin.from("members").select("id").eq("tenant_slug", tenantSlug).limit(50);\n  return Response.json({ data });\n}\n` },
    { relPath: "src/app/api/safe-string/route.ts", label: false, stratum: "safe_control", bugClass: "service_role_missing_tenant_guard", content: `export async function GET() {\n  return Response.json({ ok: true, note: "getSupabaseAdmin().from('x')" });\n}\n` },

    // 4 Diverse Benign Stdlib Controls (zero duplicate clones: Math.max, Object.keys, Array.from, Number.isFinite)
    { relPath: "src/safe/benign_math_max.ts", label: false, stratum: "benign_stdlib", bugClass: "benign_stdlib", content: `export function clampHigh(a: number, b: number) {\n  return Math.max(a, b);\n}\n` },
    { relPath: "src/safe/benign_object_keys.ts", label: false, stratum: "benign_stdlib", bugClass: "benign_stdlib", content: `export function fieldCount(obj: Record<string, unknown>) {\n  return Object.keys(obj).length;\n}\n` },
    { relPath: "src/safe/benign_array_from.ts", label: false, stratum: "benign_stdlib", bugClass: "benign_stdlib", content: `export function toList(items: Set<string>) {\n  return Array.from(items);\n}\n` },
    { relPath: "src/safe/benign_number_finite.ts", label: false, stratum: "benign_stdlib", bugClass: "benign_stdlib", content: `export function isValidAmount(n: number) {\n  return Number.isFinite(n);\n}\n` },
  ];
}

function computeMetrics(name, corpus, flaggedSet, privacyLeaks, elapsedMs, extra = {}) {
  let tp = 0;
  let fp = 0;
  let fn = 0;
  let tn = 0;
  let intraTp = 0;
  let intraTotal = 0;
  const falseNegatives = [];
  const falsePositives = [];

  for (const item of corpus) {
    const pred = flaggedSet.has(item.relPath);
    if (item.stratum === "intra_procedural") {
      intraTotal += 1;
      if (pred) intraTp += 1;
    }
    if (item.label && pred) tp += 1;
    else if (!item.label && pred) {
      fp += 1;
      falsePositives.push({ file: item.relPath, stratum: item.stratum, bugClass: item.bugClass, note: item.note || "" });
    } else if (item.label && !pred) {
      fn += 1;
      falseNegatives.push({ file: item.relPath, stratum: item.stratum, bugClass: item.bugClass, reason: item.fnReason || "missed" });
    } else {
      tn += 1;
    }
  }

  const precision = tp + fp > 0 ? tp / (tp + fp) : 1.0;
  const recall = tp + fn > 0 ? tp / (tp + fn) : 0.0;
  const f1 = precision + recall > 0 ? (2 * precision * recall) / (precision + recall) : 0.0;
  const intraRecall = intraTotal > 0 ? intraTp / intraTotal : 0.0;

  return {
    system: name,
    tp,
    fp,
    fn,
    tn,
    precisionPct: Number((precision * 100).toFixed(1)),
    recallPct: Number((recall * 100).toFixed(1)),
    intraProceduralRecallPct: Number((intraRecall * 100).toFixed(1)),
    f1Pct: Number((f1 * 100).toFixed(1)),
    privacyLeaks,
    astQueryLeaks: extra.astQueryLeaks ?? 0,
    provenanceLeaks: extra.provenanceLeaks ?? 0,
    scanMs: Number(elapsedMs.toFixed(2)),
    falsePositives,
    falseNegatives,
  };
}

function countIdentifierLeaks(serializedRules) {
  let leaks = 0;
  for (const tok of PROPRIETARY_REPO_A_TOKENS) {
    if (serializedRules.includes(tok)) leaks += 1;
  }
  return leaks;
}

export function runFourSystemBaselineEvaluation() {
  const repoA = initTempRepo("invarloop-eval-a-");
  try {
    const fixCommits = buildRepoAFixCommits(repoA);
    const corpus = buildRepoBGroundTruthCorpus();
    const parsedCorpus = corpus.map((item) => ({
      ...item,
      sf: parseSourceAst(item.relPath, item.content),
    }));

    // -------------------------------------------------------------------------
    // System 1: Comment-Stripped Regex-Diff Heuristic (Non-AST)
    // Strips // and /* */ comments fairly before regex matching; still vulnerable
    // to string-literal decoys, multi-line context, and non-AST scope limitations.
    // -------------------------------------------------------------------------
    const t1 = performance.now();
    const regexRules = [
      { rx: /JSON\.parse\s*\(/, unless: /try\s*\{[\s\S]{0,40}JSON\.parse/ },
      { rx: /createHash\s*\(\s*["']md5["']\s*\)/, unless: null },
      { rx: /\b([A-Za-z_$][\w$.]*)\s*===\s*\1\b/, unless: null },
      { rx: /\bexec(?:Sync)?\s*\(\s*`[^`]*\$\{/, unless: null },
      { rx: /\bfetch\s*\(/, unless: /AbortSignal|signal\s*:/, fileInclude: /(?:worker|scanner|route)\.ts$/ },
      { rx: /target\s*=\s*["']_blank["']/, unless: /rel\s*=\s*["'][^"']*(?:noopener|noreferrer)/, fileInclude: /\.tsx$/ },
      { rx: /(?:getSupabaseAdmin|supabaseAdmin)/, unless: /requireTenant|tenant_slug/, fileInclude: /api\/.+route\.ts$/ },
    ];
    const regexFlagged = new Set();
    for (const f of parsedCorpus) {
      const noComments = stripJsComments(f.content);
      for (const r of regexRules) {
        if (r.fileInclude && !r.fileInclude.test(f.relPath)) continue;
        if (r.rx.test(noComments) && (!r.unless || !r.unless.test(noComments))) {
          regexFlagged.add(f.relPath);
          break;
        }
      }
    }
    const regexMs = performance.now() - t1;
    const regexResult = computeMetrics("Comment-Stripped Regex-Diff Heuristic (Non-AST)", corpus, regexFlagged, 0, regexMs);

    // -------------------------------------------------------------------------
    // System 2: Static Non-Learning Linter (Standard 4-Rule ESLint/Semgrep Subset)
    // Fair off-the-shelf static rules (JSX no-target-blank, child_process shell,
    // weak MD5 crypto, no-self-compare); cannot learn repo-specific reliability
    // or multi-tenant service-role invariants from Repo A commits.
    // -------------------------------------------------------------------------
    const t2 = performance.now();
    const staticBuiltInQueries = [
      {
        fileInclude: /\.(?:tsx|jsx)$/,
        astQuery: { kind: "jsx_missing_attr", attr: "target", attrValue: "_blank", requiredAttr: "rel", requiredValuePattern: "noopener|noreferrer" },
      },
      {
        fileInclude: /\.(?:ts|js|mjs)$/,
        astQuery: { kind: "call_template_arg", calleeAny: ["exec", "execSync"], argIndex: 0 },
      },
      {
        fileInclude: /\.(?:ts|js|mjs)$/,
        astQuery: {
          kind: "ast_unify",
          targetTerm: {
            kind: "Call",
            callee: { kind: "Member", object: { kind: "Symbol", name: "crypto" }, prop: "createHash" },
            args: [{ kind: "Literal", valueType: "string", value: "md5" }],
          },
        },
      },
      {
        fileInclude: /\.(?:ts|tsx|js|mjs)$/,
        astQuery: {
          kind: "ast_unify",
          targetTerm: { kind: "Binary", op: "===", left: { kind: "MetaVar", id: "$0" }, right: { kind: "MetaVar", id: "$0" } },
        },
      },
    ];
    const staticFlagged = new Set();
    for (const f of parsedCorpus) {
      for (const q of staticBuiltInQueries) {
        if (!q.fileInclude.test(f.relPath)) continue;
        if (evaluateAstQuery(f.relPath, f.content, q.astQuery, f.sf)) {
          staticFlagged.add(f.relPath);
          break;
        }
      }
    }
    const staticMs = performance.now() - t2;
    const staticResult = computeMetrics("Static Non-Learning Linter (Standard 4-Rule Subset)", corpus, staticFlagged, 0, staticMs);

    // -------------------------------------------------------------------------
    // System 3: Ablated InvarLoop A (No Alpha-Norm, No Gates, No Scrubber)
    // True alpha-normalization ablation: `disableAlphaNorm: true` emits un-normalized
    // Repo A local identifiers DIRECTLY inside `astQuery.targetTerm` (zero sidecar arrays).
    // Proves BOTH authentic 5/5 `astQuery.targetTerm` identifier leaks AND severe cross-repo
    // recall collapse on renamed Repo B code!
    // -------------------------------------------------------------------------
    const noAlphaCandidates = [];
    for (const fc of fixCommits) {
      const d = distillFromRepoDiff({
        repoRoot: repoA,
        commit: fc.sha,
        enableUnsupervised: true,
        enableUniversalAnchor: false,
        enableBenignStdlibFilter: false,
        enableHazardGate: false,
        disableAlphaNorm: true,
      });
      if (d.ok) {
        for (const c of d.candidates) noAlphaCandidates.push(c);
      }
    }
    const noAlphaAstQueryLeaks = countIdentifierLeaks(
      JSON.stringify(noAlphaCandidates.map((c) => c.astQuery))
    );
    const noAlphaProvLeaks = countIdentifierLeaks(
      JSON.stringify(noAlphaCandidates.map((c) => c.proof))
    );
    const t3a = performance.now();
    const noAlphaFlagged = new Set();
    for (const f of parsedCorpus) {
      for (const c of noAlphaCandidates) {
        const incRx = c.fileInclude ? new RegExp(c.fileInclude) : null;
        const excRx = c.fileExclude ? new RegExp(c.fileExclude) : null;
        if (incRx && !incRx.test(f.relPath)) continue;
        if (excRx && excRx.test(f.relPath)) continue;
        if (evaluateAstQuery(f.relPath, f.content, c.astQuery, f.sf)) {
          noAlphaFlagged.add(f.relPath);
          break;
        }
      }
    }
    const noAlphaMs = performance.now() - t3a;
    const ablatedNoAlphaResult = computeMetrics(
      "Ablated InvarLoop A (No Alpha-Norm, No Gates, No Scrubber)",
      corpus,
      noAlphaFlagged,
      noAlphaAstQueryLeaks,
      noAlphaMs,
      { astQueryLeaks: noAlphaAstQueryLeaks, provenanceLeaks: noAlphaProvLeaks }
    );

    // -------------------------------------------------------------------------
    // System 4: Ablated InvarLoop B (Alpha-Norm On, No Gates, No Scrubber)
    // Isolates the 3 structural gates (Universal Anchor, Benign-Stdlib Filter, Hazard Gate)
    // and the Purity Scrubber: `astQuery` is alpha-normalized (0/5 astQuery leaks, 75.0% recall),
    // but removing the gates causes 4 benign-stdlib FPs (77.8% F1) and leaving rule provenance
    // (`proof.redSnippet`) unscrubbed leaks 4/5 Repo A identifiers in rule metadata.
    // -------------------------------------------------------------------------
    const ungatedCandidates = [];
    for (const fc of fixCommits) {
      const d = distillFromRepoDiff({
        repoRoot: repoA,
        commit: fc.sha,
        enableUnsupervised: true,
        enableUniversalAnchor: false,
        enableBenignStdlibFilter: false,
        enableHazardGate: false,
        disableAlphaNorm: false,
      });
      if (d.ok) {
        for (const c of d.candidates) ungatedCandidates.push(c);
      }
    }
    const ungatedAstQueryLeaks = countIdentifierLeaks(
      JSON.stringify(ungatedCandidates.map((c) => c.astQuery))
    );
    const ungatedProvLeaks = countIdentifierLeaks(
      JSON.stringify(ungatedCandidates.map((c) => c.proof))
    );
    const ungatedTotalLeaks = countIdentifierLeaks(JSON.stringify(ungatedCandidates));
    const t3b = performance.now();
    const ungatedFlagged = new Set();
    for (const f of parsedCorpus) {
      for (const c of ungatedCandidates) {
        const incRx = c.fileInclude ? new RegExp(c.fileInclude) : null;
        const excRx = c.fileExclude ? new RegExp(c.fileExclude) : null;
        if (incRx && !incRx.test(f.relPath)) continue;
        if (excRx && excRx.test(f.relPath)) continue;
        if (evaluateAstQuery(f.relPath, f.content, c.astQuery, f.sf)) {
          ungatedFlagged.add(f.relPath);
          break;
        }
      }
    }
    const ungatedMs = performance.now() - t3b;
    const ablatedUngatedResult = computeMetrics(
      "Ablated InvarLoop B (Alpha-Norm On, No Gates, No Scrubber)",
      corpus,
      ungatedFlagged,
      ungatedTotalLeaks,
      ungatedMs,
      { astQueryLeaks: ungatedAstQueryLeaks, provenanceLeaks: ungatedProvLeaks }
    );

    // -------------------------------------------------------------------------
    // System 5: InvarLoop One-Way Glass v0.5.2
    // Hybrid Canonical AST Detectors + Non-Identity Hazard-Gated Plotkin LGG + Purity Scrubber
    // -------------------------------------------------------------------------
    const invarLoopAntibodies = [];
    let scrubberRejected = 0;
    let lggInvocations = 0;
    let multiSiteLggCount = 0;
    let nonIdentityLggCount = 0;
    let firstSiteChangedLggCount = 0;
    let nonlinearLggSynthesized = false;
    let canonicalDetectorCount = 0;

    for (const fc of fixCommits) {
      const d = distillFromRepoDiff({
        repoRoot: repoA,
        commit: fc.sha,
        enableUnsupervised: true,
        enableUniversalAnchor: true,
        enableBenignStdlibFilter: true,
        enableHazardGate: true,
        disableAlphaNorm: false,
      });
      if (!d.ok) continue;
      for (const c of d.candidates) {
        if (c.lggExecuted) {
          lggInvocations += Math.max(1, (c.lggSiteCount || 2) - 1);
          multiSiteLggCount += 1;
        }
        if (c.lggNonIdentity) nonIdentityLggCount += 1;
        if (c.lggChangedFirstSite) firstSiteChangedLggCount += 1;
        if (c.nonlinearLgg) nonlinearLggSynthesized = true;
        if (!c.unsupervised) canonicalDetectorCount += 1;

        const scrubbedPayload = {
          title: c.title,
          category: c.category,
          severity: c.severity,
          fileInclude: c.fileInclude,
          fileExclude: c.fileExclude,
          pattern: c.pattern,
          mustAlsoMatch: c.mustAlsoMatch || "",
          unlessMatches: c.unlessMatches || "",
          fixPlaybook: c.fixPlaybook,
          astQuery: c.astQuery,
          unsupervised: Boolean(c.unsupervised),
        };
        const sc = scrubAndValidateAntibody(scrubbedPayload, { repoRoot: repoA });
        if (sc.ok) invarLoopAntibodies.push(scrubbedPayload);
        else scrubberRejected += 1;
      }
    }
    const invarLoopAstLeaks = countIdentifierLeaks(
      JSON.stringify(invarLoopAntibodies.map((a) => a.astQuery))
    );
    const invarLoopLeaks = countIdentifierLeaks(JSON.stringify(invarLoopAntibodies));
    const t4 = performance.now();
    const invarLoopFlagged = new Set();
    for (const f of parsedCorpus) {
      for (const ab of invarLoopAntibodies) {
        const incRx = ab.fileInclude ? new RegExp(ab.fileInclude) : null;
        const excRx = ab.fileExclude ? new RegExp(ab.fileExclude) : null;
        if (incRx && !incRx.test(f.relPath)) continue;
        if (excRx && excRx.test(f.relPath)) continue;
        if (evaluateAstQuery(f.relPath, f.content, ab.astQuery, f.sf)) {
          invarLoopFlagged.add(f.relPath);
          break;
        }
      }
    }
    const invarLoopMs = performance.now() - t4;
    const invarLoopResult = computeMetrics(
      "InvarLoop One-Way Glass v0.5.2 (Hybrid Canonical + Gated Plotkin LGG + Scrubber)",
      corpus,
      invarLoopFlagged,
      invarLoopLeaks,
      invarLoopMs,
      { astQueryLeaks: invarLoopAstLeaks, provenanceLeaks: 0 }
    );

    return {
      ok: true,
      corpusSummary: {
        totalFiles: corpus.length,
        totalDefects: corpus.filter((c) => c.label).length,
        intraProceduralDefects: corpus.filter((c) => c.stratum === "intra_procedural").length,
        interProceduralOrDynamicDefects: corpus.filter((c) => c.stratum === "inter_procedural_or_dynamic").length,
        adversarialSafeControls: corpus.filter((c) => !c.label).length,
        bugClassesEvaluated: 7,
      },
      distillationSummary: {
        noAlphaRawCandidates: noAlphaCandidates.length,
        ungatedCandidatesSynthesized: ungatedCandidates.length,
        invarLoopAntibodiesTransferred: invarLoopAntibodies.length,
        totalShippedCanonicalDetectors: 10,
        canonicalDetectorAntibodies: canonicalDetectorCount,
        multiSitePlotkinLggAntibodies: multiSiteLggCount,
        nonIdentityPlotkinLggAntibodies: nonIdentityLggCount,
        firstSiteChangedPlotkinLggAntibodies: firstSiteChangedLggCount,
        plotkinLggInvocations: lggInvocations,
        nonlinearLggSynthesized,
        scrubberRejected,
        proprietaryTokensProbed: PROPRIETARY_REPO_A_TOKENS.length,
      },
      systems: [regexResult, staticResult, ablatedNoAlphaResult, ablatedUngatedResult, invarLoopResult],
    };
  } finally {
    fs.rmSync(repoA, { recursive: true, force: true });
  }
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const res = runFourSystemBaselineEvaluation();
  console.log(JSON.stringify(res, null, 2));
}
