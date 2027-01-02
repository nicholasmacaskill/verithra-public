import fs from "node:fs";
import path from "node:path";
import { performance } from "node:perf_hooks";
import { evaluateAstQuery, isAstSupportedFile, parseSourceAst } from "./ast.mjs";
import { synthesizeUnsupervisedAntibodies } from "./antiunify.mjs";
import { getDiff, parseUnifiedDiff, runGit } from "./git.mjs";

/**
 * Canonical AST-backed structural templates used both for:
 *  1. Auto-distilling semantic antibodies from verified RED -> GREEN diffs
 *  2. Auto-upgrading legacy regex antibodies in ~/.invarloop/immune-memory/antibodies.json
 */
export const CANONICAL_AST_DETECTORS = [
  {
    key: "client_server_boundary",
    title: "Client Component Imports Server-Only Service-Role Admin Client",
    category: "security-boundary",
    severity: "BLOCK",
    fileInclude: "\\.(?:tsx|jsx)$",
    fileExclude: "(?:test|spec|node_modules)",
    pattern: "supabaseAdmin|SUPABASE_SERVICE_ROLE_KEY",
    mustAlsoMatch: "^['\"]use client['\"]",
    unlessMatches: "",
    fixPlaybook: "Move service-role database operations to a server-only API route; never import admin clients in 'use client' files.",
    astQuery: {
      kind: "directive_forbidden_symbol",
      directive: "use client",
      forbiddenIdentAny: ["supabaseAdmin", "SUPABASE_SERVICE_ROLE_KEY"],
    },
  },
  {
    key: "unbounded_fetch_timeout",
    title: "Unbounded External fetch() Without AbortSignal/Timeout in Server or Scanner",
    category: "reliability-resilience",
    severity: "WARN",
    fileInclude: "(?:scanner|daemon|worker|route)\\.(?:ts|js|mjs)$",
    fileExclude: "(?:test|spec|node_modules)",
    pattern: "await\\s+fetch\\s*\\(",
    mustAlsoMatch: "",
    unlessMatches: "AbortSignal|AbortController|signal\\s*:|timeout",
    fixPlaybook: "Attach AbortSignal.timeout(ms) or an AbortController signal to external fetch() calls so hung upstreams cannot stall workers or exhaust quotas.",
    astQuery: {
      kind: "call_missing_option",
      callee: "fetch",
      requiredProps: ["signal", "timeout"],
      requiredIdents: ["AbortSignal", "AbortController"],
    },
  },
  {
    key: "ts_suppression_prod",
    title: "TypeScript Suppression (@ts-nocheck / @ts-ignore) in Production Code",
    category: "type-integrity",
    severity: "REQUIRE_HUMAN",
    fileInclude: "\\.(?:ts|tsx)$",
    fileExclude: "(?:test|spec|scripts|scratch|node_modules)",
    pattern: "@ts-(?:nocheck|ignore)\\b",
    mustAlsoMatch: "",
    unlessMatches: "",
    fixPlaybook: "Remove @ts-nocheck / @ts-ignore and fix the underlying type contract so runtime ref errors cannot slip past tsc.",
    astQuery: {
      kind: "ts_suppression_comment",
      commentPattern: "@ts-(?:nocheck|ignore)\\b",
    },
  },
  {
    key: "fetch_json_without_ok_guard",
    title: "External Fetch Calls res.json() Without Checking res.ok Status",
    category: "reliability-resilience",
    severity: "WARN",
    fileInclude: "(?:scanner|daemon|analyzer|route)\\.(?:ts|js|mjs)$",
    fileExclude: "(?:test|spec|node_modules)",
    pattern: "await\\s+\\w+\\.json\\(\\)",
    mustAlsoMatch: "await\\s+fetch\\s*\\(",
    unlessMatches: "\\.ok\\b|\\.status\\b",
    fixPlaybook: "Check if (!res.ok) before calling await res.json() in the same function scope so 429/502 HTML error pages never crash with a JSON SyntaxError.",
    astQuery: {
      kind: "call_missing_prior_guard",
      sink: "json",
      requiresPriorCall: "fetch",
      matchReceiver: true,
      guardProps: ["ok", "status"],
    },
  },
  {
    key: "shell_template_interpolation",
    title: "Shell Command Template Interpolation in exec/execSync (Injection & Quoting Risk)",
    category: "security-execution",
    severity: "REQUIRE_HUMAN",
    fileInclude: "\\.(?:ts|js|mjs)$",
    fileExclude: "(?:test|spec|node_modules)",
    pattern: "\\bexec(?:Sync)?\\s*\\(\\s*`[^`]*\\$\\{",
    mustAlsoMatch: "",
    unlessMatches: "",
    fixPlaybook: "Replace interpolated exec/execSync shell strings with spawnSync(cmd, args) so spaces, quotes, or untrusted input can never inject shell metacharacters.",
    astQuery: {
      kind: "call_template_arg",
      calleeAny: ["exec", "execSync"],
      argIndex: 0,
    },
  },
  {
    key: "jsx_target_blank_noopener",
    title: "External Link Uses target=\"_blank\" Without rel=\"noopener\" Security Attribute",
    category: "security-frontend",
    severity: "WARN",
    fileInclude: "\\.(?:tsx|jsx)$",
    fileExclude: "(?:test|spec|node_modules)",
    pattern: "target=['\"]_blank['\"]",
    mustAlsoMatch: "",
    unlessMatches: "noopener|noreferrer",
    fixPlaybook: "Add rel=\"noopener noreferrer\" alongside target=\"_blank\" to prevent reverse-tabnabbing and window.opener leaks.",
    astQuery: {
      kind: "jsx_missing_attr",
      attr: "target",
      attrValue: "_blank",
      requiredAttr: "rel",
      requiredValuePattern: "noopener|noreferrer",
    },
  },
  {
    key: "unbounded_admin_select_star",
    title: "Unbounded Admin API Table Scan (.select('*') Without .limit())",
    category: "scale-entropy",
    severity: "WARN",
    fileInclude: "api/admin/.+route\\.(?:ts|js)$",
    fileExclude: "(?:test|spec|node_modules)",
    pattern: "\\.select\\(\\s*['\"]\\*['\"]\\s*\\)",
    mustAlsoMatch: "",
    unlessMatches: "\\.limit\\(|\\.single\\(|\\.maybeSingle\\(|\\.eq\\(",
    fixPlaybook: "Bound admin list queries with .limit(N) or explicit pagination on the same query chain so growing tables never cause full-table timeouts.",
    astQuery: {
      kind: "call_chain_missing_method",
      method: "select",
      argValue: "*",
      requiredChainAny: ["limit", "single", "maybeSingle", "eq", "range"],
    },
  },
  {
    key: "short_schedule_lookahead",
    title: "Short <=30-Day Booking Lookahead Window Truncates Next-Month Imported Schedules",
    category: "schedule-window",
    severity: "WARN",
    fileInclude: "api/(?:sessions|schedule)/.+route\\.(?:ts|js)$",
    fileExclude: "(?:test|spec|node_modules)",
    pattern: "setDate\\([^)]*\\+\\s*(?:[12]?[0-9]|30)\\b",
    mustAlsoMatch: "",
    unlessMatches: "",
    fixPlaybook: "Use at least a 60-day lookahead window in booking/schedule APIs so next-month imported schedules never silently disappear past day 30.",
    astQuery: {
      kind: "date_lookahead_under",
      maxDays: 30,
    },
  },
  {
    key: "api_mutation_missing_auth_guard",
    title: "API Route Performs DB Mutation Without Prior Auth/Role Guard in Same Handler",
    category: "security-rbac",
    severity: "BLOCK",
    fileInclude: "api/.+route\\.(?:ts|js)$",
    fileExclude: "(?:test|spec|node_modules|webhook|public|health)",
    pattern: "\\.(?:insert|update|delete|upsert)\\s*\\(",
    mustAlsoMatch: "",
    unlessMatches: "getUser|getSession|requireAuth|requireAdmin|verifySession|authorization",
    fixPlaybook: "Enforce an auth/session/role check strictly before any DB mutation sink inside the same route handler.",
    astQuery: {
      kind: "call_missing_prior_guard",
      sinkAny: ["insert", "update", "delete", "upsert"],
      guardPattern: "(?:user|session|auth|role|admin|token|authorized)",
      guardCallPattern: "(?:requireAuth|requireAdmin|requireAuthenticatedUser|assertAuthorized|verifySession)",
    },
  },
  {
    key: "server_service_role_missing_tenant_guard",
    title: "Server API Route Calls RLS-Bypassing Service-Role Client Without Tenant Isolation Guard",
    category: "security-multitenant",
    severity: "BLOCK",
    fileInclude: "api/.+route\\.(?:ts|js)$",
    fileExclude: "(?:test|spec|node_modules|webhooks?|cron|auth|health|sync|intake|manifest|dossier)",
    pattern: "(?:getSupabaseAdmin|supabaseAdmin)\\b",
    mustAlsoMatch: "\\.(?:from|rpc)\\s*\\(",
    unlessMatches: "requireTenant|assertTenant|resolveTenant|tenant_slug|tenant_id|tenantSlug|tenantId",
    fixPlaybook: "Every API route using a service-role DB client bypasses Postgres RLS — enforce tenant boundaries via a tenant-auth guard or explicit tenant_slug / tenant_id scoping predicate.",
    astQuery: {
      kind: "service_role_missing_tenant_guard",
      serviceRoleIdents: ["getSupabaseAdmin", "supabaseAdmin", "SUPABASE_SERVICE_ROLE_KEY"],
      requiredGuardPattern: "\\b(?:requireTenant\\w*|assert\\w*Tenant\\w*|resolve\\w*Tenant\\w*|require\\w*SysAdmin|tenant_slug|tenant_id|tenantSlug|tenantId|constructEvent|CRON_SECRET)\\b",
    },
  },
];

/**
 * Deterministic semantic signature for deduplicating AST antibodies across the vault.
 */
export function semanticAstSignature(astQuery) {
  if (!astQuery || typeof astQuery !== "object") return "";
  const sorted = {};
  for (const k of Object.keys(astQuery).sort()) {
    sorted[k] = astQuery[k];
  }
  return JSON.stringify(sorted);
}

/**
 * Infer a generic, repo-agnostic fileInclude pattern from a modified file path
 * so auto-distilled antibodies never leak app-specific filenames.
 */
function inferGenericFileInclude(relPath, defaultInclude) {
  if (defaultInclude) return defaultInclude;
  const p = String(relPath || "").replace(/\\/g, "/");
  if (/api\/admin\/.+route\.(?:ts|js)$/.test(p)) return "api/admin/.+route\\.(?:ts|js)$";
  if (/api\/.+route\.(?:ts|js)$/.test(p)) return "api/.+route\\.(?:ts|js)$";
  if (/\.(?:tsx|jsx)$/.test(p)) return "\\.(?:tsx|jsx)$";
  if (/\.(?:ts|mts)$/.test(p)) return "\\.(?:ts|tsx)$";
  return "\\.(?:ts|tsx|js|mjs)$";
}

/**
 * Core AST Differential Distiller:
 * Compares `beforeContent` (buggy HEAD) vs `afterContent` (verified GREEN fix) for a single file.
 * Any candidate antibody MUST pass a strict RED -> GREEN self-verification proof:
 *   - Matches `beforeContent` AST (RED)
 *   - Does NOT match `afterContent` AST (GREEN)
 */
export function distillAntibodiesFromFilePair({
  relPath,
  beforeContent,
  afterContent,
  enableUnsupervised = true,
  enableUniversalAnchor = true,
  enableBenignStdlibFilter = true,
  enableHazardGate = true,
  preserveLocalNames = false,
  disableAlphaNorm = false,
}) {
  if (!isAstSupportedFile(relPath)) return [];
  if (typeof beforeContent !== "string" || typeof afterContent !== "string") return [];
  if (beforeContent === afterContent) return [];

  const beforeSf = parseSourceAst(relPath, beforeContent);
  const afterSf = parseSourceAst(relPath, afterContent);
  const distilled = [];

  for (const tmpl of CANONICAL_AST_DETECTORS) {
    const redHit = evaluateAstQuery(relPath, beforeContent, tmpl.astQuery, beforeSf);
    if (!redHit) continue;
    const greenHit = evaluateAstQuery(relPath, afterContent, tmpl.astQuery, afterSf);
    if (greenHit) continue; // Patch did NOT resolve this structural class -> reject

    // RED -> GREEN structural proof succeeded!
    distilled.push({
      detectorKey: tmpl.key,
      unsupervised: false,
      title: tmpl.title,
      category: tmpl.category,
      severity: tmpl.severity,
      fileInclude: inferGenericFileInclude(relPath, tmpl.fileInclude),
      fileExclude: tmpl.fileExclude || "(?:test|spec|node_modules)",
      pattern: tmpl.pattern,
      mustAlsoMatch: tmpl.mustAlsoMatch || "",
      unlessMatches: tmpl.unlessMatches || "",
      fixPlaybook: tmpl.fixPlaybook,
      engine: "ast",
      astQuery: { ...tmpl.astQuery },
      proof: {
        file: relPath,
        redLine: redHit.line,
        redSnippet: redHit.snippet,
        verifiedRedToGreen: true,
      },
    });
  }

  // Fallback to Unsupervised Plotkin AST Anti-Unification when no canonical template matched!
  // Discovers & proves brand-new bug classes automatically with zero pre-defined templates.
  if (enableUnsupervised && distilled.length === 0) {
    const novelCandidates = synthesizeUnsupervisedAntibodies({
      relPath,
      beforeSf,
      afterSf,
      enableUniversalAnchor,
      enableBenignStdlibFilter,
      enableHazardGate,
      preserveLocalNames,
      disableAlphaNorm,
    });
    for (const cand of novelCandidates) {
      const redHit = evaluateAstQuery(relPath, beforeContent, cand.astQuery, beforeSf);
      if (!redHit) continue;
      const greenHit = evaluateAstQuery(relPath, afterContent, cand.astQuery, afterSf);
      if (greenHit) continue; // Failed RED -> GREEN self-verification proof!

      distilled.push({
        ...cand,
        proof: {
          file: relPath,
          redLine: redHit.line,
          redSnippet: redHit.snippet,
          verifiedRedToGreen: true,
        },
      });
    }
  }

  return distilled;
}

function readGitFileAtRef(repoRoot, ref, relPath) {
  const res = runGit(["show", `${ref}:${relPath}`], { cwd: repoRoot, allowFailure: true });
  return res.ok ? res.stdout : null;
}

/**
 * Distill verified AST antibodies from a repo diff (`working`, `staged`, or a specific `commit` SHA).
 */
export function distillFromRepoDiff({
  repoRoot,
  mode = "working",
  commit = null,
  enableUnsupervised = true,
  enableUniversalAnchor = true,
  enableBenignStdlibFilter = true,
  enableHazardGate = true,
  preserveLocalNames = false,
  disableAlphaNorm = false,
}) {
  const t0 = performance.now();
  let files = [];

  if (commit) {
    const res = runGit(["diff", `${commit}^`, commit], { cwd: repoRoot, allowFailure: true });
    if (!res.ok) {
      return { ok: false, error: `Could not read diff for commit ${commit}: ${res.stderr.trim()}`, candidates: [] };
    }
    files = parseUnifiedDiff(res.stdout).map((f) => f.path);
  } else {
    const { diff } = getDiff({ cwd: repoRoot, mode });
    files = parseUnifiedDiff(diff).map((f) => f.path);
  }

  const seenSigs = new Set();
  const candidates = [];

  for (const relPath of files) {
    if (!isAstSupportedFile(relPath)) continue;
    let beforeContent = null;
    let afterContent = null;

    if (commit) {
      beforeContent = readGitFileAtRef(repoRoot, `${commit}^`, relPath);
      afterContent = readGitFileAtRef(repoRoot, commit, relPath);
    } else if (mode === "staged") {
      beforeContent = readGitFileAtRef(repoRoot, "HEAD", relPath);
      afterContent = readGitFileAtRef(repoRoot, "", relPath); // index `:path`
    } else {
      beforeContent = readGitFileAtRef(repoRoot, "HEAD", relPath);
      const abs = path.join(repoRoot, relPath);
      afterContent = fs.existsSync(abs) ? fs.readFileSync(abs, "utf8") : null;
    }

    if (beforeContent === null || afterContent === null) continue;
    const found = distillAntibodiesFromFilePair({
      relPath,
      beforeContent,
      afterContent,
      enableUnsupervised,
      enableUniversalAnchor,
      enableBenignStdlibFilter,
      enableHazardGate,
      preserveLocalNames,
      disableAlphaNorm,
    });
    for (const cand of found) {
      const sig = semanticAstSignature(cand.astQuery);
      if (seenSigs.has(sig)) continue;
      seenSigs.add(sig);
      candidates.push(cand);
    }
  }

  return {
    ok: true,
    mode: commit ? `commit:${commit}` : mode,
    filesAnalyzed: files.filter(isAstSupportedFile).length,
    candidates,
    durationMs: Number((performance.now() - t0).toFixed(2)),
  };
}

/**
 * Look up a canonical AST query for an existing legacy regex antibody (for seamless vault upgrade).
 */
export function inferAstQueryForLegacyAntibody(antibody) {
  if (!antibody || antibody.astQuery) return antibody?.astQuery || null;
  const title = String(antibody.title || "").toLowerCase();
  const pattern = String(antibody.pattern || "");

  if (title.includes("service-role") || pattern.includes("supabaseAdmin")) {
    return CANONICAL_AST_DETECTORS.find((d) => d.key === "client_server_boundary")?.astQuery || null;
  }
  if (title.includes("unbounded external fetch") || (pattern.includes("fetch") && String(antibody.unlessMatches || "").includes("AbortSignal"))) {
    return CANONICAL_AST_DETECTORS.find((d) => d.key === "unbounded_fetch_timeout")?.astQuery || null;
  }
  if (title.includes("@ts-nocheck") || pattern.includes("@ts-")) {
    return CANONICAL_AST_DETECTORS.find((d) => d.key === "ts_suppression_prod")?.astQuery || null;
  }
  if (title.includes("res.json()") || (pattern.includes(".json") && String(antibody.unlessMatches || "").includes(".ok"))) {
    return CANONICAL_AST_DETECTORS.find((d) => d.key === "fetch_json_without_ok_guard")?.astQuery || null;
  }
  if (title.includes("exec/execsync") || pattern.includes("exec(?:Sync)?")) {
    return CANONICAL_AST_DETECTORS.find((d) => d.key === "shell_template_interpolation")?.astQuery || null;
  }
  if (title.includes("target=\"_blank\"") || pattern.includes("_blank")) {
    return CANONICAL_AST_DETECTORS.find((d) => d.key === "jsx_target_blank_noopener")?.astQuery || null;
  }
  if (title.includes(".select('*')") || pattern.includes("select")) {
    return CANONICAL_AST_DETECTORS.find((d) => d.key === "unbounded_admin_select_star")?.astQuery || null;
  }
  if (title.includes("lookahead") || pattern.includes("setDate")) {
    return CANONICAL_AST_DETECTORS.find((d) => d.key === "short_schedule_lookahead")?.astQuery || null;
  }
  return null;
}
