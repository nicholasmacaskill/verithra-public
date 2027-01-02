import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { performance } from "node:perf_hooks";
import { getDiff, parseUnifiedDiff } from "./git.mjs";
import { evaluateAstQuery, isAstSupportedFile, parseSourceAst } from "./ast.mjs";
import { UNIVERSAL_MEMBER_PROPS, UNIVERSAL_ROOT_GLOBALS } from "./antiunify.mjs";
import {
  distillFromRepoDiff,
  inferAstQueryForLegacyAntibody,
  semanticAstSignature,
} from "./distill.mjs";

const DEFAULT_STORE_DIR = path.join(os.homedir(), ".invarloop", "immune-memory");
const DEFAULT_STORE_FILE = path.join(DEFAULT_STORE_DIR, "antibodies.json");
const DEFAULT_DENYLIST_FILE = path.join(DEFAULT_STORE_DIR, "denylist.txt");

/**
 * Mandatory Zero-IP / Zero-Secret Scrubber (HAIP-01 equivalent for Cross-Repo Memory).
 * Rejects any antibody containing credentials, connection strings, emails, URLs,
 * IPs, local filesystem paths, or repo-specific domain identifiers so one codebase
 * can NEVER leak proprietary data, secrets, or internal naming into another codebase.
 */
const FORBIDDEN_MEMORY_PATTERNS = [
  { label: "private_key", rx: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/ },
  { label: "stripe_key", rx: /\b(?:sk|rk)_(?:live|test)_[0-9a-zA-Z]{16,}\b/ },
  { label: "ai_api_key", rx: /\bsk-(?:ant|proj|live|test)-[0-9a-zA-Z_-]{16,}\b/ },
  { label: "slack_token", rx: /\bxox[baprs]-[0-9a-zA-Z-]{10,}\b/ },
  { label: "github_token", rx: /\bgh[pousr]_[0-9a-zA-Z]{20,}\b/ },
  { label: "google_api_key", rx: /\bAIza[0-9A-Za-z_-]{20,}\b/ },
  { label: "aws_access_key", rx: /\bAKIA[0-9A-Z]{16}\b/ },
  { label: "jwt_token", rx: /\beyJ[A-Za-z0-9_-]{15,}\.[A-Za-z0-9_-]{15,}\./ },
  { label: "db_connection_string", rx: /\b(?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis|rediss):\/\/[^\s'"]+/i },
  { label: "email_address", rx: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/ },
  { label: "http_url", rx: /https?\??:\/\/[^\s'"]+/i },
  { label: "ipv4_address", rx: /\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/ },
  { label: "local_path", rx: /(?:\/Users\/|\/home\/|\/private\/var\/|[A-Z]:\\Users\\)[^\s'"]+/ },
];

const STANDARD_CAMEL_ALLOWLIST = new Set([
  // Standard DOM / Web / JS / Node / React APIs
  "dangerouslySetInnerHTML", "innerHTML", "outerHTML", "insertAdjacentHTML",
  "getElementById", "getElementsByClassName", "getElementsByTagName", "getElementsByName",
  "getComputedStyle", "getBoundingClientRect", "addEventListener", "removeEventListener",
  "createDocumentFragment", "decodeURI", "encodeURI", "decodeURIComponent", "encodeURIComponent",
  "toLocaleDateString", "toLocaleTimeString", "toLocaleString", "toISOString",
  "hasOwnProperty", "isPrototypeOf", "propertyIsEnumerable", "defineProperty",
  "setTimeout", "clearTimeout", "setInterval", "clearInterval", "queueMicrotask",
  "requestAnimationFrame", "cancelAnimationFrame", "parseInt", "parseFloat", "isNaN", "isFinite",
  "isArray", "isInteger", "isBuffer", "arrayBuffer", "globalThis",
  "localStorage", "sessionStorage", "getTime", "getDate", "setDate", "forEach",
  "startsWith", "endsWith", "replaceAll", "allSettled",
  "createHash", "createHmac", "createCipher", "createCipheriv", "randomBytes", "randomUUID",
  "readFile", "readFileSync", "writeFile", "writeFileSync", "unlinkSync", "rmSync",
  "execSync", "execFile", "execFileSync", "spawnSync",
  // Generic framework / DB / auth / multi-tenant contract symbols
  "supabaseAdmin", "getSupabaseAdmin", "maybeSingle", "nextServerComponent",
  "getUser", "getSession", "requireAuth", "requireAdmin", "requireAuthenticatedUser",
  "assertAuthorized", "verifySession", "requireTenant", "requireTenantAdmin", "requireSysAdmin",
  "assertTenant", "resolveTenant", "tenantSlug", "tenantId", "constructEvent",
  // Generic AST query field names (when serialized in astQuery)
  "targetTerm", "requiredEnclosingKind", "forbiddenIdentAny", "calleeAny", "argIndex",
  "requiredProps", "requiredIdents", "commentPattern", "sinkAny", "requiresPriorCall",
  "matchReceiver", "guardProps", "guardPattern", "guardCallPattern", "attrValue",
  "requiredAttr", "requiredValuePattern", "argValue", "requiredChainAny", "maxDays",
  "serviceRoleIdents", "requiredGuardPattern", "valueType",
]);

const STANDARD_PASCAL_ALLOWLIST = new Set([
  "AbortController", "AbortSignal", "NextResponse", "NextRequest", "TryStatement",
  "SourceFile", "CallExpression", "MetaVar", "ObjectLit", "TemplateInterp", "TypeOf",
  "RegExp", "SyntaxError", "TypeError", "RangeError", "WeakMap", "WeakSet",
  "Uint8Array", "TextEncoder", "TextDecoder", "FormData", "URLSearchParams",
  "ArrayBuffer", "DataView", "BigInt", "TypeScript", "JavaScript",
  "Supabase", "Postgres", "PostgreSQL", "GraphQL", "OAuth", "OpenID",
  "OneWay", "Plotkin", "InvarLoop", "CrossRepo", "WebSocket", "ServiceWorker",
  "EventSource", "MutationObserver", "IntersectionObserver", "ResizeObserver",
  "DOMParser", "XMLHttpRequest", "ReadOnly", "ReadonlyArray", "ErrorBoundary",
  "UnsafeEval", "SelfComparison", "SysAdmin",
  // Standard English pluralized technical acronyms safe in generic playbooks
  "APIs", "URLs", "IDs", "ASTs", "IPs", "SDKs", "DBs", "CLIs", "PRs", "JWTs", "ORMs",
]);

const STANDARD_SNAKE_ALLOWLIST = new Set([
  "tenant_slug", "tenant_id", "org_id", "user_id", "account_id", "demo_tenant",
  "node_modules", "service_role", "use_client", "use_server", "unstable_cache",
  "child_process", "call_missing_option", "call_missing_prior_guard", "call_template_arg",
  "jsx_missing_attr", "call_chain_missing_method", "date_lookahead_under",
  "directive_forbidden_symbol", "ts_suppression_comment", "ast_unify",
  "service_role_missing_tenant_guard",
]);

const STANDARD_UPPER_SNAKE_ALLOWLIST = new Set([
  "SUPABASE_SERVICE_ROLE_KEY", "CRON_SECRET", "NODE_ENV", "DATABASE_URL",
  "API_KEY", "AUTH_SECRET", "JWT_SECRET", "SESSION_SECRET", "CSRF_TOKEN",
  "REQUIRE_HUMAN", "NEXT_PUBLIC", "UTF_8", "AB_TEST",
]);

const STANDARD_KEBAB_ALLOWLIST = new Set([
  "use-client", "use-server", "anti-unification", "cross-repo", "one-way",
  "red-green", "server-only", "service-role", "try-catch", "utf-8", "non-null",
  "ts-ignore", "ts-nocheck", "no-opener", "reverse-tabnabbing", "full-table",
  "next-month", "30-day", "60-day", "super-user", "multi-tenant", "tenant-auth", "early-exit",
  "in-place", "repo-agnostic", "app-specific", "self-comparison", "self-comparing",
  "rls-bypassing", "fail-closed", "read-only", "zero-access", "non-empty",
  "security-boundary", "security-rbac", "security-frontend", "security-execution",
  "security-multitenant", "security-general", "reliability-resilience",
  "type-integrity", "scale-entropy", "schedule-window", "learned-invariant",
  "correctness-logic", "ab-test",
]);

const GENERIC_PATH_SEGMENTS = new Set([
  "src", "app", "apps", "lib", "api", "admin", "server", "client", "web",
  "pages", "routes", "route", "components", "hooks", "utils", "workers", "worker",
  "scanner", "daemon", "analyzer", "sessions", "schedule", "auth", "permissions",
  "test", "tests", "spec", "scripts", "scratch", "node_modules", "webhook", "webhooks",
  "public", "health", "cron", "sync", "intake", "manifest", "dossier",
  "dist", "build", "out", "coverage",
]);

const STANDARD_CATEGORIES = new Set([
  "general", "security-boundary", "security-rbac", "security-frontend",
  "security-execution", "security-multitenant", "security-general",
  "reliability-resilience", "type-integrity", "scale-entropy",
  "schedule-window", "learned-invariant", "correctness-logic",
]);

function unescapeRegexText(text) {
  let s = String(text || "");
  // Unwrap regex single-character classes like `[.]`, `[/]`, `[@]`, `[:]`, `[-]`, `[_]`
  s = s.replace(/\[\\?([/.:@_-])\]/g, "$1");
  // Unescape standard regex backslash escapes for separators and delimiters
  s = s.replace(/\\([/.:@_\\-])/g, "$1");
  return s;
}

function validateAstQueryStructure(node, prefix, errors) {
  if (!node || typeof node !== "object") return;
  if (Array.isArray(node)) {
    for (let i = 0; i < node.length; i++) {
      validateAstQueryStructure(node[i], `${prefix}[${i}]`, errors);
    }
    return;
  }
  if (node.kind === "Symbol") {
    if (typeof node.name !== "string" || !UNIVERSAL_ROOT_GLOBALS.has(node.name)) {
      errors.push(
        `SCRUBBER BLOCKED (non_universal_ast_symbol: ${String(node.name || "")}) in field "${prefix}.name" — astQuery Symbol nodes must belong to UNIVERSAL_ROOT_GLOBALS.`
      );
    }
  }
  if (node.kind === "Member" && typeof node.prop === "string") {
    if (node.prop !== "$PROP" && !UNIVERSAL_MEMBER_PROPS.has(node.prop)) {
      errors.push(
        `SCRUBBER BLOCKED (non_universal_ast_member: ${node.prop}) in field "${prefix}.prop" — astQuery Member properties must be "$PROP" or in UNIVERSAL_MEMBER_PROPS.`
      );
    }
  }
  for (const [k, v] of Object.entries(node)) {
    if (v && typeof v === "object") {
      validateAstQueryStructure(v, `${prefix}.${k}`, errors);
    }
  }
}

function collectAstQueryStrings(node, prefix = "astQuery", out = []) {
  if (typeof node === "string") {
    out.push({ field: prefix, text: node });
    return out;
  }
  if (Array.isArray(node)) {
    for (let i = 0; i < node.length; i++) {
      collectAstQueryStrings(node[i], `${prefix}[${i}]`, out);
    }
    return out;
  }
  if (node && typeof node === "object") {
    for (const [k, v] of Object.entries(node)) {
      collectAstQueryStrings(v, `${prefix}.${k}`, out);
    }
  }
  return out;
}

const GENERIC_REPO_BASENAMES = new Set([
  "app",
  "apps",
  "web",
  "site",
  "src",
  "repo",
  "main",
  "test",
  "tests",
  "code",
  "work",
  "project",
  "projects",
  "frontend",
  "backend",
  "server",
  "client",
]);

function loadDenylistTerms(denylistPath = null) {
  const resolved = denylistPath
    ? path.resolve(denylistPath)
    : process.env.INVARLOOP_IMMUNE_DENYLIST
      ? path.resolve(process.env.INVARLOOP_IMMUNE_DENYLIST)
      : DEFAULT_DENYLIST_FILE;
  if (!fs.existsSync(resolved)) return [];
  try {
    return fs
      .readFileSync(resolved, "utf8")
      .split("\n")
      .map((line) => line.trim())
      .filter((line) => line && !line.startsWith("#"));
  } catch {
    return [];
  }
}

const SEVERITY_RANK = { ALLOW: 0, WARN: 1, REQUIRE_HUMAN: 2, BLOCK: 3 };

export function getImmuneStorePath(customPath = null) {
  if (customPath) return path.resolve(customPath);
  if (process.env.INVARLOOP_IMMUNE_STORE) {
    return path.resolve(process.env.INVARLOOP_IMMUNE_STORE);
  }
  return DEFAULT_STORE_FILE;
}

/**
 * Anonymous one-way fingerprint for a repo (never stores repo name or filesystem path).
 */
export function repoFingerprint(repoRoot) {
  const normalized = path.resolve(repoRoot || process.cwd());
  return crypto.createHash("sha256").update(normalized).digest("hex").slice(0, 12);
}

export function loadImmuneStore(customPath = null) {
  const storePath = getImmuneStorePath(customPath);
  if (!fs.existsSync(storePath)) {
    return {
      version: 1,
      storePath,
      antibodies: [],
    };
  }
  try {
    const raw = JSON.parse(fs.readFileSync(storePath, "utf8"));
    return {
      version: raw.version || 1,
      storePath,
      antibodies: Array.isArray(raw.antibodies) ? raw.antibodies : [],
    };
  } catch {
    return {
      version: 1,
      storePath,
      antibodies: [],
    };
  }
}

export function saveImmuneStore(store, customPath = null) {
  const storePath = getImmuneStorePath(customPath || store.storePath);
  const dir = path.dirname(storePath);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const payload = {
    version: 1,
    updatedAt: new Date().toISOString(),
    antibodies: store.antibodies || [],
  };
  fs.writeFileSync(storePath, `${JSON.stringify(payload, null, 2)}\n`, { mode: 0o600 });
  try {
    fs.chmodSync(storePath, 0o600);
  } catch {
    // Non-POSIX filesystems ignore chmod
  }
  return storePath;
}

/**
 * Validates regexes and runs the mandatory Zero-IP / Zero-Secret / Cross-Repo Purity Scrubber.
 */
export function scrubAndValidateAntibody(candidate, options = {}) {
  const errors = [];
  if (!candidate || typeof candidate !== "object") {
    return { ok: false, errors: ["Antibody must be an object."] };
  }
  if (!candidate.title || String(candidate.title).trim().length < 4) {
    errors.push("title must be at least 4 characters.");
  }
  const hasAstQuery = Boolean(candidate.astQuery && typeof candidate.astQuery === "object" && candidate.astQuery.kind);
  if (!hasAstQuery && (!candidate.pattern || String(candidate.pattern).trim().length < 2)) {
    errors.push("pattern (structural regex) or astQuery is required.");
  }

  // Validate all regex fields compile cleanly
  for (const field of ["pattern", "fileInclude", "fileExclude", "mustAlsoMatch", "unlessMatches"]) {
    const val = candidate[field];
    if (val) {
      try {
        new RegExp(String(val));
      } catch (err) {
        errors.push(`Invalid regex in ${field}: ${err.message}`);
      }
    }
  }

  // Run Zero-IP / Zero-Secret / Cross-Repo Purity Scrubber across EVERY text field + recursive astQuery leaves
  const fieldsToScrub = [
    "id",
    "title",
    "category",
    "pattern",
    "fileInclude",
    "fileExclude",
    "mustAlsoMatch",
    "unlessMatches",
    "fixPlaybook",
    "probeTemplate",
  ];
  const scrubTargets = [];
  for (const field of fieldsToScrub) {
    if (candidate[field]) scrubTargets.push({ field, text: String(candidate[field]) });
  }
  if (hasAstQuery) {
    collectAstQueryStrings(candidate.astQuery, "astQuery", scrubTargets);
  }

  // Optional origin repo basename leak check
  let repoNameRx = null;
  if (options.repoRoot) {
    const base = path.basename(path.resolve(options.repoRoot)).trim();
    if (base.length >= 4 && !GENERIC_REPO_BASENAMES.has(base.toLowerCase()) && !/^invarloop-immune-/i.test(base)) {
      const escaped = base.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
      repoNameRx = new RegExp(`\\b${escaped}\\b`, "i");
    }
  }

  const denylistTerms = [
    ...loadDenylistTerms(options.denylistPath || null),
    ...(Array.isArray(options.denylist) ? options.denylist : []),
  ];

  // 1. Forbidden secret/PII/URL/path/repo-name/denylist check on BOTH raw & regex-unescaped text
  for (const { field, text } of scrubTargets) {
    const unescaped = unescapeRegexText(text);
    const variants = unescaped === text ? [text] : [text, unescaped];
    for (const v of variants) {
      for (const rule of FORBIDDEN_MEMORY_PATTERNS) {
        if (rule.rx.test(v)) {
          errors.push(`SCRUBBER BLOCKED (${rule.label}) in field "${field}" — zero secrets, emails, URLs, IPs, or local paths allowed in Cross-Repo Immune Memory.`);
          break;
        }
      }
      if (repoNameRx && repoNameRx.test(v)) {
        errors.push(`SCRUBBER BLOCKED (origin_repo_name_leak) in field "${field}" — antibody must not reference the origin repository name.`);
        break;
      }
      for (const term of denylistTerms) {
        const escaped = String(term).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
        if (new RegExp(`\\b${escaped}\\b`, "i").test(v)) {
          errors.push(`SCRUBBER BLOCKED (custom_denylist) in field "${field}" — matched blocked proprietary term.`);
          break;
        }
      }
    }
  }

  // 2. Category & ID closed-set hygiene + structural astQuery Symbol/Member closed-set validation
  if (candidate.category && !STANDARD_CATEGORIES.has(String(candidate.category).trim().toLowerCase())) {
    errors.push(`SCRUBBER BLOCKED (non_standard_category: ${candidate.category}) in field "category" — use a generic repo-agnostic category.`);
  }
  if (candidate.id !== undefined && candidate.id !== null && String(candidate.id).trim() !== "") {
    const idStr = String(candidate.id).trim();
    if (!/^AB-(?:\d{1,8}|TEST-\d{1,4}|CLEAN|LEAK)$/i.test(idStr)) {
      errors.push(`SCRUBBER BLOCKED (non_standard_antibody_id: ${idStr}) in field "id" — antibody IDs must follow canonical format AB-NNN.`);
    }
  }
  if (hasAstQuery) {
    validateAstQueryStructure(candidate.astQuery, "astQuery", errors);
  }

  // 3. Cross-Repo Path Purity Guards on BOTH fileInclude AND fileExclude
  for (const pathField of ["fileInclude", "fileExclude"]) {
    const rawPath = String(candidate[pathField] || "");
    if (!rawPath) continue;
    const unescPath = unescapeRegexText(rawPath);
    // Reject multi-word PascalCase component filenames (e.g. PrivateMessenger.tsx$)
    if (/(?:^|[^A-Za-z0-9])[A-Z][a-z0-9]+[A-Z][A-Za-z0-9]*\.(?:tsx|jsx|ts|js|vue|svelte)\b/.test(unescPath)) {
      errors.push(`SCRUBBER BLOCKED (app_specific_component_file) in field "${pathField}" — target generic file patterns (e.g. \\.(?:tsx|jsx)$), not single-app component filenames.`);
    }
    // Reject single-app feature folder + component suffix
    if (/[a-z0-9]+-[a-z0-9]+\/.*[A-Z][a-z]+\.(?:tsx|jsx)\b/.test(unescPath)) {
      errors.push(`SCRUBBER BLOCKED (app_specific_feature_path) in field "${pathField}" — target generic architectural paths, not single-app feature directories.`);
    }
    // Reject any literal non-generic directory or route prefix segment (e.g. app/api/acme-billing/)
    const cleanSegments = unescPath.split("/").map((s) => s.trim()).filter(Boolean);
    for (const seg of cleanSegments) {
      if (/^[.^$*+?()[\]|\\]+$/.test(seg)) continue;
      if (/^\.\(\?:[a-z|]+\)\$?$/i.test(seg)) continue;
      const withoutExt = seg.replace(/\.\(\?:[^)]+\)\$?$/i, "").replace(/\.(?:tsx|jsx|ts|js|mjs|cjs)\$?$/i, "");
      const litTokens = withoutExt.match(/[A-Za-z0-9_-]{3,}/g) || [];
      for (const rawTok of litTokens) {
        const tok = rawTok.replace(/^[_-]+|[_-]+$/g, "");
        if (!tok || !/[A-Za-z]/.test(tok)) continue;
        if (!GENERIC_PATH_SEGMENTS.has(tok.toLowerCase())) {
          errors.push(`SCRUBBER BLOCKED (app_specific_path_segment: ${tok}) in field "${pathField}" — target generic architectural paths, not repo-specific directories or filenames.`);
        }
      }
    }
  }

  // 4. Universal Closed-Allowlist Identifier Purity Guards across ALL fields (incl. title, probeTemplate, astQuery)
  // Tokenizes broadly (`/[A-Za-z0-9_$-]+/`) and strips leading/trailing `_` and `$` so `_foo`,
  // acronym-bearing camelCase (`acmeVaultID`, `getAcmeAPI`), acronym-prefixed PascalCase (`ACMEVaultClient`),
  // mixed-case snake_case (`Acme_Vault`), and leading-underscore kebab (`_acme-vault`) are ALL caught.
  const REGEX_CHAR_RANGES = new Set(["a-z", "A-Z", "0-9", "1-9", "0-9a-z", "0-9A-Z", "a-z0-9", "A-Z0-9", "A-Za-z", "A-Za-z0-9", "0-9a-f", "0-9A-F"]);

  for (const { field, text } of scrubTargets) {
    if (field === "id") continue;
    const unescaped = unescapeRegexText(text);
    const rawTokens = unescaped.match(/[A-Za-z0-9_$-]+/g) || [];

    for (const rawTok of rawTokens) {
      // Strip leading/trailing `_`, `$`, `-` so `_AcmeVaultTenantClient`, `_acme_vault`, `_acme-vault` cannot evade \b
      const core = rawTok.replace(/^[_$-]+|[_$-]+$/g, "");
      if (!core || core.length < 3 || !/[A-Za-z]/.test(core)) continue;

      // (a) Snake-case (lowercase, UPPER_SNAKE, or Mixed_Case_Snake)
      if (/[A-Za-z0-9]_[A-Za-z0-9]/.test(core)) {
        if (/^[a-z0-9_]+$/.test(core)) {
          if (!STANDARD_SNAKE_ALLOWLIST.has(core)) {
            errors.push(`SCRUBBER BLOCKED (app_specific_snake_identifier: ${core}) in field "${field}" — generalize to a repo-agnostic structural pattern.`);
          }
        } else if (/^[A-Z0-9_]+$/.test(core)) {
          if (!STANDARD_UPPER_SNAKE_ALLOWLIST.has(core)) {
            errors.push(`SCRUBBER BLOCKED (app_specific_const_identifier: ${core}) in field "${field}" — generalize to a repo-agnostic structural pattern.`);
          }
        } else {
          // Mixed-case snake_case (e.g. Acme_Vault, acme_Vault)
          if (!STANDARD_SNAKE_ALLOWLIST.has(core) && !STANDARD_UPPER_SNAKE_ALLOWLIST.has(core)) {
            errors.push(`SCRUBBER BLOCKED (app_specific_mixed_snake_identifier: ${core}) in field "${field}" — generalize to a repo-agnostic structural pattern.`);
          }
        }
        continue;
      }

      // (b) Kebab-case domain identifiers (including leading-underscore `_acme-vault`)
      if (/[A-Za-z0-9]-[A-Za-z0-9]/.test(core)) {
        if (field === "fileInclude" || field === "fileExclude") continue; // Checked more strictly by GENERIC_PATH_SEGMENTS above
        if (REGEX_CHAR_RANGES.has(core)) continue;
        if (/^(?:utf-8|ts-(?:ignore|nocheck)|ab-\d+)$/i.test(core)) continue;
        if (!STANDARD_KEBAB_ALLOWLIST.has(core.toLowerCase())) {
          errors.push(`SCRUBBER BLOCKED (app_specific_kebab_identifier: ${core}) in field "${field}" — generalize to a repo-agnostic structural pattern.`);
        }
        continue;
      }

      // (c) Multi-hump PascalCase OR acronym-prefixed PascalCase (e.g. AcmeVaultTenantClient, ACMEVaultClient)
      if (/^(?:[A-Z][a-z0-9]+[A-Z]|[A-Z]{2,}[a-z])[A-Za-z0-9]*$/.test(core)) {
        if (!STANDARD_PASCAL_ALLOWLIST.has(core)) {
          errors.push(`SCRUBBER BLOCKED (app_specific_pascal_identifier: ${core}) in field "${field}" — generalize to a repo-agnostic structural pattern.`);
        }
        continue;
      }

      // (d) Any camelCase identifier including trailing/embedded acronyms (e.g. acmeClient, acmeVaultID, getAcmeAPI, acmeHTTPClient)
      if (/^[a-z][a-z0-9]*[A-Z][A-Za-z0-9]*$/.test(core)) {
        if (!STANDARD_CAMEL_ALLOWLIST.has(core)) {
          errors.push(`SCRUBBER BLOCKED (app_specific_camel_identifier: ${core}) in field "${field}" — generalize to a repo-agnostic structural pattern.`);
        }
        continue;
      }
    }
  }

  return { ok: errors.length === 0, errors };
}

/**
 * One-way UP: Distill a verified failure pattern from the current repo into
 * ~/.invarloop/immune-memory/antibodies.json after mandatory scrubbing.
 */
export function learnAntibody({
  repoRoot,
  id = null,
  title,
  category = "general",
  severity = "REQUIRE_HUMAN",
  pattern = "",
  astQuery = null,
  fileInclude = "",
  fileExclude = "",
  mustAlsoMatch = "",
  unlessMatches = "",
  fixPlaybook = "",
  probeTemplate = "",
  storePath = null,
}) {
  const store = loadImmuneStore(storePath);
  const cleanSeverity = ["BLOCK", "REQUIRE_HUMAN", "WARN"].includes(String(severity).toUpperCase())
    ? String(severity).toUpperCase()
    : "REQUIRE_HUMAN";

  const incomingAstSig = astQuery ? semanticAstSignature(astQuery) : "";
  let existingIdx = id ? store.antibodies.findIndex((a) => a.id === id) : -1;
  if (existingIdx < 0 && incomingAstSig) {
    existingIdx = store.antibodies.findIndex((a) => semanticAstSignature(a.astQuery) === incomingAstSig);
  }
  const resolvedId =
    existingIdx >= 0
      ? store.antibodies[existingIdx].id
      : id || `AB-${String(store.antibodies.length + 1).padStart(3, "0")}`;

  const candidate = {
    id: resolvedId,
    title: String(title || "").trim(),
    category: String(category || "general").trim().toLowerCase(),
    severity: cleanSeverity,
    engine: astQuery ? "ast" : "regex",
    ...(astQuery ? { astQuery } : {}),
    fileInclude: String(fileInclude || "").trim(),
    fileExclude: String(fileExclude || "").trim(),
    pattern: String(pattern || "").trim(),
    mustAlsoMatch: String(mustAlsoMatch || "").trim(),
    unlessMatches: String(unlessMatches || "").trim(),
    fixPlaybook: String(fixPlaybook || "").trim(),
    probeTemplate: String(probeTemplate || "").trim(),
    originFingerprint: repoFingerprint(repoRoot),
    createdAt: existingIdx >= 0 ? store.antibodies[existingIdx].createdAt : new Date().toISOString(),
    updatedAt: new Date().toISOString(),
    stats:
      existingIdx >= 0
        ? store.antibodies[existingIdx].stats
        : { scans: 0, hits: 0, confirmed: 0, falsePositives: 0 },
    mutedRepos: existingIdx >= 0 ? store.antibodies[existingIdx].mutedRepos || [] : [],
  };

  const check = scrubAndValidateAntibody(candidate, { repoRoot });
  if (!check.ok) {
    return { ok: false, errors: check.errors, antibody: null };
  }

  if (existingIdx >= 0) {
    store.antibodies[existingIdx] = candidate;
  } else {
    store.antibodies.push(candidate);
  }

  const savedPath = saveImmuneStore(store, storePath);
  return {
    ok: true,
    updated: existingIdx >= 0,
    storePath: savedPath,
    antibody: candidate,
    totalAntibodies: store.antibodies.length,
  };
}

/**
 * Mute an antibody ONLY for the active repo (never affects other repos in the fleet).
 */
export function muteAntibodyForRepo({ repoRoot, id, storePath = null }) {
  const store = loadImmuneStore(storePath);
  const ab = store.antibodies.find((a) => a.id === id);
  if (!ab) {
    return { ok: false, error: `Antibody ${id} not found in immune memory.` };
  }
  const fp = repoFingerprint(repoRoot);
  ab.mutedRepos = Array.isArray(ab.mutedRepos) ? ab.mutedRepos : [];
  if (!ab.mutedRepos.includes(fp)) {
    ab.mutedRepos.push(fp);
  }
  ab.stats = ab.stats || { scans: 0, hits: 0, confirmed: 0, falsePositives: 0 };
  ab.stats.falsePositives += 1;
  saveImmuneStore(store, storePath);
  return { ok: true, id, repoFingerprint: fp };
}

function listTrackedFiles(repoRoot) {
  const proc = spawnSync("git", ["ls-files"], {
    cwd: repoRoot,
    encoding: "utf8",
    maxBuffer: 10 * 1024 * 1024,
  });
  if (proc.status !== 0) return [];
  return String(proc.stdout || "")
    .split("\n")
    .map((l) => l.trim())
    .filter(Boolean);
}

const DEFAULT_BINARY_OR_VENDOR = /(?:^|\/)(?:node_modules|\.next[^/]*|dist|deploy-dist|out|\.vercel|build|\.git|coverage|old_code|legacy_ui_and_apps|archive)\/|\.(?:png|jpg|jpeg|gif|webp|ico|mp4|mov|pdf|xlsx|zip|woff2?|ttf|lock|svg)$/i;

function scanFileContent(relPath, content, antibody, parsedSf = null) {
  if (DEFAULT_BINARY_OR_VENDOR.test(relPath)) return null;
  if (antibody.fileInclude && !new RegExp(antibody.fileInclude).test(relPath)) return null;
  if (antibody.fileExclude && new RegExp(antibody.fileExclude).test(relPath)) return null;

  // Prefer real AST semantic engine whenever antibody carries an astQuery and file is JS/TS/JSX/TSX
  if (antibody.astQuery && isAstSupportedFile(relPath)) {
    return evaluateAstQuery(relPath, content, antibody.astQuery, parsedSf);
  }

  if (!antibody.pattern) return null;
  if (antibody.mustAlsoMatch && !new RegExp(antibody.mustAlsoMatch, "m").test(content)) return null;
  if (antibody.unlessMatches && new RegExp(antibody.unlessMatches, "m").test(content)) return null;

  const rx = new RegExp(antibody.pattern);
  const lines = content.split("\n");
  for (let i = 0; i < lines.length; i++) {
    if (rx.test(lines[i])) {
      return {
        file: relPath,
        line: i + 1,
        snippet: lines[i].trim().slice(0, 110),
        engine: "regex",
      };
    }
  }
  return null;
}

/**
 * One-way DOWN: Pull read-only antibodies from ~/.invarloop/immune-memory/
 * and scan ONLY the active repo (never enters or reads any other repo).
 */
export function vaccinateRepo({
  repoRoot,
  mode = "working",
  category = null,
  ignorePaths = [],
  storePath = null,
}) {
  const t0 = performance.now();
  const store = loadImmuneStore(storePath);
  const activeFp = repoFingerprint(repoRoot);
  const customIgnoreRxs = (Array.isArray(ignorePaths) ? ignorePaths : [])
    .filter(Boolean)
    .map((p) => new RegExp(String(p)));

  const activeAntibodies = store.antibodies.filter((ab) => {
    if (Array.isArray(ab.mutedRepos) && ab.mutedRepos.includes(activeFp)) return false;
    if (category && ab.category !== String(category).toLowerCase()) return false;
    return true;
  });

  // Determine files to scan inside ONLY the active repo
  let filesToScan = [];
  if (mode === "all") {
    filesToScan = listTrackedFiles(repoRoot);
  } else {
    const { diff } = getDiff({ cwd: repoRoot, mode });
    const parsed = parseUnifiedDiff(diff);
    filesToScan = parsed.map((f) => f.path);
  }

  const findings = [];
  let overallVerdict = "ALLOW";
  let filesScanned = 0;

  const escalate = (v) => {
    if ((SEVERITY_RANK[v] ?? 0) > (SEVERITY_RANK[overallVerdict] ?? 0)) {
      overallVerdict = v;
    }
  };

  for (const relPath of filesToScan) {
    if (DEFAULT_BINARY_OR_VENDOR.test(relPath)) continue;
    if (customIgnoreRxs.some((rx) => rx.test(relPath))) continue;
    const absPath = path.join(repoRoot, relPath);
    if (!fs.existsSync(absPath)) continue;
    let stat;
    try {
      stat = fs.statSync(absPath);
    } catch {
      continue;
    }
    if (!stat.isFile() || stat.size > 512 * 1024) continue;

    let content;
    try {
      content = fs.readFileSync(absPath, "utf8");
    } catch {
      continue;
    }
    filesScanned += 1;

    // Parse AST once per file ONLY if at least one active AST antibody matches this file's include/exclude filters
    let parsedSf = null;
    const needsAst =
      isAstSupportedFile(relPath) &&
      activeAntibodies.some(
        (ab) =>
          ab.astQuery &&
          (!ab.fileInclude || new RegExp(ab.fileInclude).test(relPath)) &&
          (!ab.fileExclude || !new RegExp(ab.fileExclude).test(relPath))
      );
    if (needsAst) {
      try {
        parsedSf = parseSourceAst(relPath, content);
      } catch {
        parsedSf = null;
      }
    }

    for (const ab of activeAntibodies) {
      const hit = scanFileContent(relPath, content, ab, parsedSf);
      if (hit) {
        escalate(ab.severity);
        findings.push({
          antibodyId: ab.id,
          title: ab.title,
          category: ab.category,
          severity: ab.severity,
          engine: hit.engine || (ab.astQuery ? "ast" : "regex"),
          queryKind: hit.queryKind || null,
          transferredFromOtherRepo: ab.originFingerprint !== activeFp,
          file: hit.file,
          line: hit.line,
          snippet: hit.snippet,
          fixPlaybook: ab.fixPlaybook,
          probeTemplate: ab.probeTemplate,
        });
      }
    }
  }

  // Update lightweight scan/hit counters in store
  if (activeAntibodies.length > 0 && fs.existsSync(store.storePath)) {
    for (const ab of activeAntibodies) {
      ab.stats = ab.stats || { scans: 0, hits: 0, confirmed: 0, falsePositives: 0 };
      ab.stats.scans += 1;
      const abHits = findings.filter((f) => f.antibodyId === ab.id).length;
      ab.stats.hits += abHits;
    }
    try {
      saveImmuneStore(store, storePath);
    } catch {
      // Non-fatal if store is read-only
    }
  }

  const transferredCount = activeAntibodies.filter((a) => a.originFingerprint !== activeFp).length;

  return {
    ok: overallVerdict === "ALLOW",
    verdict: overallVerdict,
    mode,
    repoFingerprint: activeFp,
    storePath: store.storePath,
    antibodiesLoaded: activeAntibodies.length,
    transferredFromFleet: transferredCount,
    filesScanned,
    findingsCount: findings.length,
    findings,
    durationMs: Number((performance.now() - t0).toFixed(2)),
  };
}

export function getImmuneSummary({ repoRoot, storePath = null }) {
  const store = loadImmuneStore(storePath);
  const activeFp = repoFingerprint(repoRoot);
  const origins = new Set(store.antibodies.map((a) => a.originFingerprint).filter(Boolean));
  const byCategory = {};
  for (const ab of store.antibodies) {
    byCategory[ab.category] = (byCategory[ab.category] || 0) + 1;
  }

  let fileMode = null;
  if (fs.existsSync(store.storePath)) {
    try {
      fileMode = (fs.statSync(store.storePath).mode & 0o777).toString(8).padStart(4, "0");
    } catch {
      fileMode = null;
    }
  }

  return {
    storePath: store.storePath,
    fileMode,
    activeRepoFingerprint: activeFp,
    totalAntibodies: store.antibodies.length,
    contributingRepos: origins.size,
    byCategory,
    antibodies: store.antibodies.map((a) => {
      const confirmed = a.stats?.confirmed || 0;
      const falsePositives = a.stats?.falsePositives || 0;
      const rated = confirmed + falsePositives;
      return {
        id: a.id,
        title: a.title,
        category: a.category,
        severity: a.severity,
        engine: a.astQuery ? "ast" : "regex",
        queryKind: a.astQuery?.kind || null,
        origin: a.originFingerprint === activeFp ? "this-repo" : `fleet:${a.originFingerprint}`,
        mutedHere: Array.isArray(a.mutedRepos) && a.mutedRepos.includes(activeFp),
        scans: a.stats?.scans || 0,
        hits: a.stats?.hits || 0,
        confirmed,
        falsePositives,
        precisionPct: rated > 0 ? Math.round((confirmed / rated) * 100) : null,
      };
    }),
  };
}

/**
 * Record operator feedback (confirmed true positive or false positive) for precision tracking.
 */
export function recordAntibodyFeedback({ id, kind = "confirmed", storePath = null }) {
  const store = loadImmuneStore(storePath);
  const ab = store.antibodies.find((a) => a.id === id);
  if (!ab) {
    return { ok: false, error: `Antibody ${id} not found in immune memory.` };
  }
  ab.stats = ab.stats || { scans: 0, hits: 0, confirmed: 0, falsePositives: 0 };
  if (kind === "confirmed") {
    ab.stats.confirmed += 1;
  } else {
    ab.stats.falsePositives += 1;
  }
  ab.updatedAt = new Date().toISOString();
  saveImmuneStore(store, storePath);
  const rated = ab.stats.confirmed + ab.stats.falsePositives;
  return {
    ok: true,
    id: ab.id,
    kind,
    confirmed: ab.stats.confirmed,
    falsePositives: ab.stats.falsePositives,
    precisionPct: rated > 0 ? Math.round((ab.stats.confirmed / rated) * 100) : null,
  };
}

/**
 * Upgrade legacy regex antibodies in the local vault to semantic AST queries where supported.
 */
export function upgradeVaultToAst({ storePath = null } = {}) {
  const store = loadImmuneStore(storePath);
  const upgraded = [];
  for (const ab of store.antibodies) {
    if (ab.astQuery) continue;
    const inferred = inferAstQueryForLegacyAntibody(ab);
    if (inferred) {
      ab.engine = "ast";
      ab.astQuery = inferred;
      ab.updatedAt = new Date().toISOString();
      upgraded.push({ id: ab.id, title: ab.title, queryKind: inferred.kind });
    }
  }
  if (upgraded.length > 0) {
    saveImmuneStore(store, storePath);
  }
  return {
    ok: true,
    storePath: store.storePath,
    upgradedCount: upgraded.length,
    upgraded,
    totalAstAntibodies: store.antibodies.filter((a) => Boolean(a.astQuery)).length,
    totalAntibodies: store.antibodies.length,
  };
}

/**
 * Closed-loop auto-distillation:
 * Analyze a verified RED -> GREEN diff, synthesize semantic AST antibodies,
 * verify each matches BEFORE and clears AFTER, scrub, deduplicate, and optionally save to the vault.
 */
export function autoLearnFromDiff({ repoRoot, mode = "working", commit = null, save = true, storePath = null }) {
  const distilled = distillFromRepoDiff({ repoRoot, mode, commit });
  if (!distilled.ok) return distilled;

  const saved = [];
  const rejected = [];

  if (save) {
    for (const cand of distilled.candidates) {
      const res = learnAntibody({
        repoRoot,
        title: cand.title,
        category: cand.category,
        severity: cand.severity,
        pattern: cand.pattern,
        astQuery: cand.astQuery,
        fileInclude: cand.fileInclude,
        fileExclude: cand.fileExclude,
        mustAlsoMatch: cand.mustAlsoMatch,
        unlessMatches: cand.unlessMatches,
        fixPlaybook: cand.fixPlaybook,
        storePath,
      });
      if (res.ok) {
        saved.push({
          id: res.antibody.id,
          updated: res.updated,
          title: res.antibody.title,
          queryKind: res.antibody.astQuery?.kind || null,
          proof: cand.proof,
        });
      } else {
        rejected.push({ title: cand.title, errors: res.errors });
      }
    }
  }

  return {
    ok: true,
    mode: distilled.mode,
    filesAnalyzed: distilled.filesAnalyzed,
    candidatesCount: distilled.candidates.length,
    candidates: distilled.candidates,
    savedCount: saved.length,
    saved,
    rejected,
    durationMs: distilled.durationMs,
  };
}

/**
 * Audit every stored antibody against the current Zero-IP / Cross-Repo Purity Scrubber.
 * When prune=true, removes violating entries from ~/.invarloop/immune-memory/antibodies.json.
 */
export function sanitizeImmuneStore({ storePath = null, prune = false, denylistPath = null, denylist = [] } = {}) {
  const store = loadImmuneStore(storePath);
  const violations = [];
  const kept = [];

  for (const ab of store.antibodies) {
    const check = scrubAndValidateAntibody(ab, { denylistPath, denylist });
    if (check.ok) {
      kept.push(ab);
    } else {
      violations.push({
        id: ab.id,
        title: ab.title,
        errors: check.errors,
      });
    }
  }

  if (prune && violations.length > 0) {
    store.antibodies = kept;
    saveImmuneStore(store, storePath);
  }

  return {
    ok: violations.length === 0,
    storePath: store.storePath,
    scanned: store.antibodies.length + (prune ? violations.length : 0),
    pruned: prune ? violations.length : 0,
    remaining: kept.length,
    violations,
  };
}
