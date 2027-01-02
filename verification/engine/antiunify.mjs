import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const ts = require("typescript");

/**
 * True top-level JS/TS/Web/Node global identifiers safe to preserve as standalone Symbols.
 * Local variable names like `raw`, `body`, `status`, `text`, `data` are NOT here—they always
 * alpha-normalize to MetaVars ($0, $1, ...) so cross-repo unification works for any variable name!
 */
export const UNIVERSAL_ROOT_GLOBALS = new Set([
  "Array", "Object", "String", "Number", "Boolean", "Symbol", "BigInt",
  "Math", "Date", "RegExp", "Error", "TypeError", "RangeError", "JSON",
  "Promise", "Map", "Set", "WeakMap", "WeakSet", "URL", "URLSearchParams",
  "Buffer", "Uint8Array", "TextEncoder", "TextDecoder", "Intl", "Reflect", "Proxy",
  "eval", "Function", "parseInt", "parseFloat", "isNaN", "isFinite",
  "encodeURI", "encodeURIComponent", "decodeURI", "decodeURIComponent",
  "setTimeout", "clearTimeout", "setInterval", "clearInterval", "queueMicrotask",
  "fetch", "Request", "Response", "Headers", "FormData", "AbortController", "AbortSignal",
  "console", "process", "globalThis", "window", "document", "navigator", "location",
  "localStorage", "sessionStorage", "crypto", "http", "https",
  "exec", "execSync", "execFile", "execFileSync", "spawn", "spawnSync",
]);

/**
 * Standard API method/property names safe to preserve ONLY on PropertyAccess (`obj.prop`),
 * never on standalone local variable identifiers.
 */
export const UNIVERSAL_MEMBER_PROPS = new Set([
  ...UNIVERSAL_ROOT_GLOBALS,
  "subtle", "createHash", "createHmac", "createCipher", "createCipheriv", "randomBytes", "randomUUID",
  "readFile", "readFileSync", "writeFile", "writeFileSync", "unlink", "unlinkSync", "rmSync",
  "parse", "stringify", "json", "text", "blob", "arrayBuffer",
  "query", "execute", "raw", "select", "insert", "update", "delete", "upsert", "from", "where", "limit",
  "innerHTML", "outerHTML", "dangerouslySetInnerHTML", "insertAdjacentHTML", "write", "writeln",
  "random", "now", "getTime", "getDate", "setDate", "toISOString",
  "min", "max", "floor", "ceil", "round", "abs", "trunc",
  "open", "assign", "freeze", "keys", "values", "entries", "defineProperty",
  "push", "pop", "shift", "unshift", "slice", "splice", "map", "filter", "reduce", "forEach", "find", "some", "every",
  "split", "join", "replace", "replaceAll", "match", "test", "trim", "includes", "startsWith", "endsWith",
  "then", "catch", "finally", "all", "allSettled", "race", "any",
  "status", "ok", "headers", "body", "cookies", "redirect", "next",
  "env", "argv", "exit", "cwd",
]);

/**
 * Small closed-set literal values that carry semantic security/correctness meaning
 * (e.g., weak hash algorithms, SQL wildcard '*', blank target, null/undefined/0/false).
 */
export const SEMANTIC_STRING_LITERALS = new Set([
  "md5", "sha1", "rc4", "des", "ecb", "*", "_blank", "use client", "use server",
  "undefined", "object", "string", "number", "boolean", "function",
  "GET", "POST", "PUT", "PATCH", "DELETE",
  "utf8", "utf-8", "hex", "base64",
]);

function isFunctionLike(node) {
  return (
    ts.isFunctionDeclaration(node) ||
    ts.isFunctionExpression(node) ||
    ts.isArrowFunction(node) ||
    ts.isMethodDeclaration(node)
  );
}

/**
 * Project a TypeScript AST node into a canonical, privacy-safe structural Term Tree.
 * Local/app-specific identifiers and non-semantic literals are alpha-normalized into
 * consistent MetaVars ($0, $1, ...) so repeated uses of the same local variable stay unified.
 */
export function astToTerm(node, sf, ctx = null) {
  const state = ctx || { varMap: new Map(), nextVar: 0 };
  const allocVar = (key) => {
    if (key && state.varMap.has(key)) return { kind: "MetaVar", id: state.varMap.get(key) };
    const id = `$${state.nextVar++}`;
    if (key) state.varMap.set(key, id);
    return { kind: "MetaVar", id };
  };

  if (!node) return { kind: "Empty" };
  if (ts.isParenthesizedExpression(node)) return astToTerm(node.expression, sf, state);
  if (ts.isAwaitExpression(node)) return { kind: "Await", expr: astToTerm(node.expression, sf, state) };

  if (ts.isCallExpression(node)) {
    return {
      kind: "Call",
      callee: astToTerm(node.expression, sf, state),
      args: node.arguments.map((a) => astToTerm(a, sf, state)),
    };
  }

  if (ts.isNewExpression(node)) {
    return {
      kind: "New",
      callee: astToTerm(node.expression, sf, state),
      args: (node.arguments || []).map((a) => astToTerm(a, sf, state)),
    };
  }

  if (ts.isPropertyAccessExpression(node)) {
    const propName = node.name.text;
    // Preserve universal API property names; abstract app-specific property names
    const prop = UNIVERSAL_MEMBER_PROPS.has(propName) ? propName : "$PROP";
    return {
      kind: "Member",
      object: astToTerm(node.expression, sf, state),
      prop,
    };
  }

  if (ts.isBinaryExpression(node)) {
    return {
      kind: "Binary",
      op: ts.tokenToString(node.operatorToken.kind) || String(node.operatorToken.kind),
      left: astToTerm(node.left, sf, state),
      right: astToTerm(node.right, sf, state),
    };
  }

  if (ts.isPrefixUnaryExpression(node)) {
    return {
      kind: "Unary",
      op: ts.tokenToString(node.operator) || String(node.operator),
      operand: astToTerm(node.operand, sf, state),
    };
  }

  if (ts.isTypeOfExpression(node)) {
    return {
      kind: "TypeOf",
      expr: astToTerm(node.expression, sf, state),
    };
  }

  if (ts.isIdentifier(node)) {
    if (UNIVERSAL_ROOT_GLOBALS.has(node.text)) {
      return { kind: "Symbol", name: node.text };
    }
    return allocVar(`id:${node.text}`);
  }

  if (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) {
    if (SEMANTIC_STRING_LITERALS.has(node.text)) {
      return { kind: "Literal", valueType: "string", value: node.text };
    }
    return allocVar(`str:${node.text}`);
  }

  if (ts.isTemplateExpression(node)) {
    return { kind: "TemplateInterp" };
  }

  if (ts.isNumericLiteral(node)) {
    const num = Number(node.text);
    if (num === 0 || num === 1 || num === -1) {
      return { kind: "Literal", valueType: "number", value: num };
    }
    return allocVar(`num:${node.text}`);
  }

  if (node.kind === ts.SyntaxKind.TrueKeyword || node.kind === ts.SyntaxKind.FalseKeyword) {
    return { kind: "Literal", valueType: "boolean", value: node.kind === ts.SyntaxKind.TrueKeyword };
  }

  if (node.kind === ts.SyntaxKind.NullKeyword) {
    return { kind: "Literal", valueType: "null", value: null };
  }

  if (ts.isObjectLiteralExpression(node)) {
    const keys = [];
    for (const p of node.properties) {
      if ((ts.isPropertyAssignment(p) || ts.isShorthandPropertyAssignment(p)) && (ts.isIdentifier(p.name) || ts.isStringLiteral(p.name))) {
        if (UNIVERSAL_MEMBER_PROPS.has(p.name.text)) keys.push(p.name.text);
      }
    }
    keys.sort();
    return { kind: "ObjectLit", keys };
  }

  if (ts.isJsxOpeningElement(node) || ts.isJsxSelfClosingElement(node)) {
    const tagText = node.tagName.getText(sf);
    const tag = /^[a-z]+$/.test(tagText) ? tagText : "$TAG";
    const attrs = {};
    for (const prop of node.attributes?.properties || []) {
      if (!ts.isJsxAttribute(prop) || !ts.isIdentifier(prop.name)) continue;
      if (UNIVERSAL_MEMBER_PROPS.has(prop.name.text) || prop.name.text === "target" || prop.name.text === "rel" || prop.name.text === "href") {
        let val = "$VAL";
        if (prop.initializer && ts.isStringLiteral(prop.initializer) && SEMANTIC_STRING_LITERALS.has(prop.initializer.text)) {
          val = prop.initializer.text;
        }
        attrs[prop.name.text] = val;
      }
    }
    return { kind: "Jsx", tag, attrs };
  }

  return allocVar(null);
}

/**
 * True Plotkin Anti-Unification (Least General Generalization / LGG) over two AST Term Trees.
 * Whenever two subterms diverge, a fresh MetaVar `$k` is introduced—and if the exact same
 * divergent pair `(t1, t2)` occurs again, the SAME `$k` is reused (preserving nonlinear bindings).
 */
export function antiUnifyTerms(t1, t2, ctx = null) {
  const state = ctx || { pairMap: new Map(), nextVar: 0 };

  const generalizePair = (a, b) => {
    const key = `${JSON.stringify(a)}||${JSON.stringify(b)}`;
    if (state.pairMap.has(key)) return { kind: "MetaVar", id: state.pairMap.get(key) };
    const id = `$${state.nextVar++}`;
    state.pairMap.set(key, id);
    return { kind: "MetaVar", id };
  };

  if (!t1 || !t2) return generalizePair(t1, t2);
  if (t1.kind !== t2.kind) return generalizePair(t1, t2);

  switch (t1.kind) {
    case "MetaVar":
      return generalizePair(t1, t2);
    case "Symbol":
      return t1.name === t2.name ? { kind: "Symbol", name: t1.name } : generalizePair(t1, t2);
    case "Literal":
      return t1.valueType === t2.valueType && t1.value === t2.value
        ? { ...t1 }
        : generalizePair(t1, t2);
    case "TemplateInterp":
    case "Empty":
      return { kind: t1.kind };
    case "Await":
      return { kind: "Await", expr: antiUnifyTerms(t1.expr, t2.expr, state) };
    case "TypeOf":
      return { kind: "TypeOf", expr: antiUnifyTerms(t1.expr, t2.expr, state) };
    case "Unary":
      return t1.op === t2.op
        ? { kind: "Unary", op: t1.op, operand: antiUnifyTerms(t1.operand, t2.operand, state) }
        : generalizePair(t1, t2);
    case "Binary":
      return t1.op === t2.op
        ? {
            kind: "Binary",
            op: t1.op,
            left: antiUnifyTerms(t1.left, t2.left, state),
            right: antiUnifyTerms(t1.right, t2.right, state),
          }
        : generalizePair(t1, t2);
    case "Member": {
      const objLgg = antiUnifyTerms(t1.object, t2.object, state);
      if (t1.prop === t2.prop) {
        return { kind: "Member", object: objLgg, prop: t1.prop };
      }
      if (objLgg.kind !== "MetaVar") {
        return { kind: "Member", object: objLgg, prop: "$PROP" };
      }
      return generalizePair(t1, t2);
    }
    case "Call":
    case "New":
      if (t1.args.length !== t2.args.length) return generalizePair(t1, t2);
      return {
        kind: t1.kind,
        callee: antiUnifyTerms(t1.callee, t2.callee, state),
        args: t1.args.map((a, i) => antiUnifyTerms(a, t2.args[i], state)),
      };
    case "ObjectLit": {
      const commonKeys = t1.keys.filter((k) => t2.keys.includes(k));
      return commonKeys.length > 0 ? { kind: "ObjectLit", keys: commonKeys } : generalizePair(t1, t2);
    }
    case "Jsx": {
      if (t1.tag !== t2.tag) return generalizePair(t1, t2);
      const attrs = {};
      for (const k of Object.keys(t1.attrs || {})) {
        if (k in (t2.attrs || {}) && t1.attrs[k] === t2.attrs[k]) {
          attrs[k] = t1.attrs[k];
        }
      }
      return Object.keys(attrs).length > 0 ? { kind: "Jsx", tag: t1.tag, attrs } : generalizePair(t1, t2);
    }
    default:
      return generalizePair(t1, t2);
  }
}

/**
 * Anti-unify an array of 2+ AST Term Trees into their Least General Generalization (LGG).
 */
export function antiUnifyAll(terms) {
  if (!Array.isArray(terms) || terms.length === 0) return null;
  let acc = terms[0];
  for (let i = 1; i < terms.length; i++) {
    acc = antiUnifyTerms(acc, terms[i]);
  }
  return acc;
}

/**
 * Verify that an unsupervised AST Term Tree is anchored to at least one concrete
 * UNIVERSAL_ROOT_GLOBAL symbol (e.g. `crypto`, `JSON`, `eval`, `URLSearchParams`, `localStorage`, `window`, `Math`)
 * so unanchored noise like `$0(true)` or `$0.includes($1.$PROP)` is NEVER synthesized.
 */
export function isNonlinearSelfComparison(term) {
  if (!term || term.kind !== "Binary") return false;
  if (!["===", "!==", "==", "!="].includes(term.op)) return false;
  if (!term.left || !term.right) return false;
  if (term.left.kind === "MetaVar" && term.right.kind === "MetaVar") {
    return term.left.id === term.right.id;
  }
  return JSON.stringify(term.left) === JSON.stringify(term.right);
}

export function hasUniversalAnchor(term) {
  if (!term || typeof term !== "object") return false;
  if (isNonlinearSelfComparison(term)) return true;
  if (term.kind === "Symbol" && UNIVERSAL_ROOT_GLOBALS.has(term.name)) return true;
  if (term.kind === "Jsx" && term.tag !== "$TAG") return true;
  if (term.expr && hasUniversalAnchor(term.expr)) return true;
  if (term.operand && hasUniversalAnchor(term.operand)) return true;
  if (term.left && hasUniversalAnchor(term.left)) return true;
  if (term.right && hasUniversalAnchor(term.right)) return true;
  if (term.object && hasUniversalAnchor(term.object)) return true;
  if (term.callee && hasUniversalAnchor(term.callee)) return true;
  if (Array.isArray(term.args) && term.args.some(hasUniversalAnchor)) return true;
  return false;
}

/**
 * Benign JS/Node stdlib utility calls whose bare *removal* in a refactor (Case 2)
 * does NOT constitute a universal bug pattern (e.g. `Array.from`, `Object.keys`,
 * `JSON.stringify`, `new Date().toISOString()`, `process.cwd()`).
 * Security-sensitive globals (`eval`, `Function`, `Math.random`, `crypto.createHash`,
 * `exec`, `execSync`, `innerHTML`, `dangerouslySetInnerHTML`, `fetch`, `window.*`,
 * `document.*`, `localStorage`) are intentionally EXCLUDED from this benign set.
 * Note: Case 1 (wrapping throwing parsers like `JSON.parse` in `try/catch`) is NOT
 * filtered by this gate.
 */
const BENIGN_STDLIB_MEMBER_CALLS = new Set([
  "Array.from", "Array.isArray", "Array.of",
  "Object.keys", "Object.values", "Object.entries", "Object.assign", "Object.freeze", "Object.defineProperty",
  "JSON.stringify", "JSON.parse",
  "Math.max", "Math.min", "Math.floor", "Math.ceil", "Math.round", "Math.abs",
  "Date.now",
  "process.cwd",
  "Promise.all", "Promise.allSettled", "Promise.race", "Promise.any",
  "Number.isNaN", "Number.isFinite", "Number.isInteger",
  "Buffer.from", "Buffer.isBuffer",
]);

const BENIGN_STDLIB_DIRECT_CALLS = new Set([
  "String", "Number", "Boolean", "BigInt", "Symbol",
  "parseInt", "parseFloat", "isNaN", "isFinite",
  "encodeURI", "encodeURIComponent", "decodeURI", "decodeURIComponent",
  "Array", "Object", "Date", "Error", "TypeError", "RangeError", "RegExp",
]);

const BENIGN_STDLIB_CONSTRUCTORS = new Set([
  "Date", "Map", "Set", "WeakMap", "WeakSet", "URL", "URLSearchParams",
  "RegExp", "Error", "TypeError", "RangeError", "Headers", "FormData",
  "TextEncoder", "TextDecoder", "Uint8Array", "AbortController",
]);

const BENIGN_DATE_METHODS = new Set([
  "toISOString", "getTime", "getDate", "setDate",
]);

export function isBenignStdlibTerm(term) {
  if (!term || typeof term !== "object") return false;
  if (term.kind === "Await") return isBenignStdlibTerm(term.expr);

  if (term.kind === "New") {
    return term.callee?.kind === "Symbol" && BENIGN_STDLIB_CONSTRUCTORS.has(term.callee.name);
  }

  if (term.kind === "Call") {
    const callee = term.callee;
    if (callee?.kind === "Symbol" && BENIGN_STDLIB_DIRECT_CALLS.has(callee.name)) {
      return true;
    }
    if (callee?.kind === "Member") {
      if (callee.object?.kind === "Symbol") {
        if (callee.object.name === "console") return true;
        if (BENIGN_STDLIB_MEMBER_CALLS.has(`${callee.object.name}.${callee.prop}`)) {
          return true;
        }
      }
      // `new Date(...).toISOString()` / `new Date(...).getTime()`
      if (
        callee.object?.kind === "New" &&
        callee.object.callee?.kind === "Symbol" &&
        callee.object.callee.name === "Date" &&
        BENIGN_DATE_METHODS.has(callee.prop)
      ) {
        return true;
      }
      // Pure method chained directly onto an already-benign stdlib call (e.g. `Object.keys($0).map(...)`)
      if (isBenignStdlibTerm(callee.object)) {
        return true;
      }
    }
  }

  return false;
}

/**
 * APIs that can legitimately throw at runtime (parse errors, network/TLS errors,
 * FS/process failures, storage/origin SecurityErrors) and therefore warrant Case 1
 * protective `try/catch` wrapper synthesis—preventing co-located non-throwing calls
 * (`new Date().toISOString()`, `JSON.stringify()`) from emitting false-positive rules.
 */
const THROWING_WRAP_ROOTS = new Set([
  "fetch", "URL", "RegExp", "atob", "btoa", "decodeURI", "decodeURIComponent",
  "eval", "Function", "exec", "execSync", "execFileSync", "spawnSync",
  "localStorage", "sessionStorage", "window", "document", "crypto",
]);

const THROWING_WRAP_MEMBERS = new Set([
  "JSON.parse", "fs.readFileSync", "fs.writeFileSync", "fs.unlinkSync", "fs.rmSync",
  "Buffer.from", "crypto.createHash", "crypto.createHmac", "crypto.createCipheriv",
]);

export function isThrowingApiTerm(term) {
  if (!term || typeof term !== "object") return false;
  if (term.kind === "Await") return isThrowingApiTerm(term.expr);
  if (term.kind === "New") {
    return term.callee?.kind === "Symbol" && THROWING_WRAP_ROOTS.has(term.callee.name);
  }
  if (term.kind === "Call") {
    const c = term.callee;
    if (c?.kind === "Symbol" && THROWING_WRAP_ROOTS.has(c.name)) return true;
    if (c?.kind === "Member") {
      if (c.object?.kind === "Symbol") {
        if (THROWING_WRAP_MEMBERS.has(`${c.object.name}.${c.prop}`)) return true;
        if (THROWING_WRAP_ROOTS.has(c.object.name)) return true;
      }
      if (c.object?.kind === "Member" && c.object.object?.kind === "Symbol") {
        if (THROWING_WRAP_ROOTS.has(c.object.object.name)) return true;
      }
      if (c.prop === "json" || c.prop === "parse" || c.prop === "readFileSync" || c.prop === "writeFileSync") {
        return true;
      }
    }
  }
  return false;
}

/**
 * Security / boundary hazard anchor for Case 2 (bare expression elimination):
 * Ensures bare diff-subtraction only distills genuine security/boundary/exfiltration
 * patterns (e.g. `eval`, `execSync`, `crypto.createHash("md5")`, `window.open(..., "_blank")`,
 * `window.location`, `process.env.$PROP.slice(...)`, `innerHTML`, `Math.random`)
 * rather than arbitrary arithmetic or refactor removals (`Math.min`, `Boolean(...)`).
 */
const HAZARD_ROOT_SYMBOLS = new Set([
  "eval", "Function", "exec", "execSync", "execFile", "execFileSync", "spawn", "spawnSync",
  "crypto", "window", "document", "localStorage", "sessionStorage", "process", "fetch",
]);

const HAZARD_MEMBER_PROPS = new Set([
  "innerHTML", "outerHTML", "dangerouslySetInnerHTML", "insertAdjacentHTML", "write", "writeln",
  "createHash", "createHmac", "createCipher", "createCipheriv", "random", "open", "location", "env",
  "exec", "execSync", "rmSync", "unlinkSync",
]);

const HAZARD_LITERALS = new Set(["md5", "sha1", "rc4", "des", "ecb", "_blank", "*"]);

export function hasHazardAnchor(term) {
  if (!term || typeof term !== "object") return false;
  if (isNonlinearSelfComparison(term)) return true;
  if (term.kind === "Symbol" && HAZARD_ROOT_SYMBOLS.has(term.name)) return true;
  if (term.kind === "Literal" && typeof term.value === "string" && HAZARD_LITERALS.has(term.value)) return true;
  if (term.kind === "Member" && HAZARD_MEMBER_PROPS.has(term.prop)) return true;
  if (term.kind === "Jsx" && term.attrs && (term.attrs.target === "_blank" || "dangerouslySetInnerHTML" in term.attrs)) {
    return true;
  }
  if (term.expr && hasHazardAnchor(term.expr)) return true;
  if (term.operand && hasHazardAnchor(term.operand)) return true;
  if (term.left && hasHazardAnchor(term.left)) return true;
  if (term.right && hasHazardAnchor(term.right)) return true;
  if (term.object && hasHazardAnchor(term.object)) return true;
  if (term.callee && hasHazardAnchor(term.callee)) return true;
  if (Array.isArray(term.args) && term.args.some(hasHazardAnchor)) return true;
  return false;
}

/**
 * Compute structural specificity score of a Term Tree (number of concrete non-MetaVar nodes).
 * Prevents vacuous over-general patterns like bare `$0` or `$0($1)` from entering Immune Memory.
 */
export function termSpecificity(term) {
  if (!term || typeof term !== "object") return 0;
  switch (term.kind) {
    case "MetaVar":
    case "Empty":
      return 0;
    case "Symbol":
    case "Literal":
    case "TemplateInterp":
      return 2;
    case "Await":
    case "TypeOf":
      return 1 + termSpecificity(term.expr);
    case "Unary":
      return 1 + termSpecificity(term.operand);
    case "Binary":
      if (isNonlinearSelfComparison(term)) return 4;
      return 1 + termSpecificity(term.left) + termSpecificity(term.right);
    case "Member":
      return (term.prop === "$PROP" ? 0 : 2) + termSpecificity(term.object);
    case "Call":
    case "New":
      return 1 + termSpecificity(term.callee) + (term.args || []).reduce((s, a) => s + termSpecificity(a), 0);
    case "ObjectLit":
      return (term.keys || []).length * 2;
    case "Jsx":
      return (term.tag === "$TAG" ? 0 : 1) + Object.keys(term.attrs || {}).length * 2;
    default:
      return 0;
  }
}

/**
 * Render a human-readable structural formula from an AST Term Tree for titles & playbooks.
 */
export function formatTerm(term) {
  if (!term) return "?";
  switch (term.kind) {
    case "MetaVar":
      return term.id;
    case "Symbol":
      return term.name;
    case "Literal":
      return JSON.stringify(term.value);
    case "TemplateInterp":
      return "`...${...}`";
    case "Await":
      return `await ${formatTerm(term.expr)}`;
    case "TypeOf":
      return `typeof ${formatTerm(term.expr)}`;
    case "Unary":
      return `${term.op}${formatTerm(term.operand)}`;
    case "Binary":
      return `${formatTerm(term.left)} ${term.op} ${formatTerm(term.right)}`;
    case "Member":
      return `${formatTerm(term.object)}.${term.prop}`;
    case "Call":
      return `${formatTerm(term.callee)}(${(term.args || []).map(formatTerm).join(", ")})`;
    case "New":
      return `new ${formatTerm(term.callee)}(${(term.args || []).map(formatTerm).join(", ")})`;
    case "ObjectLit":
      return `{ ${(term.keys || []).join(", ")} }`;
    case "Jsx": {
      const a = Object.entries(term.attrs || {})
        .map(([k, v]) => `${k}=${JSON.stringify(v)}`)
        .join(" ");
      return `<${term.tag}${a ? " " + a : ""} />`;
    }
    default:
      return "?";
  }
}

/**
 * Match a concrete TypeScript AST node against a synthesized Term Tree with
 * consistent MetaVar unification (nonlinear pattern matching: `$0 === $0` enforces equality).
 */
export function unifyNodeWithTerm(node, term, sf, env = new Map()) {
  if (!node || !term) return false;
  if (ts.isParenthesizedExpression(node)) return unifyNodeWithTerm(node.expression, term, sf, env);

  if (term.kind === "MetaVar") {
    const raw = node.getText(sf).trim();
    if (env.has(term.id)) {
      return env.get(term.id) === raw;
    }
    env.set(term.id, raw);
    return true;
  }

  if (term.kind === "Symbol") {
    return ts.isIdentifier(node) && node.text === term.name;
  }

  if (term.kind === "Literal") {
    if (term.valueType === "string") {
      return (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) && node.text === term.value;
    }
    if (term.valueType === "number") {
      return ts.isNumericLiteral(node) && Number(node.text) === term.value;
    }
    if (term.valueType === "boolean") {
      return (
        (term.value === true && node.kind === ts.SyntaxKind.TrueKeyword) ||
        (term.value === false && node.kind === ts.SyntaxKind.FalseKeyword)
      );
    }
    if (term.valueType === "null") {
      return node.kind === ts.SyntaxKind.NullKeyword;
    }
    return false;
  }

  if (term.kind === "TemplateInterp") {
    return ts.isTemplateExpression(node);
  }

  if (term.kind === "Await") {
    return ts.isAwaitExpression(node) && unifyNodeWithTerm(node.expression, term.expr, sf, env);
  }

  if (term.kind === "TypeOf") {
    return ts.isTypeOfExpression(node) && unifyNodeWithTerm(node.expression, term.expr, sf, env);
  }

  if (term.kind === "Unary") {
    return (
      ts.isPrefixUnaryExpression(node) &&
      ts.tokenToString(node.operator) === term.op &&
      unifyNodeWithTerm(node.operand, term.operand, sf, env)
    );
  }

  if (term.kind === "Binary") {
    return (
      ts.isBinaryExpression(node) &&
      ts.tokenToString(node.operatorToken.kind) === term.op &&
      unifyNodeWithTerm(node.left, term.left, sf, env) &&
      unifyNodeWithTerm(node.right, term.right, sf, env)
    );
  }

  if (term.kind === "Member") {
    if (!ts.isPropertyAccessExpression(node)) return false;
    if (term.prop !== "$PROP" && node.name.text !== term.prop) return false;
    return unifyNodeWithTerm(node.expression, term.object, sf, env);
  }

  if (term.kind === "Call") {
    if (!ts.isCallExpression(node)) return false;
    if (node.arguments.length !== (term.args || []).length) return false;
    if (!unifyNodeWithTerm(node.expression, term.callee, sf, env)) return false;
    return term.args.every((a, i) => unifyNodeWithTerm(node.arguments[i], a, sf, env));
  }

  if (term.kind === "New") {
    if (!ts.isNewExpression(node)) return false;
    const args = node.arguments || [];
    if (args.length !== (term.args || []).length) return false;
    if (!unifyNodeWithTerm(node.expression, term.callee, sf, env)) return false;
    return term.args.every((a, i) => unifyNodeWithTerm(args[i], a, sf, env));
  }

  if (term.kind === "ObjectLit") {
    if (!ts.isObjectLiteralExpression(node)) return false;
    const present = new Set();
    for (const p of node.properties) {
      if ((ts.isPropertyAssignment(p) || ts.isShorthandPropertyAssignment(p)) && (ts.isIdentifier(p.name) || ts.isStringLiteral(p.name))) {
        present.add(p.name.text);
      }
    }
    return (term.keys || []).every((k) => present.has(k));
  }

  if (term.kind === "Jsx") {
    if (!ts.isJsxOpeningElement(node) && !ts.isJsxSelfClosingElement(node)) return false;
    if (term.tag !== "$TAG" && node.tagName.getText(sf) !== term.tag) return false;
    const present = new Map();
    for (const p of node.attributes?.properties || []) {
      if (ts.isJsxAttribute(p) && ts.isIdentifier(p.name)) {
        const val = p.initializer && ts.isStringLiteral(p.initializer) ? p.initializer.text : "$VAL";
        present.set(p.name.text, val);
      }
    }
    for (const [k, v] of Object.entries(term.attrs || {})) {
      if (!present.has(k)) return false;
      if (v !== "$VAL" && present.get(k) !== v) return false;
    }
    return true;
  }

  return false;
}

/**
 * Collect candidate bug-bearing AST expressions from a SourceFile (calls, `new`, binary ops, JSX, assignments).
 */
function extractCandidateExpressions(sf, { preserveLocalNames = false } = {}) {
  const results = [];
  function walk(n) {
    const binOp = ts.isBinaryExpression(n) ? ts.tokenToString(n.operatorToken.kind) : "";
    const isSelfCompareCandidate =
      ts.isBinaryExpression(n) &&
      ["===", "!==", "==", "!="].includes(binOp) &&
      n.left.getText(sf).trim() === n.right.getText(sf).trim();

    if (
      ts.isCallExpression(n) ||
      ts.isNewExpression(n) ||
      isSelfCompareCandidate ||
      (ts.isBinaryExpression(n) && ["==", "!=", "="].includes(binOp)) ||
      ts.isJsxOpeningElement(n) ||
      ts.isJsxSelfClosingElement(n)
    ) {
      let inTry = false;
      let cur = n.parent;
      while (cur) {
        if (ts.isTryStatement(cur)) {
          inTry = true;
          break;
        }
        if (isFunctionLike(cur)) break;
        cur = cur.parent;
      }
      const term = astToTerm(n, sf);
      const rawTerm = preserveLocalNames ? astToRawTerm(n, sf) : null;
      const spec = termSpecificity(term);
      if (spec >= 3) {
        results.push({
          node: n,
          term,
          rawTerm,
          sig: JSON.stringify(term),
          spec,
          inTry,
        });
      }
    }
    ts.forEachChild(n, walk);
  }
  walk(sf);
  return results;
}

/**
 * Un-normalized AST term projection retaining original local identifiers (used strictly by the
 * Ablated Unscrubbed baseline to measure authentic AST-term identifier leakage without One-Way Glass).
 */
export function astToRawTerm(node, sf) {
  if (!node) return { kind: "Empty" };
  if (ts.isParenthesizedExpression(node)) return astToRawTerm(node.expression, sf);
  if (ts.isAwaitExpression(node)) return { kind: "Await", expr: astToRawTerm(node.expression, sf) };
  if (ts.isCallExpression(node)) {
    return {
      kind: "Call",
      callee: astToRawTerm(node.expression, sf),
      args: node.arguments.map((a) => astToRawTerm(a, sf)),
    };
  }
  if (ts.isNewExpression(node)) {
    return {
      kind: "New",
      callee: astToRawTerm(node.expression, sf),
      args: (node.arguments || []).map((a) => astToRawTerm(a, sf)),
    };
  }
  if (ts.isPropertyAccessExpression(node)) {
    return { kind: "Member", object: astToRawTerm(node.expression, sf), prop: node.name.text };
  }
  if (ts.isBinaryExpression(node)) {
    return {
      kind: "Binary",
      op: ts.tokenToString(node.operatorToken.kind) || String(node.operatorToken.kind),
      left: astToRawTerm(node.left, sf),
      right: astToRawTerm(node.right, sf),
    };
  }
  if (ts.isIdentifier(node)) return { kind: "Symbol", name: node.text };
  if (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) {
    return { kind: "Literal", valueType: "string", value: node.text };
  }
  if (ts.isNumericLiteral(node)) {
    return { kind: "Literal", valueType: "number", value: Number(node.text) };
  }
  if (node.kind === ts.SyntaxKind.TrueKeyword || node.kind === ts.SyntaxKind.FalseKeyword) {
    return { kind: "Literal", valueType: "boolean", value: node.kind === ts.SyntaxKind.TrueKeyword };
  }
  if (node.kind === ts.SyntaxKind.NullKeyword) {
    return { kind: "Literal", valueType: "null", value: null };
  }
  return { kind: "Raw", text: node.getText(sf).trim().slice(0, 80) };
}

function wrapBucketKey(term) {
  if (!term) return "Empty";
  if (term.kind === "Await") return `Await:${wrapBucketKey(term.expr)}`;
  if (term.kind === "Call" || term.kind === "New") {
    return `${term.kind}:${formatTerm(term.callee)}:${(term.args || []).length}`;
  }
  return `${term.kind}:${JSON.stringify(term)}`;
}

/**
 * Unsupervised AST Anti-Unification Synthesizer:
 * Given ANY novel (before, after) bugfix pair — with ZERO pre-defined bug templates —
 * identifies AST expressions that disappeared or were hardened (e.g. wrapped in try/catch)
 * and synthesizes a general, privacy-safe `ast_unify` antibody!
 */
export function synthesizeUnsupervisedAntibodies({
  relPath,
  beforeSf,
  afterSf,
  enableUniversalAnchor = true,
  enableBenignStdlibFilter = true,
  enableHazardGate = true,
  preserveLocalNames = false,
  disableAlphaNorm = false,
}) {
  const beforeExprs = extractCandidateExpressions(beforeSf, {
    preserveLocalNames: preserveLocalNames || disableAlphaNorm,
  });
  const afterExprs = extractCandidateExpressions(afterSf, { preserveLocalNames: false });

  const afterSigSet = new Set(afterExprs.map((e) => e.sig));
  const afterTrySigSet = new Set(afterExprs.filter((e) => e.inTry).map((e) => e.sig));

  const candidates = [];
  const emitted = new Set();

  // Case 1: Expression existed WITHOUT try/catch in `before`, and ONLY exists INSIDE try/catch in `after`.
  // Bucket by `(kind, calleeHead, arity)` so structurally distinct sites (e.g. `JSON.parse($0.$PROP)`
  // and `JSON.parse($0)`) genuinely undergo non-identity Plotkin anti-unification (`JSON.parse($0)`).
  const wrappedGroups = new Map();
  for (const b of beforeExprs) {
    if (!b.inTry && afterTrySigSet.has(b.sig)) {
      const afterHasBare = afterExprs.some((a) => a.sig === b.sig && !a.inTry);
      if (!afterHasBare) {
        const bKey = wrapBucketKey(b.term);
        if (!wrappedGroups.has(bKey)) wrappedGroups.set(bKey, []);
        wrappedGroups.get(bKey).push(b);
      }
    }
  }

  for (const group of wrappedGroups.values()) {
    if (disableAlphaNorm) {
      for (const item of group) {
        const rawTarget = item.rawTerm || item.term;
        const key = `try-raw:${JSON.stringify(rawTarget)}`;
        if (emitted.has(key)) continue;
        emitted.add(key);
        const formula = formatTerm(rawTarget);
        candidates.push({
          detectorKey: "unsupervised_ast_try_wrap",
          unsupervised: true,
          lggExecuted: false,
          lggNonIdentity: false,
          lggChangedFirstSite: false,
          lggSiteCount: 1,
          nonlinearLgg: false,
          title: `Unprotected ${formula} Outside try/catch Block`,
          category: "reliability-resilience",
          severity: "WARN",
          fileInclude: "\\.(?:ts|tsx|js|mjs)$",
          fileExclude: "(?:test|spec|node_modules)",
          pattern: "",
          fixPlaybook: `Wrap ${formula} in a try/catch block to handle runtime parse/execution failures gracefully.`,
          engine: "ast",
          astQuery: {
            kind: "ast_unify",
            targetTerm: rawTarget,
            requiredEnclosingKind: "TryStatement",
          },
        });
      }
      continue;
    }

    const lggExecuted = group.length > 1;
    const lgg = lggExecuted ? antiUnifyAll(group.map((g) => g.term)) : group[0].term;
    if (termSpecificity(lgg) < 4) continue;
    if (enableUniversalAnchor && !hasUniversalAnchor(lgg)) continue;
    if (enableHazardGate && !isThrowingApiTerm(lgg)) continue;
    const lggJson = JSON.stringify(lgg);
    const key = `try:${lggJson}`;
    if (emitted.has(key)) continue;
    emitted.add(key);

    const lggNonIdentity = lggExecuted && group.some((g) => JSON.stringify(g.term) !== lggJson);
    const lggChangedFirstSite = lggExecuted && JSON.stringify(group[0].term) !== lggJson;
    const formula = formatTerm(lgg);
    candidates.push({
      detectorKey: "unsupervised_ast_try_wrap",
      unsupervised: true,
      lggExecuted,
      lggNonIdentity,
      lggChangedFirstSite,
      lggSiteCount: group.length,
      nonlinearLgg: isNonlinearSelfComparison(lgg),
      title: `Unprotected ${formula} Outside try/catch Block`,
      category: "reliability-resilience",
      severity: "WARN",
      fileInclude: "\\.(?:ts|tsx|js|mjs)$",
      fileExclude: "(?:test|spec|node_modules)",
      pattern: "",
      fixPlaybook: `Wrap ${formula} in a try/catch block to handle runtime parse/execution failures gracefully.`,
      engine: "ast",
      astQuery: {
        kind: "ast_unify",
        targetTerm: lgg,
        requiredEnclosingKind: "TryStatement",
      },
    });
  }

  // Case 2: Buggy expression existed in `before` and was completely eliminated/replaced in `after`.
  // In standard One-Way Glass mode, apply Minimal Subtree Principle (`crypto.createHash("md5")`).
  // In `disableAlphaNorm` ablation mode, retain maximal un-normalized removed expressions directly
  // in `astQuery.targetTerm` to authentically measure raw AST-term leakage and cross-repo recall collapse.
  const allRemoved = beforeExprs.filter((b) => !afterSigSet.has(b.sig));

  if (disableAlphaNorm) {
    const maximalRemoved = allRemoved.filter((inner) => {
      const iStart = inner.node.getStart(beforeSf);
      const iEnd = inner.node.getEnd();
      return !allRemoved.some((outer) => {
        if (outer === inner) return false;
        const oStart = outer.node.getStart(beforeSf);
        const oEnd = outer.node.getEnd();
        return oStart <= iStart && oEnd >= iEnd && (oStart < iStart || oEnd > iEnd);
      });
    });

    for (const r of maximalRemoved.slice(0, 8)) {
      const rawTarget = r.rawTerm || r.term;
      if (rawTarget.kind === "Binary" && rawTarget.op === "=") continue;
      const key = `elim-raw:${JSON.stringify(rawTarget)}`;
      if (emitted.has(key)) continue;
      emitted.add(key);
      const formula = formatTerm(rawTarget);
      candidates.push({
        detectorKey: "unsupervised_raw_ast",
        unsupervised: true,
        lggExecuted: false,
        lggNonIdentity: false,
        lggChangedFirstSite: false,
        lggSiteCount: 1,
        nonlinearLgg: false,
        title: `Eliminated Bug Pattern: ${formula}`,
        category: "learned-invariant",
        severity: "WARN",
        fileInclude: "\\.(?:ts|tsx|js|mjs)$",
        fileExclude: "(?:test|spec|node_modules)",
        pattern: "",
        fixPlaybook: `Avoid ${formula}; replace with the verified safe alternative proven in prior RED -> GREEN fix.`,
        engine: "ast",
        astQuery: {
          kind: "ast_unify",
          targetTerm: rawTarget,
        },
      });
    }
    return candidates;
  }

  const removedExprs = allRemoved.filter((outer) => {
    const oStart = outer.node.getStart(beforeSf);
    const oEnd = outer.node.getEnd();
    return !allRemoved.some((inner) => {
      if (inner === outer) return false;
      const iStart = inner.node.getStart(beforeSf);
      const iEnd = inner.node.getEnd();
      return iStart >= oStart && iEnd <= oEnd && (iStart > oStart || iEnd < oEnd);
    });
  });

  // Group removed expressions by top-level (kind + primary callee/op) so 2+ similar removed sites
  // undergo true Plotkin anti-unification into their Least General Generalization (LGG)!
  const byBucket = new Map();
  for (const r of removedExprs) {
    const bucketKey =
      r.term.kind === "Call" || r.term.kind === "New"
        ? `${r.term.kind}:${formatTerm(r.term.callee)}:${(r.term.args || []).length}`
        : r.term.kind === "Binary"
          ? `Binary:${r.term.op}`
          : `${r.term.kind}:${r.sig}`;
    if (!byBucket.has(bucketKey)) byBucket.set(bucketKey, []);
    byBucket.get(bucketKey).push(r);
  }

  // Prefer highest-specificity removed structural patterns (up to 4 per file)
  const sortedBuckets = [...byBucket.values()].sort((a, b) => b[0].spec - a[0].spec);
  for (const group of sortedBuckets.slice(0, 4)) {
    const lggExecuted = group.length > 1;
    const lgg = lggExecuted ? antiUnifyAll(group.map((g) => g.term)) : group[0].term;
    if (!lgg || termSpecificity(lgg) < 4) continue;
    if (enableUniversalAnchor && !hasUniversalAnchor(lgg)) continue;
    if (enableBenignStdlibFilter && isBenignStdlibTerm(lgg)) continue;
    if (enableHazardGate && !hasHazardAnchor(lgg)) continue;
    // Skip overly generic assignments (`$0 = $1`) or console.* logging
    if (lgg.kind === "Binary" && lgg.op === "=" && lgg.left.kind === "MetaVar") continue;
    if (lgg.kind === "Call" && lgg.callee?.kind === "Member" && lgg.callee.object?.name === "console") continue;

    const lggJson = JSON.stringify(lgg);
    const key = `elim:${lggJson}`;
    if (emitted.has(key)) continue;
    emitted.add(key);

    const lggNonIdentity = lggExecuted && group.some((g) => JSON.stringify(g.term) !== lggJson);
    const lggChangedFirstSite = lggExecuted && JSON.stringify(group[0].term) !== lggJson;
    const formula = formatTerm(lgg);
    const isSecurityish = /\b(?:eval|Function|md5|sha1|innerHTML|dangerouslySetInnerHTML|exec|createCipher)\b/.test(formula);
    const isNonlinear = isNonlinearSelfComparison(lgg);
    candidates.push({
      detectorKey: isNonlinear ? "unsupervised_nonlinear_lgg" : "unsupervised_ast_lgg",
      unsupervised: true,
      lggExecuted,
      lggNonIdentity,
      lggChangedFirstSite,
      lggSiteCount: group.length,
      nonlinearLgg: isNonlinear,
      title: isNonlinear ? `Redundant Self-Comparison (${formula})` : `Eliminated Bug Pattern: ${formula}`,
      category: isSecurityish ? "security-general" : isNonlinear ? "correctness-logic" : "learned-invariant",
      severity: isSecurityish ? "REQUIRE_HUMAN" : "WARN",
      fileInclude: "\\.(?:ts|tsx|js|mjs)$",
      fileExclude: "(?:test|spec|node_modules)",
      pattern: "",
      fixPlaybook: isNonlinear
        ? `Compare distinct values instead of self-comparing identical operand ${formula}.`
        : `Avoid ${formula}; replace with the verified safe alternative proven in prior RED -> GREEN fix.`,
      engine: "ast",
      astQuery: {
        kind: "ast_unify",
        targetTerm: lgg,
      },
    });
  }

  return candidates;
}
