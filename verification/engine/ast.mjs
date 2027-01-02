import { createRequire } from "node:module";
import { unifyNodeWithTerm } from "./antiunify.mjs";

const require = createRequire(import.meta.url);
const ts = require("typescript");

const JS_TS_EXT_RX = /\.(?:[cm]?[jt]sx?)$/i;

export function isAstSupportedFile(relPath = "") {
  return JS_TS_EXT_RX.test(String(relPath));
}

function scriptKindForPath(relPath = "file.tsx") {
  const lower = String(relPath).toLowerCase();
  if (lower.endsWith(".tsx")) return ts.ScriptKind.TSX;
  if (lower.endsWith(".jsx")) return ts.ScriptKind.JSX;
  if (lower.endsWith(".ts") || lower.endsWith(".mts") || lower.endsWith(".cts")) return ts.ScriptKind.TS;
  return ts.ScriptKind.JS;
}

/**
 * Parse a JS/JSX/TS/TSX source string into a TypeScript SourceFile AST.
 */
export function parseSourceAst(relPath, content) {
  return ts.createSourceFile(
    relPath || "file.tsx",
    String(content || ""),
    ts.ScriptTarget.Latest,
    true,
    scriptKindForPath(relPath)
  );
}

function getLineAndSnippet(sf, node, content) {
  const pos = node.getStart(sf);
  const { line } = sf.getLineAndCharacterOfPosition(pos);
  const lines = content.split("\n");
  return {
    line: line + 1,
    snippet: (lines[line] || node.getText(sf)).trim().slice(0, 110),
  };
}

function getCalleeName(expr) {
  if (!expr) return "";
  if (ts.isIdentifier(expr)) return expr.text;
  if (ts.isPropertyAccessExpression(expr)) return expr.name.text;
  return "";
}

function getFullCalleeChain(expr) {
  if (!expr) return "";
  if (ts.isIdentifier(expr)) return expr.text;
  if (ts.isPropertyAccessExpression(expr)) {
    const left = getFullCalleeChain(expr.expression);
    return left ? `${left}.${expr.name.text}` : expr.name.text;
  }
  return "";
}

function isFunctionLike(node) {
  return (
    ts.isFunctionDeclaration(node) ||
    ts.isFunctionExpression(node) ||
    ts.isArrowFunction(node) ||
    ts.isMethodDeclaration(node)
  );
}

/**
 * Find the nearest enclosing function-like scope (or SourceFile) for intra-procedural checks.
 */
function findEnclosingScope(node, sf) {
  let cur = node.parent;
  while (cur) {
    if (isFunctionLike(cur)) return cur;
    cur = cur.parent;
  }
  return sf;
}

/**
 * Collect local variable initializers inside a scope so we can resolve
 * patterns like: const opts = { signal: controller.signal }; await fetch(url, opts);
 */
function collectLocalObjectBindings(scopeNode) {
  const bindings = new Map();
  function walk(n) {
    if (n !== scopeNode && isFunctionLike(n)) return;
    if (ts.isVariableDeclaration(n) && ts.isIdentifier(n.name) && n.initializer) {
      bindings.set(n.name.text, n.initializer);
    }
    ts.forEachChild(n, walk);
  }
  walk(scopeNode);
  return bindings;
}

function expressionContainsPropOrIdent(expr, propNames = [], identNames = [], bindings = new Map(), depth = 0) {
  if (!expr || depth > 4) return false;
  let found = false;
  const propSet = new Set(propNames);
  const identSet = new Set(identNames);

  function walk(n) {
    if (found) return;
    if (ts.isPropertyAssignment(n) || ts.isShorthandPropertyAssignment(n)) {
      const nameText = ts.isIdentifier(n.name) || ts.isStringLiteral(n.name) ? n.name.text : "";
      if (propSet.has(nameText)) {
        found = true;
        return;
      }
    }
    if (ts.isIdentifier(n)) {
      if (identSet.has(n.text)) {
        found = true;
        return;
      }
      if (bindings.has(n.text) && n === expr) {
        if (expressionContainsPropOrIdent(bindings.get(n.text), propNames, identNames, bindings, depth + 1)) {
          found = true;
          return;
        }
      }
    }
    if (ts.isSpreadAssignment(n) && ts.isIdentifier(n.expression) && bindings.has(n.expression.text)) {
      if (expressionContainsPropOrIdent(bindings.get(n.expression.text), propNames, identNames, bindings, depth + 1)) {
        found = true;
        return;
      }
    }
    ts.forEachChild(n, walk);
  }

  walk(expr);
  return found;
}

/**
 * Evaluate simple constant numeric expressions like `30`, `7 * 4`, `14 + 7`.
 */
export function evalStaticNumber(node) {
  if (!node) return null;
  if (ts.isParenthesizedExpression(node)) return evalStaticNumber(node.expression);
  if (ts.isNumericLiteral(node)) return Number(node.text);
  if (ts.isPrefixUnaryExpression(node) && node.operator === ts.SyntaxKind.MinusToken) {
    const val = evalStaticNumber(node.operand);
    return val === null ? null : -val;
  }
  if (ts.isBinaryExpression(node)) {
    const left = evalStaticNumber(node.left);
    const right = evalStaticNumber(node.right);
    if (left === null || right === null) return null;
    if (node.operatorToken.kind === ts.SyntaxKind.PlusToken) return left + right;
    if (node.operatorToken.kind === ts.SyntaxKind.MinusToken) return left - right;
    if (node.operatorToken.kind === ts.SyntaxKind.AsteriskToken) return left * right;
    if (node.operatorToken.kind === ts.SyntaxKind.SlashToken && right !== 0) return left / right;
  }
  return null;
}

/**
 * Check if a scope contains a guard statement (IfStatement or conditional check)
 * that executes strictly BEFORE `sinkPos` and matches `guardPattern` (or references receiver + property).
 */
function hasPriorGuardInScope(scopeNode, sf, sinkPos, query) {
  const guardRx = query.guardPattern ? new RegExp(query.guardPattern) : null;
  const guardProps = Array.isArray(query.guardProps) ? query.guardProps : [];
  let guarded = false;

  function walk(n) {
    if (guarded) return;
    if (n !== scopeNode && isFunctionLike(n)) return;
    const start = n.getStart(sf);
    if (start >= sinkPos) return;

    if (ts.isIfStatement(n) || ts.isConditionalExpression(n)) {
      const condText = n.expression ? n.expression.getText(sf) : n.condition.getText(sf);
      if (guardRx && guardRx.test(condText)) {
        guarded = true;
        return;
      }
      if (guardProps.length > 0) {
        let matchedProp = false;
        function checkCond(cn) {
          if (matchedProp) return;
          if (ts.isPropertyAccessExpression(cn) && guardProps.includes(cn.name.text)) {
            if (!query.receiverVar || cn.expression.getText(sf) === query.receiverVar) {
              matchedProp = true;
              return;
            }
          }
          ts.forEachChild(cn, checkCond);
        }
        checkCond(n.expression || n.condition);
        if (matchedProp) {
          guarded = true;
          return;
        }
      }
    }

    // Also accept early-exit guard helper calls like `requireAdmin(...)`, `assertOk(res)`
    if (query.guardCallPattern && ts.isCallExpression(n)) {
      const callee = getFullCalleeChain(n.expression);
      if (new RegExp(query.guardCallPattern).test(callee)) {
        guarded = true;
        return;
      }
    }

    ts.forEachChild(n, walk);
  }

  walk(scopeNode);
  return guarded;
}

/**
 * Walk outward from a CallExpression to collect every chained method name
 * on the same fluent expression (e.g. supabase.from('x').select('*').limit(50)).
 */
function collectFluentChainMethods(callNode) {
  const methods = new Set();
  // Walk upward (downstream chain)
  let cur = callNode;
  while (cur.parent) {
    if (ts.isPropertyAccessExpression(cur.parent) && cur.parent.expression === cur) {
      methods.add(cur.parent.name.text);
      if (ts.isCallExpression(cur.parent.parent) && cur.parent.parent.expression === cur.parent) {
        cur = cur.parent.parent;
        continue;
      }
    }
    break;
  }
  // Walk downward (upstream chain)
  let down = callNode.expression;
  while (down) {
    if (ts.isPropertyAccessExpression(down)) {
      methods.add(down.name.text);
      down = ts.isCallExpression(down.expression) ? down.expression.expression : down.expression;
    } else {
      break;
    }
  }
  return methods;
}

/**
 * Evaluate a structured, repo-agnostic `astQuery` against a parsed TypeScript AST.
 * Returns { file, line, snippet, engine: "ast", queryKind } or null.
 */
export function evaluateAstQuery(relPath, content, astQuery, parsedSf = null) {
  if (!astQuery || !astQuery.kind) return null;
  if (!isAstSupportedFile(relPath)) return null;

  const sf = parsedSf || parseSourceAst(relPath, content);
  const kind = astQuery.kind;

  // 1. call_missing_option: e.g. fetch(url, opts) without `signal` or AbortSignal/AbortController
  if (kind === "call_missing_option") {
    const callees = new Set(astQuery.calleeAny || (astQuery.callee ? [astQuery.callee] : []));
    const reqProps = astQuery.requiredProps || (astQuery.requiredProp ? [astQuery.requiredProp] : []);
    const reqIdents = astQuery.requiredIdents || [];
    let match = null;

    function walk(n) {
      if (match) return;
      if (ts.isCallExpression(n)) {
        const name = getCalleeName(n.expression);
        if (callees.has(name)) {
          const scope = findEnclosingScope(n, sf);
          const bindings = collectLocalObjectBindings(scope);
          const hasOption = n.arguments.some((arg) =>
            expressionContainsPropOrIdent(arg, reqProps, reqIdents, bindings)
          );

          if (!hasOption) {
            const loc = getLineAndSnippet(sf, n, content);
            match = { file: relPath, ...loc, engine: "ast", queryKind: kind };
            return;
          }
        }
      }
      ts.forEachChild(n, walk);
    }

    walk(sf);
    return match;
  }

  // 2. call_missing_prior_guard: Intra-procedural statement-order guard check
  // e.g. `await res.json()` inside a function that called `fetch(...)` without checking `res.ok` or `res.status` earlier
  if (kind === "call_missing_prior_guard") {
    const sinkMethods = new Set(astQuery.sinkAny || (astQuery.sink ? [astQuery.sink] : []));
    const requiresPriorCall = astQuery.requiresPriorCall || null;
    let match = null;

    function walk(n) {
      if (match) return;
      if (ts.isCallExpression(n)) {
        const methodName = getCalleeName(n.expression);
        if (sinkMethods.has(methodName)) {
          const scope = findEnclosingScope(n, sf);
          const sinkPos = n.getStart(sf);

          // Optional prerequisite: only apply if this scope actually invokes `requiresPriorCall` (e.g. `fetch`) earlier.
          // When `matchReceiver` is true, perform intra-procedural def-use tracking so `NextResponse.json(...)`
          // or unrelated `.json()` calls are ignored and ONLY the response variable assigned from `fetch(...)` is checked!
          const receiverVar =
            astQuery.matchReceiver && ts.isPropertyAccessExpression(n.expression) && ts.isIdentifier(n.expression.expression)
              ? n.expression.expression.text
              : null;

          if (receiverVar && ["Response", "NextResponse", "JSON"].includes(receiverVar)) {
            ts.forEachChild(n, walk);
            return;
          }

          if (requiresPriorCall) {
            let hasPrereq = false;
            const assignedReceivers = new Set();
            function findPrereq(sn) {
              if (sn !== scope && isFunctionLike(sn)) return;
              if (sn.getStart(sf) >= sinkPos) return;
              if (ts.isCallExpression(sn) && getCalleeName(sn.expression) === requiresPriorCall) {
                hasPrereq = true;
                // Track `const res = await fetch(...)` or `const res = fetch(...)`
                let p = sn.parent;
                if (p && ts.isAwaitExpression(p)) p = p.parent;
                if (p && ts.isVariableDeclaration(p) && ts.isIdentifier(p.name)) {
                  assignedReceivers.add(p.name.text);
                } else if (p && ts.isBinaryExpression(p) && p.operatorToken.kind === ts.SyntaxKind.EqualsToken && ts.isIdentifier(p.left)) {
                  assignedReceivers.add(p.left.text);
                }
              }
              ts.forEachChild(sn, findPrereq);
            }
            findPrereq(scope);
            if (!hasPrereq) {
              ts.forEachChild(n, walk);
              return;
            }
            if (receiverVar && assignedReceivers.size > 0 && !assignedReceivers.has(receiverVar)) {
              ts.forEachChild(n, walk);
              return;
            }
          }

          const guarded = hasPriorGuardInScope(scope, sf, sinkPos, {
            guardPattern: astQuery.guardPattern,
            guardProps: astQuery.guardProps,
            guardCallPattern: astQuery.guardCallPattern,
            receiverVar,
          });

          if (!guarded) {
            const loc = getLineAndSnippet(sf, n, content);
            match = { file: relPath, ...loc, engine: "ast", queryKind: kind };
            return;
          }
        }
      }
      ts.forEachChild(n, walk);
    }

    walk(sf);
    return match;
  }

  // 3. call_template_arg: Shell/eval injection via TemplateExpression or dynamic `+` concat
  if (kind === "call_template_arg") {
    const callees = new Set(astQuery.calleeAny || (astQuery.callee ? [astQuery.callee] : []));
    const argIndex = typeof astQuery.argIndex === "number" ? astQuery.argIndex : 0;
    let match = null;

    function isDynamicStringArg(arg) {
      if (!arg) return false;
      if (ts.isTemplateExpression(arg)) return true; // Has ${...} interpolation (NoSubstitutionTemplateLiteral is safe!)
      if (ts.isBinaryExpression(arg) && arg.operatorToken.kind === ts.SyntaxKind.PlusToken) {
        const leftLit = ts.isStringLiteral(arg.left) || ts.isNoSubstitutionTemplateLiteral(arg.left);
        const rightLit = ts.isStringLiteral(arg.right) || ts.isNoSubstitutionTemplateLiteral(arg.right);
        if (!leftLit || !rightLit) return true;
      }
      return false;
    }

    function walk(n) {
      if (match) return;
      if (ts.isCallExpression(n)) {
        const name = getCalleeName(n.expression);
        if (callees.has(name) && n.arguments.length > argIndex) {
          if (isDynamicStringArg(n.arguments[argIndex])) {
            const loc = getLineAndSnippet(sf, n, content);
            match = { file: relPath, ...loc, engine: "ast", queryKind: kind };
            return;
          }
        }
      }
      ts.forEachChild(n, walk);
    }

    walk(sf);
    return match;
  }

  // 4. jsx_missing_attr: e.g. <a target="_blank"> missing rel="noopener..." (multi-line safe)
  if (kind === "jsx_missing_attr") {
    const reqRx = astQuery.requiredValuePattern ? new RegExp(astQuery.requiredValuePattern, "i") : null;
    let match = null;

    function getAttrStringValue(attr) {
      if (!attr.initializer) return "";
      if (ts.isStringLiteral(attr.initializer)) return attr.initializer.text;
      if (ts.isJsxExpression(attr.initializer) && attr.initializer.expression) {
        if (ts.isStringLiteral(attr.initializer.expression) || ts.isNoSubstitutionTemplateLiteral(attr.initializer.expression)) {
          return attr.initializer.expression.text;
        }
        return attr.initializer.expression.getText(sf);
      }
      return "";
    }

    function checkJsxAttrs(node) {
      const attrs = node.attributes?.properties || [];
      let hasTrigger = false;
      let hasRequired = false;

      for (const prop of attrs) {
        if (!ts.isJsxAttribute(prop) || !ts.isIdentifier(prop.name)) continue;
        const name = prop.name.text;
        const val = getAttrStringValue(prop);
        if (name === astQuery.attr && (!astQuery.attrValue || val === astQuery.attrValue)) {
          hasTrigger = true;
        }
        if (name === astQuery.requiredAttr) {
          if (!reqRx || reqRx.test(val)) {
            hasRequired = true;
          }
        }
      }

      if (hasTrigger && !hasRequired) {
        const loc = getLineAndSnippet(sf, node, content);
        match = { file: relPath, ...loc, engine: "ast", queryKind: kind };
      }
    }

    function walk(n) {
      if (match) return;
      if (ts.isJsxOpeningElement(n) || ts.isJsxSelfClosingElement(n)) {
        checkJsxAttrs(n);
      }
      ts.forEachChild(n, walk);
    }

    walk(sf);
    return match;
  }

  // 5. directive_forbidden_symbol: e.g. 'use client' file importing/referencing server-only admin client
  if (kind === "directive_forbidden_symbol") {
    const requiredDirective = astQuery.directive || "use client";
    const forbidden = new Set(astQuery.forbiddenIdentAny || []);
    let hasDirective = false;

    for (const stmt of sf.statements) {
      if (ts.isExpressionStatement(stmt) && ts.isStringLiteral(stmt.expression)) {
        if (stmt.expression.text === requiredDirective) {
          hasDirective = true;
          break;
        }
      } else {
        break; // Directive prolog only exists at top of file
      }
    }

    if (!hasDirective) return null;

    let match = null;
    function walk(n) {
      if (match) return;
      if (ts.isImportDeclaration(n) && ts.isStringLiteral(n.moduleSpecifier)) {
        const spec = n.moduleSpecifier.text;
        for (const sym of forbidden) {
          if (spec.includes(sym)) {
            const loc = getLineAndSnippet(sf, n, content);
            match = { file: relPath, ...loc, engine: "ast", queryKind: kind };
            return;
          }
        }
      }
      if (ts.isIdentifier(n) && forbidden.has(n.text)) {
        const loc = getLineAndSnippet(sf, n, content);
        match = { file: relPath, ...loc, engine: "ast", queryKind: kind };
        return;
      }
      ts.forEachChild(n, walk);
    }

    walk(sf);
    return match;
  }

  // 6. call_chain_missing_method: e.g. .select('*') without .limit/.single/.maybeSingle/.eq/.range on the SAME fluent chain
  if (kind === "call_chain_missing_method") {
    const targetMethod = astQuery.method;
    const argVal = astQuery.argValue;
    const reqAny = astQuery.requiredChainAny || [];
    let match = null;

    function walk(n) {
      if (match) return;
      if (ts.isCallExpression(n) && getCalleeName(n.expression) === targetMethod) {
        const firstArg = n.arguments[0];
        const argMatches =
          !argVal ||
          (firstArg &&
            (ts.isStringLiteral(firstArg) || ts.isNoSubstitutionTemplateLiteral(firstArg)) &&
            firstArg.text.trim() === argVal);

        if (argMatches) {
          const chainMethods = collectFluentChainMethods(n);
          const hasBound = reqAny.some((m) => chainMethods.has(m));
          if (!hasBound) {
            const locNode = ts.isPropertyAccessExpression(n.expression) ? n.expression.name : n;
            const loc = getLineAndSnippet(sf, locNode, content);
            match = { file: relPath, ...loc, engine: "ast", queryKind: kind };
            return;
          }
        }
      }
      ts.forEachChild(n, walk);
    }

    walk(sf);
    return match;
  }

  // 7. ts_suppression_comment: Real TypeScript comment trivia check (ignores string literals mentioning "@ts-ignore")
  if (kind === "ts_suppression_comment") {
    const rx = new RegExp(astQuery.commentPattern || "@ts-(?:nocheck|ignore)\\b");
    const seenOffsets = new Set();
    let match = null;

    function checkRanges(ranges) {
      if (!ranges || match) return;
      for (const r of ranges) {
        if (seenOffsets.has(r.pos)) continue;
        seenOffsets.add(r.pos);
        const text = content.slice(r.pos, r.end);
        if (rx.test(text)) {
          const { line } = sf.getLineAndCharacterOfPosition(r.pos);
          match = {
            file: relPath,
            line: line + 1,
            snippet: text.trim().slice(0, 110),
            engine: "ast",
            queryKind: kind,
          };
          return;
        }
      }
    }

    function walk(n) {
      if (match) return;
      const fullStart = n.getFullStart();
      const end = n.getEnd();
      checkRanges(ts.getLeadingCommentRanges(content, fullStart));
      checkRanges(ts.getTrailingCommentRanges(content, end));
      ts.forEachChild(n, walk);
    }

    walk(sf);
    return match;
  }

  // 8. date_lookahead_under: Semantic evaluation of `setDate(x.getDate() + N)` where N <= maxDays
  if (kind === "date_lookahead_under") {
    const maxDays = typeof astQuery.maxDays === "number" ? astQuery.maxDays : 30;
    let match = null;

    function walk(n) {
      if (match) return;
      if (ts.isCallExpression(n) && getCalleeName(n.expression) === "setDate" && n.arguments.length >= 1) {
        const arg = n.arguments[0];
        if (ts.isBinaryExpression(arg) && arg.operatorToken.kind === ts.SyntaxKind.PlusToken) {
          const rhs = evalStaticNumber(arg.right);
          const lhs = evalStaticNumber(arg.left);
          const delta = rhs !== null ? rhs : lhs;
          if (delta !== null && delta > 0 && delta <= maxDays) {
            const loc = getLineAndSnippet(sf, n, content);
            match = { file: relPath, ...loc, engine: "ast", queryKind: kind };
            return;
          }
        }
      }
      ts.forEachChild(n, walk);
    }

    walk(sf);
    return match;
  }

  // 9. ast_unify: Unsupervised Plotkin Anti-Unified AST Term Matching (nonlinear MetaVar unification)
  if (kind === "ast_unify" && astQuery.targetTerm) {
    let match = null;
    const reqEnclosing = astQuery.requiredEnclosingKind || null;

    function isInsideEnclosing(node, kindName) {
      let cur = node.parent;
      while (cur) {
        if (kindName === "TryStatement" && ts.isTryStatement(cur)) return true;
        if (kindName === "IfStatement" && ts.isIfStatement(cur)) return true;
        if (isFunctionLike(cur)) break;
        cur = cur.parent;
      }
      return false;
    }

    function walk(n) {
      if (match) return;
      if (unifyNodeWithTerm(n, astQuery.targetTerm, sf, new Map())) {
        if (reqEnclosing && isInsideEnclosing(n, reqEnclosing)) {
          ts.forEachChild(n, walk);
          return;
        }
        const loc = getLineAndSnippet(sf, n, content);
        match = { file: relPath, ...loc, engine: "ast", queryKind: kind };
        return;
      }
      ts.forEachChild(n, walk);
    }

    walk(sf);
    return match;
  }

  // 10. service_role_missing_tenant_guard: Per-handler, order-sensitive, call-sensitive AST check.
  //     Verifies EVERY `.from()` / `.rpc()` sink inside an enclosing handler that uses an RLS-bypassing
  //     service-role client is protected by EITHER:
  //       (a) an authoritative tenant/sysadmin/webhook guard call or CRON_SECRET check strictly BEFORE the sink in that SAME handler, OR
  //       (b) an explicit tenant scoping predicate (`.eq("tenant_slug"|"tenant_id"|..., ...)` / `.in(...)` / `.match({ tenant_slug: ... })` / rpc tenant arg)
  //           chained directly on that SAME DB query expression.
  //     Immune to unused imports, comments, arbitrary error string literals, post-sink variables, and multi-handler routes.
  if (kind === "service_role_missing_tenant_guard") {
    const serviceRoleIdents = new Set(
      astQuery.serviceRoleIdents || ["getSupabaseAdmin", "supabaseAdmin", "SUPABASE_SERVICE_ROLE_KEY"]
    );
    const guardCallRx = new RegExp(
      astQuery.requiredGuardCallPattern ||
        "(?:requireTenant\\w*|assert\\w*Tenant\\w*|resolve\\w*Tenant\\w*|require\\w*SysAdmin|constructEvent|verifyWebhook\\w*)"
    );
    const tenantColRx = /^(?:tenant_slug|tenant_id|org_id|club_id|workspace_id)$/i;

    function isStringLitMatching(arg, rx) {
      return (
        Boolean(arg) &&
        (ts.isStringLiteral(arg) || ts.isNoSubstitutionTemplateLiteral(arg)) &&
        rx.test(arg.text.trim())
      );
    }

    function objectLitHasTenantKey(obj) {
      if (!obj || !ts.isObjectLiteralExpression(obj)) return false;
      for (const prop of obj.properties) {
        if ((ts.isPropertyAssignment(prop) || ts.isShorthandPropertyAssignment(prop)) && prop.name) {
          const k = ts.isIdentifier(prop.name) || ts.isStringLiteral(prop.name) ? prop.name.text : "";
          if (/(?:tenant_slug|tenant_id|org_id|club_id|workspace_id)/i.test(k)) return true;
        }
      }
      return false;
    }

    function queryChainHasTenantFilter(sinkCall) {
      // Check `.rpc("fn", { p_tenant_slug: ... })` object argument
      if (getCalleeName(sinkCall.expression) === "rpc") {
        if (sinkCall.arguments.some((a) => objectLitHasTenantKey(a))) return true;
      }
      // Walk downstream fluent chain: `.from(...).select(...).eq("tenant_slug", ...)`
      let cur = sinkCall;
      while (cur.parent) {
        if (ts.isPropertyAccessExpression(cur.parent) && cur.parent.expression === cur) {
          const mName = cur.parent.name.text;
          if (ts.isCallExpression(cur.parent.parent) && cur.parent.parent.expression === cur.parent) {
            const chainCall = cur.parent.parent;
            if ((mName === "eq" || mName === "in" || mName === "filter") && isStringLitMatching(chainCall.arguments[0], tenantColRx)) {
              return true;
            }
            if (mName === "match" && objectLitHasTenantKey(chainCall.arguments[0])) {
              return true;
            }
            cur = chainCall;
            continue;
          }
        }
        break;
      }
      return false;
    }

    function scopeUsesServiceRole(scopeNode) {
      let uses = false;
      function scan(n) {
        if (uses) return;
        if (n !== scopeNode && isFunctionLike(n)) return;
        if (ts.isImportDeclaration(n)) return;
        if (ts.isIdentifier(n) && serviceRoleIdents.has(n.text)) {
          uses = true;
          return;
        }
        ts.forEachChild(n, scan);
      }
      scan(scopeNode);
      return uses;
    }

    function hasPriorTenantGuardInHandler(scopeNode, sinkPos) {
      let guarded = false;
      function scan(n) {
        if (guarded) return;
        if (n !== scopeNode && isFunctionLike(n)) return;
        if (ts.isImportDeclaration(n)) return;
        if (n.getStart(sf) >= sinkPos) return;

        // Authoritative guard call strictly before DB sink (e.g. `await requireTenantAdmin(req)`)
        if (ts.isCallExpression(n)) {
          const full = getFullCalleeChain(n.expression);
          if (guardCallRx.test(full)) {
            guarded = true;
            return;
          }
        }

        // Explicit `CRON_SECRET` env/header comparison strictly before DB sink
        if (ts.isIdentifier(n) && n.text === "CRON_SECRET") {
          guarded = true;
          return;
        }

        ts.forEachChild(n, scan);
      }
      scan(scopeNode);
      return guarded;
    }

    let match = null;
    function walk(n) {
      if (match) return;
      if (ts.isImportDeclaration(n)) return;
      if (ts.isCallExpression(n)) {
        const callee = getCalleeName(n.expression);
        if (callee === "from" || callee === "rpc") {
          const scope = findEnclosingScope(n, sf);
          if (scopeUsesServiceRole(scope)) {
            const sinkPos = n.getStart(sf);
            const guarded = hasPriorTenantGuardInHandler(scope, sinkPos) || queryChainHasTenantFilter(n);
            if (!guarded) {
              const loc = getLineAndSnippet(sf, n, content);
              match = { file: relPath, ...loc, engine: "ast", queryKind: kind };
              return;
            }
          }
        }
      }
      ts.forEachChild(n, walk);
    }

    walk(sf);
    return match;
  }

  return null;
}
