import { execFileSync } from "node:child_process";

export function runGit(args, { cwd = process.cwd(), allowFailure = false } = {}) {
  try {
    const stdout = execFileSync("git", args, {
      cwd,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
      maxBuffer: 32 * 1024 * 1024,
    });
    return { ok: true, stdout, stderr: "", code: 0 };
  } catch (err) {
    if (allowFailure) {
      return {
        ok: false,
        stdout: err.stdout ? String(err.stdout) : "",
        stderr: err.stderr ? String(err.stderr) : err.message,
        code: typeof err.status === "number" ? err.status : 1,
      };
    }
    throw err;
  }
}

export function getRepoRoot(cwd = process.cwd()) {
  const res = runGit(["rev-parse", "--show-toplevel"], { cwd, allowFailure: true });
  if (!res.ok) return null;
  return res.stdout.trim();
}

export function hasHeadCommit(cwd = process.cwd()) {
  return runGit(["rev-parse", "--verify", "HEAD"], { cwd, allowFailure: true }).ok;
}

export function getDiff({ cwd = process.cwd(), mode = "working", range = null, commit = null } = {}) {
  if (commit) {
    const res = runGit(["show", "--format=", "-U0", commit], { cwd, allowFailure: true });
    return { diff: res.stdout, label: `commit ${commit}`, ok: res.ok };
  }
  if (range) {
    const res = runGit(["diff", "-U0", range], { cwd, allowFailure: true });
    return { diff: res.stdout, label: `range ${range}`, ok: res.ok };
  }
  if (mode === "staged") {
    const res = runGit(["diff", "--cached", "-U0"], { cwd, allowFailure: true });
    return { diff: res.stdout, label: "staged diff", ok: res.ok };
  }
  if (hasHeadCommit(cwd)) {
    const res = runGit(["diff", "-U0", "HEAD"], { cwd, allowFailure: true });
    return { diff: res.stdout, label: "working tree vs HEAD", ok: res.ok };
  }
  const res = runGit(["diff", "--cached", "-U0"], { cwd, allowFailure: true });
  return { diff: res.stdout, label: "initial staged diff", ok: res.ok };
}

export function parseUnifiedDiff(diffText) {
  const files = new Map();
  let currentFile = null;

  for (const rawLine of diffText.split("\n")) {
    if (rawLine.startsWith("diff --git ")) {
      const m = rawLine.match(/^diff --git a\/(.+?) b\/(.+)$/);
      if (m) {
        currentFile = m[2];
        if (!files.has(currentFile)) {
          files.set(currentFile, { path: currentFile, added: [], removed: [], hunks: 0 });
        }
      }
      continue;
    }
    if (!currentFile) continue;
    if (rawLine.startsWith("@@ ")) {
      files.get(currentFile).hunks += 1;
      continue;
    }
    if (rawLine.startsWith("+++") || rawLine.startsWith("---")) continue;
    if (rawLine.startsWith("+")) {
      files.get(currentFile).added.push(rawLine.slice(1));
    } else if (rawLine.startsWith("-")) {
      files.get(currentFile).removed.push(rawLine.slice(1));
    }
  }

  return Array.from(files.values());
}

export function getRecentFixChurn(cwd = process.cwd(), maxCommits = 150) {
  const res = runGit(
    ["log", `-n`, String(maxCommits), "--name-only", "--pretty=format:COMMIT:%s"],
    { cwd, allowFailure: true }
  );
  if (!res.ok) return new Map();

  const churn = new Map();
  let isFix = false;
  for (const line of res.stdout.split("\n")) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    if (trimmed.startsWith("COMMIT:")) {
      const msg = trimmed.slice(7).toLowerCase();
      isFix = /^(fix|revert|hotfix|bugfix)\b|\b(regression|broken|crash|fix)\b/.test(msg);
      continue;
    }
    if (isFix) {
      churn.set(trimmed, (churn.get(trimmed) || 0) + 1);
    }
  }
  return churn;
}

