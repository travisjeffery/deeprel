/**
 * Bounded-campaign guardrails:
 * - Safe workspace path canonicalization (strips leading '@', blocks '..' and symlink escapes)
 * - Cryptographic SHA-256 pinning and verification for frozen manifests, cassettes, and oracle files
 * - Cumulative iteration and step budget enforcement
 * - Preventive Pi tool_call guard blocking edits/writes/shell mutations against frozen files and ledger
 */

import { createHash } from "node:crypto";
import {
  existsSync,
  lstatSync,
  readdirSync,
  readFileSync,
  realpathSync,
  statSync,
} from "node:fs";
import os from "node:os";
import path from "node:path";
import type {
  CampaignState,
  FrozenFileKind,
  FrozenFileRecord,
  PiToolCallBlockResult,
} from "./types.ts";

export const DEFAULT_MAX_ITERATIONS = 8;
export const MAX_ALLOWED_ITERATIONS = 100;
export const DEFAULT_STEP_TIMEOUT_SECONDS = 120;
export const MAX_ALLOWED_STEP_TIMEOUT_SECONDS = 1800;
export const DEFAULT_STATE_DIR = ".deeprel-pi";
export const MAX_STEPS_MULTIPLIER = 6;
export const MAX_ALLOWED_STEPS = 500;
const MAX_FROZEN_GLOB_WALK_FILES = 256;

const UNICODE_SPACES_RE = /[\u00A0\u2000-\u200A\u202F\u205F\u3000]/g;
const SHA256_HEX_RE = /^[0-9a-f]{64}$/i;

export function toPosixRel(p: string): string {
  let s = p.replace(/\\/g, "/");
  while (s.startsWith("./")) s = s.slice(2);
  return s;
}

export function isSafeRelPath(rel: string): boolean {
  if (!rel || rel.includes("\0")) return false;
  const posix = toPosixRel(rel);
  if (posix.startsWith("/") || posix === "." || posix === "..") return false;
  if (/^[A-Za-z]:/.test(posix)) return false;
  const segs = posix.split("/");
  return !segs.some((seg) => seg === "" || seg === "." || seg === "..");
}

export function isWithinDir(target: string, dir: string): boolean {
  const rel = path.relative(dir, target);
  return rel === "" || (!rel.startsWith("..") && !path.isAbsolute(rel));
}

export function relativeInside(target: string, root: string): string | null {
  const rel = path.relative(root, target);
  if (rel === "" || rel.startsWith("..") || path.isAbsolute(rel)) return null;
  return toPosixRel(rel);
}

/**
 * Resolves the canonical realpath of the deepest existing ancestor of absPath,
 * reattaching any non-existent trailing path components.
 */
export function realpathIfPossible(absPath: string): string {
  const resolved = path.resolve(absPath);
  const tail: string[] = [];
  let cur = resolved;
  while (true) {
    if (existsSync(cur)) {
      try {
        const real = realpathSync(cur);
        return tail.length > 0 ? path.join(real, ...tail.reverse()) : real;
      } catch {
        return resolved;
      }
    }
    const parent = path.dirname(cur);
    if (parent === cur) return resolved;
    tail.push(path.basename(cur));
    cur = parent;
  }
}

export interface ResolvedToolPath {
  logical: string;
  real: string;
  relInsideWorkspace: string | null;
}

export function resolveWorkspacePath(rawPath: string, workspaceRoot: string): ResolvedToolPath {
  let cleaned = rawPath.replace(UNICODE_SPACES_RE, " ").trim();
  if (cleaned.startsWith("@")) cleaned = cleaned.slice(1);
  if (cleaned === "~") {
    cleaned = os.homedir();
  } else if (cleaned.startsWith("~/")) {
    cleaned = path.join(os.homedir(), cleaned.slice(2));
  }
  const rootLogical = path.resolve(workspaceRoot);
  const rootReal = realpathIfPossible(rootLogical);
  const logical = path.resolve(rootLogical, cleaned);
  const real = realpathIfPossible(logical);
  const relReal = relativeInside(real, rootReal);
  const insideBoth = isWithinDir(logical, rootLogical) && isWithinDir(real, rootReal);
  return {
    logical,
    real,
    relInsideWorkspace: insideBoth ? relReal : null,
  };
}

/**
 * Ensures an output path is strictly confined inside workspaceRoot (rejecting
 * '..' escapes, absolute paths outside workspace, and symlink escapes).
 */
export function resolveSafeWritePath(
  rawPath: string,
  workspaceRoot: string,
): { ok: true; absPath: string; relPath: string } | { ok: false; error: string } {
  const trimmed = rawPath.trim();
  if (!trimmed || trimmed.includes("\0")) {
    return { ok: false, error: "output path must be non-empty and contain no NUL bytes" };
  }
  const rootLogical = path.resolve(workspaceRoot);
  const rootReal = realpathIfPossible(rootLogical);
  const resolved = resolveWorkspacePath(trimmed, rootLogical);

  if (!isWithinDir(resolved.logical, rootLogical) || !isWithinDir(resolved.real, rootReal)) {
    return {
      ok: false,
      error: `output path ${JSON.stringify(rawPath)} escapes workspace root ${rootReal}`,
    };
  }
  const rel = relativeInside(resolved.real, rootReal);
  if (!rel) {
    return {
      ok: false,
      error: `output path ${JSON.stringify(rawPath)} must point to a file inside workspace`,
    };
  }
  if (existsSync(resolved.logical)) {
    try {
      const lst = lstatSync(resolved.logical);
      if (lst.isSymbolicLink()) {
        return {
          ok: false,
          error: `output path ${JSON.stringify(rawPath)} must not be a symlink`,
        };
      }
    } catch (e) {
      return {
        ok: false,
        error: `cannot stat output path ${JSON.stringify(rawPath)}: ${String(e instanceof Error ? e.message : e)}`,
      };
    }
  }
  return { ok: true, absPath: resolved.real, relPath: rel };
}

export function sha256File(absPath: string): string {
  const data = readFileSync(absPath);
  return createHash("sha256").update(data).digest("hex").toLowerCase();
}

export function globToRegExp(pattern: string): RegExp {
  const norm = toPosixRel(pattern).replace(/\/+$/, "");
  let out = "^";
  for (let i = 0; i < norm.length; i++) {
    const ch = norm[i];
    if (ch === "*") {
      if (norm[i + 1] === "*") {
        if (norm[i + 2] === "/") {
          out += "(?:.*/)?";
          i += 2;
        } else {
          out += ".*";
          i += 1;
        }
      } else {
        out += "[^/]*";
      }
    } else if (ch === "?") {
      out += "[^/]";
    } else if (/[\\^$.|+()[\]{}]/.test(ch)) {
      out += "\\" + ch;
    } else {
      out += ch;
    }
  }
  out += "$";
  return new RegExp(out);
}

export function matchesGlobPattern(relPath: string, pattern: string): boolean {
  const rel = toPosixRel(relPath).replace(/\/+$/, "");
  const raw = toPosixRel(pattern).trim();
  if (!rel || !raw) return false;
  if (raw.endsWith("/")) {
    const dir = raw.replace(/\/+$/, "");
    return rel === dir || rel.startsWith(dir + "/");
  }
  if (!raw.includes("*") && !raw.includes("?")) {
    return rel === raw || rel.startsWith(raw + "/");
  }
  return globToRegExp(raw).test(rel);
}

/**
 * Checks every intermediate path segment between root and target for symlinks.
 */
function hasSymlinkSegmentInside(targetLogical: string, rootLogical: string): boolean {
  const rel = path.relative(rootLogical, targetLogical);
  if (rel === "" || rel.startsWith("..") || path.isAbsolute(rel)) return false;
  const parts = rel.split(path.sep).filter(Boolean);
  let cur = rootLogical;
  for (const part of parts) {
    cur = path.join(cur, part);
    if (!existsSync(cur)) break;
    try {
      if (lstatSync(cur).isSymbolicLink()) return true;
    } catch {
      return true;
    }
  }
  return false;
}

/**
 * Pins an existing regular file (never a symlink) by computing its SHA-256 digest.
 */
export function pinFrozenFile(
  workspaceRoot: string,
  filePath: string,
  kind: FrozenFileKind,
  nowISO: string = new Date().toISOString(),
): { ok: true; record: FrozenFileRecord } | { ok: false; error: string } {
  const rootLogical = path.resolve(workspaceRoot);
  const rootReal = realpathIfPossible(rootLogical);
  const resolved = resolveWorkspacePath(filePath, rootLogical);

  if (!existsSync(resolved.logical)) {
    return { ok: false, error: `cannot freeze missing file: ${filePath}` };
  }
  let lst;
  try {
    lst = lstatSync(resolved.logical);
  } catch (e) {
    return {
      ok: false,
      error: `cannot stat file to freeze (${filePath}): ${String(e instanceof Error ? e.message : e)}`,
    };
  }
  if (lst.isSymbolicLink() || !lst.isFile()) {
    return {
      ok: false,
      error: `frozen file ${filePath} must be a regular file (not a symlink or directory)`,
    };
  }
  const insideLogical = isWithinDir(resolved.logical, rootLogical);
  if (insideLogical && hasSymlinkSegmentInside(resolved.logical, rootLogical)) {
    return {
      ok: false,
      error: `frozen file ${filePath} traverses a symlink inside workspace`,
    };
  }
  const rel = relativeInside(resolved.real, rootReal);
  const insideWorkspace = rel !== null;
  let digest: string;
  try {
    digest = sha256File(resolved.real);
  } catch (e) {
    return {
      ok: false,
      error: `cannot hash frozen file ${filePath}: ${String(e instanceof Error ? e.message : e)}`,
    };
  }
  return {
    ok: true,
    record: {
      key: rel ?? resolved.real,
      absPath: resolved.real,
      insideWorkspace,
      sha256: digest,
      kind,
      pinnedAt: nowISO,
    },
  };
}

/**
 * Walks existing regular files matching user-configured frozenPaths so they are
 * cryptographically pinned at campaign initialization time.
 */
export function pinFrozenPatterns(
  workspaceRoot: string,
  patterns: string[],
  nowISO: string = new Date().toISOString(),
): { records: FrozenFileRecord[]; warnings: string[] } {
  const records: FrozenFileRecord[] = [];
  const warnings: string[] = [];
  if (patterns.length === 0) return { records, warnings };

  const rootReal = realpathIfPossible(path.resolve(workspaceRoot));
  const seen = new Set<string>();

  const walk = (dir: string): void => {
    if (records.length >= MAX_FROZEN_GLOB_WALK_FILES) return;
    let entries;
    try {
      entries = readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      if (records.length >= MAX_FROZEN_GLOB_WALK_FILES) return;
      if (entry.name === ".git" || entry.name === "node_modules") continue;
      const full = path.join(dir, entry.name);
      if (entry.isSymbolicLink()) continue;
      if (entry.isDirectory()) {
        walk(full);
        continue;
      }
      if (!entry.isFile()) continue;
      const rel = relativeInside(full, rootReal);
      if (!rel) continue;
      if (patterns.some((pat) => matchesGlobPattern(rel, pat))) {
        if (seen.has(rel)) continue;
        seen.add(rel);
        const pinned = pinFrozenFile(workspaceRoot, full, "frozen_path", nowISO);
        if (pinned.ok) {
          records.push(pinned.record);
        } else {
          warnings.push(pinned.error);
        }
      }
    }
  };

  walk(rootReal);
  return { records, warnings };
}

/**
 * Cryptographically verifies every frozen file pinned in the campaign state.
 * Fails closed on missing file, symlink replacement, path escape, or SHA-256 mismatch.
 */
export function verifyAllFrozenFiles(
  workspaceRoot: string,
  state: CampaignState,
): { ok: true; checked: number } | { ok: false; checked: number; violations: string[] } {
  const rootLogical = path.resolve(workspaceRoot);
  const rootReal = realpathIfPossible(rootLogical);
  const entries = Object.values(state.frozenFiles);
  const violations: string[] = [];
  let checked = 0;

  for (const rec of entries) {
    checked++;
    if (!SHA256_HEX_RE.test(rec.sha256)) {
      violations.push(`frozen ${rec.kind} ${rec.key}: invalid stored SHA-256 digest`);
      continue;
    }
    const candidateLogical = rec.insideWorkspace
      ? path.resolve(rootLogical, rec.key)
      : path.resolve(rec.absPath);

    if (rec.insideWorkspace) {
      if (!isSafeRelPath(rec.key)) {
        violations.push(`frozen ${rec.kind} ${rec.key}: unsafe relative path`);
        continue;
      }
      if (!isWithinDir(candidateLogical, rootLogical)) {
        violations.push(`frozen ${rec.kind} ${rec.key}: escapes workspace root`);
        continue;
      }
      if (hasSymlinkSegmentInside(candidateLogical, rootLogical)) {
        violations.push(`frozen ${rec.kind} ${rec.key}: symlink detected in path (fail closed)`);
        continue;
      }
    }

    if (!existsSync(candidateLogical)) {
      violations.push(`frozen ${rec.kind} ${rec.key}: file is missing (fail closed)`);
      continue;
    }

    let lst;
    try {
      lst = lstatSync(candidateLogical);
    } catch (e) {
      violations.push(
        `frozen ${rec.kind} ${rec.key}: cannot stat (${String(e instanceof Error ? e.message : e)})`,
      );
      continue;
    }
    if (lst.isSymbolicLink() || !lst.isFile()) {
      violations.push(`frozen ${rec.kind} ${rec.key}: replaced with symlink or non-regular file`);
      continue;
    }

    const candidateReal = realpathIfPossible(candidateLogical);
    if (rec.insideWorkspace && !isWithinDir(candidateReal, rootReal)) {
      violations.push(`frozen ${rec.kind} ${rec.key}: realpath escapes workspace root`);
      continue;
    }

    let actualHex: string;
    try {
      actualHex = sha256File(candidateReal);
    } catch (e) {
      violations.push(
        `frozen ${rec.kind} ${rec.key}: unreadable (${String(e instanceof Error ? e.message : e)})`,
      );
      continue;
    }
    if (actualHex !== rec.sha256.toLowerCase()) {
      violations.push(
        `frozen ${rec.kind} ${rec.key}: SHA-256 mismatch (expected ${rec.sha256.slice(0, 12)}, got ${actualHex.slice(0, 12)}) — modifying frozen cassettes, manifests, or oracle specs is forbidden`,
      );
    }
  }

  if (violations.length > 0) {
    return { ok: false, checked, violations };
  }
  return { ok: true, checked };
}

export function checkBudget(
  state: CampaignState,
  kind: "step" | "iteration",
): { ok: true } | { ok: false; reason: string } {
  if (!state.config) {
    return {
      ok: false,
      reason: "no active deeprel campaign; call deeprel_campaign_init first",
    };
  }
  if (state.phase === "stopped") {
    return {
      ok: false,
      reason: `campaign is stopped (${state.stoppedReason || "user stopped"}); use /deeprel reset before starting a new campaign`,
    };
  }
  if (state.phase === "budget_exhausted") {
    return {
      ok: false,
      reason: `campaign budget exhausted (${state.iterationsUsed}/${state.config.maxIterations} iterations, ${state.stepsUsed}/${state.config.maxSteps} steps)`,
    };
  }
  if (state.stepsUsed >= state.config.maxSteps) {
    return {
      ok: false,
      reason: `campaign step budget exhausted (${state.stepsUsed}/${state.config.maxSteps} CLI steps)`,
    };
  }
  if (kind === "iteration" && state.iterationsUsed >= state.config.maxIterations) {
    return {
      ok: false,
      reason: `campaign iteration budget exhausted (${state.iterationsUsed}/${state.config.maxIterations} hardening iterations)`,
    };
  }
  return { ok: true };
}

export function validatePositiveInt(
  value: unknown,
  name: string,
  min: number,
  max: number,
): { ok: true; value: number } | { ok: false; error: string } {
  if (typeof value !== "number" || !Number.isInteger(value) || value < min || value > max) {
    return {
      ok: false,
      error: `${name} must be an integer between ${min} and ${max} (got ${JSON.stringify(value)})`,
    };
  }
  return { ok: true, value };
}

/**
 * Checks whether a candidate target path points to a protected frozen file or
 * campaign state directory.
 */
export function matchProtectedTarget(
  rawPath: string,
  workspaceRoot: string,
  state: CampaignState,
): string | null {
  if (!state.config) return null;
  const rootLogical = path.resolve(workspaceRoot);
  const rootReal = realpathIfPossible(rootLogical);
  const resolved = resolveWorkspacePath(rawPath, rootLogical);
  const candidates = [resolved.logical, resolved.real];

  // Protect campaign ledger and artifacts directory (.deeprel-pi/)
  const stateDirRel = toPosixRel(state.config.stateDir).replace(/\/+$/, "");
  const stateDirLogical = path.resolve(rootLogical, stateDirRel);
  const stateDirReal = realpathIfPossible(stateDirLogical);
  for (const c of candidates) {
    if (isWithinDir(c, stateDirLogical) || isWithinDir(c, stateDirReal)) {
      return `campaign state path (${stateDirRel}/) is managed exclusively by deeprel tools`;
    }
  }

  // Protect all cryptographically pinned frozen files
  for (const rec of Object.values(state.frozenFiles)) {
    const pinnedLogical = rec.insideWorkspace
      ? path.resolve(rootLogical, rec.key)
      : path.resolve(rec.absPath);
    const pinnedReal = realpathIfPossible(rec.absPath);
    for (const c of candidates) {
      if (c === pinnedLogical || c === pinnedReal) {
        return `frozen ${rec.kind} (${rec.key}) is SHA-256 pinned and immutable during the campaign`;
      }
    }
  }

  // Protect user-declared frozen_paths globs
  const relCandidates = new Set<string>();
  const r1 = relativeInside(resolved.logical, rootLogical);
  const r2 = relativeInside(resolved.real, rootReal);
  if (r1) relCandidates.add(r1);
  if (r2) relCandidates.add(r2);

  for (const rel of relCandidates) {
    for (const pat of state.config.frozenPaths) {
      if (matchesGlobPattern(rel, pat)) {
        return `${rel} matches frozen_paths entry ${JSON.stringify(pat)} and cannot be modified during the campaign`;
      }
    }
  }

  return null;
}

const SHELL_MUTATION_RE =
  /(?:>>?|1>|2>|\|\s*tee\b|\b(?:rm|mv|cp|truncate|chmod|chown|ln|dd|install|patch|unlink|shred|touch)\b|\bsed\s+[^\n]*-i\b|\bperl\s+[^\n]*-[pi]\b|\bgit\s+(?:checkout|reset|clean|restore|rm)\b|\b(?:python3?|node|ruby)\s+[^\n]*(?:write|unlink|truncate|open\(|writeFile))/i;

/**
 * Preventive Pi `tool_call` guard: blocks edit/write tools targeting frozen
 * cassettes, manifests, oracle files, or campaign state, and catches obvious
 * shell mutations against those paths. Authoritative SHA-256 verification also
 * runs before and after every deeprel_* tool call.
 */
export function guardToolCall(
  toolName: string,
  input: Record<string, unknown> | undefined,
  cwd: string,
  state: CampaignState,
): PiToolCallBlockResult | undefined {
  if (!state.config) return undefined;
  if (state.phase === "idle" || state.phase === "stopped") {
    return undefined;
  }
  const hasOpenConfirmed = Object.values(state.findings).some((f) => f.status === "confirmed");
  if (state.phase === "completed" && !hasOpenConfirmed) {
    return undefined;
  }

  const name = toolName.toLowerCase();
  if (name === "edit" || name === "write") {
    const rawPath =
      typeof input?.path === "string"
        ? input.path
        : typeof input?.file_path === "string"
          ? input.file_path
          : typeof input?.filePath === "string"
            ? input.filePath
            : "";
    if (!rawPath.trim()) {
      return {
        block: true,
        reason: `${toolName} blocked during active deeprel campaign: missing file path`,
      };
    }
    const reason = matchProtectedTarget(rawPath, cwd, state);
    if (reason) {
      return {
        block: true,
        reason: `${toolName} blocked by deeprel guardrail: ${reason}. Fix target source code instead.`,
      };
    }
    return undefined;
  }

  if (name === "bash" || name === "powershell") {
    const cmd = typeof input?.command === "string" ? input.command : "";
    if (!cmd || !SHELL_MUTATION_RE.test(cmd)) return undefined;

    const stateDirRel = toPosixRel(state.config.stateDir).replace(/\/+$/, "");
    const protectedTokens = new Set<string>([
      `${stateDirRel}/campaign.jsonl`,
      `${stateDirRel}/artifacts`,
      stateDirRel,
      "campaign.jsonl",
    ]);
    for (const rec of Object.values(state.frozenFiles)) {
      protectedTokens.add(rec.key);
      if (rec.kind === "manifest" && path.basename(rec.key) === "deeprel-target.json") {
        protectedTokens.add("deeprel-target.json");
      }
      if (!rec.insideWorkspace) {
        protectedTokens.add(rec.absPath);
      }
    }

    for (const token of protectedTokens) {
      if (token && cmd.includes(token)) {
        return {
          block: true,
          reason:
            `${toolName} blocked by deeprel guardrail: command appears to mutate protected path ${JSON.stringify(token)}. ` +
            "Modifying frozen cassettes, target manifests, or campaign ledger state is forbidden.",
        };
      }
    }
  }

  return undefined;
}

/**
 * Checks whether a target path looks like a deeprel-target.json manifest file
 * or a directory containing one.
 */
export function resolveManifestIfPresent(
  workspaceRoot: string,
  targetPath: string,
): string | null {
  if (!targetPath.trim()) return null;
  const resolved = resolveWorkspacePath(targetPath, workspaceRoot);
  if (!existsSync(resolved.logical)) return null;
  try {
    const st = statSync(resolved.logical);
    if (st.isFile() && resolved.logical.endsWith(".json")) {
      return resolved.logical;
    }
    if (st.isDirectory()) {
      const candidate = path.join(resolved.logical, "deeprel-target.json");
      if (existsSync(candidate) && statSync(candidate).isFile()) {
        return candidate;
      }
    }
  } catch {
    return null;
  }
  return null;
}
