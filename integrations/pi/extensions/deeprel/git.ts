/**
 * Git safety helpers for bounded reliability campaigns.
 * Uses direct argv execution (spawnSync("git", ...), never a shell).
 */

import { spawnSync } from "node:child_process";
import { existsSync, readdirSync, rmdirSync, unlinkSync } from "node:fs";
import path from "node:path";
import {
  isWithinDir,
  realpathIfPossible,
  relativeInside,
  toPosixRel,
} from "./guardrails.ts";
import type { GitBaseline } from "./types.ts";

const GIT_TIMEOUT_MS = 15_000;

export interface GitCommandResult {
  ok: boolean;
  exitCode: number | null;
  stdout: string;
  stderr: string;
}

export function runGit(cwd: string, args: string[], timeoutMs = GIT_TIMEOUT_MS): GitCommandResult {
  const res = spawnSync("git", ["-C", cwd, ...args], {
    encoding: "utf8",
    timeout: timeoutMs,
    maxBuffer: 4 * 1024 * 1024,
  });
  return {
    ok: !res.error && res.status === 0,
    exitCode: res.status,
    stdout: res.stdout || "",
    stderr: res.stderr || (res.error ? String(res.error.message || res.error) : ""),
  };
}

interface PorcelainEntry {
  xy: string;
  repoRelPath: string;
  origRepoRelPath?: string;
}

/**
 * Parses `git status --porcelain=v1 -z --untracked-files=all` reliably,
 * including rename/copy second-path records.
 */
function parsePorcelainZ(raw: string): PorcelainEntry[] {
  const entries: PorcelainEntry[] = [];
  const parts = raw.split("\0");
  for (let i = 0; i < parts.length; i++) {
    const token = parts[i];
    if (!token || token.length < 4) continue;
    const xy = token.slice(0, 2);
    const repoRelPath = toPosixRel(token.slice(3));
    const entry: PorcelainEntry = { xy, repoRelPath };
    if (xy[0] === "R" || xy[0] === "C" || xy[1] === "R" || xy[1] === "C") {
      if (i + 1 < parts.length && parts[i + 1]) {
        entry.origRepoRelPath = toPosixRel(parts[i + 1]);
        i++;
      }
    }
    entries.push(entry);
  }
  return entries;
}

function repoRelToWorkspaceRel(
  repoRel: string,
  repoRootReal: string,
  workspaceRootReal: string,
): string | null {
  const abs = path.resolve(repoRootReal, repoRel);
  return relativeInside(abs, workspaceRootReal);
}

function isInsideStateDir(relPath: string, stateDirRel: string): boolean {
  const normState = toPosixRel(stateDirRel).replace(/\/+$/, "");
  const norm = toPosixRel(relPath).replace(/\/+$/, "");
  return norm === normState || norm.startsWith(normState + "/");
}

function isProtectedPath(
  workspaceRel: string,
  stateDirRel: string,
  protectedSet: ReadonlySet<string>,
): boolean {
  const norm = toPosixRel(workspaceRel).replace(/\/+$/, "");
  if (isInsideStateDir(norm, stateDirRel)) return true;
  if (protectedSet.has(norm)) return true;
  for (const p of protectedSet) {
    const normP = toPosixRel(p).replace(/\/+$/, "");
    if (norm === normP || norm.startsWith(normP + "/")) return true;
  }
  return false;
}

/**
 * Inspects git repository status relative to workspaceRoot while ignoring
 * campaign metadata under stateDirRel (.deeprel-pi/).
 */
export function inspectGitBaseline(
  workspaceRoot: string,
  stateDirRel: string,
): GitBaseline {
  const wsReal = realpathIfPossible(path.resolve(workspaceRoot));
  const topRes = runGit(wsReal, ["rev-parse", "--show-toplevel"]);
  if (!topRes.ok || !topRes.stdout.trim()) {
    return {
      isGitRepo: false,
      hasCommits: false,
      cleanAtInit: false,
      dirtyPathsAtInit: [],
      preExistingUntracked: [],
      canCommit: false,
      canRevert: false,
    };
  }

  const repoRootReal = realpathIfPossible(topRes.stdout.trim());
  const cwdPrefixInGit = relativeInside(wsReal, repoRootReal) ?? "";

  const branchRes = runGit(wsReal, ["rev-parse", "--abbrev-ref", "HEAD"]);
  const headRes = runGit(wsReal, ["rev-parse", "--short=7", "HEAD"]);
  const hasCommits = headRes.ok && headRes.stdout.trim().length > 0;
  const headSha = hasCommits ? headRes.stdout.trim() : undefined;
  const branch = branchRes.ok ? branchRes.stdout.trim() : undefined;

  const statusRes = runGit(wsReal, ["status", "--porcelain=v1", "-z", "--untracked-files=all"]);
  const entries = statusRes.ok ? parsePorcelainZ(statusRes.stdout) : [];

  const dirtyPathsAtInit: string[] = [];
  const preExistingUntracked: string[] = [];

  for (const entry of entries) {
    const wsRel = repoRelToWorkspaceRel(entry.repoRelPath, repoRootReal, wsReal);
    // Ignore campaign state directory inside workspace
    if (wsRel && isInsideStateDir(wsRel, stateDirRel)) {
      continue;
    }
    const label = wsRel ?? entry.repoRelPath;
    dirtyPathsAtInit.push(label);
    if (entry.xy === "??" && wsRel) {
      preExistingUntracked.push(wsRel);
    }
  }

  const cleanAtInit = dirtyPathsAtInit.length === 0;
  return {
    isGitRepo: true,
    repoRoot: repoRootReal,
    cwdPrefixInGit,
    branch,
    headSha,
    hasCommits,
    cleanAtInit,
    dirtyPathsAtInit,
    preExistingUntracked,
    canCommit: hasCommits && cleanAtInit,
    canRevert: hasCommits && cleanAtInit,
  };
}

/**
 * Lists modified/staged tracked files and newly created untracked files inside
 * workspaceRoot, excluding stateDirRel and protectedPaths.
 */
export function listChangedTargetFiles(
  workspaceRoot: string,
  stateDirRel: string,
  protectedPaths: Iterable<string>,
): string[] {
  const wsReal = realpathIfPossible(path.resolve(workspaceRoot));
  const topRes = runGit(wsReal, ["rev-parse", "--show-toplevel"]);
  if (!topRes.ok || !topRes.stdout.trim()) return [];
  const repoRootReal = realpathIfPossible(topRes.stdout.trim());

  const statusRes = runGit(wsReal, ["status", "--porcelain=v1", "-z", "--untracked-files=all"]);
  if (!statusRes.ok) return [];

  const protectedSet = new Set<string>();
  for (const p of protectedPaths) {
    protectedSet.add(toPosixRel(p).replace(/\/+$/, ""));
  }

  const changed: string[] = [];
  for (const entry of parsePorcelainZ(statusRes.stdout)) {
    const wsRel = repoRelToWorkspaceRel(entry.repoRelPath, repoRootReal, wsReal);
    if (wsRel && isInsideStateDir(wsRel, stateDirRel)) continue;
    if (entry.xy === "??" && wsRel && isProtectedPath(wsRel, stateDirRel, protectedSet)) {
      continue;
    }
    changed.push(wsRel ?? entry.repoRelPath);
  }
  return changed.sort();
}

export interface CommitResult {
  committed: boolean;
  commitSha?: string;
  files: string[];
  reason: string;
}

/**
 * Stages tracked modifications plus newly created untracked target files
 * (excluding campaign stateDir and protected untracked artifacts) and commits.
 */
export function commitKeptChanges(
  workspaceRoot: string,
  description: string,
  trailers: Record<string, string>,
  stateDirRel: string,
  excludeUntrackedPaths: Iterable<string>,
): CommitResult {
  const wsReal = realpathIfPossible(path.resolve(workspaceRoot));
  const topRes = runGit(wsReal, ["rev-parse", "--show-toplevel"]);
  if (!topRes.ok || !topRes.stdout.trim()) {
    return { committed: false, files: [], reason: "not a git repository" };
  }
  const repoRootReal = realpathIfPossible(topRes.stdout.trim());
  const protectedSet = new Set<string>();
  for (const p of excludeUntrackedPaths) {
    protectedSet.add(toPosixRel(p).replace(/\/+$/, ""));
  }

  // Stage tracked changes (modifications/deletions) first
  const addTracked = runGit(wsReal, ["add", "-u", "--", "."]);
  if (!addTracked.ok) {
    return {
      committed: false,
      files: [],
      reason: `git add -u failed: ${addTracked.stderr.trim() || "unknown error"}`,
    };
  }

  // Stage newly created untracked files outside .deeprel-pi/ and protected harness paths
  const untrackedRes = runGit(wsReal, ["ls-files", "--others", "--exclude-standard", "-z"]);
  if (untrackedRes.ok && untrackedRes.stdout) {
    const toAdd: string[] = [];
    for (const raw of untrackedRes.stdout.split("\0")) {
      const rel = toPosixRel(raw.trim());
      if (!rel) continue;
      if (isProtectedPath(rel, stateDirRel, protectedSet)) continue;
      toAdd.push(rel);
    }
    if (toAdd.length > 0) {
      const addNew = runGit(wsReal, ["add", "--", ...toAdd]);
      if (!addNew.ok) {
        return {
          committed: false,
          files: [],
          reason: `git add new files failed: ${addNew.stderr.trim() || "unknown error"}`,
        };
      }
    }
  }

  // Explicitly ensure stateDirRel is never staged even if tracked previously by mistake
  const stagedRes = runGit(wsReal, ["diff", "--cached", "--name-only", "-z"]);
  const stagedFiles: string[] = [];
  if (stagedRes.ok && stagedRes.stdout) {
    for (const raw of stagedRes.stdout.split("\0")) {
      const repoRel = toPosixRel(raw.trim());
      if (!repoRel) continue;
      const wsRel = repoRelToWorkspaceRel(repoRel, repoRootReal, wsReal);
      if (wsRel && isInsideStateDir(wsRel, stateDirRel)) {
        runGit(repoRootReal, ["reset", "--quiet", "HEAD", "--", repoRel]);
        continue;
      }
      stagedFiles.push(wsRel ?? repoRel);
    }
  }

  if (stagedFiles.length === 0) {
    return { committed: false, files: [], reason: "nothing to commit (working tree clean)" };
  }

  const trailerLines = Object.entries(trailers)
    .filter(([, v]) => v.trim() !== "")
    .map(([k, v]) => `${k}: ${v}`);
  const subject = description.trim().split("\n")[0].slice(0, 120) || "Apply verified reliability fix";
  const message = trailerLines.length > 0 ? `${subject}\n\n${trailerLines.join("\n")}` : subject;

  const commitRes = runGit(wsReal, ["commit", "-m", message]);
  if (!commitRes.ok) {
    return {
      committed: false,
      files: stagedFiles,
      reason: `git commit failed: ${(commitRes.stderr || commitRes.stdout).trim().slice(0, 240)}`,
    };
  }

  const shaRes = runGit(wsReal, ["rev-parse", "--short=7", "HEAD"]);
  const commitSha = shaRes.ok ? shaRes.stdout.trim() : undefined;
  return {
    committed: true,
    commitSha,
    files: stagedFiles.sort(),
    reason: `committed ${commitSha ?? "HEAD"} (${stagedFiles.length} file${stagedFiles.length === 1 ? "" : "s"})`,
  };
}

export interface RevertResult {
  reverted: boolean;
  removedUntracked: string[];
  reason: string;
}

/**
 * Safely reverts tracked changes back to HEAD and removes ONLY newly created
 * untracked files that are outside stateDirRel and protectedPaths (frozen
 * cassettes, manifests, scaffolded files, and pre-existing untracked files).
 */
export function revertFailedIteration(
  workspaceRoot: string,
  stateDirRel: string,
  protectedPaths: Iterable<string>,
): RevertResult {
  const wsReal = realpathIfPossible(path.resolve(workspaceRoot));
  const headCheck = runGit(wsReal, ["rev-parse", "--verify", "--quiet", "HEAD"]);
  if (!headCheck.ok) {
    return {
      reverted: false,
      removedUntracked: [],
      reason: "cannot revert: repository has no HEAD commit",
    };
  }

  const resetRes = runGit(wsReal, ["reset", "--quiet", "--"]);
  if (!resetRes.ok) {
    return {
      reverted: false,
      removedUntracked: [],
      reason: `git reset failed: ${resetRes.stderr.trim()}`,
    };
  }

  const checkoutRes = runGit(wsReal, ["checkout", "--", "."]);
  if (!checkoutRes.ok) {
    return {
      reverted: false,
      removedUntracked: [],
      reason: `git checkout -- . failed: ${checkoutRes.stderr.trim()}`,
    };
  }

  const protectedSet = new Set<string>();
  for (const p of protectedPaths) {
    protectedSet.add(toPosixRel(p).replace(/\/+$/, ""));
  }

  const removedUntracked: string[] = [];
  const untrackedRes = runGit(wsReal, ["ls-files", "--others", "--exclude-standard", "-z"]);
  if (untrackedRes.ok && untrackedRes.stdout) {
    for (const raw of untrackedRes.stdout.split("\0")) {
      const rel = toPosixRel(raw.trim());
      if (!rel) continue;
      if (isProtectedPath(rel, stateDirRel, protectedSet)) continue;
      const abs = path.resolve(wsReal, rel);
      if (!isWithinDir(abs, wsReal)) continue;
      try {
        if (existsSync(abs)) {
          unlinkSync(abs);
          removedUntracked.push(rel);
          // Prune newly empty parent directories up to workspace root
          let dir = path.dirname(abs);
          while (dir !== wsReal && isWithinDir(dir, wsReal)) {
            const items = readdirSync(dir);
            if (items.length === 0) {
              rmdirSync(dir);
              dir = path.dirname(dir);
            } else {
              break;
            }
          }
        }
      } catch {
        // Best-effort cleanup of untracked scratch files
      }
    }
  }

  return {
    reverted: true,
    removedUntracked: removedUntracked.sort(),
    reason:
      removedUntracked.length > 0
        ? `reverted tracked files and removed ${removedUntracked.length} new untracked file(s)`
        : "reverted tracked files to HEAD",
  };
}
