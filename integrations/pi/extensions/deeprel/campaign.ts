/**
 * Bounded reliability hardening campaign state machine & durable JSONL ledger.
 *
 * Orchestrates:
 *   init -> scan -> init-target/verify -> shrink -> [edit] -> evaluate_fix (replay + keep/revert) -> report
 *
 * Pure deterministic proof invariant:
 *   - Models propose where to inspect and what code to edit.
 *   - `deeprel`'s binary oracle + SHA-256 frozen-file checks + test suite solely decide
 *     confirmed vs refuted and kept vs reverted.
 */

import {
  appendFileSync,
  copyFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  renameSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import os from "node:os";
import path from "node:path";
import {
  runDeeprelFix,
  runDeeprelInitTarget,
  runDeeprelReplay,
  runDeeprelReport,
  runDeeprelScan,
  runDeeprelShrink,
  runDeeprelVerify,
  runTestCommand,
  resolveDeeprelBinary,
} from "./cli.ts";
import {
  commitKeptChanges,
  inspectGitBaseline,
  listChangedTargetFiles,
  revertFailedIteration,
} from "./git.ts";
import {
  checkBudget,
  DEFAULT_MAX_ITERATIONS,
  DEFAULT_STATE_DIR,
  DEFAULT_STEP_TIMEOUT_SECONDS,
  isWithinDir,
  MAX_ALLOWED_ITERATIONS,
  MAX_ALLOWED_STEP_TIMEOUT_SECONDS,
  MAX_ALLOWED_STEPS,
  MAX_STEPS_MULTIPLIER,
  matchProtectedTarget,
  pinFrozenFile,
  pinFrozenPatterns,
  realpathIfPossible,
  resolveManifestIfPresent,
  resolveSafeWritePath,
  resolveWorkspacePath,
  toPosixRel,
  validatePositiveInt,
  verifyAllFrozenFiles,
} from "./guardrails.ts";
import {
  DEEPREL_EXIT,
  type CampaignConfig,
  type CampaignLedgerEntry,
  type CampaignPhase,
  type CampaignState,
  type CassetteDocument,
  type FindingRecord,
  type FixReport,
  type FrozenFileRecord,
  type InitTargetReport,
  type IterationRecord,
  type IterationVerdictSummary,
  type ScanReport,
  type SummaryReport,
  type Verdict,
} from "./types.ts";

export function createEmptyCampaignState(): CampaignState {
  return {
    version: 1,
    phase: "idle",
    config: null,
    git: null,
    stepsUsed: 0,
    iterationsUsed: 0,
    scanCandidateCount: 0,
    protectedUntracked: [],
    findings: {},
    frozenFiles: {},
    verdictPaths: [],
    iterations: [],
  };
}

export function ledgerFilePath(cwd: string, stateDir = DEFAULT_STATE_DIR): string {
  return path.join(path.resolve(cwd), stateDir, "campaign.jsonl");
}

export function artifactsDirPath(cwd: string, stateDir = DEFAULT_STATE_DIR): string {
  return path.join(path.resolve(cwd), stateDir, "artifacts");
}

function ensureStateDirs(cwd: string, stateDir: string): void {
  mkdirSync(artifactsDirPath(cwd, stateDir), { recursive: true });
}

function appendLedger(cwd: string, stateDir: string, entry: CampaignLedgerEntry): void {
  ensureStateDirs(cwd, stateDir);
  appendFileSync(ledgerFilePath(cwd, stateDir), JSON.stringify(entry) + "\n", "utf8");
}

function slugify(raw: string): string {
  const cleaned = raw
    .toLowerCase()
    .replace(/[^a-z0-9._-]+/g, "-")
    .replace(/^-+|-+$/g, "");
  return cleaned.slice(0, 64) || "finding";
}

function addFrozenRecords(state: CampaignState, records: FrozenFileRecord[]): void {
  for (const rec of records) {
    state.frozenFiles[rec.key] = rec;
  }
}

function addProtectedUntracked(state: CampaignState, relPaths: string[]): void {
  const set = new Set(state.protectedUntracked);
  for (const p of relPaths) {
    const norm = toPosixRel(p).replace(/\/+$/, "");
    if (norm) set.add(norm);
  }
  state.protectedUntracked = [...set].sort();
}

function collectProtectedPaths(state: CampaignState): string[] {
  const paths = new Set<string>(state.protectedUntracked);
  if (state.git) {
    for (const p of state.git.preExistingUntracked) paths.add(p);
  }
  for (const rec of Object.values(state.frozenFiles)) {
    if (rec.insideWorkspace) paths.add(rec.key);
  }
  if (state.config) {
    for (const p of state.config.frozenPaths) {
      if (!p.includes("*") && !p.includes("?")) {
        paths.add(toPosixRel(p).replace(/\/+$/, ""));
      }
    }
  }
  return [...paths];
}

function hasUncommittedKeptIteration(state: CampaignState): boolean {
  return state.iterations.some(
    (it) =>
      (it.action === "kept" && !it.commit) ||
      (it.action === "fix_cli" && it.appliedUncommitted === true && !it.commit),
  );
}

/**
 * Applies a single ledger entry into state deterministically.
 */
export function applyLedgerEntry(state: CampaignState, entry: CampaignLedgerEntry): void {
  switch (entry.type) {
    case "config": {
      state.config = entry.config;
      state.git = entry.git;
      state.phase = "initialized";
      addFrozenRecords(state, entry.frozenFiles);
      addProtectedUntracked(state, entry.git.preExistingUntracked);
      break;
    }
    case "scan": {
      state.stepsUsed += 1;
      state.scanReportPath = entry.reportPath;
      state.scanCandidateCount = entry.candidateCount;
      if (state.phase === "initialized") state.phase = "scanned";
      if (state.config && state.stepsUsed >= state.config.maxSteps) {
        state.phase = "budget_exhausted";
      }
      break;
    }
    case "init_target": {
      state.stepsUsed += 1;
      state.initTargetReport = entry.report;
      if (state.config && entry.updatedTarget) {
        state.config.target = entry.updatedTarget;
      }
      addFrozenRecords(state, entry.frozenFiles);
      addProtectedUntracked(state, entry.protectedUntracked);
      if (state.phase === "initialized") state.phase = "scanned";
      if (state.config && state.stepsUsed >= state.config.maxSteps) {
        state.phase = "budget_exhausted";
      }
      break;
    }
    case "verify": {
      state.stepsUsed += 1;
      state.findings[entry.finding.id] = entry.finding;
      if (entry.verdictPath && !state.verdictPaths.includes(entry.verdictPath)) {
        state.verdictPaths.push(entry.verdictPath);
      }
      addFrozenRecords(state, entry.frozenFiles);
      if (
        entry.finding.status === "confirmed" &&
        (state.phase === "initialized" ||
          state.phase === "scanned" ||
          state.phase === "completed")
      ) {
        state.phase = "verified";
      }
      if (
        state.config &&
        state.stepsUsed >= state.config.maxSteps &&
        state.phase !== "completed" &&
        state.phase !== "stopped"
      ) {
        state.phase = "budget_exhausted";
      }
      break;
    }
    case "shrink": {
      state.stepsUsed += 1;
      state.findings[entry.finding.id] = entry.finding;
      addFrozenRecords(state, entry.frozenFiles);
      if (
        state.phase === "initialized" ||
        state.phase === "scanned" ||
        state.phase === "verified" ||
        state.phase === "completed"
      ) {
        state.phase = "shrunk";
      }
      if (
        state.config &&
        state.stepsUsed >= state.config.maxSteps &&
        state.phase !== "completed" &&
        state.phase !== "stopped"
      ) {
        state.phase = "budget_exhausted";
      }
      break;
    }
    case "replay": {
      state.stepsUsed += 1;
      if (entry.verdictPath && !state.verdictPaths.includes(entry.verdictPath)) {
        state.verdictPaths.push(entry.verdictPath);
      }
      if (
        state.config &&
        state.stepsUsed >= state.config.maxSteps &&
        state.phase !== "completed" &&
        state.phase !== "stopped"
      ) {
        state.phase = "budget_exhausted";
      }
      break;
    }
    case "iteration": {
      state.stepsUsed += 1;
      state.iterationsUsed += 1;
      state.iterations.push(entry.record);
      for (const vp of entry.verdictPaths) {
        if (vp && !state.verdictPaths.includes(vp)) state.verdictPaths.push(vp);
      }
      addFrozenRecords(state, entry.frozenFiles);
      if (entry.protectedUntracked && entry.protectedUntracked.length > 0) {
        addProtectedUntracked(state, entry.protectedUntracked);
      }
      for (const fid of entry.fixedFindingIds) {
        if (state.findings[fid]) {
          state.findings[fid] = {
            ...state.findings[fid],
            status: "fixed",
            updatedAt: entry.timestamp,
          };
        }
      }
      if (entry.record.commit && state.git) {
        state.git = { ...state.git, headSha: entry.record.commit };
      }
      state.phase = entry.nextPhase;
      break;
    }
    case "fix": {
      state.stepsUsed += 1;
      state.iterationsUsed += Math.max(1, entry.iterationsConsumed);
      state.fixReportPath = entry.reportPath;
      state.iterations.push(entry.record);
      for (const fid of entry.fixedFindingIds) {
        if (state.findings[fid]) {
          state.findings[fid] = {
            ...state.findings[fid],
            status: "fixed",
            updatedAt: entry.timestamp,
          };
        }
      }
      if (entry.record.commit && state.git) {
        state.git = { ...state.git, headSha: entry.record.commit };
      }
      state.phase = entry.nextPhase;
      break;
    }
    case "report": {
      state.lastReportPath = entry.reportPath;
      break;
    }
    case "stop": {
      state.phase = "stopped";
      state.stoppedReason = entry.reason;
      break;
    }
  }
}

/**
 * Reconstructs campaign state deterministically from `.deeprel-pi/campaign.jsonl`.
 */
export function loadCampaignState(cwd: string, stateDir = DEFAULT_STATE_DIR): CampaignState {
  const state = createEmptyCampaignState();
  const file = ledgerFilePath(cwd, stateDir);
  if (!existsSync(file)) return state;
  let raw: string;
  try {
    raw = readFileSync(file, "utf8");
  } catch (e) {
    state.lastError = `failed to read campaign ledger: ${e instanceof Error ? e.message : String(e)}`;
    return state;
  }
  const lines = raw.split("\n");
  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    try {
      const parsed = JSON.parse(trimmed) as CampaignLedgerEntry;
      if (parsed && typeof parsed === "object" && typeof parsed.type === "string") {
        applyLedgerEntry(state, parsed);
      }
    } catch {
      // Ignore truncated/corrupt trailing line without crashing startup reconstruction
    }
  }
  return state;
}

export function getCampaignStats(state: CampaignState): {
  totalFindings: number;
  confirmedOpen: number;
  fixedCount: number;
  refutedCount: number;
  inconclusiveCount: number;
  shrunkCount: number;
  keptCount: number;
  revertedCount: number;
  blockedCount: number;
  frozenCount: number;
} {
  const findings = Object.values(state.findings);
  let confirmedOpen = 0;
  let fixedCount = 0;
  let refutedCount = 0;
  let inconclusiveCount = 0;
  let shrunkCount = 0;
  for (const f of findings) {
    if (f.status === "confirmed") confirmedOpen++;
    else if (f.status === "fixed") fixedCount++;
    else if (f.status === "refuted") refutedCount++;
    else if (f.status === "inconclusive") inconclusiveCount++;
    if (f.shrunkCassettePath) shrunkCount++;
  }
  let keptCount = 0;
  let revertedCount = 0;
  let blockedCount = 0;
  for (const it of state.iterations) {
    if (it.action === "kept" || it.action === "kept_dry_run") keptCount++;
    else if (it.action === "reverted" || it.action === "failed_no_revert") revertedCount++;
    else if (it.action === "blocked_tamper") blockedCount++;
  }
  return {
    totalFindings: findings.length,
    confirmedOpen,
    fixedCount,
    refutedCount,
    inconclusiveCount,
    shrunkCount,
    keptCount,
    revertedCount,
    blockedCount,
    frozenCount: Object.keys(state.frozenFiles).length,
  };
}

// ---------------------------------------------------------------------------
// Campaign Operations
// ---------------------------------------------------------------------------

export interface InitCampaignParams {
  name: string;
  target?: string;
  mode?: string;
  max_iterations?: number;
  step_timeout_seconds?: number;
  deeprel_bin?: string;
  test_cmd?: string[];
  allow_dirty?: boolean;
  auto_commit?: boolean;
  frozen_paths?: string[];
}

export function initCampaign(
  cwd: string,
  params: InitCampaignParams,
  stateDir = DEFAULT_STATE_DIR,
): { ok: true; state: CampaignState; summary: string } | { ok: false; error: string; state: CampaignState } {
  const existing = loadCampaignState(cwd, stateDir);
  if (existing.config) {
    return {
      ok: false,
      state: existing,
      error:
        `A deeprel campaign (${JSON.stringify(existing.config.name)}, phase=${existing.phase}, ` +
        `iter=${existing.iterationsUsed}/${existing.config.maxIterations}) already exists in ${stateDir}/campaign.jsonl. ` +
        "Re-initializing from a tool call is blocked so iteration budgets and frozen pins cannot be reset silently. " +
        "Continue the existing campaign or have the user run /deeprel reset.",
    };
  }

  const name = (params.name || "").trim();
  if (!name) {
    return { ok: false, state: existing, error: "name must be a non-empty campaign title" };
  }

  const maxIterCheck = validatePositiveInt(
    params.max_iterations ?? DEFAULT_MAX_ITERATIONS,
    "max_iterations",
    1,
    MAX_ALLOWED_ITERATIONS,
  );
  if (!maxIterCheck.ok) {
    return { ok: false, state: existing, error: maxIterCheck.error };
  }

  const timeoutCheck = validatePositiveInt(
    params.step_timeout_seconds ?? DEFAULT_STEP_TIMEOUT_SECONDS,
    "step_timeout_seconds",
    1,
    MAX_ALLOWED_STEP_TIMEOUT_SECONDS,
  );
  if (!timeoutCheck.ok) {
    return { ok: false, state: existing, error: timeoutCheck.error };
  }

  if (params.test_cmd !== undefined) {
    if (
      !Array.isArray(params.test_cmd) ||
      params.test_cmd.length === 0 ||
      params.test_cmd.some((s) => typeof s !== "string" || s.trim() === "")
    ) {
      return {
        ok: false,
        state: existing,
        error: "test_cmd must be a non-empty string[] argv array (no shell)",
      };
    }
  }

  const allowDirty = params.allow_dirty === true;
  const git = inspectGitBaseline(cwd, stateDir);

  if (git.isGitRepo && !git.cleanAtInit && !allowDirty) {
    const preview = git.dirtyPathsAtInit.slice(0, 8).join(", ");
    const extra = git.dirtyPathsAtInit.length > 8 ? ` (+${git.dirtyPathsAtInit.length - 8} more)` : "";
    return {
      ok: false,
      state: existing,
      error:
        `git worktree is dirty (${git.dirtyPathsAtInit.length} uncommitted path(s): ${preview}${extra}). ` +
        "Commit/stash changes first for safe keep/revert, or pass allow_dirty: true for read-only/manual campaigns (auto-revert disabled).",
    };
  }

  const autoCommit =
    params.auto_commit !== undefined ? params.auto_commit === true : git.canCommit;
  if (autoCommit && !git.canCommit) {
    return {
      ok: false,
      state: existing,
      error:
        "auto_commit: true requires a clean git worktree with an existing HEAD commit " +
        "(set auto_commit: false or clean the working tree first).",
    };
  }

  const target = (params.target || ".").trim() || ".";
  const deeprelBin = resolveDeeprelBinary(params.deeprel_bin, cwd);
  const nowISO = new Date().toISOString();
  const frozenPaths = (params.frozen_paths ?? [])
    .map((p) => p.trim())
    .filter((p) => p.length > 0);

  const frozenRecords: FrozenFileRecord[] = [];
  const manifestAbs = resolveManifestIfPresent(cwd, target);
  if (manifestAbs) {
    const pinned = pinFrozenFile(cwd, manifestAbs, "manifest", nowISO);
    if (!pinned.ok) {
      return { ok: false, state: existing, error: pinned.error };
    }
    frozenRecords.push(pinned.record);
  }
  const patternPins = pinFrozenPatterns(cwd, frozenPaths, nowISO);
  frozenRecords.push(...patternPins.records);

  const maxSteps = Math.min(
    MAX_ALLOWED_STEPS,
    Math.max(12, maxIterCheck.value * MAX_STEPS_MULTIPLIER),
  );

  const config: CampaignConfig = {
    name,
    target,
    mode: params.mode?.trim() || undefined,
    maxIterations: maxIterCheck.value,
    maxSteps,
    stepTimeoutSeconds: timeoutCheck.value,
    deeprelBin,
    testCmd: params.test_cmd ? [...params.test_cmd] : undefined,
    allowDirty,
    autoCommit,
    frozenPaths,
    stateDir,
    createdAt: nowISO,
  };

  const entry: CampaignLedgerEntry = {
    type: "config",
    timestamp: nowISO,
    config,
    git,
    frozenFiles: frozenRecords,
  };
  appendLedger(cwd, stateDir, entry);
  applyLedgerEntry(existing, entry);

  const gitDesc = git.isGitRepo
    ? `${git.branch ?? "HEAD"}@${git.headSha ?? "unborn"} (${git.cleanAtInit ? "clean" : "dirty"}, autoCommit=${autoCommit}, canRevert=${git.canRevert})`
    : "non-git workspace (autoCommit=false, canRevert=false)";
  const summary =
    `Initialized deeprel campaign "${config.name}"\n` +
    `Target: ${config.target}${config.mode ? ` (mode=${config.mode})` : ""}\n` +
    `Budget: max_iterations=${config.maxIterations}, max_steps=${config.maxSteps}, step_timeout=${config.stepTimeoutSeconds}s\n` +
    `Git: ${gitDesc}\n` +
    `Frozen pins: ${frozenRecords.length}${patternPins.warnings.length > 0 ? ` (warnings: ${patternPins.warnings.join("; ")})` : ""}`;

  return { ok: true, state: existing, summary };
}

function clampTimeout(requested: number | undefined, config: CampaignConfig): number {
  if (requested === undefined) return config.stepTimeoutSeconds;
  if (!Number.isFinite(requested) || requested < 1) return 1;
  return Math.min(Math.floor(requested), config.stepTimeoutSeconds);
}

function enforcePreRunGuardrails(
  cwd: string,
  state: CampaignState,
  budgetKind: "step" | "iteration",
): { ok: true } | { ok: false; error: string } {
  const budget = checkBudget(state, budgetKind);
  if (!budget.ok) return { ok: false, error: budget.reason };
  const frozen = verifyAllFrozenFiles(cwd, state);
  if (!frozen.ok) {
    return {
      ok: false,
      error: `frozen-file integrity check failed (fail closed):\n- ${frozen.violations.join("\n- ")}`,
    };
  }
  return { ok: true };
}

export interface ScanParams {
  target?: string;
  includes?: string[];
  provider?: string;
  scanner_cmd?: string;
  openai_url?: string;
  openai_model?: string;
  openai_key_env?: string;
  max_summary_bytes?: number;
  timeout_seconds?: number;
}

export async function runCampaignScan(
  cwd: string,
  state: CampaignState,
  params: ScanParams,
  signal?: AbortSignal,
): Promise<
  | { ok: true; state: CampaignState; report: ScanReport; reportPath: string }
  | { ok: false; error: string; state: CampaignState }
> {
  const guard = enforcePreRunGuardrails(cwd, state, "step");
  if (!guard.ok) return { ok: false, error: guard.error, state };
  const cfg = state.config!;

  ensureStateDirs(cwd, cfg.stateDir);
  const outRel = toPosixRel(path.join(cfg.stateDir, "artifacts", "scan.json"));
  const outAbs = path.resolve(cwd, outRel);
  const timeoutSec = clampTimeout(params.timeout_seconds, cfg);

  const res = await runDeeprelScan(cfg.deeprelBin, {
    cwd,
    timeoutSeconds: timeoutSec,
    signal,
    target: params.target?.trim() || cfg.target,
    includes: params.includes,
    provider: params.provider ?? "none",
    scannerCmd: params.scanner_cmd,
    openaiUrl: params.openai_url,
    openaiModel: params.openai_model,
    openaiKeyEnv: params.openai_key_env,
    maxSummaryBytes: params.max_summary_bytes,
    outFile: outAbs,
  });
  if (!res.ok) return { ok: false, error: res.error, state };

  const entry: CampaignLedgerEntry = {
    type: "scan",
    timestamp: new Date().toISOString(),
    reportPath: outRel,
    candidateCount: res.report.candidates.length,
    filesScanned: res.report.stats.files_scanned,
  };
  appendLedger(cwd, cfg.stateDir, entry);
  applyLedgerEntry(state, entry);

  return { ok: true, state, report: res.report, reportPath: outRel };
}

export interface InitTargetParams {
  repo?: string;
  kind?: string;
  name?: string;
  out?: string;
  cmd?: string;
  build_cmd?: string;
  pkg?: string;
  health_url?: string;
  http_path?: string;
  http_method?: string;
  idempotency_header?: string;
  state_files?: string[];
  unique_key_field?: string;
  balance_field?: string;
  socket_path?: string;
  lock_path?: string;
  test_pattern?: string;
  mode_flag?: string;
  force?: boolean;
  timeout_seconds?: number;
}

export async function runCampaignInitTarget(
  cwd: string,
  state: CampaignState,
  params: InitTargetParams,
  signal?: AbortSignal,
): Promise<
  | { ok: true; state: CampaignState; report: InitTargetReport; pinnedCount: number }
  | { ok: false; error: string; state: CampaignState }
> {
  const guard = enforcePreRunGuardrails(cwd, state, "step");
  if (!guard.ok) return { ok: false, error: guard.error, state };
  const cfg = state.config!;

  const outRelInput = (params.out || ".deeprel").trim() || ".deeprel";
  const safeOut = resolveSafeWritePath(outRelInput, cwd);
  if (!safeOut.ok) return { ok: false, error: safeOut.error, state };

  // Block writing init-target outputs inside campaign stateDir or protected/frozen paths.
  const protectedOutReason = matchProtectedTarget(safeOut.relPath, cwd, state);
  if (protectedOutReason) {
    return {
      ok: false,
      state,
      error: `init-target blocked: ${protectedOutReason}`,
    };
  }
  const stateDirNorm = toPosixRel(cfg.stateDir).replace(/\/+$/, "");
  if (
    safeOut.relPath === stateDirNorm ||
    safeOut.relPath.startsWith(stateDirNorm + "/") ||
    stateDirNorm.startsWith(safeOut.relPath + "/")
  ) {
    return {
      ok: false,
      state,
      error: `init-target blocked: output directory ${safeOut.relPath} overlaps campaign state directory ${stateDirNorm}`,
    };
  }

  const repoInput = (params.repo || ".").trim() || ".";
  const rootLogical = path.resolve(cwd);
  const rootReal = realpathIfPossible(rootLogical);
  const resolvedRepo = resolveWorkspacePath(repoInput, rootLogical);
  if (!isWithinDir(resolvedRepo.logical, rootLogical) || !isWithinDir(resolvedRepo.real, rootReal)) {
    return {
      ok: false,
      state,
      error: `init-target blocked: repo path ${JSON.stringify(repoInput)} escapes workspace`,
    };
  }

  // Never permit init-target --force to overwrite already frozen manifests/cassettes.
  for (const rec of Object.values(state.frozenFiles)) {
    if (
      rec.insideWorkspace &&
      (rec.key === safeOut.relPath || rec.key.startsWith(safeOut.relPath + "/"))
    ) {
      return {
        ok: false,
        state,
        error: `init-target blocked: output directory ${safeOut.relPath} already contains frozen artifact ${rec.key}`,
      };
    }
  }

  const res = await runDeeprelInitTarget(cfg.deeprelBin, {
    cwd,
    timeoutSeconds: clampTimeout(params.timeout_seconds, cfg),
    signal,
    repo: params.repo?.trim() || ".",
    kind: params.kind ?? "auto",
    name: params.name,
    outDir: safeOut.absPath,
    cmd: params.cmd,
    buildCmd: params.build_cmd,
    pkg: params.pkg,
    healthUrl: params.health_url,
    httpPath: params.http_path,
    httpMethod: params.http_method,
    idempotencyHeader: params.idempotency_header,
    stateFiles: params.state_files,
    uniqueKeyField: params.unique_key_field,
    balanceField: params.balance_field,
    socketPath: params.socket_path,
    lockPath: params.lock_path,
    testPattern: params.test_pattern,
    modeFlag: params.mode_flag,
    force: params.force,
  });
  if (!res.ok) return { ok: false, error: res.error, state };

  const nowISO = new Date().toISOString();
  const newPins: FrozenFileRecord[] = [];
  const protectedUntracked: string[] = [];

  const manifestPin = pinFrozenFile(cwd, res.report.manifest_path, "manifest", nowISO);
  if (!manifestPin.ok) {
    return { ok: false, state, error: `failed to freeze scaffolded manifest: ${manifestPin.error}` };
  }
  newPins.push(manifestPin.record);
  if (manifestPin.record.insideWorkspace) protectedUntracked.push(manifestPin.record.key);

  for (const cPath of res.report.cassettes) {
    const cPin = pinFrozenFile(cwd, cPath, "cassette", nowISO);
    if (cPin.ok) {
      newPins.push(cPin.record);
      if (cPin.record.insideWorkspace) protectedUntracked.push(cPin.record.key);
    }
  }

  if (res.report.readme_path) {
    const resolvedReadme = resolveWorkspacePath(res.report.readme_path, cwd);
    if (resolvedReadme.relInsideWorkspace) {
      protectedUntracked.push(resolvedReadme.relInsideWorkspace);
    }
  }

  const resolvedManifest = resolveWorkspacePath(res.report.manifest_path, cwd);
  // Only bind cfg.target when the campaign started with the generic "." workspace target
  // and has no prior init-target or findings; never silently rebind an explicit locked target.
  const canBindTarget =
    cfg.target === "." &&
    !state.initTargetReport &&
    Object.keys(state.findings).length === 0;
  const updatedTarget = canBindTarget
    ? (resolvedManifest.relInsideWorkspace ?? res.report.manifest_path)
    : undefined;

  const entry: CampaignLedgerEntry = {
    type: "init_target",
    timestamp: nowISO,
    report: res.report,
    updatedTarget,
    frozenFiles: newPins,
    protectedUntracked,
  };
  appendLedger(cwd, cfg.stateDir, entry);
  applyLedgerEntry(state, entry);

  return { ok: true, state, report: res.report, pinnedCount: newPins.length };
}

function materializeCandidateCassette(
  cwd: string,
  stateDir: string,
  scanPath: string,
  candidateId: string | undefined,
  verdict: Verdict,
): string | null {
  try {
    const raw = readFileSync(path.resolve(cwd, scanPath), "utf8");
    const parsed = JSON.parse(raw) as ScanReport;
    if (!parsed || parsed.kind !== "reliability-scan" || !Array.isArray(parsed.candidates)) {
      return null;
    }
    const wantId = verdict.candidate_id || candidateId;
    const cand =
      parsed.candidates.find((c) => (wantId ? c.id === wantId : (c.suggested_schedule?.length ?? 0) > 0)) ??
      parsed.candidates.find((c) => (c.suggested_schedule?.length ?? 0) > 0);
    if (!cand || !Array.isArray(cand.suggested_schedule) || cand.suggested_schedule.length === 0) {
      return null;
    }
    const cassette: CassetteDocument = {
      schema: 1,
      id: verdict.cassette_id || `cas-${cand.id}`,
      candidate_id: cand.id,
      ...(verdict.fixture ? { fixture: verdict.fixture } : {}),
      oracle: {
        invariant: cand.invariant || verdict.invariant || "target_contract",
      },
      steps: cand.suggested_schedule,
    };
    const rel = toPosixRel(path.join(stateDir, "artifacts", `candidate-${slugify(cand.id)}.json`));
    const abs = path.resolve(cwd, rel);
    ensureStateDirs(cwd, stateDir);
    writeFileSync(abs, JSON.stringify(cassette, null, 2) + "\n", "utf8");
    return rel;
  } catch {
    return null;
  }
}

function readCassetteMeta(
  cwd: string,
  cassettePath: string,
): { id?: string; invariant?: string; stepsCount?: number } {
  try {
    const abs = resolveWorkspacePath(cassettePath, cwd).real;
    const parsed = JSON.parse(readFileSync(abs, "utf8")) as Partial<CassetteDocument>;
    return {
      id: typeof parsed.id === "string" ? parsed.id : undefined,
      invariant:
        parsed.oracle && typeof parsed.oracle.invariant === "string"
          ? parsed.oracle.invariant
          : undefined,
      stepsCount: Array.isArray(parsed.steps) ? parsed.steps.length : undefined,
    };
  } catch {
    return {};
  }
}

export interface VerifyParams {
  cassette?: string;
  scan?: string;
  candidate?: string;
  target?: string;
  mode?: string;
  timeout_seconds?: number;
}

export async function runCampaignVerify(
  cwd: string,
  state: CampaignState,
  params: VerifyParams,
  signal?: AbortSignal,
): Promise<
  | { ok: true; state: CampaignState; verdict: Verdict; finding: FindingRecord; verdictPath: string }
  | { ok: false; error: string; state: CampaignState }
> {
  const guard = enforcePreRunGuardrails(cwd, state, "step");
  if (!guard.ok) return { ok: false, error: guard.error, state };
  const cfg = state.config!;

  const cassetteInput = params.cassette?.trim();
  const scanInput = params.scan?.trim() || (!cassetteInput ? state.scanReportPath : undefined);
  if (!cassetteInput && !scanInput) {
    return {
      ok: false,
      state,
      error: "deeprel_verify requires either cassette or scan (or run deeprel_scan first)",
    };
  }

  ensureStateDirs(cwd, cfg.stateDir);
  const verdictIdx = state.verdictPaths.length + 1;
  const verdictRel = toPosixRel(path.join(cfg.stateDir, "artifacts", `verdict-${verdictIdx}.json`));
  const verdictAbs = path.resolve(cwd, verdictRel);
  const targetArg = params.target?.trim() || cfg.target;
  const modeArg = params.mode?.trim() || cfg.mode;

  const { verdict, raw } = await runDeeprelVerify(cfg.deeprelBin, {
    cwd,
    timeoutSeconds: clampTimeout(params.timeout_seconds, cfg),
    signal,
    cassette: cassetteInput,
    scan: !cassetteInput ? scanInput : undefined,
    candidate: !cassetteInput ? params.candidate?.trim() : undefined,
    target: targetArg,
    mode: modeArg,
    outFile: verdictAbs,
  });

  if (signal?.aborted || raw.aborted) {
    return { ok: false, state, error: "deeprel verify cancelled (aborted)" };
  }

  // Always ensure verdict file exists even on synthetic error verdicts
  if (!existsSync(verdictAbs)) {
    writeFileSync(verdictAbs, JSON.stringify(verdict, null, 2) + "\n", "utf8");
  }

  const nowISO = new Date().toISOString();
  let effectiveCassettePath = cassetteInput ?? "";
  if (!effectiveCassettePath && scanInput && verdict.status === "confirmed") {
    const materialized = materializeCandidateCassette(
      cwd,
      cfg.stateDir,
      scanInput,
      params.candidate,
      verdict,
    );
    if (materialized) effectiveCassettePath = materialized;
  }

  const resolvedCassette = effectiveCassettePath
    ? resolveWorkspacePath(effectiveCassettePath, cwd)
    : null;
  const storedCassettePath =
    resolvedCassette?.relInsideWorkspace ?? effectiveCassettePath;

  const meta = storedCassettePath ? readCassetteMeta(cwd, storedCassettePath) : {};
  const findingId = slugify(
    verdict.cassette_id ||
      verdict.candidate_id ||
      meta.id ||
      (storedCassettePath ? path.basename(storedCassettePath, path.extname(storedCassettePath)) : `verify-${verdictIdx}`),
  );

  const newPins: FrozenFileRecord[] = [];
  if (verdict.status === "confirmed") {
    if (storedCassettePath) {
      const cPin = pinFrozenFile(cwd, storedCassettePath, "cassette", nowISO);
      if (cPin.ok) newPins.push(cPin.record);
    }
    const manifestAbs = resolveManifestIfPresent(cwd, targetArg);
    if (manifestAbs) {
      const mPin = pinFrozenFile(cwd, manifestAbs, "manifest", nowISO);
      if (mPin.ok) newPins.push(mPin.record);
    }
  }

  const existingFinding = state.findings[findingId];
  // Never let deeprel_verify silently clear an already-proved confirmed finding;
  // only the full keep/revert gate (deeprel_evaluate_fix) transitions confirmed -> fixed.
  // If a previously fixed finding re-confirms, reopen it as confirmed.
  const preservedStatus =
    existingFinding?.status === "confirmed"
      ? "confirmed"
      : existingFinding?.status === "fixed"
        ? verdict.status === "confirmed"
          ? "confirmed"
          : "fixed"
        : verdict.status;
  const finding: FindingRecord = {
    id: findingId,
    candidateId: verdict.candidate_id || params.candidate || existingFinding?.candidateId,
    cassettePath: storedCassettePath || existingFinding?.cassettePath || "",
    shrunkCassettePath: existingFinding?.shrunkCassettePath,
    schema1Path: existingFinding?.schema1Path,
    invariant: verdict.invariant || meta.invariant || existingFinding?.invariant,
    fixture: verdict.fixture || existingFinding?.fixture,
    status: preservedStatus,
    originalSteps: meta.stepsCount ?? existingFinding?.originalSteps,
    shrunkSteps: existingFinding?.shrunkSteps,
    oneMinimal: existingFinding?.oneMinimal,
    lastVerdictPath: verdictRel,
    lastSummary: verdict.summary,
    violations: verdict.violations ?? [],
    updatedAt: nowISO,
  };

  const entry: CampaignLedgerEntry = {
    type: "verify",
    timestamp: nowISO,
    finding,
    verdictPath: verdictRel,
    frozenFiles: newPins,
  };
  appendLedger(cwd, cfg.stateDir, entry);
  applyLedgerEntry(state, entry);

  return { ok: true, state, verdict, finding, verdictPath: verdictRel };
}

function resolveFindingOrCassette(
  state: CampaignState,
  input: string,
): { cassettePath: string; finding?: FindingRecord } {
  const trimmed = input.trim();
  const byId = state.findings[trimmed];
  if (byId) {
    return {
      cassettePath: byId.shrunkCassettePath || byId.cassettePath,
      finding: byId,
    };
  }
  const norm = toPosixRel(trimmed);
  for (const f of Object.values(state.findings)) {
    if (
      toPosixRel(f.cassettePath) === norm ||
      (f.shrunkCassettePath && toPosixRel(f.shrunkCassettePath) === norm)
    ) {
      return { cassettePath: trimmed, finding: f };
    }
  }
  return { cassettePath: trimmed };
}

export interface ShrinkParams {
  cassette: string;
  target?: string;
  mode?: string;
  max_iters?: number;
  export_schema1?: boolean;
  timeout_seconds?: number;
}

export async function runCampaignShrink(
  cwd: string,
  state: CampaignState,
  params: ShrinkParams,
  signal?: AbortSignal,
): Promise<
  | {
      ok: true;
      state: CampaignState;
      verdict: Verdict;
      finding: FindingRecord;
      shrunkPath: string;
      schema1Path?: string;
    }
  | { ok: false; error: string; state: CampaignState }
> {
  const guard = enforcePreRunGuardrails(cwd, state, "step");
  if (!guard.ok) return { ok: false, error: guard.error, state };
  const cfg = state.config!;

  const resolved = resolveFindingOrCassette(state, params.cassette);
  if (!resolved.cassettePath) {
    return { ok: false, state, error: "shrink requires a valid cassette path or finding ID" };
  }

  const origMeta = readCassetteMeta(cwd, resolved.cassettePath);
  const findingId =
    resolved.finding?.id ??
    slugify(origMeta.id || path.basename(resolved.cassettePath, path.extname(resolved.cassettePath)));

  ensureStateDirs(cwd, cfg.stateDir);
  const shrunkRel = toPosixRel(path.join(cfg.stateDir, "artifacts", `shrunk-${findingId}.json`));
  const shrunkAbs = path.resolve(cwd, shrunkRel);
  const exportS1 = params.export_schema1 !== false;
  const schema1Rel = exportS1
    ? toPosixRel(path.join(cfg.stateDir, "artifacts", `shrunk-${findingId}.schema1.json`))
    : undefined;
  const schema1Abs = schema1Rel ? path.resolve(cwd, schema1Rel) : undefined;

  // Never overwrite an already-frozen shrunk reproducer or Schema 1 export in place.
  if (
    (resolved.finding?.shrunkCassettePath && state.frozenFiles[resolved.finding.shrunkCassettePath]) ||
    state.frozenFiles[shrunkRel] ||
    (schema1Rel && state.frozenFiles[schema1Rel])
  ) {
    return {
      ok: false,
      state,
      error:
        `finding ${findingId} already has a frozen shrunk reproducer (${resolved.finding?.shrunkCassettePath ?? shrunkRel}); ` +
        "frozen shrunk artifacts are immutable during the campaign",
    };
  }

  // Stage shrink outputs in an isolated temporary directory so failed, drifted, or aborted
  // shrink attempts never touch or leave partial artifacts in .deeprel-pi/artifacts/.
  const stageDir = mkdtempSync(path.join(os.tmpdir(), "deeprel-pi-shrink-"));
  const stageShrunkAbs = path.join(stageDir, "shrunk.json");
  const stageSchema1Abs = exportS1 ? path.join(stageDir, "shrunk.schema1.json") : undefined;

  try {
    const { verdict, raw } = await runDeeprelShrink(cfg.deeprelBin, {
      cwd,
      timeoutSeconds: clampTimeout(params.timeout_seconds, cfg),
      signal,
      cassette: resolved.cassettePath,
      target: params.target?.trim() || cfg.target,
      mode: params.mode?.trim() || cfg.mode,
      maxIters: params.max_iters,
      outFile: stageShrunkAbs,
      exportSchema1: stageSchema1Abs,
    });

    if (signal?.aborted || raw.aborted) {
      return { ok: false, state, error: "deeprel shrink cancelled (aborted)" };
    }

    if (verdict.status !== "confirmed" || verdict.exit_code !== DEEPREL_EXIT.CONFIRMED) {
      return {
        ok: false,
        state,
        error: `shrink did not confirm failure (status=${verdict.status}, exit=${verdict.exit_code}): ${verdict.summary}`,
      };
    }

    // Enforce invariant preservation: shrinking must not silently change the oracle invariant.
    const expectedInv = origMeta.invariant || resolved.finding?.invariant;
    if (expectedInv && verdict.invariant && expectedInv !== verdict.invariant) {
      return {
        ok: false,
        state,
        error: `shrink invariant drift detected (expected ${expectedInv}, got ${verdict.invariant}); rejecting shrunk artifact`,
      };
    }

    if (!existsSync(stageShrunkAbs)) {
      return { ok: false, state, error: `deeprel shrink succeeded but did not write ${shrunkRel}` };
    }

    // Commit staged files atomically only after every verification gate passed.
    copyFileSync(stageShrunkAbs, shrunkAbs);
    if (stageSchema1Abs && schema1Abs && existsSync(stageSchema1Abs)) {
      copyFileSync(stageSchema1Abs, schema1Abs);
    }

    const nowISO = new Date().toISOString();
    const newPins: FrozenFileRecord[] = [];
    const origPin = pinFrozenFile(cwd, resolved.cassettePath, "cassette", nowISO);
    if (origPin.ok && !state.frozenFiles[origPin.record.key]) {
      newPins.push(origPin.record);
    }
    const manifestAbs = resolveManifestIfPresent(cwd, params.target?.trim() || cfg.target);
    if (manifestAbs) {
      const mPin = pinFrozenFile(cwd, manifestAbs, "manifest", nowISO);
      if (mPin.ok && !state.frozenFiles[mPin.record.key]) {
        newPins.push(mPin.record);
      }
    }
    const shrunkPin = pinFrozenFile(cwd, shrunkAbs, "shrunk_cassette", nowISO);
    if (!shrunkPin.ok) return { ok: false, state, error: shrunkPin.error };
    newPins.push(shrunkPin.record);

    if (schema1Abs && existsSync(schema1Abs)) {
      const s1Pin = pinFrozenFile(cwd, schema1Abs, "schema1", nowISO);
      if (s1Pin.ok) newPins.push(s1Pin.record);
    }

    const prev = resolved.finding;
    const finding: FindingRecord = {
      id: findingId,
      candidateId: verdict.candidate_id || prev?.candidateId,
      cassettePath: prev?.cassettePath || resolved.cassettePath,
      shrunkCassettePath: shrunkRel,
      schema1Path: schema1Rel && existsSync(schema1Abs!) ? schema1Rel : prev?.schema1Path,
      invariant: verdict.invariant || expectedInv,
      fixture: verdict.fixture || prev?.fixture,
      status: "confirmed",
      originalSteps: verdict.shrink?.original_steps ?? origMeta.stepsCount ?? prev?.originalSteps,
      shrunkSteps: verdict.shrink?.shrunk_steps ?? readCassetteMeta(cwd, shrunkRel).stepsCount,
      oneMinimal: verdict.shrink?.one_minimal ?? false,
      lastVerdictPath: prev?.lastVerdictPath,
      lastSummary: verdict.summary,
      violations: verdict.violations ?? prev?.violations ?? [],
      updatedAt: nowISO,
    };

    const entry: CampaignLedgerEntry = {
      type: "shrink",
      timestamp: nowISO,
      finding,
      frozenFiles: newPins,
    };
    appendLedger(cwd, cfg.stateDir, entry);
    applyLedgerEntry(state, entry);

    return {
      ok: true,
      state,
      verdict,
      finding,
      shrunkPath: shrunkRel,
      schema1Path: finding.schema1Path,
    };
  } finally {
    rmSync(stageDir, { recursive: true, force: true });
  }
}

export interface ReplayParams {
  cassette: string;
  target?: string;
  mode?: string;
  emit_test?: string;
  test_pkg?: string;
  test_name?: string;
  export_schema1?: string;
  timeout_seconds?: number;
}

export async function runCampaignReplay(
  cwd: string,
  state: CampaignState,
  params: ReplayParams,
  signal?: AbortSignal,
): Promise<
  | { ok: true; state: CampaignState; verdict: Verdict; verdictPath: string; emittedTestPath?: string }
  | { ok: false; error: string; state: CampaignState }
> {
  const guard = enforcePreRunGuardrails(cwd, state, "step");
  if (!guard.ok) return { ok: false, error: guard.error, state };
  const cfg = state.config!;

  const resolved = resolveFindingOrCassette(state, params.cassette);
  if (!resolved.cassettePath) {
    return { ok: false, state, error: "replay requires a cassette path or finding ID" };
  }

  let emitTestAbs: string | undefined;
  let emitTestRel: string | undefined;
  if (params.emit_test?.trim()) {
    const safe = resolveSafeWritePath(params.emit_test, cwd);
    if (!safe.ok) return { ok: false, state, error: `invalid emit_test: ${safe.error}` };
    const protectedReason = matchProtectedTarget(safe.relPath, cwd, state);
    if (protectedReason) {
      return { ok: false, state, error: `emit_test blocked: ${protectedReason}` };
    }
    emitTestAbs = safe.absPath;
    emitTestRel = safe.relPath;
  }

  let exportS1Abs: string | undefined;
  if (params.export_schema1?.trim()) {
    const safe = resolveSafeWritePath(params.export_schema1, cwd);
    if (!safe.ok) return { ok: false, state, error: `invalid export_schema1: ${safe.error}` };
    const protectedReason = matchProtectedTarget(safe.relPath, cwd, state);
    if (protectedReason) {
      return { ok: false, state, error: `export_schema1 blocked: ${protectedReason}` };
    }
    exportS1Abs = safe.absPath;
  }

  ensureStateDirs(cwd, cfg.stateDir);
  const verdictIdx = state.verdictPaths.length + 1;
  const verdictRel = toPosixRel(path.join(cfg.stateDir, "artifacts", `replay-${verdictIdx}.json`));
  const verdictAbs = path.resolve(cwd, verdictRel);

  const { verdict, raw } = await runDeeprelReplay(cfg.deeprelBin, {
    cwd,
    timeoutSeconds: clampTimeout(params.timeout_seconds, cfg),
    signal,
    cassette: resolved.cassettePath,
    target: params.target?.trim() || cfg.target,
    mode: params.mode?.trim() || cfg.mode,
    emitTest: emitTestAbs,
    testPkg: params.test_pkg?.trim() || undefined,
    testName: params.test_name?.trim() || undefined,
    exportSchema1: exportS1Abs,
    outFile: verdictAbs,
  });

  if (signal?.aborted || raw.aborted) {
    return { ok: false, state, error: "deeprel replay cancelled (aborted)" };
  }

  if (!existsSync(verdictAbs)) {
    writeFileSync(verdictAbs, JSON.stringify(verdict, null, 2) + "\n", "utf8");
  }

  const entry: CampaignLedgerEntry = {
    type: "replay",
    timestamp: new Date().toISOString(),
    cassettePath: resolved.cassettePath,
    verdictPath: verdictRel,
    status: verdict.status,
    exitCode: verdict.exit_code,
    summary: verdict.summary,
    emittedTestPath: emitTestRel,
  };
  appendLedger(cwd, cfg.stateDir, entry);
  applyLedgerEntry(state, entry);

  return { ok: true, state, verdict, verdictPath: verdictRel, emittedTestPath: emitTestRel };
}

export interface EvaluateFixParams {
  description: string;
  cassettes?: string[];
  dry_run?: boolean;
  timeout_seconds?: number;
}

/**
 * Deterministic keep/revert gate for one bounded hardening iteration:
 *  1. Checks campaign iteration & step budgets.
 *  2. Cryptographically verifies all frozen manifests/cassettes BEFORE running.
 *  3. Runs configured test_cmd (if any).
 *  4. Replays ALL proved campaign cassettes (open + previously fixed to catch regressions).
 *  5. Re-verifies all frozen digests AFTER tests/replays.
 *  6. Keeps (& commits if auto_commit) ONLY when every check passes; otherwise
 *     reverts working tree changes cleanly while preserving frozen & campaign files.
 */
export async function evaluateFixIteration(
  cwd: string,
  state: CampaignState,
  params: EvaluateFixParams,
  signal?: AbortSignal,
): Promise<{ ok: true; state: CampaignState; record: IterationRecord } | { ok: false; error: string; state: CampaignState }> {
  const budget = checkBudget(state, "iteration");
  if (!budget.ok) return { ok: false, error: budget.reason, state };
  const cfg = state.config!;

  const description = (params.description || "").trim();
  if (!description) {
    return { ok: false, state, error: "description must summarize the fix being evaluated" };
  }

  if (signal?.aborted) {
    return {
      ok: false,
      state,
      error: "evaluate_fix cancelled (aborted); working tree untouched and no iteration consumed",
    };
  }

  const startedAt = Date.now();
  const iterNum = state.iterationsUsed + 1;
  const dryRun = params.dry_run === true;
  const protectedPathSet = new Set<string>(collectProtectedPaths(state));
  const canRevertNow = Boolean(
    state.git?.canRevert && !hasUncommittedKeptIteration(state) && !dryRun,
  );

  // 1. Pre-run cryptographic frozen-file check (catches out-of-band tampering!)
  const preFrozen = verifyAllFrozenFiles(cwd, state);
  if (!preFrozen.ok) {
    const protectedPaths = [...protectedPathSet];
    const changedFiles = state.git?.isGitRepo
      ? listChangedTargetFiles(cwd, cfg.stateDir, protectedPaths)
      : [];
    let revertNote = "";
    if (canRevertNow) {
      const rev = revertFailedIteration(cwd, cfg.stateDir, protectedPaths);
      revertNote = ` (${rev.reason})`;
    }
    const nextPhase: CampaignPhase =
      iterNum >= cfg.maxIterations || state.stepsUsed + 1 >= cfg.maxSteps
        ? "budget_exhausted"
        : "hardening";
    const record: IterationRecord = {
      iteration: iterNum,
      description,
      action: "blocked_tamper",
      changedFiles,
      cassettesChecked: 0,
      cassettesPassed: 0,
      verdicts: [],
      reason: `frozen-file tampering detected: ${preFrozen.violations.join("; ")}${revertNote}`,
      durationMs: Date.now() - startedAt,
      timestamp: new Date().toISOString(),
    };
    const entry: CampaignLedgerEntry = {
      type: "iteration",
      timestamp: record.timestamp,
      record,
      fixedFindingIds: [],
      verdictPaths: [],
      frozenFiles: [],
      nextPhase,
    };
    appendLedger(cwd, cfg.stateDir, entry);
    applyLedgerEntry(state, entry);
    return { ok: true, state, record };
  }

  // 2. Collect ALL proved findings (both open 'confirmed' AND already 'fixed' so regressions are caught!)
  const cassetteQueue: Array<{ findingId: string; cassettePath: string }> = [];
  const seenPaths = new Set<string>();
  const findingIdsCovered: string[] = [];

  for (const f of Object.values(state.findings)) {
    if (f.status !== "confirmed" && f.status !== "fixed") continue;
    const cPath = f.shrunkCassettePath || f.cassettePath;
    if (!cPath) continue;
    const norm = toPosixRel(cPath);
    if (!seenPaths.has(norm)) {
      seenPaths.add(norm);
      cassetteQueue.push({ findingId: f.id, cassettePath: cPath });
    }
    findingIdsCovered.push(f.id);
  }

  const newlyPinned: FrozenFileRecord[] = [];
  const newlyProtectedUntracked: string[] = [];
  const nowISO = new Date().toISOString();
  for (const extraRaw of params.cassettes ?? []) {
    const resolved = resolveFindingOrCassette(state, extraRaw);
    if (!resolved.cassettePath) continue;
    const norm = toPosixRel(resolved.cassettePath);
    if (seenPaths.has(norm)) continue;
    seenPaths.add(norm);
    const pin = pinFrozenFile(cwd, resolved.cassettePath, "cassette", nowISO);
    if (!pin.ok) {
      return { ok: false, state, error: `invalid cassette ${extraRaw}: ${pin.error}` };
    }
    newlyPinned.push(pin.record);
    if (pin.record.insideWorkspace) {
      // Protect newly pinned workspace cassettes BEFORE any revert/commit so untracked
      // extra cassettes are never deleted on iteration failure or swept into fix commits.
      protectedPathSet.add(pin.record.key);
      newlyProtectedUntracked.push(pin.record.key);
    }
    const fid = resolved.finding?.id ?? slugify(path.basename(norm, path.extname(norm)));
    cassetteQueue.push({ findingId: fid, cassettePath: pin.record.insideWorkspace ? pin.record.key : pin.record.absPath });
  }

  if (cassetteQueue.length === 0) {
    return {
      ok: false,
      state,
      error:
        "no confirmed cassettes to verify against; run deeprel_verify (and optionally deeprel_shrink) first or pass explicit cassettes",
    };
  }

  const protectedPaths = [...protectedPathSet];
  const changedFiles = state.git?.isGitRepo
    ? listChangedTargetFiles(cwd, cfg.stateDir, protectedPaths)
    : [];

  const timeoutSec = clampTimeout(params.timeout_seconds, cfg);
  // Always lock target, mode, and test_cmd to campaign config so the gate cannot be weakened or bypassed.
  const targetArg = cfg.target;
  const modeArg = cfg.mode;

  // 3. Optional test suite gate (campaign-configured test_cmd cannot be skipped)
  let testsPassed: boolean | undefined;
  let testExitCode: number | null | undefined;
  let failureReasons: string[] = [];

  if (cfg.testCmd && cfg.testCmd.length > 0) {
    const testRes = await runTestCommand(cfg.testCmd, cwd, timeoutSec, signal);
    if (signal?.aborted || testRes.raw.aborted) {
      return {
        ok: false,
        state,
        error: "evaluate_fix cancelled during test_cmd (aborted); working tree untouched and no iteration consumed",
      };
    }
    testsPassed = testRes.passed;
    testExitCode = testRes.exitCode;
    if (!testRes.passed) {
      failureReasons.push(`test_cmd failed: ${testRes.detail.split("\n")[0]}`);
    }
  }

  // 4. Replay EVERY active cassette through deeprel's deterministic binary oracle
  // (short-circuit if configured test_cmd already failed so broken builds revert fast).
  ensureStateDirs(cwd, cfg.stateDir);
  const verdicts: IterationVerdictSummary[] = [];
  const savedVerdictPaths: string[] = [];
  let cassettesPassed = 0;

  if (testsPassed !== false) {
    for (let i = 0; i < cassetteQueue.length; i++) {
      if (signal?.aborted) {
        return {
          ok: false,
          state,
          error: "evaluate_fix cancelled before cassette replay (aborted); working tree untouched and no iteration consumed",
        };
      }
      const item = cassetteQueue[i];
      const vRel = toPosixRel(
        path.join(cfg.stateDir, "artifacts", `iter-${iterNum}-replay-${i + 1}-${slugify(item.findingId)}.json`),
      );
      const vAbs = path.resolve(cwd, vRel);
      const { verdict, raw } = await runDeeprelReplay(cfg.deeprelBin, {
        cwd,
        timeoutSeconds: timeoutSec,
        signal,
        cassette: item.cassettePath,
        target: targetArg,
        mode: modeArg,
        outFile: vAbs,
      });
      if (signal?.aborted || raw.aborted) {
        return {
          ok: false,
          state,
          error: "evaluate_fix cancelled during cassette replay (aborted); working tree untouched and no iteration consumed",
        };
      }
      if (!existsSync(vAbs)) {
        writeFileSync(vAbs, JSON.stringify(verdict, null, 2) + "\n", "utf8");
      }
      savedVerdictPaths.push(vRel);

      verdicts.push({
        findingId: item.findingId,
        cassettePath: item.cassettePath,
        status: verdict.status,
        exitCode: verdict.exit_code,
        summary: verdict.summary,
      });

      if (verdict.status === "refuted" && verdict.exit_code === DEEPREL_EXIT.PASS) {
        cassettesPassed++;
      } else {
        failureReasons.push(
          `cassette ${item.findingId} returned ${verdict.status} (exit ${verdict.exit_code}): ${verdict.summary}`,
        );
      }
    }
  }

  // 5. Post-run frozen-file integrity verification (includes newly pinned cassettes too)
  const postStateForCheck: CampaignState = {
    ...state,
    frozenFiles: {
      ...state.frozenFiles,
      ...Object.fromEntries(newlyPinned.map((r) => [r.key, r])),
    },
  };
  const postFrozen = verifyAllFrozenFiles(cwd, postStateForCheck);
  if (!postFrozen.ok) {
    failureReasons.push(`post-run frozen-file tampering: ${postFrozen.violations.join("; ")}`);
  }

  // 6. Deterministic keep vs revert decision (zero LLM involvement)
  const allPassed =
    (testsPassed === undefined || testsPassed) &&
    verdicts.length === cassetteQueue.length &&
    cassettesPassed === cassetteQueue.length &&
    postFrozen.ok;

  let action: IterationRecord["action"];
  let commitSha: string | undefined;
  let fixedFindingIds: string[] = [];
  let reason: string;

  if (allPassed) {
    if (dryRun) {
      action = "kept_dry_run";
      reason = `all ${cassettesPassed}/${cassetteQueue.length} cassette(s) refuted${testsPassed ? " and tests passed" : ""} (dry_run: not committed)`;
    } else {
      action = "kept";
      fixedFindingIds = [...findingIdsCovered];
      if (cfg.autoCommit && state.git?.canCommit) {
        const commitRes = commitKeptChanges(
          cwd,
          description,
          {
            "Deeprel-Campaign": cfg.name,
            "Deeprel-Iteration": `${iterNum}/${cfg.maxIterations}`,
            "Deeprel-Cassettes": `${cassettesPassed}/${cassetteQueue.length} refuted`,
          },
          cfg.stateDir,
          protectedPaths,
        );
        commitSha = commitRes.commitSha;
        reason = `all ${cassettesPassed}/${cassetteQueue.length} cassette(s) refuted${testsPassed ? " and tests passed" : ""}; ${commitRes.reason}`;
      } else {
        reason = `all ${cassettesPassed}/${cassetteQueue.length} cassette(s) refuted${testsPassed ? " and tests passed" : ""}; kept in working tree (auto_commit=false)`;
      }
      if (state.git?.isGitRepo && changedFiles.length === 0) {
        reason += " [note: no uncommitted target diff detected]";
      }
    }
  } else {
    const why = failureReasons.join(" | ");
    if (!postFrozen.ok) {
      action = "blocked_tamper";
      if (canRevertNow) {
        const rev = revertFailedIteration(cwd, cfg.stateDir, protectedPaths);
        reason = `${why}; ${rev.reason}`;
      } else {
        reason = `${why}; auto-revert disabled`;
      }
    } else if (canRevertNow) {
      const rev = revertFailedIteration(cwd, cfg.stateDir, protectedPaths);
      action = rev.reverted ? "reverted" : "failed_no_revert";
      reason = `${why}; ${rev.reason}`;
    } else {
      action = "failed_no_revert";
      reason = `${why}; working tree not reverted (${dryRun ? "dry_run" : "auto-revert unavailable"})`;
    }
  }

  // Compute next campaign phase
  const openAfter = Object.values(state.findings).filter(
    (f) => f.status === "confirmed" && !fixedFindingIds.includes(f.id),
  ).length;
  let nextPhase: CampaignPhase;
  if (action === "kept" && openAfter === 0) {
    nextPhase = "completed";
  } else if (iterNum >= cfg.maxIterations || state.stepsUsed + 1 >= cfg.maxSteps) {
    nextPhase = "budget_exhausted";
  } else {
    nextPhase = "hardening";
  }

  const record: IterationRecord = {
    iteration: iterNum,
    description,
    action,
    commit: commitSha,
    changedFiles,
    testsPassed,
    testExitCode,
    cassettesChecked: verdicts.length,
    cassettesPassed,
    verdicts,
    reason,
    durationMs: Date.now() - startedAt,
    timestamp: new Date().toISOString(),
  };

  const entry: CampaignLedgerEntry = {
    type: "iteration",
    timestamp: record.timestamp,
    record,
    fixedFindingIds,
    verdictPaths: savedVerdictPaths,
    frozenFiles: newlyPinned,
    ...(newlyProtectedUntracked.length > 0 ? { protectedUntracked: newlyProtectedUntracked } : {}),
    nextPhase,
  };
  appendLedger(cwd, cfg.stateDir, entry);
  applyLedgerEntry(state, entry);

  return { ok: true, state, record };
}

export interface FixCliParams {
  cassettes?: string[];
  provider?: string;
  cli_cmd?: string;
  openai_url?: string;
  openai_model?: string;
  openai_key_env?: string;
  max_iters?: number;
  dry_run?: boolean;
  timeout_seconds?: number;
}

export async function runCampaignFixCli(
  cwd: string,
  state: CampaignState,
  params: FixCliParams,
  signal?: AbortSignal,
): Promise<
  | { ok: true; state: CampaignState; report: FixReport; reportPath: string }
  | { ok: false; error: string; state: CampaignState }
> {
  const guard = enforcePreRunGuardrails(cwd, state, "iteration");
  if (!guard.ok) return { ok: false, error: guard.error, state };
  const cfg = state.config!;

  const remainingIters = Math.max(0, cfg.maxIterations - state.iterationsUsed);
  const requestedMax = params.max_iters ?? Math.min(3, remainingIters);
  const clampedMax = Math.max(1, Math.min(requestedMax, remainingIters));

  const cassettePaths = new Set<string>();
  const coveredFindings: string[] = [];
  for (const f of Object.values(state.findings)) {
    if (f.status === "confirmed" || f.status === "fixed") {
      const p = f.shrunkCassettePath || f.cassettePath;
      if (!p) continue;
      cassettePaths.add(p);
      coveredFindings.push(f.id);
    }
  }
  for (const c of params.cassettes ?? []) {
    const resolved = resolveFindingOrCassette(state, c);
    if (resolved.cassettePath) cassettePaths.add(resolved.cassettePath);
  }
  if (cassettePaths.size === 0) {
    return {
      ok: false,
      state,
      error: "deeprel_fix requires at least one confirmed cassette (or pass cassettes explicitly)",
    };
  }

  ensureStateDirs(cwd, cfg.stateDir);
  const reportRel = toPosixRel(path.join(cfg.stateDir, "artifacts", "fix.json"));
  const reportAbs = path.resolve(cwd, reportRel);
  const dryRun = params.dry_run !== false; // safe default: dry_run=true
  const startedAt = Date.now();

  let testCmdStr: string | undefined;
  if (cfg.testCmd && cfg.testCmd.length > 0) {
    if (cfg.testCmd.some((tok) => /\s/.test(tok))) {
      return {
        ok: false,
        state,
        error:
          "deeprel fix --test-cmd splits on whitespace and cannot faithfully pass campaign test_cmd tokens containing spaces; use deeprel_evaluate_fix instead",
      };
    }
    testCmdStr = cfg.testCmd.join(" ");
  }

  const res = await runDeeprelFix(cfg.deeprelBin, {
    cwd,
    timeoutSeconds: clampTimeout(params.timeout_seconds, cfg),
    signal,
    target: cfg.target,
    cassettes: [...cassettePaths],
    provider: params.provider ?? "mock",
    cliCmd: params.cli_cmd,
    testCmd: testCmdStr,
    openaiUrl: params.openai_url,
    openaiModel: params.openai_model,
    openaiKeyEnv: params.openai_key_env,
    mode: cfg.mode,
    maxIters: clampedMax,
    dryRun,
    outFile: reportAbs,
  });
  if (!res.ok) return { ok: false, error: res.error, state };

  const postFrozen = verifyAllFrozenFiles(cwd, state);
  if (!postFrozen.ok) {
    return {
      ok: false,
      state,
      error: `post-fix frozen-file integrity failure: ${postFrozen.violations.join("; ")}`,
    };
  }

  const iterations = Array.isArray(res.report.iterations) ? res.report.iterations : [];
  const consumed = Math.max(1, iterations.length);
  const fixedIds = !dryRun && res.report.applied && res.report.succeeded ? coveredFindings : [];

  const protectedPaths = collectProtectedPaths(state);
  const changedFiles = state.git?.isGitRepo
    ? listChangedTargetFiles(cwd, cfg.stateDir, protectedPaths)
    : [];
  let commitSha: string | undefined;
  let appliedUncommitted = false;
  let reason = res.report.summary;

  if (!dryRun && res.report.applied) {
    if (
      res.report.succeeded &&
      cfg.autoCommit &&
      state.git?.canCommit &&
      !hasUncommittedKeptIteration(state)
    ) {
      const commitRes = commitKeptChanges(
        cwd,
        `Apply deeprel fix (${res.report.provider})`,
        {
          "Deeprel-Campaign": cfg.name,
          "Deeprel-Fix-Provider": res.report.provider,
          "Deeprel-Cassettes": `${cassettePaths.size} verified`,
        },
        cfg.stateDir,
        protectedPaths,
      );
      commitSha = commitRes.commitSha;
      reason = `${res.report.summary}; ${commitRes.reason}`;
      if (!commitRes.committed && changedFiles.length > 0) {
        appliedUncommitted = true;
      }
    } else {
      appliedUncommitted = true;
      reason = `${res.report.summary}; applied to working tree (uncommitted — auto-revert disabled for subsequent failures)`;
    }
  }

  const nextUsed = state.iterationsUsed + consumed;
  const openAfter = Object.values(state.findings).filter(
    (f) => f.status === "confirmed" && !fixedIds.includes(f.id),
  ).length;
  const nextPhase: CampaignPhase =
    (fixedIds.length > 0 || (dryRun && state.phase === "completed")) && openAfter === 0
      ? "completed"
      : nextUsed >= cfg.maxIterations || state.stepsUsed + 1 >= cfg.maxSteps
        ? "budget_exhausted"
        : "hardening";

  const record: IterationRecord = {
    iteration: state.iterationsUsed + 1,
    description: `deeprel fix (${res.report.provider}, dry_run=${dryRun})`,
    action: "fix_cli",
    commit: commitSha,
    ...(appliedUncommitted ? { appliedUncommitted: true } : {}),
    changedFiles,
    cassettesChecked: cassettePaths.size,
    cassettesPassed: res.report.succeeded ? cassettePaths.size : 0,
    verdicts: [],
    reason,
    durationMs: Date.now() - startedAt,
    timestamp: new Date().toISOString(),
  };

  const entry: CampaignLedgerEntry = {
    type: "fix",
    timestamp: record.timestamp,
    reportPath: reportRel,
    record,
    iterationsConsumed: consumed,
    fixedFindingIds: fixedIds,
    nextPhase,
  };
  appendLedger(cwd, cfg.stateDir, entry);
  applyLedgerEntry(state, entry);

  return { ok: true, state, report: res.report, reportPath: reportRel };
}

export async function runCampaignReport(
  cwd: string,
  state: CampaignState,
  outPath?: string,
  signal?: AbortSignal,
): Promise<
  | { ok: true; state: CampaignState; summaryReport: SummaryReport; reportPath: string }
  | { ok: false; error: string; state: CampaignState }
> {
  if (!state.config) {
    return { ok: false, state, error: "no active deeprel campaign; call deeprel_campaign_init first" };
  }
  const cfg = state.config;
  ensureStateDirs(cwd, cfg.stateDir);

  let outRel = toPosixRel(path.join(cfg.stateDir, "artifacts", "report.json"));
  let outAbs = path.resolve(cwd, outRel);
  if (outPath?.trim()) {
    const safe = resolveSafeWritePath(outPath, cwd);
    if (!safe.ok) return { ok: false, state, error: safe.error };
    const protectedReason = matchProtectedTarget(safe.relPath, cwd, state);
    if (protectedReason) return { ok: false, state, error: `report out blocked: ${protectedReason}` };
    outRel = safe.relPath;
    outAbs = safe.absPath;
  }

  const existingScan =
    state.scanReportPath && existsSync(path.resolve(cwd, state.scanReportPath))
      ? path.resolve(cwd, state.scanReportPath)
      : undefined;
  const existingVerdicts = state.verdictPaths
    .map((p) => path.resolve(cwd, p))
    .filter((abs) => existsSync(abs));
  const existingFix =
    state.fixReportPath && existsSync(path.resolve(cwd, state.fixReportPath))
      ? path.resolve(cwd, state.fixReportPath)
      : undefined;

  const res = await runDeeprelReport(cfg.deeprelBin, {
    cwd,
    timeoutSeconds: cfg.stepTimeoutSeconds,
    signal,
    scan: existingScan,
    verdicts: existingVerdicts,
    fix: existingFix,
    outFile: outAbs,
  });
  if (!res.ok) return { ok: false, error: res.error, state };

  const entry: CampaignLedgerEntry = {
    type: "report",
    timestamp: new Date().toISOString(),
    reportPath: outRel,
    summary: res.report.summary,
  };
  appendLedger(cwd, cfg.stateDir, entry);
  applyLedgerEntry(state, entry);

  return { ok: true, state, summaryReport: res.report, reportPath: outRel };
}

export function stopCampaign(
  cwd: string,
  state: CampaignState,
  reason: string,
): CampaignState {
  if (!state.config) return state;
  const entry: CampaignLedgerEntry = {
    type: "stop",
    timestamp: new Date().toISOString(),
    reason: reason.trim() || "stopped by user",
  };
  appendLedger(cwd, state.config.stateDir, entry);
  applyLedgerEntry(state, entry);
  return state;
}

/**
 * Interactive-only campaign reset: archives the previous campaign.jsonl so
 * audit history is preserved without recursive deletion.
 */
export function resetCampaign(
  cwd: string,
  stateDir = DEFAULT_STATE_DIR,
): { archivedTo?: string; state: CampaignState } {
  const file = ledgerFilePath(cwd, stateDir);
  const artDir = artifactsDirPath(cwd, stateDir);
  const stamp = new Date().toISOString().replace(/[:.]/g, "-");
  let archivedTo: string | undefined;
  if (existsSync(file)) {
    const backup = path.join(path.resolve(cwd), stateDir, `campaign.${stamp}.jsonl.bak`);
    renameSync(file, backup);
    archivedTo = toPosixRel(path.relative(path.resolve(cwd), backup));
  }
  if (existsSync(artDir)) {
    const artBackup = path.join(path.resolve(cwd), stateDir, `artifacts.${stamp}.bak`);
    renameSync(artDir, artBackup);
  }
  return { archivedTo, state: createEmptyCampaignState() };
}
