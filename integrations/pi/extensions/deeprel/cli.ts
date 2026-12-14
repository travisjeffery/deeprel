/**
 * Thin argv-only subprocess wrapper around the standalone `deeprel` Go CLI
 * (and optional test commands). Never invokes a shell. Enforces bounded
 * timeouts with process-group reaping, bounded output capture, and strict
 * fail-closed JSON + exit-code validation.
 */

import { spawn } from "node:child_process";
import path from "node:path";
import {
  DEEPREL_EXIT,
  type FixReport,
  type InitTargetReport,
  type ScanReport,
  type SummaryReport,
  type Verdict,
  type VerdictStatus,
} from "./types.ts";

const MAX_STDOUT_BYTES = 2 * 1024 * 1024; // 2 MiB
const MAX_STDERR_BYTES = 256 * 1024; // 256 KiB
const VALID_VERDICT_STATUSES = new Set<VerdictStatus>([
  "confirmed",
  "refuted",
  "inconclusive",
  "error",
]);

export interface ExecArgvOptions {
  cwd: string;
  timeoutMs: number;
  signal?: AbortSignal;
  env?: NodeJS.ProcessEnv;
  maxStdoutBytes?: number;
  maxStderrBytes?: number;
}

export interface ExecArgvResult {
  command: string;
  args: string[];
  exitCode: number | null;
  signal: NodeJS.Signals | null;
  stdout: string;
  stderr: string;
  stdoutTruncated: boolean;
  stderrTruncated: boolean;
  timedOut: boolean;
  aborted: boolean;
  spawnError?: string;
  durationMs: number;
}

export function resolveDeeprelBinary(explicitBin?: string, cwd?: string): string {
  const raw = (explicitBin || process.env.DEEPREL_BIN || "deeprel").trim();
  if (!raw) return "deeprel";
  if (raw.includes("/") || raw.includes("\\")) {
    return cwd ? path.resolve(cwd, raw) : path.resolve(raw);
  }
  return raw;
}

export function formatDurationFlag(seconds: number): string {
  const clamped = Math.max(1, Math.floor(seconds));
  return `${clamped}s`;
}

export function truncateForLLM(
  text: string,
  maxLines = 120,
  maxBytes = 32_768,
): { content: string; truncated: boolean } {
  if (!text) return { content: "", truncated: false };
  const lines = text.split("\n");
  let truncated = false;
  let selected = lines;
  if (lines.length > maxLines) {
    selected = lines.slice(0, maxLines);
    truncated = true;
  }
  let content = selected.join("\n");
  if (Buffer.byteLength(content, "utf8") > maxBytes) {
    const buf = Buffer.from(content, "utf8");
    content = buf.subarray(0, maxBytes).toString("utf8");
    truncated = true;
  }
  if (truncated) {
    content += `\n... [truncated to ${maxLines} lines / ${maxBytes} bytes]`;
  }
  return { content, truncated };
}

/**
 * Executes a binary with explicit argv (no shell), bounded timeout,
 * AbortSignal forwarding, bounded stream capture, and POSIX process-group kill.
 */
export function execArgv(
  command: string,
  args: string[],
  options: ExecArgvOptions,
): Promise<ExecArgvResult> {
  const startedAt = Date.now();
  const maxStdout = options.maxStdoutBytes ?? MAX_STDOUT_BYTES;
  const maxStderr = options.maxStderrBytes ?? MAX_STDERR_BYTES;

  if (options.signal?.aborted) {
    return Promise.resolve({
      command,
      args,
      exitCode: null,
      signal: null,
      stdout: "",
      stderr: "",
      stdoutTruncated: false,
      stderrTruncated: false,
      timedOut: false,
      aborted: true,
      durationMs: 0,
    });
  }

  return new Promise<ExecArgvResult>((resolve) => {
    let settled = false;
    let timedOut = false;
    let aborted = false;
    let spawnError: string | undefined;

    const stdoutChunks: Buffer[] = [];
    let stdoutLen = 0;
    let stdoutTruncated = false;

    const stderrChunks: Buffer[] = [];
    let stderrLen = 0;
    let stderrTruncated = false;

    let child;
    try {
      child = spawn(command, args, {
        cwd: options.cwd,
        env: options.env ?? process.env,
        stdio: ["ignore", "pipe", "pipe"],
        detached: process.platform !== "win32",
      });
    } catch (e) {
      resolve({
        command,
        args,
        exitCode: null,
        signal: null,
        stdout: "",
        stderr: "",
        stdoutTruncated: false,
        stderrTruncated: false,
        timedOut: false,
        aborted: false,
        spawnError: e instanceof Error ? e.message : String(e),
        durationMs: Date.now() - startedAt,
      });
      return;
    }

    const killTree = () => {
      if (child.pid && process.platform !== "win32") {
        try {
          process.kill(-child.pid, "SIGKILL");
          return;
        } catch {
          // Fall through to direct child kill
        }
      }
      try {
        child.kill("SIGKILL");
      } catch {
        // Already exited
      }
    };

    const timer =
      options.timeoutMs > 0
        ? setTimeout(() => {
            timedOut = true;
            killTree();
          }, options.timeoutMs)
        : undefined;

    const onAbort = () => {
      aborted = true;
      killTree();
    };
    options.signal?.addEventListener("abort", onAbort, { once: true });

    const finish = (exitCode: number | null, signal: NodeJS.Signals | null) => {
      if (settled) return;
      settled = true;
      if (timer) clearTimeout(timer);
      options.signal?.removeEventListener("abort", onAbort);
      resolve({
        command,
        args,
        exitCode,
        signal,
        stdout: Buffer.concat(stdoutChunks).toString("utf8"),
        stderr: Buffer.concat(stderrChunks).toString("utf8"),
        stdoutTruncated,
        stderrTruncated,
        timedOut,
        aborted,
        spawnError,
        durationMs: Date.now() - startedAt,
      });
    };

    child.stdout?.on("data", (chunk: Buffer) => {
      if (stdoutLen >= maxStdout) {
        stdoutTruncated = true;
        return;
      }
      const remaining = maxStdout - stdoutLen;
      if (chunk.length > remaining) {
        stdoutChunks.push(chunk.subarray(0, remaining));
        stdoutLen += remaining;
        stdoutTruncated = true;
      } else {
        stdoutChunks.push(chunk);
        stdoutLen += chunk.length;
      }
    });

    child.stderr?.on("data", (chunk: Buffer) => {
      if (stderrLen >= maxStderr) {
        stderrTruncated = true;
        return;
      }
      const remaining = maxStderr - stderrLen;
      if (chunk.length > remaining) {
        stderrChunks.push(chunk.subarray(0, remaining));
        stderrLen += remaining;
        stderrTruncated = true;
      } else {
        stderrChunks.push(chunk);
        stderrLen += chunk.length;
      }
    });

    child.on("error", (err) => {
      spawnError = err.message;
      finish(null, null);
    });

    child.on("close", (code, sig) => {
      finish(code, sig);
    });
  });
}

function expectedExitForStatus(status: VerdictStatus): number {
  switch (status) {
    case "refuted":
      return DEEPREL_EXIT.PASS;
    case "confirmed":
      return DEEPREL_EXIT.CONFIRMED;
    case "inconclusive":
      return DEEPREL_EXIT.INCONCLUSIVE;
    default:
      return DEEPREL_EXIT.ERROR;
  }
}

function syntheticErrorVerdict(detail: string, durationMs: number): Verdict {
  return {
    schema: 1,
    kind: "reliability-verdict",
    status: "error",
    exit_code: DEEPREL_EXIT.ERROR,
    summary: `error: ${detail}`,
    error_detail: detail,
    duration_ms: durationMs,
  };
}

/**
 * Strictly parses a Verdict v1 JSON payload and cross-checks CLI exit code.
 * Fails closed to status="error", exit_code=2 on timeout, abort, spawn error,
 * malformed JSON, or exit-code mismatch.
 */
export function parseVerdictResult(res: ExecArgvResult): { verdict: Verdict; raw: ExecArgvResult } {
  if (res.aborted) {
    return {
      verdict: syntheticErrorVerdict("deeprel command aborted by caller", res.durationMs),
      raw: res,
    };
  }
  if (res.timedOut) {
    return {
      verdict: syntheticErrorVerdict(
        `deeprel subprocess timed out after ${res.durationMs}ms (process group reaped)`,
        res.durationMs,
      ),
      raw: res,
    };
  }
  if (res.spawnError) {
    return {
      verdict: syntheticErrorVerdict(
        `failed to execute ${res.command}: ${res.spawnError}`,
        res.durationMs,
      ),
      raw: res,
    };
  }
  if (res.stdoutTruncated) {
    return {
      verdict: syntheticErrorVerdict("deeprel JSON stdout exceeded capture limit", res.durationMs),
      raw: res,
    };
  }

  const trimmed = res.stdout.trim();
  if (!trimmed) {
    const errText = res.stderr.trim() || `empty stdout with exit code ${String(res.exitCode)}`;
    return {
      verdict: syntheticErrorVerdict(errText, res.durationMs),
      raw: res,
    };
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(trimmed);
  } catch (e) {
    return {
      verdict: syntheticErrorVerdict(
        `malformed deeprel verdict JSON (exit ${String(res.exitCode)}): ${e instanceof Error ? e.message : String(e)}`,
        res.durationMs,
      ),
      raw: res,
    };
  }

  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    return {
      verdict: syntheticErrorVerdict("deeprel verdict JSON must be an object", res.durationMs),
      raw: res,
    };
  }
  const obj = parsed as Record<string, unknown>;
  if (obj.schema !== 1 || obj.kind !== "reliability-verdict") {
    return {
      verdict: syntheticErrorVerdict(
        `unexpected deeprel verdict schema/kind (${String(obj.schema)}/${String(obj.kind)})`,
        res.durationMs,
      ),
      raw: res,
    };
  }
  if (typeof obj.status !== "string" || !VALID_VERDICT_STATUSES.has(obj.status as VerdictStatus)) {
    return {
      verdict: syntheticErrorVerdict(`unknown verdict status ${JSON.stringify(obj.status)}`, res.durationMs),
      raw: res,
    };
  }
  const status = obj.status as VerdictStatus;
  const expectedExit = expectedExitForStatus(status);
  if (obj.exit_code !== expectedExit || res.exitCode !== expectedExit) {
    return {
      verdict: syntheticErrorVerdict(
        `fail-closed exit code mismatch: status=${status} expects exit ${expectedExit}, got json.exit_code=${String(obj.exit_code)} process.exit=${String(res.exitCode)}`,
        res.durationMs,
      ),
      raw: res,
    };
  }
  return { verdict: parsed as Verdict, raw: res };
}

function parseStrictJSONObject(
  res: ExecArgvResult,
  expectedKind: string,
  allowedExitCodes: readonly number[],
): { ok: true; data: Record<string, unknown> } | { ok: false; error: string } {
  if (res.aborted) return { ok: false, error: "deeprel command aborted" };
  if (res.timedOut) {
    return { ok: false, error: `deeprel timed out after ${res.durationMs}ms (process group reaped)` };
  }
  if (res.spawnError) return { ok: false, error: `failed to spawn ${res.command}: ${res.spawnError}` };
  if (res.stdoutTruncated) return { ok: false, error: "deeprel stdout exceeded capture limit" };
  if (res.exitCode === null || !allowedExitCodes.includes(res.exitCode)) {
    const detail = (res.stderr || res.stdout).trim().slice(0, 600);
    return {
      ok: false,
      error: `deeprel exited with code ${String(res.exitCode)}${detail ? `: ${detail}` : ""}`,
    };
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(res.stdout.trim());
  } catch (e) {
    return {
      ok: false,
      error: `malformed ${expectedKind} JSON: ${e instanceof Error ? e.message : String(e)}`,
    };
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    return { ok: false, error: `${expectedKind} payload must be a JSON object` };
  }
  const obj = parsed as Record<string, unknown>;
  if (obj.schema !== 1 || obj.kind !== expectedKind) {
    return {
      ok: false,
      error: `unexpected schema/kind (${String(obj.schema)}/${String(obj.kind)}), expected 1/${expectedKind}`,
    };
  }
  return { ok: true, data: obj };
}

// ---------------------------------------------------------------------------
// Subcommand Wrappers
// ---------------------------------------------------------------------------

export interface ScanCmdOptions {
  cwd: string;
  timeoutSeconds: number;
  signal?: AbortSignal;
  target?: string;
  includes?: string[];
  provider?: string;
  scannerCmd?: string;
  openaiUrl?: string;
  openaiModel?: string;
  openaiKeyEnv?: string;
  maxSummaryBytes?: number;
  outFile?: string;
}

export async function runDeeprelScan(
  bin: string,
  opts: ScanCmdOptions,
): Promise<{ ok: true; report: ScanReport; raw: ExecArgvResult } | { ok: false; error: string; raw: ExecArgvResult }> {
  const args = ["scan", "--json", "--timeout", formatDurationFlag(opts.timeoutSeconds)];
  if (opts.target) args.push("--target", opts.target);
  for (const inc of opts.includes ?? []) {
    if (inc.trim()) args.push("--include", inc.trim());
  }
  if (opts.provider) args.push("--provider", opts.provider);
  if (opts.scannerCmd) args.push("--scanner-cmd", opts.scannerCmd);
  if (opts.openaiUrl) args.push("--openai-url", opts.openaiUrl);
  if (opts.openaiModel) args.push("--openai-model", opts.openaiModel);
  if (opts.openaiKeyEnv) args.push("--openai-key-env", opts.openaiKeyEnv);
  if (opts.maxSummaryBytes !== undefined) args.push("--max-summary-bytes", String(opts.maxSummaryBytes));
  if (opts.outFile) args.push("--out", opts.outFile);

  const raw = await execArgv(bin, args, {
    cwd: opts.cwd,
    timeoutMs: opts.timeoutSeconds * 1000,
    signal: opts.signal,
  });
  const parsed = parseStrictJSONObject(raw, "reliability-scan", [DEEPREL_EXIT.PASS]);
  if (!parsed.ok) return { ok: false, error: parsed.error, raw };
  return { ok: true, report: parsed.data as unknown as ScanReport, raw };
}

export interface InitTargetCmdOptions {
  cwd: string;
  timeoutSeconds: number;
  signal?: AbortSignal;
  repo?: string;
  kind?: string;
  name?: string;
  outDir?: string;
  cmd?: string;
  buildCmd?: string;
  pkg?: string;
  healthUrl?: string;
  httpPath?: string;
  httpMethod?: string;
  idempotencyHeader?: string;
  stateFiles?: string[];
  uniqueKeyField?: string;
  balanceField?: string;
  socketPath?: string;
  lockPath?: string;
  testPattern?: string;
  modeFlag?: string;
  force?: boolean;
}

export async function runDeeprelInitTarget(
  bin: string,
  opts: InitTargetCmdOptions,
): Promise<
  | { ok: true; report: InitTargetReport; raw: ExecArgvResult }
  | { ok: false; error: string; raw: ExecArgvResult }
> {
  const args = ["init-target", "--json"];
  if (opts.repo) args.push("--repo", opts.repo);
  if (opts.kind) args.push("--kind", opts.kind);
  if (opts.name) args.push("--name", opts.name);
  if (opts.outDir) args.push("--out", opts.outDir);
  if (opts.cmd) args.push("--cmd", opts.cmd);
  if (opts.buildCmd) args.push("--build-cmd", opts.buildCmd);
  if (opts.pkg) args.push("--pkg", opts.pkg);
  if (opts.healthUrl) args.push("--health-url", opts.healthUrl);
  if (opts.httpPath) args.push("--http-path", opts.httpPath);
  if (opts.httpMethod) args.push("--http-method", opts.httpMethod);
  if (opts.idempotencyHeader) args.push("--idempotency-header", opts.idempotencyHeader);
  for (const sf of opts.stateFiles ?? []) {
    if (sf.trim()) args.push("--state-files", sf.trim());
  }
  if (opts.uniqueKeyField) args.push("--unique-key-field", opts.uniqueKeyField);
  if (opts.balanceField) args.push("--balance-field", opts.balanceField);
  if (opts.socketPath) args.push("--socket-path", opts.socketPath);
  if (opts.lockPath) args.push("--lock-path", opts.lockPath);
  if (opts.testPattern) args.push("--test-pattern", opts.testPattern);
  if (opts.modeFlag) args.push("--mode-flag", opts.modeFlag);
  if (opts.force) args.push("--force");

  const raw = await execArgv(bin, args, {
    cwd: opts.cwd,
    timeoutMs: opts.timeoutSeconds * 1000,
    signal: opts.signal,
  });
  const parsed = parseStrictJSONObject(raw, "deeprel-init-target", [DEEPREL_EXIT.PASS]);
  if (!parsed.ok) return { ok: false, error: parsed.error, raw };
  return { ok: true, report: parsed.data as unknown as InitTargetReport, raw };
}

export interface VerifyCmdOptions {
  cwd: string;
  timeoutSeconds: number;
  signal?: AbortSignal;
  cassette?: string;
  scan?: string;
  candidate?: string;
  target?: string;
  mode?: string;
  outFile?: string;
}

export async function runDeeprelVerify(
  bin: string,
  opts: VerifyCmdOptions,
): Promise<{ verdict: Verdict; raw: ExecArgvResult }> {
  const args = ["verify", "--json", "--timeout", formatDurationFlag(opts.timeoutSeconds)];
  if (opts.cassette) args.push("--cassette", opts.cassette);
  if (opts.scan) args.push("--scan", opts.scan);
  if (opts.candidate) args.push("--candidate", opts.candidate);
  if (opts.target) args.push("--target", opts.target);
  if (opts.mode) args.push("--mode", opts.mode);
  if (opts.outFile) args.push("--out", opts.outFile);

  const raw = await execArgv(bin, args, {
    cwd: opts.cwd,
    // Give outer process slight grace over deeprel's internal per-step timeout
    timeoutMs: Math.max(opts.timeoutSeconds * 1000 + 15_000, opts.timeoutSeconds * 1000),
    signal: opts.signal,
  });
  return parseVerdictResult(raw);
}

export interface ShrinkCmdOptions {
  cwd: string;
  timeoutSeconds: number;
  signal?: AbortSignal;
  cassette: string;
  target?: string;
  mode?: string;
  maxIters?: number;
  outFile: string;
  exportSchema1?: string;
}

export async function runDeeprelShrink(
  bin: string,
  opts: ShrinkCmdOptions,
): Promise<{ verdict: Verdict; raw: ExecArgvResult }> {
  // Per-step timeout for individual shrink evaluations is bounded below total timeout.
  const perStepSec = Math.max(5, Math.min(30, Math.floor(opts.timeoutSeconds / 2) || opts.timeoutSeconds));
  const args = [
    "shrink",
    "--json",
    "--cassette",
    opts.cassette,
    "--out",
    opts.outFile,
    "--timeout",
    formatDurationFlag(perStepSec),
  ];
  if (opts.target) args.push("--target", opts.target);
  if (opts.mode) args.push("--mode", opts.mode);
  if (opts.maxIters !== undefined) args.push("--max-iters", String(opts.maxIters));
  if (opts.exportSchema1) args.push("--export-schema1", opts.exportSchema1);

  const raw = await execArgv(bin, args, {
    cwd: opts.cwd,
    timeoutMs: opts.timeoutSeconds * 1000,
    signal: opts.signal,
  });
  return parseVerdictResult(raw);
}

export interface ReplayCmdOptions {
  cwd: string;
  timeoutSeconds: number;
  signal?: AbortSignal;
  cassette: string;
  target?: string;
  mode?: string;
  emitTest?: string;
  testPkg?: string;
  testName?: string;
  exportSchema1?: string;
  outFile?: string;
}

export async function runDeeprelReplay(
  bin: string,
  opts: ReplayCmdOptions,
): Promise<{ verdict: Verdict; raw: ExecArgvResult }> {
  const args = [
    "replay",
    "--json",
    "--cassette",
    opts.cassette,
    "--timeout",
    formatDurationFlag(opts.timeoutSeconds),
  ];
  if (opts.target) args.push("--target", opts.target);
  if (opts.mode) args.push("--mode", opts.mode);
  if (opts.emitTest) args.push("--emit-test", opts.emitTest);
  if (opts.testPkg) args.push("--test-pkg", opts.testPkg);
  if (opts.testName) args.push("--test-name", opts.testName);
  if (opts.exportSchema1) args.push("--export-schema1", opts.exportSchema1);
  if (opts.outFile) args.push("--out", opts.outFile);

  const raw = await execArgv(bin, args, {
    cwd: opts.cwd,
    timeoutMs: Math.max(opts.timeoutSeconds * 1000 + 15_000, opts.timeoutSeconds * 1000),
    signal: opts.signal,
  });
  return parseVerdictResult(raw);
}

export interface FixCmdOptions {
  cwd: string;
  timeoutSeconds: number;
  signal?: AbortSignal;
  target: string;
  cassettes: string[];
  provider?: string;
  cliCmd?: string;
  testCmd?: string;
  openaiUrl?: string;
  openaiModel?: string;
  openaiKeyEnv?: string;
  mode?: string;
  maxIters: number;
  dryRun: boolean;
  outFile?: string;
}

export async function runDeeprelFix(
  bin: string,
  opts: FixCmdOptions,
): Promise<
  | { ok: true; report: FixReport; raw: ExecArgvResult }
  | { ok: false; error: string; raw: ExecArgvResult }
> {
  const perStepSec = Math.max(5, Math.min(60, opts.timeoutSeconds));
  const args = [
    "fix",
    "--json",
    "--target",
    opts.target,
    "--max-iters",
    String(opts.maxIters),
    "--timeout",
    formatDurationFlag(perStepSec),
  ];
  for (const c of opts.cassettes) {
    args.push("--cassette", c);
  }
  if (opts.provider) args.push("--provider", opts.provider);
  if (opts.cliCmd) args.push("--cli-cmd", opts.cliCmd);
  if (opts.testCmd) args.push("--test-cmd", opts.testCmd);
  if (opts.openaiUrl) args.push("--openai-url", opts.openaiUrl);
  if (opts.openaiModel) args.push("--openai-model", opts.openaiModel);
  if (opts.openaiKeyEnv) args.push("--openai-key-env", opts.openaiKeyEnv);
  if (opts.mode) args.push("--mode", opts.mode);
  if (opts.dryRun) args.push("--dry-run");
  if (opts.outFile) args.push("--out", opts.outFile);

  const raw = await execArgv(bin, args, {
    cwd: opts.cwd,
    timeoutMs: opts.timeoutSeconds * 1000,
    signal: opts.signal,
  });
  const parsed = parseStrictJSONObject(raw, "reliability-fix-report", [
    DEEPREL_EXIT.PASS,
    DEEPREL_EXIT.CONFIRMED,
  ]);
  if (!parsed.ok) return { ok: false, error: parsed.error, raw };
  const data = parsed.data;
  if (typeof data.exit_code !== "number" || data.exit_code !== raw.exitCode) {
    return {
      ok: false,
      error: `fail-closed exit code mismatch in fix report: json.exit_code=${String(data.exit_code)} process.exit=${String(raw.exitCode)}`,
      raw,
    };
  }
  const report: FixReport = {
    ...(data as unknown as FixReport),
    iterations: Array.isArray(data.iterations) ? (data.iterations as FixReport["iterations"]) : [],
  };
  return { ok: true, report, raw };
}

export interface ReportCmdOptions {
  cwd: string;
  timeoutSeconds: number;
  signal?: AbortSignal;
  scan?: string;
  verdicts?: string[];
  fix?: string;
  outFile?: string;
}

export async function runDeeprelReport(
  bin: string,
  opts: ReportCmdOptions,
): Promise<
  | { ok: true; report: SummaryReport; raw: ExecArgvResult }
  | { ok: false; error: string; raw: ExecArgvResult }
> {
  const args = ["report", "--json"];
  if (opts.scan) args.push("--scan", opts.scan);
  for (const v of opts.verdicts ?? []) {
    args.push("--verdict", v);
  }
  if (opts.fix) args.push("--fix", opts.fix);
  if (opts.outFile) args.push("--out", opts.outFile);

  const raw = await execArgv(bin, args, {
    cwd: opts.cwd,
    timeoutMs: opts.timeoutSeconds * 1000,
    signal: opts.signal,
  });
  const parsed = parseStrictJSONObject(raw, "reliability-report", [
    DEEPREL_EXIT.PASS,
    DEEPREL_EXIT.CONFIRMED,
    DEEPREL_EXIT.ERROR,
    DEEPREL_EXIT.INCONCLUSIVE,
  ]);
  if (!parsed.ok) return { ok: false, error: parsed.error, raw };
  if (typeof parsed.data.exit_code !== "number" || parsed.data.exit_code !== raw.exitCode) {
    return {
      ok: false,
      error: `fail-closed exit code mismatch in summary report: json.exit_code=${String(parsed.data.exit_code)} process.exit=${String(raw.exitCode)}`,
      raw,
    };
  }
  return { ok: true, report: parsed.data as unknown as SummaryReport, raw };
}

export async function runTestCommand(
  testCmd: string[],
  cwd: string,
  timeoutSeconds: number,
  signal?: AbortSignal,
): Promise<{ passed: boolean; exitCode: number | null; detail: string; raw: ExecArgvResult }> {
  if (testCmd.length === 0 || !testCmd[0].trim()) {
    return {
      passed: false,
      exitCode: null,
      detail: "configured test_cmd is empty",
      raw: {
        command: "",
        args: [],
        exitCode: null,
        signal: null,
        stdout: "",
        stderr: "",
        stdoutTruncated: false,
        stderrTruncated: false,
        timedOut: false,
        aborted: false,
        durationMs: 0,
      },
    };
  }
  const raw = await execArgv(testCmd[0], testCmd.slice(1), {
    cwd,
    timeoutMs: timeoutSeconds * 1000,
    signal,
  });
  const combined = `${raw.stdout}\n${raw.stderr}`.trim();
  const tail = combined.split("\n").slice(-30).join("\n");
  if (raw.aborted) {
    return { passed: false, exitCode: null, detail: "test command aborted", raw };
  }
  if (raw.timedOut) {
    return {
      passed: false,
      exitCode: null,
      detail: `test command timed out after ${raw.durationMs}ms`,
      raw,
    };
  }
  if (raw.spawnError) {
    return {
      passed: false,
      exitCode: null,
      detail: `failed to spawn test command ${testCmd[0]}: ${raw.spawnError}`,
      raw,
    };
  }
  const passed = raw.exitCode === 0;
  return {
    passed,
    exitCode: raw.exitCode,
    detail: passed
      ? `passed in ${raw.durationMs}ms`
      : `exit ${String(raw.exitCode)} in ${raw.durationMs}ms${tail ? `\n${tail}` : ""}`,
    raw,
  };
}
