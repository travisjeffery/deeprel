import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import { execArgv, parseVerdictResult, runDeeprelFix } from "../extensions/deeprel/cli.ts";
import { createEmptyCampaignState } from "../extensions/deeprel/campaign.ts";
import {
  checkBudget,
  guardToolCall,
  isSafeRelPath,
  matchesGlobPattern,
  pinFrozenFile,
  pinFrozenPatterns,
  resolveSafeWritePath,
  resolveWorkspacePath,
  verifyAllFrozenFiles,
} from "../extensions/deeprel/guardrails.ts";
import { DEEPREL_EXIT, type CampaignState } from "../extensions/deeprel/types.ts";

function makeTempDir(prefix: string): string {
  return mkdtempSync(path.join(os.tmpdir(), prefix));
}

function makeActiveState(overrides: Partial<CampaignState> = {}): CampaignState {
  const base = createEmptyCampaignState();
  base.phase = "hardening";
  base.config = {
    name: "test-campaign",
    target: ".deeprel/deeprel-target.json",
    maxIterations: 5,
    maxSteps: 30,
    stepTimeoutSeconds: 30,
    deeprelBin: "deeprel",
    allowDirty: false,
    autoCommit: true,
    frozenPaths: ["oracle/**", "cassettes/*.json"],
    stateDir: ".deeprel-pi",
    createdAt: "2026-01-01T00:00:00.000Z",
  };
  return { ...base, ...overrides };
}

describe("guardrails: path safety and globs", () => {
  it("validates relative paths strictly", () => {
    assert.equal(isSafeRelPath("src/worker.go"), true);
    assert.equal(isSafeRelPath("./src/worker.go"), true);
    assert.equal(isSafeRelPath(""), false);
    assert.equal(isSafeRelPath(".."), false);
    assert.equal(isSafeRelPath("../secret.txt"), false);
    assert.equal(isSafeRelPath("a/../b"), false);
    assert.equal(isSafeRelPath("/etc/passwd"), false);
    assert.equal(isSafeRelPath("foo\0bar"), false);
  });

  it("confines safe write paths inside workspace and blocks symlink escapes", () => {
    const ws = makeTempDir("deeprel-pi-ws-");
    const outside = makeTempDir("deeprel-pi-out-");
    try {
      mkdirSync(path.join(ws, "sub"), { recursive: true });
      const ok = resolveSafeWritePath("@sub/regression_test.go", ws);
      assert.equal(ok.ok, true);
      if (ok.ok) {
        assert.equal(ok.relPath, "sub/regression_test.go");
      }

      assert.equal(resolveSafeWritePath("../escape.go", ws).ok, false);
      assert.equal(resolveSafeWritePath(path.join(outside, "evil.go"), ws).ok, false);

      // Symlinked directory pointing outside workspace must fail closed
      symlinkSync(outside, path.join(ws, "linkout"));
      const symDir = resolveSafeWritePath("linkout/evil.go", ws);
      assert.equal(symDir.ok, false);

      // resolveWorkspacePath must return relInsideWorkspace === null when symlink escapes workspace
      const resolvedLink = resolveWorkspacePath("linkout", ws);
      assert.equal(resolvedLink.relInsideWorkspace, null);
      const resolvedLinkChild = resolveWorkspacePath("linkout/sub", ws);
      assert.equal(resolvedLinkChild.relInsideWorkspace, null);

      // Existing symlink file inside workspace must fail closed
      writeFileSync(path.join(ws, "real.txt"), "ok\n");
      symlinkSync(path.join(ws, "real.txt"), path.join(ws, "symfile.txt"));
      assert.equal(resolveSafeWritePath("symfile.txt", ws).ok, false);
    } finally {
      rmSync(ws, { recursive: true, force: true });
      rmSync(outside, { recursive: true, force: true });
    }
  });

  it("matches glob patterns accurately", () => {
    assert.equal(matchesGlobPattern("oracle/rules.json", "oracle/**"), true);
    assert.equal(matchesGlobPattern("oracle/nested/a.json", "oracle/**"), true);
    assert.equal(matchesGlobPattern("cassettes/retry.json", "cassettes/*.json"), true);
    assert.equal(matchesGlobPattern("cassettes/sub/retry.json", "cassettes/*.json"), false);
    assert.equal(matchesGlobPattern("fixtures/outbox/main.go", "fixtures/"), true);
    assert.equal(matchesGlobPattern("fixtures-other/main.go", "fixtures/"), false);
  });
});

describe("guardrails: SHA-256 frozen file pinning and tamper detection", () => {
  it("pins regular files and detects modification, deletion, and symlink replacement", () => {
    const ws = makeTempDir("deeprel-pi-pin-");
    try {
      mkdirSync(path.join(ws, ".deeprel", "cassettes"), { recursive: true });
      const casPath = path.join(ws, ".deeprel", "cassettes", "retry.json");
      const origContent = JSON.stringify({ schema: 1, steps: [{ op: "apply" }] }) + "\n";
      writeFileSync(casPath, origContent);

      const pinned = pinFrozenFile(ws, casPath, "cassette");
      assert.equal(pinned.ok, true);
      if (!pinned.ok) return;

      const state = makeActiveState({
        frozenFiles: { [pinned.record.key]: pinned.record },
      });

      // Clean state passes
      const cleanCheck = verifyAllFrozenFiles(ws, state);
      assert.equal(cleanCheck.ok, true);
      assert.equal(cleanCheck.checked, 1);

      // 1-byte mutation fails closed
      writeFileSync(casPath, origContent + " ");
      const mutated = verifyAllFrozenFiles(ws, state);
      assert.equal(mutated.ok, false);
      if (!mutated.ok) {
        assert.match(mutated.violations[0], /SHA-256 mismatch/);
      }

      // Replacing with a symlink pointing to identical bytes still fails closed
      const copyPath = path.join(ws, "copy.json");
      writeFileSync(copyPath, origContent);
      rmSync(casPath);
      symlinkSync(copyPath, casPath);
      const symSwap = verifyAllFrozenFiles(ws, state);
      assert.equal(symSwap.ok, false);
      if (!symSwap.ok) {
        assert.match(symSwap.violations[0], /symlink/i);
      }

      // Missing file fails closed
      rmSync(casPath);
      const missing = verifyAllFrozenFiles(ws, state);
      assert.equal(missing.ok, false);
      if (!missing.ok) {
        assert.match(missing.violations[0], /missing/);
      }

      // Rejects pinning a symlink directly
      symlinkSync(copyPath, casPath);
      const pinSym = pinFrozenFile(ws, casPath, "cassette");
      assert.equal(pinSym.ok, false);
    } finally {
      rmSync(ws, { recursive: true, force: true });
    }
  });

  it("pins matching files from frozen_paths patterns", () => {
    const ws = makeTempDir("deeprel-pi-pat-");
    try {
      mkdirSync(path.join(ws, "oracle"), { recursive: true });
      writeFileSync(path.join(ws, "oracle", "spec.json"), '{"invariant":"strict"}\n');
      writeFileSync(path.join(ws, "app.go"), "package main\n");

      const { records } = pinFrozenPatterns(ws, ["oracle/**"]);
      assert.equal(records.length, 1);
      assert.equal(records[0].key, "oracle/spec.json");
    } finally {
      rmSync(ws, { recursive: true, force: true });
    }
  });
});

describe("guardrails: tool_call interception and budget enforcement", () => {
  it("blocks edit/write/bash tampering on frozen files and ledger, allows normal source edits", () => {
    const ws = makeTempDir("deeprel-pi-guard-");
    try {
      mkdirSync(path.join(ws, ".deeprel", "cassettes"), { recursive: true });
      const casAbs = path.join(ws, ".deeprel", "cassettes", "retry.json");
      writeFileSync(casAbs, '{"schema":1,"steps":[]}\n');
      const pinned = pinFrozenFile(ws, casAbs, "cassette");
      assert.equal(pinned.ok, true);
      if (!pinned.ok) return;

      const state = makeActiveState({
        frozenFiles: { [pinned.record.key]: pinned.record },
      });

      // Edit/write on pinned cassette blocked (relative, @-prefixed, absolute)
      assert.equal(guardToolCall("edit", { path: ".deeprel/cassettes/retry.json" }, ws, state)?.block, true);
      assert.equal(guardToolCall("write", { path: "@./.deeprel/cassettes/retry.json" }, ws, state)?.block, true);
      assert.equal(guardToolCall("edit", { file_path: casAbs }, ws, state)?.block, true);

      // Edit/write on campaign state dir blocked
      assert.equal(guardToolCall("write", { path: ".deeprel-pi/campaign.jsonl" }, ws, state)?.block, true);
      assert.equal(guardToolCall("edit", { path: ".deeprel-pi/artifacts/shrunk-a.json" }, ws, state)?.block, true);

      // Edit/write on frozen_paths glob blocked
      assert.equal(guardToolCall("edit", { path: "oracle/contract.json" }, ws, state)?.block, true);

      // Normal target source file edit allowed
      assert.equal(guardToolCall("edit", { path: "internal/worker.go" }, ws, state), undefined);
      assert.equal(guardToolCall("write", { path: "cmd/app/main.go" }, ws, state), undefined);

      // Mutating bash against frozen cassette or ledger blocked
      assert.equal(
        guardToolCall("bash", { command: "echo '{}' > .deeprel/cassettes/retry.json" }, ws, state)?.block,
        true,
      );
      assert.equal(
        guardToolCall("bash", { command: "rm -f .deeprel-pi/campaign.jsonl" }, ws, state)?.block,
        true,
      );

      // Read-only bash allowed
      assert.equal(
        guardToolCall("bash", { command: "cat .deeprel/cassettes/retry.json" }, ws, state),
        undefined,
      );
      assert.equal(
        guardToolCall("bash", { command: "go test -race ./..." }, ws, state),
        undefined,
      );

      // Inactive once campaign completed with no open confirmed findings
      const completed = makeActiveState({ phase: "completed", frozenFiles: state.frozenFiles });
      assert.equal(guardToolCall("edit", { path: ".deeprel/cassettes/retry.json" }, ws, completed), undefined);

      // Defense-in-depth: stays ACTIVE if any finding is still confirmed even if phase were completed
      const completedWithOpen = makeActiveState({
        phase: "completed",
        frozenFiles: state.frozenFiles,
        findings: {
          "bug-open": {
            id: "bug-open",
            cassettePath: ".deeprel/cassettes/retry.json",
            status: "confirmed",
            lastSummary: "confirmed",
            violations: [],
            updatedAt: "2026-01-01T00:00:00.000Z",
          },
        },
      });
      assert.equal(
        guardToolCall("edit", { path: ".deeprel/cassettes/retry.json" }, ws, completedWithOpen)?.block,
        true,
      );

      // Stopping a campaign unconditionally deactivates guardToolCall even with open confirmed findings
      const stoppedWithOpen = makeActiveState({
        phase: "stopped",
        stoppedReason: "stopped via /deeprel stop",
        frozenFiles: state.frozenFiles,
        findings: completedWithOpen.findings,
      });
      assert.equal(
        guardToolCall("edit", { path: ".deeprel/cassettes/retry.json" }, ws, stoppedWithOpen),
        undefined,
      );
      assert.equal(
        guardToolCall("bash", { command: "rm -f .deeprel-pi/campaign.jsonl" }, ws, stoppedWithOpen),
        undefined,
      );
    } finally {
      rmSync(ws, { recursive: true, force: true });
    }
  });

  it("enforces iteration and step budgets fail-closed", () => {
    const state = makeActiveState({ iterationsUsed: 5, stepsUsed: 10 });
    assert.equal(checkBudget(state, "step").ok, true);
    assert.equal(checkBudget(state, "iteration").ok, false);

    const stepExhausted = makeActiveState({ iterationsUsed: 2, stepsUsed: 30 });
    assert.equal(checkBudget(stepExhausted, "step").ok, false);

    const stopped = makeActiveState({ phase: "stopped", stoppedReason: "done" });
    assert.equal(checkBudget(stopped, "step").ok, false);
  });
});

describe("cli: strict exit-code validation and timeout reaping", () => {
  it("fails closed when CLI exit code disagrees with JSON verdict status", () => {
    const spoofed = parseVerdictResult({
      command: "deeprel",
      args: ["verify", "--json"],
      exitCode: DEEPREL_EXIT.CONFIRMED, // 1, but JSON claims refuted (0)!
      signal: null,
      stdout: JSON.stringify({
        schema: 1,
        kind: "reliability-verdict",
        status: "refuted",
        exit_code: 0,
        summary: "spoofed pass",
        duration_ms: 10,
      }),
      stderr: "",
      stdoutTruncated: false,
      stderrTruncated: false,
      timedOut: false,
      aborted: false,
      durationMs: 10,
    });
    assert.equal(spoofed.verdict.status, "error");
    assert.equal(spoofed.verdict.exit_code, DEEPREL_EXIT.ERROR);
    assert.match(spoofed.verdict.error_detail ?? "", /mismatch/i);

    const validConfirmed = parseVerdictResult({
      command: "deeprel",
      args: ["verify", "--json"],
      exitCode: DEEPREL_EXIT.CONFIRMED,
      signal: null,
      stdout: JSON.stringify({
        schema: 1,
        kind: "reliability-verdict",
        status: "confirmed",
        exit_code: 1,
        summary: "duplicate delivery detected",
        duration_ms: 12,
      }),
      stderr: "",
      stdoutTruncated: false,
      stderrTruncated: false,
      timedOut: false,
      aborted: false,
      durationMs: 12,
    });
    assert.equal(validConfirmed.verdict.status, "confirmed");
    assert.equal(validConfirmed.verdict.exit_code, DEEPREL_EXIT.CONFIRMED);
  });

  it("enforces bounded subprocess timeouts and reaps hung processes", async () => {
    const res = await execArgv(process.execPath, ["-e", "setTimeout(() => {}, 30000)"], {
      cwd: os.tmpdir(),
      timeoutMs: 150,
    });
    assert.equal(res.timedOut, true);
    assert.ok(res.durationMs < 5000);

    const parsed = parseVerdictResult(res);
    assert.equal(parsed.verdict.status, "error");
    assert.equal(parsed.verdict.exit_code, DEEPREL_EXIT.ERROR);
    assert.match(parsed.verdict.error_detail ?? "", /timed out/i);
  });

  it("runDeeprelFix normalizes null iterations and rejects exit_code mismatches", async () => {
    const dir = makeTempDir("deeprel-pi-fixcli-");
    try {
      const okScript = path.join(dir, "fix-null.mjs");
      writeFileSync(
        okScript,
        `#!/usr/bin/env node
process.stdout.write(JSON.stringify({
  schema: 1,
  kind: "reliability-fix-report",
  target: ".",
  provider: "mock",
  dry_run: true,
  applied: false,
  succeeded: true,
  exit_code: 0,
  max_iters: 3,
  iterations: null,
  summary: "baseline already passes"
}) + "\\n");
process.exit(0);
`,
      );
      const { chmodSync } = await import("node:fs");
      chmodSync(okScript, 0o755);

      const res = await runDeeprelFix(okScript, {
        cwd: dir,
        timeoutSeconds: 10,
        target: ".",
        cassettes: ["c.json"],
        maxIters: 3,
        dryRun: true,
      });
      assert.equal(res.ok, true);
      if (res.ok) {
        assert.deepEqual(res.report.iterations, []);
      }

      const mismatchScript = path.join(dir, "fix-mismatch.mjs");
      writeFileSync(
        mismatchScript,
        `#!/usr/bin/env node
process.stdout.write(JSON.stringify({
  schema: 1,
  kind: "reliability-fix-report",
  target: ".",
  provider: "mock",
  dry_run: true,
  applied: false,
  succeeded: true,
  exit_code: 0,
  max_iters: 3,
  iterations: [],
  summary: "spoofed exit"
}) + "\\n");
process.exit(1);
`,
      );
      chmodSync(mismatchScript, 0o755);

      const badRes = await runDeeprelFix(mismatchScript, {
        cwd: dir,
        timeoutSeconds: 10,
        target: ".",
        cassettes: ["c.json"],
        maxIters: 3,
        dryRun: true,
      });
      assert.equal(badRes.ok, false);
      if (!badRes.ok) {
        assert.match(badRes.error, /exit code mismatch/i);
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
