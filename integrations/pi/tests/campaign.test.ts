import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import {
  chmodSync,
  cpSync,
  existsSync,
  mkdtempSync,
  mkdirSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import {
  evaluateFixIteration,
  initCampaign,
  loadCampaignState,
  resetCampaign,
  runCampaignFixCli,
  runCampaignInitTarget,
  runCampaignReplay,
  runCampaignReport,
  runCampaignScan,
  runCampaignShrink,
  runCampaignVerify,
  stopCampaign,
} from "../extensions/deeprel/campaign.ts";
import { runGit } from "../extensions/deeprel/git.ts";
import { guardToolCall, sha256File, verifyAllFrozenFiles } from "../extensions/deeprel/guardrails.ts";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "../../..");

function initTempGitRepo(prefix: string): string {
  const dir = mkdtempSync(path.join(os.tmpdir(), prefix));
  assert.equal(runGit(dir, ["init"]).ok, true);
  assert.equal(runGit(dir, ["config", "user.name", "Test Author"]).ok, true);
  assert.equal(runGit(dir, ["config", "user.email", "test@example.com"]).ok, true);
  assert.equal(runGit(dir, ["config", "commit.gpgsign", "false"]).ok, true);
  return dir;
}

function commitAll(dir: string, message: string): void {
  assert.equal(runGit(dir, ["add", "-A"]).ok, true);
  const res = runGit(dir, ["commit", "-m", message]);
  assert.equal(res.ok, true, `git commit failed: ${res.stderr}`);
}

/**
 * Writes an executable fake `deeprel` Node script that inspects a marker file
 * (`state.txt`) inside the target workspace:
 * - bug_a fails until `state.txt` contains `FIXED_A`
 * - bug_b fails until `state.txt` contains `FIXED_B`
 * Supports scan, verify, shrink, replay (--emit-test), and report.
 */
function createFakeDeeprelBinary(binDir: string): string {
  const scriptPath = path.join(binDir, "fake-deeprel.mjs");
  const script = `#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";

const args = process.argv.slice(2);
const sub = args[0];

function getFlag(name) {
  const idx = args.indexOf(name);
  return idx >= 0 && idx + 1 < args.length ? args[idx + 1] : undefined;
}
function getFlags(name) {
  const out = [];
  for (let i = 0; i < args.length; i++) {
    if (args[i] === name && i + 1 < args.length) out.push(args[i + 1]);
  }
  return out;
}
function writeOut(p, obj) {
  if (!p) return;
  fs.mkdirSync(path.dirname(p), { recursive: true });
  fs.writeFileSync(p, JSON.stringify(obj, null, 2) + "\\n");
}
function readMarker(targetDir) {
  const p = path.join(targetDir || process.cwd(), "state.txt");
  return fs.existsSync(p) ? fs.readFileSync(p, "utf8") : "";
}

if (sub === "scan") {
  const report = {
    schema: 1,
    kind: "reliability-scan",
    target: getFlag("--target") || ".",
    provider: getFlag("--provider") || "none",
    candidates: [
      {
        id: "cand-a",
        class: "non-idempotent-retry",
        title: "Missing idempotency check A",
        summary: "Duplicate retry doubles balance",
        severity: "high",
        confidence: 0.9,
        locations: [{ file: "state.txt", line: 1 }],
        sources: ["static"],
        invariant: "idempotent_retry",
        suggested_schedule: [
          { op: "noop" },
          { op: "apply", key: "k1", value: "10" },
          { op: "fault", kind: "duplicate", count: 2 },
        ],
      },
    ],
    stats: { files_scanned: 2, go_files_parsed: 0, raw_findings: 1, clustered_count: 1 },
  };
  writeOut(getFlag("--out"), report);
  process.stdout.write(JSON.stringify(report) + "\\n");
  process.exit(0);
}

if (sub === "verify" || sub === "replay" || sub === "shrink") {
  const casPath = getFlag("--cassette");
  const scanPath = getFlag("--scan");
  const target = getFlag("--target") || process.cwd();
  const marker = readMarker(target);

  let casId = "cas-unknown";
  let invariant = "idempotent_retry";
  let origSteps = 3;
  let forceDrift = false;
  if (casPath && fs.existsSync(casPath)) {
    const cas = JSON.parse(fs.readFileSync(casPath, "utf8"));
    casId = cas.id || path.basename(casPath, ".json");
    invariant = cas.oracle?.invariant || invariant;
    origSteps = Array.isArray(cas.steps) ? cas.steps.length : 3;
    forceDrift = cas.metadata?.force_shrink_drift === "true";
  } else if (scanPath) {
    casId = "cas-cand-a";
  }

  const needsB = casId.includes("bug-b") || invariant === "atomic_write";
  const isFixed = needsB ? marker.includes("FIXED_B") : marker.includes("FIXED_A");

  if (sub === "shrink") {
    if (isFixed) {
      const v = {
        schema: 1,
        kind: "reliability-verdict",
        status: "refuted",
        exit_code: 0,
        cassette_id: casId,
        invariant,
        summary: "refuted: cannot shrink passing cassette",
        duration_ms: 5,
      };
      process.stdout.write(JSON.stringify(v) + "\\n");
      process.exit(0);
    }
    const shrunkCas = {
      schema: 1,
      id: casId,
      oracle: { invariant: forceDrift ? "drifted_invariant" : invariant },
      steps: [{ op: "apply", key: "k1", value: "10" }, { op: "fault", kind: "duplicate", count: 1 }],
    };
    writeOut(getFlag("--out"), shrunkCas);
    writeOut(getFlag("--export-schema1"), { schema: 1, steps: shrunkCas.steps });
    const v = {
      schema: 1,
      kind: "reliability-verdict",
      status: "confirmed",
      exit_code: 1,
      cassette_id: casId,
      invariant: forceDrift ? "drifted_invariant" : invariant,
      summary: "confirmed: shrunk to minimal reproducer",
      shrink: {
        original_steps: origSteps,
        shrunk_steps: 2,
        evaluations: 4,
        reductions: Math.max(0, origSteps - 2),
        one_minimal: true,
      },
      violations: [{ invariant, rule: "duplicate_applies", expected: "0", actual: "1", message: "duplicate apply" }],
      duration_ms: 7,
    };
    process.stdout.write(JSON.stringify(v) + "\\n");
    process.exit(1);
  }

  const emitTest = getFlag("--emit-test");
  if (sub === "replay" && emitTest) {
    fs.mkdirSync(path.dirname(emitTest), { recursive: true });
    fs.writeFileSync(emitTest, "package regression_test\\n");
  }

  const sleepMs = Number(process.env.FAKE_DEEPREL_SLEEP_MS || "0");
  if (sleepMs > 0) {
    await new Promise((r) => setTimeout(r, sleepMs));
  }

  const verdict = isFixed
    ? {
        schema: 1,
        kind: "reliability-verdict",
        status: "refuted",
        exit_code: 0,
        cassette_id: casId,
        candidate_id: scanPath ? "cand-a" : undefined,
        invariant,
        summary: "refuted: invariant holds",
        duration_ms: 5,
      }
    : {
        schema: 1,
        kind: "reliability-verdict",
        status: "confirmed",
        exit_code: 1,
        cassette_id: casId,
        candidate_id: scanPath ? "cand-a" : undefined,
        invariant,
        summary: "confirmed: invariant violated",
        violations: [{ invariant, rule: "duplicate_applies", expected: "0", actual: "1", message: "duplicate apply" }],
        duration_ms: 6,
      };
  writeOut(getFlag("--out"), verdict);
  process.stdout.write(JSON.stringify(verdict) + "\\n");
  process.exit(verdict.exit_code);
}

if (sub === "fix") {
  const target = getFlag("--target") || process.cwd();
  const dryRun = args.includes("--dry-run");
  const markerPath = path.join(target, "state.txt");
  const marker = readMarker(target);
  const alreadyPasses = marker.includes("FIXED_A");
  if (alreadyPasses) {
    const rep = {
      schema: 1,
      kind: "reliability-fix-report",
      target,
      provider: getFlag("--provider") || "mock",
      dry_run: dryRun,
      applied: false,
      succeeded: true,
      exit_code: 0,
      max_iters: Number(getFlag("--max-iters") || "3"),
      iterations: null,
      summary: "baseline already passes all cassettes",
    };
    writeOut(getFlag("--out"), rep);
    process.stdout.write(JSON.stringify(rep) + "\\n");
    process.exit(0);
  }
  if (!dryRun) {
    fs.writeFileSync(markerPath, "FIXED_A\\n");
  }
  const rep = {
    schema: 1,
    kind: "reliability-fix-report",
    target,
    provider: getFlag("--provider") || "mock",
    dry_run: dryRun,
    applied: !dryRun,
    succeeded: true,
    exit_code: 0,
    max_iters: Number(getFlag("--max-iters") || "3"),
    iterations: [{ iteration: 1, patch_summary: "apply fix A", action: dryRun ? "kept_dry_run" : "kept", tests_passed: true, reason: "all cassettes refuted" }],
    summary: "applied fix A",
  };
  writeOut(getFlag("--out"), rep);
  process.stdout.write(JSON.stringify(rep) + "\\n");
  process.exit(0);
}

if (sub === "init-target") {
  const outDir = getFlag("--out") || path.join(process.cwd(), ".deeprel");
  fs.mkdirSync(path.join(outDir, "cassettes"), { recursive: true });
  const manifestPath = path.join(outDir, "deeprel-target.json");
  const casPath = path.join(outDir, "cassettes", "duplicate-retry.json");
  fs.writeFileSync(manifestPath, JSON.stringify({ schema: 1, kind: "deeprel-target", name: "fake" }) + "\\n");
  fs.writeFileSync(casPath, JSON.stringify({ schema: 1, id: "dup", steps: [{ op: "apply" }] }) + "\\n");
  const rep = {
    schema: 1,
    kind: "deeprel-init-target",
    name: "fake",
    adapter: getFlag("--kind") || "cli",
    repo: getFlag("--repo") || ".",
    out_dir: outDir,
    manifest_path: manifestPath,
    cassettes: [casPath],
  };
  process.stdout.write(JSON.stringify(rep) + "\\n");
  process.exit(0);
}

if (sub === "report") {
  const verdictFiles = getFlags("--verdict");
  let confirmed = 0;
  let refuted = 0;
  for (const vf of verdictFiles) {
    const v = JSON.parse(fs.readFileSync(vf, "utf8"));
    if (v.status === "confirmed") confirmed++;
    if (v.status === "refuted") refuted++;
  }
  const agg = {
    schema: 1,
    kind: "reliability-report",
    confirmed_count: confirmed,
    refuted_count: refuted,
    inconclusive_count: 0,
    error_count: 0,
    exit_code: confirmed > 0 ? 1 : 0,
    summary: \`confirmed=\${confirmed} refuted=\${refuted}\`,
  };
  writeOut(getFlag("--out"), agg);
  process.stdout.write(JSON.stringify(agg) + "\\n");
  process.exit(agg.exit_code);
}

process.stderr.write("unknown subcommand: " + sub + "\\n");
process.exit(2);
`;
  writeFileSync(scriptPath, script, "utf8");
  chmodSync(scriptPath, 0o755);
  return scriptPath;
}

describe("campaign state machine (fake deeprel CLI + real git)", () => {
  it("rejects dirty git worktrees by default and prevents tool-side budget reset", () => {
    const repo = initTempGitRepo("deeprel-pi-dirty-");
    try {
      writeFileSync(path.join(repo, "state.txt"), "BUGGY\n");
      commitAll(repo, "initial");

      // Dirty worktree fails closed
      writeFileSync(path.join(repo, "state.txt"), "DIRTY\n");
      const dirtyRes = initCampaign(repo, { name: "dirty-test", max_iterations: 3 });
      assert.equal(dirtyRes.ok, false);
      if (!dirtyRes.ok) assert.match(dirtyRes.error, /dirty/i);

      // allow_dirty succeeds but disables auto-commit and auto-revert
      const allowRes = initCampaign(repo, {
        name: "readonly-audit",
        max_iterations: 3,
        allow_dirty: true,
        auto_commit: false,
      });
      assert.equal(allowRes.ok, true);
      if (allowRes.ok) {
        assert.equal(allowRes.state.git?.canRevert, false);
        assert.equal(allowRes.state.git?.canCommit, false);
      }

      // Calling initCampaign again must be rejected (cannot reset budget)
      const secondInit = initCampaign(repo, { name: "reset-attempt", max_iterations: 50, allow_dirty: true, auto_commit: false });
      assert.equal(secondInit.ok, false);
      if (!secondInit.ok) assert.match(secondInit.error, /already exists/i);

      // Interactive reset archives ledger and returns to idle
      const reset = resetCampaign(repo);
      assert.ok(reset.archivedTo);
      assert.equal(reset.state.phase, "idle");
    } finally {
      rmSync(repo, { recursive: true, force: true });
    }
  });

  it("runs scan -> verify -> shrink -> revert-on-fail -> block-tamper -> keep-on-proof -> report", async () => {
    const repo = initTempGitRepo("deeprel-pi-loop-");
    const binDir = mkdtempSync(path.join(os.tmpdir(), "deeprel-pi-bin-"));
    try {
      const fakeBin = createFakeDeeprelBinary(binDir);
      writeFileSync(path.join(repo, "state.txt"), "BUGGY\n");
      writeFileSync(path.join(repo, "check-ok.mjs"), 'process.exit(process.env.FAIL_TEST ? 1 : 0);\n');
      commitAll(repo, "initial buggy target");

      // 1. Initialize bounded campaign on clean git repo
      const initRes = initCampaign(repo, {
        name: "Harden retry store",
        target: ".",
        max_iterations: 5,
        step_timeout_seconds: 30,
        deeprel_bin: fakeBin,
        test_cmd: [process.execPath, "-e", "const fs=require('node:fs'); if (fs.readFileSync('state.txt','utf8').includes('BROKEN_TEST')) process.exit(1);"],
      });
      assert.equal(initRes.ok, true, initRes.ok ? "" : initRes.error);
      let state = initRes.state;

      // 2. Scan
      const scanRes = await runCampaignScan(repo, state, { provider: "none" });
      assert.equal(scanRes.ok, true);
      if (!scanRes.ok) return;
      assert.equal(scanRes.report.candidates.length, 1);
      assert.equal(state.phase, "scanned");

      // 3. Verify from scan candidate (materializes & freezes candidate cassette)
      const verRes = await runCampaignVerify(repo, state, { candidate: "cand-a" });
      assert.equal(verRes.ok, true);
      if (!verRes.ok) return;
      assert.equal(verRes.verdict.status, "confirmed");
      assert.equal(verRes.finding.status, "confirmed");
      assert.ok(verRes.finding.cassettePath);
      assert.ok(state.frozenFiles[verRes.finding.cassettePath]);
      assert.equal(state.phase, "verified");

      // 4. Shrink confirmed finding (creates frozen shrunk cassette + Schema 1)
      const shrinkRes = await runCampaignShrink(repo, state, { cassette: verRes.finding.id });
      assert.equal(shrinkRes.ok, true);
      if (!shrinkRes.ok) return;
      assert.equal(shrinkRes.finding.shrunkSteps, 2);
      assert.equal(shrinkRes.finding.oneMinimal, true);
      assert.ok(shrinkRes.schema1Path);
      assert.ok(state.frozenFiles[shrinkRes.shrunkPath]);
      assert.ok(state.frozenFiles[shrinkRes.schema1Path!]);
      assert.equal(state.phase, "shrunk");

      // 5. Iteration 1: ineffective edit + new untracked scratch file -> REVERTED cleanly
      writeFileSync(path.join(repo, "state.txt"), "STILL_BUGGY\n");
      writeFileSync(path.join(repo, "scratch_attempt.tmp"), "junk\n");
      const iter1 = await evaluateFixIteration(repo, state, { description: "bad fix attempt" });
      assert.equal(iter1.ok, true);
      if (!iter1.ok) return;
      assert.equal(iter1.record.action, "reverted");
      assert.equal(readFileSync(path.join(repo, "state.txt"), "utf8"), "BUGGY\n");
      assert.equal(existsSync(path.join(repo, "scratch_attempt.tmp")), false);
      // Frozen shrunk cassette and campaign ledger preserved!
      assert.equal(existsSync(path.join(repo, shrinkRes.shrunkPath)), true);
      assert.equal(existsSync(path.join(repo, ".deeprel-pi", "campaign.jsonl")), true);

      // 6. Iteration 2: test_cmd fails -> short-circuit and REVERT
      writeFileSync(path.join(repo, "state.txt"), "FIXED_A BROKEN_TEST\n");
      const iter2 = await evaluateFixIteration(repo, state, { description: "breaks unit tests" });
      assert.equal(iter2.ok, true);
      if (!iter2.ok) return;
      assert.equal(iter2.record.action, "reverted");
      assert.equal(iter2.record.testsPassed, false);
      assert.equal(iter2.record.cassettesChecked, 0);
      assert.equal(readFileSync(path.join(repo, "state.txt"), "utf8"), "BUGGY\n");

      // 7. Iteration 3: out-of-band tampering with frozen shrunk cassette -> BLOCKED_TAMPER!
      const shrunkAbs = path.join(repo, shrinkRes.shrunkPath);
      const origShrunkBytes = readFileSync(shrunkAbs, "utf8");
      writeFileSync(shrunkAbs, '{"schema":1,"steps":[]}\n');
      writeFileSync(path.join(repo, "state.txt"), "FIXED_A\n");
      const iter3 = await evaluateFixIteration(repo, state, { description: "tampered cassette" });
      assert.equal(iter3.ok, true);
      if (!iter3.ok) return;
      assert.equal(iter3.record.action, "blocked_tamper");
      assert.match(iter3.record.reason, /SHA-256 mismatch/);
      assert.equal(readFileSync(path.join(repo, "state.txt"), "utf8"), "BUGGY\n");
      // Restore frozen cassette bytes
      writeFileSync(shrunkAbs, origShrunkBytes);

      // 8. Verify deeprel_verify cannot bypass evaluateFixIteration to clear confirmed finding
      writeFileSync(path.join(repo, "state.txt"), "FIXED_A\n");
      const sneakVerify = await runCampaignVerify(repo, state, { cassette: shrinkRes.shrunkPath });
      assert.equal(sneakVerify.ok, true);
      assert.equal(state.findings[verRes.finding.id].status, "confirmed");

      // 9. Iteration 4: genuine fix -> KEPT, auto-committed (excluding .deeprel-pi/), phase=completed!
      const iter4 = await evaluateFixIteration(repo, state, { description: "Add idempotency key ledger" });
      assert.equal(iter4.ok, true);
      if (!iter4.ok) return;
      assert.equal(iter4.record.action, "kept");
      assert.ok(iter4.record.commit);
      assert.equal(iter4.record.cassettesPassed, 1);
      assert.equal(state.phase, "completed");
      assert.equal(state.findings[verRes.finding.id].status, "fixed");

      // Verify .deeprel-pi/ was NEVER committed into git history
      const committedFiles = runGit(repo, ["show", "--name-only", "--pretty=format:", "HEAD"]).stdout;
      assert.match(committedFiles, /state\.txt/);
      assert.doesNotMatch(committedFiles, /\.deeprel-pi/);

      // 10. Replay with --emit-test (safe path works; escape & frozen overwrite blocked)
      const badEmit = await runCampaignReplay(repo, state, {
        cassette: verRes.finding.id,
        emit_test: "../escape_test.go",
      });
      assert.equal(badEmit.ok, false);
      const goodEmit = await runCampaignReplay(repo, state, {
        cassette: verRes.finding.id,
        emit_test: "deeprel_regression_test.go",
      });
      assert.equal(goodEmit.ok, true);
      assert.equal(existsSync(path.join(repo, "deeprel_regression_test.go")), true);

      // 11. Aggregated report + durable reload check
      const repRes = await runCampaignReport(repo, state);
      assert.equal(repRes.ok, true);
      const reloaded = loadCampaignState(repo);
      assert.equal(reloaded.phase, "completed");
      assert.equal(reloaded.iterationsUsed, 4);
      assert.equal(reloaded.iterations.length, 4);
      assert.equal(reloaded.findings[verRes.finding.id].status, "fixed");
    } finally {
      rmSync(repo, { recursive: true, force: true });
      rmSync(binDir, { recursive: true, force: true });
    }
  });

  it("replays ALL proved findings (catching regressions of previously fixed findings) and enforces budget exhaustion", async () => {
    const repo = initTempGitRepo("deeprel-pi-multi-");
    const binDir = mkdtempSync(path.join(os.tmpdir(), "deeprel-pi-bin2-"));
    try {
      const fakeBin = createFakeDeeprelBinary(binDir);
      mkdirSync(path.join(repo, "cassettes"), { recursive: true });
      writeFileSync(path.join(repo, "state.txt"), "BUGGY\n");
      writeFileSync(
        path.join(repo, "cassettes", "bug-a.json"),
        JSON.stringify({ schema: 1, id: "bug-a", oracle: { invariant: "idempotent_retry" }, steps: [{ op: "apply" }] }) + "\n",
      );
      writeFileSync(
        path.join(repo, "cassettes", "bug-b.json"),
        JSON.stringify({ schema: 1, id: "bug-b", oracle: { invariant: "atomic_write" }, steps: [{ op: "apply" }] }) + "\n",
      );
      writeFileSync(
        path.join(repo, "cassettes", "drift.json"),
        JSON.stringify({
          schema: 1,
          id: "drift-case",
          oracle: { invariant: "idempotent_retry" },
          metadata: { force_shrink_drift: "true" },
          steps: [{ op: "apply" }],
        }) + "\n",
      );
      commitAll(repo, "initial two-bug repo");

      const initRes = initCampaign(repo, {
        name: "Multi-finding regression guard",
        target: ".",
        max_iterations: 2,
        deeprel_bin: fakeBin,
      });
      assert.equal(initRes.ok, true);
      const state = initRes.state;

      // Shrink rejects invariant drift fail-closed
      const driftRes = await runCampaignShrink(repo, state, { cassette: "cassettes/drift.json" });
      assert.equal(driftRes.ok, false);
      if (!driftRes.ok) assert.match(driftRes.error, /invariant drift/i);

      // Verify both bugs
      assert.equal((await runCampaignVerify(repo, state, { cassette: "cassettes/bug-a.json" })).ok, true);
      assert.equal((await runCampaignVerify(repo, state, { cassette: "cassettes/bug-b.json" })).ok, true);

      // Iteration 1: fix ONLY bug-a -> bug-b still confirmed -> REVERTED
      writeFileSync(path.join(repo, "state.txt"), "FIXED_A\n");
      const it1 = await evaluateFixIteration(repo, state, { description: "fix only A" });
      assert.equal(it1.ok, true);
      if (!it1.ok) return;
      assert.equal(it1.record.action, "reverted");
      assert.equal(it1.record.cassettesChecked, 2);
      assert.equal(it1.record.cassettesPassed, 1);

      // Iteration 2: fix ONLY bug-b (regressing A) -> REVERTED and budget EXHAUSTED!
      writeFileSync(path.join(repo, "state.txt"), "FIXED_B\n");
      const it2 = await evaluateFixIteration(repo, state, { description: "fix only B" });
      assert.equal(it2.ok, true);
      if (!it2.ok) return;
      assert.equal(it2.record.action, "reverted");
      assert.equal(state.phase, "budget_exhausted");

      // Iteration 3: blocked by budget exhaustion!
      writeFileSync(path.join(repo, "state.txt"), "FIXED_A FIXED_B\n");
      const it3 = await evaluateFixIteration(repo, state, { description: "over budget" });
      assert.equal(it3.ok, false);
      if (!it3.ok) assert.match(it3.error, /budget exhausted/i);

      // Stop transitions to stopped
      stopCampaign(repo, state, "manual halt");
      assert.equal(state.phase, "stopped");
    } finally {
      rmSync(repo, { recursive: true, force: true });
      rmSync(binDir, { recursive: true, force: true });
    }
  });
});

describe("end-to-end campaign against real built deeprel Go binary", () => {
  it("runs scan -> verify -> shrink -> revert -> keep -> replay --emit-test -> report on real outbox-crash fixture", async () => {
    const buildDir = mkdtempSync(path.join(os.tmpdir(), "deeprel-pi-gobin-"));
    const repo = initTempGitRepo("deeprel-pi-real-");
    try {
      const deeprelBin = path.join(buildDir, "deeprel");
      const build = spawnSync("go", ["build", "-o", deeprelBin, "./cmd/deeprel"], {
        cwd: REPO_ROOT,
        env: { ...process.env, GOPROXY: "off", GOSUMDB: "off" },
        encoding: "utf8",
        timeout: 60_000,
      });
      assert.equal(build.status, 0, `go build deeprel failed: ${build.stderr}`);

      // Copy go.mod + internal/{fault,oracle,schema} + fixtures/outbox-crash into isolated temp git repo
      cpSync(path.join(REPO_ROOT, "go.mod"), path.join(repo, "go.mod"));
      mkdirSync(path.join(repo, "internal"), { recursive: true });
      for (const pkg of ["fault", "oracle", "schema"]) {
        cpSync(path.join(REPO_ROOT, "internal", pkg), path.join(repo, "internal", pkg), {
          recursive: true,
        });
      }
      mkdirSync(path.join(repo, "fixtures"), { recursive: true });
      cpSync(
        path.join(REPO_ROOT, "fixtures", "outbox-crash"),
        path.join(repo, "fixtures", "outbox-crash"),
        { recursive: true },
      );

      // Bloated cassette targeting fixtures/outbox-crash (default mode=buggy inside main.go)
      const cassetteRel = "bloated-outbox.json";
      writeFileSync(
        path.join(repo, cassetteRel),
        JSON.stringify(
          {
            schema: 1,
            id: "outbox-e2e",
            fixture: "outbox-crash",
            oracle: { invariant: "at_most_once_delivery", require_fault_triggered: true },
            steps: [
              { op: "noop" },
              { op: "enqueue", key: "msg-1", value: "order-100" },
              { op: "fault", kind: "sigkill", at: "after_deliver_before_commit" },
              { op: "deliver" },
              { op: "noop" },
              { op: "restart" },
              { op: "deliver" },
            ],
          },
          null,
          2,
        ) + "\n",
      );
      commitAll(repo, "initial outbox fixture");

      const initRes = initCampaign(repo, {
        name: "Real deeprel E2E campaign",
        target: "fixtures/outbox-crash",
        max_iterations: 4,
        step_timeout_seconds: 60,
        deeprel_bin: deeprelBin,
        test_cmd: ["go", "test", "./..."],
      });
      assert.equal(initRes.ok, true, initRes.ok ? "" : initRes.error);
      const state = initRes.state;

      // Stage 1: real scan
      const scanRes = await runCampaignScan(repo, state, { target: "fixtures/outbox-crash", provider: "none" });
      assert.equal(scanRes.ok, true, scanRes.ok ? "" : scanRes.error);
      if (!scanRes.ok) return;
      assert.ok(scanRes.report.candidates.length >= 1);

      // Stage 2: real verify (buggy default fails with confirmed exit 1)
      const verRes = await runCampaignVerify(repo, state, { cassette: cassetteRel });
      assert.equal(verRes.ok, true, verRes.ok ? "" : verRes.error);
      if (!verRes.ok) return;
      assert.equal(verRes.verdict.status, "confirmed");
      assert.equal(verRes.verdict.exit_code, 1);

      // Stage 2: real shrink (drops noops to 1-minimal + exports Schema 1)
      const shrinkRes = await runCampaignShrink(repo, state, { cassette: "outbox-e2e" });
      assert.equal(shrinkRes.ok, true, shrinkRes.ok ? "" : shrinkRes.error);
      if (!shrinkRes.ok) return;
      assert.equal(shrinkRes.verdict.status, "confirmed");
      assert.equal(shrinkRes.finding.oneMinimal, true);
      assert.ok((shrinkRes.finding.shrunkSteps ?? 99) < 7);
      assert.ok(shrinkRes.schema1Path && existsSync(path.join(repo, shrinkRes.schema1Path)));

      // Stage 3 Iteration 1: no-op comment edit -> still confirmed -> REVERTED
      const mainGoPath = path.join(repo, "fixtures", "outbox-crash", "main.go");
      const origMain = readFileSync(mainGoPath, "utf8");
      writeFileSync(mainGoPath, "// ineffective edit\n" + origMain);
      const it1 = await evaluateFixIteration(repo, state, { description: "ineffective comment edit" });
      assert.equal(it1.ok, true, it1.ok ? "" : it1.error);
      if (!it1.ok) return;
      assert.equal(it1.record.action, "reverted");
      assert.equal(readFileSync(mainGoPath, "utf8"), origMain);

      // Stage 3 Iteration 2: fix the buggy deliver + restart code paths to use staged receipt reconciliation
      assert.ok(origMain.includes("return deliverBuggy(stateDir)"));
      const fixedMain = origMain
        .replace("return deliverBuggy(stateDir)", "return deliverFixed(stateDir)")
        .replace(
          "\t\t// Buggy restart simply reloads outbox without reconciling external receiver receipts.\n\t\t_, err := loadOutbox(stateDir)\n\t\treturn err",
          "\t\treturn reconcileStaged(stateDir)",
        );
      writeFileSync(mainGoPath, fixedMain);
      const it2 = await evaluateFixIteration(repo, state, {
        description: "Enable staged receipt reconciliation by default",
      });
      assert.equal(it2.ok, true, it2.ok ? "" : it2.error);
      if (!it2.ok) return;
      assert.equal(it2.record.action, "kept", `expected kept, got: ${it2.record.reason}`);
      assert.equal(it2.record.testsPassed, true);
      assert.equal(it2.record.cassettesPassed, 1);
      assert.ok(it2.record.commit);
      assert.equal(state.phase, "completed");

      // Real `deeprel fix --json` on already-passing baseline emits iterations: null — must not crash!
      const realBaselineFix = await runCampaignFixCli(repo, state, {
        provider: "mock",
        dry_run: true,
        max_iters: 1,
      });
      assert.equal(realBaselineFix.ok, true, realBaselineFix.ok ? "" : realBaselineFix.error);
      if (realBaselineFix.ok) {
        assert.equal(realBaselineFix.report.succeeded, true);
        assert.deepEqual(realBaselineFix.report.iterations, []);
      }

      // Emit Go regression test & aggregate report
      const repTest = await runCampaignReplay(repo, state, {
        cassette: "outbox-e2e",
        emit_test: "fixtures/outbox-crash/outbox_deeprel_regression_test.go",
        test_pkg: "main_test",
      });
      assert.equal(repTest.ok, true);
      assert.equal(
        existsSync(path.join(repo, "fixtures", "outbox-crash", "outbox_deeprel_regression_test.go")),
        true,
      );

      const finalRep = await runCampaignReport(repo, state);
      assert.equal(finalRep.ok, true, finalRep.ok ? "" : finalRep.error);
    } finally {
      rmSync(repo, { recursive: true, force: true });
      rmSync(buildDir, { recursive: true, force: true });
    }
  });

  it("onboards a synthetic CLI repo with real `deeprel init-target` and freezes scaffolded artifacts", async () => {
    const buildDir = mkdtempSync(path.join(os.tmpdir(), "deeprel-pi-gobin2-"));
    const repo = initTempGitRepo("deeprel-pi-init-");
    try {
      const deeprelBin = path.join(buildDir, "deeprel");
      const build = spawnSync("go", ["build", "-o", deeprelBin, "./cmd/deeprel"], {
        cwd: REPO_ROOT,
        env: { ...process.env, GOPROXY: "off", GOSUMDB: "off" },
        encoding: "utf8",
        timeout: 60_000,
      });
      assert.equal(build.status, 0, `go build deeprel failed: ${build.stderr}`);

      // Minimal non-idempotent script CLI that appends every apply unconditionally
      const binScript = path.join(repo, "worker.sh");
      writeFileSync(
        binScript,
        `#!/bin/sh
set -eu
STATE="\${DEEPREL_STATE_DIR}/events.jsonl"
OP="\${DEEPREL_STEP_OP:-apply}"
KEY="\${DEEPREL_STEP_KEY:-k1}"
VAL="\${DEEPREL_STEP_VALUE:-1}"
if [ "$OP" = "apply" ]; then
  printf '{"id":"%s","value":"%s"}\\n' "$KEY" "$VAL" >> "$STATE"
fi
`,
      );
      chmodSync(binScript, 0o755);
      commitAll(repo, "initial cli script");

      const initRes = initCampaign(repo, {
        name: "Onboard synthetic CLI",
        target: ".",
        max_iterations: 3,
        step_timeout_seconds: 45,
        deeprel_bin: deeprelBin,
      });
      assert.equal(initRes.ok, true);
      const state = initRes.state;

      const scaffold = await runCampaignInitTarget(repo, state, {
        repo: ".",
        kind: "cli",
        cmd: "./worker.sh",
        state_files: ["events.jsonl:jsonl:id"],
      });
      assert.equal(scaffold.ok, true, scaffold.ok ? "" : scaffold.error);
      if (!scaffold.ok) return;
      assert.equal(scaffold.report.adapter, "cli");
      assert.ok(scaffold.pinnedCount >= 2);
      assert.equal(state.config?.target, ".deeprel/deeprel-target.json");

      // Re-running init-target --force on the same dir must be blocked because artifacts are frozen!
      const blockedOverwrite = await runCampaignInitTarget(repo, state, {
        repo: ".",
        kind: "cli",
        cmd: "./worker.sh",
        force: true,
      });
      assert.equal(blockedOverwrite.ok, false);

      // Workspace-escaping --repo must fail closed
      const escapedRepo = await runCampaignInitTarget(repo, state, {
        repo: "..",
        out: ".deeprel-escape",
        kind: "cli",
      });
      assert.equal(escapedRepo.ok, false);

      // Verify duplicate-retry starter cassette catches the non-idempotent script!
      const dupCassette = scaffold.report.cassettes.find((c) => c.includes("duplicate-retry"));
      assert.ok(dupCassette, "expected duplicate-retry starter cassette");
      const verify = await runCampaignVerify(repo, state, { cassette: dupCassette });
      assert.equal(verify.ok, true, verify.ok ? "" : verify.error);
      if (!verify.ok) return;
      assert.equal(verify.verdict.status, "confirmed");
      assert.equal(verify.verdict.exit_code, 1);

      // Fix worker.sh with an idempotency check and confirm evaluateFixIteration keeps & commits it!
      writeFileSync(
        binScript,
        `#!/bin/sh
set -eu
STATE="\${DEEPREL_STATE_DIR}/events.jsonl"
OP="\${DEEPREL_STEP_OP:-apply}"
KEY="\${DEEPREL_STEP_KEY:-k1}"
VAL="\${DEEPREL_STEP_VALUE:-1}"
if [ "$OP" = "apply" ]; then
  if [ -f "$STATE" ] && grep -Fq "\\"id\\":\\"\${KEY}\\"" "$STATE"; then
    exit 0
  fi
  printf '{"id":"%s","value":"%s"}\\n' "$KEY" "$VAL" >> "$STATE"
fi
`,
      );
      chmodSync(binScript, 0o755);

      const fixIter = await evaluateFixIteration(repo, state, {
        description: "Deduplicate applied event IDs in worker.sh",
      });
      assert.equal(fixIter.ok, true, fixIter.ok ? "" : fixIter.error);
      if (!fixIter.ok) return;
      assert.equal(fixIter.record.action, "kept", `expected kept, got: ${fixIter.record.reason}`);
      assert.equal(fixIter.record.cassettesPassed, 1);
      assert.ok(fixIter.record.commit);
      assert.equal(state.phase, "completed");
    } finally {
      rmSync(repo, { recursive: true, force: true });
      rmSync(buildDir, { recursive: true, force: true });
    }
  });
});

describe("review round-1 regression guards", () => {
  it("handles deeprel_fix null iterations and protects uncommitted applied fix_cli patches from subsequent revert", async () => {
    const repo = initTempGitRepo("deeprel-pi-fixreg-");
    const binDir = mkdtempSync(path.join(os.tmpdir(), "deeprel-pi-fixbin-"));
    try {
      const fakeBin = createFakeDeeprelBinary(binDir);
      mkdirSync(path.join(repo, "cassettes"), { recursive: true });
      writeFileSync(path.join(repo, "state.txt"), "BUGGY\n");
      writeFileSync(
        path.join(repo, "cassettes", "bug-a.json"),
        JSON.stringify({ schema: 1, id: "bug-a", oracle: { invariant: "idempotent_retry" }, steps: [{ op: "apply" }] }) + "\n",
      );
      writeFileSync(
        path.join(repo, "cassettes", "bug-b.json"),
        JSON.stringify({ schema: 1, id: "bug-b", oracle: { invariant: "atomic_write" }, steps: [{ op: "apply" }] }) + "\n",
      );
      commitAll(repo, "initial");

      // auto_commit=false so applied deeprel fix stays uncommitted in working tree
      const initRes = initCampaign(repo, {
        name: "Fix CLI safety",
        target: ".",
        max_iterations: 6,
        deeprel_bin: fakeBin,
        auto_commit: false,
      });
      assert.equal(initRes.ok, true);
      const state = initRes.state;

      assert.equal((await runCampaignVerify(repo, state, { cassette: "cassettes/bug-a.json" })).ok, true);

      // Apply fix_cli with dry_run=false -> modifies state.txt to FIXED_A without committing
      const applied = await runCampaignFixCli(repo, state, { dry_run: false, provider: "mock" });
      assert.equal(applied.ok, true, applied.ok ? "" : applied.error);
      assert.equal(readFileSync(path.join(repo, "state.txt"), "utf8"), "FIXED_A\n");
      assert.equal(state.iterations[state.iterations.length - 1].appliedUncommitted, true);

      // Second deeprel_fix on now-passing baseline receives iterations:null and succeeds cleanly
      const nullIters = await runCampaignFixCli(repo, state, { dry_run: true, provider: "mock" });
      assert.equal(nullIters.ok, true, nullIters.ok ? "" : nullIters.error);
      if (nullIters.ok) assert.deepEqual(nullIters.report.iterations, []);

      // Verify second finding (bug-b) -> transitions completed -> verified!
      const verB = await runCampaignVerify(repo, state, { cassette: "cassettes/bug-b.json" });
      assert.equal(verB.ok, true);
      assert.equal(state.phase, "verified");

      // Subsequent failed evaluateFixIteration MUST NOT run git checkout -- . and wipe FIXED_A!
      const failedEval = await evaluateFixIteration(repo, state, { description: "bug-b still open" });
      assert.equal(failedEval.ok, true);
      if (!failedEval.ok) return;
      assert.equal(failedEval.record.action, "failed_no_revert");
      assert.equal(readFileSync(path.join(repo, "state.txt"), "utf8"), "FIXED_A\n");
    } finally {
      rmSync(repo, { recursive: true, force: true });
      rmSync(binDir, { recursive: true, force: true });
    }
  });

  it("reactivates guardrails on completed -> verified/shrunk transition and enforces maxSteps", async () => {
    const repo = initTempGitRepo("deeprel-pi-phase-");
    const binDir = mkdtempSync(path.join(os.tmpdir(), "deeprel-pi-phasebin-"));
    try {
      const fakeBin = createFakeDeeprelBinary(binDir);
      mkdirSync(path.join(repo, "cassettes"), { recursive: true });
      writeFileSync(path.join(repo, "state.txt"), "BUGGY\n");
      writeFileSync(
        path.join(repo, "cassettes", "bug-a.json"),
        JSON.stringify({ schema: 1, id: "bug-a", oracle: { invariant: "idempotent_retry" }, steps: [{ op: "apply" }] }) + "\n",
      );
      writeFileSync(
        path.join(repo, "cassettes", "bug-b.json"),
        JSON.stringify({ schema: 1, id: "bug-b", oracle: { invariant: "atomic_write" }, steps: [{ op: "apply" }] }) + "\n",
      );
      commitAll(repo, "initial");

      const initRes = initCampaign(repo, {
        name: "Multi-finding lifecycle",
        target: ".",
        max_iterations: 4,
        deeprel_bin: fakeBin,
      });
      assert.equal(initRes.ok, true);
      const state = initRes.state;

      // Fix bug-a -> phase becomes completed
      assert.equal((await runCampaignVerify(repo, state, { cassette: "cassettes/bug-a.json" })).ok, true);
      writeFileSync(path.join(repo, "state.txt"), "FIXED_A\n");
      const fixA = await evaluateFixIteration(repo, state, { description: "fix A" });
      assert.equal(fixA.ok, true);
      assert.equal(state.phase, "completed");
      assert.equal(guardToolCall("edit", { path: "cassettes/bug-a.json" }, repo, state), undefined);

      // Verify second finding bug-b -> phase MUST transition completed -> verified and reactivate guardToolCall!
      assert.equal((await runCampaignVerify(repo, state, { cassette: "cassettes/bug-b.json" })).ok, true);
      assert.equal(state.phase, "verified");
      assert.equal(guardToolCall("edit", { path: "cassettes/bug-b.json" }, repo, state)?.block, true);
      assert.equal(guardToolCall("write", { path: ".deeprel-pi/campaign.jsonl" }, repo, state)?.block, true);

      // Shrink bug-b -> phase transitions verified -> shrunk
      assert.equal((await runCampaignShrink(repo, state, { cassette: "bug-b" })).ok, true);
      assert.equal(state.phase, "shrunk");
    } finally {
      rmSync(repo, { recursive: true, force: true });
      rmSync(binDir, { recursive: true, force: true });
    }
  });

  it("preserves untracked extra cassettes passed to evaluate_fix on failure without bricking campaign", async () => {
    const repo = initTempGitRepo("deeprel-pi-extra-");
    const binDir = mkdtempSync(path.join(os.tmpdir(), "deeprel-pi-extrabin-"));
    try {
      const fakeBin = createFakeDeeprelBinary(binDir);
      writeFileSync(path.join(repo, "state.txt"), "BUGGY\n");
      commitAll(repo, "initial");

      const initRes = initCampaign(repo, {
        name: "Untracked extra cassette",
        target: ".",
        max_iterations: 4,
        deeprel_bin: fakeBin,
      });
      assert.equal(initRes.ok, true);
      const state = initRes.state;

      // Create an UNTRACKED workspace cassette and pass it directly via params.cassettes
      const extraPath = path.join(repo, "extra-bug-a.json");
      writeFileSync(
        extraPath,
        JSON.stringify({ schema: 1, id: "extra-a", oracle: { invariant: "idempotent_retry" }, steps: [{ op: "apply" }] }) + "\n",
      );
      writeFileSync(path.join(repo, "state.txt"), "STILL_BUGGY\n");

      const it1 = await evaluateFixIteration(repo, state, {
        description: "failing attempt with untracked extra cassette",
        cassettes: ["extra-bug-a.json"],
      });
      assert.equal(it1.ok, true);
      if (!it1.ok) return;
      assert.equal(it1.record.action, "reverted");
      // Tracked edit reverted, BUT untracked extra cassette MUST still exist and pass SHA-256 verification!
      assert.equal(readFileSync(path.join(repo, "state.txt"), "utf8"), "BUGGY\n");
      assert.equal(existsSync(extraPath), true);
      assert.equal(verifyAllFrozenFiles(repo, state).ok, true);

      // Next campaign iteration works cleanly (not bricked by missing frozen file!)
      writeFileSync(path.join(repo, "state.txt"), "FIXED_A\n");
      const it2 = await evaluateFixIteration(repo, state, {
        description: "fixing after preserved extra cassette",
        cassettes: ["extra-bug-a.json"],
      });
      assert.equal(it2.ok, true, it2.ok ? "" : it2.error);
      if (!it2.ok) return;
      assert.equal(it2.record.action, "kept");
    } finally {
      rmSync(repo, { recursive: true, force: true });
      rmSync(binDir, { recursive: true, force: true });
    }
  });

  it("preserves uncommitted edits and budget when AbortSignal cancels evaluateFixIteration", async () => {
    const repo = initTempGitRepo("deeprel-pi-abort-");
    const binDir = mkdtempSync(path.join(os.tmpdir(), "deeprel-pi-abortbin-"));
    try {
      const fakeBin = createFakeDeeprelBinary(binDir);
      mkdirSync(path.join(repo, "cassettes"), { recursive: true });
      writeFileSync(path.join(repo, "state.txt"), "BUGGY\n");
      writeFileSync(
        path.join(repo, "cassettes", "bug-a.json"),
        JSON.stringify({ schema: 1, id: "bug-a", oracle: { invariant: "idempotent_retry" }, steps: [{ op: "apply" }] }) + "\n",
      );
      commitAll(repo, "initial");

      const initRes = initCampaign(repo, {
        name: "Abort safety",
        target: ".",
        max_iterations: 3,
        deeprel_bin: fakeBin,
        test_cmd: [process.execPath, "-e", "setTimeout(() => {}, 5000)"],
      });
      assert.equal(initRes.ok, true);
      const state = initRes.state;
      assert.equal((await runCampaignVerify(repo, state, { cassette: "cassettes/bug-a.json" })).ok, true);

      // Uncommitted tracked edit + new untracked file
      writeFileSync(path.join(repo, "state.txt"), "WIP_EDIT\n");
      writeFileSync(path.join(repo, "wip_helper.go"), "package main\n");

      // Abort while test_cmd is running
      const ac1 = new AbortController();
      setTimeout(() => ac1.abort(), 80);
      const abortedTest = await evaluateFixIteration(repo, state, { description: "cancel during test" }, ac1.signal);
      assert.equal(abortedTest.ok, false);
      if (!abortedTest.ok) assert.match(abortedTest.error, /cancelled|aborted/i);
      assert.equal(state.iterationsUsed, 0);
      assert.equal(readFileSync(path.join(repo, "state.txt"), "utf8"), "WIP_EDIT\n");
      assert.equal(existsSync(path.join(repo, "wip_helper.go")), true);

      // Now test abort during deeprel replay (with passing fast test_cmd)
      state.config!.testCmd = [process.execPath, "-e", "process.exit(0)"];
      const prevSleep = process.env.FAKE_DEEPREL_SLEEP_MS;
      process.env.FAKE_DEEPREL_SLEEP_MS = "5000";
      try {
        const ac2 = new AbortController();
        setTimeout(() => ac2.abort(), 80);
        const abortedReplay = await evaluateFixIteration(repo, state, { description: "cancel during replay" }, ac2.signal);
        assert.equal(abortedReplay.ok, false);
        if (!abortedReplay.ok) assert.match(abortedReplay.error, /cancelled|aborted/i);
        assert.equal(state.iterationsUsed, 0);
        assert.equal(readFileSync(path.join(repo, "state.txt"), "utf8"), "WIP_EDIT\n");
        assert.equal(existsSync(path.join(repo, "wip_helper.go")), true);
      } finally {
        if (prevSleep === undefined) delete process.env.FAKE_DEEPREL_SLEEP_MS;
        else process.env.FAKE_DEEPREL_SLEEP_MS = prevSleep;
      }
    } finally {
      rmSync(repo, { recursive: true, force: true });
      rmSync(binDir, { recursive: true, force: true });
    }
  });

  it("locks non-dot target on init-target, blocks protected out paths, and blocks symlink-escaping repo", async () => {
    const repo = initTempGitRepo("deeprel-pi-initlock-");
    const outside = mkdtempSync(path.join(os.tmpdir(), "deeprel-pi-outside-"));
    const binDir = mkdtempSync(path.join(os.tmpdir(), "deeprel-pi-initbin-"));
    try {
      const fakeBin = createFakeDeeprelBinary(binDir);
      mkdirSync(path.join(repo, "pkg"), { recursive: true });
      writeFileSync(path.join(repo, "pkg", "main.go"), "package main\n");
      symlinkSync(outside, path.join(repo, "ext-link"));
      commitAll(repo, "initial");

      // Explicitly target non-manifest Go package dir `pkg` + frozen_paths `oracle/**`
      const initRes = initCampaign(repo, {
        name: "Locked target init-target",
        target: "pkg",
        max_iterations: 3,
        deeprel_bin: fakeBin,
        frozen_paths: ["oracle/**"],
      });
      assert.equal(initRes.ok, true);
      const state = initRes.state;

      // Symlink inside workspace pointing outside MUST be blocked
      const symRepo = await runCampaignInitTarget(repo, state, {
        repo: "ext-link",
        out: ".deeprel-sym",
        kind: "cli",
      });
      assert.equal(symRepo.ok, false);
      if (!symRepo.ok) assert.match(symRepo.error, /escapes workspace/i);

      // Output inside .deeprel-pi/ MUST be blocked
      const stateOut = await runCampaignInitTarget(repo, state, {
        repo: ".",
        out: ".deeprel-pi/sub",
        kind: "cli",
      });
      assert.equal(stateOut.ok, false);

      // Output matching unpopulated frozen_paths MUST be blocked
      const frozenOut = await runCampaignInitTarget(repo, state, {
        repo: ".",
        out: "oracle/generated",
        kind: "cli",
      });
      assert.equal(frozenOut.ok, false);

      // Valid init-target succeeds BUT MUST NOT overwrite explicitly locked target `pkg`!
      const validInit = await runCampaignInitTarget(repo, state, {
        repo: ".",
        out: ".deeprel",
        kind: "cli",
      });
      assert.equal(validInit.ok, true, validInit.ok ? "" : validInit.error);
      assert.equal(state.config?.target, "pkg");
    } finally {
      rmSync(repo, { recursive: true, force: true });
      rmSync(outside, { recursive: true, force: true });
      rmSync(binDir, { recursive: true, force: true });
    }
  });

  it("prevents repeat shrink from overwriting frozen artifacts and stages drift failures cleanly", async () => {
    const repo = initTempGitRepo("deeprel-pi-shrinklock-");
    const binDir = mkdtempSync(path.join(os.tmpdir(), "deeprel-pi-shrinkbin-"));
    try {
      const fakeBin = createFakeDeeprelBinary(binDir);
      mkdirSync(path.join(repo, "cassettes"), { recursive: true });
      writeFileSync(path.join(repo, "state.txt"), "BUGGY\n");
      writeFileSync(
        path.join(repo, "cassettes", "bug-a.json"),
        JSON.stringify({ schema: 1, id: "bug-a", oracle: { invariant: "idempotent_retry" }, steps: [{ op: "noop" }, { op: "apply" }] }) + "\n",
      );
      writeFileSync(
        path.join(repo, "cassettes", "drift.json"),
        JSON.stringify({
          schema: 1,
          id: "drift-case",
          oracle: { invariant: "idempotent_retry" },
          metadata: { force_shrink_drift: "true" },
          steps: [{ op: "apply" }],
        }) + "\n",
      );
      commitAll(repo, "initial");

      const initRes = initCampaign(repo, {
        name: "Shrink immutability",
        target: ".",
        max_iterations: 4,
        deeprel_bin: fakeBin,
      });
      assert.equal(initRes.ok, true);
      const state = initRes.state;

      // First-time shrink hitting invariant drift MUST NOT write any file into .deeprel-pi/artifacts/
      const driftRes = await runCampaignShrink(repo, state, { cassette: "cassettes/drift.json" });
      assert.equal(driftRes.ok, false);
      assert.equal(existsSync(path.join(repo, ".deeprel-pi", "artifacts", "shrunk-drift-case.json")), false);
      assert.equal(existsSync(path.join(repo, ".deeprel-pi", "artifacts", "shrunk-drift-case.schema1.json")), false);

      // Valid shrink of bug-a pins shrunk-bug-a.json
      assert.equal((await runCampaignVerify(repo, state, { cassette: "cassettes/bug-a.json" })).ok, true);
      const s1 = await runCampaignShrink(repo, state, { cassette: "bug-a" });
      assert.equal(s1.ok, true);
      if (!s1.ok) return;
      const shrunkAbs = path.join(repo, s1.shrunkPath);
      const digestBefore = sha256File(shrunkAbs);

      // Repeat shrink on already-shrunk finding MUST fail closed without modifying bytes or bricking SHA-256
      const s2 = await runCampaignShrink(repo, state, { cassette: "bug-a" });
      assert.equal(s2.ok, false);
      if (!s2.ok) assert.match(s2.error, /already has a frozen shrunk/i);
      assert.equal(sha256File(shrunkAbs), digestBefore);
      assert.equal(verifyAllFrozenFiles(repo, state).ok, true);
    } finally {
      rmSync(repo, { recursive: true, force: true });
      rmSync(binDir, { recursive: true, force: true });
    }
  });
});
