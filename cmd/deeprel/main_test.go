package main_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/travisjeffery/deeprel/internal/schema"
)

func repoRoot(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	return filepath.Clean(filepath.Join(wd, "..", ".."))
}

func buildDeeprelBinary(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "deeprel")
	cmd := exec.Command("go", "build", "-buildvcs=false", "-o", bin, ".")
	cmd.Dir = filepath.Join(repoRoot(t), "cmd", "deeprel")
	cmd.Env = append(os.Environ(), "GOPROXY=off", "GOSUMDB=off")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("build deeprel CLI: %v\n%s", err, string(out))
	}
	return bin
}

func runBin(t *testing.T, bin string, args ...string) (stdout string, stderr string, exitCode int) {
	t.Helper()
	cmd := exec.Command(bin, args...)
	cmd.Env = append(os.Environ(), "GOPROXY=off", "GOSUMDB=off")
	var outBuf, errBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf
	err := cmd.Run()
	code := 0
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			code = ee.ExitCode()
		} else {
			t.Fatalf("exec deeprel %v: %v", args, err)
		}
	}
	return outBuf.String(), errBuf.String(), code
}

func copyFixtureModule(t *testing.T, fixtureName string) string {
	t.Helper()
	root := repoRoot(t)
	tmpRoot := t.TempDir()

	copyFile := func(src, dst string) {
		raw, err := os.ReadFile(src)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dst, raw, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	copyTree := func(rel string) {
		srcRoot := filepath.Join(root, rel)
		if err := filepath.Walk(srcRoot, func(path string, info os.FileInfo, err error) error {
			if err != nil || info.IsDir() {
				return err
			}
			r, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			copyFile(path, filepath.Join(tmpRoot, r))
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}

	copyFile(filepath.Join(root, "go.mod"), filepath.Join(tmpRoot, "go.mod"))
	copyTree(filepath.Join("internal", "schema"))
	copyTree(filepath.Join("internal", "fault"))
	copyTree(filepath.Join("internal", "oracle"))
	copyTree(filepath.Join("fixtures", fixtureName))
	return filepath.Join(tmpRoot, "fixtures", fixtureName)
}

func TestFullCLIPipelineOfflineE2E(t *testing.T) {
	bin := buildDeeprelBinary(t)
	root := repoRoot(t)
	work := t.TempDir()

	// 1. Stage 1: scan fixtures/outbox-crash -> Reliability Candidate v1 JSON.
	outboxDir := filepath.Join(root, "fixtures", "outbox-crash")
	scanJSONPath := filepath.Join(work, "scan.json")
	stdout, stderr, code := runBin(t, bin, "scan", "--target", outboxDir, "--provider", "mock", "--out", scanJSONPath, "--json")
	if code != schema.ExitPass {
		t.Fatalf("scan failed (exit %d): stderr=%s stdout=%s", code, stderr, stdout)
	}
	var scanRep schema.ScanReport
	if err := json.Unmarshal([]byte(stdout), &scanRep); err != nil {
		t.Fatalf("parse scan stdout JSON: %v", err)
	}
	if len(scanRep.Candidates) == 0 {
		t.Fatal("expected at least one candidate from outbox-crash scan")
	}

	// 2. Stage 2: verify directly from Stage 1 scan report -> confirmed (exit 1) on buggy, refuted (exit 0) on fixed.
	verdictBuggyPath := filepath.Join(work, "verdict-buggy.json")
	stdout, stderr, code = runBin(t, bin, "verify", "--scan", scanJSONPath, "--target", outboxDir, "--mode", "buggy", "--out", verdictBuggyPath, "--json")
	if code != schema.ExitConfirmed {
		t.Fatalf("verify buggy from scan expected exit 1, got %d: stderr=%s stdout=%s", code, stderr, stdout)
	}
	var vBuggy schema.Verdict
	if err := json.Unmarshal([]byte(stdout), &vBuggy); err != nil || vBuggy.Status != schema.StatusConfirmed {
		t.Fatalf("unexpected buggy verdict: err=%v verdict=%+v", err, vBuggy)
	}

	stdout, stderr, code = runBin(t, bin, "verify", "--scan", scanJSONPath, "--target", outboxDir, "--mode", "fixed", "--json")
	if code != schema.ExitPass {
		t.Fatalf("verify fixed from scan expected exit 0, got %d: stderr=%s stdout=%s", code, stderr, stdout)
	}

	// 3. Stage 2: shrink a bloated cassette + export fault-cassette Schema 1 JSON.
	bloatedPath := filepath.Join(work, "bloated.json")
	bloated := &schema.Cassette{
		Schema:  1,
		ID:      "cas-e2e-outbox",
		Fixture: "outbox-crash",
		Target:  &schema.TargetSpec{Path: outboxDir, Mode: "buggy"},
		Oracle: &schema.OracleSpec{
			Invariant:             "at_most_once_delivery",
			RequireFaultTriggered: true,
		},
		Steps: []schema.Step{
			{Op: "noop"},
			{Op: "enqueue", Key: "noise", Value: "x"},
			{Op: "enqueue", Key: "msg-1", Value: "order-1"},
			{Op: "fault", Kind: "sigkill", At: "after_deliver_before_commit"},
			{Op: "deliver"},
			{Op: "noop"},
			{Op: "restart"},
			{Op: "deliver"},
		},
	}
	rawBloated, _ := schema.MarshalCassette(bloated)
	if err := os.WriteFile(bloatedPath, rawBloated, 0o644); err != nil {
		t.Fatal(err)
	}

	shrunkPath := filepath.Join(work, "shrunk.json")
	schema1Path := filepath.Join(work, "schema1.json")
	stdout, stderr, code = runBin(t, bin, "shrink", "--cassette", bloatedPath, "--target", outboxDir, "--mode", "buggy",
		"--out", shrunkPath, "--export-schema1", schema1Path, "--json")
	if code != schema.ExitConfirmed {
		t.Fatalf("shrink expected exit 1 (confirmed), got %d: stderr=%s stdout=%s", code, stderr, stdout)
	}
	rawS1, err := os.ReadFile(schema1Path)
	if err != nil {
		t.Fatalf("read exported schema1: %v", err)
	}
	if _, err := schema.ParseSchema1(rawS1); err != nil {
		t.Fatalf("exported Schema 1 failed strict ParseSchema1: %v", err)
	}

	// Verify Schema 1 bidirectional replay directly via CLI!
	stdout, stderr, code = runBin(t, bin, "replay", "--cassette", schema1Path, "--target", outboxDir, "--mode", "buggy", "--json")
	if code != schema.ExitConfirmed {
		t.Fatalf("replay Schema 1 on buggy expected exit 1, got %d: stderr=%s stdout=%s", code, stderr, stdout)
	}
	stdout, stderr, code = runBin(t, bin, "replay", "--cassette", schema1Path, "--target", outboxDir, "--mode", "fixed", "--json")
	if code != schema.ExitPass {
		t.Fatalf("replay Schema 1 on fixed expected exit 0, got %d: stderr=%s stdout=%s", code, stderr, stdout)
	}

	// 4. Stage 2: emit standalone Go regression test and PROVE it compiles, fails on buggy, and passes on fixed!
	reproModDir := filepath.Join(work, "repro-mod")
	if err := os.MkdirAll(reproModDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(reproModDir, "go.mod"), []byte("module example.com/repro\n\ngo 1.24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	emittedTestPath := filepath.Join(reproModDir, "outbox_regression_test.go")
	stdout, stderr, code = runBin(t, bin, "replay", "--cassette", shrunkPath, "--target", outboxDir, "--mode", "buggy",
		"--emit-test", emittedTestPath, "--test-pkg", "repro_test", "--json")
	if code != schema.ExitConfirmed {
		t.Fatalf("replay --emit-test expected exit 1, got %d: stderr=%s stdout=%s", code, stderr, stdout)
	}

	// Run generated Go test against buggy -> MUST compile and FAIL!
	goTestBuggy := exec.Command("go", "test", "-count=1", "-v", "./...")
	goTestBuggy.Dir = reproModDir
	goTestBuggy.Env = append(os.Environ(), "GOPROXY=off", "DEEPREL_BIN="+bin, "DEEPREL_TARGET="+outboxDir, "DEEPREL_MODE=buggy")
	outBuggyTest, errBuggyTest := goTestBuggy.CombinedOutput()
	if errBuggyTest == nil {
		t.Fatalf("expected emitted Go regression test to FAIL on buggy mode, but it passed:\n%s", string(outBuggyTest))
	}
	if !strings.Contains(string(outBuggyTest), "reliability regression reproduced") {
		t.Fatalf("emitted Go test failed for unexpected reason (must compile and reproduce regression):\n%s", string(outBuggyTest))
	}

	// Run SAME generated Go test against fixed -> MUST compile and PASS!
	goTestFixed := exec.Command("go", "test", "-count=1", "-v", "./...")
	goTestFixed.Dir = reproModDir
	goTestFixed.Env = append(os.Environ(), "GOPROXY=off", "DEEPREL_BIN="+bin, "DEEPREL_TARGET="+outboxDir, "DEEPREL_MODE=fixed")
	outFixedTest, errFixedTest := goTestFixed.CombinedOutput()
	if errFixedTest != nil {
		t.Fatalf("expected emitted Go regression test to PASS on fixed mode, got %v:\n%s", errFixedTest, string(outFixedTest))
	}

	// 5. Stage 3: `deeprel fix` on an isolated workspace copy (with CLI provider: iter 1 bad -> reverted, iter 2 good -> kept).
	isolatedOutbox := copyFixtureModule(t, "outbox-crash")
	counterFile := filepath.Join(work, "iter.count")
	fixerScript := filepath.Join(work, "bad-then-good-fixer.sh")
	scriptBody := `#!/bin/sh
cat >/dev/null
COUNT=0
if [ -f "` + counterFile + `" ]; then
  COUNT=$(cat "` + counterFile + `")
fi
COUNT=$((COUNT + 1))
printf '%s' "$COUNT" > "` + counterFile + `"
if [ "$COUNT" -eq 1 ]; then
  printf '%s' '{"summary":"iter1 bad cosmetic patch","edits":[{"path":"main.go","old_text":"// deliverBuggy emits","new_text":"// deliverBuggy cosmetic"}]}'
else
  printf '%s' '{"summary":"iter2 staged reconciliation fix","edits":[{"path":"main.go","old_text":"\t\treturn deliverBuggy(stateDir)","new_text":"\t\treturn deliverFixed(stateDir)"},{"path":"main.go","old_text":"\t\t// Buggy restart simply reloads outbox without reconciling external receiver receipts.\n\t\t_, err := loadOutbox(stateDir)\n\t\treturn err","new_text":"\t\treturn reconcileStaged(stateDir)"}]}'
fi
`
	if err := os.WriteFile(fixerScript, []byte(scriptBody), 0o755); err != nil {
		t.Fatal(err)
	}

	fixReportPath := filepath.Join(work, "fix.json")
	stdout, stderr, code = runBin(t, bin, "fix", "--target", isolatedOutbox, "--cassette", shrunkPath,
		"--provider", "cli", "--cli-cmd", fixerScript, "--max-iters", "2", "--out", fixReportPath, "--json")
	if code != schema.ExitPass {
		t.Fatalf("deeprel fix expected exit 0, got %d: stderr=%s stdout=%s", code, stderr, stdout)
	}
	var fixRep schema.FixReport
	if err := json.Unmarshal([]byte(stdout), &fixRep); err != nil {
		t.Fatalf("parse fix stdout JSON: %v", err)
	}
	if !fixRep.Succeeded || !fixRep.Applied || len(fixRep.Iterations) != 2 ||
		fixRep.Iterations[0].Action != "reverted" || fixRep.Iterations[1].Action != "kept" {
		t.Fatalf("expected [reverted, kept] applied fix, got %+v", fixRep)
	}

	// Replaying the shrunk cassette against the patched isolatedOutbox (even with --mode buggy!) now passes (exit 0)!
	verdictAfterFixPath := filepath.Join(work, "verdict-after-fix.json")
	stdout, stderr, code = runBin(t, bin, "replay", "--cassette", shrunkPath, "--target", isolatedOutbox, "--mode", "buggy",
		"--out", verdictAfterFixPath, "--json")
	if code != schema.ExitPass {
		t.Fatalf("replay after fix expected exit 0 (refuted), got %d: stderr=%s stdout=%s", code, stderr, stdout)
	}

	// 6. Report aggregation across scan + verdicts + fix.
	stdout, stderr, code = runBin(t, bin, "report", "--scan", scanJSONPath,
		"--verdict", verdictBuggyPath, "--verdict", verdictAfterFixPath, "--fix", fixReportPath, "--json")
	if code != schema.ExitPass {
		t.Fatalf("report after successful fix expected exit 0, got %d: stderr=%s stdout=%s", code, stderr, stdout)
	}
	var summary schema.SummaryReport
	if err := json.Unmarshal([]byte(stdout), &summary); err != nil {
		t.Fatalf("parse summary report JSON: %v", err)
	}
	if summary.ConfirmedCount != 1 || summary.RefutedCount != 1 || summary.Fix == nil || !summary.Fix.Succeeded {
		t.Fatalf("unexpected aggregated summary report: %+v", summary)
	}
}

func TestAllThreeFixturesCLIExitCodesAndFailClosedInputs(t *testing.T) {
	bin := buildDeeprelBinary(t)
	root := repoRoot(t)
	work := t.TempDir()

	// All 3 fixtures verified via CLI: buggy -> 1, fixed -> 0, noop -> 3.
	fixtures := []struct {
		name  string
		dir   string
		steps []schema.Step
		inv   string
	}{
		{
			name: "outbox-crash",
			dir:  filepath.Join(root, "fixtures", "outbox-crash"),
			inv:  "at_most_once_delivery",
			steps: []schema.Step{
				{Op: "enqueue", Key: "m1", Value: "v1"},
				{Op: "fault", Kind: "sigkill", At: "after_deliver_before_commit"},
				{Op: "deliver"},
				{Op: "restart"},
				{Op: "deliver"},
			},
		},
		{
			name: "retry-store",
			dir:  filepath.Join(root, "fixtures", "retry-store"),
			inv:  "idempotent_apply_and_durable_state",
			steps: []schema.Step{
				{Op: "apply", Key: "tx-1", Value: "100"},
				{Op: "fault", Kind: "partial_write", At: "mid_state_write", Bytes: 12},
				{Op: "apply", Key: "tx-2", Value: "50"},
				{Op: "restart"},
			},
		},
		{
			name: "restore-fence",
			dir:  filepath.Join(root, "fixtures", "restore-fence"),
			inv:  "monotonic_generation_fence",
			steps: []schema.Step{
				{Op: "acquire", Key: "node-a", Generation: 1},
				{Op: "snapshot"},
				{Op: "acquire", Key: "node-b", Generation: 2},
				{Op: "restore"},
				{Op: "write", Key: "node-a", Value: "stale", Generation: 1},
			},
		},
	}

	for _, fx := range fixtures {
		t.Run(fx.name, func(t *testing.T) {
			casPath := filepath.Join(work, fx.name+".json")
			raw, _ := schema.MarshalCassette(&schema.Cassette{
				Schema:  1,
				Fixture: fx.name,
				Oracle:  &schema.OracleSpec{Invariant: fx.inv},
				Steps:   fx.steps,
			})
			if err := os.WriteFile(casPath, raw, 0o644); err != nil {
				t.Fatal(err)
			}
			_, stderr, code := runBin(t, bin, "verify", "--cassette", casPath, "--target", fx.dir, "--mode", "buggy", "--json")
			if code != schema.ExitConfirmed {
				t.Fatalf("%s buggy expected exit 1, got %d (stderr=%s)", fx.name, code, stderr)
			}
			_, stderr, code = runBin(t, bin, "verify", "--cassette", casPath, "--target", fx.dir, "--mode", "fixed", "--json")
			if code != schema.ExitPass {
				t.Fatalf("%s fixed expected exit 0, got %d (stderr=%s)", fx.name, code, stderr)
			}

			// Non-exercised noop trace -> exit 3 (inconclusive).
			noopPath := filepath.Join(work, fx.name+"-noop.json")
			rawNoop, _ := schema.MarshalCassette(&schema.Cassette{
				Schema: 1,
				Oracle: &schema.OracleSpec{Invariant: fx.inv},
				Steps:  []schema.Step{{Op: "noop"}},
			})
			if err := os.WriteFile(noopPath, rawNoop, 0o644); err != nil {
				t.Fatal(err)
			}
			_, stderr, code = runBin(t, bin, "verify", "--cassette", noopPath, "--target", fx.dir, "--mode", "buggy", "--json")
			if code != schema.ExitInconclusive {
				t.Fatalf("%s noop expected exit 3 (inconclusive), got %d (stderr=%s)", fx.name, code, stderr)
			}
		})
	}

	// Fail-closed malformed/duplicate-key/oversized/unknown-schema/path-traversal cassettes -> ALWAYS exit 2.
	badInputs := map[string][]byte{
		"malformed.json":      []byte(`{bad`),
		"dupkey.json":         []byte(`{"schema":1,"schema":1,"steps":[{"op":"deliver"}]}`),
		"unknown-schema.json": []byte(`{"schema":9,"steps":[{"op":"deliver"}]}`),
		"traversal.json":      []byte(`{"schema":1,"steps":[{"op":"fault","kind":"truncate","path":"../../etc/passwd","bytes":1}]}`),
		"oversized.json":      append(append([]byte(`{"schema":1,"steps":[{"op":"x","value":"`), bytes.Repeat([]byte("a"), schema.MaxCassetteBytes)...), []byte(`"}]}`)...),
	}
	outboxDir := filepath.Join(root, "fixtures", "outbox-crash")
	for name, content := range badInputs {
		t.Run("fail_closed_"+name, func(t *testing.T) {
			p := filepath.Join(work, name)
			if err := os.WriteFile(p, content, 0o644); err != nil {
				t.Fatal(err)
			}
			_, _, code := runBin(t, bin, "verify", "--cassette", p, "--target", outboxDir, "--json")
			if code != schema.ExitError {
				t.Fatalf("%s expected fail-closed exit 2, got %d", name, code)
			}
		})
	}
}

func TestOutputWriteErrorsReturnExit2(t *testing.T) {
	bin := buildDeeprelBinary(t)
	root := repoRoot(t)
	work := t.TempDir()
	outboxDir := filepath.Join(root, "fixtures", "outbox-crash")

	casPath := filepath.Join(work, "cas.json")
	raw, _ := schema.MarshalCassette(&schema.Cassette{
		Schema: 1,
		Oracle: &schema.OracleSpec{Invariant: "at_most_once_delivery"},
		Steps: []schema.Step{
			{Op: "enqueue", Key: "m1", Value: "v1"},
			{Op: "fault", Kind: "sigkill", At: "after_deliver_before_commit"},
			{Op: "deliver"},
			{Op: "restart"},
			{Op: "deliver"},
		},
	})
	if err := os.WriteFile(casPath, raw, 0o644); err != nil {
		t.Fatal(err)
	}

	// Check /dev/full for both fixed (would be 0) and buggy (would be 1) -> BOTH MUST exit 2!
	if devFull, err := os.OpenFile("/dev/full", os.O_WRONLY, 0); err == nil {
		devFull.Close()
		for _, mode := range []string{"fixed", "buggy"} {
			t.Run("dev_full_"+mode, func(t *testing.T) {
				f, err := os.OpenFile("/dev/full", os.O_WRONLY, 0)
				if err != nil {
					t.Fatal(err)
				}
				defer f.Close()
				var stderr bytes.Buffer
				cmd := exec.Command(bin, "verify", "--cassette", casPath, "--target", outboxDir, "--mode", mode, "--json")
				cmd.Stdout = f
				cmd.Stderr = &stderr
				err = cmd.Run()
				var ee *exec.ExitError
				if !errors.As(err, &ee) || ee.ExitCode() != schema.ExitError {
					t.Fatalf("/dev/full (%s) expected exit 2, got err=%v stderr=%s", mode, err, stderr.String())
				}
				if !strings.Contains(stderr.String(), "output write error") {
					t.Fatalf("expected output write diagnostic on stderr, got %q", stderr.String())
				}
			})
		}
	}

	// Check closed stdout pipe (EPIPE) for both fixed and buggy -> BOTH MUST exit 2!
	for _, mode := range []string{"fixed", "buggy"} {
		t.Run("closed_pipe_"+mode, func(t *testing.T) {
			r, w, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			_ = r.Close() // close read end before writing so stdout hits EPIPE
			defer w.Close()

			var stderr bytes.Buffer
			cmd := exec.Command(bin, "verify", "--cassette", casPath, "--target", outboxDir, "--mode", mode, "--json")
			cmd.Stdout = w
			cmd.Stderr = &stderr
			err = cmd.Run()
			var ee *exec.ExitError
			if !errors.As(err, &ee) || ee.ExitCode() != schema.ExitError {
				t.Fatalf("closed pipe (%s) expected exit 2, got err=%v stderr=%s", mode, err, stderr.String())
			}
			if !strings.Contains(stderr.String(), "output write error") {
				t.Fatalf("expected output write diagnostic on stderr, got %q", stderr.String())
			}
		})
	}
}
