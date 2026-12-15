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

func TestReviewRegressionControlsCLI(t *testing.T) {
	bin := buildDeeprelBinary(t)
	root := repoRoot(t)
	work := t.TempDir()
	outboxDir := filepath.Join(root, "fixtures", "outbox-crash")

	validCasPath := filepath.Join(work, "valid.json")
	rawValid, _ := schema.MarshalCassette(&schema.Cassette{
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
	if err := os.WriteFile(validCasPath, rawValid, 0o644); err != nil {
		t.Fatal(err)
	}

	// Blocker 5(b): extra positional args MUST fail closed with exit 2 across ALL 6 subcommands.
	refutedPath := filepath.Join(work, "refuted.json")
	confirmedPath := filepath.Join(work, "confirmed.json")
	if err := os.WriteFile(refutedPath, []byte(`{"schema":1,"kind":"reliability-verdict","status":"refuted","exit_code":0,"summary":"ok"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(confirmedPath, []byte(`{"schema":1,"kind":"reliability-verdict","status":"confirmed","exit_code":1,"summary":"fail"}`), 0o644); err != nil {
		t.Fatal(err)
	}

	extraArgCases := [][]string{
		{"scan", outboxDir, "--provider", "mock"},
		{"verify", "--cassette", validCasPath, "--target", outboxDir, "extra-arg"},
		{"shrink", "--cassette", validCasPath, "--target", outboxDir, "extra-arg"},
		{"replay", "--cassette", validCasPath, "--target", outboxDir, "extra-arg"},
		{"fix", "--target", outboxDir, "--cassette", validCasPath, "extra-arg"},
		{"report", "--verdict", refutedPath, confirmedPath},
	}
	for _, args := range extraArgCases {
		t.Run("extra_positional_"+args[0], func(t *testing.T) {
			_, _, code := runBin(t, bin, args...)
			if code != schema.ExitError {
				t.Fatalf("expected exit 2 for extra positional args %v, got %d", args, code)
			}
		})
	}

	// Blocker 5(a): wrong-case keys and unknown fields in --scan, --verdict, --fix MUST exit 2.
	strictDocCases := []struct {
		name string
		flag string
		body string
		cmd  string
	}{
		{"report_verdict_wrong_case", "--verdict", `{"schema":1,"kind":"reliability-verdict","Status":"refuted","exit_code":0}`, "report"},
		{"report_verdict_unknown_field", "--verdict", `{"schema":1,"kind":"reliability-verdict","status":"refuted","extra":1}`, "report"},
		{"report_scan_unknown_field", "--scan", `{"schema":1,"kind":"reliability-scan","extra":1,"candidates":[]}`, "report"},
		{"report_fix_wrong_case", "--fix", `{"schema":1,"kind":"reliability-fix-report","Succeeded":true}`, "report"},
		{"verify_scan_unknown_field", "--scan", `{"schema":1,"kind":"reliability-scan","extra":1,"candidates":[]}`, "verify"},
	}
	for _, tc := range strictDocCases {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(work, tc.name+".json")
			if err := os.WriteFile(p, []byte(tc.body), 0o644); err != nil {
				t.Fatal(err)
			}
			args := []string{tc.cmd, tc.flag, p}
			if tc.cmd == "verify" {
				args = append(args, "--target", outboxDir)
			}
			_, _, code := runBin(t, bin, args...)
			if code != schema.ExitError {
				t.Fatalf("%s expected exit 2, got %d", tc.name, code)
			}
		})
	}

	// Blocker 6: compact cassette with excessive duplicate step.count MUST fail closed with exit 2.
	t.Run("excessive_duplicate_count_fails_closed", func(t *testing.T) {
		p := filepath.Join(work, "dup-bomb.json")
		if err := os.WriteFile(p, []byte(`{"schema":1,"steps":[{"op":"enqueue","key":"k1","value":"v"},{"op":"fault","kind":"duplicate","count":9999999}]}`), 0o644); err != nil {
			t.Fatal(err)
		}
		_, _, code := runBin(t, bin, "verify", "--cassette", p, "--target", outboxDir, "--json")
		if code != schema.ExitError {
			t.Fatalf("duplicate bomb expected exit 2, got %d", code)
		}
	})

	// Blocker 7: lowercase --test-name foo emits valid func TestFoo(t *testing.T) and passes go test on fixed.
	t.Run("lowercase_test_name_runs_go_test", func(t *testing.T) {
		modDir := filepath.Join(work, "lowercase-test-mod")
		if err := os.MkdirAll(modDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(modDir, "go.mod"), []byte("module example.com/lowername\n\ngo 1.24\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		testPath := filepath.Join(modDir, "foo_test.go")
		_, stderr, code := runBin(t, bin, "replay", "--cassette", validCasPath, "--target", outboxDir, "--mode", "fixed",
			"--emit-test", testPath, "--test-pkg", "lower_test", "--test-name", "foo", "--json")
		if code != schema.ExitPass {
			t.Fatalf("replay --emit-test --test-name foo expected exit 0, got %d (stderr=%s)", code, stderr)
		}
		cmd := exec.Command("go", "test", "-count=1", "-v", "./...")
		cmd.Dir = modDir
		cmd.Env = append(os.Environ(), "GOPROXY=off", "GOSUMDB=off", "DEEPREL_BIN="+bin, "DEEPREL_TARGET="+outboxDir, "DEEPREL_MODE=fixed")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("emitted test for --test-name foo failed go test: %v\n%s", err, string(out))
		}
	})

	// Blocker 4 via CLI: failing CLI fixer returns exit 2; inconclusive cassette returns exit 3.
	t.Run("fix_cli_exit_codes", func(t *testing.T) {
		badFixer := filepath.Join(work, "bad-fixer.sh")
		if err := os.WriteFile(badFixer, []byte("#!/bin/sh\nexit 1\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		_, _, code := runBin(t, bin, "fix", "--target", outboxDir, "--cassette", validCasPath,
			"--provider", "cli", "--cli-cmd", badFixer, "--max-iters", "1", "--dry-run", "--json")
		if code != schema.ExitError {
			t.Fatalf("failing CLI fixer expected exit 2, got %d", code)
		}

		noopCasPath := filepath.Join(work, "noop.json")
		rawNoop, _ := schema.MarshalCassette(&schema.Cassette{
			Schema: 1,
			Oracle: &schema.OracleSpec{Invariant: "at_most_once_delivery"},
			Steps:  []schema.Step{{Op: "noop"}},
		})
		if err := os.WriteFile(noopCasPath, rawNoop, 0o644); err != nil {
			t.Fatal(err)
		}
		_, _, code = runBin(t, bin, "fix", "--target", outboxDir, "--cassette", noopCasPath,
			"--provider", "mock", "--max-iters", "1", "--dry-run", "--json")
		if code != schema.ExitInconclusive {
			t.Fatalf("inconclusive cassette in fix expected exit 3, got %d", code)
		}
	})

	// Polyglot scan CLI flags: --include, --scanner-cmd, --provider-env, and conflicting flags fail closed.
	t.Run("scan_polyglot_cli_flags", func(t *testing.T) {
		polyDir := t.TempDir()
		if err := os.MkdirAll(filepath.Join(polyDir, "systemd"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(polyDir, "systemd", "svc.service"), []byte("[Unit]\nDescription=demo\n[Service]\nType=oneshot\nExecStart=/bin/true\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(polyDir, "other.toml"), []byte("fsync = off\n"), 0o644); err != nil {
			t.Fatal(err)
		}

		scannerScript := filepath.Join(work, "poly-scanner.sh")
		if err := os.WriteFile(scannerScript, []byte("#!/bin/sh\ncat >/dev/null\nprintf '{\"candidates\":[{\"class\":\"stale-restore-reopen\",\"title\":\"CLI polyglot finding\",\"summary\":\"Found via CLI\",\"severity\":\"medium\",\"confidence\":0.81,\"locations\":[{\"file\":\"systemd/svc.service\",\"line\":4,\"symbol\":\"[Service]\"}]}]}'\n"), 0o755); err != nil {
			t.Fatal(err)
		}

		outScan := filepath.Join(work, "poly-scan.json")
		stdout, stderr, code := runBin(t, bin, "scan",
			"--target", polyDir,
			"--include", "systemd/",
			"--provider", "cli",
			"--scanner-cmd", scannerScript,
			"--timeout", "15s",
			"--out", outScan,
			"--json",
		)
		if code != schema.ExitPass {
			t.Fatalf("polyglot scan --scanner-cmd expected exit 0, got %d (stderr=%s stdout=%s)", code, stderr, stdout)
		}
		rep, err := schema.ParseScanReport([]byte(stdout))
		if err != nil {
			t.Fatalf("ParseScanReport on CLI output failed: %v", err)
		}
		if rep.Stats.FilesScanned != 1 || rep.Stats.SystemdFilesScanned != 1 || len(rep.Includes) != 1 {
			t.Fatalf("unexpected polyglot CLI scan stats: %+v", rep.Stats)
		}

		// Conflicting --scanner-cmd and --cli-cmd MUST fail closed with exit 2.
		_, _, code = runBin(t, bin, "scan", "--target", polyDir, "--provider", "cli", "--scanner-cmd", scannerScript, "--cli-cmd", "/bin/true")
		if code != schema.ExitError {
			t.Fatalf("conflicting --scanner-cmd and --cli-cmd expected exit 2, got %d", code)
		}
	})
}

func TestInitTargetAndGenericAdaptersCLIE2E(t *testing.T) {
	bin := buildDeeprelBinary(t)
	work := t.TempDir()

	// 1. Synthetic Go CLI repo: init-target -> verify (buggy=1, fixed=0) -> shrink (1-minimal + Schema 1) -> replay -> emit-test!
	t.Run("cli_init_verify_shrink_replay_emit_test", func(t *testing.T) {
		repo := filepath.Join(work, "cli-repo")
		if err := os.MkdirAll(repo, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(repo, "go.mod"), []byte("module example.com/e2ecli\n\ngo 1.24\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		cliSrc := `package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

type rec struct {
	ID    string ` + "`json:\"id\"`" + `
	Value string ` + "`json:\"value\"`" + `
}

func main() {
	mode := flag.String("mode", "buggy", "mode")
	op := flag.String("op", "apply", "op")
	key := flag.String("key", "", "key")
	val := flag.String("value", "", "value")
	flag.Parse()

	dir := os.Getenv("DEEPREL_STATE_DIR")
	if dir == "" {
		dir = "."
	}
	if *op != "apply" {
		return
	}
	lockPath := filepath.Join(dir, "app.lock")
	if raw, err := os.ReadFile(lockPath); err == nil {
		if *mode == "buggy" {
			fmt.Fprintln(os.Stderr, "lock exists")
			os.Exit(1)
		}
		pid, convErr := strconv.Atoi(strings.TrimSpace(string(raw)))
		if convErr != nil || pid <= 0 || errors.Is(syscall.Kill(pid, 0), syscall.ESRCH) {
			_ = os.Remove(lockPath)
		}
	}
	_ = os.WriteFile(lockPath, []byte(strconv.Itoa(os.Getpid())+"\n"), 0o644)
	defer os.Remove(lockPath)

	logPath := filepath.Join(dir, "events.jsonl")
	if *mode == "fixed" {
		if raw, err := os.ReadFile(logPath); err == nil {
			var keep []string
			for _, line := range strings.Split(string(raw), "\n") {
				s := strings.TrimSpace(line)
				if s == "" {
					continue
				}
				var r rec
				if json.Unmarshal([]byte(s), &r) == nil && r.ID != "" {
					keep = append(keep, s)
				}
			}
			_ = os.WriteFile(logPath, []byte(strings.Join(keep, "\n")+"\n"), 0o644)
		}
	}
	seen := map[string]bool{}
	if f, err := os.Open(logPath); err == nil {
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			var r rec
			if json.Unmarshal([]byte(strings.TrimSpace(sc.Text())), &r) == nil && r.ID != "" {
				seen[r.ID] = true
			}
		}
		_ = f.Close()
	}
	if *mode == "fixed" && seen[*key] {
		return
	}
	line, _ := json.Marshal(rec{ID: *key, Value: *val})
	f, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	_, _ = f.Write(append(line, '\n'))
	_ = f.Sync()
	_ = f.Close()
}
`
		if err := os.WriteFile(filepath.Join(repo, "main.go"), []byte(cliSrc), 0o644); err != nil {
			t.Fatal(err)
		}

		outDir := filepath.Join(work, "cli-scaffold")
		stdout, stderr, code := runBin(t, bin, "init-target",
			"--repo", repo,
			"--out", outDir,
			"--state-files", "events.jsonl:jsonl:id",
			"--lock-path", "app.lock",
			"--json",
		)
		if code != schema.ExitPass {
			t.Fatalf("init-target cli expected exit 0, got %d: stderr=%s stdout=%s", code, stderr, stdout)
		}
		initRep, err := schema.ParseInitTargetReport([]byte(stdout))
		if err != nil {
			t.Fatalf("ParseInitTargetReport: %v", err)
		}
		if initRep.Adapter != schema.TargetAdapterCLI || initRep.DetectedFrom != "go-main-cli" {
			t.Fatalf("unexpected init report: %+v", initRep)
		}

		// Verify all generated starter cassettes against both buggy (exit 1) and fixed (exit 0) via --target <outDir>!
		for _, casName := range []string{"duplicate-retry.json", "partial-write.json", "stale-lock.json"} {
			casPath := filepath.Join(outDir, "cassettes", casName)
			_, stderr, code = runBin(t, bin, "verify", "--target", outDir, "--cassette", casPath, "--mode", "buggy", "--json")
			if code != schema.ExitConfirmed {
				t.Fatalf("verify %s buggy expected exit 1, got %d (stderr=%s)", casName, code, stderr)
			}
			_, stderr, code = runBin(t, bin, "verify", "--target", outDir, "--cassette", casPath, "--mode", "fixed", "--json")
			if code != schema.ExitPass {
				t.Fatalf("verify %s fixed expected exit 0, got %d (stderr=%s)", casName, code, stderr)
			}
		}

		// Shrink a bloated cassette -> 1-minimal + Schema 1 export + replay + emit-test!
		bloatedPath := filepath.Join(work, "cli-bloated.json")
		rawBloated, _ := schema.MarshalCassette(&schema.Cassette{
			Schema: 1,
			ID:     "cli-bloated",
			Oracle: &schema.OracleSpec{Invariant: "target_contract", RequireFaultTriggered: true},
			Steps: []schema.Step{
				{Op: "noop"},
				{Op: "apply", Key: "noise", Value: "1"},
				{Op: "apply", Key: "req-1", Value: "100"},
				{Op: "fault", Kind: "duplicate", Count: 2},
				{Op: "noop"},
			},
		})
		if err := os.WriteFile(bloatedPath, rawBloated, 0o644); err != nil {
			t.Fatal(err)
		}

		shrunkPath := filepath.Join(work, "cli-shrunk.json")
		schema1Path := filepath.Join(work, "cli-schema1.json")
		stdout, stderr, code = runBin(t, bin, "shrink",
			"--target", initRep.ManifestPath,
			"--cassette", bloatedPath,
			"--mode", "buggy",
			"--out", shrunkPath,
			"--export-schema1", schema1Path,
			"--json",
		)
		if code != schema.ExitConfirmed {
			t.Fatalf("shrink cli expected exit 1, got %d: stderr=%s stdout=%s", code, stderr, stdout)
		}
		verdict, err := schema.ParseVerdict([]byte(stdout))
		if err != nil {
			t.Fatalf("ParseVerdict shrink: %v", err)
		}
		if verdict.Shrink == nil || !verdict.Shrink.OneMinimal || verdict.Shrink.ShrunkSteps != 2 {
			t.Fatalf("expected 1-minimal 2-step shrink stats, got %+v", verdict.Shrink)
		}

		// Exported Schema 1 replays deterministically against manifest target: buggy=1, fixed=0.
		_, stderr, code = runBin(t, bin, "replay", "--target", initRep.ManifestPath, "--cassette", schema1Path, "--mode", "buggy", "--json")
		if code != schema.ExitConfirmed {
			t.Fatalf("replay Schema 1 buggy expected exit 1, got %d (stderr=%s)", code, stderr)
		}
		_, stderr, code = runBin(t, bin, "replay", "--target", initRep.ManifestPath, "--cassette", schema1Path, "--mode", "fixed", "--json")
		if code != schema.ExitPass {
			t.Fatalf("replay Schema 1 fixed expected exit 0, got %d (stderr=%s)", code, stderr)
		}

		// Emitted Go regression test compiles, fails on buggy, passes on fixed!
		reproMod := filepath.Join(work, "cli-repro-mod")
		if err := os.MkdirAll(reproMod, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(reproMod, "go.mod"), []byte("module example.com/clirepro\n\ngo 1.24\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		emittedTest := filepath.Join(reproMod, "cli_regression_test.go")
		_, stderr, code = runBin(t, bin, "replay", "--target", initRep.ManifestPath, "--cassette", shrunkPath, "--mode", "buggy",
			"--emit-test", emittedTest, "--test-pkg", "clirepro_test", "--json")
		if code != schema.ExitConfirmed {
			t.Fatalf("replay --emit-test expected exit 1, got %d (stderr=%s)", code, stderr)
		}
		goTestBuggy := exec.Command("go", "test", "-count=1", "-v", "./...")
		goTestBuggy.Dir = reproMod
		goTestBuggy.Env = append(os.Environ(), "GOPROXY=off", "GOSUMDB=off", "DEEPREL_BIN="+bin, "DEEPREL_TARGET="+initRep.ManifestPath, "DEEPREL_MODE=buggy")
		if out, err := goTestBuggy.CombinedOutput(); err == nil || !strings.Contains(string(out), "reliability regression reproduced") {
			t.Fatalf("expected emitted test to fail reproducing regression on buggy, err=%v out=%s", err, string(out))
		}
		goTestFixed := exec.Command("go", "test", "-count=1", "-v", "./...")
		goTestFixed.Dir = reproMod
		goTestFixed.Env = append(os.Environ(), "GOPROXY=off", "GOSUMDB=off", "DEEPREL_BIN="+bin, "DEEPREL_TARGET="+initRep.ManifestPath, "DEEPREL_MODE=fixed")
		if out, err := goTestFixed.CombinedOutput(); err != nil {
			t.Fatalf("expected emitted test to pass on fixed, err=%v out=%s", err, string(out))
		}
	})

	// 2. Synthetic Go HTTP repo: auto-detected HTTP -> init-target -> verify -> shrink -> Schema 1 replay.
	t.Run("http_init_verify_shrink_replay", func(t *testing.T) {
		repo := filepath.Join(work, "http-repo")
		if err := os.MkdirAll(repo, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(repo, "go.mod"), []byte("module example.com/e2ehttp\n\ngo 1.24\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		httpSrc := `package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

type reqBody struct {
	Key   string ` + "`json:\"key\"`" + `
	Value string ` + "`json:\"value\"`" + `
}

type rec struct {
	ID    string ` + "`json:\"id\"`" + `
	Value string ` + "`json:\"value\"`" + `
}

func main() {
	mode := flag.String("mode", "buggy", "mode")
	flag.Parse()

	dir := os.Getenv("DEEPREL_STATE_DIR")
	if dir == "" {
		dir = "."
	}
	logPath := filepath.Join(dir, "events.jsonl")
	if *mode == "fixed" {
		if raw, err := os.ReadFile(logPath); err == nil {
			var keep []string
			for _, line := range strings.Split(string(raw), "\n") {
				s := strings.TrimSpace(line)
				if s == "" {
					continue
				}
				var r rec
				if json.Unmarshal([]byte(s), &r) == nil && r.ID != "" {
					keep = append(keep, s)
				}
			}
			_ = os.WriteFile(logPath, []byte(strings.Join(keep, "\n")+"\n"), 0o644)
		}
	}

	var mu sync.Mutex
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/apply", func(w http.ResponseWriter, r *http.Request) {
		var body reqBody
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		key := body.Key
		if h := r.Header.Get("Idempotency-Key"); h != "" {
			key = h
		}
		mu.Lock()
		defer mu.Unlock()
		seen := map[string]bool{}
		if f, err := os.Open(logPath); err == nil {
			sc := bufio.NewScanner(f)
			for sc.Scan() {
				var r rec
				if json.Unmarshal([]byte(strings.TrimSpace(sc.Text())), &r) == nil && r.ID != "" {
					seen[r.ID] = true
				}
			}
			_ = f.Close()
		}
		if *mode == "fixed" && seen[key] {
			w.WriteHeader(http.StatusOK)
			return
		}
		line, _ := json.Marshal(rec{ID: key, Value: body.Value})
		f, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		_, _ = f.Write(append(line, '\n'))
		_ = f.Sync()
		_ = f.Close()
		w.WriteHeader(http.StatusOK)
	})
	_ = http.ListenAndServe(os.Getenv("ADDR"), mux)
}
`
		if err := os.WriteFile(filepath.Join(repo, "main.go"), []byte(httpSrc), 0o644); err != nil {
			t.Fatal(err)
		}
		outDir := filepath.Join(work, "http-scaffold")
		stdout, stderr, code := runBin(t, bin, "init-target",
			"--repo", repo,
			"--out", outDir,
			"--state-files", "events.jsonl:jsonl:id",
			"--json",
		)
		if code != schema.ExitPass {
			t.Fatalf("init-target http expected exit 0, got %d: stderr=%s stdout=%s", code, stderr, stdout)
		}
		initRep, err := schema.ParseInitTargetReport([]byte(stdout))
		if err != nil {
			t.Fatalf("ParseInitTargetReport http: %v", err)
		}
		if initRep.Adapter != schema.TargetAdapterHTTP || initRep.DetectedFrom != "go-main-http" {
			t.Fatalf("unexpected http init report: %+v", initRep)
		}

		for _, casName := range []string{"duplicate-retry.json", "partial-write.json"} {
			casPath := filepath.Join(outDir, "cassettes", casName)
			_, stderr, code = runBin(t, bin, "verify", "--target", initRep.ManifestPath, "--cassette", casPath, "--mode", "buggy", "--json")
			if code != schema.ExitConfirmed {
				t.Fatalf("http verify %s buggy expected exit 1, got %d (stderr=%s)", casName, code, stderr)
			}
			_, stderr, code = runBin(t, bin, "verify", "--target", initRep.ManifestPath, "--cassette", casPath, "--mode", "fixed", "--json")
			if code != schema.ExitPass {
				t.Fatalf("http verify %s fixed expected exit 0, got %d (stderr=%s)", casName, code, stderr)
			}
		}

		s1Path := filepath.Join(work, "http-schema1.json")
		stdout, stderr, code = runBin(t, bin, "shrink",
			"--target", initRep.ManifestPath,
			"--cassette", filepath.Join(outDir, "cassettes", "partial-write.json"),
			"--mode", "buggy",
			"--export-schema1", s1Path,
			"--json",
		)
		if code != schema.ExitConfirmed {
			t.Fatalf("http shrink expected exit 1, got %d (stderr=%s stdout=%s)", code, stderr, stdout)
		}
		_, stderr, code = runBin(t, bin, "replay", "--target", initRep.ManifestPath, "--cassette", s1Path, "--mode", "buggy", "--json")
		if code != schema.ExitConfirmed {
			t.Fatalf("http Schema 1 buggy expected exit 1, got %d (stderr=%s)", code, stderr)
		}
		_, stderr, code = runBin(t, bin, "replay", "--target", initRep.ManifestPath, "--cassette", s1Path, "--mode", "fixed", "--json")
		if code != schema.ExitPass {
			t.Fatalf("http Schema 1 fixed expected exit 0, got %d (stderr=%s)", code, stderr)
		}
	})

	// 3. Synthetic Go test-only repo: auto-detected go-test -> init-target -> verify -> shrink -> Schema 1 replay.
	t.Run("go_test_init_verify_shrink_replay", func(t *testing.T) {
		repo := filepath.Join(work, "gotest-repo")
		if err := os.MkdirAll(repo, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(repo, "go.mod"), []byte("module example.com/e2egotest\n\ngo 1.24\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		testSrc := `package e2egotest

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestRecoverStore(t *testing.T) {
	dir := os.Getenv("DEEPREL_STATE_DIR")
	if dir == "" {
		dir = t.TempDir()
	}
	mode := os.Getenv("DEEPREL_MODE")
	if mode == "" {
		mode = "buggy"
	}
	p := filepath.Join(dir, "store.json")
	var doc map[string]int
	if raw, err := os.ReadFile(p); err == nil {
		if err := json.Unmarshal(raw, &doc); err != nil {
			if mode != "fixed" {
				t.Fatalf("corrupted store.json: %v", err)
			}
			doc = map[string]int{}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	if doc == nil {
		doc = map[string]int{}
	}
	doc["count"]++
	out, _ := json.Marshal(doc)
	if err := os.WriteFile(p, out, 0o644); err != nil {
		t.Fatal(err)
	}
}
`
		if err := os.WriteFile(filepath.Join(repo, "store_test.go"), []byte(testSrc), 0o644); err != nil {
			t.Fatal(err)
		}
		outDir := filepath.Join(work, "gotest-scaffold")
		stdout, stderr, code := runBin(t, bin, "init-target",
			"--repo", repo,
			"--out", outDir,
			"--state-files", "store.json:json",
			"--json",
		)
		if code != schema.ExitPass {
			t.Fatalf("init-target go-test expected exit 0, got %d: stderr=%s stdout=%s", code, stderr, stdout)
		}
		initRep, err := schema.ParseInitTargetReport([]byte(stdout))
		if err != nil {
			t.Fatalf("ParseInitTargetReport go-test: %v", err)
		}
		if initRep.Adapter != schema.TargetAdapterGoTest || initRep.DetectedFrom != "go-test-pkg" {
			t.Fatalf("unexpected go-test init report: %+v", initRep)
		}
		casPath := filepath.Join(outDir, "cassettes", "partial-write.json")
		_, stderr, code = runBin(t, bin, "verify", "--target", initRep.ManifestPath, "--cassette", casPath, "--mode", "buggy", "--json")
		if code != schema.ExitConfirmed {
			t.Fatalf("go-test verify buggy expected exit 1, got %d (stderr=%s)", code, stderr)
		}
		_, stderr, code = runBin(t, bin, "verify", "--target", initRep.ManifestPath, "--cassette", casPath, "--mode", "fixed", "--json")
		if code != schema.ExitPass {
			t.Fatalf("go-test verify fixed expected exit 0, got %d (stderr=%s)", code, stderr)
		}
		s1Path := filepath.Join(work, "gotest-schema1.json")
		_, stderr, code = runBin(t, bin, "shrink", "--target", initRep.ManifestPath, "--cassette", casPath, "--mode", "buggy",
			"--export-schema1", s1Path, "--json")
		if code != schema.ExitConfirmed {
			t.Fatalf("go-test shrink expected exit 1, got %d (stderr=%s)", code, stderr)
		}
		_, stderr, code = runBin(t, bin, "replay", "--target", initRep.ManifestPath, "--cassette", s1Path, "--mode", "buggy", "--json")
		if code != schema.ExitConfirmed {
			t.Fatalf("go-test Schema 1 buggy expected exit 1, got %d (stderr=%s)", code, stderr)
		}
		_, stderr, code = runBin(t, bin, "replay", "--target", initRep.ManifestPath, "--cassette", s1Path, "--mode", "fixed", "--json")
		if code != schema.ExitPass {
			t.Fatalf("go-test Schema 1 fixed expected exit 0, got %d (stderr=%s)", code, stderr)
		}
	})

	// 4. Non-Go executable script target via --cmd + fail-closed init-target guards!
	t.Run("shell_cli_and_fail_closed_init_target", func(t *testing.T) {
		repo := filepath.Join(work, "shell-repo")
		if err := os.MkdirAll(repo, 0o755); err != nil {
			t.Fatal(err)
		}
		script := `#!/bin/sh
set -eu
LOG="$DEEPREL_STATE_DIR/events.jsonl"
KEY="${DEEPREL_STEP_KEY:-k}"
VAL="${DEEPREL_STEP_VALUE:-1}"
if [ "${DEEPREL_MODE:-buggy}" = "fixed" ] && [ -f "$LOG" ] && grep -q "\"id\":\"$KEY\"" "$LOG"; then
  exit 0
fi
printf '{"id":"%s","val":"%s"}\n' "$KEY" "$VAL" >> "$LOG"
`
		if err := os.WriteFile(filepath.Join(repo, "worker.sh"), []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
		outDir := filepath.Join(work, "shell-scaffold")
		stdout, stderr, code := runBin(t, bin, "init-target",
			"--repo", repo,
			"--out", outDir,
			"--state-files", "events.jsonl:jsonl:id",
			"--json",
		)
		if code != schema.ExitPass {
			t.Fatalf("init-target shell expected exit 0, got %d: stderr=%s stdout=%s", code, stderr, stdout)
		}
		initRep, err := schema.ParseInitTargetReport([]byte(stdout))
		if err != nil {
			t.Fatalf("ParseInitTargetReport shell: %v", err)
		}
		if initRep.Adapter != schema.TargetAdapterCLI || initRep.DetectedFrom != "repo-executable" {
			t.Fatalf("expected repo-executable cli, got %+v", initRep)
		}
		dupCas := filepath.Join(outDir, "cassettes", "duplicate-retry.json")
		_, stderr, code = runBin(t, bin, "verify", "--target", initRep.ManifestPath, "--cassette", dupCas, "--mode", "buggy", "--json")
		if code != schema.ExitConfirmed {
			t.Fatalf("shell verify buggy expected exit 1, got %d (stderr=%s)", code, stderr)
		}
		_, stderr, code = runBin(t, bin, "verify", "--target", initRep.ManifestPath, "--cassette", dupCas, "--mode", "fixed", "--json")
		if code != schema.ExitPass {
			t.Fatalf("shell verify fixed expected exit 0, got %d (stderr=%s)", code, stderr)
		}

		// Refusing to overwrite without --force -> exit 2; with --force -> exit 0.
		_, _, code = runBin(t, bin, "init-target", "--repo", repo, "--out", outDir, "--json")
		if code != schema.ExitError {
			t.Fatalf("init-target overwrite without --force expected exit 2, got %d", code)
		}
		_, stderr, code = runBin(t, bin, "init-target", "--repo", repo, "--out", outDir, "--force", "--json")
		if code != schema.ExitPass {
			t.Fatalf("init-target with --force expected exit 0, got %d (stderr=%s)", code, stderr)
		}

		// Fail-closed validation checks: extra positional arg, non-loopback health URL, path traversal.
		badCalls := [][]string{
			{"init-target", "--repo", repo, "--out", filepath.Join(work, "bad1"), "extra-arg"},
			{"init-target", "--repo", repo, "--kind", "http", "--cmd", "./worker.sh", "--health-url", "http://example.com/healthz", "--out", filepath.Join(work, "bad2")},
			{"init-target", "--repo", repo, "--state-files", "../etc/passwd", "--out", filepath.Join(work, "bad3")},
			{"init-target", "--repo", repo, "--socket-path", "../bad.sock", "--out", filepath.Join(work, "bad4")},
			{"init-target", "--repo", repo, "--lock-path", "/tmp/abs.lock", "--out", filepath.Join(work, "bad5")},
		}
		for i, args := range badCalls {
			_, _, code = runBin(t, bin, args...)
			if code != schema.ExitError {
				t.Fatalf("bad init-target call[%d] (%v) expected exit 2, got %d", i, args, code)
			}
		}

		// Closed stdout pipe (EPIPE) on init-target MUST exit 2 with output write diagnostic.
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		_ = r.Close()
		defer w.Close()
		var errBuf bytes.Buffer
		cmd := exec.Command(bin, "init-target", "--repo", repo, "--out", filepath.Join(work, "epipe-out"), "--json")
		cmd.Stdout = w
		cmd.Stderr = &errBuf
		runErr := cmd.Run()
		var ee *exec.ExitError
		if !errors.As(runErr, &ee) || ee.ExitCode() != schema.ExitError {
			t.Fatalf("init-target EPIPE expected exit 2, got err=%v stderr=%s", runErr, errBuf.String())
		}
		if !strings.Contains(errBuf.String(), "output write error") {
			t.Fatalf("expected output write error on stderr, got %q", errBuf.String())
		}
	})

	// 5. Go CLI reading DEEPREL_MODE env var WITHOUT a --mode flag must NOT receive bogus --mode args.
	t.Run("go_cli_without_mode_flag_not_injected", func(t *testing.T) {
		repo := filepath.Join(work, "envmode-repo")
		if err := os.MkdirAll(repo, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(repo, "go.mod"), []byte("module example.com/envmode\n\ngo 1.24\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		src := `package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

func main() {
	op := flag.String("op", "apply", "op")
	key := flag.String("key", "", "key")
	val := flag.String("value", "", "value")
	flag.Parse()
	_ = op
	dir := os.Getenv("DEEPREL_STATE_DIR")
	logPath := filepath.Join(dir, "events.jsonl")
	mode := os.Getenv("DEEPREL_MODE")
	if raw, err := os.ReadFile(logPath); err == nil && mode == "fixed" && strings.Contains(string(raw), "\""+*key+"\"") {
		return
	}
	f, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	_, _ = fmt.Fprintf(f, "{\"id\":%q,\"val\":%q}\n", *key, *val)
	_ = f.Close()
}
`
		if err := os.WriteFile(filepath.Join(repo, "main.go"), []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
		outDir := filepath.Join(work, "envmode-scaffold")
		stdout, stderr, code := runBin(t, bin, "init-target", "--repo", repo, "--out", outDir, "--state-files", "events.jsonl:jsonl:id", "--json")
		if code != schema.ExitPass {
			t.Fatalf("init-target envmode expected exit 0, got %d (stderr=%s)", code, stderr)
		}
		initRep, err := schema.ParseInitTargetReport([]byte(stdout))
		if err != nil {
			t.Fatalf("ParseInitTargetReport: %v", err)
		}
		dupCas := filepath.Join(outDir, "cassettes", "duplicate-retry.json")
		_, stderr, code = runBin(t, bin, "verify", "--target", initRep.ManifestPath, "--cassette", dupCas, "--mode", "buggy", "--json")
		if code != schema.ExitConfirmed {
			t.Fatalf("envmode verify buggy expected exit 1, got %d (stderr=%s)", code, stderr)
		}
		_, stderr, code = runBin(t, bin, "verify", "--target", initRep.ManifestPath, "--cassette", dupCas, "--mode", "fixed", "--json")
		if code != schema.ExitPass {
			t.Fatalf("envmode verify fixed expected exit 0, got %d (stderr=%s)", code, stderr)
		}
	})
}

func TestCLIScanMaxFilesGeneratedFlagAndRustEmitTest(t *testing.T) {
	bin := buildDeeprelBinary(t)
	root := repoRoot(t)
	work := t.TempDir()

	// 1. CLI scan --max-files truncation warning in both JSON and text output + --include-generated.
	scanRepo := filepath.Join(work, "scan-repo")
	if err := os.MkdirAll(scanRepo, 0o755); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 6; i++ {
		if err := os.WriteFile(filepath.Join(scanRepo, "cfg_"+string(rune('a'+i))+".toml"), []byte("fsync = true\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(scanRepo, "api_gen.go"), []byte("package p\nimport \"os\"\nfunc F(){ _ = os.WriteFile(\"state.json\", nil, 0o644) }\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	stdout, stderr, code := runBin(t, bin, "scan", "--target", scanRepo, "--max-files", "3", "--json")
	if code != schema.ExitPass {
		t.Fatalf("scan --max-files 3 expected exit 0, got %d (stderr=%s)", code, stderr)
	}
	sr, err := schema.ParseScanReport([]byte(stdout))
	if err != nil {
		t.Fatalf("ParseScanReport: %v\nstdout=%s", err, stdout)
	}
	if !sr.Stats.Truncated || sr.Stats.FilesTotal != 6 || sr.Stats.FilesSkippedCap != 3 || sr.Stats.FilesSkippedGen != 1 || len(sr.Warnings) == 0 {
		t.Fatalf("unexpected CLI scan truncation/generated stats: stats=%+v warnings=%+v", sr.Stats, sr.Warnings)
	}

	txtOut, stderr, code := runBin(t, bin, "scan", "--target", scanRepo, "--max-files", "3")
	if code != schema.ExitPass {
		t.Fatalf("scan text --max-files 3 expected exit 0, got %d (stderr=%s)", code, stderr)
	}
	if !strings.Contains(txtOut, "WARNING:") || !strings.Contains(txtOut, "truncated=true") {
		t.Fatalf("expected human scan output to contain truncation WARNING, got:\n%s", txtOut)
	}

	// --include-generated includes api_gen.go (7 total files).
	stdoutInc, stderr, code := runBin(t, bin, "scan", "--target", scanRepo, "--include-generated", "--json")
	if code != schema.ExitPass {
		t.Fatalf("scan --include-generated expected exit 0, got %d (stderr=%s)", code, stderr)
	}
	srInc, err := schema.ParseScanReport([]byte(stdoutInc))
	if err != nil {
		t.Fatalf("ParseScanReport(--include-generated): %v", err)
	}
	if srInc.Stats.GoFilesParsed != 1 || srInc.Stats.FilesSkippedGen != 0 {
		t.Fatalf("expected api_gen.go parsed with --include-generated, got %+v", srInc.Stats)
	}

	// Invalid --max-files fails closed (exit 2).
	if _, _, code := runBin(t, bin, "scan", "--target", scanRepo, "--max-files", "0"); code != schema.ExitError {
		t.Fatalf("scan --max-files 0 expected exit 2, got %d", code)
	}

	// 2. CLI replay --emit-test emitting Rust #[test] (auto from .rs) and #[tokio::test] (--test-lang rust-tokio).
	fixtureDir := filepath.Join(root, "fixtures", "retry-store")
	casPath := filepath.Join(work, "retry.json")
	casJSON := `{"schema":1,"id":"cli-rust-emit","fixture":"retry-store","oracle":{"invariant":"idempotent_apply_and_durable_state","require_fault_triggered":true},"steps":[{"op":"apply","key":"tx-1","value":"100"},{"op":"fault","kind":"duplicate","count":1}]}`
	if err := os.WriteFile(casPath, []byte(casJSON), 0o644); err != nil {
		t.Fatal(err)
	}

	rustTestPath := filepath.Join(work, "retry_repro.rs")
	_, stderr, code = runBin(t, bin, "replay", "--target", fixtureDir, "--cassette", casPath, "--mode", "fixed", "--emit-test", rustTestPath, "--json")
	if code != schema.ExitPass {
		t.Fatalf("replay --emit-test .rs expected exit 0 on fixed, got %d (stderr=%s)", code, stderr)
	}
	rustRaw, err := os.ReadFile(rustTestPath)
	if err != nil {
		t.Fatalf("read emitted .rs test: %v", err)
	}
	if !strings.Contains(string(rustRaw), "#[test]") {
		t.Fatalf("expected #[test] in emitted .rs file:\n%s", string(rustRaw))
	}

	// If rustc is available, compile AND RUN the emitted Rust regression test against real deeprel!
	if rustcPath, lookErr := exec.LookPath("rustc"); lookErr == nil {
		testBin := filepath.Join(work, "retry_repro_rust_bin")
		compileCmd := exec.Command(rustcPath, "--edition=2021", "--test", "-D", "warnings", "-o", testBin, rustTestPath)
		if out, err := compileCmd.CombinedOutput(); err != nil {
			t.Fatalf("compile emitted Rust regression test failed: %v\n%s", err, string(out))
		}
		// Run against fixed mode -> MUST PASS (exit 0)!
		runFixed := exec.Command(testBin)
		runFixed.Env = append(os.Environ(), "DEEPREL_BIN="+bin, "DEEPREL_MODE=fixed")
		if out, err := runFixed.CombinedOutput(); err != nil {
			t.Fatalf("emitted Rust regression test failed against fixed mode: %v\n%s", err, string(out))
		}
		// Run against buggy mode -> MUST FAIL (non-zero exit)!
		runBuggy := exec.Command(testBin)
		runBuggy.Env = append(os.Environ(), "DEEPREL_BIN="+bin, "DEEPREL_MODE=buggy")
		if out, err := runBuggy.CombinedOutput(); err == nil {
			t.Fatalf("emitted Rust regression test unexpectedly passed against buggy mode:\n%s", string(out))
		}
	}

	tokioTestPath := filepath.Join(work, "retry_tokio.rs")
	_, stderr, code = runBin(t, bin, "replay", "--target", fixtureDir, "--cassette", casPath, "--mode", "fixed", "--emit-test", tokioTestPath, "--test-lang", "rust-tokio", "--json")
	if code != schema.ExitPass {
		t.Fatalf("replay --test-lang rust-tokio expected exit 0, got %d (stderr=%s)", code, stderr)
	}
	tokioRaw, err := os.ReadFile(tokioTestPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(tokioRaw), "#[tokio::test]") {
		t.Fatalf("expected #[tokio::test] in emitted tokio test:\n%s", string(tokioRaw))
	}
}

func TestCLIClusterAndGoServiceFaultsE2E(t *testing.T) {
	bin := buildDeeprelBinary(t)
	root := repoRoot(t)
	work := t.TempDir()

	// 1. CLI init-target --kind cluster + verify starter sigkill-restart cassette on a real TCP daemon.
	clusterRepo := filepath.Join(work, "cluster-repo")
	if err := os.MkdirAll(clusterRepo, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(clusterRepo, "go.mod"), []byte("module example.com/clicluster\n\ngo 1.24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	daemonSrc := `package main

import (
	"fmt"
	"net"
	"os"
	"os/signal"
	"syscall"
)

func main() {
	addr := os.Getenv("DEEPREL_NODE_ADDR")
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "listen %s: %v\n", addr, err)
		os.Exit(1)
	}
	defer ln.Close()
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)
	go func() {
		<-sigCh
		_ = ln.Close()
	}()
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		_ = c.Close()
	}
}
`
	if err := os.WriteFile(filepath.Join(clusterRepo, "main.go"), []byte(daemonSrc), 0o644); err != nil {
		t.Fatal(err)
	}

	clusterOut := filepath.Join(work, "cluster-scaffold")
	stdout, stderr, code := runBin(t, bin,
		"init-target",
		"--repo", clusterRepo,
		"--kind", "cluster",
		"--nodes", "3",
		"--out", clusterOut,
		"--json",
	)
	if code != schema.ExitPass {
		t.Fatalf("init-target cluster expected exit 0, got %d (stderr=%s)", code, stderr)
	}
	initRep, err := schema.ParseInitTargetReport([]byte(stdout))
	if err != nil {
		t.Fatalf("ParseInitTargetReport cluster: %v\nstdout=%s", err, stdout)
	}
	if initRep.Adapter != schema.TargetAdapterCluster {
		t.Fatalf("expected cluster adapter, got %q", initRep.Adapter)
	}

	sigkillCas := filepath.Join(clusterOut, "cassettes", "sigkill-restart-node.json")
	stdout, stderr, code = runBin(t, bin,
		"verify",
		"--target", initRep.ManifestPath,
		"--cassette", sigkillCas,
		"--json",
	)
	if code != schema.ExitPass {
		t.Fatalf("verify cluster sigkill-restart expected exit 0, got %d (stdout=%s stderr=%s)", code, stdout, stderr)
	}
	vCluster, err := schema.ParseVerdict([]byte(stdout))
	if err != nil {
		t.Fatalf("ParseVerdict cluster: %v", err)
	}
	if vCluster.Status != schema.StatusRefuted || vCluster.Observation.Metrics["cluster_sigkills"] != 1 || vCluster.Observation.Metrics["leaked_processes"] != 0 || vCluster.Observation.Metrics["proxy_leaked_conns"] != 0 {
		t.Fatalf("unexpected cluster verdict: %+v obs=%+v", vCluster, vCluster.Observation)
	}

	// 2. CLI init-target --kind go-test --service-faults + verify buggy confirmed, shrink -> Schema 1, replay fixed refuted!
	svcRepo := filepath.Join(work, "svc-repo")
	if err := os.MkdirAll(svcRepo, 0o755); err != nil {
		t.Fatal(err)
	}
	svcMod := "module example.com/clisvc\n\ngo 1.24\n\nrequire github.com/travisjeffery/deeprel v0.0.0\n\nreplace github.com/travisjeffery/deeprel => " + filepath.ToSlash(root) + "\n"
	if err := os.WriteFile(filepath.Join(svcRepo, "go.mod"), []byte(svcMod), 0o644); err != nil {
		t.Fatal(err)
	}
	svcTestSrc := `package clisvc

import (
	"context"
	"errors"
	"io"
	"net/http"
	"testing"

	"github.com/travisjeffery/deeprel/faulttest"
)

func TestServiceHTTPFaults(t *testing.T) {
	ctrl := faulttest.FromEnv()
	srv := faulttest.NewHTTPServer(ctrl, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "{\"ok\":true}\n")
	}))
	defer srv.Close()

	client := &http.Client{}
	if ctrl.Mode() == "fixed" {
		client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
			if len(via) > 0 && req.URL.Host != via[0].URL.Host {
				return errors.New("cross-host redirect refused")
			}
			return nil
		}
	} else {
		client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
			if len(via) > 0 {
				req.Header.Set("Authorization", via[0].Header.Get("Authorization"))
			}
			return nil
		}
	}

	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, srv.URL()+"/upstream", nil)
	req.Header.Set("Authorization", "Bearer top-secret")
	resp, err := client.Do(req)
	if err == nil {
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
	}
	if ctrl.TriggeredCount() == 0 {
		return
	}
	if srv.RedirectSink().HeaderLeaked("Authorization") {
		t.Fatal("leaked Authorization across cross-host 302 redirect")
	}
}
`
	if err := os.WriteFile(filepath.Join(svcRepo, "svc_test.go"), []byte(svcTestSrc), 0o644); err != nil {
		t.Fatal(err)
	}

	svcOut := filepath.Join(work, "svc-scaffold")
	stdout, stderr, code = runBin(t, bin,
		"init-target",
		"--repo", svcRepo,
		"--kind", "go-test",
		"--service-faults",
		"--out", svcOut,
		"--json",
	)
	if code != schema.ExitPass {
		t.Fatalf("init-target go-test --service-faults expected exit 0, got %d (stderr=%s)", code, stderr)
	}
	svcInitRep, err := schema.ParseInitTargetReport([]byte(stdout))
	if err != nil {
		t.Fatalf("ParseInitTargetReport svc: %v\nstdout=%s", err, stdout)
	}
	if len(svcInitRep.Templates) != 1 {
		t.Fatalf("expected 1 template in init-target report, got %v", svcInitRep.Templates)
	}

	// Bloated cassette with noise around http_redirect -> shrink via CLI and export Schema 1!
	bloatedPath := filepath.Join(work, "bloated-redirect.json")
	bloatedJSON := `{
  "schema": 1,
  "id": "cli-http-redirect",
  "oracle": { "invariant": "target_contract", "require_fault_triggered": true },
  "steps": [
    { "op": "noop" },
    { "op": "fault", "kind": "http_redirect", "at": "/upstream" },
    { "op": "test", "key": "^TestServiceHTTPFaults$" },
    { "op": "noop" }
  ]
}`
	if err := os.WriteFile(bloatedPath, []byte(bloatedJSON), 0o644); err != nil {
		t.Fatal(err)
	}

	shrunkPath := filepath.Join(work, "shrunk.json")
	s1Path := filepath.Join(work, "shrunk.schema1.json")
	stdout, stderr, code = runBin(t, bin,
		"shrink",
		"--target", svcInitRep.ManifestPath,
		"--cassette", bloatedPath,
		"--mode", "buggy",
		"--out", shrunkPath,
		"--export-schema1", s1Path,
		"--json",
	)
	if code != schema.ExitConfirmed {
		t.Fatalf("shrink buggy redirect expected exit 1, got %d (stdout=%s stderr=%s)", code, stdout, stderr)
	}
	vShrink, err := schema.ParseVerdict([]byte(stdout))
	if err != nil {
		t.Fatalf("ParseVerdict shrink: %v", err)
	}
	if vShrink.Shrink == nil || !vShrink.Shrink.OneMinimal || vShrink.Shrink.ShrunkSteps != 2 {
		t.Fatalf("expected 1-minimal 2-step shrink, got %+v", vShrink.Shrink)
	}

	// Replay minimal Schema 1 on fixed mode -> refuted (exit 0)!
	stdout, stderr, code = runBin(t, bin,
		"replay",
		"--target", svcInitRep.ManifestPath,
		"--cassette", s1Path,
		"--mode", "fixed",
		"--json",
	)
	if code != schema.ExitPass {
		t.Fatalf("replay Schema 1 on fixed mode expected exit 0, got %d (stdout=%s stderr=%s)", code, stdout, stderr)
	}
}

func TestCLIVersionAndLdflagsInjection(t *testing.T) {
	defaultBin := buildDeeprelBinary(t)
	for _, arg := range []string{"version", "--version"} {
		stdout, stderr, code := runBin(t, defaultBin, arg)
		if code != schema.ExitPass || stderr != "" || stdout != "deeprel 0.1.0\n" {
			t.Fatalf("deeprel %s expected exit 0 and %q, got exit=%d stdout=%q stderr=%q",
				arg, "deeprel 0.1.0\n", code, stdout, stderr)
		}
	}

	if _, stderr, code := runBin(t, defaultBin, "version", "extra"); code != schema.ExitError || !strings.Contains(stderr, "unexpected positional arguments") {
		t.Fatalf("deeprel version extra expected exit 2 with positional arg diagnostic, got exit=%d stderr=%q", code, stderr)
	}

	const injected = "9.9.9-test"
	injectedBin := filepath.Join(t.TempDir(), "deeprel")
	cmd := exec.Command("go", "build", "-buildvcs=false", "-trimpath", "-ldflags", "-s -w -X main.version="+injected, "-o", injectedBin, ".")
	cmd.Dir = filepath.Join(repoRoot(t), "cmd", "deeprel")
	cmd.Env = append(os.Environ(), "GOPROXY=off", "GOSUMDB=off")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build deeprel CLI with ldflags: %v\n%s", err, string(out))
	}

	want := "deeprel " + injected + "\n"
	for _, arg := range []string{"version", "--version"} {
		stdout, stderr, code := runBin(t, injectedBin, arg)
		if code != schema.ExitPass || stderr != "" || stdout != want {
			t.Fatalf("ldflags-injected deeprel %s expected exit 0 and %q, got exit=%d stdout=%q stderr=%q",
				arg, want, code, stdout, stderr)
		}
	}
}

func TestCLIShrinkPinRulesAndInitTargetAutoName(t *testing.T) {
	bin := buildDeeprelBinary(t)
	work := t.TempDir()

	// 1. CLI shrink --pin-rules (default true vs explicit false) + manifest/cassette oracle merge.
	targetDir := filepath.Join(work, "pin-target")
	if err := os.MkdirAll(targetDir, 0o755); err != nil {
		t.Fatal(err)
	}
	stepScript := filepath.Join(targetDir, "step.sh")
	stepBody := `#!/bin/sh
set -eu
op="${1:-${DEEPREL_STEP_OP:-}}"
case "$op" in
  setup)
    echo "ok" > "$DEEPREL_STATE_DIR/setup.done"
    ;;
  noop)
    ;;
  trigger)
    echo "ran" > "$DEEPREL_STATE_DIR/triggered"
    if [ -f "$DEEPREL_STATE_DIR/setup.done" ]; then
      echo "real" > "$DEEPREL_STATE_DIR/bug.kind"
    else
      echo "missing_setup" > "$DEEPREL_STATE_DIR/bug.kind"
    fi
    ;;
  observe)
    real=0
    missing=0
    if [ -f "$DEEPREL_STATE_DIR/bug.kind" ]; then
      kind=$(cat "$DEEPREL_STATE_DIR/bug.kind")
      if [ "$kind" = "real" ]; then real=1; fi
      if [ "$kind" = "missing_setup" ]; then missing=1; fi
    fi
    cat > "$DEEPREL_OBSERVATION_FILE" <<EOF
{"schema":1,"kind":"deeprel-observation","exercised":true,"metrics":{"real_bug":$real,"missing_setup":$missing,"leaked_processes":0},"facts":{"faults_triggered":1}}
EOF
    ;;
esac
`
	if err := os.WriteFile(stepScript, []byte(stepBody), 0o755); err != nil {
		t.Fatal(err)
	}
	manifestPath := filepath.Join(targetDir, "deeprel-target.json")
	manifestJSON := `{
  "schema": 1,
  "kind": "deeprel-target",
  "name": "pin-rules-cli-demo",
  "adapter": "cli",
  "workdir": ".",
  "command": ["./step.sh", "${OP}"],
  "step_templates": { "*": { "args": [] } },
  "observe_cmd": ["./step.sh", "observe"],
  "oracle": {
    "invariant": "target_contract",
    "require_fault_triggered": true,
    "assertions": [
      { "name": "no_real_bug", "metric": "real_bug", "op": "eq", "value": 0 },
      { "name": "no_missing_setup", "metric": "missing_setup", "op": "eq", "value": 0 }
    ]
  }
}
`
	if err := os.WriteFile(manifestPath, []byte(manifestJSON), 0o644); err != nil {
		t.Fatal(err)
	}
	// Cassette deliberately sets only oracle.invariant to also verify manifest assertions + require_fault_triggered merge.
	cassettePath := filepath.Join(work, "bloated.json")
	cassetteJSON := `{
  "schema": 1,
  "id": "cli-pin-rules",
  "oracle": { "invariant": "target_contract" },
  "steps": [
    { "op": "setup" },
    { "op": "noop" },
    { "op": "trigger" }
  ]
}
`
	if err := os.WriteFile(cassettePath, []byte(cassetteJSON), 0o644); err != nil {
		t.Fatal(err)
	}

	pinnedOut := filepath.Join(work, "shrunk-pinned.json")
	stdout, stderr, code := runBin(t, bin, "shrink", "--target", manifestPath, "--cassette", cassettePath, "--out", pinnedOut, "--json")
	if code != schema.ExitConfirmed {
		t.Fatalf("shrink (default --pin-rules=true) expected exit 1, got %d: stdout=%s stderr=%s", code, stdout, stderr)
	}
	rawPinned, err := os.ReadFile(pinnedOut)
	if err != nil {
		t.Fatal(err)
	}
	casPinned, err := schema.ParseCassette(rawPinned)
	if err != nil {
		t.Fatal(err)
	}
	if len(casPinned.Steps) != 2 || casPinned.Steps[0].Op != "setup" || casPinned.Steps[1].Op != "trigger" {
		t.Fatalf("default --pin-rules=true must retain [setup, trigger], got %+v", casPinned.Steps)
	}

	unpinnedOut := filepath.Join(work, "shrunk-unpinned.json")
	stdout, stderr, code = runBin(t, bin, "shrink", "--pin-rules=false", "--target", manifestPath, "--cassette", cassettePath, "--out", unpinnedOut, "--json")
	if code != schema.ExitConfirmed {
		t.Fatalf("shrink (--pin-rules=false) expected exit 1, got %d: stdout=%s stderr=%s", code, stdout, stderr)
	}
	rawUnpinned, err := os.ReadFile(unpinnedOut)
	if err != nil {
		t.Fatal(err)
	}
	casUnpinned, err := schema.ParseCassette(rawUnpinned)
	if err != nil {
		t.Fatal(err)
	}
	if len(casUnpinned.Steps) != 1 || casUnpinned.Steps[0].Op != "trigger" {
		t.Fatalf("--pin-rules=false expected [trigger] via unrelated failure, got %+v", casUnpinned.Steps)
	}

	// 2. CLI init-target auto-naming derives target name from go.mod instead of generic checkout dir.
	repoDir := filepath.Join(work, "generic-checkout")
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "go.mod"), []byte("module example.com/org/checkout-service/v3\n\ngo 1.24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "main.go"), []byte("package main\nfunc main() {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	initOut := filepath.Join(work, "scaffold")
	stdout, stderr, code = runBin(t, bin, "init-target", "--repo", repoDir, "--out", initOut, "--json")
	if code != schema.ExitPass {
		t.Fatalf("init-target expected exit 0, got %d: stdout=%s stderr=%s", code, stdout, stderr)
	}
	var initRep struct {
		ManifestPath string `json:"manifest_path"`
	}
	if err := json.Unmarshal([]byte(stdout), &initRep); err != nil {
		t.Fatalf("parse init-target stdout: %v\n%s", err, stdout)
	}
	rawMan, err := os.ReadFile(initRep.ManifestPath)
	if err != nil {
		t.Fatal(err)
	}
	man, err := schema.ParseTargetManifest(rawMan)
	if err != nil {
		t.Fatal(err)
	}
	if man.Name != "checkout-service" {
		t.Fatalf("expected init-target auto-name 'checkout-service' from go.mod, got %q", man.Name)
	}
}
