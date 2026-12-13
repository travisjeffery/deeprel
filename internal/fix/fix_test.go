package fix_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/travisjeffery/deeprel/internal/fix"
	"github.com/travisjeffery/deeprel/internal/oracle"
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

// copyFixtureWorkspace copies a fixture into a temp dir with its own standalone copy of the module
// so fix tests can safely mutate and inspect the workspace without touching the repository tree.
func copyFixtureWorkspace(t *testing.T, fixtureName string) string {
	t.Helper()
	root := repoRoot(t)
	tmpRoot := t.TempDir()

	// Copy go.mod, internal/, and the target fixture directory into tmpRoot so the workspace is completely isolated.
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
		err := filepath.Walk(srcRoot, func(path string, info os.FileInfo, err error) error {
			if err != nil {
				return err
			}
			if info.IsDir() {
				return nil
			}
			r, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			copyFile(path, filepath.Join(tmpRoot, r))
			return nil
		})
		if err != nil {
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

func outboxCassette() *schema.Cassette {
	return &schema.Cassette{
		Schema:  1,
		ID:      "cas-outbox-fix",
		Fixture: "outbox-crash",
		Target:  &schema.TargetSpec{Mode: "buggy"},
		Oracle: &schema.OracleSpec{
			Invariant:             oracle.InvariantAtMostOnceDelivery,
			RequireFaultTriggered: true,
		},
		Steps: []schema.Step{
			{Op: "enqueue", Key: "msg-1", Value: "order-100"},
			{Op: "fault", Kind: "sigkill", At: "after_deliver_before_commit"},
			{Op: "deliver"},
			{Op: "restart"},
			{Op: "deliver"},
		},
	}
}

func TestFixLoopBadPatchRevertedThenGoodPatchKept(t *testing.T) {
	workDir := copyFixtureWorkspace(t, "outbox-crash")
	origMain, err := os.ReadFile(filepath.Join(workDir, "main.go"))
	if err != nil {
		t.Fatal(err)
	}

	// Iteration 1: bad patch that leaves the bug unfixed (or breaks tests) -> MUST revert.
	// Iteration 2: regressing patch that fails compilation/tests -> MUST revert.
	// Iteration 3: good patch fixing deliverBuggy/restart -> MUST pass gate and be kept.
	scripted := &fix.MockFixer{
		Scripted: []schema.Patch{
			{
				Summary: "bad patch: cosmetic comment only (bug still reproduces)",
				Edits: []schema.FileEdit{
					{
						Path:    "main.go",
						OldText: "// deliverBuggy emits",
						NewText: "// deliverBuggy still emits",
					},
				},
			},
			{
				Summary: "regressing patch: breaks unit test behavior",
				Edits: []schema.FileEdit{
					{
						Path:    "main.go",
						OldText: "\t\treturn deliverBuggy(stateDir)",
						NewText: "\t\treturn errors.New(\"broken\")",
					},
				},
			},
			{
				Summary: "good patch: use staged intent and receiver reconciliation",
				Edits: []schema.FileEdit{
					{
						Path:    "main.go",
						OldText: "\t\treturn deliverBuggy(stateDir)",
						NewText: "\t\treturn deliverFixed(stateDir)",
					},
					{
						Path:    "main.go",
						OldText: "\t\t// Buggy restart simply reloads outbox without reconciling external receiver receipts.\n\t\t_, err := loadOutbox(stateDir)\n\t\treturn err",
						NewText: "\t\treturn reconcileStaged(stateDir)",
					},
				},
			},
		},
	}

	// First run in dry-run mode: must verify good patch while leaving workspace byte-identical!
	dryRep, err := fix.Run(context.Background(), fix.Options{
		TargetDir: workDir,
		Cassettes: []*schema.Cassette{outboxCassette()},
		Provider:  scripted,
		MaxIters:  3,
		DryRun:    true,
	})
	if err != nil {
		t.Fatalf("dry-run fix.Run: %v", err)
	}
	if !dryRep.Succeeded || dryRep.Applied || dryRep.ExitCode != schema.ExitPass {
		t.Fatalf("unexpected dry-run report: %+v", dryRep)
	}
	if len(dryRep.Iterations) != 3 ||
		dryRep.Iterations[0].Action != "reverted" ||
		dryRep.Iterations[1].Action != "reverted" ||
		dryRep.Iterations[2].Action != "kept_dry_run" {
		t.Fatalf("expected [reverted, reverted, kept_dry_run], got %+v", dryRep.Iterations)
	}
	afterDry, _ := os.ReadFile(filepath.Join(workDir, "main.go"))
	if string(afterDry) != string(origMain) {
		t.Fatal("dry-run mutated original workspace file")
	}

	// Now run with DryRun=false: good patch is applied and kept; bad patches were cleanly reverted.
	rep, err := fix.Run(context.Background(), fix.Options{
		TargetDir: workDir,
		Cassettes: []*schema.Cassette{outboxCassette()},
		Provider:  scripted,
		MaxIters:  3,
		DryRun:    false,
	})
	if err != nil {
		t.Fatalf("apply fix.Run: %v", err)
	}
	if !rep.Succeeded || !rep.Applied || rep.ExitCode != schema.ExitPass {
		t.Fatalf("unexpected apply report: %+v", rep)
	}
	if rep.Iterations[0].Action != "reverted" || rep.Iterations[1].Action != "reverted" || rep.Iterations[2].Action != "kept" {
		t.Fatalf("expected [reverted, reverted, kept], got %+v", rep.Iterations)
	}
	patchedMain, _ := os.ReadFile(filepath.Join(workDir, "main.go"))
	if !strings.Contains(string(patchedMain), "return deliverFixed(stateDir)") {
		t.Fatal("expected verified good patch to be applied to target workspace")
	}
	// Verify reverted bad comment from iteration 1 did NOT leak into final file!
	if strings.Contains(string(patchedMain), "deliverBuggy still emits") {
		t.Fatal("reverted iteration 1 edit leaked into final workspace file")
	}
}

func TestOpenAIFixerOfflineHTTPTest(t *testing.T) {
	workDir := copyFixtureWorkspace(t, "retry-store")
	var calls atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		var patch schema.Patch
		if n == 1 {
			patch = schema.Patch{
				Summary: "bad patch leaving double-apply bug",
				Edits: []schema.FileEdit{{
					Path:    "main.go",
					OldText: "applyBuggy mutates",
					NewText: "applyBuggy still mutates",
				}},
			}
		} else {
			patch = schema.Patch{
				Summary: "good patch routing to idempotent atomic applyFixed",
				Edits: []schema.FileEdit{{
					Path:    "main.go",
					OldText: "\t\treturn applyBuggy(stateDir, key, amt)",
					NewText: "\t\treturn applyFixed(stateDir, key, amt)",
				}},
			}
		}
		patchBytes, _ := json.Marshal(patch)
		resp := map[string]any{
			"choices": []map[string]any{
				{"message": map[string]any{"content": string(patchBytes)}},
			},
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer srv.Close()

	c := &schema.Cassette{
		Schema:  1,
		ID:      "cas-retry-openai",
		Fixture: "retry-store",
		Target:  &schema.TargetSpec{Mode: "buggy"},
		Oracle: &schema.OracleSpec{
			Invariant:             oracle.InvariantIdempotentApplyAndState,
			RequireFaultTriggered: true,
		},
		Steps: []schema.Step{
			{Op: "apply", Key: "tx-1", Value: "100"},
			{Op: "fault", Kind: "duplicate", Count: 1},
		},
	}

	rep, err := fix.Run(context.Background(), fix.Options{
		TargetDir: workDir,
		Cassettes: []*schema.Cassette{c},
		Provider: &fix.OpenAIFixer{
			BaseURL: srv.URL,
			APIKey:  "test-key",
			Model:   "test-model",
			Client:  srv.Client(),
		},
		MaxIters: 2,
		DryRun:   true,
	})
	if err != nil {
		t.Fatalf("fix.Run(OpenAIFixer): %v", err)
	}
	if !rep.Succeeded || len(rep.Iterations) != 2 || rep.Iterations[0].Action != "reverted" || rep.Iterations[1].Action != "kept_dry_run" {
		t.Fatalf("unexpected OpenAI fixer report: %+v", rep)
	}
}

func TestCLIFixerAndPathTraversalRejected(t *testing.T) {
	workDir := copyFixtureWorkspace(t, "restore-fence")
	c := &schema.Cassette{
		Schema:  1,
		ID:      "cas-restore-cli",
		Fixture: "restore-fence",
		Target:  &schema.TargetSpec{Mode: "buggy"},
		Oracle:  &schema.OracleSpec{Invariant: oracle.InvariantMonotonicGenerationFence},
		Steps: []schema.Step{
			{Op: "acquire", Key: "node-a", Generation: 1},
			{Op: "snapshot"},
			{Op: "acquire", Key: "node-b", Generation: 2},
			{Op: "restore"},
			{Op: "write", Key: "node-a", Value: "stale", Generation: 1},
		},
	}

	// Path traversal patch MUST be rejected and reverted.
	travRep, err := fix.Run(context.Background(), fix.Options{
		TargetDir: workDir,
		Cassettes: []*schema.Cassette{c},
		Provider: &fix.MockFixer{
			Scripted: []schema.Patch{{
				Summary: "malicious traversal edit",
				Edits:   []schema.FileEdit{{Path: "../../escape.go", FullContent: "package p"}},
			}},
		},
		MaxIters: 1,
		DryRun:   true,
	})
	if err != nil {
		t.Fatalf("traversal fix.Run: %v", err)
	}
	if travRep.Succeeded || travRep.Iterations[0].Action != "reverted" || !strings.Contains(travRep.Iterations[0].Reason, "parent traversal") {
		t.Fatalf("expected traversal edit rejected/reverted, got %+v", travRep)
	}

	// CLI fixer provider offline test.
	scriptPath := filepath.Join(t.TempDir(), "cli-fixer.sh")
	script := `#!/bin/sh
cat >/dev/null
printf '%s' '{"summary":"cli monotonic fence fix","edits":[{"path":"main.go","old_text":"\t\treturn acquireBuggy(stateDir, owner, gen)","new_text":"\t\treturn acquireFixed(stateDir, owner, gen)"},{"path":"main.go","old_text":"\t\treturn restoreBuggy(stateDir)","new_text":"\t\treturn restoreFixed(stateDir)"},{"path":"main.go","old_text":"\t\treturn writeBuggy(stateDir, owner, value, gen)","new_text":"\t\treturn writeFixed(stateDir, owner, value, gen)"}]}'
`
	if err := os.WriteFile(scriptPath, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	cliRep, err := fix.Run(context.Background(), fix.Options{
		TargetDir: workDir,
		Cassettes: []*schema.Cassette{c},
		Provider:  &fix.CLIFixer{Command: []string{scriptPath}},
		MaxIters:  1,
		DryRun:    true,
	})
	if err != nil {
		t.Fatalf("fix.Run(CLIFixer): %v", err)
	}
	if !cliRep.Succeeded || cliRep.ExitCode != schema.ExitPass {
		t.Fatalf("expected CLIFixer to succeed, got %+v", cliRep)
	}
}

func TestFixPreservesTrueExitCodesAndSafetyGuards(t *testing.T) {
	workDir := copyFixtureWorkspace(t, "outbox-crash")

	// 1. Failing provider on every iteration -> ExitCode MUST be 2 (ExitError), NOT 1.
	badScript := filepath.Join(t.TempDir(), "broken-fixer.sh")
	if err := os.WriteFile(badScript, []byte("#!/bin/sh\necho boom >&2\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	errRep, err := fix.Run(context.Background(), fix.Options{
		TargetDir: workDir,
		Cassettes: []*schema.Cassette{outboxCassette()},
		Provider:  &fix.CLIFixer{Command: []string{badScript}},
		MaxIters:  2,
		DryRun:    true,
	})
	if err != nil {
		t.Fatalf("failing provider fix.Run: %v", err)
	}
	if errRep.Succeeded || errRep.ExitCode != schema.ExitError {
		t.Fatalf("failing fixer provider must return exit 2, got %+v", errRep)
	}

	// 2. Pre-oracle erroring cassette (unknown op causes pre-oracle exit 1 -> StatusError) -> ExitCode MUST be 2!
	crashCas := &schema.Cassette{
		Schema:  1,
		ID:      "cas-pre-oracle-err",
		Fixture: "outbox-crash",
		Target:  &schema.TargetSpec{Mode: "buggy"},
		Oracle:  &schema.OracleSpec{Invariant: oracle.InvariantAtMostOnceDelivery},
		Steps:   []schema.Step{{Op: "unknown-pre-oracle-crash"}},
	}
	crashRep, err := fix.Run(context.Background(), fix.Options{
		TargetDir: workDir,
		Cassettes: []*schema.Cassette{crashCas},
		Provider:  &fix.MockFixer{},
		MaxIters:  2,
		DryRun:    true,
	})
	if err != nil {
		t.Fatalf("crash cassette fix.Run: %v", err)
	}
	if crashRep.Succeeded || crashRep.ExitCode != schema.ExitError {
		t.Fatalf("pre-oracle error cassette must return exit 2, got %+v", crashRep)
	}

	// 3. Inconclusive cassette (noop -> exercised=false) -> ExitCode MUST be 3 (ExitInconclusive)!
	incCas := &schema.Cassette{
		Schema:  1,
		ID:      "cas-inconclusive",
		Fixture: "outbox-crash",
		Target:  &schema.TargetSpec{Mode: "buggy"},
		Oracle:  &schema.OracleSpec{Invariant: oracle.InvariantAtMostOnceDelivery},
		Steps:   []schema.Step{{Op: "noop"}},
	}
	incRep, err := fix.Run(context.Background(), fix.Options{
		TargetDir: workDir,
		Cassettes: []*schema.Cassette{incCas},
		Provider:  &fix.MockFixer{},
		MaxIters:  2,
		DryRun:    true,
	})
	if err != nil {
		t.Fatalf("inconclusive cassette fix.Run: %v", err)
	}
	if incRep.Succeeded || incRep.ExitCode != schema.ExitInconclusive {
		t.Fatalf("inconclusive cassette must return exit 3, got %+v", incRep)
	}

	// 4. Baseline already refuted -> short-circuit exit 0 with Applied=false and 0 iterations!
	fixedCas := outboxCassette()
	fixedCas.Target = &schema.TargetSpec{Mode: "fixed"}
	baseOKRep, err := fix.Run(context.Background(), fix.Options{
		TargetDir: workDir,
		Cassettes: []*schema.Cassette{fixedCas},
		Provider:  &fix.CLIFixer{Command: []string{badScript}}, // would fail if invoked
		MaxIters:  2,
		DryRun:    false,
	})
	if err != nil {
		t.Fatalf("baseline-passing fix.Run: %v", err)
	}
	if !baseOKRep.Succeeded || baseOKRep.Applied || baseOKRep.ExitCode != schema.ExitPass || len(baseOKRep.Iterations) != 0 {
		t.Fatalf("expected baseline short-circuit (succeeded=true, applied=false, 0 iters), got %+v", baseOKRep)
	}

	// 5. Reject .git path edits and refuse dangling symlinks pointing outside workspace.
	outsideDir := t.TempDir()
	outsideFile := filepath.Join(outsideDir, "escaped.txt")
	if err := os.Symlink(outsideFile, filepath.Join(workDir, "dangling.go")); err != nil {
		t.Fatal(err)
	}
	guardRep, err := fix.Run(context.Background(), fix.Options{
		TargetDir: workDir,
		Cassettes: []*schema.Cassette{outboxCassette()},
		Provider: &fix.MockFixer{
			Scripted: []schema.Patch{
				{
					Summary: "attempt .git edit",
					Edits:   []schema.FileEdit{{Path: ".git/config", FullContent: "bad"}},
				},
				{
					Summary: "attempt dangling symlink escape",
					Edits:   []schema.FileEdit{{Path: "dangling.go", FullContent: "escaped"}},
				},
			},
		},
		MaxIters: 2,
		DryRun:   true,
	})
	if err != nil {
		t.Fatalf("guard fix.Run: %v", err)
	}
	if guardRep.Succeeded || len(guardRep.Iterations) != 2 ||
		!strings.Contains(guardRep.Iterations[0].Reason, ".git") ||
		!strings.Contains(guardRep.Iterations[1].Reason, "escapes") {
		t.Fatalf("expected .git and dangling symlink edits rejected, got %+v", guardRep)
	}
	if _, err := os.Stat(outsideFile); !os.IsNotExist(err) {
		t.Fatalf("dangling symlink allowed write outside workspace: %s", outsideFile)
	}

	// 6. Verify syncPatchedFiles copies ONLY patched files and NEVER syncs test-created scratch files.
	scratchWork := copyFixtureWorkspace(t, "outbox-crash")
	scratchTest := `package main

import (
	"os"
	"testing"
)

func TestCreatesScratchFile(t *testing.T) {
	if err := os.WriteFile("test_scratch_artifact.tmp", []byte("temp"), 0o644); err != nil {
		t.Fatal(err)
	}
}
`
	if err := os.WriteFile(filepath.Join(scratchWork, "scratch_test.go"), []byte(scratchTest), 0o644); err != nil {
		t.Fatal(err)
	}
	syncRep, err := fix.Run(context.Background(), fix.Options{
		TargetDir: scratchWork,
		Cassettes: []*schema.Cassette{outboxCassette()},
		Provider:  &fix.MockFixer{},
		MaxIters:  1,
		DryRun:    false,
	})
	if err != nil {
		t.Fatalf("syncPatchedFiles fix.Run: %v", err)
	}
	if !syncRep.Succeeded || !syncRep.Applied {
		t.Fatalf("expected mock fix to succeed and apply, got %+v", syncRep)
	}
	if _, err := os.Stat(filepath.Join(scratchWork, "test_scratch_artifact.tmp")); !os.IsNotExist(err) {
		t.Fatal("test-created scratch file leaked back into target workspace")
	}
}
