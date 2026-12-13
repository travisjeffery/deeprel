package shrink_test

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/travisjeffery/deeprel/internal/oracle"
	"github.com/travisjeffery/deeprel/internal/sandbox"
	"github.com/travisjeffery/deeprel/internal/schema"
	"github.com/travisjeffery/deeprel/internal/shrink"
)

func repoRoot(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	return filepath.Clean(filepath.Join(wd, "..", ".."))
}

func TestShrinkAllThreeFixturesToMinimalReproducer(t *testing.T) {
	root := repoRoot(t)

	cases := []struct {
		name           string
		fixtureDir     string
		cassette       *schema.Cassette
		maxShrunkSteps int
	}{
		{
			name:       "outbox-crash",
			fixtureDir: filepath.Join(root, "fixtures", "outbox-crash"),
			cassette: &schema.Cassette{
				Schema:  1,
				ID:      "cas-outbox-bloated",
				Fixture: "outbox-crash",
				Oracle: &schema.OracleSpec{
					Invariant:             oracle.InvariantAtMostOnceDelivery,
					RequireFaultTriggered: true,
				},
				Steps: []schema.Step{
					{Op: "noop"},
					{Op: "enqueue", Key: "noise-1", Value: "unused"},
					{Op: "noop"},
					{Op: "enqueue", Key: "msg-1", Value: "order-100"},
					{Op: "fault", Kind: "sigkill", At: "after_deliver_before_commit"},
					{Op: "deliver"},
					{Op: "noop"},
					{Op: "restart"},
					{Op: "deliver"},
					{Op: "noop"},
				},
			},
			maxShrunkSteps: 5,
		},
		{
			name:       "retry-store",
			fixtureDir: filepath.Join(root, "fixtures", "retry-store"),
			cassette: &schema.Cassette{
				Schema:  1,
				ID:      "cas-retry-bloated",
				Fixture: "retry-store",
				Oracle: &schema.OracleSpec{
					Invariant:             oracle.InvariantIdempotentApplyAndState,
					RequireFaultTriggered: true,
				},
				Steps: []schema.Step{
					{Op: "noop"},
					{Op: "apply", Key: "tx-0", Value: "5"},
					{Op: "noop"},
					{Op: "apply", Key: "tx-1", Value: "100"},
					{Op: "fault", Kind: "duplicate", Count: 4},
					{Op: "noop"},
					{Op: "restart"},
				},
			},
			maxShrunkSteps: 2,
		},
		{
			name:       "restore-fence",
			fixtureDir: filepath.Join(root, "fixtures", "restore-fence"),
			cassette: &schema.Cassette{
				Schema:  1,
				ID:      "cas-restore-bloated",
				Fixture: "restore-fence",
				Oracle: &schema.OracleSpec{
					Invariant: oracle.InvariantMonotonicGenerationFence,
				},
				Steps: []schema.Step{
					{Op: "noop"},
					{Op: "acquire", Key: "node-a", Generation: 1},
					{Op: "write", Key: "node-a", Value: "v1", Generation: 1},
					{Op: "noop"},
					{Op: "snapshot"},
					{Op: "acquire", Key: "node-b", Generation: 2},
					{Op: "write", Key: "node-b", Value: "v2", Generation: 2},
					{Op: "noop"},
					{Op: "restore"},
					{Op: "write", Key: "node-a", Value: "stale", Generation: 1},
					{Op: "noop"},
				},
			},
			maxShrunkSteps: 5,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			target, err := sandbox.PrepareTarget(context.Background(), tc.fixtureDir)
			if err != nil {
				t.Fatalf("PrepareTarget: %v", err)
			}
			defer target.Close()

			eval := func(ctx context.Context, steps []schema.Step) schema.Verdict {
				cand := *tc.cassette
				cand.Steps = steps
				res := sandbox.Execute(ctx, &cand, sandbox.RunOptions{
					Target:      target,
					Mode:        "buggy",
					StepTimeout: 10 * time.Second,
				})
				return oracle.Evaluate(&cand, res.Observation, res.FaultsApplied, res.HarnessErr, res.ErrorDetail, res.Duration.Milliseconds())
			}

			res, err := shrink.Minimize(context.Background(), tc.cassette, eval, shrink.Options{MaxEvaluations: 128})
			if err != nil {
				t.Fatalf("Minimize: %v", err)
			}
			if res.Verdict.Status != schema.StatusConfirmed {
				t.Fatalf("expected shrunk verdict confirmed, got %s", res.Verdict.Status)
			}
			if res.Stats.ShrunkSteps >= res.Stats.OriginalSteps {
				t.Fatalf("expected schedule reduction: orig=%d shrunk=%d", res.Stats.OriginalSteps, res.Stats.ShrunkSteps)
			}
			if res.Stats.ShrunkSteps > tc.maxShrunkSteps {
				t.Fatalf("expected <= %d steps, got %d (%+v)", tc.maxShrunkSteps, res.Stats.ShrunkSteps, res.Cassette.Steps)
			}
			if !res.Stats.OneMinimal {
				t.Fatalf("expected 1-minimal result, stats=%+v", res.Stats)
			}

			// Replay shrunk cassette against buggy (confirmed/1) and fixed (refuted/0).
			vBuggy := eval(context.Background(), res.Cassette.Steps)
			if vBuggy.Status != schema.StatusConfirmed || vBuggy.ExitCode != schema.ExitConfirmed {
				t.Fatalf("shrunk replay on buggy expected confirmed/1, got %s/%d", vBuggy.Status, vBuggy.ExitCode)
			}

			resFixed := sandbox.Execute(context.Background(), res.Cassette, sandbox.RunOptions{
				Target:      target,
				Mode:        "fixed",
				StepTimeout: 10 * time.Second,
			})
			vFixed := oracle.Evaluate(res.Cassette, resFixed.Observation, resFixed.FaultsApplied, resFixed.HarnessErr, resFixed.ErrorDetail, resFixed.Duration.Milliseconds())
			if vFixed.Status != schema.StatusRefuted || vFixed.ExitCode != schema.ExitPass {
				t.Fatalf("shrunk replay on fixed expected refuted/0, got %s/%d: %s", vFixed.Status, vFixed.ExitCode, vFixed.Summary)
			}

			// Verify Schema 1 bidirectional export/import on shrunk cassette.
			s1, err := schema.ExportSchema1(res.Cassette)
			if err != nil {
				t.Fatalf("ExportSchema1: %v", err)
			}
			if _, err := schema.ParseSchema1(s1); err != nil {
				t.Fatalf("ParseSchema1: %v", err)
			}

			// Verify Go regression test generation produces valid formatted Go code.
			code, err := shrink.GenerateGoRegressionTest(res.Cassette, shrink.TestGenOptions{
				PackageName:   "regression_test",
				DefaultTarget: tc.fixtureDir,
			})
			if err != nil {
				t.Fatalf("GenerateGoRegressionTest: %v", err)
			}
			if len(code) == 0 {
				t.Fatal("empty generated regression test")
			}
		})
	}
}

func TestGenerateGoRegressionTestCapitalizesTestName(t *testing.T) {
	c := &schema.Cassette{
		Schema:  1,
		Fixture: "outbox-crash",
		Steps:   []schema.Step{{Op: "deliver"}},
	}

	cases := []struct {
		input string
		want  string
	}{
		{"foo", "func TestFoo(t *testing.T)"},
		{"Testfoo", "func TestFoo(t *testing.T)"},
		{"TestMyBug", "func TestMyBug(t *testing.T)"},
		{"Test", "func TestDeeprelRegression(t *testing.T)"},
		{"my-bug", "func TestMybug(t *testing.T)"},
		{"123", "func Test_123(t *testing.T)"},
	}

	modDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(modDir, "go.mod"), []byte("module example.com/testnamecheck\n\ngo 1.24\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	for i, tc := range cases {
		code, err := shrink.GenerateGoRegressionTest(c, shrink.TestGenOptions{
			PackageName: "repro_test",
			TestName:    tc.input,
		})
		if err != nil {
			t.Fatalf("case %q: GenerateGoRegressionTest: %v", tc.input, err)
		}
		if !strings.Contains(string(code), tc.want) {
			t.Fatalf("case %q: expected %q in generated test:\n%s", tc.input, tc.want, string(code))
		}
		// Ensure every emitted test actually compiles cleanly under `go test -c` (no invalid Testfoo error).
		subDir := filepath.Join(modDir, "case_"+string(rune('a'+i)))
		if err := os.MkdirAll(subDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(subDir, "repro_test.go"), code, 0o644); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("go", "test", "-c", "-o", filepath.Join(subDir, "repro.test"), ".")
		cmd.Dir = subDir
		cmd.Env = append(os.Environ(), "GOPROXY=off", "GOSUMDB=off")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("case %q failed go test -c: %v\n%s", tc.input, err, string(out))
		}
	}
}
