package sandbox_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/travisjeffery/deeprel/internal/oracle"
	"github.com/travisjeffery/deeprel/internal/sandbox"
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

func runAndEval(t *testing.T, target *sandbox.PreparedTarget, c *schema.Cassette, mode string) schema.Verdict {
	t.Helper()
	res := sandbox.Execute(context.Background(), c, sandbox.RunOptions{
		Target:      target,
		Mode:        mode,
		StepTimeout: 10 * time.Second,
	})
	return oracle.Evaluate(c, res.Observation, res.FaultsApplied, res.HarnessErr, res.ErrorDetail, res.Duration.Milliseconds())
}

func TestAllThreeFixturesBuggyVsFixed(t *testing.T) {
	root := repoRoot(t)

	t.Run("outbox-crash", func(t *testing.T) {
		target, err := sandbox.PrepareTarget(context.Background(), filepath.Join(root, "fixtures", "outbox-crash"))
		if err != nil {
			t.Fatalf("PrepareTarget: %v", err)
		}
		defer target.Close()

		c := &schema.Cassette{
			Schema:  1,
			ID:      "cas-outbox",
			Fixture: "outbox-crash",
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

		vBuggy := runAndEval(t, target, c, "buggy")
		if vBuggy.Status != schema.StatusConfirmed || vBuggy.ExitCode != schema.ExitConfirmed {
			t.Fatalf("buggy outbox expected confirmed/1, got %s/%d: %s", vBuggy.Status, vBuggy.ExitCode, vBuggy.Summary)
		}
		if len(vBuggy.Violations) == 0 {
			t.Fatal("expected concrete violations for buggy outbox")
		}

		vFixed := runAndEval(t, target, c, "fixed")
		if vFixed.Status != schema.StatusRefuted || vFixed.ExitCode != schema.ExitPass {
			t.Fatalf("fixed outbox expected refuted/0, got %s/%d: %s", vFixed.Status, vFixed.ExitCode, vFixed.Summary)
		}

		// Non-exercised trace -> inconclusive (exit 3).
		cNoop := &schema.Cassette{
			Schema:  1,
			Fixture: "outbox-crash",
			Oracle:  &schema.OracleSpec{Invariant: oracle.InvariantAtMostOnceDelivery},
			Steps:   []schema.Step{{Op: "noop"}},
		}
		vInc := runAndEval(t, target, cNoop, "buggy")
		if vInc.Status != schema.StatusInconclusive || vInc.ExitCode != schema.ExitInconclusive {
			t.Fatalf("noop trace expected inconclusive/3, got %s/%d: %s", vInc.Status, vInc.ExitCode, vInc.Summary)
		}
	})

	t.Run("retry-store-duplicate-and-partial-write", func(t *testing.T) {
		target, err := sandbox.PrepareTarget(context.Background(), filepath.Join(root, "fixtures", "retry-store"))
		if err != nil {
			t.Fatalf("PrepareTarget: %v", err)
		}
		defer target.Close()

		// 1. Non-idempotent retry/duplicate schedule.
		cDup := &schema.Cassette{
			Schema:  1,
			ID:      "cas-retry-dup",
			Fixture: "retry-store",
			Oracle: &schema.OracleSpec{
				Invariant:             oracle.InvariantIdempotentApplyAndState,
				RequireFaultTriggered: true,
			},
			Steps: []schema.Step{
				{Op: "apply", Key: "tx-1", Value: "100"},
				{Op: "fault", Kind: "duplicate", Count: 1},
			},
		}
		if v := runAndEval(t, target, cDup, "buggy"); v.Status != schema.StatusConfirmed || v.ExitCode != schema.ExitConfirmed {
			t.Fatalf("buggy retry duplicate expected confirmed/1, got %s/%d: %s", v.Status, v.ExitCode, v.Summary)
		}
		if v := runAndEval(t, target, cDup, "fixed"); v.Status != schema.StatusRefuted || v.ExitCode != schema.ExitPass {
			t.Fatalf("fixed retry duplicate expected refuted/0, got %s/%d: %s", v.Status, v.ExitCode, v.Summary)
		}

		// 2. Partial-write + SIGKILL mid-write crash schedule.
		cPartial := &schema.Cassette{
			Schema:  1,
			ID:      "cas-retry-partial",
			Fixture: "retry-store",
			Oracle: &schema.OracleSpec{
				Invariant:             oracle.InvariantIdempotentApplyAndState,
				RequireFaultTriggered: true,
			},
			Steps: []schema.Step{
				{Op: "apply", Key: "tx-1", Value: "100"},
				{Op: "fault", Kind: "partial_write", At: "mid_state_write", Bytes: 12},
				{Op: "apply", Key: "tx-2", Value: "50"},
				{Op: "restart"},
				{Op: "apply", Key: "tx-2", Value: "50"},
			},
		}
		if v := runAndEval(t, target, cPartial, "buggy"); v.Status != schema.StatusConfirmed || v.ExitCode != schema.ExitConfirmed {
			t.Fatalf("buggy partial write expected confirmed/1, got %s/%d: %s", v.Status, v.ExitCode, v.Summary)
		}
		if v := runAndEval(t, target, cPartial, "fixed"); v.Status != schema.StatusRefuted || v.ExitCode != schema.ExitPass {
			t.Fatalf("fixed partial write expected refuted/0, got %s/%d: %s", v.Status, v.ExitCode, v.Summary)
		}
	})

	t.Run("restore-fence", func(t *testing.T) {
		target, err := sandbox.PrepareTarget(context.Background(), filepath.Join(root, "fixtures", "restore-fence"))
		if err != nil {
			t.Fatalf("PrepareTarget: %v", err)
		}
		defer target.Close()

		c := &schema.Cassette{
			Schema:  1,
			ID:      "cas-restore",
			Fixture: "restore-fence",
			Oracle: &schema.OracleSpec{
				Invariant: oracle.InvariantMonotonicGenerationFence,
			},
			Steps: []schema.Step{
				{Op: "acquire", Key: "node-a", Generation: 1},
				{Op: "write", Key: "node-a", Value: "v1", Generation: 1},
				{Op: "snapshot"},
				{Op: "acquire", Key: "node-b", Generation: 2},
				{Op: "write", Key: "node-b", Value: "v2", Generation: 2},
				{Op: "restore"},
				{Op: "write", Key: "node-a", Value: "stale-write", Generation: 1},
			},
		}

		if v := runAndEval(t, target, c, "buggy"); v.Status != schema.StatusConfirmed || v.ExitCode != schema.ExitConfirmed {
			t.Fatalf("buggy restore-fence expected confirmed/1, got %s/%d: %s", v.Status, v.ExitCode, v.Summary)
		}
		if v := runAndEval(t, target, c, "fixed"); v.Status != schema.StatusRefuted || v.ExitCode != schema.ExitPass {
			t.Fatalf("fixed restore-fence expected refuted/0, got %s/%d: %s", v.Status, v.ExitCode, v.Summary)
		}
	})
}

func TestNegativeControlsAndFaultPrimitives(t *testing.T) {
	// Build a real standalone Go helper binary in a temp dir inside this module's build context
	// to exercise pre-oracle panics, tracebacks, exit-1, malformed observations, env scrubbing,
	// closed_pipe (EPIPE), readonly_dir, truncate, reorder, and controlled timeout.
	helperDir := t.TempDir()
	helperSrc := `package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"syscall"
	"time"
)

func hitFailpoint(name string) error {
	if os.Getenv("DEEPREL_FAILPOINT") != name {
		return nil
	}
	if nfd, err := strconv.Atoi(os.Getenv("DEEPREL_FP_NOTIFY_FD")); err == nil && nfd >= 3 {
		_, _ = fmt.Fprintf(os.NewFile(uintptr(nfd), "notify"), "HIT:%s\n", name)
	}
	action := os.Getenv("DEEPREL_FAILPOINT_ACTION")
	if action == "closed_pipe" {
		signal.Ignore(syscall.SIGPIPE)
		if bfd, err := strconv.Atoi(os.Getenv("DEEPREL_BROKEN_PIPE_FD")); err == nil && bfd >= 3 {
			_, err := os.NewFile(uintptr(bfd), "bp").Write([]byte("probe\n"))
			return err
		}
	}
	if afd, err := strconv.Atoi(os.Getenv("DEEPREL_FP_ACK_FD")); err == nil && afd >= 3 {
		buf := make([]byte, 32)
		_, _ = os.NewFile(uintptr(afd), "ack").Read(buf)
	}
	return nil
}

func main() {
	mode := flag.String("mode", "buggy", "")
	op := flag.String("op", "", "")
	key := flag.String("key", "", "")
	flag.String("value", "", "")
	flag.Int64("generation", 0, "")
	flag.String("path", "", "")
	flag.Int("bytes", 0, "")
	flag.Int("count", 0, "")
	flag.Parse()

	stateDir := os.Getenv("DEEPREL_STATE_DIR")
	obsFile := os.Getenv("DEEPREL_OBSERVATION_FILE")
	_ = mode

	switch *op {
	case "panic":
		panic("simulated pre-oracle panic")
	case "traceback":
		fmt.Fprintln(os.Stderr, "Traceback (most recent call last):\n  File \"app.py\", line 1\nRuntimeError: boom")
		os.Exit(1)
	case "exit1":
		fmt.Fprintln(os.Stderr, "fatal unhandled error")
		os.Exit(1)
	case "check-env":
		leaked := os.Getenv("DEEPREL_TEST_HOST_SECRET") != ""
		noNet := os.Getenv("DEEPREL_NO_NETWORK") == "1"
		b, _ := json.Marshal(map[string]bool{"leaked": leaked, "no_net": noNet})
		_ = os.WriteFile(filepath.Join(stateDir, "env.json"), b, 0o644)
	case "pipe-write":
		err := hitFailpoint("pipe_fp")
		gotEPIPE := errors.Is(err, syscall.EPIPE)
		b, _ := json.Marshal(map[string]bool{"epipe": gotEPIPE})
		_ = os.WriteFile(filepath.Join(stateDir, "pipe.json"), b, 0o644)
	case "hang":
		_ = hitFailpoint("slow_fp")
		time.Sleep(5 * time.Second)
	case "failpoint-sigterm":
		// Simulate violating state written BEFORE fatal SIGTERM with NO stderr traceback.
		_ = os.WriteFile(filepath.Join(stateDir, "violated"), []byte("1"), 0o644)
		_ = hitFailpoint("fp_sig")
		_ = syscall.Kill(os.Getpid(), syscall.SIGTERM)
		time.Sleep(2 * time.Second)
	case "failpoint-hang":
		_ = os.WriteFile(filepath.Join(stateDir, "violated"), []byte("1"), 0o644)
		_ = hitFailpoint("fp_hang")
		time.Sleep(5 * time.Second)
	case "record":
		f, err := os.OpenFile(filepath.Join(stateDir, "order.log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		_, _ = fmt.Fprintln(f, *key)
		_ = f.Close()
	case "mark-bad-obs":
		_ = os.WriteFile(filepath.Join(stateDir, "bad_obs"), []byte(*key), 0o644)
	case "observe":
		if kind, err := os.ReadFile(filepath.Join(stateDir, "bad_obs")); err == nil {
			switch string(kind) {
			case "malformed":
				_ = os.WriteFile(obsFile, []byte("{not-json"), 0o644)
				return
			case "dupkey":
				_ = os.WriteFile(obsFile, []byte(` + "`" + `{"schema":1,"kind":"deeprel-observation","exercised":true,"exercised":false}` + "`" + `), 0o644)
				return
			case "panic":
				panic("observe panic")
			}
		}
		metrics := map[string]float64{"ok": 1}
		facts := map[string]any{}
		if _, err := os.Stat(filepath.Join(stateDir, "violated")); err == nil {
			metrics["ok"] = 0
		}
		if raw, err := os.ReadFile(filepath.Join(stateDir, "env.json")); err == nil {
			var m map[string]bool
			_ = json.Unmarshal(raw, &m)
			facts["secret_leaked"] = m["leaked"]
			facts["no_network_set"] = m["no_net"]
		}
		if raw, err := os.ReadFile(filepath.Join(stateDir, "pipe.json")); err == nil {
			var m map[string]bool
			_ = json.Unmarshal(raw, &m)
			facts["epipe_observed"] = m["epipe"]
		}
		if raw, err := os.ReadFile(filepath.Join(stateDir, "order.log")); err == nil {
			facts["order"] = string(raw)
		}
		obs := map[string]any{
			"schema":    1,
			"kind":      "deeprel-observation",
			"invariant": "custom_assertions",
			"exercised": true,
			"metrics":   metrics,
			"facts":     facts,
		}
		raw, _ := json.Marshal(obs)
		_ = os.WriteFile(obsFile, raw, 0o644)
	}
}
`
	goMod := "module example.com/helper\n\ngo 1.24\n"
	if err := os.WriteFile(filepath.Join(helperDir, "go.mod"), []byte(goMod), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(helperDir, "main.go"), []byte(helperSrc), 0o644); err != nil {
		t.Fatal(err)
	}

	target, err := sandbox.PrepareTarget(context.Background(), helperDir)
	if err != nil {
		t.Fatalf("PrepareTarget(helper): %v", err)
	}
	defer target.Close()

	// Pre-oracle crash/panic/traceback/exit1/malformed-obs MUST ALWAYS be exit 2 (StatusError), NEVER confirmed!
	negCases := []struct {
		name  string
		steps []schema.Step
	}{
		{"pre_oracle_panic", []schema.Step{{Op: "panic"}}},
		{"stderr_traceback", []schema.Step{{Op: "traceback"}}},
		{"exit1_without_oracle", []schema.Step{{Op: "exit1"}}},
		{"malformed_observation", []schema.Step{{Op: "mark-bad-obs", Key: "malformed"}}},
		{"dupkey_observation", []schema.Step{{Op: "mark-bad-obs", Key: "dupkey"}}},
		{"observe_panic", []schema.Step{{Op: "mark-bad-obs", Key: "panic"}}},
	}
	for _, tc := range negCases {
		t.Run(tc.name, func(t *testing.T) {
			c := &schema.Cassette{
				Schema: 1,
				Oracle: &schema.OracleSpec{Invariant: oracle.InvariantCustomAssertions},
				Steps:  tc.steps,
			}
			v := runAndEval(t, target, c, "buggy")
			if v.Status != schema.StatusError || v.ExitCode != schema.ExitError {
				t.Fatalf("%s expected error/2 (NEVER confirmed), got %s/%d: %s", tc.name, v.Status, v.ExitCode, v.Summary)
			}
		})
	}

	// Explicit env scrubbing check.
	t.Run("env_scrubbing", func(t *testing.T) {
		t.Setenv("DEEPREL_TEST_HOST_SECRET", "must-not-leak")
		c := &schema.Cassette{
			Schema: 1,
			Oracle: &schema.OracleSpec{
				Invariant: oracle.InvariantCustomAssertions,
				Assertions: []schema.Assertion{
					{Name: "no_secret_leak", Fact: "secret_leaked", Op: "bool_eq", Bool: false},
					{Name: "no_network_env", Fact: "no_network_set", Op: "bool_eq", Bool: true},
				},
			},
			Steps: []schema.Step{{Op: "check-env"}},
		}
		v := runAndEval(t, target, c, "buggy")
		if v.Status != schema.StatusRefuted || v.ExitCode != schema.ExitPass {
			t.Fatalf("env scrubbing failed: %s/%d: %s", v.Status, v.ExitCode, v.Summary)
		}
	})

	// Real closed_pipe (EPIPE) fault primitive.
	t.Run("closed_pipe_epipe", func(t *testing.T) {
		c := &schema.Cassette{
			Schema: 1,
			Oracle: &schema.OracleSpec{
				Invariant:             oracle.InvariantCustomAssertions,
				RequireFaultTriggered: true,
				Assertions: []schema.Assertion{
					{Name: "epipe_seen", Fact: "epipe_observed", Op: "bool_eq", Bool: true},
				},
			},
			Steps: []schema.Step{
				{Op: "fault", Kind: "closed_pipe", At: "pipe_fp"},
				{Op: "pipe-write"},
			},
		}
		v := runAndEval(t, target, c, "buggy")
		if v.Status != schema.StatusRefuted || v.ExitCode != schema.ExitPass {
			t.Fatalf("closed_pipe check failed: %s/%d: %s", v.Status, v.ExitCode, v.Summary)
		}
	})

	// Controlled timeout fault primitive.
	t.Run("controlled_timeout", func(t *testing.T) {
		c := &schema.Cassette{
			Schema: 1,
			Oracle: &schema.OracleSpec{
				Invariant:             oracle.InvariantCustomAssertions,
				RequireFaultTriggered: true,
				Assertions: []schema.Assertion{
					{Name: "ok", Metric: "ok", Op: "eq", Value: 1},
				},
			},
			Steps: []schema.Step{
				{Op: "fault", Kind: "timeout", At: "slow_fp", TimeoutMS: 120},
				{Op: "hang"},
			},
		}
		v := runAndEval(t, target, c, "buggy")
		if v.Status != schema.StatusRefuted || v.ExitCode != schema.ExitPass {
			t.Fatalf("controlled timeout failed: %s/%d: %s", v.Status, v.ExitCode, v.Summary)
		}
	})

	// Reorder + readonly_dir + truncate primitives.
	t.Run("reorder_and_readonly_and_truncate", func(t *testing.T) {
		c := &schema.Cassette{
			Schema: 1,
			Oracle: &schema.OracleSpec{
				Invariant:             oracle.InvariantCustomAssertions,
				RequireFaultTriggered: true,
				Assertions: []schema.Assertion{
					{Name: "ok", Metric: "ok", Op: "eq", Value: 1},
				},
			},
			Steps: []schema.Step{
				{Op: "fault", Kind: "reorder"},
				{Op: "record", Key: "first"},
				{Op: "record", Key: "second"},
				{Op: "fault", Kind: "readonly_dir"},
				{Op: "record", Key: "blocked"},
				{Op: "fault", Kind: "writable_dir"},
				{Op: "fault", Kind: "truncate", Path: "order.log", Bytes: 6},
			},
		}
		v := runAndEval(t, target, c, "buggy")
		if v.Status != schema.StatusRefuted || v.ExitCode != schema.ExitPass {
			t.Fatalf("reorder/readonly/truncate failed: %s/%d: %s", v.Status, v.ExitCode, v.Summary)
		}
		orderVal, _ := v.Observation.Facts["order"].(string)
		if !strings.HasPrefix(orderVal, "second") {
			t.Fatalf("expected reordered truncated log starting with \"second\", got %q", orderVal)
		}
	})

	// Blocker 1 regression: fatal signal (SIGTERM without traceback) or unexpected timeout
	// AFTER failpoint / closed_pipe triggers MUST return StatusError (exit 2), NEVER StatusConfirmed (exit 1)!
	t.Run("fatal_signal_after_failpoint_is_error_never_confirmed", func(t *testing.T) {
		for _, kind := range []string{"failpoint", "closed_pipe"} {
			t.Run(kind, func(t *testing.T) {
				c := &schema.Cassette{
					Schema: 1,
					Oracle: &schema.OracleSpec{
						Invariant: oracle.InvariantCustomAssertions,
						Assertions: []schema.Assertion{
							{Name: "ok_must_be_1", Metric: "ok", Op: "eq", Value: 1},
						},
					},
					Steps: []schema.Step{
						{Op: "fault", Kind: kind, At: "fp_sig"},
						{Op: "failpoint-sigterm"},
					},
				}
				v := runAndEval(t, target, c, "buggy")
				if v.Status != schema.StatusError || v.ExitCode != schema.ExitError {
					t.Fatalf("SIGTERM after %s must be error/2 (NEVER confirmed), got %s/%d: %s", kind, v.Status, v.ExitCode, v.Summary)
				}
			})
		}
	})

	t.Run("unexpected_timeout_after_failpoint_is_error_never_confirmed", func(t *testing.T) {
		c := &schema.Cassette{
			Schema: 1,
			Oracle: &schema.OracleSpec{
				Invariant: oracle.InvariantCustomAssertions,
				Assertions: []schema.Assertion{
					{Name: "ok_must_be_1", Metric: "ok", Op: "eq", Value: 1},
				},
			},
			Steps: []schema.Step{
				{Op: "fault", Kind: "failpoint", At: "fp_hang"},
				{Op: "failpoint-hang"},
			},
		}
		res := sandbox.Execute(context.Background(), c, sandbox.RunOptions{
			Target:      target,
			Mode:        "buggy",
			StepTimeout: 150 * time.Millisecond,
		})
		v := oracle.Evaluate(c, res.Observation, res.FaultsApplied, res.HarnessErr, res.ErrorDetail, res.Duration.Milliseconds())
		if v.Status != schema.StatusError || v.ExitCode != schema.ExitError {
			t.Fatalf("unexpected timeout after failpoint must be error/2, got %s/%d: %s", v.Status, v.ExitCode, v.Summary)
		}
	})

	// Later 1 regression: parent context cancellation must NOT be attributed to controlled timeout.
	t.Run("parent_cancel_is_error_not_controlled_timeout", func(t *testing.T) {
		parentCtx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
		defer cancel()
		c := &schema.Cassette{
			Schema: 1,
			Oracle: &schema.OracleSpec{
				Invariant:             oracle.InvariantCustomAssertions,
				RequireFaultTriggered: true,
				Assertions:            []schema.Assertion{{Name: "ok", Metric: "ok", Op: "eq", Value: 1}},
			},
			Steps: []schema.Step{
				{Op: "fault", Kind: "timeout", At: "slow_fp", TimeoutMS: 5000},
				{Op: "hang"},
			},
		}
		res := sandbox.Execute(parentCtx, c, sandbox.RunOptions{
			Target:      target,
			Mode:        "buggy",
			StepTimeout: 10 * time.Second,
		})
		v := oracle.Evaluate(c, res.Observation, res.FaultsApplied, res.HarnessErr, res.ErrorDetail, res.Duration.Milliseconds())
		if v.Status != schema.StatusError || v.ExitCode != schema.ExitError {
			t.Fatalf("parent ctx cancellation must be error/2, got %s/%d: %s", v.Status, v.ExitCode, v.Summary)
		}
	})

	// Later 2 regression: partial_write overwriting prior armed fault records superseded event.
	t.Run("superseded_armed_fault_recorded_on_partial_write", func(t *testing.T) {
		c := &schema.Cassette{
			Schema: 1,
			Oracle: &schema.OracleSpec{
				Invariant:  oracle.InvariantCustomAssertions,
				Assertions: []schema.Assertion{{Name: "ok", Metric: "ok", Op: "eq", Value: 1}},
			},
			Steps: []schema.Step{
				{Op: "fault", Kind: "sigkill", At: "never_used"},
				{Op: "fault", Kind: "partial_write", At: "also_unused", Bytes: 8},
				{Op: "record", Key: "done"},
			},
		}
		res := sandbox.Execute(context.Background(), c, sandbox.RunOptions{
			Target:      target,
			Mode:        "buggy",
			StepTimeout: 5 * time.Second,
		})
		if res.HarnessErr != nil {
			t.Fatalf("unexpected harness err: %v", res.HarnessErr)
		}
		foundSuperseded := false
		for _, ev := range res.FaultsApplied {
			if ev.Kind == "sigkill" && !ev.Triggered && strings.Contains(ev.Detail, "superseded") {
				foundSuperseded = true
			}
		}
		if !foundSuperseded {
			t.Fatalf("expected superseded sigkill fault event, got %+v", res.FaultsApplied)
		}
	})
}
