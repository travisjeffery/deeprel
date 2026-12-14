package target_test

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/travisjeffery/deeprel/internal/oracle"
	"github.com/travisjeffery/deeprel/internal/schema"
	"github.com/travisjeffery/deeprel/internal/shrink"
	"github.com/travisjeffery/deeprel/internal/target"
)

func deeprelModuleRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	root := filepath.Clean(filepath.Join(filepath.Dir(file), "..", ".."))
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("resolve module root %q: %v", root, err)
	}
	return root
}

func writeSyntheticGoServiceRepo(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	modRoot := deeprelModuleRoot(t)

	goMod := "module example.com/servicefaults\n\ngo 1.24\n\n" +
		"require github.com/travisjeffery/deeprel v0.0.0\n\n" +
		"replace github.com/travisjeffery/deeprel => " + filepath.ToSlash(modRoot) + "\n"
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte(goMod), 0o644); err != nil {
		t.Fatal(err)
	}

	serviceSrc := `package servicefaults

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"io"
	"net/http"
	"time"
)

func FetchUpstream(ctx context.Context, url, token string, buggy bool) ([]byte, error) {
	client := &http.Client{
		Timeout: 120 * time.Millisecond,
	}
	if buggy {
		// Bug: follows cross-host 302 redirects and forwards Authorization header!
		client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
			if len(via) > 0 {
				req.Header.Set("Authorization", via[0].Header.Get("Authorization"))
			}
			return nil
		}
	} else {
		// Fix: refuses cross-host redirects so credentials never cross origins.
		client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
			if len(via) > 0 && req.URL.Host != via[0].URL.Host {
				return errors.New("cross-host redirect refused")
			}
			return nil
		}
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", token)

	resp, err := client.Do(req)
	if err != nil {
		if buggy {
			// Bug: misclassifies timeout/network errors as empty success!
			return nil, nil
		}
		return nil, err
	}
	defer resp.Body.Close()

	body, readErr := io.ReadAll(resp.Body)
	if readErr != nil {
		if buggy {
			// Bug: ignores mid-body truncation / TCP reset error and returns partial bytes!
			return body, nil
		}
		return nil, readErr
	}
	return body, nil
}

func RunWithAdvisoryLock(ctx context.Context, db *sql.DB, lockKey string, buggy bool) error {
	conn, err := db.Conn(ctx)
	if err != nil {
		return err
	}
	if _, err := conn.ExecContext(ctx, "SELECT pg_advisory_lock($1)", lockKey); err != nil {
		_ = conn.Close()
		return err
	}
	_, unlockErr := conn.ExecContext(ctx, "SELECT pg_advisory_unlock($1)", lockKey)
	if unlockErr != nil {
		if !buggy {
			// Fix: discard poisoned connection from pool via driver.ErrBadConn so session lock is released.
			_ = conn.Raw(func(_ any) error { return driver.ErrBadConn })
		}
		_ = conn.Close()
		return unlockErr
	}
	return conn.Close()
}

func CommitLeaseUpdate(ctx context.Context, db *sql.DB, buggy bool) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "UPDATE leases SET owner = 'node1'"); err != nil {
		if !buggy {
			_ = tx.Rollback()
		}
		return err
	}
	if err := tx.Commit(); err != nil {
		if buggy {
			// Bug: swallows stale-tx commit error and reports success!
			return nil
		}
		return err
	}
	return nil
}

type CleanupStore struct {
	Cleaned bool
}

func PutWithCleanup(ctx context.Context, store *CleanupStore, buggy bool) error {
	if err := ctx.Err(); err != nil {
		if buggy {
			// Bug: reuses canceled/expired caller context for cleanup, skipping cleanup!
			if ctx.Err() == nil {
				store.Cleaned = true
			}
			return err
		}
		// Fix: uses detached cleanup context when caller context is canceled/expired.
		cleanupCtx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if cleanupCtx.Err() == nil {
			store.Cleaned = true
		}
		return err
	}
	store.Cleaned = true
	return nil
}
`
	if err := os.WriteFile(filepath.Join(dir, "service.go"), []byte(serviceSrc), 0o644); err != nil {
		t.Fatal(err)
	}

	testSrc := `package servicefaults

import (
	"context"
	"errors"
	"io"
	"net/http"
	"testing"

	"github.com/travisjeffery/deeprel/faulttest"
)

func isBuggy(ctrl *faulttest.Controller) bool {
	return ctrl.Mode() != "fixed"
}

func TestNoiseBaseline(t *testing.T) {
	// Benign baseline test that never triggers faults (should be dropped by shrink).
}

func TestHTTPRedirectFault(t *testing.T) {
	ctrl := faulttest.FromEnv()
	srv := faulttest.NewHTTPServer(ctrl, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "{\"ok\":true}\n")
	}))
	defer srv.Close()

	_, _ = FetchUpstream(context.Background(), srv.URL()+"/upstream", "Bearer secret-token", isBuggy(ctrl))

	// Shrinker precondition guard: only assert cross-host leak when redirect fault actually fired.
	if ctrl.TriggeredCount() == 0 {
		return
	}
	if srv.RedirectSink().HeaderLeaked("Authorization") {
		t.Fatalf("cross-host 302 redirect leaked Authorization header to %s", srv.RedirectURL())
	}
}

func TestHTTPBodyDropFault(t *testing.T) {
	ctrl := faulttest.FromEnv()
	srv := faulttest.NewHTTPServer(ctrl, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "{\"complete\":true}\n")
	}))
	defer srv.Close()

	body, err := FetchUpstream(context.Background(), srv.URL()+"/stream", "Bearer tok", isBuggy(ctrl))
	if ctrl.TriggeredCount() == 0 {
		if err != nil {
			t.Fatalf("unexpected error on healthy stream: %v", err)
		}
		return
	}
	if err == nil {
		t.Fatalf("expected error on mid-body TCP drop, got silent partial body %q", string(body))
	}
}

func TestHTTPTimeoutFault(t *testing.T) {
	ctrl := faulttest.FromEnv()
	srv := faulttest.NewHTTPServer(ctrl, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "{\"ok\":true}\n")
	}))
	defer srv.Close()

	_, err := FetchUpstream(context.Background(), srv.URL()+"/slow", "Bearer tok", isBuggy(ctrl))
	if ctrl.TriggeredCount() == 0 {
		return
	}
	if err == nil {
		t.Fatal("expected HTTP timeout error, got nil")
	}
}

func TestSQLAdvisoryUnlockLeakFault(t *testing.T) {
	ctrl := faulttest.FromEnv()
	db, mem := faulttest.OpenMemoryDB(ctrl)
	defer db.Close()

	_ = RunWithAdvisoryLock(context.Background(), db, "lock-1", isBuggy(ctrl))
	if ctrl.TriggeredCount() == 0 {
		return
	}
	if leaked := mem.LeakedLocks(); len(leaked) > 0 {
		t.Fatalf("advisory lock leaked in sql.DB pool after unlock failure: %v", leaked)
	}
}

func TestSQLLockTimeoutAndStaleTxFault(t *testing.T) {
	ctrl := faulttest.FromEnv()
	db, mem := faulttest.OpenMemoryDB(ctrl)
	defer db.Close()

	err := CommitLeaseUpdate(context.Background(), db, isBuggy(ctrl))
	if ctrl.TriggeredCount() == 0 {
		if err != nil {
			t.Fatalf("unexpected error without fault: %v", err)
		}
		return
	}
	if err == nil {
		t.Fatal("expected SQL fault error to propagate, got nil")
	}
	if mem.OpenTxCount() != 0 {
		t.Fatalf("leaked open transaction on SQL fault: open=%d", mem.OpenTxCount())
	}
}

func TestContextCancelAndDeadlineFault(t *testing.T) {
	ctrl := faulttest.FromEnv()
	ctx, cancel := faulttest.ContextFromController(context.Background(), ctrl, "cleanup")
	defer cancel()

	store := &CleanupStore{}
	err := PutWithCleanup(ctx, store, isBuggy(ctrl))
	if ctrl.TriggeredCount() == 0 {
		if err != nil {
			t.Fatalf("unexpected baseline error: %v", err)
		}
		return
	}
	if !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected context cancel/deadline error, got %v", err)
	}
	if !store.Cleaned {
		t.Fatal("cleanup skipped because canceled/expired caller context was reused")
	}
}
`
	if err := os.WriteFile(filepath.Join(dir, "service_test.go"), []byte(testSrc), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestGoServiceFaultHelpersEndToEndShrinkNegativeControlsAndInitTemplate(t *testing.T) {
	ctx := context.Background()
	repo := writeSyntheticGoServiceRepo(t)
	outDir := filepath.Join(t.TempDir(), "svc-scaffold")

	// 1. Scaffold via init-target --kind go-test --service-faults.
	rep, err := target.Init(ctx, target.InitOptions{
		RepoDir:       repo,
		Kind:          schema.TargetAdapterGoTest,
		OutDir:        outDir,
		TestPattern:   "^Test",
		ServiceFaults: true,
	})
	if err != nil {
		t.Fatalf("Init go-test --service-faults: %v", err)
	}
	if len(rep.Templates) != 1 {
		t.Fatalf("expected 1 scaffolded Go service fault template, got %v", rep.Templates)
	}
	rawTmpl, err := os.ReadFile(rep.Templates[0])
	if err != nil {
		t.Fatalf("read template: %v", err)
	}
	if !strings.Contains(string(rawTmpl), "github.com/travisjeffery/deeprel/faulttest") {
		t.Fatalf("template missing faulttest import: %s", string(rawTmpl))
	}

	// Copy the generated template directly into the repo (matching package name) to prove it compiles & passes!
	tmplCopy := strings.Replace(string(rawTmpl), "package "+filepath.Base(repo)+"_test", "package servicefaults_test", 1)
	if !strings.HasPrefix(tmplCopy, "package servicefaults_test") {
		if idx := strings.IndexByte(tmplCopy, '\n'); idx > 0 {
			tmplCopy = "package servicefaults_test" + tmplCopy[idx:]
		}
	}
	if err := os.WriteFile(filepath.Join(repo, "scaffolded_template_test.go"), []byte(tmplCopy), 0o644); err != nil {
		t.Fatal(err)
	}

	m, absPath, err := target.LoadManifest(rep.ManifestPath)
	if err != nil {
		t.Fatalf("LoadManifest: %v", err)
	}
	prep, err := target.Prepare(ctx, m, absPath)
	if err != nil {
		t.Fatalf("Prepare go-test with compiled template: %v", err)
	}
	defer prep.Close()

	eval := func(c *schema.Cassette, mode string) schema.Verdict {
		res := target.Execute(ctx, prep, c, target.RunOptions{Mode: mode, StepTimeout: 8 * time.Second})
		eff := target.EffectiveCassetteForOracle(c, m)
		return oracle.Evaluate(eff, res.Observation, res.FaultsApplied, res.HarnessErr, res.ErrorDetail, res.Duration.Milliseconds())
	}

	// Verify the scaffolded starter cassettes pass cleanly against the compiled template!
	for _, casPath := range rep.Cassettes {
		base := filepath.Base(casPath)
		if !strings.HasPrefix(base, "http-") && !strings.HasPrefix(base, "sql-") && !strings.HasPrefix(base, "ctx-") {
			continue
		}
		rawCas, err := os.ReadFile(casPath)
		if err != nil {
			t.Fatalf("read starter cassette %s: %v", base, err)
		}
		cas, err := schema.ParseCassette(rawCas)
		if err != nil {
			t.Fatalf("parse starter cassette %s: %v", base, err)
		}
		v := eval(cas, "fixed")
		if v.Status != schema.StatusRefuted || v.ExitCode != schema.ExitPass {
			t.Fatalf("scaffolded template + starter cassette %s expected refuted/0, got %s/%d: %s (faults=%+v)", base, v.Status, v.ExitCode, v.Summary, v.FaultsApplied)
		}
	}

	// 2. End-to-end buggy confirmed + shrink + Schema 1 roundtrip + fixed negative control across HTTP, SQL, and Context!
	cases := []struct {
		name      string
		faultStep schema.Step
		testKey   string
	}{
		{
			name:      "http_cross_host_302_redirect",
			faultStep: schema.Step{Op: "fault", Kind: "http_redirect", At: "/upstream"},
			testKey:   "^TestHTTPRedirectFault$",
		},
		{
			name:      "http_mid_body_tcp_drop",
			faultStep: schema.Step{Op: "fault", Kind: "http_body_drop", At: "/stream", Bytes: 12},
			testKey:   "^TestHTTPBodyDropFault$",
		},
		{
			name:      "http_timeout",
			faultStep: schema.Step{Op: "fault", Kind: "http_timeout", At: "/slow", TimeoutMS: 500},
			testKey:   "^TestHTTPTimeoutFault$",
		},
		{
			name:      "sql_advisory_unlock_error",
			faultStep: schema.Step{Op: "fault", Kind: "sql_error", At: "pg_advisory_unlock", Value: "unlock failed"},
			testKey:   "^TestSQLAdvisoryUnlockLeakFault$",
		},
		{
			name:      "sql_lock_timeout",
			faultStep: schema.Step{Op: "fault", Kind: "sql_lock_timeout", At: "UPDATE", TimeoutMS: 20},
			testKey:   "^TestSQLLockTimeoutAndStaleTxFault$",
		},
		{
			name:      "sql_stale_tx",
			faultStep: schema.Step{Op: "fault", Kind: "sql_stale_tx", At: "COMMIT"},
			testKey:   "^TestSQLLockTimeoutAndStaleTxFault$",
		},
		{
			name:      "ctx_cancel",
			faultStep: schema.Step{Op: "fault", Kind: "ctx_cancel", At: "cleanup"},
			testKey:   "^TestContextCancelAndDeadlineFault$",
		},
		{
			name:      "ctx_deadline",
			faultStep: schema.Step{Op: "fault", Kind: "ctx_deadline", At: "cleanup"},
			testKey:   "^TestContextCancelAndDeadlineFault$",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			bloated := &schema.Cassette{
				Schema:  1,
				ID:      "svc-" + tc.name,
				Fixture: m.Name,
				Oracle:  &schema.OracleSpec{Invariant: oracle.InvariantTargetContract, RequireFaultTriggered: true},
				Steps: []schema.Step{
					{Op: "noop"},
					{Op: "test", Key: "^TestNoiseBaseline$"},
					tc.faultStep,
					{Op: "test", Key: tc.testKey},
					{Op: "test", Key: "^TestNoiseBaseline$"},
				},
			}

			vBuggy := eval(bloated, "buggy")
			if vBuggy.Status != schema.StatusConfirmed || vBuggy.ExitCode != schema.ExitConfirmed {
				t.Fatalf("%s buggy expected confirmed/1, got %s/%d: %s (faults=%+v)", tc.name, vBuggy.Status, vBuggy.ExitCode, vBuggy.Summary, vBuggy.FaultsApplied)
			}
			if ft, ok := vBuggy.Observation.Facts["faults_triggered"].(float64); !ok || ft < 1 {
				t.Fatalf("%s buggy expected observation.facts.faults_triggered >= 1, got %+v", tc.name, vBuggy.Observation.Facts)
			}

			vFixed := eval(bloated, "fixed")
			if vFixed.Status != schema.StatusRefuted || vFixed.ExitCode != schema.ExitPass {
				t.Fatalf("%s fixed expected refuted/0, got %s/%d: %s (faults=%+v)", tc.name, vFixed.Status, vFixed.ExitCode, vFixed.Summary, vFixed.FaultsApplied)
			}

			// Shrink bloated 5-step cassette to 1-minimal 2-step [fault, test] and verify Schema 1 roundtrip!
			sres, err := shrink.Minimize(ctx, bloated, func(_ context.Context, steps []schema.Step) schema.Verdict {
				cand := *bloated
				cand.Steps = steps
				return eval(&cand, "buggy")
			}, shrink.Options{MaxEvaluations: 64})
			if err != nil {
				t.Fatalf("%s shrink: %v", tc.name, err)
			}
			if !sres.Stats.OneMinimal || len(sres.Cassette.Steps) != 2 {
				t.Fatalf("%s expected 1-minimal 2-step cassette, got stats=%+v steps=%+v", tc.name, sres.Stats, sres.Cassette.Steps)
			}
			if sres.Cassette.Steps[0].Op != "fault" || sres.Cassette.Steps[0].Kind != tc.faultStep.Kind {
				t.Fatalf("%s shrink dropped required fault step: %+v", tc.name, sres.Cassette.Steps)
			}

			rawS1, err := schema.ExportSchema1(sres.Cassette)
			if err != nil {
				t.Fatalf("%s ExportSchema1: %v", tc.name, err)
			}
			parsedS1, err := schema.ParseSchema1(rawS1)
			if err != nil {
				t.Fatalf("%s ParseSchema1: %v", tc.name, err)
			}
			if v := eval(parsedS1, "buggy"); v.Status != schema.StatusConfirmed {
				t.Fatalf("%s Schema 1 buggy expected confirmed, got %s: %s", tc.name, v.Status, v.Summary)
			}
			if v := eval(parsedS1, "fixed"); v.Status != schema.StatusRefuted {
				t.Fatalf("%s Schema 1 fixed expected refuted, got %s: %s", tc.name, v.Status, v.Summary)
			}
		})
	}

	// 3. Unmatched service fault -> faults_triggered == 0 -> inconclusive (exit 3) under require_fault_triggered: true!
	unmatched := &schema.Cassette{
		Schema:  1,
		ID:      "svc-unmatched-fault",
		Fixture: m.Name,
		Oracle:  &schema.OracleSpec{Invariant: oracle.InvariantTargetContract, RequireFaultTriggered: true},
		Steps: []schema.Step{
			{Op: "fault", Kind: "http_redirect", At: "/never-hit"},
			{Op: "test", Key: "^TestHTTPRedirectFault$"},
		},
	}
	if v := eval(unmatched, "buggy"); v.Status != schema.StatusInconclusive || v.ExitCode != schema.ExitInconclusive {
		t.Fatalf("unmatched service fault expected inconclusive/3, got %s/%d: %s", v.Status, v.ExitCode, v.Summary)
	}
}
