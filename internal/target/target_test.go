package target_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/travisjeffery/deeprel/internal/oracle"
	"github.com/travisjeffery/deeprel/internal/schema"
	"github.com/travisjeffery/deeprel/internal/shrink"
	"github.com/travisjeffery/deeprel/internal/target"
)

// writeSyntheticCLIRepo builds a realistic zero-dep Go CLI repo with both --mode buggy and --mode fixed
// supporting durable JSONL/JSON state, lockfile recovery, EPIPE handling, stdout SIGKILL, and hung child testing.
func writeSyntheticCLIRepo(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/synthcli\n\ngo 1.24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	src := `package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

type eventRec struct {
	ID    string ` + "`json:\"id\"`" + `
	Value int64  ` + "`json:\"value\"`" + `
}

type summaryState struct {
	Balance int64 ` + "`json:\"balance\"`" + `
}

func main() {
	mode := flag.String("mode", "buggy", "buggy or fixed")
	op := flag.String("op", "apply", "operation")
	key := flag.String("key", "", "idempotency key")
	value := flag.String("value", "0", "numeric value")
	flag.String("path", "", "")
	flag.Int64("generation", 0, "")
	flag.Int("bytes", 0, "")
	flag.Int("count", 0, "")
	flag.Parse()

	stateDir := os.Getenv("DEEPREL_STATE_DIR")
	if stateDir == "" {
		stateDir = "."
	}
	if err := run(stateDir, *mode, *op, *key, *value); err != nil {
		fmt.Fprintf(os.Stderr, "synthcli error: %v\n", err)
		os.Exit(1)
	}
}

func run(stateDir, mode, op, key, valStr string) error {
	switch op {
	case "panic":
		panic("intentional pre-oracle crash")
	case "hang":
		// Spawn a grandchild sleep process and record its PID to verify process-group reaping.
		child := exec.Command("sh", "-c", "sleep 30")
		if err := child.Start(); err != nil {
			return err
		}
		if pidFile := os.Getenv("TEST_GRANDCHILD_PID_FILE"); pidFile != "" {
			_ = os.WriteFile(pidFile, []byte(strconv.Itoa(child.Process.Pid)), 0o644)
		}
		_ = child.Wait()
		return nil
	case "stream_crash":
		// Emit a readiness marker then block so stdout-triggered SIGKILL kills cleanly.
		fmt.Println("READY")
		time.Sleep(10 * time.Second)
		return nil
	case "epipe_emit":
		signal.Ignore(syscall.SIGPIPE)
		_, wErr := os.Stdout.Write([]byte("emit-payload\n"))
		if wErr != nil {
			if mode == "fixed" {
				return fmt.Errorf("stdout write failed: %w", wErr)
			}
			// Buggy: silently ignores stdout EPIPE and exits 0.
			return nil
		}
		return nil
	case "restart":
		return nil
	case "apply":
		return handleApply(stateDir, mode, key, valStr)
	default:
		return fmt.Errorf("unknown op %q", op)
	}
}

func acquireLock(stateDir, mode string) (func(), error) {
	lockPath := filepath.Join(stateDir, "cli.lock")
	if raw, err := os.ReadFile(lockPath); err == nil {
		if mode == "buggy" {
			return nil, errors.New("lockfile already exists")
		}
		pid, convErr := strconv.Atoi(strings.TrimSpace(string(raw)))
		if convErr == nil && pid > 0 {
			if err := syscall.Kill(pid, 0); !errors.Is(err, syscall.ESRCH) {
				return nil, errors.New("lock held by live process")
			}
		}
		if err := os.Remove(lockPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
	}
	if err := os.WriteFile(lockPath, []byte(strconv.Itoa(os.Getpid())+"\n"), 0o644); err != nil {
		return nil, err
	}
	return func() { _ = os.Remove(lockPath) }, nil
}

func handleApply(stateDir, mode, key, valStr string) error {
	release, err := acquireLock(stateDir, mode)
	if err != nil {
		return err
	}
	defer release()

	amt, err := strconv.ParseInt(valStr, 10, 64)
	if err != nil {
		return err
	}
	logPath := filepath.Join(stateDir, "events.jsonl")
	sumPath := filepath.Join(stateDir, "summary.json")

	if mode == "fixed" {
		if err := repairTrailingTornJSONL(logPath); err != nil {
			return err
		}
	}

	seen, total := scanEvents(logPath)
	if mode == "fixed" && seen[key] {
		return writeSummaryAtomic(sumPath, summaryState{Balance: total})
	}

	rec := eventRec{ID: key, Value: amt}
	raw, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return err
	}
	if _, err := f.Write(append(raw, '\n')); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}

	newTotal := total + amt
	if mode == "fixed" {
		return writeSummaryAtomic(sumPath, summaryState{Balance: newTotal})
	}
	sumBytes, _ := json.Marshal(summaryState{Balance: newTotal})
	return os.WriteFile(sumPath, sumBytes, 0o644)
}

func scanEvents(path string) (map[string]bool, int64) {
	seen := make(map[string]bool)
	var total int64
	f, err := os.Open(path)
	if err != nil {
		return seen, 0
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var rec eventRec
		if err := json.Unmarshal([]byte(strings.TrimSpace(sc.Text())), &rec); err == nil && rec.ID != "" {
			seen[rec.ID] = true
			total += rec.Value
		}
	}
	return seen, total
}

func repairTrailingTornJSONL(path string) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	lines := strings.Split(string(raw), "\n")
	var good []string
	for _, line := range lines {
		t := strings.TrimSpace(line)
		if t == "" {
			continue
		}
		var rec eventRec
		if err := json.Unmarshal([]byte(t), &rec); err == nil && rec.ID != "" {
			good = append(good, t)
		}
	}
	var out strings.Builder
	for _, g := range good {
		out.WriteString(g)
		out.WriteByte('\n')
	}
	return writeFileAtomic(path, []byte(out.String()))
}

func writeSummaryAtomic(path string, st summaryState) error {
	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(path, append(raw, '\n'))
}

func writeFileAtomic(path string, raw []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		_ = os.Remove(name)
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		_ = os.Remove(name)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(name)
		return err
	}
	return os.Rename(name, path)
}
`
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

// writeSyntheticHTTPRepo builds a zero-dep Go HTTP service (supporting both loopback TCP and Unix sockets)
// with --mode buggy and --mode fixed implementations for SIGKILL, torn JSONL, duplicate Idempotency-Key,
// stale Unix socket, stale lockfile, and slow timeout handling.
func writeSyntheticHTTPRepo(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/synthhttp\n\ngo 1.24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	src := `package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

type applyReq struct {
	Key   string ` + "`json:\"key\"`" + `
	Value string ` + "`json:\"value\"`" + `
}

type eventRec struct {
	ID    string ` + "`json:\"id\"`" + `
	Value int64  ` + "`json:\"value\"`" + `
}

func main() {
	mode := flag.String("mode", "buggy", "buggy or fixed")
	flag.Parse()

	stateDir := os.Getenv("DEEPREL_STATE_DIR")
	if stateDir == "" {
		stateDir = "."
	}
	logPath := filepath.Join(stateDir, "events.jsonl")

	if lockPath := os.Getenv("DEEPREL_LOCK_PATH"); lockPath != "" {
		if raw, err := os.ReadFile(lockPath); err == nil {
			if *mode == "buggy" {
				fmt.Fprintf(os.Stderr, "stale lockfile present: %s\n", lockPath)
				os.Exit(1)
			}
			pid, convErr := strconv.Atoi(strings.TrimSpace(string(raw)))
			if convErr != nil || pid <= 0 || errors.Is(syscall.Kill(pid, 0), syscall.ESRCH) {
				_ = os.Remove(lockPath)
			} else {
				fmt.Fprintf(os.Stderr, "live lockfile held by pid %d\n", pid)
				os.Exit(1)
			}
		}
		if err := os.WriteFile(lockPath, []byte(strconv.Itoa(os.Getpid())+"\n"), 0o644); err != nil {
			fmt.Fprintf(os.Stderr, "write lockfile: %v\n", err)
			os.Exit(1)
		}
	}

	if *mode == "fixed" {
		if err := repairJSONL(logPath); err != nil {
			fmt.Fprintf(os.Stderr, "repair jsonl: %v\n", err)
			os.Exit(1)
		}
	}

	var ln net.Listener
	var err error
	if sockPath := os.Getenv("DEEPREL_SOCKET_PATH"); sockPath != "" {
		if *mode == "fixed" {
			if _, statErr := os.Lstat(sockPath); statErr == nil {
				if conn, dErr := net.DialTimeout("unix", sockPath, 100*time.Millisecond); dErr == nil {
					_ = conn.Close()
					fmt.Fprintf(os.Stderr, "unix socket already active: %s\n", sockPath)
					os.Exit(1)
				}
				_ = os.Remove(sockPath)
			}
		}
		ln, err = net.Listen("unix", sockPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "listen unix %s: %v\n", sockPath, err)
			os.Exit(1)
		}
	} else {
		addr := os.Getenv("ADDR")
		if addr == "" {
			addr = "127.0.0.1:8080"
		}
		ln, err = net.Listen("tcp", addr)
		if err != nil {
			fmt.Fprintf(os.Stderr, "listen tcp %s: %v\n", addr, err)
			os.Exit(1)
		}
	}

	var mu sync.Mutex
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("/slow", func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-time.After(5 * time.Second):
			w.WriteHeader(http.StatusOK)
		case <-r.Context().Done():
		}
	})
	mux.HandleFunc("/panic", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintln(os.Stderr, "panic: intentional server crash")
		os.Exit(2)
	})
	mux.HandleFunc("/apply", func(w http.ResponseWriter, r *http.Request) {
		var req applyReq
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		key := req.Key
		if hdr := r.Header.Get("Idempotency-Key"); hdr != "" {
			key = hdr
		}
		amt, _ := strconv.ParseInt(req.Value, 10, 64)

		mu.Lock()
		defer mu.Unlock()

		seen := loadSeenKeys(logPath)
		if *mode == "fixed" && seen[key] {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("{\"status\":\"duplicate\"}\n"))
			return
		}
		raw, _ := json.Marshal(eventRec{ID: key, Value: amt})
		f, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		_, wErr := f.Write(append(raw, '\n'))
		sErr := f.Sync()
		cErr := f.Close()
		if wErr != nil || sErr != nil || cErr != nil {
			http.Error(w, "write failed", http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("{\"status\":\"ok\"}\n"))
	})

	srv := &http.Server{Handler: mux}
	if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		fmt.Fprintf(os.Stderr, "serve error: %v\n", err)
		os.Exit(1)
	}
}

func loadSeenKeys(path string) map[string]bool {
	seen := make(map[string]bool)
	f, err := os.Open(path)
	if err != nil {
		return seen
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var rec eventRec
		if err := json.Unmarshal([]byte(strings.TrimSpace(sc.Text())), &rec); err == nil && rec.ID != "" {
			seen[rec.ID] = true
		}
	}
	return seen
}

func repairJSONL(path string) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	var good []string
	for _, line := range strings.Split(string(raw), "\n") {
		t := strings.TrimSpace(line)
		if t == "" {
			continue
		}
		var rec eventRec
		if err := json.Unmarshal([]byte(t), &rec); err == nil && rec.ID != "" {
			good = append(good, t)
		}
	}
	var out strings.Builder
	for _, g := range good {
		out.WriteString(g)
		out.WriteByte('\n')
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".events-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	if _, err := tmp.WriteString(out.String()); err != nil {
		_ = tmp.Close()
		_ = os.Remove(name)
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		_ = os.Remove(name)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(name)
		return err
	}
	return os.Rename(name, path)
}
`
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

// writeSyntheticGoTestRepo creates a Go library repo (no package main) with tests exercising
// durable state recovery across DEEPREL_STATE_DIR invocations.
func writeSyntheticGoTestRepo(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/synthlib\n\ngo 1.24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	libSrc := `package synthlib

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
)

type Store struct {
	Items []string ` + "`json:\"items\"`" + `
}

func AppendAndVerify(stateDir, mode, item string) error {
	p := filepath.Join(stateDir, "store.json")
	var st Store
	raw, err := os.ReadFile(p)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	} else if err := json.Unmarshal(raw, &st); err != nil {
		if mode != "fixed" {
			return err
		}
		// Fixed mode recovers cleanly from a torn/truncated store file by re-initializing cleanly.
		st = Store{}
	}
	st.Items = append(st.Items, item)
	out, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(stateDir, ".store-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	if _, err := tmp.Write(out); err != nil {
		_ = tmp.Close()
		_ = os.Remove(name)
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		_ = os.Remove(name)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(name)
		return err
	}
	return os.Rename(name, p)
}
`
	testSrc := `package synthlib

import (
	"os"
	"testing"
)

func TestDurableAppend(t *testing.T) {
	stateDir := os.Getenv("DEEPREL_STATE_DIR")
	if stateDir == "" {
		stateDir = t.TempDir()
	}
	mode := os.Getenv("DEEPREL_MODE")
	if mode == "" {
		mode = "buggy"
	}
	if err := AppendAndVerify(stateDir, mode, "item-1"); err != nil {
		t.Fatalf("durable append failed: %v", err)
	}
}

func TestIntentionalPanic(t *testing.T) {
	panic("boom in test")
}
`
	if err := os.WriteFile(filepath.Join(dir, "store.go"), []byte(libSrc), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "store_test.go"), []byte(testSrc), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestCLIAdapterFaultMatrixNegativeControlsAndCleanup(t *testing.T) {
	ctx := context.Background()
	repo := writeSyntheticCLIRepo(t)
	outDir := filepath.Join(t.TempDir(), "scaffold")

	rep, err := target.Init(ctx, target.InitOptions{
		RepoDir:    repo,
		Kind:       "auto",
		OutDir:     outDir,
		StateFiles: []string{"events.jsonl:jsonl:id", "summary.json:json:balance=balance"},
		LockPath:   "cli.lock",
	})
	if err != nil {
		t.Fatalf("target.Init cli: %v", err)
	}
	if rep.Adapter != schema.TargetAdapterCLI || rep.DetectedFrom != "go-main-cli" {
		t.Fatalf("expected auto-detected go-main-cli, got adapter=%q detected_from=%q", rep.Adapter, rep.DetectedFrom)
	}

	m, absPath, err := target.LoadManifest(rep.ManifestPath)
	if err != nil {
		t.Fatalf("LoadManifest: %v", err)
	}
	prep, err := target.Prepare(ctx, m, absPath)
	if err != nil {
		t.Fatalf("Prepare: %v", err)
	}
	defer prep.Close()

	eval := func(c *schema.Cassette, mode string) schema.Verdict {
		res := target.Execute(ctx, prep, c, target.RunOptions{Mode: mode, StepTimeout: 5 * time.Second})
		eff := target.EffectiveCassetteForOracle(c, m)
		return oracle.Evaluate(eff, res.Observation, res.FaultsApplied, res.HarnessErr, res.ErrorDetail, res.Duration.Milliseconds())
	}

	// 1. Duplicate retry -> buggy confirmed (exit 1), fixed refuted (exit 0), shrink produces 1-minimal Schema 1!
	dupBloated := &schema.Cassette{
		Schema:  1,
		ID:      "cli-dup-bloated",
		Fixture: m.Name,
		Oracle:  &schema.OracleSpec{Invariant: oracle.InvariantTargetContract, RequireFaultTriggered: true},
		Steps: []schema.Step{
			{Op: "noop"},
			{Op: "apply", Key: "noise", Value: "1"},
			{Op: "apply", Key: "tx-1", Value: "100"},
			{Op: "fault", Kind: "duplicate", Count: 2},
			{Op: "noop"},
		},
	}
	if v := eval(dupBloated, "buggy"); v.Status != schema.StatusConfirmed || v.ExitCode != schema.ExitConfirmed {
		t.Fatalf("cli duplicate buggy expected confirmed/1, got %s/%d: %s", v.Status, v.ExitCode, v.Summary)
	}
	if v := eval(dupBloated, "fixed"); v.Status != schema.StatusRefuted || v.ExitCode != schema.ExitPass {
		t.Fatalf("cli duplicate fixed expected refuted/0, got %s/%d: %s", v.Status, v.ExitCode, v.Summary)
	}

	sres, err := shrink.Minimize(ctx, dupBloated, func(evalCtx context.Context, steps []schema.Step) schema.Verdict {
		cand := *dupBloated
		cand.Steps = steps
		return eval(&cand, "buggy")
	}, shrink.Options{MaxEvaluations: 64})
	if err != nil {
		t.Fatalf("shrink cli duplicate: %v", err)
	}
	if !sres.Stats.OneMinimal || len(sres.Cassette.Steps) != 2 || sres.Cassette.Steps[1].Count != 1 {
		t.Fatalf("expected 1-minimal 2-step cassette with count=1, got stats=%+v steps=%+v", sres.Stats, sres.Cassette.Steps)
	}
	rawS1, err := schema.ExportSchema1(sres.Cassette)
	if err != nil {
		t.Fatalf("ExportSchema1: %v", err)
	}
	parsedS1, err := schema.ParseSchema1(rawS1)
	if err != nil {
		t.Fatalf("ParseSchema1: %v", err)
	}
	if v := eval(parsedS1, "buggy"); v.Status != schema.StatusConfirmed {
		t.Fatalf("Schema 1 replay on buggy expected confirmed, got %s: %s", v.Status, v.Summary)
	}
	if v := eval(parsedS1, "fixed"); v.Status != schema.StatusRefuted {
		t.Fatalf("Schema 1 replay on fixed expected refuted, got %s: %s", v.Status, v.Summary)
	}

	// 2. Partial write (torn JSONL append) -> buggy confirmed, fixed refuted.
	tornCas := &schema.Cassette{
		Schema: 1,
		Oracle: &schema.OracleSpec{Invariant: oracle.InvariantTargetContract, RequireFaultTriggered: true},
		Steps: []schema.Step{
			{Op: "apply", Key: "k1", Value: "10"},
			{Op: "fault", Kind: "partial_write", Path: "events.jsonl", Value: `{"id":"torn`},
			{Op: "restart"},
			{Op: "apply", Key: "k2", Value: "20"},
		},
	}
	if v := eval(tornCas, "buggy"); v.Status != schema.StatusConfirmed {
		t.Fatalf("cli torn write buggy expected confirmed, got %s: %s", v.Status, v.Summary)
	}
	if v := eval(tornCas, "fixed"); v.Status != schema.StatusRefuted {
		t.Fatalf("cli torn write fixed expected refuted, got %s: %s", v.Status, v.Summary)
	}

	// 3. Stale lockfile recovery -> buggy confirmed, fixed refuted.
	staleLockCas := &schema.Cassette{
		Schema: 1,
		Oracle: &schema.OracleSpec{Invariant: oracle.InvariantTargetContract, RequireFaultTriggered: true},
		Steps: []schema.Step{
			{Op: "fault", Kind: "stale_lock", Path: "cli.lock"},
			{Op: "apply", Key: "k1", Value: "10"},
		},
	}
	if v := eval(staleLockCas, "buggy"); v.Status != schema.StatusConfirmed {
		t.Fatalf("cli stale lock buggy expected confirmed, got %s: %s", v.Status, v.Summary)
	}
	if v := eval(staleLockCas, "fixed"); v.Status != schema.StatusRefuted {
		t.Fatalf("cli stale lock fixed expected refuted, got %s: %s", v.Status, v.Summary)
	}

	// 4. Real broken stdout pipe (EPIPE) with deterministic custom assertion -> buggy silent exit 0 confirmed, fixed fail-closed refuted!
	epipeCas := &schema.Cassette{
		Schema: 1,
		Oracle: &schema.OracleSpec{
			Invariant:             oracle.InvariantTargetContract,
			RequireFaultTriggered: true,
			Assertions: []schema.Assertion{
				{Name: "no_silent_epipe_zero_exit", Metric: "epipe_silent_zero_exits", Op: "eq", Value: 0},
			},
		},
		Steps: []schema.Step{
			{Op: "fault", Kind: "closed_pipe"},
			{Op: "epipe_emit"},
		},
	}
	if v := eval(epipeCas, "buggy"); v.Status != schema.StatusConfirmed {
		t.Fatalf("cli EPIPE buggy expected confirmed, got %s: %s", v.Status, v.Summary)
	}
	if v := eval(epipeCas, "fixed"); v.Status != schema.StatusRefuted {
		t.Fatalf("cli EPIPE fixed expected refuted, got %s: %s", v.Status, v.Summary)
	}

	// 5. Stdout-triggered SIGKILL on unmodified CLI (no failpoint instrumentation).
	sigkillCas := &schema.Cassette{
		Schema: 1,
		Oracle: &schema.OracleSpec{Invariant: oracle.InvariantTargetContract, RequireFaultTriggered: true},
		Steps: []schema.Step{
			{Op: "fault", Kind: "sigkill", Bytes: 5},
			{Op: "stream_crash"},
			{Op: "apply", Key: "after-kill", Value: "5"},
		},
	}
	if v := eval(sigkillCas, "fixed"); v.Status != schema.StatusRefuted {
		t.Fatalf("cli stdout-triggered sigkill fixed expected refuted, got %s: %s", v.Status, v.Summary)
	}

	// 6. Controlled timeout reaps grandchild processes cleanly (zero leaked children!).
	pidFile := filepath.Join(t.TempDir(), "grandchild.pid")
	mWithEnv := *m
	mWithEnv.Env = map[string]string{"TEST_GRANDCHILD_PID_FILE": pidFile}
	prepHang := *prep
	prepHang.Manifest = &mWithEnv

	hangCas := &schema.Cassette{
		Schema: 1,
		Oracle: &schema.OracleSpec{Invariant: oracle.InvariantTargetContract, RequireFaultTriggered: true},
		Steps: []schema.Step{
			{Op: "fault", Kind: "timeout", TimeoutMS: 250},
			{Op: "hang"},
			{Op: "apply", Key: "after-timeout", Value: "1"},
		},
	}
	resHang := target.Execute(ctx, &prepHang, hangCas, target.RunOptions{Mode: "fixed", StepTimeout: 5 * time.Second})
	vHang := oracle.Evaluate(hangCas, resHang.Observation, resHang.FaultsApplied, resHang.HarnessErr, resHang.ErrorDetail, resHang.Duration.Milliseconds())
	if vHang.Status != schema.StatusRefuted {
		t.Fatalf("cli timeout recovery expected refuted, got %s: %s", vHang.Status, vHang.Summary)
	}
	if rawPID, rErr := os.ReadFile(pidFile); rErr == nil {
		gcPID, _ := strconv.Atoi(strings.TrimSpace(string(rawPID)))
		if gcPID > 0 {
			if err := syscall.Kill(gcPID, 0); !errors.Is(err, syscall.ESRCH) {
				_ = syscall.Kill(gcPID, syscall.SIGKILL)
				t.Fatalf("grandchild pid %d leaked after timeout reap (kill err=%v)", gcPID, err)
			}
		}
	}

	// 7. Fail-closed pre-oracle panic MUST return error (exit 2), NEVER confirmed (exit 1).
	panicCas := &schema.Cassette{
		Schema: 1,
		Oracle: &schema.OracleSpec{Invariant: oracle.InvariantTargetContract},
		Steps:  []schema.Step{{Op: "panic"}},
	}
	if v := eval(panicCas, "buggy"); v.Status != schema.StatusError || v.ExitCode != schema.ExitError {
		t.Fatalf("pre-oracle panic expected error/2, got %s/%d: %s", v.Status, v.ExitCode, v.Summary)
	}

	// 8. Noop-only cassette MUST return inconclusive (exit 3).
	noopCas := &schema.Cassette{
		Schema: 1,
		Oracle: &schema.OracleSpec{Invariant: oracle.InvariantTargetContract},
		Steps:  []schema.Step{{Op: "noop"}},
	}
	if v := eval(noopCas, "buggy"); v.Status != schema.StatusInconclusive || v.ExitCode != schema.ExitInconclusive {
		t.Fatalf("noop cassette expected inconclusive/3, got %s/%d: %s", v.Status, v.ExitCode, v.Summary)
	}
}

func TestHTTPAdapterLoopbackAndUnixSocketFaults(t *testing.T) {
	ctx := context.Background()
	repo := writeSyntheticHTTPRepo(t)

	// Part A: Loopback TCP HTTP server (auto-detected as go-main-http!).
	outTCP := filepath.Join(t.TempDir(), "http-tcp")
	repTCP, err := target.Init(ctx, target.InitOptions{
		RepoDir:    repo,
		Kind:       "auto",
		OutDir:     outTCP,
		StateFiles: []string{"events.jsonl:jsonl:id"},
		LockPath:   "http.lock",
	})
	if err != nil {
		t.Fatalf("Init http tcp: %v", err)
	}
	if repTCP.Adapter != schema.TargetAdapterHTTP || repTCP.DetectedFrom != "go-main-http" {
		t.Fatalf("expected auto-detected go-main-http, got adapter=%q detected_from=%q", repTCP.Adapter, repTCP.DetectedFrom)
	}
	mTCP, absTCP, err := target.LoadManifest(repTCP.ManifestPath)
	if err != nil {
		t.Fatalf("LoadManifest http tcp: %v", err)
	}
	prepTCP, err := target.Prepare(ctx, mTCP, absTCP)
	if err != nil {
		t.Fatalf("Prepare http tcp: %v", err)
	}
	defer prepTCP.Close()

	evalTCP := func(c *schema.Cassette, mode string) schema.Verdict {
		res := target.Execute(ctx, prepTCP, c, target.RunOptions{Mode: mode, StepTimeout: 5 * time.Second})
		eff := target.EffectiveCassetteForOracle(c, mTCP)
		return oracle.Evaluate(eff, res.Observation, res.FaultsApplied, res.HarnessErr, res.ErrorDetail, res.Duration.Milliseconds())
	}

	// SIGKILL + torn JSONL partial write + restart + append -> buggy confirmed, fixed refuted + shrinks cleanly.
	httpTorn := &schema.Cassette{
		Schema:  1,
		ID:      "http-torn-bloated",
		Fixture: mTCP.Name,
		Oracle:  &schema.OracleSpec{Invariant: oracle.InvariantTargetContract, RequireFaultTriggered: true},
		Steps: []schema.Step{
			{Op: "noop"},
			{Op: "start"},
			{Op: "http", Key: "req-1", Value: "100"},
			{Op: "fault", Kind: "sigkill"},
			{Op: "fault", Kind: "partial_write", Path: "events.jsonl", Value: `{"id":"torn`},
			{Op: "noop"},
			{Op: "restart"},
			{Op: "http", Key: "req-2", Value: "50"},
		},
	}
	if v := evalTCP(httpTorn, "buggy"); v.Status != schema.StatusConfirmed {
		t.Fatalf("http torn buggy expected confirmed, got %s: %s", v.Status, v.Summary)
	}
	if v := evalTCP(httpTorn, "fixed"); v.Status != schema.StatusRefuted {
		t.Fatalf("http torn fixed expected refuted, got %s: %s", v.Status, v.Summary)
	}

	sres, err := shrink.Minimize(ctx, httpTorn, func(_ context.Context, steps []schema.Step) schema.Verdict {
		cand := *httpTorn
		cand.Steps = steps
		return evalTCP(&cand, "buggy")
	}, shrink.Options{MaxEvaluations: 64})
	if err != nil {
		t.Fatalf("shrink http torn: %v", err)
	}
	if !sres.Stats.OneMinimal || len(sres.Cassette.Steps) >= len(httpTorn.Steps) {
		t.Fatalf("expected reduced 1-minimal HTTP cassette, got stats=%+v steps=%+v", sres.Stats, sres.Cassette.Steps)
	}
	rawHTTPS1, err := schema.ExportSchema1(sres.Cassette)
	if err != nil {
		t.Fatalf("ExportSchema1 http torn: %v", err)
	}
	parsedHTTPS1, err := schema.ParseSchema1(rawHTTPS1)
	if err != nil {
		t.Fatalf("ParseSchema1 http torn: %v", err)
	}
	if v := evalTCP(parsedHTTPS1, "buggy"); v.Status != schema.StatusConfirmed {
		t.Fatalf("http torn Schema 1 buggy expected confirmed, got %s: %s", v.Status, v.Summary)
	}
	if v := evalTCP(parsedHTTPS1, "fixed"); v.Status != schema.StatusRefuted {
		t.Fatalf("http torn Schema 1 fixed expected refuted, got %s: %s", v.Status, v.Summary)
	}

	// Duplicate Idempotency-Key probe -> buggy confirmed, fixed refuted.
	httpDup := &schema.Cassette{
		Schema: 1,
		Oracle: &schema.OracleSpec{Invariant: oracle.InvariantTargetContract, RequireFaultTriggered: true},
		Steps: []schema.Step{
			{Op: "start"},
			{Op: "http", Key: "idem-1", Value: "42"},
			{Op: "fault", Kind: "duplicate", Count: 1},
		},
	}
	if v := evalTCP(httpDup, "buggy"); v.Status != schema.StatusConfirmed {
		t.Fatalf("http dup buggy expected confirmed, got %s: %s", v.Status, v.Summary)
	}
	if v := evalTCP(httpDup, "fixed"); v.Status != schema.StatusRefuted {
		t.Fatalf("http dup fixed expected refuted, got %s: %s", v.Status, v.Summary)
	}

	// Controlled HTTP timeout -> triggers cleanly and recovers on restart.
	httpTimeout := &schema.Cassette{
		Schema: 1,
		Oracle: &schema.OracleSpec{Invariant: oracle.InvariantTargetContract, RequireFaultTriggered: true},
		Steps: []schema.Step{
			{Op: "start"},
			{Op: "fault", Kind: "timeout", TimeoutMS: 120},
			{Op: "get", Args: map[string]string{"path": "/slow"}},
			{Op: "health"},
		},
	}
	if v := evalTCP(httpTimeout, "fixed"); v.Status != schema.StatusRefuted {
		t.Fatalf("http timeout fixed expected refuted, got %s: %s", v.Status, v.Summary)
	}

	// Server panic -> MUST fail closed as error (exit 2), NEVER confirmed.
	httpPanic := &schema.Cassette{
		Schema: 1,
		Oracle: &schema.OracleSpec{Invariant: oracle.InvariantTargetContract},
		Steps: []schema.Step{
			{Op: "start"},
			{Op: "get", Args: map[string]string{"path": "/panic"}},
		},
	}
	if v := evalTCP(httpPanic, "buggy"); v.Status != schema.StatusError || v.ExitCode != schema.ExitError {
		t.Fatalf("http server panic expected error/2, got %s/%d: %s", v.Status, v.ExitCode, v.Summary)
	}

	// Part B: Unix-socket HTTP server with stale_socket recovery!
	outUnix := filepath.Join(t.TempDir(), "http-unix")
	repUnix, err := target.Init(ctx, target.InitOptions{
		RepoDir:    repo,
		Kind:       schema.TargetAdapterHTTP,
		OutDir:     outUnix,
		StateFiles: []string{"events.jsonl:jsonl:id"},
		SocketPath: "svc.sock",
	})
	if err != nil {
		t.Fatalf("Init http unix: %v", err)
	}
	mUnix, absUnix, err := target.LoadManifest(repUnix.ManifestPath)
	if err != nil {
		t.Fatalf("LoadManifest http unix: %v", err)
	}
	prepUnix, err := target.Prepare(ctx, mUnix, absUnix)
	if err != nil {
		t.Fatalf("Prepare http unix: %v", err)
	}
	defer prepUnix.Close()

	staleSockCas := &schema.Cassette{
		Schema: 1,
		Oracle: &schema.OracleSpec{Invariant: oracle.InvariantTargetContract, RequireFaultTriggered: true},
		Steps: []schema.Step{
			{Op: "noop"},
			{Op: "fault", Kind: "stale_socket", Path: "svc.sock"},
			{Op: "start"},
			{Op: "health"},
		},
	}
	evalUnix := func(c *schema.Cassette, mode string) schema.Verdict {
		res := target.Execute(ctx, prepUnix, c, target.RunOptions{Mode: mode, StepTimeout: 5 * time.Second})
		eff := target.EffectiveCassetteForOracle(c, mUnix)
		return oracle.Evaluate(eff, res.Observation, res.FaultsApplied, res.HarnessErr, res.ErrorDetail, res.Duration.Milliseconds())
	}
	if v := evalUnix(staleSockCas, "buggy"); v.Status != schema.StatusConfirmed {
		t.Fatalf("http stale_socket buggy expected confirmed, got %s: %s", v.Status, v.Summary)
	}
	if v := evalUnix(staleSockCas, "fixed"); v.Status != schema.StatusRefuted {
		t.Fatalf("http stale_socket fixed expected refuted, got %s: %s", v.Status, v.Summary)
	}

	// Shrink stale_socket cassette -> exact 2-step 1-minimal [fault:stale_socket, start]!
	sresUnix, err := shrink.Minimize(ctx, staleSockCas, func(_ context.Context, steps []schema.Step) schema.Verdict {
		cand := *staleSockCas
		cand.Steps = steps
		return evalUnix(&cand, "buggy")
	}, shrink.Options{MaxEvaluations: 64})
	if err != nil {
		t.Fatalf("shrink http stale_socket: %v", err)
	}
	if !sresUnix.Stats.OneMinimal || len(sresUnix.Cassette.Steps) != 2 {
		t.Fatalf("expected 1-minimal 2-step stale_socket cassette, got stats=%+v steps=%+v", sresUnix.Stats, sresUnix.Cassette.Steps)
	}
	rawUnixS1, err := schema.ExportSchema1(sresUnix.Cassette)
	if err != nil {
		t.Fatalf("ExportSchema1 http unix: %v", err)
	}
	parsedUnixS1, err := schema.ParseSchema1(rawUnixS1)
	if err != nil {
		t.Fatalf("ParseSchema1 http unix: %v", err)
	}
	if v := evalUnix(parsedUnixS1, "buggy"); v.Status != schema.StatusConfirmed {
		t.Fatalf("http unix Schema 1 buggy expected confirmed, got %s: %s", v.Status, v.Summary)
	}
	if v := evalUnix(parsedUnixS1, "fixed"); v.Status != schema.StatusRefuted {
		t.Fatalf("http unix Schema 1 fixed expected refuted, got %s: %s", v.Status, v.Summary)
	}
}

func TestGoTestAdapterFaultVerificationShrinkingAndFailClosed(t *testing.T) {
	ctx := context.Background()
	repo := writeSyntheticGoTestRepo(t)
	outDir := filepath.Join(t.TempDir(), "gotest-scaffold")

	rep, err := target.Init(ctx, target.InitOptions{
		RepoDir:     repo,
		Kind:        "auto",
		OutDir:      outDir,
		TestPattern: "^TestDurableAppend$",
		StateFiles:  []string{"store.json:json"},
	})
	if err != nil {
		t.Fatalf("Init go-test: %v", err)
	}
	if rep.Adapter != schema.TargetAdapterGoTest {
		t.Fatalf("expected go-test adapter, got %q", rep.Adapter)
	}

	m, absPath, err := target.LoadManifest(rep.ManifestPath)
	if err != nil {
		t.Fatalf("LoadManifest go-test: %v", err)
	}
	prep, err := target.Prepare(ctx, m, absPath)
	if err != nil {
		t.Fatalf("Prepare go-test: %v", err)
	}
	defer prep.Close()

	eval := func(c *schema.Cassette, mode string) schema.Verdict {
		res := target.Execute(ctx, prep, c, target.RunOptions{Mode: mode, StepTimeout: 5 * time.Second})
		eff := target.EffectiveCassetteForOracle(c, m)
		return oracle.Evaluate(eff, res.Observation, res.FaultsApplied, res.HarnessErr, res.ErrorDetail, res.Duration.Milliseconds())
	}

	// Truncate durable store between test runs -> buggy TestDurableAppend fails (confirmed exit 1), fixed recovers (refuted exit 0).
	bloated := &schema.Cassette{
		Schema:  1,
		ID:      "gotest-truncate-bloated",
		Fixture: m.Name,
		Oracle:  &schema.OracleSpec{Invariant: oracle.InvariantTargetContract, RequireFaultTriggered: true},
		Steps: []schema.Step{
			{Op: "noop"},
			{Op: "test", Key: "^TestDurableAppend$"},
			{Op: "fault", Kind: "truncate", Path: "store.json", Bytes: 5},
			{Op: "noop"},
			{Op: "test", Key: "^TestDurableAppend$"},
		},
	}
	if v := eval(bloated, "buggy"); v.Status != schema.StatusConfirmed || v.ExitCode != schema.ExitConfirmed {
		t.Fatalf("go-test buggy expected confirmed/1, got %s/%d: %s", v.Status, v.ExitCode, v.Summary)
	}
	if v := eval(bloated, "fixed"); v.Status != schema.StatusRefuted || v.ExitCode != schema.ExitPass {
		t.Fatalf("go-test fixed expected refuted/0, got %s/%d: %s", v.Status, v.ExitCode, v.Summary)
	}

	// Shrink to 1-minimal and verify Schema 1 round-trip!
	sres, err := shrink.Minimize(ctx, bloated, func(_ context.Context, steps []schema.Step) schema.Verdict {
		cand := *bloated
		cand.Steps = steps
		return eval(&cand, "buggy")
	}, shrink.Options{MaxEvaluations: 64})
	if err != nil {
		t.Fatalf("shrink go-test: %v", err)
	}
	if !sres.Stats.OneMinimal || len(sres.Cassette.Steps) != 3 {
		t.Fatalf("expected 1-minimal 3-step go-test cassette, got stats=%+v steps=%+v", sres.Stats, sres.Cassette.Steps)
	}
	rawS1, err := schema.ExportSchema1(sres.Cassette)
	if err != nil {
		t.Fatalf("ExportSchema1: %v", err)
	}
	parsedS1, err := schema.ParseSchema1(rawS1)
	if err != nil {
		t.Fatalf("ParseSchema1: %v", err)
	}
	if v := eval(parsedS1, "buggy"); v.Status != schema.StatusConfirmed {
		t.Fatalf("go-test Schema 1 buggy expected confirmed, got %s: %s", v.Status, v.Summary)
	}
	if v := eval(parsedS1, "fixed"); v.Status != schema.StatusRefuted {
		t.Fatalf("go-test Schema 1 fixed expected refuted, got %s: %s", v.Status, v.Summary)
	}

	// Non-matching test regex ("no tests to run") -> inconclusive (exit 3).
	noMatch := &schema.Cassette{
		Schema: 1,
		Oracle: &schema.OracleSpec{Invariant: oracle.InvariantTargetContract},
		Steps:  []schema.Step{{Op: "test", Key: "^TestDoesNotExist$"}},
	}
	if v := eval(noMatch, "buggy"); v.Status != schema.StatusInconclusive || v.ExitCode != schema.ExitInconclusive {
		t.Fatalf("go-test no-match expected inconclusive/3, got %s/%d: %s", v.Status, v.ExitCode, v.Summary)
	}

	// Panicking test -> MUST fail closed as error (exit 2), NEVER confirmed.
	panicCas := &schema.Cassette{
		Schema: 1,
		Oracle: &schema.OracleSpec{Invariant: oracle.InvariantTargetContract},
		Steps:  []schema.Step{{Op: "test", Key: "^TestIntentionalPanic$"}},
	}
	if v := eval(panicCas, "buggy"); v.Status != schema.StatusError || v.ExitCode != schema.ExitError {
		t.Fatalf("go-test panic expected error/2, got %s/%d: %s", v.Status, v.ExitCode, v.Summary)
	}
}

func TestSplitArgvAndStateFileSpecs(t *testing.T) {
	argv, err := target.SplitArgv(`./bin/app --flag "hello world" --single 'a b' --esc foo\ bar`)
	if err != nil {
		t.Fatalf("SplitArgv: %v", err)
	}
	want := []string{"./bin/app", "--flag", "hello world", "--single", "a b", "--esc", "foo bar"}
	if len(argv) != len(want) {
		t.Fatalf("SplitArgv len mismatch: got %q want %q", argv, want)
	}
	for i := range want {
		if argv[i] != want[i] {
			t.Fatalf("SplitArgv[%d]: got %q want %q", i, argv[i], want[i])
		}
	}
	if _, err := target.SplitArgv(`./bin/app "unterminated`); err == nil {
		t.Fatal("expected error for unterminated quote")
	}

	sfs, err := target.ParseStateFileSpecs([]string{"events.jsonl:jsonl:id,ledger.json:json:balance=balance:required"}, "", "")
	if err != nil {
		t.Fatalf("ParseStateFileSpecs: %v", err)
	}
	if len(sfs) != 2 || sfs[0].UniqueKeyField != "id" || sfs[1].BalanceField != "balance" || !sfs[1].Required {
		t.Fatalf("unexpected state files parsed: %+v", sfs)
	}
	if _, err := target.ParseStateFileSpecs([]string{"../escape.json"}, "", ""); err == nil {
		t.Fatal("expected path traversal rejection in ParseStateFileSpecs")
	}
	if _, err := target.ParseStateFileSpecs([]string{"a.json:json:key="}, "", ""); err == nil {
		t.Fatal("expected empty key= modifier rejection in ParseStateFileSpecs")
	}
	if _, err := target.ParseStateFileSpecs([]string{"a.json:json:balance="}, "", ""); err == nil {
		t.Fatal("expected empty balance= modifier rejection in ParseStateFileSpecs")
	}
}

func TestObserveCmdMonotonicAndFailClosed(t *testing.T) {
	ctx := context.Background()
	work := t.TempDir()

	workerPath := filepath.Join(work, "worker.sh")
	workerSrc := `#!/bin/sh
set -eu
printf '{"id":"%s"}\n' "${DEEPREL_STEP_KEY:-k}" >> "$DEEPREL_STATE_DIR/events.jsonl"
`
	if err := os.WriteFile(workerPath, []byte(workerSrc), 0o755); err != nil {
		t.Fatal(err)
	}

	// Custom observe_cmd tries to report state_corrupted=false while wrapper detects torn events.jsonl.
	obsFalsePath := filepath.Join(work, "obs-false.sh")
	obsFalseSrc := `#!/bin/sh
set -eu
cat <<'EOF' > "$DEEPREL_OBSERVATION_FILE"
{"schema":1,"kind":"deeprel-observation","exercised":true,"metrics":{"custom_counter":7,"corrupted_state_files":0},"facts":{"state_corrupted":false}}
EOF
`
	if err := os.WriteFile(obsFalsePath, []byte(obsFalseSrc), 0o755); err != nil {
		t.Fatal(err)
	}

	obsBadPath := filepath.Join(work, "obs-bad.sh")
	obsBadSrc := `#!/bin/sh
set -eu
printf '{not-json' > "$DEEPREL_OBSERVATION_FILE"
`
	if err := os.WriteFile(obsBadPath, []byte(obsBadSrc), 0o755); err != nil {
		t.Fatal(err)
	}

	manifestPath := filepath.Join(work, "deeprel-target.json")
	m := &schema.TargetManifest{
		Schema:     1,
		Kind:       "deeprel-target",
		Name:       "obs-test",
		Adapter:    schema.TargetAdapterCLI,
		WorkDir:    work,
		Command:    []string{workerPath},
		StateFiles: []schema.TargetStateFile{{Path: "events.jsonl", Format: "jsonl", UniqueKeyField: "id"}},
		ObserveCmd: []string{obsFalsePath},
		Oracle:     &schema.OracleSpec{Invariant: oracle.InvariantTargetContract, RequireFaultTriggered: true},
	}
	prep, err := target.Prepare(ctx, m, manifestPath)
	if err != nil {
		t.Fatalf("Prepare: %v", err)
	}
	defer prep.Close()

	// Torn append followed by worker run: wrapper MUST still confirm state_corrupted even though observe_cmd claimed false!
	tornCas := &schema.Cassette{
		Schema: 1,
		Oracle: &schema.OracleSpec{Invariant: oracle.InvariantTargetContract, RequireFaultTriggered: true},
		Steps: []schema.Step{
			{Op: "apply", Key: "k1"},
			{Op: "fault", Kind: "partial_write", Path: "events.jsonl", Value: `{"id":"torn`},
			{Op: "apply", Key: "k2"},
		},
	}
	res := target.Execute(ctx, prep, tornCas, target.RunOptions{StepTimeout: 5 * time.Second})
	v := oracle.Evaluate(tornCas, res.Observation, res.FaultsApplied, res.HarnessErr, res.ErrorDetail, res.Duration.Milliseconds())
	if v.Status != schema.StatusConfirmed || v.ExitCode != schema.ExitConfirmed {
		t.Fatalf("expected confirmed/1 despite observe_cmd state_corrupted=false, got %s/%d: %s", v.Status, v.ExitCode, v.Summary)
	}
	if res.Observation == nil || res.Observation.Metrics["custom_counter"] != 7 {
		t.Fatalf("expected custom_counter=7 merged from observe_cmd, got %+v", res.Observation)
	}

	// Trailing unrecovered on-disk fault (no target step after fault) MUST return inconclusive (exit 3).
	trailingOnly := &schema.Cassette{
		Schema: 1,
		Oracle: &schema.OracleSpec{Invariant: oracle.InvariantTargetContract, RequireFaultTriggered: true},
		Steps: []schema.Step{
			{Op: "apply", Key: "k1"},
			{Op: "fault", Kind: "partial_write", Path: "events.jsonl", Value: `{"id":"torn`},
		},
	}
	mNoObs := *m
	mNoObs.ObserveCmd = nil
	prepNoObs, err := target.Prepare(ctx, &mNoObs, manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	defer prepNoObs.Close()
	resTrail := target.Execute(ctx, prepNoObs, trailingOnly, target.RunOptions{StepTimeout: 5 * time.Second})
	vTrail := oracle.Evaluate(trailingOnly, resTrail.Observation, resTrail.FaultsApplied, resTrail.HarnessErr, resTrail.ErrorDetail, resTrail.Duration.Milliseconds())
	if vTrail.Status != schema.StatusInconclusive || vTrail.ExitCode != schema.ExitInconclusive {
		t.Fatalf("trailing unrecovered on-disk fault expected inconclusive/3, got %s/%d: %s", vTrail.Status, vTrail.ExitCode, vTrail.Summary)
	}

	// Malformed observe_cmd JSON MUST fail closed as error (exit 2).
	mBad := *m
	mBad.ObserveCmd = []string{obsBadPath}
	prepBad, err := target.Prepare(ctx, &mBad, manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	defer prepBad.Close()
	resBad := target.Execute(ctx, prepBad, tornCas, target.RunOptions{StepTimeout: 5 * time.Second})
	vBad := oracle.Evaluate(tornCas, resBad.Observation, resBad.FaultsApplied, resBad.HarnessErr, resBad.ErrorDetail, resBad.Duration.Milliseconds())
	if vBad.Status != schema.StatusError || vBad.ExitCode != schema.ExitError {
		t.Fatalf("malformed observe_cmd expected error/2, got %s/%d: %s", vBad.Status, vBad.ExitCode, vBad.Summary)
	}
}

func TestReviewRound1Regressions(t *testing.T) {
	ctx := context.Background()

	// Regression 1 + Later 3: init-target starter closed-pipe.json against a clean fixed CLI with balance_field
	// MUST return refuted (exit 0) whether the faulted step committed before EPIPE or aborted before commit,
	// while a real double-apply after retry is STILL confirmed (exit 1); primaryCassette prefers duplicate-retry.json.
	t.Run("balance_field_in_doubt_under_closed_pipe_and_primary_cassette", func(t *testing.T) {
		repo := writeSyntheticCLIRepo(t)
		outDir := filepath.Join(t.TempDir(), "scaffold")
		rep, err := target.Init(ctx, target.InitOptions{
			RepoDir:    repo,
			Kind:       "auto",
			OutDir:     outDir,
			StateFiles: []string{"events.jsonl:jsonl:id", "summary.json:json:balance=balance"},
			LockPath:   "cli.lock",
		})
		if err != nil {
			t.Fatalf("Init: %v", err)
		}
		if !strings.Contains(rep.Commands["verify"], "duplicate-retry.json") {
			t.Fatalf("expected primary verify command to prefer duplicate-retry.json, got %q", rep.Commands["verify"])
		}

		m, absPath, err := target.LoadManifest(rep.ManifestPath)
		if err != nil {
			t.Fatal(err)
		}
		prep, err := target.Prepare(ctx, m, absPath)
		if err != nil {
			t.Fatal(err)
		}
		defer prep.Close()

		// Run the exact starter closed-pipe.json against fixed mode: apply(req-1, 100) commits summary.json (balance=100)
		// cleanly under closed stdout, then apply(req-2, 50) commits balance=150 -> MUST be refuted (0 false positives!).
		rawClosedPipe, err := os.ReadFile(filepath.Join(outDir, "cassettes", "closed-pipe.json"))
		if err != nil {
			t.Fatal(err)
		}
		closedPipeCas, err := schema.ParseCassette(rawClosedPipe)
		if err != nil {
			t.Fatal(err)
		}
		resFixed := target.Execute(ctx, prep, closedPipeCas, target.RunOptions{Mode: "fixed", StepTimeout: 5 * time.Second})
		vFixed := oracle.Evaluate(closedPipeCas, resFixed.Observation, resFixed.FaultsApplied, resFixed.HarnessErr, resFixed.ErrorDetail, resFixed.Duration.Milliseconds())
		if vFixed.Status != schema.StatusRefuted || vFixed.ExitCode != schema.ExitPass {
			t.Fatalf("starter closed-pipe.json on clean fixed CLI with balance_field expected refuted/0, got %s/%d: %s (obs=%+v)",
				vFixed.Status, vFixed.ExitCode, vFixed.Summary, resFixed.Observation)
		}

		// Retrying the same key after closed_pipe: buggy double-applies (balance 200 != 100 -> confirmed/1), fixed deduplicates (refuted/0).
		retryAfterEpipe := &schema.Cassette{
			Schema: 1,
			Oracle: &schema.OracleSpec{Invariant: oracle.InvariantTargetContract, RequireFaultTriggered: true},
			Steps: []schema.Step{
				{Op: "fault", Kind: "closed_pipe"},
				{Op: "apply", Key: "req-1", Value: "100"},
				{Op: "apply", Key: "req-1", Value: "100"},
			},
		}
		resBuggy := target.Execute(ctx, prep, retryAfterEpipe, target.RunOptions{Mode: "buggy", StepTimeout: 5 * time.Second})
		vBuggy := oracle.Evaluate(retryAfterEpipe, resBuggy.Observation, resBuggy.FaultsApplied, resBuggy.HarnessErr, resBuggy.ErrorDetail, resBuggy.Duration.Milliseconds())
		if vBuggy.Status != schema.StatusConfirmed || vBuggy.ExitCode != schema.ExitConfirmed {
			t.Fatalf("retry after closed_pipe on buggy expected confirmed/1, got %s/%d: %s", vBuggy.Status, vBuggy.ExitCode, vBuggy.Summary)
		}
		resFixRetry := target.Execute(ctx, prep, retryAfterEpipe, target.RunOptions{Mode: "fixed", StepTimeout: 5 * time.Second})
		vFixRetry := oracle.Evaluate(retryAfterEpipe, resFixRetry.Observation, resFixRetry.FaultsApplied, resFixRetry.HarnessErr, resFixRetry.ErrorDetail, resFixRetry.Duration.Milliseconds())
		if vFixRetry.Status != schema.StatusRefuted || vFixRetry.ExitCode != schema.ExitPass {
			t.Fatalf("retry after closed_pipe on fixed expected refuted/0, got %s/%d: %s", vFixRetry.Status, vFixRetry.ExitCode, vFixRetry.Summary)
		}
	})

	// Regression 2: observe_cmd emitting exercised:true MUST NOT override pendingOnDiskRecovery or stepsExecuted==0 during verify/shrink.
	t.Run("observe_cmd_cannot_override_pending_recovery_during_shrink", func(t *testing.T) {
		repo := writeSyntheticCLIRepo(t)
		work := t.TempDir()
		obsPath := filepath.Join(work, "obs-true.sh")
		obsSrc := `#!/bin/sh
set -eu
printf '{"schema":1,"kind":"deeprel-observation","exercised":true,"metrics":{"extra":1}}\n' > "$DEEPREL_OBSERVATION_FILE"
`
		if err := os.WriteFile(obsPath, []byte(obsSrc), 0o755); err != nil {
			t.Fatal(err)
		}
		manifestPath := filepath.Join(work, "deeprel-target.json")
		m := &schema.TargetManifest{
			Schema:  1,
			Kind:    "deeprel-target",
			Name:    "obs-shrink-reg",
			Adapter: schema.TargetAdapterCLI,
			WorkDir: repo,
			Build:   &schema.TargetBuildSpec{Cmd: []string{"go", "build", "-buildvcs=false", "-o", "${BIN}", "."}},
			Command: []string{"${BIN}"},
			Modes: map[string]schema.TargetModeOverride{
				"buggy": {Args: []string{"--mode", "buggy"}},
				"fixed": {Args: []string{"--mode", "fixed"}},
			},
			StateFiles: []schema.TargetStateFile{{Path: "events.jsonl", Format: "jsonl", UniqueKeyField: "id"}},
			ObserveCmd: []string{obsPath},
			Oracle:     &schema.OracleSpec{Invariant: oracle.InvariantTargetContract, RequireFaultTriggered: true},
		}
		prep, err := target.Prepare(ctx, m, manifestPath)
		if err != nil {
			t.Fatal(err)
		}
		defer prep.Close()

		eval := func(c *schema.Cassette, mode string) schema.Verdict {
			res := target.Execute(ctx, prep, c, target.RunOptions{Mode: mode, StepTimeout: 5 * time.Second})
			return oracle.Evaluate(c, res.Observation, res.FaultsApplied, res.HarnessErr, res.ErrorDetail, res.Duration.Milliseconds())
		}

		// Bare [fault:partial_write] MUST be inconclusive (exit 3) despite observe_cmd returning exercised:true.
		bareFault := &schema.Cassette{
			Schema: 1,
			Oracle: &schema.OracleSpec{Invariant: oracle.InvariantTargetContract, RequireFaultTriggered: true},
			Steps:  []schema.Step{{Op: "fault", Kind: "partial_write", Path: "events.jsonl", Value: `{"id":"torn`}},
		}
		if v := eval(bareFault, "buggy"); v.Status != schema.StatusInconclusive || v.ExitCode != schema.ExitInconclusive {
			t.Fatalf("bare partial_write with observe_cmd expected inconclusive/3, got %s/%d: %s", v.Status, v.ExitCode, v.Summary)
		}

		// Shrinking [apply, fault:partial_write, apply] MUST retain a post-fault target step so fixed passes cleanly!
		fullCas := &schema.Cassette{
			Schema: 1,
			Oracle: &schema.OracleSpec{Invariant: oracle.InvariantTargetContract, RequireFaultTriggered: true},
			Steps: []schema.Step{
				{Op: "apply", Key: "k1", Value: "10"},
				{Op: "fault", Kind: "partial_write", Path: "events.jsonl", Value: `{"id":"torn`},
				{Op: "apply", Key: "k2", Value: "20"},
			},
		}
		sres, err := shrink.Minimize(ctx, fullCas, func(_ context.Context, steps []schema.Step) schema.Verdict {
			cand := *fullCas
			cand.Steps = steps
			return eval(&cand, "buggy")
		}, shrink.Options{MaxEvaluations: 64})
		if err != nil {
			t.Fatal(err)
		}
		if !sres.Stats.OneMinimal || len(sres.Cassette.Steps) < 2 {
			t.Fatalf("shrink dropped post-fault step despite pendingOnDiskRecovery: stats=%+v steps=%+v", sres.Stats, sres.Cassette.Steps)
		}
		if v := eval(sres.Cassette, "buggy"); v.Status != schema.StatusConfirmed {
			t.Fatalf("shrunk cassette buggy expected confirmed, got %s: %s", v.Status, v.Summary)
		}
		if v := eval(sres.Cassette, "fixed"); v.Status != schema.StatusRefuted {
			t.Fatalf("shrunk cassette fixed expected refuted (0 false positives), got %s: %s", v.Status, v.Summary)
		}
	})

	// Regression 3: explicit empty step_templates["*"]={"args":[]} suppresses --op/--key/--value injection
	// for flag-parsing CLI binaries reading DEEPREL_STEP_* from environment variables.
	t.Run("step_templates_empty_args_suppresses_default_flags", func(t *testing.T) {
		repo := t.TempDir()
		if err := os.WriteFile(filepath.Join(repo, "go.mod"), []byte("module example.com/envonly\n\ngo 1.24\n"), 0o644); err != nil {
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
	// Deliberately defines NO --op/--key/--value flags!
	flag.Parse()
	if flag.NArg() > 0 {
		fmt.Fprintf(os.Stderr, "unexpected positional args: %v\n", flag.Args())
		os.Exit(2)
	}
	dir := os.Getenv("DEEPREL_STATE_DIR")
	key := os.Getenv("DEEPREL_STEP_KEY")
	logPath := filepath.Join(dir, "events.jsonl")
	if os.Getenv("DEEPREL_MODE") == "fixed" {
		if raw, err := os.ReadFile(logPath); err == nil && strings.Contains(string(raw), "\""+key+"\"") {
			return
		}
	}
	f, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		os.Exit(1)
	}
	_, _ = fmt.Fprintf(f, "{\"id\":%q}\n", key)
	_ = f.Close()
}
`
		if err := os.WriteFile(filepath.Join(repo, "main.go"), []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
		manifestPath := filepath.Join(t.TempDir(), "deeprel-target.json")
		rawM, err := schema.MarshalTargetManifest(&schema.TargetManifest{
			Schema:     1,
			Kind:       "deeprel-target",
			Name:       "envonly-cli",
			Adapter:    schema.TargetAdapterCLI,
			WorkDir:    repo,
			Build:      &schema.TargetBuildSpec{Cmd: []string{"go", "build", "-buildvcs=false", "-o", "${BIN}", "."}},
			Command:    []string{"${BIN}"},
			StateFiles: []schema.TargetStateFile{{Path: "events.jsonl", Format: "jsonl", UniqueKeyField: "id"}},
			StepTemplates: map[string]schema.TargetStepTemplate{
				"*": {Args: []string{}},
			},
			Oracle: &schema.OracleSpec{Invariant: oracle.InvariantTargetContract, RequireFaultTriggered: true},
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(manifestPath, rawM, 0o644); err != nil {
			t.Fatal(err)
		}
		m, absPath, err := target.LoadManifest(manifestPath)
		if err != nil {
			t.Fatal(err)
		}
		prep, err := target.Prepare(ctx, m, absPath)
		if err != nil {
			t.Fatal(err)
		}
		defer prep.Close()

		cas := &schema.Cassette{
			Schema: 1,
			Oracle: &schema.OracleSpec{Invariant: oracle.InvariantTargetContract, RequireFaultTriggered: true},
			Steps: []schema.Step{
				{Op: "apply", Key: "req-1", Value: "10"},
				{Op: "fault", Kind: "duplicate", Count: 1},
			},
		}
		resBuggy := target.Execute(ctx, prep, cas, target.RunOptions{Mode: "buggy", StepTimeout: 5 * time.Second})
		vBuggy := oracle.Evaluate(cas, resBuggy.Observation, resBuggy.FaultsApplied, resBuggy.HarnessErr, resBuggy.ErrorDetail, resBuggy.Duration.Milliseconds())
		if vBuggy.Status != schema.StatusConfirmed || vBuggy.ExitCode != schema.ExitConfirmed {
			t.Fatalf("empty args:[] template buggy expected confirmed/1, got %s/%d: %s", vBuggy.Status, vBuggy.ExitCode, vBuggy.Summary)
		}
		resFixed := target.Execute(ctx, prep, cas, target.RunOptions{Mode: "fixed", StepTimeout: 5 * time.Second})
		vFixed := oracle.Evaluate(cas, resFixed.Observation, resFixed.FaultsApplied, resFixed.HarnessErr, resFixed.ErrorDetail, resFixed.Duration.Milliseconds())
		if vFixed.Status != schema.StatusRefuted || vFixed.ExitCode != schema.ExitPass {
			t.Fatalf("empty args:[] template fixed expected refuted/0, got %s/%d: %s", vFixed.Status, vFixed.ExitCode, vFixed.Summary)
		}
	})

	// Regression 4: baseline error on step 0 before a later fault:reorder MUST fail closed as error (exit 2),
	// NOT confirmed (exit 1), and MUST NOT emit a triggered reorder FaultEvent!
	t.Run("baseline_error_before_reorder_is_exit_2_not_confirmed", func(t *testing.T) {
		repo := writeSyntheticCLIRepo(t)
		manifestPath := filepath.Join(t.TempDir(), "deeprel-target.json")
		m := &schema.TargetManifest{
			Schema:  1,
			Kind:    "deeprel-target",
			Name:    "reorder-reg",
			Adapter: schema.TargetAdapterCLI,
			WorkDir: repo,
			Build:   &schema.TargetBuildSpec{Cmd: []string{"go", "build", "-buildvcs=false", "-o", "${BIN}", "."}},
			Command: []string{"${BIN}"},
			Oracle:  &schema.OracleSpec{Invariant: oracle.InvariantTargetContract},
		}
		prep, err := target.Prepare(ctx, m, manifestPath)
		if err != nil {
			t.Fatal(err)
		}
		defer prep.Close()

		badBeforeReorder := &schema.Cassette{
			Schema: 1,
			Oracle: &schema.OracleSpec{Invariant: oracle.InvariantTargetContract},
			Steps: []schema.Step{
				{Op: "nonexistent_baseline_op"},
				{Op: "fault", Kind: "reorder"},
				{Op: "apply", Key: "k1", Value: "10"},
				{Op: "apply", Key: "k2", Value: "20"},
			},
		}
		res := target.Execute(ctx, prep, badBeforeReorder, target.RunOptions{Mode: "buggy", StepTimeout: 5 * time.Second})
		v := oracle.Evaluate(badBeforeReorder, res.Observation, res.FaultsApplied, res.HarnessErr, res.ErrorDetail, res.Duration.Milliseconds())
		if v.Status != schema.StatusError || v.ExitCode != schema.ExitError {
			t.Fatalf("baseline error before fault:reorder expected error/2, got %s/%d: %s", v.Status, v.ExitCode, v.Summary)
		}
		for _, fe := range res.FaultsApplied {
			if fe.Kind == "reorder" && fe.Triggered {
				t.Fatalf("fault:reorder must NOT be marked Triggered before step 0 succeeded: %+v", res.FaultsApplied)
			}
		}

		// When step 0 succeeds, fault:reorder triggers inline and swaps steps 2 and 3.
		validReorder := &schema.Cassette{
			Schema: 1,
			Oracle: &schema.OracleSpec{Invariant: oracle.InvariantTargetContract, RequireFaultTriggered: true},
			Steps: []schema.Step{
				{Op: "apply", Key: "k0", Value: "1"},
				{Op: "fault", Kind: "reorder"},
				{Op: "apply", Key: "k1", Value: "2"},
				{Op: "apply", Key: "k2", Value: "3"},
			},
		}
		resOK := target.Execute(ctx, prep, validReorder, target.RunOptions{Mode: "fixed", StepTimeout: 5 * time.Second})
		vOK := oracle.Evaluate(validReorder, resOK.Observation, resOK.FaultsApplied, resOK.HarnessErr, resOK.ErrorDetail, resOK.Duration.Milliseconds())
		if vOK.Status != schema.StatusRefuted {
			t.Fatalf("valid reorder expected refuted, got %s: %s", vOK.Status, vOK.Summary)
		}
	})

	// Later #2: parseGoTestOutput handles >64 KiB single test log line without truncating --- FAIL: parsing.
	t.Run("go_test_long_log_line_over_64kib_parses_fail", func(t *testing.T) {
		repo := t.TempDir()
		if err := os.WriteFile(filepath.Join(repo, "go.mod"), []byte("module example.com/longlog\n\ngo 1.24\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		testSrc := `package longlog

import (
	"strings"
	"testing"
)

func TestLongLineFail(t *testing.T) {
	t.Log(strings.Repeat("x", 90000))
	t.Fatal("deterministic failure after long line")
}
`
		if err := os.WriteFile(filepath.Join(repo, "long_test.go"), []byte(testSrc), 0o644); err != nil {
			t.Fatal(err)
		}
		manifestPath := filepath.Join(t.TempDir(), "deeprel-target.json")
		m := &schema.TargetManifest{
			Schema:  1,
			Kind:    "deeprel-target",
			Name:    "longlog",
			Adapter: schema.TargetAdapterGoTest,
			WorkDir: repo,
			GoTest:  &schema.TargetGoTestSpec{Package: ".", TestPattern: "^TestLongLineFail$"},
			Oracle:  &schema.OracleSpec{Invariant: oracle.InvariantTargetContract},
		}
		prep, err := target.Prepare(ctx, m, manifestPath)
		if err != nil {
			t.Fatal(err)
		}
		defer prep.Close()
		cas := &schema.Cassette{
			Schema: 1,
			Oracle: &schema.OracleSpec{Invariant: oracle.InvariantTargetContract},
			Steps:  []schema.Step{{Op: "test", Key: "^TestLongLineFail$"}},
		}
		res := target.Execute(ctx, prep, cas, target.RunOptions{StepTimeout: 5 * time.Second})
		v := oracle.Evaluate(cas, res.Observation, res.FaultsApplied, res.HarnessErr, res.ErrorDetail, res.Duration.Milliseconds())
		if v.Status != schema.StatusConfirmed || v.ExitCode != schema.ExitConfirmed {
			t.Fatalf("go-test >64KiB log line failure expected confirmed/1, got %s/%d: %s", v.Status, v.ExitCode, v.Summary)
		}
	})

	// Later #1 & #4: waitForHTTPReady attaches m.HTTP.Headers, and stop consumes armed faults cleanly with FaultEvent.
	t.Run("http_ready_probe_headers_and_stop_armed_fault_event", func(t *testing.T) {
		repo := t.TempDir()
		if err := os.WriteFile(filepath.Join(repo, "go.mod"), []byte("module example.com/hdrhttp\n\ngo 1.24\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		src := `package main

import (
	"net/http"
	"os"
)

func main() {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Health-Token") != "local-ok" {
			http.Error(w, "missing header", http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusOK)
	})
	_ = http.ListenAndServe(os.Getenv("ADDR"), mux)
}
`
		if err := os.WriteFile(filepath.Join(repo, "main.go"), []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
		manifestPath := filepath.Join(t.TempDir(), "deeprel-target.json")
		m := &schema.TargetManifest{
			Schema:  1,
			Kind:    "deeprel-target",
			Name:    "hdr-http",
			Adapter: schema.TargetAdapterHTTP,
			WorkDir: repo,
			Build:   &schema.TargetBuildSpec{Cmd: []string{"go", "build", "-buildvcs=false", "-o", "${BIN}", "."}},
			Command: []string{"${BIN}"},
			HTTP: &schema.TargetHTTPSpec{
				HealthURL:      "http://127.0.0.1:${PORT}/healthz",
				ReadyTimeoutMS: 3000,
				Headers:        map[string]string{"X-Health-Token": "local-ok"},
			},
			Oracle: &schema.OracleSpec{Invariant: oracle.InvariantTargetContract},
		}
		prep, err := target.Prepare(ctx, m, manifestPath)
		if err != nil {
			t.Fatal(err)
		}
		defer prep.Close()
		cas := &schema.Cassette{
			Schema: 1,
			Oracle: &schema.OracleSpec{Invariant: oracle.InvariantTargetContract},
			Steps: []schema.Step{
				{Op: "start"},
				{Op: "health"},
				{Op: "fault", Kind: "timeout", TimeoutMS: 100},
				{Op: "stop"},
			},
		}
		res := target.Execute(ctx, prep, cas, target.RunOptions{StepTimeout: 5 * time.Second})
		v := oracle.Evaluate(cas, res.Observation, res.FaultsApplied, res.HarnessErr, res.ErrorDetail, res.Duration.Milliseconds())
		if v.Status != schema.StatusRefuted || v.ExitCode != schema.ExitPass {
			t.Fatalf("http ready probe with custom header expected refuted/0, got %s/%d: %s", v.Status, v.ExitCode, v.Summary)
		}
		sawUntriggeredStop := false
		for _, fe := range res.FaultsApplied {
			if fe.Kind == "timeout" && !fe.Triggered && strings.Contains(fe.Detail, "stop step") {
				sawUntriggeredStop = true
			}
		}
		if !sawUntriggeredStop {
			t.Fatalf("expected untriggered FaultEvent when stop consumed armed timeout, got %+v", res.FaultsApplied)
		}
	})
}
