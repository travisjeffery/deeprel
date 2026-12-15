package target_test

import (
	"context"
	"errors"
	"os"
	"os/exec"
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

func TestRustCrashAndUsageClassificationAndPostFaultShrinking(t *testing.T) {
	ctx := context.Background()
	work := t.TempDir()

	// Driver script simulating Rust panic signatures, clap usage errors, and binary WAL corruption recovery.
	driverPath := filepath.Join(work, "rust-sim.sh")
	driverSrc := `#!/bin/sh
set -eu
mode="${DEEPREL_MODE:-buggy}"
op="${DEEPREL_STEP_OP:-}"
wal="$DEEPREL_STATE_DIR/wal.bin"
case "$op" in
  seed)
    printf 'MAGIC001' > "$wal"
    ;;
  prefault_rust_panic)
    printf "thread 'main' panicked at src/main.rs:42:9:\nunexpected startup invariant\nnote: run with RUST_BACKTRACE=1 environment variable to display a backtrace\n" >&2
    exit 101
    ;;
  clap_usage_err)
    printf "error: unexpected argument '--bogus' found\n\nUsage: rust-sim [OPTIONS]\n" >&2
    exit 2
    ;;
  unknown_op_err)
    printf "unknown op: bogus\n" >&2
    exit 2
    ;;
  recover)
    if [ ! -f "$wal" ]; then
      exit 0
    fi
    hdr="$(cat "$wal")"
    if [ "$hdr" != "MAGIC001" ]; then
      if [ "$mode" = "fixed" ]; then
        printf 'MAGIC001' > "$wal"
        exit 0
      fi
      printf "thread 'tokio-rt-worker' panicked at src/storage.rs:88:13:\ncorrupt WAL header\nstack backtrace:\n   0: storage::open\n" >&2
      exit 101
    fi
    ;;
  *)
    printf "unknown op: %s\n" "$op" >&2
    exit 2
    ;;
esac
`
	if err := os.WriteFile(driverPath, []byte(driverSrc), 0o755); err != nil {
		t.Fatal(err)
	}

	manifestPath := filepath.Join(work, "deeprel-target.json")
	m := &schema.TargetManifest{
		Schema:     1,
		Kind:       "deeprel-target",
		Name:       "rust-crash-sim",
		Adapter:    schema.TargetAdapterCLI,
		WorkDir:    work,
		Command:    []string{driverPath},
		StateFiles: []schema.TargetStateFile{{Path: "wal.bin", Format: "non_empty"}},
		StepTemplates: map[string]schema.TargetStepTemplate{
			"*": {Args: []string{}},
		},
		Oracle: &schema.OracleSpec{
			Invariant:             oracle.InvariantTargetContract,
			RequireFaultTriggered: true,
		},
	}
	prep, err := target.Prepare(ctx, m, manifestPath)
	if err != nil {
		t.Fatalf("Prepare: %v", err)
	}
	defer prep.Close()

	eval := func(c *schema.Cassette, mode string) schema.Verdict {
		res := target.Execute(ctx, prep, c, target.RunOptions{Mode: mode, StepTimeout: 5 * time.Second})
		eff := target.EffectiveCassetteForOracle(c, m)
		return oracle.Evaluate(eff, res.Observation, res.FaultsApplied, res.HarnessErr, res.ErrorDetail, res.Duration.Milliseconds())
	}

	// 1. Pre-fault Rust panic MUST fail closed as error (exit 2), NEVER confirmed.
	prePanic := &schema.Cassette{
		Schema: 1,
		Oracle: &schema.OracleSpec{Invariant: oracle.InvariantTargetContract},
		Steps:  []schema.Step{{Op: "prefault_rust_panic"}},
	}
	if v := eval(prePanic, "buggy"); v.Status != schema.StatusError || v.ExitCode != schema.ExitError {
		t.Fatalf("pre-fault Rust panic expected error/2, got %s/%d: %s", v.Status, v.ExitCode, v.Summary)
	}

	// 2. Rust clap usage error & unknown op MUST fail closed as error (exit 2) EVEN AFTER a fault!
	for _, usageOp := range []string{"clap_usage_err", "unknown_op_err"} {
		postUsage := &schema.Cassette{
			Schema: 1,
			Oracle: &schema.OracleSpec{Invariant: oracle.InvariantTargetContract, RequireFaultTriggered: true},
			Steps: []schema.Step{
				{Op: "seed"},
				{Op: "fault", Kind: "bitflip", Path: "wal.bin", Offset: 0, Mask: "0x01"},
				{Op: usageOp},
			},
		}
		if v := eval(postUsage, "buggy"); v.Status != schema.StatusError || v.ExitCode != schema.ExitError {
			t.Fatalf("post-fault usage error (%s) expected error/2, got %s/%d: %s", usageOp, v.Status, v.ExitCode, v.Summary)
		}
	}

	// 3. Post-fault Rust panic during recovery MUST classify as confirmed (exit 1) so shrink works!
	bloated := &schema.Cassette{
		Schema:  1,
		ID:      "rust-post-fault-panic",
		Fixture: m.Name,
		Oracle:  &schema.OracleSpec{Invariant: oracle.InvariantTargetContract, RequireFaultTriggered: true},
		Steps: []schema.Step{
			{Op: "noop"},
			{Op: "seed"},
			{Op: "noop"},
			{Op: "fault", Kind: "overwrite", Path: "wal.bin", Offset: 0, Hex: "deadbeef"},
			{Op: "noop"},
			{Op: "recover"},
			{Op: "noop"},
		},
	}
	vBuggy := eval(bloated, "buggy")
	if vBuggy.Status != schema.StatusConfirmed || vBuggy.ExitCode != schema.ExitConfirmed {
		t.Fatalf("post-fault Rust recovery panic expected confirmed/1, got %s/%d: %s", vBuggy.Status, vBuggy.ExitCode, vBuggy.Summary)
	}
	if vBuggy.Observation == nil || vBuggy.Observation.Metrics["post_fault_crashes"] < 1 {
		t.Fatalf("expected post_fault_crashes >= 1 in observation, got %+v", vBuggy.Observation)
	}
	if vFixed := eval(bloated, "fixed"); vFixed.Status != schema.StatusRefuted || vFixed.ExitCode != schema.ExitPass {
		t.Fatalf("fixed recovery expected refuted/0, got %s/%d: %s", vFixed.Status, vFixed.ExitCode, vFixed.Summary)
	}

	// Shrink MUST reduce bloated cassette cleanly to 1-minimal [seed, fault:overwrite, recover]!
	sres, err := shrink.Minimize(ctx, bloated, func(_ context.Context, steps []schema.Step) schema.Verdict {
		cand := *bloated
		cand.Steps = steps
		return eval(&cand, "buggy")
	}, shrink.Options{MaxEvaluations: 64})
	if err != nil {
		t.Fatalf("shrink post-fault panic: %v", err)
	}
	if !sres.Stats.OneMinimal || len(sres.Cassette.Steps) != 3 {
		t.Fatalf("expected 1-minimal 3-step cassette [seed, fault:overwrite, recover], got stats=%+v steps=%+v", sres.Stats, sres.Cassette.Steps)
	}

	// 4. Post-fault HTTP server restart panic MUST classify as confirmed (exit 1) and shrink cleanly,
	// while pre-fault HTTP startup panic MUST fail closed as error (exit 2); also verifies leading '/' step.Path and url_path!
	httpRepo := t.TempDir()
	if err := os.WriteFile(filepath.Join(httpRepo, "go.mod"), []byte("module example.com/httpcrash\n\ngo 1.24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	httpSrc := `package main

import (
	"flag"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
)

func main() {
	mode := flag.String("mode", "buggy", "")
	flag.Parse()

	stateDir := os.Getenv("DEEPREL_STATE_DIR")
	logPath := filepath.Join(stateDir, "raft.log")
	if os.Getenv("FORCE_PREFAULT_PANIC") == "1" {
		fmt.Fprintln(os.Stderr, "thread 'main' panicked at src/main.rs:10:5: startup panic")
		os.Exit(101)
	}
	if raw, err := os.ReadFile(logPath); err == nil {
		if string(raw) != "VALID_RAFT_ENTRY" {
			if *mode == "fixed" {
				_ = os.WriteFile(logPath, []byte("VALID_RAFT_ENTRY"), 0o644)
			} else {
				fmt.Fprintln(os.Stderr, "thread 'tokio-rt-worker' panicked at src/raft.rs:145:9: corrupt raft log")
				os.Exit(101)
			}
		}
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	mux.HandleFunc("/write", func(w http.ResponseWriter, r *http.Request) {
		_ = os.WriteFile(logPath, []byte("VALID_RAFT_ENTRY"), 0o644)
		w.WriteHeader(http.StatusOK)
	})
	_ = http.ListenAndServe(os.Getenv("ADDR"), mux)
}
`
	if err := os.WriteFile(filepath.Join(httpRepo, "main.go"), []byte(httpSrc), 0o644); err != nil {
		t.Fatal(err)
	}
	httpManifest := &schema.TargetManifest{
		Schema:  1,
		Kind:    "deeprel-target",
		Name:    "http-rust-panic",
		Adapter: schema.TargetAdapterHTTP,
		WorkDir: httpRepo,
		Build:   &schema.TargetBuildSpec{Cmd: []string{"go", "build", "-buildvcs=false", "-o", "${BIN}", "."}},
		Command: []string{"${BIN}"},
		Modes: map[string]schema.TargetModeOverride{
			"buggy":   {Args: []string{"--mode", "buggy"}},
			"fixed":   {Args: []string{"--mode", "fixed"}},
			"preboom": {Args: []string{"--mode", "buggy"}, Env: map[string]string{"FORCE_PREFAULT_PANIC": "1"}},
		},
		HTTP: &schema.TargetHTTPSpec{
			HealthURL:      "http://127.0.0.1:${PORT}/healthz",
			ReadyTimeoutMS: 3000,
			DefaultMethod:  "POST",
			DefaultPath:    "/write",
		},
		StateFiles: []schema.TargetStateFile{{Path: "raft.log", Format: "non_empty"}},
		Oracle:     &schema.OracleSpec{Invariant: oracle.InvariantTargetContract, RequireFaultTriggered: true},
	}
	httpPrep, err := target.Prepare(ctx, httpManifest, filepath.Join(httpRepo, "deeprel-target.json"))
	if err != nil {
		t.Fatalf("Prepare http crash server: %v", err)
	}
	defer httpPrep.Close()

	evalHTTP := func(c *schema.Cassette, mode string) schema.Verdict {
		res := target.Execute(ctx, httpPrep, c, target.RunOptions{Mode: mode, StepTimeout: 5 * time.Second})
		eff := target.EffectiveCassetteForOracle(c, httpManifest)
		return oracle.Evaluate(eff, res.Observation, res.FaultsApplied, res.HarnessErr, res.ErrorDetail, res.Duration.Milliseconds())
	}

	// Pre-fault HTTP startup Rust panic -> error/2.
	httpPreBoom := &schema.Cassette{
		Schema: 1,
		Oracle: &schema.OracleSpec{Invariant: oracle.InvariantTargetContract},
		Steps:  []schema.Step{{Op: "start"}},
	}
	if v := evalHTTP(httpPreBoom, "preboom"); v.Status != schema.StatusError || v.ExitCode != schema.ExitError {
		t.Fatalf("pre-fault HTTP startup panic expected error/2, got %s/%d: %s", v.Status, v.ExitCode, v.Summary)
	}

	// Post-fault HTTP restart Rust panic using leading '/' step.Path (/write, /healthz) and url_path!
	httpPostPanic := &schema.Cassette{
		Schema: 1,
		Oracle: &schema.OracleSpec{Invariant: oracle.InvariantTargetContract, RequireFaultTriggered: true},
		Steps: []schema.Step{
			{Op: "start"},
			{Op: "get", Path: "/healthz"},
			{Op: "request", URLPath: "/write", Args: map[string]string{"method": "POST"}},
			{Op: "fault", Kind: "sigkill"},
			{Op: "fault", Kind: "bitflip", Path: "raft.log", Offset: 0, Mask: "0x01"},
			{Op: "restart"},
		},
	}
	if v := evalHTTP(httpPostPanic, "buggy"); v.Status != schema.StatusConfirmed || v.ExitCode != schema.ExitConfirmed {
		t.Fatalf("post-fault HTTP restart Rust panic expected confirmed/1, got %s/%d: %s", v.Status, v.ExitCode, v.Summary)
	}
	if v := evalHTTP(httpPostPanic, "fixed"); v.Status != schema.StatusRefuted || v.ExitCode != schema.ExitPass {
		t.Fatalf("post-fault HTTP restart fixed expected refuted/0, got %s/%d: %s", v.Status, v.ExitCode, v.Summary)
	}

	// On-disk fault directly followed by an HTTP request step (NO explicit start/restart):
	// ensureServer() post-fault startup crash MUST clear pendingOnDiskRecovery so oracle
	// returns confirmed (exit 1) rather than inconclusive (exit 3).
	httpDirectAfterDiskFault := &schema.Cassette{
		Schema: 1,
		Oracle: &schema.OracleSpec{Invariant: oracle.InvariantTargetContract, RequireFaultTriggered: true},
		Steps: []schema.Step{
			{Op: "start"},
			{Op: "request", URLPath: "/write", Args: map[string]string{"method": "POST"}},
			{Op: "stop"},
			{Op: "fault", Kind: "bitflip", Path: "raft.log", Offset: 0, Mask: "0x01"},
			{Op: "get", Path: "/healthz"},
		},
	}
	vDirect := evalHTTP(httpDirectAfterDiskFault, "buggy")
	if vDirect.Status != schema.StatusConfirmed || vDirect.ExitCode != schema.ExitConfirmed {
		t.Fatalf("post-fault HTTP startup crash on direct GET expected confirmed/1, got %s/%d: %s (obs=%+v)", vDirect.Status, vDirect.ExitCode, vDirect.Summary, vDirect.Observation)
	}
	if vDirect.Observation == nil || !vDirect.Observation.Exercised {
		t.Fatalf("expected exercised=true after post-fault HTTP startup crash, got obs=%+v", vDirect.Observation)
	}
	if vDirectFixed := evalHTTP(httpDirectAfterDiskFault, "fixed"); vDirectFixed.Status != schema.StatusRefuted || vDirectFixed.ExitCode != schema.ExitPass {
		t.Fatalf("post-fault HTTP startup recovery on direct GET fixed expected refuted/0, got %s/%d: %s", vDirectFixed.Status, vDirectFixed.ExitCode, vDirectFixed.Summary)
	}

	// Relative st.Path (e.g. "raft/log.json") MUST NOT clobber step_templates["*"].Path ("/step");
	// only leading-slash st.Path or explicit st.URLPath overrides the request URL path.
	tplServerDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(tplServerDir, "go.mod"), []byte("module example.com/tplsrv\n\ngo 1.24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	tplServerSrc := `package main

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
)

func main() {
	addr := os.Getenv("ADDR")
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/step", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if !strings.Contains(string(body), "raft/log.json") {
			http.Error(w, "missing logical path in body", http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/custom", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	if err := http.ListenAndServe(addr, mux); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
`
	if err := os.WriteFile(filepath.Join(tplServerDir, "main.go"), []byte(tplServerSrc), 0o644); err != nil {
		t.Fatal(err)
	}
	tplManifest := &schema.TargetManifest{
		Schema:  1,
		Kind:    "deeprel-target",
		Name:    "tpl-http-target",
		Adapter: schema.TargetAdapterHTTP,
		WorkDir: tplServerDir,
		Build:   &schema.TargetBuildSpec{Cmd: []string{"go", "build", "-buildvcs=false", "-o", "${BIN}", "."}},
		Command: []string{"${BIN}"},
		HTTP: &schema.TargetHTTPSpec{
			HealthURL:      "http://127.0.0.1:${PORT}/healthz",
			ReadyTimeoutMS: 5000,
			DefaultMethod:  "POST",
			DefaultPath:    "/step",
		},
		StepTemplates: map[string]schema.TargetStepTemplate{
			"*": {
				Method:       "POST",
				Path:         "/step",
				Body:         `{"op":"${OP}","path":"${PATH}"}`,
				ExpectStatus: 200,
			},
		},
		Oracle: &schema.OracleSpec{Invariant: oracle.InvariantTargetContract},
	}
	tplPrep, err := target.Prepare(ctx, tplManifest, filepath.Join(tplServerDir, "deeprel-target.json"))
	if err != nil {
		t.Fatalf("Prepare tpl-http-target: %v", err)
	}
	defer tplPrep.Close()
	relPathCas := &schema.Cassette{
		Schema: 1,
		Oracle: &schema.OracleSpec{Invariant: oracle.InvariantTargetContract},
		Steps: []schema.Step{
			{Op: "apply", Path: "raft/log.json"},
			{Op: "apply", URLPath: "/custom", Path: "raft/log.json"},
			{Op: "get", Path: "/custom"},
		},
	}
	tplRes := target.Execute(ctx, tplPrep, relPathCas, target.RunOptions{StepTimeout: 5 * time.Second})
	tplVerdict := oracle.Evaluate(relPathCas, tplRes.Observation, tplRes.FaultsApplied, tplRes.HarnessErr, tplRes.ErrorDetail, tplRes.Duration.Milliseconds())
	if tplVerdict.Status != schema.StatusRefuted || tplVerdict.ExitCode != schema.ExitPass {
		t.Fatalf("relative step.Path must preserve step_templates path /step and return refuted/0, got %s/%d: %s (obs=%+v)", tplVerdict.Status, tplVerdict.ExitCode, tplVerdict.Summary, tplVerdict.Observation)
	}
}

func TestCargoRustOnboardingBuildEnvBinaryFaultsAndRustTestAdapter(t *testing.T) {
	if _, err := exec.LookPath("cargo"); err != nil {
		t.Skip("cargo not installed in PATH")
	}
	ctx := context.Background()

	// 1. Cargo workspace with a binary crate + target/.rustc_info.json artifact (skipped during init-target).
	t.Run("cargo_workspace_cli_build_env_and_binary_faults", func(t *testing.T) {
		repo := t.TempDir()
		mustWrite := func(rel, body string) {
			t.Helper()
			full := filepath.Join(repo, rel)
			if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
				t.Fatal(err)
			}
		}

		mustWrite("Cargo.toml", `[workspace]
members = ["crates/waltool"]
resolver = "2"
`)
		mustWrite("crates/waltool/Cargo.toml", `[package]
name = "waltool"
version = "0.1.0"
edition = "2021"
`)
		// Build script checks that pass_env reached cargo build!
		mustWrite("crates/waltool/build.rs", `fn main() {
    if let Ok(v) = std::env::var("DEEPREL_CUSTOM_BUILD_MARKER") {
        println!("cargo:rustc-env=CUSTOM_MARKER={v}");
    }
}
`)
		mustWrite("crates/waltool/src/main.rs", `use std::env;
use std::fs;
use std::path::PathBuf;

fn main() {
    let state_dir = PathBuf::from(env::var("DEEPREL_STATE_DIR").unwrap_or_else(|_| ".".into()));
    let mode = env::var("DEEPREL_MODE").unwrap_or_else(|_| "buggy".into());
    let op = env::var("DEEPREL_STEP_OP").unwrap_or_default();
    let wal_path = state_dir.join("segment.bin");

    // Verify custom pass_env survived build.rs when configured.
    if op == "check_marker" {
        let got = option_env!("CUSTOM_MARKER").unwrap_or("");
        if got != "preserved-ok" {
            eprintln!("missing build pass_env marker: got={got:?}");
            std::process::exit(1);
        }
        return;
    }

    match op.as_str() {
        "seed" => {
            fs::write(&wal_path, b"\x00\x00\x00\x01DATA").expect("write segment");
        }
        "recover" => {
            let bytes = fs::read(&wal_path).expect("read segment");
            if bytes.len() < 8 || &bytes[0..4] != b"\x00\x00\x00\x01" {
                if mode == "fixed" {
                    fs::write(&wal_path, b"\x00\x00\x00\x01DATA").expect("repair segment");
                    return;
                }
                panic!("corrupt segment magic header: {:x?}", &bytes[..bytes.len().min(4)]);
            }
        }
        other => {
            eprintln!("unknown op: {other}");
            std::process::exit(2);
        }
    }
}
`)
		// Pre-existing Cargo build artifact under target/ must be skipped by init-target!
		mustWrite("target/.rustc_info.json", `{"rustc":"1.0"}`)

		outDir := filepath.Join(t.TempDir(), "cargo-scaffold")
		rep, err := target.Init(ctx, target.InitOptions{
			RepoDir:    repo,
			Kind:       "auto",
			OutDir:     outDir,
			StateFiles: []string{"segment.bin:non_empty"},
		})
		if err != nil {
			t.Fatalf("target.Init cargo workspace: %v", err)
		}
		if rep.Adapter != schema.TargetAdapterCLI || rep.DetectedFrom != "cargo-bin" {
			t.Fatalf("expected cargo-bin CLI auto-detection, got adapter=%q detected_from=%q", rep.Adapter, rep.DetectedFrom)
		}
		if !strings.Contains(rep.Commands["replay"], "deeprel_regression_test.rs") {
			t.Fatalf("expected Cargo init-target replay command to suggest .rs regression test, got %q", rep.Commands["replay"])
		}

		m, absPath, err := target.LoadManifest(rep.ManifestPath)
		if err != nil {
			t.Fatalf("LoadManifest: %v", err)
		}
		if m.Build == nil || m.Build.Binary != "target/debug/waltool" {
			t.Fatalf("expected Cargo build.binary=target/debug/waltool, got %+v", m.Build)
		}

		// Configure pass_env + explicit CARGO_TARGET_DIR override to verify scrubbedBuildEnv and binary resolution!
		customTargetDir := filepath.Join(t.TempDir(), "cargo-target-out")
		t.Setenv("CARGO_TARGET_DIR", customTargetDir)
		t.Setenv("DEEPREL_CUSTOM_BUILD_MARKER", "preserved-ok")
		m.PassEnv = append(m.PassEnv, "DEEPREL_CUSTOM_BUILD_MARKER")
		m.StepTemplates = map[string]schema.TargetStepTemplate{"*": {Args: []string{}}}

		prep, err := target.Prepare(ctx, m, absPath)
		if err != nil {
			t.Fatalf("Prepare cargo binary with CARGO_TARGET_DIR: %v", err)
		}
		defer prep.Close()
		if !strings.HasPrefix(prep.BinaryPath, customTargetDir) {
			t.Fatalf("expected resolved Cargo BinaryPath inside CARGO_TARGET_DIR %q, got %q", customTargetDir, prep.BinaryPath)
		}

		eval := func(c *schema.Cassette, mode string) schema.Verdict {
			res := target.Execute(ctx, prep, c, target.RunOptions{Mode: mode, StepTimeout: 10 * time.Second})
			eff := target.EffectiveCassetteForOracle(c, m)
			return oracle.Evaluate(eff, res.Observation, res.FaultsApplied, res.HarnessErr, res.ErrorDetail, res.Duration.Milliseconds())
		}

		// Verify pass_env reached build.rs during Prepare!
		markerCas := &schema.Cassette{
			Schema: 1,
			Oracle: &schema.OracleSpec{Invariant: oracle.InvariantTargetContract, RequireFaultTriggered: false, RequireFaultTriggeredSet: true},
			Steps:  []schema.Step{{Op: "check_marker"}},
		}
		if v := eval(markerCas, "fixed"); v.Status != schema.StatusRefuted {
			t.Fatalf("pass_env build marker check expected refuted, got %s: %s", v.Status, v.Summary)
		}

		// fault:overwrite (base64) + fault:bitflip with require_fault_triggered: true -> buggy confirmed (exit 1), fixed refuted (exit 0), shrink to 1-minimal!
		overwriteCas := &schema.Cassette{
			Schema: 1,
			ID:     "cargo-overwrite-bloated",
			Oracle: &schema.OracleSpec{Invariant: oracle.InvariantTargetContract, RequireFaultTriggered: true},
			Steps: []schema.Step{
				{Op: "noop"},
				{Op: "seed"},
				{Op: "fault", Kind: "overwrite", Path: "segment.bin", Offset: 0, Base64: "3q2+7w=="},
				{Op: "noop"},
				{Op: "recover"},
			},
		}
		if v := eval(overwriteCas, "buggy"); v.Status != schema.StatusConfirmed || v.ExitCode != schema.ExitConfirmed {
			t.Fatalf("cargo overwrite buggy expected confirmed/1, got %s/%d: %s", v.Status, v.ExitCode, v.Summary)
		}
		if v := eval(overwriteCas, "fixed"); v.Status != schema.StatusRefuted || v.ExitCode != schema.ExitPass {
			t.Fatalf("cargo overwrite fixed expected refuted/0, got %s/%d: %s", v.Status, v.ExitCode, v.Summary)
		}

		sres, err := shrink.Minimize(ctx, overwriteCas, func(_ context.Context, steps []schema.Step) schema.Verdict {
			cand := *overwriteCas
			cand.Steps = steps
			return eval(&cand, "buggy")
		}, shrink.Options{MaxEvaluations: 64})
		if err != nil {
			t.Fatalf("shrink cargo overwrite: %v", err)
		}
		if !sres.Stats.OneMinimal || len(sres.Cassette.Steps) != 3 {
			t.Fatalf("expected 1-minimal 3-step cassette [seed, fault:overwrite, recover], got stats=%+v steps=%+v", sres.Stats, sres.Cassette.Steps)
		}

		bitflipCas := &schema.Cassette{
			Schema: 1,
			Oracle: &schema.OracleSpec{Invariant: oracle.InvariantTargetContract, RequireFaultTriggered: true},
			Steps: []schema.Step{
				{Op: "seed"},
				{Op: "fault", Kind: "bitflip", Path: "segment.bin", Offset: 3, Mask: "0x01"},
				{Op: "recover"},
			},
		}
		if v := eval(bitflipCas, "buggy"); v.Status != schema.StatusConfirmed {
			t.Fatalf("cargo bitflip buggy expected confirmed, got %s: %s", v.Status, v.Summary)
		}
		if v := eval(bitflipCas, "fixed"); v.Status != schema.StatusRefuted {
			t.Fatalf("cargo bitflip fixed expected refuted, got %s: %s", v.Status, v.Summary)
		}
	})

	// 2. Test-only Cargo library crate auto-detected as rust-test adapter!
	t.Run("cargo_library_rust_test_adapter_end_to_end", func(t *testing.T) {
		repo := t.TempDir()
		mustWrite := func(rel, body string) {
			t.Helper()
			full := filepath.Join(repo, rel)
			if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
				t.Fatal(err)
			}
		}

		mustWrite("Cargo.toml", `[package]
name = "durable_lib"
version = "0.1.0"
edition = "2021"
`)
		mustWrite("src/lib.rs", `use std::env;
use std::fs;
use std::path::PathBuf;

pub fn append_and_verify(state_dir: &PathBuf, mode: &str) -> Result<(), String> {
    let p = state_dir.join("wal.bin");
    if let Ok(raw) = fs::read(&p) {
        if raw.len() != 8 || &raw[0..4] != b"WAL1" {
            if mode != "fixed" {
                return Err(format!("corrupt wal bytes: {:x?}", raw));
            }
        }
    }
    fs::write(&p, b"WAL1\x00\x00\x00\x01").map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durable_wal_recovery() {
        let dir = PathBuf::from(env::var("DEEPREL_STATE_DIR").unwrap_or_else(|_| ".".into()));
        let mode = env::var("DEEPREL_MODE").unwrap_or_else(|_| "buggy".into());
        append_and_verify(&dir, &mode).expect("wal recovery failed");
    }
}
`)

		outDir := filepath.Join(t.TempDir(), "rust-test-scaffold")
		rep, err := target.Init(ctx, target.InitOptions{
			RepoDir:     repo,
			Kind:        "auto",
			OutDir:      outDir,
			TestPattern: "durable_wal_recovery",
			StateFiles:  []string{"wal.bin:non_empty"},
		})
		if err != nil {
			t.Fatalf("target.Init rust-test: %v", err)
		}
		if rep.Adapter != schema.TargetAdapterRustTest {
			t.Fatalf("expected rust-test adapter, got %q (detected_from=%q)", rep.Adapter, rep.DetectedFrom)
		}

		m, absPath, err := target.LoadManifest(rep.ManifestPath)
		if err != nil {
			t.Fatalf("LoadManifest rust-test: %v", err)
		}
		prep, err := target.Prepare(ctx, m, absPath)
		if err != nil {
			t.Fatalf("Prepare rust-test: %v", err)
		}
		defer prep.Close()

		eval := func(c *schema.Cassette, mode string) schema.Verdict {
			res := target.Execute(ctx, prep, c, target.RunOptions{Mode: mode, StepTimeout: 10 * time.Second})
			eff := target.EffectiveCassetteForOracle(c, m)
			return oracle.Evaluate(eff, res.Observation, res.FaultsApplied, res.HarnessErr, res.ErrorDetail, res.Duration.Milliseconds())
		}

		cas := &schema.Cassette{
			Schema: 1,
			ID:     "rust-test-bitflip",
			Oracle: &schema.OracleSpec{Invariant: oracle.InvariantTargetContract, RequireFaultTriggered: true},
			Steps: []schema.Step{
				{Op: "noop"},
				{Op: "test", Key: "durable_wal_recovery"},
				{Op: "fault", Kind: "bitflip", Path: "wal.bin", Offset: 0, Mask: "0x01"},
				{Op: "noop"},
				{Op: "test", Key: "durable_wal_recovery"},
			},
		}
		if v := eval(cas, "buggy"); v.Status != schema.StatusConfirmed || v.ExitCode != schema.ExitConfirmed {
			t.Fatalf("rust-test buggy expected confirmed/1, got %s/%d: %s", v.Status, v.ExitCode, v.Summary)
		}
		if v := eval(cas, "fixed"); v.Status != schema.StatusRefuted || v.ExitCode != schema.ExitPass {
			t.Fatalf("rust-test fixed expected refuted/0, got %s/%d: %s", v.Status, v.ExitCode, v.Summary)
		}

		// Shrink to 1-minimal 3-step cassette!
		sres, err := shrink.Minimize(ctx, cas, func(_ context.Context, steps []schema.Step) schema.Verdict {
			cand := *cas
			cand.Steps = steps
			return eval(&cand, "buggy")
		}, shrink.Options{MaxEvaluations: 64})
		if err != nil {
			t.Fatalf("shrink rust-test: %v", err)
		}
		if !sres.Stats.OneMinimal || len(sres.Cassette.Steps) != 3 {
			t.Fatalf("expected 1-minimal 3-step rust-test cassette, got stats=%+v steps=%+v", sres.Stats, sres.Cassette.Steps)
		}

		// Unmatched test filter ("running 0 tests") -> inconclusive (exit 3).
		noMatch := &schema.Cassette{
			Schema: 1,
			Oracle: &schema.OracleSpec{Invariant: oracle.InvariantTargetContract},
			Steps:  []schema.Step{{Op: "test", Key: "nonexistent_rust_test_name"}},
		}
		if v := eval(noMatch, "buggy"); v.Status != schema.StatusInconclusive || v.ExitCode != schema.ExitInconclusive {
			t.Fatalf("rust-test no-match expected inconclusive/3, got %s/%d: %s", v.Status, v.ExitCode, v.Summary)
		}
	})

	// 3. Cargo workspace --pkg normalization, HTTP mode --pkg honoring, and library-only crate rejection.
	t.Run("cargo_workspace_pkg_selection_and_validation", func(t *testing.T) {
		ws := t.TempDir()
		mustWrite := func(rel, body string) {
			t.Helper()
			full := filepath.Join(ws, rel)
			if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		mustWrite("Cargo.toml", "[workspace]\nmembers = [\"crates/alpha-cli\", \"crates/beta-srv\", \"crates/core-lib\"]\nresolver = \"2\"\n")
		mustWrite("crates/alpha-cli/Cargo.toml", "[package]\nname = \"alpha-cli\"\nversion = \"0.1.0\"\nedition = \"2021\"\n")
		mustWrite("crates/alpha-cli/src/main.rs", "fn main() {}\n")
		mustWrite("crates/beta-srv/Cargo.toml", "[package]\nname = \"beta-srv\"\nversion = \"0.1.0\"\nedition = \"2021\"\n")
		mustWrite("crates/beta-srv/src/main.rs", "fn main() {}\n")
		mustWrite("crates/core-lib/Cargo.toml", "[package]\nname = \"core-lib\"\nversion = \"0.1.0\"\nedition = \"2021\"\n")
		mustWrite("crates/core-lib/src/lib.rs", "#[cfg(test)]\nmod tests { #[test] fn ok() {} }\n")

		// CLI mode with leading ./ relative --pkg selects beta-srv (not primaryBin alpha-cli).
		cliRep, err := target.Init(ctx, target.InitOptions{
			RepoDir: ws,
			Kind:    "cli",
			Pkg:     "./crates/beta-srv",
			OutDir:  filepath.Join(t.TempDir(), "cli-beta"),
		})
		if err != nil {
			t.Fatalf("Init cli --pkg ./crates/beta-srv: %v", err)
		}
		cliMan, _, err := target.LoadManifest(cliRep.ManifestPath)
		if err != nil {
			t.Fatal(err)
		}
		if cliMan.Build == nil || cliMan.Build.Binary != "target/debug/beta-srv" {
			t.Fatalf("expected beta-srv binary, got %+v", cliMan.Build)
		}

		// HTTP mode honors --pkg ./crates/beta-srv too.
		httpRep, err := target.Init(ctx, target.InitOptions{
			RepoDir: ws,
			Kind:    "http",
			Pkg:     "./crates/beta-srv",
			OutDir:  filepath.Join(t.TempDir(), "http-beta"),
		})
		if err != nil {
			t.Fatalf("Init http --pkg ./crates/beta-srv: %v", err)
		}
		httpMan, _, err := target.LoadManifest(httpRep.ManifestPath)
		if err != nil {
			t.Fatal(err)
		}
		if httpMan.Build == nil || httpMan.Build.Binary != "target/debug/beta-srv" || !strings.Contains(strings.Join(httpMan.Build.Cmd, " "), "-p beta-srv --bin beta-srv") {
			t.Fatalf("expected HTTP cargo build for beta-srv, got %+v", httpMan.Build)
		}

		// Library-only crate with --kind cli MUST fail closed instead of pairing core-lib with alpha-cli's binary.
		if _, err := target.Init(ctx, target.InitOptions{
			RepoDir: ws,
			Kind:    "cli",
			Pkg:     "crates/core-lib",
			OutDir:  filepath.Join(t.TempDir(), "cli-lib"),
		}); err == nil || !strings.Contains(err.Error(), "has no binary target") {
			t.Fatalf("expected clear error for library-only crate in cli mode, got err=%v", err)
		}

		// Auto mode with --pkg ./crates/core-lib selects rust-test for core-lib.
		autoRep, err := target.Init(ctx, target.InitOptions{
			RepoDir: ws,
			Kind:    "auto",
			Pkg:     "./crates/core-lib",
			OutDir:  filepath.Join(t.TempDir(), "auto-lib"),
		})
		if err != nil {
			t.Fatalf("Init auto --pkg ./crates/core-lib: %v", err)
		}
		autoMan, _, err := target.LoadManifest(autoRep.ManifestPath)
		if err != nil {
			t.Fatal(err)
		}
		if autoMan.Adapter != schema.TargetAdapterRustTest || autoMan.RustTest == nil || autoMan.RustTest.Package != "core-lib" {
			t.Fatalf("expected rust-test adapter for core-lib, got adapter=%q rust_test=%+v", autoMan.Adapter, autoMan.RustTest)
		}
	})
}

func TestEffectiveCassetteForOracleMergeAndOverrides(t *testing.T) {
	manifest := &schema.TargetManifest{
		Schema:  1,
		Kind:    "deeprel-target",
		Name:    "oracle-merge-demo",
		Adapter: schema.TargetAdapterCLI,
		Oracle: &schema.OracleSpec{
			Invariant:             oracle.InvariantTargetContract,
			RequireFaultTriggered: true,
			Assertions: []schema.Assertion{
				{Name: "zero_dups", Metric: "custom_dups", Op: "eq", Value: 0},
			},
		},
	}

	// 1. Partial cassette setting only invariant preserves manifest assertions and require_fault_triggered.
	partialInv, err := schema.ParseCassette([]byte(`{
		"schema": 1,
		"oracle": { "invariant": "target_contract" },
		"steps": [{ "op": "run" }]
	}`))
	if err != nil {
		t.Fatalf("ParseCassette partialInv: %v", err)
	}
	effInv := target.EffectiveCassetteForOracle(partialInv, manifest)
	if effInv.Oracle == nil || effInv.Oracle.Invariant != oracle.InvariantTargetContract || !effInv.Oracle.RequireFaultTriggered {
		t.Fatalf("expected merged invariant+require_fault_triggered=true, got %+v", effInv.Oracle)
	}
	if len(effInv.Oracle.Assertions) != 1 || effInv.Oracle.Assertions[0].Name != "zero_dups" {
		t.Fatalf("expected manifest assertion zero_dups preserved, got %+v", effInv.Oracle.Assertions)
	}

	obsFail := &schema.Observation{
		Schema:    1,
		Kind:      "deeprel-observation",
		Exercised: true,
		Metrics:   map[string]float64{"custom_dups": 2, "leaked_processes": 0},
	}
	triggered := []schema.FaultEvent{{StepIndex: 0, Kind: "timeout", Triggered: true}}
	vFail := oracle.Evaluate(effInv, obsFail, triggered, nil, "", 10)
	if vFail.Status != schema.StatusConfirmed || vFail.ExitCode != schema.ExitConfirmed {
		t.Fatalf("expected confirmed/1 from preserved manifest assertion, got %s/%d: %s", vFail.Status, vFail.ExitCode, vFail.Summary)
	}
	foundRule := false
	for _, viol := range vFail.Violations {
		if viol.Rule == "zero_dups" {
			foundRule = true
		}
	}
	if !foundRule {
		t.Fatalf("expected zero_dups violation, got %+v", vFail.Violations)
	}
	// Without a triggered fault, preserved require_fault_triggered:true must yield inconclusive (exit 3).
	vInc := oracle.Evaluate(effInv, obsFail, nil, nil, "", 10)
	if vInc.Status != schema.StatusInconclusive || vInc.ExitCode != schema.ExitInconclusive {
		t.Fatalf("expected inconclusive/3 from preserved require_fault_triggered, got %s/%d: %s", vInc.Status, vInc.ExitCode, vInc.Summary)
	}

	// 2. Partial cassette setting only require_fault_triggered preserves manifest invariant and assertions.
	partialReq, err := schema.ParseCassette([]byte(`{
		"schema": 1,
		"oracle": { "require_fault_triggered": true },
		"steps": [{ "op": "run" }]
	}`))
	if err != nil {
		t.Fatalf("ParseCassette partialReq: %v", err)
	}
	effReq := target.EffectiveCassetteForOracle(partialReq, manifest)
	if effReq.Oracle.Invariant != oracle.InvariantTargetContract || !effReq.Oracle.RequireFaultTriggered || len(effReq.Oracle.Assertions) != 1 {
		t.Fatalf("expected manifest invariant+assertions preserved, got %+v", effReq.Oracle)
	}

	// 3. Explicit require_fault_triggered:false overrides manifest while keeping manifest assertions.
	overrideReqFalse, err := schema.ParseCassette([]byte(`{
		"schema": 1,
		"oracle": { "require_fault_triggered": false },
		"steps": [{ "op": "run" }]
	}`))
	if err != nil {
		t.Fatalf("ParseCassette overrideReqFalse: %v", err)
	}
	effReqFalse := target.EffectiveCassetteForOracle(overrideReqFalse, manifest)
	if effReqFalse.Oracle.RequireFaultTriggered || !effReqFalse.Oracle.RequireFaultTriggeredSet {
		t.Fatalf("expected explicit require_fault_triggered=false override, got %+v", effReqFalse.Oracle)
	}
	if len(effReqFalse.Oracle.Assertions) != 1 || effReqFalse.Oracle.Assertions[0].Name != "zero_dups" {
		t.Fatalf("expected manifest assertions kept when cassette omits assertions, got %+v", effReqFalse.Oracle.Assertions)
	}
	vNoFaultFail := oracle.Evaluate(effReqFalse, obsFail, nil, nil, "", 10)
	if vNoFaultFail.Status != schema.StatusConfirmed {
		t.Fatalf("expected confirmed without fault when require_fault_triggered:false explicitly overrides, got %s: %s", vNoFaultFail.Status, vNoFaultFail.Summary)
	}

	// 4. Explicit assertions:[] clears manifest assertions while keeping manifest require_fault_triggered.
	clearAssertions, err := schema.ParseCassette([]byte(`{
		"schema": 1,
		"oracle": { "assertions": [] },
		"steps": [{ "op": "run" }]
	}`))
	if err != nil {
		t.Fatalf("ParseCassette clearAssertions: %v", err)
	}
	effClear := target.EffectiveCassetteForOracle(clearAssertions, manifest)
	if effClear.Oracle.Assertions == nil || len(effClear.Oracle.Assertions) != 0 {
		t.Fatalf("expected explicit empty assertions override, got %#v", effClear.Oracle.Assertions)
	}
	if !effClear.Oracle.RequireFaultTriggered || effClear.Oracle.Invariant != oracle.InvariantTargetContract {
		t.Fatalf("expected manifest invariant and require_fault_triggered preserved, got %+v", effClear.Oracle)
	}
	vClearedPass := oracle.Evaluate(effClear, obsFail, triggered, nil, "", 10)
	if vClearedPass.Status != schema.StatusRefuted {
		t.Fatalf("expected refuted once manifest assertions explicitly cleared, got %s: %s", vClearedPass.Status, vClearedPass.Summary)
	}

	// 5. Explicit invariant + assertions replace manifest fields while preserving require_fault_triggered.
	customCas, err := schema.ParseCassette([]byte(`{
		"schema": 1,
		"oracle": {
			"invariant": "custom_assertions",
			"assertions": [{ "name": "custom_only", "metric": "custom_dups", "op": "eq", "value": 2 }]
		},
		"steps": [{ "op": "run" }]
	}`))
	if err != nil {
		t.Fatalf("ParseCassette customCas: %v", err)
	}
	effCustom := target.EffectiveCassetteForOracle(customCas, manifest)
	if effCustom.Oracle.Invariant != oracle.InvariantCustomAssertions || !effCustom.Oracle.RequireFaultTriggered ||
		len(effCustom.Oracle.Assertions) != 1 || effCustom.Oracle.Assertions[0].Name != "custom_only" {
		t.Fatalf("unexpected custom override merge: %+v", effCustom.Oracle)
	}

	// 6. Nil cassette oracle clones manifest oracle without aliasing Assertions slice.
	noOracle := &schema.Cassette{Schema: 1, Steps: []schema.Step{{Op: "run"}}}
	effNoOracle := target.EffectiveCassetteForOracle(noOracle, manifest)
	effNoOracle.Oracle.Assertions[0].Name = "mutated"
	if manifest.Oracle.Assertions[0].Name != "zero_dups" {
		t.Fatalf("mutating merged assertions aliased manifest oracle: %+v", manifest.Oracle.Assertions)
	}
}

func TestGoTestStructuredJSONRecoveredPanicAndFailureFacts(t *testing.T) {
	ctx := context.Background()
	repo := t.TempDir()
	if err := os.WriteFile(filepath.Join(repo, "go.mod"), []byte("module example.com/gotestjson\n\ngo 1.24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	testSrc := `package gotestjson

import (
	"fmt"
	"os"
	"testing"
	"time"
)

func TestRecoveredPanicFail(t *testing.T) {
	if os.Getenv("DEEPREL_STEP_VALUE") == "verbose" {
		for i := 0; i < 60; i++ {
			t.Logf("setup log line %02d: %s", i, "padding-payload-to-verify-bounded-capture")
		}
	}
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("caught panic:\npanic: %v\nruntime error: slice bounds out of range\ngoroutine 1 [running]:", r)
		}
	}()
	panic("simulated bug")
}

func TestAssertionError(t *testing.T) {
	t.Errorf("expected balance=100, got balance=42")
}

func TestUnrecoveredPanic(t *testing.T) {
	panic("real unrecovered crash")
}

func TestBackgroundGoroutinePanic(t *testing.T) {
	go func() {
		panic("background goroutine crash")
	}()
	time.Sleep(250 * time.Millisecond)
	fmt.Println("unreachable")
}

func TestCleanPass(t *testing.T) {}
`
	if err := os.WriteFile(filepath.Join(repo, "suite_test.go"), []byte(testSrc), 0o644); err != nil {
		t.Fatal(err)
	}

	evalGoTest := func(t *testing.T, m *schema.TargetManifest, testPattern, val string) schema.Verdict {
		t.Helper()
		mPath := filepath.Join(repo, "deeprel-target.json")
		prep, err := target.Prepare(ctx, m, mPath)
		if err != nil {
			t.Fatalf("Prepare go-test: %v", err)
		}
		defer prep.Close()
		cas := &schema.Cassette{
			Schema: 1,
			Oracle: &schema.OracleSpec{Invariant: oracle.InvariantTargetContract, RequireFaultTriggered: false, RequireFaultTriggeredSet: true},
			Steps:  []schema.Step{{Op: "test", Value: val, Args: map[string]string{"run": testPattern}}},
		}
		res := target.Execute(ctx, prep, cas, target.RunOptions{StepTimeout: 15 * time.Second})
		eff := target.EffectiveCassetteForOracle(cas, m)
		return oracle.Evaluate(eff, res.Observation, res.FaultsApplied, res.HarnessErr, res.ErrorDetail, res.Duration.Milliseconds())
	}

	factLines := func(t *testing.T, v schema.Verdict) []string {
		t.Helper()
		raw, ok := v.Observation.Facts["failed_test_output"]
		if !ok {
			return nil
		}
		switch typed := raw.(type) {
		case []string:
			return typed
		case []any:
			out := make([]string, 0, len(typed))
			for _, elem := range typed {
				s, ok := elem.(string)
				if !ok {
					t.Fatalf("expected string element in failed_test_output, got %T (%#v)", elem, elem)
				}
				out = append(out, s)
			}
			return out
		default:
			t.Fatalf("expected []string or []any for failed_test_output, got %T (%#v)", raw, raw)
			return nil
		}
	}

	compiledManifest := &schema.TargetManifest{
		Schema:  1,
		Kind:    "deeprel-target",
		Name:    "gotest-compiled",
		Adapter: schema.TargetAdapterGoTest,
		WorkDir: repo,
		GoTest:  &schema.TargetGoTestSpec{Package: ".", TestPattern: "^TestCleanPass$"},
	}

	t.Run("compiled_test_binary", func(t *testing.T) {
		vRec := evalGoTest(t, compiledManifest, "^TestRecoveredPanicFail$", "")
		if vRec.Status != schema.StatusConfirmed || vRec.ExitCode != schema.ExitConfirmed {
			t.Fatalf("recovered panic via t.Fatalf expected confirmed/1, got %s/%d: %s", vRec.Status, vRec.ExitCode, vRec.Summary)
		}
		joinedRec := strings.Join(factLines(t, vRec), "\n")
		if !strings.Contains(joinedRec, "caught panic:") || !strings.Contains(joinedRec, "--- FAIL: TestRecoveredPanicFail") {
			t.Fatalf("expected caught panic and --- FAIL in failed_test_output, got:\n%s", joinedRec)
		}

		vVerbose := evalGoTest(t, compiledManifest, "^TestRecoveredPanicFail$", "verbose")
		if vVerbose.Status != schema.StatusConfirmed || vVerbose.ExitCode != schema.ExitConfirmed {
			t.Fatalf("verbose recovered panic expected confirmed/1, got %s/%d: %s", vVerbose.Status, vVerbose.ExitCode, vVerbose.Summary)
		}
		verboseLines := factLines(t, vVerbose)
		if len(verboseLines) == 0 || len(verboseLines) > 32 {
			t.Fatalf("expected bounded failed_test_output lines (1..32), got %d", len(verboseLines))
		}
		totalBytes := 0
		for _, l := range verboseLines {
			totalBytes += len(l)
		}
		if totalBytes > 4096 {
			t.Fatalf("expected bounded failed_test_output bytes <= 4096, got %d", totalBytes)
		}
		joinedVerbose := strings.Join(verboseLines, "\n")
		if !strings.Contains(joinedVerbose, "caught panic:") || !strings.Contains(joinedVerbose, "--- FAIL: TestRecoveredPanicFail") {
			t.Fatalf("expected tail assertion and --- FAIL retained under verbose logs, got:\n%s", joinedVerbose)
		}

		vErr := evalGoTest(t, compiledManifest, "^TestAssertionError$", "")
		if vErr.Status != schema.StatusConfirmed || vErr.ExitCode != schema.ExitConfirmed {
			t.Fatalf("t.Errorf expected confirmed/1, got %s/%d: %s", vErr.Status, vErr.ExitCode, vErr.Summary)
		}
		joinedErr := strings.Join(factLines(t, vErr), "\n")
		if !strings.Contains(joinedErr, "expected balance=100, got balance=42") || !strings.Contains(joinedErr, "--- FAIL: TestAssertionError") {
			t.Fatalf("expected assertion detail in failed_test_output, got:\n%s", joinedErr)
		}

		vUnrec := evalGoTest(t, compiledManifest, "^TestUnrecoveredPanic$", "")
		if vUnrec.Status != schema.StatusError || vUnrec.ExitCode != schema.ExitError {
			t.Fatalf("unrecovered pre-fault panic expected error/2, got %s/%d: %s", vUnrec.Status, vUnrec.ExitCode, vUnrec.Summary)
		}

		vBg := evalGoTest(t, compiledManifest, "^TestBackgroundGoroutinePanic$", "")
		if vBg.Status != schema.StatusError || vBg.ExitCode != schema.ExitError {
			t.Fatalf("unrecovered background goroutine panic expected error/2, got %s/%d: %s", vBg.Status, vBg.ExitCode, vBg.Summary)
		}

		vPass := evalGoTest(t, compiledManifest, "^TestCleanPass$", "")
		if vPass.Status != schema.StatusRefuted || vPass.ExitCode != schema.ExitPass {
			t.Fatalf("clean pass expected refuted/0, got %s/%d: %s", vPass.Status, vPass.ExitCode, vPass.Summary)
		}
		if _, exists := vPass.Observation.Facts["failed_test_output"]; exists {
			t.Fatalf("expected no failed_test_output on passing run, got %#v", vPass.Observation.Facts["failed_test_output"])
		}
	})

	t.Run("direct_go_test_json_command", func(t *testing.T) {
		directManifest := &schema.TargetManifest{
			Schema:  1,
			Kind:    "deeprel-target",
			Name:    "gotest-direct",
			Adapter: schema.TargetAdapterGoTest,
			WorkDir: repo,
			Command: []string{"go", "test", "."},
		}

		vRec := evalGoTest(t, directManifest, "^TestRecoveredPanicFail$", "")
		if vRec.Status != schema.StatusConfirmed || vRec.ExitCode != schema.ExitConfirmed {
			t.Fatalf("direct go test -json recovered panic expected confirmed/1, got %s/%d: %s", vRec.Status, vRec.ExitCode, vRec.Summary)
		}
		joinedRec := strings.Join(factLines(t, vRec), "\n")
		if !strings.Contains(joinedRec, "caught panic:") || !strings.Contains(joinedRec, "--- FAIL: TestRecoveredPanicFail") {
			t.Fatalf("direct go test -json expected caught panic + --- FAIL in failed_test_output, got:\n%s", joinedRec)
		}

		vUnrec := evalGoTest(t, directManifest, "^TestUnrecoveredPanic$", "")
		if vUnrec.Status != schema.StatusError || vUnrec.ExitCode != schema.ExitError {
			t.Fatalf("direct go test -json unrecovered panic expected error/2, got %s/%d: %s", vUnrec.Status, vUnrec.ExitCode, vUnrec.Summary)
		}
	})
}

func TestGoManifestCGOOptInAndRaceDetector(t *testing.T) {
	ctx := context.Background()
	repo := t.TempDir()
	if err := os.WriteFile(filepath.Join(repo, "go.mod"), []byte("module example.com/racedemo\n\ngo 1.24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	raceSrc := `package racedemo

import (
	"os"
	"sync"
	"testing"
)

func TestDataRace(t *testing.T) {
	fixed := os.Getenv("DEEPREL_MODE") == "fixed"
	var mu sync.Mutex
	counter := 0
	var wg sync.WaitGroup
	wg.Add(2)
	for i := 0; i < 2; i++ {
		go func() {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				if fixed {
					mu.Lock()
					counter++
					mu.Unlock()
				} else {
					counter++
				}
			}
		}()
	}
	wg.Wait()
	if counter == 0 {
		t.Fatal("unreachable")
	}
}
`
	if err := os.WriteFile(filepath.Join(repo, "race_test.go"), []byte(raceSrc), 0o644); err != nil {
		t.Fatal(err)
	}
	mPath := filepath.Join(repo, "deeprel-target.json")

	// 1. Default cgo=false preserves CGO_ENABLED=0, so `go test -race -c` must fail.
	noCGO := &schema.TargetManifest{
		Schema:  1,
		Kind:    "deeprel-target",
		Name:    "race-no-cgo",
		Adapter: schema.TargetAdapterGoTest,
		WorkDir: repo,
		Build:   &schema.TargetBuildSpec{Cmd: []string{"go", "test", "-race", "-c", "-o", "${BIN}", "."}},
		Command: []string{"${BIN}"},
	}
	if prep, err := target.Prepare(ctx, noCGO, mPath); err == nil {
		prep.Close()
		t.Fatal("expected go test -race -c to fail when cgo is false (CGO_ENABLED=0)")
	} else if !strings.Contains(strings.ToLower(err.Error()), "cgo") {
		t.Fatalf("expected cgo-related build error with cgo=false, got: %v", err)
	}

	// 2. Opt-in cgo=true sets CGO_ENABLED=1 and runs the compiled -race binary cleanly.
	withCGO := &schema.TargetManifest{
		Schema:  1,
		Kind:    "deeprel-target",
		Name:    "race-with-cgo",
		Adapter: schema.TargetAdapterGoTest,
		WorkDir: repo,
		CGO:     true,
		Build:   &schema.TargetBuildSpec{Cmd: []string{"go", "test", "-race", "-c", "-o", "${BIN}", "."}},
		Command: []string{"${BIN}"},
		GoTest:  &schema.TargetGoTestSpec{Package: ".", TestPattern: "^TestDataRace$"},
	}
	prep, err := target.Prepare(ctx, withCGO, mPath)
	if err != nil {
		t.Fatalf("Prepare with cgo:true and -race: %v", err)
	}
	defer prep.Close()

	cas := &schema.Cassette{
		Schema: 1,
		Oracle: &schema.OracleSpec{Invariant: oracle.InvariantTargetContract, RequireFaultTriggered: false, RequireFaultTriggeredSet: true},
		Steps:  []schema.Step{{Op: "test"}},
	}

	buggyRes := target.Execute(ctx, prep, cas, target.RunOptions{Mode: "buggy", StepTimeout: 15 * time.Second})
	buggyV := oracle.Evaluate(target.EffectiveCassetteForOracle(cas, withCGO), buggyRes.Observation, buggyRes.FaultsApplied, buggyRes.HarnessErr, buggyRes.ErrorDetail, buggyRes.Duration.Milliseconds())
	if buggyV.Status != schema.StatusConfirmed || buggyV.ExitCode != schema.ExitConfirmed {
		t.Fatalf("race buggy expected confirmed/1, got %s/%d: %s", buggyV.Status, buggyV.ExitCode, buggyV.Summary)
	}
	var lines []string
	switch raw := buggyV.Observation.Facts["failed_test_output"].(type) {
	case []string:
		lines = raw
	case []any:
		for _, elem := range raw {
			if s, ok := elem.(string); ok {
				lines = append(lines, s)
			}
		}
	}
	if !strings.Contains(strings.ToLower(strings.Join(lines, "\n")), "race detected") {
		t.Fatalf("expected 'race detected' in failed_test_output, got %#v", buggyV.Observation.Facts["failed_test_output"])
	}

	fixedRes := target.Execute(ctx, prep, cas, target.RunOptions{Mode: "fixed", StepTimeout: 15 * time.Second})
	fixedV := oracle.Evaluate(target.EffectiveCassetteForOracle(cas, withCGO), fixedRes.Observation, fixedRes.FaultsApplied, fixedRes.HarnessErr, fixedRes.ErrorDetail, fixedRes.Duration.Milliseconds())
	if fixedV.Status != schema.StatusRefuted || fixedV.ExitCode != schema.ExitPass {
		t.Fatalf("race fixed expected refuted/0, got %s/%d: %s", fixedV.Status, fixedV.ExitCode, fixedV.Summary)
	}
}

func TestInitTargetAutoNamingFromCargoGoModAndFallback(t *testing.T) {
	ctx := context.Background()

	t.Run("cargo_package_name", func(t *testing.T) {
		repo := filepath.Join(t.TempDir(), "checkout-12345")
		if err := os.MkdirAll(filepath.Join(repo, "src"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(repo, "Cargo.toml"), []byte("[package]\nname = \"my_rust_broker\"\nversion = \"0.1.0\"\nedition = \"2021\"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(repo, "src", "main.rs"), []byte("fn main() {}\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		rep, err := target.Init(ctx, target.InitOptions{
			RepoDir: repo,
			Kind:    "auto",
			OutDir:  filepath.Join(t.TempDir(), "out"),
		})
		if err != nil {
			t.Fatalf("Init cargo repo: %v", err)
		}
		m, _, err := target.LoadManifest(rep.ManifestPath)
		if err != nil {
			t.Fatal(err)
		}
		if m.Name != "my_rust_broker" {
			t.Fatalf("expected target name from Cargo.toml package.name 'my_rust_broker', got %q", m.Name)
		}
	})

	t.Run("go_mod_basename_strips_major_version_and_comment", func(t *testing.T) {
		repo := filepath.Join(t.TempDir(), "worktree")
		if err := os.MkdirAll(repo, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(repo, "go.mod"), []byte("module github.com/acme/ledger-api/v2 // primary module\n\ngo 1.24\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(repo, "main.go"), []byte("package main\nfunc main() {}\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		rep, err := target.Init(ctx, target.InitOptions{
			RepoDir: repo,
			Kind:    "auto",
			OutDir:  filepath.Join(t.TempDir(), "out"),
		})
		if err != nil {
			t.Fatalf("Init go repo: %v", err)
		}
		m, _, err := target.LoadManifest(rep.ManifestPath)
		if err != nil {
			t.Fatal(err)
		}
		if m.Name != "ledger-api" {
			t.Fatalf("expected target name 'ledger-api' from go.mod, got %q", m.Name)
		}
	})

	t.Run("fallback_directory_basename_and_explicit_override", func(t *testing.T) {
		repo := filepath.Join(t.TempDir(), "custom-script-dir")
		if err := os.MkdirAll(repo, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(repo, "run.sh"), []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		rep, err := target.Init(ctx, target.InitOptions{
			RepoDir: repo,
			Kind:    "cli",
			Cmd:     []string{"./run.sh"},
			OutDir:  filepath.Join(t.TempDir(), "out-fallback"),
		})
		if err != nil {
			t.Fatalf("Init fallback repo: %v", err)
		}
		m, _, err := target.LoadManifest(rep.ManifestPath)
		if err != nil {
			t.Fatal(err)
		}
		if m.Name != "custom-script-dir" {
			t.Fatalf("expected fallback dir name 'custom-script-dir', got %q", m.Name)
		}

		repOverride, err := target.Init(ctx, target.InitOptions{
			RepoDir: repo,
			Name:    "explicit-override",
			Kind:    "cli",
			Cmd:     []string{"./run.sh"},
			OutDir:  filepath.Join(t.TempDir(), "out-override"),
		})
		if err != nil {
			t.Fatalf("Init explicit override: %v", err)
		}
		mOverride, _, err := target.LoadManifest(repOverride.ManifestPath)
		if err != nil {
			t.Fatal(err)
		}
		if mOverride.Name != "explicit-override" {
			t.Fatalf("expected explicit --name override 'explicit-override', got %q", mOverride.Name)
		}
	})
}

func TestGoTestMultiPackagePanicsSameNameOutputAndStepRunOverride(t *testing.T) {
	ctx := context.Background()

	factLines := func(t *testing.T, v schema.Verdict) []string {
		t.Helper()
		raw, ok := v.Observation.Facts["failed_test_output"]
		if !ok {
			return nil
		}
		switch typed := raw.(type) {
		case []string:
			return typed
		case []any:
			out := make([]string, 0, len(typed))
			for _, elem := range typed {
				if s, ok := elem.(string); ok {
					out = append(out, s)
				}
			}
			return out
		default:
			t.Fatalf("unexpected failed_test_output type %T", raw)
			return nil
		}
	}

	writeFiles := func(t *testing.T, root string, files map[string]string) {
		t.Helper()
		for rel, content := range files {
			full := filepath.Join(root, rel)
			if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}

	t.Run("multi_package_pass_plus_unrecovered_panic_is_error", func(t *testing.T) {
		repo := t.TempDir()
		writeFiles(t, repo, map[string]string{
			"go.mod": "module example.com/multipkgpanic\n\ngo 1.24\n",
			"pkga/a_test.go": `package pkga
import "testing"
func TestOK(t *testing.T) {}
`,
			"pkgb/b_test.go": `package pkgb
import "testing"
func TestCrash(t *testing.T) {
	panic("pkgb unrecovered boom")
}
`,
		})
		m := &schema.TargetManifest{
			Schema:  1,
			Kind:    "deeprel-target",
			Name:    "multipkg-panic",
			Adapter: schema.TargetAdapterGoTest,
			WorkDir: repo,
			Command: []string{"go", "test", "./..."},
		}
		prep, err := target.Prepare(ctx, m, filepath.Join(repo, "deeprel-target.json"))
		if err != nil {
			t.Fatalf("Prepare: %v", err)
		}
		defer prep.Close()

		cas := &schema.Cassette{
			Schema: 1,
			Oracle: &schema.OracleSpec{Invariant: oracle.InvariantTargetContract, RequireFaultTriggered: false, RequireFaultTriggeredSet: true},
			Steps:  []schema.Step{{Op: "test"}},
		}
		res := target.Execute(ctx, prep, cas, target.RunOptions{StepTimeout: 15 * time.Second})
		v := oracle.Evaluate(target.EffectiveCassetteForOracle(cas, m), res.Observation, res.FaultsApplied, res.HarnessErr, res.ErrorDetail, res.Duration.Milliseconds())
		if v.Status != schema.StatusError || v.ExitCode != schema.ExitError {
			t.Fatalf("pkga PASS + pkgb unrecovered panic expected error/2, got %s/%d: %s", v.Status, v.ExitCode, v.Summary)
		}
	})

	t.Run("multi_package_same_test_name_preserves_both_failed_outputs", func(t *testing.T) {
		repo := t.TempDir()
		writeFiles(t, repo, map[string]string{
			"go.mod": "module example.com/multipkgsamename\n\ngo 1.24\n",
			"pkga/a_test.go": `package pkga
import "testing"
func TestSharedName(t *testing.T) {
	t.Fatalf("pkga-unique-marker")
}
`,
			"pkgb/b_test.go": `package pkgb
import "testing"
func TestSharedName(t *testing.T) {
	t.Fatalf("pkgb-unique-marker")
}
`,
			"pkgc/c_test.go": `package pkgc
import "testing"
func TestSharedName(t *testing.T) {}
`,
		})
		m := &schema.TargetManifest{
			Schema:  1,
			Kind:    "deeprel-target",
			Name:    "multipkg-samename",
			Adapter: schema.TargetAdapterGoTest,
			WorkDir: repo,
			Command: []string{"go", "test", "./..."},
		}
		prep, err := target.Prepare(ctx, m, filepath.Join(repo, "deeprel-target.json"))
		if err != nil {
			t.Fatalf("Prepare: %v", err)
		}
		defer prep.Close()

		cas := &schema.Cassette{
			Schema: 1,
			Oracle: &schema.OracleSpec{Invariant: oracle.InvariantTargetContract, RequireFaultTriggered: false, RequireFaultTriggeredSet: true},
			Steps:  []schema.Step{{Op: "test"}},
		}
		res := target.Execute(ctx, prep, cas, target.RunOptions{StepTimeout: 15 * time.Second})
		v := oracle.Evaluate(target.EffectiveCassetteForOracle(cas, m), res.Observation, res.FaultsApplied, res.HarnessErr, res.ErrorDetail, res.Duration.Milliseconds())
		if v.Status != schema.StatusConfirmed || v.ExitCode != schema.ExitConfirmed {
			t.Fatalf("same-named multi-pkg test failure expected confirmed/1, got %s/%d: %s", v.Status, v.ExitCode, v.Summary)
		}
		joined := strings.Join(factLines(t, v), "\n")
		if !strings.Contains(joined, "pkga-unique-marker") || !strings.Contains(joined, "pkgb-unique-marker") {
			t.Fatalf("expected both pkga and pkgb markers in failed_test_output, got:\n%s", joined)
		}
	})

	t.Run("testmain_post_summary_panic_is_error_on_direct_and_compiled", func(t *testing.T) {
		repo := t.TempDir()
		writeFiles(t, repo, map[string]string{
			"go.mod": "module example.com/testmaincrash\n\ngo 1.24\n",
			"main_test.go": `package testmaincrash
import (
	"os"
	"testing"
)
func TestMain(m *testing.M) {
	code := m.Run()
	panic("post-summary TestMain crash")
	os.Exit(code)
}
func TestFailsBeforePanic(t *testing.T) {
	t.Error("ordinary failure before TestMain panic")
}
func TestPassesBeforePanic(t *testing.T) {}
`,
		})

		manifests := []struct {
			label string
			m     *schema.TargetManifest
		}{
			{
				label: "direct_go_test",
				m: &schema.TargetManifest{
					Schema:  1,
					Kind:    "deeprel-target",
					Name:    "testmain-direct",
					Adapter: schema.TargetAdapterGoTest,
					WorkDir: repo,
					Command: []string{"go", "test", "."},
				},
			},
			{
				label: "compiled_test_bin",
				m: &schema.TargetManifest{
					Schema:  1,
					Kind:    "deeprel-target",
					Name:    "testmain-compiled",
					Adapter: schema.TargetAdapterGoTest,
					WorkDir: repo,
					GoTest:  &schema.TargetGoTestSpec{Package: ".", TestPattern: "^TestFailsBeforePanic$"},
				},
			},
		}

		for _, entry := range manifests {
			t.Run(entry.label, func(t *testing.T) {
				prep, err := target.Prepare(ctx, entry.m, filepath.Join(repo, entry.label+".json"))
				if err != nil {
					t.Fatalf("Prepare %s: %v", entry.label, err)
				}
				defer prep.Close()

				for _, pat := range []string{"^TestFailsBeforePanic$", "^TestPassesBeforePanic$"} {
					cas := &schema.Cassette{
						Schema: 1,
						Oracle: &schema.OracleSpec{Invariant: oracle.InvariantTargetContract, RequireFaultTriggered: false, RequireFaultTriggeredSet: true},
						Steps:  []schema.Step{{Op: "test", Key: pat}},
					}
					res := target.Execute(ctx, prep, cas, target.RunOptions{StepTimeout: 15 * time.Second})
					v := oracle.Evaluate(target.EffectiveCassetteForOracle(cas, entry.m), res.Observation, res.FaultsApplied, res.HarnessErr, res.ErrorDetail, res.Duration.Milliseconds())
					if v.Status != schema.StatusError || v.ExitCode != schema.ExitError {
						t.Fatalf("%s (%s): post-summary TestMain panic expected error/2, got %s/%d: %s", entry.label, pat, v.Status, v.ExitCode, v.Summary)
					}
				}
			})
		}
	})

	t.Run("explicit_step_run_overrides_manifest_command_run", func(t *testing.T) {
		repo := t.TempDir()
		writeFiles(t, repo, map[string]string{
			"go.mod": "module example.com/runoverride\n\ngo 1.24\n",
			"override_test.go": `package runoverride
import "testing"
func TestDefault(t *testing.T) {}
func TestSpecific(t *testing.T) {
	t.Fatalf("specific-bug-hit")
}
`,
		})

		for _, cmdSpec := range [][]string{
			{"go", "test", "-run", "^TestDefault$", "."},
			{"go", "test", "-run=^TestDefault$", "."},
			{"go", "test", "-test.run", "^TestDefault$", "."},
			{"go", "test", "--test.run=^TestDefault$", "."},
		} {
			m := &schema.TargetManifest{
				Schema:  1,
				Kind:    "deeprel-target",
				Name:    "run-override-demo",
				Adapter: schema.TargetAdapterGoTest,
				WorkDir: repo,
				Command: cmdSpec,
			}
			prep, err := target.Prepare(ctx, m, filepath.Join(repo, "deeprel-target.json"))
			if err != nil {
				t.Fatalf("Prepare %v: %v", cmdSpec, err)
			}

			// Step key overrides manifest -run -> runs failing TestSpecific -> confirmed (exit 1).
			for _, st := range []schema.Step{
				{Op: "test", Key: "^TestSpecific$"},
				{Op: "test", Args: map[string]string{"run": "^TestSpecific$"}},
			} {
				cas := &schema.Cassette{
					Schema: 1,
					Oracle: &schema.OracleSpec{Invariant: oracle.InvariantTargetContract, RequireFaultTriggered: false, RequireFaultTriggeredSet: true},
					Steps:  []schema.Step{st},
				}
				res := target.Execute(ctx, prep, cas, target.RunOptions{StepTimeout: 15 * time.Second})
				v := oracle.Evaluate(target.EffectiveCassetteForOracle(cas, m), res.Observation, res.FaultsApplied, res.HarnessErr, res.ErrorDetail, res.Duration.Milliseconds())
				if v.Status != schema.StatusConfirmed || v.ExitCode != schema.ExitConfirmed {
					prep.Close()
					t.Fatalf("cmd=%v step=%+v expected confirmed/1, got %s/%d: %s", cmdSpec, st, v.Status, v.ExitCode, v.Summary)
				}
				if !strings.Contains(strings.Join(factLines(t, v), "\n"), "specific-bug-hit") {
					prep.Close()
					t.Fatalf("cmd=%v step=%+v expected specific-bug-hit in failed_test_output, got %#v", cmdSpec, st, v.Observation.Facts["failed_test_output"])
				}
			}

			// Without step override, manifest -run ^TestDefault$ still applies -> refuted (exit 0).
			defaultCas := &schema.Cassette{
				Schema: 1,
				Oracle: &schema.OracleSpec{Invariant: oracle.InvariantTargetContract, RequireFaultTriggered: false, RequireFaultTriggeredSet: true},
				Steps:  []schema.Step{{Op: "test"}},
			}
			resDef := target.Execute(ctx, prep, defaultCas, target.RunOptions{StepTimeout: 15 * time.Second})
			vDef := oracle.Evaluate(target.EffectiveCassetteForOracle(defaultCas, m), resDef.Observation, resDef.FaultsApplied, resDef.HarnessErr, resDef.ErrorDetail, resDef.Duration.Milliseconds())
			prep.Close()
			if vDef.Status != schema.StatusRefuted || vDef.ExitCode != schema.ExitPass {
				t.Fatalf("cmd=%v default step expected refuted/0, got %s/%d: %s", cmdSpec, vDef.Status, vDef.ExitCode, vDef.Summary)
			}
		}
	})

	t.Run("cgo_build_output_warning_preserves_recovered_panic_classification", func(t *testing.T) {
		repo := t.TempDir()
		writeFiles(t, repo, map[string]string{
			"go.mod": "module example.com/cgowarn\n\ngo 1.24\n",
			"warn.go": `package cgowarn

/*
#warning "benign cgo compiler warning for build-output JSON event"
static int cgo_add(int a, int b) { return a + b; }
*/
import "C"

func Add(a, b int) int {
	return int(C.cgo_add(C.int(a), C.int(b)))
}
`,
			"warn_test.go": `package cgowarn

import (
	"log"
	"testing"
)

func TestRecoveredPanicWithStderr(t *testing.T) {
	if Add(1, 2) != 3 {
		t.Fatal("bad math")
	}
	defer func() {
		if r := recover(); r != nil {
			log.Printf("recovered panic: %v", r)
			t.Fatalf("caught:\npanic: %v", r)
		}
	}()
	panic("simulated bug")
}

func TestPassingLogRecoveredPanic(t *testing.T) {
	if Add(2, 3) != 5 {
		t.Fatal("bad math")
	}
	log.Printf("recovered panic: handled cleanly")
}

func TestUnrecoveredPanicWithCGOWarning(t *testing.T) {
	_ = Add(1, 1)
	panic("real unrecovered crash")
}
`,
		})

		m := &schema.TargetManifest{
			Schema:  1,
			Kind:    "deeprel-target",
			Name:    "cgo-build-output-warn",
			Adapter: schema.TargetAdapterGoTest,
			WorkDir: repo,
			CGO:     true,
			Command: []string{"go", "test", "."},
		}
		prep, err := target.Prepare(ctx, m, filepath.Join(repo, "deeprel-target.json"))
		if err != nil {
			t.Fatalf("Prepare cgo warning target: %v", err)
		}
		defer prep.Close()

		evalPat := func(pat string) schema.Verdict {
			cas := &schema.Cassette{
				Schema: 1,
				Oracle: &schema.OracleSpec{Invariant: oracle.InvariantTargetContract, RequireFaultTriggered: false, RequireFaultTriggeredSet: true},
				Steps:  []schema.Step{{Op: "test", Key: pat}},
			}
			res := target.Execute(ctx, prep, cas, target.RunOptions{StepTimeout: 30 * time.Second})
			return oracle.Evaluate(target.EffectiveCassetteForOracle(cas, m), res.Observation, res.FaultsApplied, res.HarnessErr, res.ErrorDetail, res.Duration.Milliseconds())
		}

		vRec := evalPat("^TestRecoveredPanicWithStderr$")
		if vRec.Status != schema.StatusConfirmed || vRec.ExitCode != schema.ExitConfirmed {
			t.Fatalf("cgo build-output + recovered panic expected confirmed/1, got %s/%d: %s", vRec.Status, vRec.ExitCode, vRec.Summary)
		}
		if !strings.Contains(strings.Join(factLines(t, vRec), "\n"), "caught:") {
			t.Fatalf("expected 'caught:' in failed_test_output, got %#v", vRec.Observation.Facts["failed_test_output"])
		}

		vPass := evalPat("^TestPassingLogRecoveredPanic$")
		if vPass.Status != schema.StatusRefuted || vPass.ExitCode != schema.ExitPass {
			t.Fatalf("cgo build-output + passing log recovered panic expected refuted/0, got %s/%d: %s", vPass.Status, vPass.ExitCode, vPass.Summary)
		}

		vUnrec := evalPat("^TestUnrecoveredPanicWithCGOWarning$")
		if vUnrec.Status != schema.StatusError || vUnrec.ExitCode != schema.ExitError {
			t.Fatalf("cgo build-output + unrecovered panic expected error/2, got %s/%d: %s", vUnrec.Status, vUnrec.ExitCode, vUnrec.Summary)
		}
	})
}
