package scan_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/travisjeffery/deeprel/internal/scan"
	"github.com/travisjeffery/deeprel/internal/schema"
)

func TestPolyglotScanExtensionsSkippingAndIncludeFilter(t *testing.T) {
	dir := t.TempDir()
	mustWrite := func(rel, body string) {
		t.Helper()
		full := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	// Supported polyglot files with concrete hazards across all 6 failure classes.
	mustWrite("daemon/server.go", `package daemon

import (
	"bufio"
	"net"
	"os"
	"strings"
)

func listenUnix(sock string) (net.Listener, error) {
	_ = os.Remove(sock)
	return net.Listen("unix", sock)
}

func readLines(raw string) []string {
	sc := bufio.NewScanner(strings.NewReader(raw))
	var out []string
	for sc.Scan() {
		out = append(out, sc.Text())
	}
	return out
}
`)
	mustWrite("web/client.js", `export function reconnectStream(state) {
  state.lastSeq = 0;
  const es = new EventSource('/events');
  es.onerror = () => setTimeout(() => reconnectStream(state), 1000);
}

export async function submitOrder(payload) {
  localStorage.removeItem('pending_order');
  await fetch('/orders', { method: 'POST', body: JSON.stringify(payload) });
}
`)
	mustWrite("web/poller.ts", `export function startPolling(url: string) {
  setInterval(async () => {
    await fetch(url);
  }, 5000);
}
`)
	mustWrite("web/helper.mjs", `export function loadCache() {
  return JSON.parse(localStorage.getItem('cache'));
}
`)
	mustWrite("systemd/worker.service", `[Unit]
Description=Background worker

[Service]
Type=simple
ExecStart=/usr/local/bin/worker
Restart=on-failure
KillMode=process
`)
	mustWrite("systemd/backup.service", `[Unit]
Description=Nightly backup

[Service]
Type=oneshot
ExecStart=/usr/local/bin/backup
`)
	mustWrite("systemd/backup.timer", `[Unit]
Description=Nightly backup timer

[Timer]
OnCalendar=daily
`)
	mustWrite("config/storage.toml", `fsync = off
request_timeout = 0
max_retries = -1
fencing = false
`)
	mustWrite("config/app.yaml", `auto_restore: true
max_concurrency: 0
`)

	// Skipped test files and build/vendor dirs MUST NOT be scanned.
	mustWrite("daemon/server_test.go", `package daemon
import "os"
func TestIgnore() { _ = os.WriteFile("state.json", nil, 0o644) }
`)
	mustWrite("web/client_test.js", `function bad() { localStorage.removeItem('x'); fetch('/x', { method: 'POST' }); }`)
	mustWrite("web/client_test.mjs", `JSON.parse(localStorage.getItem('x'));`)
	mustWrite("web/poller.test.ts", `setInterval(async () => { await fetch('/x'); }, 100);`)
	mustWrite("web/poller.spec.ts", `setInterval(async () => { await fetch('/x'); }, 100);`)
	mustWrite("vendor/dep/dep.go", `package dep
import "os"
func Bad() { _ = os.WriteFile("state.json", nil, 0o644) }
`)
	mustWrite("node_modules/pkg/index.js", `JSON.parse(localStorage.getItem('x'));`)
	mustWrite("dist/bundle.js", `JSON.parse(localStorage.getItem('x'));`)
	mustWrite("build/out.toml", `fsync = off`)

	rep, err := scan.Run(context.Background(), scan.Options{TargetDir: dir})
	if err != nil {
		t.Fatalf("scan.Run: %v", err)
	}

	if rep.Stats.FilesScanned != 9 {
		t.Fatalf("expected 9 polyglot files scanned (excluding tests & build/vendor dirs), got %+v", rep.Stats)
	}
	if rep.Stats.GoFilesParsed != 1 || rep.Stats.JSFilesScanned != 2 || rep.Stats.TSFilesScanned != 1 ||
		rep.Stats.SystemdFilesScanned != 3 || rep.Stats.ConfigFilesScanned != 2 {
		t.Fatalf("unexpected polyglot ScanStats breakdown: %+v", rep.Stats)
	}

	classes := make(map[schema.FailureClass]bool)
	for _, c := range rep.Candidates {
		classes[c.Class] = true
		for _, loc := range c.Locations {
			if strings.Contains(loc.File, "vendor/") || strings.Contains(loc.File, "node_modules/") ||
				strings.Contains(loc.File, "dist/") || strings.Contains(loc.File, "build/") ||
				strings.Contains(loc.File, "_test.") || strings.Contains(loc.File, ".test.") || strings.Contains(loc.File, ".spec.") {
				t.Fatalf("unexpected finding from skipped path: %+v", loc)
			}
		}
	}
	for _, want := range schema.AllFailureClasses {
		if !classes[want] {
			t.Errorf("expected polyglot scan to detect class %q; got %v", want, classes)
		}
	}

	// Verify strict ScanReport round-trip with polyglot stats & includes.
	filtered, err := scan.Run(context.Background(), scan.Options{
		TargetDir: dir,
		Includes:  []string{"systemd/,web/*.ts", "config/storage.toml"},
	})
	if err != nil {
		t.Fatalf("filtered scan.Run: %v", err)
	}
	if filtered.Stats.FilesScanned != 5 {
		t.Fatalf("expected 5 included files (3 systemd + 1 ts + 1 toml), got %+v", filtered.Stats)
	}
	rawJSON, err := json.Marshal(filtered)
	if err != nil {
		t.Fatalf("marshal filtered report: %v", err)
	}
	parsed, err := schema.ParseScanReport(rawJSON)
	if err != nil {
		t.Fatalf("ParseScanReport rejected polyglot report: %v", err)
	}
	if len(parsed.Includes) != 3 || parsed.Stats.SystemdFilesScanned != 3 || parsed.Stats.TSFilesScanned != 1 || parsed.Stats.ConfigFilesScanned != 1 {
		t.Fatalf("unexpected round-tripped report: %+v", parsed)
	}

	// Verify fail-closed --include validation.
	for _, bad := range [][]string{
		{"../outside"},
		{"/etc/passwd"},
		{"[unclosed"},
		{""},
	} {
		if _, err := scan.Run(context.Background(), scan.Options{TargetDir: dir, Includes: bad}); err == nil {
			t.Fatalf("expected invalid include %v to fail closed", bad)
		}
	}
}

func TestPolyglotNegativeControlsCleanCode(t *testing.T) {
	dir := t.TempDir()
	mustWrite := func(rel, body string) {
		t.Helper()
		full := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	mustWrite("clean.go", `package clean

import (
	"bufio"
	"net/http"
	"os"
	"strings"
	"time"
)

func readAllClean(raw string) ([]string, error) {
	sc := bufio.NewScanner(strings.NewReader(raw))
	var out []string
	for sc.Scan() {
		out = append(out, sc.Text())
	}
	return out, sc.Err()
}

func newClient() *http.Client {
	return &http.Client{Timeout: 10 * time.Second}
}

func saveAtomic(path string, data []byte) error {
	tmp, err := os.CreateTemp(".", ".tmp-*")
	if err != nil {
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
`)
	mustWrite("clean.service", `[Unit]
Description=Hardened daemon
StartLimitIntervalSec=300
StartLimitBurst=5

[Service]
Type=simple
ExecStart=/usr/local/bin/daemon
Restart=on-failure
RestartSec=3s
KillMode=mixed
TimeoutStopSec=30s
`)
	mustWrite("clean.toml", `fsync = true
request_timeout = "10s"
max_retries = 3
retry_backoff = "500ms"
fencing = true
`)
	mustWrite("clean.js", `export async function fetchWithTimeout(url) {
  const ctrl = new AbortController();
  return fetch(url, { signal: ctrl.signal });
}

export function loadSafe() {
  try {
    return JSON.parse(localStorage.getItem('cfg') || '{}');
  } catch {
    return {};
  }
}
`)

	rep, err := scan.Run(context.Background(), scan.Options{TargetDir: dir})
	if err != nil {
		t.Fatalf("scan.Run clean repo: %v", err)
	}
	if rep.Stats.FilesScanned != 4 {
		t.Fatalf("expected 4 clean files scanned, got %+v", rep.Stats)
	}
	if len(rep.Candidates) != 0 {
		t.Fatalf("expected 0 false positives on clean polyglot code, got %+v", rep.Candidates)
	}
}

type captureScanner struct {
	req scan.Request
}

func (c *captureScanner) Name() string { return "capture" }
func (c *captureScanner) Scan(_ context.Context, req scan.Request) ([]schema.Candidate, error) {
	c.req = req
	return nil, nil
}

func TestFileSummaryFairShareBudgetAndUTF8Truncation(t *testing.T) {
	dir := t.TempDir()
	// Small systemd file + two large UTF-8 files (with multi-byte runes).
	small := "[Unit]\nDescription=small\n[Service]\nType=oneshot\nExecStart=/bin/true\nTimeoutStartSec=10s\n"
	bigLine := "const msg = 'héllo-🚀-reliability-line';\n"
	big1 := strings.Repeat(bigLine, 120)
	big2 := strings.Repeat(bigLine, 120)

	if err := os.WriteFile(filepath.Join(dir, "a_small.service"), []byte(small), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "b_large.js"), []byte(big1), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "c_large.ts"), []byte(big2), 0o644); err != nil {
		t.Fatal(err)
	}

	capProv := &captureScanner{}
	_, err := scan.Run(context.Background(), scan.Options{
		TargetDir:            dir,
		Provider:             capProv,
		MaxSummaryFileBytes:  1024,
		MaxSummaryTotalBytes: 1200,
	})
	if err != nil {
		t.Fatalf("scan.Run: %v", err)
	}
	if len(capProv.req.Files) != 3 {
		t.Fatalf("expected 3 FileSummaries, got %d", len(capProv.req.Files))
	}
	totalContent := 0
	for _, f := range capProv.req.Files {
		if !utf8.ValidString(f.Content) {
			t.Fatalf("FileSummary %s has invalid UTF-8 after truncation", f.Path)
		}
		totalContent += len(f.Content)
	}
	if totalContent > 1200 {
		t.Fatalf("total FileSummary bytes %d exceeded budget 1200", totalContent)
	}
	if capProv.req.Files[0].Truncated || capProv.req.Files[0].Content != small {
		t.Fatalf("small file should never be starved or truncated: %+v", capProv.req.Files[0])
	}
	if !capProv.req.Files[1].Truncated || !capProv.req.Files[2].Truncated {
		t.Fatalf("expected both large files to be deterministically truncated")
	}
}

func TestStaticAnalyzerReviewRegressions(t *testing.T) {
	dir := t.TempDir()
	mustWrite := func(rel, body string) {
		t.Helper()
		full := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	// 1. Go *http.Request mutating handler, negative-PID syscall.Kill(-pid), and unlock-relock precision.
	mustWrite("pkg/handlers.go", `package pkg

import (
	"net/http"
	"os"
	"strconv"
	"sync"
	"syscall"
)

type svc struct {
	muA, muB sync.Mutex
	alive    bool
	state    string
}

func (s *svc) handleCreate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		return
	}
	_ = os.WriteFile("items.json", []byte("x"), 0o644)
	w.WriteHeader(http.StatusOK)
}

func killStoredGroup(metaPath string) error {
	raw, err := os.ReadFile(metaPath)
	if err != nil {
		return err
	}
	pid, _ := strconv.Atoi(string(raw))
	return syscall.Kill(-pid, syscall.SIGTERM)
}

func (s *svc) cleanNestedLocks() {
	s.muA.Lock()
	defer s.muA.Unlock()
	s.muB.Lock()
	s.state = "ok"
	s.muB.Unlock()
}

func (s *svc) cleanSwitchCases(kind string) {
	switch kind {
	case "a":
		s.muA.Lock()
		s.muA.Unlock()
	case "b":
		s.muA.Lock()
		s.state = "b"
		s.muA.Unlock()
	}
}

func (s *svc) cleanGuardedRelock() {
	s.muA.Lock()
	s.muA.Unlock()
	s.muA.Lock()
	if !s.alive {
		s.muA.Unlock()
		return
	}
	s.state = "guarded"
	s.muA.Unlock()
}

func (s *svc) buggyUnguardedRelock() {
	s.muA.Lock()
	s.muA.Unlock()
	s.muA.Lock()
	s.state = "clobbered"
	s.muA.Unlock()
}
`)

	// 2. Systemd TimeoutSec= shorthand on both oneshot and simple services MUST NOT false-positive.
	mustWrite("systemd/oneshot_ok.service", `[Unit]
Description=Hardened oneshot

[Service]
Type=oneshot
ExecStart=/usr/local/bin/job
TimeoutSec=30s
`)
	mustWrite("systemd/daemon_ok.service", `[Unit]
Description=Hardened daemon
StartLimitIntervalSec=300
StartLimitBurst=5

[Service]
Type=simple
ExecStart=/usr/local/bin/daemon
Restart=on-failure
RestartSec=3s
TimeoutSec=30s
`)

	// 3. JS prefetch() MUST NOT match fetch() without signal.
	mustWrite("web/prefetch.js", `export function warm(url) {
  return prefetch(url);
}
`)

	rep, err := scan.Run(context.Background(), scan.Options{
		TargetDir: dir,
		Includes:  []string{"pkg/./handlers.go", "systemd//", "web/prefetch.js"},
	})
	if err != nil {
		t.Fatalf("scan.Run: %v", err)
	}
	if rep.Stats.FilesScanned != 4 {
		t.Fatalf("expected 4 files matched via cleaned includes, got %+v", rep.Stats)
	}

	var foundHTTPHandler, foundNegPIDKill, foundBuggyRelock bool
	for _, c := range rep.Candidates {
		for _, loc := range c.Locations {
			switch {
			case c.Class == schema.ClassNonIdempotentRetry && loc.Symbol == "svc.handleCreate":
				foundHTTPHandler = true
			case c.Class == schema.ClassLeaseFenceRegression && loc.Symbol == "killStoredGroup":
				foundNegPIDKill = true
			case c.Class == schema.ClassStateMachineRace && loc.Symbol == "svc.buggyUnguardedRelock":
				foundBuggyRelock = true
			case loc.Symbol == "svc.cleanNestedLocks" || loc.Symbol == "svc.cleanSwitchCases" || loc.Symbol == "svc.cleanGuardedRelock":
				t.Errorf("unexpected false positive on clean lock pattern %s: %+v", loc.Symbol, c)
			case strings.HasPrefix(loc.File, "systemd/"):
				t.Errorf("unexpected false positive on TimeoutSec= systemd unit %s: %+v", loc.File, c)
			case loc.File == "web/prefetch.js":
				t.Errorf("unexpected false positive on prefetch() in %s: %+v", loc.File, c)
			}
		}
	}
	if !foundHTTPHandler {
		t.Errorf("expected non-idempotent-retry finding on *http.Request handler svc.handleCreate")
	}
	if !foundNegPIDKill {
		t.Errorf("expected lease-fence-regression finding on syscall.Kill(-pid, ...) in killStoredGroup")
	}
	if !foundBuggyRelock {
		t.Errorf("expected state-machine-race finding on svc.buggyUnguardedRelock")
	}
}
