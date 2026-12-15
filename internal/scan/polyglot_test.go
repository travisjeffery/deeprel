package scan_test

import (
	"context"
	"encoding/json"
	"fmt"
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
	return &http.Client{
		Timeout: 10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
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

func TestScanMaxFilesTruncationGeneratedGoAndRustTargetDir(t *testing.T) {
	// 1. Configurable MaxFiles + explicit truncation metadata + strict ScanReport round-trip.
	t.Run("max_files_cap_and_truncation_reporting", func(t *testing.T) {
		dir := t.TempDir()
		for i := 0; i < 15; i++ {
			name := fmt.Sprintf("f_%02d.toml", i)
			if err := os.WriteFile(filepath.Join(dir, name), []byte("fsync = true\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		}

		capped, err := scan.Run(context.Background(), scan.Options{
			TargetDir: dir,
			MaxFiles:  6,
		})
		if err != nil {
			t.Fatalf("capped scan.Run: %v", err)
		}
		if !capped.Stats.Truncated || capped.Stats.FilesTotal != 15 || capped.Stats.FilesSkippedCap != 9 ||
			capped.Stats.FilesScanned != 6 || capped.Stats.MaxFiles != 6 {
			t.Fatalf("unexpected truncation stats: %+v", capped.Stats)
		}
		if len(capped.Warnings) == 0 || !strings.Contains(capped.Warnings[0], "truncated") {
			t.Fatalf("expected truncation warning in ScanReport, got %+v", capped.Warnings)
		}
		rawJSON, err := json.Marshal(capped)
		if err != nil {
			t.Fatalf("marshal capped scan report: %v", err)
		}
		parsed, err := schema.ParseScanReport(rawJSON)
		if err != nil {
			t.Fatalf("ParseScanReport rejected truncated report: %v", err)
		}
		if !parsed.Stats.Truncated || parsed.Stats.FilesTotal != 15 || parsed.Stats.FilesSkippedCap != 9 || len(parsed.Warnings) != 1 {
			t.Fatalf("round-tripped truncation metadata mismatch: stats=%+v warnings=%+v", parsed.Stats, parsed.Warnings)
		}

		// Raising MaxFiles scans all files cleanly with zero warnings.
		full, err := scan.Run(context.Background(), scan.Options{
			TargetDir: dir,
			MaxFiles:  50,
		})
		if err != nil {
			t.Fatalf("full scan.Run: %v", err)
		}
		if full.Stats.Truncated || full.Stats.FilesSkippedCap != 0 || full.Stats.FilesScanned != 15 || len(full.Warnings) != 0 {
			t.Fatalf("expected untruncated scan, got stats=%+v warnings=%+v", full.Stats, full.Warnings)
		}

		// Invalid MaxFiles fails closed.
		if _, err := scan.Run(context.Background(), scan.Options{TargetDir: dir, MaxFiles: -1}); err == nil {
			t.Fatal("expected negative MaxFiles to fail closed")
		}
		if _, err := scan.Run(context.Background(), scan.Options{TargetDir: dir, MaxFiles: scan.MaxScanFilesLimit + 1}); err == nil {
			t.Fatal("expected excessive MaxFiles to fail closed")
		}
	})

	// 2. Default cap is raised well above 512 (scans 530 files without truncation).
	t.Run("default_cap_exceeds_512_without_truncation", func(t *testing.T) {
		dir := t.TempDir()
		for i := 0; i < 530; i++ {
			sub := filepath.Join(dir, fmt.Sprintf("pkg%02d", i/50))
			if err := os.MkdirAll(sub, 0o755); err != nil {
				t.Fatal(err)
			}
			fn := filepath.Join(sub, fmt.Sprintf("cfg_%03d.toml", i))
			if err := os.WriteFile(fn, []byte("fsync = true\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		rep, err := scan.Run(context.Background(), scan.Options{TargetDir: dir})
		if err != nil {
			t.Fatalf("scan 530 files: %v", err)
		}
		if rep.Stats.Truncated || rep.Stats.FilesScanned != 530 || rep.Stats.FilesTotal != 530 {
			t.Fatalf("expected all 530 files scanned without truncation, got %+v", rep.Stats)
		}
	})

	// 3. Generated Go files skipped by default (opt-in via IncludeGenerated), while Go internal/target/ is NOT skipped.
	t.Run("skip_generated_go_and_preserve_go_target_pkg", func(t *testing.T) {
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
		mustWrite("api/client_gen.go", `package api
import "os"
func WriteGen() { _ = os.WriteFile("state.json", nil, 0o644) }
`)
		mustWrite("api/zz_generated.go", `// Code generated by codegen tool. DO NOT EDIT.

package api
import "os"
func WriteGeneratedHeader() { _ = os.WriteFile("state.json", nil, 0o644) }
`)
		// Hand-written Go file inside internal/target/ that mentions the generated marker string below package!
		mustWrite("internal/target/runner.go", `package target
import "bufio"
import "strings"
const marker = "// Code generated by foo. DO NOT EDIT."
func ReadLines(s string) []string {
	sc := bufio.NewScanner(strings.NewReader(s + marker))
	var out []string
	for sc.Scan() {
		out = append(out, sc.Text())
	}
	return out
}
`)

		rep, err := scan.Run(context.Background(), scan.Options{TargetDir: dir})
		if err != nil {
			t.Fatalf("scan default: %v", err)
		}
		if rep.Stats.GoFilesParsed != 1 || rep.Stats.FilesSkippedGen != 2 {
			t.Fatalf("expected 1 hand-written Go file parsed and 2 generated skipped, got %+v", rep.Stats)
		}
		for _, c := range rep.Candidates {
			for _, loc := range c.Locations {
				if strings.HasPrefix(loc.File, "api/") {
					t.Fatalf("generated Go file leaked into default scan findings: %+v", loc)
				}
			}
		}
		if len(rep.Candidates) == 0 {
			t.Fatalf("expected finding from internal/target/runner.go (Go target package must not be skipped)")
		}

		// Opt-in IncludeGenerated scans all 3 Go files.
		repInc, err := scan.Run(context.Background(), scan.Options{TargetDir: dir, IncludeGenerated: true})
		if err != nil {
			t.Fatalf("scan IncludeGenerated: %v", err)
		}
		if repInc.Stats.GoFilesParsed != 3 || repInc.Stats.FilesSkippedGen != 0 {
			t.Fatalf("expected 3 Go files parsed with IncludeGenerated=true, got %+v", repInc.Stats)
		}
	})
}

func TestRustStage1ScanningStaticDetectorsProviderSummariesAndNegativeControls(t *testing.T) {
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

	mustWrite("Cargo.toml", `[workspace]
members = ["crates/storage"]
`)
	mustWrite("crates/storage/Cargo.toml", `[package]
name = "storage"
version = "0.1.0"
edition = "2021"
`)
	// Cargo target/ build artifacts MUST be skipped.
	mustWrite("target/.rustc_info.json", `{"rustc":"1.0"}`)
	mustWrite("target/debug/build.toml", `fsync = off`)
	// Rust integration tests under tests/ MUST be skipped by default.
	mustWrite("crates/storage/tests/integration.rs", `use std::fs;
#[test]
fn integration_helper() {
    fs::write("state.json", b"x").unwrap();
}
`)
	// Buggy Rust storage module with multiple distinct durability/recovery hazards + inline #[cfg(test)] block.
	mustWrite("crates/storage/src/wal.rs", `use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;

pub struct Segment;

impl Segment {
    pub fn write_meta_unsynced(path: &Path, data: &[u8]) -> std::io::Result<()> {
        fs::write(path, data)
    }

    pub fn append_log_unsynced(path: &Path, data: &[u8]) -> std::io::Result<()> {
        let mut f = OpenOptions::new().create(true).append(true).open(path)?;
        f.write_all(data)
    }

    pub fn rotate_without_dir_sync(tmp: &Path, dst: &Path) -> std::io::Result<()> {
        fs::rename(tmp, dst)
    }

    pub fn truncate_without_sync(file: &File, size: u64) -> std::io::Result<()> {
        file.set_len(size)
    }

    pub fn recover_header(path: &Path) -> u64 {
        let mut f = File::open(path).unwrap();
        let mut buf = [0u8; 8];
        f.read_exact(&mut buf).expect("header bytes");
        u64::from_be_bytes(buf)
    }

    // Fixed-size array types [u8; N] in parameter and return signatures MUST NOT
    // fool scanRustLineMeta into treating the function as a bodyless trait decl!
    pub fn write_fixed_header(path: &Path, hdr: [u8; 8]) -> std::io::Result<()> {
        fs::write(path, hdr)
    }

    pub fn read_fixed_header(
        path: &Path,
        seed: [u8; 4],
    ) -> [u8; 8] {
        let _ = seed;
        let mut f = File::open(path).unwrap();
        let mut buf = [0u8; 8];
        f.read_exact(&mut buf).expect("fixed header");
        buf
    }
}

pub trait HeaderCodec {
    fn encode_header(&self, hdr: [u8; 8]) -> [u8; 8];
}

#[cfg(not(test))]
pub fn prod_cfg_write_meta(path: &Path, data: &[u8]) -> std::io::Result<()> {
    fs::write(path, data)
}

#[cfg(test)]
mod tests {
    use super::*;
    const FIXTURE: &str = r#"{
        "nested": { "ok": true }
    }"#;

    // Non-#[test] helper inside #[cfg(test)] mod tests MUST be masked!
    fn test_only_helper_without_test_attr() {
        fs::write("helper_state.json", b"x").unwrap();
        let f = File::create("helper_wal.log").unwrap();
        f.set_len(8).unwrap();
    }

    #[test]
    fn test_only_unwrap_and_write_ignored() {
        let _ = FIXTURE;
        test_only_helper_without_test_attr();
        fs::write("test_state.json", b"ok").unwrap();
        let f = File::create("test_wal.log").unwrap();
        f.set_len(4).unwrap();
    }

    #[test]
    fn test_only_fixed_array_sig(_buf: [u8; 8]) {
        fs::write("array_test_state.json", b"ok").unwrap();
    }
}

#[cfg(all(test, feature = "extra"))]
mod extra_tests {
    use super::*;
    fn test_only_cfg_all_helper() {
        fs::write("extra_state.json", b"x").unwrap();
    }
}

#[cfg(test)] mod inline_test_mod { use std::fs; fn test_only_inline_helper() { fs::write("inline_state.json", b"x").unwrap(); } }
`)

	// Clean Rust negative control MUST produce zero false positives.
	mustWrite("crates/storage/src/clean.rs", `use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::Path;

fn sync_dir(path: &Path) -> io::Result<()> {
    let dir = File::open(path)?;
    dir.sync_all()
}

pub fn save_atomic_clean(dir: &Path, name: &str, data: &[u8]) -> io::Result<()> {
    let tmp_path = dir.join(format!("{name}.tmp"));
    let dst_path = dir.join(name);
    let mut f = File::create(&tmp_path)?;
    f.write_all(data)?;
    f.sync_all()?;
    drop(f);
    fs::rename(&tmp_path, &dst_path)?;
    sync_dir(dir)
}

pub fn truncate_clean(file: &File, len: u64) -> io::Result<()> {
    file.set_len(len)?;
    file.sync_data()
}

pub fn recover_clean(path: &Path) -> io::Result<u64> {
    let mut f = File::open(path)?;
    let mut buf = [0u8; 8];
    f.read_exact(&mut buf)?;
    Ok(u64::from_be_bytes(buf))
}
`)

	capProv := &captureScanner{}
	rep, err := scan.Run(context.Background(), scan.Options{
		TargetDir: dir,
		Provider:  capProv,
	})
	if err != nil {
		t.Fatalf("scan.Run rust workspace: %v", err)
	}

	if rep.Stats.RustFilesScanned != 2 {
		t.Fatalf("expected 2 Rust source files scanned (excluding target/ and tests/), got %+v", rep.Stats)
	}
	// Verify CLI/LLM provider receives both .rs files with language "rust" and ZERO target/ files.
	rustSummaries := 0
	for _, f := range capProv.req.Files {
		if strings.HasPrefix(f.Path, "target/") {
			t.Fatalf("Cargo target/ artifact leaked into provider FileSummary: %+v", f)
		}
		if strings.HasSuffix(f.Path, ".rs") {
			if f.Language != "rust" {
				t.Fatalf("expected Language=\"rust\" for %s, got %q", f.Path, f.Language)
			}
			rustSummaries++
		}
	}
	if rustSummaries != 2 {
		t.Fatalf("expected 2 .rs FileSummaries sent to LLM/CLI provider, got %d", rustSummaries)
	}

	// Verify all 5 Rust static durability/recovery detectors fired on wal.rs, and 0 on clean.rs or #[cfg(test)].
	foundSymbols := make(map[string]bool)
	for _, c := range rep.Candidates {
		for _, loc := range c.Locations {
			if strings.HasSuffix(loc.File, "clean.rs") {
				t.Errorf("unexpected false positive on clean Rust file: %+v", c)
			}
			if strings.Contains(loc.Symbol, "test_only") || strings.Contains(loc.File, "tests/") || strings.HasPrefix(loc.File, "target/") {
				t.Errorf("unexpected finding from test or target/ code: %+v", loc)
			}
			foundSymbols[loc.Symbol] = true
		}
	}
	for _, wantSym := range []string{
		"Segment::write_meta_unsynced",
		"Segment::append_log_unsynced",
		"Segment::rotate_without_dir_sync",
		"Segment::truncate_without_sync",
		"Segment::recover_header",
		"Segment::write_fixed_header",
		"Segment::read_fixed_header",
		"prod_cfg_write_meta",
	} {
		if !foundSymbols[wantSym] {
			t.Errorf("expected Rust static finding for %s; got symbols=%v", wantSym, foundSymbols)
		}
	}
	if foundSymbols["encode_header"] {
		t.Errorf("bodyless trait method encode_header should not emit a finding: %v", foundSymbols)
	}
}
