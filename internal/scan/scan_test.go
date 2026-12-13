package scan_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/travisjeffery/deeprel/internal/scan"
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

func TestStaticAndMockScannerDetectFixtureHazardsAndDedupe(t *testing.T) {
	root := repoRoot(t)
	fixturesDir := filepath.Join(root, "fixtures")

	report1, err := scan.Run(context.Background(), scan.Options{
		TargetDir: fixturesDir,
		Provider:  &scan.MockScanner{},
	})
	if err != nil {
		t.Fatalf("scan.Run: %v", err)
	}
	if report1.Schema != 1 || report1.Kind != "reliability-scan" {
		t.Fatalf("unexpected scan report header: %+v", report1)
	}
	if report1.Stats.GoFilesParsed < 3 {
		t.Fatalf("expected >= 3 Go files parsed, got %d", report1.Stats.GoFilesParsed)
	}

	foundClasses := make(map[schema.FailureClass]bool)
	mergedStaticAndMock := false
	for _, c := range report1.Candidates {
		foundClasses[c.Class] = true
		if len(c.Sources) >= 2 {
			mergedStaticAndMock = true
		}
	}

	wantClasses := []schema.FailureClass{
		schema.ClassCrashAfterSideEffect,
		schema.ClassNonIdempotentRetry,
		schema.ClassPartialWriteIOTimeout,
		schema.ClassStaleRestoreReopen,
		schema.ClassLeaseFenceRegression,
	}
	for _, wc := range wantClasses {
		if !foundClasses[wc] {
			t.Errorf("expected static+mock scan to detect class %q; got %v", wc, foundClasses)
		}
	}
	if !mergedStaticAndMock {
		t.Errorf("expected clustering/deduping to merge overlapping static and mock findings")
	}

	// Verify deterministic byte-identical output across repeated runs.
	report2, err := scan.Run(context.Background(), scan.Options{
		TargetDir: fixturesDir,
		Provider:  &scan.MockScanner{},
	})
	if err != nil {
		t.Fatalf("second scan.Run: %v", err)
	}
	b1, _ := json.Marshal(report1)
	b2, _ := json.Marshal(report2)
	if string(b1) != string(b2) {
		t.Fatalf("scan output is not deterministic across runs")
	}
}

func TestStaticScannerDetectsStateMachineRace(t *testing.T) {
	dir := t.TempDir()
	src := `package sample

func updateAsync(state *int) {
	go func() {
		*state = *state + 1
	}()
}
`
	if err := os.WriteFile(filepath.Join(dir, "race.go"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	rep, err := scan.Run(context.Background(), scan.Options{TargetDir: dir})
	if err != nil {
		t.Fatalf("scan.Run: %v", err)
	}
	found := false
	for _, c := range rep.Candidates {
		if c.Class == schema.ClassStateMachineRace {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected state-machine-race candidate, got %+v", rep.Candidates)
	}
}

func TestOpenAIScannerOfflineHTTPTest(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/chat/completions" {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		if r.Header.Get("Authorization") != "Bearer test-token" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		resp := map[string]any{
			"choices": []map[string]any{
				{
					"message": map[string]any{
						"content": `{"candidates":[{"class":"crash-after-side-effect","title":"Outbox race","summary":"Crash after send","severity":"high","confidence":0.91,"locations":[{"file":"main.go","line":42,"symbol":"deliverBuggy"}]}]}`,
					},
				},
			},
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer srv.Close()

	provider := &scan.OpenAIScanner{
		BaseURL: srv.URL,
		APIKey:  "test-token",
		Model:   "test-model",
		Client:  srv.Client(),
	}
	rep, err := scan.Run(context.Background(), scan.Options{
		TargetDir: filepath.Join(repoRoot(t), "fixtures", "outbox-crash"),
		Provider:  provider,
	})
	if err != nil {
		t.Fatalf("scan with OpenAIScanner: %v", err)
	}
	foundOpenAI := false
	for _, c := range rep.Candidates {
		for _, s := range c.Sources {
			if s == "llm:openai" {
				foundOpenAI = true
			}
		}
	}
	if !foundOpenAI {
		t.Fatalf("expected llm:openai source in clustered candidates: %+v", rep.Candidates)
	}
}

func TestCLIScannerOffline(t *testing.T) {
	scriptDir := t.TempDir()
	scriptPath := filepath.Join(scriptDir, "mock-scanner.sh")
	script := `#!/bin/sh
cat >/dev/null
printf '{"candidates":[{"class":"non-idempotent-retry","title":"CLI finding","summary":"Retry doubles credit","severity":"high","confidence":0.85,"locations":[{"file":"main.go","line":10,"symbol":"applyBuggy"}]}]}'
`
	if err := os.WriteFile(scriptPath, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	rep, err := scan.Run(context.Background(), scan.Options{
		TargetDir: filepath.Join(repoRoot(t), "fixtures", "retry-store"),
		Provider:  &scan.CLIScanner{Command: []string{scriptPath}},
	})
	if err != nil {
		t.Fatalf("scan with CLIScanner: %v", err)
	}
	foundCLI := false
	for _, c := range rep.Candidates {
		for _, s := range c.Sources {
			if s == "llm:cli" {
				foundCLI = true
			}
		}
	}
	if !foundCLI {
		t.Fatalf("expected llm:cli source in clustered candidates: %+v", rep.Candidates)
	}
}
