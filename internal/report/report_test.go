package report

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/travisjeffery/deeprel/internal/schema"
)

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) {
	return 0, errors.New("simulated ENOSPC")
}

func TestAggregateExitCodes(t *testing.T) {
	repErr := Aggregate(nil, []schema.Verdict{
		{Status: schema.StatusRefuted, ExitCode: 0},
		{Status: schema.StatusError, ExitCode: 2},
	}, nil)
	if repErr.ExitCode != schema.ExitError {
		t.Fatalf("expected exit 2 on error verdict, got %d", repErr.ExitCode)
	}

	repConf := Aggregate(nil, []schema.Verdict{
		{Status: schema.StatusConfirmed, ExitCode: 1},
	}, nil)
	if repConf.ExitCode != schema.ExitConfirmed {
		t.Fatalf("expected exit 1 on confirmed verdict, got %d", repConf.ExitCode)
	}

	repInc := Aggregate(nil, []schema.Verdict{
		{Status: schema.StatusInconclusive, ExitCode: 3},
	}, nil)
	if repInc.ExitCode != schema.ExitInconclusive {
		t.Fatalf("expected exit 3 on inconclusive verdict, got %d", repInc.ExitCode)
	}

	repFixed := Aggregate(nil, []schema.Verdict{
		{Status: schema.StatusConfirmed, ExitCode: 1},
	}, &schema.FixReport{Succeeded: true, ExitCode: 0})
	if repFixed.ExitCode != schema.ExitPass {
		t.Fatalf("expected exit 0 when fix succeeded, got %d", repFixed.ExitCode)
	}
}

func TestWriteJSONDetectsWriteErrors(t *testing.T) {
	if err := WriteJSON(failingWriter{}, map[string]int{"ok": 1}); err == nil {
		t.Fatal("expected WriteJSON to surface write error")
	}

	outPath := filepath.Join(t.TempDir(), "nested", "out.json")
	if err := WriteFileChecked(outPath, []byte(`{"ok":true}`+"\n")); err != nil {
		t.Fatalf("WriteFileChecked: %v", err)
	}
	got, err := os.ReadFile(outPath)
	if err != nil || string(got) != "{\"ok\":true}\n" {
		t.Fatalf("unexpected file content: %q err=%v", string(got), err)
	}
}

func TestFormatScanTextShowsRustAndTruncationWarning(t *testing.T) {
	rep := &schema.ScanReport{
		Schema:   1,
		Kind:     "reliability-scan",
		Target:   ".",
		Provider: "static",
		Warnings: []string{"scan truncated at max_files=10: 5 of 15 matching files skipped by cap (scanned 10)"},
		Stats: schema.ScanStats{
			FilesScanned:       10,
			FilesTotal:         15,
			FilesSkippedCap:    5,
			Truncated:          true,
			MaxFiles:           10,
			RustFilesScanned:   7,
			ConfigFilesScanned: 3,
		},
	}
	txt := string(FormatScanText(rep))
	for _, want := range []string{"rust=7", "truncated=true", "files_total=15", "files_skipped_cap=5", "WARNING: scan truncated"} {
		if !strings.Contains(txt, want) {
			t.Fatalf("FormatScanText missing %q in:\n%s", want, txt)
		}
	}
}
