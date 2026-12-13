package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/travisjeffery/deeprel/internal/schema"
)

func TestRetryStoreSingleApply(t *testing.T) {
	for _, mode := range []string{"buggy", "fixed"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			obsPath := filepath.Join(dir, "obs.json")
			if err := run(dir, mode, "apply", "tx-1", "100", ""); err != nil {
				t.Fatalf("apply: %v", err)
			}
			if err := run(dir, mode, "observe", "", "", obsPath); err != nil {
				t.Fatalf("observe: %v", err)
			}
			raw, err := os.ReadFile(obsPath)
			if err != nil {
				t.Fatal(err)
			}
			obs, err := schema.ParseObservation(raw)
			if err != nil {
				t.Fatalf("ParseObservation: %v", err)
			}
			if !obs.Exercised || obs.Metrics["actual_total"] != 100 || obs.Metrics["duplicate_applies"] != 0 {
				t.Fatalf("unexpected observation: %+v", obs)
			}
		})
	}
}
