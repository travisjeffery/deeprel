package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/travisjeffery/deeprel/internal/schema"
)

func TestRestoreFenceNormalWrite(t *testing.T) {
	for _, mode := range []string{"buggy", "fixed"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			obsPath := filepath.Join(dir, "obs.json")
			if err := run(dir, mode, "acquire", "node-a", "", 1, ""); err != nil {
				t.Fatalf("acquire: %v", err)
			}
			if err := run(dir, mode, "write", "node-a", "v1", 1, ""); err != nil {
				t.Fatalf("write: %v", err)
			}
			if err := run(dir, mode, "observe", "", "", 0, obsPath); err != nil {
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
			if !obs.Exercised || obs.Metrics["current_generation"] != 1 || obs.Metrics["stale_writes_accepted"] != 0 {
				t.Fatalf("unexpected observation: %+v", obs)
			}
		})
	}
}
