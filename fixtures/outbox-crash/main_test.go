package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/travisjeffery/deeprel/internal/schema"
)

func TestOutboxNormalDelivery(t *testing.T) {
	for _, mode := range []string{"buggy", "fixed"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			obsPath := filepath.Join(dir, "obs.json")
			if err := run(dir, mode, "enqueue", "msg-1", "order-42", ""); err != nil {
				t.Fatalf("enqueue: %v", err)
			}
			if err := run(dir, mode, "deliver", "", "", ""); err != nil {
				t.Fatalf("deliver: %v", err)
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
			if !obs.Exercised || obs.Metrics["total_deliveries"] != 1 || obs.Metrics["duplicate_deliveries"] != 0 {
				t.Fatalf("unexpected normal observation: %+v", obs)
			}
		})
	}
}
