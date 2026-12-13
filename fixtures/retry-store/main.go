package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/travisjeffery/deeprel/internal/fault"
	"github.com/travisjeffery/deeprel/internal/oracle"
	"github.com/travisjeffery/deeprel/internal/schema"
)

type ledgerState struct {
	Balance      int64            `json:"balance"`
	AppliedKeys  map[string]int64 `json:"applied_keys"`
	KeyApplyHits map[string]int   `json:"key_apply_hits"`
	ApplyCount   int              `json:"apply_count"`
}

type requestRecord struct {
	Key    string `json:"key"`
	Amount int64  `json:"amount"`
}

func main() {
	var (
		mode  = flag.String("mode", "buggy", "execution mode: buggy or fixed")
		op    = flag.String("op", "", "operation: apply, restart, noop, observe")
		key   = flag.String("key", "", "idempotency key")
		value = flag.String("value", "0", "integer credit amount")
	)
	flag.Int64("generation", 0, "unused")
	flag.String("path", "", "unused")
	flag.Int("bytes", 0, "unused")
	flag.Int("count", 0, "unused")
	var extra multiFlag
	flag.Var(&extra, "arg", "extra args")
	flag.Parse()

	stateDir := os.Getenv("DEEPREL_STATE_DIR")
	if stateDir == "" {
		stateDir = "."
	}

	if err := run(stateDir, *mode, *op, *key, *value, os.Getenv("DEEPREL_OBSERVATION_FILE")); err != nil {
		fmt.Fprintf(os.Stderr, "retry-store error: %v\n", err)
		os.Exit(1)
	}
}

type multiFlag []string

func (m *multiFlag) String() string { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error {
	*m = append(*m, v)
	return nil
}

func run(stateDir, mode, op, key, value, obsFile string) error {
	switch op {
	case "apply":
		if key == "" {
			return errors.New("apply requires --key")
		}
		amt, err := strconv.ParseInt(value, 10, 64)
		if err != nil {
			return fmt.Errorf("invalid amount %q: %w", value, err)
		}
		if mode == "fixed" {
			return applyFixed(stateDir, key, amt)
		}
		return applyBuggy(stateDir, key, amt)
	case "restart":
		if mode == "fixed" {
			return cleanupTempFiles(stateDir)
		}
		return nil
	case "noop":
		return nil
	case "observe":
		return writeObservation(stateDir, obsFile)
	default:
		return fmt.Errorf("unknown op %q", op)
	}
}

// applyBuggy mutates the ledger without idempotency-key deduplication and overwrites
// ledger.json directly in-place without temp-file + fsync + atomic rename.
func applyBuggy(stateDir, key string, amount int64) error {
	st, corruptErr := loadLedger(stateDir)
	if corruptErr != nil {
		// Preserve existing durable corruption so post-run observe reports it deterministically.
		return nil
	}

	st.Balance += amount
	st.ApplyCount++
	st.KeyApplyHits[key]++
	st.AppliedKeys[key] = amount

	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}

	ledgerPath := filepath.Join(stateDir, "ledger.json")
	if err := writeInPlaceUnsafe(ledgerPath, raw); err != nil {
		return err
	}
	return appendAcknowledgedRequest(stateDir, key, amount)
}

// applyFixed enforces idempotency-key deduplication and persists ledger.json atomically
// via temp-file + fsync + rename + dir sync so crashes mid-write never tear state.
func applyFixed(stateDir, key string, amount int64) error {
	st, err := loadLedger(stateDir)
	if err != nil {
		return err
	}
	if _, already := st.AppliedKeys[key]; already {
		return appendAcknowledgedRequest(stateDir, key, amount)
	}

	st.Balance += amount
	st.ApplyCount++
	st.KeyApplyHits[key] = 1
	st.AppliedKeys[key] = amount

	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}

	ledgerPath := filepath.Join(stateDir, "ledger.json")
	if err := writeFileAtomicWithFailpoint(ledgerPath, raw); err != nil {
		return err
	}
	return appendAcknowledgedRequest(stateDir, key, amount)
}

func writeInPlaceUnsafe(targetPath string, raw []byte) error {
	f, err := os.OpenFile(targetPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	if n, armed := fault.PartialWriteBytes("mid_state_write"); armed {
		if n > len(raw) {
			n = len(raw)
		}
		if _, err := f.Write(raw[:n]); err != nil {
			_ = f.Close()
			return err
		}
		_ = f.Sync()
		if err := fault.Hit("mid_state_write"); err != nil {
			_ = f.Close()
			return err
		}
		if _, err := f.Write(raw[n:]); err != nil {
			_ = f.Close()
			return err
		}
	} else {
		if _, err := f.Write(raw); err != nil {
			_ = f.Close()
			return err
		}
		if err := fault.Hit("mid_state_write"); err != nil {
			_ = f.Close()
			return err
		}
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

func writeFileAtomicWithFailpoint(targetPath string, raw []byte) error {
	dir := filepath.Dir(targetPath)
	tmp, err := os.CreateTemp(dir, ".ledger.tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if n, armed := fault.PartialWriteBytes("mid_state_write"); armed {
		if n > len(raw) {
			n = len(raw)
		}
		if _, err := tmp.Write(raw[:n]); err != nil {
			_ = tmp.Close()
			return err
		}
		_ = tmp.Sync()
		// Failpoint fires on the unpublished temp file BEFORE atomic rename.
		if err := fault.Hit("mid_state_write"); err != nil {
			_ = tmp.Close()
			return err
		}
		if _, err := tmp.Write(raw[n:]); err != nil {
			_ = tmp.Close()
			return err
		}
	} else {
		if _, err := tmp.Write(raw); err != nil {
			_ = tmp.Close()
			return err
		}
		if err := fault.Hit("mid_state_write"); err != nil {
			_ = tmp.Close()
			return err
		}
	}

	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, targetPath); err != nil {
		return err
	}
	cleanup = false
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

func cleanupTempFiles(stateDir string) error {
	entries, err := os.ReadDir(stateDir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".ledger.tmp-") {
			_ = os.Remove(filepath.Join(stateDir, e.Name()))
		}
	}
	return nil
}

func loadLedger(stateDir string) (*ledgerState, error) {
	p := filepath.Join(stateDir, "ledger.json")
	raw, err := os.ReadFile(p)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return &ledgerState{
				AppliedKeys:  map[string]int64{},
				KeyApplyHits: map[string]int{},
			}, nil
		}
		return nil, err
	}
	var st ledgerState
	if err := json.Unmarshal(raw, &st); err != nil {
		return nil, err
	}
	if st.AppliedKeys == nil {
		st.AppliedKeys = map[string]int64{}
	}
	if st.KeyApplyHits == nil {
		st.KeyApplyHits = map[string]int{}
	}
	return &st, nil
}

func appendAcknowledgedRequest(stateDir, key string, amount int64) error {
	rec := requestRecord{Key: key, Amount: amount}
	raw, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	p := filepath.Join(stateDir, "requests.ndjson")
	f, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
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
	return f.Close()
}

func readAcknowledgedRequests(stateDir string) ([]requestRecord, error) {
	p := filepath.Join(stateDir, "requests.ndjson")
	f, err := os.Open(p)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	defer f.Close()
	var out []requestRecord
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var rec requestRecord
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return out, sc.Err()
}

func writeObservation(stateDir, obsFile string) error {
	if obsFile == "" {
		return errors.New("DEEPREL_OBSERVATION_FILE is not set")
	}
	reqs, err := readAcknowledgedRequests(stateDir)
	if err != nil {
		return err
	}
	unique := make(map[string]int64)
	var expectedTotal int64
	for _, r := range reqs {
		if _, seen := unique[r.Key]; !seen {
			unique[r.Key] = r.Amount
			expectedTotal += r.Amount
		}
	}

	ledgerPath := filepath.Join(stateDir, "ledger.json")
	_, statErr := os.Stat(ledgerPath)
	ledgerExists := statErr == nil

	st, loadErr := loadLedger(stateDir)
	if loadErr != nil {
		obs := schema.Observation{
			Schema:    schema.SchemaVersion1,
			Kind:      "deeprel-observation",
			Fixture:   "retry-store",
			Invariant: oracle.InvariantIdempotentApplyAndState,
			Exercised: true,
			Metrics: map[string]float64{
				"expected_unique_total": float64(expectedTotal),
				"duplicate_applies":     0,
			},
			Facts: map[string]any{
				"state_corrupted": true,
				"corrupt_reason":  loadErr.Error(),
			},
		}
		return writeAtomicJSON(obsFile, obs)
	}

	dupApplies := 0
	for _, hits := range st.KeyApplyHits {
		if hits > 1 {
			dupApplies += hits - 1
		}
	}

	obs := schema.Observation{
		Schema:    schema.SchemaVersion1,
		Kind:      "deeprel-observation",
		Fixture:   "retry-store",
		Invariant: oracle.InvariantIdempotentApplyAndState,
		Exercised: len(reqs) > 0 || ledgerExists,
		Metrics: map[string]float64{
			"actual_total":          float64(st.Balance),
			"expected_unique_total": float64(expectedTotal),
			"duplicate_applies":     float64(dupApplies),
			"apply_count":           float64(st.ApplyCount),
			"unique_keys":           float64(len(unique)),
		},
		Facts: map[string]any{
			"state_corrupted": false,
		},
	}
	return writeAtomicJSON(obsFile, obs)
}

func writeAtomicJSON(path string, v any) error {
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".obs-*")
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
