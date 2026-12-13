package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/travisjeffery/deeprel/internal/oracle"
	"github.com/travisjeffery/deeprel/internal/schema"
)

type writeEntry struct {
	Owner      string `json:"owner"`
	Value      string `json:"value"`
	Generation int64  `json:"generation"`
}

type storeState struct {
	Generation int64        `json:"generation"`
	Owner      string       `json:"owner"`
	Value      string       `json:"value"`
	Writes     []writeEntry `json:"writes"`
}

type epochWitness struct {
	HighWater           int64 `json:"high_water"`
	StaleWritesAccepted int   `json:"stale_writes_accepted"`
	GenerationRegressed bool  `json:"generation_regressed"`
	Exercised           bool  `json:"exercised"`
}

func main() {
	var (
		mode       = flag.String("mode", "buggy", "execution mode: buggy or fixed")
		op         = flag.String("op", "", "operation: acquire, snapshot, write, restore, restart, noop, observe")
		key        = flag.String("key", "", "lease owner")
		value      = flag.String("value", "", "value to write")
		generation = flag.Int64("generation", 0, "lease generation/epoch")
	)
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

	if err := run(stateDir, *mode, *op, *key, *value, *generation, os.Getenv("DEEPREL_OBSERVATION_FILE")); err != nil {
		fmt.Fprintf(os.Stderr, "restore-fence error: %v\n", err)
		os.Exit(1)
	}
}

type multiFlag []string

func (m *multiFlag) String() string { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error {
	*m = append(*m, v)
	return nil
}

func run(stateDir, mode, op, owner, value string, gen int64, obsFile string) error {
	switch op {
	case "acquire":
		if owner == "" || gen <= 0 {
			return errors.New("acquire requires --key owner and positive --generation")
		}
		if mode == "fixed" {
			return acquireFixed(stateDir, owner, gen)
		}
		return acquireBuggy(stateDir, owner, gen)
	case "snapshot":
		return takeSnapshot(stateDir)
	case "restore":
		if mode == "fixed" {
			return restoreFixed(stateDir)
		}
		return restoreBuggy(stateDir)
	case "write":
		if owner == "" || gen <= 0 {
			return errors.New("write requires --key owner and positive --generation")
		}
		if mode == "fixed" {
			return writeFixed(stateDir, owner, value, gen)
		}
		return writeBuggy(stateDir, owner, value, gen)
	case "restart":
		_, err := loadState(stateDir)
		return err
	case "noop":
		return nil
	case "observe":
		return writeObservation(stateDir, obsFile)
	default:
		return fmt.Errorf("unknown op %q", op)
	}
}

func acquireBuggy(stateDir, owner string, gen int64) error {
	st, err := loadState(stateDir)
	if err != nil {
		return err
	}
	w, err := loadWitness(stateDir)
	if err != nil {
		return err
	}
	w.Exercised = true
	if gen < w.HighWater {
		w.GenerationRegressed = true
	}
	if gen > w.HighWater {
		w.HighWater = gen
	}
	st.Generation = gen
	st.Owner = owner
	if err := saveStateAtomic(stateDir, st); err != nil {
		return err
	}
	return saveWitnessAtomic(stateDir, w)
}

func acquireFixed(stateDir, owner string, gen int64) error {
	st, err := loadState(stateDir)
	if err != nil {
		return err
	}
	w, err := loadWitness(stateDir)
	if err != nil {
		return err
	}
	w.Exercised = true
	floor := maxInt64(st.Generation, w.HighWater)
	if gen <= floor {
		// Reject stale lease acquisition cleanly without mutating state.
		return saveWitnessAtomic(stateDir, w)
	}
	st.Generation = gen
	st.Owner = owner
	w.HighWater = gen
	if err := saveStateAtomic(stateDir, st); err != nil {
		return err
	}
	return saveWitnessAtomic(stateDir, w)
}

func takeSnapshot(stateDir string) error {
	st, err := loadState(stateDir)
	if err != nil {
		return err
	}
	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(filepath.Join(stateDir, "snapshot.json"), raw)
}

// restoreBuggy overwrites active state directly from snapshot.json without consulting
// the durable monotonic witness fence, allowing generation regression and stale lease reopening.
func restoreBuggy(stateDir string) error {
	snap, err := loadSnapshot(stateDir)
	if err != nil {
		return err
	}
	w, err := loadWitness(stateDir)
	if err != nil {
		return err
	}
	w.Exercised = true
	if snap.Generation < w.HighWater {
		w.GenerationRegressed = true
	}
	if err := saveStateAtomic(stateDir, snap); err != nil {
		return err
	}
	return saveWitnessAtomic(stateDir, w)
}

// restoreFixed restores snapshot data while advancing the active generation strictly past
// the durable witness high-water mark so stale leases can never reopen after restore.
func restoreFixed(stateDir string) error {
	snap, err := loadSnapshot(stateDir)
	if err != nil {
		return err
	}
	w, err := loadWitness(stateDir)
	if err != nil {
		return err
	}
	w.Exercised = true
	nextGen := maxInt64(snap.Generation, w.HighWater) + 1
	snap.Generation = nextGen
	w.HighWater = nextGen
	if err := saveStateAtomic(stateDir, snap); err != nil {
		return err
	}
	return saveWitnessAtomic(stateDir, w)
}

// writeBuggy checks only local state.Generation without consulting the monotonic epoch witness.
func writeBuggy(stateDir, owner, value string, gen int64) error {
	st, err := loadState(stateDir)
	if err != nil {
		return err
	}
	w, err := loadWitness(stateDir)
	if err != nil {
		return err
	}
	w.Exercised = true
	if gen < st.Generation {
		// Even without a witness, if owner matches a prior lease or stale check is missing,
		// buggy mode still guards only against local state.Generation.
		return saveWitnessAtomic(stateDir, w)
	}
	if gen < w.HighWater {
		w.StaleWritesAccepted++
	}
	st.Value = value
	st.Writes = append(st.Writes, writeEntry{
		Owner:      owner,
		Value:      value,
		Generation: gen,
	})
	if err := saveStateAtomic(stateDir, st); err != nil {
		return err
	}
	return saveWitnessAtomic(stateDir, w)
}

// writeFixed enforces the monotonic generation/epoch witness fence on every write.
func writeFixed(stateDir, owner, value string, gen int64) error {
	st, err := loadState(stateDir)
	if err != nil {
		return err
	}
	w, err := loadWitness(stateDir)
	if err != nil {
		return err
	}
	w.Exercised = true
	fence := maxInt64(st.Generation, w.HighWater)
	if gen < fence {
		// Stale generation cleanly fenced off.
		return saveWitnessAtomic(stateDir, w)
	}
	st.Generation = gen
	st.Value = value
	st.Writes = append(st.Writes, writeEntry{
		Owner:      owner,
		Value:      value,
		Generation: gen,
	})
	if gen > w.HighWater {
		w.HighWater = gen
	}
	if err := saveStateAtomic(stateDir, st); err != nil {
		return err
	}
	return saveWitnessAtomic(stateDir, w)
}

func loadState(stateDir string) (*storeState, error) {
	p := filepath.Join(stateDir, "state.json")
	raw, err := os.ReadFile(p)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return &storeState{}, nil
		}
		return nil, err
	}
	var st storeState
	if err := json.Unmarshal(raw, &st); err != nil {
		return nil, err
	}
	return &st, nil
}

func loadSnapshot(stateDir string) (*storeState, error) {
	p := filepath.Join(stateDir, "snapshot.json")
	raw, err := os.ReadFile(p)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return &storeState{}, nil
		}
		return nil, err
	}
	var st storeState
	if err := json.Unmarshal(raw, &st); err != nil {
		return nil, err
	}
	return &st, nil
}

func loadWitness(stateDir string) (*epochWitness, error) {
	p := filepath.Join(stateDir, "witness.json")
	raw, err := os.ReadFile(p)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return &epochWitness{}, nil
		}
		return nil, err
	}
	var w epochWitness
	if err := json.Unmarshal(raw, &w); err != nil {
		return nil, err
	}
	return &w, nil
}

func saveStateAtomic(stateDir string, st *storeState) error {
	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(filepath.Join(stateDir, "state.json"), raw)
}

func saveWitnessAtomic(stateDir string, w *epochWitness) error {
	raw, err := json.MarshalIndent(w, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(filepath.Join(stateDir, "witness.json"), raw)
}

func writeFileAtomic(targetPath string, raw []byte) error {
	dir := filepath.Dir(targetPath)
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(name)
		}
	}()
	if _, err := tmp.Write(raw); err != nil {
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
	if err := os.Rename(name, targetPath); err != nil {
		return err
	}
	cleanup = false
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

func writeObservation(stateDir, obsFile string) error {
	if obsFile == "" {
		return errors.New("DEEPREL_OBSERVATION_FILE is not set")
	}
	st, err := loadState(stateDir)
	if err != nil {
		return err
	}
	w, err := loadWitness(stateDir)
	if err != nil {
		return err
	}
	obs := schema.Observation{
		Schema:    schema.SchemaVersion1,
		Kind:      "deeprel-observation",
		Fixture:   "restore-fence",
		Invariant: oracle.InvariantMonotonicGenerationFence,
		Exercised: w.Exercised,
		Metrics: map[string]float64{
			"current_generation":    float64(st.Generation),
			"high_water_generation": float64(w.HighWater),
			"stale_writes_accepted": float64(w.StaleWritesAccepted),
			"total_writes":          float64(len(st.Writes)),
		},
		Facts: map[string]any{
			"generation_regressed": w.GenerationRegressed,
			"active_owner":         st.Owner,
		},
	}
	raw, err := json.MarshalIndent(obs, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(obsFile, raw)
}

func maxInt64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}
