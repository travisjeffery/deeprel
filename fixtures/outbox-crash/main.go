package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/travisjeffery/deeprel/internal/fault"
	"github.com/travisjeffery/deeprel/internal/oracle"
	"github.com/travisjeffery/deeprel/internal/schema"
)

type outboxMessage struct {
	ID      string `json:"id"`
	Payload string `json:"payload"`
	Status  string `json:"status"` // pending | staged | committed
}

type outboxState struct {
	Messages []outboxMessage `json:"messages"`
}

type deliveryRecord struct {
	EffectID string `json:"effect_id"`
	Payload  string `json:"payload"`
	Seq      int    `json:"seq"`
}

type receiptStore struct {
	Receipts map[string]deliveryRecord `json:"receipts"`
}

func main() {
	var (
		mode  = flag.String("mode", "buggy", "execution mode: buggy or fixed")
		op    = flag.String("op", "", "operation: enqueue, deliver, restart, noop, observe")
		key   = flag.String("key", "", "message effect id")
		value = flag.String("value", "", "message payload")
	)
	// Accept optional generic flags passed by harness.
	flag.Int64("generation", 0, "unused")
	flag.String("path", "", "unused")
	flag.Int("bytes", 0, "unused")
	flag.Int("count", 0, "unused")
	var extra multiFlag
	flag.Var(&extra, "arg", "extra key=value args")
	flag.Parse()

	stateDir := os.Getenv("DEEPREL_STATE_DIR")
	if stateDir == "" {
		stateDir = "."
	}

	if err := run(stateDir, *mode, *op, *key, *value, os.Getenv("DEEPREL_OBSERVATION_FILE")); err != nil {
		fmt.Fprintf(os.Stderr, "outbox-crash error: %v\n", err)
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
	case "enqueue":
		if key == "" {
			return errors.New("enqueue requires --key")
		}
		return enqueueMessage(stateDir, key, value)
	case "deliver":
		if mode == "fixed" {
			return deliverFixed(stateDir)
		}
		return deliverBuggy(stateDir)
	case "restart":
		if mode == "fixed" {
			return reconcileStaged(stateDir)
		}
		// Buggy restart simply reloads outbox without reconciling external receiver receipts.
		_, err := loadOutbox(stateDir)
		return err
	case "noop":
		return nil
	case "observe":
		return writeObservation(stateDir, obsFile)
	default:
		return fmt.Errorf("unknown op %q", op)
	}
}

func enqueueMessage(stateDir, id, payload string) error {
	st, err := loadOutbox(stateDir)
	if err != nil {
		return err
	}
	for _, m := range st.Messages {
		if m.ID == id {
			return nil
		}
	}
	st.Messages = append(st.Messages, outboxMessage{
		ID:      id,
		Payload: payload,
		Status:  "pending",
	})
	return saveOutboxAtomic(stateDir, st)
}

// deliverBuggy emits the external side effect before committing durable outbox state.
// A crash between external delivery and local commit causes duplicate delivery after restart.
func deliverBuggy(stateDir string) error {
	st, err := loadOutbox(stateDir)
	if err != nil {
		return err
	}
	for i := range st.Messages {
		if st.Messages[i].Status != "pending" {
			continue
		}
		if err := appendExternalDelivery(stateDir, st.Messages[i].ID, st.Messages[i].Payload); err != nil {
			return err
		}
		if err := fault.Hit("after_deliver_before_commit"); err != nil {
			return err
		}
		st.Messages[i].Status = "committed"
		if err := saveOutboxDirect(stateDir, st); err != nil {
			return err
		}
	}
	return nil
}

// deliverFixed persists staged intent before external delivery and reconciles receiver-side
// effect-ID receipts so crashes before commit never duplicate side effects on restart.
func deliverFixed(stateDir string) error {
	if err := reconcileStaged(stateDir); err != nil {
		return err
	}
	st, err := loadOutbox(stateDir)
	if err != nil {
		return err
	}
	for i := range st.Messages {
		if st.Messages[i].Status == "committed" {
			continue
		}
		if st.Messages[i].Status == "pending" {
			st.Messages[i].Status = "staged"
			if err := saveOutboxAtomic(stateDir, st); err != nil {
				return err
			}
		}
		if err := deliverIdempotentReceiver(stateDir, st.Messages[i].ID, st.Messages[i].Payload); err != nil {
			return err
		}
		if err := fault.Hit("after_deliver_before_commit"); err != nil {
			return err
		}
		st.Messages[i].Status = "committed"
		if err := saveOutboxAtomic(stateDir, st); err != nil {
			return err
		}
	}
	return nil
}

func reconcileStaged(stateDir string) error {
	st, err := loadOutbox(stateDir)
	if err != nil {
		return err
	}
	receipts, err := loadReceipts(stateDir)
	if err != nil {
		return err
	}
	changed := false
	for i := range st.Messages {
		if st.Messages[i].Status == "staged" {
			if _, ok := receipts.Receipts[st.Messages[i].ID]; ok {
				st.Messages[i].Status = "committed"
				changed = true
			}
		}
	}
	if changed {
		return saveOutboxAtomic(stateDir, st)
	}
	return nil
}

func deliverIdempotentReceiver(stateDir, effectID, payload string) error {
	receipts, err := loadReceipts(stateDir)
	if err != nil {
		return err
	}
	if _, already := receipts.Receipts[effectID]; already {
		return nil
	}
	rec, err := appendExternalDeliveryRecord(stateDir, effectID, payload)
	if err != nil {
		return err
	}
	receipts.Receipts[effectID] = rec
	return saveReceiptsAtomic(stateDir, receipts)
}

func appendExternalDelivery(stateDir, effectID, payload string) error {
	_, err := appendExternalDeliveryRecord(stateDir, effectID, payload)
	return err
}

func appendExternalDeliveryRecord(stateDir, effectID, payload string) (deliveryRecord, error) {
	existing, err := readDeliveries(stateDir)
	if err != nil {
		return deliveryRecord{}, err
	}
	rec := deliveryRecord{
		EffectID: effectID,
		Payload:  payload,
		Seq:      len(existing) + 1,
	}
	raw, err := json.Marshal(rec)
	if err != nil {
		return deliveryRecord{}, err
	}
	logPath := filepath.Join(stateDir, "receiver_log.ndjson")
	f, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return deliveryRecord{}, err
	}
	if _, err := f.Write(append(raw, '\n')); err != nil {
		_ = f.Close()
		return deliveryRecord{}, err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return deliveryRecord{}, err
	}
	if err := f.Close(); err != nil {
		return deliveryRecord{}, err
	}
	return rec, nil
}

func readDeliveries(stateDir string) ([]deliveryRecord, error) {
	logPath := filepath.Join(stateDir, "receiver_log.ndjson")
	f, err := os.Open(logPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	defer f.Close()
	var out []deliveryRecord
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var rec deliveryRecord
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return out, sc.Err()
}

func loadOutbox(stateDir string) (*outboxState, error) {
	p := filepath.Join(stateDir, "outbox.json")
	raw, err := os.ReadFile(p)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return &outboxState{}, nil
		}
		return nil, err
	}
	var st outboxState
	if err := json.Unmarshal(raw, &st); err != nil {
		return nil, err
	}
	return &st, nil
}

func saveOutboxDirect(stateDir string, st *outboxState) error {
	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(stateDir, "outbox.json"), raw, 0o644)
}

func saveOutboxAtomic(stateDir string, st *outboxState) error {
	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(filepath.Join(stateDir, "outbox.json"), raw)
}

func loadReceipts(stateDir string) (*receiptStore, error) {
	p := filepath.Join(stateDir, "receiver_receipts.json")
	raw, err := os.ReadFile(p)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return &receiptStore{Receipts: map[string]deliveryRecord{}}, nil
		}
		return nil, err
	}
	var rs receiptStore
	if err := json.Unmarshal(raw, &rs); err != nil {
		return nil, err
	}
	if rs.Receipts == nil {
		rs.Receipts = map[string]deliveryRecord{}
	}
	return &rs, nil
}

func saveReceiptsAtomic(stateDir string, rs *receiptStore) error {
	raw, err := json.MarshalIndent(rs, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(filepath.Join(stateDir, "receiver_receipts.json"), raw)
}

func writeFileAtomic(targetPath string, data []byte) error {
	dir := filepath.Dir(targetPath)
	tmp, err := os.CreateTemp(dir, ".tmp-*")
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

func writeObservation(stateDir, obsFile string) error {
	if obsFile == "" {
		return errors.New("DEEPREL_OBSERVATION_FILE is not set")
	}
	st, err := loadOutbox(stateDir)
	if err != nil {
		return err
	}
	deliveries, err := readDeliveries(stateDir)
	if err != nil {
		return err
	}

	byEffect := make(map[string]any)
	counts := make(map[string]int)
	for _, d := range deliveries {
		counts[d.EffectID]++
	}
	dupCount := 0
	maxPerEffect := 0
	for id, c := range counts {
		byEffect[id] = float64(c)
		if c > 1 {
			dupCount += c - 1
		}
		if c > maxPerEffect {
			maxPerEffect = c
		}
	}
	committed := 0
	for _, m := range st.Messages {
		if m.Status == "committed" {
			committed++
		}
	}

	obs := schema.Observation{
		Schema:    schema.SchemaVersion1,
		Kind:      "deeprel-observation",
		Fixture:   "outbox-crash",
		Invariant: oracle.InvariantAtMostOnceDelivery,
		Exercised: len(deliveries) > 0,
		Metrics: map[string]float64{
			"enqueued_messages":         float64(len(st.Messages)),
			"committed_messages":        float64(committed),
			"total_deliveries":          float64(len(deliveries)),
			"duplicate_deliveries":      float64(dupCount),
			"max_deliveries_per_effect": float64(maxPerEffect),
		},
		Facts: map[string]any{
			"deliveries_by_effect": byEffect,
		},
	}
	raw, err := json.MarshalIndent(obs, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(obsFile, raw)
}
