// Package faulttest provides zero-external-dependency, Go standard library service-level
// fault-injection helpers for HTTP clients/servers, database/sql drivers and locks,
// and context cancellation/deadlines.
//
// Helpers work standalone in ordinary `go test` suites and integrate automatically with
// `deeprel`'s `go-test` adapter via DEEPREL_FAULT_* and DEEPREL_FAULT_EVENTS_FILE.
package faulttest

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
)

// Canonical service-level fault kinds matching deeprel Stage 2 cassettes.
const (
	KindHTTPTimeout    = "http_timeout"
	KindHTTPRedirect   = "http_redirect"
	KindHTTPBodyDrop   = "http_body_drop"
	KindSQLError       = "sql_error"
	KindSQLLockTimeout = "sql_lock_timeout"
	KindSQLStaleTx     = "sql_stale_tx"
	KindCtxCancel      = "ctx_cancel"
	KindCtxDeadline    = "ctx_deadline"
)

// Environment variables shared with deeprel's go-test adapter.
const (
	EnvFaultKind       = "DEEPREL_FAULT_KIND"
	EnvFaultAt         = "DEEPREL_FAULT_AT"
	EnvFaultValue      = "DEEPREL_FAULT_VALUE"
	EnvFaultBytes      = "DEEPREL_FAULT_BYTES"
	EnvFaultCount      = "DEEPREL_FAULT_COUNT"
	EnvFaultTimeoutMS  = "DEEPREL_FAULT_TIMEOUT_MS"
	EnvFaultArgsJSON   = "DEEPREL_FAULT_ARGS_JSON"
	EnvFaultEventsFile = "DEEPREL_FAULT_EVENTS_FILE"
	EnvMode            = "DEEPREL_MODE"
	EnvStateDir        = "DEEPREL_STATE_DIR"
	EnvObservationFile = "DEEPREL_OBSERVATION_FILE"
)

// ArmedSpec declaratively configures a single service-level fault rule.
type ArmedSpec struct {
	Kind      string            `json:"kind"`
	At        string            `json:"at,omitempty"`
	Value     string            `json:"value,omitempty"`
	Bytes     int               `json:"bytes,omitempty"`
	Count     int               `json:"count,omitempty"`
	TimeoutMS int               `json:"timeout_ms,omitempty"`
	Args      map[string]string `json:"args,omitempty"`
}

// Event captures a single triggered service-level fault activation.
type Event struct {
	Kind   string `json:"kind"`
	At     string `json:"at,omitempty"`
	Detail string `json:"detail,omitempty"`
}

type armedEntry struct {
	spec ArmedSpec
	used int
}

// Controller coordinates armed service-level faults and deterministic fault-trigger accounting.
type Controller struct {
	mu         sync.Mutex
	armed      []*armedEntry
	events     []Event
	eventsFile string
	writeErr   error
}

// NewController creates a Controller pre-armed with the provided fault specs.
// If DEEPREL_FAULT_EVENTS_FILE is set in the environment, triggered faults are also
// mirrored there so deeprel's oracle accounts for them automatically.
func NewController(specs ...ArmedSpec) *Controller {
	c := &Controller{
		eventsFile: strings.TrimSpace(os.Getenv(EnvFaultEventsFile)),
	}
	for _, sp := range specs {
		c.Arm(sp)
	}
	return c
}

// FromEnv constructs a Controller from DEEPREL_FAULT_* environment variables set by
// deeprel's go-test adapter. When no fault is armed in the environment, returns an
// empty no-op Controller so healthy baseline runs and delta-shrink negative probes
// execute without injecting faults.
func FromEnv() *Controller {
	c := &Controller{
		eventsFile: strings.TrimSpace(os.Getenv(EnvFaultEventsFile)),
	}
	kind := strings.TrimSpace(os.Getenv(EnvFaultKind))
	if kind == "" {
		return c
	}
	spec := ArmedSpec{
		Kind:  kind,
		At:    os.Getenv(EnvFaultAt),
		Value: os.Getenv(EnvFaultValue),
	}
	if n, err := strconv.Atoi(strings.TrimSpace(os.Getenv(EnvFaultBytes))); err == nil && n > 0 {
		spec.Bytes = n
	}
	if n, err := strconv.Atoi(strings.TrimSpace(os.Getenv(EnvFaultCount))); err == nil && n > 0 {
		spec.Count = n
	}
	if n, err := strconv.Atoi(strings.TrimSpace(os.Getenv(EnvFaultTimeoutMS))); err == nil && n > 0 {
		spec.TimeoutMS = n
	}
	if rawArgs := strings.TrimSpace(os.Getenv(EnvFaultArgsJSON)); rawArgs != "" {
		var m map[string]string
		if err := json.Unmarshal([]byte(rawArgs), &m); err == nil && len(m) > 0 {
			spec.Args = m
		}
	}
	c.Arm(spec)
	return c
}

// Mode returns the active deeprel target mode (DEEPREL_MODE), or empty string if unset.
func (c *Controller) Mode() string {
	return strings.TrimSpace(os.Getenv(EnvMode))
}

// StateDir returns the active deeprel sandbox state directory (DEEPREL_STATE_DIR).
func (c *Controller) StateDir() string {
	return strings.TrimSpace(os.Getenv(EnvStateDir))
}

// SetEventsFile overrides the JSONL path where triggered fault events are mirrored.
func (c *Controller) SetEventsFile(path string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.eventsFile = strings.TrimSpace(path)
}

// Arm appends a fault specification to the controller.
func (c *Controller) Arm(spec ArmedSpec) {
	if strings.TrimSpace(spec.Kind) == "" {
		return
	}
	cp := cloneArmedSpec(spec)
	c.mu.Lock()
	defer c.mu.Unlock()
	c.armed = append(c.armed, &armedEntry{spec: cp})
}

// Clear removes all armed fault specifications without clearing recorded triggered events.
func (c *Controller) Clear() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.armed = nil
}

// ArmedSpecs returns a snapshot copy of currently armed fault specifications.
func (c *Controller) ArmedSpecs() []ArmedSpec {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]ArmedSpec, 0, len(c.armed))
	for _, e := range c.armed {
		out = append(out, cloneArmedSpec(e.spec))
	}
	return out
}

// IsArmed reports whether at least one spec of the given kind is currently armed with remaining budget.
func (c *Controller) IsArmed(kind string) bool {
	if c == nil {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, e := range c.armed {
		if e.spec.Kind != kind {
			continue
		}
		if e.spec.Count > 0 && e.used >= e.spec.Count {
			continue
		}
		return true
	}
	return false
}

// Consume checks whether an armed fault of kind matches target (when spec.At is non-empty,
// target must contain spec.At case-insensitively or match it as a URL path prefix).
// If matched, consumes one trigger from spec.Count (when Count > 0) and returns the spec.
func (c *Controller) Consume(kind, target string) (ArmedSpec, bool) {
	return c.consumeMatching(kind, target, nil)
}

func (c *Controller) consumeMatching(kind, target string, match func(ArmedSpec) bool) (ArmedSpec, bool) {
	if c == nil {
		return ArmedSpec{}, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, e := range c.armed {
		if e.spec.Kind != kind {
			continue
		}
		if e.spec.Count > 0 && e.used >= e.spec.Count {
			continue
		}
		if !targetMatchesAt(target, e.spec.At) {
			continue
		}
		if match != nil && !match(e.spec) {
			continue
		}
		e.used++
		return cloneArmedSpec(e.spec), true
	}
	return ArmedSpec{}, false
}

// Peek returns the first armed spec matching kind and target without consuming its Count budget.
func (c *Controller) Peek(kind, target string) (ArmedSpec, bool) {
	if c == nil {
		return ArmedSpec{}, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, e := range c.armed {
		if e.spec.Kind != kind {
			continue
		}
		if e.spec.Count > 0 && e.used >= e.spec.Count {
			continue
		}
		if !targetMatchesAt(target, e.spec.At) {
			continue
		}
		return cloneArmedSpec(e.spec), true
	}
	return ArmedSpec{}, false
}

// RecordTriggered records a real fault activation in memory and appends a JSONL event
// to DEEPREL_FAULT_EVENTS_FILE when running under deeprel.
func (c *Controller) RecordTriggered(kind, at, detail string) {
	if c == nil || strings.TrimSpace(kind) == "" {
		return
	}
	ev := Event{
		Kind:   kind,
		At:     at,
		Detail: detail,
	}
	c.mu.Lock()
	c.events = append(c.events, ev)
	eventsPath := c.eventsFile
	if eventsPath != "" {
		if err := appendEventJSONL(eventsPath, ev); err != nil && c.writeErr == nil {
			c.writeErr = err
		}
	}
	c.mu.Unlock()
}

// TriggeredCount returns the total number of fault activations recorded so far.
func (c *Controller) TriggeredCount() int {
	if c == nil {
		return 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.events)
}

// Events returns a snapshot copy of all recorded triggered fault events.
func (c *Controller) Events() []Event {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]Event, len(c.events))
	copy(out, c.events)
	return out
}

// WriteError returns any error encountered while persisting DEEPREL_FAULT_EVENTS_FILE.
func (c *Controller) WriteError() error {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.writeErr
}

// ObservationFacts builds a map suitable for inclusion in a deeprel Observation.Facts
// payload, setting faults_triggered to the exact triggered count.
func (c *Controller) ObservationFacts() map[string]any {
	evs := c.Events()
	names := make([]string, 0, len(evs))
	for _, ev := range evs {
		if ev.At != "" {
			names = append(names, ev.Kind+":"+ev.At)
		} else {
			names = append(names, ev.Kind)
		}
	}
	facts := map[string]any{
		"faults_triggered": float64(len(evs)),
	}
	if len(names) > 0 {
		facts["fault_events"] = names
	}
	return facts
}

// WriteObservation atomically writes a deeprel-observation JSON document to DEEPREL_OBSERVATION_FILE
// (including facts.faults_triggered from this Controller). No-op if DEEPREL_OBSERVATION_FILE is unset.
func (c *Controller) WriteObservation(exercised bool, invariant string, metrics map[string]float64, extraFacts map[string]any) error {
	obsPath := strings.TrimSpace(os.Getenv(EnvObservationFile))
	if obsPath == "" {
		return nil
	}
	facts := c.ObservationFacts()
	for k, v := range extraFacts {
		facts[k] = v
	}
	doc := map[string]any{
		"schema":    1,
		"kind":      "deeprel-observation",
		"exercised": exercised,
		"metrics":   metrics,
		"facts":     facts,
	}
	if invariant != "" {
		doc["invariant"] = invariant
	}
	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal observation: %w", err)
	}
	raw = append(raw, '\n')
	dir := filepath.Dir(obsPath)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".obs-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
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
	if err := os.Rename(tmpPath, obsPath); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func appendEventJSONL(path string, ev Event) error {
	raw, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return err
	}
	if _, err := f.Write(raw); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

func targetMatchesAt(target, at string) bool {
	at = strings.TrimSpace(at)
	if at == "" || at == "*" {
		return true
	}
	if target == "" {
		return false
	}
	if strings.HasPrefix(at, "/") {
		if at == "/" {
			return strings.HasPrefix(target, "/")
		}
		cleanAt := strings.TrimRight(at, "/")
		return target == cleanAt || strings.HasPrefix(target, cleanAt+"/")
	}
	return strings.Contains(strings.ToLower(target), strings.ToLower(at))
}

func cloneArmedSpec(sp ArmedSpec) ArmedSpec {
	cp := sp
	if sp.Args != nil {
		cp.Args = make(map[string]string, len(sp.Args))
		for k, v := range sp.Args {
			cp.Args[k] = v
		}
	}
	return cp
}

// ErrInvalidConfig is returned when a helper receives an invalid configuration.
var ErrInvalidConfig = errors.New("faulttest: invalid configuration")
