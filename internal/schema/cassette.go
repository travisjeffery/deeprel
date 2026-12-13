package schema

import (
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
)

var (
	allowedCassetteKeys = map[string]struct{}{
		"schema":       {},
		"steps":        {},
		"id":           {},
		"seed":         {},
		"candidate_id": {},
		"fixture":      {},
		"target":       {},
		"oracle":       {},
		"shrink":       {},
		"metadata":     {},
	}
	allowedSchema1Keys = map[string]struct{}{
		"schema": {},
		"steps":  {},
	}
	allowedStepKeys = map[string]struct{}{
		"op":         {},
		"key":        {},
		"value":      {},
		"kind":       {},
		"at":         {},
		"path":       {},
		"bytes":      {},
		"count":      {},
		"timeout_ms": {},
		"generation": {},
		"args":       {},
	}
	allowedTargetKeys = map[string]struct{}{
		"path": {},
		"mode": {},
		"args": {},
	}
	allowedOracleKeys = map[string]struct{}{
		"invariant":               {},
		"require_fault_triggered": {},
		"assertions":              {},
	}
	allowedAssertionKeys = map[string]struct{}{
		"name":   {},
		"metric": {},
		"fact":   {},
		"op":     {},
		"value":  {},
		"bool":   {},
	}
	allowedShrinkKeys = map[string]struct{}{
		"original_steps": {},
		"shrunk_steps":   {},
		"evaluations":    {},
		"reductions":     {},
		"one_minimal":    {},
	}
	allowedObservationKeys = map[string]struct{}{
		"schema":    {},
		"kind":      {},
		"fixture":   {},
		"invariant": {},
		"exercised": {},
		"metrics":   {},
		"facts":     {},
	}
)

// ValidateRelativePath verifies that p is a safe relative path confined inside a sandbox or workspace directory.
func ValidateRelativePath(p string) error {
	if p == "" {
		return errors.New("path must not be empty")
	}
	if hasControlChars(p) {
		return fmt.Errorf("path %q contains control characters or NUL bytes", p)
	}
	if strings.HasPrefix(p, "/") || strings.HasPrefix(p, `\`) || filepath.IsAbs(p) {
		return fmt.Errorf("path %q must be relative, not absolute", p)
	}
	if strings.Contains(p, ":") {
		return fmt.Errorf("path %q must not contain drive or colon separators", p)
	}
	normalized := strings.ReplaceAll(p, `\`, "/")
	for _, seg := range strings.Split(normalized, "/") {
		if seg == ".." {
			return fmt.Errorf("path %q must not contain parent traversal segments", p)
		}
	}
	clean := filepath.Clean(normalized)
	if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") || strings.HasPrefix(clean, "/") {
		return fmt.Errorf("path %q resolves outside root", p)
	}
	return nil
}

// ValidateTargetPath validates a target path (may be relative or absolute) against NULs, control chars, and traversal.
func ValidateTargetPath(p string) error {
	if p == "" {
		return errors.New("target path must not be empty")
	}
	if hasControlChars(p) {
		return fmt.Errorf("target path %q contains control characters or NUL bytes", p)
	}
	normalized := strings.ReplaceAll(p, `\`, "/")
	for _, seg := range strings.Split(normalized, "/") {
		if seg == ".." {
			return fmt.Errorf("target path %q must not contain parent traversal segments", p)
		}
	}
	return nil
}

func hasControlChars(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

// ParseCassette strictly parses Cassette v1 JSON (and fault-cassette Schema 1 JSON).
func ParseCassette(raw []byte) (*Cassette, error) {
	return parseCassetteInternal(raw, false)
}

// ParseSchema1 strictly parses minimal fault-cassette Schema 1 JSON allowing only "schema" and "steps".
func ParseSchema1(raw []byte) (*Cassette, error) {
	return parseCassetteInternal(raw, true)
}

func parseCassetteInternal(raw []byte, strictSchema1Only bool) (*Cassette, error) {
	obj, err := StrictParseObject(raw, MaxCassetteBytes)
	if err != nil {
		return nil, fmt.Errorf("cassette parse error: %w", err)
	}
	if strictSchema1Only {
		if err := checkAllowedKeys(obj, allowedSchema1Keys, "schema-1 cassette"); err != nil {
			return nil, err
		}
	} else {
		if err := checkAllowedKeys(obj, allowedCassetteKeys, "cassette"); err != nil {
			return nil, err
		}
	}

	ver, err := requireExactInt(obj, "schema")
	if err != nil {
		return nil, err
	}
	if ver != SchemaVersion1 {
		return nil, fmt.Errorf("unsupported cassette schema version %d (expected %d)", ver, SchemaVersion1)
	}

	rawSteps, ok := obj["steps"]
	if !ok {
		return nil, errors.New("missing required field \"steps\"")
	}
	stepArr, ok := rawSteps.([]any)
	if !ok {
		return nil, fmt.Errorf("field \"steps\" must be an array, got %T", rawSteps)
	}
	if len(stepArr) == 0 {
		return nil, errors.New("cassette must contain at least 1 step")
	}
	if len(stepArr) > MaxCassetteSteps {
		return nil, fmt.Errorf("cassette exceeds maximum step count (%d > %d)", len(stepArr), MaxCassetteSteps)
	}

	steps := make([]Step, 0, len(stepArr))
	for i, elem := range stepArr {
		st, err := parseStep(elem)
		if err != nil {
			return nil, fmt.Errorf("steps[%d]: %w", i, err)
		}
		steps = append(steps, st)
	}

	c := &Cassette{
		Schema: ver,
		Steps:  steps,
	}

	if strictSchema1Only {
		return c, nil
	}

	if id, _, err := optionalString(obj, "id"); err != nil {
		return nil, err
	} else {
		c.ID = id
	}
	if seed, _, err := optionalInt64(obj, "seed"); err != nil {
		return nil, err
	} else {
		c.Seed = seed
	}
	if cid, _, err := optionalString(obj, "candidate_id"); err != nil {
		return nil, err
	} else {
		c.CandidateID = cid
	}
	if fix, _, err := optionalString(obj, "fixture"); err != nil {
		return nil, err
	} else {
		c.Fixture = fix
	}
	if meta, err := optionalStringMap(obj, "metadata"); err != nil {
		return nil, err
	} else {
		c.Metadata = meta
	}

	if rawTarget, ok := obj["target"]; ok && rawTarget != nil {
		tObj, ok := rawTarget.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("field \"target\" must be an object, got %T", rawTarget)
		}
		t, err := parseTargetSpec(tObj)
		if err != nil {
			return nil, err
		}
		c.Target = t
	}
	if rawOracle, ok := obj["oracle"]; ok && rawOracle != nil {
		oObj, ok := rawOracle.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("field \"oracle\" must be an object, got %T", rawOracle)
		}
		o, err := parseOracleSpec(oObj)
		if err != nil {
			return nil, err
		}
		c.Oracle = o
	}
	if rawShrink, ok := obj["shrink"]; ok && rawShrink != nil {
		sObj, ok := rawShrink.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("field \"shrink\" must be an object, got %T", rawShrink)
		}
		sh, err := parseShrinkStats(sObj)
		if err != nil {
			return nil, err
		}
		c.Shrink = sh
	}

	if err := ValidateCassette(c); err != nil {
		return nil, err
	}
	return c, nil
}

func parseStep(elem any) (Step, error) {
	switch v := elem.(type) {
	case string:
		return ParseStepToken(v)
	case map[string]any:
		if err := checkAllowedKeys(v, allowedStepKeys, "step"); err != nil {
			return Step{}, err
		}
		op, ok, err := optionalString(v, "op")
		if err != nil {
			return Step{}, err
		}
		if !ok || strings.TrimSpace(op) == "" {
			return Step{}, errors.New("step requires non-empty string field \"op\"")
		}
		st := Step{Op: op}
		if st.Key, _, err = optionalString(v, "key"); err != nil {
			return Step{}, err
		}
		if st.Value, _, err = optionalString(v, "value"); err != nil {
			return Step{}, err
		}
		if st.Kind, _, err = optionalString(v, "kind"); err != nil {
			return Step{}, err
		}
		if st.At, _, err = optionalString(v, "at"); err != nil {
			return Step{}, err
		}
		if st.Path, _, err = optionalString(v, "path"); err != nil {
			return Step{}, err
		}
		if st.Bytes, _, err = optionalInt(v, "bytes"); err != nil {
			return Step{}, err
		}
		if st.Count, _, err = optionalInt(v, "count"); err != nil {
			return Step{}, err
		}
		if st.TimeoutMS, _, err = optionalInt(v, "timeout_ms"); err != nil {
			return Step{}, err
		}
		if st.Generation, _, err = optionalInt64(v, "generation"); err != nil {
			return Step{}, err
		}
		if st.Args, err = optionalStringMap(v, "args"); err != nil {
			return Step{}, err
		}
		if err := ValidateStep(st); err != nil {
			return Step{}, err
		}
		return st, nil
	default:
		return Step{}, fmt.Errorf("step must be object or string, got %T", elem)
	}
}

// ParseStepToken parses a compact Schema 1 string step (e.g. "restart", "enqueue:k1:v1",
// "fault:sigkill:after_deliver_before_commit", "fault:truncate:ledger.json:12").
func ParseStepToken(token string) (Step, error) {
	if strings.TrimSpace(token) == "" {
		return Step{}, errors.New("compact step token must not be empty")
	}
	if hasControlChars(token) {
		return Step{}, errors.New("compact step token contains control characters")
	}
	parts := strings.Split(token, ":")
	st := Step{Op: parts[0]}
	if st.Op == "" {
		return Step{}, errors.New("compact step op must not be empty")
	}
	if st.Op == "fault" {
		if len(parts) < 2 || parts[1] == "" {
			return Step{}, fmt.Errorf("compact fault step %q missing fault kind", token)
		}
		st.Kind = parts[1]
		switch st.Kind {
		case "truncate", "partial_write":
			if len(parts) >= 3 {
				if st.Kind == "partial_write" && len(parts) == 3 {
					st.At = parts[2]
				} else {
					st.Path = parts[2]
				}
			}
			if len(parts) >= 4 {
				n, err := strconv.Atoi(parts[3])
				if err != nil {
					return Step{}, fmt.Errorf("compact fault step %q invalid byte count %q", token, parts[3])
				}
				st.Bytes = n
			}
		case "readonly_dir":
			if len(parts) >= 3 {
				st.Path = parts[2]
			}
		case "timeout":
			if len(parts) >= 3 {
				n, err := strconv.Atoi(parts[2])
				if err != nil {
					return Step{}, fmt.Errorf("compact fault step %q invalid timeout %q", token, parts[2])
				}
				st.TimeoutMS = n
			}
		case "duplicate":
			if len(parts) >= 3 {
				n, err := strconv.Atoi(parts[2])
				if err != nil {
					return Step{}, fmt.Errorf("compact fault step %q invalid count %q", token, parts[2])
				}
				st.Count = n
			}
		default:
			if len(parts) >= 3 {
				st.At = parts[2]
			}
		}
	} else {
		if len(parts) >= 2 {
			st.Key = parts[1]
		}
		if len(parts) >= 3 {
			st.Value = parts[2]
		}
		if len(parts) >= 4 {
			g, err := strconv.ParseInt(parts[3], 10, 64)
			if err != nil {
				return Step{}, fmt.Errorf("compact step %q invalid generation %q", token, parts[3])
			}
			st.Generation = g
		}
	}
	if err := ValidateStep(st); err != nil {
		return Step{}, err
	}
	return st, nil
}

// ValidateStep checks step invariants and path safety.
func ValidateStep(st Step) error {
	if strings.TrimSpace(st.Op) == "" {
		return errors.New("step op must not be empty")
	}
	if hasControlChars(st.Op) || hasControlChars(st.Key) || hasControlChars(st.Kind) || hasControlChars(st.At) {
		return errors.New("step fields must not contain control characters")
	}
	if st.Path != "" {
		if err := ValidateRelativePath(st.Path); err != nil {
			return fmt.Errorf("invalid step path: %w", err)
		}
	}
	if st.Bytes < 0 {
		return fmt.Errorf("step bytes must be >= 0 (got %d)", st.Bytes)
	}
	if st.Count < 0 {
		return fmt.Errorf("step count must be >= 0 (got %d)", st.Count)
	}
	if st.TimeoutMS < 0 {
		return fmt.Errorf("step timeout_ms must be >= 0 (got %d)", st.TimeoutMS)
	}
	return nil
}

func parseTargetSpec(obj map[string]any) (*TargetSpec, error) {
	if err := checkAllowedKeys(obj, allowedTargetKeys, "target"); err != nil {
		return nil, err
	}
	t := &TargetSpec{}
	var err error
	if t.Path, _, err = optionalString(obj, "path"); err != nil {
		return nil, err
	}
	if t.Path != "" {
		if err := ValidateTargetPath(t.Path); err != nil {
			return nil, err
		}
	}
	if t.Mode, _, err = optionalString(obj, "mode"); err != nil {
		return nil, err
	}
	if t.Args, err = optionalStringSlice(obj, "args"); err != nil {
		return nil, err
	}
	return t, nil
}

func parseOracleSpec(obj map[string]any) (*OracleSpec, error) {
	if err := checkAllowedKeys(obj, allowedOracleKeys, "oracle"); err != nil {
		return nil, err
	}
	o := &OracleSpec{}
	var err error
	if o.Invariant, _, err = optionalString(obj, "invariant"); err != nil {
		return nil, err
	}
	if o.RequireFaultTriggered, _, err = optionalBool(obj, "require_fault_triggered"); err != nil {
		return nil, err
	}
	if rawA, ok := obj["assertions"]; ok && rawA != nil {
		arr, ok := rawA.([]any)
		if !ok {
			return nil, fmt.Errorf("oracle.assertions must be an array, got %T", rawA)
		}
		for i, elem := range arr {
			aObj, ok := elem.(map[string]any)
			if !ok {
				return nil, fmt.Errorf("oracle.assertions[%d] must be an object", i)
			}
			if err := checkAllowedKeys(aObj, allowedAssertionKeys, "oracle.assertion"); err != nil {
				return nil, err
			}
			a := Assertion{}
			if a.Name, _, err = optionalString(aObj, "name"); err != nil {
				return nil, err
			}
			if a.Metric, _, err = optionalString(aObj, "metric"); err != nil {
				return nil, err
			}
			if a.Fact, _, err = optionalString(aObj, "fact"); err != nil {
				return nil, err
			}
			if a.Op, _, err = optionalString(aObj, "op"); err != nil {
				return nil, err
			}
			if rawVal, exists := aObj["value"]; exists && rawVal != nil {
				a.Value, err = parseStrictFloat(rawVal, "value")
				if err != nil {
					return nil, err
				}
			}
			if a.Bool, _, err = optionalBool(aObj, "bool"); err != nil {
				return nil, err
			}
			o.Assertions = append(o.Assertions, a)
		}
	}
	return o, nil
}

func parseShrinkStats(obj map[string]any) (*ShrinkStats, error) {
	if err := checkAllowedKeys(obj, allowedShrinkKeys, "shrink"); err != nil {
		return nil, err
	}
	s := &ShrinkStats{}
	var err error
	if s.OriginalSteps, _, err = optionalInt(obj, "original_steps"); err != nil {
		return nil, err
	}
	if s.ShrunkSteps, _, err = optionalInt(obj, "shrunk_steps"); err != nil {
		return nil, err
	}
	if s.Evaluations, _, err = optionalInt(obj, "evaluations"); err != nil {
		return nil, err
	}
	if s.Reductions, _, err = optionalInt(obj, "reductions"); err != nil {
		return nil, err
	}
	if s.OneMinimal, _, err = optionalBool(obj, "one_minimal"); err != nil {
		return nil, err
	}
	return s, nil
}

// ValidateCassette checks structural, version, bound, and path-safety invariants on a Cassette.
func ValidateCassette(c *Cassette) error {
	if c == nil {
		return errors.New("cassette is nil")
	}
	if c.Schema != SchemaVersion1 {
		return fmt.Errorf("invalid cassette schema %d (expected %d)", c.Schema, SchemaVersion1)
	}
	if len(c.Steps) == 0 {
		return errors.New("cassette must contain at least 1 step")
	}
	if len(c.Steps) > MaxCassetteSteps {
		return fmt.Errorf("cassette exceeds maximum step count (%d > %d)", len(c.Steps), MaxCassetteSteps)
	}
	for i, st := range c.Steps {
		if err := ValidateStep(st); err != nil {
			return fmt.Errorf("steps[%d]: %w", i, err)
		}
	}
	if c.Target != nil && c.Target.Path != "" {
		if err := ValidateTargetPath(c.Target.Path); err != nil {
			return err
		}
	}
	return nil
}

// schema1Envelope is the minimal fault-cassette Schema 1 representation: {"schema":1,"steps":[...]}.
type schema1Envelope struct {
	Schema int    `json:"schema"`
	Steps  []Step `json:"steps"`
}

// ExportSchema1 converts any valid Cassette v1 into minimal fault-cassette Schema 1 JSON
// containing strictly {"schema":1,"steps":[...]}.
func ExportSchema1(c *Cassette) ([]byte, error) {
	if err := ValidateCassette(c); err != nil {
		return nil, err
	}
	env := schema1Envelope{
		Schema: SchemaVersion1,
		Steps:  c.Steps,
	}
	return json.MarshalIndent(env, "", "  ")
}

// MarshalCassette serializes a validated Cassette v1 to canonical indented JSON.
func MarshalCassette(c *Cassette) ([]byte, error) {
	if err := ValidateCassette(c); err != nil {
		return nil, err
	}
	return json.MarshalIndent(c, "", "  ")
}

// ParseObservation strictly decodes a post-run target observation document.
func ParseObservation(raw []byte) (*Observation, error) {
	obj, err := StrictParseObject(raw, MaxObsBytes)
	if err != nil {
		return nil, fmt.Errorf("observation parse error: %w", err)
	}
	if err := checkAllowedKeys(obj, allowedObservationKeys, "observation"); err != nil {
		return nil, err
	}
	ver, err := requireExactInt(obj, "schema")
	if err != nil {
		return nil, err
	}
	if ver != SchemaVersion1 {
		return nil, fmt.Errorf("unsupported observation schema %d (expected %d)", ver, SchemaVersion1)
	}
	kind, ok, err := optionalString(obj, "kind")
	if err != nil {
		return nil, err
	}
	if !ok || kind != "deeprel-observation" {
		return nil, fmt.Errorf("invalid observation kind %q (expected \"deeprel-observation\")", kind)
	}
	exercised, ok, err := optionalBool(obj, "exercised")
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, errors.New("observation missing required boolean field \"exercised\"")
	}
	obs := &Observation{
		Schema:    ver,
		Kind:      kind,
		Exercised: exercised,
	}
	if obs.Fixture, _, err = optionalString(obj, "fixture"); err != nil {
		return nil, err
	}
	if obs.Invariant, _, err = optionalString(obj, "invariant"); err != nil {
		return nil, err
	}
	if rawMetrics, exists := obj["metrics"]; exists && rawMetrics != nil {
		mObj, ok := rawMetrics.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("observation.metrics must be an object, got %T", rawMetrics)
		}
		obs.Metrics = make(map[string]float64, len(mObj))
		for k, v := range mObj {
			f, err := parseStrictFloat(v, "metrics."+k)
			if err != nil {
				return nil, err
			}
			obs.Metrics[k] = f
		}
	}
	if rawFacts, exists := obj["facts"]; exists && rawFacts != nil {
		fObj, ok := rawFacts.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("observation.facts must be an object, got %T", rawFacts)
		}
		obs.Facts = normalizeNumbers(fObj).(map[string]any)
	}
	return obs, nil
}

// normalizeNumbers converts json.Number values inside generic Facts maps into float64
// so downstream checks inspect uniform Go types.
func normalizeNumbers(v any) any {
	switch t := v.(type) {
	case json.Number:
		if f, err := t.Float64(); err == nil {
			return f
		}
		return t.String()
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, elem := range t {
			out[k] = normalizeNumbers(elem)
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, elem := range t {
			out[i] = normalizeNumbers(elem)
		}
		return out
	default:
		return v
	}
}
