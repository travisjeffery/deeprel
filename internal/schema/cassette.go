package schema

import (
	"encoding/base64"
	"encoding/hex"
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
		"url_path":   {},
		"bytes":      {},
		"offset":     {},
		"hex":        {},
		"base64":     {},
		"mask":       {},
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

// ValidateURLPath verifies that p is a safe absolute request path (leading '/', no scheme/host,
// no backslashes, no control characters, and no parent traversal segments).
func ValidateURLPath(p string) error {
	if p == "" {
		return errors.New("url path must not be empty")
	}
	if hasControlChars(p) {
		return fmt.Errorf("url path %q contains control characters or NUL bytes", p)
	}
	if !strings.HasPrefix(p, "/") {
		return fmt.Errorf("url path %q must start with '/'", p)
	}
	if strings.HasPrefix(p, "//") {
		return fmt.Errorf("url path %q must not start with '//'", p)
	}
	if strings.Contains(p, `\`) {
		return fmt.Errorf("url path %q must not contain backslashes", p)
	}
	pathPart := p
	if idx := strings.IndexAny(pathPart, "?#"); idx >= 0 {
		pathPart = pathPart[:idx]
	}
	if strings.Contains(pathPart, "://") {
		return fmt.Errorf("url path %q must be a request path, not a full URL", p)
	}
	for _, seg := range strings.Split(pathPart, "/") {
		if seg == ".." {
			return fmt.Errorf("url path %q must not contain parent traversal segments", p)
		}
	}
	return nil
}

// IsHTTPRequestOp reports whether a step op represents an HTTP request whose path may be a leading-'/' URL path.
func IsHTTPRequestOp(op string) bool {
	switch strings.ToLower(strings.TrimSpace(op)) {
	case "http", "request", "get", "post", "put", "patch", "delete", "head", "options", "health", "healthz":
		return true
	default:
		return false
	}
}

// DecodeOverwritePayload strictly decodes either a hex or base64 binary payload for fault:overwrite.
func DecodeOverwritePayload(hexStr, base64Str string) ([]byte, error) {
	hasHex := hexStr != ""
	hasB64 := base64Str != ""
	if !hasHex && !hasB64 {
		return nil, errors.New("overwrite fault requires non-empty hex or base64 payload")
	}
	if hasHex && hasB64 {
		return nil, errors.New("overwrite fault must specify either hex or base64, not both")
	}
	if hasHex {
		if hasControlChars(hexStr) {
			return nil, errors.New("overwrite hex payload contains control characters")
		}
		h := hexStr
		if strings.HasPrefix(h, "0x") || strings.HasPrefix(h, "0X") {
			h = h[2:]
		}
		if h == "" {
			return nil, errors.New("overwrite hex payload must not be empty")
		}
		data, err := hex.DecodeString(h)
		if err != nil {
			return nil, fmt.Errorf("invalid overwrite hex payload: %w", err)
		}
		if len(data) == 0 {
			return nil, errors.New("overwrite hex payload must decode to at least 1 byte")
		}
		if len(data) > MaxCassetteBytes {
			return nil, fmt.Errorf("overwrite payload exceeds maximum size (%d > %d bytes)", len(data), MaxCassetteBytes)
		}
		return data, nil
	}
	if hasControlChars(base64Str) {
		return nil, errors.New("overwrite base64 payload contains control characters")
	}
	data, err := base64.StdEncoding.DecodeString(base64Str)
	if err != nil {
		return nil, fmt.Errorf("invalid overwrite base64 payload: %w", err)
	}
	if len(data) == 0 {
		return nil, errors.New("overwrite base64 payload must decode to at least 1 byte")
	}
	if len(data) > MaxCassetteBytes {
		return nil, fmt.Errorf("overwrite payload exceeds maximum size (%d > %d bytes)", len(data), MaxCassetteBytes)
	}
	return data, nil
}

// ParseBitflipMask parses a non-zero single-byte XOR mask (decimal 1..255, hex 0x01..0xff, or binary 0b...).
func ParseBitflipMask(raw string) (byte, error) {
	if raw == "" {
		return 0, errors.New("bitflip fault requires non-empty mask")
	}
	if hasControlChars(raw) {
		return 0, errors.New("bitflip mask contains control characters")
	}
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, errors.New("bitflip fault requires non-empty mask")
	}
	if strings.HasPrefix(s, "-") {
		return 0, fmt.Errorf("bitflip mask %q out of range (must be 1..255)", raw)
	}
	var (
		v   uint64
		err error
	)
	switch {
	case strings.HasPrefix(s, "0x") || strings.HasPrefix(s, "0X"):
		v, err = strconv.ParseUint(s[2:], 16, 16)
	case strings.HasPrefix(s, "0b") || strings.HasPrefix(s, "0B"):
		v, err = strconv.ParseUint(s[2:], 2, 16)
	default:
		v, err = strconv.ParseUint(s, 10, 16)
	}
	if err != nil {
		return 0, fmt.Errorf("invalid bitflip mask %q (expected 1..255 or 0x01..0xff)", raw)
	}
	if v == 0 || v > 0xff {
		return 0, fmt.Errorf("bitflip mask %q out of range (must be 1..255 / 0x01..0xff)", raw)
	}
	return byte(v), nil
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
		if err := ValidateCassette(c); err != nil {
			return nil, err
		}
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
		if st.URLPath, _, err = optionalString(v, "url_path"); err != nil {
			return Step{}, err
		}
		if st.Bytes, _, err = optionalInt(v, "bytes"); err != nil {
			return Step{}, err
		}
		if st.Offset, _, err = optionalInt64(v, "offset"); err != nil {
			return Step{}, err
		}
		if st.Hex, _, err = optionalString(v, "hex"); err != nil {
			return Step{}, err
		}
		if st.Base64, _, err = optionalString(v, "base64"); err != nil {
			return Step{}, err
		}
		if rawMask, exists := v["mask"]; exists && rawMask != nil {
			switch mv := rawMask.(type) {
			case string:
				st.Mask = mv
			case json.Number:
				n, err := parseStrictInt64(mv, "mask")
				if err != nil {
					return Step{}, err
				}
				if n < 1 || n > 255 {
					return Step{}, fmt.Errorf("field \"mask\" out of range (must be 1..255, got %d)", n)
				}
				st.Mask = fmt.Sprintf("0x%02x", n)
			default:
				return Step{}, fmt.Errorf("field \"mask\" must be a string or integer, got %T", rawMask)
			}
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
		case "overwrite":
			if len(parts) < 5 {
				return Step{}, fmt.Errorf("compact overwrite fault %q requires path, offset, and hex/base64 payload", token)
			}
			st.Path = parts[2]
			off, err := strconv.ParseInt(parts[3], 10, 64)
			if err != nil {
				return Step{}, fmt.Errorf("compact overwrite fault %q invalid offset %q", token, parts[3])
			}
			st.Offset = off
			if len(parts) == 5 {
				st.Hex = parts[4]
			} else if len(parts) == 6 && parts[4] == "hex" {
				st.Hex = parts[5]
			} else if len(parts) == 6 && parts[4] == "base64" {
				st.Base64 = parts[5]
			} else {
				return Step{}, fmt.Errorf("compact overwrite fault %q has invalid encoding spec", token)
			}
		case "bitflip":
			if len(parts) != 5 {
				return Step{}, fmt.Errorf("compact bitflip fault %q requires path, offset, and mask", token)
			}
			st.Path = parts[2]
			off, err := strconv.ParseInt(parts[3], 10, 64)
			if err != nil {
				return Step{}, fmt.Errorf("compact bitflip fault %q invalid offset %q", token, parts[3])
			}
			st.Offset = off
			st.Mask = parts[4]
		case "readonly_dir", "writable_dir", "stale_socket", "stale_lock":
			if len(parts) >= 3 {
				st.Path = parts[2]
			}
			if st.Kind == "stale_lock" && len(parts) >= 4 {
				st.Value = strings.Join(parts[3:], ":")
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
		case "sigkill_node", "isolate_node":
			if len(parts) >= 3 {
				st.Key = parts[2]
			}
		case "block_pair":
			if len(parts) >= 3 {
				st.Key = parts[2]
			}
			if len(parts) >= 4 {
				st.Value = parts[3]
			}
		case "drop_next_conn":
			if len(parts) == 3 {
				st.Key = parts[2]
			} else if len(parts) >= 4 {
				st.Key = parts[2]
				st.Value = parts[3]
			}
			if len(parts) >= 5 {
				n, err := strconv.Atoi(parts[4])
				if err != nil {
					return Step{}, fmt.Errorf("compact drop_next_conn fault %q invalid count %q", token, parts[4])
				}
				st.Count = n
			}
		case "delay":
			if len(parts) == 4 {
				st.Key = parts[2]
				n, err := strconv.Atoi(parts[3])
				if err != nil {
					return Step{}, fmt.Errorf("compact delay fault %q invalid timeout_ms %q", token, parts[3])
				}
				st.TimeoutMS = n
			} else if len(parts) >= 5 {
				st.Key = parts[2]
				st.Value = parts[3]
				n, err := strconv.Atoi(parts[4])
				if err != nil {
					return Step{}, fmt.Errorf("compact delay fault %q invalid timeout_ms %q", token, parts[4])
				}
				st.TimeoutMS = n
			} else if len(parts) == 3 {
				st.Key = parts[2]
			}
		case "heal_all":
			// No extra fields required.
		case "http_timeout":
			if len(parts) == 3 {
				if n, err := strconv.Atoi(parts[2]); err == nil {
					st.TimeoutMS = n
				} else {
					st.At = parts[2]
				}
			} else if len(parts) >= 4 {
				st.At = parts[2]
				n, err := strconv.Atoi(parts[3])
				if err != nil {
					return Step{}, fmt.Errorf("compact http_timeout fault %q invalid timeout_ms %q", token, parts[3])
				}
				st.TimeoutMS = n
			}
		case "http_body_drop":
			if len(parts) == 3 {
				if n, err := strconv.Atoi(parts[2]); err == nil {
					st.Bytes = n
				} else {
					st.At = parts[2]
				}
			} else if len(parts) >= 4 {
				st.At = parts[2]
				n, err := strconv.Atoi(parts[3])
				if err != nil {
					return Step{}, fmt.Errorf("compact http_body_drop fault %q invalid bytes %q", token, parts[3])
				}
				st.Bytes = n
			}
		case "http_redirect", "sql_error", "sql_lock_timeout", "sql_stale_tx", "ctx_cancel", "ctx_deadline":
			if len(parts) >= 3 {
				st.At = parts[2]
			}
			if len(parts) >= 4 {
				if st.Kind == "ctx_deadline" || st.Kind == "ctx_cancel" || st.Kind == "sql_lock_timeout" {
					if n, err := strconv.Atoi(parts[3]); err == nil {
						st.TimeoutMS = n
					} else {
						st.Value = strings.Join(parts[3:], ":")
					}
				} else {
					st.Value = strings.Join(parts[3:], ":")
				}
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
	if hasControlChars(st.Op) || hasControlChars(st.Key) || hasControlChars(st.Kind) || hasControlChars(st.At) ||
		hasControlChars(st.Hex) || hasControlChars(st.Base64) || hasControlChars(st.Mask) {
		return errors.New("step fields must not contain control characters")
	}
	if st.URLPath != "" {
		if st.Op == "fault" {
			return errors.New("fault steps must use relative filesystem \"path\", not \"url_path\"")
		}
		if err := ValidateURLPath(st.URLPath); err != nil {
			return fmt.Errorf("invalid step url_path: %w", err)
		}
	}
	if st.Path != "" {
		isHTTPPath := st.Op != "fault" && strings.HasPrefix(st.Path, "/") &&
			(IsHTTPRequestOp(st.Op) || strings.TrimSpace(st.Args["method"]) != "")
		if isHTTPPath {
			if err := ValidateURLPath(st.Path); err != nil {
				return fmt.Errorf("invalid step url path: %w", err)
			}
		} else {
			if err := ValidateRelativePath(st.Path); err != nil {
				return fmt.Errorf("invalid step path: %w", err)
			}
		}
	}
	if st.Bytes < 0 {
		return fmt.Errorf("step bytes must be >= 0 (got %d)", st.Bytes)
	}
	if st.Offset < 0 {
		return fmt.Errorf("step offset must be >= 0 (got %d)", st.Offset)
	}
	if st.Count < 0 {
		return fmt.Errorf("step count must be >= 0 (got %d)", st.Count)
	}
	if st.Count > MaxCassetteSteps {
		return fmt.Errorf("step count exceeds maximum (%d > %d)", st.Count, MaxCassetteSteps)
	}
	if st.TimeoutMS < 0 {
		return fmt.Errorf("step timeout_ms must be >= 0 (got %d)", st.TimeoutMS)
	}
	if st.Op == "fault" && st.Kind == "overwrite" {
		if _, err := DecodeOverwritePayload(st.Hex, st.Base64); err != nil {
			return err
		}
	} else if st.Hex != "" || st.Base64 != "" {
		return errors.New("step fields \"hex\" and \"base64\" are only valid on fault:overwrite steps")
	}
	if st.Op == "fault" && st.Kind == "bitflip" {
		if _, err := ParseBitflipMask(st.Mask); err != nil {
			return err
		}
	} else if st.Mask != "" {
		return errors.New("step field \"mask\" is only valid on fault:bitflip steps")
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
	var reqSet bool
	if o.RequireFaultTriggered, reqSet, err = optionalBool(obj, "require_fault_triggered"); err != nil {
		return nil, err
	}
	o.RequireFaultTriggeredSet = reqSet
	if rawA, ok := obj["assertions"]; ok && rawA != nil {
		arr, ok := rawA.([]any)
		if !ok {
			return nil, fmt.Errorf("oracle.assertions must be an array, got %T", rawA)
		}
		o.Assertions = make([]Assertion, 0, len(arr))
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
	expandedSteps := 0
	for i, st := range c.Steps {
		if err := ValidateStep(st); err != nil {
			return fmt.Errorf("steps[%d]: %w", i, err)
		}
		if st.Op == "fault" && st.Kind == "duplicate" {
			reps := st.Count
			if reps <= 0 {
				reps = 1
			}
			expandedSteps += reps
		} else {
			expandedSteps++
		}
		if expandedSteps > MaxCassetteSteps {
			return fmt.Errorf("expanded step count exceeds maximum (%d > %d)", expandedSteps, MaxCassetteSteps)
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
	return parseObservationObject(obj)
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
