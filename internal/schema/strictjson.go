package schema

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"unicode/utf8"
)

// StrictParseObject decodes a JSON document into a map[string]any while enforcing:
//   - bounded byte size (1..maxBytes)
//   - strict UTF-8 validity (no silent replacement)
//   - unique exact case-sensitive keys in every nested object
//   - bounded nesting depth (<= MaxJSONDepth)
//   - no trailing tokens after the root object
func StrictParseObject(raw []byte, maxBytes int) (map[string]any, error) {
	if len(raw) == 0 {
		return nil, errors.New("empty JSON input")
	}
	if maxBytes > 0 && len(raw) > maxBytes {
		return nil, fmt.Errorf("JSON payload exceeds maximum size of %d bytes (got %d)", maxBytes, len(raw))
	}
	if !utf8.Valid(raw) {
		return nil, errors.New("JSON payload contains invalid UTF-8 bytes")
	}

	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()

	val, err := parseStrictValue(dec, 0)
	if err != nil {
		return nil, err
	}
	// Ensure no trailing non-whitespace tokens remain.
	if extra, err := dec.Token(); err != io.EOF {
		if err != nil {
			return nil, fmt.Errorf("trailing invalid JSON content: %w", err)
		}
		return nil, fmt.Errorf("unexpected trailing JSON token: %v", extra)
	}

	obj, ok := val.(map[string]any)
	if !ok {
		return nil, errors.New("JSON root must be an object")
	}
	return obj, nil
}

func parseStrictValue(dec *json.Decoder, depth int) (any, error) {
	if depth > MaxJSONDepth {
		return nil, fmt.Errorf("JSON nesting depth exceeds maximum (%d)", MaxJSONDepth)
	}
	tok, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("invalid JSON: %w", err)
	}
	return parseStrictToken(dec, tok, depth)
}

func parseStrictToken(dec *json.Decoder, tok json.Token, depth int) (any, error) {
	switch t := tok.(type) {
	case json.Delim:
		switch t {
		case '{':
			if depth+1 > MaxJSONDepth {
				return nil, fmt.Errorf("JSON nesting depth exceeds maximum (%d)", MaxJSONDepth)
			}
			obj := make(map[string]any)
			seen := make(map[string]struct{})
			for dec.More() {
				keyTok, err := dec.Token()
				if err != nil {
					return nil, fmt.Errorf("invalid JSON object key: %w", err)
				}
				key, ok := keyTok.(string)
				if !ok {
					return nil, fmt.Errorf("JSON object key must be string, got %T", keyTok)
				}
				if _, dup := seen[key]; dup {
					return nil, fmt.Errorf("duplicate JSON key %q", key)
				}
				seen[key] = struct{}{}
				val, err := parseStrictValue(dec, depth+1)
				if err != nil {
					return nil, err
				}
				obj[key] = val
			}
			endTok, err := dec.Token()
			if err != nil {
				return nil, fmt.Errorf("unterminated JSON object: %w", err)
			}
			if endTok != json.Delim('}') {
				return nil, fmt.Errorf("expected '}', got %v", endTok)
			}
			return obj, nil

		case '[':
			if depth+1 > MaxJSONDepth {
				return nil, fmt.Errorf("JSON nesting depth exceeds maximum (%d)", MaxJSONDepth)
			}
			var arr []any
			for dec.More() {
				elem, err := parseStrictValue(dec, depth+1)
				if err != nil {
					return nil, err
				}
				arr = append(arr, elem)
			}
			endTok, err := dec.Token()
			if err != nil {
				return nil, fmt.Errorf("unterminated JSON array: %w", err)
			}
			if endTok != json.Delim(']') {
				return nil, fmt.Errorf("expected ']', got %v", endTok)
			}
			if arr == nil {
				arr = []any{}
			}
			return arr, nil

		default:
			return nil, fmt.Errorf("unexpected JSON delimiter %q", t)
		}
	case string, bool, json.Number, nil:
		return t, nil
	default:
		return nil, fmt.Errorf("unexpected JSON token %T", tok)
	}
}

func checkAllowedKeys(obj map[string]any, allowed map[string]struct{}, context string) error {
	for k := range obj {
		if _, ok := allowed[k]; !ok {
			return fmt.Errorf("unknown field %q in %s", k, context)
		}
	}
	return nil
}

func requireExactInt(obj map[string]any, key string) (int, error) {
	v, ok := obj[key]
	if !ok {
		return 0, fmt.Errorf("missing required field %q", key)
	}
	return parseStrictInt(v, key)
}

func optionalInt(obj map[string]any, key string) (int, bool, error) {
	v, ok := obj[key]
	if !ok || v == nil {
		return 0, false, nil
	}
	n, err := parseStrictInt(v, key)
	return n, true, err
}

func optionalInt64(obj map[string]any, key string) (int64, bool, error) {
	v, ok := obj[key]
	if !ok || v == nil {
		return 0, false, nil
	}
	n, err := parseStrictInt64(v, key)
	return n, true, err
}

func parseStrictInt(v any, field string) (int, error) {
	n64, err := parseStrictInt64(v, field)
	if err != nil {
		return 0, err
	}
	return int(n64), nil
}

func parseStrictInt64(v any, field string) (int64, error) {
	num, ok := v.(json.Number)
	if !ok {
		return 0, fmt.Errorf("field %q must be an integer, got %T", field, v)
	}
	s := num.String()
	if strings.ContainsAny(s, ".eE") {
		return 0, fmt.Errorf("field %q must be an exact integer, got %q", field, s)
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("field %q invalid integer %q: %w", field, s, err)
	}
	return n, nil
}

func parseStrictFloat(v any, field string) (float64, error) {
	num, ok := v.(json.Number)
	if !ok {
		return 0, fmt.Errorf("field %q must be a number, got %T", field, v)
	}
	f, err := num.Float64()
	if err != nil {
		return 0, fmt.Errorf("field %q invalid number: %w", field, err)
	}
	return f, nil
}

func optionalString(obj map[string]any, key string) (string, bool, error) {
	v, ok := obj[key]
	if !ok || v == nil {
		return "", false, nil
	}
	s, ok := v.(string)
	if !ok {
		return "", false, fmt.Errorf("field %q must be a string, got %T", key, v)
	}
	return s, true, nil
}

func optionalBool(obj map[string]any, key string) (bool, bool, error) {
	v, ok := obj[key]
	if !ok || v == nil {
		return false, false, nil
	}
	b, ok := v.(bool)
	if !ok {
		return false, false, fmt.Errorf("field %q must be a boolean, got %T", key, v)
	}
	return b, true, nil
}

func optionalStringMap(obj map[string]any, key string) (map[string]string, error) {
	v, ok := obj[key]
	if !ok || v == nil {
		return nil, nil
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("field %q must be an object, got %T", key, v)
	}
	out := make(map[string]string, len(m))
	for k, rawVal := range m {
		s, ok := rawVal.(string)
		if !ok {
			return nil, fmt.Errorf("field %q[%q] must be a string, got %T", key, k, rawVal)
		}
		out[k] = s
	}
	return out, nil
}

func optionalStringSlice(obj map[string]any, key string) ([]string, error) {
	v, ok := obj[key]
	if !ok || v == nil {
		return nil, nil
	}
	arr, ok := v.([]any)
	if !ok {
		return nil, fmt.Errorf("field %q must be an array, got %T", key, v)
	}
	out := make([]string, 0, len(arr))
	for i, elem := range arr {
		s, ok := elem.(string)
		if !ok {
			return nil, fmt.Errorf("field %q[%d] must be a string, got %T", key, i, elem)
		}
		out = append(out, s)
	}
	return out, nil
}
