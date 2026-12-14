package scan

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/travisjeffery/deeprel/internal/schema"
)

var (
	reConfigKV   = regexp.MustCompile(`^\s*["']?([A-Za-z0-9_.-]+)["']?\s*[:=]\s*(.+?)\s*,?\s*$`)
	reConfigWord = regexp.MustCompile(`^\s*([A-Za-z][A-Za-z0-9_.-]+)\s+([^\s#;]+)\s*$`)
)

func analyzeConfigFile(relPath, src string) []schema.Candidate {
	ext := strings.ToLower(filepath.Ext(relPath))
	baseLower := strings.ToLower(filepath.Base(relPath))
	// Skip non-runtime package/lock metadata manifests to keep signal high.
	switch baseLower {
	case "package-lock.json", "tsconfig.json", "jsconfig.json", "manifest.webmanifest":
		return nil
	}

	lines := strings.Split(src, "\n")
	var out []schema.Candidate
	hasAutoCommit := false
	autoResetEarliestLine := 0

	locAt := func(line int, sym string) schema.Location {
		return schema.Location{
			File:    relPath,
			Line:    line,
			Symbol:  sym,
			Snippet: lineSnippet(lines, line),
		}
	}

	for idx, rawLine := range lines {
		ln := idx + 1
		line := stripConfigComment(rawLine, ext)
		if line == "" {
			continue
		}
		key, val, ok := parseConfigLine(line, ext)
		if !ok {
			continue
		}
		kl := strings.ToLower(key)
		vl := strings.ToLower(strings.Trim(strings.TrimSpace(val), `"'`))

		// 1. Durability / fsync disabled -> partial-write-io-timeout
		switch {
		case (kl == "fsync" || kl == "synchronous_commit" || kl == "full_page_writes" || kl == "sync_writes" || kl == "wal_sync") &&
			(vl == "off" || vl == "false" || vl == "0" || vl == "no" || vl == "none"):
			out = append(out, schema.Candidate{
				Class:      schema.ClassPartialWriteIOTimeout,
				Title:      fmt.Sprintf("Durability protection disabled (%s=%s)", key, vl),
				Summary:    fmt.Sprintf("Configuration %s sets %s=%s, risking silent data loss or torn state after power loss or crash.", relPath, key, vl),
				Severity:   "high",
				Confidence: 0.90,
				Locations:  []schema.Location{locAt(ln, key)},
				Sources:    []string{"static"},
				Evidence:   []string{fmt.Sprintf("%s=%s disables crash durability", key, vl)},
			})
		case kl == "synchronous" && (vl == "off" || vl == "0"):
			out = append(out, schema.Candidate{
				Class:      schema.ClassPartialWriteIOTimeout,
				Title:      "Storage synchronous mode disabled",
				Summary:    fmt.Sprintf("Configuration %s sets synchronous=%s, risking database corruption on OS crash.", relPath, vl),
				Severity:   "high",
				Confidence: 0.88,
				Locations:  []schema.Location{locAt(ln, key)},
				Sources:    []string{"static"},
				Evidence:   []string{fmt.Sprintf("synchronous=%s disables sync barrier", vl)},
			})
		case (kl == "disable_fsync" || kl == "no_fsync") && (vl == "true" || vl == "on" || vl == "1" || vl == "yes"):
			out = append(out, schema.Candidate{
				Class:      schema.ClassPartialWriteIOTimeout,
				Title:      fmt.Sprintf("Explicit fsync disable (%s=%s)", key, vl),
				Summary:    fmt.Sprintf("Configuration %s enables %s=%s, bypassing durable disk flush guarantees.", relPath, key, vl),
				Severity:   "high",
				Confidence: 0.90,
				Locations:  []schema.Location{locAt(ln, key)},
				Sources:    []string{"static"},
				Evidence:   []string{fmt.Sprintf("%s=%s bypasses fsync", key, vl)},
			})
		case kl == "appendfsync" && vl == "no":
			out = append(out, schema.Candidate{
				Class:      schema.ClassPartialWriteIOTimeout,
				Title:      "Append-only log fsync disabled (appendfsync no)",
				Summary:    fmt.Sprintf("Configuration %s sets appendfsync=no, deferring durability solely to OS buffer flush.", relPath),
				Severity:   "high",
				Confidence: 0.86,
				Locations:  []schema.Location{locAt(ln, key)},
				Sources:    []string{"static"},
				Evidence:   []string{"appendfsync no disables explicit AOF fsync"},
			})
		}

		// 2. Zero or infinite timeout -> partial-write-io-timeout
		if isTimeoutConfigKey(kl) && isZeroOrInfiniteValue(vl) {
			out = append(out, schema.Candidate{
				Class:      schema.ClassPartialWriteIOTimeout,
				Title:      fmt.Sprintf("Unbounded timeout configuration (%s=%s)", key, vl),
				Summary:    fmt.Sprintf("Configuration %s sets %s=%s, disabling bounded wait/shutdown timeouts and risking indefinite hangs.", relPath, key, vl),
				Severity:   "medium",
				Confidence: 0.80,
				Locations:  []schema.Location{locAt(ln, key)},
				Sources:    []string{"static"},
				Evidence:   []string{fmt.Sprintf("%s=%s disables timeout bound", key, vl)},
			})
		}

		// 3. Unbounded retries or zero retry backoff -> non-idempotent-retry
		if (kl == "max_retries" || kl == "retries" || kl == "retry_limit") && (vl == "-1" || vl == "infinity" || vl == "unlimited") {
			out = append(out, schema.Candidate{
				Class:      schema.ClassNonIdempotentRetry,
				Title:      fmt.Sprintf("Unbounded retry configuration (%s=%s)", key, vl),
				Summary:    fmt.Sprintf("Configuration %s configures unbounded retries (%s=%s), amplifying duplicate side effects and retry storms.", relPath, key, vl),
				Severity:   "medium",
				Confidence: 0.82,
				Locations:  []schema.Location{locAt(ln, key)},
				Sources:    []string{"static"},
				Evidence:   []string{fmt.Sprintf("%s=%s permits unbounded retries", key, vl)},
			})
		} else if (kl == "retry_backoff" || kl == "retry_delay" || kl == "retry_interval" || kl == "backoff_ms") && isZeroDurationValue(vl) {
			out = append(out, schema.Candidate{
				Class:      schema.ClassNonIdempotentRetry,
				Title:      fmt.Sprintf("Zero retry backoff (%s=%s)", key, vl),
				Summary:    fmt.Sprintf("Configuration %s sets %s=%s, causing tight retry loops under transient failure.", relPath, key, vl),
				Severity:   "medium",
				Confidence: 0.78,
				Locations:  []schema.Location{locAt(ln, key)},
				Sources:    []string{"static"},
				Evidence:   []string{fmt.Sprintf("%s=%s disables retry backoff", key, vl)},
			})
		}

		// 4. Lease / fencing disabled -> lease-fence-regression
		switch {
		case (kl == "lease_ttl" || kl == "lock_ttl" || kl == "lease_timeout") && isZeroOrInfiniteValue(vl):
			out = append(out, schema.Candidate{
				Class:      schema.ClassLeaseFenceRegression,
				Title:      fmt.Sprintf("Disabled or unbounded lease TTL (%s=%s)", key, vl),
				Summary:    fmt.Sprintf("Configuration %s sets %s=%s, breaking lease expiration or fencing recovery.", relPath, key, vl),
				Severity:   "high",
				Confidence: 0.82,
				Locations:  []schema.Location{locAt(ln, key)},
				Sources:    []string{"static"},
				Evidence:   []string{fmt.Sprintf("%s=%s disables bounded lease expiration", key, vl)},
			})
		case (kl == "fencing" || kl == "check_generation" || kl == "monotonic_fence") && (vl == "false" || vl == "off" || vl == "0" || vl == "no"):
			out = append(out, schema.Candidate{
				Class:      schema.ClassLeaseFenceRegression,
				Title:      fmt.Sprintf("Monotonic fencing disabled (%s=%s)", key, vl),
				Summary:    fmt.Sprintf("Configuration %s disables fencing (%s=%s), permitting stale writers to mutate active state.", relPath, key, vl),
				Severity:   "high",
				Confidence: 0.88,
				Locations:  []schema.Location{locAt(ln, key)},
				Sources:    []string{"static"},
				Evidence:   []string{fmt.Sprintf("%s=%s disables lease/generation fencing", key, vl)},
			})
		case (kl == "disable_fencing" || kl == "skip_lock" || kl == "no_lock" || kl == "allow_stale_writes") && (vl == "true" || vl == "on" || vl == "1" || vl == "yes"):
			out = append(out, schema.Candidate{
				Class:      schema.ClassLeaseFenceRegression,
				Title:      fmt.Sprintf("Lock or stale-write protection bypassed (%s=%s)", key, vl),
				Summary:    fmt.Sprintf("Configuration %s enables %s=%s, exposing shared state to stale-owner corruption.", relPath, key, vl),
				Severity:   "high",
				Confidence: 0.86,
				Locations:  []schema.Location{locAt(ln, key)},
				Sources:    []string{"static"},
				Evidence:   []string{fmt.Sprintf("%s=%s bypasses lock/fence protection", key, vl)},
			})
		}

		// 5. Crash-after-side-effect / stale-restore-reopen config flags
		if kl == "ack_before_commit" && (vl == "true" || vl == "on" || vl == "1") {
			out = append(out, schema.Candidate{
				Class:      schema.ClassCrashAfterSideEffect,
				Title:      "Acknowledgment enabled before durable commit",
				Summary:    fmt.Sprintf("Configuration %s sets ack_before_commit=%s, risking silent loss or divergence on crash.", relPath, vl),
				Severity:   "high",
				Confidence: 0.86,
				Locations:  []schema.Location{locAt(ln, key)},
				Sources:    []string{"static"},
				Evidence:   []string{"ack_before_commit enabled"},
			})
		}
		if (kl == "enable_auto_commit" || kl == "auto_commit") && (vl == "true" || vl == "on" || vl == "1") {
			hasAutoCommit = true
		}
		if (kl == "auto_offset_reset" || kl == "reset_offset") && vl == "earliest" {
			autoResetEarliestLine = ln
		}
		if (kl == "auto_restore" || kl == "overwrite_on_restore") && (vl == "true" || vl == "on" || vl == "1") {
			out = append(out, schema.Candidate{
				Class:      schema.ClassStaleRestoreReopen,
				Title:      fmt.Sprintf("Unfenced automatic restore enabled (%s=%s)", key, vl),
				Summary:    fmt.Sprintf("Configuration %s enables %s=%s, risking silent regression of active generation/state on snapshot restore.", relPath, key, vl),
				Severity:   "medium",
				Confidence: 0.78,
				Locations:  []schema.Location{locAt(ln, key)},
				Sources:    []string{"static"},
				Evidence:   []string{fmt.Sprintf("%s=%s may restore stale state without epoch advance", key, vl)},
			})
		}
		if kl == "max_concurrency" || kl == "worker_concurrency" {
			if n, err := strconv.Atoi(vl); err == nil && n <= 0 {
				out = append(out, schema.Candidate{
					Class:      schema.ClassStateMachineRace,
					Title:      fmt.Sprintf("Unbounded worker concurrency (%s=%s)", key, vl),
					Summary:    fmt.Sprintf("Configuration %s sets %s=%s, disabling concurrency bounds and risking state contention/exhaustion.", relPath, key, vl),
					Severity:   "medium",
					Confidence: 0.76,
					Locations:  []schema.Location{locAt(ln, key)},
					Sources:    []string{"static"},
					Evidence:   []string{fmt.Sprintf("%s=%s allows unbounded concurrent workers", key, vl)},
				})
			}
		}
	}

	if hasAutoCommit && autoResetEarliestLine > 0 {
		out = append(out, schema.Candidate{
			Class:      schema.ClassStaleRestoreReopen,
			Title:      "Auto-commit paired with earliest offset reset risks replay/loss",
			Summary:    fmt.Sprintf("Configuration %s combines auto-commit with offset reset=earliest, risking stale replay or premature commit on consumer restart.", relPath),
			Severity:   "medium",
			Confidence: 0.78,
			Locations:  []schema.Location{locAt(autoResetEarliestLine, "auto_offset_reset")},
			Sources:    []string{"static"},
			Evidence:   []string{"enable_auto_commit=true combined with auto_offset_reset=earliest"},
		})
	}

	return out
}

func stripConfigComment(line, ext string) string {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" {
		return ""
	}
	if ext != ".json" {
		if strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, ";") || strings.HasPrefix(trimmed, "//") {
			return ""
		}
		// Strip unquoted trailing '#' comments.
		var quote byte
		for i := 0; i < len(trimmed); i++ {
			c := trimmed[i]
			if quote != 0 {
				if c == '\\' && i+1 < len(trimmed) {
					i++
					continue
				}
				if c == quote {
					quote = 0
				}
				continue
			}
			if c == '\'' || c == '"' {
				quote = c
				continue
			}
			if c == '#' {
				return strings.TrimSpace(trimmed[:i])
			}
		}
	}
	return trimmed
}

func parseConfigLine(line, ext string) (string, string, bool) {
	if m := reConfigKV.FindStringSubmatch(line); len(m) == 3 {
		v := strings.TrimSpace(m[2])
		if strings.HasPrefix(v, "{") || strings.HasPrefix(v, "[") {
			return "", "", false
		}
		return m[1], v, true
	}
	if ext == ".conf" {
		if m := reConfigWord.FindStringSubmatch(line); len(m) == 3 {
			return m[1], m[2], true
		}
	}
	return "", "", false
}

func isTimeoutConfigKey(kl string) bool {
	if strings.Contains(kl, "retry") || strings.Contains(kl, "backoff") || strings.Contains(kl, "lease") || strings.Contains(kl, "lock_ttl") {
		return false
	}
	for _, suf := range []string{"timeout", "timeout_ms", "timeout_s", "timeout_sec", "timeout_seconds", "deadline", "deadline_ms"} {
		if kl == suf || strings.HasSuffix(kl, "_"+suf) || strings.HasSuffix(kl, "."+suf) || strings.HasSuffix(kl, "-"+suf) {
			return true
		}
	}
	return false
}

func isZeroOrInfiniteValue(vl string) bool {
	switch vl {
	case "0", "0s", "0ms", "0m", "0h", "-1", "infinity", "inf", "none", "unlimited", "off", "false":
		return true
	default:
		return false
	}
}

func isZeroDurationValue(vl string) bool {
	switch vl {
	case "0", "0s", "0ms", "0m", "none", "off", "false":
		return true
	default:
		return false
	}
}
