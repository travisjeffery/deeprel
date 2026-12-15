package scan

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/travisjeffery/deeprel/internal/schema"
)

type rustFuncScope struct {
	name      string
	symbol    string
	startLine int
	endLine   int
	body      string
	bodyLower string
	block     string
	blockLow  string
}

var (
	reRustFnDecl       = regexp.MustCompile(`^\s*(?:pub(?:\s*\([^)]*\))?\s+)?(?:default\s+)?(?:const\s+)?(?:async\s+)?(?:unsafe\s+)?(?:extern\s+(?:"[^"]*"\s+)?)?fn\s+([A-Za-z_][A-Za-z0-9_]*)\b`)
	reRustImplDecl     = regexp.MustCompile(`^\s*(?:unsafe\s+)?impl(?:<[^>]*>)?\s+(?:[A-Za-z0-9_:<>]+\s+for\s+)?([A-Za-z_][A-Za-z0-9_]*)`)
	reRustTestAttr     = regexp.MustCompile(`^\s*#\[\s*(?:cfg\(\s*test\s*\)|cfg\(\s*all\([^()]*\btest\b[^()]*\)\s*\)|(?:(?:tokio|async_std|actix_rt)::)?test\b|(?:rstest::)?rstest\b)`)
	reRustFSWrite      = regexp.MustCompile(`\bfs::write\s*\(`)
	reRustFSRename     = regexp.MustCompile(`\bfs::rename\s*\(`)
	reRustSetLen       = regexp.MustCompile(`\.set_len\s*\(`)
	reRustUnwrapExpect = regexp.MustCompile(`\.(?:unwrap\(\s*\)|expect\s*\()`)
	reRustFileWrite    = regexp.MustCompile(`\.(?:write|write_all|write_vectored|write_at)\s*\(`)
	reRustStateAssign  = regexp.MustCompile(`\b(?:self\.)?(?:term|epoch|generation|current_term|leader_id|cursor|offset|last_applied|commit_index|high_water)\s*=\s*[^=]`)
	reRustSyncCall     = regexp.MustCompile(`\b(?:sync_dir|fsync_dir|dir_sync|fsync|fdatasync)\s*\(`)
	reRustDirSyncCall  = regexp.MustCompile(`\b(?:sync_dir|fsync_dir|dir_sync)\s*\(`)
	reRustIntConstDecl = regexp.MustCompile(`^\s*(?:pub(?:\s*\([^)]*\))?\s+)?const\s+([A-Z_][A-Z0-9_]*)\s*:\s*(?:usize|u8|u16|u32|u64|u128|isize|i32|i64)\s*=\s*([0-9][0-9_]*|0x[0-9a-fA-F_]+)\s*;`)
)

func analyzeRustFile(relPath, src string) []schema.Candidate {
	noComments := stripRustCommentsPreserveLines(src)
	meta := scanRustLineMeta(noComments)
	clean := maskRustTestBlocks(noComments, meta)
	cleanMeta := scanRustLineMeta(clean)
	origLines := strings.Split(src, "\n")
	cleanLines := strings.Split(clean, "\n")
	intConsts := extractRustIntConsts(cleanLines)

	scopes := extractRustFunctions(cleanLines, cleanMeta)
	if len(scopes) == 0 {
		return nil
	}

	var out []schema.Candidate
	isInnermostForLine := func(sc rustFuncScope, line int) bool {
		if line <= 0 {
			return true
		}
		scSpan := sc.endLine - sc.startLine
		for _, other := range scopes {
			if other.startLine == sc.startLine && other.endLine == sc.endLine {
				continue
			}
			if other.startLine <= line && line <= other.endLine {
				if (other.endLine - other.startLine) < scSpan {
					return false
				}
			}
		}
		return true
	}

	for _, sc := range scopes {
		fnLower := strings.ToLower(sc.name)

		locAt := func(line int) schema.Location {
			if line < 1 || line > len(origLines) {
				line = sc.startLine
			}
			return schema.Location{
				File:    relPath,
				Line:    line,
				Symbol:  sc.symbol,
				Snippet: lineSnippet(origLines, line),
			}
		}

		hasSync := strings.Contains(sc.block, ".sync_all(") ||
			strings.Contains(sc.block, ".sync_data(") ||
			reRustSyncCall.MatchString(sc.blockLow)
		hasRename := reRustFSRename.MatchString(sc.block) || strings.Contains(sc.block, ".persist(")
		durableHint := rustDurableHint(strings.ToLower(sc.symbol), sc.bodyLower)

		// 1. partial-write-io-timeout: fs::write without atomic rename or fsync.
		if reRustFSWrite.MatchString(sc.body) && !hasRename && !hasSync && durableHint {
			wLine := findRegexLine(cleanLines, sc.startLine, sc.endLine, reRustFSWrite)
			if wLine > 0 && isInnermostForLine(sc, wLine) && !rustLineLooksNonDurableTemp(cleanLines[wLine-1]) {
				out = append(out, schema.Candidate{
					Class:      schema.ClassPartialWriteIOTimeout,
					Title:      "Non-atomic fs::write on durable file without sync or atomic rename",
					Summary:    fmt.Sprintf("Function %s calls fs::write directly without temp-file + sync_all/sync_data + rename, risking torn or lost writes on crash.", sc.symbol),
					Severity:   "high",
					Confidence: 0.80,
					Locations:  []schema.Location{locAt(wLine)},
					Sources:    []string{"static"},
					Evidence:   []string{"fs::write without sync_all/sync_data or atomic rename"},
				})
			}
		}

		// 2. partial-write-io-timeout: File::create / OpenOptions write without sync_all/sync_data.
		opensWritable := strings.Contains(sc.body, "File::create(") ||
			(strings.Contains(sc.body, "OpenOptions::new()") &&
				(strings.Contains(sc.body, ".write(true)") || strings.Contains(sc.body, ".append(true)") || strings.Contains(sc.body, ".truncate(true)")))
		if opensWritable && reRustFileWrite.MatchString(sc.body) && !hasSync && !hasRename && durableHint {
			wLine := findRegexLine(cleanLines, sc.startLine, sc.endLine, reRustFileWrite)
			if wLine > 0 && isInnermostForLine(sc, wLine) && !rustLineLooksNonDurableTemp(cleanLines[wLine-1]) {
				out = append(out, schema.Candidate{
					Class:      schema.ClassPartialWriteIOTimeout,
					Title:      "File write lacks sync_all/sync_data durability barrier",
					Summary:    fmt.Sprintf("Function %s writes to a file handle without calling sync_all() or sync_data(), leaving committed data vulnerable to power-loss or crash loss.", sc.symbol),
					Severity:   "medium",
					Confidence: 0.76,
					Locations:  []schema.Location{locAt(wLine)},
					Sources:    []string{"static"},
					Evidence:   []string{"File::create/OpenOptions write without sync_all or sync_data"},
				})
			}
		}

		// 3. partial-write-io-timeout: fs::rename without parent directory sync.
		if reRustFSRename.MatchString(sc.block) && !rustHasDirSync(sc.block, sc.blockLow) {
			rLine := findRegexLine(cleanLines, sc.startLine, sc.endLine, reRustFSRename)
			if rLine > 0 && isInnermostForLine(sc, rLine) {
				out = append(out, schema.Candidate{
					Class:      schema.ClassPartialWriteIOTimeout,
					Title:      "fs::rename lacks parent directory sync_all barrier",
					Summary:    fmt.Sprintf("Function %s calls fs::rename without fsyncing the parent directory, allowing the renamed entry to vanish after a sudden crash or power loss.", sc.symbol),
					Severity:   "medium",
					Confidence: 0.74,
					Locations:  []schema.Location{locAt(rLine)},
					Sources:    []string{"static"},
					Evidence:   []string{"fs::rename without parent directory sync_all / sync_dir"},
				})
			}
		}

		// 4. partial-write-io-timeout: set_len without sync_all/sync_data.
		if reRustSetLen.MatchString(sc.body) && !hasSync {
			sLine := findRegexLine(cleanLines, sc.startLine, sc.endLine, reRustSetLen)
			if sLine > 0 && isInnermostForLine(sc, sLine) {
				out = append(out, schema.Candidate{
					Class:      schema.ClassPartialWriteIOTimeout,
					Title:      "File set_len truncate/preallocate lacks sync_all/sync_data",
					Summary:    fmt.Sprintf("Function %s calls set_len() without syncing file metadata/data, risking torn size metadata across crashes.", sc.symbol),
					Severity:   "medium",
					Confidence: 0.78,
					Locations:  []schema.Location{locAt(sLine)},
					Sources:    []string{"static"},
					Evidence:   []string{"set_len() without sync_all or sync_data"},
				})
			}
		}

		// 5. partial-write-io-timeout: Unchecked unwrap()/expect() on disk/IO or recovery paths.
		if uLine, detail, severity, hit := findRustUncheckedIORecoveryUnwrap(cleanLines, sc, fnLower, intConsts); hit && isInnermostForLine(sc, uLine) {
			out = append(out, schema.Candidate{
				Class:      schema.ClassPartialWriteIOTimeout,
				Title:      "Unchecked unwrap/expect on disk I/O or recovery path",
				Summary:    fmt.Sprintf("Function %s %s; a torn write, truncated file, or corrupted on-disk record will panic instead of recovering cleanly.", sc.symbol, detail),
				Severity:   severity,
				Confidence: 0.77,
				Locations:  []schema.Location{locAt(uLine)},
				Sources:    []string{"static"},
				Evidence:   []string{detail},
			})
		}

		// 6. crash-after-side-effect: external send/publish precedes local durable persist/commit.
		if extLine, persLine, hit := findRustSideEffectBeforePersist(cleanLines, sc, fnLower); hit && isInnermostForLine(sc, extLine) {
			out = append(out, schema.Candidate{
				Class:      schema.ClassCrashAfterSideEffect,
				Title:      "External side effect precedes durable local state persistence",
				Summary:    fmt.Sprintf("Function %s emits an external send/publish (line %d) before durable local persistence (line %d) without staged intent or reconciliation.", sc.symbol, extLine, persLine),
				Severity:   "high",
				Confidence: 0.74,
				Locations:  []schema.Location{locAt(extLine)},
				Sources:    []string{"static"},
				Evidence:   []string{fmt.Sprintf("external side effect at line %d precedes local persistence at line %d", extLine, persLine)},
			})
		}

		// 7. stale-restore-reopen: restore/reload/recover overwrites epoch/term/offset without monotonic guard.
		isRestoreLike := strings.Contains(fnLower, "restore") ||
			strings.Contains(fnLower, "reload") ||
			strings.Contains(fnLower, "reopen") ||
			strings.Contains(fnLower, "recover")
		if isRestoreLike {
			if aLine := findRegexLine(cleanLines, sc.startLine, sc.endLine, reRustStateAssign); aLine > 0 && isInnermostForLine(sc, aLine) {
				hasMonotonic := strings.Contains(sc.bodyLower, ".max(") ||
					strings.Contains(sc.bodyLower, "std::cmp::max") ||
					strings.Contains(sc.bodyLower, "high_water") ||
					strings.Contains(sc.bodyLower, "witness") ||
					strings.Contains(sc.bodyLower, "fence") ||
					strings.Contains(sc.body, "< ") ||
					strings.Contains(sc.body, "<= ") ||
					strings.Contains(sc.body, "> ") ||
					strings.Contains(sc.body, ">= ")
				if !hasMonotonic {
					out = append(out, schema.Candidate{
						Class:      schema.ClassStaleRestoreReopen,
						Title:      "Restore/recovery overwrites term, generation, or offset without monotonic guard",
						Summary:    fmt.Sprintf("Function %s assigns durable term/generation/offset state without a visible monotonic high-water comparison.", sc.symbol),
						Severity:   "medium",
						Confidence: 0.72,
						Locations:  []schema.Location{locAt(aLine)},
						Sources:    []string{"static"},
						Evidence:   []string{"unconditional term/generation/offset assignment in restore/recovery path"},
					})
				}
			}
		}

		// 8. non-idempotent-retry: retry loop wrapping mutating/external call without idempotency key.
		hasLoop := strings.Contains(sc.body, "loop {") || strings.Contains(sc.body, "while ") || strings.Contains(sc.body, "for ")
		hasBackoff := strings.Contains(sc.bodyLower, "sleep(") || strings.Contains(sc.bodyLower, "backoff")
		hasMutCall := strings.Contains(sc.bodyLower, ".post(") ||
			strings.Contains(sc.bodyLower, "publish(") ||
			strings.Contains(sc.bodyLower, "deliver(") ||
			strings.Contains(sc.bodyLower, "dispatch(") ||
			strings.Contains(sc.bodyLower, "append(")
		hasIdem := strings.Contains(sc.bodyLower, "idempoten") ||
			strings.Contains(sc.bodyLower, "dedup") ||
			strings.Contains(sc.bodyLower, "request_id") ||
			strings.Contains(sc.bodyLower, "producer_id") ||
			strings.Contains(sc.bodyLower, "sequence") ||
			strings.Contains(sc.bodyLower, "already_seen")
		if hasLoop && hasBackoff && hasMutCall && !hasIdem && !strings.Contains(fnLower, "read") && !strings.Contains(fnLower, "get") {
			bLine := findSubstringLine(cleanLines, sc.startLine, sc.endLine, "sleep(")
			if bLine == 0 {
				bLine = sc.startLine
			}
			if isInnermostForLine(sc, bLine) {
				out = append(out, schema.Candidate{
					Class:      schema.ClassNonIdempotentRetry,
					Title:      "Retry loop performs mutating/external operation without idempotency guard",
					Summary:    fmt.Sprintf("Function %s retries a mutating or external operation inside a sleep/backoff loop without a visible idempotency or deduplication guard.", sc.symbol),
					Severity:   "medium",
					Confidence: 0.72,
					Locations:  []schema.Location{locAt(bLine)},
					Sources:    []string{"static"},
					Evidence:   []string{"retry/backoff loop around mutating call without idempotency guard"},
				})
			}
		}
	}

	return out
}

func rustDurableHint(symLower, bodyLower string) bool {
	for _, kw := range []string{
		"state", "store", "log", "segment", "index", "wal", "raft", "meta",
		"header", "journal", "block", "superblock", "catalog",
		"checkpoint", "snapshot", "config", "ledger", "outbox", "manifest",
		"lock", "pid", "commit", "persist", "save", "flush", "append",
		"compact", "rotate", "recover", "seal", "vote", "term", "record",
		".json", ".toml", ".yaml", ".yml", ".log", ".index", ".wal", ".bin", ".dat", ".state",
	} {
		if strings.Contains(symLower, kw) || strings.Contains(bodyLower, kw) {
			return true
		}
	}
	return false
}

func rustLineLooksNonDurableTemp(line string) bool {
	low := strings.ToLower(line)
	return strings.Contains(low, ".md") || strings.Contains(low, ".txt") ||
		strings.Contains(low, ".html") || strings.Contains(low, ".tmp") ||
		strings.Contains(low, "temp_dir") || strings.Contains(low, "tempfile")
}

func rustHasDirSync(block, blockLower string) bool {
	if reRustDirSyncCall.MatchString(blockLower) {
		return true
	}
	if strings.Contains(block, ".sync_all(") {
		if strings.Contains(blockLower, "parent") || strings.Contains(blockLower, "dir") {
			return true
		}
	}
	return false
}

func findRustUncheckedIORecoveryUnwrap(cleanLines []string, sc rustFuncScope, fnLower string, intConsts map[string]int64) (int, string, string, bool) {
	isRecoveryFn := strings.Contains(fnLower, "recover") ||
		strings.Contains(fnLower, "restore") ||
		strings.Contains(fnLower, "reopen") ||
		strings.Contains(fnLower, "open") ||
		strings.Contains(fnLower, "load") ||
		strings.Contains(fnLower, "replay") ||
		strings.Contains(fnLower, "decode") ||
		strings.Contains(fnLower, "parse") ||
		strings.Contains(fnLower, "read_segment") ||
		strings.Contains(fnLower, "read_index") ||
		strings.Contains(fnLower, "read_log") ||
		strings.Contains(fnLower, "rebuild") ||
		strings.Contains(fnLower, "bootstrap") ||
		strings.Contains(fnLower, "startup")

	ioTokens := []string{
		"fs::read", "fs::write", "fs::rename", "fs::remove", "fs::metadata",
		"file::open", "file::create", "openoptions", "read_exact", "read_to_end",
		"read_to_string", "read_dir", ".seek(", ".metadata(", ".sync_all(", ".sync_data(",
		".write_all(", ".set_len(", "from_slice(", "new_from_slice(", "from_str(", "from_reader(",
		"from_be_bytes", "from_le_bytes", "from_utf8(", "try_into(",
	}

	for ln := sc.startLine; ln <= sc.endLine && ln <= len(cleanLines); ln++ {
		line := cleanLines[ln-1]
		matches := reRustUnwrapExpect.FindAllStringIndex(line, -1)
		if len(matches) == 0 {
			continue
		}

		// Inspect each .unwrap() / .expect(...) occurrence on this line independently.
		// When an occurrence is provably safe, mask only that safe sub-expression on maskedLine
		// so outer fallible calls (e.g. fs::read_to_string(format!("{}", u32::from_be_bytes(buf[0..4].try_into().unwrap()))).unwrap())
		// remain fully visible while unrelated .lock().unwrap() calls are not contaminated.
		// Only pull preceding continuation lines when this occurrence's receiver actually continues
		// from an earlier line (leading '.', empty prefix, or unmatched closing ')' / ']').
		maskedLine := []byte(line)
		for _, m := range matches {
			exprStart, unmatchedParens, unmatchedBrackets, unmatchedBraces, needsPrev := analyzeRustExprOnLine(string(maskedLine), m[0])
			var prevRaw, prevMasked string
			if needsPrev {
				prevRaw, prevMasked = collectRustContinuationPrefix(cleanLines, sc.startLine, ln, unmatchedParens, unmatchedBrackets, unmatchedBraces, intConsts)
			}

			prefixRaw := line[exprStart:m[0]]
			if prevRaw != "" {
				prefixRaw = prevRaw + " " + prefixRaw
			}
			if isProvablySafeRustUnwrapPrefix(prefixRaw, intConsts) {
				maskSafeRustUnwrapSpan(line, maskedLine, m[0], m[1])
				continue
			}

			occSegment := string(maskedLine[exprStart:m[1]])
			occLower := strings.ToLower(occSegment)
			ctxText := occLower
			if prevMasked != "" {
				ctxText = strings.ToLower(prevMasked) + " " + occLower
			}

			matchedIO := ""
			for _, tok := range ioTokens {
				if rustContainsToken(ctxText, tok) {
					matchedIO = tok
					break
				}
			}
			if matchedIO != "" {
				sev := "medium"
				if isRecoveryFn {
					sev = "high"
				}
				return ln, fmt.Sprintf("uses unchecked unwrap/expect on disk/IO operation (%s)", strings.TrimSuffix(matchedIO, "(")), sev, true
			}
			if isRecoveryFn && !isExemptRustRecoveryUnwrap(ctxText) {
				return ln, "uses unchecked unwrap/expect on recovery/load path", "high", true
			}
		}
	}
	return 0, "", "", false
}

func extractRustIntConsts(cleanLines []string) map[string]int64 {
	out := make(map[string]int64)
	for _, line := range cleanLines {
		m := reRustIntConstDecl.FindStringSubmatch(line)
		if len(m) != 3 {
			continue
		}
		if v, ok := parseRustIntLiteral(m[2]); ok {
			out[m[1]] = v
		}
	}
	return out
}

func rustContainsToken(haystack, tok string) bool {
	if len(tok) == 0 {
		return false
	}
	// Tokens starting with an identifier character (e.g. "from_slice(") must not match inside
	// a longer identifier such as "new_from_slice(".
	requireBoundary := isIdentChar(tok[0])
	start := 0
	for {
		idx := strings.Index(haystack[start:], tok)
		if idx < 0 {
			return false
		}
		pos := start + idx
		if !requireBoundary || pos == 0 || !isIdentChar(haystack[pos-1]) {
			return true
		}
		start = pos + 1
	}
}

func isProvablySafeRustUnwrapPrefix(prefix string, intConsts map[string]int64) bool {
	if isSafeRustFixedSliceTryInto(prefix, intConsts) {
		return true
	}
	if isSafeRustHMACNewFromSlice(prefix) {
		return true
	}
	return false
}

func isExemptRustRecoveryUnwrap(ctxLower string) bool {
	return strings.Contains(ctxLower, ".lock()") ||
		strings.Contains(ctxLower, ".read().unwrap") || strings.Contains(ctxLower, ".read() .unwrap") ||
		strings.Contains(ctxLower, ".write().unwrap") || strings.Contains(ctxLower, ".write() .unwrap") ||
		strings.Contains(ctxLower, "systemtime") || strings.Contains(ctxLower, "nonzero")
}

// skipRustCharLitBackward detects a Rust char literal ending at s[i] == '\”
// (e.g. `')'`, `'"'`, `'\”`) and returns the index of its opening quote so a backward
// scanner skips the inner byte without disturbing Rust lifetime tokens like `'a`.
func skipRustCharLitBackward(s string, i int) int {
	if i >= 3 && s[i-2] == '\\' && s[i-3] == '\'' {
		return i - 3
	}
	if i >= 2 && s[i-2] == '\'' && s[i-1] != '\\' && s[i-1] != '\'' {
		return i - 2
	}
	return i
}

// analyzeRustExprOnLine walks backward from matchStart on line to locate the start of the
// current unwrap/expect expression (stopping at any top-level ';', ',', or unmatched opening
// '(', '[', '{' outside string/char literals) and determines whether the receiver continues
// from preceding lines (empty prefix, leading '.', or unmatched closing ')' / ']' / '}').
func analyzeRustExprOnLine(line string, matchStart int) (exprStart, unmatchedParens, unmatchedBrackets, unmatchedBraces int, needsPrev bool) {
	if matchStart > len(line) {
		matchStart = len(line)
	}
	parenDepth := 0
	bracketDepth := 0
	braceDepth := 0
	inStr := false
	exprStart = 0

	for i := matchStart - 1; i >= 0; i-- {
		c := line[i]
		if !inStr && c == '\'' {
			if next := skipRustCharLitBackward(line, i); next != i {
				i = next
				continue
			}
		}
		if c == '"' && (i == 0 || line[i-1] != '\\') {
			inStr = !inStr
			continue
		}
		if inStr {
			continue
		}
		switch c {
		case ')':
			parenDepth++
		case '(':
			if parenDepth > 0 {
				parenDepth--
			} else {
				exprStart = i + 1
				goto done
			}
		case ']':
			bracketDepth++
		case '[':
			if bracketDepth > 0 {
				bracketDepth--
			} else {
				exprStart = i + 1
				goto done
			}
		case '}':
			braceDepth++
		case '{':
			if braceDepth > 0 {
				braceDepth--
			} else {
				exprStart = i + 1
				goto done
			}
		case ';', ',':
			if parenDepth == 0 && bracketDepth == 0 && braceDepth == 0 {
				exprStart = i + 1
				goto done
			}
		}
	}

done:
	if exprStart > 0 {
		// Bounded by an explicit same-line delimiter (';', ',', or enclosing '('/'['/'{').
		return exprStart, 0, 0, 0, false
	}
	trimmed := strings.TrimSpace(line[:matchStart])
	if parenDepth > 0 || bracketDepth > 0 || braceDepth > 0 || trimmed == "" || strings.HasPrefix(trimmed, ".") {
		return 0, parenDepth, bracketDepth, braceDepth, true
	}
	return 0, 0, 0, 0, false
}

// collectRustContinuationPrefix gathers only the preceding lines that syntactically belong
// to the current multi-line receiver expression (up to 8 non-empty lines), stopping at balanced
// statement/field boundaries (';', '{', '}', ',') and trimming anything before an earlier
// top-level delimiter on the head line.
// Returns both the raw prefix (for provably-safe conversion matching) and a version with safe
// sub-expressions masked out (for fallible I/O token matching).
func collectRustContinuationPrefix(cleanLines []string, startLine, ln, initParens, initBrackets, initBraces int, intConsts map[string]int64) (string, string) {
	parenDepth := initParens
	bracketDepth := initBrackets
	braceDepth := initBraces
	var rawParts []string
	var maskedParts []string

	for back := ln - 1; back >= startLine && len(rawParts) < 8; back-- {
		t := strings.TrimSpace(cleanLines[back-1])
		if t == "" {
			continue
		}
		last := t[len(t)-1]
		if parenDepth == 0 && bracketDepth == 0 && braceDepth == 0 {
			if last == ';' || last == '{' || last == '}' || last == ',' {
				break
			}
		}

		// Scan backward across this line to update unmatched delimiter depths and stop
		// at any top-level statement/field/enclosing delimiter on the expression's head line.
		cutIdx := 0
		hitBoundary := false
		inStr := false
		for i := len(t) - 1; i >= 0; i-- {
			c := t[i]
			if !inStr && c == '\'' {
				if next := skipRustCharLitBackward(t, i); next != i {
					i = next
					continue
				}
			}
			if c == '"' && (i == 0 || t[i-1] != '\\') {
				inStr = !inStr
				continue
			}
			if inStr {
				continue
			}
			switch c {
			case ')':
				parenDepth++
			case '(':
				if parenDepth > 0 {
					parenDepth--
				} else {
					cutIdx = i + 1
					hitBoundary = true
				}
			case ']':
				bracketDepth++
			case '[':
				if bracketDepth > 0 {
					bracketDepth--
				} else {
					cutIdx = i + 1
					hitBoundary = true
				}
			case '}':
				braceDepth++
			case '{':
				if braceDepth > 0 {
					braceDepth--
				} else {
					cutIdx = i + 1
					hitBoundary = true
				}
			case ';', ',':
				if parenDepth == 0 && bracketDepth == 0 && braceDepth == 0 {
					cutIdx = i + 1
					hitBoundary = true
				}
			}
			if hitBoundary {
				break
			}
		}

		seg := strings.TrimSpace(t[cutIdx:])
		if seg != "" {
			rawParts = append([]string{seg}, rawParts...)
			maskedParts = append([]string{maskSafeSpansOnRustLine(seg, intConsts)}, maskedParts...)
		}

		if hitBoundary || (parenDepth == 0 && bracketDepth == 0 && braceDepth == 0 && !strings.HasPrefix(seg, ".")) {
			break
		}
	}
	return strings.Join(rawParts, " "), strings.Join(maskedParts, " ")
}

func maskSafeSpansOnRustLine(line string, intConsts map[string]int64) string {
	matches := reRustUnwrapExpect.FindAllStringIndex(line, -1)
	if len(matches) == 0 {
		return line
	}
	masked := []byte(line)
	for _, m := range matches {
		if isProvablySafeRustUnwrapPrefix(line[:m[0]], intConsts) {
			maskSafeRustUnwrapSpan(line, masked, m[0], m[1])
		}
	}
	return string(masked)
}

// maskSafeRustUnwrapSpan overwrites only the provably safe unwrap/expect sub-expression
// (and an immediate enclosing from_{be,le,ne}_bytes(...) wrapper if present) with spaces
// in maskedLine so nested outer calls like fs::read_to_string(format!(..., safe)).unwrap()
// keep their outer I/O tokens intact while safe conversions never taint sibling unwraps.
func maskSafeRustUnwrapSpan(line string, maskedLine []byte, matchStart, matchEnd int) {
	safeEnd := matchEnd
	if safeEnd > 0 && safeEnd <= len(line) && line[safeEnd-1] == '(' {
		if closeIdx := findMatchingParenForward(line, safeEnd-1); closeIdx >= 0 {
			safeEnd = closeIdx + 1
		}
	}

	safeStart := matchStart
	pre := strings.TrimRight(line[:matchStart], " \t\r\n")
	if strings.HasSuffix(pre, ")") {
		if openP := findMatchingParenBackward(pre, len(pre)-1); openP >= 0 {
			beforeP := strings.TrimRight(pre[:openP], " \t\r\n")
			// Strip optional turbofish ::<...> before '('.
			if strings.HasSuffix(beforeP, ">") {
				if lt := findMatchingAngleBackward(beforeP, len(beforeP)-1); lt >= 2 {
					preA := strings.TrimRight(beforeP[:lt], " \t\r\n")
					if strings.HasSuffix(preA, "::") {
						beforeP = strings.TrimRight(preA[:len(preA)-2], " \t\r\n")
					}
				}
			}
			switch {
			case strings.HasSuffix(beforeP, "try_into"):
				nameStart := len(beforeP) - len("try_into")
				beforeName := strings.TrimRight(beforeP[:nameStart], " \t\r\n")
				if strings.HasSuffix(beforeName, ".") {
					targetEnd := len(strings.TrimRight(beforeName[:len(beforeName)-1], " \t\r\n"))
					safeStart = walkBackRustSliceExprStart(line, targetEnd)
				} else if strings.HasSuffix(beforeName, "::") {
					pathEnd := len(strings.TrimRight(beforeName[:len(beforeName)-2], " \t\r\n"))
					p := extractRustLeadingPath(line[:pathEnd])
					safeStart = pathEnd - len(p)
				}
			case strings.HasSuffix(beforeP, "new_from_slice"):
				nameStart := len(beforeP) - len("new_from_slice")
				beforeName := strings.TrimRight(beforeP[:nameStart], " \t\r\n")
				safeStart = nameStart
				if strings.HasSuffix(beforeName, "::") {
					pathEnd := len(strings.TrimRight(beforeName[:len(beforeName)-2], " \t\r\n"))
					p := extractRustLeadingPath(line[:pathEnd])
					safeStart = pathEnd - len(p)
				}
			}
		}
	}

	// If immediately wrapped as the sole argument of <T>::from_{be,le,ne}_bytes(...), mask that wrapper too.
	beforeSafe := strings.TrimRight(line[:safeStart], " \t\r\n")
	afterSafe := strings.TrimLeft(line[safeEnd:], " \t\r\n")
	if strings.HasSuffix(beforeSafe, "(") && strings.HasPrefix(afterSafe, ")") {
		fnHead := strings.TrimRight(beforeSafe[:len(beforeSafe)-1], " \t\r\n")
		for _, fnName := range []string{"from_be_bytes", "from_le_bytes", "from_ne_bytes"} {
			if strings.HasSuffix(fnHead, fnName) {
				p := extractRustLeadingPath(fnHead)
				safeStart = len(fnHead) - len(p)
				closePos := strings.IndexByte(line[safeEnd:], ')')
				if closePos >= 0 {
					safeEnd = safeEnd + closePos + 1
				}
				break
			}
		}
	}

	if safeStart < 0 {
		safeStart = 0
	}
	if safeEnd > len(maskedLine) {
		safeEnd = len(maskedLine)
	}
	for i := safeStart; i < safeEnd; i++ {
		maskedLine[i] = ' '
	}
}

func walkBackRustSliceExprStart(line string, end int) int {
	pos := end
	for pos > 0 && (line[pos-1] == ' ' || line[pos-1] == '\t') {
		pos--
	}
	// Handle parenthesized target like `(&buf[0..4])`.
	if pos > 0 && line[pos-1] == ')' {
		if openP := findMatchingParenBackward(line[:pos], pos-1); openP >= 0 {
			before := strings.TrimRight(line[:openP], " \t")
			if before == "" || (!isIdentChar(before[len(before)-1]) && before[len(before)-1] != '>') {
				return openP
			}
		}
	}
	if pos > 0 && line[pos-1] == ']' {
		if openB := findMatchingBracketBackward(line[:pos], pos-1); openB > 0 {
			i := openB
			for i > 0 {
				for i > 0 && (line[i-1] == ' ' || line[i-1] == '\t') {
					i--
				}
				if i == 0 {
					break
				}
				switch line[i-1] {
				case ')':
					openP := findMatchingParenBackward(line[:i], i-1)
					if openP < 0 {
						goto doneWalk
					}
					i = openP
				case ']':
					openSub := findMatchingBracketBackward(line[:i], i-1)
					if openSub < 0 {
						goto doneWalk
					}
					i = openSub
				default:
					if isIdentChar(line[i-1]) || line[i-1] == '.' || line[i-1] == ':' {
						i--
					} else {
						goto doneWalk
					}
				}
			}
		doneWalk:
			if i > 0 && line[i-1] == '&' {
				i--
			}
			return i
		}
	}
	return end
}

func findMatchingParenForward(s string, openIdx int) int {
	if openIdx < 0 || openIdx >= len(s) || s[openIdx] != '(' {
		return -1
	}
	depth := 0
	inStr := false
	for i := openIdx; i < len(s); i++ {
		c := s[i]
		if c == '"' && (i == 0 || s[i-1] != '\\') {
			inStr = !inStr
			continue
		}
		if inStr {
			continue
		}
		if c == '(' {
			depth++
		} else if c == ')' {
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

// isSafeRustFixedSliceTryInto returns true when prefix ends with a `.try_into()` (or `TryInto::try_into(...)`)
// conversion applied to a byte slice indexed by a provably constant-length range, such as:
//   - buf[0..4].try_into()
//   - bytes[pos..pos + 8].try_into()
//   - slice[..16].try_into()
//   - bytes[end - 4..end].try_into()
//
// Dynamic-length slices (buf[0..n], buf[start..end], buf[4..], buf[..], slice.try_into()) return false.
func isSafeRustFixedSliceTryInto(prefix string, intConsts map[string]int64) bool {
	target, ok := extractRustTryIntoTarget(prefix)
	if !ok {
		return false
	}
	target = unwrapTrailingRustGroupParens(target)
	if !strings.HasSuffix(target, "]") {
		return false
	}
	openIdx := findMatchingBracketBackward(target, len(target)-1)
	if openIdx <= 0 {
		return false
	}
	// Require an indexable expression immediately before '[' (e.g. buf[0..4], fn()[0..4], a[i][0..4]),
	// not a standalone array literal like [0..4].
	beforeBracket := strings.TrimRight(target[:openIdx], " \t\r\n")
	if beforeBracket == "" {
		return false
	}
	prevCh := beforeBracket[len(beforeBracket)-1]
	if !isIdentChar(prevCh) && prevCh != ')' && prevCh != ']' {
		return false
	}
	rangeExpr := strings.TrimSpace(target[openIdx+1 : len(target)-1])
	return isProvablyFixedRustSliceRange(rangeExpr, intConsts)
}

func unwrapTrailingRustGroupParens(s string) string {
	for {
		s = strings.TrimSpace(s)
		if !strings.HasSuffix(s, ")") {
			return s
		}
		openIdx := findMatchingParenBackward(s, len(s)-1)
		if openIdx < 0 {
			return s
		}
		// Only unwrap grouping parentheses (e.g. `(&buf[0..4])`), never function call parens (`foo(...)`).
		before := strings.TrimRight(s[:openIdx], " \t\r\n")
		if before != "" {
			ch := before[len(before)-1]
			if isIdentChar(ch) || ch == '>' || ch == ')' || ch == ']' {
				return s
			}
		}
		s = strings.TrimSpace(s[openIdx+1 : len(s)-1])
	}
}

func extractRustTryIntoTarget(prefix string) (string, bool) {
	s := strings.TrimRight(prefix, " \t\r\n")
	if !strings.HasSuffix(s, ")") {
		return "", false
	}
	openParen := findMatchingParenBackward(s, len(s)-1)
	if openParen < 0 {
		return "", false
	}
	args := strings.TrimSpace(s[openParen+1 : len(s)-1])
	beforeParen := strings.TrimRight(s[:openParen], " \t\r\n")

	// Strip optional turbofish ::<...> before '('.
	if strings.HasSuffix(beforeParen, ">") {
		if ltIdx := findMatchingAngleBackward(beforeParen, len(beforeParen)-1); ltIdx >= 2 {
			preAngle := strings.TrimRight(beforeParen[:ltIdx], " \t\r\n")
			if strings.HasSuffix(preAngle, "::") {
				beforeParen = strings.TrimRight(preAngle[:len(preAngle)-2], " \t\r\n")
			}
		}
	}

	if !strings.HasSuffix(beforeParen, "try_into") {
		return "", false
	}
	nameStart := len(beforeParen) - len("try_into")
	if nameStart > 0 && isIdentChar(beforeParen[nameStart-1]) {
		return "", false
	}
	beforeName := strings.TrimRight(beforeParen[:nameStart], " \t\r\n")

	// Method call syntax: `<expr>.try_into()` (must have empty args).
	if strings.HasSuffix(beforeName, ".") && args == "" {
		return strings.TrimRight(beforeName[:len(beforeName)-1], " \t\r\n"), true
	}
	// UFCS syntax: `TryInto::try_into(&buf[0..4])` (single arg is the slice expression).
	if strings.HasSuffix(beforeName, "::") && args != "" {
		return args, true
	}
	return "", false
}

func isProvablyFixedRustSliceRange(rangeExpr string, intConsts map[string]int64) bool {
	if rangeExpr == "" {
		return false
	}
	// Locate top-level '..=' or '..' outside parentheses/brackets.
	depthParen := 0
	depthBracket := 0
	dotIdx := -1
	inclusive := false
	for i := 0; i < len(rangeExpr)-1; i++ {
		switch rangeExpr[i] {
		case '(':
			depthParen++
		case ')':
			if depthParen > 0 {
				depthParen--
			}
		case '[':
			depthBracket++
		case ']':
			if depthBracket > 0 {
				depthBracket--
			}
		case '.':
			if depthParen == 0 && depthBracket == 0 && rangeExpr[i+1] == '.' {
				if dotIdx >= 0 {
					return false
				}
				dotIdx = i
				if i+2 < len(rangeExpr) && rangeExpr[i+2] == '=' {
					inclusive = true
					i += 2
				} else {
					i++
				}
			}
		}
	}
	if dotIdx < 0 {
		return false
	}
	loStr := strings.TrimSpace(rangeExpr[:dotIdx])
	hiStart := dotIdx + 2
	if inclusive {
		hiStart = dotIdx + 3
	}
	hiStr := strings.TrimSpace(rangeExpr[hiStart:])
	if hiStr == "" {
		// Open-ended slice (buf[a..] or buf[..]) has runtime-dependent length.
		return false
	}

	var loBase string
	var loOff int64
	if loStr != "" {
		var ok bool
		loBase, loOff, ok = parseRustLinearRangeBound(loStr, intConsts)
		if !ok {
			return false
		}
	}
	hiBase, hiOff, ok := parseRustLinearRangeBound(hiStr, intConsts)
	if !ok {
		return false
	}
	if loBase != hiBase {
		return false
	}
	length := hiOff - loOff
	if inclusive {
		length++
	}
	return length > 0
}

// parseRustLinearRangeBound parses an additive range bound expression into (symbolicBase, constOffset),
// accepting integer literals, file-level integer constants, and at most one positive symbolic base
// (e.g. "0", "16", "pos", "pos + 8", "self.pos + 4 + 8", "end - 4", "8 + pos").
// Expressions with multiple symbolic terms (e.g. "pos + len") or non-linear ops return ok=false.
func parseRustLinearRangeBound(expr string, intConsts map[string]int64) (string, int64, bool) {
	s := stripOuterParens(strings.TrimSpace(expr))
	if s == "" {
		return "", 0, false
	}
	// Split on top-level '+' and '-' outside parens/brackets.
	type term struct {
		sign int64
		text string
	}
	var terms []term
	sign := int64(1)
	start := 0
	depthParen := 0
	depthBracket := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '(':
			depthParen++
		case ')':
			if depthParen > 0 {
				depthParen--
			}
		case '[':
			depthBracket++
		case ']':
			if depthBracket > 0 {
				depthBracket--
			}
		case '+', '-':
			if depthParen == 0 && depthBracket == 0 {
				part := strings.TrimSpace(s[start:i])
				if part != "" {
					terms = append(terms, term{sign: sign, text: part})
				} else if len(terms) > 0 {
					return "", 0, false
				}
				if s[i] == '-' {
					sign = -1
				} else {
					sign = 1
				}
				start = i + 1
			}
		}
	}
	lastPart := strings.TrimSpace(s[start:])
	if lastPart == "" {
		return "", 0, false
	}
	terms = append(terms, term{sign: sign, text: lastPart})

	var base string
	var offset int64
	for _, t := range terms {
		part := stripOuterParens(strings.TrimSpace(t.text))
		part = stripRustUsizeCast(part)
		if v, ok := parseRustIntLiteral(part); ok {
			offset += t.sign * v
			continue
		}
		if intConsts != nil {
			if v, ok := intConsts[part]; ok {
				offset += t.sign * v
				continue
			}
		}
		// Must be a clean symbolic base (identifier or dotted field access like self.pos)
		// with positive sign, and at most one symbolic base per bound.
		if t.sign < 0 || !isSimpleRustSymbolExpr(part) {
			return "", 0, false
		}
		if base != "" {
			return "", 0, false
		}
		base = part
	}
	return base, offset, true
}

func stripOuterParens(s string) string {
	for strings.HasPrefix(s, "(") && strings.HasSuffix(s, ")") {
		if findMatchingParenBackward(s, len(s)-1) == 0 {
			s = strings.TrimSpace(s[1 : len(s)-1])
			continue
		}
		break
	}
	return s
}

func stripRustUsizeCast(s string) string {
	if idx := strings.LastIndex(s, " as "); idx > 0 {
		rhs := strings.TrimSpace(s[idx+4:])
		if rhs == "usize" || rhs == "isize" {
			return stripOuterParens(strings.TrimSpace(s[:idx]))
		}
	}
	return s
}

func parseRustIntLiteral(s string) (int64, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, false
	}
	// Strip optional Rust integer type suffix (e.g. 4usize, 8_usize, 16u32).
	for _, suf := range []string{"usize", "isize", "u128", "u64", "u32", "u16", "u8", "i128", "i64", "i32", "i16", "i8"} {
		if strings.HasSuffix(s, suf) && len(s) > len(suf) {
			s = strings.TrimSuffix(s, suf)
			break
		}
	}
	s = strings.ReplaceAll(s, "_", "")
	if s == "" {
		return 0, false
	}
	v, err := strconv.ParseInt(s, 0, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

func isSimpleRustSymbolExpr(s string) bool {
	if s == "" {
		return false
	}
	for _, seg := range strings.Split(s, ".") {
		if seg == "" {
			return false
		}
		for i := 0; i < len(seg); i++ {
			c := seg[i]
			if i == 0 && !(c == '_' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) {
				return false
			}
			if !isIdentChar(c) {
				return false
			}
		}
	}
	return true
}

// isSafeRustHMACNewFromSlice returns true when prefix ends with an infallible HMAC constructor call
// such as Hmac::<Sha256>::new_from_slice(key), HmacSha256::new_from_slice(key),
// Mac::new_from_slice(key), or new_from_slice(key) (HMAC accepts keys of any length).
// Fixed-key AEAD/block ciphers (e.g. Aes256Gcm::new_from_slice, ChaCha20Poly1305::new_from_slice)
// remain fallible and return false.
func isSafeRustHMACNewFromSlice(prefix string) bool {
	s := strings.TrimRight(prefix, " \t\r\n")
	if !strings.HasSuffix(s, ")") {
		return false
	}
	openParen := findMatchingParenBackward(s, len(s)-1)
	if openParen < 0 {
		return false
	}
	beforeParen := strings.TrimRight(s[:openParen], " \t\r\n")
	if !strings.HasSuffix(beforeParen, "new_from_slice") {
		return false
	}
	nameStart := len(beforeParen) - len("new_from_slice")
	if nameStart > 0 && isIdentChar(beforeParen[nameStart-1]) {
		return false
	}
	beforeName := strings.TrimRight(beforeParen[:nameStart], " \t\r\n")
	if strings.HasSuffix(beforeName, "::") {
		typePath := extractRustLeadingPath(strings.TrimRight(beforeName[:len(beforeName)-2], " \t\r\n"))
		tl := strings.ToLower(typePath)
		if !strings.Contains(tl, "hmac") {
			for _, cipherKw := range []string{
				"aes", "chacha", "salsa", "poly1305", "gcm", "ccm", "eax", "siv",
				"cbc", "ctr", "blowfish", "camellia", "twofish", "serpent", "cipher",
			} {
				if strings.Contains(tl, cipherKw) {
					return false
				}
			}
		}
	}
	return true
}

func extractRustLeadingPath(s string) string {
	end := len(s)
	i := end - 1
	angleDepth := 0
	for i >= 0 {
		c := s[i]
		if c == '>' {
			angleDepth++
			i--
			continue
		}
		if c == '<' {
			if angleDepth == 0 {
				break
			}
			angleDepth--
			i--
			continue
		}
		if angleDepth > 0 {
			i--
			continue
		}
		if isIdentChar(c) || c == ':' {
			i--
			continue
		}
		break
	}
	return s[i+1 : end]
}

func findMatchingParenBackward(s string, closeIdx int) int {
	if closeIdx < 0 || closeIdx >= len(s) || s[closeIdx] != ')' {
		return -1
	}
	depth := 0
	inStr := false
	for i := closeIdx; i >= 0; i-- {
		c := s[i]
		if c == '"' && (i == 0 || s[i-1] != '\\') {
			inStr = !inStr
			continue
		}
		if inStr {
			continue
		}
		if c == ')' {
			depth++
		} else if c == '(' {
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

func findMatchingBracketBackward(s string, closeIdx int) int {
	if closeIdx < 0 || closeIdx >= len(s) || s[closeIdx] != ']' {
		return -1
	}
	depth := 0
	inStr := false
	for i := closeIdx; i >= 0; i-- {
		c := s[i]
		if c == '"' && (i == 0 || s[i-1] != '\\') {
			inStr = !inStr
			continue
		}
		if inStr {
			continue
		}
		if c == ']' {
			depth++
		} else if c == '[' {
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

func findMatchingAngleBackward(s string, closeIdx int) int {
	if closeIdx < 0 || closeIdx >= len(s) || s[closeIdx] != '>' {
		return -1
	}
	depth := 0
	for i := closeIdx; i >= 0; i-- {
		c := s[i]
		if c == '>' {
			depth++
		} else if c == '<' {
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

func findRustSideEffectBeforePersist(cleanLines []string, sc rustFuncScope, fnLower string) (int, int, bool) {
	if strings.Contains(fnLower, "reconcil") || strings.Contains(sc.bodyLower, "reconcil") ||
		strings.Contains(sc.bodyLower, "staged") || strings.Contains(sc.bodyLower, "intent") {
		return 0, 0, false
	}
	firstExt := 0
	firstPersist := 0
	lastPersist := 0
	for ln := sc.startLine; ln <= sc.endLine && ln <= len(cleanLines); ln++ {
		low := strings.ToLower(cleanLines[ln-1])
		if firstExt == 0 && (strings.Contains(low, "publish(") || strings.Contains(low, "deliver(") ||
			strings.Contains(low, "dispatch(") || strings.Contains(low, "send_external(") ||
			strings.Contains(low, "client.post(")) && !strings.Contains(low, "idempotent") {
			firstExt = ln
		}
		if strings.Contains(low, "fs::write(") || strings.Contains(low, "fs::rename(") ||
			strings.Contains(low, "save_state(") || strings.Contains(low, "persist(") ||
			strings.Contains(low, "mark_committed(") || strings.Contains(low, ".commit(") {
			if firstPersist == 0 {
				firstPersist = ln
			}
			lastPersist = ln
		}
	}
	if firstExt > 0 && lastPersist > firstExt && firstPersist >= firstExt {
		return firstExt, lastPersist, true
	}
	return 0, 0, false
}

type rustLineMeta struct {
	braceDelta int
	firstDelim byte // first '{' or ';' outside strings/chars
	hasOpen    bool
	hasSemi    bool
}

// scanRustLineMeta computes per-line brace/delimiter metadata in one whole-file pass
// so multi-line normal and raw Rust string literals never confuse brace depth tracking,
// and delimiters inside (...) or [...] (such as fixed-size array types [u8; 8]) never
// set top-level firstDelim/hasSemi/hasOpen.
func scanRustLineMeta(src string) []rustLineMeta {
	lineCount := strings.Count(src, "\n") + 1
	meta := make([]rustLineMeta, lineCount)
	lineIdx := 0
	n := len(src)
	parenDepth := 0
	bracketDepth := 0

	for i := 0; i < n; i++ {
		c := src[i]
		if c == '\n' {
			lineIdx++
			continue
		}
		if endIdx, ok := matchRustRawString(src, i); ok {
			for k := i; k < endIdx; k++ {
				if src[k] == '\n' {
					lineIdx++
				}
			}
			i = endIdx - 1
			continue
		}
		if c == '"' {
			i++
			for i < n {
				if src[i] == '\n' {
					lineIdx++
				}
				if src[i] == '\\' && i+1 < n {
					if src[i+1] == '\n' {
						lineIdx++
					}
					i += 2
					continue
				}
				if src[i] == '"' {
					break
				}
				i++
			}
			continue
		}
		if c == '\'' {
			if endIdx, ok := matchRustCharLiteral(src, i); ok {
				i = endIdx - 1
				continue
			}
		}
		if lineIdx >= len(meta) {
			break
		}
		switch c {
		case '(':
			parenDepth++
		case ')':
			if parenDepth > 0 {
				parenDepth--
			}
		case '[':
			bracketDepth++
		case ']':
			if bracketDepth > 0 {
				bracketDepth--
			}
		case '{':
			meta[lineIdx].braceDelta++
			if parenDepth == 0 && bracketDepth == 0 {
				meta[lineIdx].hasOpen = true
				if meta[lineIdx].firstDelim == 0 {
					meta[lineIdx].firstDelim = '{'
				}
			}
		case '}':
			meta[lineIdx].braceDelta--
		case ';':
			if parenDepth == 0 && bracketDepth == 0 {
				meta[lineIdx].hasSemi = true
				if meta[lineIdx].firstDelim == 0 {
					meta[lineIdx].firstDelim = ';'
				}
			}
		}
	}
	return meta
}

// extractRustFunctions locates Rust function definitions (skipping bodyless trait signatures)
// and tracks enclosing impl Type blocks for accurate symbol reporting.
func extractRustFunctions(cleanLines []string, meta []rustLineMeta) []rustFuncScope {
	type implFrame struct {
		typeName string
		depth    int
	}
	var (
		scopes    []rustFuncScope
		implStack []implFrame
		curDepth  int
	)

	for i := 0; i < len(cleanLines); i++ {
		line := cleanLines[i]

		// Track impl Type { ... } frames.
		if m := reRustImplDecl.FindStringSubmatch(line); len(m) == 2 {
			implType := m[1]
			openLine := -1
			for k := i; k < len(cleanLines) && k <= i+8; k++ {
				if meta[k].hasOpen {
					openLine = k
					break
				}
				if meta[k].hasSemi {
					break
				}
			}
			if openLine >= 0 {
				implStack = append(implStack, implFrame{typeName: implType, depth: curDepth + 1})
			}
		}

		if m := reRustFnDecl.FindStringSubmatch(line); len(m) == 2 {
			fnName := m[1]
			openLine := -1
			isDeclOnly := false
			for k := i; k < len(cleanLines) && k <= i+20; k++ {
				ch := meta[k].firstDelim
				if ch == '{' {
					openLine = k
					break
				}
				if ch == ';' {
					isDeclOnly = true
					break
				}
			}
			if openLine >= 0 && !isDeclOnly {
				depth := 0
				endLine := openLine
				for k := openLine; k < len(cleanLines); k++ {
					depth += meta[k].braceDelta
					endLine = k
					if depth <= 0 {
						break
					}
				}
				sym := fnName
				if len(implStack) > 0 && curDepth >= implStack[len(implStack)-1].depth {
					sym = implStack[len(implStack)-1].typeName + "::" + fnName
				}
				body := strings.Join(cleanLines[i:endLine+1], "\n")
				block := strings.Join(cleanLines[openLine:endLine+1], "\n")
				if braceIdx := strings.IndexByte(block, '{'); braceIdx >= 0 {
					block = block[braceIdx:]
				}
				scopes = append(scopes, rustFuncScope{
					name:      fnName,
					symbol:    sym,
					startLine: i + 1,
					endLine:   endLine + 1,
					body:      body,
					bodyLower: strings.ToLower(body),
					block:     block,
					blockLow:  strings.ToLower(block),
				})
			}
		}

		curDepth += meta[i].braceDelta
		if curDepth < 0 {
			curDepth = 0
		}
		for len(implStack) > 0 && curDepth < implStack[len(implStack)-1].depth {
			implStack = implStack[:len(implStack)-1]
		}
	}
	return scopes
}

// maskRustTestBlocks replaces #[cfg(test)] modules/items and #[test]/#[tokio::test] functions
// with empty lines while preserving line counts so production findings keep exact line numbers.
func maskRustTestBlocks(clean string, meta []rustLineMeta) string {
	lines := strings.Split(clean, "\n")
	out := make([]string, len(lines))
	copy(out, lines)

	for i := 0; i < len(lines); i++ {
		if !reRustTestAttr.MatchString(lines[i]) {
			continue
		}
		out[i] = ""
		openLine := -1
		semiLine := -1
		j := i + 1
		if meta[i].firstDelim == '{' {
			openLine = i
			j = i
		} else if meta[i].firstDelim == ';' {
			semiLine = i
			j = i
		} else {
			for j < len(lines) {
				t := strings.TrimSpace(lines[j])
				if t == "" || strings.HasPrefix(t, "#[") {
					out[j] = ""
					if meta[j].firstDelim == '{' {
						openLine = j
						break
					}
					if meta[j].firstDelim == ';' {
						semiLine = j
						break
					}
					j++
					continue
				}
				break
			}
			if openLine < 0 && semiLine < 0 {
				if j >= len(lines) {
					break
				}
				for k := j; k < len(lines) && k <= j+20; k++ {
					ch := meta[k].firstDelim
					if ch == '{' {
						openLine = k
						break
					}
					if ch == ';' {
						semiLine = k
						break
					}
				}
			}
		}
		if semiLine >= 0 {
			for k := j; k <= semiLine; k++ {
				out[k] = ""
			}
			i = semiLine
			continue
		}
		if openLine >= 0 {
			for k := j; k < openLine; k++ {
				out[k] = ""
			}
			depth := 0
			endLine := openLine
			for k := openLine; k < len(lines); k++ {
				depth += meta[k].braceDelta
				out[k] = ""
				endLine = k
				if depth <= 0 {
					break
				}
			}
			i = endLine
		}
	}
	return strings.Join(out, "\n")
}

// stripRustCommentsPreserveLines strips // line comments and nested /* ... */ block comments
// while preserving newlines and Rust normal/raw/byte string literals.
func stripRustCommentsPreserveLines(src string) string {
	var b strings.Builder
	b.Grow(len(src))
	n := len(src)
	inLineComment := false
	blockDepth := 0

	for i := 0; i < n; i++ {
		c := src[i]
		if inLineComment {
			if c == '\n' {
				inLineComment = false
				b.WriteByte('\n')
			} else {
				b.WriteByte(' ')
			}
			continue
		}
		if blockDepth > 0 {
			if c == '/' && i+1 < n && src[i+1] == '*' {
				blockDepth++
				b.WriteString("  ")
				i++
			} else if c == '*' && i+1 < n && src[i+1] == '/' {
				blockDepth--
				b.WriteString("  ")
				i++
			} else if c == '\n' {
				b.WriteByte('\n')
			} else {
				b.WriteByte(' ')
			}
			continue
		}

		// Raw string literal: r"...", r#"..."#, br#"..."#, cr#"..."#
		if endIdx, ok := matchRustRawString(src, i); ok {
			b.WriteString(src[i:endIdx])
			i = endIdx - 1
			continue
		}

		// Normal string literal: "..."
		if c == '"' {
			b.WriteByte(c)
			i++
			for i < n {
				sc := src[i]
				b.WriteByte(sc)
				if sc == '\\' && i+1 < n {
					i++
					b.WriteByte(src[i])
					i++
					continue
				}
				if sc == '"' {
					break
				}
				i++
			}
			continue
		}

		// Char literal (not lifetime 'a): 'x' or '\...'
		if c == '\'' {
			if endIdx, ok := matchRustCharLiteral(src, i); ok {
				b.WriteString(src[i:endIdx])
				i = endIdx - 1
				continue
			}
		}

		if c == '/' && i+1 < n {
			if src[i+1] == '/' {
				inLineComment = true
				b.WriteString("  ")
				i++
				continue
			}
			if src[i+1] == '*' {
				blockDepth = 1
				b.WriteString("  ")
				i++
				continue
			}
		}

		b.WriteByte(c)
	}
	return b.String()
}

func matchRustRawString(src string, start int) (int, bool) {
	n := len(src)
	pos := start
	if pos >= n {
		return 0, false
	}
	if (src[pos] == 'b' || src[pos] == 'c') && pos+1 < n && src[pos+1] == 'r' {
		pos += 2
	} else if src[pos] == 'r' {
		pos++
	} else {
		return 0, false
	}
	// Ensure 'r'/'br'/'cr' is not part of a preceding identifier.
	if start > 0 && isIdentChar(src[start-1]) {
		return 0, false
	}
	hashes := 0
	for pos < n && src[pos] == '#' {
		hashes++
		pos++
	}
	if pos >= n || src[pos] != '"' {
		return 0, false
	}
	pos++
	for pos < n {
		if src[pos] == '"' {
			matched := true
			for h := 0; h < hashes; h++ {
				if pos+1+h >= n || src[pos+1+h] != '#' {
					matched = false
					break
				}
			}
			if matched {
				return pos + 1 + hashes, true
			}
		}
		pos++
	}
	return n, true
}

func matchRustCharLiteral(src string, start int) (int, bool) {
	n := len(src)
	if start+2 >= n || src[start] != '\'' {
		return 0, false
	}
	if src[start+1] == '\\' {
		for k := start + 2; k < n && k <= start+12; k++ {
			if src[k] == '\n' {
				return 0, false
			}
			if src[k] == '\'' {
				return k + 1, true
			}
		}
		return 0, false
	}
	if src[start+1] != '\n' && src[start+1] != '\'' && src[start+2] == '\'' {
		return start + 3, true
	}
	return 0, false
}

func isIdentChar(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_'
}
