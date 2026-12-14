package scan

import (
	"fmt"
	"regexp"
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
)

func analyzeRustFile(relPath, src string) []schema.Candidate {
	noComments := stripRustCommentsPreserveLines(src)
	meta := scanRustLineMeta(noComments)
	clean := maskRustTestBlocks(noComments, meta)
	cleanMeta := scanRustLineMeta(clean)
	origLines := strings.Split(src, "\n")
	cleanLines := strings.Split(clean, "\n")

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
		if uLine, detail, severity, hit := findRustUncheckedIORecoveryUnwrap(cleanLines, sc, fnLower); hit && isInnermostForLine(sc, uLine) {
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

func findRustUncheckedIORecoveryUnwrap(cleanLines []string, sc rustFuncScope, fnLower string) (int, string, string, bool) {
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
		".write_all(", ".set_len(", "from_slice(", "from_str(", "from_reader(",
		"from_be_bytes", "from_le_bytes", "from_utf8(", "try_into(",
	}

	for ln := sc.startLine; ln <= sc.endLine && ln <= len(cleanLines); ln++ {
		line := cleanLines[ln-1]
		if !reRustUnwrapExpect.MatchString(line) {
			continue
		}
		// Skip common non-disk mutex/time idioms unless paired with explicit I/O tokens.
		lineLower := strings.ToLower(line)
		ctxText := lineLower
		if ln > sc.startLine {
			ctxText = strings.ToLower(cleanLines[ln-2]) + " " + lineLower
		}

		matchedIO := ""
		for _, tok := range ioTokens {
			if strings.Contains(ctxText, tok) {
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
		if isRecoveryFn && !strings.Contains(lineLower, ".lock()") && !strings.Contains(lineLower, ".read().unwrap") &&
			!strings.Contains(lineLower, ".write().unwrap") && !strings.Contains(lineLower, "systemtime") &&
			!strings.Contains(lineLower, "nonzero") {
			return ln, "uses unchecked unwrap/expect on recovery/load path", "high", true
		}
	}
	return 0, "", "", false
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
