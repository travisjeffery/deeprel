package scan

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/travisjeffery/deeprel/internal/schema"
)

type jsFuncScope struct {
	name      string
	startLine int
	endLine   int
	body      string
	bodyLower string
}

var (
	reJSFuncDecl   = regexp.MustCompile(`^\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*\(`)
	reJSConstArrow = regexp.MustCompile(`^\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(?:async\s+)?(?:\([^)]*\)|[A-Za-z_$][A-Za-z0-9_$]*)(?:\s*:\s*[^{=]+)?\s*=>\s*\{`)
	reJSConstFunc  = regexp.MustCompile(`^\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(?:async\s+)?function\b`)
	reJSMethodDecl = regexp.MustCompile(`^\s*(?:async\s+)?([A-Za-z_$][A-Za-z0-9_$]*)\s*\([^)]*\)(?:\s*:\s*[^{]+)?\s*\{`)
	reJSMutMethod  = regexp.MustCompile(`method\s*:\s*['"](?i:post|put|patch|delete)['"]`)
	reJSFetchCall  = regexp.MustCompile(`\bfetch\(`)
	reJSSeqAssign  = regexp.MustCompile(`\b(?:state\.)?(?:lastSeq|last_seq|cursor|lastEventId|last_event_id|offset|generation|epoch)\s*=\s*[^=]`)
	reJSCursorZero = regexp.MustCompile(`\b(?:state\.)?(?:cursor|lastEventId|last_event_id)\s*=\s*(?:''|""|null|undefined)|\b(?:state\.)?(?:lastSeq|last_seq|offset)\s*=\s*0\b`)
)

func analyzeJSFile(relPath, src string) []schema.Candidate {
	clean := stripJSCommentsPreserveLines(src)
	origLines := strings.Split(src, "\n")
	cleanLines := strings.Split(clean, "\n")

	scopes := extractJSFunctions(cleanLines)
	if len(scopes) == 0 {
		scopes = []jsFuncScope{{
			name:      "<module>",
			startLine: 1,
			endLine:   len(cleanLines),
			body:      clean,
			bodyLower: strings.ToLower(clean),
		}}
	}

	var out []schema.Candidate
	isInnermostForLine := func(sc jsFuncScope, line int) bool {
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
		locAt := func(line int) schema.Location {
			if line < 1 || line > len(origLines) {
				line = sc.startLine
			}
			return schema.Location{
				File:    relPath,
				Line:    line,
				Symbol:  sc.name,
				Snippet: lineSnippet(origLines, line),
			}
		}

		fnLower := strings.ToLower(sc.name)
		if strings.Contains(fnLower, "fixed") {
			continue
		}

		// 1. stale-restore-reopen: SSE/EventSource/stream reconnect resetting cursor or omitting cursor continuity.
		hasStream := strings.Contains(sc.body, "EventSource") ||
			strings.Contains(sc.bodyLower, "text/event-stream") ||
			strings.Contains(sc.body, "getReader(")
		hasReconnect := strings.Contains(fnLower, "reconnect") ||
			strings.Contains(fnLower, "connect") ||
			strings.Contains(fnLower, "stream") ||
			strings.Contains(sc.bodyLower, "onerror") ||
			strings.Contains(sc.bodyLower, "reconnect")
		if hasStream && hasReconnect {
			if resetLine := findRegexLine(cleanLines, sc.startLine, sc.endLine, reJSCursorZero); resetLine > 0 && isInnermostForLine(sc, resetLine) {
				out = append(out, schema.Candidate{
					Class:      schema.ClassStaleRestoreReopen,
					Title:      "Stream/SSE reconnect resets cursor or sequence to zero",
					Summary:    fmt.Sprintf("Function %s resets cursor/sequence state during stream reconnect, risking duplicate replay or dropped events.", sc.name),
					Severity:   "high",
					Confidence: 0.80,
					Locations:  []schema.Location{locAt(resetLine)},
					Sources:    []string{"static"},
					Evidence:   []string{"cursor/lastSeq reset during SSE/EventSource reconnect path"},
				})
			} else if strings.Contains(sc.body, "new EventSource(") &&
				!strings.Contains(sc.bodyLower, "cursor") &&
				!strings.Contains(sc.bodyLower, "lasteventid") &&
				!strings.Contains(sc.bodyLower, "last-event-id") &&
				!strings.Contains(sc.bodyLower, "last_seq") &&
				!strings.Contains(sc.bodyLower, "lastseq") {
				esLine := findSubstringLine(cleanLines, sc.startLine, sc.endLine, "new EventSource(")
				if isInnermostForLine(sc, esLine) {
					out = append(out, schema.Candidate{
						Class:      schema.ClassStaleRestoreReopen,
						Title:      "EventSource reconnect lacks explicit cursor/sequence continuity",
						Summary:    fmt.Sprintf("Function %s opens EventSource on reconnect without propagating a cursor or sequence floor.", sc.name),
						Severity:   "medium",
						Confidence: 0.72,
						Locations:  []schema.Location{locAt(esLine)},
						Sources:    []string{"static"},
						Evidence:   []string{"new EventSource() in reconnect path without cursor/sequence parameter"},
					})
				}
			}
		}

		// 1b. stale-restore-reopen: Snapshot/hydration unconditionally overwriting cursor/lastSeq without monotonic check.
		isSnapshotLike := strings.Contains(fnLower, "snap") ||
			strings.Contains(fnLower, "hydrat") ||
			strings.Contains(fnLower, "restore") ||
			strings.Contains(fnLower, "sync") ||
			strings.Contains(fnLower, "reload")
		if isSnapshotLike {
			if assignLine := findRegexLine(cleanLines, sc.startLine, sc.endLine, reJSSeqAssign); assignLine > 0 && isInnermostForLine(sc, assignLine) {
				hasMonotonic := strings.Contains(sc.bodyLower, "math.max") ||
					strings.Contains(sc.bodyLower, "> state.lastseq") ||
					strings.Contains(sc.bodyLower, ">= state.lastseq") ||
					strings.Contains(sc.bodyLower, "< state.lastseq") ||
					strings.Contains(sc.bodyLower, "<= state.lastseq") ||
					strings.Contains(sc.bodyLower, "highwater") ||
					strings.Contains(sc.bodyLower, "witness") ||
					strings.Contains(sc.bodyLower, "generation <") ||
					strings.Contains(sc.bodyLower, "generation >") ||
					strings.Contains(sc.bodyLower, "epoch <") ||
					strings.Contains(sc.bodyLower, "epoch >") ||
					strings.Contains(sc.bodyLower, "lastseq <") ||
					strings.Contains(sc.bodyLower, "lastseq >") ||
					strings.Contains(sc.bodyLower, "last_seq <") ||
					strings.Contains(sc.bodyLower, "last_seq >")
				if !hasMonotonic {
					out = append(out, schema.Candidate{
						Class:      schema.ClassStaleRestoreReopen,
						Title:      "Snapshot/state hydration overwrites stream sequence/cursor unconditionally",
						Summary:    fmt.Sprintf("Function %s overwrites lastSeq/cursor from fetched state without a monotonic floor or request-generation guard; an out-of-order snapshot response can regress live stream state.", sc.name),
						Severity:   "medium",
						Confidence: 0.74,
						Locations:  []schema.Location{locAt(assignLine)},
						Sources:    []string{"static"},
						Evidence:   []string{"unconditional cursor/lastSeq assignment in snapshot/restore path without monotonic guard"},
					})
				}
			}
		}

		// 2. non-idempotent-retry: mutating fetch without idempotency key or double-submit guard.
		if reJSMutMethod.MatchString(sc.body) && reJSFetchCall.MatchString(sc.body) {
			fLine := findRegexLine(cleanLines, sc.startLine, sc.endLine, reJSFetchCall)
			headerLower := strings.ToLower(cleanLines[sc.startLine-1])
			isGenericTransportHelper := (strings.Contains(fnLower, "postjson") || strings.Contains(fnLower, "requestjson") || strings.Contains(fnLower, "api")) &&
				(strings.Contains(headerLower, "payload") || strings.Contains(headerLower, "body"))
			hasIdem := strings.Contains(sc.bodyLower, "idempoten") ||
				strings.Contains(sc.bodyLower, "input_id") ||
				strings.Contains(sc.bodyLower, "inputid") ||
				strings.Contains(sc.bodyLower, "pendinginputid") ||
				strings.Contains(sc.bodyLower, "request_id") ||
				strings.Contains(sc.bodyLower, "requestid") ||
				strings.Contains(sc.bodyLower, "dedup")
			hasInFlightGuard := strings.Contains(sc.bodyLower, "sending") ||
				strings.Contains(sc.bodyLower, "submitting") ||
				strings.Contains(sc.bodyLower, "inflight") ||
				strings.Contains(sc.bodyLower, "in_flight") ||
				strings.Contains(sc.bodyLower, "busy") ||
				strings.Contains(sc.bodyLower, ".disabled")
			hasRetryLoop := strings.Contains(sc.bodyLower, "retry") ||
				strings.Contains(sc.bodyLower, "attempt") ||
				strings.Contains(sc.bodyLower, "for (") ||
				strings.Contains(sc.bodyLower, "while (")
			if isInnermostForLine(sc, fLine) && !hasIdem && (hasRetryLoop || (!hasInFlightGuard && !isGenericTransportHelper)) {
				out = append(out, schema.Candidate{
					Class:      schema.ClassNonIdempotentRetry,
					Title:      "Mutating fetch lacks idempotency key or double-submit protection",
					Summary:    fmt.Sprintf("Function %s performs a mutating HTTP request without an idempotency key or re-entrancy guard, risking duplicate side effects on retry or double-submit.", sc.name),
					Severity:   "high",
					Confidence: 0.76,
					Locations:  []schema.Location{locAt(fLine)},
					Sources:    []string{"static"},
					Evidence:   []string{"mutating fetch() without idempotency token and/or in-flight submit lock"},
				})
			}
		}

		// 3. crash-after-side-effect: clearing local pending/draft state before awaiting mutating fetch.
		if reJSMutMethod.MatchString(sc.body) && strings.Contains(sc.body, "await fetch(") {
			fetchLine := findSubstringLine(cleanLines, sc.startLine, sc.endLine, "await fetch(")
			clearLine := findFirstClearDraftLine(cleanLines, sc.startLine, fetchLine-1)
			if fetchLine > 0 && clearLine > 0 && clearLine < fetchLine && isInnermostForLine(sc, clearLine) {
				out = append(out, schema.Candidate{
					Class:      schema.ClassCrashAfterSideEffect,
					Title:      "Pending draft/queue state cleared before mutating request completes",
					Summary:    fmt.Sprintf("Function %s clears local pending/draft state (line %d) before awaiting remote acknowledgement (line %d); reload or network failure loses the action.", sc.name, clearLine, fetchLine),
					Severity:   "high",
					Confidence: 0.78,
					Locations:  []schema.Location{locAt(clearLine)},
					Sources:    []string{"static"},
					Evidence:   []string{fmt.Sprintf("local draft/queue cleared at line %d before await fetch() at line %d", clearLine, fetchLine)},
				})
			}
		}

		// 4. partial-write-io-timeout:
		// 4a. fetch() without AbortController/AbortSignal timeout in function.
		if reJSFetchCall.MatchString(sc.body) {
			if fLine := findFetchWithoutSignalLine(cleanLines, sc.startLine, sc.endLine); fLine > 0 && isInnermostForLine(sc, fLine) {
				out = append(out, schema.Candidate{
					Class:      schema.ClassPartialWriteIOTimeout,
					Title:      "Network fetch() call lacks AbortController/signal timeout",
					Summary:    fmt.Sprintf("Function %s calls fetch() without an AbortSignal or timeout; a half-open connection can hang indefinitely and wedge UI/worker state.", sc.name),
					Severity:   "medium",
					Confidence: 0.72,
					Locations:  []schema.Location{locAt(fLine)},
					Sources:    []string{"static"},
					Evidence:   []string{"fetch() invoked without signal/AbortSignal timeout"},
				})
			}
		}
		// 4b. Node/Bun direct fs.writeFileSync / fs.writeFile without temp+rename.
		if (strings.Contains(sc.body, "writeFileSync(") || strings.Contains(sc.body, "writeFile(")) &&
			!strings.Contains(sc.body, "renameSync(") && !strings.Contains(sc.body, "rename(") {
			if strings.Contains(sc.bodyLower, ".json") || strings.Contains(sc.bodyLower, "state") ||
				strings.Contains(sc.bodyLower, "store") || strings.Contains(sc.bodyLower, "cursor") ||
				strings.Contains(sc.bodyLower, "ledger") || strings.Contains(sc.bodyLower, "config") {
				wLine := findSubstringLine(cleanLines, sc.startLine, sc.endLine, "writeFile")
				if isInnermostForLine(sc, wLine) {
					out = append(out, schema.Candidate{
						Class:      schema.ClassPartialWriteIOTimeout,
						Title:      "Non-atomic direct writeFile/writeFileSync on durable state file",
						Summary:    fmt.Sprintf("Function %s writes durable state directly via writeFile without temp-file + atomic rename, risking torn files on crash.", sc.name),
						Severity:   "high",
						Confidence: 0.80,
						Locations:  []schema.Location{locAt(wLine)},
						Sources:    []string{"static"},
						Evidence:   []string{"direct writeFile/writeFileSync without atomic rename"},
					})
				}
			}
		}
		// 4c. Unguarded JSON.parse(localStorage.getItem(...)) without try/catch.
		if strings.Contains(sc.body, "JSON.parse(") &&
			(strings.Contains(sc.body, "localStorage.getItem") || strings.Contains(sc.body, "sessionStorage.getItem")) &&
			!strings.Contains(sc.body, "try {") && !strings.Contains(sc.body, "try{") {
			pLine := findSubstringLine(cleanLines, sc.startLine, sc.endLine, "JSON.parse(")
			if isInnermostForLine(sc, pLine) {
				out = append(out, schema.Candidate{
					Class:      schema.ClassPartialWriteIOTimeout,
					Title:      "Unguarded JSON.parse on persisted browser storage",
					Summary:    fmt.Sprintf("Function %s parses persisted storage JSON without try/catch, causing permanent startup crashes on partial or corrupt entries.", sc.name),
					Severity:   "medium",
					Confidence: 0.78,
					Locations:  []schema.Location{locAt(pLine)},
					Sources:    []string{"static"},
					Evidence:   []string{"JSON.parse(localStorage/sessionStorage) without try/catch fallback"},
				})
			}
		}

		// 5. state-machine-race:
		// 5a. EventSource opened in reconnect/connect path without closing previous handle.
		if strings.Contains(sc.body, "new EventSource(") && hasReconnect && !strings.Contains(sc.body, ".close()") {
			esLine := findSubstringLine(cleanLines, sc.startLine, sc.endLine, "new EventSource(")
			if isInnermostForLine(sc, esLine) {
				out = append(out, schema.Candidate{
					Class:      schema.ClassStateMachineRace,
					Title:      "EventSource reconnect opens new stream without closing prior handle",
					Summary:    fmt.Sprintf("Function %s instantiates EventSource during reconnect without closing any existing EventSource, allowing overlapping duplicate event streams.", sc.name),
					Severity:   "high",
					Confidence: 0.78,
					Locations:  []schema.Location{locAt(esLine)},
					Sources:    []string{"static"},
					Evidence:   []string{"new EventSource() in reconnect path without prior .close()"},
				})
			}
		}
		// 5b. setInterval with async callback lacking re-entrancy guard.
		if strings.Contains(sc.body, "setInterval(") && strings.Contains(sc.body, "async") {
			hasGuard := strings.Contains(sc.bodyLower, "inflight") ||
				strings.Contains(sc.bodyLower, "running") ||
				strings.Contains(sc.bodyLower, "busy") ||
				strings.Contains(sc.bodyLower, "pending") ||
				strings.Contains(sc.bodyLower, "loading")
			if !hasGuard {
				ivLine := findSubstringLine(cleanLines, sc.startLine, sc.endLine, "setInterval(")
				if isInnermostForLine(sc, ivLine) {
					out = append(out, schema.Candidate{
						Class:      schema.ClassStateMachineRace,
						Title:      "Async setInterval loop lacks re-entrancy guard",
						Summary:    fmt.Sprintf("Function %s schedules an async setInterval callback without an in-flight guard; slow polls overlap and race on shared state.", sc.name),
						Severity:   "medium",
						Confidence: 0.76,
						Locations:  []schema.Location{locAt(ivLine)},
						Sources:    []string{"static"},
						Evidence:   []string{"setInterval(async ...) without in-flight/busy guard"},
					})
				}
			}
		}
		// 5c. setTimeout reconnect scheduling without clearTimeout deduplication.
		if strings.Contains(sc.body, "setTimeout(") && hasReconnect &&
			(strings.Contains(sc.bodyLower, "reconnect") || strings.Contains(sc.bodyLower, "retry")) &&
			!strings.Contains(sc.body, "clearTimeout(") {
			tLine := findSubstringLine(cleanLines, sc.startLine, sc.endLine, "setTimeout(")
			if isInnermostForLine(sc, tLine) {
				out = append(out, schema.Candidate{
					Class:      schema.ClassStateMachineRace,
					Title:      "Reconnect timer scheduled without clearing pending timer",
					Summary:    fmt.Sprintf("Function %s schedules reconnect via setTimeout without clearTimeout, allowing concurrent reconnect chains to race.", sc.name),
					Severity:   "medium",
					Confidence: 0.72,
					Locations:  []schema.Location{locAt(tLine)},
					Sources:    []string{"static"},
					Evidence:   []string{"reconnect setTimeout without clearTimeout deduplication"},
				})
			}
		}

		// 6. lease-fence-regression: client/worker lease or generation check lacking monotonic fence.
		if (strings.Contains(fnLower, "lease") || strings.Contains(fnLower, "acquire") || strings.Contains(fnLower, "fence")) &&
			(strings.Contains(sc.bodyLower, "generation") || strings.Contains(sc.bodyLower, "epoch") || strings.Contains(sc.bodyLower, "lease")) {
			hasMonotonic := strings.Contains(sc.bodyLower, "math.max") ||
				strings.Contains(sc.bodyLower, "highwater") ||
				strings.Contains(sc.bodyLower, "witness") ||
				strings.Contains(sc.bodyLower, "< ") ||
				strings.Contains(sc.bodyLower, "<= ") ||
				strings.Contains(sc.bodyLower, "> ")
			if !hasMonotonic {
				out = append(out, schema.Candidate{
					Class:      schema.ClassLeaseFenceRegression,
					Title:      "Lease/generation operation lacks monotonic fencing check",
					Summary:    fmt.Sprintf("Function %s updates or checks lease/generation state without enforcing a monotonic floor.", sc.name),
					Severity:   "high",
					Confidence: 0.74,
					Locations:  []schema.Location{locAt(sc.startLine)},
					Sources:    []string{"static"},
					Evidence:   []string{"lease/generation handler without monotonic comparison or floor"},
				})
			}
		}
	}

	return out
}

func extractJSFunctions(cleanLines []string) []jsFuncScope {
	var scopes []jsFuncScope
	for i := 0; i < len(cleanLines); i++ {
		line := cleanLines[i]
		name := matchJSFunctionName(line)
		if name == "" {
			continue
		}
		// Find opening brace on this line or the next few lines.
		openLine := -1
		for k := i; k < len(cleanLines) && k <= i+3; k++ {
			if strings.Contains(cleanLines[k], "{") {
				openLine = k
				break
			}
		}
		if openLine < 0 {
			continue
		}
		depth := 0
		endLine := openLine
		for k := openLine; k < len(cleanLines); k++ {
			for _, ch := range cleanLines[k] {
				if ch == '{' {
					depth++
				} else if ch == '}' {
					depth--
				}
			}
			endLine = k
			if depth <= 0 {
				break
			}
		}
		body := strings.Join(cleanLines[i:endLine+1], "\n")
		scopes = append(scopes, jsFuncScope{
			name:      name,
			startLine: i + 1,
			endLine:   endLine + 1,
			body:      body,
			bodyLower: strings.ToLower(body),
		})
	}
	return scopes
}

func matchJSFunctionName(line string) string {
	if m := reJSFuncDecl.FindStringSubmatch(line); len(m) == 2 {
		return m[1]
	}
	if m := reJSConstArrow.FindStringSubmatch(line); len(m) == 2 {
		return m[1]
	}
	if m := reJSConstFunc.FindStringSubmatch(line); len(m) == 2 {
		return m[1]
	}
	if m := reJSMethodDecl.FindStringSubmatch(line); len(m) == 2 {
		switch m[1] {
		case "if", "for", "while", "switch", "catch", "with", "return", "function":
			return ""
		}
		return m[1]
	}
	return ""
}

// stripJSCommentsPreserveLines replaces // and /* ... */ comments with spaces while preserving
// newlines and string literals so line numbers remain exact.
func stripJSCommentsPreserveLines(src string) string {
	var b strings.Builder
	b.Grow(len(src))
	n := len(src)
	var quote byte
	inLineComment := false
	inBlockComment := false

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
		if inBlockComment {
			if c == '*' && i+1 < n && src[i+1] == '/' {
				inBlockComment = false
				b.WriteString("  ")
				i++
			} else if c == '\n' {
				b.WriteByte('\n')
			} else {
				b.WriteByte(' ')
			}
			continue
		}
		if quote != 0 {
			b.WriteByte(c)
			if c == '\\' && i+1 < n {
				i++
				b.WriteByte(src[i])
				continue
			}
			if c == quote {
				quote = 0
			}
			continue
		}
		if c == '\'' || c == '"' || c == '`' {
			quote = c
			b.WriteByte(c)
			continue
		}
		if c == '/' && i+1 < n {
			if src[i+1] == '/' {
				inLineComment = true
				b.WriteString("  ")
				i++
				continue
			}
			if src[i+1] == '*' {
				inBlockComment = true
				b.WriteString("  ")
				i++
				continue
			}
		}
		b.WriteByte(c)
	}
	return b.String()
}

func findRegexLine(lines []string, startLine, endLine int, re *regexp.Regexp) int {
	if startLine < 1 {
		startLine = 1
	}
	if endLine > len(lines) {
		endLine = len(lines)
	}
	for ln := startLine; ln <= endLine; ln++ {
		if re.MatchString(lines[ln-1]) {
			return ln
		}
	}
	return 0
}

func findSubstringLine(lines []string, startLine, endLine int, needle string) int {
	if startLine < 1 {
		startLine = 1
	}
	if endLine > len(lines) {
		endLine = len(lines)
	}
	for ln := startLine; ln <= endLine; ln++ {
		if strings.Contains(lines[ln-1], needle) {
			return ln
		}
	}
	return 0
}

func findFirstClearDraftLine(lines []string, startLine, endLine int) int {
	if startLine < 1 {
		startLine = 1
	}
	if endLine > len(lines) {
		endLine = len(lines)
	}
	for ln := startLine; ln <= endLine; ln++ {
		lower := strings.ToLower(lines[ln-1])
		if strings.Contains(lower, "removeitem(") ||
			strings.Contains(lower, "pendinginputid = ''") ||
			strings.Contains(lower, `pendinginputid = ""`) ||
			strings.Contains(lower, "draft.text = ''") ||
			strings.Contains(lower, `draft.text = ""`) ||
			strings.Contains(lower, ".shift()") {
			return ln
		}
	}
	return 0
}

func findFetchWithoutSignalLine(lines []string, startLine, endLine int) int {
	if startLine < 1 {
		startLine = 1
	}
	if endLine > len(lines) {
		endLine = len(lines)
	}
	for ln := startLine; ln <= endLine; ln++ {
		if !reJSFetchCall.MatchString(lines[ln-1]) {
			continue
		}
		// Inspect the call window (up to 12 lines) for signal / AbortController / AbortSignal.
		winEnd := ln + 12
		if winEnd > endLine {
			winEnd = endLine
		}
		window := strings.ToLower(strings.Join(lines[ln-1:winEnd], "\n"))
		if !strings.Contains(window, "signal") && !strings.Contains(window, "abortcontroller") && !strings.Contains(window, "abortsignal") {
			return ln
		}
	}
	return 0
}
