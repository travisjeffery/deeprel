package scan

import (
	"fmt"
	"go/ast"
	"go/token"
	"strings"

	"github.com/travisjeffery/deeprel/internal/oracle"
	"github.com/travisjeffery/deeprel/internal/schema"
)

func analyzeGoFile(fset *token.FileSet, file *ast.File, relPath, src string) []schema.Candidate {
	var out []schema.Candidate
	lines := strings.Split(src, "\n")
	fileLower := strings.ToLower(src)
	fileHasSetpgid := strings.Contains(fileLower, "setpgid")

	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}
		fnName := fn.Name.Name
		sym := funcSymbol(fn)
		fnLower := strings.ToLower(fnName)
		startPos := fset.Position(fn.Pos())
		endPos := fset.Position(fn.End())
		bodyText := sliceLines(lines, startPos.Line, endPos.Line)
		bodyLower := strings.ToLower(bodyText)

		locAt := func(line int) schema.Location {
			if line <= 0 {
				line = startPos.Line
			}
			return schema.Location{
				File:    relPath,
				Line:    line,
				Symbol:  sym,
				Snippet: lineSnippet(lines, line),
			}
		}

		// 1. crash-after-side-effect
		if hasSideEffectBeforeCommit(fnLower, bodyLower) {
			out = append(out, schema.Candidate{
				Class:      schema.ClassCrashAfterSideEffect,
				Title:      "External side effect emitted before durable commit",
				Summary:    fmt.Sprintf("Function %s performs an external delivery/side effect before persisting committed state without staged intent or receipt reconciliation.", sym),
				Severity:   "high",
				Confidence: 0.85,
				Locations:  []schema.Location{locAt(startPos.Line)},
				Sources:    []string{"static"},
				Invariant:  oracle.InvariantAtMostOnceDelivery,
				SuggestedSchedule: []schema.Step{
					{Op: "enqueue", Key: "msg-1", Value: "payload-1"},
					{Op: "fault", Kind: "sigkill", At: "after_deliver_before_commit"},
					{Op: "deliver"},
					{Op: "restart"},
					{Op: "deliver"},
				},
				Evidence: []string{"external delivery precedes local outbox/state commit without staged reconciliation"},
			})
		} else if extLine, persistLine, extName, persistName, hit := findSideEffectBeforePersistGo(fset, fn, fnLower, bodyLower); hit {
			out = append(out, schema.Candidate{
				Class:      schema.ClassCrashAfterSideEffect,
				Title:      "External side effect precedes durable state persistence",
				Summary:    fmt.Sprintf("Function %s invokes external side effect %s (line %d) before durable state persistence %s (line %d) without prior staged intent or reconciliation; a crash in that window can lose or duplicate the effect.", sym, extName, extLine, persistName, persistLine),
				Severity:   "high",
				Confidence: 0.74,
				Locations:  []schema.Location{locAt(extLine)},
				Sources:    []string{"static"},
				Invariant:  oracle.InvariantAtMostOnceDelivery,
				Evidence:   []string{fmt.Sprintf("%s at line %d precedes %s at line %d without staged intent", extName, extLine, persistName, persistLine)},
			})
		}

		// 2. non-idempotent-retry
		if hasNonIdempotentMutation(fn, fnLower, bodyLower) {
			out = append(out, schema.Candidate{
				Class:      schema.ClassNonIdempotentRetry,
				Title:      "Non-idempotent mutation path vulnerable to duplicate retries",
				Summary:    fmt.Sprintf("Function %s mutates durable balance/state without checking an idempotency key ledger prior to applying.", sym),
				Severity:   "high",
				Confidence: 0.82,
				Locations:  []schema.Location{locAt(startPos.Line)},
				Sources:    []string{"static"},
				Invariant:  oracle.InvariantIdempotentApplyAndState,
				SuggestedSchedule: []schema.Step{
					{Op: "apply", Key: "tx-1", Value: "100"},
					{Op: "fault", Kind: "duplicate", Count: 1},
				},
				Evidence: []string{"additive state mutation without prior idempotency/deduplication guard"},
			})
		} else if line, detail, hit := findNonIdempotentRetryOrHandlerGo(fset, fn, fnLower, bodyLower); hit {
			out = append(out, schema.Candidate{
				Class:      schema.ClassNonIdempotentRetry,
				Title:      "Retry or mutating handler lacks idempotency deduplication guard",
				Summary:    fmt.Sprintf("Function %s %s without a visible idempotency/deduplication guard.", sym, detail),
				Severity:   "medium",
				Confidence: 0.72,
				Locations:  []schema.Location{locAt(line)},
				Sources:    []string{"static"},
				Evidence:   []string{detail},
			})
		}

		// 3. partial-write-io-timeout
		if hasDirectNonAtomicWrite(fn, fnLower, bodyLower) {
			c := schema.Candidate{
				Class:      schema.ClassPartialWriteIOTimeout,
				Title:      "Non-atomic in-place state file write vulnerable to torn writes",
				Summary:    fmt.Sprintf("Function %s overwrites durable state in-place without temp-file + fsync + atomic rename.", sym),
				Severity:   "high",
				Confidence: 0.80,
				Locations:  []schema.Location{locAt(firstWriteCallLine(fset, fn, startPos.Line))},
				Sources:    []string{"static"},
				Invariant:  oracle.InvariantIdempotentApplyAndState,
				Evidence:   []string{"in-place file write/truncate without atomic rename"},
			}
			if strings.Contains(bodyLower, "o_trunc") || strings.Contains(fnLower, "writeinplace") {
				c.SuggestedSchedule = []schema.Step{
					{Op: "apply", Key: "tx-1", Value: "100"},
					{Op: "fault", Kind: "partial_write", At: "mid_state_write", Bytes: 12},
					{Op: "apply", Key: "tx-2", Value: "50"},
					{Op: "restart"},
				}
			}
			out = append(out, c)
		}
		if line, detail, hit := findUncheckedWritableCloseOrSyncGo(fset, fn, fnLower, bodyLower); hit {
			out = append(out, schema.Candidate{
				Class:      schema.ClassPartialWriteIOTimeout,
				Title:      "Unchecked write/sync/close error on durable file or stream",
				Summary:    fmt.Sprintf("Function %s %s, allowing flush or disk-full errors to pass silently.", sym, detail),
				Severity:   "medium",
				Confidence: 0.76,
				Locations:  []schema.Location{locAt(line)},
				Sources:    []string{"static"},
				Evidence:   []string{detail},
			})
		}
		if line, hit := findUncheckedScannerErrGo(fset, fn); hit {
			out = append(out, schema.Candidate{
				Class:      schema.ClassPartialWriteIOTimeout,
				Title:      "bufio.Scanner loop ignores terminal Err() check",
				Summary:    fmt.Sprintf("Function %s reads a stream with bufio.NewScanner but never checks scanner.Err(), treating broken pipes or oversized lines as clean EOF.", sym),
				Severity:   "medium",
				Confidence: 0.80,
				Locations:  []schema.Location{locAt(line)},
				Sources:    []string{"static"},
				Evidence:   []string{"bufio.Scanner.Scan loop without terminal Err() check"},
			})
		}
		if line, detail, hit := findUnboundedIOGo(fset, fn, bodyLower); hit {
			out = append(out, schema.Candidate{
				Class:      schema.ClassPartialWriteIOTimeout,
				Title:      "Unbounded I/O or HTTP client without explicit timeout/size limit",
				Summary:    fmt.Sprintf("Function %s %s, risking indefinite hangs or unbounded memory growth under partial/stalled I/O.", sym, detail),
				Severity:   "medium",
				Confidence: 0.72,
				Locations:  []schema.Location{locAt(line)},
				Sources:    []string{"static"},
				Evidence:   []string{detail},
			})
		}

		// 4. stale-restore-reopen
		if hasUnfencedRestore(fnLower, bodyLower) {
			out = append(out, schema.Candidate{
				Class:      schema.ClassStaleRestoreReopen,
				Title:      "Snapshot restore lacks monotonic generation/epoch witness advance",
				Summary:    fmt.Sprintf("Function %s restores state from snapshot without advancing active generation past a durable witness high-water mark.", sym),
				Severity:   "high",
				Confidence: 0.84,
				Locations:  []schema.Location{locAt(startPos.Line)},
				Sources:    []string{"static"},
				Invariant:  oracle.InvariantMonotonicGenerationFence,
				SuggestedSchedule: []schema.Step{
					{Op: "acquire", Key: "node-a", Generation: 1},
					{Op: "snapshot"},
					{Op: "acquire", Key: "node-b", Generation: 2},
					{Op: "restore"},
					{Op: "write", Key: "node-a", Value: "stale", Generation: 1},
				},
				Evidence: []string{"snapshot state restored directly without advancing monotonic witness generation"},
			})
		} else if line, detail, hit := findUnfencedReloadOrResumeGo(fset, fn, fnLower, bodyLower); hit {
			out = append(out, schema.Candidate{
				Class:      schema.ClassStaleRestoreReopen,
				Title:      "State restore/resume resets generation, cursor, or session without monotonic fence",
				Summary:    fmt.Sprintf("Function %s %s without enforcing a durable monotonic high-water mark.", sym, detail),
				Severity:   "medium",
				Confidence: 0.72,
				Locations:  []schema.Location{locAt(line)},
				Sources:    []string{"static"},
				Evidence:   []string{detail},
			})
		}

		// 5. lease-fence-regression
		if hasLeaseFenceRegression(fn, fnLower, bodyLower) {
			out = append(out, schema.Candidate{
				Class:      schema.ClassLeaseFenceRegression,
				Title:      "Lease/generation check vulnerable to fencing regression",
				Summary:    fmt.Sprintf("Function %s validates or mutates generation/lease state without enforcing a monotonic durable fence.", sym),
				Severity:   "high",
				Confidence: 0.78,
				Locations:  []schema.Location{locAt(startPos.Line)},
				Sources:    []string{"static"},
				Invariant:  oracle.InvariantMonotonicGenerationFence,
				SuggestedSchedule: []schema.Step{
					{Op: "acquire", Key: "node-a", Generation: 1},
					{Op: "snapshot"},
					{Op: "acquire", Key: "node-b", Generation: 2},
					{Op: "restore"},
					{Op: "write", Key: "node-a", Value: "stale", Generation: 1},
				},
				Evidence: []string{"generation/lease operation lacks monotonic witness fence check"},
			})
		} else if line, detail, hit := findLockOrPIDFenceHazardGo(fset, fn, fnLower, bodyLower); hit {
			out = append(out, schema.Candidate{
				Class:      schema.ClassLeaseFenceRegression,
				Title:      "Lock, lease, or PID ownership lacks atomic claim or identity fence",
				Summary:    fmt.Sprintf("Function %s %s, risking stale ownership takeover or PID-reuse signaling.", sym, detail),
				Severity:   "high",
				Confidence: 0.75,
				Locations:  []schema.Location{locAt(line)},
				Sources:    []string{"static"},
				Evidence:   []string{detail},
			})
		}

		// 6. state-machine-race
		if hasUnsyncGoroutineMutation(fn, bodyLower) {
			out = append(out, schema.Candidate{
				Class:      schema.ClassStateMachineRace,
				Title:      "Unsynchronized concurrent state mutation in goroutine",
				Summary:    fmt.Sprintf("Function %s spawns a goroutine mutating state without mutex, atomic, or channel synchronization.", sym),
				Severity:   "medium",
				Confidence: 0.72,
				Locations:  []schema.Location{locAt(startPos.Line)},
				Sources:    []string{"static"},
				Evidence:   []string{"go statement mutates captured state without visible lock/atomic synchronization"},
			})
		}
		if line, detail, hit := findUnixSocketListenRaceGo(fset, fn, bodyLower); hit {
			out = append(out, schema.Candidate{
				Class:      schema.ClassStateMachineRace,
				Title:      "Unix domain socket unlink-before-listen race without exclusive lock",
				Summary:    fmt.Sprintf("Function %s %s; concurrent startups can unlink a live daemon socket and create split-brain listeners.", sym, detail),
				Severity:   "high",
				Confidence: 0.79,
				Locations:  []schema.Location{locAt(line)},
				Sources:    []string{"static"},
				Evidence:   []string{detail},
			})
		}
		if line, detail, hit := findSubprocessPipeOrSignalRaceGo(fset, fn, bodyLower, fileHasSetpgid); hit {
			out = append(out, schema.Candidate{
				Class:      schema.ClassStateMachineRace,
				Title:      "Subprocess pipe, wait, or signal shutdown race",
				Summary:    fmt.Sprintf("Function %s %s.", sym, detail),
				Severity:   "medium",
				Confidence: 0.75,
				Locations:  []schema.Location{locAt(line)},
				Sources:    []string{"static"},
				Evidence:   []string{detail},
			})
		}
		if line, detail, hit := findUnlockRelockStateRaceGo(fset, fn, bodyLower); hit {
			out = append(out, schema.Candidate{
				Class:      schema.ClassStateMachineRace,
				Title:      "Mutex unlock-and-relock state transition without post-lock re-validation",
				Summary:    fmt.Sprintf("Function %s %s, allowing interleaved transitions during the unlocked window to be clobbered.", sym, detail),
				Severity:   "medium",
				Confidence: 0.70,
				Locations:  []schema.Location{locAt(line)},
				Sources:    []string{"static"},
				Evidence:   []string{detail},
			})
		}
	}

	return out
}

func funcSymbol(fn *ast.FuncDecl) string {
	if fn.Recv == nil || len(fn.Recv.List) == 0 {
		return fn.Name.Name
	}
	recv := recvTypeName(fn.Recv.List[0].Type)
	if recv == "" {
		return fn.Name.Name
	}
	return recv + "." + fn.Name.Name
}

func recvTypeName(expr ast.Expr) string {
	switch t := expr.(type) {
	case *ast.Ident:
		return t.Name
	case *ast.StarExpr:
		return recvTypeName(t.X)
	case *ast.IndexExpr:
		return recvTypeName(t.X)
	case *ast.IndexListExpr:
		return recvTypeName(t.X)
	default:
		return ""
	}
}

func callName(call *ast.CallExpr) (pkgOrRecv, method string) {
	switch fun := call.Fun.(type) {
	case *ast.Ident:
		return "", fun.Name
	case *ast.SelectorExpr:
		if id, ok := fun.X.(*ast.Ident); ok {
			return id.Name, fun.Sel.Name
		}
		if sel, ok := fun.X.(*ast.SelectorExpr); ok {
			return sel.Sel.Name, fun.Sel.Name
		}
		return "", fun.Sel.Name
	default:
		return "", ""
	}
}

func exprTextLower(expr ast.Expr) string {
	switch e := expr.(type) {
	case *ast.Ident:
		return strings.ToLower(e.Name)
	case *ast.BasicLit:
		return strings.ToLower(e.Value)
	case *ast.SelectorExpr:
		return exprTextLower(e.X) + "." + strings.ToLower(e.Sel.Name)
	case *ast.StarExpr:
		return "*" + exprTextLower(e.X)
	case *ast.UnaryExpr:
		return e.Op.String() + exprTextLower(e.X)
	case *ast.ParenExpr:
		return "(" + exprTextLower(e.X) + ")"
	case *ast.CallExpr:
		var parts []string
		parts = append(parts, exprTextLower(e.Fun))
		for _, a := range e.Args {
			parts = append(parts, exprTextLower(a))
		}
		return strings.Join(parts, " ")
	case *ast.BinaryExpr:
		return exprTextLower(e.X) + " " + exprTextLower(e.Y)
	default:
		return ""
	}
}

// Phase 1 fixture rule (preserved verbatim in behavior).
func hasSideEffectBeforeCommit(fnLower, bodyLower string) bool {
	if strings.Contains(fnLower, "fixed") || strings.Contains(bodyLower, "reconcil") || strings.Contains(bodyLower, "deliveridempotent") {
		return false
	}
	hasExternal := strings.Contains(bodyLower, "appendexternaldelivery") ||
		strings.Contains(bodyLower, "sendexternal") ||
		strings.Contains(bodyLower, "publish(") ||
		strings.Contains(bodyLower, "receiver_log")
	hasCommitAfter := strings.Contains(bodyLower, `"committed"`) ||
		strings.Contains(bodyLower, "saveoutbox") ||
		strings.Contains(bodyLower, "markcommitted")
	hasStaged := strings.Contains(bodyLower, `"staged"`)
	return hasExternal && hasCommitAfter && !hasStaged
}

func findSideEffectBeforePersistGo(fset *token.FileSet, fn *ast.FuncDecl, fnLower, bodyLower string) (int, int, string, string, bool) {
	if strings.Contains(fnLower, "fixed") || strings.Contains(fnLower, "reconcil") ||
		strings.Contains(fnLower, "observe") || strings.Contains(bodyLower, "reconcil") ||
		strings.Contains(bodyLower, `"staged"`) || strings.Contains(bodyLower, "intent") {
		return 0, 0, "", "", false
	}
	firstExtLine := 0
	firstExtName := ""
	firstPersistLine := 0
	lastPersistLine := 0
	lastPersistName := ""

	ast.Inspect(fn.Body, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		recv, meth := callName(call)
		line := fset.Position(call.Pos()).Line
		rl := strings.ToLower(recv)
		ml := strings.ToLower(meth)

		isExternal := false
		switch {
		case (rl == "http" && (ml == "post" || ml == "postform")) || (ml == "do" && (strings.Contains(rl, "client") || strings.Contains(rl, "http"))):
			isExternal = true
		case ml == "start" && (rl == "cmd" || strings.HasSuffix(rl, "cmd")):
			isExternal = true
		case strings.HasPrefix(ml, "deliver") || strings.HasPrefix(ml, "publish") ||
			strings.HasPrefix(ml, "dispatch") || strings.HasPrefix(ml, "sendexternal"):
			if !strings.Contains(ml, "idempotent") {
				isExternal = true
			}
		}
		if isExternal && firstExtLine == 0 {
			firstExtLine = line
			if recv != "" {
				firstExtName = recv + "." + meth
			} else {
				firstExtName = meth
			}
		}

		isPersist := false
		switch {
		case (rl == "os" && (ml == "writefile" || ml == "rename")):
			isPersist = true
		case strings.HasPrefix(ml, "save") || strings.HasPrefix(ml, "persist") ||
			strings.HasPrefix(ml, "markcommitted") || strings.HasPrefix(ml, "writeatomic") ||
			strings.HasPrefix(ml, "writestate") || strings.HasPrefix(ml, "writemeta") ||
			(ml == "commit" && (rl == "tx" || strings.Contains(rl, "tx") || strings.Contains(rl, "store"))):
			isPersist = true
		}
		if isPersist {
			if firstPersistLine == 0 {
				firstPersistLine = line
			}
			if line > lastPersistLine {
				lastPersistLine = line
				if recv != "" {
					lastPersistName = recv + "." + meth
				} else {
					lastPersistName = meth
				}
			}
		}
		return true
	})

	// Flag only when an external side effect happens BEFORE any durable local write/stage,
	// and a durable state write happens AFTER it.
	if firstExtLine > 0 && lastPersistLine > firstExtLine && (firstPersistLine == 0 || firstPersistLine >= firstExtLine) {
		return firstExtLine, lastPersistLine, firstExtName, lastPersistName, true
	}
	return 0, 0, "", "", false
}

// Phase 1 fixture rule (preserved verbatim in behavior).
func hasNonIdempotentMutation(fn *ast.FuncDecl, fnLower, bodyLower string) bool {
	if strings.Contains(fnLower, "fixed") {
		return false
	}
	hasAddAssign := false
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		if assign, ok := n.(*ast.AssignStmt); ok && assign.Tok == token.ADD_ASSIGN {
			hasAddAssign = true
			return false
		}
		return true
	})
	if !hasAddAssign {
		return false
	}
	isApplyLike := strings.Contains(fnLower, "apply") || strings.Contains(fnLower, "credit") ||
		strings.Contains(fnLower, "mutate") || strings.Contains(fnLower, "process")
	hasDedupGuard := strings.Contains(bodyLower, "if _, already :=") ||
		strings.Contains(bodyLower, "if _, seen :=") ||
		strings.Contains(bodyLower, "if _, exists :=")
	return isApplyLike && !hasDedupGuard
}

func findNonIdempotentRetryOrHandlerGo(fset *token.FileSet, fn *ast.FuncDecl, fnLower, bodyLower string) (int, string, bool) {
	if strings.Contains(fnLower, "fixed") || strings.Contains(fnLower, "read") ||
		strings.Contains(fnLower, "get") || strings.Contains(fnLower, "list") ||
		strings.Contains(fnLower, "render") || strings.Contains(fnLower, "format") {
		return 0, "", false
	}
	hasIdempotencySignal := strings.Contains(bodyLower, "idempoten") ||
		strings.Contains(bodyLower, "dedup") ||
		strings.Contains(bodyLower, "inputid") ||
		strings.Contains(bodyLower, "input_id") ||
		strings.Contains(bodyLower, "requestid") ||
		strings.Contains(bodyLower, "request_id") ||
		strings.Contains(bodyLower, "on conflict") ||
		strings.Contains(bodyLower, "if _, already") ||
		strings.Contains(bodyLower, "if _, seen") ||
		strings.Contains(bodyLower, "if _, exists") ||
		strings.Contains(bodyLower, "if _, ok")

	// Pattern A: retry/backoff loop wrapping an external or mutating side effect without idempotency key.
	retryLine := 0
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		fl, ok := n.(*ast.ForStmt)
		if !ok || retryLine != 0 {
			return true
		}
		hasSleepOrBackoff := false
		hasMutatingCall := false
		ast.Inspect(fl.Body, func(inner ast.Node) bool {
			call, ok := inner.(*ast.CallExpr)
			if !ok {
				return true
			}
			recv, meth := callName(call)
			rl, ml := strings.ToLower(recv), strings.ToLower(meth)
			if (rl == "time" && (ml == "sleep" || ml == "after")) || strings.Contains(ml, "backoff") {
				hasSleepOrBackoff = true
			}
			if (ml == "do" && (strings.Contains(rl, "client") || strings.Contains(rl, "http"))) ||
				(rl == "http" && ml == "post") ||
				ml == "exec" || ml == "execcontext" ||
				strings.HasPrefix(ml, "send") || strings.HasPrefix(ml, "submit") ||
				strings.HasPrefix(ml, "deliver") || strings.HasPrefix(ml, "dispatch") ||
				strings.HasPrefix(ml, "append") {
				hasMutatingCall = true
			}
			return true
		})
		if hasSleepOrBackoff && hasMutatingCall {
			retryLine = fset.Position(fl.Pos()).Line
		}
		return true
	})
	if retryLine > 0 && !hasIdempotencySignal {
		return retryLine, "retries a mutating/external call inside a backoff loop", true
	}

	// Pattern B: mutating HTTP handler (POST/PUT/DELETE) dispatching work or persisting state without idempotency check.
	if isHTTPHandlerFunc(fn) && !hasIdempotencySignal {
		hasMutatingMethod := strings.Contains(bodyLower, "methodpost") ||
			strings.Contains(bodyLower, "methodput") ||
			strings.Contains(bodyLower, "methoddelete") ||
			strings.Contains(bodyLower, `"post"`)
		hasMutation := strings.Contains(bodyLower, "os.writefile") ||
			strings.Contains(bodyLower, "append") ||
			strings.Contains(bodyLower, ".exec(") ||
			strings.Contains(bodyLower, ".execcontext(") ||
			strings.Contains(bodyLower, "dispatch(") ||
			strings.Contains(bodyLower, "submit(") ||
			strings.Contains(bodyLower, "enqueue(") ||
			strings.Contains(bodyLower, "cmd.start")
		if hasMutatingMethod && hasMutation {
			return fset.Position(fn.Pos()).Line, "handles mutating HTTP requests with durable/external side effects", true
		}
	}

	return 0, "", false
}

func isHTTPHandlerFunc(fn *ast.FuncDecl) bool {
	if fn.Type.Params == nil || len(fn.Type.Params.List) < 2 {
		return false
	}
	hasRW, hasReq := false, false
	for _, field := range fn.Type.Params.List {
		t := exprTextLower(field.Type)
		if strings.Contains(t, "responsewriter") {
			hasRW = true
		}
		if strings.Contains(t, "http.request") {
			hasReq = true
		}
	}
	return hasRW && hasReq
}

func hasDirectNonAtomicWrite(fn *ast.FuncDecl, fnLower, bodyLower string) bool {
	if strings.Contains(fnLower, "atomic") || strings.Contains(fnLower, "fixed") ||
		strings.Contains(fnLower, "observation") || strings.Contains(fnLower, "temp") ||
		strings.Contains(fnLower, "tmp") {
		return false
	}
	if strings.Contains(bodyLower, "os.rename(") || strings.Contains(bodyLower, ".rename(") {
		return false
	}
	hasTruncWrite := strings.Contains(bodyLower, "o_trunc") && strings.Contains(bodyLower, "openfile")
	if hasTruncWrite {
		return true
	}

	durableHint := strings.Contains(bodyLower, ".json") ||
		strings.Contains(bodyLower, ".toml") ||
		strings.Contains(bodyLower, ".yaml") ||
		strings.Contains(bodyLower, ".yml") ||
		strings.Contains(bodyLower, ".state") ||
		strings.Contains(bodyLower, ".pid") ||
		strings.Contains(bodyLower, ".lock") ||
		strings.Contains(bodyLower, ".cursor") ||
		strings.Contains(bodyLower, "state") ||
		strings.Contains(bodyLower, "store") ||
		strings.Contains(bodyLower, "ledger") ||
		strings.Contains(bodyLower, "outbox") ||
		strings.Contains(bodyLower, "checkpoint") ||
		strings.Contains(bodyLower, "snapshot") ||
		strings.Contains(bodyLower, "session") ||
		strings.Contains(bodyLower, "config") ||
		strings.Contains(bodyLower, "meta") ||
		strings.Contains(fnLower, "save") ||
		strings.Contains(fnLower, "write") ||
		strings.Contains(fnLower, "persist") ||
		strings.Contains(fnLower, "store") ||
		strings.Contains(fnLower, "commit")

	if !durableHint {
		return false
	}
	if strings.Contains(bodyLower, "os.tempdir") {
		return false
	}

	foundDirect := false
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok || foundDirect {
			return true
		}
		recv, meth := callName(call)
		if ((recv == "os" || recv == "ioutil") && meth == "WriteFile") || (recv == "os" && meth == "Create") {
			if len(call.Args) >= 1 {
				pathLower := exprTextLower(call.Args[0])
				// Skip documentation / static text / explicit temp file writes.
				if strings.Contains(pathLower, ".md") || strings.Contains(pathLower, ".txt") ||
					strings.Contains(pathLower, ".html") || strings.Contains(pathLower, ".css") ||
					strings.Contains(pathLower, ".tmp") || strings.Contains(pathLower, "temp") {
					return true
				}
			}
			foundDirect = true
		}
		return true
	})
	return foundDirect
}

func firstWriteCallLine(fset *token.FileSet, fn *ast.FuncDecl, fallback int) int {
	line := 0
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		if line > 0 {
			return false
		}
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		recv, meth := callName(call)
		if (recv == "os" || recv == "ioutil") && (meth == "WriteFile" || meth == "Create" || meth == "OpenFile") {
			if len(call.Args) >= 1 {
				pathLower := exprTextLower(call.Args[0])
				if strings.Contains(pathLower, ".md") || strings.Contains(pathLower, ".txt") ||
					strings.Contains(pathLower, ".html") || strings.Contains(pathLower, ".css") ||
					strings.Contains(pathLower, ".tmp") || strings.Contains(pathLower, "temp") {
					return true
				}
			}
			line = fset.Position(call.Pos()).Line
			return false
		}
		return true
	})
	if line > 0 {
		return line
	}
	return fallback
}

func findUncheckedWritableCloseOrSyncGo(fset *token.FileSet, fn *ast.FuncDecl, fnLower, bodyLower string) (int, string, bool) {
	if strings.Contains(fnLower, "fixed") {
		return 0, "", false
	}

	// Track file identifiers explicitly opened for writing AND actually written to in this function.
	writableVars := make(map[string]int)
	writtenVars := make(map[string]bool)
	checkedCloseVars := make(map[string]bool)
	checkedSyncVars := make(map[string]bool)
	httpEncoders := make(map[string]bool)
	isHTTPHelper := isHTTPResponseWriterFunc(fn)

	// Detect named error return parameter (e.g. func foo() (err error)), where defer func() { cerr := f.Close(); ... } may handle it.
	hasNamedErrReturn := false
	if fn.Type.Results != nil {
		for _, field := range fn.Type.Results.List {
			if len(field.Names) > 0 && exprTextLower(field.Type) == "error" {
				hasNamedErrReturn = true
			}
		}
	}

	ast.Inspect(fn.Body, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.AssignStmt:
			if len(node.Rhs) == 1 {
				if call, ok := node.Rhs[0].(*ast.CallExpr); ok {
					recv, meth := callName(call)
					if isWritableOpenCall(recv, meth, call) && len(node.Lhs) >= 1 {
						if id, ok := node.Lhs[0].(*ast.Ident); ok && id.Name != "_" {
							writableVars[id.Name] = fset.Position(call.Pos()).Line
						}
					}
					if meth == "NewEncoder" && len(call.Args) == 1 && len(node.Lhs) >= 1 {
						if id, ok := node.Lhs[0].(*ast.Ident); ok {
							if isHTTPHelper {
								httpEncoders[id.Name] = true
							}
							if argID, ok := call.Args[0].(*ast.Ident); ok {
								writtenVars[argID.Name] = true
							}
						}
					}
					if meth == "NewWriter" && len(call.Args) >= 1 {
						if argID, ok := call.Args[0].(*ast.Ident); ok {
							writtenVars[argID.Name] = true
						}
					}
					if meth == "Close" && recv != "" && !allBlankLHS(node.Lhs) {
						checkedCloseVars[recv] = true
					}
					if meth == "Sync" && recv != "" && !allBlankLHS(node.Lhs) {
						checkedSyncVars[recv] = true
					}
				}
			}
		case *ast.CallExpr:
			recv, meth := callName(node)
			if recv != "" && (meth == "Write" || meth == "WriteString" || meth == "WriteByte" || meth == "WriteAt") {
				writtenVars[recv] = true
			}
			if (recv == "fmt" && strings.HasPrefix(meth, "Fprint")) || (recv == "io" && (meth == "WriteString" || meth == "Copy" || meth == "CopyN")) {
				if len(node.Args) >= 1 {
					if argID, ok := node.Args[0].(*ast.Ident); ok {
						writtenVars[argID.Name] = true
					}
				}
			}
			if meth == "NewEncoder" && len(node.Args) == 1 {
				if argID, ok := node.Args[0].(*ast.Ident); ok {
					writtenVars[argID.Name] = true
				}
			}
		case *ast.ReturnStmt:
			for _, res := range node.Results {
				if call, ok := res.(*ast.CallExpr); ok {
					recv, meth := callName(call)
					if meth == "Close" && recv != "" {
						checkedCloseVars[recv] = true
					}
					if meth == "Sync" && recv != "" {
						checkedSyncVars[recv] = true
					}
				}
			}
		}
		return true
	})

	// 1. Check `defer f.Close()` on writable files that are actually written to in this function
	// when f.Close() is never checked on return.
	for _, stmt := range fn.Body.List {
		ds, ok := stmt.(*ast.DeferStmt)
		if !ok {
			continue
		}
		recv, meth := callName(ds.Call)
		if meth == "Close" && recv != "" {
			if _, isWritable := writableVars[recv]; isWritable && writtenVars[recv] && !checkedCloseVars[recv] && !hasNamedErrReturn {
				return fset.Position(ds.Pos()).Line,
					fmt.Sprintf("defers unchecked %s.Close() on a written file handle", recv), true
			}
		}
	}

	// 2. Check bare ignored Sync() / Flush() / Encode() / Write() statements at top level of blocks
	// (excluding error-cleanup `if err != nil`, `defer`, HTTP ResponseWriter encoders, and failpoint blocks).
	var foundLine int
	var foundDetail string
	var walkStmts func(stmts []ast.Stmt, inErrBranch bool)
	walkStmts = func(stmts []ast.Stmt, inErrBranch bool) {
		for _, st := range stmts {
			if foundLine > 0 {
				return
			}
			switch s := st.(type) {
			case *ast.DeferStmt:
				continue
			case *ast.IfStmt:
				condLower := exprTextLower(s.Cond)
				isErrIf := strings.Contains(condLower, "err") || strings.Contains(condLower, "fault.") || strings.Contains(condLower, "armed")
				walkStmts(s.Body.List, inErrBranch || isErrIf)
				if s.Else != nil {
					if blk, ok := s.Else.(*ast.BlockStmt); ok {
						walkStmts(blk.List, inErrBranch)
					} else if elsIf, ok := s.Else.(*ast.IfStmt); ok {
						walkStmts([]ast.Stmt{elsIf}, inErrBranch)
					}
				}
			case *ast.ForStmt:
				walkStmts(s.Body.List, inErrBranch)
			case *ast.RangeStmt:
				walkStmts(s.Body.List, inErrBranch)
			case *ast.BlockStmt:
				walkStmts(s.List, inErrBranch)
			case *ast.ExprStmt:
				if inErrBranch {
					continue
				}
				call, ok := s.X.(*ast.CallExpr)
				if !ok {
					continue
				}
				if detail, bad := checkIgnoredIOCall(call, writableVars, checkedSyncVars, httpEncoders, isHTTPHelper); bad {
					foundLine = fset.Position(call.Pos()).Line
					foundDetail = detail
					return
				}
			case *ast.AssignStmt:
				if inErrBranch || !allBlankLHS(s.Lhs) || len(s.Rhs) != 1 {
					continue
				}
				call, ok := s.Rhs[0].(*ast.CallExpr)
				if !ok {
					continue
				}
				if detail, bad := checkIgnoredIOCall(call, writableVars, checkedSyncVars, httpEncoders, isHTTPHelper); bad {
					foundLine = fset.Position(call.Pos()).Line
					foundDetail = detail
					return
				}
			}
		}
	}
	walkStmts(fn.Body.List, false)
	if foundLine > 0 {
		return foundLine, foundDetail, true
	}
	_ = bodyLower
	return 0, "", false
}

func isHTTPResponseWriterFunc(fn *ast.FuncDecl) bool {
	if fn.Type.Params == nil {
		return false
	}
	for _, field := range fn.Type.Params.List {
		if strings.Contains(exprTextLower(field.Type), "responsewriter") {
			return true
		}
	}
	return false
}

func isWritableOpenCall(recv, meth string, call *ast.CallExpr) bool {
	if recv != "os" {
		return false
	}
	if meth == "Create" || meth == "CreateTemp" {
		return true
	}
	if meth == "OpenFile" && len(call.Args) >= 2 {
		flags := exprTextLower(call.Args[1])
		return strings.Contains(flags, "o_wronly") ||
			strings.Contains(flags, "o_rdwr") ||
			strings.Contains(flags, "o_create") ||
			strings.Contains(flags, "o_append") ||
			strings.Contains(flags, "o_trunc")
	}
	return false
}

func allBlankLHS(lhs []ast.Expr) bool {
	if len(lhs) == 0 {
		return false
	}
	for _, e := range lhs {
		id, ok := e.(*ast.Ident)
		if !ok || id.Name != "_" {
			return false
		}
	}
	return true
}

func checkIgnoredIOCall(call *ast.CallExpr, writableVars map[string]int, checkedSyncVars map[string]bool, httpEncoders map[string]bool, isHTTPHelper bool) (string, bool) {
	recv, meth := callName(call)
	rl := strings.ToLower(recv)
	if rl == "" || rl == "b" || rl == "buf" || rl == "sb" || rl == "out" ||
		rl == "bytes" || rl == "strings" || rl == "stderr" || rl == "stdout" || rl == "w" {
		return "", false
	}
	switch meth {
	case "Sync":
		// Skip best-effort directory sync on non-writable handles or when Sync is checked elsewhere.
		if _, isWritable := writableVars[recv]; isWritable && !checkedSyncVars[recv] {
			return fmt.Sprintf("ignores %s.Sync() return error on writable file", recv), true
		}
	case "Flush":
		if strings.Contains(rl, "w") || strings.Contains(rl, "buf") || strings.Contains(rl, "enc") || strings.Contains(rl, "writer") || strings.Contains(rl, "file") {
			return fmt.Sprintf("ignores %s.Flush() return error", recv), true
		}
	case "Encode":
		if httpEncoders[recv] || isHTTPHelper {
			return "", false
		}
		if strings.Contains(rl, "enc") || strings.Contains(rl, "json") || strings.Contains(rl, "writer") {
			return fmt.Sprintf("ignores %s.Encode() return error", recv), true
		}
	case "Write", "WriteString":
		if _, isWritable := writableVars[recv]; isWritable {
			return fmt.Sprintf("ignores %s.%s() return error on writable file", recv, meth), true
		}
		if strings.Contains(rl, "conn") || strings.Contains(rl, "stdin") || strings.Contains(rl, "pipe") || strings.Contains(rl, "sock") {
			return fmt.Sprintf("ignores %s.%s() return error on pipe/socket writer", recv, meth), true
		}
	}
	return "", false
}

func findUncheckedScannerErrGo(fset *token.FileSet, fn *ast.FuncDecl) (int, bool) {
	scannerLine := 0
	hasScan := false
	hasErr := false
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		recv, meth := callName(call)
		if recv == "bufio" && meth == "NewScanner" && scannerLine == 0 {
			scannerLine = fset.Position(call.Pos()).Line
		}
		if meth == "Scan" {
			hasScan = true
		}
		if meth == "Err" {
			hasErr = true
		}
		return true
	})
	if scannerLine > 0 && hasScan && !hasErr {
		return scannerLine, true
	}
	return 0, false
}

func findUnboundedIOGo(fset *token.FileSet, fn *ast.FuncDecl, bodyLower string) (int, string, bool) {
	hasCtxTimeout := strings.Contains(bodyLower, "withtimeout") || strings.Contains(bodyLower, "withdeadline")
	hasLimitReader := strings.Contains(bodyLower, "limitreader")

	var foundLine int
	var foundDetail string
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		if foundLine > 0 {
			return false
		}
		switch node := n.(type) {
		case *ast.CompositeLit:
			if sel, ok := node.Type.(*ast.SelectorExpr); ok {
				if id, ok := sel.X.(*ast.Ident); ok && id.Name == "http" && sel.Sel.Name == "Client" && !hasCtxTimeout {
					hasTimeoutField := false
					for _, elt := range node.Elts {
						if kv, ok := elt.(*ast.KeyValueExpr); ok {
							if k, ok := kv.Key.(*ast.Ident); ok && k.Name == "Timeout" {
								hasTimeoutField = true
							}
						}
					}
					if !hasTimeoutField {
						foundLine = fset.Position(node.Pos()).Line
						foundDetail = "constructs http.Client without a Timeout"
						return false
					}
				}
			}
		case *ast.CallExpr:
			recv, meth := callName(node)
			if (recv == "io" || recv == "ioutil") && meth == "ReadAll" && !hasLimitReader && len(node.Args) == 1 {
				argLower := exprTextLower(node.Args[0])
				if strings.Contains(argLower, ".body") || strings.Contains(argLower, "stdout") ||
					strings.Contains(argLower, "stderr") || strings.Contains(argLower, "pipe") ||
					strings.Contains(argLower, "conn") || strings.Contains(argLower, "stream") {
					foundLine = fset.Position(node.Pos()).Line
					foundDetail = "calls io.ReadAll on network/pipe reader without io.LimitReader"
					return false
				}
			}
		}
		return true
	})
	if foundLine > 0 {
		return foundLine, foundDetail, true
	}
	return 0, "", false
}

// Phase 1 fixture rule (preserved verbatim in behavior).
func hasUnfencedRestore(fnLower, bodyLower string) bool {
	if strings.Contains(fnLower, "fixed") {
		return false
	}
	if !strings.Contains(fnLower, "restore") {
		return false
	}
	hasLoadSnap := strings.Contains(bodyLower, "snapshot")
	hasAdvanceFence := strings.Contains(bodyLower, "nextgen") || strings.Contains(bodyLower, "+ 1")
	return hasLoadSnap && !hasAdvanceFence
}

func findUnfencedReloadOrResumeGo(fset *token.FileSet, fn *ast.FuncDecl, fnLower, bodyLower string) (int, string, bool) {
	if strings.Contains(fnLower, "fixed") {
		return 0, "", false
	}
	isRestoreLike := strings.Contains(fnLower, "restore") ||
		strings.Contains(fnLower, "recover") ||
		strings.Contains(fnLower, "resume") ||
		strings.Contains(fnLower, "reopen") ||
		strings.Contains(fnLower, "adopt") ||
		strings.Contains(fnLower, "rehydrate") ||
		strings.Contains(fnLower, "reload")
	if !isRestoreLike {
		return 0, "", false
	}
	hasMonotonicGuard := strings.Contains(bodyLower, "highwater") ||
		strings.Contains(bodyLower, "witness") ||
		strings.Contains(bodyLower, "nextgen") ||
		strings.Contains(bodyLower, "fence") ||
		strings.Contains(bodyLower, "floor") ||
		strings.Contains(bodyLower, "maxint") ||
		strings.Contains(bodyLower, "generation") && strings.Contains(bodyLower, "+ 1")
	if hasMonotonicGuard {
		return 0, "", false
	}

	// Look for explicit assignment resetting/overwriting generation, epoch, seq, cursor, or offset.
	assignLine := 0
	var fieldHit string
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		if assignLine > 0 {
			return false
		}
		as, ok := n.(*ast.AssignStmt)
		if !ok || as.Tok != token.ASSIGN {
			return true
		}
		for _, lhs := range as.Lhs {
			tl := exprTextLower(lhs)
			for _, kw := range []string{".generation", ".epoch", ".lastseq", ".cursor", ".offset", ".term"} {
				if strings.HasSuffix(tl, kw) {
					assignLine = fset.Position(as.Pos()).Line
					fieldHit = strings.TrimPrefix(kw, ".")
					return false
				}
			}
		}
		return true
	})
	if assignLine > 0 {
		return assignLine, fmt.Sprintf("overwrites %s during restore/resume", fieldHit), true
	}
	return 0, "", false
}

// Phase 1 fixture rule (preserved verbatim in behavior).
func hasLeaseFenceRegression(fn *ast.FuncDecl, fnLower, bodyLower string) bool {
	if strings.Contains(fnLower, "fixed") || strings.Contains(fnLower, "observe") {
		return false
	}
	if !(strings.Contains(fnLower, "write") || strings.Contains(fnLower, "acquire")) {
		return false
	}
	hasGenParam := false
	if fn.Type.Params != nil {
		for _, field := range fn.Type.Params.List {
			for _, name := range field.Names {
				nl := strings.ToLower(name.Name)
				if nl == "gen" || nl == "generation" || nl == "epoch" || nl == "lease" {
					hasGenParam = true
				}
			}
		}
	}
	if !hasGenParam {
		return false
	}
	hasFenceCheck := strings.Contains(bodyLower, "fence :=") || strings.Contains(bodyLower, "floor :=")
	return !hasFenceCheck
}

func findLockOrPIDFenceHazardGo(fset *token.FileSet, fn *ast.FuncDecl, fnLower, bodyLower string) (int, string, bool) {
	if strings.Contains(fnLower, "fixed") {
		return 0, "", false
	}

	// Pattern A: check-then-act lock/pid/lease file creation without O_EXCL or Flock.
	isLockLike := strings.Contains(fnLower, "lock") || strings.Contains(fnLower, "lease") ||
		strings.Contains(fnLower, "pid") || strings.Contains(bodyLower, ".lock") ||
		strings.Contains(bodyLower, ".pid") || strings.Contains(bodyLower, "lockfile")
	if isLockLike && !strings.Contains(bodyLower, "o_excl") && !strings.Contains(bodyLower, "flock") {
		hasStatOrRead := strings.Contains(bodyLower, "os.stat(") || strings.Contains(bodyLower, "os.readfile(")
		hasWrite := strings.Contains(bodyLower, "os.writefile(") || strings.Contains(bodyLower, "os.create(")
		if hasStatOrRead && hasWrite {
			return firstWriteCallLine(fset, fn, fset.Position(fn.Pos()).Line),
				"performs check-then-act lock/PID file write without O_EXCL or flock", true
		}
	}

	// Pattern B: signaling a persisted/stale PID via syscall.Kill without start-time/identity/lock verification.
	killLine := 0
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		if killLine > 0 {
			return false
		}
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		recv, meth := callName(call)
		if recv == "syscall" && meth == "Kill" && len(call.Args) >= 2 {
			pidExpr := exprTextLower(call.Args[0])
			sigExpr := exprTextLower(call.Args[1])
			// Ignore liveness probe signal 0 and direct live child cmd.Process.Pid kills.
			if sigExpr == "0" || strings.Contains(sigExpr, "signal(0)") || strings.Contains(pidExpr, "process.pid") {
				return true
			}
			// Flag signaling a PID loaded from metadata/state/file without identity check.
			if strings.Contains(pidExpr, "pid") &&
				(strings.Contains(bodyLower, "readfile") || strings.Contains(bodyLower, "meta") ||
					strings.Contains(bodyLower, "state") || strings.Contains(bodyLower, "record") ||
					strings.Contains(bodyLower, "lock")) &&
				!strings.Contains(bodyLower, "starttime") && !strings.Contains(bodyLower, "start_time") &&
				!strings.Contains(bodyLower, "/proc/") && !strings.Contains(bodyLower, "flock") {
				killLine = fset.Position(call.Pos()).Line
				return false
			}
		}
		return true
	})
	if killLine > 0 {
		return killLine, "signals a stored PID via syscall.Kill without verifying process start-time or lock ownership", true
	}

	return 0, "", false
}

// Phase 1 fixture rule (preserved verbatim in behavior).
func hasUnsyncGoroutineMutation(fn *ast.FuncDecl, bodyLower string) bool {
	hasGoMutation := false
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		gs, ok := n.(*ast.GoStmt)
		if !ok {
			return true
		}
		ast.Inspect(gs.Call, func(inner ast.Node) bool {
			if _, isAssign := inner.(*ast.AssignStmt); isAssign {
				hasGoMutation = true
				return false
			}
			return true
		})
		return true
	})
	if !hasGoMutation {
		return false
	}
	hasSync := strings.Contains(bodyLower, ".lock()") ||
		strings.Contains(bodyLower, "atomic.") ||
		strings.Contains(bodyLower, "<-")
	return !hasSync
}

func findUnixSocketListenRaceGo(fset *token.FileSet, fn *ast.FuncDecl, bodyLower string) (int, string, bool) {
	removeLine := 0
	listenLine := 0
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		recv, meth := callName(call)
		line := fset.Position(call.Pos()).Line
		if recv == "os" && (meth == "Remove" || meth == "RemoveAll") && removeLine == 0 {
			removeLine = line
		}
		if recv == "net" && (meth == "Listen" || meth == "ListenUnix") && len(call.Args) >= 1 {
			firstArg := exprTextLower(call.Args[0])
			if strings.Contains(firstArg, `"unix"`) || strings.Contains(firstArg, `"unixpacket"`) || meth == "ListenUnix" {
				listenLine = line
			}
		}
		return true
	})
	if removeLine > 0 && listenLine > removeLine {
		hasExclLock := strings.Contains(bodyLower, "flock") || strings.Contains(bodyLower, "o_excl")
		if !hasExclLock {
			return removeLine, "unlinks Unix socket path before net.Listen without holding an exclusive flock/O_EXCL lock", true
		}
	}
	return 0, "", false
}

func findSubprocessPipeOrSignalRaceGo(fset *token.FileSet, fn *ast.FuncDecl, bodyLower string, fileHasSetpgid bool) (int, string, bool) {
	// Pattern A: StdoutPipe/StderrPipe combined with cmd.Wait() inside a goroutine (concurrent Wait/Read close race).
	pipeLine := 0
	goWaitLine := 0
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.CallExpr:
			_, meth := callName(node)
			if (meth == "StdoutPipe" || meth == "StderrPipe") && pipeLine == 0 {
				pipeLine = fset.Position(node.Pos()).Line
			}
		case *ast.GoStmt:
			ast.Inspect(node.Call, func(inner ast.Node) bool {
				call, ok := inner.(*ast.CallExpr)
				if !ok {
					return true
				}
				_, meth := callName(call)
				if meth == "Wait" && goWaitLine == 0 {
					goWaitLine = fset.Position(call.Pos()).Line
				}
				return true
			})
		}
		return true
	})
	if pipeLine > 0 && goWaitLine > 0 {
		return goWaitLine, "calls cmd.Wait() inside a goroutine while using StdoutPipe/StderrPipe (may close pipe before reads finish)", true
	}

	// Pattern B: exec.Command*.Start() + Process.Kill() without Setpgid process-group isolation.
	startLine := 0
	hasDirectKill := false
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		recv, meth := callName(call)
		rl := strings.ToLower(recv)
		if meth == "Start" && (rl == "cmd" || strings.HasSuffix(rl, "cmd")) && startLine == 0 {
			startLine = fset.Position(call.Pos()).Line
		}
		if meth == "Kill" && strings.Contains(rl, "process") {
			hasDirectKill = true
		}
		return true
	})
	if startLine > 0 && hasDirectKill && !fileHasSetpgid && !strings.Contains(bodyLower, "setpgid") {
		return startLine, "starts and kills a subprocess without Setpgid process-group isolation, risking surviving child processes", true
	}

	return 0, "", false
}

func findUnlockRelockStateRaceGo(fset *token.FileSet, fn *ast.FuncDecl, bodyLower string) (int, string, bool) {
	// Detect explicit mu.Unlock() followed sequentially in the same block by mu.Lock()
	// on the SAME mutex receiver, followed by a direct state/status/phase/cursor/seq/generation
	// assignment without re-validating state/generation after re-lock.
	// Skips defer statements and never flattens disjoint if/else or switch/select branches.
	_ = bodyLower
	return scanBlockUnlockRelock(fset, fn.Body.List)
}

func mutexCallReceiver(stmt ast.Stmt) (recv string, method string, line int, ok bool) {
	es, isExpr := stmt.(*ast.ExprStmt)
	if !isExpr {
		return "", "", 0, false
	}
	call, isCall := es.X.(*ast.CallExpr)
	if !isCall {
		return "", "", 0, false
	}
	sel, isSel := call.Fun.(*ast.SelectorExpr)
	if !isSel {
		return "", "", 0, false
	}
	if sel.Sel.Name != "Lock" && sel.Sel.Name != "Unlock" {
		return "", "", 0, false
	}
	r := exprTextLower(sel.X)
	if r == "" {
		return "", "", 0, false
	}
	return r, sel.Sel.Name, 0, true
}

func scanBlockUnlockRelock(fset *token.FileSet, stmts []ast.Stmt) (int, string, bool) {
	unlockedAt := make(map[string]int) // mutex receiver -> line of explicit Unlock()
	relockedAt := make(map[string]int) // mutex receiver -> line of subsequent Lock()
	var activeRelockedRecv string
	hasRevalidateIfAfterRelock := false

	for _, st := range stmts {
		switch s := st.(type) {
		case *ast.DeferStmt:
			// Never treat deferred Unlock() as an inline unlock-before-relock.
			continue
		case *ast.BlockStmt:
			if ln, detail, hit := scanBlockUnlockRelock(fset, s.List); hit {
				return ln, detail, true
			}
		case *ast.IfStmt:
			if activeRelockedRecv != "" {
				cond := exprTextLower(s.Cond)
				if strings.Contains(cond, "state") || strings.Contains(cond, "status") ||
					strings.Contains(cond, "closed") || strings.Contains(cond, "gen") ||
					strings.Contains(cond, "epoch") || strings.Contains(cond, "seq") ||
					strings.Contains(cond, "alive") || strings.Contains(cond, "running") ||
					strings.Contains(cond, "stopping") {
					hasRevalidateIfAfterRelock = true
				}
			}
			if ln, detail, hit := scanBlockUnlockRelock(fset, s.Body.List); hit {
				return ln, detail, true
			}
			if s.Else != nil {
				switch els := s.Else.(type) {
				case *ast.BlockStmt:
					if ln, detail, hit := scanBlockUnlockRelock(fset, els.List); hit {
						return ln, detail, true
					}
				case *ast.IfStmt:
					if ln, detail, hit := scanBlockUnlockRelock(fset, []ast.Stmt{els}); hit {
						return ln, detail, true
					}
				}
			}
		case *ast.SwitchStmt:
			if s.Body != nil {
				for _, cc := range s.Body.List {
					if clause, ok := cc.(*ast.CaseClause); ok {
						if ln, detail, hit := scanBlockUnlockRelock(fset, clause.Body); hit {
							return ln, detail, true
						}
					}
				}
			}
		case *ast.TypeSwitchStmt:
			if s.Body != nil {
				for _, cc := range s.Body.List {
					if clause, ok := cc.(*ast.CaseClause); ok {
						if ln, detail, hit := scanBlockUnlockRelock(fset, clause.Body); hit {
							return ln, detail, true
						}
					}
				}
			}
		case *ast.SelectStmt:
			if s.Body != nil {
				for _, cc := range s.Body.List {
					if clause, ok := cc.(*ast.CommClause); ok {
						if ln, detail, hit := scanBlockUnlockRelock(fset, clause.Body); hit {
							return ln, detail, true
						}
					}
				}
			}
		case *ast.ForStmt:
			if ln, detail, hit := scanBlockUnlockRelock(fset, s.Body.List); hit {
				return ln, detail, true
			}
		case *ast.RangeStmt:
			if ln, detail, hit := scanBlockUnlockRelock(fset, s.Body.List); hit {
				return ln, detail, true
			}
		case *ast.ExprStmt:
			if recv, meth, _, ok := mutexCallReceiver(s); ok {
				ln := fset.Position(s.Pos()).Line
				if meth == "Unlock" {
					unlockedAt[recv] = ln
					if activeRelockedRecv == recv {
						activeRelockedRecv = ""
						hasRevalidateIfAfterRelock = false
					}
				} else if meth == "Lock" {
					if _, wasUnlocked := unlockedAt[recv]; wasUnlocked {
						relockedAt[recv] = ln
						activeRelockedRecv = recv
						hasRevalidateIfAfterRelock = false
					}
				}
			}
		case *ast.AssignStmt:
			if activeRelockedRecv != "" && !hasRevalidateIfAfterRelock {
				ln := fset.Position(s.Pos()).Line
				for _, lhs := range s.Lhs {
					tl := exprTextLower(lhs)
					if strings.Contains(tl, ".state") || strings.Contains(tl, ".status") ||
						strings.Contains(tl, ".phase") || strings.Contains(tl, ".cursor") ||
						strings.Contains(tl, ".seq") || strings.Contains(tl, ".generation") {
						return ln,
							fmt.Sprintf("releases %s (line %d), re-acquires (line %d), and overwrites state (line %d) without re-validating state/generation",
								activeRelockedRecv, unlockedAt[activeRelockedRecv], relockedAt[activeRelockedRecv], ln),
							true
					}
				}
			}
		}
	}
	return 0, "", false
}
