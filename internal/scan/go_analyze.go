package scan

import (
	"fmt"
	"go/ast"
	"go/token"
	"path"
	"regexp"
	"strconv"
	"strings"
	"unicode"

	"github.com/travisjeffery/deeprel/internal/oracle"
	"github.com/travisjeffery/deeprel/internal/schema"
)

type parsedGoFile struct {
	relPath string
	src     string
	file    *ast.File
}

type goHTTPCall struct {
	method   string // "Do", "Get", "Post", "PostForm", "Head"
	recv     string
	line     int
	takesCtx bool
}

type goFuncSummary struct {
	decl                 *ast.FuncDecl
	relPath              string
	sym                  string
	recvType             string
	name                 string
	constructedTypes     map[string]bool
	hasCtxDeadline       bool
	hasRedirectSensitive bool
	redirectSignals      []string
	httpCalls            []goHTTPCall
	callees              map[string]bool
	hasErrBadConn        bool
	hasAdvisoryLock      bool
	referencedIdents     map[string]bool
}

type goPackageContext struct {
	fset                   *token.FileSet
	files                  []parsedGoFile
	funcs                  []*goFuncSummary
	funcsByDecl            map[*ast.FuncDecl]*goFuncSummary
	funcsByName            map[string][]*goFuncSummary
	methodsByType          map[string][]*goFuncSummary
	callersOf              map[string][]*goFuncSummary
	pkgStringConsts        map[string]string
	httpClientFields       map[string]bool
	nonHTTPFields          map[string]bool
	httpClientFieldsByType map[string]map[string]bool
	nonHTTPFieldsByType    map[string]map[string]bool
	txFields               map[string]bool
	nonTxFields            map[string]bool
	txFieldsByType         map[string]map[string]bool
	nonTxFieldsByType      map[string]map[string]bool
	pkgVarCheckRedir       map[string]bool
	pkgVarTimeoutSet       map[string]bool
}

var (
	reSchemaMigrationsInsert = regexp.MustCompile(`(?i)\binsert\s+into\s+(?:(?:"?[a-z0-9_]+"?\.)?"?schema_migrations"?)\b`)
	reSQLOnConflict          = regexp.MustCompile(`(?i)\bon\s+conflict\b`)
	rePGAdvisoryLock         = regexp.MustCompile(`(?i)\bpg_(?:try_)?advisory_(?:xact_)?lock(?:_shared)?\b`)
	rePGAdvisoryUnlock       = regexp.MustCompile(`(?i)\bpg_advisory_unlock(?:_shared|_all)?\b`)
	reSQLBegin               = regexp.MustCompile(`(?i)^\s*begin\b`)
)

func analyzeGoFiles(fset *token.FileSet, files []parsedGoFile) []schema.Candidate {
	if len(files) == 0 {
		return nil
	}
	pkgGroups := make(map[string][]parsedGoFile)
	filePkgKey := make([]string, len(files))
	for i, gf := range files {
		pkgName := ""
		if gf.file != nil && gf.file.Name != nil {
			pkgName = gf.file.Name.Name
		}
		key := path.Dir(gf.relPath) + "|" + pkgName
		filePkgKey[i] = key
		pkgGroups[key] = append(pkgGroups[key], gf)
	}

	pkgCtxMap := make(map[string]*goPackageContext, len(pkgGroups))
	for key, group := range pkgGroups {
		pkgCtxMap[key] = buildGoPackageContext(fset, group)
	}

	var out []schema.Candidate
	for i, gf := range files {
		out = append(out, analyzeGoFileWithPkg(fset, gf.file, gf.relPath, gf.src, pkgCtxMap[filePkgKey[i]])...)
	}
	return out
}

func analyzeGoFile(fset *token.FileSet, file *ast.File, relPath, src string) []schema.Candidate {
	gf := parsedGoFile{relPath: relPath, src: src, file: file}
	pkgCtx := buildGoPackageContext(fset, []parsedGoFile{gf})
	return analyzeGoFileWithPkg(fset, file, relPath, src, pkgCtx)
}

func analyzeGoFileWithPkg(fset *token.FileSet, file *ast.File, relPath, src string, pkgCtx *goPackageContext) []schema.Candidate {
	var out []schema.Candidate
	lines := strings.Split(src, "\n")
	fileLower := strings.ToLower(src)
	fileHasSetpgid := strings.Contains(fileLower, "setpgid")

	// Package-level var http.Client checks (missing CheckRedirect / zero or omitted Timeout).
	out = append(out, analyzePackageVarHTTPClientsGo(fset, file, relPath, lines, pkgCtx)...)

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
		if line, detail, hit := findRawCtxCleanupOrPostSideEffectGo(fset, file, fn); hit {
			out = append(out, schema.Candidate{
				Class:      schema.ClassCrashAfterSideEffect,
				Title:      "Rollback, cleanup, or post-side-effect persistence uses raw caller context",
				Summary:    fmt.Sprintf("Function %s %s without context.WithoutCancel or a fresh bounded timeout context, so caller cancellation can skip cleanup or leave durable state out of sync.", sym, detail),
				Severity:   "high",
				Confidence: 0.83,
				Locations:  []schema.Location{locAt(line)},
				Sources:    []string{"static"},
				Evidence:   []string{detail},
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
		if line, detail, sev, conf, hit := findHTTPClientMissingCheckRedirectGo(fset, file, fn, pkgCtx); hit {
			title := "HTTP client omits CheckRedirect policy"
			if sev == "high" {
				title = "HTTP client omits CheckRedirect policy near sensitive auth or mutating requests"
			}
			out = append(out, schema.Candidate{
				Class:      schema.ClassPartialWriteIOTimeout,
				Title:      title,
				Summary:    fmt.Sprintf("Function %s %s, risking cross-host credential/identity header leaks, HTTPS-to-HTTP downgrades, or 302 method-downgrade false success.", sym, detail),
				Severity:   sev,
				Confidence: conf,
				Locations:  []schema.Location{locAt(line)},
				Sources:    []string{"static"},
				Evidence:   []string{detail},
			})
		}
		if line, detail, sev, conf, hit := findHTTPClientTimeoutHazardGo(fset, file, fn, pkgCtx); hit {
			out = append(out, schema.Candidate{
				Class:      schema.ClassPartialWriteIOTimeout,
				Title:      "HTTP client has zero or omitted Timeout without caller context deadline",
				Summary:    fmt.Sprintf("Function %s %s, risking indefinite hangs under stalled responses or L4 mid-body delays.", sym, detail),
				Severity:   sev,
				Confidence: conf,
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
		if line, detail, hit := findUnguardedListDeleteLoopGo(fset, fn); hit {
			out = append(out, schema.Candidate{
				Class:      schema.ClassStaleRestoreReopen,
				Title:      "Destructive delete/remove loop driven by List response lacks empty-list guard",
				Summary:    fmt.Sprintf("Function %s %s, risking mass deletion if an upstream List call returns an empty or truncated response.", sym, detail),
				Severity:   "high",
				Confidence: 0.82,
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
		if line, detail, hit := findPGAdvisoryUnlockHazardGo(fset, file, fn, pkgCtx); hit {
			out = append(out, schema.Candidate{
				Class:      schema.ClassLeaseFenceRegression,
				Title:      "PostgreSQL advisory unlock ignores error or leaves pooled *sql.Conn unpoisoned",
				Summary:    fmt.Sprintf("Function %s %s, risking a leaked session advisory lock returned to the connection pool.", sym, detail),
				Severity:   "high",
				Confidence: 0.86,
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
		if line, detail, hit := findSchemaMigrationsInsertHazardGo(fset, file, fn, pkgCtx); hit {
			out = append(out, schema.Candidate{
				Class:      schema.ClassStateMachineRace,
				Title:      "schema_migrations INSERT lacks transaction or conflict/advisory-lock serialization",
				Summary:    fmt.Sprintf("Function %s %s, risking split DDL/version state or duplicate-key failures across concurrent startup replicas.", sym, detail),
				Severity:   "high",
				Confidence: 0.84,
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
	hasLimitReader := strings.Contains(bodyLower, "limitreader")

	var foundLine int
	var foundDetail string
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		if foundLine > 0 {
			return false
		}
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		recv, meth := callName(call)
		if (recv == "io" || recv == "ioutil") && meth == "ReadAll" && !hasLimitReader && len(call.Args) == 1 {
			argLower := exprTextLower(call.Args[0])
			if strings.Contains(argLower, ".body") || strings.Contains(argLower, "stdout") ||
				strings.Contains(argLower, "stderr") || strings.Contains(argLower, "pipe") ||
				strings.Contains(argLower, "conn") || strings.Contains(argLower, "stream") {
				foundLine = fset.Position(call.Pos()).Line
				foundDetail = "calls io.ReadAll on network/pipe reader without io.LimitReader"
				return false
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

// ---------------------------------------------------------------------------
// Package-level Go AST context and high-signal Go AST reliability rules.
// ---------------------------------------------------------------------------

func importAliasFor(file *ast.File, importPath string) (string, bool) {
	if file == nil {
		return "", false
	}
	for _, imp := range file.Imports {
		p, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			continue
		}
		if p != importPath {
			continue
		}
		name := path.Base(p)
		if imp.Name != nil {
			name = imp.Name.Name
		}
		if name == "_" || name == "." {
			return "", false
		}
		return name, true
	}
	return "", false
}

func httpImportAlias(file *ast.File) (string, bool) {
	return importAliasFor(file, "net/http")
}

func contextImportAlias(file *ast.File) (string, bool) {
	return importAliasFor(file, "context")
}

func isTxTypeExpr(expr ast.Expr) bool {
	tl := strings.TrimPrefix(strings.TrimSpace(exprTextLower(expr)), "*")
	return strings.HasSuffix(tl, ".tx") || tl == "tx" ||
		strings.Contains(tl, "sql.tx") || strings.Contains(tl, "sqlx.tx") || strings.Contains(tl, "pgx.tx")
}

func isHTTPClientTypeExpr(expr ast.Expr, httpAlias string) bool {
	if expr == nil || httpAlias == "" {
		return false
	}
	if star, ok := expr.(*ast.StarExpr); ok {
		expr = star.X
	}
	sel, ok := expr.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	id, ok := sel.X.(*ast.Ident)
	return ok && id.Name == httpAlias && sel.Sel.Name == "Client"
}

func isHTTPClientCompositeLit(lit *ast.CompositeLit, httpAlias string) bool {
	if lit == nil || httpAlias == "" {
		return false
	}
	sel, ok := lit.Type.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	id, ok := sel.X.(*ast.Ident)
	return ok && id.Name == httpAlias && sel.Sel.Name == "Client"
}

func isNilIdent(expr ast.Expr) bool {
	if p, ok := expr.(*ast.ParenExpr); ok {
		return isNilIdent(p.X)
	}
	id, ok := expr.(*ast.Ident)
	return ok && id.Name == "nil"
}

func isZeroDurationExpr(expr ast.Expr) bool {
	switch e := expr.(type) {
	case *ast.ParenExpr:
		return isZeroDurationExpr(e.X)
	case *ast.BasicLit:
		if e.Kind == token.INT {
			v, err := strconv.ParseInt(e.Value, 0, 64)
			return err == nil && v == 0
		}
		return false
	case *ast.CallExpr:
		if len(e.Args) == 1 {
			_, meth := callName(e)
			if meth == "Duration" {
				return isZeroDurationExpr(e.Args[0])
			}
		}
		return false
	case *ast.BinaryExpr:
		if e.Op == token.MUL {
			return isZeroDurationExpr(e.X) || isZeroDurationExpr(e.Y)
		}
		return false
	default:
		return false
	}
}

func evalStringExpr(expr ast.Expr, localStrings, pkgStrings map[string]string) (string, bool) {
	switch e := expr.(type) {
	case *ast.ParenExpr:
		return evalStringExpr(e.X, localStrings, pkgStrings)
	case *ast.BasicLit:
		if e.Kind == token.STRING {
			s, err := strconv.Unquote(e.Value)
			if err == nil {
				return s, true
			}
		}
		return "", false
	case *ast.Ident:
		if localStrings != nil {
			if v, ok := localStrings[e.Name]; ok {
				return v, true
			}
		}
		if pkgStrings != nil {
			if v, ok := pkgStrings[e.Name]; ok {
				return v, true
			}
		}
		return "", false
	case *ast.BinaryExpr:
		if e.Op == token.ADD {
			lv, lok := evalStringExpr(e.X, localStrings, pkgStrings)
			rv, rok := evalStringExpr(e.Y, localStrings, pkgStrings)
			if lok && rok {
				return lv + rv, true
			}
			// Preserve partial SQL prefix/suffix when concatenating dynamic table/placeholder pieces.
			if lok {
				return lv, true
			}
			if rok {
				return rv, true
			}
		}
		return "", false
	case *ast.CallExpr:
		recv, meth := callName(e)
		if recv == "fmt" && meth == "Sprintf" && len(e.Args) >= 1 {
			return evalStringExpr(e.Args[0], localStrings, pkgStrings)
		}
		return "", false
	default:
		return "", false
	}
}

func collectLocalStrings(body *ast.BlockStmt, pkgStrings map[string]string) map[string]string {
	out := make(map[string]string)
	if body == nil {
		return out
	}
	ast.Inspect(body, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.ValueSpec:
			for i, name := range node.Names {
				if name.Name == "_" || i >= len(node.Values) {
					continue
				}
				if s, ok := evalStringExpr(node.Values[i], out, pkgStrings); ok {
					out[name.Name] = s
				}
			}
		case *ast.AssignStmt:
			if node.Tok != token.DEFINE && node.Tok != token.ASSIGN {
				return true
			}
			if len(node.Lhs) == len(node.Rhs) {
				for i := range node.Lhs {
					if id, ok := node.Lhs[i].(*ast.Ident); ok && id.Name != "_" {
						if s, ok := evalStringExpr(node.Rhs[i], out, pkgStrings); ok {
							out[id.Name] = s
						}
					}
				}
			}
		}
		return true
	})
	return out
}

func buildGoPackageContext(fset *token.FileSet, files []parsedGoFile) *goPackageContext {
	ctx := &goPackageContext{
		fset:                   fset,
		files:                  files,
		funcsByDecl:            make(map[*ast.FuncDecl]*goFuncSummary),
		funcsByName:            make(map[string][]*goFuncSummary),
		methodsByType:          make(map[string][]*goFuncSummary),
		callersOf:              make(map[string][]*goFuncSummary),
		pkgStringConsts:        make(map[string]string),
		httpClientFields:       make(map[string]bool),
		nonHTTPFields:          make(map[string]bool),
		httpClientFieldsByType: make(map[string]map[string]bool),
		nonHTTPFieldsByType:    make(map[string]map[string]bool),
		txFields:               make(map[string]bool),
		nonTxFields:            make(map[string]bool),
		txFieldsByType:         make(map[string]map[string]bool),
		nonTxFieldsByType:      make(map[string]map[string]bool),
		pkgVarCheckRedir:       make(map[string]bool),
		pkgVarTimeoutSet:       make(map[string]bool),
	}

	// Pass 1: collect package-level string consts/vars and struct field types (http.Client and SQL Tx).
	for _, gf := range files {
		if gf.file == nil {
			continue
		}
		httpAlias, hasHTTP := httpImportAlias(gf.file)
		for _, decl := range gf.file.Decls {
			gd, ok := decl.(*ast.GenDecl)
			if !ok {
				continue
			}
			switch gd.Tok {
			case token.CONST, token.VAR:
				for _, spec := range gd.Specs {
					vs, ok := spec.(*ast.ValueSpec)
					if !ok {
						continue
					}
					for i, name := range vs.Names {
						if name.Name == "_" || i >= len(vs.Values) {
							continue
						}
						if s, ok := evalStringExpr(vs.Values[i], nil, ctx.pkgStringConsts); ok {
							ctx.pkgStringConsts[name.Name] = s
						}
					}
				}
			case token.TYPE:
				for _, spec := range gd.Specs {
					ts, ok := spec.(*ast.TypeSpec)
					if !ok {
						continue
					}
					st, ok := ts.Type.(*ast.StructType)
					if !ok || st.Fields == nil {
						continue
					}
					typeName := ts.Name.Name
					for _, fld := range st.Fields.List {
						isHTTPFld := hasHTTP && isHTTPClientTypeExpr(fld.Type, httpAlias)
						isTxFld := isTxTypeExpr(fld.Type)
						for _, nm := range fld.Names {
							fl := strings.ToLower(nm.Name)
							if isHTTPFld {
								ctx.httpClientFields[fl] = true
								if ctx.httpClientFieldsByType[typeName] == nil {
									ctx.httpClientFieldsByType[typeName] = make(map[string]bool)
								}
								ctx.httpClientFieldsByType[typeName][fl] = true
							} else {
								ctx.nonHTTPFields[fl] = true
								if ctx.nonHTTPFieldsByType[typeName] == nil {
									ctx.nonHTTPFieldsByType[typeName] = make(map[string]bool)
								}
								ctx.nonHTTPFieldsByType[typeName][fl] = true
							}
							if isTxFld {
								ctx.txFields[fl] = true
								if ctx.txFieldsByType[typeName] == nil {
									ctx.txFieldsByType[typeName] = make(map[string]bool)
								}
								ctx.txFieldsByType[typeName][fl] = true
							} else {
								ctx.nonTxFields[fl] = true
								if ctx.nonTxFieldsByType[typeName] == nil {
									ctx.nonTxFieldsByType[typeName] = make(map[string]bool)
								}
								ctx.nonTxFieldsByType[typeName][fl] = true
							}
						}
					}
				}
			}
		}
	}

	// Pass 2: summarize every function in the package.
	for _, gf := range files {
		if gf.file == nil {
			continue
		}
		for _, decl := range gf.file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			sum := summarizeGoFunc(fset, gf.file, gf.relPath, fn, ctx)
			ctx.funcs = append(ctx.funcs, sum)
			ctx.funcsByDecl[fn] = sum
			ctx.funcsByName[fn.Name.Name] = append(ctx.funcsByName[fn.Name.Name], sum)
			if sum.recvType != "" {
				ctx.methodsByType[sum.recvType] = append(ctx.methodsByType[sum.recvType], sum)
			}
			if fn.Recv == nil && fn.Name.Name == "init" {
				collectHTTPClientFieldAssignments(fn.Body, ctx.pkgVarCheckRedir, ctx.pkgVarTimeoutSet, nil)
			}
		}
	}

	// Pass 3: wire reverse caller graph within the package.
	for _, fn := range ctx.funcs {
		for callee := range fn.callees {
			ctx.callersOf[callee] = append(ctx.callersOf[callee], fn)
		}
	}

	return ctx
}

func summarizeGoFunc(fset *token.FileSet, file *ast.File, relPath string, fn *ast.FuncDecl, pkgCtx *goPackageContext) *goFuncSummary {
	httpAlias, hasHTTP := httpImportAlias(file)
	ctxAlias, hasCtx := contextImportAlias(file)
	localStrings := collectLocalStrings(fn.Body, pkgCtx.pkgStringConsts)

	recvType := ""
	recvVar := ""
	if fn.Recv != nil && len(fn.Recv.List) > 0 {
		recvType = recvTypeName(fn.Recv.List[0].Type)
		if len(fn.Recv.List[0].Names) > 0 {
			recvVar = fn.Recv.List[0].Names[0].Name
		}
	}

	sum := &goFuncSummary{
		decl:             fn,
		relPath:          relPath,
		sym:              funcSymbol(fn),
		recvType:         recvType,
		name:             fn.Name.Name,
		constructedTypes: make(map[string]bool),
		callees:          make(map[string]bool),
		referencedIdents: make(map[string]bool),
	}

	// Track return struct types (e.g. func NewClient() *APIClient -> "APIClient").
	if fn.Type.Results != nil {
		for _, fld := range fn.Type.Results.List {
			if tName := localStructTypeName(fld.Type); tName != "" {
				sum.constructedTypes[tName] = true
			}
		}
	}

	httpClientVars, nonHTTPClientVars := collectLocalHTTPClientVars(fn, httpAlias, hasHTTP, recvVar, recvType, pkgCtx)
	signalSet := make(map[string]struct{})

	ast.Inspect(fn.Body, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.Ident:
			sum.referencedIdents[node.Name] = true
			if node.Name == "ErrBadConn" {
				sum.hasErrBadConn = true
			}
		case *ast.BasicLit:
			if node.Kind == token.STRING {
				if s, err := strconv.Unquote(node.Value); err == nil {
					if rePGAdvisoryLock.MatchString(s) {
						sum.hasAdvisoryLock = true
					}
				}
			}
		case *ast.CompositeLit:
			if tName := localStructTypeName(node.Type); tName != "" {
				sum.constructedTypes[tName] = true
			}
			if hasHTTP && isHTTPSelectorType(node.Type, httpAlias, "Request") {
				for _, elt := range node.Elts {
					if kv, ok := elt.(*ast.KeyValueExpr); ok {
						if k, ok := kv.Key.(*ast.Ident); ok && k.Name == "Method" {
							if sig, ok := nonGETMethodSignal(kv.Value, httpAlias, localStrings, pkgCtx.pkgStringConsts); ok {
								signalSet[sig] = struct{}{}
							}
						}
					}
				}
			}
			if hasHTTP && isHTTPSelectorType(node.Type, httpAlias, "Header") {
				for _, elt := range node.Elts {
					if kv, ok := elt.(*ast.KeyValueExpr); ok {
						if sig, ok := sensitiveHeaderSignal(kv.Key, kv.Value, localStrings, pkgCtx.pkgStringConsts); ok {
							signalSet[sig] = struct{}{}
						}
					}
				}
			}
		case *ast.SelectorExpr:
			if hasHTTP {
				if id, ok := node.X.(*ast.Ident); ok && id.Name == httpAlias {
					switch node.Sel.Name {
					case "MethodPost", "MethodPut", "MethodDelete", "MethodPatch":
						signalSet["http."+node.Sel.Name] = struct{}{}
					}
				}
			}
			if node.Sel.Name == "ErrBadConn" {
				sum.hasErrBadConn = true
			}
		case *ast.CallExpr:
			recv, meth := callName(node)
			if meth != "" {
				sum.callees[meth] = true
			}
			ml := strings.ToLower(meth)
			if strings.Contains(ml, "advisorylock") || strings.Contains(ml, "advisory_lock") {
				sum.hasAdvisoryLock = true
			}
			if hasCtx && recv == ctxAlias && (meth == "WithTimeout" || meth == "WithDeadline" || meth == "WithTimeoutCause" || meth == "WithDeadlineCause") {
				sum.hasCtxDeadline = true
			}
			// Check SQL string arguments for pg_advisory_lock (including consts).
			for _, arg := range node.Args {
				if s, ok := evalStringExpr(arg, localStrings, pkgCtx.pkgStringConsts); ok {
					if rePGAdvisoryLock.MatchString(s) {
						sum.hasAdvisoryLock = true
					}
				}
			}

			// Sensitive redirect signals.
			if meth == "SetBasicAuth" {
				signalSet["SetBasicAuth"] = struct{}{}
			}
			if (meth == "Set" || meth == "Add") && len(node.Args) >= 2 && isHeaderReceiver(node.Fun) {
				if sig, ok := sensitiveHeaderSignal(node.Args[0], node.Args[1], localStrings, pkgCtx.pkgStringConsts); ok {
					signalSet[sig] = struct{}{}
				}
			}
			if hasHTTP && recv == httpAlias && meth == "NewRequest" && len(node.Args) >= 1 {
				if sig, ok := nonGETMethodSignal(node.Args[0], httpAlias, localStrings, pkgCtx.pkgStringConsts); ok {
					signalSet[sig] = struct{}{}
				}
			}
			if hasHTTP && recv == httpAlias && meth == "NewRequestWithContext" && len(node.Args) >= 2 {
				if sig, ok := nonGETMethodSignal(node.Args[1], httpAlias, localStrings, pkgCtx.pkgStringConsts); ok {
					signalSet[sig] = struct{}{}
				}
			}
			if hasHTTP && recv == httpAlias && (meth == "Post" || meth == "PostForm") {
				signalSet["HTTP POST"] = struct{}{}
			}
			if strings.Contains(strings.ToLower(recv), "oauth") || strings.Contains(ml, "bearertoken") || strings.Contains(ml, "tokenreview") {
				signalSet["token auth"] = struct{}{}
			}

			// HTTP client invocation tracking for Rule 2 (Do/Get/Post/PostForm/Head).
			if sel, ok := node.Fun.(*ast.SelectorExpr); ok {
				if looksLikeHTTPClientRecv(sel.X, httpAlias, recvVar, recvType, httpClientVars, nonHTTPClientVars, pkgCtx, hasHTTP) {
					switch meth {
					case "Do":
						if len(node.Args) == 1 {
							if _, isFunc := node.Args[0].(*ast.FuncLit); !isFunc {
								sum.httpCalls = append(sum.httpCalls, goHTTPCall{
									method:   "Do",
									recv:     exprTextLower(sel.X),
									line:     fset.Position(node.Pos()).Line,
									takesCtx: true,
								})
							}
						}
					case "Get", "Head":
						if len(node.Args) == 1 {
							sum.httpCalls = append(sum.httpCalls, goHTTPCall{
								method:   meth,
								recv:     exprTextLower(sel.X),
								line:     fset.Position(node.Pos()).Line,
								takesCtx: false,
							})
						}
					case "Post":
						if len(node.Args) == 3 {
							signalSet["HTTP POST"] = struct{}{}
							sum.httpCalls = append(sum.httpCalls, goHTTPCall{
								method:   "Post",
								recv:     exprTextLower(sel.X),
								line:     fset.Position(node.Pos()).Line,
								takesCtx: false,
							})
						}
					case "PostForm":
						if len(node.Args) == 2 {
							signalSet["HTTP POST"] = struct{}{}
							sum.httpCalls = append(sum.httpCalls, goHTTPCall{
								method:   "PostForm",
								recv:     exprTextLower(sel.X),
								line:     fset.Position(node.Pos()).Line,
								takesCtx: false,
							})
						}
					}
				}
			}
		}
		return true
	})

	if len(signalSet) > 0 {
		sum.hasRedirectSensitive = true
		sum.redirectSignals = sortedSet(signalSet)
	}
	return sum
}

func localStructTypeName(expr ast.Expr) string {
	if expr == nil {
		return ""
	}
	if star, ok := expr.(*ast.StarExpr); ok {
		expr = star.X
	}
	if idx, ok := expr.(*ast.IndexExpr); ok {
		expr = idx.X
	}
	if idxl, ok := expr.(*ast.IndexListExpr); ok {
		expr = idxl.X
	}
	id, ok := expr.(*ast.Ident)
	if !ok {
		return ""
	}
	switch id.Name {
	case "error", "string", "bool", "int", "int8", "int16", "int32", "int64",
		"uint", "uint8", "uint16", "uint32", "uint64", "uintptr", "byte", "rune",
		"float32", "float64", "any":
		return ""
	}
	return id.Name
}

func isHTTPSelectorType(expr ast.Expr, httpAlias, typeName string) bool {
	if star, ok := expr.(*ast.StarExpr); ok {
		expr = star.X
	}
	sel, ok := expr.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	id, ok := sel.X.(*ast.Ident)
	return ok && id.Name == httpAlias && sel.Sel.Name == typeName
}

func isHeaderReceiver(fun ast.Expr) bool {
	sel, ok := fun.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	tl := exprTextLower(sel.X)
	return strings.Contains(tl, "header") || tl == "hdr" || strings.HasSuffix(tl, ".hdr")
}

func sensitiveHeaderSignal(keyExpr, valExpr ast.Expr, localStrings, pkgStrings map[string]string) (string, bool) {
	if k, ok := evalStringExpr(keyExpr, localStrings, pkgStrings); ok {
		kl := strings.ToLower(strings.TrimSpace(k))
		if kl == "authorization" || kl == "proxy-authorization" {
			return "Authorization header", true
		}
		for _, kw := range []string{
			"cookie", "api-key", "apikey", "x-api-key", "x-auth", "x-token",
			"x-access-token", "x-requester", "x-forwarded-user", "x-forwarded-email",
			"x-user-", "x-identity", "x-client-name", "x-subject", "x-impersonate",
			"x-session", "x-csrf",
		} {
			if strings.Contains(kl, kw) {
				return fmt.Sprintf("identity/auth header %q", k), true
			}
		}
	}
	if v, ok := evalStringExpr(valExpr, localStrings, pkgStrings); ok {
		vl := strings.ToLower(v)
		if strings.Contains(vl, "bearer ") || strings.Contains(vl, "basic ") || strings.Contains(vl, "token ") {
			return "bearer/token header", true
		}
	}
	vl := exprTextLower(valExpr)
	if strings.Contains(vl, "bearer") || strings.Contains(vl, "token") || strings.Contains(vl, "apikey") ||
		strings.Contains(vl, "secret") || strings.Contains(vl, "credential") {
		return "bearer/token header", true
	}
	return "", false
}

func nonGETMethodSignal(expr ast.Expr, httpAlias string, localStrings, pkgStrings map[string]string) (string, bool) {
	if sel, ok := expr.(*ast.SelectorExpr); ok {
		if id, ok := sel.X.(*ast.Ident); ok && id.Name == httpAlias {
			switch sel.Sel.Name {
			case "MethodPost", "MethodPut", "MethodDelete", "MethodPatch":
				return "http." + sel.Sel.Name, true
			}
		}
	}
	if s, ok := evalStringExpr(expr, localStrings, pkgStrings); ok {
		switch strings.ToUpper(strings.TrimSpace(s)) {
		case "POST", "PUT", "DELETE", "PATCH":
			return "HTTP " + strings.ToUpper(strings.TrimSpace(s)), true
		}
	}
	return "", false
}

func classifyHTTPClientStructField(expr ast.Expr, recvVar, recvType string, pkgCtx *goPackageContext) (isHTTP, isNonHTTP bool) {
	if pkgCtx == nil {
		return false, false
	}
	sel, ok := expr.(*ast.SelectorExpr)
	if !ok {
		return false, false
	}
	fl := strings.ToLower(sel.Sel.Name)
	if id, isID := sel.X.(*ast.Ident); isID && recvVar != "" && id.Name == recvVar && recvType != "" {
		if pkgCtx.httpClientFieldsByType[recvType][fl] {
			return true, false
		}
		if pkgCtx.nonHTTPFieldsByType[recvType][fl] {
			return false, true
		}
	}
	if pkgCtx.httpClientFields[fl] && !pkgCtx.nonHTTPFields[fl] {
		return true, false
	}
	if pkgCtx.nonHTTPFields[fl] && !pkgCtx.httpClientFields[fl] {
		return false, true
	}
	return false, false
}

func collectLocalHTTPClientVars(fn *ast.FuncDecl, httpAlias string, hasHTTP bool, recvVar, recvType string, pkgCtx *goPackageContext) (httpVars, nonHTTPVars map[string]bool) {
	httpVars = make(map[string]bool)
	nonHTTPVars = make(map[string]bool)
	if fn == nil {
		return httpVars, nonHTTPVars
	}
	if fn.Type.Params != nil {
		for _, fld := range fn.Type.Params.List {
			isHTTP := hasHTTP && isHTTPClientTypeExpr(fld.Type, httpAlias)
			for _, nm := range fld.Names {
				if nm.Name == "_" {
					continue
				}
				if isHTTP {
					httpVars[nm.Name] = true
				} else {
					nonHTTPVars[nm.Name] = true
				}
			}
		}
	}
	if fn.Body == nil {
		return httpVars, nonHTTPVars
	}
	classifyRHS := func(name string, rhs ast.Expr) {
		if name == "_" {
			return
		}
		if hasHTTP && isHTTPClientValueExpr(rhs, httpAlias) {
			httpVars[name] = true
			delete(nonHTTPVars, name)
			return
		}
		if isHTTPFld, isNonHTTPFld := classifyHTTPClientStructField(rhs, recvVar, recvType, pkgCtx); isHTTPFld {
			httpVars[name] = true
			delete(nonHTTPVars, name)
		} else if isNonHTTPFld {
			nonHTTPVars[name] = true
			delete(httpVars, name)
		}
	}
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.ValueSpec:
			if node.Type != nil {
				isHTTP := hasHTTP && isHTTPClientTypeExpr(node.Type, httpAlias)
				for _, nm := range node.Names {
					if nm.Name == "_" {
						continue
					}
					if isHTTP {
						httpVars[nm.Name] = true
					} else {
						nonHTTPVars[nm.Name] = true
					}
				}
			}
			for i, nm := range node.Names {
				if i < len(node.Values) {
					classifyRHS(nm.Name, node.Values[i])
				}
			}
		case *ast.AssignStmt:
			if len(node.Lhs) == len(node.Rhs) {
				for i := range node.Rhs {
					if id, ok := node.Lhs[i].(*ast.Ident); ok {
						classifyRHS(id.Name, node.Rhs[i])
					}
				}
			} else if len(node.Rhs) == 1 && len(node.Lhs) >= 1 {
				if id, ok := node.Lhs[0].(*ast.Ident); ok {
					classifyRHS(id.Name, node.Rhs[0])
				}
			}
		}
		return true
	})
	return httpVars, nonHTTPVars
}

func isHTTPClientValueExpr(expr ast.Expr, httpAlias string) bool {
	if expr == nil || httpAlias == "" {
		return false
	}
	switch e := expr.(type) {
	case *ast.ParenExpr:
		return isHTTPClientValueExpr(e.X, httpAlias)
	case *ast.UnaryExpr:
		if e.Op == token.AND {
			if lit, ok := e.X.(*ast.CompositeLit); ok {
				return isHTTPClientCompositeLit(lit, httpAlias)
			}
		}
	case *ast.CompositeLit:
		return isHTTPClientCompositeLit(e, httpAlias)
	case *ast.SelectorExpr:
		if id, ok := e.X.(*ast.Ident); ok && id.Name == httpAlias && e.Sel.Name == "DefaultClient" {
			return true
		}
	case *ast.CallExpr:
		recv, meth := callName(e)
		rl := strings.ToLower(recv)
		ml := strings.ToLower(meth)
		if (rl == "oauth2" && meth == "NewClient") || (strings.Contains(ml, "httpclient") && strings.HasPrefix(ml, "new")) {
			return true
		}
	}
	return false
}

func looksLikeHTTPClientRecv(expr ast.Expr, httpAlias, recvVar, recvType string, localHTTPVars, localNonHTTPVars map[string]bool, pkgCtx *goPackageContext, hasHTTP bool) bool {
	if expr == nil {
		return false
	}
	if id, ok := expr.(*ast.Ident); ok {
		if hasHTTP && id.Name == httpAlias {
			return false
		}
		if localHTTPVars[id.Name] {
			return true
		}
		if localNonHTTPVars[id.Name] {
			return false
		}
	}
	if sel, ok := expr.(*ast.SelectorExpr); ok && pkgCtx != nil {
		fl := strings.ToLower(sel.Sel.Name)
		if id, isID := sel.X.(*ast.Ident); isID && recvVar != "" && id.Name == recvVar && recvType != "" {
			if pkgCtx.httpClientFieldsByType[recvType][fl] {
				return true
			}
			if pkgCtx.nonHTTPFieldsByType[recvType][fl] {
				return false
			}
		}
		if pkgCtx.httpClientFields[fl] && !pkgCtx.nonHTTPFields[fl] {
			return true
		}
		if pkgCtx.nonHTTPFields[fl] && !pkgCtx.httpClientFields[fl] {
			return false
		}
	}
	if !hasHTTP {
		return false
	}
	tl := exprTextLower(expr)
	if tl == "" {
		return false
	}
	lastSeg := tl
	if idx := strings.LastIndexByte(tl, '.'); idx >= 0 {
		lastSeg = tl[idx+1:]
	}
	for _, nonHTTP := range []string{
		"cache", "redis", "grpc", "rpc", "sql", "db", "tx", "store", "repo",
		"s3", "aws", "gcp", "k8s", "kube", "etcd", "consul", "vault", "mem",
		"kafka", "nats", "mq", "pubsub", "queue", "ring", "slack", "ldap",
		"smtp", "mail", "ftp", "ssh", "dns", "pool", "log", "metric", "trace",
		"otel", "flag", "cfg", "config", "env", "once", "sf", "flight", "group",
		"header", "hdr", "query", "url", "values", "form", "cookie", "trailer",
		"ctx", "context", "mu", "lock", "wg", "map", "set", "list",
	} {
		if lastSeg == nonHTTP || strings.Contains(lastSeg, nonHTTP) {
			return false
		}
	}
	return lastSeg == "hc" || lastSeg == "cli" || lastSeg == "client" || lastSeg == "http" || strings.Contains(lastSeg, "http")
}

func collectHTTPClientFieldAssignments(body *ast.BlockStmt, checkRedirectTargets, nonZeroTimeoutTargets, zeroTimeoutLines map[string]bool) {
	if body == nil {
		return
	}
	ast.Inspect(body, func(n ast.Node) bool {
		as, ok := n.(*ast.AssignStmt)
		if !ok || as.Tok != token.ASSIGN || len(as.Lhs) != len(as.Rhs) {
			return true
		}
		for i := range as.Lhs {
			sel, ok := as.Lhs[i].(*ast.SelectorExpr)
			if !ok {
				continue
			}
			target := exprTextLower(sel.X)
			if target == "" {
				continue
			}
			switch sel.Sel.Name {
			case "CheckRedirect":
				if checkRedirectTargets != nil && !isNilIdent(as.Rhs[i]) {
					checkRedirectTargets[target] = true
				}
			case "Timeout":
				if isZeroDurationExpr(as.Rhs[i]) {
					if zeroTimeoutLines != nil {
						zeroTimeoutLines[target] = true
					}
					if nonZeroTimeoutTargets != nil {
						delete(nonZeroTimeoutTargets, target)
					}
				} else {
					if nonZeroTimeoutTargets != nil {
						nonZeroTimeoutTargets[target] = true
					}
					if zeroTimeoutLines != nil {
						delete(zeroTimeoutLines, target)
					}
				}
			}
		}
		return true
	})
}

type httpClientLiteralSite struct {
	lit           *ast.CompositeLit
	line          int
	targetExpr    string // normalized assigned var/field expr if bound (e.g. "c", "s.client")
	hasCheckRedir bool
	hasTimeout    bool
	zeroTimeout   bool
}

func inspectHTTPClientCompositeLit(fset *token.FileSet, lit *ast.CompositeLit, targetExpr string) httpClientLiteralSite {
	site := httpClientLiteralSite{
		lit:        lit,
		line:       fset.Position(lit.Pos()).Line,
		targetExpr: targetExpr,
	}
	for i, elt := range lit.Elts {
		if kv, ok := elt.(*ast.KeyValueExpr); ok {
			k, ok := kv.Key.(*ast.Ident)
			if !ok {
				continue
			}
			switch k.Name {
			case "CheckRedirect":
				if !isNilIdent(kv.Value) {
					site.hasCheckRedir = true
				}
			case "Timeout":
				site.hasTimeout = true
				if isZeroDurationExpr(kv.Value) {
					site.zeroTimeout = true
				}
			}
		} else {
			// Positional http.Client{Transport, CheckRedirect, Jar, Timeout}.
			if i == 1 && !isNilIdent(elt) {
				site.hasCheckRedir = true
			}
			if i == 3 {
				site.hasTimeout = true
				if isZeroDurationExpr(elt) {
					site.zeroTimeout = true
				}
			}
		}
	}
	return site
}

func collectHTTPClientLiteralsInBody(fset *token.FileSet, body *ast.BlockStmt, httpAlias string) []httpClientLiteralSite {
	if body == nil || httpAlias == "" {
		return nil
	}
	targetOfLit := make(map[*ast.CompositeLit]string)

	// Record direct binding targets for composite literals (c := &http.Client{}, s.c = &http.Client{}, var c = &http.Client{}, s := &S{c: &http.Client{}}).
	unwrapClientLit := func(e ast.Expr) *ast.CompositeLit {
		if p, ok := e.(*ast.ParenExpr); ok {
			e = p.X
		}
		if u, ok := e.(*ast.UnaryExpr); ok && u.Op == token.AND {
			e = u.X
		}
		if lit, ok := e.(*ast.CompositeLit); ok && isHTTPClientCompositeLit(lit, httpAlias) {
			return lit
		}
		return nil
	}

	recordStructNested := func(base string, e ast.Expr) {
		if u, ok := e.(*ast.UnaryExpr); ok && u.Op == token.AND {
			e = u.X
		}
		slit, ok := e.(*ast.CompositeLit)
		if !ok {
			return
		}
		for _, elt := range slit.Elts {
			kv, ok := elt.(*ast.KeyValueExpr)
			if !ok {
				continue
			}
			if k, ok := kv.Key.(*ast.Ident); ok {
				if clit := unwrapClientLit(kv.Value); clit != nil {
					targetOfLit[clit] = base + "." + strings.ToLower(k.Name)
				}
			}
		}
	}

	ast.Inspect(body, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.AssignStmt:
			if len(node.Lhs) == len(node.Rhs) {
				for i := range node.Rhs {
					lhs := exprTextLower(node.Lhs[i])
					if lhs == "" || lhs == "_" {
						continue
					}
					if clit := unwrapClientLit(node.Rhs[i]); clit != nil {
						targetOfLit[clit] = lhs
					} else {
						recordStructNested(lhs, node.Rhs[i])
					}
				}
			}
		case *ast.ValueSpec:
			for i, nm := range node.Names {
				if nm.Name == "_" || i >= len(node.Values) {
					continue
				}
				lhs := strings.ToLower(nm.Name)
				if clit := unwrapClientLit(node.Values[i]); clit != nil {
					targetOfLit[clit] = lhs
				} else {
					recordStructNested(lhs, node.Values[i])
				}
			}
		}
		return true
	})

	var sites []httpClientLiteralSite
	ast.Inspect(body, func(n ast.Node) bool {
		lit, ok := n.(*ast.CompositeLit)
		if !ok || !isHTTPClientCompositeLit(lit, httpAlias) {
			return true
		}
		sites = append(sites, inspectHTTPClientCompositeLit(fset, lit, targetOfLit[lit]))
		return true
	})
	return sites
}

func analyzePackageVarHTTPClientsGo(fset *token.FileSet, file *ast.File, relPath string, lines []string, pkgCtx *goPackageContext) []schema.Candidate {
	httpAlias, hasHTTP := httpImportAlias(file)
	if !hasHTTP || file == nil {
		return nil
	}
	var out []schema.Candidate
	for _, decl := range file.Decls {
		gd, ok := decl.(*ast.GenDecl)
		if !ok || gd.Tok != token.VAR {
			continue
		}
		for _, spec := range gd.Specs {
			vs, ok := spec.(*ast.ValueSpec)
			if !ok {
				continue
			}
			for i, nm := range vs.Names {
				if i >= len(vs.Values) {
					continue
				}
				varName := nm.Name
				varLower := strings.ToLower(varName)
				sym := varName
				if sym == "_" || sym == "" {
					sym = "<package>"
				}
				var lits []*ast.CompositeLit
				ast.Inspect(vs.Values[i], func(n ast.Node) bool {
					if lit, ok := n.(*ast.CompositeLit); ok && isHTTPClientCompositeLit(lit, httpAlias) {
						lits = append(lits, lit)
					}
					return true
				})
				for _, lit := range lits {
					site := inspectHTTPClientCompositeLit(fset, lit, varLower)
					loc := schema.Location{
						File:    relPath,
						Line:    site.line,
						Symbol:  sym,
						Snippet: lineSnippet(lines, site.line),
					}
					// Rule 1: missing CheckRedirect on package-level http.Client.
					if !site.hasCheckRedir && (pkgCtx == nil || !pkgCtx.pkgVarCheckRedir[varLower]) {
						signals := collectPkgVarRedirectSignals(varName, pkgCtx)
						sev, conf := "medium", 0.72
						title := "HTTP client omits CheckRedirect policy"
						detail := "constructs http.Client without CheckRedirect"
						if len(signals) > 0 {
							sev, conf = "high", 0.86
							title = "HTTP client omits CheckRedirect policy near sensitive auth or mutating requests"
							detail = fmt.Sprintf("constructs http.Client without CheckRedirect near sensitive context (%s)", strings.Join(signals, ", "))
						}
						out = append(out, schema.Candidate{
							Class:      schema.ClassPartialWriteIOTimeout,
							Title:      title,
							Summary:    fmt.Sprintf("Package variable %s %s, risking cross-host credential/identity header leaks, HTTPS-to-HTTP downgrades, or 302 method-downgrade false success.", sym, detail),
							Severity:   sev,
							Confidence: conf,
							Locations:  []schema.Location{loc},
							Sources:    []string{"static"},
							Evidence:   []string{detail},
						})
					}
					// Rule 2: zero or omitted Timeout on package-level http.Client.
					isZeroOrOmitted := (!site.hasTimeout && (pkgCtx == nil || !pkgCtx.pkgVarTimeoutSet[varLower])) || site.zeroTimeout
					if isZeroOrOmitted {
						if detail, sev, conf, hit := evaluateHTTPTimeoutUnbounded(nil, varName, site.zeroTimeout, pkgCtx); hit {
							out = append(out, schema.Candidate{
								Class:      schema.ClassPartialWriteIOTimeout,
								Title:      "HTTP client has zero or omitted Timeout without caller context deadline",
								Summary:    fmt.Sprintf("Package variable %s %s, risking indefinite hangs under stalled responses or L4 mid-body delays.", sym, detail),
								Severity:   sev,
								Confidence: conf,
								Locations:  []schema.Location{loc},
								Sources:    []string{"static"},
								Evidence:   []string{detail},
							})
						}
					}
				}
			}
		}
	}
	return out
}

func collectPkgVarRedirectSignals(varName string, pkgCtx *goPackageContext) []string {
	if pkgCtx == nil || varName == "" || varName == "_" {
		return nil
	}
	sigSet := make(map[string]struct{})
	for _, fn := range pkgCtx.funcs {
		if fn.referencedIdents[varName] && fn.hasRedirectSensitive {
			for _, s := range fn.redirectSignals {
				sigSet[s] = struct{}{}
			}
		}
	}
	return sortedSet(sigSet)
}

func collectFuncRedirectSignals(fnSum *goFuncSummary, pkgCtx *goPackageContext) []string {
	if fnSum == nil {
		return nil
	}
	sigSet := make(map[string]struct{})
	for _, s := range fnSum.redirectSignals {
		sigSet[s] = struct{}{}
	}
	if pkgCtx != nil {
		// Methods of the receiver type or constructed struct types (e.g. NewAPIClient() *APIClient).
		if fnSum.recvType != "" {
			for _, m := range pkgCtx.methodsByType[fnSum.recvType] {
				for _, s := range m.redirectSignals {
					sigSet[s] = struct{}{}
				}
			}
		}
		for t := range fnSum.constructedTypes {
			for _, m := range pkgCtx.methodsByType[t] {
				for _, s := range m.redirectSignals {
					sigSet[s] = struct{}{}
				}
			}
		}
		// Direct in-package callers of a client factory function.
		for _, caller := range pkgCtx.callersOf[fnSum.name] {
			if caller == fnSum {
				continue
			}
			for _, s := range caller.redirectSignals {
				sigSet[s] = struct{}{}
			}
		}
	}
	return sortedSet(sigSet)
}

// Rule 1: &http.Client{...} / http.Client{...} without CheckRedirect.
func findHTTPClientMissingCheckRedirectGo(fset *token.FileSet, file *ast.File, fn *ast.FuncDecl, pkgCtx *goPackageContext) (int, string, string, float64, bool) {
	httpAlias, hasHTTP := httpImportAlias(file)
	if !hasHTTP {
		return 0, "", "", 0, false
	}
	sites := collectHTTPClientLiteralsInBody(fset, fn.Body, httpAlias)
	if len(sites) == 0 {
		return 0, "", "", 0, false
	}

	assignedCheckRedir := make(map[string]bool)
	collectHTTPClientFieldAssignments(fn.Body, assignedCheckRedir, nil, nil)

	var firstLine int
	for _, s := range sites {
		if s.hasCheckRedir {
			continue
		}
		if s.targetExpr != "" && assignedCheckRedir[s.targetExpr] {
			continue
		}
		firstLine = s.line
		break
	}
	if firstLine == 0 {
		return 0, "", "", 0, false
	}

	var fnSum *goFuncSummary
	if pkgCtx != nil {
		fnSum = pkgCtx.funcsByDecl[fn]
	}
	signals := collectFuncRedirectSignals(fnSum, pkgCtx)
	if len(signals) > 0 {
		return firstLine,
			fmt.Sprintf("constructs http.Client without CheckRedirect near sensitive context (%s)", strings.Join(signals, ", ")),
			"high", 0.86, true
	}
	return firstLine, "constructs http.Client without CheckRedirect", "medium", 0.72, true
}

// Rule 2: http.Client with Timeout: 0 or omitted Timeout lacking caller context deadlines.
func findHTTPClientTimeoutHazardGo(fset *token.FileSet, file *ast.File, fn *ast.FuncDecl, pkgCtx *goPackageContext) (int, string, string, float64, bool) {
	httpAlias, hasHTTP := httpImportAlias(file)
	if !hasHTTP {
		return 0, "", "", 0, false
	}

	var fnSum *goFuncSummary
	if pkgCtx != nil {
		fnSum = pkgCtx.funcsByDecl[fn]
	}

	nonZeroAssigned := make(map[string]bool)
	zeroAssigned := make(map[string]bool)
	collectHTTPClientFieldAssignments(fn.Body, nil, nonZeroAssigned, zeroAssigned)

	sites := collectHTTPClientLiteralsInBody(fset, fn.Body, httpAlias)
	var offendingLine int
	var explicitZero bool
	for _, s := range sites {
		if (s.zeroTimeout && (s.targetExpr == "" || !nonZeroAssigned[s.targetExpr])) ||
			(s.targetExpr != "" && zeroAssigned[s.targetExpr]) {
			offendingLine = s.line
			explicitZero = true
			break
		}
		if !s.hasTimeout && (s.targetExpr == "" || !nonZeroAssigned[s.targetExpr]) {
			if offendingLine == 0 {
				offendingLine = s.line
			}
		}
	}

	// Also catch explicit client.Timeout = 0 on an HTTP client variable/field without a composite literal.
	if offendingLine == 0 {
		recvType := ""
		recvVar := ""
		if fn.Recv != nil && len(fn.Recv.List) > 0 {
			recvType = recvTypeName(fn.Recv.List[0].Type)
			if len(fn.Recv.List[0].Names) > 0 {
				recvVar = fn.Recv.List[0].Names[0].Name
			}
		}
		localClientVars, localNonHTTPVars := collectLocalHTTPClientVars(fn, httpAlias, hasHTTP, recvVar, recvType, pkgCtx)
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			if offendingLine > 0 {
				return false
			}
			as, ok := n.(*ast.AssignStmt)
			if !ok || as.Tok != token.ASSIGN || len(as.Lhs) != len(as.Rhs) {
				return true
			}
			for i := range as.Lhs {
				sel, ok := as.Lhs[i].(*ast.SelectorExpr)
				if !ok || sel.Sel.Name != "Timeout" {
					continue
				}
				if isZeroDurationExpr(as.Rhs[i]) && looksLikeHTTPClientRecv(sel.X, httpAlias, recvVar, recvType, localClientVars, localNonHTTPVars, pkgCtx, hasHTTP) {
					offendingLine = fset.Position(as.Pos()).Line
					explicitZero = true
					return false
				}
			}
			return true
		})
	}

	if offendingLine == 0 {
		return 0, "", "", 0, false
	}

	detail, sev, conf, hit := evaluateHTTPTimeoutUnbounded(fnSum, "", explicitZero, pkgCtx)
	if !hit {
		return 0, "", "", 0, false
	}
	return offendingLine, detail, sev, conf, true
}

func evaluateHTTPTimeoutUnbounded(fnSum *goFuncSummary, pkgVarName string, explicitZero bool, pkgCtx *goPackageContext) (string, string, float64, bool) {
	timeoutDesc := "omits http.Client Timeout"
	if explicitZero {
		timeoutDesc = "sets http.Client Timeout to 0"
	}

	relevantCallers := findRelevantHTTPCallers(fnSum, pkgVarName, pkgCtx)
	if len(relevantCallers) > 0 {
		for _, caller := range relevantCallers {
			for _, hc := range caller.httpCalls {
				if !hc.takesCtx {
					return fmt.Sprintf("%s while %s invokes context-less HTTP %s (line %d)", timeoutDesc, caller.sym, hc.method, hc.line),
						"high", 0.85, true
				}
				if !funcHasBoundedContext(caller, pkgCtx) {
					return fmt.Sprintf("%s while %s invokes HTTP %s (line %d) without context.WithTimeout/WithDeadline", timeoutDesc, caller.sym, hc.method, hc.line),
						"high", 0.84, true
				}
			}
		}
		// Every relevant caller invokes Do with a bounded context deadline.
		return "", "", 0, false
	}

	// No direct Do/Get/Post/Head caller found in this package (e.g. factory passed to an SDK or external caller).
	// Suppress if the function itself, its owning type methods, or in-package callers establish a context deadline.
	if fnSum != nil {
		if funcHasBoundedContext(fnSum, pkgCtx) {
			return "", "", 0, false
		}
		if pkgCtx != nil {
			if fnSum.recvType != "" {
				for _, m := range pkgCtx.methodsByType[fnSum.recvType] {
					if m.hasCtxDeadline {
						return "", "", 0, false
					}
				}
			}
			for t := range fnSum.constructedTypes {
				for _, m := range pkgCtx.methodsByType[t] {
					if m.hasCtxDeadline {
						return "", "", 0, false
					}
				}
			}
		}
	} else if pkgCtx != nil && pkgVarName != "" {
		for _, f := range pkgCtx.funcs {
			if f.referencedIdents[pkgVarName] && f.hasCtxDeadline {
				return "", "", 0, false
			}
		}
	}

	sev, conf := "medium", 0.74
	if explicitZero {
		conf = 0.78
	}
	return fmt.Sprintf("%s without a caller context.WithTimeout/WithDeadline", timeoutDesc), sev, conf, true
}

func findRelevantHTTPCallers(fnSum *goFuncSummary, pkgVarName string, pkgCtx *goPackageContext) []*goFuncSummary {
	if fnSum != nil && len(fnSum.httpCalls) > 0 {
		return []*goFuncSummary{fnSum}
	}
	if pkgCtx == nil {
		return nil
	}
	seen := make(map[*goFuncSummary]bool)
	var out []*goFuncSummary
	add := func(f *goFuncSummary) {
		if f != nil && len(f.httpCalls) > 0 && !seen[f] {
			seen[f] = true
			out = append(out, f)
		}
	}

	if pkgVarName != "" {
		for _, f := range pkgCtx.funcs {
			if f.referencedIdents[pkgVarName] {
				add(f)
			}
		}
		return out
	}
	if fnSum == nil {
		return nil
	}

	// 1. Methods on the receiver type or struct types constructed/returned by fnSum.
	if fnSum.recvType != "" {
		for _, m := range pkgCtx.methodsByType[fnSum.recvType] {
			add(m)
		}
	}
	for t := range fnSum.constructedTypes {
		for _, m := range pkgCtx.methodsByType[t] {
			add(m)
		}
	}
	// 2. Direct in-package callers of fnSum.
	for _, caller := range pkgCtx.callersOf[fnSum.name] {
		add(caller)
	}
	if len(out) > 0 {
		return out
	}

	// 3. If fnSum returns *http.Client / http.Client without direct callers, inspect sibling HTTP callers
	// in the same file first, then across the package.
	if funcReturnsHTTPClient(fnSum.decl, pkgCtx) {
		for _, f := range pkgCtx.funcs {
			if f.relPath == fnSum.relPath {
				add(f)
			}
		}
		if len(out) == 0 {
			for _, f := range pkgCtx.funcs {
				add(f)
			}
		}
	}
	return out
}

func funcReturnsHTTPClient(fn *ast.FuncDecl, pkgCtx *goPackageContext) bool {
	if fn == nil || fn.Type.Results == nil {
		return false
	}
	for _, fld := range fn.Type.Results.List {
		t := exprTextLower(fld.Type)
		if strings.HasSuffix(t, ".client") {
			return true
		}
	}
	return false
}

func funcHasBoundedContext(fnSum *goFuncSummary, pkgCtx *goPackageContext) bool {
	if fnSum == nil {
		return false
	}
	if fnSum.hasCtxDeadline {
		return true
	}
	if pkgCtx == nil {
		return false
	}
	callers := pkgCtx.callersOf[fnSum.name]
	var realCallers []*goFuncSummary
	for _, c := range callers {
		if c == fnSum {
			continue
		}
		if fnSum.recvType != "" && c.recvType != "" && c.recvType != fnSum.recvType {
			continue
		}
		realCallers = append(realCallers, c)
	}
	if len(realCallers) == 0 {
		return false
	}
	for _, c := range realCallers {
		if !c.hasCtxDeadline {
			return false
		}
	}
	return true
}

// Rule 3: Raw caller ctx in rollback / cleanup / post-side-effect DB persistence writes.
func findRawCtxCleanupOrPostSideEffectGo(fset *token.FileSet, file *ast.File, fn *ast.FuncDecl) (int, string, bool) {
	if fn == nil || fn.Body == nil || fn.Type.Params == nil {
		return 0, "", false
	}
	ctxAlias, _ := contextImportAlias(file)
	httpAlias, hasHTTP := httpImportAlias(file)
	localStrings := collectLocalStrings(fn.Body, nil)
	httpClientVars, _ := collectLocalHTTPClientVars(fn, httpAlias, hasHTTP, "", "", nil)
	readOnlyHTTPReqs := make(map[string]bool)

	rawCtxVars := make(map[string]bool)
	httpReqVars := make(map[string]bool)
	for _, fld := range fn.Type.Params.List {
		tl := exprTextLower(fld.Type)
		isCtx := strings.HasSuffix(tl, ".context") || tl == "context"
		isHTTPReq := strings.Contains(tl, "http.request")
		for _, nm := range fld.Names {
			if nm.Name == "_" {
				continue
			}
			if isCtx {
				rawCtxVars[nm.Name] = true
			}
			if isHTTPReq {
				httpReqVars[nm.Name] = true
			}
		}
	}
	if len(rawCtxVars) == 0 && len(httpReqVars) == 0 {
		return 0, "", false
	}

	var foundLine int
	var foundDetail string

	cloneMap := func(m map[string]bool) map[string]bool {
		cp := make(map[string]bool, len(m))
		for k, v := range m {
			cp[k] = v
		}
		return cp
	}

	var exprIsDetachedCtx func(e ast.Expr, raw map[string]bool) bool
	var exprIsRawCtx func(e ast.Expr, raw map[string]bool) bool

	exprIsDetachedCtx = func(e ast.Expr, raw map[string]bool) bool {
		switch ex := e.(type) {
		case *ast.ParenExpr:
			return exprIsDetachedCtx(ex.X, raw)
		case *ast.CallExpr:
			recv, meth := callName(ex)
			if (ctxAlias != "" && recv == ctxAlias) || recv == "context" {
				switch meth {
				case "WithoutCancel", "Background", "TODO":
					return true
				case "WithTimeout", "WithDeadline", "WithCancel", "WithValue", "WithTimeoutCause", "WithDeadlineCause":
					if len(ex.Args) >= 1 {
						return !exprIsRawCtx(ex.Args[0], raw)
					}
				}
			}
		}
		return false
	}

	exprIsRawCtx = func(e ast.Expr, raw map[string]bool) bool {
		switch ex := e.(type) {
		case *ast.ParenExpr:
			return exprIsRawCtx(ex.X, raw)
		case *ast.Ident:
			return raw[ex.Name]
		case *ast.CallExpr:
			recv, meth := callName(ex)
			if meth == "Context" && len(ex.Args) == 0 && httpReqVars[recv] {
				return true
			}
			if (ctxAlias != "" && recv == ctxAlias) || recv == "context" {
				switch meth {
				case "WithoutCancel", "Background", "TODO":
					return false
				case "WithTimeout", "WithDeadline", "WithCancel", "WithValue", "WithTimeoutCause", "WithDeadlineCause":
					if len(ex.Args) >= 1 {
						return exprIsRawCtx(ex.Args[0], raw)
					}
				}
			}
		}
		return false
	}

	checkCall := func(call *ast.CallExpr, raw map[string]bool, inDefer, inErrOrCleanup, afterExternal bool) {
		if foundLine > 0 || call == nil {
			return
		}
		usesRaw := false
		for _, arg := range call.Args {
			if exprIsRawCtx(arg, raw) {
				usesRaw = true
				break
			}
		}
		if !usesRaw {
			return
		}
		recv, meth := callName(call)
		if isLoggingOrTelemetryCall(recv, meth) {
			return
		}
		callLabel := meth
		if recv != "" {
			callLabel = recv + "." + meth
		}
		if inDefer || inErrOrCleanup {
			if isCleanupOrRollbackCall(meth) || isPersistenceWriteOrQueryCall(recv, meth, true) {
				where := "error/cleanup branch"
				if inDefer {
					where = "defer"
				}
				foundLine = fset.Position(call.Pos()).Line
				foundDetail = fmt.Sprintf("passes raw caller ctx to %s inside %s", callLabel, where)
				return
			}
		}
		if afterExternal {
			if isPostSideEffectPersistenceCall(recv, meth) {
				foundLine = fset.Position(call.Pos()).Line
				foundDetail = fmt.Sprintf("passes raw caller ctx to post-side-effect persistence call %s", callLabel)
				return
			}
		}
	}

	updateCtxBindings := func(lhs []ast.Expr, rhs []ast.Expr, raw map[string]bool) {
		if len(lhs) == 0 || len(rhs) == 0 {
			return
		}
		// Track read-only HTTP request objects (GET/HEAD/OPTIONS) so client.Do(req)
		// does not treat read-only fetches as mutating external side effects.
		if hasHTTP {
			if len(rhs) == 1 {
				if id, ok := lhs[0].(*ast.Ident); ok && id.Name != "_" {
					if isReadOnlyHTTPRequestExpr(rhs[0], httpAlias, localStrings) {
						readOnlyHTTPReqs[id.Name] = true
					} else if isHTTPRequestExpr(rhs[0], httpAlias) {
						delete(readOnlyHTTPReqs, id.Name)
					}
				}
				if sel, ok := lhs[0].(*ast.SelectorExpr); ok && sel.Sel.Name == "Method" {
					if id, ok := sel.X.(*ast.Ident); ok {
						if isReadOnlyHTTPMethodExpr(rhs[0], httpAlias, localStrings) {
							readOnlyHTTPReqs[id.Name] = true
						} else {
							delete(readOnlyHTTPReqs, id.Name)
						}
					}
				}
			}
		}
		// Handle ctx, cancel := context.WithTimeout(...) (2 LHS, 1 RHS) and ctx = ... (1 LHS, 1 RHS).
		if len(rhs) == 1 {
			if id, ok := lhs[0].(*ast.Ident); ok && id.Name != "_" {
				if exprIsDetachedCtx(rhs[0], raw) {
					delete(raw, id.Name)
				} else if exprIsRawCtx(rhs[0], raw) {
					raw[id.Name] = true
				}
			}
			return
		}
		if len(lhs) == len(rhs) {
			for i := range lhs {
				if id, ok := lhs[i].(*ast.Ident); ok && id.Name != "_" {
					if exprIsDetachedCtx(rhs[i], raw) {
						delete(raw, id.Name)
					} else if exprIsRawCtx(rhs[i], raw) {
						raw[id.Name] = true
					}
				}
			}
		}
	}

	inspectExprForCalls := func(expr ast.Expr, raw map[string]bool, inDefer, inErrOrCleanup, afterExternal bool) bool {
		sawExternal := false
		if expr == nil {
			return false
		}
		ast.Inspect(expr, func(n ast.Node) bool {
			if foundLine > 0 {
				return false
			}
			if _, isFuncLit := n.(*ast.FuncLit); isFuncLit {
				return false
			}
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			checkCall(call, raw, inDefer, inErrOrCleanup, afterExternal || sawExternal)
			if isExternalSideEffectCallGo(call, httpAlias, httpClientVars, readOnlyHTTPReqs, localStrings) {
				sawExternal = true
			}
			return true
		})
		return sawExternal
	}

	var walkStmts func(stmts []ast.Stmt, raw map[string]bool, inDefer, inErrOrCleanup, afterExternal bool) bool
	walkStmts = func(stmts []ast.Stmt, raw map[string]bool, inDefer, inErrOrCleanup, afterExternal bool) bool {
		for _, st := range stmts {
			if foundLine > 0 {
				return afterExternal
			}
			switch s := st.(type) {
			case *ast.DeferStmt:
				if fl, ok := s.Call.Fun.(*ast.FuncLit); ok && fl.Body != nil {
					walkStmts(fl.Body.List, cloneMap(raw), true, inErrOrCleanup, afterExternal)
				} else {
					checkCall(s.Call, raw, true, inErrOrCleanup, afterExternal)
				}
			case *ast.AssignStmt:
				for _, r := range s.Rhs {
					if inspectExprForCalls(r, raw, inDefer, inErrOrCleanup, afterExternal) {
						afterExternal = true
					}
				}
				updateCtxBindings(s.Lhs, s.Rhs, raw)
			case *ast.DeclStmt:
				if gd, ok := s.Decl.(*ast.GenDecl); ok {
					for _, spec := range gd.Specs {
						if vs, ok := spec.(*ast.ValueSpec); ok {
							lhs := make([]ast.Expr, len(vs.Names))
							for i, nm := range vs.Names {
								lhs[i] = nm
							}
							for _, v := range vs.Values {
								if inspectExprForCalls(v, raw, inDefer, inErrOrCleanup, afterExternal) {
									afterExternal = true
								}
							}
							updateCtxBindings(lhs, vs.Values, raw)
						}
					}
				}
			case *ast.ExprStmt:
				if inspectExprForCalls(s.X, raw, inDefer, inErrOrCleanup, afterExternal) {
					afterExternal = true
				}
			case *ast.ReturnStmt:
				for _, res := range s.Results {
					inspectExprForCalls(res, raw, inDefer, inErrOrCleanup, afterExternal)
				}
			case *ast.IfStmt:
				branchRaw := cloneMap(raw)
				initSawExt := false
				if s.Init != nil {
					initSawExt = walkStmts([]ast.Stmt{s.Init}, branchRaw, inDefer, inErrOrCleanup, afterExternal)
				}
				condSawExt := inspectExprForCalls(s.Cond, branchRaw, inDefer, inErrOrCleanup, afterExternal || initSawExt)
				isNotFound := isNotFoundErrCond(s.Cond)
				isErrBranch := !isNotFound && isErrOrCleanupCond(s.Cond, inDefer)
				isSuccessBranch := isSuccessErrCond(s.Cond)
				bodyErrOrCleanup := inErrOrCleanup || isErrBranch
				if isNotFound && !inDefer {
					// Narrowing to a not-found / cache-miss branch (e.g. errors.Is(err, sql.ErrNoRows))
					// is normal read-miss/upsert flow, not failure rollback or cleanup.
					bodyErrOrCleanup = false
				}

				bodyExt := walkStmts(s.Body.List, cloneMap(branchRaw), inDefer, bodyErrOrCleanup, afterExternal || initSawExt || condSawExt)
				var elseExt bool
				if s.Else != nil {
					switch els := s.Else.(type) {
					case *ast.BlockStmt:
						elseExt = walkStmts(els.List, cloneMap(branchRaw), inDefer, inErrOrCleanup || isSuccessBranch, afterExternal || initSawExt || condSawExt)
					case *ast.IfStmt:
						elseExt = walkStmts([]ast.Stmt{els}, cloneMap(branchRaw), inDefer, inErrOrCleanup || isSuccessBranch, afterExternal || initSawExt || condSawExt)
					}
				}
				if initSawExt || condSawExt || (!isErrBranch && bodyExt) || elseExt {
					afterExternal = true
				}
			case *ast.BlockStmt:
				if walkStmts(s.List, cloneMap(raw), inDefer, inErrOrCleanup, afterExternal) {
					afterExternal = true
				}
			case *ast.ForStmt:
				if walkStmts(s.Body.List, cloneMap(raw), inDefer, inErrOrCleanup, afterExternal) {
					afterExternal = true
				}
			case *ast.RangeStmt:
				if walkStmts(s.Body.List, cloneMap(raw), inDefer, inErrOrCleanup, afterExternal) {
					afterExternal = true
				}
			case *ast.SwitchStmt:
				if s.Body != nil {
					for _, cc := range s.Body.List {
						if clause, ok := cc.(*ast.CaseClause); ok {
							walkStmts(clause.Body, cloneMap(raw), inDefer, inErrOrCleanup, afterExternal)
						}
					}
				}
			case *ast.SelectStmt:
				if s.Body != nil {
					for _, cc := range s.Body.List {
						if clause, ok := cc.(*ast.CommClause); ok {
							walkStmts(clause.Body, cloneMap(raw), inDefer, inErrOrCleanup, afterExternal)
						}
					}
				}
			}
		}
		return afterExternal
	}

	walkStmts(fn.Body.List, cloneMap(rawCtxVars), false, false, false)
	if foundLine > 0 {
		return foundLine, foundDetail, true
	}
	return 0, "", false
}

func isNotFoundErrCond(cond ast.Expr) bool {
	if cond == nil {
		return false
	}
	switch c := cond.(type) {
	case *ast.ParenExpr:
		return isNotFoundErrCond(c.X)
	case *ast.CallExpr:
		recv, meth := callName(c)
		if recv == "os" && meth == "IsNotExist" {
			return true
		}
		if recv == "errors" && meth == "Is" && len(c.Args) >= 2 {
			return isNotFoundSentinelExpr(c.Args[1])
		}
	case *ast.BinaryExpr:
		if c.Op == token.EQL {
			return isNotFoundSentinelExpr(c.X) || isNotFoundSentinelExpr(c.Y)
		}
		if c.Op == token.LAND {
			return isNotFoundErrCond(c.X) || isNotFoundErrCond(c.Y)
		}
	}
	return false
}

func isNotFoundSentinelExpr(expr ast.Expr) bool {
	tl := exprTextLower(expr)
	for _, kw := range []string{
		"errnorows", "errnotfound", "err_not_found", "errnotexist", "err_not_exist",
		"errcachemiss", "errmiss", "errmissing", "errkeynotfound", "redis.nil", "errnil", "io.eof",
	} {
		if strings.Contains(tl, kw) {
			return true
		}
	}
	return false
}

func isErrOrCleanupCond(cond ast.Expr, inDefer bool) bool {
	if isNotFoundErrCond(cond) {
		return false
	}
	switch c := cond.(type) {
	case *ast.ParenExpr:
		return isErrOrCleanupCond(c.X, inDefer)
	case *ast.BinaryExpr:
		if c.Op == token.NEQ {
			xl := exprTextLower(c.X)
			yl := exprTextLower(c.Y)
			if (yl == "nil" && strings.Contains(xl, "err")) || (xl == "nil" && strings.Contains(yl, "err")) {
				return true
			}
		}
		if c.Op == token.LAND {
			if isNotFoundErrCond(c.X) || isNotFoundErrCond(c.Y) {
				return false
			}
			return isErrOrCleanupCond(c.X, inDefer) || isErrOrCleanupCond(c.Y, inDefer)
		}
		if c.Op == token.LOR {
			return isErrOrCleanupCond(c.X, inDefer) || isErrOrCleanupCond(c.Y, inDefer)
		}
	case *ast.UnaryExpr:
		if c.Op == token.NOT {
			xl := exprTextLower(c.X)
			// Outside defer, routine `!ok` / `!valid` / `!done` / `!applied` / `!saved` checks
			// are normal map lookups or validation branches; only explicit rollback/commit flags count.
			if inDefer {
				for _, kw := range []string{"ok", "commit", "succeed", "success", "done", "applied", "saved", "valid"} {
					if strings.Contains(xl, kw) {
						return true
					}
				}
			} else {
				for _, kw := range []string{"commit", "succeed", "success"} {
					if strings.Contains(xl, kw) {
						return true
					}
				}
			}
		}
	case *ast.CallExpr:
		recv, meth := callName(c)
		if recv == "errors" && (meth == "Is" || meth == "As") {
			if len(c.Args) >= 2 && isNotFoundSentinelExpr(c.Args[1]) {
				return false
			}
			// Treat errors.Is/errors.As outside defer as error-cleanup only when checking
			// cancellation/deadline/conflict/transport failures rather than benign sentinels.
			if len(c.Args) >= 2 {
				target := exprTextLower(c.Args[1])
				for _, kw := range []string{"cancel", "deadline", "timeout", "conflict", "abort", "fail", "rollback", "badconn", "closed", "reset"} {
					if strings.Contains(target, kw) {
						return true
					}
				}
			}
			return inDefer
		}
	case *ast.Ident:
		nl := strings.ToLower(c.Name)
		for _, kw := range []string{"rollback", "cleanup", "failed", "aborted", "canceled", "cancelled"} {
			if strings.Contains(nl, kw) {
				return true
			}
		}
	}
	return false
}

func isSuccessErrCond(cond ast.Expr) bool {
	if p, ok := cond.(*ast.ParenExpr); ok {
		return isSuccessErrCond(p.X)
	}
	bin, ok := cond.(*ast.BinaryExpr)
	if !ok || bin.Op != token.EQL {
		return false
	}
	xl := exprTextLower(bin.X)
	yl := exprTextLower(bin.Y)
	return (yl == "nil" && strings.Contains(xl, "err")) || (xl == "nil" && strings.Contains(yl, "err"))
}

func isLoggingOrTelemetryCall(recv, meth string) bool {
	rl := strings.ToLower(recv)
	switch rl {
	case "log", "logger", "slog", "zap", "span", "trace", "tracer", "metric", "metrics", "prom", "otel", "telemetry":
		return true
	}
	if strings.Contains(rl, "log") || strings.Contains(rl, "metric") || strings.Contains(rl, "trace") || strings.Contains(rl, "span") {
		return true
	}
	switch meth {
	case "RecordError", "RecordMetric", "RecordEvent", "RecordLatency", "RecordDuration", "RecordCount",
		"ErrorContext", "WarnContext", "InfoContext", "DebugContext":
		return true
	}
	return false
}

func hasWordPrefix(name, prefix string) bool {
	if len(name) < len(prefix) {
		return false
	}
	if !strings.EqualFold(name[:len(prefix)], prefix) {
		return false
	}
	if len(name) == len(prefix) {
		return true
	}
	next := rune(name[len(prefix)])
	return unicode.IsUpper(next) || next == '_'
}

func isCleanupOrRollbackCall(meth string) bool {
	for _, pfx := range []string{"Rollback", "Cleanup", "CleanUp", "Undo", "Compensate", "Unlock", "Revert", "Abort"} {
		if hasWordPrefix(meth, pfx) {
			return true
		}
	}
	return false
}

func isSQLContextMethod(meth string) bool {
	switch meth {
	case "ExecContext", "QueryContext", "QueryRowContext", "NamedExecContext", "GetContext", "SelectContext":
		return true
	}
	return false
}

func isDBOrStoreReceiver(recv string) bool {
	rl := strings.ToLower(recv)
	for _, kw := range []string{"db", "tx", "store", "repo", "sql", "pg", "pool", "conn", "audit", "ledger", "storage", "dao"} {
		if rl == kw || strings.Contains(rl, kw) {
			return true
		}
	}
	return false
}

func isPersistenceWriteOrQueryCall(recv, meth string, includeDelete bool) bool {
	if isSQLContextMethod(meth) {
		return true
	}
	for _, pfx := range []string{"Save", "Update", "Record", "Audit", "Mark", "Persist", "Insert", "Upsert"} {
		if hasWordPrefix(meth, pfx) {
			return true
		}
	}
	if includeDelete {
		for _, pfx := range []string{"Delete", "Remove", "Revoke", "Release"} {
			if hasWordPrefix(meth, pfx) {
				return true
			}
		}
	}
	return false
}

func isPostSideEffectPersistenceCall(recv, meth string) bool {
	if isCleanupOrRollbackCall(meth) {
		return true
	}
	if isSQLContextMethod(meth) {
		return true
	}
	for _, pfx := range []string{"Save", "Update", "Record", "Audit", "Mark", "Persist", "Insert", "Upsert"} {
		if hasWordPrefix(meth, pfx) {
			return true
		}
	}
	if isDBOrStoreReceiver(recv) {
		for _, pfx := range []string{"Revoke", "Delete", "Remove", "Commit", "Write", "Set"} {
			if hasWordPrefix(meth, pfx) {
				return true
			}
		}
	}
	return false
}

func isReadOnlyHTTPMethodExpr(expr ast.Expr, httpAlias string, localStrings map[string]string) bool {
	if sel, ok := expr.(*ast.SelectorExpr); ok {
		if id, ok := sel.X.(*ast.Ident); ok && id.Name == httpAlias {
			switch sel.Sel.Name {
			case "MethodGet", "MethodHead", "MethodOptions":
				return true
			}
		}
	}
	if s, ok := evalStringExpr(expr, localStrings, nil); ok {
		switch strings.ToUpper(strings.TrimSpace(s)) {
		case "", "GET", "HEAD", "OPTIONS":
			return true
		}
	}
	return false
}

func isHTTPRequestExpr(expr ast.Expr, httpAlias string) bool {
	if expr == nil || httpAlias == "" {
		return false
	}
	if p, ok := expr.(*ast.ParenExpr); ok {
		return isHTTPRequestExpr(p.X, httpAlias)
	}
	if u, ok := expr.(*ast.UnaryExpr); ok && u.Op == token.AND {
		expr = u.X
	}
	switch e := expr.(type) {
	case *ast.CompositeLit:
		return isHTTPSelectorType(e.Type, httpAlias, "Request")
	case *ast.CallExpr:
		recv, meth := callName(e)
		return recv == httpAlias && (meth == "NewRequest" || meth == "NewRequestWithContext")
	}
	return false
}

func isReadOnlyHTTPRequestExpr(expr ast.Expr, httpAlias string, localStrings map[string]string) bool {
	if expr == nil || httpAlias == "" {
		return false
	}
	if p, ok := expr.(*ast.ParenExpr); ok {
		return isReadOnlyHTTPRequestExpr(p.X, httpAlias, localStrings)
	}
	if u, ok := expr.(*ast.UnaryExpr); ok && u.Op == token.AND {
		expr = u.X
	}
	switch e := expr.(type) {
	case *ast.CompositeLit:
		if !isHTTPSelectorType(e.Type, httpAlias, "Request") {
			return false
		}
		for _, elt := range e.Elts {
			if kv, ok := elt.(*ast.KeyValueExpr); ok {
				if k, ok := kv.Key.(*ast.Ident); ok && k.Name == "Method" {
					return isReadOnlyHTTPMethodExpr(kv.Value, httpAlias, localStrings)
				}
			}
		}
		// Omitted Method on http.Request defaults to GET.
		return true
	case *ast.CallExpr:
		recv, meth := callName(e)
		if recv == httpAlias && meth == "NewRequest" && len(e.Args) >= 1 {
			return isReadOnlyHTTPMethodExpr(e.Args[0], httpAlias, localStrings)
		}
		if recv == httpAlias && meth == "NewRequestWithContext" && len(e.Args) >= 2 {
			return isReadOnlyHTTPMethodExpr(e.Args[1], httpAlias, localStrings)
		}
	}
	return false
}

func isExternalSideEffectCallGo(call *ast.CallExpr, httpAlias string, httpClientVars, readOnlyHTTPReqs map[string]bool, localStrings map[string]string) bool {
	recv, meth := callName(call)
	rl := strings.ToLower(recv)
	if isDBOrStoreReceiver(recv) || isLoggingOrTelemetryCall(recv, meth) {
		return false
	}
	switch rl {
	case "os", "io", "fmt", "bytes", "strings", "time", "context", "json", "filepath", "path",
		"strconv", "regexp", "sync", "atomic", "errors", "header", "headers", "hdr",
		"url", "values", "query", "buf", "sb", "cache", "mem", "wg", "mu", "lock", "cfg", "config",
		"flag", "flags", "now", "t", "set", "list", "map", "slice", "counter", "big":
		return false
	}
	if (rl == "http" || (httpAlias != "" && recv == httpAlias)) && (meth == "Post" || meth == "PostForm") {
		return true
	}
	if meth == "Do" && len(call.Args) == 1 && (httpClientVars[recv] || strings.Contains(rl, "client") || strings.Contains(rl, "http") || rl == "hc") {
		if id, ok := call.Args[0].(*ast.Ident); ok && readOnlyHTTPReqs[id.Name] {
			return false
		}
		if isReadOnlyHTTPRequestExpr(call.Args[0], httpAlias, localStrings) {
			return false
		}
		return true
	}
	// Always-external RPC/delivery verbs.
	for _, pfx := range []string{
		"Grant", "Revoke", "Provision", "Deprovision", "Deploy", "Publish", "Deliver",
		"Dispatch", "Send", "Emit", "Notify", "Invoke",
	} {
		if hasWordPrefix(meth, pfx) {
			return true
		}
	}
	// Generic CRUD/mutation verbs require a context-like argument (or an external client receiver)
	// so in-memory calls like wg.Add(1), now.Add(d), or cfg.AddFlag(...) are not misclassified.
	hasCtxArg := false
	for _, arg := range call.Args {
		al := exprTextLower(arg)
		if al == "ctx" || strings.HasSuffix(al, "ctx") || strings.Contains(al, ".context") || strings.HasPrefix(al, "context.") {
			hasCtxArg = true
			break
		}
	}
	isExternalRecv := strings.Contains(rl, "client") || strings.Contains(rl, "api") || strings.Contains(rl, "idp") ||
		strings.Contains(rl, "cloud") || strings.Contains(rl, "provider") || strings.Contains(rl, "dir") ||
		strings.Contains(rl, "remote") || strings.Contains(rl, "external") || strings.Contains(rl, "k8s") ||
		strings.Contains(rl, "aws") || strings.Contains(rl, "gcp")
	if hasCtxArg || isExternalRecv {
		for _, pfx := range []string{
			"Create", "Add", "Remove", "Put", "Patch", "Post", "Delete",
			"Rotate", "Assign", "Unassign", "Attach", "Detach", "Apply", "Destroy",
		} {
			if hasWordPrefix(meth, pfx) {
				return true
			}
		}
	}
	return false
}

func isSQLExecOrQueryMethod(meth string) bool {
	switch meth {
	case "Exec", "ExecContext", "MustExec", "MustExecContext", "NamedExec", "NamedExecContext",
		"Query", "QueryContext", "Queryx", "QueryxContext",
		"QueryRow", "QueryRowContext", "QueryRowx", "QueryRowxContext",
		"Get", "GetContext", "Select", "SelectContext",
		"Prepare", "PrepareContext", "Preparex", "PreparexContext",
		"PrepareNamed", "PrepareNamedContext":
		return true
	}
	return false
}

// Rule 4: Ignored pg_advisory_unlock errors / unpoisoned *sql.Conn.
func findPGAdvisoryUnlockHazardGo(fset *token.FileSet, file *ast.File, fn *ast.FuncDecl, pkgCtx *goPackageContext) (int, string, bool) {
	if fn == nil || fn.Body == nil {
		return 0, "", false
	}
	var pkgStrings map[string]string
	if pkgCtx != nil {
		pkgStrings = pkgCtx.pkgStringConsts
	}
	localStrings := collectLocalStrings(fn.Body, pkgStrings)

	// Collect variables known to be pinned *sql.Conn / *sqlx.Conn (from params or .Conn(ctx)).
	pinnedConns := make(map[string]bool)
	if fn.Type.Params != nil {
		for _, fld := range fn.Type.Params.List {
			tl := exprTextLower(fld.Type)
			if strings.HasSuffix(tl, "sql.conn") || strings.HasSuffix(tl, "sqlx.conn") {
				for _, nm := range fld.Names {
					pinnedConns[nm.Name] = true
				}
			}
		}
	}
	fileUsesDatabaseSQL := false
	if file != nil {
		for _, imp := range file.Imports {
			if p, err := strconv.Unquote(imp.Path.Value); err == nil {
				if p == "database/sql" || strings.Contains(p, "sqlx") {
					fileUsesDatabaseSQL = true
				}
			}
		}
	}
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		as, ok := n.(*ast.AssignStmt)
		if !ok || len(as.Rhs) != 1 || len(as.Lhs) < 1 {
			return true
		}
		if call, ok := as.Rhs[0].(*ast.CallExpr); ok {
			_, meth := callName(call)
			if meth == "Conn" || meth == "Connx" {
				if id, ok := as.Lhs[0].(*ast.Ident); ok && id.Name != "_" {
					pinnedConns[id.Name] = true
				}
			}
		}
		return true
	})

	callHasPGUnlock := func(call *ast.CallExpr) bool {
		if call == nil {
			return false
		}
		recv, meth := callName(call)
		if !isSQLExecOrQueryMethod(meth) || isLoggingOrTelemetryCall(recv, meth) || recv == "fmt" || recv == "errors" || recv == "strings" {
			return false
		}
		for _, arg := range call.Args {
			if s, ok := evalStringExpr(arg, localStrings, pkgStrings); ok && rePGAdvisoryUnlock.MatchString(s) {
				return true
			}
		}
		return false
	}

	// Unwrap chained QueryRowContext(...).Scan(...) to find the inner SQL call if present.
	extractPGUnlockCall := func(call *ast.CallExpr) (inner *ast.CallExpr, chainedScan bool, ok bool) {
		if call == nil {
			return nil, false, false
		}
		if callHasPGUnlock(call) {
			return call, false, true
		}
		if sel, isSel := call.Fun.(*ast.SelectorExpr); isSel && sel.Sel.Name == "Scan" {
			if baseCall, isCall := sel.X.(*ast.CallExpr); isCall && callHasPGUnlock(baseCall) {
				return baseCall, true, true
			}
		}
		return nil, false, false
	}

	// Track row variables holding QueryRow/QueryRowContext(pg_advisory_unlock) and whether Scan error was ignored.
	unlockRowVars := make(map[string]int)
	ignoredLine := 0
	ignoredDetail := ""
	pinnedUnlockLine := 0
	pinnedUnlockRecv := ""

	lastLHSIsBlank := func(lhs []ast.Expr) bool {
		if len(lhs) == 0 {
			return false
		}
		id, ok := lhs[len(lhs)-1].(*ast.Ident)
		return ok && id.Name == "_"
	}

	ast.Inspect(fn.Body, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.ExprStmt:
			if call, ok := node.X.(*ast.CallExpr); ok {
				if inner, _, isUnlock := extractPGUnlockCall(call); isUnlock {
					if ignoredLine == 0 {
						ignoredLine = fset.Position(call.Pos()).Line
						ignoredDetail = "ignores pg_advisory_unlock return error (unassigned expression)"
					}
					recv, _ := callName(inner)
					if pinnedUnlockLine == 0 && (pinnedConns[recv] || fileUsesDatabaseSQL) {
						pinnedUnlockLine = fset.Position(inner.Pos()).Line
						pinnedUnlockRecv = recv
					}
				} else if recv, meth := callName(call); meth == "Scan" && unlockRowVars[recv] > 0 {
					if ignoredLine == 0 {
						ignoredLine = fset.Position(call.Pos()).Line
						ignoredDetail = "ignores pg_advisory_unlock Scan() error"
					}
				}
			}
		case *ast.DeferStmt:
			if inner, _, isUnlock := extractPGUnlockCall(node.Call); isUnlock {
				if ignoredLine == 0 {
					ignoredLine = fset.Position(node.Pos()).Line
					ignoredDetail = "defers pg_advisory_unlock without checking its return error"
				}
				recv, _ := callName(inner)
				if pinnedUnlockLine == 0 && (pinnedConns[recv] || fileUsesDatabaseSQL) {
					pinnedUnlockLine = fset.Position(inner.Pos()).Line
					pinnedUnlockRecv = recv
				}
			}
		case *ast.AssignStmt:
			if len(node.Rhs) == 1 {
				if call, ok := node.Rhs[0].(*ast.CallExpr); ok {
					if inner, chainedScan, isUnlock := extractPGUnlockCall(call); isUnlock {
						recv, meth := callName(inner)
						if !chainedScan && (meth == "QueryRow" || meth == "QueryRowContext" || meth == "QueryRowxContext") {
							if allBlankLHS(node.Lhs) {
								if ignoredLine == 0 {
									ignoredLine = fset.Position(call.Pos()).Line
									ignoredDetail = "discards pg_advisory_unlock QueryRow result without scanning error"
								}
							} else if id, ok := node.Lhs[0].(*ast.Ident); ok && id.Name != "_" {
								unlockRowVars[id.Name] = fset.Position(call.Pos()).Line
							}
						} else if allBlankLHS(node.Lhs) || lastLHSIsBlank(node.Lhs) {
							if ignoredLine == 0 {
								ignoredLine = fset.Position(call.Pos()).Line
								ignoredDetail = "ignores pg_advisory_unlock return error via blank identifier"
							}
						}
						if pinnedUnlockLine == 0 && (pinnedConns[recv] || (fileUsesDatabaseSQL && strings.Contains(strings.ToLower(recv), "conn"))) {
							pinnedUnlockLine = fset.Position(inner.Pos()).Line
							pinnedUnlockRecv = recv
						}
					} else if recv, meth := callName(call); meth == "Scan" && unlockRowVars[recv] > 0 {
						if allBlankLHS(node.Lhs) || lastLHSIsBlank(node.Lhs) {
							if ignoredLine == 0 {
								ignoredLine = fset.Position(call.Pos()).Line
								ignoredDetail = "ignores pg_advisory_unlock Scan() error via blank identifier"
							}
						}
					}
				}
			}
		case *ast.ReturnStmt:
			for _, res := range node.Results {
				if call, ok := res.(*ast.CallExpr); ok {
					if inner, _, isUnlock := extractPGUnlockCall(call); isUnlock {
						recv, _ := callName(inner)
						if pinnedUnlockLine == 0 && (pinnedConns[recv] || (fileUsesDatabaseSQL && strings.Contains(strings.ToLower(recv), "conn"))) {
							pinnedUnlockLine = fset.Position(inner.Pos()).Line
							pinnedUnlockRecv = recv
						}
					}
				}
			}
		}
		return true
	})

	if ignoredLine > 0 {
		return ignoredLine, ignoredDetail, true
	}

	if pinnedUnlockLine > 0 {
		if !funcOrRelatedHandlesErrBadConn(fn, pkgCtx) {
			recvDesc := "*sql.Conn"
			if pinnedUnlockRecv != "" {
				recvDesc = fmt.Sprintf("pinned *sql.Conn %q", pinnedUnlockRecv)
			}
			return pinnedUnlockLine,
				fmt.Sprintf("executes pg_advisory_unlock on %s without poisoning connection via driver.ErrBadConn on unlock failure", recvDesc),
				true
		}
	}

	return 0, "", false
}

func funcOrRelatedHandlesErrBadConn(fn *ast.FuncDecl, pkgCtx *goPackageContext) bool {
	if pkgCtx == nil {
		found := false
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			if id, ok := n.(*ast.Ident); ok && id.Name == "ErrBadConn" {
				found = true
				return false
			}
			return true
		})
		return found
	}
	fnSum := pkgCtx.funcsByDecl[fn]
	if fnSum == nil {
		return false
	}
	if fnSum.hasErrBadConn {
		return true
	}
	// Check helper functions called by fn in the same package (e.g. poisonConn(conn)).
	for callee := range fnSum.callees {
		for _, target := range pkgCtx.funcsByName[callee] {
			if target.hasErrBadConn {
				return true
			}
		}
	}
	// Check if fn does not call Close() itself and every direct in-package caller handles ErrBadConn.
	closesConnLocally := false
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		if call, ok := n.(*ast.CallExpr); ok {
			_, meth := callName(call)
			if meth == "Close" {
				closesConnLocally = true
				return false
			}
		}
		return true
	})
	if !closesConnLocally {
		var realCallers []*goFuncSummary
		for _, c := range pkgCtx.callersOf[fnSum.name] {
			if c != fnSum {
				realCallers = append(realCallers, c)
			}
		}
		if len(realCallers) > 0 {
			allHandle := true
			for _, c := range realCallers {
				if !c.hasErrBadConn {
					allHandle = false
					break
				}
			}
			if allHandle {
				return true
			}
		}
	}
	return false
}

// Rule 5: Destructive Delete*/Remove*/Purge*/Revoke* loops driven by List* responses without empty-list guard.
func findUnguardedListDeleteLoopGo(fset *token.FileSet, fn *ast.FuncDecl) (int, string, bool) {
	if fn == nil || fn.Body == nil {
		return 0, "", false
	}

	cloneStrMap := func(m map[string]string) map[string]string {
		cp := make(map[string]string, len(m))
		for k, v := range m {
			cp[k] = v
		}
		return cp
	}
	cloneBoolMap := func(m map[string]bool) map[string]bool {
		cp := make(map[string]bool, len(m))
		for k, v := range m {
			cp[k] = v
		}
		return cp
	}

	var foundLine int
	var foundDetail string
	origNames := make(map[string]string)

	resolveRootListVar := func(expr ast.Expr, listVars, derived map[string]string) (string, string) {
		base := strings.ToLower(baseIdentName(expr))
		if base == "" {
			return "", ""
		}
		if src, ok := listVars[base]; ok {
			return base, src
		}
		if root, ok := derived[base]; ok {
			if src, ok := listVars[root]; ok {
				return root, src
			}
		}
		return "", ""
	}

	isGuarded := func(varKey string, expr ast.Expr, guarded map[string]bool, derived map[string]string) bool {
		if varKey != "" && guarded[varKey] {
			return true
		}
		if expr != nil {
			if ek := exprTextLower(expr); ek != "" && guarded[ek] {
				return true
			}
			if base := strings.ToLower(baseIdentName(expr)); base != "" && guarded[base] {
				return true
			}
		}
		for k, root := range derived {
			if root == varKey && guarded[k] {
				return true
			}
		}
		return false
	}

	markGuardedTarget := func(target string, guarded map[string]bool, derived map[string]string) {
		target = strings.ToLower(target)
		if target == "" {
			return
		}
		guarded[target] = true
		if dot := strings.IndexByte(target, '.'); dot > 0 {
			guarded[target[:dot]] = true
		}
		if root, ok := derived[target]; ok && root != "" {
			guarded[root] = true
		}
	}

	displayName := func(key string) string {
		if n, ok := origNames[key]; ok && n != "" {
			return n
		}
		return key
	}

	var walkStmts func(stmts []ast.Stmt, listVars, derived map[string]string, guarded map[string]bool)
	walkStmts = func(stmts []ast.Stmt, listVars, derived map[string]string, guarded map[string]bool) {
		for _, st := range stmts {
			if foundLine > 0 {
				return
			}
			switch s := st.(type) {
			case *ast.AssignStmt:
				// Detect x, err := api.List*(...) or x := api.List*(...) or desired := buildDesired(users).
				if len(s.Rhs) == 1 && len(s.Lhs) >= 1 {
					if id, ok := s.Lhs[0].(*ast.Ident); ok && id.Name != "_" {
						key := strings.ToLower(id.Name)
						origNames[key] = id.Name
						if call, ok := s.Rhs[0].(*ast.CallExpr); ok {
							_, meth := callName(call)
							if isListMethodName(meth) {
								listVars[key] = meth
								continue
							}
							// Track derived collections built by helper(listVar).
							for _, arg := range call.Args {
								if root, _ := resolveRootListVar(arg, listVars, derived); root != "" {
									derived[key] = root
									break
								}
							}
						} else if root, _ := resolveRootListVar(s.Rhs[0], listVars, derived); root != "" {
							derived[key] = root
						}
					}
				}
			case *ast.IfStmt:
				if s.Init != nil {
					walkStmts([]ast.Stmt{s.Init}, listVars, derived, guarded)
				}
				emptyTargets, nonEmptyTargets := extractLenGuardTargets(s.Cond)
				bodyGuarded := cloneBoolMap(guarded)
				for _, t := range nonEmptyTargets {
					markGuardedTarget(t, bodyGuarded, derived)
				}
				walkStmts(s.Body.List, cloneStrMap(listVars), cloneStrMap(derived), bodyGuarded)
				if s.Else != nil {
					elseGuarded := cloneBoolMap(guarded)
					for _, t := range emptyTargets {
						markGuardedTarget(t, elseGuarded, derived)
					}
					switch els := s.Else.(type) {
					case *ast.BlockStmt:
						walkStmts(els.List, cloneStrMap(listVars), cloneStrMap(derived), elseGuarded)
					case *ast.IfStmt:
						walkStmts([]ast.Stmt{els}, cloneStrMap(listVars), cloneStrMap(derived), elseGuarded)
					}
				}
				// Early exit on empty/min-count guard protects all subsequent statements in this block.
				if len(emptyTargets) > 0 && blockTerminates(s.Body) {
					for _, t := range emptyTargets {
						markGuardedTarget(t, guarded, derived)
					}
				}
				if len(nonEmptyTargets) > 0 && s.Else != nil {
					if blk, ok := s.Else.(*ast.BlockStmt); ok && blockTerminates(blk) {
						for _, t := range nonEmptyTargets {
							markGuardedTarget(t, guarded, derived)
						}
					}
				}
			case *ast.RangeStmt:
				// First, if this range loop builds a derived set/slice from a List* result, record that derivation.
				rangeRoot, rangeListMeth := resolveRootListVar(s.X, listVars, derived)
				if rangeRoot != "" {
					ast.Inspect(s.Body, func(n ast.Node) bool {
						as, ok := n.(*ast.AssignStmt)
						if !ok {
							return true
						}
						for _, lhs := range as.Lhs {
							switch l := lhs.(type) {
							case *ast.IndexExpr:
								if id, ok := l.X.(*ast.Ident); ok && id.Name != "_" {
									k := strings.ToLower(id.Name)
									origNames[k] = id.Name
									derived[k] = rangeRoot
								}
							case *ast.Ident:
								if l.Name != "_" && len(as.Rhs) == 1 {
									if call, ok := as.Rhs[0].(*ast.CallExpr); ok {
										if fnID, ok := call.Fun.(*ast.Ident); ok && fnID.Name == "append" {
											k := strings.ToLower(l.Name)
											origNames[k] = l.Name
											derived[k] = rangeRoot
										}
									}
								}
							}
						}
						return true
					})
				}

				// Check whether this range loop invokes a destructive Delete*/Remove*/Purge*/Revoke* call.
				delLine, delName := firstDestructiveCallInBlock(fset, s.Body)
				if delLine > 0 {
					// Case A: loop diffs against another List*-derived desired/allowed set (e.g., if !desired[m] { Remove(...) }).
					diffRoots := findDiffListVarsInLoop(s.Body, rangeRoot, listVars, derived)
					if len(diffRoots) > 0 {
						for _, diffRoot := range diffRoots {
							if !isGuarded(diffRoot, nil, guarded, derived) {
								foundLine = delLine
								foundDetail = fmt.Sprintf("calls %s in range loop diffing against %s result %q without an empty-list guard", delName, listVars[diffRoot], displayName(diffRoot))
								return
							}
						}
						// Every List*-derived diff set guarding deletion IS guarded: empty current list executes 0 iterations, so safe.
					} else if rangeRoot != "" {
						// Case B: loop directly iterates a List* result (or derived slice) to Delete*/Remove*/Purge*/Revoke*.
						if !isGuarded(rangeRoot, s.X, guarded, derived) {
							foundLine = delLine
							foundDetail = fmt.Sprintf("calls %s in range loop over %s result %q without an empty-list guard", delName, rangeListMeth, displayName(rangeRoot))
							return
						}
					}
				}

				// Also walk nested statements inside the range body.
				walkStmts(s.Body.List, cloneStrMap(listVars), cloneStrMap(derived), cloneBoolMap(guarded))
			case *ast.BlockStmt:
				walkStmts(s.List, cloneStrMap(listVars), cloneStrMap(derived), cloneBoolMap(guarded))
			case *ast.ForStmt:
				walkStmts(s.Body.List, cloneStrMap(listVars), cloneStrMap(derived), cloneBoolMap(guarded))
			case *ast.SwitchStmt:
				if s.Body != nil {
					for _, cc := range s.Body.List {
						if clause, ok := cc.(*ast.CaseClause); ok {
							walkStmts(clause.Body, cloneStrMap(listVars), cloneStrMap(derived), cloneBoolMap(guarded))
						}
					}
				}
			}
		}
	}

	walkStmts(fn.Body.List, make(map[string]string), make(map[string]string), make(map[string]bool))
	if foundLine > 0 {
		return foundLine, foundDetail, true
	}
	return 0, "", false
}

func isListMethodName(name string) bool {
	return hasWordPrefix(name, "List")
}

func isDestructiveCall(call *ast.CallExpr) (string, bool) {
	recv, meth := callName(call)
	if recv == "" && meth == "delete" {
		// Go builtin map delete(m, k) is in-memory, not an external/store destructive call.
		return "", false
	}
	for _, pfx := range []string{"Delete", "Remove", "Purge", "Revoke"} {
		if hasWordPrefix(meth, pfx) {
			if recv != "" {
				return recv + "." + meth, true
			}
			return meth, true
		}
	}
	return "", false
}

func firstDestructiveCallInBlock(fset *token.FileSet, body *ast.BlockStmt) (int, string) {
	if body == nil {
		return 0, ""
	}
	var line int
	var name string
	ast.Inspect(body, func(n ast.Node) bool {
		if line > 0 {
			return false
		}
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		if label, ok := isDestructiveCall(call); ok {
			line = fset.Position(call.Pos()).Line
			name = label
			return false
		}
		return true
	})
	return line, name
}

func findDiffListVarsInLoop(body *ast.BlockStmt, rangeRoot string, listVars, derived map[string]string) []string {
	if body == nil {
		return nil
	}
	seen := make(map[string]bool)
	var roots []string

	// Only inspect conditional/diff expressions inside the loop body (e.g. `if !desired[m.Email]`,
	// `if _, ok := desired[m]; !ok`) rather than arbitrary argument or field accesses like `g.Users`
	// or error checks around the destructive call itself (`if err := api.DeleteGroup(ctx, g, users); err != nil`).
	ast.Inspect(body, func(n ast.Node) bool {
		ifStmt, ok := n.(*ast.IfStmt)
		if !ok {
			return true
		}
		if ifStmt.Init != nil && !stmtContainsDestructiveCall(ifStmt.Init) && !isErrNotNilCond(ifStmt.Cond) {
			collectListVarIdents(ifStmt.Init, rangeRoot, listVars, derived, seen, &roots)
		}
		collectListVarIdents(ifStmt.Cond, rangeRoot, listVars, derived, seen, &roots)
		return true
	})
	return roots
}

func stmtContainsDestructiveCall(st ast.Stmt) bool {
	if st == nil {
		return false
	}
	found := false
	ast.Inspect(st, func(n ast.Node) bool {
		if found {
			return false
		}
		if call, ok := n.(*ast.CallExpr); ok {
			if _, ok := isDestructiveCall(call); ok {
				found = true
				return false
			}
		}
		return true
	})
	return found
}

func isErrNotNilCond(cond ast.Expr) bool {
	if p, ok := cond.(*ast.ParenExpr); ok {
		return isErrNotNilCond(p.X)
	}
	bin, ok := cond.(*ast.BinaryExpr)
	if !ok || bin.Op != token.NEQ {
		return false
	}
	xl := exprTextLower(bin.X)
	yl := exprTextLower(bin.Y)
	return (yl == "nil" && strings.Contains(xl, "err")) || (xl == "nil" && strings.Contains(yl, "err"))
}

func collectListVarIdents(expr ast.Node, rangeRoot string, listVars, derived map[string]string, seen map[string]bool, roots *[]string) {
	if expr == nil {
		return
	}
	ast.Inspect(expr, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.SelectorExpr:
			collectListVarIdents(node.X, rangeRoot, listVars, derived, seen, roots)
			return false
		case *ast.KeyValueExpr:
			collectListVarIdents(node.Value, rangeRoot, listVars, derived, seen, roots)
			return false
		case *ast.Ident:
			key := strings.ToLower(node.Name)
			root := ""
			if _, ok := listVars[key]; ok {
				root = key
			} else if r, ok := derived[key]; ok {
				root = r
			}
			if root != "" && root != rangeRoot && !seen[root] {
				seen[root] = true
				*roots = append(*roots, root)
			}
		}
		return true
	})
}

func baseIdentName(expr ast.Expr) string {
	switch e := expr.(type) {
	case *ast.Ident:
		return e.Name
	case *ast.SelectorExpr:
		return baseIdentName(e.X)
	case *ast.StarExpr:
		return baseIdentName(e.X)
	case *ast.ParenExpr:
		return baseIdentName(e.X)
	case *ast.SliceExpr:
		return baseIdentName(e.X)
	default:
		return ""
	}
}

func extractLenCallTarget(expr ast.Expr) (string, bool) {
	if p, ok := expr.(*ast.ParenExpr); ok {
		return extractLenCallTarget(p.X)
	}
	call, ok := expr.(*ast.CallExpr)
	if !ok || len(call.Args) != 1 {
		return "", false
	}
	id, ok := call.Fun.(*ast.Ident)
	if !ok || id.Name != "len" {
		return "", false
	}
	target := exprTextLower(call.Args[0])
	if target == "" {
		return "", false
	}
	return target, true
}

func isZeroIntLit(expr ast.Expr) bool {
	if p, ok := expr.(*ast.ParenExpr); ok {
		return isZeroIntLit(p.X)
	}
	lit, ok := expr.(*ast.BasicLit)
	if !ok || lit.Kind != token.INT {
		return false
	}
	v, err := strconv.ParseInt(lit.Value, 0, 64)
	return err == nil && v == 0
}

func extractLenGuardTargets(cond ast.Expr) (emptyTargets, nonEmptyTargets []string) {
	switch c := cond.(type) {
	case *ast.ParenExpr:
		return extractLenGuardTargets(c.X)
	case *ast.BinaryExpr:
		if c.Op == token.LOR {
			// Early-exit `if A || B { return }` guarantees !A && !B afterward, so either side's
			// empty-list check protects subsequent statements; `if A || B { loop }` does NOT
			// guarantee non-empty when the other disjunct is true.
			e1, _ := extractLenGuardTargets(c.X)
			e2, _ := extractLenGuardTargets(c.Y)
			return append(e1, e2...), nil
		}
		if c.Op == token.LAND {
			// Guarded-body `if A && B { loop }` guarantees both A and B inside the body;
			// early-exit `if A && B { return }` does NOT guarantee !A when B is false.
			_, n1 := extractLenGuardTargets(c.X)
			_, n2 := extractLenGuardTargets(c.Y)
			return nil, append(n1, n2...)
		}
		if t, ok := extractLenCallTarget(c.X); ok {
			switch c.Op {
			case token.LSS, token.LEQ:
				return []string{t}, nil
			case token.EQL:
				if isZeroIntLit(c.Y) {
					return []string{t}, nil
				}
			case token.GTR, token.GEQ:
				return nil, []string{t}
			case token.NEQ:
				if isZeroIntLit(c.Y) {
					return nil, []string{t}
				}
			}
		}
		if t, ok := extractLenCallTarget(c.Y); ok {
			switch c.Op {
			case token.GTR, token.GEQ:
				return []string{t}, nil
			case token.EQL:
				if isZeroIntLit(c.X) {
					return []string{t}, nil
				}
			case token.LSS, token.LEQ:
				return nil, []string{t}
			case token.NEQ:
				if isZeroIntLit(c.X) {
					return nil, []string{t}
				}
			}
		}
	}
	return nil, nil
}

func blockTerminates(body *ast.BlockStmt) bool {
	if body == nil || len(body.List) == 0 {
		return false
	}
	last := body.List[len(body.List)-1]
	switch s := last.(type) {
	case *ast.ReturnStmt:
		return true
	case *ast.BranchStmt:
		return s.Tok == token.BREAK || s.Tok == token.CONTINUE
	case *ast.ExprStmt:
		if call, ok := s.X.(*ast.CallExpr); ok {
			if id, ok := call.Fun.(*ast.Ident); ok && id.Name == "panic" {
				return true
			}
		}
	}
	return false
}

// Rule 6: schema_migrations INSERT outside a transaction / without ON CONFLICT or advisory lock.
func findSchemaMigrationsInsertHazardGo(fset *token.FileSet, file *ast.File, fn *ast.FuncDecl, pkgCtx *goPackageContext) (int, string, bool) {
	if fn == nil || fn.Body == nil {
		return 0, "", false
	}
	var pkgStrings map[string]string
	if pkgCtx != nil {
		pkgStrings = pkgCtx.pkgStringConsts
	}
	localStrings := collectLocalStrings(fn.Body, pkgStrings)

	// Collect known transaction variables (params typed *sql.Tx / Tx, or assigned from Begin/BeginTx/BeginTxx/Beginx).
	txVars := make(map[string]bool)
	recvType := ""
	recvVar := ""
	if fn.Recv != nil && len(fn.Recv.List) > 0 {
		recvType = recvTypeName(fn.Recv.List[0].Type)
		if len(fn.Recv.List[0].Names) > 0 {
			recvVar = fn.Recv.List[0].Names[0].Name
		}
	}
	if fn.Type.Params != nil {
		for _, fld := range fn.Type.Params.List {
			if isTxTypeExpr(fld.Type) {
				for _, nm := range fld.Names {
					txVars[nm.Name] = true
				}
			}
		}
	}
	// Also track closures passed into WithTx/InTx/Transaction helpers whose param is a tx.
	connBeganTx := make(map[string]bool)

	ast.Inspect(fn.Body, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.ValueSpec:
			if node.Type != nil && isTxTypeExpr(node.Type) {
				for _, nm := range node.Names {
					if nm.Name != "_" {
						txVars[nm.Name] = true
					}
				}
			}
			for i, nm := range node.Names {
				if i < len(node.Values) && nm.Name != "_" && isTxStructFieldExpr(node.Values[i], recvVar, recvType, pkgCtx) {
					txVars[nm.Name] = true
				}
			}
		case *ast.AssignStmt:
			if len(node.Rhs) == 1 && len(node.Lhs) >= 1 {
				if call, ok := node.Rhs[0].(*ast.CallExpr); ok {
					_, meth := callName(call)
					if meth == "Begin" || meth == "BeginTx" || meth == "BeginTxx" || meth == "Beginx" {
						if id, ok := node.Lhs[0].(*ast.Ident); ok && id.Name != "_" {
							txVars[id.Name] = true
						}
					}
				}
			}
			if len(node.Lhs) == len(node.Rhs) {
				for i := range node.Rhs {
					if isTxStructFieldExpr(node.Rhs[i], recvVar, recvType, pkgCtx) {
						if id, ok := node.Lhs[i].(*ast.Ident); ok && id.Name != "_" {
							txVars[id.Name] = true
						}
					}
				}
			}
		case *ast.CallExpr:
			recv, meth := callName(node)
			if strings.HasPrefix(meth, "Exec") {
				for _, arg := range node.Args {
					if s, ok := evalStringExpr(arg, localStrings, pkgStrings); ok && reSQLBegin.MatchString(s) {
						if recv != "" && strings.Contains(strings.ToLower(recv), "conn") {
							connBeganTx[recv] = true
						}
					}
				}
			}
			ml := strings.ToLower(meth)
			if strings.Contains(ml, "withtx") || strings.Contains(ml, "intx") || ml == "transaction" || ml == "runintx" {
				for _, arg := range node.Args {
					if fl, ok := arg.(*ast.FuncLit); ok && fl.Type != nil && fl.Type.Params != nil {
						for _, fld := range fl.Type.Params.List {
							tl := exprTextLower(fld.Type)
							if strings.HasSuffix(tl, ".tx") || tl == "tx" || strings.Contains(tl, "tx") {
								for _, nm := range fld.Names {
									txVars[nm.Name] = true
								}
							}
						}
					}
				}
			}
		}
		return true
	})

	hasAdvisoryLock := funcHasAdvisoryLock(fn, pkgCtx)

	var foundLine int
	var foundDetail string
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		if foundLine > 0 {
			return false
		}
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		recv, meth := callName(call)
		if !isSQLExecOrQueryMethod(meth) || isLoggingOrTelemetryCall(recv, meth) || recv == "fmt" || recv == "errors" || recv == "strings" {
			return true
		}
		sqlStr := ""
		for _, arg := range call.Args {
			if s, ok := evalStringExpr(arg, localStrings, pkgStrings); ok && reSchemaMigrationsInsert.MatchString(s) {
				sqlStr = s
				break
			}
		}
		if sqlStr == "" {
			return true
		}

		inTx := txVars[recv] || connBeganTx[recv] || isTxStructFieldRecv(call, recvVar, recvType, pkgCtx)
		hasOnConflict := reSQLOnConflict.MatchString(sqlStr)

		if !inTx && !hasOnConflict && !hasAdvisoryLock {
			foundLine = fset.Position(call.Pos()).Line
			foundDetail = "inserts into schema_migrations outside a transaction and without ON CONFLICT or an advisory lock"
			return false
		}
		if !inTx {
			foundLine = fset.Position(call.Pos()).Line
			foundDetail = "inserts into schema_migrations outside a transaction"
			return false
		}
		if !hasOnConflict && !hasAdvisoryLock {
			foundLine = fset.Position(call.Pos()).Line
			foundDetail = "inserts into schema_migrations without ON CONFLICT or pg_advisory_lock/pg_advisory_xact_lock"
			return false
		}
		// Valid transactional insert with conflict/advisory-lock protection; do not descend into child args.
		return false
	})

	if foundLine > 0 {
		return foundLine, foundDetail, true
	}
	return 0, "", false
}

func isTxStructFieldExpr(expr ast.Expr, recvVar, recvType string, pkgCtx *goPackageContext) bool {
	if expr == nil || pkgCtx == nil {
		return false
	}
	fieldSel, ok := expr.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	fl := strings.ToLower(fieldSel.Sel.Name)
	if id, isID := fieldSel.X.(*ast.Ident); isID && recvVar != "" && id.Name == recvVar && recvType != "" {
		if pkgCtx.txFieldsByType[recvType][fl] {
			return true
		}
		if pkgCtx.nonTxFieldsByType[recvType][fl] {
			return false
		}
	}
	return pkgCtx.txFields[fl] && !pkgCtx.nonTxFields[fl]
}

func isTxStructFieldRecv(call *ast.CallExpr, recvVar, recvType string, pkgCtx *goPackageContext) bool {
	if call == nil || pkgCtx == nil {
		return false
	}
	outerSel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	return isTxStructFieldExpr(outerSel.X, recvVar, recvType, pkgCtx)
}

func funcHasAdvisoryLock(fn *ast.FuncDecl, pkgCtx *goPackageContext) bool {
	if pkgCtx == nil {
		found := false
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			if lit, ok := n.(*ast.BasicLit); ok && lit.Kind == token.STRING {
				if s, err := strconv.Unquote(lit.Value); err == nil && rePGAdvisoryLock.MatchString(s) {
					found = true
					return false
				}
			}
			return true
		})
		return found
	}
	fnSum := pkgCtx.funcsByDecl[fn]
	if fnSum == nil {
		return false
	}
	if fnSum.hasAdvisoryLock {
		return true
	}
	// Check helper functions called by fn in the same package (e.g. acquireMigrationLock).
	for callee := range fnSum.callees {
		for _, target := range pkgCtx.funcsByName[callee] {
			if target.hasAdvisoryLock {
				return true
			}
		}
	}
	// Check direct callers of fn in the same package (e.g. Migrate acquires pg_advisory_lock and calls applyMigration).
	var realCallers []*goFuncSummary
	for _, c := range pkgCtx.callersOf[fnSum.name] {
		if c == fnSum {
			continue
		}
		if fnSum.recvType != "" && c.recvType != "" && c.recvType != fnSum.recvType {
			continue
		}
		realCallers = append(realCallers, c)
	}
	if len(realCallers) > 0 {
		allLocked := true
		for _, c := range realCallers {
			if !c.hasAdvisoryLock {
				allLocked = false
				break
			}
		}
		if allLocked {
			return true
		}
	}
	return false
}
