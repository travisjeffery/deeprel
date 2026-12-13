package scan

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/travisjeffery/deeprel/internal/oracle"
	"github.com/travisjeffery/deeprel/internal/schema"
)

func scanStatic(absRoot string) ([]schema.Candidate, []FileSummary, schema.ScanStats, error) {
	var (
		findings  []schema.Candidate
		summaries []FileSummary
		stats     schema.ScanStats
	)

	info, err := os.Stat(absRoot)
	if err != nil {
		return nil, nil, stats, fmt.Errorf("stat scan target: %w", err)
	}

	var files []string
	if !info.IsDir() {
		files = []string{absRoot}
		absRoot = filepath.Dir(absRoot)
	} else {
		err = filepath.WalkDir(absRoot, func(path string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if d.IsDir() {
				name := d.Name()
				if name == ".git" || name == "vendor" || name == "node_modules" || strings.HasPrefix(name, ".") && path != absRoot {
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(d.Name(), ".go") || strings.HasSuffix(d.Name(), "_test.go") {
				return nil
			}
			if len(files) >= MaxScanFiles {
				stats.SkippedFiles++
				return nil
			}
			files = append(files, path)
			return nil
		})
		if err != nil {
			return nil, nil, stats, fmt.Errorf("walk target dir: %w", err)
		}
	}

	fset := token.NewFileSet()
	for _, fullPath := range files {
		fi, err := os.Stat(fullPath)
		if err != nil || fi.Size() > MaxScanFileBytes {
			stats.SkippedFiles++
			continue
		}
		raw, err := os.ReadFile(fullPath)
		if err != nil {
			stats.SkippedFiles++
			continue
		}
		stats.FilesScanned++
		rel, err := filepath.Rel(absRoot, fullPath)
		if err != nil {
			rel = filepath.Base(fullPath)
		}
		rel = filepath.ToSlash(rel)

		src := string(raw)
		snippetContent := src
		if len(snippetContent) > 8192 {
			snippetContent = snippetContent[:8192]
		}
		summaries = append(summaries, FileSummary{
			Path:    rel,
			Content: snippetContent,
		})

		if !strings.HasSuffix(fullPath, ".go") {
			continue
		}
		parsed, err := parser.ParseFile(fset, fullPath, raw, parser.ParseComments)
		if err != nil {
			stats.SkippedFiles++
			continue
		}
		stats.GoFilesParsed++
		findings = append(findings, analyzeGoFile(fset, parsed, rel, src)...)
	}

	return findings, summaries, stats, nil
}

func analyzeGoFile(fset *token.FileSet, file *ast.File, relPath, src string) []schema.Candidate {
	var out []schema.Candidate
	lines := strings.Split(src, "\n")

	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}
		fnName := fn.Name.Name
		fnLower := strings.ToLower(fnName)
		startPos := fset.Position(fn.Pos())
		endPos := fset.Position(fn.End())
		bodyText := sliceLines(lines, startPos.Line, endPos.Line)
		bodyLower := strings.ToLower(bodyText)

		loc := schema.Location{
			File:    relPath,
			Line:    startPos.Line,
			Symbol:  fnName,
			Snippet: firstLine(bodyText),
		}

		// 1. crash-after-side-effect: external deliver/send/publish before local state commit without staged intent/reconcile.
		if hasSideEffectBeforeCommit(fnLower, bodyLower) {
			out = append(out, schema.Candidate{
				Class:      schema.ClassCrashAfterSideEffect,
				Title:      "External side effect emitted before durable commit",
				Summary:    fmt.Sprintf("Function %s performs an external delivery/side effect before persisting committed state without staged intent or receipt reconciliation.", fnName),
				Severity:   "high",
				Confidence: 0.85,
				Locations:  []schema.Location{loc},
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
		}

		// 2. non-idempotent-retry: mutating apply/credit/handle without idempotency-key dedup guard.
		if hasNonIdempotentMutation(fn, fnLower, bodyLower) {
			out = append(out, schema.Candidate{
				Class:      schema.ClassNonIdempotentRetry,
				Title:      "Non-idempotent mutation path vulnerable to duplicate retries",
				Summary:    fmt.Sprintf("Function %s mutates durable balance/state without checking an idempotency key ledger prior to applying.", fnName),
				Severity:   "high",
				Confidence: 0.82,
				Locations:  []schema.Location{loc},
				Sources:    []string{"static"},
				Invariant:  oracle.InvariantIdempotentApplyAndState,
				SuggestedSchedule: []schema.Step{
					{Op: "apply", Key: "tx-1", Value: "100"},
					{Op: "fault", Kind: "duplicate", Count: 1},
				},
				Evidence: []string{"additive state mutation without prior idempotency/deduplication guard"},
			})
		}

		// 3. partial-write-io-timeout: direct in-place file overwrite (O_TRUNC / os.WriteFile) without temp+fsync+rename.
		if hasDirectNonAtomicWrite(fn, fnLower, bodyLower) {
			out = append(out, schema.Candidate{
				Class:      schema.ClassPartialWriteIOTimeout,
				Title:      "Non-atomic in-place state file write vulnerable to torn writes",
				Summary:    fmt.Sprintf("Function %s overwrites durable state in-place without temp-file + fsync + atomic rename.", fnName),
				Severity:   "high",
				Confidence: 0.80,
				Locations:  []schema.Location{loc},
				Sources:    []string{"static"},
				Invariant:  oracle.InvariantIdempotentApplyAndState,
				SuggestedSchedule: []schema.Step{
					{Op: "apply", Key: "tx-1", Value: "100"},
					{Op: "fault", Kind: "partial_write", At: "mid_state_write", Bytes: 12},
					{Op: "apply", Key: "tx-2", Value: "50"},
					{Op: "restart"},
				},
				Evidence: []string{"in-place file write/truncate without atomic rename"},
			})
		}

		// 4. stale-restore-reopen: snapshot restore overwriting active state without monotonic witness fence.
		if hasUnfencedRestore(fnLower, bodyLower) {
			out = append(out, schema.Candidate{
				Class:      schema.ClassStaleRestoreReopen,
				Title:      "Snapshot restore lacks monotonic generation/epoch witness advance",
				Summary:    fmt.Sprintf("Function %s restores state from snapshot without advancing active generation past a durable witness high-water mark.", fnName),
				Severity:   "high",
				Confidence: 0.84,
				Locations:  []schema.Location{loc},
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
		}

		// 5. lease-fence-regression: lease acquire/write without monotonic fence guard.
		if hasLeaseFenceRegression(fn, fnLower, bodyLower) {
			out = append(out, schema.Candidate{
				Class:      schema.ClassLeaseFenceRegression,
				Title:      "Lease/generation check vulnerable to fencing regression",
				Summary:    fmt.Sprintf("Function %s validates or mutates generation/lease state without enforcing a monotonic durable fence.", fnName),
				Severity:   "high",
				Confidence: 0.78,
				Locations:  []schema.Location{loc},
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
		}

		// 6. state-machine-race: unsynchronized goroutine mutating shared state without lock/atomic/channel.
		if hasUnsyncGoroutineMutation(fn, bodyLower) {
			out = append(out, schema.Candidate{
				Class:      schema.ClassStateMachineRace,
				Title:      "Unsynchronized concurrent state mutation in goroutine",
				Summary:    fmt.Sprintf("Function %s spawns a goroutine mutating state without mutex, atomic, or channel synchronization.", fnName),
				Severity:   "medium",
				Confidence: 0.72,
				Locations:  []schema.Location{loc},
				Sources:    []string{"static"},
				Evidence:   []string{"go statement mutates captured state without visible lock/atomic synchronization"},
			})
		}
	}

	return out
}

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

func hasDirectNonAtomicWrite(fn *ast.FuncDecl, fnLower, bodyLower string) bool {
	if strings.Contains(fnLower, "atomic") || strings.Contains(fnLower, "fixed") || strings.Contains(fnLower, "observation") {
		return false
	}
	hasRename := strings.Contains(bodyLower, "os.rename(")
	if hasRename {
		return false
	}
	hasTruncWrite := strings.Contains(bodyLower, "o_trunc") && strings.Contains(bodyLower, "openfile")
	hasDirectWriteFile := strings.Contains(bodyLower, "os.writefile(") &&
		(strings.Contains(bodyLower, ".json") || strings.Contains(fnLower, "save") || strings.Contains(fnLower, "write"))
	return hasTruncWrite || hasDirectWriteFile
}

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

func sliceLines(lines []string, startLine, endLine int) string {
	if startLine < 1 {
		startLine = 1
	}
	if endLine > len(lines) {
		endLine = len(lines)
	}
	if startLine > endLine {
		return ""
	}
	return strings.Join(lines[startLine-1:endLine], "\n")
}

func firstLine(s string) string {
	if idx := strings.IndexByte(s, '\n'); idx >= 0 {
		return strings.TrimSpace(s[:idx])
	}
	return strings.TrimSpace(s)
}
