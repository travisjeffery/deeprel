package fix

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/travisjeffery/deeprel/internal/fault"
	"github.com/travisjeffery/deeprel/internal/oracle"
	"github.com/travisjeffery/deeprel/internal/sandbox"
	"github.com/travisjeffery/deeprel/internal/schema"
)

const (
	DefaultMaxIters    = 3
	MaxAllowedIters    = 20
	DefaultTestTimeout = 60 * time.Second
)

// FileContent passes target source context to a pluggable Stage 3 Fixer.
type FileContent struct {
	Path    string `json:"path"`
	Content string `json:"content"`
}

// Request is sent to a pluggable Stage 3 Fixer on each hardening iteration.
type Request struct {
	Iteration int                   `json:"iteration"`
	Target    string                `json:"target"`
	Files     []FileContent         `json:"files"`
	Cassettes []*schema.Cassette    `json:"cassettes"`
	History   []schema.FixIteration `json:"history,omitempty"`
}

// Fixer proposes candidate patches during Stage 3. It NEVER judges whether a patch is kept.
type Fixer interface {
	Name() string
	Propose(ctx context.Context, req Request) (schema.Patch, error)
}

// Options configures Stage 3 opt-in bounded hardening.
type Options struct {
	TargetDir   string
	Cassettes   []*schema.Cassette
	Provider    Fixer
	MaxIters    int
	DryRun      bool
	TestCmd     []string      // optional custom test argv; default runs `go test -count=1 ./...`
	Mode        string        // cassette replay mode override (optional)
	StepTimeout time.Duration // per-step sandbox timeout
}

// Run executes the Stage 3 bounded hardening loop inside an isolated workspace copy,
// using confirmed cassettes and the target test suite as the sole deterministic keep/revert gate.
func Run(ctx context.Context, opts Options) (*schema.FixReport, error) {
	if err := schema.ValidateTargetPath(opts.TargetDir); err != nil {
		return nil, fmt.Errorf("invalid target dir: %w", err)
	}
	if len(opts.Cassettes) == 0 {
		return nil, errors.New("fix requires at least one cassette")
	}
	for i, c := range opts.Cassettes {
		if err := schema.ValidateCassette(c); err != nil {
			return nil, fmt.Errorf("cassette[%d]: %w", i, err)
		}
	}
	if opts.Provider == nil {
		return nil, errors.New("fix requires a Fixer provider")
	}

	maxIters := opts.MaxIters
	if maxIters <= 0 {
		maxIters = DefaultMaxIters
	}
	if maxIters > MaxAllowedIters {
		return nil, fmt.Errorf("max-iters %d exceeds hard limit %d", maxIters, MaxAllowedIters)
	}

	absTarget, err := filepath.Abs(opts.TargetDir)
	if err != nil {
		return nil, fmt.Errorf("resolve target dir: %w", err)
	}
	info, err := os.Stat(absTarget)
	if err != nil || !info.IsDir() {
		return nil, fmt.Errorf("fix target %q must be an existing directory", opts.TargetDir)
	}

	// Copy workspace into an isolated temporary directory so source is untouched until gate passes.
	workRoot, workTarget, cleanup, err := isolateWorkspace(absTarget)
	if err != nil {
		return nil, err
	}
	defer cleanup()
	_ = workRoot

	report := &schema.FixReport{
		Schema:   schema.SchemaVersion1,
		Kind:     "reliability-fix-report",
		Target:   opts.TargetDir,
		Provider: opts.Provider.Name(),
		DryRun:   opts.DryRun,
		MaxIters: maxIters,
	}

	// Baseline verification before iteration 1:
	// - Fail closed immediately on harness/pre-oracle errors (exit 2) or inconclusive cassettes (exit 3).
	// - Short-circuit cleanly (exit 0, applied=false) if baseline already passes all cassettes and tests.
	basePrepared, basePrepErr := sandbox.PrepareTarget(ctx, workTarget)
	if basePrepErr != nil {
		report.Succeeded = false
		report.ExitCode = schema.ExitError
		report.Summary = fmt.Sprintf("baseline target build failed: %v", basePrepErr)
		return report, nil
	}
	baseAllRefuted := true
	baseSawConfirmed := false
	baseSawInconclusive := false
	var baseErrSummary string
	for _, c := range opts.Cassettes {
		res := sandbox.Execute(ctx, c, sandbox.RunOptions{
			Target:      basePrepared,
			Mode:        opts.Mode,
			StepTimeout: opts.StepTimeout,
		})
		v := oracle.Evaluate(c, res.Observation, res.FaultsApplied, res.HarnessErr, res.ErrorDetail, res.Duration.Milliseconds())
		switch v.Status {
		case schema.StatusRefuted:
		case schema.StatusConfirmed:
			baseAllRefuted = false
			baseSawConfirmed = true
		case schema.StatusInconclusive:
			baseAllRefuted = false
			baseSawInconclusive = true
			if baseErrSummary == "" {
				baseErrSummary = v.Summary
			}
		default:
			baseAllRefuted = false
			if baseErrSummary == "" {
				baseErrSummary = v.Summary
			}
			_ = basePrepared.Close()
			report.Succeeded = false
			report.ExitCode = schema.ExitError
			report.Summary = "baseline cassette verification errored: " + baseErrSummary
			return report, nil
		}
	}
	_ = basePrepared.Close()

	if baseAllRefuted {
		if testsOK, _ := runTargetTests(ctx, workTarget, opts.TestCmd); testsOK {
			report.Succeeded = true
			report.Applied = false
			report.ExitCode = schema.ExitPass
			report.Summary = "baseline already passes all cassettes and target tests; no changes needed"
			return report, nil
		}
	}
	if !baseSawConfirmed && baseSawInconclusive {
		report.Succeeded = false
		report.ExitCode = schema.ExitInconclusive
		report.Summary = "baseline cassette verification inconclusive: " + baseErrSummary
		return report, nil
	}

	for iter := 1; iter <= maxIters; iter++ {
		if ctx.Err() != nil {
			report.ExitCode = schema.ExitError
			report.Summary = "hardening aborted: " + ctx.Err().Error()
			return report, ctx.Err()
		}

		preSnap, err := captureSnapshot(workTarget)
		if err != nil {
			return nil, fmt.Errorf("capture pre-iteration snapshot: %w", err)
		}

		files, err := collectTargetFiles(workTarget)
		if err != nil {
			return nil, fmt.Errorf("collect target files: %w", err)
		}

		patch, err := opts.Provider.Propose(ctx, Request{
			Iteration: iter,
			Target:    opts.TargetDir,
			Files:     files,
			Cassettes: opts.Cassettes,
			History:   report.Iterations,
		})
		if err != nil {
			report.Iterations = append(report.Iterations, schema.FixIteration{
				Iteration: iter,
				Action:    "error",
				Reason:    fmt.Sprintf("fixer provider error: %v", err),
			})
			continue
		}

		it := schema.FixIteration{
			Iteration:    iter,
			PatchSummary: patch.Summary,
		}

		if len(patch.Edits) == 0 {
			it.Action = "reverted"
			it.Reason = "patch contained zero edits"
			report.Iterations = append(report.Iterations, it)
			continue
		}

		patchedPaths, err := applyPatch(absTarget, workTarget, patch)
		if err != nil {
			if rErr := restoreSnapshot(workTarget, preSnap); rErr != nil {
				return nil, fmt.Errorf("revert failed after patch error (%v): %w", err, rErr)
			}
			it.Action = "reverted"
			it.Reason = fmt.Sprintf("patch application failed: %v", err)
			report.Iterations = append(report.Iterations, it)
			continue
		}

		// Deterministic Gate 1: target test suite MUST pass.
		testsOK, testDetail := runTargetTests(ctx, workTarget, opts.TestCmd)
		it.TestsPassed = testsOK
		it.TestDetail = testDetail
		if !testsOK {
			if rErr := restoreSnapshot(workTarget, preSnap); rErr != nil {
				return nil, fmt.Errorf("revert failed after test failure: %w", rErr)
			}
			it.Action = "reverted"
			it.Reason = "target test suite failed: " + testDetail
			report.Iterations = append(report.Iterations, it)
			continue
		}

		// Deterministic Gate 2: rebuild patched target and replay EVERY confirmed cassette.
		prepared, prepErr := sandbox.PrepareTarget(ctx, workTarget)
		if prepErr != nil {
			if rErr := restoreSnapshot(workTarget, preSnap); rErr != nil {
				return nil, fmt.Errorf("revert failed after build failure: %w", rErr)
			}
			it.Action = "reverted"
			it.Reason = fmt.Sprintf("target rebuild failed: %v", prepErr)
			report.Iterations = append(report.Iterations, it)
			continue
		}

		allRefuted := true
		var gateFailure string
		for _, c := range opts.Cassettes {
			res := sandbox.Execute(ctx, c, sandbox.RunOptions{
				Target:      prepared,
				Mode:        opts.Mode,
				StepTimeout: opts.StepTimeout,
			})
			v := oracle.Evaluate(c, res.Observation, res.FaultsApplied, res.HarnessErr, res.ErrorDetail, res.Duration.Milliseconds())
			it.Verdicts = append(it.Verdicts, v)
			if v.Status != schema.StatusRefuted {
				allRefuted = false
				if gateFailure == "" {
					gateFailure = fmt.Sprintf("cassette %q returned %s (exit %d): %s", c.ID, v.Status, v.ExitCode, v.Summary)
				}
			}
		}
		_ = prepared.Close()

		if !allRefuted {
			if rErr := restoreSnapshot(workTarget, preSnap); rErr != nil {
				return nil, fmt.Errorf("revert failed after cassette gate failure: %w", rErr)
			}
			it.Action = "reverted"
			it.Reason = "deterministic cassette gate rejected patch: " + gateFailure
			report.Iterations = append(report.Iterations, it)
			continue
		}

		// Gate PASSED! Keep patch (and apply back to original workspace only when not dry-run).
		if opts.DryRun {
			it.Action = "kept_dry_run"
			it.Reason = "all target tests and confirmed cassettes passed (dry-run: source untouched)"
			report.Iterations = append(report.Iterations, it)
			report.Succeeded = true
			report.Applied = false
			report.ExitCode = schema.ExitPass
			report.Summary = fmt.Sprintf("hardening succeeded in dry-run on iteration %d (%s)", iter, patch.Summary)
			return report, nil
		}

		if err := syncPatchedFiles(absTarget, workTarget, patchedPaths); err != nil {
			return nil, fmt.Errorf("apply verified patch to target workspace: %w", err)
		}
		it.Action = "kept"
		it.Reason = "all target tests and confirmed cassettes passed; patch applied"
		report.Iterations = append(report.Iterations, it)
		report.Succeeded = true
		report.Applied = true
		report.ExitCode = schema.ExitPass
		report.Summary = fmt.Sprintf("hardening succeeded and applied verified patch on iteration %d (%s)", iter, patch.Summary)
		return report, nil
	}

	report.Succeeded = false
	report.Applied = false
	report.ExitCode = exhaustedExitCode(report.Iterations, baseSawConfirmed)
	switch report.ExitCode {
	case schema.ExitError:
		report.Summary = fmt.Sprintf("hardening exhausted %d iteration(s) due to provider or harness error", maxIters)
	case schema.ExitInconclusive:
		report.Summary = fmt.Sprintf("hardening exhausted %d iteration(s) with inconclusive verification", maxIters)
	default:
		report.Summary = fmt.Sprintf("hardening exhausted %d iteration(s); reliability failure remains unresolved", maxIters)
	}
	return report, nil
}

func exhaustedExitCode(iters []schema.FixIteration, baseSawConfirmed bool) int {
	if len(iters) == 0 {
		if baseSawConfirmed {
			return schema.ExitConfirmed
		}
		return schema.ExitError
	}
	allProviderErrors := true
	sawConfirmed := false
	sawVerdictError := false
	sawInconclusive := false
	for _, it := range iters {
		if it.Action != "error" {
			allProviderErrors = false
		}
		for _, v := range it.Verdicts {
			switch v.Status {
			case schema.StatusConfirmed:
				sawConfirmed = true
			case schema.StatusInconclusive:
				sawInconclusive = true
			case schema.StatusError:
				sawVerdictError = true
			}
		}
	}
	if allProviderErrors {
		return schema.ExitError
	}
	if sawVerdictError && !sawConfirmed {
		return schema.ExitError
	}
	if sawInconclusive && !sawConfirmed {
		return schema.ExitInconclusive
	}
	if sawConfirmed || baseSawConfirmed {
		return schema.ExitConfirmed
	}
	return schema.ExitError
}

type fileSnapshot struct {
	data []byte
	mode fs.FileMode
}

func captureSnapshot(dir string) (map[string]fileSnapshot, error) {
	snap := make(map[string]fileSnapshot)
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if d.Name() == ".git" {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		snap[filepath.ToSlash(rel)] = fileSnapshot{data: raw, mode: info.Mode().Perm()}
		return nil
	})
	return snap, err
}

func restoreSnapshot(dir string, snap map[string]fileSnapshot) error {
	// Remove any files created since snapshot.
	current, err := captureSnapshot(dir)
	if err != nil {
		return err
	}
	for rel := range current {
		if _, existed := snap[rel]; !existed {
			full, err := fault.ResolveInsideDir(dir, rel)
			if err != nil {
				return err
			}
			if err := os.Remove(full); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
		}
	}
	// Restore exact original bytes & modes.
	for rel, fsEntry := range snap {
		full, err := fault.ResolveInsideDir(dir, rel)
		if err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(full, fsEntry.data, fsEntry.mode); err != nil {
			return err
		}
	}
	return nil
}

func applyPatch(origTarget, workTarget string, patch schema.Patch) (map[string]struct{}, error) {
	patched := make(map[string]struct{}, len(patch.Edits))
	for i, edit := range patch.Edits {
		if err := schema.ValidateRelativePath(edit.Path); err != nil {
			return nil, fmt.Errorf("edit[%d]: %w", i, err)
		}
		if hasGitPathSegment(edit.Path) {
			return nil, fmt.Errorf("edit[%d] (%s): refusing to modify .git metadata path", i, edit.Path)
		}
		if _, err := fault.ResolveInsideDir(origTarget, edit.Path); err != nil {
			return nil, fmt.Errorf("edit[%d]: %w", i, err)
		}
		full, err := fault.ResolveInsideDir(workTarget, edit.Path)
		if err != nil {
			return nil, fmt.Errorf("edit[%d]: %w", i, err)
		}
		if edit.FullContent != "" {
			if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
				return nil, err
			}
			if err := os.WriteFile(full, []byte(edit.FullContent), 0o644); err != nil {
				return nil, err
			}
			patched[filepath.ToSlash(filepath.Clean(edit.Path))] = struct{}{}
			continue
		}
		if edit.OldText == "" {
			return nil, fmt.Errorf("edit[%d] (%s): must specify either old_text or full_content", i, edit.Path)
		}
		raw, err := os.ReadFile(full)
		if err != nil {
			return nil, fmt.Errorf("edit[%d] read %s: %w", i, edit.Path, err)
		}
		src := string(raw)
		count := strings.Count(src, edit.OldText)
		if count == 0 {
			return nil, fmt.Errorf("edit[%d] (%s): old_text not found", i, edit.Path)
		}
		if count > 1 {
			return nil, fmt.Errorf("edit[%d] (%s): old_text matched %d times (must be unique)", i, edit.Path, count)
		}
		updated := strings.Replace(src, edit.OldText, edit.NewText, 1)
		if err := os.WriteFile(full, []byte(updated), 0o644); err != nil {
			return nil, err
		}
		patched[filepath.ToSlash(filepath.Clean(edit.Path))] = struct{}{}
	}
	return patched, nil
}

func hasGitPathSegment(p string) bool {
	norm := strings.ReplaceAll(p, `\`, "/")
	for _, seg := range strings.Split(norm, "/") {
		if seg == ".git" {
			return true
		}
	}
	return false
}

// syncPatchedFiles copies ONLY explicitly patched paths from workTarget back to origTarget,
// ensuring test-generated scratch files inside workTarget are never synced back.
func syncPatchedFiles(origTarget, workTarget string, patchedPaths map[string]struct{}) error {
	paths := make([]string, 0, len(patchedPaths))
	for rel := range patchedPaths {
		paths = append(paths, rel)
	}
	sort.Strings(paths)

	for _, rel := range paths {
		if hasGitPathSegment(rel) {
			return fmt.Errorf("refusing to sync .git path %q", rel)
		}
		src, err := fault.ResolveInsideDir(workTarget, rel)
		if err != nil {
			return err
		}
		info, err := os.Stat(src)
		if err != nil {
			return err
		}
		data, err := os.ReadFile(src)
		if err != nil {
			return err
		}
		dst, err := fault.ResolveInsideDir(origTarget, rel)
		if err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			return err
		}
		tmp, err := os.CreateTemp(filepath.Dir(dst), ".deeprel-patch-*")
		if err != nil {
			return err
		}
		tmpName := tmp.Name()
		if _, err := tmp.Write(data); err != nil {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
			return err
		}
		if err := tmp.Sync(); err != nil {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
			return err
		}
		if err := tmp.Close(); err != nil {
			_ = os.Remove(tmpName)
			return err
		}
		if err := os.Chmod(tmpName, info.Mode().Perm()); err != nil {
			_ = os.Remove(tmpName)
			return err
		}
		if err := os.Rename(tmpName, dst); err != nil {
			_ = os.Remove(tmpName)
			return err
		}
	}
	return nil
}

func isolateWorkspace(absTarget string) (workRoot string, workTarget string, cleanup func(), err error) {
	copySrc := absTarget
	relSub := "."

	// If targetDir is a package inside a parent Go module, copy from the enclosing go.mod root
	// so offline `go test` and `go build` resolve internal module packages cleanly.
	if _, statErr := os.Stat(filepath.Join(absTarget, "go.mod")); errors.Is(statErr, os.ErrNotExist) {
		cur := filepath.Dir(absTarget)
		for {
			if _, mErr := os.Stat(filepath.Join(cur, "go.mod")); mErr == nil {
				if r, rErr := filepath.Rel(cur, absTarget); rErr == nil {
					copySrc = cur
					relSub = r
				}
				break
			}
			parent := filepath.Dir(cur)
			if parent == cur {
				break
			}
			cur = parent
		}
	}

	tmpDir, err := os.MkdirTemp("", "deeprel-fix-*")
	if err != nil {
		return "", "", nil, fmt.Errorf("create isolated fix dir: %w", err)
	}
	if err := copyDirTree(copySrc, tmpDir); err != nil {
		_ = os.RemoveAll(tmpDir)
		return "", "", nil, fmt.Errorf("copy workspace to isolated dir: %w", err)
	}
	wt := tmpDir
	if relSub != "." {
		wt = filepath.Join(tmpDir, relSub)
	}
	return tmpDir, wt, func() { _ = os.RemoveAll(tmpDir) }, nil
}

func copyDirTree(src, dst string) error {
	return filepath.WalkDir(src, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		if d.IsDir() {
			name := d.Name()
			if name == ".git" || name == "node_modules" {
				return filepath.SkipDir
			}
			return os.MkdirAll(filepath.Join(dst, rel), 0o755)
		}
		if !d.Type().IsRegular() {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		return copyFile(path, filepath.Join(dst, rel), info.Mode().Perm())
	})
}

func copyFile(src, dst string, mode fs.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}

func collectTargetFiles(dir string) ([]FileContent, error) {
	var files []FileContent
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if d.Name() == ".git" {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() || !strings.HasSuffix(d.Name(), ".go") {
			return nil
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		files = append(files, FileContent{
			Path:    filepath.ToSlash(rel),
			Content: string(raw),
		})
		return nil
	})
	sort.Slice(files, func(i, j int) bool { return files[i].Path < files[j].Path })
	return files, err
}

func runTargetTests(ctx context.Context, workTarget string, customCmd []string) (bool, string) {
	testCtx, cancel := context.WithTimeout(ctx, DefaultTestTimeout)
	defer cancel()

	var cmd *exec.Cmd
	if len(customCmd) > 0 {
		cmd = exec.CommandContext(testCtx, customCmd[0], customCmd[1:]...)
	} else {
		cmd = exec.CommandContext(testCtx, "go", "test", "-count=1", "./...")
	}
	cmd.Dir = workTarget
	cmd.Env = testEnv()

	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	err := cmd.Run()
	summary := strings.TrimSpace(out.String())
	if len(summary) > 500 {
		summary = summary[:500] + "..."
	}
	if err != nil {
		if summary == "" {
			summary = err.Error()
		}
		return false, summary
	}
	return true, "go test passed"
}

func testEnv() []string {
	allow := []string{"PATH", "HOME", "TMPDIR", "GOCACHE", "GOPATH", "GOMODCACHE", "GOROOT", "GOOS", "GOARCH"}
	env := make([]string, 0, len(allow)+3)
	for _, k := range allow {
		if v, ok := os.LookupEnv(k); ok {
			env = append(env, k+"="+v)
		}
	}
	env = append(env, "GOPROXY=off", "GOSUMDB=off", "DEEPREL_NO_NETWORK=1")
	return env
}
