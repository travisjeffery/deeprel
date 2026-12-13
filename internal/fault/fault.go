package fault

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/travisjeffery/deeprel/internal/schema"
)

// Canonical fault primitive kinds supported by Stage 2.
const (
	KindSIGKILL      = "sigkill"
	KindFailpoint    = "failpoint"
	KindDuplicate    = "duplicate"
	KindReorder      = "reorder"
	KindPartialWrite = "partial_write"
	KindTruncate     = "truncate"
	KindClosedPipe   = "closed_pipe"
	KindReadOnlyDir  = "readonly_dir"
	KindWritableDir  = "writable_dir"
	KindTimeout      = "timeout"
)

// ValidKind reports whether kind is a supported Stage 2 fault primitive.
func ValidKind(kind string) bool {
	switch kind {
	case KindSIGKILL,
		KindFailpoint,
		KindDuplicate,
		KindReorder,
		KindPartialWrite,
		KindTruncate,
		KindClosedPipe,
		KindReadOnlyDir,
		KindWritableDir,
		KindTimeout:
		return true
	default:
		return false
	}
}

// ResolveInsideDir resolves relPath strictly inside rootDir, rejecting path traversal and symlink escapes.
func ResolveInsideDir(rootDir, relPath string) (string, error) {
	if rootDir == "" {
		return "", errors.New("root directory must not be empty")
	}
	absRoot, err := filepath.Abs(rootDir)
	if err != nil {
		return "", fmt.Errorf("resolve root dir: %w", err)
	}
	realRoot, err := filepath.EvalSymlinks(absRoot)
	if err != nil {
		return "", fmt.Errorf("eval root symlinks: %w", err)
	}

	if relPath == "" {
		return realRoot, nil
	}
	if err := schema.ValidateRelativePath(relPath); err != nil {
		return "", err
	}

	candidate := filepath.Join(realRoot, filepath.FromSlash(relPath))
	if !isWithin(realRoot, candidate) {
		return "", fmt.Errorf("path %q escapes sandbox root", relPath)
	}

	// Verify existing file or nearest existing ancestor does not escape via symlinks.
	checkPath := candidate
	for {
		realPath, err := filepath.EvalSymlinks(checkPath)
		if err == nil {
			if !isWithin(realRoot, realPath) {
				return "", fmt.Errorf("symlink %q escapes sandbox root", relPath)
			}
			break
		}
		if !errors.Is(err, fs.ErrNotExist) {
			return "", fmt.Errorf("inspect path %q: %w", relPath, err)
		}
		parent := filepath.Dir(checkPath)
		if parent == checkPath {
			break
		}
		checkPath = parent
	}
	return candidate, nil
}

func isWithin(root, target string) bool {
	rel, err := filepath.Rel(root, target)
	if err != nil {
		return false
	}
	if rel == "." {
		return true
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return false
	}
	return !filepath.IsAbs(rel)
}

// InjectTruncate truncates a validated relative file inside stateDir to n bytes.
func InjectTruncate(stateDir, relPath string, n int) error {
	if relPath == "" {
		return errors.New("truncate fault requires a non-empty relative path")
	}
	if n < 0 {
		return fmt.Errorf("truncate bytes must be >= 0 (got %d)", n)
	}
	full, err := ResolveInsideDir(stateDir, relPath)
	if err != nil {
		return err
	}
	info, err := os.Stat(full)
	if err != nil {
		return fmt.Errorf("truncate target %q: %w", relPath, err)
	}
	if info.IsDir() {
		return fmt.Errorf("truncate target %q is a directory", relPath)
	}
	if err := os.Truncate(full, int64(n)); err != nil {
		return fmt.Errorf("truncate %q to %d bytes: %w", relPath, n, err)
	}
	return nil
}

// InjectReadOnlyDir marks a validated directory inside stateDir read-only (0555).
// Returns the resolved path so the harness can restore 0755 permissions on teardown.
func InjectReadOnlyDir(stateDir, relPath string) (string, error) {
	full, err := ResolveInsideDir(stateDir, relPath)
	if err != nil {
		return "", err
	}
	info, err := os.Stat(full)
	if err != nil {
		return "", fmt.Errorf("readonly_dir target %q: %w", relPath, err)
	}
	if !info.IsDir() {
		return "", fmt.Errorf("readonly_dir target %q is not a directory", relPath)
	}
	if err := os.Chmod(full, 0o555); err != nil {
		return "", fmt.Errorf("chmod 0555 %q: %w", relPath, err)
	}
	return full, nil
}

// RestoreWritableDir restores read/write/exec permissions (0755) on a directory inside stateDir.
func RestoreWritableDir(stateDir, relPath string) error {
	full, err := ResolveInsideDir(stateDir, relPath)
	if err != nil {
		return err
	}
	return os.Chmod(full, 0o755)
}

// MakeBrokenPipe creates a real OS pipe whose read end is closed immediately so writes return EPIPE.
func MakeBrokenPipe() (*os.File, error) {
	r, w, err := os.Pipe()
	if err != nil {
		return nil, fmt.Errorf("create broken pipe: %w", err)
	}
	if err := r.Close(); err != nil {
		_ = w.Close()
		return nil, fmt.Errorf("close read end of broken pipe: %w", err)
	}
	return w, nil
}
