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

const maxSymlinkHops = 40

// ResolveInsideDir resolves relPath strictly inside rootDir, rejecting path traversal,
// existing symlinks, dangling symlinks, chained symlinks, and symlink loops that escape rootDir.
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

	return resolveWithinRoot(realRoot, relPath)
}

func resolveWithinRoot(realRoot, relPath string) (string, error) {
	queue := splitNonEmpty(filepath.ToSlash(filepath.Clean(relPath)))
	cur := realRoot
	hops := 0

	for len(queue) > 0 {
		seg := queue[0]
		queue = queue[1:]
		if seg == "" || seg == "." {
			continue
		}
		if seg == ".." {
			return "", fmt.Errorf("path %q escapes sandbox root", relPath)
		}

		next := filepath.Join(cur, seg)
		if !isWithin(realRoot, next) {
			return "", fmt.Errorf("path %q escapes sandbox root", relPath)
		}

		fi, err := os.Lstat(next)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				cur = next
				continue
			}
			return "", fmt.Errorf("inspect path %q: %w", relPath, err)
		}

		if fi.Mode()&os.ModeSymlink != 0 {
			hops++
			if hops > maxSymlinkHops {
				return "", fmt.Errorf("symlink loop detected while resolving %q", relPath)
			}
			linkTarget, err := os.Readlink(next)
			if err != nil {
				return "", fmt.Errorf("readlink %q: %w", relPath, err)
			}
			var targetPath string
			if filepath.IsAbs(linkTarget) {
				targetPath = filepath.Clean(linkTarget)
			} else {
				targetPath = filepath.Clean(filepath.Join(cur, linkTarget))
			}
			if !isWithin(realRoot, targetPath) {
				return "", fmt.Errorf("symlink %q escapes sandbox root", relPath)
			}
			relFromRoot, err := filepath.Rel(realRoot, targetPath)
			if err != nil || relFromRoot == ".." || strings.HasPrefix(relFromRoot, ".."+string(filepath.Separator)) {
				return "", fmt.Errorf("symlink %q escapes sandbox root", relPath)
			}
			cur = realRoot
			if relFromRoot != "." {
				queue = append(splitNonEmpty(filepath.ToSlash(relFromRoot)), queue...)
			}
			continue
		}

		cur = next
	}

	if !isWithin(realRoot, cur) {
		return "", fmt.Errorf("path %q escapes sandbox root", relPath)
	}
	return cur, nil
}

func splitNonEmpty(s string) []string {
	raw := strings.Split(s, "/")
	out := make([]string, 0, len(raw))
	for _, p := range raw {
		if p != "" {
			out = append(out, p)
		}
	}
	return out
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
