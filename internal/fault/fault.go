package fault

import (
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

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
	KindStaleSocket  = "stale_socket"
	KindStaleLock    = "stale_lock"
	KindOverwrite    = "overwrite"
	KindBitflip      = "bitflip"

	// Cluster / L4 TCP chaos proxy fault primitives (cluster adapter).
	KindSIGKILLNode  = "sigkill_node"
	KindIsolateNode  = "isolate_node"
	KindBlockPair    = "block_pair"
	KindDropNextConn = "drop_next_conn"
	KindDelay        = "delay"
	KindHealAll      = "heal_all"

	// Service-level fault primitives (go-test adapter / faulttest helpers).
	KindHTTPTimeout    = "http_timeout"
	KindHTTPRedirect   = "http_redirect"
	KindHTTPBodyDrop   = "http_body_drop"
	KindSQLError       = "sql_error"
	KindSQLLockTimeout = "sql_lock_timeout"
	KindSQLStaleTx     = "sql_stale_tx"
	KindCtxCancel      = "ctx_cancel"
	KindCtxDeadline    = "ctx_deadline"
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
		KindTimeout,
		KindStaleSocket,
		KindStaleLock,
		KindOverwrite,
		KindBitflip,
		KindSIGKILLNode,
		KindIsolateNode,
		KindBlockPair,
		KindDropNextConn,
		KindDelay,
		KindHealAll,
		KindHTTPTimeout,
		KindHTTPRedirect,
		KindHTTPBodyDrop,
		KindSQLError,
		KindSQLLockTimeout,
		KindSQLStaleTx,
		KindCtxCancel,
		KindCtxDeadline:
		return true
	default:
		return false
	}
}

// IsClusterFaultKind reports whether kind is a multi-node cluster or L4 TCP chaos proxy fault primitive.
func IsClusterFaultKind(kind string) bool {
	switch kind {
	case KindSIGKILLNode,
		KindIsolateNode,
		KindBlockPair,
		KindDropNextConn,
		KindDelay,
		KindHealAll:
		return true
	default:
		return false
	}
}

// IsServiceFaultKind reports whether kind is a service-level fault primitive wired into faulttest / go-test.
func IsServiceFaultKind(kind string) bool {
	switch kind {
	case KindHTTPTimeout,
		KindHTTPRedirect,
		KindHTTPBodyDrop,
		KindSQLError,
		KindSQLLockTimeout,
		KindSQLStaleTx,
		KindCtxCancel,
		KindCtxDeadline:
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

// maxUnixSocketPathLen is a conservative cross-Unix ceiling below Linux sun_path (108 bytes).
const maxUnixSocketPathLen = 104

// InjectStaleSocket creates a real dead Unix domain socket inode (S_IFSOCK) inside stateDir
// with no active listener (dialing it fails with ECONNREFUSED) and zero leaked descriptors.
func InjectStaleSocket(stateDir, relPath string) (string, error) {
	if relPath == "" {
		return "", errors.New("stale_socket fault requires a non-empty relative path")
	}
	full, err := ResolveInsideDir(stateDir, relPath)
	if err != nil {
		return "", err
	}
	if len(full) >= maxUnixSocketPathLen {
		return "", fmt.Errorf("stale_socket path %q exceeds OS Unix socket path limit (%d >= %d bytes)", full, len(full), maxUnixSocketPathLen)
	}
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		return "", fmt.Errorf("create stale_socket parent dir: %w", err)
	}
	if fi, err := os.Lstat(full); err == nil {
		if fi.IsDir() {
			return "", fmt.Errorf("stale_socket target %q is a directory", relPath)
		}
		if err := os.Remove(full); err != nil {
			return "", fmt.Errorf("remove existing path before stale_socket %q: %w", relPath, err)
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return "", fmt.Errorf("inspect stale_socket target %q: %w", relPath, err)
	}

	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: full, Net: "unix"})
	if err != nil {
		return "", fmt.Errorf("create stale unix socket %q: %w", relPath, err)
	}
	ln.SetUnlinkOnClose(false)
	if err := ln.Close(); err != nil {
		return "", fmt.Errorf("close stale unix socket %q: %w", relPath, err)
	}
	return full, nil
}

// InjectStaleLock creates a stale lockfile or PID file inside stateDir.
// When content is empty, it writes a verified non-existent (dead) PID followed by a newline.
func InjectStaleLock(stateDir, relPath, content string) (string, error) {
	if relPath == "" {
		return "", errors.New("stale_lock fault requires a non-empty relative path")
	}
	full, err := ResolveInsideDir(stateDir, relPath)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		return "", fmt.Errorf("create stale_lock parent dir: %w", err)
	}
	if fi, err := os.Lstat(full); err == nil && fi.IsDir() {
		return "", fmt.Errorf("stale_lock target %q is a directory", relPath)
	}
	if content == "" {
		content = deadPIDString() + "\n"
	}
	if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
		return "", fmt.Errorf("write stale_lock %q: %w", relPath, err)
	}
	return full, nil
}

// InjectTornAppend appends a raw partial fragment (without trailing newline) to a validated
// sandbox-relative state file to simulate a torn write mid-record.
func InjectTornAppend(stateDir, relPath, fragment string) error {
	if relPath == "" {
		return errors.New("partial_write torn append requires a non-empty relative path")
	}
	if fragment == "" {
		return errors.New("partial_write torn append requires non-empty fragment bytes")
	}
	full, err := ResolveInsideDir(stateDir, relPath)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		return fmt.Errorf("create parent dir for %q: %w", relPath, err)
	}
	if fi, err := os.Stat(full); err == nil && fi.IsDir() {
		return fmt.Errorf("partial_write target %q is a directory", relPath)
	}
	f, err := os.OpenFile(full, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return fmt.Errorf("open %q for torn append: %w", relPath, err)
	}
	if _, err := f.WriteString(fragment); err != nil {
		_ = f.Close()
		return fmt.Errorf("append torn fragment to %q: %w", relPath, err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return fmt.Errorf("sync torn fragment to %q: %w", relPath, err)
	}
	return f.Close()
}

// DecodeOverwritePayload strictly decodes a hex or base64 overwrite payload.
func DecodeOverwritePayload(hexStr, base64Str string) ([]byte, error) {
	return schema.DecodeOverwritePayload(hexStr, base64Str)
}

// ParseBitflipMask parses a non-zero single-byte XOR mask (1..255 or 0x01..0xff).
func ParseBitflipMask(raw string) (byte, error) {
	return schema.ParseBitflipMask(raw)
}

// InjectOverwrite overwrites bytes starting at offset inside an existing regular file strictly
// within stateDir. Rejects path traversal, symlink escapes, missing files, directories, and
// out-of-bounds write ranges without extending the file.
func InjectOverwrite(stateDir, relPath string, offset int64, data []byte) error {
	if relPath == "" {
		return errors.New("overwrite fault requires a non-empty relative path")
	}
	if offset < 0 {
		return fmt.Errorf("overwrite offset must be >= 0 (got %d)", offset)
	}
	if len(data) == 0 {
		return errors.New("overwrite fault requires non-empty byte payload")
	}
	full, err := ResolveInsideDir(stateDir, relPath)
	if err != nil {
		return err
	}
	info, err := os.Stat(full)
	if err != nil {
		return fmt.Errorf("overwrite target %q: %w", relPath, err)
	}
	if info.IsDir() {
		return fmt.Errorf("overwrite target %q is a directory", relPath)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("overwrite target %q is not a regular file", relPath)
	}
	fileSize := info.Size()
	if offset >= fileSize || int64(len(data)) > fileSize-offset {
		return fmt.Errorf("overwrite range [%d, %d+%d) out of bounds for %q (size %d)", offset, offset, len(data), relPath, fileSize)
	}
	f, err := os.OpenFile(full, os.O_RDWR, 0)
	if err != nil {
		return fmt.Errorf("open %q for overwrite: %w", relPath, err)
	}
	n, err := f.WriteAt(data, offset)
	if err != nil {
		_ = f.Close()
		return fmt.Errorf("overwrite %q at offset %d: %w", relPath, offset, err)
	}
	if n != len(data) {
		_ = f.Close()
		return fmt.Errorf("short overwrite on %q at offset %d (%d != %d)", relPath, offset, n, len(data))
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return fmt.Errorf("sync overwrite on %q: %w", relPath, err)
	}
	return f.Close()
}

// InjectBitflip XORs the byte at offset in an existing regular file inside stateDir with mask.
// Rejects path traversal, symlink escapes, missing files, directories, zero masks, and out-of-bounds offsets.
func InjectBitflip(stateDir, relPath string, offset int64, mask byte) (before, after byte, err error) {
	if relPath == "" {
		return 0, 0, errors.New("bitflip fault requires a non-empty relative path")
	}
	if offset < 0 {
		return 0, 0, fmt.Errorf("bitflip offset must be >= 0 (got %d)", offset)
	}
	if mask == 0 {
		return 0, 0, errors.New("bitflip mask must be non-zero")
	}
	full, err := ResolveInsideDir(stateDir, relPath)
	if err != nil {
		return 0, 0, err
	}
	info, err := os.Stat(full)
	if err != nil {
		return 0, 0, fmt.Errorf("bitflip target %q: %w", relPath, err)
	}
	if info.IsDir() {
		return 0, 0, fmt.Errorf("bitflip target %q is a directory", relPath)
	}
	if !info.Mode().IsRegular() {
		return 0, 0, fmt.Errorf("bitflip target %q is not a regular file", relPath)
	}
	if offset >= info.Size() {
		return 0, 0, fmt.Errorf("bitflip offset %d out of bounds for %q (size %d)", offset, relPath, info.Size())
	}
	f, err := os.OpenFile(full, os.O_RDWR, 0)
	if err != nil {
		return 0, 0, fmt.Errorf("open %q for bitflip: %w", relPath, err)
	}
	var buf [1]byte
	if _, err := f.ReadAt(buf[:], offset); err != nil {
		_ = f.Close()
		return 0, 0, fmt.Errorf("read byte at offset %d of %q: %w", offset, relPath, err)
	}
	before = buf[0]
	after = before ^ mask
	buf[0] = after
	if _, err := f.WriteAt(buf[:], offset); err != nil {
		_ = f.Close()
		return 0, 0, fmt.Errorf("write flipped byte at offset %d of %q: %w", offset, relPath, err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return 0, 0, fmt.Errorf("sync bitflip on %q: %w", relPath, err)
	}
	if err := f.Close(); err != nil {
		return 0, 0, err
	}
	return before, after, nil
}

func deadPIDString() string {
	// Start far above typical Linux pid_max (4194304) and confirm ESRCH.
	for pid := 2147483000; pid < 2147483600; pid++ {
		if err := syscall.Kill(pid, 0); errors.Is(err, syscall.ESRCH) {
			return strconv.Itoa(pid)
		}
	}
	return "99999999"
}
