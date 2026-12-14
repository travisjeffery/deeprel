package fault

import (
	"bytes"
	"errors"
	"math"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
)

func TestResolveInsideDirBlocksEscape(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()

	if _, err := ResolveInsideDir(root, "state.json"); err != nil {
		t.Fatalf("expected valid relative path, got %v", err)
	}
	if _, err := ResolveInsideDir(root, "../escape"); err == nil {
		t.Fatal("expected error for ../escape")
	}
	if _, err := ResolveInsideDir(root, "/etc/passwd"); err == nil {
		t.Fatal("expected error for absolute path")
	}

	// Symlink escape check (existing target outside root).
	linkPath := filepath.Join(root, "escape-link")
	if err := os.Symlink(outside, linkPath); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if _, err := ResolveInsideDir(root, "escape-link/secret.txt"); err == nil {
		t.Fatal("expected error for symlink escaping sandbox root")
	}

	// Dangling symlink escape check (non-existent target outside root).
	danglingAbs := filepath.Join(root, "dangling-abs")
	if err := os.Symlink(filepath.Join(outside, "nonexistent.txt"), danglingAbs); err != nil {
		t.Fatalf("dangling abs symlink: %v", err)
	}
	if _, err := ResolveInsideDir(root, "dangling-abs"); err == nil {
		t.Fatal("expected error for dangling absolute symlink pointing outside root")
	}

	// Dangling relative symlink escape check.
	subDir := filepath.Join(root, "sub")
	if err := os.MkdirAll(subDir, 0o755); err != nil {
		t.Fatal(err)
	}
	danglingRel := filepath.Join(subDir, "dangling-rel")
	if err := os.Symlink(filepath.Join("..", "..", "escaped-outside.txt"), danglingRel); err != nil {
		t.Fatalf("dangling rel symlink: %v", err)
	}
	if _, err := ResolveInsideDir(root, "sub/dangling-rel"); err == nil {
		t.Fatal("expected error for dangling relative symlink escaping root")
	}

	// Chained symlink pointing outside root.
	chainA := filepath.Join(root, "chain-a")
	chainB := filepath.Join(root, "chain-b")
	if err := os.Symlink("chain-b", chainA); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outside, "chained-new.txt"), chainB); err != nil {
		t.Fatal(err)
	}
	if _, err := ResolveInsideDir(root, "chain-a"); err == nil {
		t.Fatal("expected error for chained dangling symlink escaping root")
	}

	// Symlink loop must fail closed.
	loopA := filepath.Join(root, "loop-a")
	loopB := filepath.Join(root, "loop-b")
	if err := os.Symlink("loop-b", loopA); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("loop-a", loopB); err != nil {
		t.Fatal(err)
	}
	if _, err := ResolveInsideDir(root, "loop-a"); err == nil {
		t.Fatal("expected error for symlink loop")
	}

	// Valid internal symlink stays allowed.
	internalLink := filepath.Join(root, "internal-link")
	if err := os.Symlink("sub/ok.txt", internalLink); err != nil {
		t.Fatal(err)
	}
	resolved, err := ResolveInsideDir(root, "internal-link")
	if err != nil {
		t.Fatalf("expected internal symlink to resolve inside root, got %v", err)
	}
	if filepath.Base(resolved) != "ok.txt" {
		t.Fatalf("unexpected resolved internal symlink path: %s", resolved)
	}
}

func TestInjectTruncateAndReadOnlyDir(t *testing.T) {
	dir := t.TempDir()
	fpath := filepath.Join(dir, "ledger.json")
	if err := os.WriteFile(fpath, []byte(`{"balance":100,"entries":[1,2,3]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := InjectTruncate(dir, "ledger.json", 10); err != nil {
		t.Fatalf("InjectTruncate: %v", err)
	}
	got, err := os.ReadFile(fpath)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 10 {
		t.Fatalf("expected 10 bytes after truncate, got %d", len(got))
	}

	roDir, err := InjectReadOnlyDir(dir, "")
	if err != nil {
		t.Fatalf("InjectReadOnlyDir: %v", err)
	}
	defer func() { _ = os.Chmod(roDir, 0o755) }()

	if err := os.WriteFile(filepath.Join(dir, "blocked.txt"), []byte("x"), 0o644); err == nil {
		// Note: root can bypass 0555, so only assert failure when non-root.
		if os.Geteuid() != 0 {
			t.Fatal("expected write into readonly_dir to fail")
		}
	}
	if err := RestoreWritableDir(dir, ""); err != nil {
		t.Fatalf("RestoreWritableDir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "ok.txt"), []byte("ok"), 0o644); err != nil {
		t.Fatalf("expected write after RestoreWritableDir to succeed: %v", err)
	}
}

func TestMakeBrokenPipeReturnsEPIPE(t *testing.T) {
	w, err := MakeBrokenPipe()
	if err != nil {
		t.Fatalf("MakeBrokenPipe: %v", err)
	}
	defer w.Close()

	_, err = w.Write([]byte("hello"))
	if err == nil {
		t.Fatal("expected EPIPE on broken pipe write, got nil")
	}
	if !errors.Is(err, syscall.EPIPE) {
		t.Fatalf("expected syscall.EPIPE, got %v", err)
	}
}

func TestInjectStaleSocketLockAndTornAppend(t *testing.T) {
	dir, err := os.MkdirTemp("", "dr-ft-*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)

	// Stale Unix socket creates a real dead S_IFSOCK inode that refuses connections.
	sockPath, err := InjectStaleSocket(dir, "run/service.sock")
	if err != nil {
		t.Fatalf("InjectStaleSocket: %v", err)
	}
	fi, err := os.Lstat(sockPath)
	if err != nil {
		t.Fatalf("stat stale socket: %v", err)
	}
	if fi.Mode()&os.ModeSocket == 0 {
		t.Fatalf("expected ModeSocket on %s, got %v", sockPath, fi.Mode())
	}
	if conn, dialErr := net.Dial("unix", sockPath); dialErr == nil {
		_ = conn.Close()
		t.Fatal("expected dialing stale socket to fail, got active connection")
	}
	if _, err := InjectStaleSocket(dir, "../escape.sock"); err == nil {
		t.Fatal("expected InjectStaleSocket to reject path traversal")
	}

	// Stale lockfile defaults to a verified dead PID.
	lockPath, err := InjectStaleLock(dir, "locks/worker.lock", "")
	if err != nil {
		t.Fatalf("InjectStaleLock: %v", err)
	}
	rawLock, err := os.ReadFile(lockPath)
	if err != nil {
		t.Fatalf("read stale lock: %v", err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(rawLock)))
	if err != nil || pid <= 0 {
		t.Fatalf("expected numeric dead PID in stale lock, got %q", string(rawLock))
	}
	if err := syscall.Kill(pid, 0); !errors.Is(err, syscall.ESRCH) {
		t.Fatalf("expected dead PID (%d) to return ESRCH, got %v", pid, err)
	}
	if _, err := InjectStaleLock(dir, "../escape.lock", "1"); err == nil {
		t.Fatal("expected InjectStaleLock to reject path traversal")
	}

	// Torn append writes partial bytes without newline.
	logPath := filepath.Join(dir, "events.jsonl")
	if err := os.WriteFile(logPath, []byte("{\"id\":\"1\"}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := InjectTornAppend(dir, "events.jsonl", "{\"id\":\"2"); err != nil {
		t.Fatalf("InjectTornAppend: %v", err)
	}
	got, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "{\"id\":\"1\"}\n{\"id\":\"2" {
		t.Fatalf("unexpected torn file contents: %q", string(got))
	}
	if err := InjectTornAppend(dir, "../escape.jsonl", "x"); err == nil {
		t.Fatal("expected InjectTornAppend to reject path traversal")
	}
}

func TestInjectOverwriteAndBitflipSafetyAndBounds(t *testing.T) {
	dir := t.TempDir()
	outside := t.TempDir()

	walPath := filepath.Join(dir, "segments", "0000.log")
	if err := os.MkdirAll(filepath.Dir(walPath), 0o755); err != nil {
		t.Fatal(err)
	}
	orig := []byte{0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07}
	if err := os.WriteFile(walPath, orig, 0o644); err != nil {
		t.Fatal(err)
	}

	// Hex decode + overwrite in-place without changing file size.
	payload, err := DecodeOverwritePayload("deadbeef", "")
	if err != nil {
		t.Fatalf("DecodeOverwritePayload(hex): %v", err)
	}
	if err := InjectOverwrite(dir, "segments/0000.log", 2, payload); err != nil {
		t.Fatalf("InjectOverwrite: %v", err)
	}
	got, err := os.ReadFile(walPath)
	if err != nil {
		t.Fatal(err)
	}
	want := []byte{0x00, 0x01, 0xde, 0xad, 0xbe, 0xef, 0x06, 0x07}
	if !bytes.Equal(got, want) {
		t.Fatalf("after overwrite: got %x want %x", got, want)
	}

	// Base64 decode + overwrite.
	b64Payload, err := DecodeOverwritePayload("", "qg==")
	if err != nil {
		t.Fatalf("DecodeOverwritePayload(base64): %v", err)
	}
	if err := InjectOverwrite(dir, "segments/0000.log", 0, b64Payload); err != nil {
		t.Fatalf("InjectOverwrite(base64): %v", err)
	}

	// Bitflip XORs exact byte at offset.
	mask, err := ParseBitflipMask("0x80")
	if err != nil {
		t.Fatalf("ParseBitflipMask: %v", err)
	}
	before, after, err := InjectBitflip(dir, "segments/0000.log", 7, mask)
	if err != nil {
		t.Fatalf("InjectBitflip: %v", err)
	}
	if before != 0x07 || after != 0x87 {
		t.Fatalf("bitflip before/after mismatch: got 0x%02x->0x%02x", before, after)
	}
	got, _ = os.ReadFile(walPath)
	if got[0] != 0xaa || got[7] != 0x87 || len(got) != len(orig) {
		t.Fatalf("unexpected final bytes after base64 overwrite + bitflip: %x", got)
	}

	// Symlink escape target outside sandbox MUST be rejected.
	outFile := filepath.Join(outside, "secret.bin")
	if err := os.WriteFile(outFile, []byte{1, 2, 3, 4}, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outFile, filepath.Join(dir, "escape.bin")); err != nil {
		t.Fatal(err)
	}

	// Fail-closed bounds, traversal, missing file, directory, and overflow checks.
	if err := InjectOverwrite(dir, "../escape.bin", 0, []byte{0xff}); err == nil {
		t.Fatal("expected overwrite to reject path traversal")
	}
	if err := InjectOverwrite(dir, "escape.bin", 0, []byte{0xff}); err == nil {
		t.Fatal("expected overwrite to reject symlink escape")
	}
	if err := InjectOverwrite(dir, "segments/0000.log", 6, []byte{1, 2, 3}); err == nil {
		t.Fatal("expected overwrite out-of-bounds range to fail")
	}
	if err := InjectOverwrite(dir, "segments/0000.log", math.MaxInt64, []byte{1}); err == nil {
		t.Fatal("expected overwrite max-int64 offset overflow check to fail")
	}
	if err := InjectOverwrite(dir, "segments/missing.log", 0, []byte{1}); err == nil {
		t.Fatal("expected overwrite on missing file to fail")
	}
	if err := InjectOverwrite(dir, "segments", 0, []byte{1}); err == nil {
		t.Fatal("expected overwrite on directory to fail")
	}
	if _, _, err := InjectBitflip(dir, "../escape.bin", 0, 0x01); err == nil {
		t.Fatal("expected bitflip to reject path traversal")
	}
	if _, _, err := InjectBitflip(dir, "escape.bin", 0, 0x01); err == nil {
		t.Fatal("expected bitflip to reject symlink escape")
	}
	if _, _, err := InjectBitflip(dir, "segments/0000.log", 8, 0x01); err == nil {
		t.Fatal("expected bitflip out-of-bounds offset to fail")
	}
	if _, _, err := InjectBitflip(dir, "segments/0000.log", 0, 0x00); err == nil {
		t.Fatal("expected bitflip zero mask to fail")
	}
}
