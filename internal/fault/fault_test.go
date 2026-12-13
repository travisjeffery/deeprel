package fault

import (
	"errors"
	"os"
	"path/filepath"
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
