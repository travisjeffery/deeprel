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

	// Symlink escape check.
	linkPath := filepath.Join(root, "escape-link")
	if err := os.Symlink(outside, linkPath); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if _, err := ResolveInsideDir(root, "escape-link/secret.txt"); err == nil {
		t.Fatal("expected error for symlink escaping sandbox root")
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
