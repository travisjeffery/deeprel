package target

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/travisjeffery/deeprel/internal/schema"
)

// ManifestFileName is the canonical filename recognized when --target points to a directory.
const ManifestFileName = "deeprel-target.json"

const (
	defaultBuildTimeout = 60 * time.Second
)

// Prepared holds a validated TargetManifest, resolved workspace paths, and any compiled artifact
// created once for a verify, shrink, or replay session.
type Prepared struct {
	Manifest     *schema.TargetManifest
	ManifestPath string
	ManifestDir  string
	WorkDir      string
	BinaryPath   string
	cleanupDir   string
}

// Close removes any temporary build directory created by Prepare.
func (p *Prepared) Close() error {
	if p == nil || p.cleanupDir == "" {
		return nil
	}
	err := os.RemoveAll(p.cleanupDir)
	p.cleanupDir = ""
	return err
}

// IsManifestTarget reports whether targetPath refers to a TargetManifest JSON file or
// a directory containing deeprel-target.json.
func IsManifestTarget(targetPath string) (string, bool) {
	trimmed := strings.TrimSpace(targetPath)
	if trimmed == "" {
		return "", false
	}
	if strings.HasSuffix(strings.ToLower(trimmed), ".json") {
		return trimmed, true
	}
	info, err := os.Stat(trimmed)
	if err != nil || !info.IsDir() {
		return "", false
	}
	candidate := filepath.Join(trimmed, ManifestFileName)
	fi, err := os.Stat(candidate)
	if err != nil || fi.IsDir() {
		return "", false
	}
	return candidate, true
}

// LoadManifest reads, strictly parses, and validates a TargetManifest file (or directory containing deeprel-target.json).
func LoadManifest(targetPath string) (*schema.TargetManifest, string, error) {
	if err := schema.ValidateTargetPath(targetPath); err != nil {
		return nil, "", fmt.Errorf("invalid target path: %w", err)
	}
	manifestPath, ok := IsManifestTarget(targetPath)
	if !ok {
		return nil, "", fmt.Errorf("target %q is not a deeprel target manifest", targetPath)
	}
	absManifest, err := filepath.Abs(manifestPath)
	if err != nil {
		return nil, "", fmt.Errorf("resolve manifest path: %w", err)
	}
	raw, err := schema.ReadFileBounded(absManifest, schema.MaxCassetteBytes)
	if err != nil {
		return nil, "", fmt.Errorf("read target manifest %q: %w", manifestPath, err)
	}
	m, err := schema.ParseTargetManifest(raw)
	if err != nil {
		return nil, "", err
	}
	return m, absManifest, nil
}

// Prepare resolves the target workspace and runs any declared offline build or go-test compilation once.
func Prepare(ctx context.Context, m *schema.TargetManifest, manifestPath string) (*Prepared, error) {
	if err := schema.ValidateTargetManifest(m); err != nil {
		return nil, err
	}
	absManifest, err := filepath.Abs(manifestPath)
	if err != nil {
		return nil, fmt.Errorf("resolve manifest path: %w", err)
	}
	manifestDir := filepath.Dir(absManifest)

	workDir := manifestDir
	if m.WorkDir != "" {
		if filepath.IsAbs(m.WorkDir) {
			workDir = filepath.Clean(m.WorkDir)
		} else {
			workDir = filepath.Clean(filepath.Join(manifestDir, m.WorkDir))
		}
	}
	wi, err := os.Stat(workDir)
	if err != nil || !wi.IsDir() {
		return nil, fmt.Errorf("target workdir %q does not exist or is not a directory", workDir)
	}

	p := &Prepared{
		Manifest:     m,
		ManifestPath: absManifest,
		ManifestDir:  manifestDir,
		WorkDir:      workDir,
	}

	if m.Build != nil {
		buildDir, err := os.MkdirTemp("", "dr-bld-*")
		if err != nil {
			return nil, fmt.Errorf("create build temp dir: %w", err)
		}
		binPath := filepath.Join(buildDir, "target")
		timeout := defaultBuildTimeout
		if m.Build.TimeoutMS > 0 {
			timeout = time.Duration(m.Build.TimeoutMS) * time.Millisecond
		}
		cmdDir := workDir
		if m.Build.Dir != "" && m.Build.Dir != "." && m.Build.Dir != "./" {
			cmdDir = filepath.Join(workDir, filepath.FromSlash(m.Build.Dir))
		}
		vars := map[string]string{
			"BIN":     binPath,
			"WORKDIR": workDir,
		}
		argv := expandSlice(m.Build.Cmd, vars)
		if err := runOfflineBuildCmd(ctx, cmdDir, buildDir, argv, timeout); err != nil {
			_ = os.RemoveAll(buildDir)
			return nil, fmt.Errorf("build target %q failed: %w", m.Name, err)
		}
		p.BinaryPath = binPath
		p.cleanupDir = buildDir
		return p, nil
	}

	if m.Adapter == schema.TargetAdapterGoTest && len(m.Command) == 0 {
		buildDir, err := os.MkdirTemp("", "dr-gt-*")
		if err != nil {
			return nil, fmt.Errorf("create go-test build dir: %w", err)
		}
		binPath := filepath.Join(buildDir, "target.test")
		pkg := "."
		timeout := defaultBuildTimeout
		if m.GoTest != nil {
			if strings.TrimSpace(m.GoTest.Package) != "" {
				pkg = m.GoTest.Package
			}
			if m.GoTest.CompileTimeoutMS > 0 {
				timeout = time.Duration(m.GoTest.CompileTimeoutMS) * time.Millisecond
			}
		}
		argv := []string{"go", "test", "-c", "-buildvcs=false", "-o", binPath, pkg}
		if err := runOfflineBuildCmd(ctx, workDir, buildDir, argv, timeout); err != nil {
			_ = os.RemoveAll(buildDir)
			return nil, fmt.Errorf("compile go-test target %q (%s) failed: %w", m.Name, pkg, err)
		}
		fi, statErr := os.Stat(binPath)
		if statErr != nil || fi.IsDir() {
			_ = os.RemoveAll(buildDir)
			return nil, fmt.Errorf("compile go-test target %q (%s) produced no test binary (ensure package has *_test.go files)", m.Name, pkg)
		}
		p.BinaryPath = binPath
		p.cleanupDir = buildDir
		return p, nil
	}

	return p, nil
}

// EffectiveCassetteForOracle merges manifest default oracle settings when a cassette omits its oracle
// (for example, minimal fault-cassette Schema 1 files containing only {"schema":1,"steps":[...]}).
func EffectiveCassetteForOracle(c *schema.Cassette, m *schema.TargetManifest) *schema.Cassette {
	if c == nil {
		return nil
	}
	if m == nil {
		return c
	}
	if c.Oracle != nil {
		if c.Oracle.Invariant != "" || m.Oracle == nil || m.Oracle.Invariant == "" {
			return c
		}
		cp := *c
		o := *c.Oracle
		o.Invariant = m.Oracle.Invariant
		cp.Oracle = &o
		return &cp
	}
	if m.Oracle == nil {
		return c
	}
	cp := *c
	o := *m.Oracle
	if m.Oracle.Assertions != nil {
		o.Assertions = append([]schema.Assertion(nil), m.Oracle.Assertions...)
	}
	cp.Oracle = &o
	if cp.Fixture == "" {
		cp.Fixture = m.Name
	}
	return &cp
}

func runOfflineBuildCmd(ctx context.Context, dir, tmpDir string, argv []string, timeout time.Duration) error {
	if len(argv) == 0 || strings.TrimSpace(argv[0]) == "" {
		return errors.New("empty build command")
	}
	buildCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Dir = dir
	cmd.Env = scrubbedBuildEnv(tmpDir)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}

	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out

	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start %q: %w", argv[0], err)
	}
	waitCh := make(chan error, 1)
	go func() {
		waitCh <- cmd.Wait()
	}()

	var waitErr error
	select {
	case waitErr = <-waitCh:
	case <-buildCtx.Done():
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		waitErr = <-waitCh
		return fmt.Errorf("%v: %s", buildCtx.Err(), strings.TrimSpace(out.String()))
	}
	if waitErr != nil {
		return fmt.Errorf("%w: %s", waitErr, strings.TrimSpace(out.String()))
	}
	return nil
}

func scrubbedBuildEnv(tmpDir string) []string {
	allow := []string{"PATH", "HOME", "GOCACHE", "GOPATH", "GOMODCACHE", "GOROOT", "GOOS", "GOARCH"}
	env := make([]string, 0, len(allow)+5)
	for _, k := range allow {
		if v, ok := os.LookupEnv(k); ok {
			env = append(env, k+"="+v)
		}
	}
	env = append(env,
		"TMPDIR="+tmpDir,
		"GOPROXY=off",
		"GOSUMDB=off",
		"CGO_ENABLED=0",
		"DEEPREL_NO_NETWORK=1",
	)
	return env
}
