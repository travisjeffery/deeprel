package target

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/travisjeffery/deeprel/internal/schema"
)

// ManifestFileName is the canonical filename recognized when --target points to a directory.
const ManifestFileName = "deeprel-target.json"

const (
	defaultBuildTimeout     = 60 * time.Second
	defaultRustBuildTimeout = 120 * time.Second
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
		isCargo := isCargoBuildCmd(m.Build.Cmd)
		timeout := defaultBuildTimeout
		if isCargo {
			timeout = defaultRustBuildTimeout
		}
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
		buildEnv := scrubbedBuildEnv(buildDir, m.PassEnv, isCargo, m.CGO)
		if _, err := runOfflineBuildCmd(ctx, cmdDir, argv, buildEnv, timeout); err != nil {
			_ = os.RemoveAll(buildDir)
			return nil, fmt.Errorf("build target %q failed: %w", m.Name, err)
		}
		resolvedBin := binPath
		switch {
		case m.Build.Binary != "":
			rb, rErr := resolveBuildBinary(cmdDir, workDir, m.Build.Binary, buildEnv)
			if rErr != nil {
				_ = os.RemoveAll(buildDir)
				return nil, fmt.Errorf("build target %q: %w", m.Name, rErr)
			}
			resolvedBin = rb
		case cmdUsesPlaceholder(m.Build.Cmd, "${BIN}"):
			resolvedBin = binPath
		case isCargo:
			if inferred, ok := inferCargoBuildBinary(cmdDir, workDir, argv, buildEnv); ok {
				resolvedBin = inferred
			}
		}
		p.BinaryPath = resolvedBin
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
		buildEnv := scrubbedBuildEnv(buildDir, m.PassEnv, false, m.CGO)
		if _, err := runOfflineBuildCmd(ctx, workDir, argv, buildEnv, timeout); err != nil {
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

	if m.Adapter == schema.TargetAdapterRustTest && len(m.Command) == 0 {
		buildDir, err := os.MkdirTemp("", "dr-rt-*")
		if err != nil {
			return nil, fmt.Errorf("create rust-test build dir: %w", err)
		}
		timeout := defaultRustBuildTimeout
		var pkg, testTarget, testPattern string
		if m.RustTest != nil {
			pkg = strings.TrimSpace(m.RustTest.Package)
			testTarget = strings.TrimSpace(m.RustTest.TestTarget)
			testPattern = strings.TrimSpace(m.RustTest.TestPattern)
			if m.RustTest.CompileTimeoutMS > 0 {
				timeout = time.Duration(m.RustTest.CompileTimeoutMS) * time.Millisecond
			}
		}
		argv := []string{"cargo", "test", "--offline", "--no-run", "--message-format=json"}
		if pkg != "" {
			argv = append(argv, "-p", pkg)
		}
		if testTarget != "" {
			argv = append(argv, "--test", testTarget)
		}
		buildEnv := scrubbedBuildEnv(buildDir, m.PassEnv, true, m.CGO)
		stdout, err := runOfflineBuildCmd(ctx, workDir, argv, buildEnv, timeout)
		if err != nil {
			_ = os.RemoveAll(buildDir)
			return nil, fmt.Errorf("compile rust-test target %q failed: %w", m.Name, err)
		}
		exePath, err := selectCargoTestExecutable(ctx, stdout, testTarget, testPattern, buildEnv)
		if err != nil {
			_ = os.RemoveAll(buildDir)
			return nil, fmt.Errorf("compile rust-test target %q: %w", m.Name, err)
		}
		fi, statErr := os.Stat(exePath)
		if statErr != nil || fi.IsDir() {
			_ = os.RemoveAll(buildDir)
			return nil, fmt.Errorf("compile rust-test target %q produced missing executable %q", m.Name, exePath)
		}
		p.BinaryPath = exePath
		p.cleanupDir = buildDir
		return p, nil
	}

	return p, nil
}

// EffectiveCassetteForOracle merges cassette oracle overrides onto manifest default oracle
// settings so partial cassette oracle blocks (e.g. setting only invariant or
// require_fault_triggered) preserve manifest oracle.assertions and other unset defaults
// instead of shadowing or wiping them.
func EffectiveCassetteForOracle(c *schema.Cassette, m *schema.TargetManifest) *schema.Cassette {
	if c == nil || m == nil {
		return c
	}
	if c.Oracle == nil && m.Oracle == nil {
		if c.Fixture == "" && m.Name != "" {
			cp := *c
			cp.Fixture = m.Name
			return &cp
		}
		return c
	}

	cp := *c
	if cp.Fixture == "" {
		cp.Fixture = m.Name
	}

	var merged schema.OracleSpec
	if m.Oracle != nil {
		merged = *m.Oracle
		if m.Oracle.Assertions != nil {
			merged.Assertions = make([]schema.Assertion, len(m.Oracle.Assertions))
			copy(merged.Assertions, m.Oracle.Assertions)
		}
	}
	if c.Oracle != nil {
		if c.Oracle.Invariant != "" {
			merged.Invariant = c.Oracle.Invariant
		}
		if c.Oracle.RequireFaultTriggered || c.Oracle.RequireFaultTriggeredSet {
			merged.RequireFaultTriggered = c.Oracle.RequireFaultTriggered
			merged.RequireFaultTriggeredSet = true
		}
		if c.Oracle.Assertions != nil {
			merged.Assertions = make([]schema.Assertion, len(c.Oracle.Assertions))
			copy(merged.Assertions, c.Oracle.Assertions)
		}
	}
	cp.Oracle = &merged
	return &cp
}

func runOfflineBuildCmd(ctx context.Context, dir string, argv, env []string, timeout time.Duration) ([]byte, error) {
	if len(argv) == 0 || strings.TrimSpace(argv[0]) == "" {
		return nil, errors.New("empty build command")
	}
	buildCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Dir = dir
	cmd.Env = env
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start %q: %w", argv[0], err)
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
		return nil, fmt.Errorf("%v: %s", buildCtx.Err(), strings.TrimSpace(stderr.String()+"\n"+stdout.String()))
	}
	if waitErr != nil {
		detail := strings.TrimSpace(stderr.String())
		if detail == "" {
			detail = strings.TrimSpace(stdout.String())
		}
		return nil, fmt.Errorf("%w: %s", waitErr, detail)
	}
	return stdout.Bytes(), nil
}

func scrubbedBuildEnv(tmpDir string, passEnv []string, cargoBuild bool, cgo bool) []string {
	allow := []string{
		"PATH", "HOME",
		"GOCACHE", "GOPATH", "GOMODCACHE", "GOROOT", "GOOS", "GOARCH",
		"CARGO_HOME", "RUSTUP_HOME", "CARGO_TARGET_DIR", "RUSTFLAGS", "RUSTUP_TOOLCHAIN",
	}
	if !cargoBuild && cgo {
		allow = append(allow, "CC", "CXX", "CGO_CFLAGS", "CGO_CPPFLAGS", "CGO_CXXFLAGS", "CGO_LDFLAGS")
	}
	envMap := make(map[string]string, len(allow)+len(passEnv)+6)
	for _, k := range allow {
		if v, ok := os.LookupEnv(k); ok {
			envMap[k] = v
		}
	}
	for _, k := range passEnv {
		if v, ok := os.LookupEnv(k); ok {
			envMap[k] = v
		}
	}
	// Always enforce offline sandbox build invariants after pass_env.
	envMap["TMPDIR"] = tmpDir
	envMap["GOPROXY"] = "off"
	envMap["GOSUMDB"] = "off"
	envMap["CARGO_NET_OFFLINE"] = "true"
	envMap["DEEPREL_NO_NETWORK"] = "1"
	if !cargoBuild {
		if cgo {
			envMap["CGO_ENABLED"] = "1"
		} else {
			envMap["CGO_ENABLED"] = "0"
		}
	}

	keys := make([]string, 0, len(envMap))
	for k := range envMap {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	env := make([]string, 0, len(keys))
	for _, k := range keys {
		env = append(env, k+"="+envMap[k])
	}
	return env
}
