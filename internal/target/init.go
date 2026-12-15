package target

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"github.com/travisjeffery/deeprel/internal/oracle"
	"github.com/travisjeffery/deeprel/internal/report"
	"github.com/travisjeffery/deeprel/internal/schema"
)

const (
	maxDetectFiles     = 4096
	maxDetectFileBytes = 256 << 10
)

// InitOptions configures `deeprel init-target` repository inspection and scaffolding.
type InitOptions struct {
	RepoDir        string
	Kind           string // auto | cli | http | go-test | rust-test | cluster
	Name           string
	OutDir         string
	Cmd            []string
	BuildCmd       []string
	StepCmd        []string
	Nodes          int
	ClientPorts    bool
	ServiceFaults  bool
	Pkg            string
	HealthURL      string
	HTTPPath       string
	HTTPMethod     string
	IdemHeader     string
	StateFiles     []string
	UniqueKeyField string
	BalanceField   string
	SocketPath     string
	LockPath       string
	TestPattern    string
	ModeFlag       string
	Force          bool
}

type goPkgInfo struct {
	relDir       string
	hasMain      bool
	hasHTTP      bool
	hasModeFlag  bool
	hasTests     bool
	healthRoute  string
	mutatingPath string
}

type repoDetection struct {
	hasGoMod      bool
	goModuleBase  string
	pkgs          map[string]*goPkgInfo
	goMainHTTPPkg string
	goMainCLIPkg  string
	goTestPkg     string
	cargo         cargoDetection
	executableRel string
}

// Init inspects RepoDir offline and scaffolds a ready-to-run deeprel-target.json manifest,
// starter Cassette v1 JSON schedules, and a quickstart README inside OutDir.
func Init(_ context.Context, opts InitOptions) (*schema.InitTargetReport, error) {
	repoDir := strings.TrimSpace(opts.RepoDir)
	if repoDir == "" {
		repoDir = "."
	}
	if err := schema.ValidateTargetPath(repoDir); err != nil {
		return nil, fmt.Errorf("invalid --repo: %w", err)
	}
	absRepo, err := filepath.Abs(repoDir)
	if err != nil {
		return nil, fmt.Errorf("resolve --repo: %w", err)
	}
	ri, err := os.Stat(absRepo)
	if err != nil || !ri.IsDir() {
		return nil, fmt.Errorf("--repo %q must be an existing directory", repoDir)
	}

	kind := strings.ToLower(strings.TrimSpace(opts.Kind))
	if kind == "" {
		kind = "auto"
	}
	switch kind {
	case "auto", schema.TargetAdapterCLI, schema.TargetAdapterHTTP, schema.TargetAdapterGoTest, schema.TargetAdapterRustTest, schema.TargetAdapterCluster:
	default:
		return nil, fmt.Errorf("unsupported --kind %q (expected auto, cli, http, go-test, rust-test, or cluster)", opts.Kind)
	}
	if opts.Nodes < 0 || opts.Nodes > schema.MaxClusterNodes {
		return nil, fmt.Errorf("invalid --nodes %d (must be between 1 and %d)", opts.Nodes, schema.MaxClusterNodes)
	}

	outDir := strings.TrimSpace(opts.OutDir)
	if outDir == "" {
		outDir = filepath.Join(absRepo, ".deeprel")
	} else {
		if err := schema.ValidateTargetPath(outDir); err != nil {
			return nil, fmt.Errorf("invalid --out: %w", err)
		}
		outDir, err = filepath.Abs(outDir)
		if err != nil {
			return nil, fmt.Errorf("resolve --out: %w", err)
		}
	}

	name := strings.TrimSpace(opts.Name)

	stateFiles, err := ParseStateFileSpecs(opts.StateFiles, opts.UniqueKeyField, opts.BalanceField)
	if err != nil {
		return nil, err
	}
	if opts.SocketPath != "" {
		if err := schema.ValidateRelativePath(opts.SocketPath); err != nil {
			return nil, fmt.Errorf("invalid --socket-path: %w", err)
		}
	}
	if opts.LockPath != "" {
		if err := schema.ValidateRelativePath(opts.LockPath); err != nil {
			return nil, fmt.Errorf("invalid --lock-path: %w", err)
		}
	}
	if opts.Pkg != "" {
		if err := validateRelativePkg(opts.Pkg); err != nil {
			return nil, fmt.Errorf("invalid --pkg: %w", err)
		}
	}
	if opts.HealthURL != "" {
		if err := schema.ValidateLoopbackHTTPURL(opts.HealthURL, opts.SocketPath != ""); err != nil {
			return nil, fmt.Errorf("invalid --health-url: %w", err)
		}
	}

	det := detectRepo(absRepo)

	detectedFrom := "flag"
	if kind == "auto" {
		switch {
		case opts.Nodes > 0 || len(opts.StepCmd) > 0:
			kind = schema.TargetAdapterCluster
			detectedFrom = "flag:cluster"
		case opts.HealthURL != "":
			kind = schema.TargetAdapterHTTP
			detectedFrom = "flag:health-url"
		case opts.TestPattern != "":
			if det.cargo.hasCargo && !det.hasGoMod {
				kind = schema.TargetAdapterRustTest
				detectedFrom = "flag:test-pattern"
			} else {
				kind = schema.TargetAdapterGoTest
				detectedFrom = "flag:test-pattern"
			}
		case len(opts.Cmd) > 0:
			kind = schema.TargetAdapterCLI
			detectedFrom = "flag:cmd"
		case det.goMainHTTPPkg != "":
			kind = schema.TargetAdapterHTTP
			detectedFrom = "go-main-http"
		case det.goMainCLIPkg != "":
			kind = schema.TargetAdapterCLI
			detectedFrom = "go-main-cli"
		case det.goTestPkg != "":
			kind = schema.TargetAdapterGoTest
			detectedFrom = "go-test-pkg"
		case det.cargo.hasCargo && opts.Pkg != "":
			if cr := findCargoCrate(det.cargo, opts.Pkg); cr != nil && len(cr.binNames) == 0 {
				kind = schema.TargetAdapterRustTest
				detectedFrom = "cargo-test"
			} else if det.cargo.primaryBin != "" {
				kind = schema.TargetAdapterCLI
				detectedFrom = "cargo-bin"
			} else {
				kind = schema.TargetAdapterRustTest
				detectedFrom = "cargo-test"
			}
		case det.cargo.primaryBin != "":
			kind = schema.TargetAdapterCLI
			detectedFrom = "cargo-bin"
		case det.cargo.hasCargo && (det.cargo.hasTests || det.cargo.primaryTestPk != ""):
			kind = schema.TargetAdapterRustTest
			detectedFrom = "cargo-test"
		case det.executableRel != "":
			kind = schema.TargetAdapterCLI
			detectedFrom = "repo-executable"
		default:
			return nil, fmt.Errorf("could not auto-detect runnable target in %q; pass --kind with --cmd or --pkg", absRepo)
		}
	} else {
		detectedFrom = "flag:kind"
	}

	if name == "" {
		name = deriveTargetName(absRepo, det, kind, detectedFrom)
	}

	workDir := absRepo
	if rel, rErr := filepath.Rel(outDir, absRepo); rErr == nil {
		relSlash := filepath.ToSlash(rel)
		if relSlash == "." || (!strings.HasPrefix(relSlash, "../") && relSlash != "..") {
			workDir = relSlash
		}
	}

	manifest := &schema.TargetManifest{
		Schema:     schema.SchemaVersion1,
		Kind:       "deeprel-target",
		Name:       name,
		Adapter:    kind,
		WorkDir:    workDir,
		StateFiles: stateFiles,
		SocketPath: opts.SocketPath,
		LockPath:   opts.LockPath,
		Oracle: &schema.OracleSpec{
			Invariant:             oracle.InvariantTargetContract,
			RequireFaultTriggered: true,
		},
		Metadata: map[string]string{
			"detected_from": detectedFrom,
		},
	}

	if len(opts.BuildCmd) > 0 {
		manifest.Build = &schema.TargetBuildSpec{
			Cmd: append([]string(nil), opts.BuildCmd...),
		}
	}

	selectedPkg := normalizeCleanRelPkg(opts.Pkg)
	if selectedPkg == "" {
		switch kind {
		case schema.TargetAdapterHTTP:
			if det.goMainHTTPPkg != "" {
				selectedPkg = det.goMainHTTPPkg
			} else {
				selectedPkg = det.goMainCLIPkg
			}
		case schema.TargetAdapterCLI, schema.TargetAdapterCluster:
			if det.goMainCLIPkg != "" {
				selectedPkg = det.goMainCLIPkg
			} else {
				selectedPkg = det.goMainHTTPPkg
			}
		case schema.TargetAdapterGoTest:
			selectedPkg = det.goTestPkg
		}
	}
	selectedPkgInfo := det.pkgs[selectedPkg]

	modeFlag := strings.TrimSpace(opts.ModeFlag)
	if modeFlag == "" && len(opts.Cmd) == 0 && selectedPkgInfo != nil && selectedPkgInfo.hasModeFlag && (kind == schema.TargetAdapterCLI || kind == schema.TargetAdapterHTTP) {
		modeFlag = "--mode"
	}
	if modeFlag != "" {
		manifest.Modes = map[string]schema.TargetModeOverride{
			"buggy": {
				Args: []string{modeFlag, "buggy"},
				Env:  map[string]string{"DEEPREL_MODE": "buggy"},
			},
			"fixed": {
				Args: []string{modeFlag, "fixed"},
				Env:  map[string]string{"DEEPREL_MODE": "fixed"},
			},
		}
	}

	switch kind {
	case schema.TargetAdapterCLI:
		if len(opts.Cmd) > 0 {
			manifest.Command = append([]string(nil), opts.Cmd...)
		} else if manifest.Build != nil {
			manifest.Command = []string{"${BIN}"}
		} else if det.hasGoMod && selectedPkg != "" {
			manifest.Build = &schema.TargetBuildSpec{
				Cmd: []string{"go", "build", "-buildvcs=false", "-o", "${BIN}", normalizeGoPkg(selectedPkg)},
			}
			manifest.Command = []string{"${BIN}"}
		} else if det.cargo.hasCargo && det.cargo.primaryBin != "" {
			pkgName, binName, err := selectCargoBinCrate(det.cargo, opts.Pkg)
			if err != nil {
				return nil, err
			}
			buildCmd := []string{"cargo", "build", "--offline"}
			if det.cargo.isWorkspace && pkgName != "" {
				buildCmd = append(buildCmd, "-p", pkgName)
			}
			buildCmd = append(buildCmd, "--bin", binName)
			manifest.Build = &schema.TargetBuildSpec{
				Cmd:       buildCmd,
				Binary:    "target/debug/" + binName,
				TimeoutMS: 120000,
			}
			manifest.Command = []string{"${BIN}"}
		} else if det.executableRel != "" {
			manifest.Command = []string{"./" + det.executableRel}
		} else {
			return nil, fmt.Errorf("cli target requires --cmd, --build-cmd, or a buildable Go/Cargo binary in %q", absRepo)
		}

	case schema.TargetAdapterHTTP:
		if len(opts.Cmd) > 0 {
			manifest.Command = append([]string(nil), opts.Cmd...)
		} else if manifest.Build != nil {
			manifest.Command = []string{"${BIN}"}
		} else if det.hasGoMod && selectedPkg != "" {
			manifest.Build = &schema.TargetBuildSpec{
				Cmd: []string{"go", "build", "-buildvcs=false", "-o", "${BIN}", normalizeGoPkg(selectedPkg)},
			}
			manifest.Command = []string{"${BIN}"}
		} else if det.cargo.hasCargo && det.cargo.primaryBin != "" {
			pkgName, binName, err := selectCargoBinCrate(det.cargo, opts.Pkg)
			if err != nil {
				return nil, err
			}
			buildCmd := []string{"cargo", "build", "--offline"}
			if det.cargo.isWorkspace && pkgName != "" {
				buildCmd = append(buildCmd, "-p", pkgName)
			}
			buildCmd = append(buildCmd, "--bin", binName)
			manifest.Build = &schema.TargetBuildSpec{
				Cmd:       buildCmd,
				Binary:    "target/debug/" + binName,
				TimeoutMS: 120000,
			}
			manifest.Command = []string{"${BIN}"}
		} else if det.executableRel != "" {
			manifest.Command = []string{"./" + det.executableRel}
		} else {
			return nil, fmt.Errorf("http target requires --cmd, --build-cmd, or a buildable Go/Cargo binary in %q", absRepo)
		}

		healthURL := strings.TrimSpace(opts.HealthURL)
		if healthURL == "" {
			healthPath := "/healthz"
			if selectedPkgInfo != nil && selectedPkgInfo.healthRoute != "" {
				healthPath = selectedPkgInfo.healthRoute
			}
			if opts.SocketPath != "" {
				healthURL = "http+unix://unix" + healthPath
			} else {
				healthURL = "http://127.0.0.1:${PORT}" + healthPath
			}
		}
		httpMethod := strings.ToUpper(strings.TrimSpace(opts.HTTPMethod))
		if httpMethod == "" {
			httpMethod = "POST"
		}
		httpPath := strings.TrimSpace(opts.HTTPPath)
		if httpPath == "" {
			if selectedPkgInfo != nil && selectedPkgInfo.mutatingPath != "" {
				httpPath = selectedPkgInfo.mutatingPath
			} else {
				httpPath = "/apply"
			}
		}
		idemHeader := strings.TrimSpace(opts.IdemHeader)
		if idemHeader == "" {
			idemHeader = "Idempotency-Key"
		}
		manifest.HTTP = &schema.TargetHTTPSpec{
			HealthURL:         healthURL,
			ReadyTimeoutMS:    5000,
			ShutdownTimeoutMS: 1500,
			DefaultMethod:     httpMethod,
			DefaultPath:       httpPath,
			IdempotencyHeader: idemHeader,
		}

	case schema.TargetAdapterGoTest:
		if len(opts.Cmd) > 0 {
			manifest.Command = append([]string(nil), opts.Cmd...)
		}
		pkg := opts.Pkg
		if pkg == "" {
			pkg = det.goTestPkg
		}
		if pkg == "" {
			pkg = "."
		}
		pattern := strings.TrimSpace(opts.TestPattern)
		if pattern == "" {
			pattern = "^Test"
		}
		manifest.GoTest = &schema.TargetGoTestSpec{
			Package:          normalizeGoPkg(pkg),
			TestPattern:      pattern,
			CompileTimeoutMS: 60000,
		}

	case schema.TargetAdapterRustTest:
		if len(opts.Cmd) > 0 {
			manifest.Command = append([]string(nil), opts.Cmd...)
		}
		pkg := strings.TrimSpace(opts.Pkg)
		if pkg != "" {
			// Allow passing crate directory path (e.g. crates/my-crate) or package name.
			for _, cr := range det.cargo.crates {
				if cr.relDir == normalizeCleanRelPkg(pkg) {
					pkg = cr.packageName
					break
				}
			}
		} else if det.cargo.isWorkspace {
			pkg = det.cargo.primaryTestPk
		}
		manifest.RustTest = &schema.TargetRustTestSpec{
			Package:          pkg,
			TestPattern:      strings.TrimSpace(opts.TestPattern),
			CompileTimeoutMS: 120000,
		}

	case schema.TargetAdapterCluster:
		if len(opts.Cmd) > 0 {
			manifest.Command = append([]string(nil), opts.Cmd...)
		} else if manifest.Build != nil {
			manifest.Command = []string{"${BIN}"}
		} else if det.hasGoMod && selectedPkg != "" {
			manifest.Build = &schema.TargetBuildSpec{
				Cmd: []string{"go", "build", "-buildvcs=false", "-o", "${BIN}", normalizeGoPkg(selectedPkg)},
			}
			manifest.Command = []string{"${BIN}"}
		} else if det.cargo.hasCargo && det.cargo.primaryBin != "" {
			pkgName, binName, err := selectCargoBinCrate(det.cargo, opts.Pkg)
			if err != nil {
				return nil, err
			}
			buildCmd := []string{"cargo", "build", "--offline"}
			if det.cargo.isWorkspace && pkgName != "" {
				buildCmd = append(buildCmd, "-p", pkgName)
			}
			buildCmd = append(buildCmd, "--bin", binName)
			manifest.Build = &schema.TargetBuildSpec{
				Cmd:       buildCmd,
				Binary:    "target/debug/" + binName,
				TimeoutMS: 120000,
			}
			manifest.Command = []string{"${BIN}"}
		} else if det.executableRel != "" {
			manifest.Command = []string{"./" + det.executableRel}
		} else {
			return nil, fmt.Errorf("cluster target requires --cmd, --build-cmd, or a buildable Go/Cargo binary in %q", absRepo)
		}
		nodeCount := opts.Nodes
		if nodeCount <= 0 {
			nodeCount = 3
		}
		manifest.Cluster = &schema.TargetClusterSpec{
			NodeCount:         nodeCount,
			ReadyTimeoutMS:    5000,
			ShutdownTimeoutMS: 1500,
			ClientPorts:       opts.ClientPorts,
			StepCmd:           append([]string(nil), opts.StepCmd...),
			ReadyMode:         "tcp",
		}
	}

	if err := schema.ValidateTargetManifest(manifest); err != nil {
		return nil, fmt.Errorf("generated manifest invalid: %w", err)
	}

	manifestPath := filepath.Join(outDir, ManifestFileName)
	if !opts.Force {
		if _, err := os.Stat(manifestPath); err == nil {
			return nil, fmt.Errorf("target manifest %q already exists (pass --force to overwrite)", manifestPath)
		}
	}

	rawManifest, err := schema.MarshalTargetManifest(manifest)
	if err != nil {
		return nil, fmt.Errorf("marshal target manifest: %w", err)
	}
	if err := report.WriteFileChecked(manifestPath, append(rawManifest, '\n')); err != nil {
		return nil, fmt.Errorf("write target manifest: %w", err)
	}

	cassettesDir := filepath.Join(outDir, "cassettes")
	starterCassettes := buildStarterCassettes(manifest, opts.ServiceFaults)
	cassetteNames := make([]string, 0, len(starterCassettes))
	for fn := range starterCassettes {
		cassetteNames = append(cassetteNames, fn)
	}
	sort.Strings(cassetteNames)

	writtenCassettes := make([]string, 0, len(cassetteNames))
	for _, fn := range cassetteNames {
		c := starterCassettes[fn]
		rawCas, err := schema.MarshalCassette(c)
		if err != nil {
			return nil, fmt.Errorf("marshal starter cassette %q: %w", fn, err)
		}
		casPath := filepath.Join(cassettesDir, fn)
		if err := report.WriteFileChecked(casPath, append(rawCas, '\n')); err != nil {
			return nil, fmt.Errorf("write starter cassette %q: %w", casPath, err)
		}
		writtenCassettes = append(writtenCassettes, casPath)
	}

	var writtenTemplates []string
	if manifest.Adapter == schema.TargetAdapterGoTest && opts.ServiceFaults {
		tmplPath := filepath.Join(outDir, "templates", "deeprel_service_faults_test.go.tmpl")
		tmplBody := renderGoServiceFaultsTemplate(sanitizeGoTestPkgName(manifest.Name))
		if err := report.WriteFileChecked(tmplPath, tmplBody); err != nil {
			return nil, fmt.Errorf("write Go service fault template %q: %w", tmplPath, err)
		}
		writtenTemplates = append(writtenTemplates, tmplPath)
	}

	primaryCassette := selectPrimaryCassette(writtenCassettes)

	commands := buildExampleCommands(manifest, manifestPath, primaryCassette, outDir)
	readmePath := filepath.Join(outDir, "README.md")
	readmeBody := renderOnboardingReadme(manifest, manifestPath, writtenCassettes, writtenTemplates, commands)
	if err := report.WriteFileChecked(readmePath, readmeBody); err != nil {
		return nil, fmt.Errorf("write onboarding README: %w", err)
	}

	return &schema.InitTargetReport{
		Schema:       schema.SchemaVersion1,
		Kind:         "deeprel-init-target",
		Name:         manifest.Name,
		Adapter:      manifest.Adapter,
		DetectedFrom: detectedFrom,
		Repo:         absRepo,
		OutDir:       outDir,
		ManifestPath: manifestPath,
		Cassettes:    writtenCassettes,
		Templates:    writtenTemplates,
		ReadmePath:   readmePath,
		Commands:     commands,
	}, nil
}

func buildStarterCassettes(m *schema.TargetManifest, includeServiceFaults bool) map[string]*schema.Cassette {
	out := make(map[string]*schema.Cassette)
	makeCas := func(id string, steps []schema.Step) *schema.Cassette {
		return &schema.Cassette{
			Schema:  schema.SchemaVersion1,
			ID:      m.Name + "-" + id,
			Fixture: m.Name,
			Oracle: &schema.OracleSpec{
				Invariant:             oracle.InvariantTargetContract,
				RequireFaultTriggered: true,
			},
			Steps: steps,
		}
	}

	switch m.Adapter {
	case schema.TargetAdapterCLI:
		out["duplicate-retry.json"] = makeCas("duplicate-retry", []schema.Step{
			{Op: "apply", Key: "req-1", Value: "100"},
			{Op: "fault", Kind: "duplicate", Count: 1},
		})
		out["closed-pipe.json"] = makeCas("closed-pipe", []schema.Step{
			{Op: "fault", Kind: "closed_pipe"},
			{Op: "apply", Key: "req-1", Value: "100"},
			{Op: "apply", Key: "req-2", Value: "50"},
		})
		out["timeout-recovery.json"] = makeCas("timeout-recovery", []schema.Step{
			{Op: "fault", Kind: "timeout", TimeoutMS: 200},
			{Op: "apply", Key: "req-1", Value: "100"},
			{Op: "restart"},
			{Op: "apply", Key: "req-2", Value: "50"},
		})
		if len(m.StateFiles) > 0 {
			sf := m.StateFiles[0]
			fmtKind := sf.Format
			if fmtKind == "" {
				fmtKind = inferStateFileFormat(sf.Path)
			}
			var faultStep schema.Step
			if fmtKind == "jsonl" {
				faultStep = schema.Step{Op: "fault", Kind: "partial_write", Path: sf.Path, Value: `{"id":"torn`}
			} else {
				faultStep = schema.Step{Op: "fault", Kind: "truncate", Path: sf.Path, Bytes: 8}
			}
			out["partial-write.json"] = makeCas("partial-write", []schema.Step{
				{Op: "apply", Key: "req-1", Value: "100"},
				faultStep,
				{Op: "restart"},
				{Op: "apply", Key: "req-2", Value: "50"},
			})
		}
		if m.LockPath != "" {
			out["stale-lock.json"] = makeCas("stale-lock", []schema.Step{
				{Op: "fault", Kind: "stale_lock", Path: m.LockPath},
				{Op: "apply", Key: "req-1", Value: "100"},
			})
		}
		if m.SocketPath != "" {
			out["stale-socket.json"] = makeCas("stale-socket", []schema.Step{
				{Op: "fault", Kind: "stale_socket", Path: m.SocketPath},
				{Op: "apply", Key: "req-1", Value: "100"},
			})
		}

	case schema.TargetAdapterHTTP:
		out["sigkill-recovery.json"] = makeCas("sigkill-recovery", []schema.Step{
			{Op: "start"},
			{Op: "http", Key: "req-1", Value: "100"},
			{Op: "fault", Kind: "sigkill"},
			{Op: "restart"},
			{Op: "http", Key: "req-2", Value: "50"},
		})
		out["duplicate-retry.json"] = makeCas("duplicate-retry", []schema.Step{
			{Op: "start"},
			{Op: "http", Key: "req-1", Value: "100"},
			{Op: "fault", Kind: "duplicate", Count: 1},
		})
		out["timeout-recovery.json"] = makeCas("timeout-recovery", []schema.Step{
			{Op: "start"},
			{Op: "fault", Kind: "timeout", TimeoutMS: 200},
			{Op: "http", Key: "req-1", Value: "100"},
			{Op: "restart"},
			{Op: "health"},
		})
		if len(m.StateFiles) > 0 {
			sf := m.StateFiles[0]
			fmtKind := sf.Format
			if fmtKind == "" {
				fmtKind = inferStateFileFormat(sf.Path)
			}
			var faultStep schema.Step
			if fmtKind == "jsonl" {
				faultStep = schema.Step{Op: "fault", Kind: "partial_write", Path: sf.Path, Value: `{"id":"torn`}
			} else {
				faultStep = schema.Step{Op: "fault", Kind: "truncate", Path: sf.Path, Bytes: 8}
			}
			out["partial-write.json"] = makeCas("partial-write", []schema.Step{
				{Op: "start"},
				{Op: "http", Key: "req-1", Value: "100"},
				{Op: "fault", Kind: "sigkill"},
				faultStep,
				{Op: "restart"},
				{Op: "http", Key: "req-2", Value: "50"},
			})
		}
		if m.SocketPath != "" {
			out["stale-socket.json"] = makeCas("stale-socket", []schema.Step{
				{Op: "fault", Kind: "stale_socket", Path: m.SocketPath},
				{Op: "start"},
				{Op: "health"},
			})
		}
		if m.LockPath != "" {
			out["stale-lock.json"] = makeCas("stale-lock", []schema.Step{
				{Op: "fault", Kind: "stale_lock", Path: m.LockPath},
				{Op: "start"},
				{Op: "health"},
			})
		}

	case schema.TargetAdapterGoTest:
		pattern := "^Test"
		if m.GoTest != nil && m.GoTest.TestPattern != "" {
			pattern = m.GoTest.TestPattern
		}
		out["duplicate-retry.json"] = makeCas("duplicate-retry", []schema.Step{
			{Op: "test", Key: pattern},
			{Op: "fault", Kind: "duplicate", Count: 1},
		})
		out["closed-pipe.json"] = makeCas("closed-pipe", []schema.Step{
			{Op: "fault", Kind: "closed_pipe"},
			{Op: "test", Key: pattern},
			{Op: "test", Key: pattern},
		})
		if len(m.StateFiles) > 0 {
			sf := m.StateFiles[0]
			fmtKind := sf.Format
			if fmtKind == "" {
				fmtKind = inferStateFileFormat(sf.Path)
			}
			var faultStep schema.Step
			if fmtKind == "jsonl" {
				faultStep = schema.Step{Op: "fault", Kind: "partial_write", Path: sf.Path, Value: `{"id":"torn`}
			} else {
				faultStep = schema.Step{Op: "fault", Kind: "truncate", Path: sf.Path, Bytes: 8}
			}
			out["partial-write.json"] = makeCas("partial-write", []schema.Step{
				{Op: "test", Key: pattern},
				faultStep,
				{Op: "test", Key: pattern},
			})
		}
		if m.LockPath != "" {
			out["stale-lock.json"] = makeCas("stale-lock", []schema.Step{
				{Op: "fault", Kind: "stale_lock", Path: m.LockPath},
				{Op: "test", Key: pattern},
			})
		}
		if m.SocketPath != "" {
			out["stale-socket.json"] = makeCas("stale-socket", []schema.Step{
				{Op: "fault", Kind: "stale_socket", Path: m.SocketPath},
				{Op: "test", Key: pattern},
			})
		}
		if includeServiceFaults {
			out["http-redirect.json"] = makeCas("http-redirect", []schema.Step{
				{Op: "fault", Kind: "http_redirect", At: "/upstream"},
				{Op: "test", Key: "^TestServiceHTTPFaults$"},
			})
			out["http-timeout.json"] = makeCas("http-timeout", []schema.Step{
				{Op: "fault", Kind: "http_timeout", At: "/upstream", TimeoutMS: 300},
				{Op: "test", Key: "^TestServiceHTTPFaults$"},
			})
			out["http-body-drop.json"] = makeCas("http-body-drop", []schema.Step{
				{Op: "fault", Kind: "http_body_drop", At: "/upstream", Bytes: 16},
				{Op: "test", Key: "^TestServiceHTTPFaults$"},
			})
			out["sql-lock-timeout.json"] = makeCas("sql-lock-timeout", []schema.Step{
				{Op: "fault", Kind: "sql_lock_timeout", At: "UPDATE"},
				{Op: "test", Key: "^TestServiceSQLAndLockFaults$"},
			})
			out["sql-stale-tx.json"] = makeCas("sql-stale-tx", []schema.Step{
				{Op: "fault", Kind: "sql_stale_tx", At: "COMMIT"},
				{Op: "test", Key: "^TestServiceSQLAndLockFaults$"},
			})
			out["ctx-cancel.json"] = makeCas("ctx-cancel", []schema.Step{
				{Op: "fault", Kind: "ctx_cancel", At: "request"},
				{Op: "test", Key: "^TestServiceContextFaults$"},
			})
		}

	case schema.TargetAdapterRustTest:
		pattern := ""
		if m.RustTest != nil {
			pattern = strings.TrimSpace(m.RustTest.TestPattern)
		}
		out["duplicate-retry.json"] = makeCas("duplicate-retry", []schema.Step{
			{Op: "test", Key: pattern},
			{Op: "fault", Kind: "duplicate", Count: 1},
		})
		out["closed-pipe.json"] = makeCas("closed-pipe", []schema.Step{
			{Op: "fault", Kind: "closed_pipe"},
			{Op: "test", Key: pattern},
			{Op: "test", Key: pattern},
		})
		if len(m.StateFiles) > 0 {
			sf := m.StateFiles[0]
			fmtKind := sf.Format
			if fmtKind == "" {
				fmtKind = inferStateFileFormat(sf.Path)
			}
			var faultStep schema.Step
			if fmtKind == "jsonl" {
				faultStep = schema.Step{Op: "fault", Kind: "partial_write", Path: sf.Path, Value: `{"id":"torn`}
			} else {
				faultStep = schema.Step{Op: "fault", Kind: "truncate", Path: sf.Path, Bytes: 8}
			}
			out["partial-write.json"] = makeCas("partial-write", []schema.Step{
				{Op: "test", Key: pattern},
				faultStep,
				{Op: "test", Key: pattern},
			})
		}
		if m.LockPath != "" {
			out["stale-lock.json"] = makeCas("stale-lock", []schema.Step{
				{Op: "fault", Kind: "stale_lock", Path: m.LockPath},
				{Op: "test", Key: pattern},
			})
		}
		if m.SocketPath != "" {
			out["stale-socket.json"] = makeCas("stale-socket", []schema.Step{
				{Op: "fault", Kind: "stale_socket", Path: m.SocketPath},
				{Op: "test", Key: pattern},
			})
		}

	case schema.TargetAdapterCluster:
		firstNode := "node1"
		secondNode := "node2"
		if m.Cluster != nil && len(m.Cluster.Nodes) > 0 {
			firstNode = m.Cluster.Nodes[0].ID
			if len(m.Cluster.Nodes) > 1 {
				secondNode = m.Cluster.Nodes[1].ID
			} else {
				secondNode = firstNode
			}
		}
		out["sigkill-restart-node.json"] = makeCas("sigkill-restart-node", []schema.Step{
			{Op: "start_cluster"},
			{Op: "sigkill_node", Key: firstNode},
			{Op: "restart_node", Key: firstNode},
		})
		if firstNode != secondNode {
			out["isolate-node.json"] = makeCas("isolate-node", []schema.Step{
				{Op: "start_cluster"},
				{Op: "isolate_node", Key: firstNode},
				{Op: "wait", TimeoutMS: 100},
				{Op: "heal_all"},
			})
			out["block-pair.json"] = makeCas("block-pair", []schema.Step{
				{Op: "start_cluster"},
				{Op: "block_pair", Key: firstNode, Value: secondNode},
				{Op: "wait", TimeoutMS: 100},
				{Op: "heal_all"},
			})
			out["drop-next-conn.json"] = makeCas("drop-next-conn", []schema.Step{
				{Op: "start_cluster"},
				{Op: "drop_next_conn", Key: firstNode, Value: secondNode, Count: 1},
				{Op: "wait", TimeoutMS: 100},
			})
		}
	}

	return out
}

func selectPrimaryCassette(paths []string) string {
	if len(paths) == 0 {
		return ""
	}
	preferred := []string{"duplicate-retry.json", "sigkill-recovery.json", "sigkill-restart-node.json", "isolate-node.json", "partial-write.json"}
	for _, want := range preferred {
		for _, p := range paths {
			if filepath.Base(p) == want {
				return p
			}
		}
	}
	return paths[0]
}

func buildExampleCommands(m *schema.TargetManifest, manifestPath, primaryCassette, outDir string) map[string]string {
	shrunkOut := filepath.Join(outDir, "shrunk.json")
	schema1Out := filepath.Join(outDir, "shrunk.schema1.json")
	testFile := "deeprel_regression_test.go"
	if isRustManifest(m) {
		testFile = "deeprel_regression_test.rs"
	}
	testOut := filepath.Join(outDir, testFile)
	return map[string]string{
		"verify": fmt.Sprintf("deeprel verify --target %s --cassette %s --json", shellQuote(manifestPath), shellQuote(primaryCassette)),
		"shrink": fmt.Sprintf("deeprel shrink --target %s --cassette %s --out %s --export-schema1 %s --json", shellQuote(manifestPath), shellQuote(primaryCassette), shellQuote(shrunkOut), shellQuote(schema1Out)),
		"replay": fmt.Sprintf("deeprel replay --target %s --cassette %s --emit-test %s --json", shellQuote(manifestPath), shellQuote(primaryCassette), shellQuote(testOut)),
	}
}

func isRustManifest(m *schema.TargetManifest) bool {
	if m == nil {
		return false
	}
	if m.Adapter == schema.TargetAdapterRustTest {
		return true
	}
	if m.Build != nil && isCargoBuildCmd(m.Build.Cmd) {
		return true
	}
	if m.Metadata != nil && strings.HasPrefix(m.Metadata["detected_from"], "cargo-") {
		return true
	}
	return false
}

func renderOnboardingReadme(m *schema.TargetManifest, manifestPath string, cassettes, templates []string, cmds map[string]string) []byte {
	var b bytes.Buffer
	fmt.Fprintf(&b, "# deeprel Stage 2 Target: %s\n\n", m.Name)
	fmt.Fprintf(&b, "- **Adapter:** `%s`\n", m.Adapter)
	fmt.Fprintf(&b, "- **Manifest:** `%s`\n\n", manifestPath)
	b.WriteString("## Quickstart\n\n```bash\n")
	fmt.Fprintf(&b, "# 1. Verify starter cassette deterministically\n%s\n\n", cmds["verify"])
	fmt.Fprintf(&b, "# 2. Shrink any confirmed failure and export fault-cassette Schema 1\n%s\n\n", cmds["shrink"])
	testLangLabel := "Go"
	if isRustManifest(m) {
		testLangLabel = "Rust"
	}
	fmt.Fprintf(&b, "# 3. Replay and emit a standalone %s regression test\n%s\n", testLangLabel, cmds["replay"])
	b.WriteString("```\n\n## Starter Cassettes\n\n")
	for _, c := range cassettes {
		fmt.Fprintf(&b, "- `%s`\n", c)
	}
	if len(templates) > 0 {
		b.WriteString("\n## Go Service Fault Templates (`faulttest`)\n\n")
		for _, t := range templates {
			fmt.Fprintf(&b, "- `%s`\n", t)
		}
	} else if m.Adapter == schema.TargetAdapterGoTest {
		b.WriteString("\nTip: pass `--service-faults` to scaffold stdlib Go service fault templates and starter cassettes (HTTP timeout/redirect/body-drop, SQL lock timeout/stale tx, context cancel/deadline) wired to `github.com/travisjeffery/deeprel/faulttest`.\n")
	}
	return b.Bytes()
}

func sanitizeGoTestPkgName(raw string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(raw) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_' {
			b.WriteRune(r)
		}
	}
	s := b.String()
	if s == "" || (s[0] >= '0' && s[0] <= '9') {
		s = "service_" + s
	}
	if !strings.HasSuffix(s, "_test") {
		s += "_test"
	}
	return s
}

func detectRepo(repoDir string) repoDetection {
	det := repoDetection{
		pkgs:  make(map[string]*goPkgInfo),
		cargo: detectCargoRepo(repoDir),
	}
	if _, err := os.Stat(filepath.Join(repoDir, "go.mod")); err == nil {
		det.hasGoMod = true
		det.goModuleBase = detectGoModuleBase(repoDir)
	}

	pkgs := det.pkgs
	getPkg := func(relDir string) *goPkgInfo {
		if p, ok := pkgs[relDir]; ok {
			return p
		}
		p := &goPkgInfo{relDir: relDir}
		pkgs[relDir] = p
		return p
	}

	var executables []string
	scanned := 0
	fset := token.NewFileSet()

	_ = filepath.WalkDir(repoDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if shouldSkipInitDir(path, d.Name(), path == repoDir, repoDir, det.cargo.hasCargo) {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		if scanned >= maxDetectFiles {
			return fs.SkipAll
		}
		scanned++

		rel, err := filepath.Rel(repoDir, path)
		if err != nil {
			return nil
		}
		relSlash := filepath.ToSlash(rel)
		relDir := filepath.ToSlash(filepath.Dir(rel))

		if strings.HasSuffix(d.Name(), "_test.go") {
			getPkg(relDir).hasTests = true
			return nil
		}
		if strings.HasSuffix(d.Name(), ".go") {
			raw, rErr := schema.ReadFileBounded(path, maxDetectFileBytes)
			if rErr != nil {
				return nil
			}
			file, pErr := parser.ParseFile(fset, path, raw, 0)
			if pErr != nil {
				return nil
			}
			pkg := getPkg(relDir)
			if file.Name.Name == "main" {
				pkg.hasMain = true
				importsHTTP := false
				for _, imp := range file.Imports {
					if imp.Path != nil && strings.Trim(imp.Path.Value, `"`) == "net/http" {
						importsHTTP = true
					}
				}
				ast.Inspect(file, func(n ast.Node) bool {
					switch node := n.(type) {
					case *ast.CallExpr:
						if isModeFlagDeclCall(node) {
							pkg.hasModeFlag = true
						}
					case *ast.SelectorExpr:
						sel := node.Sel.Name
						if importsHTTP && (sel == "ListenAndServe" || sel == "Serve" || sel == "HandleFunc" || sel == "Handle" || sel == "NewServeMux") {
							pkg.hasHTTP = true
						}
					case *ast.BasicLit:
						if node.Kind == token.STRING && importsHTTP {
							s, uErr := strconv.Unquote(node.Value)
							if uErr != nil {
								return true
							}
							switch s {
							case "/healthz", "/health", "/readyz", "/ping":
								if pkg.healthRoute == "" {
									pkg.healthRoute = s
								}
							case "/apply", "/events", "/items", "/jobs", "/enqueue", "/write", "/submit":
								if pkg.mutatingPath == "" {
									pkg.mutatingPath = s
								}
							}
						}
					}
					return true
				})
			}
			return nil
		}

		if info, iErr := d.Info(); iErr == nil && info.Mode()&0o111 != 0 {
			if !strings.Contains(relSlash, "/") || strings.HasPrefix(relSlash, "bin/") || strings.HasPrefix(relSlash, "scripts/") {
				executables = append(executables, relSlash)
			}
		}
		return nil
	})

	pkgDirs := make([]string, 0, len(pkgs))
	for d := range pkgs {
		pkgDirs = append(pkgDirs, d)
	}
	sort.Slice(pkgDirs, func(i, j int) bool {
		// Prefer root ".", then cmd/*, then lexicographical.
		score := func(d string) int {
			if d == "." {
				return 0
			}
			if strings.HasPrefix(d, "cmd/") {
				return 1
			}
			return 2
		}
		si, sj := score(pkgDirs[i]), score(pkgDirs[j])
		if si != sj {
			return si < sj
		}
		return pkgDirs[i] < pkgDirs[j]
	})

	for _, d := range pkgDirs {
		p := pkgs[d]
		if p.hasMain && p.hasHTTP && det.goMainHTTPPkg == "" {
			det.goMainHTTPPkg = d
		}
		if p.hasMain && !p.hasHTTP && det.goMainCLIPkg == "" {
			det.goMainCLIPkg = d
		}
		if p.hasTests && det.goTestPkg == "" {
			det.goTestPkg = d
		}
	}

	sort.Strings(executables)
	if len(executables) > 0 {
		det.executableRel = executables[0]
	}
	return det
}

func shouldSkipInitDir(dirPath, name string, isRoot bool, repoDir string, hasCargoRoot bool) bool {
	if isRoot {
		return false
	}
	switch name {
	case ".git", "vendor", "node_modules", "dist", "build", ".deeprel":
		return true
	case "target":
		return isRustTargetDir(dirPath, repoDir, hasCargoRoot)
	}
	return strings.HasPrefix(name, ".")
}

// ParseStateFileSpecs parses repeatable/comma-separated --state-files specifications of the form:
//
//	path[:format[:unique_key_or_kv]]
//
// Examples:
//
//	state.json
//	events.jsonl:jsonl:id
//	ledger.json:json:balance=balance
func ParseStateFileSpecs(rawSpecs []string, defaultUniqueKey, defaultBalanceField string) ([]schema.TargetStateFile, error) {
	var out []schema.TargetStateFile
	seen := make(map[string]struct{})
	for _, entry := range rawSpecs {
		for _, tok := range strings.Split(entry, ",") {
			tok = strings.TrimSpace(tok)
			if tok == "" {
				continue
			}
			parts := strings.Split(tok, ":")
			relPath := strings.TrimSpace(parts[0])
			if err := schema.ValidateRelativePath(relPath); err != nil {
				return nil, fmt.Errorf("invalid --state-files entry %q: %w", tok, err)
			}
			if _, dup := seen[relPath]; dup {
				continue
			}
			seen[relPath] = struct{}{}

			sf := schema.TargetStateFile{
				Path:   relPath,
				Format: inferStateFileFormat(relPath),
			}
			if len(parts) >= 2 && strings.TrimSpace(parts[1]) != "" {
				sf.Format = strings.TrimSpace(parts[1])
			}
			if len(parts) >= 3 && strings.TrimSpace(parts[2]) != "" {
				mod := strings.TrimSpace(parts[2])
				switch {
				case strings.HasPrefix(mod, "balance="):
					val := strings.TrimSpace(strings.TrimPrefix(mod, "balance="))
					if val == "" {
						return nil, fmt.Errorf("empty balance= field in --state-files entry %q", tok)
					}
					sf.BalanceField = val
				case strings.HasPrefix(mod, "key="):
					val := strings.TrimSpace(strings.TrimPrefix(mod, "key="))
					if val == "" {
						return nil, fmt.Errorf("empty key= field in --state-files entry %q", tok)
					}
					sf.UniqueKeyField = val
				case mod == "required":
					sf.Required = true
				default:
					sf.UniqueKeyField = mod
				}
			}
			if len(parts) >= 4 {
				for _, extra := range parts[3:] {
					extra = strings.TrimSpace(extra)
					switch {
					case strings.HasPrefix(extra, "balance="):
						val := strings.TrimSpace(strings.TrimPrefix(extra, "balance="))
						if val == "" {
							return nil, fmt.Errorf("empty balance= field in --state-files entry %q", tok)
						}
						sf.BalanceField = val
					case strings.HasPrefix(extra, "key="):
						val := strings.TrimSpace(strings.TrimPrefix(extra, "key="))
						if val == "" {
							return nil, fmt.Errorf("empty key= field in --state-files entry %q", tok)
						}
						sf.UniqueKeyField = val
					case extra == "required":
						sf.Required = true
					default:
						return nil, fmt.Errorf("unknown modifier %q in --state-files entry %q", extra, tok)
					}
				}
			}
			if sf.UniqueKeyField == "" && defaultUniqueKey != "" && (sf.Format == "jsonl" || sf.Format == "json") {
				sf.UniqueKeyField = defaultUniqueKey
			}
			if sf.BalanceField == "" && defaultBalanceField != "" && sf.Format == "json" {
				sf.BalanceField = defaultBalanceField
			}
			switch sf.Format {
			case "json", "jsonl", "non_empty", "exists":
			default:
				return nil, fmt.Errorf("unsupported state file format %q in %q (expected json, jsonl, non_empty, or exists)", sf.Format, tok)
			}
			out = append(out, sf)
		}
	}
	return out, nil
}

// SplitArgv parses an argv string supporting single/double quotes and backslash escapes without shell evaluation.
func SplitArgv(raw string) ([]string, error) {
	var args []string
	var cur strings.Builder
	inSingle := false
	inDouble := false
	escaped := false
	hasToken := false

	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if escaped {
			cur.WriteByte(c)
			escaped = false
			hasToken = true
			continue
		}
		if inSingle {
			if c == '\'' {
				inSingle = false
			} else {
				cur.WriteByte(c)
			}
			hasToken = true
			continue
		}
		if inDouble {
			if c == '"' {
				inDouble = false
			} else if c == '\\' && i+1 < len(raw) && (raw[i+1] == '"' || raw[i+1] == '\\') {
				escaped = true
			} else {
				cur.WriteByte(c)
			}
			hasToken = true
			continue
		}
		switch c {
		case '\\':
			escaped = true
			hasToken = true
		case '\'':
			inSingle = true
			hasToken = true
		case '"':
			inDouble = true
			hasToken = true
		case ' ', '\t', '\n', '\r':
			if hasToken {
				args = append(args, cur.String())
				cur.Reset()
				hasToken = false
			}
		default:
			cur.WriteByte(c)
			hasToken = true
		}
	}
	if escaped || inSingle || inDouble {
		return nil, errors.New("unterminated quote or escape in command string")
	}
	if hasToken {
		args = append(args, cur.String())
	}
	return args, nil
}

func deriveTargetName(absRepo string, det repoDetection, kind, detectedFrom string) string {
	preferCargo := kind == schema.TargetAdapterRustTest || strings.HasPrefix(detectedFrom, "cargo-")
	var candidates []string
	if preferCargo {
		if det.cargo.rootPackageName != "" {
			candidates = append(candidates, det.cargo.rootPackageName)
		}
		if det.goModuleBase != "" {
			candidates = append(candidates, det.goModuleBase)
		}
	} else {
		if det.goModuleBase != "" {
			candidates = append(candidates, det.goModuleBase)
		}
		if det.cargo.rootPackageName != "" {
			candidates = append(candidates, det.cargo.rootPackageName)
		}
	}
	for _, raw := range candidates {
		if sanitized := sanitizeTargetNameNonEmpty(raw); sanitized != "" {
			return sanitized
		}
	}
	return sanitizeTargetName(filepath.Base(absRepo))
}

func detectGoModuleBase(repoDir string) string {
	raw, err := schema.ReadFileBounded(filepath.Join(repoDir, "go.mod"), maxDetectFileBytes)
	if err != nil {
		return ""
	}
	sc := bufio.NewScanner(bytes.NewReader(raw))
	for sc.Scan() {
		line := sc.Text()
		if idx := strings.Index(line, "//"); idx >= 0 {
			line = line[:idx]
		}
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "module") {
			continue
		}
		rest := line[len("module"):]
		if rest == "" || (rest[0] != ' ' && rest[0] != '\t') {
			continue
		}
		modPath := strings.TrimSpace(rest)
		if len(modPath) >= 2 && (modPath[0] == '"' || modPath[0] == '`') {
			if unq, uErr := strconv.Unquote(modPath); uErr == nil {
				modPath = unq
			} else {
				modPath = strings.Trim(modPath, "\"`")
			}
		}
		modPath = strings.Trim(strings.TrimSpace(modPath), "/")
		if modPath == "" {
			return ""
		}
		parts := strings.Split(modPath, "/")
		base := parts[len(parts)-1]
		if len(parts) >= 2 && isGoMajorVersionSegment(base) {
			base = parts[len(parts)-2]
		}
		return base
	}
	return ""
}

func isGoMajorVersionSegment(seg string) bool {
	if len(seg) < 2 || seg[0] != 'v' || seg[1] == '0' {
		return false
	}
	n, err := strconv.Atoi(seg[1:])
	return err == nil && n >= 2
}

func sanitizeTargetName(raw string) string {
	if s := sanitizeTargetNameNonEmpty(raw); s != "" {
		return s
	}
	return "target"
}

func sanitizeTargetNameNonEmpty(raw string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(raw) {
		switch {
		case unicode.IsLetter(r) || unicode.IsDigit(r) || r == '-' || r == '_':
			b.WriteRune(r)
		case r == ' ' || r == '.':
			b.WriteByte('-')
		}
	}
	return strings.Trim(b.String(), "-_")
}

func normalizeCleanRelPkg(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return ""
	}
	return filepath.ToSlash(filepath.Clean(p))
}

func isModeFlagDeclCall(call *ast.CallExpr) bool {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	nameIdx := -1
	switch sel.Sel.Name {
	case "String":
		nameIdx = 0
	case "StringVar":
		nameIdx = 1
	default:
		return false
	}
	if len(call.Args) <= nameIdx {
		return false
	}
	lit, ok := call.Args[nameIdx].(*ast.BasicLit)
	if !ok || lit.Kind != token.STRING {
		return false
	}
	s, err := strconv.Unquote(lit.Value)
	return err == nil && s == "mode"
}

func normalizeGoPkg(p string) string {
	p = strings.TrimSpace(p)
	if p == "" || p == "." || p == "./" {
		return "."
	}
	clean := filepath.ToSlash(filepath.Clean(p))
	if clean == "." {
		return "."
	}
	if !strings.HasPrefix(clean, "./") {
		return "./" + clean
	}
	return clean
}

func validateRelativePkg(p string) error {
	if p == "." || p == "./" {
		return nil
	}
	if strings.HasPrefix(p, "/") || strings.HasPrefix(p, `\`) || filepath.IsAbs(p) {
		return fmt.Errorf("package path %q must be relative", p)
	}
	if strings.Contains(p, ":") {
		return fmt.Errorf("package path %q must not contain colons", p)
	}
	for _, seg := range strings.Split(strings.ReplaceAll(p, `\`, "/"), "/") {
		if seg == ".." {
			return fmt.Errorf("package path %q must not contain parent traversal", p)
		}
	}
	return nil
}

func shellQuote(s string) string {
	if s == "" {
		return "''"
	}
	safe := true
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == '/' || c == '.' || c == '_' || c == '-' || c == ':' || c == '@') {
			safe = false
			break
		}
	}
	if safe {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
