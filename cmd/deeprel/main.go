package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/travisjeffery/deeprel/internal/fix"
	"github.com/travisjeffery/deeprel/internal/oracle"
	"github.com/travisjeffery/deeprel/internal/report"
	"github.com/travisjeffery/deeprel/internal/sandbox"
	"github.com/travisjeffery/deeprel/internal/scan"
	"github.com/travisjeffery/deeprel/internal/schema"
	"github.com/travisjeffery/deeprel/internal/shrink"
	"github.com/travisjeffery/deeprel/internal/target"
)

var version = "0.1.0"

func main() {
	// Ignore SIGPIPE so closed-pipe stdout writes surface EPIPE and exit 2 deterministically.
	signal.Ignore(syscall.SIGPIPE)
	code := runCLI(context.Background(), os.Args[1:], os.Stdout, os.Stderr)
	os.Exit(code)
}

func runCLI(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stderr)
		return schema.ExitError
	}

	sub := args[0]
	switch sub {
	case "-h", "--help", "help":
		if err := report.WriteAll(stdout, []byte(usageText())); err != nil {
			fmt.Fprintf(stderr, "deeprel: output write error: %v\n", err)
			return schema.ExitError
		}
		return schema.ExitPass
	case "version", "--version":
		if len(args) > 1 {
			fmt.Fprintf(stderr, "deeprel version: unexpected positional arguments: %v\n", args[1:])
			return schema.ExitError
		}
		if err := report.WriteAll(stdout, []byte("deeprel "+version+"\n")); err != nil {
			fmt.Fprintf(stderr, "deeprel: output write error: %v\n", err)
			return schema.ExitError
		}
		return schema.ExitPass
	case "scan":
		return cmdScan(ctx, args[1:], stdout, stderr)
	case "init-target":
		return cmdInitTarget(ctx, args[1:], stdout, stderr)
	case "verify":
		return cmdVerify(ctx, args[1:], stdout, stderr)
	case "shrink":
		return cmdShrink(ctx, args[1:], stdout, stderr)
	case "replay":
		return cmdReplay(ctx, args[1:], stdout, stderr)
	case "fix":
		return cmdFix(ctx, args[1:], stdout, stderr)
	case "report":
		return cmdReport(ctx, args[1:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "deeprel: unknown subcommand %q\n\n%s", sub, usageText())
		return schema.ExitError
	}
}

func usageText() string {
	return `deeprel — agentic reliability discovery, deterministic fault verification, and hardening harness

Usage:
  deeprel scan        [--target DIR|FILE] [--include PATTERN ...] [--max-files N] [--include-generated] [--provider none|mock|openai|cli] [--scanner-cmd CMD] [--out FILE] [--json]
  deeprel init-target [--repo DIR] [--kind auto|cli|http|go-test|rust-test|cluster] [--out DIR] [--cmd CMD] [--step-cmd CMD] [--nodes N] [--client-ports] [--service-faults] [--health-url URL] [--state-files SPEC ...] [--json]
  deeprel verify      (--cassette FILE | --scan FILE [--candidate ID]) [--target DIR|BIN|MANIFEST] [--mode buggy|fixed] [--out FILE] [--json]
  deeprel shrink      --cassette FILE [--target DIR|BIN|MANIFEST] [--mode buggy|fixed] [--max-iters N] [--pin-rules=true|false] [--out FILE] [--export-schema1 FILE] [--json]
  deeprel replay      --cassette FILE [--target DIR|BIN|MANIFEST] [--mode buggy|fixed] [--emit-test FILE] [--test-lang auto|go|rust|rust-tokio] [--export-schema1 FILE] [--out FILE] [--json]
  deeprel fix         --target DIR --cassette FILE [--provider mock|openai|cli] [--max-iters N] [--dry-run] [--out FILE] [--json]
  deeprel report      [--scan FILE] [--verdict FILE ...] [--fix FILE] [--out FILE] [--json]
  deeprel version

Exit codes:
  0  Pass / refuted / clean
  1  Confirmed reliability failure (deterministic oracle proved invariant violation)
  2  Usage, input, path-safety, sandbox, pre-oracle crash, malformed output, or I/O error
  3  Inconclusive (clean run with well-formed observation, but insufficient evidence)
`
}

func printUsage(w io.Writer) {
	_, _ = io.WriteString(w, usageText())
}

type stringList []string

func (s *stringList) String() string { return strings.Join(*s, ",") }
func (s *stringList) Set(v string) error {
	*s = append(*s, v)
	return nil
}

func cmdScan(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(stderr)
	targetDir := fs.String("target", ".", "directory or supported file to scan")
	var includes stringList
	fs.Var(&includes, "include", "path prefix or glob filter (repeatable or comma-separated)")
	providerName := fs.String("provider", "none", "optional LLM scanner provider: none, mock, openai, cli")
	openaiURL := fs.String("openai-url", "", "OpenAI-compatible base URL")
	openaiModel := fs.String("openai-model", "gpt-4o-mini", "OpenAI model name")
	openaiKeyEnv := fs.String("openai-key-env", "OPENAI_API_KEY", "environment variable holding API key")
	scannerCmd := fs.String("scanner-cmd", "", "external scanner command (space-separated argv, no shell)")
	cliCmd := fs.String("cli-cmd", "", "alias for --scanner-cmd (space-separated argv, no shell)")
	providerTimeout := fs.Duration("timeout", 60*time.Second, "timeout for external scanner provider")
	var providerEnv stringList
	fs.Var(&providerEnv, "provider-env", "parent env var name to pass through to --provider cli (repeatable or comma-separated)")
	maxFiles := fs.Int("max-files", scan.DefaultMaxScanFiles, "maximum matching files to scan before truncating")
	includeGenerated := fs.Bool("include-generated", false, "include generated Go files (Code generated ... DO NOT EDIT. and *_gen.go)")
	maxSummaryBytes := fs.Int("max-summary-bytes", scan.DefaultSummaryTotalBytes, "total byte budget for FileSummary context sent to scanner providers")
	outFile := fs.String("out", "", "optional path to write scan JSON report")
	asJSON := fs.Bool("json", false, "emit JSON output to stdout")

	if err := fs.Parse(args); err != nil {
		return schema.ExitError
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "deeprel scan: unexpected positional arguments: %v\n", fs.Args())
		return schema.ExitError
	}
	if *providerTimeout <= 0 {
		fmt.Fprintln(stderr, "deeprel scan: --timeout must be positive")
		return schema.ExitError
	}
	if *maxFiles <= 0 || *maxFiles > scan.MaxScanFilesLimit {
		fmt.Fprintf(stderr, "deeprel scan: --max-files must be between 1 and %d\n", scan.MaxScanFilesLimit)
		return schema.ExitError
	}
	if *maxSummaryBytes <= 0 || *maxSummaryBytes > scan.MaxSummaryTotalBytesLimit {
		fmt.Fprintf(stderr, "deeprel scan: --max-summary-bytes must be between 1 and %d\n", scan.MaxSummaryTotalBytesLimit)
		return schema.ExitError
	}

	var provider scan.Scanner
	switch *providerName {
	case "", "none", "static":
		provider = nil
	case "mock":
		provider = &scan.MockScanner{}
	case "openai":
		if *openaiURL == "" {
			fmt.Fprintln(stderr, "deeprel scan: --provider openai requires --openai-url")
			return schema.ExitError
		}
		provider = &scan.OpenAIScanner{
			BaseURL: *openaiURL,
			APIKey:  os.Getenv(*openaiKeyEnv),
			Model:   *openaiModel,
			Timeout: *providerTimeout,
		}
	case "cli":
		rawCmd := strings.TrimSpace(*scannerCmd)
		rawAlias := strings.TrimSpace(*cliCmd)
		if rawCmd != "" && rawAlias != "" && rawCmd != rawAlias {
			fmt.Fprintln(stderr, "deeprel scan: conflicting --scanner-cmd and --cli-cmd values")
			return schema.ExitError
		}
		if rawCmd == "" {
			rawCmd = rawAlias
		}
		argv := strings.Fields(rawCmd)
		if len(argv) == 0 {
			fmt.Fprintln(stderr, "deeprel scan: --provider cli requires --scanner-cmd (or --cli-cmd)")
			return schema.ExitError
		}
		provider = &scan.CLIScanner{
			Command: argv,
			Timeout: *providerTimeout,
			PassEnv: providerEnv,
		}
	default:
		fmt.Fprintf(stderr, "deeprel scan: unknown provider %q\n", *providerName)
		return schema.ExitError
	}

	rep, err := scan.Run(ctx, scan.Options{
		TargetDir:            *targetDir,
		Includes:             includes,
		Provider:             provider,
		MaxFiles:             *maxFiles,
		IncludeGenerated:     *includeGenerated,
		MaxSummaryTotalBytes: *maxSummaryBytes,
	})
	if err != nil {
		fmt.Fprintf(stderr, "deeprel scan: %v\n", err)
		return schema.ExitError
	}

	if *outFile != "" {
		raw, err := json.MarshalIndent(rep, "", "  ")
		if err != nil {
			fmt.Fprintf(stderr, "deeprel scan: marshal report: %v\n", err)
			return schema.ExitError
		}
		if err := report.WriteFileChecked(*outFile, append(raw, '\n')); err != nil {
			fmt.Fprintf(stderr, "deeprel scan: write --out failed: %v\n", err)
			return schema.ExitError
		}
	}

	if err := writeOutput(stdout, *asJSON, rep, func() []byte { return report.FormatScanText(rep) }); err != nil {
		fmt.Fprintf(stderr, "deeprel scan: output write error: %v\n", err)
		return schema.ExitError
	}
	return schema.ExitPass
}

func cmdInitTarget(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("init-target", flag.ContinueOnError)
	fs.SetOutput(stderr)
	repoDir := fs.String("repo", ".", "target repository directory to inspect")
	kind := fs.String("kind", "auto", "target adapter kind: auto, cli, http, go-test, rust-test, or cluster")
	name := fs.String("name", "", "target name (defaults to Cargo.toml/go.mod package name or repository directory name)")
	outDir := fs.String("out", "", "output directory for scaffolded manifest and cassettes (defaults to <repo>/.deeprel)")
	cmdStr := fs.String("cmd", "", "explicit target command argv (quoted tokens, no shell)")
	buildCmdStr := fs.String("build-cmd", "", "optional offline build command argv (quoted tokens, no shell)")
	stepCmdStr := fs.String("step-cmd", "", "optional cluster workload step driver command argv (cluster adapter, no shell)")
	nodes := fs.Int("nodes", 0, "number of managed cluster nodes for cluster adapter (default 3 when --kind cluster)")
	clientPorts := fs.Bool("client-ports", false, "allocate separate per-node client TCP ports (${CLIENT_PORT}/${CLIENT_ADDR}) for cluster adapter")
	serviceFaults := fs.Bool("service-faults", false, "scaffold Go service-level fault test template and starter cassettes (go-test adapter)")
	pkgPath := fs.String("pkg", "", "optional Go package path or Cargo crate name relative to --repo")
	healthURL := fs.String("health-url", "", "loopback HTTP health URL for http targets (e.g. http://127.0.0.1:${PORT}/healthz)")
	httpPath := fs.String("http-path", "", "default HTTP workload request path (e.g. /apply)")
	httpMethod := fs.String("http-method", "", "default HTTP workload request method (default POST)")
	idemHeader := fs.String("idempotency-header", "", "HTTP idempotency header name (default Idempotency-Key)")
	var stateFiles stringList
	fs.Var(&stateFiles, "state-files", "durable state file spec path[:format[:key]] (repeatable or comma-separated)")
	uniqueKeyField := fs.String("unique-key-field", "", "default JSON/JSONL unique key field for idempotency checks")
	balanceField := fs.String("balance-field", "", "default JSON numeric balance field for idempotency checks")
	socketPath := fs.String("socket-path", "", "optional sandbox-relative Unix socket path for stale_socket checks")
	lockPath := fs.String("lock-path", "", "optional sandbox-relative lockfile path for stale_lock checks")
	testPattern := fs.String("test-pattern", "", "default test filter pattern for go-test (-test.run) or rust-test targets")
	modeFlag := fs.String("mode-flag", "", "optional CLI flag name for buggy/fixed mode overrides (e.g. --mode)")
	force := fs.Bool("force", false, "overwrite existing scaffolded files in --out")
	asJSON := fs.Bool("json", false, "emit InitTargetReport JSON to stdout")

	if err := fs.Parse(args); err != nil {
		return schema.ExitError
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "deeprel init-target: unexpected positional arguments: %v\n", fs.Args())
		return schema.ExitError
	}

	var cmdArgv, buildArgv, stepArgv []string
	var err error
	if strings.TrimSpace(*cmdStr) != "" {
		cmdArgv, err = target.SplitArgv(*cmdStr)
		if err != nil {
			fmt.Fprintf(stderr, "deeprel init-target: invalid --cmd: %v\n", err)
			return schema.ExitError
		}
	}
	if strings.TrimSpace(*buildCmdStr) != "" {
		buildArgv, err = target.SplitArgv(*buildCmdStr)
		if err != nil {
			fmt.Fprintf(stderr, "deeprel init-target: invalid --build-cmd: %v\n", err)
			return schema.ExitError
		}
	}
	if strings.TrimSpace(*stepCmdStr) != "" {
		stepArgv, err = target.SplitArgv(*stepCmdStr)
		if err != nil {
			fmt.Fprintf(stderr, "deeprel init-target: invalid --step-cmd: %v\n", err)
			return schema.ExitError
		}
	}

	rep, err := target.Init(ctx, target.InitOptions{
		RepoDir:        *repoDir,
		Kind:           *kind,
		Name:           *name,
		OutDir:         *outDir,
		Cmd:            cmdArgv,
		BuildCmd:       buildArgv,
		StepCmd:        stepArgv,
		Nodes:          *nodes,
		ClientPorts:    *clientPorts,
		ServiceFaults:  *serviceFaults,
		Pkg:            *pkgPath,
		HealthURL:      *healthURL,
		HTTPPath:       *httpPath,
		HTTPMethod:     *httpMethod,
		IdemHeader:     *idemHeader,
		StateFiles:     stateFiles,
		UniqueKeyField: *uniqueKeyField,
		BalanceField:   *balanceField,
		SocketPath:     *socketPath,
		LockPath:       *lockPath,
		TestPattern:    *testPattern,
		ModeFlag:       *modeFlag,
		Force:          *force,
	})
	if err != nil {
		fmt.Fprintf(stderr, "deeprel init-target: %v\n", err)
		return schema.ExitError
	}

	if err := writeOutput(stdout, *asJSON, rep, func() []byte { return report.FormatInitTargetText(rep) }); err != nil {
		fmt.Fprintf(stderr, "deeprel init-target: output write error: %v\n", err)
		return schema.ExitError
	}
	return schema.ExitPass
}

type preparedRunner struct {
	classic  *sandbox.PreparedTarget
	manifest *target.Prepared
}

func prepareRunner(ctx context.Context, targetPath string) (*preparedRunner, error) {
	if _, isManifest := target.IsManifestTarget(targetPath); isManifest {
		m, absManifest, err := target.LoadManifest(targetPath)
		if err != nil {
			return nil, err
		}
		prep, err := target.Prepare(ctx, m, absManifest)
		if err != nil {
			return nil, err
		}
		return &preparedRunner{manifest: prep}, nil
	}
	prep, err := sandbox.PrepareTarget(ctx, targetPath)
	if err != nil {
		return nil, err
	}
	return &preparedRunner{classic: prep}, nil
}

func (r *preparedRunner) Close() error {
	if r == nil {
		return nil
	}
	if r.manifest != nil {
		return r.manifest.Close()
	}
	if r.classic != nil {
		return r.classic.Close()
	}
	return nil
}

func (r *preparedRunner) Evaluate(ctx context.Context, c *schema.Cassette, mode string, timeout time.Duration) schema.Verdict {
	if r.manifest != nil {
		res := target.Execute(ctx, r.manifest, c, target.RunOptions{
			Mode:        mode,
			StepTimeout: timeout,
		})
		evalCas := target.EffectiveCassetteForOracle(c, r.manifest.Manifest)
		return oracle.Evaluate(evalCas, res.Observation, res.FaultsApplied, res.HarnessErr, res.ErrorDetail, res.Duration.Milliseconds())
	}
	res := sandbox.Execute(ctx, c, sandbox.RunOptions{
		Target:      r.classic,
		Mode:        mode,
		StepTimeout: timeout,
	})
	return oracle.Evaluate(c, res.Observation, res.FaultsApplied, res.HarnessErr, res.ErrorDetail, res.Duration.Milliseconds())
}

func cmdVerify(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cassettePath := fs.String("cassette", "", "path to Cassette v1 or Schema 1 JSON file")
	scanPath := fs.String("scan", "", "optional Stage 1 scan JSON file to verify a candidate from")
	candidateID := fs.String("candidate", "", "candidate ID inside --scan report (defaults to first with schedule)")
	targetFlag := fs.String("target", "", "target Go package directory, executable binary, or deeprel-target.json manifest")
	modeFlag := fs.String("mode", "", "target mode override (e.g. buggy or fixed)")
	timeoutFlag := fs.Duration("timeout", sandbox.DefaultStepTimeout, "per-step subprocess timeout")
	outFile := fs.String("out", "", "optional path to write Verdict JSON")
	asJSON := fs.Bool("json", false, "emit Verdict JSON to stdout")

	if err := fs.Parse(args); err != nil {
		return schema.ExitError
	}
	if fs.NArg() > 0 {
		return emitErrorVerdict(stdout, stderr, *asJSON, *outFile, fmt.Errorf("unexpected positional arguments: %v", fs.Args()))
	}

	c, err := loadCassetteOrScan(*cassettePath, *scanPath, *candidateID)
	if err != nil {
		return emitErrorVerdict(stdout, stderr, *asJSON, *outFile, err)
	}

	targetPath := resolveTargetPath(*targetFlag, c)
	if targetPath == "" {
		return emitErrorVerdict(stdout, stderr, *asJSON, *outFile, errors.New("verify requires --target or cassette.target.path"))
	}

	runner, err := prepareRunner(ctx, targetPath)
	if err != nil {
		return emitErrorVerdict(stdout, stderr, *asJSON, *outFile, err)
	}
	defer runner.Close()

	verdict := runner.Evaluate(ctx, c, *modeFlag, *timeoutFlag)

	if *outFile != "" {
		raw, err := json.MarshalIndent(verdict, "", "  ")
		if err != nil {
			fmt.Fprintf(stderr, "deeprel verify: marshal verdict: %v\n", err)
			return schema.ExitError
		}
		if err := report.WriteFileChecked(*outFile, append(raw, '\n')); err != nil {
			fmt.Fprintf(stderr, "deeprel verify: write --out failed: %v\n", err)
			return schema.ExitError
		}
	}

	if err := writeOutput(stdout, *asJSON, verdict, func() []byte { return report.FormatVerdictText(verdict) }); err != nil {
		fmt.Fprintf(stderr, "deeprel verify: output write error: %v\n", err)
		return schema.ExitError
	}
	return verdict.ExitCode
}

func cmdShrink(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("shrink", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cassettePath := fs.String("cassette", "", "path to Cassette v1 or Schema 1 JSON file")
	targetFlag := fs.String("target", "", "target Go package directory, executable binary, or deeprel-target.json manifest")
	modeFlag := fs.String("mode", "", "target mode override (e.g. buggy or fixed)")
	maxIters := fs.Int("max-iters", shrink.DefaultMaxEvaluations, "maximum deterministic shrink evaluations")
	pinRules := fs.Bool("pin-rules", true, "pin initial failing violation rules during shrinking so setup steps cannot be swapped for unrelated failures")
	timeoutFlag := fs.Duration("timeout", sandbox.DefaultStepTimeout, "per-step subprocess timeout")
	outFile := fs.String("out", "", "path to write shrunk Cassette v1 JSON")
	exportS1 := fs.String("export-schema1", "", "optional path to export minimal fault-cassette Schema 1 JSON")
	asJSON := fs.Bool("json", false, "emit Verdict JSON (including shrink stats) to stdout")

	if err := fs.Parse(args); err != nil {
		return schema.ExitError
	}
	if fs.NArg() > 0 {
		return emitErrorVerdict(stdout, stderr, *asJSON, "", fmt.Errorf("unexpected positional arguments: %v", fs.Args()))
	}
	if *cassettePath == "" {
		return emitErrorVerdict(stdout, stderr, *asJSON, "", errors.New("shrink requires --cassette"))
	}

	c, err := loadCassetteFile(*cassettePath)
	if err != nil {
		return emitErrorVerdict(stdout, stderr, *asJSON, "", err)
	}
	targetPath := resolveTargetPath(*targetFlag, c)
	if targetPath == "" {
		return emitErrorVerdict(stdout, stderr, *asJSON, "", errors.New("shrink requires --target or cassette.target.path"))
	}

	runner, err := prepareRunner(ctx, targetPath)
	if err != nil {
		return emitErrorVerdict(stdout, stderr, *asJSON, "", err)
	}
	defer runner.Close()

	eval := func(evalCtx context.Context, steps []schema.Step) schema.Verdict {
		cand := *c
		cand.Steps = steps
		return runner.Evaluate(evalCtx, &cand, *modeFlag, *timeoutFlag)
	}

	sres, err := shrink.Minimize(ctx, c, eval, shrink.Options{
		MaxEvaluations:     *maxIters,
		DisableRulePinning: !*pinRules,
	})
	if err != nil {
		return emitErrorVerdict(stdout, stderr, *asJSON, "", err)
	}

	if *outFile != "" {
		raw, err := schema.MarshalCassette(sres.Cassette)
		if err != nil {
			fmt.Fprintf(stderr, "deeprel shrink: marshal shrunk cassette: %v\n", err)
			return schema.ExitError
		}
		if err := report.WriteFileChecked(*outFile, append(raw, '\n')); err != nil {
			fmt.Fprintf(stderr, "deeprel shrink: write --out failed: %v\n", err)
			return schema.ExitError
		}
	}

	if *exportS1 != "" {
		rawS1, err := schema.ExportSchema1(sres.Cassette)
		if err != nil {
			fmt.Fprintf(stderr, "deeprel shrink: export Schema 1: %v\n", err)
			return schema.ExitError
		}
		if err := report.WriteFileChecked(*exportS1, append(rawS1, '\n')); err != nil {
			fmt.Fprintf(stderr, "deeprel shrink: write --export-schema1 failed: %v\n", err)
			return schema.ExitError
		}
	}

	if err := writeOutput(stdout, *asJSON, sres.Verdict, func() []byte { return report.FormatVerdictText(sres.Verdict) }); err != nil {
		fmt.Fprintf(stderr, "deeprel shrink: output write error: %v\n", err)
		return schema.ExitError
	}
	return sres.Verdict.ExitCode
}

func cmdReplay(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("replay", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cassettePath := fs.String("cassette", "", "path to Cassette v1 or Schema 1 JSON file")
	targetFlag := fs.String("target", "", "target Go package directory, executable binary, or deeprel-target.json manifest")
	modeFlag := fs.String("mode", "", "target mode override (e.g. buggy or fixed)")
	timeoutFlag := fs.Duration("timeout", sandbox.DefaultStepTimeout, "per-step subprocess timeout")
	emitTest := fs.String("emit-test", "", "optional path to emit a compilable Go (*_test.go) or Rust (*.rs) regression test")
	testLang := fs.String("test-lang", "auto", "regression test language for --emit-test: auto, go, rust, or rust-tokio")
	testPkg := fs.String("test-pkg", "deeprel_regression_test", "Go package name for --emit-test")
	testName := fs.String("test-name", "", "test function name for --emit-test")
	exportS1 := fs.String("export-schema1", "", "optional path to export minimal fault-cassette Schema 1 JSON")
	outFile := fs.String("out", "", "optional path to write Verdict JSON")
	asJSON := fs.Bool("json", false, "emit Verdict JSON to stdout")

	if err := fs.Parse(args); err != nil {
		return schema.ExitError
	}
	if fs.NArg() > 0 {
		return emitErrorVerdict(stdout, stderr, *asJSON, *outFile, fmt.Errorf("unexpected positional arguments: %v", fs.Args()))
	}
	if *cassettePath == "" {
		return emitErrorVerdict(stdout, stderr, *asJSON, *outFile, errors.New("replay requires --cassette"))
	}

	c, err := loadCassetteFile(*cassettePath)
	if err != nil {
		return emitErrorVerdict(stdout, stderr, *asJSON, *outFile, err)
	}

	targetPath := resolveTargetPath(*targetFlag, c)
	if targetPath == "" {
		return emitErrorVerdict(stdout, stderr, *asJSON, *outFile, errors.New("replay requires --target or cassette.target.path"))
	}

	runner, err := prepareRunner(ctx, targetPath)
	if err != nil {
		return emitErrorVerdict(stdout, stderr, *asJSON, *outFile, err)
	}
	defer runner.Close()

	verdict := runner.Evaluate(ctx, c, *modeFlag, *timeoutFlag)

	if *exportS1 != "" {
		rawS1, err := schema.ExportSchema1(c)
		if err != nil {
			fmt.Fprintf(stderr, "deeprel replay: export Schema 1: %v\n", err)
			return schema.ExitError
		}
		if err := report.WriteFileChecked(*exportS1, append(rawS1, '\n')); err != nil {
			fmt.Fprintf(stderr, "deeprel replay: write --export-schema1 failed: %v\n", err)
			return schema.ExitError
		}
	}

	if *emitTest != "" {
		code, err := shrink.GenerateRegressionTest(c, *emitTest, shrink.TestGenOptions{
			PackageName:   *testPkg,
			TestName:      *testName,
			DefaultTarget: targetPath,
			DefaultMode:   *modeFlag,
			Lang:          *testLang,
		})
		if err != nil {
			fmt.Fprintf(stderr, "deeprel replay: emit regression test failed: %v\n", err)
			return schema.ExitError
		}
		if err := report.WriteFileChecked(*emitTest, code); err != nil {
			fmt.Fprintf(stderr, "deeprel replay: write --emit-test failed: %v\n", err)
			return schema.ExitError
		}
	}

	if *outFile != "" {
		raw, err := json.MarshalIndent(verdict, "", "  ")
		if err != nil {
			fmt.Fprintf(stderr, "deeprel replay: marshal verdict: %v\n", err)
			return schema.ExitError
		}
		if err := report.WriteFileChecked(*outFile, append(raw, '\n')); err != nil {
			fmt.Fprintf(stderr, "deeprel replay: write --out failed: %v\n", err)
			return schema.ExitError
		}
	}

	if err := writeOutput(stdout, *asJSON, verdict, func() []byte { return report.FormatVerdictText(verdict) }); err != nil {
		fmt.Fprintf(stderr, "deeprel replay: output write error: %v\n", err)
		return schema.ExitError
	}
	return verdict.ExitCode
}

func cmdFix(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("fix", flag.ContinueOnError)
	fs.SetOutput(stderr)
	targetDir := fs.String("target", "", "target Go package directory to harden")
	var cassettePaths stringList
	fs.Var(&cassettePaths, "cassette", "path to confirmed Cassette v1 / Schema 1 JSON file (repeatable)")
	providerName := fs.String("provider", "mock", "fixer provider: mock, openai, cli")
	openaiURL := fs.String("openai-url", "", "OpenAI-compatible base URL")
	openaiModel := fs.String("openai-model", "gpt-4o-mini", "OpenAI model name")
	openaiKeyEnv := fs.String("openai-key-env", "OPENAI_API_KEY", "environment variable holding API key")
	cliCmd := fs.String("cli-cmd", "", "external fixer command (space-separated argv, no shell)")
	testCmd := fs.String("test-cmd", "", "optional custom test command (space-separated argv, no shell)")
	modeFlag := fs.String("mode", "", "optional cassette mode override")
	maxIters := fs.Int("max-iters", fix.DefaultMaxIters, "maximum hardening iterations")
	dryRun := fs.Bool("dry-run", false, "verify patches in isolated copy without mutating target workspace")
	timeoutFlag := fs.Duration("timeout", sandbox.DefaultStepTimeout, "per-step sandbox timeout")
	outFile := fs.String("out", "", "optional path to write FixReport JSON")
	asJSON := fs.Bool("json", false, "emit FixReport JSON to stdout")

	if err := fs.Parse(args); err != nil {
		return schema.ExitError
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "deeprel fix: unexpected positional arguments: %v\n", fs.Args())
		return schema.ExitError
	}
	if *targetDir == "" || len(cassettePaths) == 0 {
		fmt.Fprintln(stderr, "deeprel fix: requires --target and at least one --cassette")
		return schema.ExitError
	}

	var cassettes []*schema.Cassette
	for _, p := range cassettePaths {
		c, err := loadCassetteFile(p)
		if err != nil {
			fmt.Fprintf(stderr, "deeprel fix: load cassette %q: %v\n", p, err)
			return schema.ExitError
		}
		cassettes = append(cassettes, c)
	}

	var provider fix.Fixer
	switch *providerName {
	case "mock":
		provider = &fix.MockFixer{}
	case "openai":
		if *openaiURL == "" {
			fmt.Fprintln(stderr, "deeprel fix: --provider openai requires --openai-url")
			return schema.ExitError
		}
		provider = &fix.OpenAIFixer{
			BaseURL: *openaiURL,
			APIKey:  os.Getenv(*openaiKeyEnv),
			Model:   *openaiModel,
		}
	case "cli":
		argv := strings.Fields(*cliCmd)
		if len(argv) == 0 {
			fmt.Fprintln(stderr, "deeprel fix: --provider cli requires --cli-cmd")
			return schema.ExitError
		}
		provider = &fix.CLIFixer{Command: argv}
	default:
		fmt.Fprintf(stderr, "deeprel fix: unknown provider %q\n", *providerName)
		return schema.ExitError
	}

	var customTestArgv []string
	if strings.TrimSpace(*testCmd) != "" {
		customTestArgv = strings.Fields(*testCmd)
	}

	rep, err := fix.Run(ctx, fix.Options{
		TargetDir:   *targetDir,
		Cassettes:   cassettes,
		Provider:    provider,
		MaxIters:    *maxIters,
		DryRun:      *dryRun,
		TestCmd:     customTestArgv,
		Mode:        *modeFlag,
		StepTimeout: *timeoutFlag,
	})
	if err != nil {
		fmt.Fprintf(stderr, "deeprel fix: %v\n", err)
		return schema.ExitError
	}

	if *outFile != "" {
		raw, err := json.MarshalIndent(rep, "", "  ")
		if err != nil {
			fmt.Fprintf(stderr, "deeprel fix: marshal report: %v\n", err)
			return schema.ExitError
		}
		if err := report.WriteFileChecked(*outFile, append(raw, '\n')); err != nil {
			fmt.Fprintf(stderr, "deeprel fix: write --out failed: %v\n", err)
			return schema.ExitError
		}
	}

	if err := writeOutput(stdout, *asJSON, rep, func() []byte { return report.FormatFixText(rep) }); err != nil {
		fmt.Fprintf(stderr, "deeprel fix: output write error: %v\n", err)
		return schema.ExitError
	}
	return rep.ExitCode
}

func cmdReport(_ context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("report", flag.ContinueOnError)
	fs.SetOutput(stderr)
	scanPath := fs.String("scan", "", "optional Stage 1 scan JSON file")
	var verdictPaths stringList
	fs.Var(&verdictPaths, "verdict", "Stage 2 Verdict JSON file (repeatable)")
	fixPath := fs.String("fix", "", "optional Stage 3 FixReport JSON file")
	outFile := fs.String("out", "", "optional path to write aggregated SummaryReport JSON")
	asJSON := fs.Bool("json", false, "emit SummaryReport JSON to stdout")

	if err := fs.Parse(args); err != nil {
		return schema.ExitError
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "deeprel report: unexpected positional arguments: %v\n", fs.Args())
		return schema.ExitError
	}

	var (
		scanRep  *schema.ScanReport
		verdicts []schema.Verdict
		fixRep   *schema.FixReport
	)

	if *scanPath != "" {
		raw, err := schema.ReadFileBounded(*scanPath, schema.MaxCassetteBytes)
		if err != nil {
			fmt.Fprintf(stderr, "deeprel report: read --scan: %v\n", err)
			return schema.ExitError
		}
		sr, err := schema.ParseScanReport(raw)
		if err != nil {
			fmt.Fprintf(stderr, "deeprel report: invalid --scan %q: %v\n", *scanPath, err)
			return schema.ExitError
		}
		scanRep = sr
	}

	for _, vp := range verdictPaths {
		raw, err := schema.ReadFileBounded(vp, schema.MaxCassetteBytes)
		if err != nil {
			fmt.Fprintf(stderr, "deeprel report: read --verdict %q: %v\n", vp, err)
			return schema.ExitError
		}
		v, err := schema.ParseVerdict(raw)
		if err != nil {
			fmt.Fprintf(stderr, "deeprel report: invalid --verdict %q: %v\n", vp, err)
			return schema.ExitError
		}
		verdicts = append(verdicts, *v)
	}

	if *fixPath != "" {
		raw, err := schema.ReadFileBounded(*fixPath, schema.MaxCassetteBytes)
		if err != nil {
			fmt.Fprintf(stderr, "deeprel report: read --fix: %v\n", err)
			return schema.ExitError
		}
		fr, err := schema.ParseFixReport(raw)
		if err != nil {
			fmt.Fprintf(stderr, "deeprel report: invalid --fix %q: %v\n", *fixPath, err)
			return schema.ExitError
		}
		fixRep = fr
	}

	agg := report.Aggregate(scanRep, verdicts, fixRep)

	if *outFile != "" {
		raw, err := json.MarshalIndent(agg, "", "  ")
		if err != nil {
			fmt.Fprintf(stderr, "deeprel report: marshal summary: %v\n", err)
			return schema.ExitError
		}
		if err := report.WriteFileChecked(*outFile, append(raw, '\n')); err != nil {
			fmt.Fprintf(stderr, "deeprel report: write --out failed: %v\n", err)
			return schema.ExitError
		}
	}

	if err := writeOutput(stdout, *asJSON, agg, func() []byte { return report.FormatSummaryText(agg) }); err != nil {
		fmt.Fprintf(stderr, "deeprel report: output write error: %v\n", err)
		return schema.ExitError
	}
	return agg.ExitCode
}

func loadCassetteFile(path string) (*schema.Cassette, error) {
	raw, err := schema.ReadFileBounded(path, schema.MaxCassetteBytes)
	if err != nil {
		return nil, fmt.Errorf("read cassette %q: %w", path, err)
	}
	return schema.ParseCassette(raw)
}

func loadCassetteOrScan(cassettePath, scanPath, candidateID string) (*schema.Cassette, error) {
	if cassettePath != "" {
		return loadCassetteFile(cassettePath)
	}
	if scanPath == "" {
		return nil, errors.New("verify requires --cassette or --scan")
	}
	raw, err := schema.ReadFileBounded(scanPath, schema.MaxCassetteBytes)
	if err != nil {
		return nil, fmt.Errorf("read scan file %q: %w", scanPath, err)
	}
	sr, err := schema.ParseScanReport(raw)
	if err != nil {
		return nil, fmt.Errorf("invalid Stage 1 scan report: %w", err)
	}

	var chosen *schema.Candidate
	for i := range sr.Candidates {
		c := &sr.Candidates[i]
		if candidateID != "" {
			if c.ID == candidateID {
				chosen = c
				break
			}
		} else if len(c.SuggestedSchedule) > 0 {
			chosen = c
			break
		}
	}
	if chosen == nil {
		return nil, errors.New("no matching candidate with a suggested_schedule found in scan report")
	}
	if len(chosen.SuggestedSchedule) == 0 {
		return nil, fmt.Errorf("candidate %q has no suggested_schedule", chosen.ID)
	}
	c := &schema.Cassette{
		Schema:      schema.SchemaVersion1,
		ID:          "cas-" + chosen.ID,
		CandidateID: chosen.ID,
		Oracle: &schema.OracleSpec{
			Invariant: chosen.Invariant,
		},
		Steps: chosen.SuggestedSchedule,
	}
	if err := schema.ValidateCassette(c); err != nil {
		return nil, fmt.Errorf("invalid candidate schedule: %w", err)
	}
	return c, nil
}

func resolveTargetPath(flagPath string, c *schema.Cassette) string {
	if flagPath != "" {
		return flagPath
	}
	if c != nil && c.Target != nil {
		return c.Target.Path
	}
	return ""
}

func writeOutput(stdout io.Writer, asJSON bool, payload any, textFn func() []byte) error {
	if asJSON {
		return report.WriteJSON(stdout, payload)
	}
	return report.WriteAll(stdout, textFn())
}

func emitErrorVerdict(stdout, stderr io.Writer, asJSON bool, outFile string, err error) int {
	v := schema.Verdict{
		Schema:      schema.SchemaVersion1,
		Kind:        "reliability-verdict",
		Status:      schema.StatusError,
		ExitCode:    schema.ExitError,
		ErrorDetail: err.Error(),
		Summary:     "error: " + err.Error(),
	}
	if outFile != "" {
		if raw, mErr := json.MarshalIndent(v, "", "  "); mErr == nil {
			_ = report.WriteFileChecked(outFile, append(raw, '\n'))
		}
	}
	if asJSON {
		if wErr := report.WriteJSON(stdout, v); wErr != nil {
			fmt.Fprintf(stderr, "deeprel: output write error: %v\n", wErr)
		}
	} else {
		fmt.Fprintf(stderr, "deeprel: %v\n", err)
	}
	return schema.ExitError
}
