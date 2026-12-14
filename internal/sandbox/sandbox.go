package sandbox

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/travisjeffery/deeprel/internal/fault"
	"github.com/travisjeffery/deeprel/internal/schema"
)

const (
	// DefaultStepTimeout bounds any single target subprocess execution.
	DefaultStepTimeout = 10 * time.Second
	// DefaultBuildTimeout bounds building a Go target directory once per session.
	DefaultBuildTimeout = 60 * time.Second
	// maxCapturedOutput bounds stdout/stderr captured per subprocess to protect memory.
	maxCapturedOutput = 256 << 10
)

// PreparedTarget holds a ready-to-execute local target binary and its cleanup hook.
type PreparedTarget struct {
	SourcePath string
	BinaryPath string
	cleanupDir string
}

// Close removes any temporary build directory created by PrepareTarget.
func (p *PreparedTarget) Close() error {
	if p == nil || p.cleanupDir == "" {
		return nil
	}
	err := os.RemoveAll(p.cleanupDir)
	p.cleanupDir = ""
	return err
}

// PrepareTarget resolves a target path (either a compiled executable or a Go main package directory).
// Go targets are built once offline (GOPROXY=off) into a private temporary directory.
func PrepareTarget(ctx context.Context, targetPath string) (*PreparedTarget, error) {
	if err := schema.ValidateTargetPath(targetPath); err != nil {
		return nil, fmt.Errorf("invalid target path: %w", err)
	}
	absPath, err := filepath.Abs(targetPath)
	if err != nil {
		return nil, fmt.Errorf("resolve target path: %w", err)
	}
	info, err := os.Stat(absPath)
	if err != nil {
		return nil, fmt.Errorf("stat target %q: %w", targetPath, err)
	}

	if !info.IsDir() {
		if info.Mode()&0o111 == 0 {
			return nil, fmt.Errorf("target file %q is not executable", targetPath)
		}
		return &PreparedTarget{
			SourcePath: absPath,
			BinaryPath: absPath,
		}, nil
	}

	buildDir, err := os.MkdirTemp("", "deeprel-bin-*")
	if err != nil {
		return nil, fmt.Errorf("create build temp dir: %w", err)
	}
	binPath := filepath.Join(buildDir, "target")

	buildCtx, cancel := context.WithTimeout(ctx, DefaultBuildTimeout)
	defer cancel()

	cmd := exec.CommandContext(buildCtx, "go", "build", "-buildvcs=false", "-o", binPath, ".")
	cmd.Dir = absPath
	cmd.Env = scrubbedBuildEnv(buildDir)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Run(); err != nil {
		_ = os.RemoveAll(buildDir)
		return nil, fmt.Errorf("build target %q failed: %w: %s", targetPath, err, strings.TrimSpace(out.String()))
	}

	return &PreparedTarget{
		SourcePath: absPath,
		BinaryPath: binPath,
		cleanupDir: buildDir,
	}, nil
}

// RunOptions configures a single isolated sandbox run of a cassette.
type RunOptions struct {
	Target      *PreparedTarget
	Mode        string // overrides cassette.Target.Mode if non-empty
	StepTimeout time.Duration
}

// RunResult captures the full outcome of an isolated sandbox run for deterministic oracle evaluation.
type RunResult struct {
	Observation   *schema.Observation
	FaultsApplied []schema.FaultEvent
	HarnessErr    error
	ErrorDetail   string
	Duration      time.Duration
}

type armedFault struct {
	stepIndex int
	step      schema.Step
}

// Execute runs a cassette inside a brand-new isolated temporary sandbox directory,
// executes real fault primitives, runs the explicit post-run observe step, and cleans up.
func Execute(ctx context.Context, c *schema.Cassette, opts RunOptions) RunResult {
	start := time.Now()
	finish := func(res RunResult) RunResult {
		res.Duration = time.Since(start)
		return res
	}

	if err := schema.ValidateCassette(c); err != nil {
		return finish(RunResult{
			HarnessErr:  err,
			ErrorDetail: fmt.Sprintf("invalid cassette: %v", err),
		})
	}
	if opts.Target == nil || opts.Target.BinaryPath == "" {
		return finish(RunResult{
			HarnessErr:  errors.New("missing prepared target"),
			ErrorDetail: "missing prepared target binary",
		})
	}

	mode := opts.Mode
	if mode == "" && c.Target != nil && c.Target.Mode != "" {
		mode = c.Target.Mode
	}
	if mode == "" {
		mode = "buggy"
	}
	var extraTargetArgs []string
	if c.Target != nil && len(c.Target.Args) > 0 {
		extraTargetArgs = append(extraTargetArgs, c.Target.Args...)
	}

	stepTimeout := opts.StepTimeout
	if stepTimeout <= 0 {
		stepTimeout = DefaultStepTimeout
	}

	rootDir, err := os.MkdirTemp("", "deeprel-sb-*")
	if err != nil {
		return finish(RunResult{
			HarnessErr:  err,
			ErrorDetail: fmt.Sprintf("create sandbox root: %v", err),
		})
	}

	stateDir := filepath.Join(rootDir, "state")
	runDir := filepath.Join(rootDir, "run")
	homeDir := filepath.Join(rootDir, "home")
	tmpDir := filepath.Join(rootDir, "tmp")

	var readOnlyDirs []string
	defer func() {
		for _, d := range readOnlyDirs {
			_ = os.Chmod(d, 0o755)
		}
		_ = os.Chmod(stateDir, 0o755)
		_ = os.RemoveAll(rootDir)
	}()

	for _, d := range []string{stateDir, runDir, homeDir, tmpDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			return finish(RunResult{
				HarnessErr:  err,
				ErrorDetail: fmt.Sprintf("create sandbox subdir: %v", err),
			})
		}
	}

	var (
		faultsApplied []schema.FaultEvent
		armed         *armedFault
		lastWorkStep  *schema.Step
		readOnlySet   = make(map[string]struct{})
		executedSteps int
	)

	armFault := func(stepIdx int, st schema.Step) {
		if armed != nil {
			faultsApplied = append(faultsApplied, schema.FaultEvent{
				StepIndex: armed.stepIndex,
				Kind:      armed.step.Kind,
				At:        armed.step.At,
				Path:      armed.step.Path,
				Triggered: false,
				Detail:    "superseded by subsequent armed fault step",
			})
		}
		armed = &armedFault{stepIndex: stepIdx, step: st}
	}

	// Expand reorder steps deterministically before execution while preserving fault event records.
	type scheduledItem struct {
		origIndex int
		step      schema.Step
	}
	schedule := make([]scheduledItem, 0, len(c.Steps))
	for i := 0; i < len(c.Steps); i++ {
		st := c.Steps[i]
		if st.Op == "fault" && st.Kind == fault.KindReorder {
			if i+2 < len(c.Steps) && c.Steps[i+1].Op != "fault" && c.Steps[i+2].Op != "fault" {
				faultsApplied = append(faultsApplied, schema.FaultEvent{
					StepIndex: i,
					Kind:      fault.KindReorder,
					Triggered: true,
					Detail:    fmt.Sprintf("reordered steps %d (%s) and %d (%s)", i+1, c.Steps[i+1].Op, i+2, c.Steps[i+2].Op),
				})
				schedule = append(schedule,
					scheduledItem{origIndex: i + 2, step: c.Steps[i+2]},
					scheduledItem{origIndex: i + 1, step: c.Steps[i+1]},
				)
				i += 2
				continue
			}
			faultsApplied = append(faultsApplied, schema.FaultEvent{
				StepIndex: i,
				Kind:      fault.KindReorder,
				Triggered: false,
				Detail:    "no adjacent pair of workload steps to reorder",
			})
			continue
		}
		schedule = append(schedule, scheduledItem{origIndex: i, step: st})
	}

	runWorkloadStep := func(stepIdx int, st schema.Step, activeFault *armedFault) (schema.FaultEvent, bool, error) {
		executedSteps++
		if executedSteps > schema.MaxCassetteSteps {
			return schema.FaultEvent{}, false, fmt.Errorf("expanded step count exceeds maximum (%d)", schema.MaxCassetteSteps)
		}
		sr, err := execSubprocess(ctx, subprocessConfig{
			BinaryPath:      opts.Target.BinaryPath,
			Mode:            mode,
			ExtraTargetArgs: extraTargetArgs,
			Step:            st,
			StateDir:        stateDir,
			RunDir:          runDir,
			HomeDir:         homeDir,
			TmpDir:          tmpDir,
			Seed:            c.Seed,
			Timeout:         stepTimeout,
			Armed:           activeFault,
		})
		if err != nil {
			return schema.FaultEvent{}, false, err
		}

		// A panic or traceback in stderr is ALWAYS a harness error — NEVER confirmed!
		if sig := detectCrashSignature(sr.Stderr); sig != "" {
			return schema.FaultEvent{}, false, fmt.Errorf("step %d (%s) emitted crash/traceback (%s): %s", stepIdx, st.Op, sig, trimPreview(sr.Stderr))
		}

		var ev schema.FaultEvent
		hasEv := false
		if activeFault != nil {
			hasEv = true
			ev = schema.FaultEvent{
				StepIndex: activeFault.stepIndex,
				Kind:      activeFault.step.Kind,
				At:        activeFault.step.At,
				Path:      activeFault.step.Path,
				Triggered: sr.FaultTriggered,
				Detail:    sr.FaultDetail,
			}

			switch activeFault.step.Kind {
			case fault.KindSIGKILL, fault.KindPartialWrite:
				if sr.FaultTriggered {
					if !sr.KilledBySIGKILL {
						return ev, true, fmt.Errorf("step %d (%s) armed %s did not terminate via SIGKILL (exit=%d)", stepIdx, st.Op, activeFault.step.Kind, sr.ExitCode)
					}
					return ev, true, nil
				}
			case fault.KindTimeout:
				if sr.FaultTriggered && sr.TimedOut {
					return ev, true, nil
				}
			case fault.KindFailpoint, fault.KindClosedPipe:
				if sr.FaultTriggered {
					// Fatal signals and unexpected timeouts MUST still fail closed as harness errors (exit 2),
					// NEVER proceeding to observe / confirmed!
					if sr.TimedOut {
						return ev, true, fmt.Errorf("step %d (%s) timed out unexpectedly after %s activation", stepIdx, st.Op, activeFault.step.Kind)
					}
					if sr.KilledBySIGKILL || sr.Signal != 0 {
						return ev, true, fmt.Errorf("step %d (%s) terminated unexpectedly by signal %v after %s activation", stepIdx, st.Op, sr.Signal, activeFault.step.Kind)
					}
					// Clean normal exit (exit 0 or non-zero exit status without crash/signal) is allowed.
					return ev, true, nil
				}
			}
		}

		if sr.TimedOut {
			return ev, hasEv, fmt.Errorf("step %d (%s) timed out unexpectedly", stepIdx, st.Op)
		}
		if sr.KilledBySIGKILL || sr.Signal != 0 {
			return ev, hasEv, fmt.Errorf("step %d (%s) terminated unexpectedly by signal %v", stepIdx, st.Op, sr.Signal)
		}
		if sr.ExitCode != 0 {
			if len(readOnlySet) > 0 && strings.Contains(strings.ToLower(sr.Stderr), "permission denied") {
				return ev, hasEv, nil
			}
			return ev, hasEv, fmt.Errorf("step %d (%s) exited with code %d before oracle evaluation: %s", stepIdx, st.Op, sr.ExitCode, trimPreview(sr.Stderr))
		}
		return ev, hasEv, nil
	}

	for _, item := range schedule {
		st := item.step
		idx := item.origIndex

		if st.Op == "fault" {
			if !fault.ValidKind(st.Kind) {
				err := fmt.Errorf("step %d: unknown fault kind %q", idx, st.Kind)
				return finish(RunResult{HarnessErr: err, ErrorDetail: err.Error(), FaultsApplied: faultsApplied})
			}

			switch st.Kind {
			case fault.KindTruncate:
				if err := fault.InjectTruncate(stateDir, st.Path, st.Bytes); err != nil {
					return finish(RunResult{HarnessErr: err, ErrorDetail: err.Error(), FaultsApplied: faultsApplied})
				}
				faultsApplied = append(faultsApplied, schema.FaultEvent{
					StepIndex: idx,
					Kind:      fault.KindTruncate,
					Path:      st.Path,
					Triggered: true,
					Detail:    fmt.Sprintf("truncated %s to %d bytes", st.Path, st.Bytes),
				})

			case fault.KindPartialWrite:
				if st.At == "" && st.Path != "" {
					if st.Value != "" {
						if err := fault.InjectTornAppend(stateDir, st.Path, st.Value); err != nil {
							return finish(RunResult{HarnessErr: err, ErrorDetail: err.Error(), FaultsApplied: faultsApplied})
						}
						faultsApplied = append(faultsApplied, schema.FaultEvent{
							StepIndex: idx,
							Kind:      fault.KindPartialWrite,
							Path:      st.Path,
							Triggered: true,
							Detail:    fmt.Sprintf("appended %d torn byte(s) to %s", len(st.Value), st.Path),
						})
					} else {
						if err := fault.InjectTruncate(stateDir, st.Path, st.Bytes); err != nil {
							return finish(RunResult{HarnessErr: err, ErrorDetail: err.Error(), FaultsApplied: faultsApplied})
						}
						faultsApplied = append(faultsApplied, schema.FaultEvent{
							StepIndex: idx,
							Kind:      fault.KindPartialWrite,
							Path:      st.Path,
							Triggered: true,
							Detail:    fmt.Sprintf("injected on-disk partial write (%d bytes) to %s", st.Bytes, st.Path),
						})
					}
				} else {
					armFault(idx, st)
				}

			case fault.KindOverwrite:
				payload, err := fault.DecodeOverwritePayload(st.Hex, st.Base64)
				if err != nil {
					return finish(RunResult{HarnessErr: err, ErrorDetail: err.Error(), FaultsApplied: faultsApplied})
				}
				if err := fault.InjectOverwrite(stateDir, st.Path, st.Offset, payload); err != nil {
					return finish(RunResult{HarnessErr: err, ErrorDetail: err.Error(), FaultsApplied: faultsApplied})
				}
				faultsApplied = append(faultsApplied, schema.FaultEvent{
					StepIndex: idx,
					Kind:      fault.KindOverwrite,
					Path:      st.Path,
					Triggered: true,
					Detail:    fmt.Sprintf("overwrote %d byte(s) in %s at offset %d", len(payload), st.Path, st.Offset),
				})

			case fault.KindBitflip:
				mask, err := fault.ParseBitflipMask(st.Mask)
				if err != nil {
					return finish(RunResult{HarnessErr: err, ErrorDetail: err.Error(), FaultsApplied: faultsApplied})
				}
				before, after, err := fault.InjectBitflip(stateDir, st.Path, st.Offset, mask)
				if err != nil {
					return finish(RunResult{HarnessErr: err, ErrorDetail: err.Error(), FaultsApplied: faultsApplied})
				}
				faultsApplied = append(faultsApplied, schema.FaultEvent{
					StepIndex: idx,
					Kind:      fault.KindBitflip,
					Path:      st.Path,
					Triggered: true,
					Detail:    fmt.Sprintf("flipped bits in %s at offset %d (mask=0x%02x, 0x%02x->0x%02x)", st.Path, st.Offset, mask, before, after),
				})

			case fault.KindStaleSocket:
				if _, err := fault.InjectStaleSocket(stateDir, st.Path); err != nil {
					return finish(RunResult{HarnessErr: err, ErrorDetail: err.Error(), FaultsApplied: faultsApplied})
				}
				faultsApplied = append(faultsApplied, schema.FaultEvent{
					StepIndex: idx,
					Kind:      fault.KindStaleSocket,
					Path:      st.Path,
					Triggered: true,
					Detail:    fmt.Sprintf("created stale unix socket at %s", st.Path),
				})

			case fault.KindStaleLock:
				if _, err := fault.InjectStaleLock(stateDir, st.Path, st.Value); err != nil {
					return finish(RunResult{HarnessErr: err, ErrorDetail: err.Error(), FaultsApplied: faultsApplied})
				}
				faultsApplied = append(faultsApplied, schema.FaultEvent{
					StepIndex: idx,
					Kind:      fault.KindStaleLock,
					Path:      st.Path,
					Triggered: true,
					Detail:    fmt.Sprintf("created stale lockfile at %s", st.Path),
				})

			case fault.KindReadOnlyDir:
				ro, err := fault.InjectReadOnlyDir(stateDir, st.Path)
				if err != nil {
					return finish(RunResult{HarnessErr: err, ErrorDetail: err.Error(), FaultsApplied: faultsApplied})
				}
				readOnlyDirs = append(readOnlyDirs, ro)
				readOnlySet[ro] = struct{}{}
				faultsApplied = append(faultsApplied, schema.FaultEvent{
					StepIndex: idx,
					Kind:      fault.KindReadOnlyDir,
					Path:      st.Path,
					Triggered: true,
					Detail:    "marked sandbox directory read-only (0555)",
				})

			case fault.KindWritableDir:
				resolved, err := fault.ResolveInsideDir(stateDir, st.Path)
				if err != nil {
					return finish(RunResult{HarnessErr: err, ErrorDetail: err.Error(), FaultsApplied: faultsApplied})
				}
				if err := fault.RestoreWritableDir(stateDir, st.Path); err != nil {
					return finish(RunResult{HarnessErr: err, ErrorDetail: err.Error(), FaultsApplied: faultsApplied})
				}
				delete(readOnlySet, resolved)
				faultsApplied = append(faultsApplied, schema.FaultEvent{
					StepIndex: idx,
					Kind:      fault.KindWritableDir,
					Path:      st.Path,
					Triggered: true,
					Detail:    "restored sandbox directory writable (0755)",
				})

			case fault.KindDuplicate:
				if lastWorkStep == nil {
					faultsApplied = append(faultsApplied, schema.FaultEvent{
						StepIndex: idx,
						Kind:      fault.KindDuplicate,
						Triggered: false,
						Detail:    "no prior workload step to duplicate",
					})
					continue
				}
				reps := st.Count
				if reps <= 0 {
					reps = 1
				}
				dupStep := *lastWorkStep
				for r := 0; r < reps; r++ {
					var curArmed *armedFault
					if armed != nil {
						curArmed = armed
						armed = nil
					}
					ev, hasEv, err := runWorkloadStep(idx, dupStep, curArmed)
					if hasEv {
						faultsApplied = append(faultsApplied, ev)
					}
					if err != nil {
						return finish(RunResult{HarnessErr: err, ErrorDetail: err.Error(), FaultsApplied: faultsApplied})
					}
				}
				faultsApplied = append(faultsApplied, schema.FaultEvent{
					StepIndex: idx,
					Kind:      fault.KindDuplicate,
					Triggered: true,
					Detail:    fmt.Sprintf("replayed %s %d extra time(s)", dupStep.Op, reps),
				})

			case fault.KindSIGKILL, fault.KindFailpoint, fault.KindClosedPipe, fault.KindTimeout:
				armFault(idx, st)

			default:
				err := fmt.Errorf("step %d: fault kind %q requires a declarative target manifest adapter", idx, st.Kind)
				return finish(RunResult{HarnessErr: err, ErrorDetail: err.Error(), FaultsApplied: faultsApplied})
			}
			continue
		}

		// Regular workload step.
		curArmed := armed
		armed = nil
		ev, hasEv, err := runWorkloadStep(idx, st, curArmed)
		if hasEv {
			faultsApplied = append(faultsApplied, ev)
		}
		if err != nil {
			return finish(RunResult{HarnessErr: err, ErrorDetail: err.Error(), FaultsApplied: faultsApplied})
		}
		copied := st
		lastWorkStep = &copied
	}

	// If an armed fault was never paired with a following workload step, record it as untriggered.
	if armed != nil {
		faultsApplied = append(faultsApplied, schema.FaultEvent{
			StepIndex: armed.stepIndex,
			Kind:      armed.step.Kind,
			At:        armed.step.At,
			Path:      armed.step.Path,
			Triggered: false,
			Detail:    "armed fault had no subsequent workload step",
		})
	}

	// Explicit post-run observe step (never armed with faults).
	obsPath := filepath.Join(runDir, "observation.json")
	obsRes, err := execSubprocess(ctx, subprocessConfig{
		BinaryPath:      opts.Target.BinaryPath,
		Mode:            mode,
		ExtraTargetArgs: extraTargetArgs,
		Step:            schema.Step{Op: "observe"},
		StateDir:        stateDir,
		RunDir:          runDir,
		HomeDir:         homeDir,
		TmpDir:          tmpDir,
		ObservationFile: obsPath,
		Seed:            c.Seed,
		Timeout:         stepTimeout,
	})
	if err != nil {
		return finish(RunResult{HarnessErr: err, ErrorDetail: err.Error(), FaultsApplied: faultsApplied})
	}
	if sig := detectCrashSignature(obsRes.Stderr); sig != "" {
		err := fmt.Errorf("observe step emitted crash/traceback (%s): %s", sig, trimPreview(obsRes.Stderr))
		return finish(RunResult{HarnessErr: err, ErrorDetail: err.Error(), FaultsApplied: faultsApplied})
	}
	if obsRes.TimedOut {
		err := errors.New("observe step timed out")
		return finish(RunResult{HarnessErr: err, ErrorDetail: err.Error(), FaultsApplied: faultsApplied})
	}
	if obsRes.Signal != 0 || obsRes.ExitCode != 0 {
		err := fmt.Errorf("observe step failed (exit=%d signal=%v): %s", obsRes.ExitCode, obsRes.Signal, trimPreview(obsRes.Stderr))
		return finish(RunResult{HarnessErr: err, ErrorDetail: err.Error(), FaultsApplied: faultsApplied})
	}

	rawObs, err := schema.ReadFileBounded(obsPath, schema.MaxObsBytes)
	if err != nil {
		err := fmt.Errorf("read post-run observation file: %w", err)
		return finish(RunResult{HarnessErr: err, ErrorDetail: err.Error(), FaultsApplied: faultsApplied})
	}
	obs, err := schema.ParseObservation(rawObs)
	if err != nil {
		return finish(RunResult{HarnessErr: err, ErrorDetail: err.Error(), FaultsApplied: faultsApplied})
	}

	return finish(RunResult{
		Observation:   obs,
		FaultsApplied: faultsApplied,
	})
}

type subprocessConfig struct {
	BinaryPath      string
	Mode            string
	ExtraTargetArgs []string
	Step            schema.Step
	StateDir        string
	RunDir          string
	HomeDir         string
	TmpDir          string
	ObservationFile string
	Seed            int64
	Timeout         time.Duration
	Armed           *armedFault
}

type subprocessResult struct {
	ExitCode        int
	Signal          syscall.Signal
	KilledBySIGKILL bool
	TimedOut        bool
	FaultTriggered  bool
	FaultDetail     string
	Stdout          string
	Stderr          string
}

func execSubprocess(ctx context.Context, cfg subprocessConfig) (subprocessResult, error) {
	timeout := cfg.Timeout
	if cfg.Armed != nil && cfg.Armed.step.Kind == fault.KindTimeout && cfg.Armed.step.TimeoutMS > 0 {
		timeout = time.Duration(cfg.Armed.step.TimeoutMS) * time.Millisecond
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	args := []string{
		"--mode", cfg.Mode,
		"--op", cfg.Step.Op,
	}
	if cfg.Step.Key != "" {
		args = append(args, "--key", cfg.Step.Key)
	}
	if cfg.Step.Value != "" {
		args = append(args, "--value", cfg.Step.Value)
	}
	if cfg.Step.Generation != 0 {
		args = append(args, "--generation", strconv.FormatInt(cfg.Step.Generation, 10))
	}
	if cfg.Step.Path != "" {
		args = append(args, "--path", cfg.Step.Path)
	}
	if cfg.Step.Bytes > 0 {
		args = append(args, "--bytes", strconv.Itoa(cfg.Step.Bytes))
	}
	if cfg.Step.Count > 0 {
		args = append(args, "--count", strconv.Itoa(cfg.Step.Count))
	}
	if len(cfg.Step.Args) > 0 {
		keys := make([]string, 0, len(cfg.Step.Args))
		for k := range cfg.Step.Args {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			args = append(args, "--arg", k+"="+cfg.Step.Args[k])
		}
	}
	args = append(args, cfg.ExtraTargetArgs...)

	cmd := exec.Command(cfg.BinaryPath, args...)
	cmd.Dir = cfg.StateDir
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}

	env := scrubbedRunEnv(cfg)

	var (
		notifyR, notifyW *os.File
		ackR, ackW       *os.File
		brokenW          *os.File
		extraFiles       []*os.File
	)
	closeParents := func() {
		for _, f := range []*os.File{notifyR, notifyW, ackR, ackW, brokenW} {
			if f != nil {
				_ = f.Close()
			}
		}
	}

	if cfg.Armed != nil {
		var err error
		notifyR, notifyW, err = os.Pipe()
		if err != nil {
			closeParents()
			return subprocessResult{}, fmt.Errorf("create notify pipe: %w", err)
		}
		ackR, ackW, err = os.Pipe()
		if err != nil {
			closeParents()
			return subprocessResult{}, fmt.Errorf("create ack pipe: %w", err)
		}
		extraFiles = append(extraFiles, notifyW, ackR)
		env = append(env,
			fault.EnvFailpoint+"="+cfg.Armed.step.At,
			fault.EnvFailpointAction+"="+cfg.Armed.step.Kind,
			fault.EnvNotifyFD+"=3",
			fault.EnvAckFD+"=4",
		)
		if cfg.Armed.step.Bytes > 0 {
			env = append(env, fault.EnvFailpointBytes+"="+strconv.Itoa(cfg.Armed.step.Bytes))
		}
		if cfg.Armed.step.Kind == fault.KindClosedPipe {
			brokenW, err = fault.MakeBrokenPipe()
			if err != nil {
				closeParents()
				return subprocessResult{}, err
			}
			extraFiles = append(extraFiles, brokenW)
			env = append(env, fault.EnvBrokenPipeFD+"=5")
		}
	}

	cmd.Env = env
	cmd.ExtraFiles = extraFiles

	stdoutBuf := &limitedBuffer{max: maxCapturedOutput}
	stderrBuf := &limitedBuffer{max: maxCapturedOutput}
	cmd.Stdout = stdoutBuf
	cmd.Stderr = stderrBuf

	if err := cmd.Start(); err != nil {
		closeParents()
		return subprocessResult{}, fmt.Errorf("start target subprocess: %w", err)
	}

	// Close child-side pipe ends in parent immediately after fork/exec.
	if notifyW != nil {
		_ = notifyW.Close()
		notifyW = nil
	}
	if ackR != nil {
		_ = ackR.Close()
		ackR = nil
	}
	if brokenW != nil {
		_ = brokenW.Close()
		brokenW = nil
	}

	var (
		mu             sync.Mutex
		faultTriggered bool
		faultDetail    string
		timedOut       bool
	)

	// Monitor failpoint notify pipe if armed.
	var fpDone chan struct{}
	if notifyR != nil {
		fpDone = make(chan struct{})
		go func() {
			defer close(fpDone)
			defer notifyR.Close()
			scanner := bufio.NewScanner(notifyR)
			if !scanner.Scan() {
				return
			}
			line := strings.TrimSpace(scanner.Text())
			if !strings.HasPrefix(line, "HIT:") {
				return
			}
			hitName := strings.TrimPrefix(line, "HIT:")
			mu.Lock()
			faultTriggered = true
			faultDetail = fmt.Sprintf("failpoint %q triggered (%s)", hitName, cfg.Armed.step.Kind)
			mu.Unlock()

			switch cfg.Armed.step.Kind {
			case fault.KindSIGKILL, fault.KindPartialWrite:
				_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
				if ackW != nil {
					_ = ackW.Close()
					ackW = nil
				}
			case fault.KindTimeout:
				// Hold ackW silent so runCtx deadline deterministically kills the process group.
			default:
				if ackW != nil {
					_, _ = io.WriteString(ackW, "ACK\n")
					_ = ackW.Close()
					ackW = nil
				}
			}
		}()
	}

	// Enforce hard process-group kill on context timeout/cancellation.
	waitCh := make(chan error, 1)
	go func() {
		waitCh <- cmd.Wait()
	}()

	var (
		waitErr        error
		parentCanceled error
	)
	select {
	case waitErr = <-waitCh:
	case <-runCtx.Done():
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		waitErr = <-waitCh
		if ctx.Err() != nil {
			parentCanceled = ctx.Err()
		} else {
			mu.Lock()
			timedOut = true
			if cfg.Armed != nil && cfg.Armed.step.Kind == fault.KindTimeout && !faultTriggered {
				faultTriggered = true
				faultDetail = fmt.Sprintf("controlled timeout after %dms", cfg.Armed.step.TimeoutMS)
			}
			mu.Unlock()
		}
	}

	if fpDone != nil {
		<-fpDone
	}
	if ackW != nil {
		_ = ackW.Close()
	}
	if parentCanceled != nil {
		return subprocessResult{}, fmt.Errorf("subprocess canceled by parent context: %w", parentCanceled)
	}

	mu.Lock()
	res := subprocessResult{
		TimedOut:       timedOut,
		FaultTriggered: faultTriggered,
		FaultDetail:    faultDetail,
		Stdout:         stdoutBuf.String(),
		Stderr:         stderrBuf.String(),
	}
	mu.Unlock()

	if waitErr != nil {
		var exitErr *exec.ExitError
		if errors.As(waitErr, &exitErr) {
			if ws, ok := exitErr.Sys().(syscall.WaitStatus); ok {
				if ws.Signaled() {
					res.Signal = ws.Signal()
					res.KilledBySIGKILL = ws.Signal() == syscall.SIGKILL
					res.ExitCode = 128 + int(ws.Signal())
				} else {
					res.ExitCode = ws.ExitStatus()
				}
			} else {
				res.ExitCode = exitErr.ExitCode()
			}
		} else {
			return res, fmt.Errorf("wait target subprocess: %w", waitErr)
		}
	}

	return res, nil
}

func scrubbedBuildEnv(tmpDir string) []string {
	allow := []string{"PATH", "HOME", "GOCACHE", "GOPATH", "GOMODCACHE", "GOROOT", "GOOS", "GOARCH"}
	env := make([]string, 0, len(allow)+4)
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
	)
	return env
}

func scrubbedRunEnv(cfg subprocessConfig) []string {
	pathVal := "/usr/local/bin:/usr/bin:/bin"
	if p := os.Getenv("PATH"); p != "" {
		pathVal = p
	}
	env := []string{
		"PATH=" + pathVal,
		"HOME=" + cfg.HomeDir,
		"TMPDIR=" + cfg.TmpDir,
		"DEEPREL_STATE_DIR=" + cfg.StateDir,
		"DEEPREL_CONTROL_DIR=" + cfg.RunDir,
		"DEEPREL_SEED=" + strconv.FormatInt(cfg.Seed, 10),
		"DEEPREL_NO_NETWORK=1",
	}
	if cfg.ObservationFile != "" {
		env = append(env, "DEEPREL_OBSERVATION_FILE="+cfg.ObservationFile)
	}
	return env
}

var crashSignatures = []string{
	"panic:",
	"panicked at",
	"RUST_BACKTRACE",
	"stack backtrace:",
	"fatal error:",
	"runtime error:",
	"Traceback (most recent call last):",
	"SIGSEGV",
	"SIGABRT",
	"segmentation fault",
}

func detectCrashSignature(stderr string) string {
	for _, sig := range crashSignatures {
		if strings.Contains(stderr, sig) {
			return sig
		}
	}
	return ""
}

func trimPreview(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 400 {
		return s[:400] + "..."
	}
	return s
}

type limitedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
	max int
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	rem := l.max - l.buf.Len()
	if rem > 0 {
		if len(p) > rem {
			_, _ = l.buf.Write(p[:rem])
		} else {
			_, _ = l.buf.Write(p)
		}
	}
	return len(p), nil
}

func (l *limitedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.String()
}
