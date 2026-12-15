package target

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/travisjeffery/deeprel/internal/fault"
	"github.com/travisjeffery/deeprel/internal/oracle"
	"github.com/travisjeffery/deeprel/internal/sandbox"
	"github.com/travisjeffery/deeprel/internal/schema"
)

const (
	defaultReadyTimeout           = 5 * time.Second
	defaultShutdownTimeout        = 1500 * time.Millisecond
	defaultControlledTO           = 250 * time.Millisecond
	maxCapturedOutput             = 256 << 10
	maxHTTPResponseBytes          = 1 << 20
	maxFailedTestOutputLines      = 32
	maxFailedTestOutputLineBytes  = 512
	maxFailedTestOutputTotalBytes = 4096
)

// RunOptions configures a single isolated generic-target sandbox execution.
type RunOptions struct {
	Mode        string
	StepTimeout time.Duration
}

type armedFault struct {
	stepIndex int
	step      schema.Step
}

type runTracker struct {
	stepsExecuted           int
	anyFaultTriggered       bool
	pendingOnDiskRecovery   bool
	pendingClusterFaultStep bool
	recoveryFailed          bool
	recoveryReason          string
	postFaultFailures       int
	postFaultCrashes        int
	epipeRuns               int
	epipeSilentZeroExits    int
	epipeNonZeroExits       int
	epipeSignaledSIGPIPE    int
	timeoutFaults           int
	httpRequests            int
	http5xxCount            int
	httpStatusMismatches    int
	testsRun                int
	testsPassed             int
	testsFailed             int
	failedTests             []string
	failedTestOutput        []string
	failedTestOutputBytes   int
	ackedKeys               map[string]float64
	inDoubtKeys             map[string]float64
	hasAckedNumeric         bool
	hasInDoubtNumeric       bool
	leakedProcesses         int
	clusterNodesStarted     int
	clusterSigkills         int
	proxySocketsSevered     int64
	proxyConnsBlocked       int64
	proxyConnsDropped       int64
	proxyDelayedOps         int64
	proxyLeakedConns        int64
	externalFaultEvents     []schema.FaultEvent
}

type managedHTTPServer struct {
	cmd       *exec.Cmd
	pgid      int
	waitCh    chan error
	stdoutBuf *limitedBuffer
	stderrBuf *limitedBuffer
	done      bool
	exitErr   error
}

// Execute runs a cassette against a prepared declarative TargetManifest inside a brand-new
// isolated sandbox directory, applies real fault primitives, enforces strict process-group cleanup,
// and emits a deterministic Observation for oracle evaluation.
func Execute(ctx context.Context, prepared *Prepared, c *schema.Cassette, opts RunOptions) sandbox.RunResult {
	start := time.Now()
	finish := func(res sandbox.RunResult) sandbox.RunResult {
		res.Duration = time.Since(start)
		return res
	}

	if err := schema.ValidateCassette(c); err != nil {
		return finish(sandbox.RunResult{
			HarnessErr:  err,
			ErrorDetail: fmt.Sprintf("invalid cassette: %v", err),
		})
	}
	if prepared == nil || prepared.Manifest == nil {
		err := errors.New("missing prepared target manifest")
		return finish(sandbox.RunResult{HarnessErr: err, ErrorDetail: err.Error()})
	}
	m := prepared.Manifest

	mode := opts.Mode
	if mode == "" && c.Target != nil && c.Target.Mode != "" {
		mode = c.Target.Mode
	}
	if mode == "" {
		if _, ok := m.Modes["buggy"]; ok {
			mode = "buggy"
		}
	}

	stepTimeout := opts.StepTimeout
	if stepTimeout <= 0 {
		stepTimeout = sandbox.DefaultStepTimeout
	}

	// Short prefix keeps Unix socket paths well below the Linux 108-byte sun_path limit.
	rootDir, err := os.MkdirTemp("", "dr-sb-*")
	if err != nil {
		return finish(sandbox.RunResult{
			HarnessErr:  err,
			ErrorDetail: fmt.Sprintf("create sandbox root: %v", err),
		})
	}
	stateDir := filepath.Join(rootDir, "s")
	runDir := filepath.Join(rootDir, "r")
	homeDir := filepath.Join(rootDir, "h")
	tmpDir := filepath.Join(rootDir, "t")
	faultEventsPath := filepath.Join(runDir, "fault-events.jsonl")

	var (
		readOnlyDirs []string
		activeServer *managedHTTPServer
		httpClient   *http.Client
		clusterRT    *clusterRuntime
	)
	tracker := &runTracker{
		ackedKeys:   make(map[string]float64),
		inDoubtKeys: make(map[string]float64),
	}

	defer func() {
		if clusterRT != nil {
			_ = clusterRT.teardown(tracker, false, true)
			clusterRT = nil
		}
		if activeServer != nil {
			if leaked := stopHTTPServer(activeServer, shutdownDuration(m), true); leaked {
				tracker.leakedProcesses++
			}
			activeServer = nil
		}
		if httpClient != nil {
			httpClient.CloseIdleConnections()
		}
		for _, d := range readOnlyDirs {
			_ = os.Chmod(d, 0o755)
		}
		_ = os.Chmod(stateDir, 0o755)
		_ = os.RemoveAll(rootDir)
	}()

	for _, d := range []string{stateDir, runDir, homeDir, tmpDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			return finish(sandbox.RunResult{
				HarnessErr:  err,
				ErrorDetail: fmt.Sprintf("create sandbox subdir: %v", err),
			})
		}
	}

	port := 0
	var healthURL, baseURL string
	var unixSocketFull string
	if m.SocketPath != "" {
		resolvedSock, err := fault.ResolveInsideDir(stateDir, m.SocketPath)
		if err != nil {
			return finish(sandbox.RunResult{HarnessErr: err, ErrorDetail: err.Error()})
		}
		unixSocketFull = resolvedSock
	}
	var lockFull string
	if m.LockPath != "" {
		resolvedLock, err := fault.ResolveInsideDir(stateDir, m.LockPath)
		if err != nil {
			return finish(sandbox.RunResult{HarnessErr: err, ErrorDetail: err.Error()})
		}
		lockFull = resolvedLock
	}

	if m.Adapter == schema.TargetAdapterHTTP {
		needsPort := strings.Contains(m.HTTP.HealthURL, "${PORT}") ||
			strings.Contains(m.HTTP.HealthURL, "${ADDR}") ||
			strings.Contains(m.HTTP.BaseURL, "${PORT}") ||
			strings.Contains(m.HTTP.BaseURL, "${ADDR}")
		if !needsPort {
			for _, tok := range m.Command {
				if strings.Contains(tok, "${PORT}") || strings.Contains(tok, "${ADDR}") {
					needsPort = true
					break
				}
			}
		}
		if !needsPort {
			for _, v := range m.Env {
				if strings.Contains(v, "${PORT}") || strings.Contains(v, "${ADDR}") {
					needsPort = true
					break
				}
			}
		}
		if needsPort {
			p, err := allocateLoopbackPort()
			if err != nil {
				return finish(sandbox.RunResult{HarnessErr: err, ErrorDetail: err.Error()})
			}
			port = p
		}
		urlVars := map[string]string{
			"PORT": strconv.Itoa(port),
			"ADDR": fmt.Sprintf("127.0.0.1:%d", port),
		}
		healthURL = expandString(m.HTTP.HealthURL, urlVars)
		if err := schema.ValidateLoopbackHTTPURL(healthURL, unixSocketFull != ""); err != nil {
			return finish(sandbox.RunResult{HarnessErr: err, ErrorDetail: err.Error()})
		}
		if m.HTTP.BaseURL != "" {
			baseURL = expandString(m.HTTP.BaseURL, urlVars)
		} else {
			derived, err := deriveBaseURL(healthURL)
			if err != nil {
				return finish(sandbox.RunResult{HarnessErr: err, ErrorDetail: err.Error()})
			}
			baseURL = derived
		}
		if err := schema.ValidateLoopbackHTTPURL(baseURL, unixSocketFull != ""); err != nil {
			return finish(sandbox.RunResult{HarnessErr: err, ErrorDetail: err.Error()})
		}
	}

	if m.Adapter == schema.TargetAdapterCluster {
		var cErr error
		clusterRT, cErr = newClusterRuntime(prepared, mode, c.Seed, stateDir, runDir, homeDir, tmpDir, faultEventsPath)
		if cErr != nil {
			return finish(sandbox.RunResult{HarnessErr: cErr, ErrorDetail: cErr.Error()})
		}
	}

	baseVars := func() map[string]string {
		v := map[string]string{
			"STATE_DIR":   stateDir,
			"RUN_DIR":     runDir,
			"HOME":        homeDir,
			"TMPDIR":      tmpDir,
			"WORKDIR":     prepared.WorkDir,
			"BIN":         prepared.BinaryPath,
			"PORT":        strconv.Itoa(port),
			"ADDR":        fmt.Sprintf("127.0.0.1:%d", port),
			"BASE_URL":    baseURL,
			"HEALTH_URL":  healthURL,
			"SOCKET_PATH": unixSocketFull,
			"LOCK_PATH":   lockFull,
			"MODE":        mode,
		}
		if clusterRT != nil {
			return clusterRT.clusterVars(v)
		}
		return v
	}

	if m.Adapter == schema.TargetAdapterHTTP {
		httpClient = buildIsolatedHTTPClient(unixSocketFull)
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

	ensureHTTPServer := func() error {
		if activeServer != nil {
			if !activeServer.done {
				select {
				case err := <-activeServer.waitCh:
					activeServer.done = true
					activeServer.exitErr = err
				default:
					return nil
				}
			}
			// Previous server exited unexpectedly; reap process group and check for crashes before clearing.
			srv := activeServer
			activeServer = nil
			if !reapProcessGroup(srv.pgid) {
				tracker.leakedProcesses++
			}
			stderr := srv.stderrBuf.String()
			stdout := srv.stdoutBuf.String()
			if sig := detectCrashSignature(stderr + "\n" + stdout); sig != "" {
				if tracker.anyFaultTriggered {
					recordPostFaultCrash(tracker, fmt.Sprintf("http server crashed after fault (%s): %s", sig, trimPreview(stderr)))
				} else {
					return fmt.Errorf("http server emitted crash/traceback (%s): %s", sig, trimPreview(stderr))
				}
			}
		}

		vars := baseVars()
		srv, err := startManagedHTTPServer(ctx, prepared, mode, vars, stateDir, runDir, homeDir, tmpDir, c.Seed, faultEventsPath)
		if err != nil {
			return err
		}
		readyTimeout := defaultReadyTimeout
		if m.HTTP.ReadyTimeoutMS > 0 {
			readyTimeout = time.Duration(m.HTTP.ReadyTimeoutMS) * time.Millisecond
		}
		probeHeaders := make(map[string]string, len(m.HTTP.Headers))
		for k, v := range m.HTTP.Headers {
			probeHeaders[k] = expandString(v, vars)
		}
		readyErr := waitForHTTPReady(ctx, srv, httpClient, healthURL, probeHeaders, readyTimeout)
		if readyErr != nil {
			stderr := srv.stderrBuf.String()
			stdout := srv.stdoutBuf.String()
			combined := strings.TrimSpace(stderr)
			if combined == "" {
				combined = strings.TrimSpace(stdout)
			}
			if leaked := stopHTTPServer(srv, shutdownDuration(m), true); leaked {
				tracker.leakedProcesses++
			}
			// Parent cancel and CLI usage errors ALWAYS fail closed (exit 2), even post-fault.
			if ctx.Err() != nil {
				return fmt.Errorf("http server startup canceled: %w", ctx.Err())
			}
			if detectUsageError(stderr, extractExitCode(srv.exitErr)) {
				return fmt.Errorf("http server usage/flag error: %s", trimPreview(stderr))
			}
			if sig := detectCrashSignature(stderr + "\n" + stdout); sig != "" {
				if tracker.anyFaultTriggered {
					tracker.pendingOnDiskRecovery = false
					recordPostFaultCrash(tracker, fmt.Sprintf("http server crashed during post-fault startup (%s): %s", sig, trimPreview(combined)))
					return nil
				}
				return fmt.Errorf("http server crashed during startup (%s): %s", sig, trimPreview(combined))
			}
			if srv.done && isSignaledExit(srv.exitErr) {
				if tracker.anyFaultTriggered {
					tracker.pendingOnDiskRecovery = false
					recordPostFaultCrash(tracker, fmt.Sprintf("http server terminated by signal during post-fault startup (%v): %s", srv.exitErr, trimPreview(combined)))
					return nil
				}
				return fmt.Errorf("http server terminated by signal during startup: %v: %s", srv.exitErr, trimPreview(combined))
			}
			if tracker.anyFaultTriggered {
				tracker.pendingOnDiskRecovery = false
				tracker.recoveryFailed = true
				tracker.postFaultFailures++
				if tracker.recoveryReason == "" {
					if combined != "" {
						tracker.recoveryReason = fmt.Sprintf("%v (%s)", readyErr, trimPreview(combined))
					} else {
						tracker.recoveryReason = readyErr.Error()
					}
				}
				return nil
			}
			return fmt.Errorf("http server failed baseline startup: %w (%s)", readyErr, trimPreview(combined))
		}
		activeServer = srv
		return nil
	}

	runWorkloadStep := func(stepIdx int, st schema.Step, activeFault *armedFault) (schema.FaultEvent, bool, error) {
		executedSteps++
		if executedSteps > schema.MaxCassetteSteps {
			return schema.FaultEvent{}, false, fmt.Errorf("expanded step count exceeds maximum (%d)", schema.MaxCassetteSteps)
		}

		if st.Op == "noop" {
			if activeFault != nil {
				return schema.FaultEvent{
					StepIndex: activeFault.stepIndex,
					Kind:      activeFault.step.Kind,
					At:        activeFault.step.At,
					Path:      activeFault.step.Path,
					Triggered: false,
					Detail:    "noop step did not trigger armed fault",
				}, true, nil
			}
			return schema.FaultEvent{}, false, nil
		}

		switch m.Adapter {
		case schema.TargetAdapterCLI:
			return runCLIStep(ctx, prepared, mode, c, st, stepIdx, activeFault, baseVars(), stateDir, runDir, homeDir, tmpDir, faultEventsPath, stepTimeout, readOnlySet, tracker)
		case schema.TargetAdapterHTTP:
			return runHTTPStep(ctx, prepared, st, stepIdx, activeFault, baseVars(), httpClient, healthURL, baseURL, stepTimeout, &activeServer, ensureHTTPServer, tracker)
		case schema.TargetAdapterGoTest:
			return runGoTestStep(ctx, prepared, mode, c, st, stepIdx, activeFault, baseVars(), stateDir, runDir, homeDir, tmpDir, faultEventsPath, stepTimeout, readOnlySet, tracker)
		case schema.TargetAdapterRustTest:
			return runRustTestStep(ctx, prepared, mode, c, st, stepIdx, activeFault, baseVars(), stateDir, runDir, homeDir, tmpDir, faultEventsPath, stepTimeout, readOnlySet, tracker)
		case schema.TargetAdapterCluster:
			return clusterRT.runClusterStep(ctx, st, stepIdx, activeFault, baseVars(), stepTimeout, readOnlySet, &faultsApplied, tracker)
		default:
			return schema.FaultEvent{}, false, fmt.Errorf("unsupported adapter %q", m.Adapter)
		}
	}

	drainExternalFaults := func() {
		if len(tracker.externalFaultEvents) > 0 {
			faultsApplied = append(faultsApplied, tracker.externalFaultEvents...)
			tracker.externalFaultEvents = nil
		}
	}

	execRegularStep := func(stepIdx int, st schema.Step) error {
		curArmed := armed
		armed = nil
		ev, hasEv, err := runWorkloadStep(stepIdx, st, curArmed)
		if hasEv {
			faultsApplied = append(faultsApplied, ev)
		}
		drainExternalFaults()
		if err != nil {
			return err
		}
		if st.Op != "noop" && st.Op != "start" && st.Op != "stop" && st.Op != "restart" && !isClusterControlOp(st.Op) {
			copied := st
			lastWorkStep = &copied
		}
		return nil
	}

	for i := 0; i < len(c.Steps); i++ {
		st := c.Steps[i]
		idx := i

		if st.Op == "fault" {
			if !fault.ValidKind(st.Kind) {
				err := fmt.Errorf("step %d: unknown fault kind %q", idx, st.Kind)
				return finish(sandbox.RunResult{HarnessErr: err, ErrorDetail: err.Error(), FaultsApplied: faultsApplied})
			}

			switch st.Kind {
			case fault.KindReorder:
				if i+2 < len(c.Steps) && c.Steps[i+1].Op != "fault" && c.Steps[i+2].Op != "fault" {
					tracker.anyFaultTriggered = true
					faultsApplied = append(faultsApplied, schema.FaultEvent{
						StepIndex: idx,
						Kind:      fault.KindReorder,
						Triggered: true,
						Detail:    fmt.Sprintf("reordered steps %d (%s) and %d (%s)", i+1, c.Steps[i+1].Op, i+2, c.Steps[i+2].Op),
					})
					if err := execRegularStep(i+2, c.Steps[i+2]); err != nil {
						return finish(sandbox.RunResult{HarnessErr: err, ErrorDetail: err.Error(), FaultsApplied: faultsApplied})
					}
					if err := execRegularStep(i+1, c.Steps[i+1]); err != nil {
						return finish(sandbox.RunResult{HarnessErr: err, ErrorDetail: err.Error(), FaultsApplied: faultsApplied})
					}
					i += 2
				} else {
					faultsApplied = append(faultsApplied, schema.FaultEvent{
						StepIndex: idx,
						Kind:      fault.KindReorder,
						Triggered: false,
						Detail:    "no adjacent pair of workload steps to reorder",
					})
				}
				continue

			case fault.KindTruncate:
				relPath := st.Path
				if relPath == "" && len(m.StateFiles) > 0 {
					relPath = m.StateFiles[0].Path
				}
				if err := fault.InjectTruncate(stateDir, relPath, st.Bytes); err != nil {
					return finish(sandbox.RunResult{HarnessErr: err, ErrorDetail: err.Error(), FaultsApplied: faultsApplied})
				}
				tracker.anyFaultTriggered = true
				tracker.pendingOnDiskRecovery = true
				faultsApplied = append(faultsApplied, schema.FaultEvent{
					StepIndex: idx,
					Kind:      fault.KindTruncate,
					Path:      relPath,
					Triggered: true,
					Detail:    fmt.Sprintf("truncated %s to %d bytes", relPath, st.Bytes),
				})

			case fault.KindPartialWrite:
				if st.At == "" {
					relPath := st.Path
					if relPath == "" && len(m.StateFiles) > 0 {
						relPath = m.StateFiles[0].Path
					}
					if relPath == "" {
						err := fmt.Errorf("step %d: partial_write requires path or failpoint at", idx)
						return finish(sandbox.RunResult{HarnessErr: err, ErrorDetail: err.Error(), FaultsApplied: faultsApplied})
					}
					if st.Value != "" {
						if err := fault.InjectTornAppend(stateDir, relPath, st.Value); err != nil {
							return finish(sandbox.RunResult{HarnessErr: err, ErrorDetail: err.Error(), FaultsApplied: faultsApplied})
						}
						tracker.anyFaultTriggered = true
						tracker.pendingOnDiskRecovery = true
						faultsApplied = append(faultsApplied, schema.FaultEvent{
							StepIndex: idx,
							Kind:      fault.KindPartialWrite,
							Path:      relPath,
							Triggered: true,
							Detail:    fmt.Sprintf("appended %d torn byte(s) to %s", len(st.Value), relPath),
						})
					} else {
						if err := fault.InjectTruncate(stateDir, relPath, st.Bytes); err != nil {
							return finish(sandbox.RunResult{HarnessErr: err, ErrorDetail: err.Error(), FaultsApplied: faultsApplied})
						}
						tracker.anyFaultTriggered = true
						tracker.pendingOnDiskRecovery = true
						faultsApplied = append(faultsApplied, schema.FaultEvent{
							StepIndex: idx,
							Kind:      fault.KindPartialWrite,
							Path:      relPath,
							Triggered: true,
							Detail:    fmt.Sprintf("injected on-disk partial write (%d bytes) to %s", st.Bytes, relPath),
						})
					}
				} else {
					armFault(idx, st)
				}

			case fault.KindOverwrite:
				relPath := st.Path
				if relPath == "" && len(m.StateFiles) > 0 {
					relPath = m.StateFiles[0].Path
				}
				payload, err := fault.DecodeOverwritePayload(st.Hex, st.Base64)
				if err != nil {
					return finish(sandbox.RunResult{HarnessErr: err, ErrorDetail: err.Error(), FaultsApplied: faultsApplied})
				}
				if err := fault.InjectOverwrite(stateDir, relPath, st.Offset, payload); err != nil {
					return finish(sandbox.RunResult{HarnessErr: err, ErrorDetail: err.Error(), FaultsApplied: faultsApplied})
				}
				tracker.anyFaultTriggered = true
				tracker.pendingOnDiskRecovery = true
				faultsApplied = append(faultsApplied, schema.FaultEvent{
					StepIndex: idx,
					Kind:      fault.KindOverwrite,
					Path:      relPath,
					Triggered: true,
					Detail:    fmt.Sprintf("overwrote %d byte(s) in %s at offset %d", len(payload), relPath, st.Offset),
				})

			case fault.KindBitflip:
				relPath := st.Path
				if relPath == "" && len(m.StateFiles) > 0 {
					relPath = m.StateFiles[0].Path
				}
				mask, err := fault.ParseBitflipMask(st.Mask)
				if err != nil {
					return finish(sandbox.RunResult{HarnessErr: err, ErrorDetail: err.Error(), FaultsApplied: faultsApplied})
				}
				before, after, err := fault.InjectBitflip(stateDir, relPath, st.Offset, mask)
				if err != nil {
					return finish(sandbox.RunResult{HarnessErr: err, ErrorDetail: err.Error(), FaultsApplied: faultsApplied})
				}
				tracker.anyFaultTriggered = true
				tracker.pendingOnDiskRecovery = true
				faultsApplied = append(faultsApplied, schema.FaultEvent{
					StepIndex: idx,
					Kind:      fault.KindBitflip,
					Path:      relPath,
					Triggered: true,
					Detail:    fmt.Sprintf("flipped bits in %s at offset %d (mask=0x%02x, 0x%02x->0x%02x)", relPath, st.Offset, mask, before, after),
				})

			case fault.KindStaleSocket:
				relPath := st.Path
				if relPath == "" {
					relPath = m.SocketPath
				}
				if _, err := fault.InjectStaleSocket(stateDir, relPath); err != nil {
					return finish(sandbox.RunResult{HarnessErr: err, ErrorDetail: err.Error(), FaultsApplied: faultsApplied})
				}
				tracker.anyFaultTriggered = true
				tracker.pendingOnDiskRecovery = true
				faultsApplied = append(faultsApplied, schema.FaultEvent{
					StepIndex: idx,
					Kind:      fault.KindStaleSocket,
					Path:      relPath,
					Triggered: true,
					Detail:    fmt.Sprintf("created stale unix socket at %s", relPath),
				})

			case fault.KindStaleLock:
				relPath := st.Path
				if relPath == "" {
					relPath = m.LockPath
				}
				if _, err := fault.InjectStaleLock(stateDir, relPath, st.Value); err != nil {
					return finish(sandbox.RunResult{HarnessErr: err, ErrorDetail: err.Error(), FaultsApplied: faultsApplied})
				}
				tracker.anyFaultTriggered = true
				tracker.pendingOnDiskRecovery = true
				faultsApplied = append(faultsApplied, schema.FaultEvent{
					StepIndex: idx,
					Kind:      fault.KindStaleLock,
					Path:      relPath,
					Triggered: true,
					Detail:    fmt.Sprintf("created stale lockfile at %s", relPath),
				})

			case fault.KindReadOnlyDir:
				ro, err := fault.InjectReadOnlyDir(stateDir, st.Path)
				if err != nil {
					return finish(sandbox.RunResult{HarnessErr: err, ErrorDetail: err.Error(), FaultsApplied: faultsApplied})
				}
				readOnlyDirs = append(readOnlyDirs, ro)
				readOnlySet[ro] = struct{}{}
				tracker.anyFaultTriggered = true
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
					return finish(sandbox.RunResult{HarnessErr: err, ErrorDetail: err.Error(), FaultsApplied: faultsApplied})
				}
				if err := fault.RestoreWritableDir(stateDir, st.Path); err != nil {
					return finish(sandbox.RunResult{HarnessErr: err, ErrorDetail: err.Error(), FaultsApplied: faultsApplied})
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
				tracker.anyFaultTriggered = true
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
					drainExternalFaults()
					if err != nil {
						return finish(sandbox.RunResult{HarnessErr: err, ErrorDetail: err.Error(), FaultsApplied: faultsApplied})
					}
				}
				faultsApplied = append(faultsApplied, schema.FaultEvent{
					StepIndex: idx,
					Kind:      fault.KindDuplicate,
					Triggered: true,
					Detail:    fmt.Sprintf("replayed %s %d extra time(s)", dupStep.Op, reps),
				})

			case fault.KindSIGKILL:
				if m.Adapter == schema.TargetAdapterHTTP && st.At == "" {
					if activeServer == nil {
						faultsApplied = append(faultsApplied, schema.FaultEvent{
							StepIndex: idx,
							Kind:      fault.KindSIGKILL,
							Triggered: false,
							Detail:    "no running HTTP server to SIGKILL",
						})
						continue
					}
					killed, leaked, crashErr := sigkillHTTPServer(activeServer)
					if leaked {
						tracker.leakedProcesses++
					}
					activeServer = nil
					if crashErr != nil {
						if tracker.anyFaultTriggered {
							recordPostFaultCrash(tracker, crashErr.Error())
						} else {
							return finish(sandbox.RunResult{HarnessErr: crashErr, ErrorDetail: crashErr.Error(), FaultsApplied: faultsApplied})
						}
					}
					if killed {
						tracker.anyFaultTriggered = true
					}
					detail := "sent SIGKILL to managed HTTP server process group"
					if !killed {
						detail = "managed HTTP server had already exited before SIGKILL"
					}
					faultsApplied = append(faultsApplied, schema.FaultEvent{
						StepIndex: idx,
						Kind:      fault.KindSIGKILL,
						Triggered: killed,
						Detail:    detail,
					})
				} else {
					armFault(idx, st)
				}

			case fault.KindFailpoint, fault.KindClosedPipe, fault.KindTimeout:
				armFault(idx, st)

			case fault.KindSIGKILLNode, fault.KindIsolateNode, fault.KindBlockPair, fault.KindDropNextConn, fault.KindDelay, fault.KindHealAll:
				if m.Adapter != schema.TargetAdapterCluster || clusterRT == nil {
					err := fmt.Errorf("step %d: fault kind %q is only supported by adapter %q", idx, st.Kind, schema.TargetAdapterCluster)
					return finish(sandbox.RunResult{HarnessErr: err, ErrorDetail: err.Error(), FaultsApplied: faultsApplied})
				}
				if err := clusterRT.execClusterFault(st.Kind, st, idx, &faultsApplied, tracker); err != nil {
					return finish(sandbox.RunResult{HarnessErr: err, ErrorDetail: err.Error(), FaultsApplied: faultsApplied})
				}

			case fault.KindHTTPTimeout, fault.KindHTTPRedirect, fault.KindHTTPBodyDrop,
				fault.KindSQLError, fault.KindSQLLockTimeout, fault.KindSQLStaleTx,
				fault.KindCtxCancel, fault.KindCtxDeadline:
				armFault(idx, st)
			}
			continue
		}

		// Regular workload step.
		if err := execRegularStep(idx, st); err != nil {
			return finish(sandbox.RunResult{HarnessErr: err, ErrorDetail: err.Error(), FaultsApplied: faultsApplied})
		}
	}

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

	// Cleanly stop any managed cluster nodes and close L4 TCP chaos proxy before observing state.
	if clusterRT != nil {
		clusterRT.syncProxyFaults(faultsApplied, tracker)
		if err := clusterRT.teardown(tracker, true, false); err != nil {
			return finish(sandbox.RunResult{HarnessErr: err, ErrorDetail: err.Error(), FaultsApplied: faultsApplied})
		}
	}

	// Cleanly stop any managed HTTP server before inspecting durable state files.
	if activeServer != nil {
		srv := activeServer
		activeServer = nil
		if leaked := stopHTTPServer(srv, shutdownDuration(m), false); leaked {
			tracker.leakedProcesses++
		}
		stderr := srv.stderrBuf.String()
		stdout := srv.stdoutBuf.String()
		if sig := detectCrashSignature(stderr + "\n" + stdout); sig != "" {
			if tracker.anyFaultTriggered {
				recordPostFaultCrash(tracker, fmt.Sprintf("http server crashed during post-fault teardown (%s): %s", sig, trimPreview(stderr)))
			} else {
				err := fmt.Errorf("http server emitted crash/traceback (%s): %s", sig, trimPreview(stderr))
				return finish(sandbox.RunResult{HarnessErr: err, ErrorDetail: err.Error(), FaultsApplied: faultsApplied})
			}
		}
	}
	if m.Adapter == schema.TargetAdapterHTTP {
		if httpRecs, _ := readNewFaultEvents(faultEventsPath, 0); len(httpRecs) > 0 {
			for _, rec := range httpRecs {
				tracker.anyFaultTriggered = true
				faultsApplied = append(faultsApplied, schema.FaultEvent{
					StepIndex: -1,
					Kind:      rec.Kind,
					At:        rec.At,
					Triggered: true,
					Detail:    rec.Detail,
				})
			}
		}
	}

	// Build deterministic post-run Observation (plus optional custom observe_cmd).
	obs, err := buildObservation(ctx, prepared, mode, c, stateDir, runDir, homeDir, tmpDir, faultEventsPath, baseVars(), stepTimeout, tracker, faultsApplied, clusterRT)
	if err != nil {
		return finish(sandbox.RunResult{HarnessErr: err, ErrorDetail: err.Error(), FaultsApplied: faultsApplied})
	}

	return finish(sandbox.RunResult{
		Observation:   obs,
		FaultsApplied: faultsApplied,
	})
}

func runCLIStep(
	ctx context.Context,
	prepared *Prepared,
	mode string,
	c *schema.Cassette,
	st schema.Step,
	stepIdx int,
	activeFault *armedFault,
	bVars map[string]string,
	stateDir, runDir, homeDir, tmpDir, faultEventsPath string,
	stepTimeout time.Duration,
	readOnlySet map[string]struct{},
	tracker *runTracker,
) (schema.FaultEvent, bool, error) {
	m := prepared.Manifest
	if st.Op == "restart" {
		if _, hasTpl := m.StepTemplates["restart"]; !hasTpl {
			if activeFault != nil {
				return schema.FaultEvent{
					StepIndex: activeFault.stepIndex,
					Kind:      activeFault.step.Kind,
					At:        activeFault.step.At,
					Path:      activeFault.step.Path,
					Triggered: false,
					Detail:    "restart boundary had no command to trigger armed fault",
				}, true, nil
			}
			return schema.FaultEvent{}, false, nil
		}
	}

	vars := stepVars(bVars, st)
	argv := buildCLIArgv(prepared, mode, st, vars)
	if len(argv) == 0 {
		return schema.FaultEvent{}, false, errors.New("cli target resolved empty argv")
	}

	beforeOffset := fileSizeOrZero(faultEventsPath)
	env := buildTargetEnv(prepared, mode, vars, stateDir, runDir, homeDir, tmpDir, c.Seed, &st, "", faultEventsPath)
	sr, err := execManagedSubprocess(ctx, managedExecConfig{
		Argv:    argv,
		Dir:     stateDir,
		Env:     env,
		Timeout: stepTimeout,
		Armed:   activeFault,
	})
	if err != nil {
		return schema.FaultEvent{}, false, err
	}
	if sr.Leaked {
		tracker.leakedProcesses++
	}
	newRecs, _ := readNewFaultEvents(faultEventsPath, beforeOffset)
	svcEv, svcHasEv := applyRecordedServiceFaultEvents(stepIdx, activeFault, sr, newRecs, tracker)
	tracker.stepsExecuted++
	tracker.pendingOnDiskRecovery = false

	// Driver/CLI usage errors ALWAYS fail closed (exit 2), even post-fault.
	if detectUsageError(sr.Stderr, sr.ExitCode) {
		return schema.FaultEvent{}, false, fmt.Errorf("step %d (%s) usage/flag error: %s", stepIdx, st.Op, trimPreview(sr.Stderr))
	}
	// Pre-fault crash/traceback ALWAYS fails closed (exit 2); post-fault recovery crashes
	// feed into target_contract recovery_failed (exit 1) so shrink can minimize them.
	if sig := detectCrashSignature(sr.Stderr); sig != "" {
		faultActive := tracker.anyFaultTriggered || (activeFault != nil && sr.FaultTriggered) || (svcHasEv && svcEv.Triggered)
		if !faultActive {
			return schema.FaultEvent{}, false, fmt.Errorf("step %d (%s) emitted crash/traceback (%s): %s", stepIdx, st.Op, sig, trimPreview(sr.Stderr))
		}
		ev := svcEv
		hasEv := svcHasEv
		if !hasEv && activeFault != nil {
			hasEv = true
			ev = schema.FaultEvent{
				StepIndex: activeFault.stepIndex,
				Kind:      activeFault.step.Kind,
				At:        activeFault.step.At,
				Path:      activeFault.step.Path,
				Triggered: sr.FaultTriggered,
				Detail:    sr.FaultDetail,
			}
			if sr.FaultTriggered {
				tracker.anyFaultTriggered = true
			}
		}
		recordPostFaultCrash(tracker, fmt.Sprintf("step %d (%s) crashed after fault (%s): %s", stepIdx, st.Op, sig, trimPreview(sr.Stderr)))
		return ev, hasEv, nil
	}

	ev := svcEv
	hasEv := svcHasEv
	if activeFault != nil && !fault.IsServiceFaultKind(activeFault.step.Kind) {
		hasEv = true
		ev = schema.FaultEvent{
			StepIndex: activeFault.stepIndex,
			Kind:      activeFault.step.Kind,
			At:        activeFault.step.At,
			Path:      activeFault.step.Path,
			Triggered: sr.FaultTriggered,
			Detail:    sr.FaultDetail,
		}
		if sr.FaultTriggered {
			tracker.anyFaultTriggered = true
		}

		switch activeFault.step.Kind {
		case fault.KindSIGKILL, fault.KindPartialWrite:
			if sr.FaultTriggered {
				if !sr.KilledBySIGKILL {
					return ev, true, fmt.Errorf("step %d (%s) armed %s did not terminate via SIGKILL (exit=%d)", stepIdx, st.Op, activeFault.step.Kind, sr.ExitCode)
				}
				recordInDoubtStep(tracker, st)
				return ev, true, nil
			}
		case fault.KindTimeout:
			if sr.FaultTriggered && sr.TimedOut {
				tracker.timeoutFaults++
				recordInDoubtStep(tracker, st)
				return ev, true, nil
			}
		case fault.KindFailpoint:
			if sr.FaultTriggered {
				if sr.TimedOut {
					return ev, true, fmt.Errorf("step %d (%s) timed out unexpectedly after failpoint activation", stepIdx, st.Op)
				}
				if sr.KilledBySIGKILL || sr.Signal != 0 {
					return ev, true, fmt.Errorf("step %d (%s) terminated unexpectedly by signal %v after failpoint activation", stepIdx, st.Op, sr.Signal)
				}
				recordInDoubtStep(tracker, st)
				return ev, true, nil
			}
		case fault.KindClosedPipe:
			if sr.FaultTriggered {
				if sr.TimedOut {
					return ev, true, fmt.Errorf("step %d (%s) timed out unexpectedly after closed_pipe activation", stepIdx, st.Op)
				}
				tracker.epipeRuns++
				if sr.Signal != 0 {
					if sr.Signal == syscall.SIGPIPE && activeFault.step.At == "" {
						tracker.epipeSignaledSIGPIPE++
						recordInDoubtStep(tracker, st)
						return ev, true, nil
					}
					return ev, true, fmt.Errorf("step %d (%s) terminated unexpectedly by signal %v after closed_pipe", stepIdx, st.Op, sr.Signal)
				}
				if sr.ExitCode == 0 {
					tracker.epipeSilentZeroExits++
				} else {
					tracker.epipeNonZeroExits++
				}
				recordInDoubtStep(tracker, st)
				return ev, true, nil
			}
		}
	}

	if sr.TimedOut {
		return ev, hasEv, fmt.Errorf("step %d (%s) timed out unexpectedly", stepIdx, st.Op)
	}
	if sr.KilledBySIGKILL || sr.Signal != 0 {
		if tracker.anyFaultTriggered && !sr.KilledBySIGKILL {
			recordPostFaultCrash(tracker, fmt.Sprintf("step %d (%s) terminated by signal %v after fault: %s", stepIdx, st.Op, sr.Signal, trimPreview(sr.Stderr)))
			return ev, hasEv, nil
		}
		return ev, hasEv, fmt.Errorf("step %d (%s) terminated unexpectedly by signal %v", stepIdx, st.Op, sr.Signal)
	}
	if sr.ExitCode != 0 {
		if len(readOnlySet) > 0 && strings.Contains(strings.ToLower(sr.Stderr), "permission denied") {
			return ev, hasEv, nil
		}
		if tracker.anyFaultTriggered {
			tracker.postFaultFailures++
			tracker.recoveryFailed = true
			if tracker.recoveryReason == "" {
				detail := trimPreview(sr.Stderr)
				if detail == "" {
					detail = fmt.Sprintf("step %d (%s) exited with code %d", stepIdx, st.Op, sr.ExitCode)
				}
				tracker.recoveryReason = detail
			}
			return ev, hasEv, nil
		}
		return ev, hasEv, fmt.Errorf("step %d (%s) exited with code %d before any fault: %s", stepIdx, st.Op, sr.ExitCode, trimPreview(sr.Stderr))
	}

	recordAckedStep(tracker, st)
	return ev, hasEv, nil
}

func runHTTPStep(
	ctx context.Context,
	prepared *Prepared,
	st schema.Step,
	stepIdx int,
	activeFault *armedFault,
	bVars map[string]string,
	client *http.Client,
	healthURL, baseURL string,
	stepTimeout time.Duration,
	activeServer **managedHTTPServer,
	ensureServer func() error,
	tracker *runTracker,
) (schema.FaultEvent, bool, error) {
	m := prepared.Manifest

	switch st.Op {
	case "start":
		tracker.stepsExecuted++
		tracker.pendingOnDiskRecovery = false
		if err := ensureServer(); err != nil {
			return schema.FaultEvent{}, false, err
		}
		if activeFault != nil {
			return schema.FaultEvent{
				StepIndex: activeFault.stepIndex,
				Kind:      activeFault.step.Kind,
				At:        activeFault.step.At,
				Triggered: false,
				Detail:    "start step did not trigger armed fault",
			}, true, nil
		}
		return schema.FaultEvent{}, false, nil

	case "stop":
		if *activeServer != nil {
			srv := *activeServer
			*activeServer = nil
			if leaked := stopHTTPServer(srv, shutdownDuration(m), false); leaked {
				tracker.leakedProcesses++
			}
			stderr := srv.stderrBuf.String()
			stdout := srv.stdoutBuf.String()
			if sig := detectCrashSignature(stderr + "\n" + stdout); sig != "" {
				if tracker.anyFaultTriggered {
					recordPostFaultCrash(tracker, fmt.Sprintf("http server crashed during post-fault stop (%s): %s", sig, trimPreview(stderr)))
				} else {
					return schema.FaultEvent{}, false, fmt.Errorf("http server emitted crash/traceback during stop (%s): %s", sig, trimPreview(stderr))
				}
			}
		}
		if activeFault != nil {
			return schema.FaultEvent{
				StepIndex: activeFault.stepIndex,
				Kind:      activeFault.step.Kind,
				At:        activeFault.step.At,
				Path:      activeFault.step.Path,
				Triggered: false,
				Detail:    "stop step did not trigger armed fault",
			}, true, nil
		}
		return schema.FaultEvent{}, false, nil

	case "restart":
		tracker.stepsExecuted++
		tracker.pendingOnDiskRecovery = false
		if *activeServer != nil {
			srv := *activeServer
			*activeServer = nil
			if leaked := stopHTTPServer(srv, shutdownDuration(m), false); leaked {
				tracker.leakedProcesses++
			}
			stderr := srv.stderrBuf.String()
			stdout := srv.stdoutBuf.String()
			if sig := detectCrashSignature(stderr + "\n" + stdout); sig != "" {
				if tracker.anyFaultTriggered {
					recordPostFaultCrash(tracker, fmt.Sprintf("http server crashed during post-fault restart teardown (%s): %s", sig, trimPreview(stderr)))
				} else {
					return schema.FaultEvent{}, false, fmt.Errorf("http server emitted crash/traceback during restart teardown (%s): %s", sig, trimPreview(stderr))
				}
			}
		}
		if err := ensureServer(); err != nil {
			return schema.FaultEvent{}, false, err
		}
		if activeFault != nil {
			return schema.FaultEvent{
				StepIndex: activeFault.stepIndex,
				Kind:      activeFault.step.Kind,
				At:        activeFault.step.At,
				Path:      activeFault.step.Path,
				Triggered: false,
				Detail:    "restart step did not trigger armed fault",
			}, true, nil
		}
		return schema.FaultEvent{}, false, nil
	}

	// If a prior post-fault start/restart already recorded recovery failure, do not mask it with a transport error.
	if tracker.recoveryFailed && *activeServer == nil {
		tracker.stepsExecuted++
		tracker.pendingOnDiskRecovery = false
		if activeFault != nil {
			return schema.FaultEvent{
				StepIndex: activeFault.stepIndex,
				Kind:      activeFault.step.Kind,
				At:        activeFault.step.At,
				Path:      activeFault.step.Path,
				Triggered: false,
				Detail:    "HTTP request skipped after post-fault server recovery failure",
			}, true, nil
		}
		return schema.FaultEvent{}, false, nil
	}

	if err := ensureServer(); err != nil {
		return schema.FaultEvent{}, false, err
	}
	if tracker.recoveryFailed && *activeServer == nil {
		tracker.stepsExecuted++
		tracker.pendingOnDiskRecovery = false
		if activeFault != nil {
			return schema.FaultEvent{
				StepIndex: activeFault.stepIndex,
				Kind:      activeFault.step.Kind,
				At:        activeFault.step.At,
				Path:      activeFault.step.Path,
				Triggered: false,
				Detail:    "HTTP request skipped after post-fault startup recovery failure",
			}, true, nil
		}
		return schema.FaultEvent{}, false, nil
	}

	vars := stepVars(bVars, st)
	reqMethod, reqURL, reqBody, reqHeaders, expectStatus, err := buildHTTPRequestSpec(m, st, vars, healthURL, baseURL)
	if err != nil {
		return schema.FaultEvent{}, false, fmt.Errorf("step %d (%s): %w", stepIdx, st.Op, err)
	}

	timeout := stepTimeout
	if activeFault != nil && activeFault.step.Kind == fault.KindTimeout {
		if activeFault.step.TimeoutMS > 0 {
			timeout = time.Duration(activeFault.step.TimeoutMS) * time.Millisecond
		} else {
			timeout = defaultControlledTO
		}
	}
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var bodyReader io.Reader
	if reqBody != "" {
		bodyReader = strings.NewReader(reqBody)
	}
	httpReq, err := newIsolatedHTTPRequest(reqCtx, reqMethod, reqURL, bodyReader)
	if err != nil {
		return schema.FaultEvent{}, false, fmt.Errorf("step %d (%s) build HTTP request: %w", stepIdx, st.Op, err)
	}
	for k, v := range reqHeaders {
		httpReq.Header.Set(k, v)
	}
	if reqBody != "" && httpReq.Header.Get("Content-Type") == "" {
		httpReq.Header.Set("Content-Type", "application/json")
	}

	resp, reqErr := client.Do(httpReq)
	tracker.stepsExecuted++
	tracker.pendingOnDiskRecovery = false

	// Check if server emitted a crash signature while servicing the request.
	if *activeServer != nil {
		srvStderr := (*activeServer).stderrBuf.String()
		srvStdout := (*activeServer).stdoutBuf.String()
		if sig := detectCrashSignature(srvStderr + "\n" + srvStdout); sig != "" {
			if tracker.anyFaultTriggered {
				srv := *activeServer
				*activeServer = nil
				if leaked := stopHTTPServer(srv, shutdownDuration(m), true); leaked {
					tracker.leakedProcesses++
				}
				recordPostFaultCrash(tracker, fmt.Sprintf("step %d (%s) server crashed after fault (%s): %s", stepIdx, st.Op, sig, trimPreview(srvStderr)))
				if reqErr == nil && resp != nil {
					_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxHTTPResponseBytes))
					_ = resp.Body.Close()
				}
				return schema.FaultEvent{}, false, nil
			}
			return schema.FaultEvent{}, false, fmt.Errorf("step %d (%s) server crashed (%s): %s", stepIdx, st.Op, sig, trimPreview(srvStderr))
		}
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
		}
		if activeFault.step.Kind == fault.KindTimeout && reqErr != nil && ctx.Err() == nil && errors.Is(reqErr, context.DeadlineExceeded) {
			ev.Triggered = true
			ev.Detail = fmt.Sprintf("HTTP request timed out after %dms", timeout.Milliseconds())
			tracker.anyFaultTriggered = true
			tracker.timeoutFaults++
			recordInDoubtStep(tracker, st)
			return ev, true, nil
		}
		if !ev.Triggered && ev.Detail == "" {
			ev.Detail = fmt.Sprintf("armed %s did not trigger on HTTP request step", activeFault.step.Kind)
		}
	}

	if reqErr != nil {
		if ctx.Err() != nil {
			return ev, hasEv, fmt.Errorf("step %d (%s) canceled: %w", stepIdx, st.Op, ctx.Err())
		}
		if tracker.anyFaultTriggered {
			tracker.postFaultFailures++
			tracker.recoveryFailed = true
			if tracker.recoveryReason == "" {
				tracker.recoveryReason = fmt.Sprintf("HTTP %s %s failed after fault: %v", reqMethod, reqURL, reqErr)
			}
			return ev, hasEv, nil
		}
		return ev, hasEv, fmt.Errorf("step %d (%s) HTTP %s %s failed: %w", stepIdx, st.Op, reqMethod, reqURL, reqErr)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxHTTPResponseBytes))

	tracker.httpRequests++
	if resp.StatusCode >= 500 {
		tracker.http5xxCount++
	}
	if expectStatus > 0 && resp.StatusCode != expectStatus {
		tracker.httpStatusMismatches++
	}
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		recordAckedStep(tracker, st)
	}
	return ev, hasEv, nil
}

func runGoTestStep(
	ctx context.Context,
	prepared *Prepared,
	mode string,
	c *schema.Cassette,
	st schema.Step,
	stepIdx int,
	activeFault *armedFault,
	bVars map[string]string,
	stateDir, runDir, homeDir, tmpDir, faultEventsPath string,
	stepTimeout time.Duration,
	readOnlySet map[string]struct{},
	tracker *runTracker,
) (schema.FaultEvent, bool, error) {
	m := prepared.Manifest
	if st.Op == "restart" {
		if _, hasTpl := m.StepTemplates["restart"]; !hasTpl {
			if activeFault != nil {
				return schema.FaultEvent{
					StepIndex: activeFault.stepIndex,
					Kind:      activeFault.step.Kind,
					At:        activeFault.step.At,
					Triggered: false,
					Detail:    "restart boundary had no command to trigger armed fault",
				}, true, nil
			}
			return schema.FaultEvent{}, false, nil
		}
	}

	vars := stepVars(bVars, st)
	argv := buildGoTestArgv(prepared, mode, st, vars)
	if len(argv) == 0 {
		return schema.FaultEvent{}, false, errors.New("go-test target resolved empty argv")
	}

	beforeOffset := fileSizeOrZero(faultEventsPath)
	execDir := stateDir
	env := buildTargetEnv(prepared, mode, vars, stateDir, runDir, homeDir, tmpDir, c.Seed, &st, "", faultEventsPath)
	if isGoTestInvocation(argv) {
		execDir = prepared.WorkDir
		env = appendGoToolchainEnv(env, m.CGO)
	}
	sr, err := execManagedSubprocess(ctx, managedExecConfig{
		Argv:    argv,
		Dir:     execDir,
		Env:     env,
		Timeout: stepTimeout,
		Armed:   activeFault,
	})
	if err != nil {
		return schema.FaultEvent{}, false, err
	}
	if sr.Leaked {
		tracker.leakedProcesses++
	}

	newRecs, _ := readNewFaultEvents(faultEventsPath, beforeOffset)
	svcEv, svcHasEv := applyRecordedServiceFaultEvents(stepIdx, activeFault, sr, newRecs, tracker)

	combined := sr.Stdout + "\n" + sr.Stderr
	parsed := parseGoTestExecution(ctx, sr.Stdout, sr.Stderr)
	if parsed.failedBuild != "" {
		return schema.FaultEvent{}, false, fmt.Errorf("step %d (%s) go-test build failed (%s): %s", stepIdx, st.Op, parsed.failedBuild, trimPreview(combined))
	}
	if parsed.runCount == 0 && detectUsageError(combined, sr.ExitCode) {
		return schema.FaultEvent{}, false, fmt.Errorf("step %d (%s) go-test flag/regexp error: %s", stepIdx, st.Op, trimPreview(combined))
	}
	if sig := detectUnrecoveredGoTestCrash(parsed, sr.Stderr, sr.ExitCode); sig != "" {
		faultActive := tracker.anyFaultTriggered || (activeFault != nil && sr.FaultTriggered) || (svcHasEv && svcEv.Triggered)
		if !faultActive {
			return schema.FaultEvent{}, false, fmt.Errorf("step %d (%s) go-test emitted crash/traceback (%s): %s", stepIdx, st.Op, sig, trimPreview(combined))
		}
		ev := svcEv
		hasEv := svcHasEv
		if !hasEv && activeFault != nil {
			hasEv = true
			ev = schema.FaultEvent{
				StepIndex: activeFault.stepIndex,
				Kind:      activeFault.step.Kind,
				At:        activeFault.step.At,
				Path:      activeFault.step.Path,
				Triggered: sr.FaultTriggered,
				Detail:    sr.FaultDetail,
			}
			if sr.FaultTriggered {
				tracker.anyFaultTriggered = true
			}
		}
		tracker.stepsExecuted++
		tracker.pendingOnDiskRecovery = false
		recordPostFaultCrash(tracker, fmt.Sprintf("step %d (%s) go-test crashed after fault (%s): %s", stepIdx, st.Op, sig, trimPreview(combined)))
		return ev, hasEv, nil
	}

	ev := svcEv
	hasEv := svcHasEv
	if activeFault != nil && !fault.IsServiceFaultKind(activeFault.step.Kind) {
		hasEv = true
		ev = schema.FaultEvent{
			StepIndex: activeFault.stepIndex,
			Kind:      activeFault.step.Kind,
			At:        activeFault.step.At,
			Path:      activeFault.step.Path,
			Triggered: sr.FaultTriggered,
			Detail:    sr.FaultDetail,
		}
		if sr.FaultTriggered {
			tracker.anyFaultTriggered = true
		}

		switch activeFault.step.Kind {
		case fault.KindSIGKILL, fault.KindPartialWrite:
			if sr.FaultTriggered {
				if !sr.KilledBySIGKILL {
					return ev, true, fmt.Errorf("step %d (%s) armed %s did not terminate via SIGKILL (exit=%d)", stepIdx, st.Op, activeFault.step.Kind, sr.ExitCode)
				}
				tracker.stepsExecuted++
				recordInDoubtStep(tracker, st)
				return ev, true, nil
			}
		case fault.KindTimeout:
			if sr.FaultTriggered && sr.TimedOut {
				tracker.timeoutFaults++
				tracker.stepsExecuted++
				recordInDoubtStep(tracker, st)
				return ev, true, nil
			}
		case fault.KindFailpoint:
			if sr.FaultTriggered {
				if sr.TimedOut || sr.KilledBySIGKILL || sr.Signal != 0 {
					return ev, true, fmt.Errorf("step %d (%s) terminated abnormally after failpoint activation", stepIdx, st.Op)
				}
				tracker.stepsExecuted++
				recordInDoubtStep(tracker, st)
				return ev, true, nil
			}
		case fault.KindClosedPipe:
			if sr.FaultTriggered {
				if sr.TimedOut {
					return ev, true, fmt.Errorf("step %d (%s) timed out unexpectedly after closed_pipe", stepIdx, st.Op)
				}
				tracker.epipeRuns++
				tracker.stepsExecuted++
				if sr.Signal != 0 {
					if sr.Signal == syscall.SIGPIPE && activeFault.step.At == "" {
						tracker.epipeSignaledSIGPIPE++
						recordInDoubtStep(tracker, st)
						return ev, true, nil
					}
					return ev, true, fmt.Errorf("step %d (%s) terminated unexpectedly by signal %v after closed_pipe", stepIdx, st.Op, sr.Signal)
				}
				if sr.ExitCode == 0 {
					tracker.epipeSilentZeroExits++
				} else {
					tracker.epipeNonZeroExits++
				}
				recordInDoubtStep(tracker, st)
				return ev, true, nil
			}
		}
	}

	if sr.TimedOut {
		return ev, hasEv, fmt.Errorf("step %d (%s) go-test timed out unexpectedly", stepIdx, st.Op)
	}
	if sr.KilledBySIGKILL || sr.Signal != 0 {
		if tracker.anyFaultTriggered && !sr.KilledBySIGKILL {
			tracker.stepsExecuted++
			tracker.pendingOnDiskRecovery = false
			recordPostFaultCrash(tracker, fmt.Sprintf("step %d (%s) go-test terminated by signal %v after fault: %s", stepIdx, st.Op, sr.Signal, trimPreview(combined)))
			return ev, hasEv, nil
		}
		return ev, hasEv, fmt.Errorf("step %d (%s) go-test terminated unexpectedly by signal %v", stepIdx, st.Op, sr.Signal)
	}

	if parsed.noTests && parsed.runCount == 0 {
		// Matched zero tests: leave stepsExecuted unchanged so oracle returns inconclusive (exit 3).
		return ev, hasEv, nil
	}

	tracker.testsRun += parsed.runCount
	tracker.testsPassed += parsed.passCount
	tracker.testsFailed += parsed.failCount
	tracker.failedTests = append(tracker.failedTests, parsed.failedNames...)
	appendFailedTestOutput(tracker, parsed.failedOutput)

	if parsed.passCount+parsed.failCount > 0 {
		tracker.stepsExecuted++
		tracker.pendingOnDiskRecovery = false
	}

	if sr.ExitCode != 0 {
		if parsed.failCount > 0 {
			// Deterministic Go test assertion failure (structured fail event) feeds cleanly into oracle confirmed (exit 1).
			return ev, hasEv, nil
		}
		if len(readOnlySet) > 0 && strings.Contains(strings.ToLower(combined), "permission denied") {
			tracker.stepsExecuted++
			tracker.pendingOnDiskRecovery = false
			return ev, hasEv, nil
		}
		if tracker.anyFaultTriggered {
			tracker.stepsExecuted++
			tracker.pendingOnDiskRecovery = false
			tracker.postFaultFailures++
			tracker.recoveryFailed = true
			if tracker.recoveryReason == "" {
				tracker.recoveryReason = fmt.Sprintf("go-test exited %d after fault: %s", sr.ExitCode, trimPreview(combined))
			}
			return ev, hasEv, nil
		}
		return ev, hasEv, fmt.Errorf("step %d (%s) go-test exited %d without test failure output: %s", stepIdx, st.Op, sr.ExitCode, trimPreview(combined))
	}

	recordAckedStep(tracker, st)
	return ev, hasEv, nil
}

type goTestParseResult struct {
	runCount            int
	passCount           int
	failCount           int
	skipCount           int
	failedNames         []string
	failedOutput        []string
	noTests             bool
	allPackagesFinished bool
	unfinishedCrashSig  string
	postSummaryCrashSig string
	anyCrashSig         string
	failedBuild         string
}

type goTestCollectorKey struct {
	pkg  string
	test string
}

type goTestPackageState struct {
	finished            bool
	skipped             bool
	passedAction        bool
	preSummaryCrashSig  string
	postSummaryCrashSig string
	pkgLines            testLineCollector
}

type goTestJSONEvent struct {
	Action      string  `json:"Action"`
	Package     string  `json:"Package"`
	ImportPath  string  `json:"ImportPath"`
	Test        string  `json:"Test"`
	Elapsed     float64 `json:"Elapsed"`
	Output      string  `json:"Output"`
	FailedBuild string  `json:"FailedBuild"`
}

type testLineCollector struct {
	lines     []string
	cur       strings.Builder
	curCapped bool
}

func (c *testLineCollector) addChunk(chunk string) {
	for len(chunk) > 0 {
		nl := strings.IndexByte(chunk, '\n')
		var part string
		if nl >= 0 {
			part = chunk[:nl]
			chunk = chunk[nl+1:]
		} else {
			part = chunk
			chunk = ""
		}
		if !c.curCapped {
			rem := maxFailedTestOutputLineBytes - c.cur.Len()
			if rem > 0 {
				if len(part) > rem {
					c.cur.WriteString(truncateUTF8Bytes(part, rem))
					c.curCapped = true
				} else {
					c.cur.WriteString(part)
				}
			} else {
				c.curCapped = true
			}
		}
		if nl >= 0 {
			c.flushLine()
		}
	}
}

func (c *testLineCollector) flushLine() {
	if c.cur.Len() == 0 && !c.curCapped {
		return
	}
	line := strings.TrimRight(c.cur.String(), "\r")
	if c.curCapped {
		line += "..."
	}
	c.cur.Reset()
	c.curCapped = false
	c.lines = append(c.lines, line)
}

func truncateUTF8Bytes(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	if maxBytes <= 0 {
		return ""
	}
	n := maxBytes
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

func parseGoTestExecution(ctx context.Context, stdout, stderr string) goTestParseResult {
	if looksLikeGoTestJSON(stdout) {
		return parseGoTestJSONStream(stdout)
	}
	if strings.TrimSpace(stdout) != "" {
		if converted, ok := convertGoTestToJSON(ctx, stdout); ok {
			return parseGoTestJSONStream(converted)
		}
	}
	return parseGoTestOutput(stdout + "\n" + stderr)
}

func forEachLine(s string, fn func(string) bool) {
	r := bufio.NewReader(strings.NewReader(s))
	for {
		line, err := r.ReadString('\n')
		if len(line) > 0 {
			line = strings.TrimSuffix(line, "\n")
			line = strings.TrimSuffix(line, "\r")
			if !fn(line) {
				return
			}
		}
		if err != nil {
			return
		}
	}
}

func looksLikeGoTestJSON(s string) bool {
	found := false
	isJSON := false
	forEachLine(s, func(rawLine string) bool {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			return true
		}
		found = true
		if line[0] != '{' {
			return false
		}
		var ev goTestJSONEvent
		isJSON = json.Unmarshal([]byte(line), &ev) == nil && ev.Action != ""
		return false
	})
	return found && isJSON
}

func convertGoTestToJSON(ctx context.Context, rawStdout string) (string, bool) {
	goBin, err := exec.LookPath("go")
	if err != nil {
		return "", false
	}
	convCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(convCtx, goBin, "tool", "test2json")
	cmd.Stdin = strings.NewReader(rawStdout)
	var out bytes.Buffer
	cmd.Stdout = &out
	if err := cmd.Run(); err != nil {
		return "", false
	}
	if out.Len() == 0 {
		return "", false
	}
	return out.String(), true
}

func parseGoTestJSONStream(raw string) goTestParseResult {
	var res goTestParseResult
	collectors := make(map[goTestCollectorKey]*testLineCollector)
	collectorOrder := make([]goTestCollectorKey, 0)
	pkgStates := make(map[string]*goTestPackageState)
	pkgOrder := make([]string, 0)

	getPkg := func(pkgName string) *goTestPackageState {
		ps, ok := pkgStates[pkgName]
		if !ok {
			ps = &goTestPackageState{}
			pkgStates[pkgName] = ps
			pkgOrder = append(pkgOrder, pkgName)
		}
		return ps
	}
	getCollector := func(pkgName, testName string) *testLineCollector {
		ps := getPkg(pkgName)
		if testName == "" {
			return &ps.pkgLines
		}
		k := goTestCollectorKey{pkg: pkgName, test: testName}
		c, ok := collectors[k]
		if !ok {
			c = &testLineCollector{}
			collectors[k] = c
			collectorOrder = append(collectorOrder, k)
		}
		return c
	}
	recordCrashLine := func(ps *goTestPackageState, line string) {
		sig := detectUnindentedCrashLine(line)
		if sig == "" {
			return
		}
		if ps.finished {
			if ps.postSummaryCrashSig == "" {
				ps.postSummaryCrashSig = sig
			}
		} else if ps.preSummaryCrashSig == "" {
			ps.preSummaryCrashSig = sig
		}
	}

	var rawFailed []string

	forEachLine(raw, func(rawLine string) bool {
		line := strings.TrimSpace(rawLine)
		if line == "" || line[0] != '{' {
			return true
		}
		var ev goTestJSONEvent
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			return true
		}
		if ev.FailedBuild != "" && res.failedBuild == "" {
			res.failedBuild = ev.FailedBuild
		}
		// Go 1.24+ emits build-output / build-fail events with ImportPath and empty Package;
		// handle them before getPkg so they never create a phantom "" package entry.
		switch ev.Action {
		case "build-output":
			return true
		case "build-fail":
			if res.failedBuild == "" {
				if ev.ImportPath != "" {
					res.failedBuild = ev.ImportPath
				} else {
					res.failedBuild = "build-fail"
				}
			}
			return true
		}
		if ev.ImportPath != "" && ev.Package == "" {
			return true
		}
		ps := getPkg(ev.Package)
		switch ev.Action {
		case "run":
			if ev.Test != "" {
				res.runCount++
			}
		case "pass":
			if ev.Test != "" {
				res.passCount++
				delete(collectors, goTestCollectorKey{pkg: ev.Package, test: ev.Test})
			} else {
				ps.passedAction = true
			}
		case "skip":
			if ev.Test != "" {
				res.skipCount++
				delete(collectors, goTestCollectorKey{pkg: ev.Package, test: ev.Test})
			} else {
				ps.skipped = true
			}
		case "fail":
			if ev.Test != "" {
				res.failCount++
				res.failedNames = append(res.failedNames, ev.Test)
				k := goTestCollectorKey{pkg: ev.Package, test: ev.Test}
				if c, ok := collectors[k]; ok {
					prevLen := len(c.lines)
					c.flushLine()
					for _, l := range c.lines[prevLen:] {
						recordCrashLine(ps, l)
					}
					rawFailed = append(rawFailed, selectBoundedFailedLines(c.lines, maxFailedTestOutputLines, maxFailedTestOutputTotalBytes)...)
					delete(collectors, k)
				}
			}
		case "output":
			if ev.Test == "" {
				if ev.Output == "PASS\n" || ev.Output == "FAIL\n" || ev.Output == "PASS\r\n" || ev.Output == "FAIL\r\n" {
					prevLen := len(ps.pkgLines.lines)
					ps.pkgLines.flushLine()
					for _, l := range ps.pkgLines.lines[prevLen:] {
						recordCrashLine(ps, l)
					}
					ps.finished = true
					return true
				}
				if strings.Contains(ev.Output, "testing: warning: no tests to run") {
					res.noTests = true
				}
			}
			c := getCollector(ev.Package, ev.Test)
			prevLen := len(c.lines)
			c.addChunk(ev.Output)
			for _, l := range c.lines[prevLen:] {
				recordCrashLine(ps, l)
			}
		}
		return true
	})
	res.failedOutput = selectBoundedFailedLines(rawFailed, maxFailedTestOutputLines, maxFailedTestOutputTotalBytes)

	// Flush any remaining unfinished package/test output buffers deterministically
	// (e.g. background goroutine panic before Action:fail or partial trailing line).
	for _, pkgName := range pkgOrder {
		ps := pkgStates[pkgName]
		prevLen := len(ps.pkgLines.lines)
		ps.pkgLines.flushLine()
		for _, l := range ps.pkgLines.lines[prevLen:] {
			recordCrashLine(ps, l)
		}
	}
	for _, k := range collectorOrder {
		c, ok := collectors[k]
		if !ok {
			continue
		}
		ps := getPkg(k.pkg)
		prevLen := len(c.lines)
		c.flushLine()
		for _, l := range c.lines[prevLen:] {
			recordCrashLine(ps, l)
		}
	}

	res.allPackagesFinished = len(pkgOrder) > 0
	for _, pkgName := range pkgOrder {
		ps := pkgStates[pkgName]
		if ps.postSummaryCrashSig != "" {
			if res.postSummaryCrashSig == "" {
				res.postSummaryCrashSig = ps.postSummaryCrashSig
			}
			if res.anyCrashSig == "" {
				res.anyCrashSig = ps.postSummaryCrashSig
			}
		}
		if ps.preSummaryCrashSig != "" {
			if !ps.finished && res.unfinishedCrashSig == "" {
				res.unfinishedCrashSig = ps.preSummaryCrashSig
			}
			if res.anyCrashSig == "" {
				res.anyCrashSig = ps.preSummaryCrashSig
			}
		}
		if !ps.finished && !ps.skipped && !ps.passedAction {
			res.allPackagesFinished = false
		}
	}

	return res
}

func detectUnindentedCrashLine(line string) string {
	if line == "" || line[0] == ' ' || line[0] == '\t' {
		return ""
	}
	return detectCrashSignature(line)
}

func detectUnrecoveredGoTestCrash(parsed goTestParseResult, stderr string, exitCode int) string {
	// Any unindented crash after PASS/FAIL (e.g. TestMain panic after m.Run) or in a
	// package that never emitted a clean PASS/FAIL summary is always an unrecovered crash.
	if parsed.postSummaryCrashSig != "" {
		return parsed.postSummaryCrashSig
	}
	if parsed.unfinishedCrashSig != "" {
		return parsed.unfinishedCrashSig
	}
	// When every executed package printed its clean PASS/FAIL summary and exited 0 or 1,
	// the Go runtime did not abort with an unrecovered panic or fatal error.
	if parsed.allPackagesFinished && (exitCode == 0 || exitCode == 1) {
		return ""
	}
	if sig := detectCrashSignature(stderr); sig != "" {
		return sig
	}
	if parsed.anyCrashSig != "" {
		return parsed.anyCrashSig
	}
	return ""
}

func selectBoundedFailedLines(lines []string, maxLines, maxBytes int) []string {
	if maxLines <= 0 || maxBytes <= 0 || len(lines) == 0 {
		return nil
	}
	filtered := make([]string, 0, len(lines))
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" ||
			strings.HasPrefix(trimmed, "=== RUN") ||
			strings.HasPrefix(trimmed, "=== PAUSE") ||
			strings.HasPrefix(trimmed, "=== CONT") ||
			strings.HasPrefix(trimmed, "=== NAME") {
			continue
		}
		filtered = append(filtered, trimmed)
	}
	if len(filtered) == 0 {
		return nil
	}
	start := len(filtered)
	totalBytes := 0
	count := 0
	for i := len(filtered) - 1; i >= 0 && count < maxLines; i-- {
		l := filtered[i]
		if totalBytes+len(l) > maxBytes {
			if count == 0 {
				if maxBytes >= 16 {
					filtered[i] = truncateUTF8Bytes(l, maxBytes-3) + "..."
				} else {
					filtered[i] = truncateUTF8Bytes(l, maxBytes)
				}
				start = i
				count = 1
			}
			break
		}
		totalBytes += len(l)
		count++
		start = i
	}
	out := make([]string, count)
	copy(out, filtered[start:start+count])
	return out
}

func appendFailedTestOutput(tracker *runTracker, lines []string) {
	for _, line := range lines {
		if len(tracker.failedTestOutput) >= maxFailedTestOutputLines {
			return
		}
		if tracker.failedTestOutputBytes+len(line) > maxFailedTestOutputTotalBytes {
			rem := maxFailedTestOutputTotalBytes - tracker.failedTestOutputBytes
			if rem < 16 {
				return
			}
			line = truncateUTF8Bytes(line, rem-3) + "..."
		}
		tracker.failedTestOutput = append(tracker.failedTestOutput, line)
		tracker.failedTestOutputBytes += len(line)
	}
}

func parseGoTestOutput(out string) goTestParseResult {
	var res goTestParseResult
	var curTest string
	var finished bool
	var preSummaryCrashSig string
	collectors := make(map[string]*testLineCollector)
	var rawFailed []string
	forEachLine(out, func(text string) bool {
		rawLine := strings.TrimPrefix(text, "\x16")
		line := strings.TrimSpace(rawLine)
		switch {
		case rawLine == "PASS" || rawLine == "FAIL":
			finished = true
			curTest = ""
		case strings.HasPrefix(line, "=== RUN"):
			res.runCount++
			fields := strings.Fields(strings.TrimPrefix(line, "=== RUN"))
			if len(fields) > 0 {
				curTest = fields[0]
				collectors[curTest] = &testLineCollector{}
			}
		case strings.HasPrefix(line, "=== NAME"):
			fields := strings.Fields(strings.TrimPrefix(line, "=== NAME"))
			if len(fields) > 0 {
				curTest = fields[0]
			} else {
				curTest = ""
			}
		case strings.HasPrefix(line, "--- PASS:"):
			res.passCount++
			fields := strings.Fields(strings.TrimPrefix(line, "--- PASS:"))
			if len(fields) > 0 {
				delete(collectors, fields[0])
			}
		case strings.HasPrefix(line, "--- SKIP:"):
			res.skipCount++
			fields := strings.Fields(strings.TrimPrefix(line, "--- SKIP:"))
			if len(fields) > 0 {
				delete(collectors, fields[0])
			}
		case strings.HasPrefix(line, "--- FAIL:"):
			res.failCount++
			fields := strings.Fields(strings.TrimPrefix(line, "--- FAIL:"))
			if len(fields) > 0 {
				name := fields[0]
				res.failedNames = append(res.failedNames, name)
				if c, ok := collectors[name]; ok {
					c.flushLine()
					rawFailed = append(rawFailed, selectBoundedFailedLines(c.lines, maxFailedTestOutputLines, maxFailedTestOutputTotalBytes)...)
					delete(collectors, name)
				}
			}
			rawFailed = append(rawFailed, line)
		case strings.Contains(line, "testing: warning: no tests to run"):
			res.noTests = true
		default:
			if sig := detectUnindentedCrashLine(rawLine); sig != "" {
				if finished {
					if res.postSummaryCrashSig == "" {
						res.postSummaryCrashSig = sig
					}
				} else if preSummaryCrashSig == "" {
					preSummaryCrashSig = sig
				}
				if res.anyCrashSig == "" {
					res.anyCrashSig = sig
				}
			}
			if curTest != "" {
				if c, ok := collectors[curTest]; ok {
					c.addChunk(rawLine + "\n")
				}
			}
		}
		return true
	})
	res.allPackagesFinished = finished
	if !finished && preSummaryCrashSig != "" {
		res.unfinishedCrashSig = preSummaryCrashSig
	}
	res.failedOutput = selectBoundedFailedLines(rawFailed, maxFailedTestOutputLines, maxFailedTestOutputTotalBytes)
	return res
}

func runRustTestStep(
	ctx context.Context,
	prepared *Prepared,
	mode string,
	c *schema.Cassette,
	st schema.Step,
	stepIdx int,
	activeFault *armedFault,
	bVars map[string]string,
	stateDir, runDir, homeDir, tmpDir, faultEventsPath string,
	stepTimeout time.Duration,
	readOnlySet map[string]struct{},
	tracker *runTracker,
) (schema.FaultEvent, bool, error) {
	m := prepared.Manifest
	if st.Op == "restart" {
		if _, hasTpl := m.StepTemplates["restart"]; !hasTpl {
			if activeFault != nil {
				return schema.FaultEvent{
					StepIndex: activeFault.stepIndex,
					Kind:      activeFault.step.Kind,
					At:        activeFault.step.At,
					Triggered: false,
					Detail:    "restart boundary had no command to trigger armed fault",
				}, true, nil
			}
			return schema.FaultEvent{}, false, nil
		}
	}

	vars := stepVars(bVars, st)
	argv := buildRustTestArgv(prepared, mode, st, vars)
	if len(argv) == 0 {
		return schema.FaultEvent{}, false, errors.New("rust-test target resolved empty argv")
	}

	env := buildTargetEnv(prepared, mode, vars, stateDir, runDir, homeDir, tmpDir, c.Seed, &st, "", faultEventsPath)
	sr, err := execManagedSubprocess(ctx, managedExecConfig{
		Argv:    argv,
		Dir:     stateDir,
		Env:     env,
		Timeout: stepTimeout,
		Armed:   activeFault,
	})
	if err != nil {
		return schema.FaultEvent{}, false, err
	}
	if sr.Leaked {
		tracker.leakedProcesses++
	}

	combined := sr.Stdout + "\n" + sr.Stderr
	if detectUsageError(sr.Stderr, sr.ExitCode) || detectUsageError(combined, sr.ExitCode) {
		return schema.FaultEvent{}, false, fmt.Errorf("step %d (%s) rust-test usage/option error: %s", stepIdx, st.Op, trimPreview(combined))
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
		if sr.FaultTriggered {
			tracker.anyFaultTriggered = true
		}

		switch activeFault.step.Kind {
		case fault.KindSIGKILL, fault.KindPartialWrite:
			if sr.FaultTriggered {
				if !sr.KilledBySIGKILL {
					return ev, true, fmt.Errorf("step %d (%s) armed %s did not terminate via SIGKILL (exit=%d)", stepIdx, st.Op, activeFault.step.Kind, sr.ExitCode)
				}
				tracker.stepsExecuted++
				recordInDoubtStep(tracker, st)
				return ev, true, nil
			}
		case fault.KindTimeout:
			if sr.FaultTriggered && sr.TimedOut {
				tracker.timeoutFaults++
				tracker.stepsExecuted++
				recordInDoubtStep(tracker, st)
				return ev, true, nil
			}
		case fault.KindFailpoint:
			if sr.FaultTriggered {
				if sr.TimedOut || sr.KilledBySIGKILL || sr.Signal != 0 {
					return ev, true, fmt.Errorf("step %d (%s) terminated abnormally after failpoint activation", stepIdx, st.Op)
				}
				tracker.stepsExecuted++
				recordInDoubtStep(tracker, st)
				return ev, true, nil
			}
		case fault.KindClosedPipe:
			if sr.FaultTriggered {
				if sr.TimedOut {
					return ev, true, fmt.Errorf("step %d (%s) timed out unexpectedly after closed_pipe", stepIdx, st.Op)
				}
				tracker.epipeRuns++
				tracker.stepsExecuted++
				if sr.Signal != 0 {
					if sr.Signal == syscall.SIGPIPE && activeFault.step.At == "" {
						tracker.epipeSignaledSIGPIPE++
						recordInDoubtStep(tracker, st)
						return ev, true, nil
					}
					return ev, true, fmt.Errorf("step %d (%s) terminated unexpectedly by signal %v after closed_pipe", stepIdx, st.Op, sr.Signal)
				}
				if sr.ExitCode == 0 {
					tracker.epipeSilentZeroExits++
				} else {
					tracker.epipeNonZeroExits++
				}
				recordInDoubtStep(tracker, st)
				return ev, true, nil
			}
		}
	}

	if sr.TimedOut {
		return ev, hasEv, fmt.Errorf("step %d (%s) rust-test timed out unexpectedly", stepIdx, st.Op)
	}
	if sr.KilledBySIGKILL || sr.Signal != 0 {
		if tracker.anyFaultTriggered && !sr.KilledBySIGKILL {
			tracker.stepsExecuted++
			tracker.pendingOnDiskRecovery = false
			recordPostFaultCrash(tracker, fmt.Sprintf("step %d (%s) rust-test terminated by signal %v after fault: %s", stepIdx, st.Op, sr.Signal, trimPreview(combined)))
			return ev, hasEv, nil
		}
		return ev, hasEv, fmt.Errorf("step %d (%s) rust-test terminated unexpectedly by signal %v", stepIdx, st.Op, sr.Signal)
	}

	parsed := parseRustTestOutput(combined)
	if parsed.noTests && parsed.runCount == 0 {
		// Matched zero tests: leave stepsExecuted unchanged so oracle returns inconclusive (exit 3).
		return ev, hasEv, nil
	}

	// If libtest never ran any test and emitted a crash signature (e.g. startup panic outside harness),
	// classify pre-fault crashes as error (exit 2) and post-fault crashes as recovery failure (exit 1).
	if parsed.runCount == 0 {
		if sig := detectCrashSignature(combined); sig != "" {
			if !tracker.anyFaultTriggered {
				return ev, hasEv, fmt.Errorf("step %d (%s) rust-test emitted crash/traceback (%s): %s", stepIdx, st.Op, sig, trimPreview(combined))
			}
			tracker.stepsExecuted++
			tracker.pendingOnDiskRecovery = false
			recordPostFaultCrash(tracker, fmt.Sprintf("step %d (%s) rust-test crashed after fault (%s): %s", stepIdx, st.Op, sig, trimPreview(combined)))
			return ev, hasEv, nil
		}
	}

	tracker.testsRun += parsed.runCount
	tracker.testsPassed += parsed.passCount
	tracker.testsFailed += parsed.failCount
	tracker.failedTests = append(tracker.failedTests, parsed.failedNames...)

	if parsed.passCount+parsed.failCount > 0 {
		tracker.stepsExecuted++
		tracker.pendingOnDiskRecovery = false
	}

	if sr.ExitCode != 0 {
		if parsed.failCount > 0 {
			// Deterministic Rust libtest failure ("test ... FAILED") feeds cleanly into oracle confirmed (exit 1).
			return ev, hasEv, nil
		}
		if len(readOnlySet) > 0 && strings.Contains(strings.ToLower(combined), "permission denied") {
			tracker.stepsExecuted++
			tracker.pendingOnDiskRecovery = false
			return ev, hasEv, nil
		}
		if tracker.anyFaultTriggered {
			tracker.stepsExecuted++
			tracker.pendingOnDiskRecovery = false
			tracker.postFaultFailures++
			tracker.recoveryFailed = true
			if tracker.recoveryReason == "" {
				tracker.recoveryReason = fmt.Sprintf("rust-test exited %d after fault: %s", sr.ExitCode, trimPreview(combined))
			}
			return ev, hasEv, nil
		}
		return ev, hasEv, fmt.Errorf("step %d (%s) rust-test exited %d without test failure output: %s", stepIdx, st.Op, sr.ExitCode, trimPreview(combined))
	}

	recordAckedStep(tracker, st)
	return ev, hasEv, nil
}

func parseRustTestOutput(out string) goTestParseResult {
	var res goTestParseResult
	sc := bufio.NewScanner(strings.NewReader(out))
	sc.Buffer(make([]byte, 0, 64*1024), maxCapturedOutput+1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		switch {
		case line == "running 0 tests":
			res.noTests = true
		case strings.HasPrefix(line, "test ") && strings.HasSuffix(line, " ... ok"):
			res.runCount++
			res.passCount++
		case strings.HasPrefix(line, "test ") && strings.HasSuffix(line, " ... FAILED"):
			res.runCount++
			res.failCount++
			name := strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(line, "test "), " ... FAILED"))
			if name != "" {
				res.failedNames = append(res.failedNames, name)
			}
		case strings.HasPrefix(line, "test result:") && strings.Contains(line, "0 passed; 0 failed;"):
			if res.runCount == 0 {
				res.noTests = true
			}
		}
	}
	return res
}

type managedExecConfig struct {
	Argv    []string
	Dir     string
	Env     []string
	Timeout time.Duration
	Armed   *armedFault
}

type managedExecResult struct {
	ExitCode        int
	Signal          syscall.Signal
	KilledBySIGKILL bool
	TimedOut        bool
	FaultTriggered  bool
	FaultDetail     string
	Stdout          string
	Stderr          string
	Leaked          bool
}

func execManagedSubprocess(ctx context.Context, cfg managedExecConfig) (managedExecResult, error) {
	timeout := cfg.Timeout
	if cfg.Armed != nil && cfg.Armed.step.Kind == fault.KindTimeout {
		if cfg.Armed.step.TimeoutMS > 0 {
			timeout = time.Duration(cfg.Armed.step.TimeoutMS) * time.Millisecond
		} else {
			timeout = defaultControlledTO
		}
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.Command(cfg.Argv[0], cfg.Argv[1:]...)
	cmd.Dir = cfg.Dir
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}

	env := append([]string(nil), cfg.Env...)

	var (
		notifyR, notifyW *os.File
		ackR, ackW       *os.File
		brokenW          *os.File
		stdoutKillR      *os.File
		stdoutKillW      *os.File
		extraFiles       []*os.File
		stdoutBrokenPipe bool
		stdoutKillBytes  int
		stdoutKillTimer  time.Duration
	)
	closeParents := func() {
		for _, f := range []*os.File{notifyR, notifyW, ackR, ackW, brokenW, stdoutKillR, stdoutKillW} {
			if f != nil {
				_ = f.Close()
			}
		}
	}

	if cfg.Armed != nil {
		switch {
		case fault.IsServiceFaultKind(cfg.Armed.step.Kind):
			env = appendServiceFaultEnv(env, cfg.Armed.step)

		case cfg.Armed.step.Kind == fault.KindClosedPipe && cfg.Armed.step.At == "":
			var err error
			brokenW, err = fault.MakeBrokenPipe()
			if err != nil {
				closeParents()
				return managedExecResult{}, err
			}
			cmd.Stdout = brokenW
			stdoutBrokenPipe = true

		case cfg.Armed.step.Kind == fault.KindSIGKILL && cfg.Armed.step.At == "":
			if cfg.Armed.step.TimeoutMS > 0 && cfg.Armed.step.Bytes <= 0 {
				stdoutKillTimer = time.Duration(cfg.Armed.step.TimeoutMS) * time.Millisecond
			} else {
				var err error
				stdoutKillR, stdoutKillW, err = os.Pipe()
				if err != nil {
					closeParents()
					return managedExecResult{}, fmt.Errorf("create stdout trigger pipe: %w", err)
				}
				cmd.Stdout = stdoutKillW
				stdoutKillBytes = cfg.Armed.step.Bytes
				if stdoutKillBytes <= 0 {
					stdoutKillBytes = 1
				}
			}

		default:
			var err error
			notifyR, notifyW, err = os.Pipe()
			if err != nil {
				closeParents()
				return managedExecResult{}, fmt.Errorf("create notify pipe: %w", err)
			}
			ackR, ackW, err = os.Pipe()
			if err != nil {
				closeParents()
				return managedExecResult{}, fmt.Errorf("create ack pipe: %w", err)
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
					return managedExecResult{}, err
				}
				extraFiles = append(extraFiles, brokenW)
				env = append(env, fault.EnvBrokenPipeFD+"=5")
			}
		}
	}

	stdoutBuf := &limitedBuffer{max: maxCapturedOutput}
	stderrBuf := &limitedBuffer{max: maxCapturedOutput}
	if cmd.Stdout == nil {
		cmd.Stdout = stdoutBuf
	}
	cmd.Stderr = stderrBuf
	cmd.Env = env
	cmd.ExtraFiles = extraFiles

	if err := cmd.Start(); err != nil {
		closeParents()
		return managedExecResult{}, fmt.Errorf("start subprocess %q: %w", cfg.Argv[0], err)
	}
	pid := cmd.Process.Pid

	// Close child-side pipe descriptors immediately after Start.
	for _, fp := range []**os.File{&notifyW, &ackR, &brokenW, &stdoutKillW} {
		if *fp != nil {
			_ = (*fp).Close()
			*fp = nil
		}
	}

	var (
		mu             sync.Mutex
		faultTriggered bool
		faultDetail    string
		timedOut       bool
	)
	if stdoutBrokenPipe {
		faultTriggered = true
		faultDetail = "connected subprocess stdout to closed pipe (EPIPE)"
	}

	// Deterministic failpoint monitor.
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
				_ = syscall.Kill(-pid, syscall.SIGKILL)
				if ackW != nil {
					_ = ackW.Close()
					ackW = nil
				}
			case fault.KindTimeout:
				// Hold ackW open so runCtx deadline kills process group deterministically.
			default:
				if ackW != nil {
					_, _ = io.WriteString(ackW, "ACK\n")
					_ = ackW.Close()
					ackW = nil
				}
			}
		}()
	}

	// Deterministic stdout-byte trigger for unmodified CLI SIGKILL.
	var stdoutDone chan struct{}
	if stdoutKillR != nil {
		stdoutDone = make(chan struct{})
		go func() {
			defer close(stdoutDone)
			defer stdoutKillR.Close()
			buf := make([]byte, 4096)
			total := 0
			killed := false
			for {
				n, rErr := stdoutKillR.Read(buf)
				if n > 0 {
					_, _ = stdoutBuf.Write(buf[:n])
					total += n
					if !killed && total >= stdoutKillBytes {
						killed = true
						mu.Lock()
						faultTriggered = true
						faultDetail = fmt.Sprintf("delivered SIGKILL after %d stdout byte(s)", total)
						mu.Unlock()
						_ = syscall.Kill(-pid, syscall.SIGKILL)
					}
				}
				if rErr != nil {
					return
				}
			}
		}()
	}

	waitCh := make(chan error, 1)
	go func() {
		waitCh <- cmd.Wait()
	}()

	var (
		waitErr        error
		parentCanceled error
		timerCh        <-chan time.Time
		killTimer      *time.Timer
	)
	if stdoutKillTimer > 0 {
		killTimer = time.NewTimer(stdoutKillTimer)
		defer killTimer.Stop()
		timerCh = killTimer.C
	}

	select {
	case waitErr = <-waitCh:
	case <-timerCh:
		mu.Lock()
		faultTriggered = true
		faultDetail = fmt.Sprintf("delivered SIGKILL after %dms", stdoutKillTimer.Milliseconds())
		mu.Unlock()
		_ = syscall.Kill(-pid, syscall.SIGKILL)
		waitErr = <-waitCh
	case <-runCtx.Done():
		_ = syscall.Kill(-pid, syscall.SIGKILL)
		waitErr = <-waitCh
		if ctx.Err() != nil {
			parentCanceled = ctx.Err()
		} else {
			mu.Lock()
			timedOut = true
			if cfg.Armed != nil && cfg.Armed.step.Kind == fault.KindTimeout && !faultTriggered {
				faultTriggered = true
				faultDetail = fmt.Sprintf("controlled timeout after %dms", timeout.Milliseconds())
			}
			mu.Unlock()
		}
	}

	// Ensure any grandchildren in the process group are completely reaped.
	leaked := !reapProcessGroup(pid)

	if fpDone != nil {
		<-fpDone
	}
	if stdoutDone != nil {
		<-stdoutDone
	}
	if ackW != nil {
		_ = ackW.Close()
	}
	if parentCanceled != nil {
		return managedExecResult{}, fmt.Errorf("subprocess canceled by parent context: %w", parentCanceled)
	}

	mu.Lock()
	res := managedExecResult{
		TimedOut:       timedOut,
		FaultTriggered: faultTriggered,
		FaultDetail:    faultDetail,
		Stdout:         stdoutBuf.String(),
		Stderr:         stderrBuf.String(),
		Leaked:         leaked,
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
			return res, fmt.Errorf("wait subprocess: %w", waitErr)
		}
	}
	return res, nil
}

func startManagedHTTPServer(
	_ context.Context,
	prepared *Prepared,
	mode string,
	vars map[string]string,
	stateDir, runDir, homeDir, tmpDir string,
	seed int64,
	faultEventsPath string,
) (*managedHTTPServer, error) {
	argv := buildBaseArgv(prepared, mode, vars)
	if len(argv) == 0 {
		return nil, errors.New("http target resolved empty command")
	}
	env := buildTargetEnv(prepared, mode, vars, stateDir, runDir, homeDir, tmpDir, seed, nil, "", faultEventsPath)

	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Dir = stateDir
	cmd.Env = env
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	stdoutBuf := &limitedBuffer{max: maxCapturedOutput}
	stderrBuf := &limitedBuffer{max: maxCapturedOutput}
	cmd.Stdout = stdoutBuf
	cmd.Stderr = stderrBuf

	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start http server %q: %w", argv[0], err)
	}
	srv := &managedHTTPServer{
		cmd:       cmd,
		pgid:      cmd.Process.Pid,
		waitCh:    make(chan error, 1),
		stdoutBuf: stdoutBuf,
		stderrBuf: stderrBuf,
	}
	go func() {
		srv.waitCh <- cmd.Wait()
	}()
	return srv, nil
}

func waitForHTTPReady(ctx context.Context, srv *managedHTTPServer, client *http.Client, healthURL string, headers map[string]string, readyTimeout time.Duration) error {
	deadline := time.NewTimer(readyTimeout)
	defer deadline.Stop()
	ticker := time.NewTicker(15 * time.Millisecond)
	defer ticker.Stop()

	probe := func() bool {
		probeCtx, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
		defer cancel()
		req, err := newIsolatedHTTPRequest(probeCtx, http.MethodGet, healthURL, nil)
		if err != nil {
			return false
		}
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		resp, err := client.Do(req)
		if err != nil {
			return false
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		return resp.StatusCode >= 200 && resp.StatusCode < 300
	}

	if probe() {
		return nil
	}

	for {
		select {
		case err := <-srv.waitCh:
			srv.done = true
			srv.exitErr = err
			if err != nil {
				return fmt.Errorf("http server exited before healthy: %w", err)
			}
			return errors.New("http server exited with code 0 before becoming healthy")
		case <-ctx.Done():
			return ctx.Err()
		case <-deadline.C:
			return fmt.Errorf("http server did not become healthy at %s within %s", healthURL, readyTimeout)
		case <-ticker.C:
			if probe() {
				return nil
			}
		}
	}
}

func sigkillHTTPServer(srv *managedHTTPServer) (killed bool, leaked bool, crashErr error) {
	if srv == nil {
		return false, false, nil
	}
	if !srv.done {
		select {
		case err := <-srv.waitCh:
			srv.exitErr = err
			srv.done = true
		default:
		}
	}
	if srv.done {
		leaked = !reapProcessGroup(srv.pgid)
		stderr := srv.stderrBuf.String()
		stdout := srv.stdoutBuf.String()
		if sig := detectCrashSignature(stderr + "\n" + stdout); sig != "" {
			return false, leaked, fmt.Errorf("http server crashed before SIGKILL (%s): %s", sig, trimPreview(stderr))
		}
		return false, leaked, nil
	}

	_ = syscall.Kill(-srv.pgid, syscall.SIGKILL)
	srv.exitErr = <-srv.waitCh
	srv.done = true
	leaked = !reapProcessGroup(srv.pgid)
	var ee *exec.ExitError
	if errors.As(srv.exitErr, &ee) {
		if ws, ok := ee.Sys().(syscall.WaitStatus); ok && ws.Signaled() && ws.Signal() == syscall.SIGKILL {
			return true, leaked, nil
		}
	}
	return false, leaked, nil
}

func stopHTTPServer(srv *managedHTTPServer, graceful time.Duration, immediateKill bool) (leaked bool) {
	if srv == nil {
		return false
	}
	if !srv.done {
		if immediateKill {
			_ = syscall.Kill(-srv.pgid, syscall.SIGKILL)
			srv.exitErr = <-srv.waitCh
			srv.done = true
		} else {
			_ = syscall.Kill(-srv.pgid, syscall.SIGTERM)
			timer := time.NewTimer(graceful)
			select {
			case err := <-srv.waitCh:
				srv.exitErr = err
				srv.done = true
			case <-timer.C:
				_ = syscall.Kill(-srv.pgid, syscall.SIGKILL)
				srv.exitErr = <-srv.waitCh
				srv.done = true
			}
			timer.Stop()
		}
	}
	return !reapProcessGroup(srv.pgid)
}

func shutdownDuration(m *schema.TargetManifest) time.Duration {
	if m != nil && m.HTTP != nil && m.HTTP.ShutdownTimeoutMS > 0 {
		return time.Duration(m.HTTP.ShutdownTimeoutMS) * time.Millisecond
	}
	return defaultShutdownTimeout
}

// reapProcessGroup ensures no child or grandchild remains alive in pgid.
func reapProcessGroup(pgid int) bool {
	if pgid <= 0 {
		return true
	}
	_ = syscall.Kill(-pgid, syscall.SIGKILL)
	deadline := time.Now().Add(250 * time.Millisecond)
	for {
		err := syscall.Kill(-pgid, 0)
		if errors.Is(err, syscall.ESRCH) {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		_ = syscall.Kill(-pgid, syscall.SIGKILL)
		time.Sleep(5 * time.Millisecond)
	}
}

func buildObservation(
	ctx context.Context,
	prepared *Prepared,
	mode string,
	c *schema.Cassette,
	stateDir, runDir, homeDir, tmpDir, faultEventsPath string,
	bVars map[string]string,
	stepTimeout time.Duration,
	tracker *runTracker,
	faultsApplied []schema.FaultEvent,
	clusterRT *clusterRuntime,
) (*schema.Observation, error) {
	m := prepared.Manifest
	exercised := tracker.stepsExecuted > 0 && !tracker.pendingOnDiskRecovery && !tracker.pendingClusterFaultStep

	sfRes, err := observeStateFiles(stateDir, m.StateFiles, exercised, tracker)
	if err != nil {
		return nil, err
	}

	invariant := oracle.InvariantTargetContract
	if m.Oracle != nil && m.Oracle.Invariant != "" {
		invariant = m.Oracle.Invariant
	}

	triggeredCount := 0
	for _, f := range faultsApplied {
		if f.Triggered {
			triggeredCount++
		}
	}

	metrics := map[string]float64{
		"steps_executed":               float64(tracker.stepsExecuted),
		"faults_triggered":             float64(triggeredCount),
		"corrupted_state_files":        float64(sfRes.corruptedFiles),
		"missing_required_state_files": float64(sfRes.missingRequired),
		"duplicate_applies":            float64(sfRes.duplicateApplies),
		"post_fault_failures":          float64(tracker.postFaultFailures),
		"post_fault_crashes":           float64(tracker.postFaultCrashes),
		"epipe_runs":                   float64(tracker.epipeRuns),
		"epipe_silent_zero_exits":      float64(tracker.epipeSilentZeroExits),
		"epipe_nonzero_exits":          float64(tracker.epipeNonZeroExits),
		"epipe_signaled_sigpipe":       float64(tracker.epipeSignaledSIGPIPE),
		"timeout_faults_triggered":     float64(tracker.timeoutFaults),
		"http_requests":                float64(tracker.httpRequests),
		"http_5xx_count":               float64(tracker.http5xxCount),
		"http_status_mismatches":       float64(tracker.httpStatusMismatches),
		"tests_run":                    float64(tracker.testsRun),
		"tests_passed":                 float64(tracker.testsPassed),
		"tests_failed":                 float64(tracker.testsFailed),
		"leaked_processes":             float64(tracker.leakedProcesses),
	}
	if m.Adapter == schema.TargetAdapterCluster {
		metrics["cluster_nodes_started"] = float64(tracker.clusterNodesStarted)
		metrics["cluster_sigkills"] = float64(tracker.clusterSigkills)
		metrics["proxy_sockets_severed"] = float64(tracker.proxySocketsSevered)
		metrics["proxy_conns_blocked"] = float64(tracker.proxyConnsBlocked)
		metrics["proxy_conns_dropped"] = float64(tracker.proxyConnsDropped)
		metrics["proxy_delayed_ops"] = float64(tracker.proxyDelayedOps)
		metrics["proxy_leaked_conns"] = float64(tracker.proxyLeakedConns)
	}
	if sfRes.totalRecords > 0 || sfRes.uniqueKeys > 0 {
		metrics["total_records"] = float64(sfRes.totalRecords)
		metrics["unique_keys"] = float64(sfRes.uniqueKeys)
	}
	if sfRes.hasActualTotal && (tracker.hasAckedNumeric || tracker.hasInDoubtNumeric) {
		var ackedSum float64
		for _, v := range tracker.ackedKeys {
			ackedSum += v
		}
		unackedInDoubt := make([]float64, 0, len(tracker.inDoubtKeys))
		for k, v := range tracker.inDoubtKeys {
			if _, acked := tracker.ackedKeys[k]; !acked {
				unackedInDoubt = append(unackedInDoubt, v)
			}
		}
		metrics["actual_total"] = sfRes.actualTotal
		metrics["in_doubt_numeric_keys"] = float64(len(unackedInDoubt))
		if len(unackedInDoubt) == 0 {
			metrics["expected_unique_total"] = ackedSum
		} else if matched, ok := matchValidInDoubtTotal(sfRes.actualTotal, ackedSum, unackedInDoubt); ok {
			metrics["expected_unique_total"] = matched
		} else {
			metrics["expected_unique_total"] = ackedSum
		}
	}

	facts := map[string]any{
		"state_corrupted":              sfRes.corruptedFiles > 0,
		"recovery_failed":              tracker.recoveryFailed,
		"pending_post_fault_execution": tracker.pendingOnDiskRecovery || tracker.pendingClusterFaultStep,
		"adapter":                      m.Adapter,
	}
	if triggeredCount > 0 {
		facts["faults_triggered"] = float64(triggeredCount)
	}
	if sfRes.corruptReason != "" {
		facts["corrupt_reason"] = sfRes.corruptReason
	}
	if tracker.recoveryReason != "" {
		facts["recovery_reason"] = tracker.recoveryReason
	}
	if len(tracker.failedTests) > 0 {
		arr := make([]any, len(tracker.failedTests))
		for i, name := range tracker.failedTests {
			arr[i] = name
		}
		facts["failed_tests"] = arr
	}
	if len(tracker.failedTestOutput) > 0 {
		arr := make([]any, len(tracker.failedTestOutput))
		for i, line := range tracker.failedTestOutput {
			arr[i] = line
		}
		facts["failed_test_output"] = arr
	}

	obs := &schema.Observation{
		Schema:    schema.SchemaVersion1,
		Kind:      "deeprel-observation",
		Fixture:   m.Name,
		Invariant: invariant,
		Exercised: exercised,
		Metrics:   metrics,
		Facts:     facts,
	}

	if len(m.ObserveCmd) > 0 {
		obsPath := filepath.Join(runDir, "observation.json")
		argv := expandSlice(m.ObserveCmd, bVars)
		if len(argv) > 0 {
			argv[0] = resolveCommandBinary(argv[0], prepared.WorkDir)
		}
		var env []string
		if clusterRT != nil {
			env = clusterRT.buildClusterStepEnv(bVars, nil, obsPath)
		} else {
			env = buildTargetEnv(prepared, mode, bVars, stateDir, runDir, homeDir, tmpDir, c.Seed, nil, obsPath, faultEventsPath)
		}
		sr, err := execManagedSubprocess(ctx, managedExecConfig{
			Argv:    argv,
			Dir:     stateDir,
			Env:     env,
			Timeout: stepTimeout,
		})
		if err != nil {
			return nil, fmt.Errorf("observe_cmd failed: %w", err)
		}
		if sig := detectCrashSignature(sr.Stderr); sig != "" {
			return nil, fmt.Errorf("observe_cmd emitted crash/traceback (%s): %s", sig, trimPreview(sr.Stderr))
		}
		if sr.TimedOut || sr.Signal != 0 || sr.ExitCode != 0 {
			return nil, fmt.Errorf("observe_cmd exited abnormally (exit=%d sig=%v timeout=%v): %s", sr.ExitCode, sr.Signal, sr.TimedOut, trimPreview(sr.Stderr))
		}
		rawObs, err := schema.ReadFileBounded(obsPath, schema.MaxObsBytes)
		if err != nil {
			return nil, fmt.Errorf("read observe_cmd observation file: %w", err)
		}
		customObs, err := schema.ParseObservation(rawObs)
		if err != nil {
			return nil, err
		}
		// Merge custom metrics/facts while never downgrading wrapper-detected violations.
		monotonicViolationMetrics := map[string]struct{}{
			"corrupted_state_files":        {},
			"missing_required_state_files": {},
			"duplicate_applies":            {},
			"post_fault_failures":          {},
			"post_fault_crashes":           {},
			"http_5xx_count":               {},
			"http_status_mismatches":       {},
			"tests_failed":                 {},
			"leaked_processes":             {},
			"proxy_leaked_conns":           {},
		}
		for k, v := range customObs.Metrics {
			if _, mono := monotonicViolationMetrics[k]; mono {
				if existing, ok := obs.Metrics[k]; ok && existing > v {
					continue
				}
			}
			obs.Metrics[k] = v
		}
		for k, v := range customObs.Facts {
			if k == "state_corrupted" || k == "recovery_failed" {
				if existing, ok := obs.Facts[k].(bool); ok && existing {
					continue
				}
			}
			if k == "faults_triggered" {
				existingTrig, _ := oracle.FactFaultsTriggered(obs.Facts[k])
				newTrig, _ := oracle.FactFaultsTriggered(v)
				if existingTrig && !newTrig {
					continue
				}
			}
			obs.Facts[k] = v
		}
		if customObs.Invariant != "" {
			obs.Invariant = customObs.Invariant
		}
		// Never allow observe_cmd to override unexercised or pending-on-disk-recovery guards.
		if tracker.stepsExecuted == 0 || tracker.pendingOnDiskRecovery || tracker.pendingClusterFaultStep {
			obs.Exercised = false
		} else {
			obs.Exercised = obs.Exercised || customObs.Exercised
		}
	}

	return obs, nil
}

type stateFileObservation struct {
	corruptedFiles   int
	corruptReason    string
	missingRequired  int
	duplicateApplies int
	totalRecords     int
	uniqueKeys       int
	hasActualTotal   bool
	actualTotal      float64
}

func observeStateFiles(stateDir string, specs []schema.TargetStateFile, exercised bool, _ *runTracker) (stateFileObservation, error) {
	var res stateFileObservation
	for _, sf := range specs {
		full, err := fault.ResolveInsideDir(stateDir, sf.Path)
		if err != nil {
			return res, fmt.Errorf("state file %q: %w", sf.Path, err)
		}
		fi, statErr := os.Stat(full)
		if statErr != nil {
			if errors.Is(statErr, fs.ErrNotExist) {
				if sf.Required && exercised {
					res.missingRequired++
				}
				continue
			}
			return res, fmt.Errorf("stat state file %q: %w", sf.Path, statErr)
		}
		if fi.IsDir() {
			res.corruptedFiles++
			appendReason(&res.corruptReason, fmt.Sprintf("%s: expected file, got directory", sf.Path))
			continue
		}

		format := sf.Format
		if format == "" {
			format = inferStateFileFormat(sf.Path)
		}
		if format == "exists" {
			continue
		}

		raw, err := schema.ReadFileBounded(full, schema.MaxObsBytes)
		if err != nil {
			return res, fmt.Errorf("read state file %q: %w", sf.Path, err)
		}

		switch format {
		case "non_empty":
			if len(raw) == 0 {
				res.corruptedFiles++
				appendReason(&res.corruptReason, fmt.Sprintf("%s: file is empty", sf.Path))
			}

		case "json":
			val, err := decodeStrictJSONValue(raw)
			if err != nil {
				res.corruptedFiles++
				appendReason(&res.corruptReason, fmt.Sprintf("%s: %v", sf.Path, err))
				continue
			}
			if sf.BalanceField != "" {
				if obj, ok := val.(map[string]any); ok {
					if num, ok := lookupNumericField(obj, sf.BalanceField); ok {
						res.hasActualTotal = true
						res.actualTotal = num
					}
				}
			}
			if sf.UniqueKeyField != "" {
				if arr, ok := val.([]any); ok {
					dups, uniq, total := countUniqueKeyDuplicates(arr, sf.UniqueKeyField)
					res.duplicateApplies += dups
					res.uniqueKeys += uniq
					res.totalRecords += total
				}
			}

		case "jsonl":
			if !utf8.Valid(raw) {
				res.corruptedFiles++
				appendReason(&res.corruptReason, fmt.Sprintf("%s: invalid UTF-8", sf.Path))
				continue
			}
			lines := strings.Split(string(raw), "\n")
			seen := make(map[string]int)
			lineCorrupt := false
			for i, line := range lines {
				trimmed := strings.TrimSpace(line)
				if trimmed == "" {
					continue
				}
				val, err := decodeStrictJSONValue([]byte(trimmed))
				if err != nil {
					res.corruptedFiles++
					appendReason(&res.corruptReason, fmt.Sprintf("%s: line %d: %v", sf.Path, i+1, err))
					lineCorrupt = true
					break
				}
				res.totalRecords++
				if sf.UniqueKeyField != "" {
					if obj, ok := val.(map[string]any); ok {
						if rawKey, exists := obj[sf.UniqueKeyField]; exists && rawKey != nil {
							k := canonicalKeyValue(rawKey)
							seen[k]++
						}
					}
				}
			}
			if !lineCorrupt && sf.UniqueKeyField != "" {
				res.uniqueKeys += len(seen)
				for _, cnt := range seen {
					if cnt > 1 {
						res.duplicateApplies += cnt - 1
					}
				}
			}
		}
	}
	return res, nil
}

func decodeStrictJSONValue(raw []byte) (any, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, errors.New("empty JSON")
	}
	if !utf8.Valid(raw) {
		return nil, errors.New("invalid UTF-8")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var val any
	if err := dec.Decode(&val); err != nil {
		return nil, err
	}
	if extra, err := dec.Token(); err != io.EOF {
		if err != nil {
			return nil, fmt.Errorf("trailing invalid JSON: %w", err)
		}
		return nil, fmt.Errorf("unexpected trailing JSON token %v", extra)
	}
	return val, nil
}

func lookupNumericField(obj map[string]any, dottedPath string) (float64, bool) {
	parts := strings.Split(dottedPath, ".")
	var cur any = obj
	for _, p := range parts {
		m, ok := cur.(map[string]any)
		if !ok {
			return 0, false
		}
		next, exists := m[p]
		if !exists {
			return 0, false
		}
		cur = next
	}
	switch v := cur.(type) {
	case json.Number:
		f, err := v.Float64()
		return f, err == nil
	case float64:
		return v, true
	default:
		return 0, false
	}
}

func countUniqueKeyDuplicates(arr []any, keyField string) (dups, uniq, total int) {
	seen := make(map[string]int)
	for _, elem := range arr {
		total++
		obj, ok := elem.(map[string]any)
		if !ok {
			continue
		}
		if rawKey, exists := obj[keyField]; exists && rawKey != nil {
			seen[canonicalKeyValue(rawKey)]++
		}
	}
	uniq = len(seen)
	for _, cnt := range seen {
		if cnt > 1 {
			dups += cnt - 1
		}
	}
	return dups, uniq, total
}

func canonicalKeyValue(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case json.Number:
		return t.String()
	default:
		return fmt.Sprintf("%v", t)
	}
}

func inferStateFileFormat(path string) string {
	lower := strings.ToLower(path)
	switch {
	case strings.HasSuffix(lower, ".jsonl"), strings.HasSuffix(lower, ".ndjson"):
		return "jsonl"
	case strings.HasSuffix(lower, ".json"):
		return "json"
	default:
		return "exists"
	}
}

func appendReason(dst *string, msg string) {
	if *dst == "" {
		*dst = msg
	} else {
		*dst += "; " + msg
	}
}

func recordAckedStep(tracker *runTracker, st schema.Step) {
	if st.Key == "" || st.Value == "" {
		return
	}
	if num, err := strconv.ParseFloat(strings.TrimSpace(st.Value), 64); err == nil {
		if _, exists := tracker.ackedKeys[st.Key]; !exists {
			tracker.ackedKeys[st.Key] = num
		}
		delete(tracker.inDoubtKeys, st.Key)
		tracker.hasAckedNumeric = true
	}
}

func recordInDoubtStep(tracker *runTracker, st schema.Step) {
	if st.Key == "" || st.Value == "" {
		return
	}
	if num, err := strconv.ParseFloat(strings.TrimSpace(st.Value), 64); err == nil {
		if _, acked := tracker.ackedKeys[st.Key]; !acked {
			if _, exists := tracker.inDoubtKeys[st.Key]; !exists {
				tracker.inDoubtKeys[st.Key] = num
			}
			tracker.hasInDoubtNumeric = true
		}
	}
}

// matchValidInDoubtTotal reports whether actual equals ackedSum + sum(S) for some subset S
// of unackedInDoubt (representing keys interrupted in-flight by sigkill/epipe/timeout that
// may each have committed either 0 or 1 times).
func matchValidInDoubtTotal(actual, ackedSum float64, unackedInDoubt []float64) (float64, bool) {
	const eps = 1e-9
	if len(unackedInDoubt) <= 16 {
		totalSubsets := 1 << len(unackedInDoubt)
		for mask := 0; mask < totalSubsets; mask++ {
			sum := ackedSum
			for i, v := range unackedInDoubt {
				if mask&(1<<i) != 0 {
					sum += v
				}
			}
			if math.Abs(actual-sum) <= eps {
				return sum, true
			}
		}
		return 0, false
	}
	minSum := ackedSum
	maxSum := ackedSum
	for _, v := range unackedInDoubt {
		if v < 0 {
			minSum += v
		} else {
			maxSum += v
		}
	}
	if actual >= minSum-eps && actual <= maxSum+eps {
		return actual, true
	}
	return 0, false
}

func buildBaseArgv(prepared *Prepared, mode string, vars map[string]string) []string {
	m := prepared.Manifest
	var base []string
	if len(m.Command) > 0 {
		base = expandSlice(m.Command, vars)
	} else if prepared.BinaryPath != "" {
		base = []string{prepared.BinaryPath}
	}
	if len(base) == 0 {
		return nil
	}
	base[0] = resolveCommandBinary(base[0], prepared.WorkDir)
	if len(m.Args) > 0 {
		base = append(base, expandSlice(m.Args, vars)...)
	}
	if mode != "" {
		if ov, ok := m.Modes[mode]; ok && len(ov.Args) > 0 {
			base = append(base, expandSlice(ov.Args, vars)...)
		}
	}
	return base
}

func buildCLIArgv(prepared *Prepared, mode string, st schema.Step, vars map[string]string) []string {
	argv := buildBaseArgv(prepared, mode, vars)
	if len(argv) == 0 {
		return nil
	}
	m := prepared.Manifest
	if tpl, ok := m.StepTemplates[st.Op]; ok && tpl.Args != nil {
		return append(argv, expandSlice(tpl.Args, vars)...)
	}
	if tpl, ok := m.StepTemplates["*"]; ok && tpl.Args != nil {
		return append(argv, expandSlice(tpl.Args, vars)...)
	}

	if st.Op != "" && st.Op != "run" && st.Op != "exec" && st.Op != "invoke" {
		argv = append(argv, "--op", st.Op)
	}
	if st.Key != "" {
		argv = append(argv, "--key", st.Key)
	}
	if st.Value != "" {
		argv = append(argv, "--value", st.Value)
	}
	if st.Path != "" {
		argv = append(argv, "--path", st.Path)
	}
	if st.Generation != 0 {
		argv = append(argv, "--generation", strconv.FormatInt(st.Generation, 10))
	}
	if st.Bytes > 0 {
		argv = append(argv, "--bytes", strconv.Itoa(st.Bytes))
	}
	if st.Count > 0 {
		argv = append(argv, "--count", strconv.Itoa(st.Count))
	}
	if len(st.Args) > 0 {
		keys := make([]string, 0, len(st.Args))
		for k := range st.Args {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			argv = append(argv, "--arg", k+"="+st.Args[k])
		}
	}
	return argv
}

func isGoTestInvocation(argv []string) bool {
	if len(argv) < 2 {
		return false
	}
	bin := filepath.Base(argv[0])
	return (bin == "go" || bin == "go.exe") && argv[1] == "test"
}

func appendGoToolchainEnv(base []string, cgo bool) []string {
	existing := make(map[string]struct{}, len(base))
	for _, kv := range base {
		if k, _, ok := strings.Cut(kv, "="); ok {
			existing[k] = struct{}{}
		}
	}
	allow := []string{"GOCACHE", "GOPATH", "GOMODCACHE", "GOROOT", "GOOS", "GOARCH"}
	if cgo {
		allow = append(allow, "CC", "CXX", "CGO_CFLAGS", "CGO_CPPFLAGS", "CGO_CXXFLAGS", "CGO_LDFLAGS")
	}
	extra := make(map[string]string, len(allow)+3)
	for _, k := range allow {
		if _, set := existing[k]; set {
			continue
		}
		if v, ok := os.LookupEnv(k); ok {
			extra[k] = v
		}
	}
	extra["GOPROXY"] = "off"
	extra["GOSUMDB"] = "off"
	if cgo {
		extra["CGO_ENABLED"] = "1"
	} else {
		extra["CGO_ENABLED"] = "0"
	}
	return mergeEnvSlice(base, extra)
}

func hasAnyFlag(argv []string, names ...string) bool {
	for _, tok := range argv {
		if tok == "--" || tok == "-args" {
			break
		}
		for _, name := range names {
			if tok == name || strings.HasPrefix(tok, name+"=") {
				return true
			}
		}
	}
	return false
}

func stripFlagArgs(argv []string, stopTokens []string, names ...string) []string {
	out := make([]string, 0, len(argv))
	for i := 0; i < len(argv); i++ {
		tok := argv[i]
		stop := false
		for _, st := range stopTokens {
			if tok == st {
				stop = true
				break
			}
		}
		if stop {
			out = append(out, argv[i:]...)
			break
		}
		matchedEq := false
		matchedVal := false
		for _, name := range names {
			if tok == name {
				matchedVal = true
				break
			}
			if strings.HasPrefix(tok, name+"=") {
				matchedEq = true
				break
			}
		}
		if matchedEq {
			continue
		}
		if matchedVal {
			if i+1 < len(argv) {
				i++
			}
			continue
		}
		out = append(out, tok)
	}
	return out
}

func buildGoTestArgv(prepared *Prepared, mode string, st schema.Step, vars map[string]string) []string {
	m := prepared.Manifest
	var base []string
	if len(m.Command) > 0 {
		base = expandSlice(m.Command, vars)
	} else if prepared.BinaryPath != "" {
		base = []string{prepared.BinaryPath}
	}
	if len(base) == 0 {
		return nil
	}
	base[0] = resolveCommandBinary(base[0], prepared.WorkDir)

	if isGoTestInvocation(base) {
		var extra []string
		tail := base[2:]
		if !hasAnyFlag(tail, "-json", "--json") {
			extra = append(extra, "-json")
		}
		explicitRun := false
		if tpl, ok := m.StepTemplates[st.Op]; ok && tpl.Args != nil {
			tail = append(tail, expandSlice(tpl.Args, vars)...)
		} else if tpl, ok := m.StepTemplates["*"]; ok && tpl.Args != nil {
			tail = append(tail, expandSlice(tpl.Args, vars)...)
		} else {
			if !hasAnyFlag(tail, "-count", "--count", "-test.count", "--test.count") {
				extra = append(extra, "-count=1")
			}
			pattern := "^Test"
			if m.GoTest != nil && strings.TrimSpace(m.GoTest.TestPattern) != "" {
				pattern = m.GoTest.TestPattern
			}
			if st.Key != "" {
				pattern = st.Key
				explicitRun = true
			} else if runArg := strings.TrimSpace(st.Args["run"]); runArg != "" {
				pattern = runArg
				explicitRun = true
			}
			if explicitRun {
				tail = stripFlagArgs(tail, []string{"-args", "--"}, "-run", "--run", "-test.run", "--test.run")
				extra = append(extra, "-run", pattern)
			} else if !hasAnyFlag(tail, "-run", "--run", "-test.run", "--test.run") {
				extra = append(extra, "-run", pattern)
			}
		}
		out := make([]string, 0, 2+len(extra)+len(tail))
		out = append(out, base[:2]...)
		out = append(out, extra...)
		out = append(out, tail...)
		base = out
		if len(m.Args) > 0 {
			mArgs := expandSlice(m.Args, vars)
			if explicitRun {
				mArgs = stripFlagArgs(mArgs, []string{"-args", "--"}, "-run", "--run", "-test.run", "--test.run")
			}
			base = append(base, mArgs...)
		}
		if mode != "" {
			if ov, ok := m.Modes[mode]; ok && len(ov.Args) > 0 {
				ovArgs := expandSlice(ov.Args, vars)
				if explicitRun {
					ovArgs = stripFlagArgs(ovArgs, []string{"-args", "--"}, "-run", "--run", "-test.run", "--test.run")
				}
				base = append(base, ovArgs...)
			}
		}
		return base
	}

	explicitRun := false
	if tpl, ok := m.StepTemplates[st.Op]; ok && tpl.Args != nil {
		base = append(base, expandSlice(tpl.Args, vars)...)
	} else if tpl, ok := m.StepTemplates["*"]; ok && tpl.Args != nil {
		base = append(base, expandSlice(tpl.Args, vars)...)
	} else {
		pattern := "^Test"
		if m.GoTest != nil && strings.TrimSpace(m.GoTest.TestPattern) != "" {
			pattern = m.GoTest.TestPattern
		}
		if st.Key != "" {
			pattern = st.Key
			explicitRun = true
		} else if runArg := strings.TrimSpace(st.Args["run"]); runArg != "" {
			pattern = runArg
			explicitRun = true
		}
		if explicitRun && len(base) > 1 {
			stripped := stripFlagArgs(base[1:], []string{"--"}, "-test.run", "--test.run")
			base = append(base[:1:1], stripped...)
		}
		base = append(base, "-test.v=test2json", "-test.count=1", "-test.run", pattern)
	}
	if len(m.Args) > 0 {
		mArgs := expandSlice(m.Args, vars)
		if explicitRun {
			mArgs = stripFlagArgs(mArgs, []string{"--"}, "-test.run", "--test.run")
		}
		base = append(base, mArgs...)
	}
	if mode != "" {
		if ov, ok := m.Modes[mode]; ok && len(ov.Args) > 0 {
			ovArgs := expandSlice(ov.Args, vars)
			if explicitRun {
				ovArgs = stripFlagArgs(ovArgs, []string{"--"}, "-test.run", "--test.run")
			}
			base = append(base, ovArgs...)
		}
	}
	return base
}

func buildRustTestArgv(prepared *Prepared, mode string, st schema.Step, vars map[string]string) []string {
	m := prepared.Manifest
	var base []string
	if len(m.Command) > 0 {
		base = expandSlice(m.Command, vars)
	} else if prepared.BinaryPath != "" {
		base = []string{prepared.BinaryPath}
	}
	if len(base) == 0 {
		return nil
	}
	base[0] = resolveCommandBinary(base[0], prepared.WorkDir)

	if tpl, ok := m.StepTemplates[st.Op]; ok && tpl.Args != nil {
		base = append(base, expandSlice(tpl.Args, vars)...)
	} else if tpl, ok := m.StepTemplates["*"]; ok && tpl.Args != nil {
		base = append(base, expandSlice(tpl.Args, vars)...)
	} else {
		pattern := ""
		if m.RustTest != nil && strings.TrimSpace(m.RustTest.TestPattern) != "" {
			pattern = strings.TrimSpace(m.RustTest.TestPattern)
		}
		if st.Key != "" {
			pattern = st.Key
		} else if runArg := strings.TrimSpace(st.Args["run"]); runArg != "" {
			pattern = runArg
		}
		base = append(base, "--test-threads=1")
		if pattern != "" {
			base = append(base, pattern)
		}
	}
	if len(m.Args) > 0 {
		base = append(base, expandSlice(m.Args, vars)...)
	}
	if mode != "" {
		if ov, ok := m.Modes[mode]; ok && len(ov.Args) > 0 {
			base = append(base, expandSlice(ov.Args, vars)...)
		}
	}
	return base
}

func buildHTTPRequestSpec(
	m *schema.TargetManifest,
	st schema.Step,
	vars map[string]string,
	healthURL, baseURL string,
) (method, fullURL, body string, headers map[string]string, expectStatus int, err error) {
	headers = make(map[string]string)
	if m.HTTP != nil {
		for k, v := range m.HTTP.Headers {
			headers[k] = expandString(v, vars)
		}
	}

	if (st.Op == "health" || st.Op == "healthz") && st.Path == "" && st.URLPath == "" && strings.TrimSpace(st.Args["path"]) == "" {
		return http.MethodGet, healthURL, "", headers, 0, nil
	}

	method = http.MethodPost
	reqPath := "/apply"
	if m.HTTP != nil {
		if m.HTTP.DefaultMethod != "" {
			method = m.HTTP.DefaultMethod
		}
		if m.HTTP.DefaultPath != "" {
			reqPath = m.HTTP.DefaultPath
		}
	}

	switch strings.ToLower(st.Op) {
	case "get", "health", "healthz":
		method = http.MethodGet
	case "post":
		method = http.MethodPost
	case "put":
		method = http.MethodPut
	case "patch":
		method = http.MethodPatch
	case "delete":
		method = http.MethodDelete
	case "head":
		method = http.MethodHead
	case "options":
		method = http.MethodOptions
	}

	if tpl, ok := m.StepTemplates[st.Op]; ok {
		if tpl.Method != "" {
			method = tpl.Method
		}
		if tpl.Path != "" {
			reqPath = expandString(tpl.Path, vars)
		}
		if tpl.Body != "" {
			body = expandString(tpl.Body, vars)
		}
		for k, v := range tpl.Headers {
			headers[k] = expandString(v, vars)
		}
		if tpl.ExpectStatus > 0 {
			expectStatus = tpl.ExpectStatus
		}
	} else if tpl, ok := m.StepTemplates["*"]; ok {
		if tpl.Method != "" {
			method = tpl.Method
		}
		if tpl.Path != "" {
			reqPath = expandString(tpl.Path, vars)
		}
		if tpl.Body != "" {
			body = expandString(tpl.Body, vars)
		}
		for k, v := range tpl.Headers {
			headers[k] = expandString(v, vars)
		}
		if tpl.ExpectStatus > 0 {
			expectStatus = tpl.ExpectStatus
		}
	}

	if strings.HasPrefix(st.Path, "/") {
		reqPath = expandString(st.Path, vars)
	}
	if st.URLPath != "" {
		reqPath = expandString(st.URLPath, vars)
	}
	if mOverride := strings.ToUpper(strings.TrimSpace(st.Args["method"])); mOverride != "" {
		method = mOverride
	}
	if pOverride := strings.TrimSpace(st.Args["path"]); pOverride != "" {
		reqPath = expandString(pOverride, vars)
	}
	if bOverride, ok := st.Args["body"]; ok {
		body = expandString(bOverride, vars)
	}
	if es := strings.TrimSpace(st.Args["expect_status"]); es != "" {
		n, convErr := strconv.Atoi(es)
		if convErr != nil || n < 100 || n > 599 {
			return "", "", "", nil, 0, fmt.Errorf("invalid expect_status %q", es)
		}
		expectStatus = n
	}

	if body == "" && (method == http.MethodPost || method == http.MethodPut || method == http.MethodPatch) && (st.Key != "" || st.Value != "") {
		payload := map[string]any{
			"key":   st.Key,
			"value": st.Value,
		}
		if st.Generation != 0 {
			payload["generation"] = st.Generation
		}
		raw, mErr := json.Marshal(payload)
		if mErr != nil {
			return "", "", "", nil, 0, mErr
		}
		body = string(raw)
	}

	if st.Key != "" && m.HTTP != nil && m.HTTP.IdempotencyHeader != "" {
		if _, exists := headers[m.HTTP.IdempotencyHeader]; !exists {
			headers[m.HTTP.IdempotencyHeader] = st.Key
		}
	}

	if !strings.HasPrefix(reqPath, "/") {
		reqPath = "/" + reqPath
	}
	if err := schema.ValidateURLPath(reqPath); err != nil {
		return "", "", "", nil, 0, fmt.Errorf("invalid HTTP request path: %w", err)
	}
	fullURL = strings.TrimRight(baseURL, "/") + reqPath
	return method, fullURL, body, headers, expectStatus, nil
}

func buildIsolatedHTTPClient(unixSocketPath string) *http.Client {
	dialer := &net.Dialer{
		Timeout:   2 * time.Second,
		KeepAlive: -1,
	}
	tr := &http.Transport{
		DisableKeepAlives: true,
		Proxy:             nil,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if unixSocketPath != "" && (addr == "unix:80" || strings.HasPrefix(addr, "unix:")) {
				return dialer.DialContext(ctx, "unix", unixSocketPath)
			}
			host, _, err := net.SplitHostPort(addr)
			if err != nil {
				host = addr
			}
			low := strings.ToLower(strings.Trim(host, "[]"))
			if low != "127.0.0.1" && low != "localhost" && low != "::1" {
				return nil, fmt.Errorf("deeprel sandbox blocked non-loopback dial to %q", addr)
			}
			return dialer.DialContext(ctx, network, addr)
		},
	}
	return &http.Client{
		Transport: tr,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func newIsolatedHTTPRequest(ctx context.Context, method, rawURL string, body io.Reader) (*http.Request, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, err
	}
	if u.Scheme == "http+unix" {
		u.Scheme = "http"
		u.Host = "unix"
	}
	return http.NewRequestWithContext(ctx, method, u.String(), body)
}

func allocateLoopbackPort() (int, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, fmt.Errorf("allocate ephemeral loopback port: %w", err)
	}
	addr := ln.Addr().(*net.TCPAddr)
	port := addr.Port
	if err := ln.Close(); err != nil {
		return 0, fmt.Errorf("close port probe listener: %w", err)
	}
	return port, nil
}

func deriveBaseURL(healthURL string) (string, error) {
	u, err := url.Parse(healthURL)
	if err != nil {
		return "", fmt.Errorf("derive base URL from %q: %w", healthURL, err)
	}
	u.Path = ""
	u.RawQuery = ""
	u.Fragment = ""
	return u.String(), nil
}

func buildTargetEnv(
	prepared *Prepared,
	mode string,
	vars map[string]string,
	stateDir, runDir, homeDir, tmpDir string,
	seed int64,
	st *schema.Step,
	obsFile string,
	faultEventsPath string,
) []string {
	pathVal := "/usr/local/bin:/usr/bin:/bin"
	if p := os.Getenv("PATH"); p != "" {
		pathVal = p
	}
	envMap := map[string]string{
		"PATH":                pathVal,
		"HOME":                homeDir,
		"TMPDIR":              tmpDir,
		"DEEPREL_STATE_DIR":   stateDir,
		"DEEPREL_CONTROL_DIR": runDir,
		"DEEPREL_WORKDIR":     prepared.WorkDir,
		"DEEPREL_SEED":        strconv.FormatInt(seed, 10),
		"DEEPREL_NO_NETWORK":  "1",
		"DEEPREL_MODE":        mode,
	}
	if faultEventsPath != "" {
		envMap[fault.EnvFaultEventsFile] = faultEventsPath
	}
	if vars["SOCKET_PATH"] != "" {
		envMap["DEEPREL_SOCKET_PATH"] = vars["SOCKET_PATH"]
	}
	if vars["LOCK_PATH"] != "" {
		envMap["DEEPREL_LOCK_PATH"] = vars["LOCK_PATH"]
	}
	if prepared.Manifest.Adapter == schema.TargetAdapterHTTP {
		envMap["PORT"] = vars["PORT"]
		envMap["ADDR"] = vars["ADDR"]
		envMap["DEEPREL_PORT"] = vars["PORT"]
		envMap["DEEPREL_ADDR"] = vars["ADDR"]
		envMap["DEEPREL_HEALTH_URL"] = vars["HEALTH_URL"]
		envMap["DEEPREL_BASE_URL"] = vars["BASE_URL"]
	}
	if obsFile != "" {
		envMap["DEEPREL_OBSERVATION_FILE"] = obsFile
	}
	if st != nil {
		envMap["DEEPREL_STEP_OP"] = st.Op
		if st.Key != "" {
			envMap["DEEPREL_STEP_KEY"] = st.Key
		}
		if st.Value != "" {
			envMap["DEEPREL_STEP_VALUE"] = st.Value
		}
		if st.Path != "" {
			envMap["DEEPREL_STEP_PATH"] = st.Path
		}
		if st.Generation != 0 {
			envMap["DEEPREL_STEP_GENERATION"] = strconv.FormatInt(st.Generation, 10)
		}
	}
	m := prepared.Manifest
	if m.CGO {
		envMap["CGO_ENABLED"] = "1"
	}
	for _, passName := range m.PassEnv {
		if val, ok := os.LookupEnv(passName); ok {
			envMap[passName] = val
		}
	}
	for k, v := range m.Env {
		envMap[k] = expandString(v, vars)
	}
	if mode != "" {
		if ov, ok := m.Modes[mode]; ok {
			for k, v := range ov.Env {
				envMap[k] = expandString(v, vars)
			}
		}
	}
	keys := make([]string, 0, len(envMap))
	for k := range envMap {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]string, 0, len(keys))
	for _, k := range keys {
		out = append(out, k+"="+envMap[k])
	}
	return out
}

func resolveCommandBinary(bin, workDir string) string {
	if filepath.IsAbs(bin) || !strings.Contains(bin, "/") {
		return bin
	}
	joined := filepath.Join(workDir, filepath.FromSlash(bin))
	if _, err := os.Stat(joined); err == nil {
		return joined
	}
	return bin
}

func stepVars(base map[string]string, st schema.Step) map[string]string {
	out := make(map[string]string, len(base)+10)
	for k, v := range base {
		out[k] = v
	}
	out["OP"] = st.Op
	out["KEY"] = st.Key
	out["VALUE"] = st.Value
	out["KEY_JSON"] = escapeJSONStringContent(st.Key)
	out["VALUE_JSON"] = escapeJSONStringContent(st.Value)
	out["PATH"] = st.Path
	urlPath := st.URLPath
	if urlPath == "" && strings.HasPrefix(st.Path, "/") {
		urlPath = st.Path
	}
	out["URL_PATH"] = urlPath
	out["GENERATION"] = strconv.FormatInt(st.Generation, 10)
	out["BYTES"] = strconv.Itoa(st.Bytes)
	out["COUNT"] = strconv.Itoa(st.Count)
	return out
}

func escapeJSONStringContent(s string) string {
	raw, _ := json.Marshal(s)
	if len(raw) >= 2 {
		return string(raw[1 : len(raw)-1])
	}
	return s
}

func expandString(s string, vars map[string]string) string {
	if !strings.Contains(s, "${") || len(vars) == 0 {
		return s
	}
	pairs := make([]string, 0, len(vars)*2)
	for k, v := range vars {
		pairs = append(pairs, "${"+k+"}", v)
	}
	return strings.NewReplacer(pairs...).Replace(s)
}

func expandSlice(in []string, vars map[string]string) []string {
	out := make([]string, len(in))
	for i, s := range in {
		out[i] = expandString(s, vars)
	}
	return out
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

func detectCrashSignature(s string) string {
	for _, sig := range crashSignatures {
		if strings.Contains(s, sig) {
			return sig
		}
	}
	return ""
}

func detectUsageError(stderr string, exitCode int) bool {
	low := strings.ToLower(stderr)
	for _, pat := range []string{
		"flag provided but not defined",
		"unknown flag:",
		"unknown shorthand flag:",
		"error parsing regexp",
		"error: unexpected argument",
		"error: unrecognized subcommand",
		"error: invalid value",
		"error: the following required arguments were not provided",
		"unknown op:",
		"unknown command:",
		"unknown subcommand",
		"unrecognized option",
		"invalid option --",
		"illegal option --",
	} {
		if strings.Contains(low, pat) {
			return true
		}
	}
	if exitCode == 2 && strings.Contains(low, "usage:") {
		return true
	}
	return false
}

func recordPostFaultCrash(tracker *runTracker, reason string) {
	tracker.recoveryFailed = true
	tracker.postFaultFailures++
	tracker.postFaultCrashes++
	if tracker.recoveryReason == "" {
		tracker.recoveryReason = reason
	}
}

func extractExitCode(err error) int {
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return ee.ExitCode()
	}
	return 0
}

func isSignaledExit(err error) bool {
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		if ws, ok := ee.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
			return true
		}
	}
	return false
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

type recordedFaultEvent struct {
	Kind   string `json:"kind"`
	At     string `json:"at,omitempty"`
	Detail string `json:"detail,omitempty"`
}

func appendServiceFaultEnv(env []string, st schema.Step) []string {
	env = append(env, fault.EnvFaultKind+"="+st.Kind)
	if st.At != "" {
		env = append(env, fault.EnvFaultAt+"="+st.At)
	}
	if st.Value != "" {
		env = append(env, fault.EnvFaultValue+"="+st.Value)
	}
	if st.Bytes > 0 {
		env = append(env, fault.EnvFaultBytes+"="+strconv.Itoa(st.Bytes))
	}
	if st.Count > 0 {
		env = append(env, fault.EnvFaultCount+"="+strconv.Itoa(st.Count))
	}
	if st.TimeoutMS > 0 {
		env = append(env, fault.EnvFaultTimeoutMS+"="+strconv.Itoa(st.TimeoutMS))
	}
	if len(st.Args) > 0 {
		if raw, err := json.Marshal(st.Args); err == nil {
			env = append(env, fault.EnvFaultArgsJSON+"="+string(raw))
		}
	}
	return env
}

func fileSizeOrZero(path string) int64 {
	if path == "" {
		return 0
	}
	fi, err := os.Stat(path)
	if err != nil {
		return 0
	}
	return fi.Size()
}

func readNewFaultEvents(path string, offset int64) ([]recordedFaultEvent, int64) {
	if path == "" {
		return nil, offset
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, offset
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || fi.Size() <= offset {
		return nil, offset
	}
	if offset > 0 {
		if _, err := f.Seek(offset, io.SeekStart); err != nil {
			return nil, offset
		}
	}
	raw, err := io.ReadAll(io.LimitReader(f, schema.MaxObsBytes))
	if err != nil {
		return nil, offset
	}
	newOffset := offset + int64(len(raw))
	var out []recordedFaultEvent
	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 0, 16*1024), 256*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var rec recordedFaultEvent
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			continue
		}
		if strings.TrimSpace(rec.Kind) == "" {
			continue
		}
		out = append(out, rec)
	}
	return out, newOffset
}

func applyRecordedServiceFaultEvents(
	stepIdx int,
	activeFault *armedFault,
	_ managedExecResult,
	recs []recordedFaultEvent,
	tracker *runTracker,
) (schema.FaultEvent, bool) {
	var (
		ev    schema.FaultEvent
		hasEv bool
	)
	matchedArmed := false
	if activeFault != nil && fault.IsServiceFaultKind(activeFault.step.Kind) {
		hasEv = true
		ev = schema.FaultEvent{
			StepIndex: activeFault.stepIndex,
			Kind:      activeFault.step.Kind,
			At:        activeFault.step.At,
			Path:      activeFault.step.Path,
			Triggered: false,
			Detail:    fmt.Sprintf("armed service fault %s did not trigger during step", activeFault.step.Kind),
		}
		for _, rec := range recs {
			if rec.Kind == activeFault.step.Kind && !matchedArmed {
				matchedArmed = true
				ev.Triggered = true
				if rec.At != "" && ev.At == "" {
					ev.At = rec.At
				}
				if rec.Detail != "" {
					ev.Detail = rec.Detail
				} else {
					ev.Detail = fmt.Sprintf("service fault %s triggered", rec.Kind)
				}
				tracker.anyFaultTriggered = true
				continue
			}
			tracker.anyFaultTriggered = true
			tracker.externalFaultEvents = append(tracker.externalFaultEvents, schema.FaultEvent{
				StepIndex: stepIdx,
				Kind:      rec.Kind,
				At:        rec.At,
				Triggered: true,
				Detail:    rec.Detail,
			})
		}
		return ev, hasEv
	}

	for _, rec := range recs {
		tracker.anyFaultTriggered = true
		tracker.externalFaultEvents = append(tracker.externalFaultEvents, schema.FaultEvent{
			StepIndex: stepIdx,
			Kind:      rec.Kind,
			At:        rec.At,
			Triggered: true,
			Detail:    rec.Detail,
		})
	}
	return schema.FaultEvent{}, false
}
