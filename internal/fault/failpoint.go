package fault

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
)

// Environment variables forming the deterministic failpoint handshake between harness and target subprocess.
const (
	EnvFailpoint       = "DEEPREL_FAILPOINT"
	EnvFailpointAction = "DEEPREL_FAILPOINT_ACTION"
	EnvFailpointBytes  = "DEEPREL_FAILPOINT_BYTES"
	EnvNotifyFD        = "DEEPREL_FP_NOTIFY_FD"
	EnvAckFD           = "DEEPREL_FP_ACK_FD"
	EnvBrokenPipeFD    = "DEEPREL_BROKEN_PIPE_FD"

	// Service-level fault env vars wired between the go-test adapter and faulttest helpers.
	EnvFaultKind       = "DEEPREL_FAULT_KIND"
	EnvFaultAt         = "DEEPREL_FAULT_AT"
	EnvFaultValue      = "DEEPREL_FAULT_VALUE"
	EnvFaultBytes      = "DEEPREL_FAULT_BYTES"
	EnvFaultCount      = "DEEPREL_FAULT_COUNT"
	EnvFaultTimeoutMS  = "DEEPREL_FAULT_TIMEOUT_MS"
	EnvFaultArgsJSON   = "DEEPREL_FAULT_ARGS_JSON"
	EnvFaultEventsFile = "DEEPREL_FAULT_EVENTS_FILE"
)

// ErrInjectedFailpoint is returned to target code when an "error" failpoint fires.
var ErrInjectedFailpoint = errors.New("deeprel: injected failpoint error")

// Hit checks whether the named failpoint is armed for the current subprocess.
//
// Protocol:
//   - If action is "sigkill" or "partial_write" or "timeout": writes "HIT:<name>\n" to
//     DEEPREL_FP_NOTIFY_FD and blocks reading DEEPREL_FP_ACK_FD so the harness can deliver
//     a deterministic OS SIGKILL or enforce a controlled timeout with zero sleep races.
//   - If action is "error": notifies the harness and returns ErrInjectedFailpoint.
//   - If action is "closed_pipe": notifies the harness, writes to DEEPREL_BROKEN_PIPE_FD
//     (producing real syscall.EPIPE), and returns the resulting I/O error.
func Hit(name string) error {
	armed := os.Getenv(EnvFailpoint)
	if armed == "" || armed != name {
		return nil
	}
	action := os.Getenv(EnvFailpointAction)
	if action == "" {
		action = KindSIGKILL
	}

	notifyFD, hasNotify := parseFDEnv(EnvNotifyFD)
	ackFD, hasAck := parseFDEnv(EnvAckFD)

	if hasNotify {
		_ = writeAllFD(notifyFD, []byte("HIT:"+name+"\n"))
	}

	switch action {
	case KindSIGKILL, KindPartialWrite, KindTimeout:
		if hasAck {
			// Block deterministically using raw syscall.Read (no os.NewFile GC finalizer closing inherited FDs).
			_ = readAckFD(ackFD)
		}
		return nil
	case "error", KindFailpoint:
		if hasAck {
			_ = readAckFD(ackFD)
		}
		return fmt.Errorf("%w: %s", ErrInjectedFailpoint, name)
	case KindClosedPipe:
		return WriteBrokenPipe([]byte("failpoint-probe\n"))
	default:
		return nil
	}
}

// PartialWriteBytes returns the configured byte prefix length when a partial_write failpoint is armed
// at the given name, or (0, false) otherwise.
func PartialWriteBytes(name string) (int, bool) {
	if os.Getenv(EnvFailpoint) != name {
		return 0, false
	}
	if os.Getenv(EnvFailpointAction) != KindPartialWrite {
		return 0, false
	}
	raw := os.Getenv(EnvFailpointBytes)
	if raw == "" {
		return 16, true
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 0 {
		return 16, true
	}
	return n, true
}

// WriteBrokenPipe writes payload to DEEPREL_BROKEN_PIPE_FD (with SIGPIPE ignored so Go returns EPIPE).
// Uses raw syscall.Write so inherited FDs are never closed by os.NewFile GC finalizers.
func WriteBrokenPipe(payload []byte) error {
	fd, ok := parseFDEnv(EnvBrokenPipeFD)
	if !ok {
		return errors.New("deeprel: broken pipe fd not configured")
	}
	signal.Ignore(syscall.SIGPIPE)
	if err := writeAllFD(fd, payload); err != nil {
		return err
	}
	return io.ErrClosedPipe
}

func writeAllFD(fd int, p []byte) error {
	for len(p) > 0 {
		n, err := syscall.Write(fd, p)
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		if err != nil {
			return err
		}
		if n <= 0 {
			return io.ErrShortWrite
		}
		p = p[n:]
	}
	return nil
}

func readAckFD(fd int) error {
	var b [1]byte
	for {
		n, err := syscall.Read(fd, b[:])
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		if err != nil {
			return err
		}
		if n == 0 || b[0] == '\n' {
			return nil
		}
	}
}

func parseFDEnv(env string) (int, bool) {
	raw := strings.TrimSpace(os.Getenv(env))
	if raw == "" {
		return 0, false
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 3 {
		return 0, false
	}
	return n, true
}
