package fault

import (
	"bufio"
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
		notifyFile := os.NewFile(uintptr(notifyFD), "deeprel-fp-notify")
		if notifyFile != nil {
			_, _ = fmt.Fprintf(notifyFile, "HIT:%s\n", name)
			// Do not close notifyFile abruptly if still needed; flush is immediate on pipe write.
		}
	}

	switch action {
	case KindSIGKILL, KindPartialWrite, KindTimeout:
		if hasAck {
			ackFile := os.NewFile(uintptr(ackFD), "deeprel-fp-ack")
			if ackFile != nil {
				// Block deterministically until harness delivers SIGKILL or releases the pipe.
				buf := make([]byte, 64)
				_, _ = ackFile.Read(buf)
			}
		}
		return nil
	case "error", KindFailpoint:
		if hasAck {
			ackFile := os.NewFile(uintptr(ackFD), "deeprel-fp-ack")
			if ackFile != nil {
				reader := bufio.NewReader(ackFile)
				_, _ = reader.ReadString('\n')
			}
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
func WriteBrokenPipe(payload []byte) error {
	fd, ok := parseFDEnv(EnvBrokenPipeFD)
	if !ok {
		return errors.New("deeprel: broken pipe fd not configured")
	}
	signal.Ignore(syscall.SIGPIPE)
	f := os.NewFile(uintptr(fd), "deeprel-broken-pipe")
	if f == nil {
		return errors.New("deeprel: invalid broken pipe fd")
	}
	_, err := f.Write(payload)
	if err != nil {
		return err
	}
	return io.ErrClosedPipe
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
