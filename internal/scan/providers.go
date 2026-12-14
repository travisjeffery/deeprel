package scan

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"sort"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/travisjeffery/deeprel/internal/oracle"
	"github.com/travisjeffery/deeprel/internal/schema"
)

const (
	defaultProviderTimeout = 60 * time.Second
	maxProviderResponse    = 2 << 20 // 2 MiB
)

// MockScanner is a deterministic offline Stage 1 provider for local testing and CI.
type MockScanner struct{}

func (m *MockScanner) Name() string { return "mock" }

func (m *MockScanner) Scan(_ context.Context, req Request) ([]schema.Candidate, error) {
	var out []schema.Candidate
	for _, f := range req.Files {
		lower := strings.ToLower(f.Content)
		if strings.Contains(lower, "after_deliver_before_commit") || strings.Contains(lower, "receiver_log") {
			out = append(out, schema.Candidate{
				Class:      schema.ClassCrashAfterSideEffect,
				Title:      "Crash window after external side-effect delivery",
				Summary:    "External delivery occurs before durable outbox commit; SIGKILL in this window duplicates the effect.",
				Severity:   "high",
				Confidence: 0.90,
				Locations:  []schema.Location{{File: f.Path, Line: 1, Symbol: "deliverBuggy"}},
				Sources:    []string{"llm:mock"},
				Invariant:  oracle.InvariantAtMostOnceDelivery,
				Evidence:   []string{"mock-llm: detected external sink write prior to local commit"},
			})
		}
		if strings.Contains(lower, "writeinplaceunsafe") || strings.Contains(lower, "o_trunc") {
			out = append(out, schema.Candidate{
				Class:      schema.ClassPartialWriteIOTimeout,
				Title:      "In-place state overwrite without atomic rename",
				Summary:    "State file is truncated and overwritten directly; crash mid-write tears durable JSON.",
				Severity:   "high",
				Confidence: 0.88,
				Locations:  []schema.Location{{File: f.Path, Line: 1, Symbol: "writeInPlaceUnsafe"}},
				Sources:    []string{"llm:mock"},
				Invariant:  oracle.InvariantIdempotentApplyAndState,
				Evidence:   []string{"mock-llm: O_TRUNC direct overwrite without temp+fsync+rename"},
			})
		}
		if strings.Contains(lower, "restorebuggy") {
			out = append(out, schema.Candidate{
				Class:      schema.ClassStaleRestoreReopen,
				Title:      "Stale snapshot restore regresses lease generation",
				Summary:    "Restoring snapshot state without advancing a durable monotonic witness allows stale writers to reopen old leases.",
				Severity:   "high",
				Confidence: 0.89,
				Locations:  []schema.Location{{File: f.Path, Line: 1, Symbol: "restoreBuggy"}},
				Sources:    []string{"llm:mock"},
				Invariant:  oracle.InvariantMonotonicGenerationFence,
				Evidence:   []string{"mock-llm: snapshot restore overwrites state generation without witness bump"},
			})
		}
	}
	return out, nil
}

// OpenAIScanner calls an OpenAI-compatible /v1/chat/completions endpoint with bounded
// timeout and strict JSON response parsing.
type OpenAIScanner struct {
	BaseURL string
	APIKey  string
	Model   string
	Timeout time.Duration
	Client  *http.Client
}

func (o *OpenAIScanner) Name() string { return "openai" }

func (o *OpenAIScanner) Scan(ctx context.Context, req Request) ([]schema.Candidate, error) {
	if strings.TrimSpace(o.BaseURL) == "" {
		return nil, errors.New("openai scanner requires non-empty BaseURL")
	}
	model := o.Model
	if model == "" {
		model = "gpt-4o-mini"
	}
	client := o.Client
	if client == nil {
		timeout := o.Timeout
		if timeout <= 0 {
			timeout = defaultProviderTimeout
		}
		client = &http.Client{Timeout: timeout}
	}

	userPayload, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	bodyObj := map[string]any{
		"model": model,
		"messages": []map[string]string{
			{
				"role":    "system",
				"content": "Identify reliability hazards across crash-after-side-effect, non-idempotent-retry, lease-fence-regression, stale-restore-reopen, partial-write-io-timeout, and state-machine-race. Respond strictly with JSON: {\"candidates\": [...]}",
			},
			{
				"role":    "user",
				"content": string(userPayload),
			},
		},
		"temperature": 0,
	}
	reqBytes, err := json.Marshal(bodyObj)
	if err != nil {
		return nil, err
	}

	endpoint := strings.TrimRight(o.BaseURL, "/") + "/v1/chat/completions"
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(reqBytes))
	if err != nil {
		return nil, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	if o.APIKey != "" {
		httpReq.Header.Set("Authorization", "Bearer "+o.APIKey)
	}

	resp, err := client.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("openai scan request failed: %w", err)
	}
	defer resp.Body.Close()

	rawResp, err := io.ReadAll(io.LimitReader(resp.Body, maxProviderResponse+1))
	if err != nil {
		return nil, fmt.Errorf("read openai response: %w", err)
	}
	if len(rawResp) > maxProviderResponse {
		return nil, fmt.Errorf("openai response exceeds maximum size (%d bytes)", maxProviderResponse)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("openai endpoint returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(rawResp)))
	}

	var completion struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}
	if err := json.Unmarshal(rawResp, &completion); err != nil {
		return nil, fmt.Errorf("parse openai completion envelope: %w", err)
	}
	if len(completion.Choices) == 0 {
		return nil, errors.New("openai completion returned no choices")
	}

	return parseCandidateResponse([]byte(completion.Choices[0].Message.Content), "llm:openai")
}

// CLIScanner invokes an external CLI command (explicit argv, no shell) passing Request JSON
// on stdin and reading candidate JSON on stdout.
type CLIScanner struct {
	Command []string
	Timeout time.Duration
	PassEnv []string // optional allowlist of parent environment variable names to pass through
}

func (c *CLIScanner) Name() string { return "cli" }

func (c *CLIScanner) Scan(ctx context.Context, req Request) ([]schema.Candidate, error) {
	if len(c.Command) == 0 || strings.TrimSpace(c.Command[0]) == "" {
		return nil, errors.New("cli scanner requires non-empty command argv")
	}
	timeout := c.Timeout
	if timeout <= 0 {
		timeout = defaultProviderTimeout
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	env, err := buildScannerEnv(c.PassEnv)
	if err != nil {
		return nil, err
	}

	inBytes, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}

	cmd := exec.CommandContext(runCtx, c.Command[0], c.Command[1:]...)
	cmd.Stdin = bytes.NewReader(inBytes)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process != nil {
			return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		}
		return nil
	}
	cmd.Env = env
	stdout := &cappedBuffer{max: maxProviderResponse}
	stderr := &cappedBuffer{max: 256 << 10}
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("cli scanner command failed: %w: %s", err, strings.TrimSpace(stderr.String()))
	}
	if stdout.overflow {
		return nil, fmt.Errorf("cli scanner stdout exceeds maximum size (%d bytes)", maxProviderResponse)
	}
	return parseCandidateResponse(stdout.Bytes(), "llm:cli")
}

func buildScannerEnv(passEnv []string) ([]string, error) {
	envMap := map[string]string{
		"PATH":   os.Getenv("PATH"),
		"HOME":   os.TempDir(),
		"TMPDIR": os.TempDir(),
	}
	for _, raw := range passEnv {
		for _, part := range strings.Split(raw, ",") {
			name := strings.TrimSpace(part)
			if name == "" {
				return nil, errors.New("empty environment variable name in PassEnv")
			}
			if strings.ContainsAny(name, "=\x00\r\n") {
				return nil, fmt.Errorf("invalid environment variable name %q", name)
			}
			if val, ok := os.LookupEnv(name); ok {
				envMap[name] = val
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
	return out, nil
}

type cappedBuffer struct {
	buf      bytes.Buffer
	max      int
	overflow bool
}

func (c *cappedBuffer) Write(p []byte) (int, error) {
	rem := c.max - c.buf.Len()
	if rem <= 0 {
		c.overflow = true
		return len(p), nil
	}
	if len(p) > rem {
		_, _ = c.buf.Write(p[:rem])
		c.overflow = true
		return len(p), nil
	}
	_, _ = c.buf.Write(p)
	return len(p), nil
}

func (c *cappedBuffer) Bytes() []byte  { return c.buf.Bytes() }
func (c *cappedBuffer) String() string { return c.buf.String() }

func parseCandidateResponse(raw []byte, defaultSource string) ([]schema.Candidate, error) {
	if !utf8.Valid(raw) {
		return nil, errors.New("scanner provider response contains invalid UTF-8")
	}
	trimmed := bytes.TrimPrefix(bytes.TrimSpace(raw), []byte{0xEF, 0xBB, 0xBF})
	trimmed = bytes.TrimSpace(trimmed)
	if len(trimmed) == 0 {
		return nil, errors.New("empty scanner provider response")
	}
	// Accept either {"candidates":[...]} or a bare JSON array [...].
	var list []schema.Candidate
	if trimmed[0] == '[' {
		if err := json.Unmarshal(trimmed, &list); err != nil {
			return nil, fmt.Errorf("parse candidate array: %w", err)
		}
	} else {
		var env struct {
			Candidates []schema.Candidate `json:"candidates"`
		}
		if err := json.Unmarshal(trimmed, &env); err != nil {
			return nil, fmt.Errorf("parse candidate envelope: %w", err)
		}
		list = env.Candidates
	}
	for i := range list {
		if len(list[i].Sources) == 0 {
			list[i].Sources = []string{defaultSource}
		}
	}
	return list, nil
}
