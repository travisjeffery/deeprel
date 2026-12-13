package fix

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
	"strings"
	"syscall"
	"time"

	"github.com/travisjeffery/deeprel/internal/schema"
)

const (
	defaultFixerTimeout = 30 * time.Second
	maxFixerResponse    = 2 << 20
)

// MockFixer is a deterministic offline Stage 3 provider supporting either scripted patch
// sequences (e.g., bad patch followed by good patch) or built-in fixture hardening patches.
type MockFixer struct {
	Scripted []schema.Patch
}

func (m *MockFixer) Name() string { return "mock" }

func (m *MockFixer) Propose(_ context.Context, req Request) (schema.Patch, error) {
	if len(m.Scripted) > 0 {
		idx := req.Iteration - 1
		if idx < 0 {
			idx = 0
		}
		if idx >= len(m.Scripted) {
			idx = len(m.Scripted) - 1
		}
		return m.Scripted[idx], nil
	}

	// Deterministic offline hardening rules for the bundled realistic fixtures.
	for _, f := range req.Files {
		if f.Path == "main.go" {
			if strings.Contains(f.Content, "return deliverBuggy(stateDir)") {
				return schema.Patch{
					Summary: "Route deliver and restart through staged-intent + receiver receipt reconciliation",
					Edits: []schema.FileEdit{
						{
							Path:    "main.go",
							OldText: "\t\treturn deliverBuggy(stateDir)",
							NewText: "\t\treturn deliverFixed(stateDir)",
						},
						{
							Path:    "main.go",
							OldText: "\t\t// Buggy restart simply reloads outbox without reconciling external receiver receipts.\n\t\t_, err := loadOutbox(stateDir)\n\t\treturn err",
							NewText: "\t\treturn reconcileStaged(stateDir)",
						},
					},
				}, nil
			}
			if strings.Contains(f.Content, "return applyBuggy(stateDir, key, amt)") {
				return schema.Patch{
					Summary: "Enable idempotency-key deduplication and atomic temp+fsync+rename state persistence",
					Edits: []schema.FileEdit{
						{
							Path:    "main.go",
							OldText: "\t\treturn applyBuggy(stateDir, key, amt)",
							NewText: "\t\treturn applyFixed(stateDir, key, amt)",
						},
					},
				}, nil
			}
			if strings.Contains(f.Content, "return restoreBuggy(stateDir)") {
				return schema.Patch{
					Summary: "Enforce monotonic witness generation fence across acquire, restore, and write",
					Edits: []schema.FileEdit{
						{
							Path:    "main.go",
							OldText: "\t\treturn acquireBuggy(stateDir, owner, gen)",
							NewText: "\t\treturn acquireFixed(stateDir, owner, gen)",
						},
						{
							Path:    "main.go",
							OldText: "\t\treturn restoreBuggy(stateDir)",
							NewText: "\t\treturn restoreFixed(stateDir)",
						},
						{
							Path:    "main.go",
							OldText: "\t\treturn writeBuggy(stateDir, owner, value, gen)",
							NewText: "\t\treturn writeFixed(stateDir, owner, value, gen)",
						},
					},
				}, nil
			}
		}
	}

	return schema.Patch{Summary: "no offline mock patch matched"}, nil
}

// OpenAIFixer calls an OpenAI-compatible /v1/chat/completions endpoint to propose a Patch JSON.
type OpenAIFixer struct {
	BaseURL string
	APIKey  string
	Model   string
	Client  *http.Client
}

func (o *OpenAIFixer) Name() string { return "openai" }

func (o *OpenAIFixer) Propose(ctx context.Context, req Request) (schema.Patch, error) {
	if strings.TrimSpace(o.BaseURL) == "" {
		return schema.Patch{}, errors.New("openai fixer requires non-empty BaseURL")
	}
	model := o.Model
	if model == "" {
		model = "gpt-4o-mini"
	}
	client := o.Client
	if client == nil {
		client = &http.Client{Timeout: defaultFixerTimeout}
	}

	userPayload, err := json.Marshal(req)
	if err != nil {
		return schema.Patch{}, err
	}
	bodyObj := map[string]any{
		"model": model,
		"messages": []map[string]string{
			{
				"role":    "system",
				"content": "Propose a minimal reliability fix patch as strict JSON: {\"summary\":\"...\",\"edits\":[{\"path\":\"...\",\"old_text\":\"...\",\"new_text\":\"...\"}]}",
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
		return schema.Patch{}, err
	}

	endpoint := strings.TrimRight(o.BaseURL, "/") + "/v1/chat/completions"
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(reqBytes))
	if err != nil {
		return schema.Patch{}, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	if o.APIKey != "" {
		httpReq.Header.Set("Authorization", "Bearer "+o.APIKey)
	}

	resp, err := client.Do(httpReq)
	if err != nil {
		return schema.Patch{}, fmt.Errorf("openai fixer request failed: %w", err)
	}
	defer resp.Body.Close()

	rawResp, err := io.ReadAll(io.LimitReader(resp.Body, maxFixerResponse+1))
	if err != nil {
		return schema.Patch{}, fmt.Errorf("read openai fixer response: %w", err)
	}
	if len(rawResp) > maxFixerResponse {
		return schema.Patch{}, fmt.Errorf("openai fixer response exceeds maximum size (%d bytes)", maxFixerResponse)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return schema.Patch{}, fmt.Errorf("openai fixer returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(rawResp)))
	}

	var completion struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}
	if err := json.Unmarshal(rawResp, &completion); err != nil {
		return schema.Patch{}, fmt.Errorf("parse openai fixer envelope: %w", err)
	}
	if len(completion.Choices) == 0 {
		return schema.Patch{}, errors.New("openai fixer returned no choices")
	}

	var patch schema.Patch
	if err := json.Unmarshal([]byte(completion.Choices[0].Message.Content), &patch); err != nil {
		return schema.Patch{}, fmt.Errorf("parse patch JSON: %w", err)
	}
	return patch, nil
}

// CLIFixer invokes an external CLI command (explicit argv, no shell) with Request JSON on stdin
// and expects a Patch JSON object on stdout.
type CLIFixer struct {
	Command []string
	Timeout time.Duration
}

func (c *CLIFixer) Name() string { return "cli" }

func (c *CLIFixer) Propose(ctx context.Context, req Request) (schema.Patch, error) {
	if len(c.Command) == 0 || strings.TrimSpace(c.Command[0]) == "" {
		return schema.Patch{}, errors.New("cli fixer requires non-empty command argv")
	}
	timeout := c.Timeout
	if timeout <= 0 {
		timeout = defaultFixerTimeout
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	inBytes, err := json.Marshal(req)
	if err != nil {
		return schema.Patch{}, err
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
	cmd.Env = []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + os.TempDir(),
		"TMPDIR=" + os.TempDir(),
	}
	stdout := &cappedBuffer{max: maxFixerResponse}
	stderr := &cappedBuffer{max: 256 << 10}
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	if err := cmd.Run(); err != nil {
		return schema.Patch{}, fmt.Errorf("cli fixer command failed: %w: %s", err, strings.TrimSpace(stderr.String()))
	}
	if stdout.overflow {
		return schema.Patch{}, fmt.Errorf("cli fixer stdout exceeds maximum size (%d bytes)", maxFixerResponse)
	}
	var patch schema.Patch
	if err := json.Unmarshal(bytes.TrimSpace(stdout.Bytes()), &patch); err != nil {
		return schema.Patch{}, fmt.Errorf("parse cli fixer patch JSON: %w", err)
	}
	return patch, nil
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
