package schema

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"path/filepath"
	"strings"
)

// Supported generic Stage 2 target adapter kinds.
const (
	TargetAdapterCLI      = "cli"
	TargetAdapterHTTP     = "http"
	TargetAdapterGoTest   = "go-test"
	TargetAdapterRustTest = "rust-test"
	TargetAdapterCluster  = "cluster"

	// MaxClusterNodes bounds the number of managed daemon processes in a single cluster run.
	MaxClusterNodes = 16
)

// TargetBuildSpec describes an optional offline build command run once before sandbox execution.
type TargetBuildSpec struct {
	Cmd       []string `json:"cmd"`
	Dir       string   `json:"dir,omitempty"`
	Binary    string   `json:"binary,omitempty"`
	TimeoutMS int      `json:"timeout_ms,omitempty"`
}

// TargetModeOverride supplies mode-specific CLI arguments and environment variables (e.g. buggy vs fixed).
type TargetModeOverride struct {
	Args []string          `json:"args,omitempty"`
	Env  map[string]string `json:"env,omitempty"`
}

// TargetHTTPSpec configures a managed loopback or Unix-socket HTTP service target.
type TargetHTTPSpec struct {
	HealthURL         string            `json:"health_url"`
	BaseURL           string            `json:"base_url,omitempty"`
	ReadyTimeoutMS    int               `json:"ready_timeout_ms,omitempty"`
	ShutdownTimeoutMS int               `json:"shutdown_timeout_ms,omitempty"`
	DefaultMethod     string            `json:"default_method,omitempty"`
	DefaultPath       string            `json:"default_path,omitempty"`
	IdempotencyHeader string            `json:"idempotency_header,omitempty"`
	Headers           map[string]string `json:"headers,omitempty"`
}

// TargetGoTestSpec configures compiling and executing a Go test binary inside the sandbox.
type TargetGoTestSpec struct {
	Package          string `json:"package,omitempty"`
	TestPattern      string `json:"test_pattern,omitempty"`
	CompileTimeoutMS int    `json:"compile_timeout_ms,omitempty"`
}

// TargetRustTestSpec configures compiling and executing a Cargo/Rust test binary inside the sandbox.
type TargetRustTestSpec struct {
	Package          string `json:"package,omitempty"`
	TestTarget       string `json:"test_target,omitempty"`
	TestPattern      string `json:"test_pattern,omitempty"`
	CompileTimeoutMS int    `json:"compile_timeout_ms,omitempty"`
}

// TargetClusterNodeSpec declares an explicit cluster member ID and optional per-node command/args/env overrides.
type TargetClusterNodeSpec struct {
	ID         string            `json:"id"`
	Command    []string          `json:"command,omitempty"`
	Args       []string          `json:"args,omitempty"`
	Env        map[string]string `json:"env,omitempty"`
	ClientPort *bool             `json:"client_port,omitempty"`
}

// TargetClusterSpec configures a declarative multi-node daemon cluster with a built-in L4 TCP chaos proxy.
type TargetClusterSpec struct {
	NodeCount         int                     `json:"node_count,omitempty"`
	Nodes             []TargetClusterNodeSpec `json:"nodes,omitempty"`
	ReadyTimeoutMS    int                     `json:"ready_timeout_ms,omitempty"`
	ShutdownTimeoutMS int                     `json:"shutdown_timeout_ms,omitempty"`
	ClientPorts       bool                    `json:"client_ports,omitempty"`
	InboundProxy      bool                    `json:"inbound_proxy,omitempty"`
	StepCmd           []string                `json:"step_cmd,omitempty"`
	ReadyMode         string                  `json:"ready_mode,omitempty"`  // tcp (default) | http
	HealthPath        string                  `json:"health_path,omitempty"` // used when ready_mode == "http"
}

// TargetStateFile declares a durable state file inside DEEPREL_STATE_DIR verified by the deterministic observer.
type TargetStateFile struct {
	Path           string `json:"path"`
	Format         string `json:"format,omitempty"` // json | jsonl | non_empty | exists
	Required       bool   `json:"required,omitempty"`
	UniqueKeyField string `json:"unique_key_field,omitempty"`
	BalanceField   string `json:"balance_field,omitempty"`
}

// TargetStepTemplate maps a cassette step op to explicit argv or HTTP request parameters.
// A nil Args slice means unspecified (fall back to default CLI flag forwarding), whereas a
// non-nil empty slice ([]string{}) explicitly passes zero extra step arguments.
type TargetStepTemplate struct {
	Args         []string          `json:"args,omitempty"`
	Method       string            `json:"method,omitempty"`
	Path         string            `json:"path,omitempty"`
	Body         string            `json:"body,omitempty"`
	Headers      map[string]string `json:"headers,omitempty"`
	ExpectStatus int               `json:"expect_status,omitempty"`
}

// MarshalJSON preserves explicit empty args:[] slices (Args != nil) while omitting nil Args.
func (t TargetStepTemplate) MarshalJSON() ([]byte, error) {
	type wire struct {
		Args         *[]string         `json:"args,omitempty"`
		Method       string            `json:"method,omitempty"`
		Path         string            `json:"path,omitempty"`
		Body         string            `json:"body,omitempty"`
		Headers      map[string]string `json:"headers,omitempty"`
		ExpectStatus int               `json:"expect_status,omitempty"`
	}
	w := wire{
		Method:       t.Method,
		Path:         t.Path,
		Body:         t.Body,
		Headers:      t.Headers,
		ExpectStatus: t.ExpectStatus,
	}
	if t.Args != nil {
		cp := make([]string, len(t.Args))
		copy(cp, t.Args)
		w.Args = &cp
	}
	return json.Marshal(w)
}

// TargetManifest is the declarative Stage 2 target onboarding manifest (schema: 1, kind: "deeprel-target").
type TargetManifest struct {
	Schema        int                           `json:"schema"`
	Kind          string                        `json:"kind"` // "deeprel-target"
	Name          string                        `json:"name"`
	Adapter       string                        `json:"adapter"` // cli | http | go-test | rust-test | cluster
	WorkDir       string                        `json:"workdir,omitempty"`
	CGO           bool                          `json:"cgo,omitempty"`
	Build         *TargetBuildSpec              `json:"build,omitempty"`
	Command       []string                      `json:"command,omitempty"`
	Args          []string                      `json:"args,omitempty"`
	Env           map[string]string             `json:"env,omitempty"`
	PassEnv       []string                      `json:"pass_env,omitempty"`
	Modes         map[string]TargetModeOverride `json:"modes,omitempty"`
	HTTP          *TargetHTTPSpec               `json:"http,omitempty"`
	GoTest        *TargetGoTestSpec             `json:"go_test,omitempty"`
	RustTest      *TargetRustTestSpec           `json:"rust_test,omitempty"`
	Cluster       *TargetClusterSpec            `json:"cluster,omitempty"`
	StateFiles    []TargetStateFile             `json:"state_files,omitempty"`
	SocketPath    string                        `json:"socket_path,omitempty"`
	LockPath      string                        `json:"lock_path,omitempty"`
	ObserveCmd    []string                      `json:"observe_cmd,omitempty"`
	Oracle        *OracleSpec                   `json:"oracle,omitempty"`
	StepTemplates map[string]TargetStepTemplate `json:"step_templates,omitempty"`
	Metadata      map[string]string             `json:"metadata,omitempty"`
}

// InitTargetReport is the structured output of `deeprel init-target`.
type InitTargetReport struct {
	Schema       int               `json:"schema"`
	Kind         string            `json:"kind"` // "deeprel-init-target"
	Name         string            `json:"name"`
	Adapter      string            `json:"adapter"`
	DetectedFrom string            `json:"detected_from,omitempty"`
	Repo         string            `json:"repo"`
	OutDir       string            `json:"out_dir"`
	ManifestPath string            `json:"manifest_path"`
	Cassettes    []string          `json:"cassettes"`
	Templates    []string          `json:"templates,omitempty"`
	ReadmePath   string            `json:"readme_path,omitempty"`
	Commands     map[string]string `json:"commands,omitempty"`
}

var (
	allowedTargetManifestKeys = map[string]struct{}{
		"schema":         {},
		"kind":           {},
		"name":           {},
		"adapter":        {},
		"workdir":        {},
		"cgo":            {},
		"build":          {},
		"command":        {},
		"args":           {},
		"env":            {},
		"pass_env":       {},
		"modes":          {},
		"http":           {},
		"go_test":        {},
		"rust_test":      {},
		"cluster":        {},
		"state_files":    {},
		"socket_path":    {},
		"lock_path":      {},
		"observe_cmd":    {},
		"oracle":         {},
		"step_templates": {},
		"metadata":       {},
	}
	allowedTargetBuildKeys = map[string]struct{}{
		"cmd":        {},
		"dir":        {},
		"binary":     {},
		"timeout_ms": {},
	}
	allowedTargetModeKeys = map[string]struct{}{
		"args": {},
		"env":  {},
	}
	allowedTargetHTTPKeys = map[string]struct{}{
		"health_url":          {},
		"base_url":            {},
		"ready_timeout_ms":    {},
		"shutdown_timeout_ms": {},
		"default_method":      {},
		"default_path":        {},
		"idempotency_header":  {},
		"headers":             {},
	}
	allowedTargetGoTestKeys = map[string]struct{}{
		"package":            {},
		"test_pattern":       {},
		"compile_timeout_ms": {},
	}
	allowedTargetRustTestKeys = map[string]struct{}{
		"package":            {},
		"test_target":        {},
		"test_pattern":       {},
		"compile_timeout_ms": {},
	}
	allowedTargetClusterKeys = map[string]struct{}{
		"node_count":          {},
		"nodes":               {},
		"ready_timeout_ms":    {},
		"shutdown_timeout_ms": {},
		"client_ports":        {},
		"inbound_proxy":       {},
		"step_cmd":            {},
		"ready_mode":          {},
		"health_path":         {},
	}
	allowedTargetClusterNodeKeys = map[string]struct{}{
		"id":          {},
		"command":     {},
		"args":        {},
		"env":         {},
		"client_port": {},
	}
	allowedTargetStateFileKeys = map[string]struct{}{
		"path":             {},
		"format":           {},
		"required":         {},
		"unique_key_field": {},
		"balance_field":    {},
	}
	allowedTargetStepTemplateKeys = map[string]struct{}{
		"args":          {},
		"method":        {},
		"path":          {},
		"body":          {},
		"headers":       {},
		"expect_status": {},
	}
	allowedInitTargetReportKeys = map[string]struct{}{
		"schema":        {},
		"kind":          {},
		"name":          {},
		"adapter":       {},
		"detected_from": {},
		"repo":          {},
		"out_dir":       {},
		"manifest_path": {},
		"cassettes":     {},
		"templates":     {},
		"readme_path":   {},
		"commands":      {},
	}
)

// ParseTargetManifest strictly decodes a Stage 2 TargetManifest v1 JSON document.
func ParseTargetManifest(raw []byte) (*TargetManifest, error) {
	obj, err := StrictParseObject(raw, MaxCassetteBytes)
	if err != nil {
		return nil, fmt.Errorf("target manifest parse error: %w", err)
	}
	if err := checkAllowedKeys(obj, allowedTargetManifestKeys, "target manifest"); err != nil {
		return nil, err
	}
	ver, err := requireExactInt(obj, "schema")
	if err != nil {
		return nil, err
	}
	if ver != SchemaVersion1 {
		return nil, fmt.Errorf("unsupported target manifest schema %d (expected %d)", ver, SchemaVersion1)
	}
	kind, ok, err := optionalString(obj, "kind")
	if err != nil {
		return nil, err
	}
	if !ok || kind != "deeprel-target" {
		return nil, fmt.Errorf("invalid target manifest kind %q (expected \"deeprel-target\")", kind)
	}

	m := &TargetManifest{
		Schema: ver,
		Kind:   kind,
	}
	if m.Name, _, err = optionalString(obj, "name"); err != nil {
		return nil, err
	}
	if m.Adapter, _, err = optionalString(obj, "adapter"); err != nil {
		return nil, err
	}
	if m.WorkDir, _, err = optionalString(obj, "workdir"); err != nil {
		return nil, err
	}
	if m.CGO, _, err = optionalBool(obj, "cgo"); err != nil {
		return nil, err
	}
	if m.Command, err = optionalStringSlice(obj, "command"); err != nil {
		return nil, err
	}
	if m.Args, err = optionalStringSlice(obj, "args"); err != nil {
		return nil, err
	}
	if m.Env, err = optionalStringMap(obj, "env"); err != nil {
		return nil, err
	}
	if m.PassEnv, err = optionalStringSlice(obj, "pass_env"); err != nil {
		return nil, err
	}
	if m.SocketPath, _, err = optionalString(obj, "socket_path"); err != nil {
		return nil, err
	}
	if m.LockPath, _, err = optionalString(obj, "lock_path"); err != nil {
		return nil, err
	}
	if m.ObserveCmd, err = optionalStringSlice(obj, "observe_cmd"); err != nil {
		return nil, err
	}
	if m.Metadata, err = optionalStringMap(obj, "metadata"); err != nil {
		return nil, err
	}

	if rawBuild, exists := obj["build"]; exists && rawBuild != nil {
		bObj, ok := rawBuild.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("field \"build\" must be an object, got %T", rawBuild)
		}
		if err := checkAllowedKeys(bObj, allowedTargetBuildKeys, "target.build"); err != nil {
			return nil, err
		}
		b := &TargetBuildSpec{}
		if b.Cmd, err = optionalStringSlice(bObj, "cmd"); err != nil {
			return nil, err
		}
		if b.Dir, _, err = optionalString(bObj, "dir"); err != nil {
			return nil, err
		}
		if b.Binary, _, err = optionalString(bObj, "binary"); err != nil {
			return nil, err
		}
		if b.TimeoutMS, _, err = optionalInt(bObj, "timeout_ms"); err != nil {
			return nil, err
		}
		m.Build = b
	}

	if rawModes, exists := obj["modes"]; exists && rawModes != nil {
		modesObj, ok := rawModes.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("field \"modes\" must be an object, got %T", rawModes)
		}
		m.Modes = make(map[string]TargetModeOverride, len(modesObj))
		for modeName, rawVal := range modesObj {
			mo, ok := rawVal.(map[string]any)
			if !ok {
				return nil, fmt.Errorf("modes[%q] must be an object, got %T", modeName, rawVal)
			}
			if err := checkAllowedKeys(mo, allowedTargetModeKeys, "target.modes."+modeName); err != nil {
				return nil, err
			}
			var ov TargetModeOverride
			if ov.Args, err = optionalStringSlice(mo, "args"); err != nil {
				return nil, err
			}
			if ov.Env, err = optionalStringMap(mo, "env"); err != nil {
				return nil, err
			}
			m.Modes[modeName] = ov
		}
	}

	if rawHTTP, exists := obj["http"]; exists && rawHTTP != nil {
		hObj, ok := rawHTTP.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("field \"http\" must be an object, got %T", rawHTTP)
		}
		if err := checkAllowedKeys(hObj, allowedTargetHTTPKeys, "target.http"); err != nil {
			return nil, err
		}
		h := &TargetHTTPSpec{}
		if h.HealthURL, _, err = optionalString(hObj, "health_url"); err != nil {
			return nil, err
		}
		if h.BaseURL, _, err = optionalString(hObj, "base_url"); err != nil {
			return nil, err
		}
		if h.ReadyTimeoutMS, _, err = optionalInt(hObj, "ready_timeout_ms"); err != nil {
			return nil, err
		}
		if h.ShutdownTimeoutMS, _, err = optionalInt(hObj, "shutdown_timeout_ms"); err != nil {
			return nil, err
		}
		if h.DefaultMethod, _, err = optionalString(hObj, "default_method"); err != nil {
			return nil, err
		}
		if h.DefaultPath, _, err = optionalString(hObj, "default_path"); err != nil {
			return nil, err
		}
		if h.IdempotencyHeader, _, err = optionalString(hObj, "idempotency_header"); err != nil {
			return nil, err
		}
		if h.Headers, err = optionalStringMap(hObj, "headers"); err != nil {
			return nil, err
		}
		m.HTTP = h
	}

	if rawGT, exists := obj["go_test"]; exists && rawGT != nil {
		gObj, ok := rawGT.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("field \"go_test\" must be an object, got %T", rawGT)
		}
		if err := checkAllowedKeys(gObj, allowedTargetGoTestKeys, "target.go_test"); err != nil {
			return nil, err
		}
		gt := &TargetGoTestSpec{}
		if gt.Package, _, err = optionalString(gObj, "package"); err != nil {
			return nil, err
		}
		if gt.TestPattern, _, err = optionalString(gObj, "test_pattern"); err != nil {
			return nil, err
		}
		if gt.CompileTimeoutMS, _, err = optionalInt(gObj, "compile_timeout_ms"); err != nil {
			return nil, err
		}
		m.GoTest = gt
	}

	if rawRT, exists := obj["rust_test"]; exists && rawRT != nil {
		rObj, ok := rawRT.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("field \"rust_test\" must be an object, got %T", rawRT)
		}
		if err := checkAllowedKeys(rObj, allowedTargetRustTestKeys, "target.rust_test"); err != nil {
			return nil, err
		}
		rt := &TargetRustTestSpec{}
		if rt.Package, _, err = optionalString(rObj, "package"); err != nil {
			return nil, err
		}
		if rt.TestTarget, _, err = optionalString(rObj, "test_target"); err != nil {
			return nil, err
		}
		if rt.TestPattern, _, err = optionalString(rObj, "test_pattern"); err != nil {
			return nil, err
		}
		if rt.CompileTimeoutMS, _, err = optionalInt(rObj, "compile_timeout_ms"); err != nil {
			return nil, err
		}
		m.RustTest = rt
	}

	if rawCluster, exists := obj["cluster"]; exists && rawCluster != nil {
		cObj, ok := rawCluster.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("field \"cluster\" must be an object, got %T", rawCluster)
		}
		if err := checkAllowedKeys(cObj, allowedTargetClusterKeys, "target.cluster"); err != nil {
			return nil, err
		}
		cs := &TargetClusterSpec{}
		if cs.NodeCount, _, err = optionalInt(cObj, "node_count"); err != nil {
			return nil, err
		}
		if cs.ReadyTimeoutMS, _, err = optionalInt(cObj, "ready_timeout_ms"); err != nil {
			return nil, err
		}
		if cs.ShutdownTimeoutMS, _, err = optionalInt(cObj, "shutdown_timeout_ms"); err != nil {
			return nil, err
		}
		if cs.ClientPorts, _, err = optionalBool(cObj, "client_ports"); err != nil {
			return nil, err
		}
		if cs.InboundProxy, _, err = optionalBool(cObj, "inbound_proxy"); err != nil {
			return nil, err
		}
		if cs.StepCmd, err = optionalStringSlice(cObj, "step_cmd"); err != nil {
			return nil, err
		}
		if cs.ReadyMode, _, err = optionalString(cObj, "ready_mode"); err != nil {
			return nil, err
		}
		if cs.HealthPath, _, err = optionalString(cObj, "health_path"); err != nil {
			return nil, err
		}
		if rawNodes, exists := cObj["nodes"]; exists && rawNodes != nil {
			arr, ok := rawNodes.([]any)
			if !ok {
				return nil, fmt.Errorf("cluster.nodes must be an array, got %T", rawNodes)
			}
			cs.Nodes = make([]TargetClusterNodeSpec, 0, len(arr))
			for i, elem := range arr {
				nObj, ok := elem.(map[string]any)
				if !ok {
					return nil, fmt.Errorf("cluster.nodes[%d] must be an object", i)
				}
				if err := checkAllowedKeys(nObj, allowedTargetClusterNodeKeys, fmt.Sprintf("target.cluster.nodes[%d]", i)); err != nil {
					return nil, err
				}
				var ns TargetClusterNodeSpec
				if ns.ID, _, err = optionalString(nObj, "id"); err != nil {
					return nil, err
				}
				if ns.Command, err = optionalStringSlice(nObj, "command"); err != nil {
					return nil, err
				}
				if ns.Args, err = optionalStringSlice(nObj, "args"); err != nil {
					return nil, err
				}
				if ns.Env, err = optionalStringMap(nObj, "env"); err != nil {
					return nil, err
				}
				if cpVal, present, err := optionalBool(nObj, "client_port"); err != nil {
					return nil, err
				} else if present {
					ns.ClientPort = &cpVal
				}
				cs.Nodes = append(cs.Nodes, ns)
			}
		}
		m.Cluster = cs
	}

	if rawSF, exists := obj["state_files"]; exists && rawSF != nil {
		arr, ok := rawSF.([]any)
		if !ok {
			return nil, fmt.Errorf("field \"state_files\" must be an array, got %T", rawSF)
		}
		for i, elem := range arr {
			sObj, ok := elem.(map[string]any)
			if !ok {
				return nil, fmt.Errorf("state_files[%d] must be an object", i)
			}
			if err := checkAllowedKeys(sObj, allowedTargetStateFileKeys, "target.state_files"); err != nil {
				return nil, err
			}
			var sf TargetStateFile
			if sf.Path, _, err = optionalString(sObj, "path"); err != nil {
				return nil, err
			}
			if sf.Format, _, err = optionalString(sObj, "format"); err != nil {
				return nil, err
			}
			if sf.Required, _, err = optionalBool(sObj, "required"); err != nil {
				return nil, err
			}
			if sf.UniqueKeyField, _, err = optionalString(sObj, "unique_key_field"); err != nil {
				return nil, err
			}
			if sf.BalanceField, _, err = optionalString(sObj, "balance_field"); err != nil {
				return nil, err
			}
			m.StateFiles = append(m.StateFiles, sf)
		}
	}

	if rawOracle, exists := obj["oracle"]; exists && rawOracle != nil {
		oObj, ok := rawOracle.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("field \"oracle\" must be an object, got %T", rawOracle)
		}
		o, err := parseOracleSpec(oObj)
		if err != nil {
			return nil, err
		}
		m.Oracle = o
	}

	if rawTpls, exists := obj["step_templates"]; exists && rawTpls != nil {
		tObj, ok := rawTpls.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("field \"step_templates\" must be an object, got %T", rawTpls)
		}
		m.StepTemplates = make(map[string]TargetStepTemplate, len(tObj))
		for opName, rawVal := range tObj {
			so, ok := rawVal.(map[string]any)
			if !ok {
				return nil, fmt.Errorf("step_templates[%q] must be an object, got %T", opName, rawVal)
			}
			if err := checkAllowedKeys(so, allowedTargetStepTemplateKeys, "target.step_templates."+opName); err != nil {
				return nil, err
			}
			var tpl TargetStepTemplate
			if tpl.Args, err = optionalStringSlice(so, "args"); err != nil {
				return nil, err
			}
			if tpl.Method, _, err = optionalString(so, "method"); err != nil {
				return nil, err
			}
			if tpl.Path, _, err = optionalString(so, "path"); err != nil {
				return nil, err
			}
			if tpl.Body, _, err = optionalString(so, "body"); err != nil {
				return nil, err
			}
			if tpl.Headers, err = optionalStringMap(so, "headers"); err != nil {
				return nil, err
			}
			if tpl.ExpectStatus, _, err = optionalInt(so, "expect_status"); err != nil {
				return nil, err
			}
			m.StepTemplates[opName] = tpl
		}
	}

	if err := ValidateTargetManifest(m); err != nil {
		return nil, err
	}
	return m, nil
}

// ValidateTargetManifest enforces structural, adapter, network-boundary, and path-safety invariants.
func ValidateTargetManifest(m *TargetManifest) error {
	if m == nil {
		return errors.New("target manifest is nil")
	}
	if m.Schema != SchemaVersion1 {
		return fmt.Errorf("invalid target manifest schema %d (expected %d)", m.Schema, SchemaVersion1)
	}
	if m.Kind != "deeprel-target" {
		return fmt.Errorf("invalid target manifest kind %q", m.Kind)
	}
	if strings.TrimSpace(m.Name) == "" || hasControlChars(m.Name) {
		return errors.New("target manifest requires non-empty name without control characters")
	}
	switch m.Adapter {
	case TargetAdapterCLI, TargetAdapterHTTP, TargetAdapterGoTest, TargetAdapterRustTest, TargetAdapterCluster:
	default:
		return fmt.Errorf("unsupported target adapter %q (expected cli, http, go-test, rust-test, or cluster)", m.Adapter)
	}
	if m.WorkDir != "" {
		if err := ValidateTargetPath(m.WorkDir); err != nil {
			return fmt.Errorf("invalid workdir: %w", err)
		}
	}
	if m.Build != nil {
		if len(m.Build.Cmd) == 0 || strings.TrimSpace(m.Build.Cmd[0]) == "" {
			return errors.New("build.cmd must contain at least one executable token")
		}
		for i, tok := range m.Build.Cmd {
			if hasControlChars(tok) {
				return fmt.Errorf("build.cmd[%d] contains control characters", i)
			}
		}
		if m.Build.Dir != "" {
			if err := validateRelativeOrDot(m.Build.Dir); err != nil {
				return fmt.Errorf("invalid build.dir: %w", err)
			}
		}
		if m.Build.Binary != "" {
			if err := ValidateRelativePath(m.Build.Binary); err != nil {
				return fmt.Errorf("invalid build.binary: %w", err)
			}
		}
		if m.Build.TimeoutMS < 0 {
			return fmt.Errorf("build.timeout_ms must be >= 0 (got %d)", m.Build.TimeoutMS)
		}
	}
	for i, tok := range m.Command {
		if hasControlChars(tok) {
			return fmt.Errorf("command[%d] contains control characters", i)
		}
	}
	if len(m.Command) > 0 && strings.TrimSpace(m.Command[0]) == "" {
		return errors.New("command[0] must not be empty")
	}
	for i, tok := range m.Args {
		if hasControlChars(tok) {
			return fmt.Errorf("args[%d] contains control characters", i)
		}
	}
	for k, v := range m.Env {
		if !isValidEnvName(k) {
			return fmt.Errorf("invalid env variable name %q", k)
		}
		if hasControlChars(v) {
			return fmt.Errorf("env[%q] contains control characters", k)
		}
	}
	for _, name := range m.PassEnv {
		if !isValidEnvName(name) {
			return fmt.Errorf("invalid pass_env variable name %q", name)
		}
	}
	for modeName, ov := range m.Modes {
		if strings.TrimSpace(modeName) == "" || hasControlChars(modeName) {
			return fmt.Errorf("invalid mode name %q", modeName)
		}
		for i, tok := range ov.Args {
			if hasControlChars(tok) {
				return fmt.Errorf("modes[%q].args[%d] contains control characters", modeName, i)
			}
		}
		for k, v := range ov.Env {
			if !isValidEnvName(k) {
				return fmt.Errorf("modes[%q].env invalid variable name %q", modeName, k)
			}
			if hasControlChars(v) {
				return fmt.Errorf("modes[%q].env[%q] contains control characters", modeName, k)
			}
		}
	}

	if m.SocketPath != "" {
		if err := ValidateRelativePath(m.SocketPath); err != nil {
			return fmt.Errorf("invalid socket_path: %w", err)
		}
	}
	if m.LockPath != "" {
		if err := ValidateRelativePath(m.LockPath); err != nil {
			return fmt.Errorf("invalid lock_path: %w", err)
		}
	}
	for i, sf := range m.StateFiles {
		if err := ValidateRelativePath(sf.Path); err != nil {
			return fmt.Errorf("state_files[%d].path: %w", i, err)
		}
		switch sf.Format {
		case "", "json", "jsonl", "non_empty", "exists":
		default:
			return fmt.Errorf("state_files[%d].format %q is unsupported (expected json, jsonl, non_empty, or exists)", i, sf.Format)
		}
		if hasControlChars(sf.UniqueKeyField) || hasControlChars(sf.BalanceField) {
			return fmt.Errorf("state_files[%d] field name contains control characters", i)
		}
	}

	if len(m.ObserveCmd) > 0 {
		if strings.TrimSpace(m.ObserveCmd[0]) == "" {
			return errors.New("observe_cmd[0] must not be empty")
		}
		for i, tok := range m.ObserveCmd {
			if hasControlChars(tok) {
				return fmt.Errorf("observe_cmd[%d] contains control characters", i)
			}
		}
	}

	// Adapter-specific validation.
	switch m.Adapter {
	case TargetAdapterCLI:
		if m.HTTP != nil {
			return errors.New("http block is only valid for adapter \"http\"")
		}
		if m.GoTest != nil {
			return errors.New("go_test block is only valid for adapter \"go-test\"")
		}
		if m.RustTest != nil {
			return errors.New("rust_test block is only valid for adapter \"rust-test\"")
		}
		if m.Cluster != nil {
			return errors.New("cluster block is only valid for adapter \"cluster\"")
		}
		if len(m.Command) == 0 && m.Build == nil {
			return errors.New("cli adapter requires command or build.cmd")
		}
	case TargetAdapterHTTP:
		if m.GoTest != nil {
			return errors.New("go_test block is only valid for adapter \"go-test\"")
		}
		if m.RustTest != nil {
			return errors.New("rust_test block is only valid for adapter \"rust-test\"")
		}
		if m.Cluster != nil {
			return errors.New("cluster block is only valid for adapter \"cluster\"")
		}
		if len(m.Command) == 0 && m.Build == nil {
			return errors.New("http adapter requires command or build.cmd")
		}
		if m.HTTP == nil {
			return errors.New("http adapter requires an \"http\" configuration block")
		}
		if strings.TrimSpace(m.HTTP.HealthURL) == "" {
			return errors.New("http.health_url is required")
		}
		if err := ValidateLoopbackHTTPURL(m.HTTP.HealthURL, m.SocketPath != ""); err != nil {
			return fmt.Errorf("http.health_url: %w", err)
		}
		if m.HTTP.BaseURL != "" {
			if err := ValidateLoopbackHTTPURL(m.HTTP.BaseURL, m.SocketPath != ""); err != nil {
				return fmt.Errorf("http.base_url: %w", err)
			}
		}
		if m.HTTP.ReadyTimeoutMS < 0 || m.HTTP.ShutdownTimeoutMS < 0 {
			return errors.New("http timeouts must be >= 0")
		}
		if err := validateHTTPMethod(m.HTTP.DefaultMethod); err != nil {
			return fmt.Errorf("http.default_method: %w", err)
		}
		if hasControlChars(m.HTTP.DefaultPath) || hasControlChars(m.HTTP.IdempotencyHeader) {
			return errors.New("http path/header fields must not contain control characters")
		}
		for k, v := range m.HTTP.Headers {
			if strings.TrimSpace(k) == "" || hasControlChars(k) || hasControlChars(v) {
				return fmt.Errorf("http.headers[%q] invalid header", k)
			}
		}
	case TargetAdapterGoTest:
		if m.HTTP != nil {
			return errors.New("http block is only valid for adapter \"http\"")
		}
		if m.RustTest != nil {
			return errors.New("rust_test block is only valid for adapter \"rust-test\"")
		}
		if m.Cluster != nil {
			return errors.New("cluster block is only valid for adapter \"cluster\"")
		}
		if m.GoTest != nil {
			if m.GoTest.Package != "" {
				if err := validateRelativeOrDot(m.GoTest.Package); err != nil {
					return fmt.Errorf("invalid go_test.package: %w", err)
				}
			}
			if hasControlChars(m.GoTest.TestPattern) {
				return errors.New("go_test.test_pattern must not contain control characters")
			}
			if m.GoTest.CompileTimeoutMS < 0 {
				return fmt.Errorf("go_test.compile_timeout_ms must be >= 0 (got %d)", m.GoTest.CompileTimeoutMS)
			}
		}
	case TargetAdapterRustTest:
		if m.HTTP != nil {
			return errors.New("http block is only valid for adapter \"http\"")
		}
		if m.GoTest != nil {
			return errors.New("go_test block is only valid for adapter \"go-test\"")
		}
		if m.Cluster != nil {
			return errors.New("cluster block is only valid for adapter \"cluster\"")
		}
		if m.RustTest != nil {
			if m.RustTest.Package != "" {
				if hasControlChars(m.RustTest.Package) || strings.HasPrefix(m.RustTest.Package, "-") || strings.ContainsAny(m.RustTest.Package, " \t/\\") {
					return fmt.Errorf("invalid rust_test.package %q", m.RustTest.Package)
				}
			}
			if m.RustTest.TestTarget != "" {
				if hasControlChars(m.RustTest.TestTarget) || strings.HasPrefix(m.RustTest.TestTarget, "-") || strings.ContainsAny(m.RustTest.TestTarget, " \t/\\") {
					return fmt.Errorf("invalid rust_test.test_target %q", m.RustTest.TestTarget)
				}
			}
			if m.RustTest.TestPattern != "" {
				if hasControlChars(m.RustTest.TestPattern) || strings.HasPrefix(m.RustTest.TestPattern, "-") {
					return fmt.Errorf("invalid rust_test.test_pattern %q", m.RustTest.TestPattern)
				}
			}
			if m.RustTest.CompileTimeoutMS < 0 {
				return fmt.Errorf("rust_test.compile_timeout_ms must be >= 0 (got %d)", m.RustTest.CompileTimeoutMS)
			}
		}
	case TargetAdapterCluster:
		if m.HTTP != nil {
			return errors.New("http block is only valid for adapter \"http\"")
		}
		if m.GoTest != nil {
			return errors.New("go_test block is only valid for adapter \"go-test\"")
		}
		if m.RustTest != nil {
			return errors.New("rust_test block is only valid for adapter \"rust-test\"")
		}
		if m.Cluster == nil {
			return errors.New("cluster adapter requires a \"cluster\" configuration block")
		}
		cs := m.Cluster
		if cs.ReadyTimeoutMS < 0 || cs.ShutdownTimeoutMS < 0 {
			return errors.New("cluster timeouts must be >= 0")
		}
		switch cs.ReadyMode {
		case "", "tcp":
			if cs.HealthPath != "" {
				return errors.New("cluster.health_path is only valid when cluster.ready_mode is \"http\"")
			}
		case "http":
			if cs.HealthPath != "" {
				if err := ValidateURLPath(cs.HealthPath); err != nil {
					return fmt.Errorf("cluster.health_path: %w", err)
				}
			}
		default:
			return fmt.Errorf("unsupported cluster.ready_mode %q (expected tcp or http)", cs.ReadyMode)
		}
		if len(cs.StepCmd) > 0 {
			if strings.TrimSpace(cs.StepCmd[0]) == "" {
				return errors.New("cluster.step_cmd[0] must not be empty")
			}
			for i, tok := range cs.StepCmd {
				if hasControlChars(tok) {
					return fmt.Errorf("cluster.step_cmd[%d] contains control characters", i)
				}
			}
		}
		if len(cs.Nodes) > 0 {
			if len(cs.Nodes) > MaxClusterNodes {
				return fmt.Errorf("cluster.nodes exceeds maximum (%d > %d)", len(cs.Nodes), MaxClusterNodes)
			}
			if cs.NodeCount > 0 && cs.NodeCount != len(cs.Nodes) {
				return fmt.Errorf("cluster.node_count (%d) conflicts with len(cluster.nodes) (%d)", cs.NodeCount, len(cs.Nodes))
			}
			if cs.NodeCount < 0 {
				return fmt.Errorf("cluster.node_count must be >= 0 (got %d)", cs.NodeCount)
			}
			seenIDs := make(map[string]struct{}, len(cs.Nodes))
			allNodesHaveCmd := true
			for i, n := range cs.Nodes {
				if err := ValidateClusterNodeID(n.ID); err != nil {
					return fmt.Errorf("cluster.nodes[%d].id: %w", i, err)
				}
				if _, dup := seenIDs[n.ID]; dup {
					return fmt.Errorf("duplicate cluster node id %q", n.ID)
				}
				seenIDs[n.ID] = struct{}{}
				if len(n.Command) == 0 {
					allNodesHaveCmd = false
				} else if strings.TrimSpace(n.Command[0]) == "" {
					return fmt.Errorf("cluster.nodes[%d].command[0] must not be empty", i)
				}
				for j, tok := range n.Command {
					if hasControlChars(tok) {
						return fmt.Errorf("cluster.nodes[%d].command[%d] contains control characters", i, j)
					}
				}
				for j, tok := range n.Args {
					if hasControlChars(tok) {
						return fmt.Errorf("cluster.nodes[%d].args[%d] contains control characters", i, j)
					}
				}
				for k, v := range n.Env {
					if !isValidEnvName(k) {
						return fmt.Errorf("cluster.nodes[%d].env invalid variable name %q", i, k)
					}
					if hasControlChars(v) {
						return fmt.Errorf("cluster.nodes[%d].env[%q] contains control characters", i, k)
					}
				}
			}
			if len(m.Command) == 0 && m.Build == nil && !allNodesHaveCmd {
				return errors.New("cluster adapter requires top-level command/build.cmd or per-node command on every node")
			}
		} else {
			if cs.NodeCount <= 0 || cs.NodeCount > MaxClusterNodes {
				return fmt.Errorf("cluster requires node_count between 1 and %d or explicit nodes", MaxClusterNodes)
			}
			if len(m.Command) == 0 && m.Build == nil {
				return errors.New("cluster adapter requires command or build.cmd")
			}
		}
	}

	if m.Build == nil && m.Adapter != TargetAdapterGoTest && m.Adapter != TargetAdapterRustTest {
		for _, tok := range m.Command {
			if strings.Contains(tok, "${BIN}") {
				return errors.New("command references ${BIN} without build.cmd or go-test/rust-test adapter")
			}
		}
		if m.Cluster != nil {
			for i, n := range m.Cluster.Nodes {
				for _, tok := range n.Command {
					if strings.Contains(tok, "${BIN}") {
						return fmt.Errorf("cluster.nodes[%d].command references ${BIN} without build.cmd", i)
					}
				}
				for _, tok := range n.Args {
					if strings.Contains(tok, "${BIN}") {
						return fmt.Errorf("cluster.nodes[%d].args references ${BIN} without build.cmd", i)
					}
				}
			}
			for _, tok := range m.Cluster.StepCmd {
				if strings.Contains(tok, "${BIN}") {
					return errors.New("cluster.step_cmd references ${BIN} without build.cmd")
				}
			}
		}
	}

	for opName, tpl := range m.StepTemplates {
		if strings.TrimSpace(opName) == "" || hasControlChars(opName) {
			return fmt.Errorf("invalid step_templates op name %q", opName)
		}
		for i, tok := range tpl.Args {
			if hasControlChars(tok) {
				return fmt.Errorf("step_templates[%q].args[%d] contains control characters", opName, i)
			}
		}
		if err := validateHTTPMethod(tpl.Method); err != nil {
			return fmt.Errorf("step_templates[%q].method: %w", opName, err)
		}
		if tpl.ExpectStatus != 0 && (tpl.ExpectStatus < 100 || tpl.ExpectStatus > 599) {
			return fmt.Errorf("step_templates[%q].expect_status %d out of HTTP status range", opName, tpl.ExpectStatus)
		}
		if hasControlChars(tpl.Path) {
			return fmt.Errorf("step_templates[%q].path contains control characters", opName)
		}
		if strings.Contains(tpl.Path, "://") {
			return fmt.Errorf("step_templates[%q].path must be a relative request path, not a full URL", opName)
		}
		for k, v := range tpl.Headers {
			if strings.TrimSpace(k) == "" || hasControlChars(k) || hasControlChars(v) {
				return fmt.Errorf("step_templates[%q].headers[%q] invalid header", opName, k)
			}
		}
	}

	return nil
}

// MarshalTargetManifest validates and serializes a TargetManifest to canonical indented JSON.
func MarshalTargetManifest(m *TargetManifest) ([]byte, error) {
	if err := ValidateTargetManifest(m); err != nil {
		return nil, err
	}
	return json.MarshalIndent(m, "", "  ")
}

// ParseInitTargetReport strictly decodes an InitTargetReport JSON document.
func ParseInitTargetReport(raw []byte) (*InitTargetReport, error) {
	obj, err := StrictParseObject(raw, MaxCassetteBytes)
	if err != nil {
		return nil, fmt.Errorf("init-target report parse error: %w", err)
	}
	if err := checkAllowedKeys(obj, allowedInitTargetReportKeys, "init-target report"); err != nil {
		return nil, err
	}
	ver, err := requireExactInt(obj, "schema")
	if err != nil {
		return nil, err
	}
	if ver != SchemaVersion1 {
		return nil, fmt.Errorf("unsupported init-target report schema %d", ver)
	}
	kind, ok, err := optionalString(obj, "kind")
	if err != nil {
		return nil, err
	}
	if !ok || kind != "deeprel-init-target" {
		return nil, fmt.Errorf("invalid init-target report kind %q", kind)
	}
	rep := &InitTargetReport{Schema: ver, Kind: kind}
	if rep.Name, _, err = optionalString(obj, "name"); err != nil {
		return nil, err
	}
	if rep.Adapter, _, err = optionalString(obj, "adapter"); err != nil {
		return nil, err
	}
	if rep.DetectedFrom, _, err = optionalString(obj, "detected_from"); err != nil {
		return nil, err
	}
	if rep.Repo, _, err = optionalString(obj, "repo"); err != nil {
		return nil, err
	}
	if rep.OutDir, _, err = optionalString(obj, "out_dir"); err != nil {
		return nil, err
	}
	if rep.ManifestPath, _, err = optionalString(obj, "manifest_path"); err != nil {
		return nil, err
	}
	if rep.Cassettes, err = optionalStringSlice(obj, "cassettes"); err != nil {
		return nil, err
	}
	if rep.Templates, err = optionalStringSlice(obj, "templates"); err != nil {
		return nil, err
	}
	if rep.ReadmePath, _, err = optionalString(obj, "readme_path"); err != nil {
		return nil, err
	}
	if rep.Commands, err = optionalStringMap(obj, "commands"); err != nil {
		return nil, err
	}
	return rep, nil
}

// ValidateLoopbackHTTPURL enforces the Stage 2 no-network-egress trust boundary on HTTP target URLs.
// Only http:// on loopback (127.0.0.1, localhost, ::1) or http+unix:// (when socket_path is configured) is permitted.
func ValidateLoopbackHTTPURL(rawURL string, allowUnix bool) error {
	if strings.TrimSpace(rawURL) == "" {
		return errors.New("URL must not be empty")
	}
	if hasControlChars(rawURL) {
		return errors.New("URL contains control characters")
	}
	expanded := strings.NewReplacer(
		"${PORT}", "8080",
		"${ADDR}", "127.0.0.1:8080",
	).Replace(rawURL)
	u, err := url.Parse(expanded)
	if err != nil {
		return fmt.Errorf("parse URL %q: %w", rawURL, err)
	}
	switch u.Scheme {
	case "http":
		host := strings.ToLower(u.Hostname())
		if host != "127.0.0.1" && host != "localhost" && host != "::1" {
			return fmt.Errorf("URL %q must target loopback (127.0.0.1, localhost, or ::1), got host %q", rawURL, host)
		}
		return nil
	case "http+unix":
		if !allowUnix {
			return fmt.Errorf("URL %q uses http+unix scheme without socket_path configured", rawURL)
		}
		return nil
	default:
		return fmt.Errorf("URL %q uses unsupported scheme %q (only loopback http or http+unix permitted)", rawURL, u.Scheme)
	}
}

func validateRelativeOrDot(p string) error {
	if p == "." || p == "./" {
		return nil
	}
	if hasControlChars(p) {
		return fmt.Errorf("path %q contains control characters", p)
	}
	if strings.HasPrefix(p, "/") || strings.HasPrefix(p, `\`) || filepath.IsAbs(p) {
		return fmt.Errorf("path %q must be relative, not absolute", p)
	}
	if strings.Contains(p, ":") {
		return fmt.Errorf("path %q must not contain colon separators", p)
	}
	norm := strings.ReplaceAll(p, `\`, "/")
	for _, seg := range strings.Split(norm, "/") {
		if seg == ".." {
			return fmt.Errorf("path %q must not contain parent traversal segments", p)
		}
	}
	return nil
}

func isValidEnvName(k string) bool {
	if k == "" {
		return false
	}
	for i := 0; i < len(k); i++ {
		c := k[i]
		isLetter := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_'
		isDigit := c >= '0' && c <= '9'
		if i == 0 && !isLetter {
			return false
		}
		if !isLetter && !isDigit {
			return false
		}
	}
	return true
}

func validateHTTPMethod(m string) error {
	switch m {
	case "", "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD":
		return nil
	default:
		return fmt.Errorf("unsupported HTTP method %q", m)
	}
}

// ValidateClusterNodeID checks that id is a safe, portable cluster node identifier
// usable in sandbox subdirectory paths and environment variable names.
func ValidateClusterNodeID(id string) error {
	if id == "" || len(id) > 64 {
		return fmt.Errorf("node id %q must be 1..64 characters", id)
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		isAlnum := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
		if i == 0 && !isAlnum {
			return fmt.Errorf("node id %q must start with an ASCII letter or digit", id)
		}
		if !isAlnum && c != '_' && c != '-' {
			return fmt.Errorf("node id %q contains invalid character %q", id, c)
		}
	}
	return nil
}
