package schema

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCassetteAndSchema1RoundTrip(t *testing.T) {
	orig := &Cassette{
		Schema:      1,
		ID:          "cas-001",
		Seed:        42,
		CandidateID: "cand-abcdef012345",
		Fixture:     "outbox-crash",
		Target: &TargetSpec{
			Path: "fixtures/outbox-crash",
			Mode: "buggy",
		},
		Oracle: &OracleSpec{
			Invariant:             "at_most_once_delivery",
			RequireFaultTriggered: true,
		},
		Steps: []Step{
			{Op: "enqueue", Key: "msg-1", Value: "order-100"},
			{Op: "fault", Kind: "sigkill", At: "after_deliver_before_commit"},
			{Op: "deliver"},
			{Op: "restart"},
			{Op: "deliver"},
		},
		Metadata: map[string]string{"class": string(ClassCrashAfterSideEffect)},
	}

	rawV1, err := MarshalCassette(orig)
	if err != nil {
		t.Fatalf("MarshalCassette: %v", err)
	}
	parsedV1, err := ParseCassette(rawV1)
	if err != nil {
		t.Fatalf("ParseCassette(v1): %v", err)
	}
	if parsedV1.ID != orig.ID || parsedV1.Seed != orig.Seed || len(parsedV1.Steps) != len(orig.Steps) {
		t.Fatalf("parsed v1 mismatch: got %+v", parsedV1)
	}

	// Export to minimal fault-cassette Schema 1: strictly {"schema":1,"steps":[...]}.
	rawS1, err := ExportSchema1(parsedV1)
	if err != nil {
		t.Fatalf("ExportSchema1: %v", err)
	}
	var top map[string]any
	if err := json.Unmarshal(rawS1, &top); err != nil {
		t.Fatalf("unmarshal Schema 1: %v", err)
	}
	if len(top) != 2 {
		t.Fatalf("Schema 1 must contain strictly 2 top-level keys, got %d: %v", len(top), top)
	}
	if _, ok := top["schema"]; !ok {
		t.Fatal("Schema 1 missing schema key")
	}
	if _, ok := top["steps"]; !ok {
		t.Fatal("Schema 1 missing steps key")
	}

	// Parse back via both ParseSchema1 and ParseCassette.
	fromS1Strict, err := ParseSchema1(rawS1)
	if err != nil {
		t.Fatalf("ParseSchema1: %v", err)
	}
	fromS1General, err := ParseCassette(rawS1)
	if err != nil {
		t.Fatalf("ParseCassette(Schema 1): %v", err)
	}
	if len(fromS1Strict.Steps) != len(orig.Steps) || len(fromS1General.Steps) != len(orig.Steps) {
		t.Fatalf("step count mismatch after Schema 1 round-trip")
	}
	for i := range orig.Steps {
		if fromS1Strict.Steps[i].Op != orig.Steps[i].Op ||
			fromS1Strict.Steps[i].Kind != orig.Steps[i].Kind ||
			fromS1Strict.Steps[i].At != orig.Steps[i].At ||
			fromS1Strict.Steps[i].Key != orig.Steps[i].Key ||
			fromS1Strict.Steps[i].Value != orig.Steps[i].Value {
			t.Fatalf("step[%d] mismatch: got %+v want %+v", i, fromS1Strict.Steps[i], orig.Steps[i])
		}
	}

	// Also verify compact string-step Schema 1 import -> ExportSchema1 -> ParseSchema1 round-trip.
	compact := []byte(`{"schema":1,"steps":["enqueue:msg-1:order-100","fault:sigkill:after_deliver_before_commit","deliver","restart","deliver"]}`)
	parsedCompact, err := ParseSchema1(compact)
	if err != nil {
		t.Fatalf("ParseSchema1(compact): %v", err)
	}
	if len(parsedCompact.Steps) != 5 || parsedCompact.Steps[1].Kind != "sigkill" || parsedCompact.Steps[1].At != "after_deliver_before_commit" {
		t.Fatalf("unexpected compact parse result: %+v", parsedCompact.Steps)
	}
	reexported, err := ExportSchema1(parsedCompact)
	if err != nil {
		t.Fatalf("ExportSchema1(compact): %v", err)
	}
	if _, err := ParseSchema1(reexported); err != nil {
		t.Fatalf("re-parse exported compact Schema 1: %v", err)
	}
}

func TestFailClosedCassetteValidation(t *testing.T) {
	tooManySteps := func() []byte {
		var buf bytes.Buffer
		buf.WriteString(`{"schema":1,"steps":[`)
		for i := 0; i < MaxCassetteSteps+1; i++ {
			if i > 0 {
				buf.WriteByte(',')
			}
			buf.WriteString(`{"op":"noop"}`)
		}
		buf.WriteString(`]}`)
		return buf.Bytes()
	}()

	oversized := append([]byte(`{"schema":1,"steps":[{"op":"x","value":"`), bytes.Repeat([]byte("a"), MaxCassetteBytes)...)
	oversized = append(oversized, []byte(`"}]}`)...)

	cases := []struct {
		name string
		raw  []byte
		want string
	}{
		{
			name: "empty",
			raw:  []byte(""),
			want: "empty",
		},
		{
			name: "invalid_utf8",
			raw:  []byte{'{', '"', 's', 'c', 'h', 'e', 'm', 'a', '"', ':', '1', ',', '"', 's', 't', 'e', 'p', 's', '"', ':', '[', '"', 0xff, 0xfe, '"', ']', '}'},
			want: "UTF-8",
		},
		{
			name: "duplicate_top_key",
			raw:  []byte(`{"schema":1,"schema":1,"steps":[{"op":"deliver"}]}`),
			want: "duplicate JSON key",
		},
		{
			name: "duplicate_nested_key",
			raw:  []byte(`{"schema":1,"steps":[{"op":"deliver","op":"restart"}]}`),
			want: "duplicate JSON key",
		},
		{
			name: "wrong_case_key",
			raw:  []byte(`{"Schema":1,"steps":[{"op":"deliver"}]}`),
			want: "unknown field",
		},
		{
			name: "unknown_top_field",
			raw:  []byte(`{"schema":1,"steps":[{"op":"deliver"}],"extra":true}`),
			want: "unknown field",
		},
		{
			name: "unknown_schema_version",
			raw:  []byte(`{"schema":2,"steps":[{"op":"deliver"}]}`),
			want: "unsupported cassette schema",
		},
		{
			name: "float_schema_version",
			raw:  []byte(`{"schema":1.0,"steps":[{"op":"deliver"}]}`),
			want: "exact integer",
		},
		{
			name: "empty_steps",
			raw:  []byte(`{"schema":1,"steps":[]}`),
			want: "at least 1 step",
		},
		{
			name: "too_many_steps",
			raw:  tooManySteps,
			want: "maximum step count",
		},
		{
			name: "oversized_payload",
			raw:  oversized,
			want: "exceeds maximum size",
		},
		{
			name: "trailing_garbage",
			raw:  []byte(`{"schema":1,"steps":[{"op":"deliver"}]} {"extra":1}`),
			want: "trailing",
		},
		{
			name: "path_traversal_dotdot",
			raw:  []byte(`{"schema":1,"steps":[{"op":"fault","kind":"truncate","path":"../etc/passwd","bytes":4}]}`),
			want: "parent traversal",
		},
		{
			name: "path_traversal_backslash",
			raw:  []byte(`{"schema":1,"steps":[{"op":"fault","kind":"truncate","path":"a\\..\\..\\secret","bytes":4}]}`),
			want: "parent traversal",
		},
		{
			name: "path_absolute",
			raw:  []byte(`{"schema":1,"steps":[{"op":"fault","kind":"truncate","path":"/etc/passwd","bytes":4}]}`),
			want: "relative",
		},
		{
			name: "target_path_traversal",
			raw:  []byte(`{"schema":1,"target":{"path":"../../outside"},"steps":[{"op":"deliver"}]}`),
			want: "parent traversal",
		},
		{
			name: "deep_nesting",
			raw:  []byte(strings.Repeat(`{"a":`, MaxJSONDepth+2) + `1` + strings.Repeat(`}`, MaxJSONDepth+2)),
			want: "nesting depth",
		},
		{
			name: "excessive_duplicate_step_count",
			raw:  []byte(`{"schema":1,"steps":[{"op":"apply","key":"k1","value":"1"},{"op":"fault","kind":"duplicate","count":9999999}]}`),
			want: "step count exceeds maximum",
		},
		{
			name: "expanded_steps_exceed_budget",
			raw:  []byte(`{"schema":1,"steps":[{"op":"apply","key":"k1","value":"1"},{"op":"fault","kind":"duplicate","count":600},{"op":"fault","kind":"duplicate","count":600}]}`),
			want: "expanded step count exceeds maximum",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseCassette(tc.raw)
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.want)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected error containing %q, got %q", tc.want, err.Error())
			}
		})
	}
}

func TestParseObservationStrict(t *testing.T) {
	valid := []byte(`{"schema":1,"kind":"deeprel-observation","fixture":"outbox-crash","invariant":"at_most_once_delivery","exercised":true,"metrics":{"duplicate_deliveries":1},"facts":{"state_corrupted":false}}`)
	obs, err := ParseObservation(valid)
	if err != nil {
		t.Fatalf("ParseObservation valid: %v", err)
	}
	if !obs.Exercised || obs.Metrics["duplicate_deliveries"] != 1 {
		t.Fatalf("unexpected observation: %+v", obs)
	}

	invalid := [][]byte{
		[]byte(`{"schema":1,"kind":"wrong","exercised":true}`),
		[]byte(`{"schema":1,"kind":"deeprel-observation"}`), // missing exercised
		[]byte(`{"schema":1,"kind":"deeprel-observation","exercised":true,"exercised":false}`),
		[]byte(`not json`),
	}
	for i, raw := range invalid {
		if _, err := ParseObservation(raw); err == nil {
			t.Fatalf("case %d: expected error for malformed observation %q", i, string(raw))
		}
	}
}

func TestStrictReportParsersAndBoundedFileRead(t *testing.T) {
	// Wrong-case keys and unknown fields MUST be rejected in ScanReport, Verdict, and FixReport.
	badScans := [][]byte{
		[]byte(`{"schema":1,"kind":"reliability-scan","Target":".","candidates":[]}`),
		[]byte(`{"schema":1,"kind":"reliability-scan","extra":1,"candidates":[]}`),
	}
	for i, raw := range badScans {
		if _, err := ParseScanReport(raw); err == nil {
			t.Fatalf("bad scan[%d] unexpectedly accepted: %s", i, string(raw))
		}
	}

	badVerdicts := [][]byte{
		[]byte(`{"schema":1,"kind":"reliability-verdict","Status":"refuted","exit_code":0}`),
		[]byte(`{"schema":1,"kind":"reliability-verdict","status":"refuted","unknown_field":true}`),
	}
	for i, raw := range badVerdicts {
		if _, err := ParseVerdict(raw); err == nil {
			t.Fatalf("bad verdict[%d] unexpectedly accepted: %s", i, string(raw))
		}
	}

	badFixes := [][]byte{
		[]byte(`{"schema":1,"kind":"reliability-fix-report","Succeeded":true}`),
		[]byte(`{"schema":1,"kind":"reliability-fix-report","succeeded":true,"bogus":1}`),
	}
	for i, raw := range badFixes {
		if _, err := ParseFixReport(raw); err == nil {
			t.Fatalf("bad fix report[%d] unexpectedly accepted: %s", i, string(raw))
		}
	}

	// ReadFileBounded must reject oversized files before decoding.
	bigPath := filepath.Join(t.TempDir(), "big.json")
	if err := os.WriteFile(bigPath, bytes.Repeat([]byte("a"), 128), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadFileBounded(bigPath, 64); err == nil {
		t.Fatal("expected ReadFileBounded to fail for oversized file")
	}
	got, err := ReadFileBounded(bigPath, 128)
	if err != nil || len(got) != 128 {
		t.Fatalf("expected ReadFileBounded exact size to succeed, got len=%d err=%v", len(got), err)
	}
}

func TestTargetManifestStrictParsingAndSchema1StaleTokens(t *testing.T) {
	// Schema 1 compact tokens for stale_socket and stale_lock round-trip cleanly.
	rawS1 := []byte(`{"schema":1,"steps":["fault:stale_socket:app.sock","fault:stale_lock:app.lock:999999","start"]}`)
	c, err := ParseSchema1(rawS1)
	if err != nil {
		t.Fatalf("ParseSchema1 stale tokens: %v", err)
	}
	if len(c.Steps) != 3 ||
		c.Steps[0].Kind != "stale_socket" || c.Steps[0].Path != "app.sock" ||
		c.Steps[1].Kind != "stale_lock" || c.Steps[1].Path != "app.lock" || c.Steps[1].Value != "999999" {
		t.Fatalf("unexpected stale token parse: %+v", c.Steps)
	}

	// Valid HTTP manifest round-trips cleanly.
	m := &TargetManifest{
		Schema:  1,
		Kind:    "deeprel-target",
		Name:    "demo-http",
		Adapter: TargetAdapterHTTP,
		WorkDir: ".",
		Build: &TargetBuildSpec{
			Cmd: []string{"go", "build", "-buildvcs=false", "-o", "${BIN}", "."},
		},
		Command:    []string{"${BIN}"},
		SocketPath: "demo.sock",
		LockPath:   "demo.lock",
		HTTP: &TargetHTTPSpec{
			HealthURL:         "http://127.0.0.1:${PORT}/healthz",
			DefaultMethod:     "POST",
			DefaultPath:       "/apply",
			IdempotencyHeader: "Idempotency-Key",
		},
		StateFiles: []TargetStateFile{
			{Path: "events.jsonl", Format: "jsonl", Required: true, UniqueKeyField: "id"},
		},
		Oracle: &OracleSpec{
			Invariant:             "target_contract",
			RequireFaultTriggered: true,
		},
	}
	rawM, err := MarshalTargetManifest(m)
	if err != nil {
		t.Fatalf("MarshalTargetManifest: %v", err)
	}
	parsed, err := ParseTargetManifest(rawM)
	if err != nil {
		t.Fatalf("ParseTargetManifest: %v", err)
	}
	if parsed.Name != m.Name || parsed.Adapter != m.Adapter || len(parsed.StateFiles) != 1 {
		t.Fatalf("unexpected parsed manifest: %+v", parsed)
	}

	// Explicit empty step_templates.args:[] MUST survive MarshalTargetManifest -> ParseTargetManifest round-trip,
	// while omitted args (nil) stays omitted/nil.
	mTpl := &TargetManifest{
		Schema:  1,
		Kind:    "deeprel-target",
		Name:    "tpl-args-test",
		Adapter: TargetAdapterCLI,
		Command: []string{"/bin/true"},
		StepTemplates: map[string]TargetStepTemplate{
			"*":       {Args: []string{}},
			"omitted": {Method: "POST"},
		},
	}
	rawTpl, err := MarshalTargetManifest(mTpl)
	if err != nil {
		t.Fatalf("MarshalTargetManifest(tpl): %v", err)
	}
	if !strings.Contains(string(rawTpl), `"args": []`) {
		t.Fatalf("expected marshaled manifest to preserve explicit empty args:[], got:\n%s", string(rawTpl))
	}
	parsedTpl, err := ParseTargetManifest(rawTpl)
	if err != nil {
		t.Fatalf("ParseTargetManifest(tpl): %v", err)
	}
	if parsedTpl.StepTemplates["*"].Args == nil || len(parsedTpl.StepTemplates["*"].Args) != 0 {
		t.Fatalf("expected non-nil empty Args slice for '*', got %#v", parsedTpl.StepTemplates["*"].Args)
	}
	if parsedTpl.StepTemplates["omitted"].Args != nil {
		t.Fatalf("expected nil Args slice for 'omitted', got %#v", parsedTpl.StepTemplates["omitted"].Args)
	}

	// Fail-closed invalid target manifests.
	badManifests := []struct {
		name string
		raw  string
		want string
	}{
		{
			name: "duplicate_key",
			raw:  `{"schema":1,"kind":"deeprel-target","name":"a","name":"b","adapter":"cli","command":["/bin/true"]}`,
			want: "duplicate JSON key",
		},
		{
			name: "unknown_field",
			raw:  `{"schema":1,"kind":"deeprel-target","name":"a","adapter":"cli","command":["/bin/true"],"extra":1}`,
			want: "unknown field",
		},
		{
			name: "wrong_case",
			raw:  `{"schema":1,"kind":"deeprel-target","Name":"a","adapter":"cli","command":["/bin/true"]}`,
			want: "unknown field",
		},
		{
			name: "non_loopback_http",
			raw:  `{"schema":1,"kind":"deeprel-target","name":"a","adapter":"http","command":["/bin/true"],"http":{"health_url":"http://example.com/healthz"}}`,
			want: "must target loopback",
		},
		{
			name: "https_rejected",
			raw:  `{"schema":1,"kind":"deeprel-target","name":"a","adapter":"http","command":["/bin/true"],"http":{"health_url":"https://127.0.0.1:8080/healthz"}}`,
			want: "unsupported scheme",
		},
		{
			name: "state_file_traversal",
			raw:  `{"schema":1,"kind":"deeprel-target","name":"a","adapter":"cli","command":["/bin/true"],"state_files":[{"path":"../etc/passwd"}]}`,
			want: "parent traversal",
		},
		{
			name: "socket_traversal",
			raw:  `{"schema":1,"kind":"deeprel-target","name":"a","adapter":"cli","command":["/bin/true"],"socket_path":"../bad.sock"}`,
			want: "parent traversal",
		},
		{
			name: "bin_without_build",
			raw:  `{"schema":1,"kind":"deeprel-target","name":"a","adapter":"cli","command":["${BIN}"]}`,
			want: "without build.cmd",
		},
		{
			name: "http_block_on_cli",
			raw:  `{"schema":1,"kind":"deeprel-target","name":"a","adapter":"cli","command":["/bin/true"],"http":{"health_url":"http://127.0.0.1:8080/healthz"}}`,
			want: "only valid for adapter",
		},
	}
	for _, tc := range badManifests {
		t.Run("bad_manifest_"+tc.name, func(t *testing.T) {
			if _, err := ParseTargetManifest([]byte(tc.raw)); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected error containing %q, got %v", tc.want, err)
			}
		})
	}
}

func TestHTTPURLPathAndBinaryDiskFaultSchemaValidation(t *testing.T) {
	// Leading '/' URL paths are accepted on HTTP/request ops and url_path on any non-fault op.
	validCassettes := []string{
		`{"schema":1,"steps":[{"op":"request","path":"/healthz"}]}`,
		`{"schema":1,"steps":[{"op":"get","path":"/v1/items?limit=10"}]}`,
		`{"schema":1,"steps":[{"op":"http","path":"/apply"}]}`,
		`{"schema":1,"steps":[{"op":"custom_probe","url_path":"/status"}]}`,
		`{"schema":1,"steps":[{"op":"custom_probe","path":"/status","args":{"method":"GET"}}]}`,
		`{"schema":1,"steps":[{"op":"fault","kind":"overwrite","path":"wal/0000.log","offset":0,"hex":"deadbeef"}]}`,
		`{"schema":1,"steps":[{"op":"fault","kind":"overwrite","path":"wal/0000.log","offset":16,"base64":"3q2+7w=="}]}`,
		`{"schema":1,"steps":[{"op":"fault","kind":"bitflip","path":"wal/0000.log","offset":4,"mask":"0x80"}]}`,
		`{"schema":1,"steps":[{"op":"fault","kind":"bitflip","path":"wal/0000.log","offset":4,"mask":128}]}`,
	}
	for i, raw := range validCassettes {
		c, err := ParseCassette([]byte(raw))
		if err != nil {
			t.Fatalf("valid cassette[%d] rejected: %v\nraw=%s", i, err, raw)
		}
		s1, err := ExportSchema1(c)
		if err != nil {
			t.Fatalf("valid cassette[%d] ExportSchema1 failed: %v", i, err)
		}
		if _, err := ParseSchema1(s1); err != nil {
			t.Fatalf("valid cassette[%d] ParseSchema1 round-trip failed: %v", i, err)
		}
	}

	// Compact Schema 1 tokens for overwrite (hex & base64) and bitflip.
	compactRaw := []byte(`{"schema":1,"steps":["fault:overwrite:0000.log:0:deadbeef","fault:overwrite:0000.log:8:base64:3q2+7w==","fault:bitflip:0000.log:4:0x80"]}`)
	compactCas, err := ParseSchema1(compactRaw)
	if err != nil {
		t.Fatalf("ParseSchema1 compact binary faults: %v", err)
	}
	if len(compactCas.Steps) != 3 ||
		compactCas.Steps[0].Kind != "overwrite" || compactCas.Steps[0].Hex != "deadbeef" ||
		compactCas.Steps[1].Base64 != "3q2+7w==" || compactCas.Steps[1].Offset != 8 ||
		compactCas.Steps[2].Kind != "bitflip" || compactCas.Steps[2].Mask != "0x80" {
		t.Fatalf("unexpected compact binary fault parse: %+v", compactCas.Steps)
	}

	// Fail-closed rejections: traversal, host-escape, non-HTTP leading '/', invalid hex/base64/mask.
	badCassettes := []struct {
		name string
		raw  string
		want string
	}{
		{
			name: "fault_leading_slash",
			raw:  `{"schema":1,"steps":[{"op":"fault","kind":"overwrite","path":"/etc/passwd","offset":0,"hex":"aa"}]}`,
			want: "relative",
		},
		{
			name: "fault_url_path_forbidden",
			raw:  `{"schema":1,"steps":[{"op":"fault","kind":"truncate","url_path":"/etc/passwd","bytes":4}]}`,
			want: "url_path",
		},
		{
			name: "cli_leading_slash_rejected",
			raw:  `{"schema":1,"steps":[{"op":"apply","path":"/etc/passwd"}]}`,
			want: "relative",
		},
		{
			name: "http_path_traversal",
			raw:  `{"schema":1,"steps":[{"op":"request","path":"/v1/../../etc/passwd"}]}`,
			want: "parent traversal",
		},
		{
			name: "http_protocol_relative",
			raw:  `{"schema":1,"steps":[{"op":"get","path":"//evil.example/x"}]}`,
			want: "//",
		},
		{
			name: "http_full_url",
			raw:  `{"schema":1,"steps":[{"op":"get","url_path":"/http://evil.example/x"}]}`,
			want: "not a full URL",
		},
		{
			name: "overwrite_missing_payload",
			raw:  `{"schema":1,"steps":[{"op":"fault","kind":"overwrite","path":"a.bin","offset":0}]}`,
			want: "hex or base64",
		},
		{
			name: "overwrite_both_hex_and_base64",
			raw:  `{"schema":1,"steps":[{"op":"fault","kind":"overwrite","path":"a.bin","offset":0,"hex":"aa","base64":"qg=="}]}`,
			want: "not both",
		},
		{
			name: "overwrite_invalid_hex",
			raw:  `{"schema":1,"steps":[{"op":"fault","kind":"overwrite","path":"a.bin","offset":0,"hex":"xyz"}]}`,
			want: "invalid overwrite hex",
		},
		{
			name: "overwrite_invalid_base64",
			raw:  `{"schema":1,"steps":[{"op":"fault","kind":"overwrite","path":"a.bin","offset":0,"base64":"!!!"}]}`,
			want: "invalid overwrite base64",
		},
		{
			name: "overwrite_negative_offset",
			raw:  `{"schema":1,"steps":[{"op":"fault","kind":"overwrite","path":"a.bin","offset":-1,"hex":"aa"}]}`,
			want: "offset must be >= 0",
		},
		{
			name: "bitflip_zero_mask_int",
			raw:  `{"schema":1,"steps":[{"op":"fault","kind":"bitflip","path":"a.bin","offset":0,"mask":0}]}`,
			want: "out of range",
		},
		{
			name: "bitflip_zero_mask_hex",
			raw:  `{"schema":1,"steps":[{"op":"fault","kind":"bitflip","path":"a.bin","offset":0,"mask":"0x00"}]}`,
			want: "out of range",
		},
		{
			name: "bitflip_overflow_mask",
			raw:  `{"schema":1,"steps":[{"op":"fault","kind":"bitflip","path":"a.bin","offset":0,"mask":256}]}`,
			want: "out of range",
		},
		{
			name: "bitflip_bad_mask_str",
			raw:  `{"schema":1,"steps":[{"op":"fault","kind":"bitflip","path":"a.bin","offset":0,"mask":"notamask"}]}`,
			want: "invalid bitflip mask",
		},
		{
			name: "hex_on_non_overwrite",
			raw:  `{"schema":1,"steps":[{"op":"fault","kind":"truncate","path":"a.bin","bytes":4,"hex":"aa"}]}`,
			want: "only valid on fault:overwrite",
		},
		{
			name: "mask_on_non_bitflip",
			raw:  `{"schema":1,"steps":[{"op":"fault","kind":"truncate","path":"a.bin","bytes":4,"mask":"0x01"}]}`,
			want: "only valid on fault:bitflip",
		},
	}
	for _, tc := range badCassettes {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseCassette([]byte(tc.raw)); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected error containing %q, got %v", tc.want, err)
			}
		})
	}

	// Verify rust-test manifest and build.binary round-trip and fail-closed validation.
	rustManifest := &TargetManifest{
		Schema:  1,
		Kind:    "deeprel-target",
		Name:    "demo-rust-test",
		Adapter: TargetAdapterRustTest,
		WorkDir: ".",
		RustTest: &TargetRustTestSpec{
			Package:          "storage-core",
			TestTarget:       "recovery",
			TestPattern:      "corrupt_header",
			CompileTimeoutMS: 90000,
		},
	}
	rawRM, err := MarshalTargetManifest(rustManifest)
	if err != nil {
		t.Fatalf("MarshalTargetManifest rust-test: %v", err)
	}
	parsedRM, err := ParseTargetManifest(rawRM)
	if err != nil {
		t.Fatalf("ParseTargetManifest rust-test: %v", err)
	}
	if parsedRM.Adapter != TargetAdapterRustTest || parsedRM.RustTest == nil || parsedRM.RustTest.Package != "storage-core" {
		t.Fatalf("unexpected parsed rust-test manifest: %+v", parsedRM)
	}

	badBuildBin := `{"schema":1,"kind":"deeprel-target","name":"a","adapter":"cli","build":{"cmd":["cargo","build"],"binary":"../escape"},"command":["${BIN}"]}`
	if _, err := ParseTargetManifest([]byte(badBuildBin)); err == nil || !strings.Contains(err.Error(), "parent traversal") {
		t.Fatalf("expected traversal rejection on build.binary, got %v", err)
	}
}

func TestClusterManifestAndServiceFaultSchemaValidation(t *testing.T) {
	// Valid cluster manifest with explicit nodes and client_ports.
	clusterManifest := &TargetManifest{
		Schema:  1,
		Kind:    "deeprel-target",
		Name:    "demo-cluster",
		Adapter: TargetAdapterCluster,
		WorkDir: ".",
		Build:   &TargetBuildSpec{Cmd: []string{"go", "build", "-o", "${BIN}", "."}},
		Command: []string{"${BIN}", "daemon"},
		Cluster: &TargetClusterSpec{
			NodeCount: 3,
			Nodes: []TargetClusterNodeSpec{
				{ID: "node1"},
				{ID: "node2"},
				{ID: "node3"},
			},
			ReadyTimeoutMS:    4000,
			ShutdownTimeoutMS: 1000,
			ClientPorts:       true,
			StepCmd:           []string{"${BIN}", "client"},
			ReadyMode:         "tcp",
		},
	}
	rawCM, err := MarshalTargetManifest(clusterManifest)
	if err != nil {
		t.Fatalf("MarshalTargetManifest cluster: %v", err)
	}
	parsedCM, err := ParseTargetManifest(rawCM)
	if err != nil {
		t.Fatalf("ParseTargetManifest cluster: %v", err)
	}
	if parsedCM.Adapter != TargetAdapterCluster || parsedCM.Cluster == nil || len(parsedCM.Cluster.Nodes) != 3 || !parsedCM.Cluster.ClientPorts {
		t.Fatalf("unexpected parsed cluster manifest: %+v", parsedCM)
	}

	// Fail-closed cluster manifest rejections.
	badManifests := []struct {
		name string
		raw  string
		want string
	}{
		{
			name: "missing_cluster_block",
			raw:  `{"schema":1,"kind":"deeprel-target","name":"c","adapter":"cluster","command":["./bin"]}`,
			want: "cluster",
		},
		{
			name: "unknown_cluster_field",
			raw:  `{"schema":1,"kind":"deeprel-target","name":"c","adapter":"cluster","command":["./bin"],"cluster":{"node_count":3,"bogus":true}}`,
			want: "unknown field",
		},
		{
			name: "node_count_conflict",
			raw:  `{"schema":1,"kind":"deeprel-target","name":"c","adapter":"cluster","command":["./bin"],"cluster":{"node_count":2,"nodes":[{"id":"n1"},{"id":"n2"},{"id":"n3"}]}}`,
			want: "conflicts",
		},
		{
			name: "duplicate_node_id",
			raw:  `{"schema":1,"kind":"deeprel-target","name":"c","adapter":"cluster","command":["./bin"],"cluster":{"nodes":[{"id":"n1"},{"id":"n1"}]}}`,
			want: "duplicate cluster node id",
		},
		{
			name: "traversal_node_id",
			raw:  `{"schema":1,"kind":"deeprel-target","name":"c","adapter":"cluster","command":["./bin"],"cluster":{"nodes":[{"id":"../escape"}]}}`,
			want: "must start with",
		},
		{
			name: "health_path_with_tcp_ready_mode",
			raw:  `{"schema":1,"kind":"deeprel-target","name":"c","adapter":"cluster","command":["./bin"],"cluster":{"node_count":2,"ready_mode":"tcp","health_path":"/healthz"}}`,
			want: "health_path",
		},
		{
			name: "cluster_block_on_cli",
			raw:  `{"schema":1,"kind":"deeprel-target","name":"c","adapter":"cli","command":["./bin"],"cluster":{"node_count":2}}`,
			want: "only valid for adapter",
		},
		{
			name: "step_cmd_bin_without_build",
			raw:  `{"schema":1,"kind":"deeprel-target","name":"c","adapter":"cluster","command":["./bin"],"cluster":{"node_count":2,"step_cmd":["${BIN}","step"]}}`,
			want: "without build.cmd",
		},
	}
	for _, tc := range badManifests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseTargetManifest([]byte(tc.raw)); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected error containing %q, got %v", tc.want, err)
			}
		})
	}

	// Compact Schema 1 token parsing for cluster & service fault primitives.
	tokens := []struct {
		tok   string
		check func(Step) bool
	}{
		{"fault:sigkill_node:node1", func(s Step) bool { return s.Kind == "sigkill_node" && s.Key == "node1" }},
		{"fault:isolate_node:node2", func(s Step) bool { return s.Kind == "isolate_node" && s.Key == "node2" }},
		{"fault:block_pair:node1:node2", func(s Step) bool { return s.Kind == "block_pair" && s.Key == "node1" && s.Value == "node2" }},
		{"fault:drop_next_conn:node1:node2:3", func(s Step) bool {
			return s.Kind == "drop_next_conn" && s.Key == "node1" && s.Value == "node2" && s.Count == 3
		}},
		{"fault:delay:node2:120", func(s Step) bool { return s.Kind == "delay" && s.Key == "node2" && s.TimeoutMS == 120 }},
		{"fault:delay:node1:node2:75", func(s Step) bool {
			return s.Kind == "delay" && s.Key == "node1" && s.Value == "node2" && s.TimeoutMS == 75
		}},
		{"fault:heal_all", func(s Step) bool { return s.Kind == "heal_all" }},
		{"fault:http_timeout:/slow:250", func(s Step) bool { return s.Kind == "http_timeout" && s.At == "/slow" && s.TimeoutMS == 250 }},
		{"fault:http_redirect:/upstream", func(s Step) bool { return s.Kind == "http_redirect" && s.At == "/upstream" }},
		{"fault:http_body_drop:/stream:16", func(s Step) bool { return s.Kind == "http_body_drop" && s.At == "/stream" && s.Bytes == 16 }},
		{"fault:sql_lock_timeout:UPDATE:40", func(s Step) bool { return s.Kind == "sql_lock_timeout" && s.At == "UPDATE" && s.TimeoutMS == 40 }},
		{"fault:sql_stale_tx:COMMIT", func(s Step) bool { return s.Kind == "sql_stale_tx" && s.At == "COMMIT" }},
		{"fault:sql_error:unlock:bad_conn", func(s Step) bool { return s.Kind == "sql_error" && s.At == "unlock" && s.Value == "bad_conn" }},
		{"fault:ctx_cancel:cleanup", func(s Step) bool { return s.Kind == "ctx_cancel" && s.At == "cleanup" }},
		{"fault:ctx_deadline:lease_wait:50", func(s Step) bool { return s.Kind == "ctx_deadline" && s.At == "lease_wait" && s.TimeoutMS == 50 }},
	}
	for _, tc := range tokens {
		st, err := ParseStepToken(tc.tok)
		if err != nil {
			t.Fatalf("ParseStepToken(%q): %v", tc.tok, err)
		}
		if !tc.check(st) {
			t.Fatalf("ParseStepToken(%q) unexpected result: %+v", tc.tok, st)
		}
	}

	// InitTargetReport with templates round-trip.
	rawRep := `{"schema":1,"kind":"deeprel-init-target","name":"svc","adapter":"go-test","repo":".","out_dir":".deeprel","manifest_path":".deeprel/deeprel-target.json","cassettes":[],"templates":[".deeprel/templates/deeprel_service_faults_test.go.tmpl"]}`
	rep, err := ParseInitTargetReport([]byte(rawRep))
	if err != nil {
		t.Fatalf("ParseInitTargetReport with templates: %v", err)
	}
	if len(rep.Templates) != 1 || !strings.HasSuffix(rep.Templates[0], ".tmpl") {
		t.Fatalf("unexpected parsed templates: %+v", rep.Templates)
	}

	// Reject ${BIN} in cluster.nodes[i].args when build is nil.
	badClusterNodeArgs := `{"schema":1,"kind":"deeprel-target","name":"c","adapter":"cluster","command":["/bin/true"],"cluster":{"nodes":[{"id":"node1","args":["--bin=${BIN}"]}]}}`
	if _, err := ParseTargetManifest([]byte(badClusterNodeArgs)); err == nil || !strings.Contains(err.Error(), "cluster.nodes[0].args") {
		t.Fatalf("expected cluster.nodes[0].args ${BIN} error without build.cmd, got %v", err)
	}
}

func TestManifestCGOInboundProxyClientPortAndOracleRoundTrip(t *testing.T) {
	// 1. TargetManifest cgo, cluster.inbound_proxy, and per-node client_port overrides round-trip losslessly.
	falseVal := false
	trueVal := true
	m := &TargetManifest{
		Schema:  SchemaVersion1,
		Kind:    "deeprel-target",
		Name:    "cluster-ergonomics",
		Adapter: TargetAdapterCluster,
		WorkDir: ".",
		CGO:     true,
		Command: []string{"/bin/true"},
		Cluster: &TargetClusterSpec{
			ClientPorts:  true,
			InboundProxy: true,
			Nodes: []TargetClusterNodeSpec{
				{ID: "app", ClientPort: &trueVal},
				{ID: "mock", ClientPort: &falseVal},
				{ID: "defaulted"},
			},
		},
	}
	rawM, err := MarshalTargetManifest(m)
	if err != nil {
		t.Fatalf("MarshalTargetManifest: %v", err)
	}
	parsedM, err := ParseTargetManifest(rawM)
	if err != nil {
		t.Fatalf("ParseTargetManifest: %v", err)
	}
	if !parsedM.CGO {
		t.Fatal("expected parsed CGO == true")
	}
	if parsedM.Cluster == nil || !parsedM.Cluster.InboundProxy {
		t.Fatalf("expected parsed Cluster.InboundProxy == true, got %+v", parsedM.Cluster)
	}
	if len(parsedM.Cluster.Nodes) != 3 {
		t.Fatalf("expected 3 nodes, got %d", len(parsedM.Cluster.Nodes))
	}
	if parsedM.Cluster.Nodes[0].ClientPort == nil || !*parsedM.Cluster.Nodes[0].ClientPort {
		t.Fatalf("expected node[0].ClientPort == true, got %v", parsedM.Cluster.Nodes[0].ClientPort)
	}
	if parsedM.Cluster.Nodes[1].ClientPort == nil || *parsedM.Cluster.Nodes[1].ClientPort {
		t.Fatalf("expected node[1].ClientPort == false, got %v", parsedM.Cluster.Nodes[1].ClientPort)
	}
	if parsedM.Cluster.Nodes[2].ClientPort != nil {
		t.Fatalf("expected node[2].ClientPort == nil (inherit cluster default), got %v", *parsedM.Cluster.Nodes[2].ClientPort)
	}

	// Non-bool cgo, inbound_proxy, or client_port must fail closed.
	for _, bad := range []string{
		`{"schema":1,"kind":"deeprel-target","name":"c","adapter":"cli","cgo":"yes","command":["/bin/true"]}`,
		`{"schema":1,"kind":"deeprel-target","name":"c","adapter":"cluster","command":["/bin/true"],"cluster":{"node_count":2,"inbound_proxy":"yes"}}`,
		`{"schema":1,"kind":"deeprel-target","name":"c","adapter":"cluster","command":["/bin/true"],"cluster":{"nodes":[{"id":"n1","client_port":"no"}]}}`,
	} {
		if _, err := ParseTargetManifest([]byte(bad)); err == nil {
			t.Fatalf("expected parse rejection for %s", bad)
		}
	}

	// 2. OracleSpec preserves explicit require_fault_triggered:false and explicit assertions:[] across round-trip.
	rawExplicit := `{"schema":1,"oracle":{"invariant":"target_contract","require_fault_triggered":false,"assertions":[]},"steps":[{"op":"run"}]}`
	casExplicit, err := ParseCassette([]byte(rawExplicit))
	if err != nil {
		t.Fatalf("ParseCassette explicit oracle overrides: %v", err)
	}
	if casExplicit.Oracle == nil || casExplicit.Oracle.RequireFaultTriggered || !casExplicit.Oracle.RequireFaultTriggeredSet {
		t.Fatalf("expected RequireFaultTriggered=false with RequireFaultTriggeredSet=true, got %+v", casExplicit.Oracle)
	}
	if casExplicit.Oracle.Assertions == nil || len(casExplicit.Oracle.Assertions) != 0 {
		t.Fatalf("expected non-nil empty Assertions slice, got %#v", casExplicit.Oracle.Assertions)
	}
	marshaled, err := MarshalCassette(casExplicit)
	if err != nil {
		t.Fatalf("MarshalCassette explicit oracle overrides: %v", err)
	}
	reparsed, err := ParseCassette(marshaled)
	if err != nil {
		t.Fatalf("re-parse marshaled explicit oracle overrides: %v\n%s", err, string(marshaled))
	}
	if !reparsed.Oracle.RequireFaultTriggeredSet || reparsed.Oracle.RequireFaultTriggered {
		t.Fatalf("expected require_fault_triggered:false to survive round-trip, got %+v\njson=%s", reparsed.Oracle, string(marshaled))
	}
	if reparsed.Oracle.Assertions == nil || len(reparsed.Oracle.Assertions) != 0 {
		t.Fatalf("expected assertions:[] to survive round-trip, got %#v\njson=%s", reparsed.Oracle.Assertions, string(marshaled))
	}

	// Omitted oracle fields stay unset (RequireFaultTriggeredSet=false, Assertions=nil).
	rawPartial := `{"schema":1,"oracle":{"invariant":"target_contract"},"steps":[{"op":"run"}]}`
	casPartial, err := ParseCassette([]byte(rawPartial))
	if err != nil {
		t.Fatalf("ParseCassette partial oracle: %v", err)
	}
	if casPartial.Oracle == nil || casPartial.Oracle.RequireFaultTriggeredSet || casPartial.Oracle.Assertions != nil {
		t.Fatalf("expected omitted oracle fields unset, got %+v", casPartial.Oracle)
	}
}
