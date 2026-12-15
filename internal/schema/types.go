package schema

import "encoding/json"

// Schema versions and hard parser limits.
const (
	SchemaVersion1   = 1
	MaxCassetteBytes = 1 << 20 // 1 MiB
	MaxCassetteSteps = 1024
	MaxJSONDepth     = 16
	MaxObsBytes      = 1 << 20 // 1 MiB
)

// FailureClass enumerates the six reliability hazard classes targeted by Stage 1.
type FailureClass string

const (
	ClassCrashAfterSideEffect  FailureClass = "crash-after-side-effect"
	ClassNonIdempotentRetry    FailureClass = "non-idempotent-retry"
	ClassLeaseFenceRegression  FailureClass = "lease-fence-regression"
	ClassStaleRestoreReopen    FailureClass = "stale-restore-reopen"
	ClassPartialWriteIOTimeout FailureClass = "partial-write-io-timeout"
	ClassStateMachineRace      FailureClass = "state-machine-race"
)

// AllFailureClasses lists every supported failure class in canonical order.
var AllFailureClasses = []FailureClass{
	ClassCrashAfterSideEffect,
	ClassNonIdempotentRetry,
	ClassLeaseFenceRegression,
	ClassStaleRestoreReopen,
	ClassPartialWriteIOTimeout,
	ClassStateMachineRace,
}

// ValidFailureClass reports whether c is one of the six canonical failure classes.
func ValidFailureClass(c FailureClass) bool {
	for _, known := range AllFailureClasses {
		if c == known {
			return true
		}
	}
	return false
}

// Location pinpoints a source location associated with a candidate hazard.
type Location struct {
	File    string `json:"file"`
	Line    int    `json:"line"`
	Symbol  string `json:"symbol,omitempty"`
	Snippet string `json:"snippet,omitempty"`
}

// Candidate is a clustered Stage 1 Reliability Candidate v1 record.
type Candidate struct {
	ID                string       `json:"id"`
	Class             FailureClass `json:"class"`
	Title             string       `json:"title"`
	Summary           string       `json:"summary"`
	Severity          string       `json:"severity"` // high | medium | low
	Confidence        float64      `json:"confidence"`
	Locations         []Location   `json:"locations"`
	Sources           []string     `json:"sources"`
	Invariant         string       `json:"invariant,omitempty"`
	SuggestedSchedule []Step       `json:"suggested_schedule,omitempty"`
	Evidence          []string     `json:"evidence,omitempty"`
}

// ScanStats summarizes Stage 1 repository scanning metrics.
type ScanStats struct {
	FilesScanned        int  `json:"files_scanned"`
	FilesTotal          int  `json:"files_total,omitempty"`
	FilesSkippedCap     int  `json:"files_skipped_cap,omitempty"`
	FilesSkippedGen     int  `json:"files_skipped_generated,omitempty"`
	Truncated           bool `json:"truncated,omitempty"`
	MaxFiles            int  `json:"max_files,omitempty"`
	GoFilesParsed       int  `json:"go_files_parsed"`
	RustFilesScanned    int  `json:"rust_files_scanned,omitempty"`
	JSFilesScanned      int  `json:"js_files_scanned,omitempty"`
	TSFilesScanned      int  `json:"ts_files_scanned,omitempty"`
	SystemdFilesScanned int  `json:"systemd_files_scanned,omitempty"`
	ConfigFilesScanned  int  `json:"config_files_scanned,omitempty"`
	RawFindings         int  `json:"raw_findings"`
	ClusteredCount      int  `json:"clustered_count"`
	SkippedFiles        int  `json:"skipped_files,omitempty"`
}

// ScanReport is the top-level Stage 1 Reliability Candidate v1 output document.
type ScanReport struct {
	Schema     int         `json:"schema"`
	Kind       string      `json:"kind"` // "reliability-scan"
	Target     string      `json:"target"`
	Provider   string      `json:"provider"`
	Includes   []string    `json:"includes,omitempty"`
	Warnings   []string    `json:"warnings,omitempty"`
	Candidates []Candidate `json:"candidates"`
	Stats      ScanStats   `json:"stats"`
}

// Step represents one deterministic workload or fault action inside a cassette schedule.
type Step struct {
	Op         string            `json:"op"`
	Key        string            `json:"key,omitempty"`
	Value      string            `json:"value,omitempty"`
	Kind       string            `json:"kind,omitempty"`
	At         string            `json:"at,omitempty"`
	Path       string            `json:"path,omitempty"`
	URLPath    string            `json:"url_path,omitempty"`
	Bytes      int               `json:"bytes,omitempty"`
	Offset     int64             `json:"offset,omitempty"`
	Hex        string            `json:"hex,omitempty"`
	Base64     string            `json:"base64,omitempty"`
	Mask       string            `json:"mask,omitempty"`
	Count      int               `json:"count,omitempty"`
	TimeoutMS  int               `json:"timeout_ms,omitempty"`
	Generation int64             `json:"generation,omitempty"`
	Args       map[string]string `json:"args,omitempty"`
}

// TargetSpec describes the local target executed inside Stage 2 sandboxes.
type TargetSpec struct {
	Path string   `json:"path,omitempty"` // Go package directory or compiled executable
	Mode string   `json:"mode,omitempty"` // buggy | fixed | custom
	Args []string `json:"args,omitempty"`
}

// Assertion defines an extensible deterministic check over Observation metrics/facts.
type Assertion struct {
	Name   string  `json:"name"`
	Metric string  `json:"metric,omitempty"`
	Fact   string  `json:"fact,omitempty"`
	Op     string  `json:"op"` // eq | lte | gte | lt | gt | bool_eq
	Value  float64 `json:"value,omitempty"`
	Bool   bool    `json:"bool,omitempty"`
}

// OracleSpec configures deterministic invariant evaluation for a cassette.
type OracleSpec struct {
	Invariant                string      `json:"invariant,omitempty"`
	RequireFaultTriggered    bool        `json:"require_fault_triggered,omitempty"`
	RequireFaultTriggeredSet bool        `json:"-"`
	Assertions               []Assertion `json:"assertions,omitempty"`
}

// MarshalJSON preserves explicit require_fault_triggered:false (when RequireFaultTriggeredSet
// is true) and explicit empty assertions:[] slices (when Assertions != nil) so partial cassette
// oracle overrides round-trip losslessly across shrink and replay.
func (o OracleSpec) MarshalJSON() ([]byte, error) {
	type wire struct {
		Invariant             string       `json:"invariant,omitempty"`
		RequireFaultTriggered *bool        `json:"require_fault_triggered,omitempty"`
		Assertions            *[]Assertion `json:"assertions,omitempty"`
	}
	w := wire{
		Invariant: o.Invariant,
	}
	if o.RequireFaultTriggered || o.RequireFaultTriggeredSet {
		v := o.RequireFaultTriggered
		w.RequireFaultTriggered = &v
	}
	if o.Assertions != nil {
		cp := make([]Assertion, len(o.Assertions))
		copy(cp, o.Assertions)
		w.Assertions = &cp
	}
	return json.Marshal(w)
}

// ShrinkStats records deterministic delta-shrinking telemetry.
type ShrinkStats struct {
	OriginalSteps int  `json:"original_steps"`
	ShrunkSteps   int  `json:"shrunk_steps"`
	Evaluations   int  `json:"evaluations"`
	Reductions    int  `json:"reductions"`
	OneMinimal    bool `json:"one_minimal"`
}

// Cassette is Cassette v1 JSON, a strict superset of fault-cassette Schema 1 ({"schema":1,"steps":[...]}).
type Cassette struct {
	Schema      int               `json:"schema"`
	Steps       []Step            `json:"steps"`
	ID          string            `json:"id,omitempty"`
	Seed        int64             `json:"seed,omitempty"`
	CandidateID string            `json:"candidate_id,omitempty"`
	Fixture     string            `json:"fixture,omitempty"`
	Target      *TargetSpec       `json:"target,omitempty"`
	Oracle      *OracleSpec       `json:"oracle,omitempty"`
	Shrink      *ShrinkStats      `json:"shrink,omitempty"`
	Metadata    map[string]string `json:"metadata,omitempty"`
}

// FaultEvent records a single fault primitive activation during a sandboxed run.
type FaultEvent struct {
	StepIndex int    `json:"step_index"`
	Kind      string `json:"kind"`
	At        string `json:"at,omitempty"`
	Path      string `json:"path,omitempty"`
	Triggered bool   `json:"triggered"`
	Detail    string `json:"detail,omitempty"`
}

// Observation is the strict post-run JSON payload produced by the target's observe step.
type Observation struct {
	Schema    int                `json:"schema"`
	Kind      string             `json:"kind"` // "deeprel-observation"
	Fixture   string             `json:"fixture,omitempty"`
	Invariant string             `json:"invariant,omitempty"`
	Exercised bool               `json:"exercised"`
	Metrics   map[string]float64 `json:"metrics,omitempty"`
	Facts     map[string]any     `json:"facts,omitempty"`
}

// Violation captures a single concrete invariant failure proved by the deterministic oracle.
type Violation struct {
	Invariant string `json:"invariant"`
	Rule      string `json:"rule"`
	Expected  string `json:"expected"`
	Actual    string `json:"actual"`
	Message   string `json:"message"`
}

// Verdict is the Stage 2 Reliability Verdict v1 JSON output document.
type Verdict struct {
	Schema        int           `json:"schema"`
	Kind          string        `json:"kind"` // "reliability-verdict"
	Status        VerdictStatus `json:"status"`
	ExitCode      int           `json:"exit_code"`
	Fixture       string        `json:"fixture,omitempty"`
	CandidateID   string        `json:"candidate_id,omitempty"`
	CassetteID    string        `json:"cassette_id,omitempty"`
	Invariant     string        `json:"invariant,omitempty"`
	Summary       string        `json:"summary"`
	Violations    []Violation   `json:"violations,omitempty"`
	Observation   *Observation  `json:"observation,omitempty"`
	Shrink        *ShrinkStats  `json:"shrink,omitempty"`
	FaultsApplied []FaultEvent  `json:"faults_applied,omitempty"`
	ErrorDetail   string        `json:"error_detail,omitempty"`
	DurationMS    int64         `json:"duration_ms"`
}

// FileEdit describes a single bounded text or full-file modification inside a target workspace.
type FileEdit struct {
	Path        string `json:"path"`
	OldText     string `json:"old_text,omitempty"`
	NewText     string `json:"new_text,omitempty"`
	FullContent string `json:"full_content,omitempty"`
}

// Patch is proposed by a pluggable Stage 3 Fixer.
type Patch struct {
	Summary string     `json:"summary"`
	Edits   []FileEdit `json:"edits"`
}

// FixIteration captures the deterministic gate result of one Stage 3 hardening attempt.
type FixIteration struct {
	Iteration    int       `json:"iteration"`
	PatchSummary string    `json:"patch_summary"`
	Action       string    `json:"action"` // kept | kept_dry_run | reverted | error
	TestsPassed  bool      `json:"tests_passed"`
	TestDetail   string    `json:"test_detail,omitempty"`
	Verdicts     []Verdict `json:"verdicts,omitempty"`
	Reason       string    `json:"reason"`
}

// FixReport is the Stage 3 Hardening Report v1 JSON output document.
type FixReport struct {
	Schema     int            `json:"schema"`
	Kind       string         `json:"kind"` // "reliability-fix-report"
	Target     string         `json:"target"`
	Provider   string         `json:"provider"`
	DryRun     bool           `json:"dry_run"`
	Applied    bool           `json:"applied"`
	Succeeded  bool           `json:"succeeded"`
	ExitCode   int            `json:"exit_code"`
	MaxIters   int            `json:"max_iters"`
	Iterations []FixIteration `json:"iterations"`
	Summary    string         `json:"summary"`
}

// SummaryReport aggregates outputs across Stage 1, Stage 2, and Stage 3 for `deeprel report`.
type SummaryReport struct {
	Schema          int         `json:"schema"`
	Kind            string      `json:"kind"` // "reliability-report"
	Scan            *ScanReport `json:"scan,omitempty"`
	Verdicts        []Verdict   `json:"verdicts,omitempty"`
	Fix             *FixReport  `json:"fix,omitempty"`
	ConfirmedCount  int         `json:"confirmed_count"`
	RefutedCount    int         `json:"refuted_count"`
	InconclusiveCnt int         `json:"inconclusive_count"`
	ErrorCount      int         `json:"error_count"`
	ExitCode        int         `json:"exit_code"`
	Summary         string      `json:"summary"`
}
