package report

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/travisjeffery/deeprel/internal/schema"
)

// Aggregate combines optional Stage 1 scan, Stage 2 verdicts, and Stage 3 fix reports
// into a single SummaryReport with deterministic aggregate exit code semantics.
func Aggregate(scanRep *schema.ScanReport, verdicts []schema.Verdict, fixRep *schema.FixReport) schema.SummaryReport {
	out := schema.SummaryReport{
		Schema:   schema.SchemaVersion1,
		Kind:     "reliability-report",
		Scan:     scanRep,
		Verdicts: verdicts,
		Fix:      fixRep,
	}

	for _, v := range verdicts {
		switch v.Status {
		case schema.StatusConfirmed:
			out.ConfirmedCount++
		case schema.StatusRefuted:
			out.RefutedCount++
		case schema.StatusInconclusive:
			out.InconclusiveCnt++
		default:
			out.ErrorCount++
		}
	}

	switch {
	case out.ErrorCount > 0:
		out.ExitCode = schema.ExitError
	case fixRep != nil && !fixRep.Succeeded && fixRep.ExitCode == schema.ExitError:
		out.ExitCode = schema.ExitError
	case out.ConfirmedCount > 0 && (fixRep == nil || !fixRep.Succeeded):
		out.ExitCode = schema.ExitConfirmed
	case fixRep != nil && !fixRep.Succeeded:
		out.ExitCode = schema.ExitConfirmed
	case out.InconclusiveCnt > 0:
		out.ExitCode = schema.ExitInconclusive
	default:
		out.ExitCode = schema.ExitPass
	}

	var parts []string
	if scanRep != nil {
		parts = append(parts, fmt.Sprintf("scan=%d candidate(s)", len(scanRep.Candidates)))
	}
	if len(verdicts) > 0 {
		parts = append(parts, fmt.Sprintf("verdicts: confirmed=%d refuted=%d inconclusive=%d error=%d",
			out.ConfirmedCount, out.RefutedCount, out.InconclusiveCnt, out.ErrorCount))
	}
	if fixRep != nil {
		parts = append(parts, fmt.Sprintf("fix: succeeded=%v applied=%v iterations=%d",
			fixRep.Succeeded, fixRep.Applied, len(fixRep.Iterations)))
	}
	if len(parts) == 0 {
		out.Summary = "empty report"
	} else {
		out.Summary = strings.Join(parts, "; ")
	}
	return out
}

// WriteAll writes data completely to w and returns any write or short-write error.
// Callers MUST treat any returned error as a harness I/O error (exit 2).
func WriteAll(w io.Writer, data []byte) error {
	for len(data) > 0 {
		n, err := w.Write(data)
		if err != nil {
			return err
		}
		if n <= 0 {
			return io.ErrShortWrite
		}
		data = data[n:]
	}
	return nil
}

// WriteJSON marshals v as indented JSON with a trailing newline and writes it with full error checking.
func WriteJSON(w io.Writer, v any) error {
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal JSON: %w", err)
	}
	raw = append(raw, '\n')
	return WriteAll(w, raw)
}

// WriteFileChecked writes data atomically to path and checks Write, Sync, Close, and Rename errors.
func WriteFileChecked(path string, data []byte) error {
	if strings.TrimSpace(path) == "" {
		return errors.New("output file path must not be empty")
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("create output directory: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".deeprel-out-*")
	if err != nil {
		return fmt.Errorf("create temp output file: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if err := WriteAll(tmp, data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp output file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temp output file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp output file: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("rename output file: %w", err)
	}
	cleanup = false
	return nil
}

// FormatScanText renders a concise human-readable Stage 1 scan summary.
func FormatScanText(r *schema.ScanReport) []byte {
	var b bytes.Buffer
	var kinds []string
	if r.Stats.GoFilesParsed > 0 {
		kinds = append(kinds, fmt.Sprintf("go=%d", r.Stats.GoFilesParsed))
	}
	if r.Stats.RustFilesScanned > 0 {
		kinds = append(kinds, fmt.Sprintf("rust=%d", r.Stats.RustFilesScanned))
	}
	if r.Stats.JSFilesScanned > 0 {
		kinds = append(kinds, fmt.Sprintf("js=%d", r.Stats.JSFilesScanned))
	}
	if r.Stats.TSFilesScanned > 0 {
		kinds = append(kinds, fmt.Sprintf("ts=%d", r.Stats.TSFilesScanned))
	}
	if r.Stats.SystemdFilesScanned > 0 {
		kinds = append(kinds, fmt.Sprintf("systemd=%d", r.Stats.SystemdFilesScanned))
	}
	if r.Stats.ConfigFilesScanned > 0 {
		kinds = append(kinds, fmt.Sprintf("config=%d", r.Stats.ConfigFilesScanned))
	}
	kindSuffix := ""
	if len(kinds) > 0 {
		kindSuffix = " (" + strings.Join(kinds, ",") + ")"
	}
	extra := ""
	if r.Stats.Truncated {
		extra += fmt.Sprintf(" truncated=true files_total=%d files_skipped_cap=%d", r.Stats.FilesTotal, r.Stats.FilesSkippedCap)
	}
	fmt.Fprintf(&b, "deeprel scan: target=%s provider=%s files=%d%s%s candidates=%d\n",
		r.Target, r.Provider, r.Stats.FilesScanned, kindSuffix, extra, len(r.Candidates))
	if len(r.Warnings) > 0 {
		for _, w := range r.Warnings {
			fmt.Fprintf(&b, "WARNING: %s\n", w)
		}
	} else if r.Stats.Truncated {
		fmt.Fprintf(&b, "WARNING: scan truncated at cap (%d of %d matching files skipped); raise --max-files or narrow with --include\n",
			r.Stats.FilesSkippedCap, r.Stats.FilesTotal)
	}
	for _, c := range r.Candidates {
		loc := ""
		if len(c.Locations) > 0 {
			loc = fmt.Sprintf("%s:%d (%s)", c.Locations[0].File, c.Locations[0].Line, c.Locations[0].Symbol)
		}
		fmt.Fprintf(&b, "- [%s] %s (%s, conf=%.2f) %s — %s\n",
			c.Severity, c.ID, c.Class, c.Confidence, loc, c.Title)
	}
	return b.Bytes()
}

// FormatVerdictText renders a concise human-readable Stage 2 verdict summary.
func FormatVerdictText(v schema.Verdict) []byte {
	var b bytes.Buffer
	fmt.Fprintf(&b, "deeprel verdict: status=%s exit=%d invariant=%s summary=%s\n",
		v.Status, v.ExitCode, v.Invariant, v.Summary)
	for _, viol := range v.Violations {
		fmt.Fprintf(&b, "  violation [%s]: %s (expected=%s actual=%s)\n",
			viol.Rule, viol.Message, viol.Expected, viol.Actual)
	}
	if v.Shrink != nil {
		fmt.Fprintf(&b, "  shrink: %d -> %d steps (evals=%d reductions=%d one_minimal=%v)\n",
			v.Shrink.OriginalSteps, v.Shrink.ShrunkSteps, v.Shrink.Evaluations, v.Shrink.Reductions, v.Shrink.OneMinimal)
	}
	return b.Bytes()
}

// FormatFixText renders a concise human-readable Stage 3 hardening report summary.
func FormatFixText(r *schema.FixReport) []byte {
	var b bytes.Buffer
	fmt.Fprintf(&b, "deeprel fix: target=%s provider=%s succeeded=%v dry_run=%v applied=%v exit=%d\n",
		r.Target, r.Provider, r.Succeeded, r.DryRun, r.Applied, r.ExitCode)
	for _, it := range r.Iterations {
		fmt.Fprintf(&b, "  iter %d: action=%s tests=%v patch=%q reason=%s\n",
			it.Iteration, it.Action, it.TestsPassed, it.PatchSummary, it.Reason)
	}
	return b.Bytes()
}

// FormatSummaryText renders a concise human-readable multi-stage summary report.
func FormatSummaryText(r schema.SummaryReport) []byte {
	var b bytes.Buffer
	fmt.Fprintf(&b, "deeprel report: exit=%d %s\n", r.ExitCode, r.Summary)
	if r.Scan != nil {
		b.Write(FormatScanText(r.Scan))
	}
	for _, v := range r.Verdicts {
		b.Write(FormatVerdictText(v))
	}
	if r.Fix != nil {
		b.Write(FormatFixText(r.Fix))
	}
	return b.Bytes()
}

// FormatInitTargetText renders a concise human-readable summary for `deeprel init-target`.
func FormatInitTargetText(r *schema.InitTargetReport) []byte {
	var b bytes.Buffer
	fmt.Fprintf(&b, "deeprel init-target: name=%s adapter=%s detected_from=%s\n", r.Name, r.Adapter, r.DetectedFrom)
	fmt.Fprintf(&b, "  manifest:  %s\n", r.ManifestPath)
	if r.ReadmePath != "" {
		fmt.Fprintf(&b, "  readme:    %s\n", r.ReadmePath)
	}
	fmt.Fprintf(&b, "  cassettes: %d\n", len(r.Cassettes))
	for _, c := range r.Cassettes {
		fmt.Fprintf(&b, "    - %s\n", c)
	}
	if len(r.Templates) > 0 {
		fmt.Fprintf(&b, "  templates: %d\n", len(r.Templates))
		for _, tmpl := range r.Templates {
			fmt.Fprintf(&b, "    - %s\n", tmpl)
		}
	}
	if cmd := r.Commands["verify"]; cmd != "" {
		fmt.Fprintf(&b, "  next (verify): %s\n", cmd)
	}
	if cmd := r.Commands["shrink"]; cmd != "" {
		fmt.Fprintf(&b, "  next (shrink): %s\n", cmd)
	}
	if cmd := r.Commands["replay"]; cmd != "" {
		fmt.Fprintf(&b, "  next (replay): %s\n", cmd)
	}
	return b.Bytes()
}
