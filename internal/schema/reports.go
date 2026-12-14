package schema

import (
	"errors"
	"fmt"
	"io"
	"os"
)

var (
	allowedScanReportKeys = map[string]struct{}{
		"schema":     {},
		"kind":       {},
		"target":     {},
		"provider":   {},
		"includes":   {},
		"warnings":   {},
		"candidates": {},
		"stats":      {},
	}
	allowedScanStatsKeys = map[string]struct{}{
		"files_scanned":           {},
		"files_total":             {},
		"files_skipped_cap":       {},
		"files_skipped_generated": {},
		"truncated":               {},
		"max_files":               {},
		"go_files_parsed":         {},
		"rust_files_scanned":      {},
		"js_files_scanned":        {},
		"ts_files_scanned":        {},
		"systemd_files_scanned":   {},
		"config_files_scanned":    {},
		"raw_findings":            {},
		"clustered_count":         {},
		"skipped_files":           {},
	}
	allowedCandidateKeys = map[string]struct{}{
		"id":                 {},
		"class":              {},
		"title":              {},
		"summary":            {},
		"severity":           {},
		"confidence":         {},
		"locations":          {},
		"sources":            {},
		"invariant":          {},
		"suggested_schedule": {},
		"evidence":           {},
	}
	allowedLocationKeys = map[string]struct{}{
		"file":    {},
		"line":    {},
		"symbol":  {},
		"snippet": {},
	}
	allowedVerdictKeys = map[string]struct{}{
		"schema":         {},
		"kind":           {},
		"status":         {},
		"exit_code":      {},
		"fixture":        {},
		"candidate_id":   {},
		"cassette_id":    {},
		"invariant":      {},
		"summary":        {},
		"violations":     {},
		"observation":    {},
		"shrink":         {},
		"faults_applied": {},
		"error_detail":   {},
		"duration_ms":    {},
	}
	allowedViolationKeys = map[string]struct{}{
		"invariant": {},
		"rule":      {},
		"expected":  {},
		"actual":    {},
		"message":   {},
	}
	allowedFaultEventKeys = map[string]struct{}{
		"step_index": {},
		"kind":       {},
		"at":         {},
		"path":       {},
		"triggered":  {},
		"detail":     {},
	}
	allowedFixReportKeys = map[string]struct{}{
		"schema":     {},
		"kind":       {},
		"target":     {},
		"provider":   {},
		"dry_run":    {},
		"applied":    {},
		"succeeded":  {},
		"exit_code":  {},
		"max_iters":  {},
		"iterations": {},
		"summary":    {},
	}
	allowedFixIterationKeys = map[string]struct{}{
		"iteration":     {},
		"patch_summary": {},
		"action":        {},
		"tests_passed":  {},
		"test_detail":   {},
		"verdicts":      {},
		"reason":        {},
	}
)

// ReadFileBounded reads up to maxBytes from path using io.LimitReader(f, maxBytes+1)
// so oversized files fail closed before allocating unbounded buffers.
func ReadFileBounded(path string, maxBytes int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("file %q exceeds maximum allowed size (%d bytes)", path, maxBytes)
	}
	return data, nil
}

// ParseScanReport strictly decodes a Stage 1 ScanReport JSON document using exact
// case-sensitive keys, rejecting unknown fields, duplicate keys, and invalid UTF-8.
func ParseScanReport(raw []byte) (*ScanReport, error) {
	obj, err := StrictParseObject(raw, MaxCassetteBytes)
	if err != nil {
		return nil, fmt.Errorf("scan report parse error: %w", err)
	}
	if err := checkAllowedKeys(obj, allowedScanReportKeys, "scan report"); err != nil {
		return nil, err
	}
	ver, err := requireExactInt(obj, "schema")
	if err != nil {
		return nil, err
	}
	if ver != SchemaVersion1 {
		return nil, fmt.Errorf("unsupported scan report schema %d (expected %d)", ver, SchemaVersion1)
	}
	kind, ok, err := optionalString(obj, "kind")
	if err != nil {
		return nil, err
	}
	if !ok || kind != "reliability-scan" {
		return nil, fmt.Errorf("invalid scan report kind %q", kind)
	}

	sr := &ScanReport{Schema: ver, Kind: kind}
	if sr.Target, _, err = optionalString(obj, "target"); err != nil {
		return nil, err
	}
	if sr.Provider, _, err = optionalString(obj, "provider"); err != nil {
		return nil, err
	}
	if sr.Includes, err = optionalStringSlice(obj, "includes"); err != nil {
		return nil, err
	}
	if sr.Warnings, err = optionalStringSlice(obj, "warnings"); err != nil {
		return nil, err
	}

	if rawStats, exists := obj["stats"]; exists && rawStats != nil {
		sObj, ok := rawStats.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("scan report stats must be an object, got %T", rawStats)
		}
		if err := checkAllowedKeys(sObj, allowedScanStatsKeys, "scan stats"); err != nil {
			return nil, err
		}
		if sr.Stats.FilesScanned, _, err = optionalInt(sObj, "files_scanned"); err != nil {
			return nil, err
		}
		if sr.Stats.FilesTotal, _, err = optionalInt(sObj, "files_total"); err != nil {
			return nil, err
		}
		if sr.Stats.FilesSkippedCap, _, err = optionalInt(sObj, "files_skipped_cap"); err != nil {
			return nil, err
		}
		if sr.Stats.FilesSkippedGen, _, err = optionalInt(sObj, "files_skipped_generated"); err != nil {
			return nil, err
		}
		if sr.Stats.Truncated, _, err = optionalBool(sObj, "truncated"); err != nil {
			return nil, err
		}
		if sr.Stats.MaxFiles, _, err = optionalInt(sObj, "max_files"); err != nil {
			return nil, err
		}
		if sr.Stats.GoFilesParsed, _, err = optionalInt(sObj, "go_files_parsed"); err != nil {
			return nil, err
		}
		if sr.Stats.RustFilesScanned, _, err = optionalInt(sObj, "rust_files_scanned"); err != nil {
			return nil, err
		}
		if sr.Stats.JSFilesScanned, _, err = optionalInt(sObj, "js_files_scanned"); err != nil {
			return nil, err
		}
		if sr.Stats.TSFilesScanned, _, err = optionalInt(sObj, "ts_files_scanned"); err != nil {
			return nil, err
		}
		if sr.Stats.SystemdFilesScanned, _, err = optionalInt(sObj, "systemd_files_scanned"); err != nil {
			return nil, err
		}
		if sr.Stats.ConfigFilesScanned, _, err = optionalInt(sObj, "config_files_scanned"); err != nil {
			return nil, err
		}
		if sr.Stats.RawFindings, _, err = optionalInt(sObj, "raw_findings"); err != nil {
			return nil, err
		}
		if sr.Stats.ClusteredCount, _, err = optionalInt(sObj, "clustered_count"); err != nil {
			return nil, err
		}
		if sr.Stats.SkippedFiles, _, err = optionalInt(sObj, "skipped_files"); err != nil {
			return nil, err
		}
	}

	if rawCands, exists := obj["candidates"]; exists && rawCands != nil {
		arr, ok := rawCands.([]any)
		if !ok {
			return nil, fmt.Errorf("scan report candidates must be an array, got %T", rawCands)
		}
		sr.Candidates = make([]Candidate, 0, len(arr))
		for i, elem := range arr {
			cObj, ok := elem.(map[string]any)
			if !ok {
				return nil, fmt.Errorf("candidates[%d] must be an object", i)
			}
			cand, err := parseCandidateObject(cObj)
			if err != nil {
				return nil, fmt.Errorf("candidates[%d]: %w", i, err)
			}
			sr.Candidates = append(sr.Candidates, cand)
		}
	}
	return sr, nil
}

func parseCandidateObject(obj map[string]any) (Candidate, error) {
	if err := checkAllowedKeys(obj, allowedCandidateKeys, "candidate"); err != nil {
		return Candidate{}, err
	}
	var c Candidate
	var err error
	if c.ID, _, err = optionalString(obj, "id"); err != nil {
		return Candidate{}, err
	}
	var classStr string
	if classStr, _, err = optionalString(obj, "class"); err != nil {
		return Candidate{}, err
	}
	if classStr != "" {
		c.Class = FailureClass(classStr)
		if !ValidFailureClass(c.Class) {
			return Candidate{}, fmt.Errorf("unknown failure class %q", classStr)
		}
	}
	if c.Title, _, err = optionalString(obj, "title"); err != nil {
		return Candidate{}, err
	}
	if c.Summary, _, err = optionalString(obj, "summary"); err != nil {
		return Candidate{}, err
	}
	if c.Severity, _, err = optionalString(obj, "severity"); err != nil {
		return Candidate{}, err
	}
	if rawConf, exists := obj["confidence"]; exists && rawConf != nil {
		c.Confidence, err = parseStrictFloat(rawConf, "confidence")
		if err != nil {
			return Candidate{}, err
		}
	}
	if c.Invariant, _, err = optionalString(obj, "invariant"); err != nil {
		return Candidate{}, err
	}
	if c.Sources, err = optionalStringSlice(obj, "sources"); err != nil {
		return Candidate{}, err
	}
	if c.Evidence, err = optionalStringSlice(obj, "evidence"); err != nil {
		return Candidate{}, err
	}

	if rawLocs, exists := obj["locations"]; exists && rawLocs != nil {
		arr, ok := rawLocs.([]any)
		if !ok {
			return Candidate{}, fmt.Errorf("candidate.locations must be an array, got %T", rawLocs)
		}
		for i, elem := range arr {
			lObj, ok := elem.(map[string]any)
			if !ok {
				return Candidate{}, fmt.Errorf("locations[%d] must be an object", i)
			}
			if err := checkAllowedKeys(lObj, allowedLocationKeys, "location"); err != nil {
				return Candidate{}, err
			}
			var loc Location
			if loc.File, _, err = optionalString(lObj, "file"); err != nil {
				return Candidate{}, err
			}
			if loc.Line, _, err = optionalInt(lObj, "line"); err != nil {
				return Candidate{}, err
			}
			if loc.Symbol, _, err = optionalString(lObj, "symbol"); err != nil {
				return Candidate{}, err
			}
			if loc.Snippet, _, err = optionalString(lObj, "snippet"); err != nil {
				return Candidate{}, err
			}
			c.Locations = append(c.Locations, loc)
		}
	}

	if rawSched, exists := obj["suggested_schedule"]; exists && rawSched != nil {
		arr, ok := rawSched.([]any)
		if !ok {
			return Candidate{}, fmt.Errorf("candidate.suggested_schedule must be an array, got %T", rawSched)
		}
		if len(arr) > MaxCassetteSteps {
			return Candidate{}, fmt.Errorf("suggested_schedule exceeds maximum step count (%d > %d)", len(arr), MaxCassetteSteps)
		}
		for i, elem := range arr {
			st, err := parseStep(elem)
			if err != nil {
				return Candidate{}, fmt.Errorf("suggested_schedule[%d]: %w", i, err)
			}
			c.SuggestedSchedule = append(c.SuggestedSchedule, st)
		}
	}
	return c, nil
}

// ParseVerdict strictly decodes a Stage 2 Verdict JSON document with exact case-sensitive keys.
func ParseVerdict(raw []byte) (*Verdict, error) {
	obj, err := StrictParseObject(raw, MaxCassetteBytes)
	if err != nil {
		return nil, fmt.Errorf("verdict parse error: %w", err)
	}
	return parseVerdictObject(obj)
}

func parseVerdictObject(obj map[string]any) (*Verdict, error) {
	if err := checkAllowedKeys(obj, allowedVerdictKeys, "verdict"); err != nil {
		return nil, err
	}
	ver, err := requireExactInt(obj, "schema")
	if err != nil {
		return nil, err
	}
	if ver != SchemaVersion1 {
		return nil, fmt.Errorf("unsupported verdict schema %d (expected %d)", ver, SchemaVersion1)
	}
	kind, ok, err := optionalString(obj, "kind")
	if err != nil {
		return nil, err
	}
	if !ok || kind != "reliability-verdict" {
		return nil, fmt.Errorf("invalid verdict kind %q", kind)
	}
	statusStr, ok, err := optionalString(obj, "status")
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, errors.New("verdict missing required field \"status\"")
	}
	status := VerdictStatus(statusStr)
	switch status {
	case StatusConfirmed, StatusRefuted, StatusInconclusive, StatusError:
	default:
		return nil, fmt.Errorf("unknown verdict status %q", statusStr)
	}

	v := &Verdict{
		Schema: ver,
		Kind:   kind,
		Status: status,
	}
	if v.ExitCode, _, err = optionalInt(obj, "exit_code"); err != nil {
		return nil, err
	}
	if v.Fixture, _, err = optionalString(obj, "fixture"); err != nil {
		return nil, err
	}
	if v.CandidateID, _, err = optionalString(obj, "candidate_id"); err != nil {
		return nil, err
	}
	if v.CassetteID, _, err = optionalString(obj, "cassette_id"); err != nil {
		return nil, err
	}
	if v.Invariant, _, err = optionalString(obj, "invariant"); err != nil {
		return nil, err
	}
	if v.Summary, _, err = optionalString(obj, "summary"); err != nil {
		return nil, err
	}
	if v.ErrorDetail, _, err = optionalString(obj, "error_detail"); err != nil {
		return nil, err
	}
	if v.DurationMS, _, err = optionalInt64(obj, "duration_ms"); err != nil {
		return nil, err
	}

	if rawViols, exists := obj["violations"]; exists && rawViols != nil {
		arr, ok := rawViols.([]any)
		if !ok {
			return nil, fmt.Errorf("verdict.violations must be an array, got %T", rawViols)
		}
		for i, elem := range arr {
			vObj, ok := elem.(map[string]any)
			if !ok {
				return nil, fmt.Errorf("violations[%d] must be an object", i)
			}
			if err := checkAllowedKeys(vObj, allowedViolationKeys, "violation"); err != nil {
				return nil, err
			}
			var viol Violation
			if viol.Invariant, _, err = optionalString(vObj, "invariant"); err != nil {
				return nil, err
			}
			if viol.Rule, _, err = optionalString(vObj, "rule"); err != nil {
				return nil, err
			}
			if viol.Expected, _, err = optionalString(vObj, "expected"); err != nil {
				return nil, err
			}
			if viol.Actual, _, err = optionalString(vObj, "actual"); err != nil {
				return nil, err
			}
			if viol.Message, _, err = optionalString(vObj, "message"); err != nil {
				return nil, err
			}
			v.Violations = append(v.Violations, viol)
		}
	}

	if rawObs, exists := obj["observation"]; exists && rawObs != nil {
		oObj, ok := rawObs.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("verdict.observation must be an object, got %T", rawObs)
		}
		obs, err := parseObservationObject(oObj)
		if err != nil {
			return nil, err
		}
		v.Observation = obs
	}

	if rawShrink, exists := obj["shrink"]; exists && rawShrink != nil {
		sObj, ok := rawShrink.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("verdict.shrink must be an object, got %T", rawShrink)
		}
		sh, err := parseShrinkStats(sObj)
		if err != nil {
			return nil, err
		}
		v.Shrink = sh
	}

	if rawFaults, exists := obj["faults_applied"]; exists && rawFaults != nil {
		arr, ok := rawFaults.([]any)
		if !ok {
			return nil, fmt.Errorf("verdict.faults_applied must be an array, got %T", rawFaults)
		}
		for i, elem := range arr {
			fObj, ok := elem.(map[string]any)
			if !ok {
				return nil, fmt.Errorf("faults_applied[%d] must be an object", i)
			}
			if err := checkAllowedKeys(fObj, allowedFaultEventKeys, "fault event"); err != nil {
				return nil, err
			}
			var fe FaultEvent
			if fe.StepIndex, _, err = optionalInt(fObj, "step_index"); err != nil {
				return nil, err
			}
			if fe.Kind, _, err = optionalString(fObj, "kind"); err != nil {
				return nil, err
			}
			if fe.At, _, err = optionalString(fObj, "at"); err != nil {
				return nil, err
			}
			if fe.Path, _, err = optionalString(fObj, "path"); err != nil {
				return nil, err
			}
			if fe.Triggered, _, err = optionalBool(fObj, "triggered"); err != nil {
				return nil, err
			}
			if fe.Detail, _, err = optionalString(fObj, "detail"); err != nil {
				return nil, err
			}
			v.FaultsApplied = append(v.FaultsApplied, fe)
		}
	}
	return v, nil
}

// ParseFixReport strictly decodes a Stage 3 FixReport JSON document with exact case-sensitive keys.
func ParseFixReport(raw []byte) (*FixReport, error) {
	obj, err := StrictParseObject(raw, MaxCassetteBytes)
	if err != nil {
		return nil, fmt.Errorf("fix report parse error: %w", err)
	}
	if err := checkAllowedKeys(obj, allowedFixReportKeys, "fix report"); err != nil {
		return nil, err
	}
	ver, err := requireExactInt(obj, "schema")
	if err != nil {
		return nil, err
	}
	if ver != SchemaVersion1 {
		return nil, fmt.Errorf("unsupported fix report schema %d (expected %d)", ver, SchemaVersion1)
	}
	kind, ok, err := optionalString(obj, "kind")
	if err != nil {
		return nil, err
	}
	if !ok || kind != "reliability-fix-report" {
		return nil, fmt.Errorf("invalid fix report kind %q", kind)
	}

	fr := &FixReport{Schema: ver, Kind: kind}
	if fr.Target, _, err = optionalString(obj, "target"); err != nil {
		return nil, err
	}
	if fr.Provider, _, err = optionalString(obj, "provider"); err != nil {
		return nil, err
	}
	if fr.DryRun, _, err = optionalBool(obj, "dry_run"); err != nil {
		return nil, err
	}
	if fr.Applied, _, err = optionalBool(obj, "applied"); err != nil {
		return nil, err
	}
	if fr.Succeeded, _, err = optionalBool(obj, "succeeded"); err != nil {
		return nil, err
	}
	if fr.ExitCode, _, err = optionalInt(obj, "exit_code"); err != nil {
		return nil, err
	}
	if fr.MaxIters, _, err = optionalInt(obj, "max_iters"); err != nil {
		return nil, err
	}
	if fr.Summary, _, err = optionalString(obj, "summary"); err != nil {
		return nil, err
	}

	if rawIters, exists := obj["iterations"]; exists && rawIters != nil {
		arr, ok := rawIters.([]any)
		if !ok {
			return nil, fmt.Errorf("fix report iterations must be an array, got %T", rawIters)
		}
		for i, elem := range arr {
			iObj, ok := elem.(map[string]any)
			if !ok {
				return nil, fmt.Errorf("iterations[%d] must be an object", i)
			}
			if err := checkAllowedKeys(iObj, allowedFixIterationKeys, "fix iteration"); err != nil {
				return nil, err
			}
			var it FixIteration
			if it.Iteration, _, err = optionalInt(iObj, "iteration"); err != nil {
				return nil, err
			}
			if it.PatchSummary, _, err = optionalString(iObj, "patch_summary"); err != nil {
				return nil, err
			}
			if it.Action, _, err = optionalString(iObj, "action"); err != nil {
				return nil, err
			}
			if it.TestsPassed, _, err = optionalBool(iObj, "tests_passed"); err != nil {
				return nil, err
			}
			if it.TestDetail, _, err = optionalString(iObj, "test_detail"); err != nil {
				return nil, err
			}
			if it.Reason, _, err = optionalString(iObj, "reason"); err != nil {
				return nil, err
			}
			if rawVs, exists := iObj["verdicts"]; exists && rawVs != nil {
				vArr, ok := rawVs.([]any)
				if !ok {
					return nil, fmt.Errorf("iterations[%d].verdicts must be an array", i)
				}
				for j, vElem := range vArr {
					vObj, ok := vElem.(map[string]any)
					if !ok {
						return nil, fmt.Errorf("iterations[%d].verdicts[%d] must be an object", i, j)
					}
					v, err := parseVerdictObject(vObj)
					if err != nil {
						return nil, fmt.Errorf("iterations[%d].verdicts[%d]: %w", i, j, err)
					}
					it.Verdicts = append(it.Verdicts, *v)
				}
			}
			fr.Iterations = append(fr.Iterations, it)
		}
	}
	return fr, nil
}

func parseObservationObject(obj map[string]any) (*Observation, error) {
	if err := checkAllowedKeys(obj, allowedObservationKeys, "observation"); err != nil {
		return nil, err
	}
	ver, err := requireExactInt(obj, "schema")
	if err != nil {
		return nil, err
	}
	if ver != SchemaVersion1 {
		return nil, fmt.Errorf("unsupported observation schema %d (expected %d)", ver, SchemaVersion1)
	}
	kind, ok, err := optionalString(obj, "kind")
	if err != nil {
		return nil, err
	}
	if !ok || kind != "deeprel-observation" {
		return nil, fmt.Errorf("invalid observation kind %q (expected \"deeprel-observation\")", kind)
	}
	exercised, ok, err := optionalBool(obj, "exercised")
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, errors.New("observation missing required boolean field \"exercised\"")
	}
	obs := &Observation{
		Schema:    ver,
		Kind:      kind,
		Exercised: exercised,
	}
	if obs.Fixture, _, err = optionalString(obj, "fixture"); err != nil {
		return nil, err
	}
	if obs.Invariant, _, err = optionalString(obj, "invariant"); err != nil {
		return nil, err
	}
	if rawMetrics, exists := obj["metrics"]; exists && rawMetrics != nil {
		mObj, ok := rawMetrics.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("observation.metrics must be an object, got %T", rawMetrics)
		}
		obs.Metrics = make(map[string]float64, len(mObj))
		for k, v := range mObj {
			f, err := parseStrictFloat(v, "metrics."+k)
			if err != nil {
				return nil, err
			}
			obs.Metrics[k] = f
		}
	}
	if rawFacts, exists := obj["facts"]; exists && rawFacts != nil {
		fObj, ok := rawFacts.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("observation.facts must be an object, got %T", rawFacts)
		}
		obs.Facts = normalizeNumbers(fObj).(map[string]any)
	}
	return obs, nil
}
