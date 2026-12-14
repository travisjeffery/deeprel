package oracle

import (
	"encoding/json"
	"fmt"
	"math"
	"sort"
	"strings"

	"github.com/travisjeffery/deeprel/internal/schema"
)

// Built-in deterministic invariant identifiers.
const (
	InvariantAtMostOnceDelivery       = "at_most_once_delivery"
	InvariantIdempotentApplyAndState  = "idempotent_apply_and_durable_state"
	InvariantMonotonicGenerationFence = "monotonic_generation_fence"
	InvariantTargetContract           = "target_contract"
	InvariantCustomAssertions         = "custom_assertions"
)

// Evaluate deterministically classifies a sandboxed execution into a Reliability Verdict v1.
//
// Strict fail-closed rules:
//   - Any harness error, pre-oracle crash, panic, traceback, or missing/malformed observation
//     ALWAYS yields StatusError (exit 2), NEVER StatusConfirmed (exit 1).
//   - An unexercised observation (exercised == false), an untriggered required fault,
//     or missing required evidence yields StatusInconclusive (exit 3).
//   - StatusConfirmed (exit 1) is returned ONLY when a well-formed, exercised observation
//     explicitly proves at least one invariant violation.
//   - StatusRefuted (exit 0) is returned ONLY when a well-formed, exercised observation
//     satisfies all invariant checks with zero violations.
func Evaluate(c *schema.Cassette, obs *schema.Observation, faults []schema.FaultEvent, harnessErr error, errDetail string, durationMS int64) schema.Verdict {
	v := schema.Verdict{
		Schema:        schema.SchemaVersion1,
		Kind:          "reliability-verdict",
		FaultsApplied: faults,
		DurationMS:    durationMS,
	}
	if c != nil {
		v.Fixture = c.Fixture
		v.CandidateID = c.CandidateID
		v.CassetteID = c.ID
		if c.Oracle != nil {
			v.Invariant = c.Oracle.Invariant
		}
	}

	if harnessErr != nil || obs == nil {
		v.Status = schema.StatusError
		v.ExitCode = schema.ExitError
		if errDetail != "" {
			v.ErrorDetail = errDetail
		} else if harnessErr != nil {
			v.ErrorDetail = harnessErr.Error()
		} else {
			v.ErrorDetail = "missing post-run observation"
		}
		v.Summary = "harness or pre-oracle error: " + v.ErrorDetail
		return v
	}

	v.Observation = obs
	if v.Fixture == "" {
		v.Fixture = obs.Fixture
	}
	invariant := v.Invariant
	if invariant == "" {
		invariant = obs.Invariant
		v.Invariant = invariant
	}

	if !obs.Exercised {
		v.Status = schema.StatusInconclusive
		v.ExitCode = schema.ExitInconclusive
		v.Summary = "inconclusive: workload/invariant path was not exercised"
		return v
	}

	if (invariant == "" || invariant == InvariantCustomAssertions) && (c == nil || c.Oracle == nil || len(c.Oracle.Assertions) == 0) {
		v.Status = schema.StatusInconclusive
		v.ExitCode = schema.ExitInconclusive
		v.Summary = "inconclusive: no invariant or assertions configured for evaluation"
		return v
	}

	var violations []schema.Violation
	var missingEvidence bool

	switch invariant {
	case InvariantAtMostOnceDelivery:
		violations, missingEvidence = evalAtMostOnceDelivery(obs)
	case InvariantIdempotentApplyAndState:
		violations, missingEvidence = evalIdempotentApplyAndState(obs)
	case InvariantMonotonicGenerationFence:
		violations, missingEvidence = evalMonotonicGenerationFence(obs)
	case InvariantTargetContract:
		violations, missingEvidence = evalTargetContract(obs)
	case "", InvariantCustomAssertions:
		// Evaluated via explicit custom assertions below.
	default:
		v.Status = schema.StatusError
		v.ExitCode = schema.ExitError
		v.ErrorDetail = fmt.Sprintf("unknown oracle invariant %q", invariant)
		v.Summary = v.ErrorDetail
		return v
	}

	if c != nil && c.Oracle != nil && len(c.Oracle.Assertions) > 0 {
		customViol, customMissing, customErr := evalCustomAssertions(invariant, c.Oracle.Assertions, obs)
		if customErr != nil {
			v.Status = schema.StatusError
			v.ExitCode = schema.ExitError
			v.ErrorDetail = customErr.Error()
			v.Summary = customErr.Error()
			return v
		}
		violations = append(violations, customViol...)
		if customMissing {
			missingEvidence = true
		}
	}

	if c != nil && c.Oracle != nil && c.Oracle.RequireFaultTriggered {
		triggered := false
		for _, f := range faults {
			if f.Triggered {
				triggered = true
				break
			}
		}
		if !triggered {
			if extTriggered, detail := ObservationFaultsTriggered(obs); extTriggered {
				triggered = true
				extCopy := make([]schema.FaultEvent, len(v.FaultsApplied), len(v.FaultsApplied)+1)
				copy(extCopy, v.FaultsApplied)
				extCopy = append(extCopy, schema.FaultEvent{
					StepIndex: -1,
					Kind:      "external",
					Triggered: true,
					Detail:    detail,
				})
				v.FaultsApplied = extCopy
			}
		}
		if !triggered {
			v.Status = schema.StatusInconclusive
			v.ExitCode = schema.ExitInconclusive
			v.Summary = "inconclusive: required fault never triggered during run"
			return v
		}
	}

	if len(violations) > 0 {
		v.Status = schema.StatusConfirmed
		v.ExitCode = schema.ExitConfirmed
		v.Violations = violations
		v.Summary = fmt.Sprintf("confirmed %d invariant violation(s) for %s: %s", len(violations), invariant, violations[0].Message)
		return v
	}

	if missingEvidence {
		v.Status = schema.StatusInconclusive
		v.ExitCode = schema.ExitInconclusive
		v.Summary = fmt.Sprintf("inconclusive: observation missing required fields for invariant %s", invariant)
		return v
	}

	v.Status = schema.StatusRefuted
	v.ExitCode = schema.ExitPass
	v.Summary = fmt.Sprintf("refuted: invariant %s held across sandboxed execution", invariant)
	return v
}

func evalAtMostOnceDelivery(obs *schema.Observation) ([]schema.Violation, bool) {
	var violations []schema.Violation

	dupCount, hasDup := metricVal(obs, "duplicate_deliveries")
	maxPerEffect, hasMax := metricVal(obs, "max_deliveries_per_effect")
	if !hasDup && !hasMax {
		return nil, true
	}

	if hasDup && dupCount > 0 {
		violations = append(violations, schema.Violation{
			Invariant: InvariantAtMostOnceDelivery,
			Rule:      "duplicate_deliveries == 0",
			Expected:  "0",
			Actual:    fmt.Sprintf("%.0f", dupCount),
			Message:   fmt.Sprintf("observed %.0f duplicate external side-effect deliveries", dupCount),
		})
	}
	if hasMax && maxPerEffect > 1 {
		violations = append(violations, schema.Violation{
			Invariant: InvariantAtMostOnceDelivery,
			Rule:      "max_deliveries_per_effect <= 1",
			Expected:  "<= 1",
			Actual:    fmt.Sprintf("%.0f", maxPerEffect),
			Message:   fmt.Sprintf("effect delivered %.0f times (violates at-most-once)", maxPerEffect),
		})
	}

	if rawCounts, ok := obs.Facts["deliveries_by_effect"].(map[string]any); ok {
		keys := make([]string, 0, len(rawCounts))
		for k := range rawCounts {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if n, ok := rawCounts[k].(float64); ok && n > 1 {
				violations = append(violations, schema.Violation{
					Invariant: InvariantAtMostOnceDelivery,
					Rule:      "effect_delivery_count <= 1",
					Expected:  "<= 1",
					Actual:    fmt.Sprintf("%s=%.0f", k, n),
					Message:   fmt.Sprintf("effect %q delivered %.0f times", k, n),
				})
			}
		}
	}
	return violations, false
}

func evalIdempotentApplyAndState(obs *schema.Observation) ([]schema.Violation, bool) {
	var violations []schema.Violation

	corrupted, hasCorrupt := boolFact(obs, "state_corrupted")
	if hasCorrupt && corrupted {
		reason, _ := obs.Facts["corrupt_reason"].(string)
		violations = append(violations, schema.Violation{
			Invariant: InvariantIdempotentApplyAndState,
			Rule:      "state_corrupted == false",
			Expected:  "false",
			Actual:    "true",
			Message:   fmt.Sprintf("durable state corrupted after partial write/crash (%s)", reason),
		})
		return violations, false
	}

	dupApplies, hasDup := metricVal(obs, "duplicate_applies")
	actualTotal, hasActual := metricVal(obs, "actual_total")
	expectedTotal, hasExpected := metricVal(obs, "expected_unique_total")
	if !hasCorrupt && !hasDup && !(hasActual && hasExpected) {
		return nil, true
	}

	if hasDup && dupApplies > 0 {
		violations = append(violations, schema.Violation{
			Invariant: InvariantIdempotentApplyAndState,
			Rule:      "duplicate_applies == 0",
			Expected:  "0",
			Actual:    fmt.Sprintf("%.0f", dupApplies),
			Message:   fmt.Sprintf("observed %.0f duplicate non-idempotent mutations", dupApplies),
		})
	}
	if hasActual && hasExpected && math.Abs(actualTotal-expectedTotal) > 1e-9 {
		violations = append(violations, schema.Violation{
			Invariant: InvariantIdempotentApplyAndState,
			Rule:      "actual_total == expected_unique_total",
			Expected:  fmt.Sprintf("%.0f", expectedTotal),
			Actual:    fmt.Sprintf("%.0f", actualTotal),
			Message:   fmt.Sprintf("ledger balance %.0f diverges from expected unique total %.0f", actualTotal, expectedTotal),
		})
	}
	return violations, false
}

func evalMonotonicGenerationFence(obs *schema.Observation) ([]schema.Violation, bool) {
	var violations []schema.Violation

	staleAccepted, hasStale := metricVal(obs, "stale_writes_accepted")
	regressed, hasRegressed := boolFact(obs, "generation_regressed")
	curGen, hasCur := metricVal(obs, "current_generation")
	hwGen, hasHW := metricVal(obs, "high_water_generation")

	if !hasStale && !hasRegressed && !(hasCur && hasHW) {
		return nil, true
	}

	if hasRegressed && regressed {
		violations = append(violations, schema.Violation{
			Invariant: InvariantMonotonicGenerationFence,
			Rule:      "generation_regressed == false",
			Expected:  "false",
			Actual:    "true",
			Message:   "lease generation regressed after snapshot restore",
		})
	}
	if hasCur && hasHW && curGen < hwGen {
		violations = append(violations, schema.Violation{
			Invariant: InvariantMonotonicGenerationFence,
			Rule:      "current_generation >= high_water_generation",
			Expected:  fmt.Sprintf(">= %.0f", hwGen),
			Actual:    fmt.Sprintf("%.0f", curGen),
			Message:   fmt.Sprintf("active generation %.0f fell below durable witness high-water %.0f", curGen, hwGen),
		})
	}
	if hasStale && staleAccepted > 0 {
		violations = append(violations, schema.Violation{
			Invariant: InvariantMonotonicGenerationFence,
			Rule:      "stale_writes_accepted == 0",
			Expected:  "0",
			Actual:    fmt.Sprintf("%.0f", staleAccepted),
			Message:   fmt.Sprintf("accepted %.0f stale-generation write(s) after restore/fence regression", staleAccepted),
		})
	}
	return violations, false
}

func evalTargetContract(obs *schema.Observation) ([]schema.Violation, bool) {
	var violations []schema.Violation

	corrupted, hasCorrupt := boolFact(obs, "state_corrupted")
	corruptedCount, hasCorruptCount := metricVal(obs, "corrupted_state_files")
	missingReq, hasMissingReq := metricVal(obs, "missing_required_state_files")
	dupApplies, hasDup := metricVal(obs, "duplicate_applies")
	actualTotal, hasActual := metricVal(obs, "actual_total")
	expectedTotal, hasExpected := metricVal(obs, "expected_unique_total")
	recoveryFailed, hasRecoveryFailed := boolFact(obs, "recovery_failed")
	postFaultFails, hasPostFaultFails := metricVal(obs, "post_fault_failures")
	http5xx, hasHTTP5xx := metricVal(obs, "http_5xx_count")
	httpMismatch, hasHTTPMismatch := metricVal(obs, "http_status_mismatches")
	testsFailed, hasTestsFailed := metricVal(obs, "tests_failed")
	leakedProcs, hasLeaked := metricVal(obs, "leaked_processes")
	leakedConns, hasLeakedConns := metricVal(obs, "proxy_leaked_conns")

	if !hasCorrupt && !hasCorruptCount && !hasMissingReq && !hasDup &&
		!(hasActual && hasExpected) && !hasRecoveryFailed && !hasPostFaultFails &&
		!hasHTTP5xx && !hasHTTPMismatch && !hasTestsFailed && !hasLeaked && !hasLeakedConns {
		return nil, true
	}

	if (hasCorrupt && corrupted) || (hasCorruptCount && corruptedCount > 0) {
		reason, _ := obs.Facts["corrupt_reason"].(string)
		msg := "durable state corrupted after fault injection"
		if reason != "" {
			msg = fmt.Sprintf("durable state corrupted after fault injection (%s)", reason)
		}
		violations = append(violations, schema.Violation{
			Invariant: InvariantTargetContract,
			Rule:      "state_corrupted == false",
			Expected:  "false",
			Actual:    "true",
			Message:   msg,
		})
	}
	if hasMissingReq && missingReq > 0 {
		violations = append(violations, schema.Violation{
			Invariant: InvariantTargetContract,
			Rule:      "missing_required_state_files == 0",
			Expected:  "0",
			Actual:    fmt.Sprintf("%.0f", missingReq),
			Message:   fmt.Sprintf("%.0f required durable state file(s) missing after run", missingReq),
		})
	}
	if hasDup && dupApplies > 0 {
		violations = append(violations, schema.Violation{
			Invariant: InvariantTargetContract,
			Rule:      "duplicate_applies == 0",
			Expected:  "0",
			Actual:    fmt.Sprintf("%.0f", dupApplies),
			Message:   fmt.Sprintf("observed %.0f duplicate non-idempotent state record(s)", dupApplies),
		})
	}
	if hasActual && hasExpected && math.Abs(actualTotal-expectedTotal) > 1e-9 {
		violations = append(violations, schema.Violation{
			Invariant: InvariantTargetContract,
			Rule:      "actual_total == expected_unique_total",
			Expected:  fmt.Sprintf("%.6g", expectedTotal),
			Actual:    fmt.Sprintf("%.6g", actualTotal),
			Message:   fmt.Sprintf("observed total %.6g diverges from expected unique total %.6g", actualTotal, expectedTotal),
		})
	}
	if (hasRecoveryFailed && recoveryFailed) || (hasPostFaultFails && postFaultFails > 0) {
		reason, _ := obs.Facts["recovery_reason"].(string)
		msg := "target failed to recover cleanly after fault injection"
		if reason != "" {
			msg = fmt.Sprintf("target failed to recover cleanly after fault injection (%s)", reason)
		}
		violations = append(violations, schema.Violation{
			Invariant: InvariantTargetContract,
			Rule:      "recovery_failed == false",
			Expected:  "false",
			Actual:    "true",
			Message:   msg,
		})
	}
	if hasHTTP5xx && http5xx > 0 {
		violations = append(violations, schema.Violation{
			Invariant: InvariantTargetContract,
			Rule:      "http_5xx_count == 0",
			Expected:  "0",
			Actual:    fmt.Sprintf("%.0f", http5xx),
			Message:   fmt.Sprintf("observed %.0f HTTP 5xx server error response(s)", http5xx),
		})
	}
	if hasHTTPMismatch && httpMismatch > 0 {
		violations = append(violations, schema.Violation{
			Invariant: InvariantTargetContract,
			Rule:      "http_status_mismatches == 0",
			Expected:  "0",
			Actual:    fmt.Sprintf("%.0f", httpMismatch),
			Message:   fmt.Sprintf("observed %.0f unexpected HTTP response status code(s)", httpMismatch),
		})
	}
	if hasTestsFailed && testsFailed > 0 {
		violations = append(violations, schema.Violation{
			Invariant: InvariantTargetContract,
			Rule:      "tests_failed == 0",
			Expected:  "0",
			Actual:    fmt.Sprintf("%.0f", testsFailed),
			Message:   fmt.Sprintf("%.0f target test(s) failed under fault injection", testsFailed),
		})
	}
	if hasLeaked && leakedProcs > 0 {
		violations = append(violations, schema.Violation{
			Invariant: InvariantTargetContract,
			Rule:      "leaked_processes == 0",
			Expected:  "0",
			Actual:    fmt.Sprintf("%.0f", leakedProcs),
			Message:   fmt.Sprintf("detected %.0f leaked child process(es) after teardown", leakedProcs),
		})
	}
	if hasLeakedConns && leakedConns > 0 {
		violations = append(violations, schema.Violation{
			Invariant: InvariantTargetContract,
			Rule:      "proxy_leaked_conns == 0",
			Expected:  "0",
			Actual:    fmt.Sprintf("%.0f", leakedConns),
			Message:   fmt.Sprintf("detected %.0f leaked chaos-proxy socket(s) after teardown", leakedConns),
		})
	}
	return violations, false
}

func evalCustomAssertions(invariant string, assertions []schema.Assertion, obs *schema.Observation) ([]schema.Violation, bool, error) {
	var violations []schema.Violation
	missing := false
	for _, a := range assertions {
		inv := invariant
		if inv == "" {
			inv = InvariantCustomAssertions
		}
		// Validate operator BEFORE inspecting observation metrics/facts so unknown ops
		// always fail closed with StatusError (exit 2), even if the metric/fact is absent.
		switch a.Op {
		case "bool_eq":
			if a.Fact == "" {
				return nil, false, fmt.Errorf("assertion %q with op %q requires non-empty fact name", a.Name, a.Op)
			}
			got, ok := boolFact(obs, a.Fact)
			if !ok {
				missing = true
				continue
			}
			if got != a.Bool {
				violations = append(violations, schema.Violation{
					Invariant: inv,
					Rule:      a.Name,
					Expected:  fmt.Sprintf("%v", a.Bool),
					Actual:    fmt.Sprintf("%v", got),
					Message:   fmt.Sprintf("fact %q was %v, expected %v", a.Fact, got, a.Bool),
				})
			}
		case "eq", "lte", "gte", "lt", "gt":
			if a.Metric == "" {
				return nil, false, fmt.Errorf("assertion %q with op %q requires non-empty metric name", a.Name, a.Op)
			}
			got, ok := metricVal(obs, a.Metric)
			if !ok {
				missing = true
				continue
			}
			passed := false
			switch a.Op {
			case "eq":
				passed = math.Abs(got-a.Value) <= 1e-9
			case "lte":
				passed = got <= a.Value
			case "gte":
				passed = got >= a.Value
			case "lt":
				passed = got < a.Value
			case "gt":
				passed = got > a.Value
			}
			if !passed {
				violations = append(violations, schema.Violation{
					Invariant: inv,
					Rule:      a.Name,
					Expected:  fmt.Sprintf("%s %.6g", a.Op, a.Value),
					Actual:    fmt.Sprintf("%.6g", got),
					Message:   fmt.Sprintf("metric %q=%.6g failed %s %.6g", a.Metric, got, a.Op, a.Value),
				})
			}
		default:
			return nil, false, fmt.Errorf("unknown assertion operator %q", a.Op)
		}
	}
	return violations, missing, nil
}

func metricVal(obs *schema.Observation, key string) (float64, bool) {
	if obs == nil || obs.Metrics == nil {
		return 0, false
	}
	v, ok := obs.Metrics[key]
	return v, ok
}

func boolFact(obs *schema.Observation, key string) (bool, bool) {
	if obs == nil || obs.Facts == nil {
		return false, false
	}
	v, ok := obs.Facts[key]
	if !ok {
		return false, false
	}
	b, ok := v.(bool)
	return b, ok
}

// ObservationFaultsTriggered reports whether observation.facts.faults_triggered records at least one
// externally or cluster-triggered fault (positive number, boolean true, or non-empty triggered list).
func ObservationFaultsTriggered(obs *schema.Observation) (bool, string) {
	if obs == nil || obs.Facts == nil {
		return false, ""
	}
	raw, ok := obs.Facts["faults_triggered"]
	if !ok || raw == nil {
		return false, ""
	}
	return FactFaultsTriggered(raw)
}

// FactFaultsTriggered evaluates an observation.facts.faults_triggered value strictly and fail-closed.
func FactFaultsTriggered(raw any) (bool, string) {
	if raw == nil {
		return false, ""
	}
	switch v := raw.(type) {
	case bool:
		if v {
			return true, "observation.facts.faults_triggered=true"
		}
		return false, ""
	case float64:
		if !math.IsNaN(v) && !math.IsInf(v, 0) && v > 0 {
			return true, fmt.Sprintf("observation.facts.faults_triggered=%.6g", v)
		}
		return false, ""
	case int:
		if v > 0 {
			return true, fmt.Sprintf("observation.facts.faults_triggered=%d", v)
		}
		return false, ""
	case int64:
		if v > 0 {
			return true, fmt.Sprintf("observation.facts.faults_triggered=%d", v)
		}
		return false, ""
	case uint:
		if v > 0 {
			return true, fmt.Sprintf("observation.facts.faults_triggered=%d", v)
		}
		return false, ""
	case uint64:
		if v > 0 {
			return true, fmt.Sprintf("observation.facts.faults_triggered=%d", v)
		}
		return false, ""
	case json.Number:
		if f, err := v.Float64(); err == nil && !math.IsNaN(f) && !math.IsInf(f, 0) && f > 0 {
			return true, fmt.Sprintf("observation.facts.faults_triggered=%s", v.String())
		}
		return false, ""
	case []string:
		var names []string
		for _, s := range v {
			if trimmed := strings.TrimSpace(s); trimmed != "" {
				names = append(names, trimmed)
			}
		}
		if len(names) > 0 {
			return true, fmt.Sprintf("observation.facts.faults_triggered=[%s]", strings.Join(names, ", "))
		}
		return false, ""
	case []any:
		var names []string
		for _, elem := range v {
			switch item := elem.(type) {
			case string:
				if trimmed := strings.TrimSpace(item); trimmed != "" {
					names = append(names, trimmed)
				}
			case map[string]any:
				if trig, hasTrig := item["triggered"].(bool); hasTrig && !trig {
					continue
				}
				if kind, ok := item["kind"].(string); ok && strings.TrimSpace(kind) != "" {
					names = append(names, strings.TrimSpace(kind))
				} else if name, ok := item["name"].(string); ok && strings.TrimSpace(name) != "" {
					names = append(names, strings.TrimSpace(name))
				} else if len(item) > 0 {
					names = append(names, "fault")
				}
			}
		}
		if len(names) > 0 {
			return true, fmt.Sprintf("observation.facts.faults_triggered=[%s]", strings.Join(names, ", "))
		}
		return false, ""
	default:
		return false, ""
	}
}
