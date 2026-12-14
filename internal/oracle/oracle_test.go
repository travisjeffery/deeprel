package oracle

import (
	"errors"
	"testing"

	"github.com/travisjeffery/deeprel/internal/schema"
)

func TestEvaluateStrictVerdictClassification(t *testing.T) {
	c := &schema.Cassette{
		Schema:  1,
		ID:      "cas-1",
		Fixture: "outbox-crash",
		Oracle: &schema.OracleSpec{
			Invariant:             InvariantAtMostOnceDelivery,
			RequireFaultTriggered: true,
		},
		Steps: []schema.Step{{Op: "deliver"}},
	}

	t.Run("harness_error_never_confirmed", func(t *testing.T) {
		v := Evaluate(c, nil, nil, errors.New("pre-oracle panic"), "step 0 panicked", 12)
		if v.Status != schema.StatusError || v.ExitCode != schema.ExitError {
			t.Fatalf("expected error/2, got %s/%d", v.Status, v.ExitCode)
		}
	})

	t.Run("unexercised_is_inconclusive", func(t *testing.T) {
		obs := &schema.Observation{
			Schema:    1,
			Kind:      "deeprel-observation",
			Invariant: InvariantAtMostOnceDelivery,
			Exercised: false,
			Metrics:   map[string]float64{"duplicate_deliveries": 0},
		}
		v := Evaluate(c, obs, []schema.FaultEvent{{Kind: "sigkill", Triggered: true}}, nil, "", 5)
		if v.Status != schema.StatusInconclusive || v.ExitCode != schema.ExitInconclusive {
			t.Fatalf("expected inconclusive/3, got %s/%d", v.Status, v.ExitCode)
		}
	})

	t.Run("required_fault_not_triggered_is_inconclusive", func(t *testing.T) {
		obs := &schema.Observation{
			Schema:    1,
			Kind:      "deeprel-observation",
			Invariant: InvariantAtMostOnceDelivery,
			Exercised: true,
			Metrics:   map[string]float64{"duplicate_deliveries": 0, "max_deliveries_per_effect": 1},
		}
		v := Evaluate(c, obs, []schema.FaultEvent{{Kind: "sigkill", Triggered: false}}, nil, "", 5)
		if v.Status != schema.StatusInconclusive || v.ExitCode != schema.ExitInconclusive {
			t.Fatalf("expected inconclusive/3 when required fault never triggered, got %s/%d", v.Status, v.ExitCode)
		}
	})

	t.Run("required_fault_not_triggered_never_confirmed_despite_violations", func(t *testing.T) {
		// Even when both built-in invariants and custom assertions fail (e.g. a downstream check
		// failing vacuously on empty state after delta-shrinking dropped the fault step),
		// RequireFaultTriggered=true MUST return inconclusive (exit 3), NEVER confirmed (exit 1).
		cc := &schema.Cassette{
			Schema:  1,
			ID:      "cas-req-fault-precedence",
			Fixture: "storage",
			Oracle: &schema.OracleSpec{
				Invariant:             InvariantTargetContract,
				RequireFaultTriggered: true,
				Assertions: []schema.Assertion{
					{Name: "seeded_records_present", Metric: "records", Op: "gte", Value: 1},
				},
			},
			Steps: []schema.Step{{Op: "verify"}},
		}
		obs := &schema.Observation{
			Schema:    1,
			Kind:      "deeprel-observation",
			Invariant: InvariantTargetContract,
			Exercised: true,
			Metrics: map[string]float64{
				"corrupted_state_files": 1,
				"records":               0,
			},
			Facts: map[string]any{
				"state_corrupted": true,
				"recovery_failed": true,
			},
		}
		v := Evaluate(cc, obs, nil, nil, "", 7)
		if v.Status != schema.StatusInconclusive || v.ExitCode != schema.ExitInconclusive {
			t.Fatalf("expected inconclusive/3 when required fault never triggered despite violations, got %s/%d: %s", v.Status, v.ExitCode, v.Summary)
		}
		vUntrig := Evaluate(cc, obs, []schema.FaultEvent{{Kind: "truncate", Triggered: false}}, nil, "", 7)
		if vUntrig.Status != schema.StatusInconclusive || vUntrig.ExitCode != schema.ExitInconclusive {
			t.Fatalf("expected inconclusive/3 when fault event Triggered=false despite violations, got %s/%d: %s", vUntrig.Status, vUntrig.ExitCode, vUntrig.Summary)
		}
	})

	t.Run("confirmed_violation", func(t *testing.T) {
		obs := &schema.Observation{
			Schema:    1,
			Kind:      "deeprel-observation",
			Invariant: InvariantAtMostOnceDelivery,
			Exercised: true,
			Metrics:   map[string]float64{"duplicate_deliveries": 1, "max_deliveries_per_effect": 2},
			Facts:     map[string]any{"deliveries_by_effect": map[string]any{"msg-1": float64(2)}},
		}
		v := Evaluate(c, obs, []schema.FaultEvent{{Kind: "sigkill", Triggered: true}}, nil, "", 9)
		if v.Status != schema.StatusConfirmed || v.ExitCode != schema.ExitConfirmed {
			t.Fatalf("expected confirmed/1, got %s/%d", v.Status, v.ExitCode)
		}
		if len(v.Violations) == 0 {
			t.Fatal("expected structured violations on confirmed verdict")
		}
	})

	t.Run("refuted_when_invariant_holds", func(t *testing.T) {
		obs := &schema.Observation{
			Schema:    1,
			Kind:      "deeprel-observation",
			Invariant: InvariantAtMostOnceDelivery,
			Exercised: true,
			Metrics:   map[string]float64{"duplicate_deliveries": 0, "max_deliveries_per_effect": 1},
		}
		v := Evaluate(c, obs, []schema.FaultEvent{{Kind: "sigkill", Triggered: true}}, nil, "", 8)
		if v.Status != schema.StatusRefuted || v.ExitCode != schema.ExitPass {
			t.Fatalf("expected refuted/0, got %s/%d", v.Status, v.ExitCode)
		}
	})

	t.Run("custom_assertions", func(t *testing.T) {
		cc := &schema.Cassette{
			Schema: 1,
			Oracle: &schema.OracleSpec{
				Invariant: InvariantCustomAssertions,
				Assertions: []schema.Assertion{
					{Name: "errors_zero", Metric: "errors", Op: "eq", Value: 0},
					{Name: "clean_state", Fact: "clean", Op: "bool_eq", Bool: true},
				},
			},
			Steps: []schema.Step{{Op: "run"}},
		}
		obs := &schema.Observation{
			Schema:    1,
			Kind:      "deeprel-observation",
			Exercised: true,
			Metrics:   map[string]float64{"errors": 2},
			Facts:     map[string]any{"clean": false},
		}
		v := Evaluate(cc, obs, nil, nil, "", 4)
		if v.Status != schema.StatusConfirmed || len(v.Violations) != 2 {
			t.Fatalf("expected 2 custom assertion violations, got %s (%d)", v.Status, len(v.Violations))
		}
	})

	t.Run("custom_assertions_empty_is_inconclusive", func(t *testing.T) {
		cc := &schema.Cassette{
			Schema: 1,
			Oracle: &schema.OracleSpec{
				Invariant: InvariantCustomAssertions,
			},
			Steps: []schema.Step{{Op: "run"}},
		}
		obs := &schema.Observation{
			Schema:    1,
			Kind:      "deeprel-observation",
			Invariant: InvariantCustomAssertions,
			Exercised: true,
			Metrics:   map[string]float64{"ok": 1},
		}
		v := Evaluate(cc, obs, nil, nil, "", 3)
		if v.Status != schema.StatusInconclusive || v.ExitCode != schema.ExitInconclusive {
			t.Fatalf("expected inconclusive/3 for custom_assertions with 0 assertions, got %s/%d", v.Status, v.ExitCode)
		}
	})

	t.Run("unknown_assertion_op_fails_closed_even_when_metric_missing", func(t *testing.T) {
		cc := &schema.Cassette{
			Schema: 1,
			Oracle: &schema.OracleSpec{
				Invariant: InvariantCustomAssertions,
				Assertions: []schema.Assertion{
					{Name: "bad_op", Metric: "nonexistent_metric", Op: "not_a_real_op", Value: 0},
				},
			},
			Steps: []schema.Step{{Op: "run"}},
		}
		obs := &schema.Observation{
			Schema:    1,
			Kind:      "deeprel-observation",
			Invariant: InvariantCustomAssertions,
			Exercised: true,
			Metrics:   map[string]float64{},
		}
		v := Evaluate(cc, obs, nil, nil, "", 3)
		if v.Status != schema.StatusError || v.ExitCode != schema.ExitError {
			t.Fatalf("expected error/2 for unknown assertion op with missing metric, got %s/%d: %s", v.Status, v.ExitCode, v.Summary)
		}
	})

	t.Run("target_contract_violations_refuted_and_inconclusive", func(t *testing.T) {
		tc := &schema.Cassette{
			Schema: 1,
			Oracle: &schema.OracleSpec{
				Invariant:             InvariantTargetContract,
				RequireFaultTriggered: true,
			},
			Steps: []schema.Step{{Op: "run"}},
		}
		faults := []schema.FaultEvent{{Kind: "stale_socket", Triggered: true}}

		// Missing evidence -> inconclusive (exit 3).
		emptyObs := &schema.Observation{
			Schema:    1,
			Kind:      "deeprel-observation",
			Invariant: InvariantTargetContract,
			Exercised: true,
		}
		v := Evaluate(tc, emptyObs, faults, nil, "", 2)
		if v.Status != schema.StatusInconclusive || v.ExitCode != schema.ExitInconclusive {
			t.Fatalf("expected inconclusive/3 for empty target_contract evidence, got %s/%d", v.Status, v.ExitCode)
		}

		// Clean target_contract metrics -> refuted (exit 0).
		cleanObs := &schema.Observation{
			Schema:    1,
			Kind:      "deeprel-observation",
			Invariant: InvariantTargetContract,
			Exercised: true,
			Metrics: map[string]float64{
				"corrupted_state_files":        0,
				"missing_required_state_files": 0,
				"duplicate_applies":            0,
				"post_fault_failures":          0,
				"http_5xx_count":               0,
				"http_status_mismatches":       0,
				"tests_failed":                 0,
				"leaked_processes":             0,
			},
			Facts: map[string]any{
				"state_corrupted": false,
				"recovery_failed": false,
			},
		}
		v = Evaluate(tc, cleanObs, faults, nil, "", 4)
		if v.Status != schema.StatusRefuted || v.ExitCode != schema.ExitPass {
			t.Fatalf("expected refuted/0 for clean target_contract, got %s/%d: %s", v.Status, v.ExitCode, v.Summary)
		}

		// Violated target_contract -> confirmed (exit 1) with structured violations.
		badObs := &schema.Observation{
			Schema:    1,
			Kind:      "deeprel-observation",
			Invariant: InvariantTargetContract,
			Exercised: true,
			Metrics: map[string]float64{
				"corrupted_state_files": 1,
				"duplicate_applies":     2,
				"http_5xx_count":        1,
				"tests_failed":          1,
			},
			Facts: map[string]any{
				"state_corrupted": true,
				"corrupt_reason":  "events.jsonl: line 2 invalid JSON",
				"recovery_failed": true,
				"recovery_reason": "address already in use",
			},
		}
		v = Evaluate(tc, badObs, faults, nil, "", 6)
		if v.Status != schema.StatusConfirmed || v.ExitCode != schema.ExitConfirmed || len(v.Violations) != 5 {
			t.Fatalf("expected confirmed/1 with 5 violations, got %s/%d (%d violations): %+v", v.Status, v.ExitCode, len(v.Violations), v.Violations)
		}
	})
}
