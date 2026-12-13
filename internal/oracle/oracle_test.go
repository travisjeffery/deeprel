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
}
