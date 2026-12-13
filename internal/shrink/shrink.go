package shrink

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/travisjeffery/deeprel/internal/schema"
)

const DefaultMaxEvaluations = 128

// EvalFunc evaluates a candidate step sequence and returns a deterministic Verdict.
type EvalFunc func(ctx context.Context, steps []schema.Step) schema.Verdict

// Options bounds deterministic delta shrinking.
type Options struct {
	MaxEvaluations int
}

// Result contains the shrunk cassette, shrink telemetry, and confirming verdict.
type Result struct {
	Cassette *schema.Cassette
	Verdict  schema.Verdict
	Stats    schema.ShrinkStats
}

// Minimize runs deterministic delta debugging (ddmin) plus 1-minimal verification and
// step-argument simplification while preserving Verdict.Status == StatusConfirmed.
// Errors and inconclusives NEVER count as reproducing the failure.
func Minimize(ctx context.Context, orig *schema.Cassette, eval EvalFunc, opts Options) (*Result, error) {
	if err := schema.ValidateCassette(orig); err != nil {
		return nil, fmt.Errorf("invalid input cassette: %w", err)
	}
	if eval == nil {
		return nil, errors.New("shrink evaluator function is nil")
	}
	maxEvals := opts.MaxEvaluations
	if maxEvals <= 0 {
		maxEvals = DefaultMaxEvaluations
	}

	seen := make(map[string]schema.Verdict)
	evals := 0

	run := func(steps []schema.Step) (schema.Verdict, bool) {
		if len(steps) == 0 {
			return schema.Verdict{Status: schema.StatusError, ExitCode: schema.ExitError}, false
		}
		key := stepsDigest(steps)
		if cached, ok := seen[key]; ok {
			return cached, true
		}
		if evals >= maxEvals || ctx.Err() != nil {
			return schema.Verdict{}, false
		}
		evals++
		v := eval(ctx, cloneSteps(steps))
		seen[key] = v
		return v, true
	}

	origSteps := cloneSteps(orig.Steps)
	bestVerdict, ok := run(origSteps)
	if !ok {
		return nil, errors.New("evaluation budget exhausted before baseline check")
	}
	if bestVerdict.Status != schema.StatusConfirmed {
		stats := schema.ShrinkStats{
			OriginalSteps: len(origSteps),
			ShrunkSteps:   len(origSteps),
			Evaluations:   evals,
			Reductions:    0,
			OneMinimal:    false,
		}
		out := cloneCassette(orig, origSteps, &stats)
		bestVerdict.Shrink = &stats
		return &Result{Cassette: out, Verdict: bestVerdict, Stats: stats}, nil
	}

	cur := cloneSteps(origSteps)
	reductions := 0

	// Phase 1: Zeller & Hildebrandt ddmin partition reduction.
	n := 2
	for len(cur) >= 2 && evals < maxEvals && ctx.Err() == nil {
		reduced := false
		if n > len(cur) {
			n = len(cur)
		}

		// Try reducing to a single chunk.
		for i := 0; i < n && evals < maxEvals && ctx.Err() == nil; i++ {
			start := i * len(cur) / n
			end := (i + 1) * len(cur) / n
			if end-start <= 0 || end-start >= len(cur) {
				continue
			}
			cand := cloneSteps(cur[start:end])
			v, ran := run(cand)
			if ran && v.Status == schema.StatusConfirmed {
				cur = cand
				bestVerdict = v
				reductions++
				n = 2
				reduced = true
				break
			}
		}
		if reduced {
			continue
		}

		// Try removing each chunk (testing its complement).
		for i := 0; i < n && evals < maxEvals && ctx.Err() == nil; i++ {
			start := i * len(cur) / n
			end := (i + 1) * len(cur) / n
			if end-start <= 0 || end-start >= len(cur) {
				continue
			}
			cand := make([]schema.Step, 0, len(cur)-(end-start))
			cand = append(cand, cur[:start]...)
			cand = append(cand, cur[end:]...)
			v, ran := run(cand)
			if ran && v.Status == schema.StatusConfirmed {
				cur = cand
				bestVerdict = v
				reductions++
				if n > 2 {
					n--
				}
				reduced = true
				break
			}
		}
		if reduced {
			continue
		}

		if n >= len(cur) {
			break
		}
		n *= 2
		if n > len(cur) {
			n = len(cur)
		}
	}

	// Phase 2: Explicit 1-minimality sweep (delete single steps from right to left).
	oneMinimal := false
	for evals < maxEvals && ctx.Err() == nil {
		if len(cur) <= 1 {
			oneMinimal = true
			break
		}
		removed := false
		allChecked := true
		for i := len(cur) - 1; i >= 0; i-- {
			cand := make([]schema.Step, 0, len(cur)-1)
			cand = append(cand, cur[:i]...)
			cand = append(cand, cur[i+1:]...)
			v, ran := run(cand)
			if !ran {
				allChecked = false
				break
			}
			if v.Status == schema.StatusConfirmed {
				cur = cand
				bestVerdict = v
				reductions++
				removed = true
				break
			}
		}
		if !removed {
			oneMinimal = allChecked
			break
		}
	}

	// Phase 3: Deterministic step-argument simplification (count -> 1, strip unused args).
	for i := 0; i < len(cur) && evals < maxEvals && ctx.Err() == nil; i++ {
		if cur[i].Count > 1 {
			cand := cloneSteps(cur)
			cand[i].Count = 1
			if v, ran := run(cand); ran && v.Status == schema.StatusConfirmed {
				cur = cand
				bestVerdict = v
				reductions++
			}
		}
		if len(cur[i].Args) > 0 {
			cand := cloneSteps(cur)
			cand[i].Args = nil
			if v, ran := run(cand); ran && v.Status == schema.StatusConfirmed {
				cur = cand
				bestVerdict = v
				reductions++
			}
		}
	}

	stats := schema.ShrinkStats{
		OriginalSteps: len(origSteps),
		ShrunkSteps:   len(cur),
		Evaluations:   evals,
		Reductions:    reductions,
		OneMinimal:    oneMinimal,
	}
	shrunk := cloneCassette(orig, cur, &stats)
	bestVerdict.Shrink = &stats

	return &Result{
		Cassette: shrunk,
		Verdict:  bestVerdict,
		Stats:    stats,
	}, nil
}

func stepsDigest(steps []schema.Step) string {
	raw, _ := json.Marshal(steps)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func cloneSteps(in []schema.Step) []schema.Step {
	out := make([]schema.Step, len(in))
	for i, s := range in {
		cp := s
		if s.Args != nil {
			cp.Args = make(map[string]string, len(s.Args))
			for k, v := range s.Args {
				cp.Args[k] = v
			}
		}
		out[i] = cp
	}
	return out
}

func cloneCassette(orig *schema.Cassette, steps []schema.Step, stats *schema.ShrinkStats) *schema.Cassette {
	cp := *orig
	cp.Steps = cloneSteps(steps)
	if orig.Target != nil {
		t := *orig.Target
		if orig.Target.Args != nil {
			t.Args = append([]string(nil), orig.Target.Args...)
		}
		cp.Target = &t
	}
	if orig.Oracle != nil {
		o := *orig.Oracle
		if orig.Oracle.Assertions != nil {
			o.Assertions = append([]schema.Assertion(nil), orig.Oracle.Assertions...)
		}
		cp.Oracle = &o
	}
	if orig.Metadata != nil {
		cp.Metadata = make(map[string]string, len(orig.Metadata))
		for k, v := range orig.Metadata {
			cp.Metadata[k] = v
		}
	}
	if stats != nil {
		st := *stats
		cp.Shrink = &st
	}
	return &cp
}
