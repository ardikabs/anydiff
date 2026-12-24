package model

import "fmt"

// Phases a RuleProblem can be found in.
const (
	// RuleProblemPhaseLoad is a problem found while turning the config into
	// detectors, before any input is parsed.
	RuleProblemPhaseLoad = "load"
	// RuleProblemPhaseDetect is a problem found while the rule ran.
	RuleProblemPhaseDetect = "detect"
)

// Reasons a RuleProblemError can give for stopping the run.
const (
	// RuleProblemCauseFailFast means fail-fast (--fail-fast, WithFailFast, or
	// rules_fail_fast: true) made the problem fatal.
	RuleProblemCauseFailFast = "fail-fast"
	// RuleProblemCauseOnErrorFail means the rule's own on_error: fail made the
	// problem fatal.
	RuleProblemCauseOnErrorFail = "on_error: fail"
)

// RuleProblem is one thing wrong with a custom rule (`rules:` in .anydiff.yaml)
// found during a run: a `when` that does not compile or names an unknown field,
// an evaluation error, a failing exec command, or a panic.
type RuleProblem struct {
	Rule    string `json:"rule"`
	Phase   string `json:"phase"`
	Message string `json:"message"`
	// Fatal is set on a problem that stopped the run (fail-fast, or the rule's
	// on_error: fail). It only appears in RuleProblemError.Problems: a run that
	// finishes has no fatal problem.
	Fatal bool `json:"fatal,omitempty"`
}

// RuleProblemError is the error a run returns when rule problems stop it
// (fail-fast, or a rule with on_error: fail). Each problem was already written
// once to the stderr writer when one is set, so Error does not repeat their
// text; read Problems instead. Use errors.As to reach it, since the pipeline may
// wrap it.
type RuleProblemError struct {
	// Problems lists every problem reported up to the stop, in report order,
	// warnings included. The ones that caused the stop have Fatal set.
	Problems []RuleProblem
	// Cause is why the fatal problems stopped the run:
	// RuleProblemCauseFailFast or RuleProblemCauseOnErrorFail. Empty when unknown.
	Cause string
}

// Error names the rule whose problem stopped the run (the first one marked
// Fatal), why it did, and how many problems were reported in all.
func (e *RuleProblemError) Error() string {
	n := len(e.Problems)
	reported := fmt.Sprintf("%d rule problems reported", n)
	if n == 1 {
		reported = "1 rule problem reported"
	}

	stopper := ""
	for _, p := range e.Problems {
		if p.Fatal {
			stopper = fmt.Sprintf("rule %q", p.Rule)
			break
		}
	}
	if stopper == "" {
		stopper = "a rule problem"
	}
	cause := ""
	if e.Cause != "" {
		cause = " (" + e.Cause + ")"
	}
	return fmt.Sprintf("%s stopped the run%s; %s", stopper, cause, reported)
}
