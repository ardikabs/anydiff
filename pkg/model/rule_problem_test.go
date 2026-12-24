package model

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
)

func TestRuleProblemErrorMessageNamesTheStoppingRuleNotTheText(t *testing.T) {
	cases := []struct {
		name string
		err  *RuleProblemError
		want string
	}{
		{
			"one problem",
			&RuleProblemError{
				Problems: []RuleProblem{{Rule: "r", Phase: "load", Message: "secret detail", Fatal: true}},
				Cause:    RuleProblemCauseFailFast,
			},
			`rule "r" stopped the run (fail-fast); 1 rule problem reported`,
		},
		{
			"warnings count but do not name the stop",
			&RuleProblemError{
				Problems: []RuleProblem{{Rule: "warn-one"}, {Rule: "warn-two"}, {Rule: "rt-fail", Fatal: true}},
				Cause:    RuleProblemCauseOnErrorFail,
			},
			`rule "rt-fail" stopped the run (on_error: fail); 3 rule problems reported`,
		},
		{
			"first fatal problem is named",
			&RuleProblemError{
				Problems: []RuleProblem{{Rule: "a", Fatal: true}, {Rule: "b", Fatal: true}},
				Cause:    RuleProblemCauseFailFast,
			},
			`rule "a" stopped the run (fail-fast); 2 rule problems reported`,
		},
		{
			"no cause recorded",
			&RuleProblemError{Problems: []RuleProblem{{Rule: "r", Fatal: true}}},
			`rule "r" stopped the run; 1 rule problem reported`,
		},
		{
			"no fatal problem recorded",
			&RuleProblemError{Problems: make([]RuleProblem, 2), Cause: RuleProblemCauseFailFast},
			`a rule problem stopped the run (fail-fast); 2 rule problems reported`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := tc.err.Error()
			if got != tc.want {
				t.Fatalf("Error() = %q, want %q", got, tc.want)
			}
			if strings.Contains(got, "secret detail") {
				t.Fatalf("Error() repeats the problem text: %q", got)
			}
		})
	}
}

func TestRuleProblemFatalJSON(t *testing.T) {
	plain, err := json.Marshal(RuleProblem{Rule: "r", Phase: "load", Message: "m"})
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"rule":"r","phase":"load","message":"m"}`; string(plain) != want {
		t.Fatalf("json = %s, want %s", plain, want)
	}
	fatal, err := json.Marshal(RuleProblem{Rule: "r", Phase: "load", Message: "m", Fatal: true})
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"rule":"r","phase":"load","message":"m","fatal":true}`; string(fatal) != want {
		t.Fatalf("json = %s, want %s", fatal, want)
	}
}

func TestRuleProblemErrorSurvivesWrapping(t *testing.T) {
	err := fmt.Errorf("detector rule:r: %w", &RuleProblemError{Problems: []RuleProblem{{Rule: "r"}}})
	var pe *RuleProblemError
	if !errors.As(err, &pe) || len(pe.Problems) != 1 {
		t.Fatalf("errors.As failed on %v", err)
	}
}
