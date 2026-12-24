package rule_test

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"

	"github.com/ardikabs/anydiff/internal/rule"
	"github.com/ardikabs/anydiff/pkg/config"
	"github.com/ardikabs/anydiff/pkg/model"
)

func TestReporterReport(t *testing.T) {
	cases := []struct {
		onError  string
		failFast bool
		phase    string
		// want
		written  bool
		recorded bool
		fatal    bool
	}{
		{"ignore", false, "detect", false, false, false},
		{"ignore", false, "load", true, true, false},
		{"ignore", true, "detect", true, true, true},
		{"ignore", true, "load", true, true, true},

		{"warn", false, "detect", true, true, false},
		{"warn", false, "load", true, true, false},
		{"warn", true, "detect", true, true, true},
		{"warn", true, "load", true, true, true},

		{"fail", false, "detect", true, true, true},
		{"fail", false, "load", true, true, true},
		{"fail", true, "detect", true, true, true},
		{"fail", true, "load", true, true, true},

		// An unset on_error (rule built in Go without Validate) behaves as warn.
		{"", false, "detect", true, true, false},
		{"", true, "detect", true, true, true},
	}
	for _, tc := range cases {
		name := fmt.Sprintf("on_error=%q failFast=%v phase=%s", tc.onError, tc.failFast, tc.phase)
		t.Run(name, func(t *testing.T) {
			var stderr bytes.Buffer
			rep := rule.NewReporter(&stderr, tc.failFast)
			rc := config.RuleConfig{Name: "r1", OnError: tc.onError}
			cause := errors.New("boom")

			err := rep.Report(rc, tc.phase, cause)

			if tc.fatal {
				if err == nil {
					t.Fatal("Report returned nil, want error")
				}
				var pe *model.RuleProblemError
				if !errors.As(err, &pe) {
					t.Fatalf("returned error %v (%T) is not a *model.RuleProblemError", err, err)
				}
				wantProblems := []model.RuleProblem{{Rule: "r1", Phase: tc.phase, Message: "boom", Fatal: true}}
				if !slices.Equal(pe.Problems, wantProblems) {
					t.Fatalf("error carries %+v, want %+v", pe.Problems, wantProblems)
				}
				// Fail-fast wins over on_error as the cause.
				wantCause := model.RuleProblemCauseOnErrorFail
				if tc.failFast {
					wantCause = model.RuleProblemCauseFailFast
				}
				if pe.Cause != wantCause {
					t.Fatalf("Cause = %q, want %q", pe.Cause, wantCause)
				}
				// The problem text was already written once; the error must not repeat it.
				wantMsg := fmt.Sprintf(`rule "r1" stopped the run (%s); 1 rule problem reported`, wantCause)
				if got := err.Error(); got != wantMsg {
					t.Fatalf("error = %q, want %q", got, wantMsg)
				}
			} else if err != nil {
				t.Fatalf("Report returned %v, want nil", err)
			}

			wantStderr := ""
			if tc.written {
				wantStderr = "anydiff: rule \"r1\": boom\n"
			}
			if stderr.String() != wantStderr {
				t.Fatalf("stderr = %q, want %q", stderr.String(), wantStderr)
			}

			problems := rep.Problems()
			if !tc.recorded {
				if len(problems) != 0 {
					t.Fatalf("recorded %+v, want nothing", problems)
				}
				return
			}
			want := model.RuleProblem{Rule: "r1", Phase: tc.phase, Message: "boom", Fatal: tc.fatal}
			if len(problems) != 1 || problems[0] != want {
				t.Fatalf("problems = %+v, want [%+v]", problems, want)
			}
		})
	}
}

func TestReporterFatalErrorCarriesEveryProblemSoFar(t *testing.T) {
	rep := rule.NewReporter(nil, false)
	if err := rep.Report(config.RuleConfig{Name: "a", OnError: "warn"}, "load", errors.New("first")); err != nil {
		t.Fatalf("warn problem was fatal: %v", err)
	}
	err := rep.Report(config.RuleConfig{Name: "b", OnError: "fail"}, "detect", errors.New("second"))

	var pe *model.RuleProblemError
	if !errors.As(err, &pe) {
		t.Fatalf("err = %v, want a *model.RuleProblemError", err)
	}
	want := []model.RuleProblem{
		{Rule: "a", Phase: "load", Message: "first"},
		{Rule: "b", Phase: "detect", Message: "second", Fatal: true},
	}
	if !slices.Equal(pe.Problems, want) {
		t.Fatalf("problems = %+v, want %+v", pe.Problems, want)
	}
	if got, wantMsg := err.Error(), `rule "b" stopped the run (on_error: fail); 2 rule problems reported`; got != wantMsg {
		t.Fatalf("error = %q, want %q", got, wantMsg)
	}
	pe.Problems[0].Rule = "mutated"
	if rep.Problems()[0].Rule != "a" {
		t.Fatal("error shares its problems slice with the Reporter")
	}
}

func TestReporterNilWriterStillRecords(t *testing.T) {
	rep := rule.NewReporter(nil, false)
	rc := config.RuleConfig{Name: "r1", OnError: "warn"}
	if err := rep.Report(rc, "load", errors.New("boom")); err != nil {
		t.Fatalf("Report: %v", err)
	}
	if got := rep.Problems(); len(got) != 1 || got[0].Message != "boom" {
		t.Fatalf("problems = %+v", got)
	}
}

func TestReporterWarnIsNeverFatal(t *testing.T) {
	var stderr bytes.Buffer
	rep := rule.NewReporter(&stderr, true)
	rc := config.RuleConfig{Name: "r1", OnError: "fail"}
	rep.Warn(rc, "load", errors.New("maybe intended"))
	rep.Warn(rc, "load", nil)
	if got := stderr.String(); got != "anydiff: rule \"r1\": maybe intended\n" {
		t.Fatalf("stderr = %q", got)
	}
	got := rep.Problems()
	if len(got) != 1 || got[0].Fatal || got[0].Message != "maybe intended" || got[0].Phase != "load" {
		t.Fatalf("problems = %+v, want one non-fatal load problem", got)
	}
}

func TestReporterNilErrorIsNoProblem(t *testing.T) {
	var stderr bytes.Buffer
	rep := rule.NewReporter(&stderr, true)
	if err := rep.Report(config.RuleConfig{Name: "r1", OnError: "fail"}, "detect", nil); err != nil {
		t.Fatalf("Report(nil) = %v", err)
	}
	if stderr.Len() != 0 || len(rep.Problems()) != 0 {
		t.Fatalf("nil error was reported: stderr=%q problems=%+v", stderr.String(), rep.Problems())
	}
}

func TestReporterProblemsIsACopyInReportOrder(t *testing.T) {
	rep := rule.NewReporter(nil, false)
	for _, name := range []string{"a", "b", "c"} {
		_ = rep.Report(config.RuleConfig{Name: name}, "detect", errors.New("x"))
	}
	got := rep.Problems()
	if len(got) != 3 || got[0].Rule != "a" || got[1].Rule != "b" || got[2].Rule != "c" {
		t.Fatalf("problems out of order: %+v", got)
	}
	got[0].Rule = "mutated"
	if again := rep.Problems(); again[0].Rule != "a" {
		t.Fatalf("Problems() exposes internal state: %+v", again)
	}
}

func TestReporterConcurrentReports(t *testing.T) {
	var stderr bytes.Buffer
	rep := rule.NewReporter(&stderr, false)
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = rep.Report(config.RuleConfig{Name: "r"}, "detect", errors.New("x"))
			_ = rep.Problems()
		}()
	}
	wg.Wait()
	if got := len(rep.Problems()); got != 50 {
		t.Fatalf("recorded %d problems, want 50", got)
	}
}

// The stop line names the rule that stopped the run, not a warning that merely
// came first, and says why. The count covers every problem, warnings included.
func TestReporterStopNamesTheFatalRuleAndCause(t *testing.T) {
	warn := config.RuleConfig{Name: "warn-one", OnError: "warn"}
	fail := config.RuleConfig{Name: "rt-fail", OnError: "fail"}

	t.Run("on_error fail among warnings", func(t *testing.T) {
		rep := rule.NewReporter(nil, false)
		for range 2 {
			if err := rep.Report(warn, "load", errors.New("w")); err != nil {
				t.Fatalf("warning was fatal: %v", err)
			}
		}
		err := rep.Report(fail, "detect", errors.New("boom"))
		want := `rule "rt-fail" stopped the run (on_error: fail); 3 rule problems reported`
		if err == nil || err.Error() != want {
			t.Fatalf("error = %v, want %q", err, want)
		}
		var pe *model.RuleProblemError
		if !errors.As(err, &pe) || len(pe.Problems) != 3 {
			t.Fatalf("error does not carry all three problems: %+v", pe)
		}
		var fatal []string
		for _, p := range pe.Problems {
			if p.Fatal {
				fatal = append(fatal, p.Rule)
			}
		}
		if !slices.Equal(fatal, []string{"rt-fail"}) {
			t.Fatalf("fatal problems = %v, want only rt-fail", fatal)
		}
	})

	t.Run("fail-fast", func(t *testing.T) {
		rep := rule.NewReporter(nil, true)
		err := rep.Report(warn, "detect", errors.New("w"))
		want := `rule "warn-one" stopped the run (fail-fast); 1 rule problem reported`
		if err == nil || err.Error() != want {
			t.Fatalf("error = %v, want %q", err, want)
		}
	})

	t.Run("fail-fast wins over on_error fail", func(t *testing.T) {
		rep := rule.NewReporter(nil, true)
		err := rep.Report(fail, "detect", errors.New("boom"))
		want := `rule "rt-fail" stopped the run (fail-fast); 1 rule problem reported`
		if err == nil || err.Error() != want {
			t.Fatalf("error = %v, want %q", err, want)
		}
	})
}
