package rule

import (
	"fmt"
	"io"
	"sync"

	"github.com/ardikabs/anydiff/pkg/config"
	"github.com/ardikabs/anydiff/pkg/model"
)

// Reporter decides what happens to each problem found with a custom rule and
// is shared by every rule detector of one run. Each reported problem is written
// to stderr and recorded for the caller; whether it also stops the run depends
// on fail-fast and the rule's on_error.
type Reporter struct {
	mu       sync.Mutex
	stderr   io.Writer
	failFast bool
	problems []model.RuleProblem
}

// NewReporter returns a Reporter that writes to stderr (nil writes nothing; the
// problems are still recorded). With failFast every reported problem is fatal.
func NewReporter(stderr io.Writer, failFast bool) *Reporter {
	return &Reporter{stderr: stderr, failFast: failFast}
}

// Report handles one problem with rc, found in phase ("load" or "detect"). It
// returns a non-nil error, which must abort the run, iff the Reporter is
// fail-fast or rc.OnError is "fail". That error is a *model.RuleProblemError
// carrying every problem recorded so far, with the fatal ones marked, and it
// names the rule and the cause. It does not repeat the problem text, which
// Report has just written to stderr, so the caller must not print it as a
// second copy.
//
// A "detect" problem of a rule with on_error: ignore is dropped silently unless
// fail-fast is on. Load-time problems are always written and recorded, so a
// rule that never ran is never silent.
func (r *Reporter) Report(rc config.RuleConfig, phase string, err error) error {
	if err == nil {
		return nil
	}
	if phase == model.RuleProblemPhaseDetect && rc.OnError == "ignore" && !r.failFast {
		return nil
	}

	fatal := r.failFast || rc.OnError == "fail"
	r.record(rc, phase, err, fatal)
	if fatal {
		return r.stopError()
	}
	return nil
}

// Warn writes and records a problem with rc that never stops the run, whatever
// fail-fast and on_error say. It is for findings that may be intended, such as
// a rule without adapter: naming a field only another adapter has.
func (r *Reporter) Warn(rc config.RuleConfig, phase string, err error) {
	if err == nil {
		return
	}
	r.record(rc, phase, err, false)
}

func (r *Reporter) record(rc config.RuleConfig, phase string, err error, fatal bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.problems = append(r.problems, model.RuleProblem{Rule: rc.Name, Phase: phase, Message: err.Error(), Fatal: fatal})
	if r.stderr != nil {
		_, _ = fmt.Fprintf(r.stderr, "anydiff: rule %q: %v\n", rc.Name, err)
	}
}

// stopError is the error that ends the run: a *model.RuleProblemError with a
// snapshot of every problem recorded so far. Fail-fast wins over on_error, so
// it is the cause whenever it is on.
func (r *Reporter) stopError() error {
	cause := model.RuleProblemCauseOnErrorFail
	if r.failFast {
		cause = model.RuleProblemCauseFailFast
	}
	return &model.RuleProblemError{Problems: r.Problems(), Cause: cause}
}

// Problems returns a copy of the recorded problems in report order.
func (r *Reporter) Problems() []model.RuleProblem {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]model.RuleProblem(nil), r.problems...)
}

// notef writes an informational line that is not a rule problem.
func (r *Reporter) notef(format string, args ...any) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.stderr != nil {
		_, _ = fmt.Fprintf(r.stderr, format, args...)
	}
}

// childStderr is where an exec rule's own stderr goes.
func (r *Reporter) childStderr() io.Writer {
	if r.stderr == nil {
		return io.Discard
	}
	return r.stderr
}
