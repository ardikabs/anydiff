package rule_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ardikabs/anydiff/internal/rule"
	"github.com/ardikabs/anydiff/pkg/config"
	"github.com/ardikabs/anydiff/pkg/detector"
	"github.com/ardikabs/anydiff/pkg/model"
)

func exprRule(name, when string) config.RuleConfig {
	return config.RuleConfig{
		Name:     name,
		Type:     "expr",
		When:     when,
		OnError:  "warn",
		Code:     "RULE_" + strings.ToUpper(strings.ReplaceAll(name, "-", "_")),
		Severity: model.SeverityHigh,
		Summary:  "rule " + name + " fired",
	}
}

func buildOne(t *testing.T, rc config.RuleConfig, enableExec bool, stderr io.Writer) detector.Detector {
	t.Helper()
	opts := rule.BuildOptions{EnableExec: enableExec, Reporter: rule.NewReporter(stderr, false)}
	dets, err := rule.Build(model.AdapterTerraform, []config.RuleConfig{rc}, opts)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	if len(dets) != 1 {
		t.Fatalf("Build returned %d detectors, want 1", len(dets))
	}
	return dets[0]
}

// buildWithReporter builds a single rule against a Reporter the caller can
// inspect afterwards.
func buildWithReporter(t *testing.T, rc config.RuleConfig, failFast bool) (detector.Detector, *rule.Reporter, *bytes.Buffer) {
	t.Helper()
	var stderr bytes.Buffer
	rep := rule.NewReporter(&stderr, failFast)
	dets, err := rule.Build(model.AdapterTerraform, []config.RuleConfig{rc}, rule.BuildOptions{EnableExec: true, Reporter: rep})
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	if len(dets) != 1 {
		t.Fatalf("Build returned %d detectors, want 1", len(dets))
	}
	return dets[0], rep, &stderr
}

// problemsOf returns the problems a run-stopping error carries, failing the
// test if err is not a *model.RuleProblemError.
func problemsOf(t *testing.T, err error) []model.RuleProblem {
	t.Helper()
	var pe *model.RuleProblemError
	if !errors.As(err, &pe) {
		t.Fatalf("err = %v (%T), want a *model.RuleProblemError", err, err)
	}
	return pe.Problems
}

func newCtx() *detector.DetectContext {
	return &detector.DetectContext{
		Adapter:  model.AdapterTerraform,
		Digest:   model.NewDigest(model.AdapterTerraform),
		Config:   config.Default(),
		Glossary: map[string]model.AnomalyDescriptor{},
	}
}

func TestExprRuleEmitsWithGlossary(t *testing.T) {
	d := buildOne(t, exprRule("deletes", "data.digest.stats.delete >= 1"), false, nil)
	if d.Name() != "rule:deletes" {
		t.Fatalf("Name() = %q", d.Name())
	}
	ctx := newCtx()
	ctx.Digest.Stats = map[string]int{"delete": 1}

	got, err := d.Detect(ctx)
	if err != nil {
		t.Fatalf("Detect: %v", err)
	}
	if len(got) != 1 || got[0].Code != "RULE_DELETES" || got[0].Severity != model.SeverityHigh {
		t.Fatalf("unexpected anomalies: %+v", got)
	}
	descs := d.Descriptors()
	if len(descs) != 1 || descs[0].Source != "rule:deletes" || descs[0].Code != "RULE_DELETES" {
		t.Fatalf("unexpected descriptors: %+v", descs)
	}
	if descs[0].Title != "RULE_DELETES" || descs[0].Description != "rule deletes fired" {
		t.Fatalf("descriptor fallbacks not applied: %+v", descs[0])
	}
}

func TestExprRuleSeesPriorAnomalies(t *testing.T) {
	d := buildOne(t, exprRule("prior", `any(data.anomalies, {.code == "PRIOR"})`), false, nil)

	ctx := newCtx()
	ctx.Anomalies = []model.Anomaly{{Code: "PRIOR", Severity: model.SeverityLow, Address: "x"}}
	got, err := d.Detect(ctx)
	if err != nil {
		t.Fatalf("Detect: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("expected rule to fire on prior anomaly, got %+v", got)
	}

	got, err = d.Detect(newCtx())
	if err != nil {
		t.Fatalf("Detect (empty): %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("expected no anomaly without prior findings, got %+v", got)
	}
}

func TestExprRuleMissingPathIsFalse(t *testing.T) {
	for _, when := range []string{
		"(data.digest.changes.nope ?? 0) > 1",
		"any(data.digest.changes.nope ?? [], {true})",
	} {
		t.Run(when, func(t *testing.T) {
			d := buildOne(t, exprRule("missing", when), false, nil)
			ctx := newCtx()
			ctx.Digest.Changes = model.NewTerraformChanges()
			got, err := d.Detect(ctx)
			if err != nil {
				t.Fatalf("Detect: %v", err)
			}
			if len(got) != 0 {
				t.Fatalf("expected no anomaly, got %+v", got)
			}
		})
	}
}

func TestBuildFiltersAdapter(t *testing.T) {
	k8s := exprRule("k8s-only", "true")
	k8s.Adapter = model.AdapterKubernetes
	global := exprRule("everywhere", "true")

	dets, err := rule.Build(model.AdapterTerraform, []config.RuleConfig{k8s, global}, rule.BuildOptions{})
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	if len(dets) != 1 || dets[0].Name() != "rule:everywhere" {
		t.Fatalf("expected only the adapter-agnostic rule, got %d detectors", len(dets))
	}
}

func TestBuildBadWhenWarnsAndSkips(t *testing.T) {
	var stderr bytes.Buffer
	rep := rule.NewReporter(&stderr, false)
	dets, err := rule.Build(model.AdapterTerraform, []config.RuleConfig{exprRule("bad", "any(")}, rule.BuildOptions{Reporter: rep})
	if err != nil {
		t.Fatalf("Build returned %v, want nil by default", err)
	}
	if len(dets) != 0 {
		t.Fatalf("expected the broken rule to be skipped, got %d detectors", len(dets))
	}
	problems := rep.Problems()
	if len(problems) != 1 || problems[0].Rule != "bad" || problems[0].Phase != "load" {
		t.Fatalf("problems = %+v, want one load problem for rule bad", problems)
	}
	if !strings.HasPrefix(stderr.String(), `anydiff: rule "bad": `) || !strings.HasSuffix(stderr.String(), "\n") {
		t.Fatalf("stderr = %q", stderr.String())
	}
	if strings.Count(stderr.String(), `"bad"`) != 1 {
		t.Fatalf("rule name repeated in message: %q", stderr.String())
	}
	if !strings.Contains(stderr.String(), `: compile expr when: `) || strings.Contains(stderr.String(), "expr rule") {
		t.Fatalf("compile error should be labelled `when`, got %q", stderr.String())
	}
}

func TestBuildRejectsBadWhen(t *testing.T) {
	t.Run("fail-fast", func(t *testing.T) {
		rep := rule.NewReporter(nil, true)
		dets, err := rule.Build(model.AdapterTerraform, []config.RuleConfig{exprRule("bad", "data.(")}, rule.BuildOptions{Reporter: rep})
		if err == nil {
			t.Fatal("expected an error under fail-fast")
		}
		if problems := problemsOf(t, err); len(problems) != 1 || problems[0].Rule != "bad" || problems[0].Phase != "load" {
			t.Fatalf("error carries %+v, want one load problem for rule bad", problems)
		}
		if strings.Contains(err.Error(), "compile expr") {
			t.Fatalf("error repeats the problem text already written to stderr: %q", err)
		}
		if len(dets) != 0 || len(rep.Problems()) != 1 {
			t.Fatalf("dets=%d problems=%+v", len(dets), rep.Problems())
		}
	})
	t.Run("on_error fail", func(t *testing.T) {
		rc := exprRule("bad", "data.(")
		rc.OnError = "fail"
		if _, err := rule.Build(model.AdapterTerraform, []config.RuleConfig{rc}, rule.BuildOptions{}); err == nil {
			t.Fatal("expected compile error for invalid when expression with on_error: fail")
		}
	})
}

func TestBuildBadWhenIsPrintedEvenWithOnErrorIgnore(t *testing.T) {
	rc := exprRule("quiet", "any(")
	rc.OnError = "ignore"
	var stderr bytes.Buffer
	rep := rule.NewReporter(&stderr, false)
	dets, err := rule.Build(model.AdapterTerraform, []config.RuleConfig{rc}, rule.BuildOptions{Reporter: rep})
	if err != nil || len(dets) != 0 {
		t.Fatalf("dets=%d err=%v, want skipped without error", len(dets), err)
	}
	if len(rep.Problems()) != 1 || !strings.Contains(stderr.String(), `anydiff: rule "quiet": `) {
		t.Fatalf("load problem was silenced: stderr=%q problems=%+v", stderr.String(), rep.Problems())
	}
}

func TestBuildReportsEveryProblemThenFails(t *testing.T) {
	first := exprRule("first", "any(")
	first.OnError = "fail"
	warned := exprRule("warned", "any(")
	last := exprRule("last", "any(")
	last.OnError = "fail"
	ok := exprRule("fine", "true")

	var stderr bytes.Buffer
	rep := rule.NewReporter(&stderr, false)
	dets, err := rule.Build(model.AdapterTerraform, []config.RuleConfig{first, warned, ok, last}, rule.BuildOptions{Reporter: rep})
	if err == nil {
		t.Fatal("expected an error: two rules are on_error: fail")
	}
	if dets != nil {
		t.Fatalf("expected no detectors with a fatal error, got %d", len(dets))
	}
	for name, problems := range map[string][]model.RuleProblem{"reporter": rep.Problems(), "error": problemsOf(t, err)} {
		if len(problems) != 3 || problems[0].Rule != "first" || problems[1].Rule != "warned" || problems[2].Rule != "last" {
			t.Fatalf("%s problems = %+v, want all three in order", name, problems)
		}
		if !problems[0].Fatal || problems[1].Fatal || !problems[2].Fatal {
			t.Fatalf("%s problems = %+v, want fatal on first and last only", name, problems)
		}
	}
	// The stop line names the first rule that stopped the run and the cause; the
	// warning only counts.
	if want := `rule "first" stopped the run (on_error: fail); 3 rule problems reported`; err.Error() != want {
		t.Fatalf("error = %q, want %q", err, want)
	}
}

func TestBuildStopLineNamesTheFatalRule(t *testing.T) {
	typo := exprRule("typo", `any(data.digest.changes.updatez ?? [], {true})`)
	typo2 := exprRule("typo-two", `any(data.digest.changes.updatez ?? [], {true})`)
	fail := exprRule("broken", "any(")
	fail.OnError = "fail"

	t.Run("on_error fail after warnings", func(t *testing.T) {
		rep := rule.NewReporter(nil, false)
		_, err := rule.Build(model.AdapterTerraform, []config.RuleConfig{typo, typo2, fail}, rule.BuildOptions{Reporter: rep})
		want := `rule "broken" stopped the run (on_error: fail); 3 rule problems reported`
		if err == nil || err.Error() != want {
			t.Fatalf("error = %v, want %q", err, want)
		}
	})

	t.Run("fail-fast names the first problem", func(t *testing.T) {
		rep := rule.NewReporter(nil, true)
		_, err := rule.Build(model.AdapterTerraform, []config.RuleConfig{typo}, rule.BuildOptions{Reporter: rep})
		want := `rule "typo" stopped the run (fail-fast); 1 rule problem reported`
		if err == nil || err.Error() != want {
			t.Fatalf("error = %v, want %q", err, want)
		}
	})
}

// A rule that stops the run while it runs is named even when earlier warnings
// (from load and from other rules) were reported first.
func TestDetectStopLineNamesTheFatalRule(t *testing.T) {
	broken := func(name, onError string) config.RuleConfig {
		rc := exprRule(name, `any(meta.missing, {true})`)
		rc.OnError = onError
		return rc
	}
	newTyped := func() *detector.DetectContext {
		ctx := newCtx()
		ctx.Digest.Changes = model.NewTerraformChanges()
		return ctx
	}
	typo := exprRule("typo", `any(data.digest.changes.updatez ?? [], {true})`)

	t.Run("on_error fail", func(t *testing.T) {
		rep := rule.NewReporter(nil, false)
		rules := []config.RuleConfig{typo, broken("warn-one", "warn"), broken("rt-fail", "fail")}
		dets, err := rule.Build(model.AdapterTerraform, rules, rule.BuildOptions{Reporter: rep})
		if err != nil || len(dets) != 3 {
			t.Fatalf("Build: dets=%d err=%v", len(dets), err)
		}
		if _, err := dets[1].Detect(newTyped()); err != nil {
			t.Fatalf("warn rule stopped the run: %v", err)
		}
		_, err = dets[2].Detect(newTyped())
		want := `rule "rt-fail" stopped the run (on_error: fail); 3 rule problems reported`
		if err == nil || err.Error() != want {
			t.Fatalf("error = %v, want %q", err, want)
		}
		if got := problemsOf(t, err); len(got) != 3 || got[0].Fatal || got[1].Fatal || !got[2].Fatal {
			t.Fatalf("problems = %+v, want only the last one fatal", got)
		}
	})

	t.Run("fail-fast", func(t *testing.T) {
		rep := rule.NewReporter(nil, true)
		dets, err := rule.Build(model.AdapterTerraform, []config.RuleConfig{broken("warn-one", "warn")}, rule.BuildOptions{Reporter: rep})
		if err != nil || len(dets) != 1 {
			t.Fatalf("Build: dets=%d err=%v", len(dets), err)
		}
		_, err = dets[0].Detect(newTyped())
		want := `rule "warn-one" stopped the run (fail-fast); 1 rule problem reported`
		if err == nil || err.Error() != want {
			t.Fatalf("error = %v, want %q", err, want)
		}
	})
}

// expr's own compile error already shows the line with a caret, so the rule's
// `when` must appear once, not once quoted in the label and once in the snippet.
func TestBuildCompileErrorShowsTheWhenOnce(t *testing.T) {
	const when = `any(data.digest.changes.updates, {.type == "x"`
	var stderr bytes.Buffer
	rep := rule.NewReporter(&stderr, false)
	if _, err := rule.Build(model.AdapterTerraform, []config.RuleConfig{exprRule("syntax", when)}, rule.BuildOptions{Reporter: rep}); err != nil {
		t.Fatalf("Build: %v", err)
	}
	if got := strings.Count(stderr.String(), when); got != 1 {
		t.Fatalf("`when` appears %d times in %q, want once", got, stderr.String())
	}
	if strings.Contains(stderr.String(), `\"x\"`) {
		t.Fatalf("`when` is still quoted in the label: %q", stderr.String())
	}
	if !strings.Contains(stderr.String(), "compile expr when: ") {
		t.Fatalf("missing label: %q", stderr.String())
	}
}

// A panic while compiling or field-checking one rule is a load problem for that
// rule, handled like a compile error: reported, rule skipped, other rules intact.
func TestBuildPanicWhileLoadingIsALoadProblem(t *testing.T) {
	defer rule.SwapFieldCheck(func(when string) ([]rule.FieldIssue, error) {
		if strings.Contains(when, "explode") {
			panic("boom")
		}
		return nil, nil
	})()

	t.Run("default skips the rule and keeps the others", func(t *testing.T) {
		var stderr bytes.Buffer
		rep := rule.NewReporter(&stderr, false)
		rules := []config.RuleConfig{exprRule("bad", `"explode" != ""`), exprRule("fine", "true")}
		dets, err := rule.Build(model.AdapterTerraform, rules, rule.BuildOptions{Reporter: rep})
		if err != nil {
			t.Fatalf("Build: %v", err)
		}
		if len(dets) != 1 || dets[0].Name() != "rule:fine" {
			t.Fatalf("dets = %v, want only rule:fine", dets)
		}
		problems := rep.Problems()
		if len(problems) != 1 || problems[0].Rule != "bad" || problems[0].Phase != "load" || problems[0].Message != "panicked: boom" {
			t.Fatalf("problems = %+v, want one load problem `panicked: boom` for bad", problems)
		}
		if want := "anydiff: rule \"bad\": panicked: boom\n"; stderr.String() != want {
			t.Fatalf("stderr = %q, want %q", stderr.String(), want)
		}
	})

	t.Run("on_error fail stops the run", func(t *testing.T) {
		rc := exprRule("bad", `"explode" != ""`)
		rc.OnError = "fail"
		_, err := rule.Build(model.AdapterTerraform, []config.RuleConfig{rc}, rule.BuildOptions{})
		want := `rule "bad" stopped the run (on_error: fail); 1 rule problem reported`
		if err == nil || err.Error() != want {
			t.Fatalf("error = %v, want %q", err, want)
		}
	})
}

func TestBuildNilReporterWorks(t *testing.T) {
	dets, err := rule.Build(model.AdapterTerraform, []config.RuleConfig{exprRule("bad", "any("), exprRule("ok", "true")}, rule.BuildOptions{})
	if err != nil || len(dets) != 1 || dets[0].Name() != "rule:ok" {
		t.Fatalf("dets=%d err=%v", len(dets), err)
	}
}

func TestBuildSkipsExecWhenDisabled(t *testing.T) {
	var stderr bytes.Buffer
	rc := config.RuleConfig{Name: "ex", Type: "exec", Command: []string{"true"}, OnError: "fail", Timeout: 5 * time.Second}
	rep := rule.NewReporter(&stderr, true)
	dets, err := rule.Build(model.AdapterTerraform, []config.RuleConfig{rc}, rule.BuildOptions{Reporter: rep})
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	if len(dets) != 0 {
		t.Fatalf("expected exec rule to be skipped, got %d detectors", len(dets))
	}
	if !strings.Contains(stderr.String(), "skipping config exec rule") {
		t.Fatalf("missing skip warning, stderr=%q", stderr.String())
	}
	if len(rep.Problems()) != 0 {
		t.Fatalf("a skipped exec rule is not a rule problem, got %+v", rep.Problems())
	}
}

func TestExecRuleFillsDefaults(t *testing.T) {
	rc := config.RuleConfig{
		Name:     "ex",
		Type:     "exec",
		Command:  []string{"sh", "-c", `cat >/dev/null; echo '{"anomalies":[{"address":"a"}],"glossary":{"x":{"title":"Ex"}}}'`},
		Timeout:  5 * time.Second,
		OnError:  "fail",
		Code:     "X",
		Severity: model.SeverityHigh,
		Summary:  "s",
	}
	d := buildOne(t, rc, true, nil)
	ctx := newCtx()
	got, err := d.Detect(ctx)
	if err != nil {
		t.Fatalf("Detect: %v", err)
	}
	want := model.Anomaly{Code: "X", Severity: model.SeverityHigh, Address: "a", Summary: "s"}
	if len(got) != 1 || got[0].Code != want.Code || got[0].Severity != want.Severity ||
		got[0].Address != want.Address || got[0].Summary != want.Summary {
		t.Fatalf("got %+v, want %+v", got, want)
	}
	if g := ctx.Glossary["X"]; g.Title != "Ex" || g.Source != "rule:ex" {
		t.Fatalf("unexpected glossary sink: %+v", ctx.Glossary)
	}
}

func TestExecRuleOnErrorWarn(t *testing.T) {
	var stderr bytes.Buffer
	rc := config.RuleConfig{
		Name:    "boom",
		Type:    "exec",
		Command: []string{"sh", "-c", "cat >/dev/null; exit 1"},
		Timeout: 5 * time.Second,
		OnError: "warn",
		Code:    "X",
	}
	d := buildOne(t, rc, true, &stderr)
	got, err := d.Detect(newCtx())
	if err != nil {
		t.Fatalf("Detect returned error with on_error=warn: %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("expected no anomalies, got %+v", got)
	}
	if !strings.HasPrefix(stderr.String(), `anydiff: rule "boom": `) {
		t.Fatalf("missing warning, stderr=%q", stderr.String())
	}
}

func TestExecRuleOnErrorIgnoreIsSilent(t *testing.T) {
	rc := config.RuleConfig{
		Name:    "quiet",
		Type:    "exec",
		Command: []string{"sh", "-c", "cat >/dev/null; exit 1"},
		Timeout: 5 * time.Second,
		OnError: "ignore",
		Code:    "X",
	}
	d, rep, stderr := buildWithReporter(t, rc, false)
	got, err := d.Detect(newCtx())
	if err != nil || len(got) != 0 {
		t.Fatalf("got=%+v err=%v, want nothing", got, err)
	}
	if stderr.Len() != 0 || len(rep.Problems()) != 0 {
		t.Fatalf("on_error: ignore must be silent: stderr=%q problems=%+v", stderr.String(), rep.Problems())
	}
}

func TestExprRuleEvalErrorWarnsAndContinues(t *testing.T) {
	// meta is free-form, so the field check lets .missing through; at run time it
	// is nil and any() rejects it.
	rc := exprRule("typo", `any(meta.missing, {true})`)
	newTyped := func() *detector.DetectContext {
		ctx := newCtx()
		ctx.Digest.Changes = model.NewTerraformChanges()
		return ctx
	}

	t.Run("default", func(t *testing.T) {
		d, rep, stderr := buildWithReporter(t, rc, false)
		got, err := d.Detect(newTyped())
		if err != nil || got != nil {
			t.Fatalf("got=%+v err=%v, want nil, nil", got, err)
		}
		problems := rep.Problems()
		if len(problems) != 1 || problems[0].Rule != "typo" || problems[0].Phase != "detect" ||
			!strings.Contains(problems[0].Message, "reflect") {
			t.Fatalf("problems = %+v, want one detect problem mentioning reflect", problems)
		}
		if !strings.HasPrefix(stderr.String(), `anydiff: rule "typo": `) {
			t.Fatalf("stderr = %q", stderr.String())
		}
		if strings.Count(stderr.String(), `"typo"`) != 1 {
			t.Fatalf("rule name repeated in message: %q", stderr.String())
		}
	})

	t.Run("fail-fast", func(t *testing.T) {
		d, rep, _ := buildWithReporter(t, rc, true)
		_, err := d.Detect(newTyped())
		if err == nil {
			t.Fatal("expected a fatal error")
		}
		if problems := problemsOf(t, err); len(problems) != 1 || problems[0].Rule != "typo" || problems[0].Phase != "detect" {
			t.Fatalf("error carries %+v, want one detect problem for rule typo", problems)
		}
		if strings.Contains(err.Error(), "reflect") {
			t.Fatalf("error repeats the problem text already written to stderr: %q", err)
		}
		if len(rep.Problems()) != 1 {
			t.Fatalf("problems = %+v", rep.Problems())
		}
	})

	t.Run("on_error fail", func(t *testing.T) {
		failing := rc
		failing.OnError = "fail"
		d, _, _ := buildWithReporter(t, failing, false)
		if _, err := d.Detect(newTyped()); err == nil {
			t.Fatal("expected error with on_error: fail")
		}
	})

	t.Run("ignore is silent unless fail-fast", func(t *testing.T) {
		ignored := rc
		ignored.OnError = "ignore"
		d, rep, stderr := buildWithReporter(t, ignored, false)
		if got, err := d.Detect(newTyped()); err != nil || got != nil {
			t.Fatalf("got=%+v err=%v", got, err)
		}
		if stderr.Len() != 0 || len(rep.Problems()) != 0 {
			t.Fatalf("ignore leaked: stderr=%q problems=%+v", stderr.String(), rep.Problems())
		}
		d, _, _ = buildWithReporter(t, ignored, true)
		if _, err := d.Detect(newTyped()); err == nil {
			t.Fatal("fail-fast must win over on_error: ignore")
		}
	})
}

func TestExecRuleFailuresUnderBothModes(t *testing.T) {
	base := config.RuleConfig{Type: "exec", Timeout: 5 * time.Second, OnError: "warn", Code: "X"}
	cases := []struct {
		name    string
		command []string
		timeout time.Duration
		mention string
	}{
		{"non-zero exit", []string{"sh", "-c", "cat >/dev/null; exit 1"}, 0, "exit status 1"},
		{"invalid JSON", []string{"sh", "-c", "cat >/dev/null; echo 'not json'"}, 0, "decode"},
		{"invalid anomalies", []string{"sh", "-c", `cat >/dev/null; echo '{"anomalies":[{"code":"","severity":"nope"}]}'`}, 0, "severity"},
		{"timeout", []string{"sh", "-c", "cat >/dev/null; exec sleep 30"}, 200 * time.Millisecond, "timed out"},
	}
	for _, tc := range cases {
		rc := base
		rc.Name = "exec-bad"
		rc.Command = tc.command
		if tc.timeout > 0 {
			rc.Timeout = tc.timeout
		}

		t.Run(tc.name+"/default", func(t *testing.T) {
			d, rep, stderr := buildWithReporter(t, rc, false)
			got, err := d.Detect(newCtx())
			if err != nil || got != nil {
				t.Fatalf("got=%+v err=%v, want nil, nil", got, err)
			}
			problems := rep.Problems()
			if len(problems) != 1 || problems[0].Rule != "exec-bad" || problems[0].Phase != "detect" ||
				!strings.Contains(problems[0].Message, tc.mention) {
				t.Fatalf("problems = %+v, want one detect problem mentioning %q", problems, tc.mention)
			}
			if !strings.Contains(stderr.String(), `anydiff: rule "exec-bad": `) {
				t.Fatalf("stderr = %q", stderr.String())
			}
		})

		t.Run(tc.name+"/fail-fast", func(t *testing.T) {
			d, rep, _ := buildWithReporter(t, rc, true)
			got, err := d.Detect(newCtx())
			if err == nil {
				t.Fatalf("expected a fatal error mentioning %q", tc.mention)
			}
			if problems := problemsOf(t, err); len(problems) != 1 || !strings.Contains(problems[0].Message, tc.mention) {
				t.Fatalf("error carries %+v, want one problem mentioning %q", problems, tc.mention)
			}
			if got != nil || len(rep.Problems()) != 1 {
				t.Fatalf("got=%+v problems=%+v", got, rep.Problems())
			}
		})
	}
}

// panicOnMarshal makes the request encoding that every rule starts with panic,
// the way a buggy MarshalJSON on a digest payload would.
type panicOnMarshal struct{}

func (panicOnMarshal) MarshalJSON() ([]byte, error) { panic("kaboom") }

func TestRuleDetectorRecoversPanic(t *testing.T) {
	rules := map[string]config.RuleConfig{
		"expr": exprRule("p-expr", "true"),
		"exec": {Name: "p-exec", Type: "exec", Command: []string{"sh", "-c", "cat >/dev/null"}, Timeout: 5 * time.Second, OnError: "warn", Code: "X"},
	}
	panicCtx := func() *detector.DetectContext {
		ctx := newCtx()
		ctx.Digest.Changes = panicOnMarshal{}
		return ctx
	}
	for kind, rc := range rules {
		t.Run(kind+"/default", func(t *testing.T) {
			d, rep, stderr := buildWithReporter(t, rc, false)
			got, err := d.Detect(panicCtx())
			if err != nil || got != nil {
				t.Fatalf("got=%+v err=%v, want nil, nil", got, err)
			}
			problems := rep.Problems()
			if len(problems) != 1 || problems[0].Phase != "detect" || !strings.Contains(problems[0].Message, "panicked") ||
				!strings.Contains(problems[0].Message, "kaboom") {
				t.Fatalf("problems = %+v, want a recovered panic", problems)
			}
			if !strings.Contains(stderr.String(), "panicked") {
				t.Fatalf("stderr = %q", stderr.String())
			}
		})
		t.Run(kind+"/fail-fast", func(t *testing.T) {
			d, rep, _ := buildWithReporter(t, rc, true)
			_, err := d.Detect(panicCtx())
			if err == nil {
				t.Fatal("expected a fatal error for the recovered panic")
			}
			if problems := problemsOf(t, err); len(problems) != 1 || !strings.Contains(problems[0].Message, "panicked") {
				t.Fatalf("error carries %+v, want one problem mentioning the panic", problems)
			}
			if len(rep.Problems()) != 1 {
				t.Fatalf("problems = %+v", rep.Problems())
			}
		})
	}
}

func TestNewRegistryDoesNotMutateBuiltins(t *testing.T) {
	builtins := detector.NewRegistry()
	builtins.Register(buildOne(t, exprRule("builtin-a", "true"), false, nil))
	before := len(builtins.Detectors())

	rules, err := rule.Build(model.AdapterTerraform, []config.RuleConfig{exprRule("r1", "true")}, rule.BuildOptions{})
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	reg := rule.NewRegistry(builtins, true, rules)
	if got := len(builtins.Detectors()); got != before {
		t.Fatalf("builtins mutated: %d detectors, want %d", got, before)
	}
	if _, ok := builtins.Glossary()["RULE_R1"]; ok {
		t.Fatal("builtins glossary mutated")
	}
	if got := len(reg.Detectors()); got != before+1 {
		t.Fatalf("composed registry has %d detectors, want %d", got, before+1)
	}

	only := rule.NewRegistry(builtins, false, rules)
	if got := len(only.Detectors()); got != 1 {
		t.Fatalf("includeBuiltins=false: %d detectors, want 1", got)
	}
}

func TestExecRuleStopsWhenContextCancelled(t *testing.T) {
	rc := config.RuleConfig{
		Name:    "slow",
		Type:    "exec",
		Command: []string{"sh", "-c", "cat >/dev/null; sleep 30"},
		Timeout: 30 * time.Second,
		OnError: "fail",
		Code:    "X",
	}
	d := buildOne(t, rc, true, nil)
	runCtx, cancel := context.WithCancel(context.Background())
	cancel()
	dctx := newCtx()
	dctx.Ctx = runCtx

	start := time.Now()
	if _, err := d.Detect(dctx); err == nil {
		t.Fatal("expected error from cancelled exec rule")
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("exec rule ignored cancellation, ran %s", elapsed)
	}
}

const unknownFieldPrefix = `unknown field "typ" in data.digest.changes.updates[] (known: `

func TestBuildReportsUnknownFields(t *testing.T) {
	const when = `any(data.digest.changes.updates ?? [], {.typ == "x"})`

	check := func(t *testing.T, rep *rule.Reporter, stderr *bytes.Buffer) {
		t.Helper()
		problems := rep.Problems()
		if len(problems) != 1 || problems[0].Rule != "typo" || problems[0].Phase != "load" ||
			!strings.HasPrefix(problems[0].Message, unknownFieldPrefix) {
			t.Fatalf("problems = %+v, want one load problem starting %q", problems, unknownFieldPrefix)
		}
		wantLine := `anydiff: rule "typo": ` + unknownFieldPrefix
		if !strings.HasPrefix(stderr.String(), wantLine) || strings.Count(stderr.String(), "\n") != 1 {
			t.Fatalf("stderr = %q, want one line starting %q", stderr.String(), wantLine)
		}
		if strings.Contains(problems[0].Message, "no adapter") {
			t.Fatalf("hint on a rule that has an adapter: %q", problems[0].Message)
		}
	}

	build := func(rc config.RuleConfig, failFast bool) ([]detector.Detector, error, *rule.Reporter, *bytes.Buffer) {
		var stderr bytes.Buffer
		rep := rule.NewReporter(&stderr, failFast)
		rc.Adapter = model.AdapterTerraform
		dets, err := rule.Build(model.AdapterTerraform, []config.RuleConfig{rc}, rule.BuildOptions{Reporter: rep})
		return dets, err, rep, &stderr
	}

	t.Run("default warns and still builds the rule", func(t *testing.T) {
		dets, err, rep, stderr := build(exprRule("typo", when), false)
		if err != nil || len(dets) != 1 {
			t.Fatalf("dets=%d err=%v, want the rule built with no error", len(dets), err)
		}
		check(t, rep, stderr)
	})

	t.Run("fail-fast stops", func(t *testing.T) {
		dets, err, rep, stderr := build(exprRule("typo", when), true)
		if err == nil || dets != nil {
			t.Fatalf("dets=%v err=%v, want an error and no detectors", dets, err)
		}
		if got := problemsOf(t, err); len(got) != 1 || !strings.HasPrefix(got[0].Message, unknownFieldPrefix) {
			t.Fatalf("error carries %+v", got)
		}
		if strings.Contains(err.Error(), "unknown field") {
			t.Fatalf("error repeats the problem text already written to stderr: %q", err)
		}
		check(t, rep, stderr)
	})

	t.Run("on_error fail stops", func(t *testing.T) {
		rc := exprRule("typo", when)
		rc.OnError = "fail"
		dets, err, rep, stderr := build(rc, false)
		if err == nil || dets != nil {
			t.Fatalf("dets=%v err=%v, want an error and no detectors", dets, err)
		}
		check(t, rep, stderr)
	})

	t.Run("on_error ignore still reports and builds the rule", func(t *testing.T) {
		rc := exprRule("typo", when)
		rc.OnError = "ignore"
		dets, err, rep, stderr := build(rc, false)
		if err != nil || len(dets) != 1 {
			t.Fatalf("dets=%d err=%v, want the rule built with no error", len(dets), err)
		}
		check(t, rep, stderr)
	})
}

func TestBuildReportsEveryRulesUnknownFieldsBeforeFailing(t *testing.T) {
	a := exprRule("a", `any(data.digest.changes.updatez ?? [], {true})`)
	b := exprRule("b", `data.digest.changes.updates != nil && data.digest.statz.create > 0`)
	ok := exprRule("fine", `data.digest.stats.delete >= 1`)

	var stderr bytes.Buffer
	rep := rule.NewReporter(&stderr, true)
	dets, err := rule.Build(model.AdapterTerraform, []config.RuleConfig{a, ok, b}, rule.BuildOptions{Reporter: rep})
	if err == nil || dets != nil {
		t.Fatalf("dets=%v err=%v, want an error and no detectors", dets, err)
	}
	problems := problemsOf(t, err)
	if len(problems) != 2 || problems[0].Rule != "a" || problems[1].Rule != "b" {
		t.Fatalf("error carries %+v, want problems for a then b", problems)
	}
	if got := strings.Count(stderr.String(), "\n"); got != 2 {
		t.Fatalf("stderr has %d lines, want 2: %q", got, stderr.String())
	}
	if !strings.Contains(problems[0].Message, `unknown field "updatez"`) || !strings.Contains(problems[1].Message, `unknown field "statz"`) {
		t.Fatalf("messages = %+v", problems)
	}
}

func TestBuildChecksAgainstTheRunningAdapter(t *testing.T) {
	// updates exists on terraform; the same rule on kubernetes cannot fire.
	rc := exprRule("anywhere", `any(data.digest.changes.updates ?? [], {true})`)
	build := func(adapter string) []model.RuleProblem {
		rep := rule.NewReporter(nil, false)
		if _, err := rule.Build(adapter, []config.RuleConfig{rc}, rule.BuildOptions{Reporter: rep}); err != nil {
			t.Fatalf("Build(%s): %v", adapter, err)
		}
		return rep.Problems()
	}
	if got := build(model.AdapterTerraform); len(got) != 0 {
		t.Fatalf("terraform: unexpected problems %+v", got)
	}
	got := build(model.AdapterKubernetes)
	if len(got) != 1 || !strings.HasPrefix(got[0].Message, `unknown field "updates" in data.digest.changes (known: `) {
		t.Fatalf("kubernetes: problems = %+v, want an unknown field updates", got)
	}
}

func TestBuildAdapterlessRuleHint(t *testing.T) {
	const hint = `(rule has no adapter:; set adapter: tf if it targets one adapter only)`
	rc := exprRule("tf-only", `any(data.digest.changes.creations ?? [], {true})`)

	t.Run("a path another adapter has gets the hint", func(t *testing.T) {
		rep := rule.NewReporter(nil, false)
		if _, err := rule.Build(model.AdapterKubernetes, []config.RuleConfig{rc}, rule.BuildOptions{Reporter: rep}); err != nil {
			t.Fatalf("Build: %v", err)
		}
		got := rep.Problems()
		if len(got) != 1 || !strings.HasPrefix(got[0].Message, `unknown field "creations" in data.digest.changes (known: `) ||
			!strings.HasSuffix(got[0].Message, " "+hint) {
			t.Fatalf("problems = %+v, want an unknown creations ending in the hint", got)
		}
	})

	t.Run("a rule with an adapter gets no hint", func(t *testing.T) {
		withAdapter := rc
		withAdapter.Adapter = model.AdapterKubernetes
		rep := rule.NewReporter(nil, false)
		if _, err := rule.Build(model.AdapterKubernetes, []config.RuleConfig{withAdapter}, rule.BuildOptions{Reporter: rep}); err != nil {
			t.Fatalf("Build: %v", err)
		}
		got := rep.Problems()
		if len(got) != 1 || strings.Contains(got[0].Message, "no adapter") {
			t.Fatalf("problems = %+v, want an unknown field without a hint", got)
		}
	})

	t.Run("a typo no adapter has gets no hint", func(t *testing.T) {
		typo := exprRule("typo", `any(data.digest.changes.updatez ?? [], {true})`)
		rep := rule.NewReporter(nil, false)
		if _, err := rule.Build(model.AdapterTerraform, []config.RuleConfig{typo}, rule.BuildOptions{Reporter: rep}); err != nil {
			t.Fatalf("Build: %v", err)
		}
		got := rep.Problems()
		if len(got) != 1 || strings.Contains(got[0].Message, "no adapter") {
			t.Fatalf("problems = %+v, want an unknown field without a hint", got)
		}
	})
}

// A rule without adapter: may be written for several adapters, so a field that
// another adapter has is a warning even when problems are otherwise fatal; a
// field no adapter has is a real typo and stays fatal.
func TestBuildAdapterlessCrossAdapterFieldIsNeverFatal(t *testing.T) {
	cross := exprRule("multi", `(data.digest.changes?.creations?.fresh_modules ?? []) != []`)
	typo := exprRule("typo", `any(data.digest.changes.creationz ?? [], {true})`)

	for _, mode := range []struct {
		name     string
		failFast bool
		onError  string
	}{
		{"fail-fast", true, "warn"},
		{"on_error fail", false, "fail"},
	} {
		t.Run(mode.name+": field on another adapter warns and the rule is built", func(t *testing.T) {
			rc := cross
			rc.OnError = mode.onError
			rep := rule.NewReporter(nil, mode.failFast)
			dets, err := rule.Build(model.AdapterKubernetes, []config.RuleConfig{rc}, rule.BuildOptions{Reporter: rep})
			if err != nil {
				t.Fatalf("Build: %v, want no error", err)
			}
			if len(dets) != 1 {
				t.Fatalf("detectors = %d, want 1", len(dets))
			}
			got := rep.Problems()
			if len(got) != 1 || got[0].Fatal || !strings.Contains(got[0].Message, `unknown field "creations"`) ||
				!strings.Contains(got[0].Message, "set adapter: tf") {
				t.Fatalf("problems = %+v, want one non-fatal creations warning with the hint", got)
			}
		})

		t.Run(mode.name+": field no adapter has stays fatal", func(t *testing.T) {
			rc := typo
			rc.OnError = mode.onError
			rep := rule.NewReporter(nil, mode.failFast)
			_, err := rule.Build(model.AdapterKubernetes, []config.RuleConfig{rc}, rule.BuildOptions{Reporter: rep})
			var rpe *model.RuleProblemError
			if !errors.As(err, &rpe) {
				t.Fatalf("Build err = %v, want *model.RuleProblemError", err)
			}
			if got := rep.Problems(); len(got) != 1 || !got[0].Fatal {
				t.Fatalf("problems = %+v, want one fatal problem", got)
			}
		})
	}

	t.Run("a rule with adapter: set stays fatal for another adapter's field", func(t *testing.T) {
		rc := cross
		rc.Adapter = model.AdapterKubernetes
		rep := rule.NewReporter(nil, true)
		if _, err := rule.Build(model.AdapterKubernetes, []config.RuleConfig{rc}, rule.BuildOptions{Reporter: rep}); err == nil {
			t.Fatal("Build err = nil, want a fatal problem")
		}
	})
}

func TestBuildExecRuleIsNotFieldChecked(t *testing.T) {
	rc := config.RuleConfig{Name: "ex", Type: "exec", Command: []string{"true"}, OnError: "warn", When: "data.nope.nope", Timeout: 5 * time.Second}
	rep := rule.NewReporter(nil, true)
	if _, err := rule.Build(model.AdapterTerraform, []config.RuleConfig{rc}, rule.BuildOptions{EnableExec: true, Reporter: rep}); err != nil {
		t.Fatalf("Build: %v", err)
	}
	if got := rep.Problems(); len(got) != 0 {
		t.Fatalf("problems = %+v", got)
	}
}

// buildMany builds several rules in one Build call and returns the detectors.
func buildMany(t *testing.T, rules ...config.RuleConfig) []detector.Detector {
	t.Helper()
	opts := rule.BuildOptions{Reporter: rule.NewReporter(nil, false)}
	dets, err := rule.Build(model.AdapterTerraform, rules, opts)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	if len(dets) != len(rules) {
		t.Fatalf("Build returned %d detectors, want %d", len(dets), len(rules))
	}
	return dets
}

// detectAll runs every detector over ctx without growing ctx.Anomalies.
func detectAll(t *testing.T, dets []detector.Detector, ctx *detector.DetectContext) []int {
	t.Helper()
	fired := make([]int, len(dets))
	for i, d := range dets {
		got, err := d.Detect(ctx)
		if err != nil {
			t.Fatalf("%s: Detect: %v", d.Name(), err)
		}
		fired[i] = len(got)
	}
	return fired
}

func TestExprRulesShareDigestEnv(t *testing.T) {
	dets := buildMany(t,
		exprRule("a", "data.digest.stats.delete >= 1"),
		exprRule("b", "data.digest.stats.delete >= 2"),
		exprRule("c", "any(data.digest.changes.updates ?? [], {true})"),
	)
	if n := rule.DigestEnvBuilds(dets[0]); n != 0 {
		t.Fatalf("env built %d times before any rule ran, want 0", n)
	}

	first := newCtx()
	first.Digest.Stats = map[string]int{"delete": 1}
	if got := detectAll(t, dets, first); got[0] != 1 || got[1] != 0 || got[2] != 0 {
		t.Fatalf("first digest fired %v, want [1 0 0]", got)
	}
	for _, d := range dets {
		if n := rule.DigestEnvBuilds(d); n != 1 {
			t.Fatalf("after three rules over one digest the env was built %d times, want 1", n)
		}
	}

	// The same run again reuses the env.
	detectAll(t, dets, first)
	if n := rule.DigestEnvBuilds(dets[0]); n != 1 {
		t.Fatalf("a second pass over the same digest rebuilt the env: builds = %d, want 1", n)
	}

	// A different digest pointer is a different run: it is normalized again and
	// the rules see its content, not the first digest's.
	second := newCtx()
	second.Digest.Stats = map[string]int{"delete": 2}
	if got := detectAll(t, dets, second); got[0] != 1 || got[1] != 1 || got[2] != 0 {
		t.Fatalf("second digest fired %v, want [1 1 0]", got)
	}
	if n := rule.DigestEnvBuilds(dets[0]); n != 2 {
		t.Fatalf("env builds after a second digest = %d, want 2", n)
	}
}

// Rules from different Build calls are different runs and share nothing.
func TestDigestEnvIsPerBuild(t *testing.T) {
	one := buildMany(t, exprRule("a", "true"))
	two := buildMany(t, exprRule("a", "true"))
	ctx := newCtx()
	detectAll(t, one, ctx)
	detectAll(t, two, ctx)
	if a, b := rule.DigestEnvBuilds(one[0]), rule.DigestEnvBuilds(two[0]); a != 1 || b != 1 {
		t.Fatalf("builds = %d and %d, want 1 each: Build calls must not share a cache", a, b)
	}
}

// Sharing the digest must not freeze data.anomalies: each rule sees what the
// rules before it found, through the registry that grows ctx.Anomalies.
func TestSharedDigestEnvKeepsAnomaliesPerRule(t *testing.T) {
	dets := buildMany(t,
		exprRule("first", "len(data.anomalies) == 0"),
		exprRule("second", `data.digest.stats.delete >= 1`),
		exprRule("third", `any(data.anomalies, {.code == "RULE_SECOND"})`),
		exprRule("fourth", "len(data.anomalies) == 3"),
		exprRule("fifth", "len(data.anomalies) == 0"),
	)
	reg := detector.NewRegistry()
	for _, d := range dets {
		reg.Register(d)
	}
	ctx := newCtx()
	ctx.Digest.Stats = map[string]int{"delete": 1}
	got, err := reg.RunAll(ctx)
	if err != nil {
		t.Fatalf("RunAll: %v", err)
	}
	var codes []string
	for _, a := range got {
		codes = append(codes, a.Code)
	}
	want := []string{"RULE_FIRST", "RULE_SECOND", "RULE_THIRD", "RULE_FOURTH"}
	if strings.Join(codes, ",") != strings.Join(want, ",") {
		t.Fatalf("fired %v, want %v", codes, want)
	}
	if n := rule.DigestEnvBuilds(dets[0]); n != 1 {
		t.Fatalf("env builds = %d, want 1 for the whole run", n)
	}
}

// With the digest env cached, data.anomalies is still rebuilt on every call:
// it follows ctx.Anomalies, not whatever the first call saw.
func TestCachedDigestEnvRefreshesAnomalies(t *testing.T) {
	dets := buildMany(t,
		exprRule("has-prior", `any(data.anomalies, {.code == "PRIOR"})`),
		exprRule("no-prior", "len(data.anomalies) == 0"),
	)
	ctx := newCtx()
	ctx.Anomalies = []model.Anomaly{{Code: "PRIOR", Severity: model.SeverityLow, Address: "x"}}
	if got := detectAll(t, dets, ctx); got[0] != 1 || got[1] != 0 {
		t.Fatalf("with a prior anomaly fired %v, want [1 0]", got)
	}
	ctx.Anomalies = nil
	if got := detectAll(t, dets, ctx); got[0] != 0 || got[1] != 1 {
		t.Fatalf("without one fired %v, want [0 1]", got)
	}
	if n := rule.DigestEnvBuilds(dets[0]); n != 1 {
		t.Fatalf("env builds = %d, want 1 across both passes", n)
	}
}

// A digest that cannot be normalized fails every rule that needs it, the same
// way each time: the failure is not cached as success.
func TestDigestEnvFailureIsNotCached(t *testing.T) {
	var stderr bytes.Buffer
	rep := rule.NewReporter(&stderr, false)
	dets, err := rule.Build(model.AdapterTerraform,
		[]config.RuleConfig{exprRule("a", "true"), exprRule("b", "true")},
		rule.BuildOptions{Reporter: rep})
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	ctx := newCtx()
	ctx.Digest.Changes = panicOnMarshal{}
	for _, d := range dets {
		got, err := d.Detect(ctx)
		if err != nil || len(got) != 0 {
			t.Fatalf("%s: Detect = %+v, %v; want no findings and no fatal error", d.Name(), got, err)
		}
	}
	problems := rep.Problems()
	if len(problems) != 2 {
		t.Fatalf("problems = %+v, want one per rule", problems)
	}
	for _, p := range problems {
		if !strings.Contains(p.Message, "panicked") {
			t.Fatalf("problem %+v does not name the panic", p)
		}
	}
	// A healthy digest afterwards works on the same detectors.
	if got := detectAll(t, dets, newCtx()); got[0] != 1 || got[1] != 1 {
		t.Fatalf("after a failed digest, healthy digest fired %v, want [1 1]", got)
	}
}

// Goroutines running the same rule set concurrently, over one shared digest and
// over their own, all get correct results (run with -race).
func TestExprRulesConcurrentDetect(t *testing.T) {
	dets := buildMany(t,
		exprRule("a", "data.digest.stats.delete >= 1"),
		exprRule("b", "data.digest.stats.delete >= 100"),
	)
	shared := newCtx()
	shared.Digest.Stats = map[string]int{"delete": 1}

	var wg sync.WaitGroup
	errs := make(chan error, 64)
	for i := range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx := shared
			want := []int{1, 0}
			if i%2 == 1 {
				ctx = newCtx()
				ctx.Digest.Stats = map[string]int{"delete": 100}
				want = []int{1, 1}
			}
			for range 20 {
				for j, d := range dets {
					got, err := d.Detect(ctx)
					if err != nil || len(got) != want[j] {
						errs <- fmt.Errorf("goroutine %d rule %d: got %+v, %v; want %d findings", i, j, got, err, want[j])
						return
					}
				}
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
}

// With every goroutine on one digest and the cache lock held while it is
// built, the digest is normalized exactly once.
func TestDigestEnvBuiltOnceUnderConcurrency(t *testing.T) {
	dets := buildMany(t, exprRule("a", "true"), exprRule("b", "true"), exprRule("c", "true"))
	ctx := newCtx()
	var wg sync.WaitGroup
	for i := range 24 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := dets[i%len(dets)].Detect(ctx); err != nil {
				t.Errorf("Detect: %v", err)
			}
		}()
	}
	wg.Wait()
	if n := rule.DigestEnvBuilds(dets[0]); n != 1 {
		t.Fatalf("env builds = %d, want 1", n)
	}
}
