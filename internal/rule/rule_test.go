package rule_test

import (
	"bytes"
	"context"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/ardikabs/anydiff/internal/detector"
	"github.com/ardikabs/anydiff/internal/rule"
	"github.com/ardikabs/anydiff/pkg/config"
	"github.com/ardikabs/anydiff/pkg/model"
)

func exprRule(name, when string) config.RuleConfig {
	return config.RuleConfig{
		Name:     name,
		Type:     "expr",
		When:     when,
		OnError:  "fail",
		Code:     "RULE_" + strings.ToUpper(strings.ReplaceAll(name, "-", "_")),
		Severity: model.SeverityHigh,
		Summary:  "rule " + name + " fired",
	}
}

func buildOne(t *testing.T, rc config.RuleConfig, enableExec bool, stderr io.Writer) detector.Detector {
	t.Helper()
	dets, err := rule.Build(model.AdapterTerraform, []config.RuleConfig{rc}, enableExec, stderr)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	if len(dets) != 1 {
		t.Fatalf("Build returned %d detectors, want 1", len(dets))
	}
	return dets[0]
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

	dets, err := rule.Build(model.AdapterTerraform, []config.RuleConfig{k8s, global}, false, nil)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	if len(dets) != 1 || dets[0].Name() != "rule:everywhere" {
		t.Fatalf("expected only the adapter-agnostic rule, got %d detectors", len(dets))
	}
}

func TestBuildRejectsBadWhen(t *testing.T) {
	if _, err := rule.Build(model.AdapterTerraform, []config.RuleConfig{exprRule("bad", "data.(")}, false, nil); err == nil {
		t.Fatal("expected compile error for invalid when expression")
	}
}

func TestBuildSkipsExecWhenDisabled(t *testing.T) {
	var stderr bytes.Buffer
	rc := config.RuleConfig{Name: "ex", Type: "exec", Command: []string{"true"}, OnError: "fail", Timeout: 5 * time.Second}
	dets, err := rule.Build(model.AdapterTerraform, []config.RuleConfig{rc}, false, &stderr)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	if len(dets) != 0 {
		t.Fatalf("expected exec rule to be skipped, got %d detectors", len(dets))
	}
	if !strings.Contains(stderr.String(), "skipping config exec rule") {
		t.Fatalf("missing skip warning, stderr=%q", stderr.String())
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
	if !strings.Contains(stderr.String(), `anydiff: rule "boom" warning:`) {
		t.Fatalf("missing warning, stderr=%q", stderr.String())
	}
}

func TestNewRegistryDoesNotMutateBuiltins(t *testing.T) {
	builtins := detector.NewRegistry()
	builtins.Register(buildOne(t, exprRule("builtin-a", "true"), false, nil))
	before := len(builtins.Detectors())

	rules, err := rule.Build(model.AdapterTerraform, []config.RuleConfig{exprRule("r1", "true")}, false, nil)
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
