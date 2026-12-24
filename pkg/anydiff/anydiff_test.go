package anydiff_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/ardikabs/anydiff/pkg/anydiff"
	"github.com/ardikabs/anydiff/pkg/config"
	"github.com/ardikabs/anydiff/pkg/detector"
	"github.com/ardikabs/anydiff/pkg/hook"
	"github.com/ardikabs/anydiff/pkg/model"
)

func TestDigestTerraformInputModes(t *testing.T) {
	planPath := "../../testdata/terraform/import_and_forget.json"
	planBytes, err := os.ReadFile(planPath)
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}

	cases := []struct {
		name string
		opt  anydiff.Option
	}{
		{name: "path", opt: anydiff.WithInputPath(planPath)},
		{name: "bytes", opt: anydiff.WithInputBytes(planBytes)},
		{name: "reader", opt: anydiff.WithInputReader(bytes.NewReader(planBytes))},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res, err := anydiff.Digest(context.Background(), anydiff.ModeTerraform,
				tc.opt,
				anydiff.WithFormat(anydiff.FormatJSON),
				anydiff.WithFailOn(model.SeverityCritical),
			)
			if err != nil {
				t.Fatalf("Digest: %v", err)
			}
			if res.Digest == nil || res.Digest.Adapter != model.AdapterTerraform {
				t.Fatalf("unexpected digest: %+v", res.Digest)
			}
			if res.Digest.SchemaVersion != model.DigestSchemaVersion {
				t.Fatalf("schema_version = %q, want %q", res.Digest.SchemaVersion, model.DigestSchemaVersion)
			}
			if res.ExitCode != 2 {
				t.Fatalf("ExitCode = %d, want 2 on CRITICAL anomaly", res.ExitCode)
			}
			if len(res.Output) == 0 {
				t.Fatal("expected non-empty JSON output")
			}
		})
	}
}

func TestDigestKubernetesSnapshotAndDiff(t *testing.T) {
	basePath := "../../testdata/k8s/diff_base.yaml"
	headPath := "../../testdata/k8s/diff_head.yaml"
	baseBytes, err := os.ReadFile(basePath)
	if err != nil {
		t.Fatalf("read base fixture: %v", err)
	}
	headBytes, err := os.ReadFile(headPath)
	if err != nil {
		t.Fatalf("read head fixture: %v", err)
	}

	t.Run("snapshot", func(t *testing.T) {
		res, err := anydiff.Digest(context.Background(), anydiff.ModeKubernetes,
			anydiff.WithInputPath("../../testdata/k8s/snapshot_risks.yaml"),
			anydiff.WithFormat(anydiff.FormatMarkdown),
		)
		if err != nil {
			t.Fatalf("Digest snapshot: %v", err)
		}
		if res.Digest.Adapter != model.AdapterKubernetes || res.Digest.HasChanges {
			t.Fatalf("unexpected snapshot digest: adapter=%q has_changes=%v", res.Digest.Adapter, res.Digest.HasChanges)
		}
		if !strings.Contains(string(res.Output), "# anydiff Summary (kubernetes)") {
			t.Fatalf("unexpected markdown:\n%s", string(res.Output))
		}
	})

	t.Run("diff via paths", func(t *testing.T) {
		res, err := anydiff.Digest(context.Background(), anydiff.ModeKubernetes,
			anydiff.WithBasePath(basePath),
			anydiff.WithInputPath(headPath),
			anydiff.WithFormat(anydiff.FormatJSON),
		)
		if err != nil {
			t.Fatalf("Digest diff path: %v", err)
		}
		if !res.Digest.HasChanges {
			t.Fatal("expected HasChanges=true in diff mode")
		}
	})

	t.Run("diff via bytes and readers", func(t *testing.T) {
		resBytes, err := anydiff.Digest(context.Background(), anydiff.ModeKubernetes,
			anydiff.WithBaseBytes(baseBytes),
			anydiff.WithInputBytes(headBytes),
		)
		if err != nil {
			t.Fatalf("Digest diff bytes: %v", err)
		}
		resReaders, err := anydiff.Digest(context.Background(), anydiff.ModeKubernetes,
			anydiff.WithBaseReader(bytes.NewReader(baseBytes)),
			anydiff.WithInputReader(bytes.NewReader(headBytes)),
		)
		if err != nil {
			t.Fatalf("Digest diff readers: %v", err)
		}
		if !bytes.Equal(resBytes.Output, resReaders.Output) {
			t.Fatalf("expected identical deterministic output between bytes and readers")
		}
	})
}

func TestDigestRepoWithHooksConfigAndOverrides(t *testing.T) {
	diffPath := "../../testdata/repo/version_drift_and_major.diff"
	diffBytes, err := os.ReadFile(diffPath)
	if err != nil {
		t.Fatalf("read repo fixture: %v", err)
	}

	callerCfg := config.Default()
	callerCfg.Rules = []config.RuleConfig{{
		Name:     "custom-go-rule",
		Type:     "expr",
		When:     `meta.ticket == "PLAT-42"`,
		OnError:  "fail",
		Code:     "CUSTOM_GO_RULE",
		Severity: model.SeverityHigh,
		Address:  "go.mod",
		Summary:  "Custom config rule triggered.",
	}}
	origCollapse := callerCfg.CollapseCount

	var stderr bytes.Buffer
	res, err := anydiff.Digest(context.Background(), anydiff.ModeRepo,
		anydiff.WithInputReader(bytes.NewReader(diffBytes)),
		anydiff.WithConfig(callerCfg),
		anydiff.WithCollapseThreshold(2),
		anydiff.WithMaxDiffBytes(2048),
		anydiff.WithMaxOutputBytes(0),
		anydiff.WithVerboseDiffs(true),
		anydiff.WithFilter("go.mod"),
		anydiff.WithHookStderr(&stderr),
		anydiff.WithHookMeta(map[string]any{"ticket": "PLAT-42"}),
		anydiff.WithHook(hook.StagePostClassify, "custom-go-hook", func(_ context.Context, req *hook.HookRequest) (*hook.HookResponse, error) {
			return &hook.HookResponse{
				Action: "continue",
				Meta:   map[string]any{"hook_ran": true},
			}, nil
		}),
	)
	if err != nil {
		t.Fatalf("Digest repo: %v", err)
	}
	if callerCfg.CollapseCount != origCollapse {
		t.Fatalf("caller Config mutated: CollapseCount=%d, want %d", callerCfg.CollapseCount, origCollapse)
	}
	if res.Meta["ticket"] != "PLAT-42" || res.Meta["hook_ran"] != true {
		t.Fatalf("unexpected Meta: %+v", res.Meta)
	}
	foundCustom := false
	for _, a := range res.Digest.Anomalies {
		if a.Code == "CUSTOM_GO_RULE" {
			foundCustom = true
		}
	}
	if !foundCustom {
		t.Fatalf("expected CUSTOM_GO_RULE anomaly, got %+v", res.Digest.Anomalies)
	}
}

func TestDigestConfigLoadersAndHookRunner(t *testing.T) {
	t.Run("WithConfigFile", func(t *testing.T) {
		res, err := anydiff.Digest(context.Background(), anydiff.ModeRepo,
			anydiff.WithInputPath("../../testdata/repo/version_drift_and_major.diff"),
			anydiff.WithConfigFile("../../rules/repo.yaml"),
		)
		if err != nil {
			t.Fatalf("Digest with config file: %v", err)
		}
		if res.Digest == nil {
			t.Fatal("expected non-nil digest")
		}
	})

	t.Run("WithConfigBytes", func(t *testing.T) {
		cfgYAML := []byte("anomalies:\n  disabled:\n    - REPO_MAJOR_VERSION_BUMP\n")
		res, err := anydiff.Digest(context.Background(), anydiff.ModeRepo,
			anydiff.WithInputPath("../../testdata/repo/version_drift_and_major.diff"),
			anydiff.WithConfigBytes(cfgYAML),
		)
		if err != nil {
			t.Fatalf("Digest with config bytes: %v", err)
		}
		for _, a := range res.Digest.Anomalies {
			if a.Code == model.AnomalyRepoMajorVersionBump {
				t.Fatalf("expected REPO_MAJOR_VERSION_BUMP to be disabled")
			}
		}
	})

	t.Run("WithHookRunner and WithHookPolicy warn", func(t *testing.T) {
		var stderr bytes.Buffer
		runner := hook.NewRunner(&stderr)
		res, err := anydiff.Digest(context.Background(), anydiff.ModeRepo,
			anydiff.WithInputBytes([]byte("")),
			anydiff.WithHookRunner(runner),
			anydiff.WithHookPolicy(hook.StagePostClassify, "warn-hook", "warn", func(_ context.Context, _ *hook.HookRequest) (*hook.HookResponse, error) {
				return &hook.HookResponse{Action: "bogus"}, nil
			}),
		)
		if err != nil {
			t.Fatalf("unexpected error with warn policy: %v", err)
		}
		if res.Digest.HasChanges {
			t.Fatal("expected HasChanges=false on empty diff")
		}
		if !strings.Contains(stderr.String(), "warn-hook") {
			t.Fatalf("expected warning on stderr, got %q", stderr.String())
		}
	})
}

func TestDigestValidationErrors(t *testing.T) {
	cases := []struct {
		name    string
		mode    anydiff.Mode
		opts    []anydiff.Option
		wantSub string
	}{
		{
			name:    "empty mode",
			mode:    "",
			opts:    []anydiff.Option{anydiff.WithInputBytes([]byte("{}"))},
			wantSub: "mode is required",
		},
		{
			name:    "unknown mode",
			mode:    "pulumi",
			opts:    []anydiff.Option{anydiff.WithInputBytes([]byte("{}"))},
			wantSub: "unsupported mode",
		},
		{
			name:    "missing input",
			mode:    anydiff.ModeTerraform,
			opts:    nil,
			wantSub: "input is required",
		},
		{
			name:    "base input on non-k8s",
			mode:    anydiff.ModeTerraform,
			opts:    []anydiff.Option{anydiff.WithInputBytes([]byte("{}")), anydiff.WithBaseBytes([]byte("{}"))},
			wantSub: "only supported for kubernetes",
		},
		{
			name:    "invalid format",
			mode:    anydiff.ModeRepo,
			opts:    []anydiff.Option{anydiff.WithInputBytes([]byte("")), anydiff.WithFormat("xml")},
			wantSub: "unsupported format",
		},
		{
			name:    "invalid fail-on",
			mode:    anydiff.ModeRepo,
			opts:    []anydiff.Option{anydiff.WithInputBytes([]byte("")), anydiff.WithFailOn("BOGUS")},
			wantSub: "invalid fail-on severity",
		},
		{
			name:    "negative collapse threshold",
			mode:    anydiff.ModeRepo,
			opts:    []anydiff.Option{anydiff.WithInputBytes([]byte("")), anydiff.WithCollapseThreshold(-1)},
			wantSub: "collapse-threshold",
		},
		{
			name:    "negative max-diff-bytes",
			mode:    anydiff.ModeRepo,
			opts:    []anydiff.Option{anydiff.WithInputBytes([]byte("")), anydiff.WithMaxDiffBytes(-1)},
			wantSub: "max-diff-bytes",
		},
		{
			name:    "negative max-output-bytes",
			mode:    anydiff.ModeRepo,
			opts:    []anydiff.Option{anydiff.WithInputBytes([]byte("")), anydiff.WithMaxOutputBytes(-1)},
			wantSub: "max-output-bytes",
		},
		{
			name:    "nil input reader",
			mode:    anydiff.ModeTerraform,
			opts:    []anydiff.Option{anydiff.WithInputReader(nil)},
			wantSub: "input reader is nil",
		},
		{
			name:    "empty input path",
			mode:    anydiff.ModeRepo,
			opts:    []anydiff.Option{anydiff.WithInputPath("")},
			wantSub: "input path is empty",
		},
		{
			name:    "nil base reader",
			mode:    anydiff.ModeKubernetes,
			opts:    []anydiff.Option{anydiff.WithInputPath("../../testdata/k8s/diff_head.yaml"), anydiff.WithBaseReader(nil)},
			wantSub: "base reader is nil",
		},
		{
			name:    "empty config path",
			mode:    anydiff.ModeRepo,
			opts:    []anydiff.Option{anydiff.WithInputBytes([]byte("")), anydiff.WithConfigFile("")},
			wantSub: "config file path is empty",
		},
		{
			name:    "invalid inline hook stage",
			mode:    anydiff.ModeRepo,
			opts:    []anydiff.Option{anydiff.WithInputBytes([]byte("")), anydiff.WithHook("unknown_stage", "bad", func(context.Context, *hook.HookRequest) (*hook.HookResponse, error) { return nil, nil })},
			wantSub: "invalid hook stage",
		},
		{
			name:    "nil inline hook func",
			mode:    anydiff.ModeRepo,
			opts:    []anydiff.Option{anydiff.WithInputBytes([]byte("")), anydiff.WithHook(hook.StagePostClassify, "nil-fn", nil)},
			wantSub: "hook function is nil",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := anydiff.Digest(context.Background(), tc.mode, tc.opts...)
			if err == nil || !strings.Contains(err.Error(), tc.wantSub) {
				t.Fatalf("got err=%v, want substring %q", err, tc.wantSub)
			}
		})
	}
}

func TestRenderStandalone(t *testing.T) {
	res, err := anydiff.Digest(context.Background(), anydiff.ModeTerraform,
		anydiff.WithInputPath("../../testdata/terraform/import_and_forget.json"),
	)
	if err != nil {
		t.Fatalf("Digest: %v", err)
	}

	md, truncated, err := anydiff.Render(res.Digest, anydiff.FormatMarkdown, 0)
	if err != nil {
		t.Fatalf("Render markdown: %v", err)
	}
	if truncated || !strings.Contains(string(md), "# anydiff Summary (terraform)") {
		t.Fatalf("unexpected markdown render: truncated=%v output=%s", truncated, string(md))
	}

	if _, _, err := anydiff.Render(res.Digest, "yaml", 0); err == nil {
		t.Fatal("expected error for unsupported format")
	}
	if _, _, err := anydiff.Render(res.Digest, anydiff.FormatJSON, -5); err == nil {
		t.Fatal("expected error for negative maxOutputBytes")
	}
}

func anomalyCodes(d *model.Digest) map[string]model.Anomaly {
	out := make(map[string]model.Anomaly, len(d.Anomalies))
	for _, a := range d.Anomalies {
		out[a.Code] = a
	}
	return out
}

func TestRulesDoNotLeakAcrossRuns(t *testing.T) {
	ruleCfg := []byte(`
rules:
  - name: always
    when: "true"
    code: LEAK_CHECK
    severity: LOW
    summary: always fires
`)
	planPath := "../../testdata/terraform/import_and_forget.json"

	first, err := anydiff.Digest(context.Background(), anydiff.ModeTerraform,
		anydiff.WithInputPath(planPath),
		anydiff.WithConfigBytes(ruleCfg),
	)
	if err != nil {
		t.Fatalf("Digest with rule: %v", err)
	}
	if _, ok := anomalyCodes(first.Digest)["LEAK_CHECK"]; !ok {
		t.Fatalf("expected LEAK_CHECK on first run, got %+v", first.Digest.Anomalies)
	}
	if first.Digest.AnomalyGlossary["LEAK_CHECK"].Source != "rule:always" {
		t.Fatalf("unexpected glossary entry: %+v", first.Digest.AnomalyGlossary["LEAK_CHECK"])
	}

	second, err := anydiff.Digest(context.Background(), anydiff.ModeTerraform,
		anydiff.WithInputPath(planPath),
	)
	if err != nil {
		t.Fatalf("Digest without rule: %v", err)
	}
	if _, ok := anomalyCodes(second.Digest)["LEAK_CHECK"]; ok {
		t.Fatal("rule from the first run leaked into the second run")
	}
	if _, ok := second.Digest.AnomalyGlossary["LEAK_CHECK"]; ok {
		t.Fatal("rule glossary from the first run leaked into the second run")
	}
}

func TestBuiltinDetectorsFalseRunsOnlyRules(t *testing.T) {
	snapshot := "../../testdata/k8s/snapshot_risks.yaml"

	baseline, err := anydiff.Digest(context.Background(), anydiff.ModeKubernetes, anydiff.WithInputPath(snapshot))
	if err != nil {
		t.Fatalf("baseline Digest: %v", err)
	}
	builtinFired := false
	for _, a := range baseline.Digest.Anomalies {
		if strings.HasPrefix(a.Code, "K8S_") {
			builtinFired = true
		}
	}
	if !builtinFired {
		t.Fatalf("fixture no longer fires K8S_* built-ins: %+v", baseline.Digest.Anomalies)
	}

	res, err := anydiff.Digest(context.Background(), anydiff.ModeKubernetes,
		anydiff.WithInputPath(snapshot),
		anydiff.WithConfigBytes([]byte(`
builtin_detectors: false
rules:
  - name: only-rule
    adapter: k8s
    when: "true"
    code: ONLY_RULE
    severity: MEDIUM
    summary: only rule
`)),
	)
	if err != nil {
		t.Fatalf("Digest: %v", err)
	}
	if len(res.Digest.Anomalies) != 1 || res.Digest.Anomalies[0].Code != "ONLY_RULE" {
		t.Fatalf("expected only ONLY_RULE, got %+v", res.Digest.Anomalies)
	}
}

func TestRulePolicyOverrides(t *testing.T) {
	res, err := anydiff.Digest(context.Background(), anydiff.ModeTerraform,
		anydiff.WithInputPath("../../testdata/terraform/import_and_forget.json"),
		anydiff.WithConfigBytes([]byte(`
anomalies:
  disabled: [RULE_A]
  severity_overrides:
    RULE_B: LOW
rules:
  - name: a
    when: "true"
    code: RULE_A
    severity: HIGH
    summary: rule a
  - name: b
    when: "true"
    code: RULE_B
    severity: CRITICAL
    summary: rule b
`)),
	)
	if err != nil {
		t.Fatalf("Digest: %v", err)
	}
	codes := anomalyCodes(res.Digest)
	if _, ok := codes["RULE_A"]; ok {
		t.Fatal("RULE_A should be removed by anomalies.disabled")
	}
	b, ok := codes["RULE_B"]
	if !ok || b.Severity != model.SeverityLow {
		t.Fatalf("RULE_B severity override not applied: %+v", res.Digest.Anomalies)
	}
}

func TestRuleAnomalyProtectsFromCollapse(t *testing.T) {
	var rcs []string
	for i := 0; i < 6; i++ {
		rcs = append(rcs, fmt.Sprintf(`{
      "address": "module.app.aws_instance.web[%d]",
      "module_address": "module.app",
      "mode": "managed",
      "type": "aws_instance",
      "name": "web",
      "index": %d,
      "change": {"actions": ["create"], "before": null, "after": {"instance_type": "t3.micro"}}
    }`, i, i))
	}
	plan := []byte(`{
  "format_version": "1.2",
  "terraform_version": "1.9.8",
  "prior_state": {"format_version": "1.0", "values": {"root_module": {"child_modules": [{"address": "module.app"}]}}},
  "resource_changes": [` + strings.Join(rcs, ",") + `]
}`)
	baseCfg := `
thresholds:
  collapse_count: 5
`
	additions := func(cfgYAML string) []model.ModuleAddition {
		t.Helper()
		res, err := anydiff.Digest(context.Background(), anydiff.ModeTerraform,
			anydiff.WithInputBytes(plan),
			anydiff.WithConfigBytes([]byte(cfgYAML)),
		)
		if err != nil {
			t.Fatalf("Digest: %v", err)
		}
		return model.TerraformChangesFromDigest(res.Digest).Creations.ExistingModuleAdditions
	}

	if got := additions(baseCfg); len(got) != 1 || !got[0].Collapsed || got[0].Count != 6 {
		t.Fatalf("control: expected all 6 creates collapsed, got %+v", got)
	}

	got := additions(baseCfg + `
rules:
  - name: flag-web0
    when: "true"
    code: FLAG_WEB0
    severity: MEDIUM
    address: "module.app.aws_instance.web[0]"
    summary: web[0] flagged
`)
	if len(got) != 2 {
		t.Fatalf("expected 1 collapsed group + protected web[0], got %+v", got)
	}
	protected := false
	for _, a := range got {
		if !a.Collapsed && a.Address == "module.app.aws_instance.web[0]" {
			protected = true
		}
		if a.Collapsed && a.Count != 5 {
			t.Fatalf("expected collapsed count 5, got %+v", a)
		}
	}
	if !protected {
		t.Fatalf("web[0] was collapsed despite rule anomaly: %+v", got)
	}
}

func TestRulesSeeHasChangesMetaContextAndRespectFilter(t *testing.T) {
	cfgYAML := []byte(`
rules:
  - name: in-scope
    adapter: repo
    when: 'data.digest.has_changes && meta.ticket == "PLAT-7" && context.adapter == "repo"'
    code: RULE_IN_SCOPE
    severity: HIGH
    address: go.mod
    summary: in scope of --filter
  - name: out-of-scope
    adapter: repo
    when: 'data.digest.has_changes && meta.ticket == "PLAT-7" && context.adapter == "repo"'
    code: RULE_OUT_OF_SCOPE
    severity: HIGH
    address: Dockerfile
    summary: outside --filter
`)
	res, err := anydiff.Digest(context.Background(), anydiff.ModeRepo,
		anydiff.WithInputPath("../../testdata/repo/version_drift_and_major.diff"),
		anydiff.WithConfigBytes(cfgYAML),
		anydiff.WithHookMeta(map[string]any{"ticket": "PLAT-7"}),
		anydiff.WithFilter("go.mod"),
	)
	if err != nil {
		t.Fatalf("Digest: %v", err)
	}
	codes := anomalyCodes(res.Digest)
	if _, ok := codes["RULE_IN_SCOPE"]; !ok {
		t.Fatalf("expected RULE_IN_SCOPE (rule saw has_changes=true, meta, context.adapter), got %+v", res.Digest.Anomalies)
	}
	if _, ok := codes["RULE_OUT_OF_SCOPE"]; ok {
		t.Fatalf("expected RULE_OUT_OF_SCOPE removed by --filter, got %+v", res.Digest.Anomalies)
	}
	if !res.Digest.HasChanges {
		t.Fatal("expected final digest has_changes=true")
	}
}

func TestWithConfigValidatesCodeBuiltRules(t *testing.T) {
	cfg := config.Default()
	cfg.Rules = []config.RuleConfig{{Name: "bad", When: "true", Severity: model.SeverityHigh, Summary: "missing code"}}
	_, err := anydiff.Digest(context.Background(), anydiff.ModeRepo,
		anydiff.WithInputBytes([]byte("")),
		anydiff.WithConfig(cfg),
	)
	if err == nil || !strings.Contains(err.Error(), "rules[0] (bad)") {
		t.Fatalf("expected rule validation error, got %v", err)
	}
}

func TestBrokenRuleWarnsByDefaultAndRulesFailFastKeyAborts(t *testing.T) {
	const rules = `
rules:
  - name: broken
    adapter: tf
    when: "any("
    code: BROKEN
    severity: low
    summary: s
  - name: fine
    adapter: tf
    when: "true"
    code: fine_rule
    severity: low
    summary: s
`
	plan := "../../testdata/terraform/import_and_forget.json"

	var stderr bytes.Buffer
	res, err := anydiff.Digest(context.Background(), anydiff.ModeTerraform,
		anydiff.WithInputPath(plan),
		anydiff.WithConfigBytes([]byte(rules)),
		anydiff.WithHookStderr(&stderr),
	)
	if err != nil {
		t.Fatalf("default mode must not abort on a broken rule: %v", err)
	}
	if !strings.Contains(stderr.String(), `anydiff: rule "broken": `) {
		t.Fatalf("broken rule not reported, stderr=%q", stderr.String())
	}
	if !strings.Contains(string(res.Output), "FINE_RULE") {
		t.Fatalf("other rules must still run, output=%s", res.Output)
	}

	_, err = anydiff.Digest(context.Background(), anydiff.ModeTerraform,
		anydiff.WithInputPath(plan),
		anydiff.WithConfigBytes([]byte("rules_fail_fast: true\n"+rules)),
		anydiff.WithHookStderr(&stderr),
	)
	var pe *model.RuleProblemError
	if !errors.As(err, &pe) || len(pe.Problems) != 1 || pe.Problems[0].Rule != "broken" {
		t.Fatalf("rules_fail_fast: true must abort on a broken rule with a *model.RuleProblemError, got %v", err)
	}
}

// typoRules holds the three silent-typo rules from the rule-safety design plus
// one valid rule that must keep firing.
const typoRules = `
rules:
  - name: typo-coalesce
    adapter: tf
    when: 'any(data.digest.changes.updatez ?? [], {true})'
    code: TYPO_COALESCE
    severity: low
    summary: s
  - name: typo-predicate
    adapter: tf
    when: 'any(data.digest.changes.updates, {.typ == "aws_s3_bucket"})'
    code: TYPO_PREDICATE
    severity: low
    summary: s
  - name: typo-bare
    adapter: tf
    when: 'any(data.digest.changes.updatez, {true})'
    code: TYPO_BARE
    severity: low
    summary: s
  - name: always
    adapter: tf
    when: "true"
    code: TF_ALWAYS
    severity: low
    summary: s
`

const driftPlan = "../../testdata/terraform/drift_and_moves.json"

// problemLines renders problems the way the reporter writes them to stderr.
func problemLines(problems []model.RuleProblem) string {
	var b strings.Builder
	for _, p := range problems {
		fmt.Fprintf(&b, "anydiff: rule %q: %s\n", p.Rule, p.Message)
	}
	return b.String()
}

func TestDigestRuleProblemsDefault(t *testing.T) {
	var stderr bytes.Buffer
	res, err := anydiff.Digest(context.Background(), anydiff.ModeTerraform,
		anydiff.WithInputPath(driftPlan),
		anydiff.WithConfigBytes([]byte(typoRules)),
		anydiff.WithHookStderr(&stderr),
	)
	if err != nil {
		t.Fatalf("default mode must not abort on rule problems: %v", err)
	}

	for _, want := range []string{"TF_ALWAYS", "TF_OUT_OF_BAND_DRIFT"} {
		if !strings.Contains(string(res.Output), want) {
			t.Fatalf("output lost %s, output=%s", want, res.Output)
		}
	}

	type key struct{ rule, phase string }
	got := map[key]string{}
	for _, p := range res.RuleProblems {
		got[key{p.Rule, p.Phase}] = p.Message
	}
	if len(res.RuleProblems) != 4 {
		t.Fatalf("RuleProblems = %+v, want 4 (3 load, 1 detect)", res.RuleProblems)
	}
	if m := got[key{"typo-coalesce", "load"}]; !strings.HasPrefix(m, `unknown field "updatez" in data.digest.changes (known: `) {
		t.Fatalf("typo-coalesce load = %q", m)
	}
	if m := got[key{"typo-predicate", "load"}]; !strings.HasPrefix(m, `unknown field "typ" in data.digest.changes.updates[] (known: `) {
		t.Fatalf("typo-predicate load = %q", m)
	}
	if m := got[key{"typo-bare", "load"}]; !strings.HasPrefix(m, `unknown field "updatez" in data.digest.changes (known: `) {
		t.Fatalf("typo-bare load = %q", m)
	}
	if m, ok := got[key{"typo-bare", "detect"}]; !ok || m == "" {
		t.Fatalf("typo-bare has no detect problem: %+v", res.RuleProblems)
	}

	if want := problemLines(res.RuleProblems); stderr.String() != want {
		t.Fatalf("stderr =\n%s\nwant the same lines as RuleProblems:\n%s", stderr.String(), want)
	}
}

func TestDigestRuleProblemsAreRecordedWithoutAStderrWriter(t *testing.T) {
	res, err := anydiff.Digest(context.Background(), anydiff.ModeTerraform,
		anydiff.WithInputPath(driftPlan),
		anydiff.WithConfigBytes([]byte(typoRules)),
	)
	if err != nil {
		t.Fatalf("Digest: %v", err)
	}
	if len(res.RuleProblems) != 4 {
		t.Fatalf("RuleProblems = %+v, want 4", res.RuleProblems)
	}
}

func TestDigestWithoutRulesHasNoRuleProblems(t *testing.T) {
	res, err := anydiff.Digest(context.Background(), anydiff.ModeTerraform, anydiff.WithInputPath(driftPlan))
	if err != nil {
		t.Fatalf("Digest: %v", err)
	}
	if len(res.RuleProblems) != 0 {
		t.Fatalf("RuleProblems = %+v, want none", res.RuleProblems)
	}
}

func TestDigestRuleProblemsFailFast(t *testing.T) {
	cases := []struct {
		name string
		yaml string
		opts []anydiff.Option
	}{
		{"option", typoRules, []anydiff.Option{anydiff.WithFailFast(true)}},
		{"config key", "rules_fail_fast: true\n" + typoRules, nil},
		{"option cannot turn the config key off", "rules_fail_fast: true\n" + typoRules, []anydiff.Option{anydiff.WithFailFast(false)}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var stderr bytes.Buffer
			opts := append([]anydiff.Option{
				anydiff.WithInputPath(driftPlan),
				anydiff.WithConfigBytes([]byte(tc.yaml)),
				anydiff.WithHookStderr(&stderr),
			}, tc.opts...)

			res, err := anydiff.Digest(context.Background(), anydiff.ModeTerraform, opts...)
			if err == nil || res != nil {
				t.Fatalf("res=%v err=%v, want an error and no result", res, err)
			}

			var pe *model.RuleProblemError
			if !errors.As(err, &pe) {
				t.Fatalf("err = %v (%T), want a *model.RuleProblemError", err, err)
			}
			// Every load problem is reported before the run stops.
			if len(pe.Problems) != 3 {
				t.Fatalf("error carries %+v, want the 3 load problems", pe.Problems)
			}
			found := false
			for _, p := range pe.Problems {
				found = found || (p.Phase == "load" && strings.Contains(p.Message, "updatez"))
			}
			if !found {
				t.Fatalf("no problem mentions updatez: %+v", pe.Problems)
			}

			// Each problem is written exactly once, and the returned error does
			// not repeat it.
			if want := problemLines(pe.Problems); stderr.String() != want {
				t.Fatalf("stderr =\n%s\nwant:\n%s", stderr.String(), want)
			}
			if strings.Contains(err.Error(), "updatez") || strings.Contains(err.Error(), "unknown field") {
				t.Fatalf("error repeats the problem text: %q", err)
			}
			// Fail-fast made every problem fatal; the first one is named.
			if want := `rule "typo-coalesce" stopped the run (fail-fast); 3 rule problems reported`; err.Error() != want {
				t.Fatalf("error = %q, want %q", err, want)
			}
			if pe.Cause != model.RuleProblemCauseFailFast {
				t.Fatalf("Cause = %q, want %q", pe.Cause, model.RuleProblemCauseFailFast)
			}
			for _, p := range pe.Problems {
				if !p.Fatal {
					t.Fatalf("problem %+v is not marked fatal under fail-fast", p)
				}
			}
		})
	}
}

func TestDigestDetectTimeRuleProblemStopsWithTypedError(t *testing.T) {
	// meta is free-form, so the field check lets .missing through; at run time it
	// is nil and any() rejects it.
	const rules = `
rules:
  - name: needs-updates
    adapter: tf
    when: 'any(meta.missing, {true})'
    on_error: fail
    code: NEEDS_UPDATES
    severity: low
    summary: s
`
	var stderr bytes.Buffer
	_, err := anydiff.Digest(context.Background(), anydiff.ModeTerraform,
		anydiff.WithInputPath("../../testdata/terraform/import_and_forget.json"),
		anydiff.WithConfigBytes([]byte(rules)),
		anydiff.WithHookStderr(&stderr),
	)
	var pe *model.RuleProblemError
	if !errors.As(err, &pe) || len(pe.Problems) != 1 || pe.Problems[0].Rule != "needs-updates" || pe.Problems[0].Phase != "detect" {
		t.Fatalf("err = %v, want a *model.RuleProblemError with one detect problem", err)
	}
	if want := problemLines(pe.Problems); stderr.String() != want {
		t.Fatalf("stderr = %q, want %q (each problem exactly once)", stderr.String(), want)
	}
	if strings.Contains(err.Error(), pe.Problems[0].Message) || strings.Count(err.Error(), "needs-updates") > 1 {
		t.Fatalf("error repeats the problem: %q", err)
	}
	if want := `rule "needs-updates" stopped the run (on_error: fail); 1 rule problem reported`; err.Error() != want {
		t.Fatalf("error = %q, want %q", err, want)
	}
}

// A warning-level problem counts toward the total but is not what stopped the
// run: the stop line names the rule with on_error: fail.
func TestDigestStopNamesTheOnErrorFailRuleAmongWarnings(t *testing.T) {
	const rules = `
rules:
  - name: warn-one
    adapter: tf
    when: 'data.digest.changes.updatez > 1'
    code: TF_W
    severity: low
    summary: w
  - name: rt-fail
    adapter: tf
    on_error: fail
    when: 'len(meta.nothing) > 0'
    code: TF_A
    severity: high
    summary: a
`
	var stderr bytes.Buffer
	res, err := anydiff.Digest(context.Background(), anydiff.ModeTerraform,
		anydiff.WithInputPath(driftPlan),
		anydiff.WithConfigBytes([]byte(rules)),
		anydiff.WithHookStderr(&stderr),
	)
	if err == nil || res != nil {
		t.Fatalf("res=%v err=%v, want an error and no result", res, err)
	}
	if want := `rule "rt-fail" stopped the run (on_error: fail); 3 rule problems reported`; err.Error() != want {
		t.Fatalf("error = %q, want %q", err, want)
	}
	var pe *model.RuleProblemError
	if !errors.As(err, &pe) || len(pe.Problems) != 3 {
		t.Fatalf("err = %v, want a *model.RuleProblemError carrying all 3 problems", err)
	}
	var fatal []string
	for _, p := range pe.Problems {
		if p.Fatal {
			fatal = append(fatal, p.Rule)
		}
	}
	if len(fatal) != 1 || fatal[0] != "rt-fail" {
		t.Fatalf("fatal problems = %v, want only rt-fail (%+v)", fatal, pe.Problems)
	}
	if want := problemLines(pe.Problems); stderr.String() != want {
		t.Fatalf("stderr =\n%s\nwant:\n%s", stderr.String(), want)
	}
}

func TestWithConfigCodeBuiltRuleMatchesYAML(t *testing.T) {
	plan := "../../testdata/terraform/import_and_forget.json"
	yamlRes, err := anydiff.Digest(context.Background(), anydiff.ModeTerraform,
		anydiff.WithInputPath(plan),
		anydiff.WithConfigBytes([]byte(`
rules:
  - name: sdk-parity
    adapter: tf
    when: "true"
    code: sdk_parity
    severity: medium
    summary: parity
`)),
	)
	if err != nil {
		t.Fatalf("yaml Digest: %v", err)
	}
	cfg := config.Default()
	cfg.Rules = []config.RuleConfig{{Name: "sdk-parity", Adapter: "tf", When: "true", Code: "sdk_parity", Severity: "medium", Summary: "parity"}}
	goRes, err := anydiff.Digest(context.Background(), anydiff.ModeTerraform,
		anydiff.WithInputPath(plan),
		anydiff.WithConfig(cfg),
	)
	if err != nil {
		t.Fatalf("go Digest: %v", err)
	}
	if string(goRes.Output) != string(yamlRes.Output) {
		t.Fatalf("code-built rule output differs from YAML rule output:\n--- go\n%s\n--- yaml\n%s", goRes.Output, yamlRes.Output)
	}
}

func TestHandBuiltConfigKeepsBuiltinDetectors(t *testing.T) {
	snapshot := "../../testdata/k8s/snapshot_risks.yaml"
	res, err := anydiff.Digest(context.Background(), anydiff.ModeKubernetes,
		anydiff.WithInputPath(snapshot),
		anydiff.WithConfig(&config.Config{CollapseCount: 5, MaxDiffBytes: 4096}),
	)
	if err != nil {
		t.Fatalf("Digest: %v", err)
	}
	fired := false
	for _, a := range res.Digest.Anomalies {
		if strings.HasPrefix(a.Code, "K8S_") {
			fired = true
		}
	}
	if !fired {
		t.Fatalf("hand-built Config silently disabled built-in detectors: %+v", res.Digest.Anomalies)
	}
}

type bulkDeleteDetector struct{ seenPrior []string }

func (*bulkDeleteDetector) Name() string { return "bulk-delete" }

func (*bulkDeleteDetector) Descriptors() []model.AnomalyDescriptor {
	return []model.AnomalyDescriptor{{
		Code: "TEAM_BULK_DELETE", Title: "Bulk Delete (Team Term)", Description: "Our team's wording.",
		DefaultSeverity: model.SeverityHigh,
	}}
}

func (d *bulkDeleteDetector) Detect(ctx *detector.DetectContext) ([]model.Anomaly, error) {
	for _, a := range ctx.Anomalies {
		d.seenPrior = append(d.seenPrior, a.Code)
	}
	if ctx.Digest.Stats["delete"] < 1 {
		return nil, nil
	}
	return []model.Anomaly{{
		Code: "TEAM_BULK_DELETE", Severity: model.SeverityHigh, Address: "plan",
		Summary: "Plan deletes resources.", Recommendation: "Confirm with the owning team.",
	}}, nil
}

func TestWithDetectorRunsAfterBuiltinsAndRules(t *testing.T) {
	det := &bulkDeleteDetector{}
	res, err := anydiff.Digest(context.Background(), anydiff.ModeTerraform,
		anydiff.WithInputPath("../../testdata/terraform/import_and_forget.json"),
		anydiff.WithConfigBytes([]byte(`
rules:
  - name: yaml-first
    adapter: tf
    when: "true"
    code: YAML_FIRST
    severity: LOW
    summary: yaml rule
`)),
		anydiff.WithDetector(det),
	)
	if err != nil {
		t.Fatalf("Digest: %v", err)
	}
	var found *model.Anomaly
	for i, a := range res.Digest.Anomalies {
		if a.Code == "TEAM_BULK_DELETE" {
			found = &res.Digest.Anomalies[i]
		}
	}
	if found == nil {
		t.Fatalf("SDK detector anomaly missing: %+v", res.Digest.Anomalies)
	}
	desc, ok := res.Digest.AnomalyGlossary["TEAM_BULK_DELETE"]
	if !ok || desc.Source != "rule:bulk-delete" || desc.Title != "Bulk Delete (Team Term)" {
		t.Fatalf("glossary entry = %+v (ok=%v)", desc, ok)
	}
	prior := strings.Join(det.seenPrior, ",")
	if !strings.Contains(prior, "YAML_FIRST") || !strings.Contains(prior, "TF_DESTRUCTIVE_STATEFUL_CHANGE") {
		t.Fatalf("SDK detector should see built-in and YAML rule findings, saw %s", prior)
	}
}

func TestWithDetectorHonoursPolicy(t *testing.T) {
	res, err := anydiff.Digest(context.Background(), anydiff.ModeTerraform,
		anydiff.WithInputPath("../../testdata/terraform/import_and_forget.json"),
		anydiff.WithConfigBytes([]byte("anomalies:\n  severity_overrides:\n    TEAM_BULK_DELETE: LOW\n")),
		anydiff.WithDetector(&bulkDeleteDetector{}),
	)
	if err != nil {
		t.Fatalf("Digest: %v", err)
	}
	for _, a := range res.Digest.Anomalies {
		if a.Code == "TEAM_BULK_DELETE" && a.Severity != model.SeverityLow {
			t.Fatalf("severity override not applied: %+v", a)
		}
	}
}

func TestWithDetectorValidation(t *testing.T) {
	cases := map[string][]anydiff.Option{
		"nil detector":  {anydiff.WithDetector(nil)},
		"empty name":    {anydiff.WithDetector(&namedDetector{name: " "})},
		"duplicate sdk": {anydiff.WithDetector(&bulkDeleteDetector{}), anydiff.WithDetector(&bulkDeleteDetector{})},
		"clashes with yaml rule": {
			anydiff.WithConfigBytes([]byte("rules:\n  - name: bulk-delete\n    when: \"true\"\n    code: X\n    severity: LOW\n    summary: s\n")),
			anydiff.WithDetector(&bulkDeleteDetector{}),
		},
	}
	for name, opts := range cases {
		t.Run(name, func(t *testing.T) {
			opts = append([]anydiff.Option{anydiff.WithInputBytes([]byte(""))}, opts...)
			if _, err := anydiff.Digest(context.Background(), anydiff.ModeRepo, opts...); err == nil {
				t.Fatalf("expected validation error")
			}
		})
	}
}

type namedDetector struct{ name string }

func (n *namedDetector) Name() string                                          { return n.name }
func (*namedDetector) Descriptors() []model.AnomalyDescriptor                  { return nil }
func (*namedDetector) Detect(*detector.DetectContext) ([]model.Anomaly, error) { return nil, nil }

func TestDigestTableFormat(t *testing.T) {
	fixture := "../../testdata/terraform/import_and_forget.json"
	res, err := anydiff.Digest(context.Background(), anydiff.ModeTerraform,
		anydiff.WithInputPath(fixture),
		anydiff.WithFormat(anydiff.FormatTable),
	)
	if err != nil {
		t.Fatalf("Digest table: %v", err)
	}
	if !strings.Contains(string(res.Output), "CHANGES DETECTED") {
		t.Fatalf("expected table output, got:\n%s", res.Output)
	}
	if bytes.Contains(res.Output, []byte("\x1b")) {
		t.Fatalf("expected plain table output by default, got:\n%q", res.Output)
	}

	colored, err := anydiff.Digest(context.Background(), anydiff.ModeTerraform,
		anydiff.WithInputPath(fixture),
		anydiff.WithFormat(anydiff.FormatTable),
		anydiff.WithColor(true),
	)
	if err != nil {
		t.Fatalf("Digest table with colour: %v", err)
	}
	if !bytes.Contains(colored.Output, []byte("\x1b[")) {
		t.Fatalf("expected escape sequences with WithColor(true), got:\n%s", colored.Output)
	}

	out, _, err := anydiff.Render(res.Digest, anydiff.FormatTable, 0)
	if err != nil {
		t.Fatalf("Render table: %v", err)
	}
	if bytes.Contains(out, []byte("\x1b")) || !strings.Contains(string(out), "CHANGES DETECTED") {
		t.Fatalf("expected plain table from Render, got:\n%q", out)
	}
}

func TestUnsupportedFormatListsTable(t *testing.T) {
	_, err := anydiff.Digest(context.Background(), anydiff.ModeRepo,
		anydiff.WithInputBytes([]byte("")), anydiff.WithFormat("xml"))
	if err == nil || !strings.Contains(err.Error(), "(supported: json, markdown, table, sarif)") {
		t.Fatalf("expected supported-format list in error, got %v", err)
	}
}

const makefileDiff = `diff --git a/Makefile b/Makefile
index 1111111..2222222 100644
--- a/Makefile
+++ b/Makefile
@@ -1,3 +1,3 @@
 all:
-	go build ./...
+	go build -trimpath ./...
 
`

func TestDigestSARIFFormat(t *testing.T) {
	res, err := anydiff.Digest(context.Background(), anydiff.ModeRepo,
		anydiff.WithInputBytes([]byte(makefileDiff)),
		anydiff.WithFormat(anydiff.FormatSARIF),
	)
	if err != nil {
		t.Fatalf("Digest sarif: %v", err)
	}

	var log struct {
		Version string `json:"version"`
		Runs    []struct {
			Results []struct {
				RuleID string `json:"ruleId"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(res.Output, &log); err != nil {
		t.Fatalf("SARIF output is not valid JSON: %v\n%s", err, res.Output)
	}
	if log.Version != "2.1.0" {
		t.Fatalf("version = %q, want 2.1.0", log.Version)
	}
	if len(log.Runs) != 1 {
		t.Fatalf("expected 1 run, got %d", len(log.Runs))
	}
	found := false
	for _, r := range log.Runs[0].Results {
		if r.RuleID == "REPO_SENSITIVE_FILE_MODIFIED" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected a REPO_SENSITIVE_FILE_MODIFIED result, got %+v", log.Runs[0].Results)
	}

	out, _, err := anydiff.Render(res.Digest, anydiff.FormatSARIF, 0)
	if err != nil {
		t.Fatalf("Render sarif: %v", err)
	}
	if !bytes.Equal(out, res.Output) {
		t.Fatalf("Render output differs from Digest output")
	}
}
