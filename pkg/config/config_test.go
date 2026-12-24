package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ardikabs/anydiff/pkg/model"
)

func TestClassifyRiskTierAndGlob(t *testing.T) {
	cfg := Default()

	cases := []struct {
		resType string
		want    model.RiskTier
	}{
		{"aws_db_instance", model.RiskTierStateful},
		{"aws_s3_bucket", model.RiskTierStateful},
		{"aws_kms_key", model.RiskTierStateful},
		{"google_sql_database_instance", model.RiskTierStateful},
		{"azurerm_mssql_database", model.RiskTierStateful},
		{"kubernetes_persistent_volume_claim", model.RiskTierStateful},
		{"aws_iam_role_policy", model.RiskTierSecurity},
		{"aws_security_group_rule", model.RiskTierSecurity},
		{"vault_policy", model.RiskTierSecurity},
		{"aws_subnet", model.RiskTierNetwork},
		{"aws_route_table", model.RiskTierNetwork},
		{"google_compute_network", model.RiskTierNetwork},
		{"aws_instance", model.RiskTierStandard},
	}

	for _, tc := range cases {
		if got := cfg.ClassifyRiskTier(tc.resType); got != tc.want {
			t.Errorf("ClassifyRiskTier(%q) = %s, want %s", tc.resType, got, tc.want)
		}
	}

	if !cfg.IsStandaloneAllowlisted("random_id", "random_id.suffix") {
		t.Fatal("expected random_id to be allowlisted")
	}
	if !cfg.IsStandaloneAllowlisted("null_resource", "null_resource.hook") {
		t.Fatal("expected null_resource. prefix to be allowlisted")
	}
	if cfg.IsStandaloneAllowlisted("aws_s3_bucket", "aws_s3_bucket.adhoc") {
		t.Fatal("did not expect aws_s3_bucket to be allowlisted")
	}
}

func TestLoadBytesExtendMergeSemanticsAndOverrides(t *testing.T) {
	yamlCfg := `
replace_defaults: false
thresholds:
  count_shift_similarity: 0.80
  collapse_count: 3
  max_output_bytes: 0
anomalies:
  disabled:
    - TF_STANDALONE_RESOURCE_CHANGE
  severity_overrides:
    TF_STANDALONE_NEW_RESOURCE: CRITICAL
identity_fields:
  - custom_uid
  - name
standalone_allowlist:
  resource_types:
    - custom_ephemeral
  address_prefixes:
    - custom_helper.
risk_tiers:
  stateful:
    - custom_database
  security:
    - custom_iam_*
  network:
    - custom_vpc
`
	cfg, err := LoadBytes([]byte(yamlCfg))
	if err != nil {
		t.Fatalf("LoadBytes: %v", err)
	}

	if cfg.CountShiftSimilarity != 0.80 || cfg.UnmappedRenameSimilarity != 0.75 {
		t.Fatalf("unexpected thresholds: shift=%v rename=%v", cfg.CountShiftSimilarity, cfg.UnmappedRenameSimilarity)
	}
	if cfg.CollapseCount != 3 || cfg.MaxDiffBytes != 4096 || cfg.MaxOutputBytes != 0 {
		t.Fatalf("unexpected collapse/bytes thresholds: %+v", cfg)
	}
	if !cfg.DisabledAnomalies[model.AnomalyStandaloneResourceChange] {
		t.Fatal("expected TF_STANDALONE_RESOURCE_CHANGE disabled")
	}
	if cfg.SeverityOverrides[model.AnomalyStandaloneNewResource] != model.SeverityCritical {
		t.Fatalf("unexpected severity override: %+v", cfg.SeverityOverrides)
	}

	// Built-in defaults must still be preserved when replace_defaults=false.
	if cfg.ClassifyRiskTier("aws_db_instance") != model.RiskTierStateful {
		t.Fatal("expected built-in stateful aws_db_instance preserved")
	}
	if cfg.ClassifyRiskTier("custom_database") != model.RiskTierStateful {
		t.Fatal("expected custom_database classified STATEFUL")
	}
	if cfg.ClassifyRiskTier("custom_iam_role") != model.RiskTierSecurity {
		t.Fatal("expected custom_iam_role classified SECURITY")
	}
	if cfg.ClassifyRiskTier("custom_vpc") != model.RiskTierNetwork {
		t.Fatal("expected custom_vpc classified NETWORK")
	}
	if !cfg.IsStandaloneAllowlisted("random_id", "random_id.x") || !cfg.IsStandaloneAllowlisted("custom_ephemeral", "custom_ephemeral.y") {
		t.Fatal("expected extended standalone allowlist")
	}

	// Verify deduplication of "name" in identity_fields.
	nameCount := 0
	for _, f := range cfg.IdentityFields {
		if f == "name" {
			nameCount++
		}
	}
	if nameCount != 1 {
		t.Fatalf("expected deduplicated 'name' in identity_fields, got %v", cfg.IdentityFields)
	}
}

func TestLoadBytesReplaceDefaultsAndValidationErrors(t *testing.T) {
	replaceYAML := `
replace_defaults: true
identity_fields:
  - only_field
risk_tiers:
  stateful:
    - only_db
`
	cfg, err := LoadBytes([]byte(replaceYAML))
	if err != nil {
		t.Fatalf("LoadBytes replace_defaults: %v", err)
	}
	if len(cfg.IdentityFields) != 1 || cfg.IdentityFields[0] != "only_field" {
		t.Fatalf("expected identity_fields replaced, got %v", cfg.IdentityFields)
	}
	if cfg.ClassifyRiskTier("aws_s3_bucket") != model.RiskTierStandard {
		t.Fatal("expected built-in aws_s3_bucket dropped when replace_defaults=true")
	}
	if cfg.ClassifyRiskTier("only_db") != model.RiskTierStateful {
		t.Fatal("expected only_db classified STATEFUL")
	}

	badYAML := []string{
		"thresholds:\n  count_shift_similarity: 1.5\n",
		"thresholds:\n  collapse_count: -1\n",
		"anomalies:\n  severity_overrides:\n    TF_STANDALONE_NEW_RESOURCE: EXTREME\n",
		"thresholds: [invalid",
	}
	for _, raw := range badYAML {
		if _, err := LoadBytes([]byte(raw)); err == nil {
			t.Fatalf("expected error for invalid config %q", raw)
		}
	}

	// Verify LoadFile works on disk.
	tmp := filepath.Join(t.TempDir(), ".anydiff.yaml")
	if err := os.WriteFile(tmp, []byte("thresholds:\n  collapse_count: 8\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadFile(tmp)
	if err != nil || loaded.CollapseCount != 8 {
		t.Fatalf("LoadFile failed: cfg=%+v err=%v", loaded, err)
	}
}

func TestLoadBytesHooksConfigAndValidation(t *testing.T) {
	hooksYAML := `
hooks:
  post_classify:
    - name: flag-unpinned
      adapter: tf
      type: expr
      when: 'any(data.digest.changes.creations.fresh_modules, {.source startsWith "git::"})'
      action: abort
      message: "unpinned git module"
      set_meta:
        checked: true
    - name: external-check
      type: exec
      command: ["python3", "check.py"]
      timeout: 3s
      on_error: warn
      env:
        MODE: strict
    - name: k8s-check
      adapter: k8s
      type: expr
      when: 'true'
`
	cfg, err := LoadBytes([]byte(hooksYAML))
	if err != nil {
		t.Fatalf("LoadBytes valid hooks: %v", err)
	}
	entries := cfg.Hooks["post_classify"]
	if len(entries) != 3 {
		t.Fatalf("expected 3 post_classify hooks, got %d", len(entries))
	}
	if entries[0].Adapter != model.AdapterTerraform || !entries[0].MatchesAdapter("tf") || entries[0].MatchesAdapter("k8s") {
		t.Fatalf("unexpected adapter matching on entries[0]: %+v", entries[0])
	}
	if entries[0].Type != "expr" || entries[0].Action != "abort" || entries[0].Message != "unpinned git module" ||
		entries[0].SetMeta["checked"] != true {
		t.Fatalf("unexpected expr hook config: %+v", entries[0])
	}
	if entries[1].Adapter != "" || !entries[1].MatchesAdapter("terraform") || !entries[1].MatchesAdapter("repo") {
		t.Fatalf("expected empty adapter hook to match all adapters: %+v", entries[1])
	}
	if entries[1].Type != "exec" || entries[1].Timeout.String() != "3s" || entries[1].OnError != "warn" || entries[1].Env["MODE"] != "strict" {
		t.Fatalf("unexpected exec hook config: %+v", entries[1])
	}
	if entries[2].Adapter != model.AdapterKubernetes || !entries[2].MatchesAdapter("kubernetes") || entries[2].MatchesAdapter("repo") {
		t.Fatalf("unexpected k8s adapter config: %+v", entries[2])
	}

	invalidHooks := []string{
		"hooks:\n  pre_redact:\n    - type: expr\n      when: 'true'\n",
		"hooks:\n  post_classify:\n    - adapter: docker\n      type: expr\n      when: 'true'\n",
		"hooks:\n  post_classify:\n    - type: wasm\n",
		"hooks:\n  post_classify:\n    - type: exec\n",
		"hooks:\n  post_classify:\n    - type: exec\n      command: [\"echo\"]\n      when: 'true'\n",
		"hooks:\n  post_classify:\n    - type: expr\n",
		"hooks:\n  post_classify:\n    - type: expr\n      when: 'true'\n      command: [\"echo\"]\n",
		"hooks:\n  post_classify:\n    - type: exec\n      command: [\"echo\"]\n      timeout: -2s\n",
		"hooks:\n  post_classify:\n    - type: exec\n      command: [\"echo\"]\n      on_error: panic\n",
		"hooks:\n  post_classify:\n    - type: expr\n      when: 'true'\n      action: halt\n",
	}
	for _, raw := range invalidHooks {
		if _, err := LoadBytes([]byte(raw)); err == nil {
			t.Fatalf("expected validation error for hook YAML:\n%s", raw)
		}
	}
}

func TestDriftConfigAndMatchers(t *testing.T) {
	def := Default()
	if !def.Drift.IgnoreUnconfigured || !def.Drift.IgnoreNullToEmpty {
		t.Fatalf("expected drift defaults IgnoreUnconfigured=true and IgnoreNullToEmpty=true, got %+v", def.Drift)
	}
	if !def.IsProviderManagedDriftAttribute("aws_db_instance", "last_restorable_time") {
		t.Fatal("expected last_restorable_time matched as provider-managed")
	}
	if !def.IsProviderManagedDriftAttribute("aws_db_instance", "latest_restorable_time") {
		t.Fatal("expected latest_restorable_time matched as provider-managed")
	}
	if !def.IsProviderManagedDriftAttribute("kubernetes_deployment", "metadata.resource_version") {
		t.Fatal("expected nested metadata.resource_version matched as provider-managed")
	}
	if def.IsProviderManagedDriftAttribute("aws_db_instance", "instance_class") {
		t.Fatal("did not expect instance_class to match provider-managed defaults")
	}
	if def.IsDriftAttributeIgnored("aws_db_instance", "last_restorable_time") {
		t.Fatal("default user ignore_attributes should be empty")
	}

	// Extend defaults (replace_defaults: false).
	extendYAML := `
drift:
  ignore_attributes:
    - desired_count
    - "*_custom_ts"
    - aws_ecs_service.task_definition
    - metadata.annotations
  provider_managed_attributes:
    - custom_computed_field
  ignore_unconfigured: false
  ignore_null_to_empty: false
`
	cfg, err := LoadBytes([]byte(extendYAML))
	if err != nil {
		t.Fatalf("LoadBytes drift extend: %v", err)
	}
	if cfg.Drift.IgnoreUnconfigured || cfg.Drift.IgnoreNullToEmpty {
		t.Fatalf("expected explicit false drift booleans honored, got %+v", cfg.Drift)
	}
	if !cfg.IsDriftAttributeIgnored("aws_ecs_service", "desired_count") ||
		!cfg.IsDriftAttributeIgnored("aws_rds_cluster", "sync_custom_ts") ||
		!cfg.IsDriftAttributeIgnored("aws_ecs_service", "task_definition") ||
		!cfg.IsDriftAttributeIgnored("kubernetes_deployment", "metadata.annotations") {
		t.Fatal("expected user drift.ignore_attributes patterns to match")
	}
	if cfg.IsDriftAttributeIgnored("aws_db_instance", "task_definition") {
		t.Fatal("resource-type-scoped pattern aws_ecs_service.task_definition must not match aws_db_instance")
	}
	if !cfg.IsProviderManagedDriftAttribute("aws_db_instance", "last_restorable_time") ||
		!cfg.IsProviderManagedDriftAttribute("aws_db_instance", "custom_computed_field") {
		t.Fatal("expected built-in and extended provider_managed_attributes preserved")
	}

	// Replace defaults (replace_defaults: true).
	replaceYAML := `
replace_defaults: true
drift:
  ignore_attributes:
    - tags
  provider_managed_attributes:
    - only_computed
`
	replaced, err := LoadBytes([]byte(replaceYAML))
	if err != nil {
		t.Fatalf("LoadBytes drift replace: %v", err)
	}
	if !replaced.IsDriftAttributeIgnored("aws_instance", "tags") {
		t.Fatal("expected tags ignored")
	}
	if replaced.IsProviderManagedDriftAttribute("aws_db_instance", "last_restorable_time") {
		t.Fatal("expected built-in provider_managed_attributes replaced when replace_defaults=true")
	}
	if !replaced.IsProviderManagedDriftAttribute("aws_db_instance", "only_computed") {
		t.Fatal("expected only_computed in replaced provider_managed_attributes")
	}
}

func TestLoadRulesConfig(t *testing.T) {
	cfg, err := LoadBytes([]byte(`
rules:
  - name: deploy-replicas
    adapter: k8s
    when: 'true'
    code: k8s_x
    severity: high
    risk_tier: network
    summary: replicas changed
  - name: external-check
    type: exec
    command: ["./check.sh"]
`))
	if err != nil {
		t.Fatalf("LoadBytes() error = %v", err)
	}
	if len(cfg.Rules) != 2 {
		t.Fatalf("len(Rules) = %d, want 2", len(cfg.Rules))
	}
	r0 := cfg.Rules[0]
	if r0.Code != "K8S_X" || r0.Adapter != "kubernetes" || r0.Type != "expr" {
		t.Fatalf("Rules[0] = %+v, want Code=K8S_X Adapter=kubernetes Type=expr", r0)
	}
	if r0.Severity != model.SeverityHigh || r0.RiskTier != model.RiskTierNetwork || r0.OnError != "warn" {
		t.Fatalf("Rules[0] = %+v, want Severity=HIGH RiskTier=NETWORK OnError=warn", r0)
	}
	if !r0.MatchesAdapter("k8s") || r0.MatchesAdapter("terraform") {
		t.Fatal("Rules[0].MatchesAdapter mismatch")
	}
	r1 := cfg.Rules[1]
	if r1.Timeout != 5*time.Second || r1.Type != "exec" || r1.Command[0] != "./check.sh" {
		t.Fatalf("Rules[1] = %+v, want exec with 5s timeout", r1)
	}
	if !r1.MatchesAdapter("terraform") {
		t.Fatal("Rules[1] without adapter should match all adapters")
	}
	if cfg.DisableBuiltinDetectors {
		t.Fatal("DisableBuiltinDetectors = true, want false by default")
	}
	if Default().DisableBuiltinDetectors {
		t.Fatal("Default().DisableBuiltinDetectors = true, want false")
	}
}

func TestRuleOnErrorDefaultsToWarnHooksToFail(t *testing.T) {
	cfg, err := LoadBytes([]byte(`
rules:
  - name: r-default
    when: 'true'
    code: X
    severity: low
    summary: s
  - name: r-explicit-fail
    when: 'true'
    code: Y
    severity: low
    summary: s
    on_error: fail
  - name: r-ignore
    when: 'true'
    code: Z
    severity: low
    summary: s
    on_error: IGNORE
hooks:
  post_classify:
    - type: expr
      when: 'true'
`))
	if err != nil {
		t.Fatalf("LoadBytes() error = %v", err)
	}
	for i, want := range []string{"warn", "fail", "ignore"} {
		if got := cfg.Rules[i].OnError; got != want {
			t.Fatalf("Rules[%d].OnError = %q, want %q", i, got, want)
		}
	}
	if got := cfg.Hooks["post_classify"][0].OnError; got != "fail" {
		t.Fatalf("hook OnError = %q, want fail (hooks keep their default)", got)
	}
}

func TestRulesFailFastKey(t *testing.T) {
	cfg, err := LoadBytes([]byte("rules_fail_fast: true\n"))
	if err != nil {
		t.Fatalf("LoadBytes() error = %v", err)
	}
	if !cfg.RulesFailFast {
		t.Fatal("RulesFailFast = false, want true")
	}
	if Default().RulesFailFast {
		t.Fatal("Default().RulesFailFast = true, want false")
	}
	cfg, err = LoadBytes([]byte("rules_fail_fast: false\n"))
	if err != nil || cfg.RulesFailFast {
		t.Fatalf("rules_fail_fast: false => RulesFailFast=%v err=%v", cfg.RulesFailFast, err)
	}
}

func TestValidateKeepsRulesFailFast(t *testing.T) {
	cfg := &Config{
		RulesFailFast: true,
		Rules:         []RuleConfig{{Name: "a", When: "true", Code: "C", Severity: "HIGH", Summary: "s"}},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if !cfg.RulesFailFast {
		t.Fatal("Validate dropped RulesFailFast")
	}
	if cfg.Rules[0].OnError != "warn" {
		t.Fatalf("Validate rule OnError = %q, want warn", cfg.Rules[0].OnError)
	}
}

func TestBuiltinDetectorsToggle(t *testing.T) {
	cfg, err := LoadBytes([]byte("builtin_detectors: false\n"))
	if err != nil {
		t.Fatalf("LoadBytes() error = %v", err)
	}
	if !cfg.DisableBuiltinDetectors {
		t.Fatal("DisableBuiltinDetectors = false, want true")
	}
}

func TestInvalidRulesConfig(t *testing.T) {
	cases := []struct {
		name string
		yaml string
	}{
		{"missing name", `
rules:
  - when: 'true'
    code: X
    severity: low
    summary: s
`},
		{"duplicate name", `
rules:
  - name: a
    when: 'true'
    code: X
    severity: low
    summary: s
  - name: a
    when: 'true'
    code: Y
    severity: low
    summary: s
`},
		{"expr missing when", `
rules:
  - name: a
    code: X
    severity: low
    summary: s
`},
		{"expr missing summary", `
rules:
  - name: a
    when: 'true'
    code: X
    severity: low
`},
		{"expr missing code", `
rules:
  - name: a
    when: 'true'
    severity: low
    summary: s
`},
		{"expr missing severity", `
rules:
  - name: a
    when: 'true'
    code: X
    summary: s
`},
		{"expr with command", `
rules:
  - name: a
    when: 'true'
    command: ["x"]
    code: X
    severity: low
    summary: s
`},
		{"exec missing command", `
rules:
  - name: a
    type: exec
`},
		{"exec with when", `
rules:
  - name: a
    type: exec
    command: ["x"]
    when: 'true'
`},
		{"exec bad severity", `
rules:
  - name: a
    type: exec
    command: ["x"]
    severity: urgent
`},
		{"bad severity", `
rules:
  - name: a
    when: 'true'
    code: X
    severity: urgent
    summary: s
`},
		{"bad risk_tier", `
rules:
  - name: a
    when: 'true'
    code: X
    severity: low
    risk_tier: spicy
    summary: s
`},
		{"bad adapter", `
rules:
  - name: a
    adapter: helm
    when: 'true'
    code: X
    severity: low
    summary: s
`},
		{"bad on_error", `
rules:
  - name: a
    when: 'true'
    code: X
    severity: low
    summary: s
    on_error: explode
`},
		{"bad type", `
rules:
  - name: a
    type: wasm
`},
		{"bad timeout", `
rules:
  - name: a
    type: exec
    command: ["x"]
    timeout: soon
`},
		{"expr with timeout", `
rules:
  - name: a
    when: 'true'
    timeout: 5s
    code: X
    severity: low
    summary: s
`},
		{"expr with env", `
rules:
  - name: a
    when: 'true'
    env:
      FOO: bar
    code: X
    severity: low
    summary: s
`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := LoadBytes([]byte(tc.yaml))
			if err == nil {
				t.Fatal("LoadBytes() error = nil, want error")
			}
			want := "rules["
			if strings.Contains(tc.yaml, "name: a") {
				want = "rules[0] (a):"
				if tc.name == "duplicate name" {
					want = "rules[1] (a):"
				}
			}
			if !strings.Contains(err.Error(), want) {
				t.Fatalf("error %q does not contain %q", err, want)
			}
		})
	}
}

func TestLoadBytesRejectsUnknownKeys(t *testing.T) {
	cases := []struct {
		name string
		yaml string
		want string
	}{
		{"old emit_anomaly on pre_render hook", `
hooks:
  pre_render:
    - name: legacy
      type: expr
      when: 'true'
      emit_anomaly:
        code: X
        severity: HIGH
        summary: s
`, "field emit_anomaly not found"},
		{"top-level typo", `
rule:
  - name: a
    when: 'true'
    code: X
    severity: low
    summary: s
`, "field rule not found"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := LoadBytes([]byte(tc.yaml))
			if err == nil {
				t.Fatal("LoadBytes() error = nil, want error")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %q does not contain %q", err, tc.want)
			}
		})
	}
}

func TestAnalyzeStagesUnknown(t *testing.T) {
	for _, stage := range []string{"pre_analyze", "post_analyze"} {
		raw := "hooks:\n  " + stage + ":\n    - type: expr\n      when: 'true'\n"
		_, err := LoadBytes([]byte(raw))
		if err == nil || !strings.Contains(err.Error(), "unknown stage") {
			t.Fatalf("expected unknown stage error for %s, got %v", stage, err)
		}
	}
}

func TestLoadBytesCommentOnly(t *testing.T) {
	if _, err := LoadBytes([]byte("# all defaults\n")); err != nil {
		t.Fatalf("LoadBytes(comment only) error = %v, want nil", err)
	}
}

func TestValidateNormalizesCodeBuiltRules(t *testing.T) {
	cfg := &Config{
		Rules: []RuleConfig{
			{Name: "a", Adapter: "k8s", When: "true", Code: "x_code", Severity: "high", Summary: "s", RiskTier: "security"},
			{Name: "b", Type: "EXEC", Command: []string{"./r"}},
		},
		Hooks: map[string][]HookConfig{
			"PRE_RENDER": {{Type: "expr", When: "true"}},
		},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	a, b := cfg.Rules[0], cfg.Rules[1]
	if a.Type != "expr" || a.Adapter != "kubernetes" || a.Code != "X_CODE" || a.Severity != model.SeverityHigh ||
		a.RiskTier != model.RiskTierSecurity || a.OnError != "warn" {
		t.Fatalf("rule a not normalized: %+v", a)
	}
	if b.Type != "exec" || b.Timeout != 5*time.Second || b.OnError != "warn" {
		t.Fatalf("rule b not normalized: %+v", b)
	}
	h := cfg.Hooks["pre_render"]
	if len(h) != 1 || h[0].Name != "pre_render[0]" || h[0].Action != "continue" || h[0].OnError != "fail" || h[0].Timeout != 5*time.Second {
		t.Fatalf("hook not normalized: %+v", cfg.Hooks)
	}
}

func TestValidateRejectsInvalidCodeBuiltConfig(t *testing.T) {
	cases := map[string]*Config{
		"rule missing code":     {Rules: []RuleConfig{{Name: "a", When: "true", Severity: "HIGH", Summary: "s"}}},
		"rule bad severity":     {Rules: []RuleConfig{{Name: "a", When: "true", Code: "C", Severity: "urgent", Summary: "s"}}},
		"rule bad on_error":     {Rules: []RuleConfig{{Name: "a", When: "true", Code: "C", Severity: "HIGH", Summary: "s", OnError: "panic"}}},
		"rule duplicate name":   {Rules: []RuleConfig{{Name: "a", Type: "exec", Command: []string{"x"}}, {Name: "a", Type: "exec", Command: []string{"x"}}}},
		"rule negative timeout": {Rules: []RuleConfig{{Name: "a", Type: "exec", Command: []string{"x"}, Timeout: -time.Second}}},
		"hook unknown stage":    {Hooks: map[string][]HookConfig{"post_analyze": {{Type: "expr", When: "true"}}}},
		"hook bad type":         {Hooks: map[string][]HookConfig{"pre_render": {{Type: "wasm"}}}},
	}
	for name, cfg := range cases {
		t.Run(name, func(t *testing.T) {
			if err := cfg.Validate(); err == nil {
				t.Fatalf("expected error for %s", name)
			}
		})
	}
}

func TestValidateDoesNotMutateCallerSlices(t *testing.T) {
	rules := []RuleConfig{{Name: "a", When: "true", Code: "lower", Severity: "HIGH", Summary: "s"}}
	cfg := &Config{Rules: rules}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if rules[0].Code != "lower" {
		t.Fatalf("Validate mutated caller's slice: %+v", rules[0])
	}
}

func TestZeroValueConfigKeepsBuiltinDetectors(t *testing.T) {
	var cfg Config
	if cfg.DisableBuiltinDetectors {
		t.Fatal("zero-value Config disables built-in detectors")
	}
	if Default().DisableBuiltinDetectors {
		t.Fatal("Default() disables built-in detectors")
	}
}
