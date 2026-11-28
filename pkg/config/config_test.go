package config

import (
	"os"
	"path/filepath"
	"testing"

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
    - STANDALONE_RESOURCE_CHANGE
  severity_overrides:
    STANDALONE_NEW_RESOURCE: CRITICAL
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
		t.Fatal("expected STANDALONE_RESOURCE_CHANGE disabled")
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
		"anomalies:\n  severity_overrides:\n    STANDALONE_NEW_RESOURCE: EXTREME\n",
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
  post_analyze:
    - name: flag-unpinned
      adapter: tf
      type: expr
      when: 'any(data.digest.changes.creations.fresh_modules, {.source startsWith "git::"})'
      action: continue
      emit_anomaly:
        code: unpinned_module
        severity: high
        risk_tier: standard
        title: "Unpinned Git Module"
        description: "Module git source lacks an immutable ref."
        summary: "Unpinned git module"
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
	entries := cfg.Hooks["post_analyze"]
	if len(entries) != 3 {
		t.Fatalf("expected 3 post_analyze hooks, got %d", len(entries))
	}
	if entries[0].Adapter != model.AdapterTerraform || !entries[0].MatchesAdapter("tf") || entries[0].MatchesAdapter("k8s") {
		t.Fatalf("unexpected adapter matching on entries[0]: %+v", entries[0])
	}
	if entries[0].Type != "expr" || entries[0].EmitAnomaly.Code != "UNPINNED_MODULE" || entries[0].EmitAnomaly.Severity != model.SeverityHigh ||
		entries[0].EmitAnomaly.Title != "Unpinned Git Module" || entries[0].EmitAnomaly.Description != "Module git source lacks an immutable ref." {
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
		"hooks:\n  post_analyze:\n    - adapter: docker\n      type: expr\n      when: 'true'\n",
		"hooks:\n  post_analyze:\n    - type: wasm\n",
		"hooks:\n  post_analyze:\n    - type: exec\n",
		"hooks:\n  post_analyze:\n    - type: exec\n      command: [\"echo\"]\n      when: 'true'\n",
		"hooks:\n  post_analyze:\n    - type: expr\n",
		"hooks:\n  post_analyze:\n    - type: expr\n      when: 'true'\n      command: [\"echo\"]\n",
		"hooks:\n  post_analyze:\n    - type: exec\n      command: [\"echo\"]\n      timeout: -2s\n",
		"hooks:\n  post_analyze:\n    - type: exec\n      command: [\"echo\"]\n      on_error: panic\n",
		"hooks:\n  post_analyze:\n    - type: expr\n      when: 'true'\n      action: halt\n",
		"hooks:\n  post_analyze:\n    - type: expr\n      when: 'true'\n      emit_anomaly:\n        code: X\n        severity: EXTREME\n        summary: bad\n",
	}
	for _, raw := range invalidHooks {
		if _, err := LoadBytes([]byte(raw)); err == nil {
			t.Fatalf("expected validation error for hook YAML:\n%s", raw)
		}
	}
}
