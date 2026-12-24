package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/ardikabs/anydiff/pkg/model"
	"gopkg.in/yaml.v3"
)

// Config holds classification rules, thresholds, allowlists, anomaly overrides, rules, and hooks.
type Config struct {
	CountShiftSimilarity     float64
	UnmappedRenameSimilarity float64
	CollapseCount            int
	MaxDiffBytes             int
	MaxOutputBytes           int
	DisabledAnomalies        map[string]bool
	SeverityOverrides        map[string]model.Severity
	IdentityFields           []string
	StandaloneAllowlist      StandaloneAllowlist
	Drift                    DriftConfig
	RiskTiers                RiskTierRules
	Hooks                    map[string][]HookConfig
	Rules                    []RuleConfig
	// DisableBuiltinDetectors turns off the built-in anomaly detectors so only
	// user rules run (YAML: builtin_detectors: false). The zero value keeps them on,
	// so a hand-built Config behaves like Default().
	DisableBuiltinDetectors bool
	// RulesFailFast stops the run on any custom rule problem instead of reporting
	// it on stderr and continuing (YAML: rules_fail_fast: true).
	RulesFailFast bool
}

// RuleConfig defines a single user rule declared under `rules:` in .anydiff.yaml.
// Expr rules evaluate When and emit the configured anomaly on match; exec rules
// run Command and may emit anomalies themselves.
type RuleConfig struct {
	Name    string
	Adapter string
	Type    string // "expr" | "exec"
	When    string // expr only
	Command []string
	Timeout time.Duration // exec only
	OnError string        // fail | warn | ignore; empty means warn
	Env     map[string]string

	Code           string
	Severity       model.Severity
	Address        string
	RiskTier       model.RiskTier
	Title          string
	Description    string
	Summary        string
	Recommendation string
}

// MatchesAdapter reports whether this rule applies to the specified adapter.
// Rules with an empty Adapter field apply to all adapters.
func (r RuleConfig) MatchesAdapter(adapter string) bool {
	return matchesAdapter(r.Adapter, adapter)
}

// HookConfig defines a single pipeline hook declared in .anydiff.yaml.
type HookConfig struct {
	Name    string
	Adapter string
	Type    string
	Command []string
	Timeout time.Duration
	OnError string
	Env     map[string]string
	When    string
	Action  string
	Message string
	SetMeta map[string]any
	// DropWhere is a per-item expr condition (pre_classify expr hooks only):
	// every item in data.resources and data.drift it matches is dropped.
	DropWhere string
}

// MatchesAdapter reports whether this hook applies to the specified adapter.
// Hooks with an empty Adapter field apply to all adapters.
func (h HookConfig) MatchesAdapter(adapter string) bool {
	return matchesAdapter(h.Adapter, adapter)
}

func matchesAdapter(configured, adapter string) bool {
	if configured == "" {
		return true
	}
	norm, ok := model.NormalizeAdapter(adapter)
	if !ok || norm == "" {
		return false
	}
	return configured == norm
}

// StandaloneAllowlist specifies resource types and address prefixes permitted in root.
type StandaloneAllowlist struct {
	ResourceTypes   []string
	AddressPrefixes []string
}

// DriftConfig controls Terraform out-of-band drift noise filtering.
type DriftConfig struct {
	// IgnoreAttributes lists user-defined glob patterns of attribute names, dotted paths,
	// or resource-type-scoped attributes (e.g. "tags", "*_custom_time", "aws_ecs_service.desired_count")
	// that are always ignored during out-of-band drift detection, even if configured in HCL.
	IgnoreAttributes []string
	// ProviderManagedAttributes lists glob patterns of provider/system-managed read-only
	// attributes (e.g. "*restorable_time", "last_modified*", "etag", "resource_version")
	// ignored unless explicitly configured in plan.configuration.
	ProviderManagedAttributes []string
	// IgnoreUnconfigured ignores drifted attributes absent from plan.configuration expressions
	// (unless actively reconciled to a concrete value in plan.resource_changes).
	IgnoreUnconfigured bool
	// IgnoreNullToEmpty ignores null <-> empty/zero value normalizations
	// (null <-> [], {}, false, "", 0), both at top level and nested inside maps/slices.
	IgnoreNullToEmpty bool
}

// RiskTierRules defines glob patterns per non-standard risk tier.
type RiskTierRules struct {
	Stateful []string
	Security []string
	Network  []string
}

// Default returns the built-in multi-cloud baseline configuration.
func Default() *Config {
	return &Config{
		CountShiftSimilarity:     0.70,
		UnmappedRenameSimilarity: 0.75,
		CollapseCount:            5,
		MaxDiffBytes:             4096,
		MaxOutputBytes:           0,
		DisabledAnomalies:        make(map[string]bool),
		SeverityOverrides:        make(map[string]model.Severity),
		Hooks:                    make(map[string][]HookConfig),
		IdentityFields: []string{
			"name",
			"cidr_block",
			"subnet_id",
			"bucket",
			"arn",
			"key",
			"hostname",
			"endpoint",
		},
		StandaloneAllowlist: StandaloneAllowlist{
			ResourceTypes: []string{
				"random_id",
				"time_static",
				"terraform_data",
			},
			AddressPrefixes: []string{
				"null_resource.",
			},
		},
		Drift: DriftConfig{
			IgnoreAttributes: []string{},
			ProviderManagedAttributes: []string{
				"id",
				"arn",
				"uid",
				"unique_id",
				"self_link",
				"*restorable_time",
				"last_modified",
				"last_modified_*",
				"last_updated",
				"last_updated_*",
				"last_sync_time",
				"last_transition_time",
				"last_applied_time",
				"created_at",
				"updated_at",
				"modified_at",
				"create_time",
				"update_time",
				"modify_time",
				"create_date",
				"modified_date",
				"creation_timestamp",
				"deletion_timestamp",
				"update_timestamp",
				"modified_timestamp",
				"etag",
				"*_etag",
				"fingerprint",
				"*_fingerprint",
				"resource_version",
				"observed_generation",
				"metageneration",
				"generation",
				"reconciling",
			},
			IgnoreUnconfigured: true,
			IgnoreNullToEmpty:  true,
		},
		RiskTiers: RiskTierRules{
			Stateful: []string{
				"aws_db_instance",
				"aws_rds_cluster",
				"aws_s3_bucket",
				"aws_dynamodb_table",
				"aws_ebs_volume",
				"aws_kms_key",
				"aws_efs_file_system",
				"aws_elasticache_cluster",
				"aws_elasticache_replication_group",
				"aws_redshift_cluster",
				"aws_opensearch_domain",
				"google_sql_database_instance",
				"google_storage_bucket",
				"google_compute_disk",
				"google_kms_crypto_key",
				"google_spanner_instance",
				"google_bigquery_dataset",
				"azurerm_mssql_database",
				"azurerm_storage_account",
				"azurerm_managed_disk",
				"azurerm_cosmosdb_account",
				"azurerm_key_vault",
				"kubernetes_persistent_volume_claim",
				"kubernetes_persistent_volume",
			},
			Security: []string{
				"aws_iam_*",
				"aws_security_group*",
				"aws_network_acl*",
				"google_project_iam_*",
				"google_folder_iam_*",
				"google_organization_iam_*",
				"google_service_account*",
				"google_compute_firewall*",
				"azurerm_role_assignment",
				"azurerm_network_security_group*",
				"azurerm_key_vault_access_policy",
				"kubernetes_cluster_role*",
				"kubernetes_role*",
				"vault_*",
			},
			Network: []string{
				"aws_vpc",
				"aws_subnet",
				"aws_route*",
				"aws_ec2_transit_gateway*",
				"aws_lb*",
				"aws_alb*",
				"aws_nat_gateway",
				"aws_internet_gateway",
				"aws_eip",
				"google_compute_network",
				"google_compute_subnetwork",
				"google_compute_router*",
				"google_compute_forwarding_rule*",
				"azurerm_virtual_network",
				"azurerm_subnet",
				"azurerm_route*",
				"azurerm_lb*",
				"azurerm_application_gateway",
			},
		},
	}
}

type rawConfig struct {
	ReplaceDefaults     bool                      `yaml:"replace_defaults"`
	Thresholds          *rawThresholds            `yaml:"thresholds"`
	Anomalies           *rawAnomalies             `yaml:"anomalies"`
	IdentityFields      []string                  `yaml:"identity_fields"`
	StandaloneAllowlist *rawAllowlist             `yaml:"standalone_allowlist"`
	Drift               *rawDriftConfig           `yaml:"drift"`
	RiskTiers           *rawRiskTiers             `yaml:"risk_tiers"`
	Hooks               map[string][]rawHookEntry `yaml:"hooks"`
	Rules               []rawRuleEntry            `yaml:"rules"`
	BuiltinDetectors    *bool                     `yaml:"builtin_detectors"`
	RulesFailFast       bool                      `yaml:"rules_fail_fast"`
}

type rawRuleEntry struct {
	Name           string            `yaml:"name"`
	Adapter        string            `yaml:"adapter"`
	Type           string            `yaml:"type"`
	When           string            `yaml:"when"`
	Command        []string          `yaml:"command"`
	Timeout        string            `yaml:"timeout"`
	OnError        string            `yaml:"on_error"`
	Env            map[string]string `yaml:"env"`
	Code           string            `yaml:"code"`
	Severity       string            `yaml:"severity"`
	Address        string            `yaml:"address"`
	RiskTier       string            `yaml:"risk_tier"`
	Title          string            `yaml:"title"`
	Description    string            `yaml:"description"`
	Summary        string            `yaml:"summary"`
	Recommendation string            `yaml:"recommendation"`
}

type rawHookEntry struct {
	Name      string            `yaml:"name"`
	Adapter   string            `yaml:"adapter"`
	Type      string            `yaml:"type"`
	Command   []string          `yaml:"command"`
	Timeout   string            `yaml:"timeout"`
	OnError   string            `yaml:"on_error"`
	Env       map[string]string `yaml:"env"`
	When      string            `yaml:"when"`
	Action    string            `yaml:"action"`
	Message   string            `yaml:"message"`
	SetMeta   map[string]any    `yaml:"set_meta"`
	DropWhere string            `yaml:"drop_where"`
}

type rawThresholds struct {
	CountShiftSimilarity     *float64 `yaml:"count_shift_similarity"`
	UnmappedRenameSimilarity *float64 `yaml:"unmapped_rename_similarity"`
	CollapseCount            *int     `yaml:"collapse_count"`
	MaxDiffBytes             *int     `yaml:"max_diff_bytes"`
	MaxOutputBytes           *int     `yaml:"max_output_bytes"`
}

type rawAnomalies struct {
	Disabled          []string          `yaml:"disabled"`
	SeverityOverrides map[string]string `yaml:"severity_overrides"`
}

type rawAllowlist struct {
	ResourceTypes   []string `yaml:"resource_types"`
	AddressPrefixes []string `yaml:"address_prefixes"`
}

type rawDriftConfig struct {
	IgnoreAttributes          []string `yaml:"ignore_attributes"`
	ProviderManagedAttributes []string `yaml:"provider_managed_attributes"`
	IgnoreUnconfigured        *bool    `yaml:"ignore_unconfigured"`
	IgnoreNullToEmpty         *bool    `yaml:"ignore_null_to_empty"`
}

type rawRiskTiers struct {
	Stateful []string `yaml:"stateful"`
	Security []string `yaml:"security"`
	Network  []string `yaml:"network"`
}

// LoadFile reads a .anydiff.yaml file and merges it with built-in defaults.
func LoadFile(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config file %q: %w", path, err)
	}
	cfg, err := LoadBytes(data)
	if err != nil {
		return nil, fmt.Errorf("parse config file %q: %w", path, err)
	}
	return cfg, nil
}

// LoadBytes parses YAML config bytes and merges them with built-in defaults.
func LoadBytes(data []byte) (*Config, error) {
	cfg := Default()
	if len(strings.TrimSpace(string(data))) == 0 {
		return cfg, nil
	}

	var raw rawConfig
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&raw); err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}

	if raw.Thresholds != nil {
		if raw.Thresholds.CountShiftSimilarity != nil {
			v := *raw.Thresholds.CountShiftSimilarity
			if v <= 0 || v > 1 {
				return nil, fmt.Errorf("thresholds.count_shift_similarity must be in (0, 1], got %v", v)
			}
			cfg.CountShiftSimilarity = v
		}
		if raw.Thresholds.UnmappedRenameSimilarity != nil {
			v := *raw.Thresholds.UnmappedRenameSimilarity
			if v <= 0 || v > 1 {
				return nil, fmt.Errorf("thresholds.unmapped_rename_similarity must be in (0, 1], got %v", v)
			}
			cfg.UnmappedRenameSimilarity = v
		}
		if raw.Thresholds.CollapseCount != nil {
			v := *raw.Thresholds.CollapseCount
			if v < 0 {
				return nil, fmt.Errorf("thresholds.collapse_count must be >= 0, got %d", v)
			}
			cfg.CollapseCount = v
		}
		if raw.Thresholds.MaxDiffBytes != nil {
			v := *raw.Thresholds.MaxDiffBytes
			if v < 0 {
				return nil, fmt.Errorf("thresholds.max_diff_bytes must be >= 0, got %d", v)
			}
			cfg.MaxDiffBytes = v
		}
		if raw.Thresholds.MaxOutputBytes != nil {
			v := *raw.Thresholds.MaxOutputBytes
			if v < 0 {
				return nil, fmt.Errorf("thresholds.max_output_bytes must be >= 0, got %d", v)
			}
			cfg.MaxOutputBytes = v
		}
	}

	if raw.Anomalies != nil {
		for _, code := range raw.Anomalies.Disabled {
			norm := strings.ToUpper(strings.TrimSpace(code))
			if norm != "" {
				cfg.DisabledAnomalies[norm] = true
			}
		}
		for code, sevRaw := range raw.Anomalies.SeverityOverrides {
			normCode := strings.ToUpper(strings.TrimSpace(code))
			if normCode == "" {
				return nil, fmt.Errorf("anomalies.severity_overrides contains empty anomaly code")
			}
			sev, ok := model.ParseSeverity(sevRaw)
			if !ok {
				return nil, fmt.Errorf("invalid severity %q for anomaly %q (expected LOW, MEDIUM, HIGH, or CRITICAL)", sevRaw, code)
			}
			cfg.SeverityOverrides[normCode] = sev
		}
	}

	if raw.Drift != nil {
		if raw.Drift.IgnoreUnconfigured != nil {
			cfg.Drift.IgnoreUnconfigured = *raw.Drift.IgnoreUnconfigured
		}
		if raw.Drift.IgnoreNullToEmpty != nil {
			cfg.Drift.IgnoreNullToEmpty = *raw.Drift.IgnoreNullToEmpty
		}
	}

	if raw.ReplaceDefaults {
		if raw.IdentityFields != nil {
			cfg.IdentityFields = dedupeStrings(raw.IdentityFields)
		}
		if raw.StandaloneAllowlist != nil {
			cfg.StandaloneAllowlist.ResourceTypes = dedupeStrings(raw.StandaloneAllowlist.ResourceTypes)
			cfg.StandaloneAllowlist.AddressPrefixes = dedupeStrings(raw.StandaloneAllowlist.AddressPrefixes)
		}
		if raw.Drift != nil {
			if raw.Drift.IgnoreAttributes != nil {
				cfg.Drift.IgnoreAttributes = dedupeStrings(raw.Drift.IgnoreAttributes)
			}
			if raw.Drift.ProviderManagedAttributes != nil {
				cfg.Drift.ProviderManagedAttributes = dedupeStrings(raw.Drift.ProviderManagedAttributes)
			}
		}
		if raw.RiskTiers != nil {
			cfg.RiskTiers.Stateful = dedupeStrings(raw.RiskTiers.Stateful)
			cfg.RiskTiers.Security = dedupeStrings(raw.RiskTiers.Security)
			cfg.RiskTiers.Network = dedupeStrings(raw.RiskTiers.Network)
		}
	} else {
		if len(raw.IdentityFields) > 0 {
			cfg.IdentityFields = mergeUniqueStrings(cfg.IdentityFields, raw.IdentityFields)
		}
		if raw.StandaloneAllowlist != nil {
			cfg.StandaloneAllowlist.ResourceTypes = mergeUniqueStrings(cfg.StandaloneAllowlist.ResourceTypes, raw.StandaloneAllowlist.ResourceTypes)
			cfg.StandaloneAllowlist.AddressPrefixes = mergeUniqueStrings(cfg.StandaloneAllowlist.AddressPrefixes, raw.StandaloneAllowlist.AddressPrefixes)
		}
		if raw.Drift != nil {
			if len(raw.Drift.IgnoreAttributes) > 0 {
				cfg.Drift.IgnoreAttributes = mergeUniqueStrings(cfg.Drift.IgnoreAttributes, raw.Drift.IgnoreAttributes)
			}
			if len(raw.Drift.ProviderManagedAttributes) > 0 {
				cfg.Drift.ProviderManagedAttributes = mergeUniqueStrings(cfg.Drift.ProviderManagedAttributes, raw.Drift.ProviderManagedAttributes)
			}
		}
		if raw.RiskTiers != nil {
			cfg.RiskTiers.Stateful = mergeUniqueStrings(cfg.RiskTiers.Stateful, raw.RiskTiers.Stateful)
			cfg.RiskTiers.Security = mergeUniqueStrings(cfg.RiskTiers.Security, raw.RiskTiers.Security)
			cfg.RiskTiers.Network = mergeUniqueStrings(cfg.RiskTiers.Network, raw.RiskTiers.Network)
		}
	}

	if raw.BuiltinDetectors != nil {
		cfg.DisableBuiltinDetectors = !*raw.BuiltinDetectors
	}
	cfg.RulesFailFast = raw.RulesFailFast

	if err := parseHooksConfig(raw.Hooks, cfg); err != nil {
		return nil, err
	}
	if err := parseRulesConfig(raw.Rules, cfg); err != nil {
		return nil, err
	}

	return cfg, nil
}

const defaultHookTimeout = 5 * time.Second

func parseHooksConfig(rawHooks map[string][]rawHookEntry, cfg *Config) error {
	if len(rawHooks) == 0 {
		return nil
	}
	for stageKey, entries := range rawHooks {
		stage := strings.ToLower(strings.TrimSpace(stageKey))
		if !isValidHookStage(stage) {
			return fmt.Errorf("hooks: unknown stage %q (expected pre_classify, post_classify, pre_render, or post_render)", stageKey)
		}
		parsed := make([]HookConfig, 0, len(entries))
		for idx, e := range entries {
			hc, err := validateHookEntry(stage, idx, e)
			if err != nil {
				return err
			}
			parsed = append(parsed, hc)
		}
		cfg.Hooks[stage] = parsed
	}
	return nil
}

func validateHookEntry(stage string, idx int, e rawHookEntry) (HookConfig, error) {
	name := strings.TrimSpace(e.Name)
	if name == "" {
		name = fmt.Sprintf("%s[%d]", stage, idx)
	}
	adapter, okAdapter := model.NormalizeAdapter(e.Adapter)
	if !okAdapter {
		return HookConfig{}, fmt.Errorf("hooks.%s[%d] (%s): invalid adapter %q (expected terraform/tf, kubernetes/k8s, or repo)", stage, idx, name, e.Adapter)
	}
	hookType := strings.ToLower(strings.TrimSpace(e.Type))
	if hookType != "exec" && hookType != "expr" {
		return HookConfig{}, fmt.Errorf("hooks.%s[%d] (%s): invalid type %q (expected exec or expr)", stage, idx, name, e.Type)
	}

	onError, ok := parseOnError(e.OnError)
	if !ok {
		return HookConfig{}, fmt.Errorf("hooks.%s[%d] (%s): invalid on_error %q (expected fail, warn, or ignore)", stage, idx, name, e.OnError)
	}

	timeout, ok := parseTimeout(e.Timeout)
	if !ok {
		return HookConfig{}, fmt.Errorf("hooks.%s[%d] (%s): invalid timeout %q", stage, idx, name, e.Timeout)
	}

	hc := HookConfig{
		Name:    name,
		Adapter: adapter,
		Type:    hookType,
		Timeout: timeout,
		OnError: onError,
		Env:     e.Env,
		SetMeta: e.SetMeta,
	}

	switch hookType {
	case "exec":
		if len(e.Command) == 0 || strings.TrimSpace(e.Command[0]) == "" {
			return HookConfig{}, fmt.Errorf("hooks.%s[%d] (%s): exec hook requires non-empty command", stage, idx, name)
		}
		if strings.TrimSpace(e.When) != "" {
			return HookConfig{}, fmt.Errorf("hooks.%s[%d] (%s): exec hook cannot specify 'when'", stage, idx, name)
		}
		if strings.TrimSpace(e.DropWhere) != "" {
			return HookConfig{}, fmt.Errorf("hooks.%s[%d] (%s): exec hook cannot specify 'drop_where' (return drop_addresses in its data instead)", stage, idx, name)
		}
		hc.Command = append([]string{}, e.Command...)
	case "expr":
		if strings.TrimSpace(e.DropWhere) != "" && stage != "pre_classify" {
			return HookConfig{}, fmt.Errorf("hooks.%s[%d] (%s): drop_where is only supported on pre_classify hooks", stage, idx, name)
		}
		if strings.TrimSpace(e.DropWhere) != "" && strings.EqualFold(strings.TrimSpace(e.Action), "abort") {
			return HookConfig{}, fmt.Errorf("hooks.%s[%d] (%s): drop_where cannot be combined with action: abort (an aborted run applies no drops)", stage, idx, name)
		}
		if strings.TrimSpace(e.When) == "" && strings.TrimSpace(e.DropWhere) == "" {
			return HookConfig{}, fmt.Errorf("hooks.%s[%d] (%s): expr hook requires a non-empty 'when' or 'drop_where' expression", stage, idx, name)
		}
		if len(e.Command) > 0 {
			return HookConfig{}, fmt.Errorf("hooks.%s[%d] (%s): expr hook cannot specify 'command'", stage, idx, name)
		}
		action := strings.ToLower(strings.TrimSpace(e.Action))
		if action == "" {
			action = "continue"
		}
		if action != "continue" && action != "abort" {
			return HookConfig{}, fmt.Errorf("hooks.%s[%d] (%s): invalid action %q (expected continue or abort)", stage, idx, name, e.Action)
		}
		hc.When = e.When
		hc.DropWhere = e.DropWhere
		hc.Action = action
		hc.Message = e.Message

	}

	return hc, nil
}

// parseOnError normalizes a hook's on_error; an unset value means fail.
func parseOnError(raw string) (string, bool) {
	return parseOnErrorDefault(raw, "fail")
}

// parseRuleOnError normalizes a rule's on_error; an unset value means warn.
func parseRuleOnError(raw string) (string, bool) {
	return parseOnErrorDefault(raw, "warn")
}

func parseOnErrorDefault(raw, def string) (string, bool) {
	onError := strings.ToLower(strings.TrimSpace(raw))
	switch onError {
	case "":
		return def, true
	case "fail", "warn", "ignore":
		return onError, true
	default:
		return "", false
	}
}

// parseTimeout parses a positive duration, defaulting to defaultHookTimeout when empty.
func parseTimeout(raw string) (time.Duration, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return defaultHookTimeout, true
	}
	d, err := time.ParseDuration(raw)
	if err != nil || d <= 0 {
		return 0, false
	}
	return d, true
}

func parseRulesConfig(raw []rawRuleEntry, cfg *Config) error {
	if len(raw) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(raw))
	rules := make([]RuleConfig, 0, len(raw))
	for idx, e := range raw {
		rc, err := validateRuleEntry(idx, e)
		if err != nil {
			return err
		}
		if _, dup := seen[rc.Name]; dup {
			return fmt.Errorf("rules[%d] (%s): duplicate rule name", idx, rc.Name)
		}
		seen[rc.Name] = struct{}{}
		rules = append(rules, rc)
	}
	cfg.Rules = rules
	return nil
}

func validateRuleEntry(idx int, e rawRuleEntry) (RuleConfig, error) {
	name := strings.TrimSpace(e.Name)
	errorf := func(format string, args ...any) error {
		return fmt.Errorf("rules[%d] (%s): "+format, append([]any{idx, name}, args...)...)
	}
	if name == "" {
		return RuleConfig{}, errorf("name is required")
	}
	adapter, ok := model.NormalizeAdapter(e.Adapter)
	if !ok {
		return RuleConfig{}, errorf("invalid adapter %q (expected terraform/tf, kubernetes/k8s, or repo)", e.Adapter)
	}
	ruleType := strings.ToLower(strings.TrimSpace(e.Type))
	if ruleType == "" {
		ruleType = "expr"
	}
	if ruleType != "exec" && ruleType != "expr" {
		return RuleConfig{}, errorf("invalid type %q (expected expr or exec)", e.Type)
	}
	onError, ok := parseRuleOnError(e.OnError)
	if !ok {
		return RuleConfig{}, errorf("invalid on_error %q (expected fail, warn, or ignore)", e.OnError)
	}

	rc := RuleConfig{
		Name:           name,
		Adapter:        adapter,
		Type:           ruleType,
		OnError:        onError,
		Code:           strings.ToUpper(strings.TrimSpace(e.Code)),
		Address:        e.Address,
		Title:          strings.TrimSpace(e.Title),
		Description:    strings.TrimSpace(e.Description),
		Summary:        strings.TrimSpace(e.Summary),
		Recommendation: e.Recommendation,
	}

	switch ruleType {
	case "exec":
		if len(e.Command) == 0 || strings.TrimSpace(e.Command[0]) == "" {
			return RuleConfig{}, errorf("exec rule requires non-empty command")
		}
		if strings.TrimSpace(e.When) != "" {
			return RuleConfig{}, errorf("exec rule cannot specify 'when'")
		}
		timeout, ok := parseTimeout(e.Timeout)
		if !ok {
			return RuleConfig{}, errorf("invalid timeout %q", e.Timeout)
		}
		rc.Command = append([]string{}, e.Command...)
		rc.Timeout = timeout
		rc.Env = e.Env
	case "expr":
		if strings.TrimSpace(e.When) == "" {
			return RuleConfig{}, errorf("expr rule requires non-empty 'when' expression")
		}
		if len(e.Command) > 0 {
			return RuleConfig{}, errorf("expr rule cannot specify 'command'")
		}
		if strings.TrimSpace(e.Timeout) != "" {
			return RuleConfig{}, errorf("expr rule cannot specify 'timeout'")
		}
		if len(e.Env) > 0 {
			return RuleConfig{}, errorf("expr rule cannot specify 'env'")
		}
		if rc.Code == "" {
			return RuleConfig{}, errorf("expr rule requires 'code'")
		}
		if strings.TrimSpace(e.Severity) == "" {
			return RuleConfig{}, errorf("expr rule requires 'severity'")
		}
		if rc.Summary == "" {
			return RuleConfig{}, errorf("expr rule requires 'summary'")
		}
		rc.When = e.When
	}

	if strings.TrimSpace(e.Severity) != "" {
		sev, ok := model.ParseSeverity(e.Severity)
		if !ok {
			return RuleConfig{}, errorf("invalid severity %q (expected LOW, MEDIUM, HIGH, or CRITICAL)", e.Severity)
		}
		rc.Severity = sev
	}
	if strings.TrimSpace(e.RiskTier) != "" {
		tier, ok := model.ParseRiskTier(e.RiskTier)
		if !ok {
			return RuleConfig{}, errorf("invalid risk_tier %q", e.RiskTier)
		}
		rc.RiskTier = tier
	}

	return rc, nil
}

// Validate normalizes and validates Rules and Hooks with the same rules
// LoadBytes applies to YAML, so a Config built in Go code behaves exactly like
// one loaded from .anydiff.yaml (adapter aliases, upper-cased codes, default
// type/on_error/timeout/action, unique rule names, valid hook stages). It
// replaces c.Rules and c.Hooks with normalized copies and never mutates the
// slices or maps the caller passed in. It is safe to call on an already
// loaded Config.
func (c *Config) Validate() error {
	if c == nil {
		return nil
	}
	rawRules := make([]rawRuleEntry, len(c.Rules))
	for i, r := range c.Rules {
		rawRules[i] = rawRuleEntry{
			Name:           r.Name,
			Adapter:        r.Adapter,
			Type:           r.Type,
			When:           r.When,
			Command:        r.Command,
			Timeout:        durationToRaw(r.Timeout),
			OnError:        r.OnError,
			Env:            r.Env,
			Code:           r.Code,
			Severity:       string(r.Severity),
			Address:        r.Address,
			RiskTier:       string(r.RiskTier),
			Title:          r.Title,
			Description:    r.Description,
			Summary:        r.Summary,
			Recommendation: r.Recommendation,
		}
	}
	rawHooks := make(map[string][]rawHookEntry, len(c.Hooks))
	for stage, entries := range c.Hooks {
		raw := make([]rawHookEntry, len(entries))
		for i, h := range entries {
			raw[i] = rawHookEntry{
				Name:      h.Name,
				Adapter:   h.Adapter,
				Type:      h.Type,
				Command:   h.Command,
				Timeout:   durationToRaw(h.Timeout),
				OnError:   h.OnError,
				Env:       h.Env,
				When:      h.When,
				Action:    h.Action,
				Message:   h.Message,
				SetMeta:   h.SetMeta,
				DropWhere: h.DropWhere,
			}
		}
		rawHooks[stage] = raw
	}

	next := Config{Hooks: make(map[string][]HookConfig, len(rawHooks))}
	if err := parseRulesConfig(rawRules, &next); err != nil {
		return err
	}
	if err := parseHooksConfig(rawHooks, &next); err != nil {
		return err
	}
	c.Rules = next.Rules
	c.Hooks = next.Hooks
	return nil
}

// durationToRaw renders a code-supplied duration the way YAML would spell it;
// zero means "use the default", and negative values are left for the parser to reject.
func durationToRaw(d time.Duration) string {
	if d == 0 {
		return ""
	}
	return d.String()
}

func isValidHookStage(stage string) bool {
	switch stage {
	case "pre_classify", "post_classify", "pre_render", "post_render":
		return true
	default:
		return false
	}
}

func mergeUniqueStrings(base, extra []string) []string {
	out := make([]string, 0, len(base)+len(extra))
	seen := make(map[string]struct{}, len(base)+len(extra))
	for _, s := range base {
		if s == "" {
			continue
		}
		if _, ok := seen[s]; !ok {
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}
	for _, s := range extra {
		if s == "" {
			continue
		}
		if _, ok := seen[s]; !ok {
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}
	return out
}

func dedupeStrings(items []string) []string {
	return mergeUniqueStrings(nil, items)
}

// ClassifyRiskTier maps a Terraform resource type to its RiskTier.
// STATEFUL takes precedence over SECURITY and NETWORK.
func (c *Config) ClassifyRiskTier(resourceType string) model.RiskTier {
	for _, pat := range c.RiskTiers.Stateful {
		if MatchGlob(pat, resourceType) {
			return model.RiskTierStateful
		}
	}
	for _, pat := range c.RiskTiers.Security {
		if MatchGlob(pat, resourceType) {
			return model.RiskTierSecurity
		}
	}
	for _, pat := range c.RiskTiers.Network {
		if MatchGlob(pat, resourceType) {
			return model.RiskTierNetwork
		}
	}
	return model.RiskTierStandard
}

// IsStandaloneAllowlisted reports whether a root-level resource is exempt from
// TF_STANDALONE_NEW_RESOURCE and TF_STANDALONE_RESOURCE_CHANGE anomalies.
func (c *Config) IsStandaloneAllowlisted(resourceType, address string) bool {
	for _, pat := range c.StandaloneAllowlist.ResourceTypes {
		if MatchGlob(pat, resourceType) {
			return true
		}
	}
	for _, prefix := range c.StandaloneAllowlist.AddressPrefixes {
		if strings.HasPrefix(address, prefix) {
			return true
		}
	}
	return false
}

// IsDriftAttributeIgnored reports whether a drifted attribute (top-level key or dotted nested path)
// on resourceType matches a user-defined drift.ignore_attributes glob pattern.
func (c *Config) IsDriftAttributeIgnored(resourceType, attrPath string) bool {
	if c == nil || attrPath == "" {
		return false
	}
	return matchDriftAttributePatterns(c.Drift.IgnoreAttributes, resourceType, attrPath)
}

// IsProviderManagedDriftAttribute reports whether a drifted attribute (top-level key or dotted nested path)
// on resourceType matches a drift.provider_managed_attributes glob pattern.
func (c *Config) IsProviderManagedDriftAttribute(resourceType, attrPath string) bool {
	if c == nil || attrPath == "" {
		return false
	}
	return matchDriftAttributePatterns(c.Drift.ProviderManagedAttributes, resourceType, attrPath)
}

func matchDriftAttributePatterns(patterns []string, resourceType, attrPath string) bool {
	if len(patterns) == 0 || attrPath == "" {
		return false
	}
	leafKey := attrPath
	if idx := strings.LastIndexByte(attrPath, '.'); idx >= 0 {
		leafKey = attrPath[idx+1:]
	}
	scoped := ""
	if resourceType != "" {
		scoped = resourceType + "." + attrPath
	}

	for _, pat := range patterns {
		pat = strings.TrimSpace(pat)
		if pat == "" {
			continue
		}
		if MatchGlob(pat, attrPath) {
			return true
		}
		if leafKey != attrPath && !strings.ContainsRune(pat, '.') && MatchGlob(pat, leafKey) {
			return true
		}
		if scoped != "" && strings.ContainsRune(pat, '.') && MatchGlob(pat, scoped) {
			return true
		}
	}
	return false
}
