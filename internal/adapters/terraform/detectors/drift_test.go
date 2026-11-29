package detectors

import (
	"reflect"
	"testing"

	"github.com/ardikabs/anydiff/internal/detector"
	"github.com/ardikabs/anydiff/internal/redact"
	"github.com/ardikabs/anydiff/pkg/config"
	"github.com/ardikabs/anydiff/pkg/model"
	tfjson "github.com/hashicorp/terraform-json"
)

func TestFilterMeaningfulDriftKeys(t *testing.T) {
	defaultCfg := config.Default()

	t.Run("ignores provider-managed field like last_restorable_time without plan config", func(t *testing.T) {
		rd := &tfjson.ResourceChange{
			Address: "module.db.aws_db_instance.primary",
			Type:    "aws_db_instance",
			Name:    "primary",
			Mode:    tfjson.ManagedResourceMode,
			Change: &tfjson.Change{
				Actions: tfjson.Actions{tfjson.ActionUpdate},
				Before:  map[string]any{"last_restorable_time": "2026-11-28T00:00:00Z", "latest_restorable_time": "2026-11-28T00:00:00Z"},
				After:   map[string]any{"last_restorable_time": "2026-11-29T01:00:00Z", "latest_restorable_time": "2026-11-29T01:00:00Z"},
			},
		}

		keys, ok := FilterMeaningfulDriftKeys(rd, []string{"last_restorable_time", "latest_restorable_time"}, redact.Result{}, nil, nil, defaultCfg)
		if ok || len(keys) != 0 {
			t.Fatalf("expected provider-managed restorable times ignored, got keys=%v ok=%v", keys, ok)
		}
	})

	t.Run("ignores null-to-empty and null-to-zero normalizations (top-level and nested)", func(t *testing.T) {
		rd := &tfjson.ResourceChange{
			Address: "aws_db_instance.primary",
			Type:    "aws_db_instance",
			Name:    "primary",
			Mode:    tfjson.ManagedResourceMode,
			Change: &tfjson.Change{
				Actions: tfjson.Actions{tfjson.ActionUpdate},
				Before: map[string]any{
					"vpc_security_group_ids": nil,
					"deletion_protection":    nil,
					"tags":                   nil,
					"kms_key_id":             nil,
					"iops":                   nil,
					"reverse_slice":          []any{},
					"reverse_bool":           false,
					"nested_block": []any{
						map[string]any{
							"name":             "app",
							"enabled":          nil,
							"cidrs":            nil,
							"resource_version": "10",
						},
					},
				},
				After: map[string]any{
					"vpc_security_group_ids": []any{},
					"deletion_protection":    false,
					"tags":                   map[string]any{},
					"kms_key_id":             "",
					"iops":                   float64(0),
					"reverse_slice":          nil,
					"reverse_bool":           nil,
					"nested_block": []any{
						map[string]any{
							"name":             "app",
							"enabled":          false,
							"cidrs":            []any{},
							"extra_default":    false,
							"resource_version": "11",
						},
					},
				},
			},
		}

		changed := []string{
			"deletion_protection", "iops", "kms_key_id", "nested_block",
			"reverse_bool", "reverse_slice", "tags", "vpc_security_group_ids",
		}
		keys, ok := FilterMeaningfulDriftKeys(rd, changed, redact.Result{}, nil, nil, defaultCfg)
		if ok || len(keys) != 0 {
			t.Fatalf("expected all null/empty/zero normalizations ignored, got keys=%v ok=%v", keys, ok)
		}
	})

	t.Run("retains real changes from null or real toggles to false/empty", func(t *testing.T) {
		rd := &tfjson.ResourceChange{
			Address: "aws_db_instance.primary",
			Type:    "aws_db_instance",
			Name:    "primary",
			Mode:    tfjson.ManagedResourceMode,
			Change: &tfjson.Change{
				Actions: tfjson.Actions{tfjson.ActionUpdate},
				Before: map[string]any{
					"publicly_accessible":    nil,
					"deletion_protection":    true,
					"vpc_security_group_ids": nil,
					"removed_list":           []any{"sg-123"},
					"cleared_string":         "prod",
					"zeroed_retention":       float64(7),
				},
				After: map[string]any{
					"publicly_accessible":    true,
					"deletion_protection":    false,
					"vpc_security_group_ids": []any{"sg-rogue"},
					"removed_list":           []any{},
					"cleared_string":         "",
					"zeroed_retention":       float64(0),
				},
			},
		}

		changed := []string{
			"cleared_string", "deletion_protection", "publicly_accessible",
			"removed_list", "vpc_security_group_ids", "zeroed_retention",
		}
		keys, ok := FilterMeaningfulDriftKeys(rd, changed, redact.Result{}, nil, nil, defaultCfg)
		if !ok || !reflect.DeepEqual(keys, changed) {
			t.Fatalf("expected all real changes retained:\ngot:  %v (ok=%v)\nwant: %v", keys, ok, changed)
		}
	})

	t.Run("plan.configuration ignores unconfigured provider fields while keeping user-configured fields", func(t *testing.T) {
		planCfg := &tfjson.Config{
			RootModule: &tfjson.ConfigModule{
				ModuleCalls: map[string]*tfjson.ModuleCall{
					"db": {
						Module: &tfjson.ConfigModule{
							Resources: []*tfjson.ConfigResource{
								{
									Address: "aws_db_instance.primary",
									Mode:    tfjson.ManagedResourceMode,
									Type:    "aws_db_instance",
									Name:    "primary",
									Expressions: map[string]*tfjson.Expression{
										"instance_class":      {ExpressionData: &tfjson.ExpressionData{ConstantValue: "db.t3.medium"}},
										"deletion_protection": {ExpressionData: &tfjson.ExpressionData{ConstantValue: nil}},
									},
								},
							},
						},
					},
				},
			},
		}

		rd := &tfjson.ResourceChange{
			Address:       "module.db[0].aws_db_instance.primary",
			ModuleAddress: "module.db[0]",
			Mode:          tfjson.ManagedResourceMode,
			Type:          "aws_db_instance",
			Name:          "primary",
			Change: &tfjson.Change{
				Actions: tfjson.Actions{tfjson.ActionUpdate},
				Before: map[string]any{
					"storage_throughput":   float64(125),
					"ca_cert_identifier":   "rds-ca-2019",
					"last_restorable_time": "2026-11-28T00:00:00Z",
					"deletion_protection":  nil,
					"instance_class":       "db.t3.medium",
				},
				After: map[string]any{
					"storage_throughput":   float64(250),
					"ca_cert_identifier":   "rds-ca-rsa2048-g1",
					"last_restorable_time": "2026-11-29T00:00:00Z",
					"deletion_protection":  false,
					"instance_class":       "db.t3.large",
				},
			},
		}

		changed := []string{"ca_cert_identifier", "deletion_protection", "instance_class", "last_restorable_time", "storage_throughput"}
		keys, ok := FilterMeaningfulDriftKeys(rd, changed, redact.Result{}, planCfg, nil, defaultCfg)
		want := []string{"instance_class"}
		if !ok || !reflect.DeepEqual(keys, want) {
			t.Fatalf("expected only user-configured instance_class retained, got %v (ok=%v)", keys, ok)
		}
	})

	t.Run("configured built-in provider field like aws_s3_object.etag is retained unless user-ignored", func(t *testing.T) {
		planCfg := &tfjson.Config{
			RootModule: &tfjson.ConfigModule{
				Resources: []*tfjson.ConfigResource{
					{
						Address: "aws_s3_object.config",
						Mode:    tfjson.ManagedResourceMode,
						Type:    "aws_s3_object",
						Name:    "config",
						Expressions: map[string]*tfjson.Expression{
							"etag": {ExpressionData: &tfjson.ExpressionData{References: []string{"filemd5"}}},
						},
					},
				},
			},
		}
		rd := &tfjson.ResourceChange{
			Address: "aws_s3_object.config",
			Mode:    tfjson.ManagedResourceMode,
			Type:    "aws_s3_object",
			Name:    "config",
			Change: &tfjson.Change{
				Actions: tfjson.Actions{tfjson.ActionUpdate},
				Before:  map[string]any{"etag": "aaa"},
				After:   map[string]any{"etag": "bbb"},
			},
		}

		keys, ok := FilterMeaningfulDriftKeys(rd, []string{"etag"}, redact.Result{}, planCfg, nil, defaultCfg)
		if !ok || !reflect.DeepEqual(keys, []string{"etag"}) {
			t.Fatalf("expected user-configured etag retained, got %v (ok=%v)", keys, ok)
		}

		// User whitelist overrides even HCL-configured attributes.
		userCfg := config.Default()
		userCfg.Drift.IgnoreAttributes = []string{"aws_s3_object.etag"}
		keys2, ok2 := FilterMeaningfulDriftKeys(rd, []string{"etag"}, redact.Result{}, planCfg, nil, userCfg)
		if ok2 || len(keys2) != 0 {
			t.Fatalf("expected user-whitelisted aws_s3_object.etag ignored, got %v (ok=%v)", keys2, ok2)
		}
	})

	t.Run("unconfigured attribute concretely reconciled in resource_changes is retained (e.g. dynamic block)", func(t *testing.T) {
		planCfg := &tfjson.Config{
			RootModule: &tfjson.ConfigModule{
				Resources: []*tfjson.ConfigResource{
					{
						Address: "aws_security_group.web",
						Mode:    tfjson.ManagedResourceMode,
						Type:    "aws_security_group",
						Name:    "web",
						Expressions: map[string]*tfjson.Expression{
							"name": {ExpressionData: &tfjson.ExpressionData{ConstantValue: "web-sg"}},
						},
					},
				},
			},
		}
		rd := &tfjson.ResourceChange{
			Address: "aws_security_group.web",
			Mode:    tfjson.ManagedResourceMode,
			Type:    "aws_security_group",
			Name:    "web",
			Change: &tfjson.Change{
				Actions: tfjson.Actions{tfjson.ActionUpdate},
				Before:  map[string]any{"ingress": []any{map[string]any{"from_port": 443}}},
				After:   map[string]any{"ingress": []any{map[string]any{"from_port": 443}, map[string]any{"from_port": 22}}},
			},
		}
		plannedRC := &tfjson.ResourceChange{
			Address: "aws_security_group.web",
			Mode:    tfjson.ManagedResourceMode,
			Type:    "aws_security_group",
			Name:    "web",
			Change: &tfjson.Change{
				Actions: tfjson.Actions{tfjson.ActionUpdate},
				Before:  map[string]any{"ingress": []any{map[string]any{"from_port": 443}, map[string]any{"from_port": 22}}},
				After:   map[string]any{"ingress": []any{map[string]any{"from_port": 443}}},
			},
		}

		keys, ok := FilterMeaningfulDriftKeys(rd, []string{"ingress"}, redact.Result{}, planCfg, plannedRC, defaultCfg)
		if !ok || !reflect.DeepEqual(keys, []string{"ingress"}) {
			t.Fatalf("expected concretely reconciled unconfigured attribute retained, got %v (ok=%v)", keys, ok)
		}

		// If plannedRC has after_unknown=true for that key, it's provider-recomputed, NOT reconciled.
		plannedRC.Change.AfterUnknown = map[string]any{"ingress": true}
		keys2, ok2 := FilterMeaningfulDriftKeys(rd, []string{"ingress"}, redact.Result{}, planCfg, plannedRC, defaultCfg)
		if ok2 || len(keys2) != 0 {
			t.Fatalf("expected after_unknown computed field ignored, got %v (ok=%v)", keys2, ok2)
		}
	})

	t.Run("whole-resource out-of-band delete is always meaningful", func(t *testing.T) {
		rd := &tfjson.ResourceChange{
			Address: "aws_s3_bucket.manual_deleted",
			Mode:    tfjson.ManagedResourceMode,
			Type:    "aws_s3_bucket",
			Name:    "manual_deleted",
			Change: &tfjson.Change{
				Actions: tfjson.Actions{tfjson.ActionDelete},
				Before:  map[string]any{"bucket": "prod-data"},
				After:   nil,
			},
		}
		keys, ok := FilterMeaningfulDriftKeys(rd, []string{"bucket"}, redact.Result{}, nil, nil, defaultCfg)
		if !ok || !reflect.DeepEqual(keys, []string{"bucket"}) {
			t.Fatalf("expected out-of-band delete always meaningful, got %v (ok=%v)", keys, ok)
		}
	})

	t.Run("disabling ignore_null_to_empty and ignore_unconfigured restores strict mode", func(t *testing.T) {
		strictCfg := config.Default()
		strictCfg.Drift.IgnoreNullToEmpty = false
		strictCfg.Drift.IgnoreUnconfigured = false

		planCfg := &tfjson.Config{
			RootModule: &tfjson.ConfigModule{
				Resources: []*tfjson.ConfigResource{
					{
						Address:     "aws_db_instance.primary",
						Mode:        tfjson.ManagedResourceMode,
						Type:        "aws_db_instance",
						Name:        "primary",
						Expressions: map[string]*tfjson.Expression{"identifier": {ExpressionData: &tfjson.ExpressionData{ConstantValue: "db"}}},
					},
				},
			},
		}
		rd := &tfjson.ResourceChange{
			Address: "aws_db_instance.primary",
			Mode:    tfjson.ManagedResourceMode,
			Type:    "aws_db_instance",
			Name:    "primary",
			Change: &tfjson.Change{
				Actions: tfjson.Actions{tfjson.ActionUpdate},
				Before:  map[string]any{"deletion_protection": nil, "storage_throughput": float64(125)},
				After:   map[string]any{"deletion_protection": false, "storage_throughput": float64(250)},
			},
		}
		keys, ok := FilterMeaningfulDriftKeys(rd, []string{"deletion_protection", "storage_throughput"}, redact.Result{}, planCfg, nil, strictCfg)
		if !ok || !reflect.DeepEqual(keys, []string{"deletion_protection", "storage_throughput"}) {
			t.Fatalf("expected strict config to keep both keys, got %v (ok=%v)", keys, ok)
		}
	})
}

func TestOutOfBandDriftDetectorDirectFiltering(t *testing.T) {
	cfg := config.Default()
	cfg.Drift.IgnoreAttributes = []string{"desired_count"}

	d := model.NewTerraformDigest()
	tc := model.TerraformChangesFromDigest(d)
	tc.Drift = []model.DriftEntry{
		{Address: "aws_db_instance.noise_only", RiskTier: model.RiskTierStateful, Actions: []string{"update"}, ChangedKeys: []string{"last_restorable_time", "deletion_protection"}},
		{Address: "aws_ecs_service.whitelisted", RiskTier: model.RiskTierStandard, Actions: []string{"update"}, ChangedKeys: []string{"desired_count"}},
		{Address: "aws_security_group.real", RiskTier: model.RiskTierSecurity, Actions: []string{"update"}, ChangedKeys: []string{"ingress"}},
		{Address: "aws_secretsmanager_secret_version.secret", RiskTier: model.RiskTierStandard, Actions: []string{"update"}, ChangedKeys: []string{"secret_string"}},
	}

	valChanged := true
	ctx := &detector.DetectContext{
		Adapter: model.AdapterTerraform,
		Config:  cfg,
		Digest:  d,
		AdapterData: &DetectData{
			Drift: []*tfjson.ResourceChange{
				{
					Address: "aws_db_instance.noise_only",
					Type:    "aws_db_instance",
					Change: &tfjson.Change{
						Actions: tfjson.Actions{tfjson.ActionUpdate},
						Before:  map[string]any{"last_restorable_time": "T1", "deletion_protection": nil},
						After:   map[string]any{"last_restorable_time": "T2", "deletion_protection": false},
					},
				},
				{
					Address: "aws_ecs_service.whitelisted",
					Type:    "aws_ecs_service",
					Change: &tfjson.Change{
						Actions: tfjson.Actions{tfjson.ActionUpdate},
						Before:  map[string]any{"desired_count": float64(2)},
						After:   map[string]any{"desired_count": float64(4)},
					},
				},
				{
					Address: "aws_security_group.real",
					Type:    "aws_security_group",
					Change: &tfjson.Change{
						Actions: tfjson.Actions{tfjson.ActionUpdate},
						Before:  map[string]any{"ingress": []any{}},
						After:   map[string]any{"ingress": []any{map[string]any{"from_port": 22}}},
					},
				},
				{
					Address: "aws_secretsmanager_secret_version.secret",
					Type:    "aws_secretsmanager_secret_version",
					Change: &tfjson.Change{
						Actions: tfjson.Actions{tfjson.ActionUpdate},
						Before:  map[string]any{"secret_string": redact.RedactedSentinel},
						After:   map[string]any{"secret_string": redact.RedactedSentinel},
					},
				},
			},
			DriftRedactions: map[string]redact.Result{
				"aws_secretsmanager_secret_version.secret": {
					RedactedCount: 1,
					Root: &redact.MetaNode{
						Children: map[string]*redact.MetaNode{
							"secret_string": {Redacted: true, ValueChanged: &valChanged},
						},
					},
				},
			},
		},
	}

	anoms, err := (OutOfBandDriftDetector{}).Detect(ctx)
	if err != nil {
		t.Fatalf("Detect error: %v", err)
	}
	if len(anoms) != 2 {
		t.Fatalf("expected exactly 2 meaningful drift anomalies (real + secret), got %+v", anoms)
	}
	gotAddrs := []string{anoms[0].Address, anoms[1].Address}
	wantAddrs := []string{"aws_security_group.real", "aws_secretsmanager_secret_version.secret"}
	if !reflect.DeepEqual(gotAddrs, wantAddrs) {
		t.Fatalf("unexpected drifted anomaly addresses: got=%v want=%v", gotAddrs, wantAddrs)
	}
}
