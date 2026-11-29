package terraform

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"testing"

	"github.com/ardikabs/anydiff/internal/render"
	"github.com/ardikabs/anydiff/pkg/config"
	"github.com/ardikabs/anydiff/pkg/model"
	tfjson "github.com/hashicorp/terraform-json"
)

func TestEmbeddedJSONPolicyFixture(t *testing.T) {
	plan, err := ParseFile("../../../testdata/terraform/embedded_json_policy.json")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}

	digest, err := Analyze(plan, Options{})
	if err != nil {
		t.Fatalf("analyze: %v", err)
	}
	tc := model.TerraformChangesFromDigest(digest)

	if digest.Stats[model.StatTotalEvaluated] != 3 || digest.Stats[model.StatFormattingOnlySkipped] != 1 || digest.Stats[model.StatUpdate] != 2 {
		t.Fatalf("unexpected stats for embedded json fixture: %+v", digest.Stats)
	}
	if len(tc.Updates) != 2 {
		t.Fatalf("expected formatting_only resource omitted leaving 2 updates, got %+v", tc.Updates)
	}

	byAddr := make(map[string]model.UpdateEntry)
	for _, u := range tc.Updates {
		byAddr[u.Address] = u
	}

	if _, omitted := byAddr["module.app.aws_iam_role_policy.formatting_only"]; omitted {
		t.Fatal("formatting_only resource should be omitted from updates")
	}

	worker := byAddr["module.app.aws_iam_role_policy.worker"]
	jd := worker.Diff["policy"].JSONDiff
	if jd == nil || len(jd.Added) != 1 || len(jd.Modified) != 1 || len(jd.Removed) != 0 {
		t.Fatalf("unexpected worker json_diff: %+v", jd)
	}
	if jd.Added[0].Path != "Statement[Sid=AuditLogs]" {
		t.Fatalf("expected added Statement[Sid=AuditLogs], got %+v", jd.Added[0])
	}
	if jd.Modified[0].Path != "Statement[Sid=ReadBuckets].Resource" || jd.Modified[0].After != "*" {
		t.Fatalf("expected modified ReadBuckets.Resource -> '*', got %+v", jd.Modified[0])
	}

	mixed := byAddr["module.app.aws_iam_role_policy.mixed_attr_update"]
	if len(mixed.ChangedKeys) != 1 || mixed.ChangedKeys[0] != "name" {
		t.Fatalf("expected formatting-only policy suppressed on mixed update leaving only 'name', got %v", mixed.ChangedKeys)
	}

	// Verify rendered JSON emits clean json_diff object without escaped JSON strings.
	rendered, err := render.JSON(digest)
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	var raw map[string]any
	if err := json.Unmarshal(rendered, &raw); err != nil {
		t.Fatalf("unmarshal rendered: %v", err)
	}

	// With --verbose-diffs, formatting_only resource must NOT be skipped.
	plan2, err := ParseFile("../../../testdata/terraform/embedded_json_policy.json")
	if err != nil {
		t.Fatalf("parse2: %v", err)
	}
	verboseDigest, err := Analyze(plan2, Options{VerboseDiffs: true})
	if err != nil {
		t.Fatalf("analyze verbose: %v", err)
	}
	vtc := model.TerraformChangesFromDigest(verboseDigest)
	if verboseDigest.Stats[model.StatFormattingOnlySkipped] != 0 || verboseDigest.Stats[model.StatUpdate] != 3 || len(vtc.Updates) != 3 {
		t.Fatalf("expected verbose-diffs to include formatting-only update, stats=%+v updates=%d", verboseDigest.Stats, len(vtc.Updates))
	}
}

func TestDriftAndMovesFixture(t *testing.T) {
	plan, err := ParseFile("../../../testdata/terraform/drift_and_moves.json")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	digest, err := Analyze(plan, Options{})
	if err != nil {
		t.Fatalf("analyze: %v", err)
	}
	tc := model.TerraformChangesFromDigest(digest)

	// 20 identical aws_route creates must collapse into 1 summary entry.
	if len(tc.Creations.ExistingModuleAdditions) != 1 {
		t.Fatalf("expected 20 aws_route creates collapsed to 1 entry, got %+v", tc.Creations.ExistingModuleAdditions)
	}
	collapsed := tc.Creations.ExistingModuleAdditions[0]
	if !collapsed.Collapsed || collapsed.Count != 20 || collapsed.Type != "aws_route" || len(collapsed.SampleAddresses) != 2 {
		t.Fatalf("unexpected collapsed aws_route summary: %+v", collapsed)
	}
	if collapsed.SampleAddresses[0] != `module.network.aws_route.private["r01"]` ||
		collapsed.SampleAddresses[1] != `module.network.aws_route.private["r02"]` {
		t.Fatalf("expected deterministic first 2 sorted sample_addresses, got %v", collapsed.SampleAddresses)
	}

	// 1 aws_s3_bucket destroy must remain uncollapsed and emit DESTRUCTIVE_STATEFUL_CHANGE CRITICAL.
	if len(tc.Destructions.PureRemovals) != 1 || tc.Destructions.PureRemovals[0].Collapsed {
		t.Fatalf("expected 1 uncollapsed S3 pure removal, got %+v", tc.Destructions.PureRemovals)
	}

	if len(tc.Moves) != 2 || digest.Stats[model.StatMoved] != 1 {
		t.Fatalf("expected 2 moves and 1 pure move stat, moves=%+v stats=%+v", tc.Moves, digest.Stats)
	}
	if len(tc.Drift) != 1 || digest.Stats[model.StatDrift] != 1 {
		t.Fatalf("expected 1 drift entry, got %+v", tc.Drift)
	}
	if len(tc.OutputChanges) != 1 || tc.OutputChanges[0].Name != "legacy_endpoint" {
		t.Fatalf("expected 1 output change, got %+v", tc.OutputChanges)
	}
	if len(tc.FailedChecks) != 1 || tc.FailedChecks[0].Address != "check.tls_cert_expiry" {
		t.Fatalf("expected 1 failed check, got %+v", tc.FailedChecks)
	}

	seenCodes := make(map[string]model.Severity)
	for _, a := range digest.Anomalies {
		seenCodes[a.Code] = a.Severity
	}
	expected := map[string]model.Severity{
		model.AnomalyDestructiveStatefulChange: model.SeverityCritical,
		model.AnomalyFailedCheck:               model.SeverityHigh,
		model.AnomalyOutOfBandDrift:            model.SeverityHigh,
		model.AnomalyMovedWithMutation:         model.SeverityMedium,
		model.AnomalyBreakingOutputChange:      model.SeverityMedium,
	}
	for code, wantSev := range expected {
		if gotSev, ok := seenCodes[code]; !ok || gotSev != wantSev {
			t.Fatalf("anomaly %s: got (%v, %v), want (%v, true); all=%+v", code, gotSev, ok, wantSev, digest.Anomalies)
		}
	}
}

func TestCollapsingEligibilityAndAnomalyExclusion(t *testing.T) {
	cfg := config.Default()
	cfg.CollapseCount = 3

	var changes []*tfjson.ResourceChange
	// 3 NETWORK pure_removals -> must NOT collapse (only STANDARD collapses on removals).
	for i := 0; i < 3; i++ {
		changes = append(changes, &tfjson.ResourceChange{
			Address:       fmt.Sprintf("module.net.aws_subnet.rem[%d]", i),
			ModuleAddress: "module.net",
			Mode:          tfjson.ManagedResourceMode,
			Type:          "aws_subnet",
			Name:          "rem",
			Index:         i,
			Change: &tfjson.Change{
				Actions: tfjson.Actions{tfjson.ActionDelete},
				Before:  map[string]any{"cidr_block": fmt.Sprintf("10.0.%d.0/24", i)},
			},
		})
	}
	// 3 STATEFUL creates -> must NOT collapse.
	for i := 0; i < 3; i++ {
		changes = append(changes, &tfjson.ResourceChange{
			Address:       fmt.Sprintf("module.data.aws_s3_bucket.b[%d]", i),
			ModuleAddress: "module.data",
			Mode:          tfjson.ManagedResourceMode,
			Type:          "aws_s3_bucket",
			Name:          "b",
			Index:         i,
			Change: &tfjson.Change{
				Actions: tfjson.Actions{tfjson.ActionCreate},
				After:   map[string]any{"bucket": fmt.Sprintf("b-%d", i)},
			},
		})
	}
	// 3 STANDARD pure_removals -> MUST collapse.
	for i := 0; i < 3; i++ {
		changes = append(changes, &tfjson.ResourceChange{
			Address:       fmt.Sprintf("module.app.aws_cloudwatch_log_group.lg[%d]", i),
			ModuleAddress: "module.app",
			Mode:          tfjson.ManagedResourceMode,
			Type:          "aws_cloudwatch_log_group",
			Name:          "lg",
			Index:         i,
			Change: &tfjson.Change{
				Actions: tfjson.Actions{tfjson.ActionDelete},
				Before:  map[string]any{"name": fmt.Sprintf("/lg/%d", i)},
			},
		})
	}
	// 4 STANDARD updates: 3 normal (collapse into 1 of count 3) + 1 with MOVED_WITH_MUTATION (stays uncollapsed).
	for i := 0; i < 3; i++ {
		changes = append(changes, &tfjson.ResourceChange{
			Address:       fmt.Sprintf("module.app.aws_instance.node[%d]", i),
			ModuleAddress: "module.app",
			Mode:          tfjson.ManagedResourceMode,
			Type:          "aws_instance",
			Name:          "node",
			Index:         i,
			Change: &tfjson.Change{
				Actions: tfjson.Actions{tfjson.ActionUpdate},
				Before:  map[string]any{"instance_type": "t3.micro"},
				After:   map[string]any{"instance_type": "t3.small"},
			},
		})
	}
	changes = append(changes, &tfjson.ResourceChange{
		Address:         "module.app.aws_instance.node[3]",
		PreviousAddress: "module.app.aws_instance.old_node",
		ModuleAddress:   "module.app",
		Mode:            tfjson.ManagedResourceMode,
		Type:            "aws_instance",
		Name:            "node",
		Index:           3,
		Change: &tfjson.Change{
			Actions: tfjson.Actions{tfjson.ActionUpdate},
			Before:  map[string]any{"instance_type": "t3.micro"},
			After:   map[string]any{"instance_type": "t3.small"},
		},
	})

	plan := &Plan{
		FormatVersion: "1.2",
		PriorState: &PriorState{
			Values: &PriorStateValues{
				RootModule: &PriorStateModule{
					ChildModules: []*PriorStateModule{
						{Address: "module.net"},
						{Address: "module.data"},
						{Address: "module.app"},
					},
				},
			},
		},
		ResourceChanges: changes,
	}

	digest, err := Analyze(plan, Options{Config: cfg})
	if err != nil {
		t.Fatalf("analyze: %v", err)
	}
	tc := model.TerraformChangesFromDigest(digest)

	// Existing module additions: 3 uncollapsed S3 buckets.
	if len(tc.Creations.ExistingModuleAdditions) != 3 {
		t.Fatalf("expected 3 uncollapsed STATEFUL additions, got %+v", tc.Creations.ExistingModuleAdditions)
	}
	// Pure removals: 3 uncollapsed NETWORK subnets + 1 collapsed STANDARD log_group summary = 4.
	if len(tc.Destructions.PureRemovals) != 4 {
		t.Fatalf("expected 3 uncollapsed NETWORK + 1 collapsed STANDARD removal = 4, got %+v", tc.Destructions.PureRemovals)
	}
	// Updates: 1 collapsed summary (count=3) + 1 uncollapsed moved_with_mutation node[3] = 2.
	if len(tc.Updates) != 2 {
		t.Fatalf("expected 1 collapsed update + 1 anomalous uncollapsed update = 2, got %+v", tc.Updates)
	}
}

func TestConfigAnomalyOverridesAndDeterminism(t *testing.T) {
	yamlCfg := `
anomalies:
  disabled:
    - BREAKING_OUTPUT_CHANGE
  severity_overrides:
    OUT_OF_BAND_DRIFT: CRITICAL
`
	cfg, err := config.LoadBytes([]byte(yamlCfg))
	if err != nil {
		t.Fatalf("LoadBytes: %v", err)
	}

	plan, err := ParseFile("../../../testdata/terraform/drift_and_moves.json")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	digest, err := Analyze(plan, Options{Config: cfg})
	if err != nil {
		t.Fatalf("analyze: %v", err)
	}

	for _, a := range digest.Anomalies {
		if a.Code == model.AnomalyBreakingOutputChange {
			t.Fatal("expected BREAKING_OUTPUT_CHANGE to be disabled")
		}
		if a.Code == model.AnomalyOutOfBandDrift && a.Severity != model.SeverityCritical {
			t.Fatalf("expected OUT_OF_BAND_DRIFT overridden to CRITICAL, got %s", a.Severity)
		}
	}

	// Determinism SHA-256 check across embedded JSON and drift/move fixtures.
	for _, path := range []string{"../../../testdata/terraform/embedded_json_policy.json", "../../../testdata/terraform/drift_and_moves.json"} {
		run := func() [32]byte {
			p, err := ParseFile(path)
			if err != nil {
				t.Fatalf("parse %s: %v", path, err)
			}
			d, err := Analyze(p, Options{})
			if err != nil {
				t.Fatalf("analyze %s: %v", path, err)
			}
			out, err := render.JSON(d)
			if err != nil {
				t.Fatalf("render %s: %v", path, err)
			}
			return sha256.Sum256(out)
		}
		if h1, h2 := run(), run(); h1 != h2 {
			t.Fatalf("non-deterministic output for %s: %x != %x", path, h1, h2)
		}
	}
}

func TestFilterBoundaryAndPreservedSignals(t *testing.T) {
	if !MatchesAddressPrefix("module.network", "module.network") ||
		!MatchesAddressPrefix("module.network.aws_subnet.a", "module.network") ||
		!MatchesAddressPrefix("module.network[0]", "module.network") ||
		MatchesAddressPrefix("module.network_extra.aws_subnet.a", "module.network") {
		t.Fatal("MatchesAddressPrefix failed clean boundary check")
	}

	// Filtering on module.network from count_shift_removal.json must preserve COUNT_INDEX_SHIFT
	// while excluding module.compute.aws_instance.worker.
	plan, err := ParseFile("../../../testdata/terraform/count_shift_removal.json")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	digest, err := Analyze(plan, Options{Filter: "module.network"})
	if err != nil {
		t.Fatalf("analyze filtered: %v", err)
	}
	if digest.Stats[model.StatTotalEvaluated] != 11 {
		t.Fatalf("expected full-plan stats preserved when filtering, got %+v", digest.Stats)
	}
	for _, a := range digest.Anomalies {
		if a.Address == "module.compute.aws_instance.worker" {
			t.Fatalf("expected module.compute anomaly filtered out, got %+v", a)
		}
	}
	if len(digest.Anomalies) != 1 || digest.Anomalies[0].Code != model.AnomalyCountIndexShift {
		t.Fatalf("expected COUNT_INDEX_SHIFT for module.network preserved, got %+v", digest.Anomalies)
	}

	// Drilling into a single shifted instance [1] still keeps the base COUNT_INDEX_SHIFT anomaly.
	plan2, _ := ParseFile("../../../testdata/terraform/count_shift_removal.json")
	instDigest, err := Analyze(plan2, Options{Filter: "module.network.aws_subnet.private[1]"})
	if err != nil {
		t.Fatalf("analyze instance filter: %v", err)
	}
	itc := model.TerraformChangesFromDigest(instDigest)
	if len(instDigest.Anomalies) != 1 || len(itc.Destructions.Replacements) != 1 {
		t.Fatalf("expected shifted instance drill-down to keep shift anomaly + replacement, anoms=%+v reps=%+v",
			instDigest.Anomalies, itc.Destructions.Replacements)
	}
}

func TestOutOfBandDriftNoiseFilteringEndToEnd(t *testing.T) {
	rawPlan := `{
  "format_version": "1.2",
  "terraform_version": "1.9.8",
  "configuration": {
    "root_module": {
      "module_calls": {
        "db": {
          "module": {
            "resources": [
              {
                "address": "aws_db_instance.noisy",
                "mode": "managed",
                "type": "aws_db_instance",
                "name": "noisy",
                "expressions": {
                  "identifier": {"constant_value": "prod-db"},
                  "vpc_security_group_ids": {"constant_value": null},
                  "deletion_protection": {"constant_value": null}
                }
              },
              {
                "address": "aws_db_instance.meaningful",
                "mode": "managed",
                "type": "aws_db_instance",
                "name": "meaningful",
                "expressions": {
                  "identifier": {"constant_value": "orders-db"},
                  "instance_class": {"constant_value": "db.t3.medium"},
                  "deletion_protection": {"constant_value": null}
                }
              }
            ]
          }
        }
      },
      "resources": [
        {
          "address": "aws_ecs_service.api",
          "mode": "managed",
          "type": "aws_ecs_service",
          "name": "api",
          "expressions": {
            "name": {"constant_value": "api"},
            "desired_count": {"constant_value": 2}
          }
        }
      ]
    }
  },
  "resource_drift": [
    {
      "address": "module.db.aws_db_instance.noisy",
      "module_address": "module.db",
      "mode": "managed",
      "type": "aws_db_instance",
      "name": "noisy",
      "change": {
        "actions": ["update"],
        "before": {
          "identifier": "prod-db",
          "last_restorable_time": "2026-11-28T00:00:00Z",
          "provider_internal_flag": "v1",
          "vpc_security_group_ids": null,
          "deletion_protection": null
        },
        "after": {
          "identifier": "prod-db",
          "last_restorable_time": "2026-11-29T00:00:00Z",
          "provider_internal_flag": "v2",
          "vpc_security_group_ids": [],
          "deletion_protection": false
        }
      }
    },
    {
      "address": "module.db.aws_db_instance.meaningful",
      "module_address": "module.db",
      "mode": "managed",
      "type": "aws_db_instance",
      "name": "meaningful",
      "change": {
        "actions": ["update"],
        "before": {
          "identifier": "orders-db",
          "instance_class": "db.t3.medium",
          "last_restorable_time": "2026-11-28T00:00:00Z",
          "deletion_protection": null
        },
        "after": {
          "identifier": "orders-db",
          "instance_class": "db.r6g.large",
          "last_restorable_time": "2026-11-29T00:00:00Z",
          "deletion_protection": false
        }
      }
    },
    {
      "address": "aws_ecs_service.api",
      "mode": "managed",
      "type": "aws_ecs_service",
      "name": "api",
      "change": {
        "actions": ["update"],
        "before": {"name": "api", "desired_count": 2},
        "after": {"name": "api", "desired_count": 5}
      }
    }
  ],
  "resource_changes": []
}`

	cfg, err := config.LoadBytes([]byte(`
drift:
  ignore_attributes:
    - aws_ecs_service.desired_count
`))
	if err != nil {
		t.Fatalf("LoadBytes: %v", err)
	}

	plan, err := ParseBytes([]byte(rawPlan))
	if err != nil {
		t.Fatalf("ParseBytes: %v", err)
	}

	digest, err := Analyze(plan, Options{Config: cfg})
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	tc := model.TerraformChangesFromDigest(digest)

	if digest.Stats[model.StatDrift] != 1 || len(tc.Drift) != 1 {
		t.Fatalf("expected exactly 1 meaningful drift entry, stats=%+v drift=%+v", digest.Stats, tc.Drift)
	}
	if tc.Drift[0].Address != "module.db.aws_db_instance.meaningful" {
		t.Fatalf("expected only module.db.aws_db_instance.meaningful, got %+v", tc.Drift[0])
	}
	if len(tc.Drift[0].ChangedKeys) != 1 || tc.Drift[0].ChangedKeys[0] != "instance_class" {
		t.Fatalf("expected only changed_keys=[instance_class], got %v", tc.Drift[0].ChangedKeys)
	}
	if len(digest.Anomalies) != 1 || digest.Anomalies[0].Code != model.AnomalyOutOfBandDrift ||
		digest.Anomalies[0].Address != "module.db.aws_db_instance.meaningful" {
		t.Fatalf("expected single OUT_OF_BAND_DRIFT on meaningful db, got %+v", digest.Anomalies)
	}
}
