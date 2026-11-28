package terraform

import (
	"crypto/sha256"
	"fmt"
	"testing"

	"github.com/ardikabs/anydiff/internal/render"
	"github.com/ardikabs/anydiff/pkg/model"
	tfjson "github.com/hashicorp/terraform-json"
)

func TestCountShiftRemovalFixture(t *testing.T) {
	plan, err := ParseFile("../../../testdata/terraform/count_shift_removal.json")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	digest, err := Analyze(plan, Options{})
	if err != nil {
		t.Fatalf("analyze: %v", err)
	}

	shifts := make(map[string]model.Anomaly)
	for _, a := range digest.Anomalies {
		if a.Code == model.AnomalyCountIndexShift {
			shifts[a.Address] = a
		}
		if a.Code == model.AnomalyPossibleMissingMovedBlock {
			t.Fatalf("did not expect POSSIBLE_MISSING_MOVED_BLOCK, got %+v", a)
		}
	}

	if _, bad := shifts["module.network.aws_subnet.public"]; bad {
		t.Fatalf("public subnet boilerplate update + tail delete must NOT trigger COUNT_INDEX_SHIFT: %+v", shifts["module.network.aws_subnet.public"])
	}

	priv, ok := shifts["module.network.aws_subnet.private"]
	if !ok {
		t.Fatalf("expected COUNT_INDEX_SHIFT on module.network.aws_subnet.private, got %+v", shifts)
	}
	if priv.Severity != model.SeverityCritical || priv.RiskTier != model.RiskTierNetwork {
		t.Fatalf("expected CRITICAL/NETWORK on private subnet shift, got %+v", priv)
	}
	if priv.Evidence["offset"] != 2 {
		t.Fatalf("expected multi-element removal offset=2, got %v", priv.Evidence["offset"])
	}
	pairs := priv.Evidence["shifted_pairs"].([]map[string]any)
	if len(pairs) != 2 {
		t.Fatalf("expected 2 shifted pairs for indices 1 & 2, got %+v", pairs)
	}

	worker, ok := shifts["module.compute.aws_instance.worker"]
	if !ok {
		t.Fatalf("expected COUNT_INDEX_SHIFT on module.compute.aws_instance.worker, got %+v", shifts)
	}
	if worker.Severity != model.SeverityHigh || worker.RiskTier != model.RiskTierStandard {
		t.Fatalf("expected HIGH/STANDARD on worker shift, got %+v", worker)
	}
}

func TestCountShiftInsertionFixture(t *testing.T) {
	plan, err := ParseFile("../../../testdata/terraform/count_shift_insertion.json")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	digest, err := Analyze(plan, Options{})
	if err != nil {
		t.Fatalf("analyze: %v", err)
	}

	var shift *model.Anomaly
	for i := range digest.Anomalies {
		a := &digest.Anomalies[i]
		if a.Code == model.AnomalyCountIndexShift {
			shift = a
		}
		if a.Code == model.AnomalyPossibleMissingMovedBlock {
			t.Fatalf("explained insertion shift must not emit POSSIBLE_MISSING_MOVED_BLOCK: %+v", a)
		}
	}
	if shift == nil {
		t.Fatalf("expected COUNT_INDEX_SHIFT for insertion fixture, got %+v", digest.Anomalies)
	}
	if shift.Severity != model.SeverityCritical || shift.Evidence["offset"] != 1 {
		t.Fatalf("unexpected insertion shift anomaly: %+v", shift)
	}
}

func TestCountShiftModuleFixture(t *testing.T) {
	plan, err := ParseFile("../../../testdata/terraform/count_shift_module.json")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	digest, err := Analyze(plan, Options{})
	if err != nil {
		t.Fatalf("analyze: %v", err)
	}

	var modShifts []model.Anomaly
	for _, a := range digest.Anomalies {
		if a.Code == model.AnomalyCountIndexShift {
			modShifts = append(modShifts, a)
		}
		if a.Code == model.AnomalyPossibleMissingMovedBlock {
			t.Fatalf("explained module shift must not emit POSSIBLE_MISSING_MOVED_BLOCK: %+v", a)
		}
	}
	if len(modShifts) != 1 {
		t.Fatalf("expected 1 consolidated module shift anomaly, got %+v", modShifts)
	}
	ms := modShifts[0]
	if ms.Address != "module.service" || ms.RiskTier != model.RiskTierNetwork || ms.Severity != model.SeverityCritical {
		t.Fatalf("expected consolidated module.service CRITICAL/NETWORK shift, got %+v", ms)
	}
	affected := ms.Evidence["affected_resources"].([]string)
	if len(affected) != 2 {
		t.Fatalf("expected 2 affected resources inside module.service, got %v", affected)
	}
}

func TestRepetitionMigrationFixture(t *testing.T) {
	plan, err := ParseFile("../../../testdata/terraform/repetition_migration.json")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	digest, err := Analyze(plan, Options{})
	if err != nil {
		t.Fatalf("analyze: %v", err)
	}

	var repAnoms []model.Anomaly
	for _, a := range digest.Anomalies {
		if a.Code == model.AnomalyIncompleteRepetitionMigration {
			repAnoms = append(repAnoms, a)
		}
		if a.Code == model.AnomalyPossibleMissingMovedBlock || a.Code == model.AnomalyCountIndexShift {
			t.Fatalf("repetition migration must not double-report %s: %+v", a.Code, a)
		}
	}
	if len(repAnoms) != 1 {
		t.Fatalf("expected 1 INCOMPLETE_REPETITION_MIGRATION, got %+v", repAnoms)
	}
	if repAnoms[0].Address != "module.network.aws_subnet.isolated" || repAnoms[0].Severity != model.SeverityHigh {
		t.Fatalf("unexpected repetition migration anomaly: %+v", repAnoms[0])
	}
}

func TestFormat10EmptyActionReasonShiftFallback(t *testing.T) {
	raw := `{
		"format_version": "1.0",
		"terraform_version": "1.0.11",
		"resource_changes": [
			{
				"address": "module.net.aws_subnet.s[0]",
				"module_address": "module.net",
				"mode": "managed",
				"type": "aws_subnet",
				"name": "s",
				"index": 0,
				"change": {
					"actions": ["update"],
					"before": {"cidr_block": "10.0.0.0/24", "vpc_id": "vpc-1"},
					"after": {"cidr_block": "10.0.1.0/24", "vpc_id": "vpc-1"}
				}
			},
			{
				"address": "module.net.aws_subnet.s[1]",
				"module_address": "module.net",
				"mode": "managed",
				"type": "aws_subnet",
				"name": "s",
				"index": 1,
				"change": {
					"actions": ["delete"],
					"before": {"cidr_block": "10.0.1.0/24", "vpc_id": "vpc-1"},
					"after": null
				}
			}
		]
	}`

	plan, err := ParseBytes([]byte(raw))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	digest, err := Analyze(plan, Options{})
	if err != nil {
		t.Fatalf("analyze: %v", err)
	}
	found := false
	for _, a := range digest.Anomalies {
		if a.Code == model.AnomalyCountIndexShift && a.Address == "module.net.aws_subnet.s" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected format 1.0 fallback COUNT_INDEX_SHIFT, got %+v", digest.Anomalies)
	}
}

func TestUnmappedRenameDetectionConflictAndBucketingGuard(t *testing.T) {
	plan := &Plan{
		FormatVersion:    "1.2",
		TerraformVersion: "1.9.8",
		ResourceChanges: []*tfjson.ResourceChange{
			{
				Address:       "module.app.aws_iam_role.old_worker",
				ModuleAddress: "module.app",
				Mode:          tfjson.ManagedResourceMode,
				Type:          "aws_iam_role",
				Name:          "old_worker",
				Change: &tfjson.Change{
					Actions: tfjson.Actions{tfjson.ActionDelete},
					Before: map[string]any{
						"name":               "app-worker",
						"path":               "/svc/",
						"assume_role_policy": "{}",
						"description":        "worker role",
					},
				},
			},
			{
				Address:       "module.app.aws_iam_role.jobs_worker",
				ModuleAddress: "module.app",
				Mode:          tfjson.ManagedResourceMode,
				Type:          "aws_iam_role",
				Name:          "jobs_worker",
				Change: &tfjson.Change{
					Actions: tfjson.Actions{tfjson.ActionCreate},
					After: map[string]any{
						"name":               "app-worker",
						"path":               "/svc/",
						"assume_role_policy": "{}",
						"description":        "worker role",
						"arn":                nil,
					},
					AfterUnknown: map[string]any{"arn": true},
				},
			},
			// Conflicting identity field on subnets must NOT match.
			{
				Address:       "module.net.aws_subnet.old_az",
				ModuleAddress: "module.net",
				Mode:          tfjson.ManagedResourceMode,
				Type:          "aws_subnet",
				Name:          "old_az",
				Change: &tfjson.Change{
					Actions: tfjson.Actions{tfjson.ActionDelete},
					Before: map[string]any{
						"vpc_id":     "vpc-1",
						"cidr_block": "10.8.1.0/24",
						"tags":       map[string]any{"env": "prod"},
					},
				},
			},
			{
				Address:       "module.net.aws_subnet.new_az",
				ModuleAddress: "module.net",
				Mode:          tfjson.ManagedResourceMode,
				Type:          "aws_subnet",
				Name:          "new_az",
				Change: &tfjson.Change{
					Actions: tfjson.Actions{tfjson.ActionCreate},
					After: map[string]any{
						"vpc_id":     "vpc-1",
						"cidr_block": "10.8.2.0/24",
						"tags":       map[string]any{"env": "prod"},
					},
				},
			},
		},
	}

	digest, err := Analyze(plan, Options{})
	if err != nil {
		t.Fatalf("analyze: %v", err)
	}

	var renames []model.Anomaly
	for _, a := range digest.Anomalies {
		if a.Code == model.AnomalyPossibleMissingMovedBlock {
			renames = append(renames, a)
		}
	}
	if len(renames) != 1 || renames[0].Address != "module.app.aws_iam_role.jobs_worker" {
		t.Fatalf("expected 1 POSSIBLE_MISSING_MOVED_BLOCK on iam role only, got %+v", renames)
	}

	// Verify > 2500 O(C*D) bucketing guard matches shared identity token cleanly without quadratic blowup.
	var bigChanges []*tfjson.ResourceChange
	for i := 0; i < 60; i++ {
		bigChanges = append(bigChanges,
			&tfjson.ResourceChange{
				Address: fmt.Sprintf("module.bulk.aws_s3_bucket.old_%d", i),
				Mode:    tfjson.ManagedResourceMode,
				Type:    "aws_s3_bucket",
				Name:    fmt.Sprintf("old_%d", i),
				Change: &tfjson.Change{
					Actions: tfjson.Actions{tfjson.ActionDelete},
					Before:  map[string]any{"bucket": fmt.Sprintf("b-%d", i), "acl": "private"},
				},
			},
			&tfjson.ResourceChange{
				Address: fmt.Sprintf("module.bulk.aws_s3_bucket.new_%d", i),
				Mode:    tfjson.ManagedResourceMode,
				Type:    "aws_s3_bucket",
				Name:    fmt.Sprintf("new_%d", i),
				Change: &tfjson.Change{
					Actions: tfjson.Actions{tfjson.ActionCreate},
					After:   map[string]any{"bucket": fmt.Sprintf("b-%d", i), "acl": "private"},
				},
			},
		)
	}
	bigPlan := &Plan{FormatVersion: "1.2", TerraformVersion: "1.9.8", ResourceChanges: bigChanges}
	bigDigest, err := Analyze(bigPlan, Options{})
	if err != nil {
		t.Fatalf("analyze large rename group: %v", err)
	}
	renameCount := 0
	for _, a := range bigDigest.Anomalies {
		if a.Code == model.AnomalyPossibleMissingMovedBlock {
			renameCount++
		}
	}
	if renameCount != 60 {
		t.Fatalf("expected 60 bucketed rename matches out of 60x60=3600, got %d", renameCount)
	}
}

func TestShiftAndRepetitionFixturesDeterministicSHA256(t *testing.T) {
	fixtures := []string{
		"../../../testdata/terraform/count_shift_removal.json",
		"../../../testdata/terraform/count_shift_insertion.json",
		"../../../testdata/terraform/count_shift_module.json",
		"../../../testdata/terraform/repetition_migration.json",
	}
	for _, f := range fixtures {
		run := func() [32]byte {
			p, err := ParseFile(f)
			if err != nil {
				t.Fatalf("parse %s: %v", f, err)
			}
			d, err := Analyze(p, Options{})
			if err != nil {
				t.Fatalf("analyze %s: %v", f, err)
			}
			out, err := render.JSON(d)
			if err != nil {
				t.Fatalf("render %s: %v", f, err)
			}
			return sha256.Sum256(out)
		}
		if h1, h2 := run(), run(); h1 != h2 {
			t.Fatalf("non-deterministic output on %s: %x != %x", f, h1, h2)
		}
	}
}
