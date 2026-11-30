package terraform

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/ardikabs/anydiff/internal/render"
	"github.com/ardikabs/anydiff/pkg/model"
)

func buildRichTerraformDigest() *model.Digest {
	d := model.NewTerraformDigest()
	tc := model.TerraformChangesFromDigest(d)
	bigVal := strings.Repeat("x", 200)

	tc.Creations.FreshModules = []model.FreshModule{
		{ModuleAddress: "module.fresh_anom", ResourceCount: 3, RiskTiers: []model.RiskTier{model.RiskTierStateful}},
		{ModuleAddress: "module.fresh_plain", ResourceCount: 2, RiskTiers: []model.RiskTier{model.RiskTierStandard}},
	}
	tc.Creations.ExistingModuleAdditions = []model.ModuleAddition{
		{Address: "module.a.aws_s3_bucket.anom", ModuleAddress: "module.a", RiskTier: model.RiskTierStateful},
		{Address: "module.a.aws_instance.std", ModuleAddress: "module.a", RiskTier: model.RiskTierStandard},
		{Address: "module.a.aws_security_group.sec", ModuleAddress: "module.a", RiskTier: model.RiskTierSecurity},
	}
	tc.Creations.StandaloneRoot = []model.StandaloneCreation{
		{Address: "aws_s3_bucket.root_anom", RiskTier: model.RiskTierStateful},
		{Address: "aws_instance.root_plain", RiskTier: model.RiskTierStandard},
	}
	tc.Creations.Imports = []model.ImportEntry{
		{Address: "aws_db_instance.imp_stateful", RiskTier: model.RiskTierStateful, Diff: map[string]model.AttrDiff{"k": {Before: "a", After: bigVal}}},
		{Address: "aws_iam_role.imp_sec", RiskTier: model.RiskTierSecurity, Diff: map[string]model.AttrDiff{"k": {Before: "a", After: bigVal}}},
	}
	tc.Destructions.Replacements = []model.ReplacementEntry{
		{Address: "aws_db_instance.rep_stateful", RiskTier: model.RiskTierStateful, Diff: map[string]model.AttrDiff{"k": {Before: "a", After: bigVal}}},
		{Address: "aws_subnet.rep_net", RiskTier: model.RiskTierNetwork, Diff: map[string]model.AttrDiff{"k": {Before: "a", After: bigVal}}},
	}
	tc.Destructions.PureRemovals = []model.RemovalEntry{
		{Address: "aws_db_instance.del_anom", RiskTier: model.RiskTierStateful},
		{Address: "aws_instance.del_std", RiskTier: model.RiskTierStandard},
		{Address: "aws_security_group.del_sec", RiskTier: model.RiskTierSecurity},
	}
	tc.Destructions.Forgets = []model.ForgetEntry{
		{Address: "aws_s3_bucket.forget_anom", RiskTier: model.RiskTierStateful},
		{Address: "aws_instance.forget_plain", RiskTier: model.RiskTierStandard},
	}
	tc.Updates = []model.UpdateEntry{
		{Address: "aws_db_instance.upd_stateful", RiskTier: model.RiskTierStateful, Diff: map[string]model.AttrDiff{"k": {Before: "a", After: bigVal}}},
		{Address: "aws_iam_role.upd_sec", RiskTier: model.RiskTierSecurity, Diff: map[string]model.AttrDiff{"k": {Before: "a", After: bigVal}}},
		{Address: "aws_instance.upd_std", RiskTier: model.RiskTierStandard, Diff: map[string]model.AttrDiff{"k": {Before: "a", After: bigVal}}},
	}
	tc.Moves = []model.MoveEntry{
		{PreviousAddress: "old.anom", Address: "new.anom", HasMutation: true},
		{PreviousAddress: "old.plain", Address: "new.plain"},
	}
	tc.Drift = []model.DriftEntry{
		{Address: "aws_security_group.drift", RiskTier: model.RiskTierSecurity, Actions: []string{"update"}},
	}
	tc.OutputChanges = []model.OutputChangeEntry{
		{Name: "broken_out", Actions: []string{"delete"}},
		{Name: "plain_out", Actions: []string{"update"}},
	}
	tc.FailedChecks = []model.FailedCheckEntry{
		{Address: "check.tls", Status: "fail", Messages: []string{"expired"}},
	}
	return d
}

func TestTrimForBudgetAllStages(t *testing.T) {
	adapter := Adapter{}
	encode := func(d *model.Digest) ([]byte, error) {
		return json.Marshal(d)
	}
	anomalous := map[string]bool{
		"module.fresh_anom":            true,
		"module.a.aws_s3_bucket.anom":  true,
		"aws_s3_bucket.root_anom":      true,
		"aws_db_instance.imp_stateful": true,
		"aws_db_instance.rep_stateful": true,
		"aws_db_instance.del_anom":     true,
		"aws_s3_bucket.forget_anom":    true,
		"aws_db_instance.upd_stateful": true,
		"new.anom":                     true,
		"output.broken_out":            true,
	}

	t.Run("non-terraform changes returns immediately", func(t *testing.T) {
		d := model.NewDigest(model.AdapterTerraform)
		d.Changes = map[string]any{"x": 1}
		out, done, err := adapter.TrimForBudget(d, nil, 10, encode)
		if err != nil || !done || len(out) == 0 {
			t.Fatalf("unexpected result for non-TerraformChanges: done=%v err=%v", done, err)
		}
	})

	t.Run("step 1 stops after stripping STANDARD update diffs", func(t *testing.T) {
		d := buildRichTerraformDigest()
		fullBytes, _ := encode(d)
		// Budget slightly below full size so stripping STANDARD diff (~200 bytes) satisfies it.
		budget := len(fullBytes) - 100
		out, done, err := adapter.TrimForBudget(d, anomalous, budget, encode)
		if err != nil || !done || len(out) > budget {
			t.Fatalf("step 1 failed: done=%v len=%d budget=%d err=%v", done, len(out), budget, err)
		}
		tc := model.TerraformChangesFromDigest(d)
		if tc.Updates[2].Diff != nil || !tc.Updates[2].DiffTruncated {
			t.Errorf("expected STANDARD update diff stripped, got %+v", tc.Updates[2])
		}
		if len(tc.Updates[1].Diff) == 0 {
			t.Errorf("expected SECURITY update diff preserved in step 1")
		}
	})

	t.Run("step 3 stops after stripping non-STATEFUL diffs", func(t *testing.T) {
		d := buildRichTerraformDigest()
		// Remove STANDARD entries so step 1/2 are skipped/small, then require step 3 to fit.
		tc := model.TerraformChangesFromDigest(d)
		tc.Updates = tc.Updates[:2] // STATEFUL + SECURITY
		tc.Creations.ExistingModuleAdditions = nil
		tc.Destructions.PureRemovals = nil
		fullBytes, _ := encode(d)
		budget := len(fullBytes) - 300
		out, done, err := adapter.TrimForBudget(d, anomalous, budget, encode)
		if err != nil || !done || len(out) > budget {
			t.Fatalf("step 3 failed: done=%v len=%d budget=%d err=%v", done, len(out), budget, err)
		}
		if tc.Updates[1].Diff != nil || len(tc.Updates[0].Diff) == 0 {
			t.Errorf("expected SECURITY diff stripped and STATEFUL diff preserved")
		}
	})

	t.Run("step 5 stops after stripping STATEFUL diffs", func(t *testing.T) {
		d := buildRichTerraformDigest()
		tc := model.TerraformChangesFromDigest(d)
		// Keep only anomalous STATEFUL entries with large diffs so steps 1-4 cannot drop them.
		tc.Creations.FreshModules = nil
		tc.Creations.ExistingModuleAdditions = nil
		tc.Creations.StandaloneRoot = nil
		tc.Creations.Imports = tc.Creations.Imports[:1]
		tc.Destructions.Replacements = tc.Destructions.Replacements[:1]
		tc.Destructions.PureRemovals = nil
		tc.Destructions.Forgets = nil
		tc.Updates = tc.Updates[:1]
		tc.Moves = nil
		tc.Drift = nil
		tc.OutputChanges = nil
		tc.FailedChecks = nil
		fullBytes, _ := encode(d)
		budget := len(fullBytes) - 300
		out, done, err := adapter.TrimForBudget(d, anomalous, budget, encode)
		if err != nil || !done || len(out) > budget {
			t.Fatalf("step 5 failed: done=%v len=%d budget=%d err=%v", done, len(out), budget, err)
		}
		if tc.Updates[0].Diff != nil || tc.Creations.Imports[0].Diff != nil || len(tc.Destructions.Replacements[0].Diff) != 0 {
			t.Errorf("expected STATEFUL diffs stripped in step 5")
		}
	})

	t.Run("steps 1 through 6 drain everything under impossible budget", func(t *testing.T) {
		d := buildRichTerraformDigest()
		out, done, err := adapter.TrimForBudget(d, anomalous, 1, encode)
		if err != nil || !done || len(out) == 0 {
			t.Fatalf("step 6 failed: done=%v err=%v", done, err)
		}
		tc := model.TerraformChangesFromDigest(d)
		if len(tc.Updates) != 0 || len(tc.Moves) != 0 || len(tc.Drift) != 0 ||
			len(tc.OutputChanges) != 0 || len(tc.FailedChecks) != 0 ||
			len(tc.Creations.FreshModules) != 0 || len(tc.Creations.ExistingModuleAdditions) != 0 ||
			len(tc.Creations.StandaloneRoot) != 0 || len(tc.Creations.Imports) != 0 ||
			len(tc.Destructions.Replacements) != 0 || len(tc.Destructions.PureRemovals) != 0 ||
			len(tc.Destructions.Forgets) != 0 {
			t.Errorf("expected all detail slices emptied under budget=1, got %+v", tc)
		}
		if d.Metadata.OmittedCount == 0 {
			t.Errorf("expected OmittedCount>0, got %d", d.Metadata.OmittedCount)
		}
	})

	t.Run("encode errors propagate at steps 1, 3, and 5", func(t *testing.T) {
		boom := errors.New("encode failure")
		failEncode := func(*model.Digest) ([]byte, error) { return nil, boom }

		// Step 1 error
		d1 := buildRichTerraformDigest()
		if _, _, err := adapter.TrimForBudget(d1, anomalous, 1, failEncode); !errors.Is(err, boom) {
			t.Errorf("step 1 expected boom, got %v", err)
		}

		// Step 3 error (no STANDARD entries)
		d3 := buildRichTerraformDigest()
		tc3 := model.TerraformChangesFromDigest(d3)
		tc3.Updates = tc3.Updates[:2]
		tc3.Creations.ExistingModuleAdditions = nil
		tc3.Destructions.PureRemovals = nil
		if _, _, err := adapter.TrimForBudget(d3, anomalous, 1, failEncode); !errors.Is(err, boom) {
			t.Errorf("step 3 expected boom, got %v", err)
		}

		// Step 5 error (only anomalous STATEFUL entries)
		d5 := buildRichTerraformDigest()
		tc5 := model.TerraformChangesFromDigest(d5)
		tc5.Creations.FreshModules = nil
		tc5.Creations.ExistingModuleAdditions = nil
		tc5.Creations.StandaloneRoot = nil
		tc5.Creations.Imports = tc5.Creations.Imports[:1]
		tc5.Destructions.Replacements = tc5.Destructions.Replacements[:1]
		tc5.Destructions.PureRemovals = nil
		tc5.Destructions.Forgets = nil
		tc5.Updates = tc5.Updates[:1]
		tc5.Moves = nil
		tc5.Drift = nil
		tc5.OutputChanges = nil
		tc5.FailedChecks = nil
		if _, _, err := adapter.TrimForBudget(d5, anomalous, 1, failEncode); !errors.Is(err, boom) {
			t.Errorf("step 5 expected boom, got %v", err)
		}
	})
}

func TestTableIgnoresOutputBudget(t *testing.T) {
	plan, err := ParseFile("../../../testdata/terraform/repetition_migration.json")
	if err != nil {
		t.Fatalf("parse fixture: %v", err)
	}
	d := runDigest(t, plan, testOpts{})

	const budget = 600
	full, err := render.Table(d, render.Options{})
	if err != nil {
		t.Fatalf("render table: %v", err)
	}
	if len(full) <= budget {
		t.Fatalf("fixture table output is %d bytes; need more than %d for the budget to matter", len(full), budget)
	}

	out, truncated, err := render.RenderWithOptions(d, render.FormatTable, budget, render.Options{}, Adapter{})
	if err != nil {
		t.Fatalf("RenderWithOptions: %v", err)
	}
	if truncated {
		t.Fatal("table must ignore the output budget, got truncated=true")
	}
	if string(out) != string(full) {
		t.Fatalf("budgeted table differs from the unbudgeted render:\n%s\n---\n%s", out, full)
	}
	if strings.Contains(string(out), "Truncated:") {
		t.Fatalf("unexpected Truncated: notice:\n%s", out)
	}
}
