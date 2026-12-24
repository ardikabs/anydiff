package detectors

import (
	"reflect"
	"testing"

	"github.com/ardikabs/anydiff/pkg/config"
	"github.com/ardikabs/anydiff/pkg/detector"
	"github.com/ardikabs/anydiff/pkg/model"
	tfjson "github.com/hashicorp/terraform-json"
)

func TestDefaultRegistryOrderAndGlossaryCoverage(t *testing.T) {
	reg := DefaultRegistry()

	wantOrder := []string{
		"repetition_migration",
		"count_index_shift",
		"unmapped_rename",
		"destructive_stateful",
		"unknown_replace_trigger",
		"standalone_new_resource",
		"standalone_resource_change",
		"moved_with_mutation",
		"out_of_band_drift",
		"breaking_output_change",
		"failed_check",
	}

	gotOrder := make([]string, 0, len(reg.Detectors()))
	for _, d := range reg.Detectors() {
		gotOrder = append(gotOrder, d.Name())
	}
	if !reflect.DeepEqual(gotOrder, wantOrder) {
		t.Fatalf("detector registration order mismatch:\ngot:  %v\nwant: %v", gotOrder, wantOrder)
	}

	wantCodes := []string{
		model.AnomalyCountIndexShift,
		model.AnomalyIncompleteRepetitionMigration,
		model.AnomalyDestructiveStatefulChange,
		model.AnomalyStandaloneNewResource,
		model.AnomalyStandaloneResourceChange,
		model.AnomalyPossibleMissingMovedBlock,
		model.AnomalyMovedWithMutation,
		model.AnomalyUnknownReplaceTrigger,
		model.AnomalyOutOfBandDrift,
		model.AnomalyBreakingOutputChange,
		model.AnomalyFailedCheck,
	}

	glossary := reg.Glossary()
	if len(glossary) != len(wantCodes) {
		t.Fatalf("expected %d glossary entries, got %d (%+v)", len(wantCodes), len(glossary), glossary)
	}
	for _, code := range wantCodes {
		desc, ok := glossary[code]
		if !ok {
			t.Fatalf("missing glossary descriptor for %s", code)
		}
		if desc.Code != code || desc.Title == "" || desc.Description == "" ||
			desc.DefaultSeverity == "" || desc.Recommendation == "" || desc.Source != "builtin" {
			t.Fatalf("incomplete descriptor for %s: %+v", code, desc)
		}
	}
}

func TestIndividualDetectorsInIsolation(t *testing.T) {
	cfg := config.Default()

	t.Run("RepetitionMigration populates Explained", func(t *testing.T) {
		ctx := &detector.DetectContext{
			Adapter:   model.AdapterTerraform,
			Config:    cfg,
			Explained: map[string]struct{}{},
			AdapterData: &DetectData{
				Managed: []*tfjson.ResourceChange{
					{
						Address:      "aws_subnet.priv[0]",
						Type:         "aws_subnet",
						Name:         "priv",
						Index:        0,
						ActionReason: tfjson.ActionReasonDeleteBecauseWrongRepetition,
						Change:       &tfjson.Change{Actions: tfjson.Actions{tfjson.ActionDelete}},
					},
					{
						Address: `aws_subnet.priv["a"]`,
						Type:    "aws_subnet",
						Name:    "priv",
						Index:   "a",
						Change:  &tfjson.Change{Actions: tfjson.Actions{tfjson.ActionCreate}},
					},
				},
			},
		}
		anoms, err := (RepetitionMigrationDetector{}).Detect(ctx)
		if err != nil || len(anoms) != 1 || anoms[0].Code != model.AnomalyIncompleteRepetitionMigration {
			t.Fatalf("unexpected repetition output: anoms=%+v err=%v", anoms, err)
		}
		if _, ok := ctx.Explained["aws_subnet.priv[0]"]; !ok {
			t.Fatal("expected delete address added to Explained")
		}
		if _, ok := ctx.Explained[`aws_subnet.priv["a"]`]; !ok {
			t.Fatal("expected create address added to Explained")
		}
	})

	t.Run("UnmappedRename skips Explained addresses", func(t *testing.T) {
		ctx := &detector.DetectContext{
			Adapter:   model.AdapterTerraform,
			Config:    cfg,
			Explained: map[string]struct{}{"aws_s3_bucket.old": {}},
			AdapterData: &DetectData{
				Managed: []*tfjson.ResourceChange{
					{
						Address: "aws_s3_bucket.old",
						Type:    "aws_s3_bucket",
						Change: &tfjson.Change{
							Actions: tfjson.Actions{tfjson.ActionDelete},
							Before:  map[string]any{"bucket": "my-b", "acl": "private"},
						},
					},
					{
						Address: "aws_s3_bucket.new",
						Type:    "aws_s3_bucket",
						Change: &tfjson.Change{
							Actions: tfjson.Actions{tfjson.ActionCreate},
							After:   map[string]any{"bucket": "my-b", "acl": "private"},
						},
					},
				},
			},
		}
		anoms, err := (UnmappedRenameDetector{}).Detect(ctx)
		if err != nil || len(anoms) != 0 {
			t.Fatalf("expected explained delete skipped, got anoms=%+v err=%v", anoms, err)
		}
	})

	t.Run("DestructiveStateful & UnknownReplaceTrigger", func(t *testing.T) {
		d := model.NewTerraformDigest()
		tc := model.TerraformChangesFromDigest(d)
		tc.Destructions.Replacements = []model.ReplacementEntry{
			{
				Address:               "aws_db_instance.dbc",
				Order:                 "destroy_before_create",
				RiskTier:              model.RiskTierStateful,
				ReplacePaths:          [][]any{{"engine"}},
				UnknownReplaceTrigger: true,
			},
			{
				Address:  "aws_s3_bucket.cbd",
				Order:    "create_before_destroy",
				RiskTier: model.RiskTierStateful,
			},
		}
		tc.Destructions.PureRemovals = []model.RemovalEntry{
			{Address: "aws_kms_key.old", RiskTier: model.RiskTierStateful},
		}
		ctx := &detector.DetectContext{Adapter: model.AdapterTerraform, Config: cfg, Digest: d}

		stAnoms, err := (DestructiveStatefulDetector{}).Detect(ctx)
		if err != nil || len(stAnoms) != 3 {
			t.Fatalf("expected 3 TF_DESTRUCTIVE_STATEFUL_CHANGE anomalies, got %+v err=%v", stAnoms, err)
		}
		if stAnoms[0].Severity != model.SeverityCritical || stAnoms[1].Severity != model.SeverityHigh || stAnoms[2].Severity != model.SeverityCritical {
			t.Fatalf("unexpected destructive stateful severities: %+v", stAnoms)
		}

		unkAnoms, err := (UnknownReplaceTriggerDetector{}).Detect(ctx)
		if err != nil || len(unkAnoms) != 1 || unkAnoms[0].Address != "aws_db_instance.dbc" {
			t.Fatalf("expected 1 TF_UNKNOWN_REPLACE_TRIGGER, got %+v err=%v", unkAnoms, err)
		}
	})

	t.Run("Standalone, Moved, Drift, Output, FailedCheck", func(t *testing.T) {
		d := model.NewTerraformDigest()
		tc := model.TerraformChangesFromDigest(d)
		tc.Creations.StandaloneRoot = []model.StandaloneCreation{
			{Address: "aws_s3_bucket.root", Type: "aws_s3_bucket", RiskTier: model.RiskTierStateful},
			{Address: "random_id.ok", Type: "random_id", RiskTier: model.RiskTierStandard},
		}
		tc.Updates = []model.UpdateEntry{
			{Address: "aws_instance.root_box", Type: "aws_instance", RiskTier: model.RiskTierStandard},
		}
		tc.Moves = []model.MoveEntry{
			{PreviousAddress: "module.a.aws_iam_role.old", Address: "module.a.aws_iam_role.new", HasMutation: true},
		}
		tc.Drift = []model.DriftEntry{
			{Address: "module.a.aws_security_group.web", RiskTier: model.RiskTierSecurity},
		}
		tc.OutputChanges = []model.OutputChangeEntry{
			{Name: "old_ep", Actions: []string{"delete"}},
		}
		tc.FailedChecks = []model.FailedCheckEntry{
			{Address: "check.tls", Status: "fail", Messages: []string{"expired"}},
		}

		ctx := &detector.DetectContext{
			Adapter: model.AdapterTerraform,
			Config:  cfg,
			Digest:  d,
			AdapterData: &DetectData{
				Managed: []*tfjson.ResourceChange{
					{Address: "module.a.aws_iam_role.new", ModuleAddress: "module.a", Type: "aws_iam_role"},
				},
				Drift: []*tfjson.ResourceChange{
					{Address: "module.a.aws_security_group.web", ModuleAddress: "module.a", Type: "aws_security_group"},
				},
				Checks: []tfjson.CheckResultStatic{
					{Address: tfjson.CheckStaticAddress{ToDisplay: "check.tls", Module: ""}},
				},
			},
		}

		if a, _ := (StandaloneNewResourceDetector{}).Detect(ctx); len(a) != 1 || a[0].Severity != model.SeverityHigh {
			t.Fatalf("unexpected standalone new anomalies: %+v", a)
		}
		if a, _ := (StandaloneResourceChangeDetector{}).Detect(ctx); len(a) != 1 || a[0].Severity != model.SeverityLow {
			t.Fatalf("unexpected standalone change anomalies: %+v", a)
		}
		if a, _ := (MovedWithMutationDetector{}).Detect(ctx); len(a) != 1 || a[0].RiskTier != model.RiskTierSecurity || !a[0].ModuleManaged {
			t.Fatalf("unexpected moved_with_mutation anomalies: %+v", a)
		}
		if a, _ := (OutOfBandDriftDetector{}).Detect(ctx); len(a) != 1 || a[0].Severity != model.SeverityHigh {
			t.Fatalf("unexpected drift anomalies: %+v", a)
		}
		if a, _ := (BreakingOutputDetector{}).Detect(ctx); len(a) != 1 || a[0].Address != "output.old_ep" {
			t.Fatalf("unexpected breaking output anomalies: %+v", a)
		}
		if a, _ := (FailedCheckDetector{}).Detect(ctx); len(a) != 1 || a[0].Address != "check.tls" {
			t.Fatalf("unexpected failed check anomalies: %+v", a)
		}
	})
}

func TestParseAndFormatModuleSegments(t *testing.T) {
	segs := ParseModuleSegments(`module.app["prod.east"].module.worker[2]`)
	if len(segs) != 2 || segs[0].CallName != "app" || segs[0].IsNumericIndex || segs[1].CallName != "worker" || !segs[1].IsNumericIndex || segs[1].NumericIndex != 2 {
		t.Fatalf("unexpected segments: %+v", segs)
	}
	if got := FormatModuleSegments(segs); got != `module.app["prod.east"].module.worker[2]` {
		t.Fatalf("FormatModuleSegments roundtrip mismatch: %s", got)
	}

	// Edge cases for ParseModuleSegments, FormatModuleSegments, skipBracketIndex.
	if ParseModuleSegments("") != nil {
		t.Error("expected nil for empty module address")
	}
	if ParseModuleSegments("not_a_module.foo") != nil {
		t.Error("expected nil for invalid prefix")
	}
	if ParseModuleSegments("module.") != nil {
		t.Error("expected nil for empty call name")
	}
	if FormatModuleSegments(nil) != "" {
		t.Error("expected empty string for nil segments")
	}
	escaped := ParseModuleSegments(`module.app["a\"b"].module.unclosed[1`)
	if len(escaped) != 2 || escaped[0].RawIndex != `["a\"b"]` || escaped[1].IsNumericIndex {
		t.Fatalf("unexpected escaped/unclosed segments: %+v", escaped)
	}
}

func TestRegistryAndBuiltinDetectorEdgeCases(t *testing.T) {
	cfg := config.Default()

	// extractDetectData and ResolveRiskTier edge cases.
	if dd := extractDetectData(nil); dd == nil || len(dd.Managed) != 0 {
		t.Errorf("unexpected extractDetectData(nil): %+v", dd)
	}
	if dd := extractDetectData(&detector.DetectContext{AdapterData: "wrong-type"}); dd == nil || len(dd.Managed) != 0 {
		t.Errorf("unexpected extractDetectData(wrong): %+v", dd)
	}
	if rt := ResolveRiskTier(cfg, nil, nil); rt != model.RiskTierStandard {
		t.Errorf("ResolveRiskTier(nil) = %q, want STANDARD", rt)
	}
	if rt := ResolveRiskTier(cfg, map[string]model.RiskTier{"aws_instance.a": model.RiskTierStateful}, &tfjson.ResourceChange{Address: "aws_instance.a", Type: "aws_instance"}); rt != model.RiskTierStateful {
		t.Errorf("ResolveRiskTier override = %q, want STATEFUL", rt)
	}
	if asMap("not-a-map") != nil {
		t.Error("expected nil from asMap(string)")
	}

	// All digest-backed detectors should safely return nil when Digest/Changes is nil.
	nilCtx := &detector.DetectContext{Config: cfg}
	for _, d := range []detector.Detector{
		DestructiveStatefulDetector{},
		UnknownReplaceTriggerDetector{},
		StandaloneNewResourceDetector{},
		StandaloneResourceChangeDetector{},
		MovedWithMutationDetector{},
		OutOfBandDriftDetector{},
		BreakingOutputDetector{},
		FailedCheckDetector{},
	} {
		if anoms, err := d.Detect(nilCtx); err != nil || len(anoms) != 0 {
			t.Errorf("%s on nil Digest = (%+v, %v), want empty", d.Name(), anoms, err)
		}
	}

	// Additional branches in builtin detectors.
	d := model.NewTerraformDigest()
	tc := model.TerraformChangesFromDigest(d)
	tc.Creations.StandaloneRoot = []model.StandaloneCreation{
		{Address: "aws_instance.std", Type: "aws_instance", RiskTier: model.RiskTierStandard},
	}
	tc.Updates = []model.UpdateEntry{
		{Address: "", Collapsed: true, Type: "aws_instance", RiskTier: model.RiskTierStandard},
		{Address: "module.a.aws_instance.mod", ModuleAddress: "module.a", Type: "aws_instance", RiskTier: model.RiskTierStandard},
	}
	tc.Destructions.Replacements = []model.ReplacementEntry{
		{Address: "aws_s3_bucket.root_rep", Type: "aws_s3_bucket", RiskTier: model.RiskTierStateful},
		{Address: "aws_instance.non_stateful", Type: "aws_instance", RiskTier: model.RiskTierStandard},
	}
	tc.Destructions.PureRemovals = []model.RemovalEntry{
		{Address: "", Collapsed: true, Type: "aws_instance", RiskTier: model.RiskTierStandard},
		{Address: "aws_iam_role.root_del", Type: "aws_iam_role", RiskTier: model.RiskTierSecurity},
	}
	tc.Moves = []model.MoveEntry{
		{PreviousAddress: "a", Address: "b", HasMutation: false},
		{PreviousAddress: "module.x.aws_instance.old", Address: "module.x.aws_instance.new", HasMutation: true},
	}
	tc.Drift = []model.DriftEntry{
		{Address: "module.x.aws_instance.drifted", RiskTier: model.RiskTierStandard},
	}
	tc.OutputChanges = []model.OutputChangeEntry{
		{Name: "updated_out", Actions: []string{"update"}},
	}
	tc.FailedChecks = []model.FailedCheckEntry{
		{Address: "module.x.check.by_name", Status: "error", Messages: []string{"err"}},
		{Address: "check.unmatched", Status: "fail"},
	}

	ctx := &detector.DetectContext{
		Adapter: model.AdapterTerraform,
		Config:  cfg,
		Digest:  d,
		AdapterData: &DetectData{
			Checks: []tfjson.CheckResultStatic{
				{Address: tfjson.CheckStaticAddress{Name: "module.x.check.by_name", Module: "module.x"}},
			},
		},
	}

	if a, _ := (StandaloneNewResourceDetector{}).Detect(ctx); len(a) != 1 || a[0].Severity != model.SeverityMedium {
		t.Errorf("expected MEDIUM standalone new resource, got %+v", a)
	}
	if a, _ := (StandaloneResourceChangeDetector{}).Detect(ctx); len(a) != 3 {
		t.Errorf("expected 3 standalone resource changes (2 replacements + 1 deletion), got %+v", a)
	}
	if a, _ := (MovedWithMutationDetector{}).Detect(ctx); len(a) != 1 || !a[0].ModuleManaged {
		t.Errorf("expected 1 moved_with_mutation with module prefix fallback, got %+v", a)
	}
	if a, _ := (OutOfBandDriftDetector{}).Detect(ctx); len(a) != 1 || a[0].Severity != model.SeverityMedium || !a[0].ModuleManaged {
		t.Errorf("expected 1 MEDIUM drift with module prefix fallback, got %+v", a)
	}
	if a, _ := (BreakingOutputDetector{}).Detect(ctx); len(a) != 0 {
		t.Errorf("expected 0 breaking outputs for update action, got %+v", a)
	}
	if a, _ := (FailedCheckDetector{}).Detect(ctx); len(a) != 2 || !a[0].ModuleManaged || a[1].ModuleManaged {
		t.Errorf("unexpected failed checks: %+v", a)
	}
}
