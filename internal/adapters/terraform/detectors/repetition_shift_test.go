package detectors

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/ardikabs/anydiff/internal/detector"
	"github.com/ardikabs/anydiff/pkg/config"
	"github.com/ardikabs/anydiff/pkg/model"
	tfjson "github.com/hashicorp/terraform-json"
)

func TestRepetitionMigrationDetectorComprehensive(t *testing.T) {
	cfg := config.Default()
	det := RepetitionMigrationDetector{}

	// Empty managed list returns nil.
	if anoms, err := det.Detect(&detector.DetectContext{Config: cfg, AdapterData: &DetectData{}}); err != nil || len(anoms) != 0 {
		t.Fatalf("expected empty anomalies for empty managed list, got %+v err=%v", anoms, err)
	}

	ctx := &detector.DetectContext{
		Adapter: model.AdapterTerraform,
		Config:  cfg,
		Explained: map[string]struct{}{
			"aws_instance.already[0]": {},
		},
		RiskTierOverrides: map[string]model.RiskTier{
			"module.net.aws_route.r[0]":    model.RiskTierSecurity,
			`module.net.aws_route.r["k1"]`: model.RiskTierStateful,
			"aws_instance.only_del[0]":     model.RiskTierStandard,
		},
		AdapterData: &DetectData{
			Managed: []*tfjson.ResourceChange{
				nil,
				{Address: "aws_instance.no_change"},
				{Address: "aws_instance.moved", PreviousAddress: "aws_instance.old", Change: &tfjson.Change{Actions: tfjson.Actions{tfjson.ActionCreate}}},
				{Address: "aws_instance.imported", Change: &tfjson.Change{Actions: tfjson.Actions{tfjson.ActionCreate}, Importing: &tfjson.Importing{ID: "i-1"}}},
				{Address: "aws_instance.already[0]", Type: "aws_instance", Name: "already", Change: &tfjson.Change{Actions: tfjson.Actions{tfjson.ActionDelete}}},
				// Group with only delete -> no anomaly.
				{Address: "aws_instance.only_del[0]", Type: "aws_instance", Name: "only_del", ActionReason: tfjson.ActionReasonDeleteBecauseWrongRepetition, Change: &tfjson.Change{Actions: tfjson.Actions{tfjson.ActionDelete}}},
				// Two valid groups out of order to exercise sorting & module-managed + risk tier overrides.
				{Address: "module.net.aws_route.r[0]", ModuleAddress: "module.net", Type: "aws_route", Name: "r", ActionReason: tfjson.ActionReasonDeleteBecauseWrongRepetition, Change: &tfjson.Change{Actions: tfjson.Actions{tfjson.ActionDelete}}},
				{Address: `module.net.aws_route.r["k1"]`, ModuleAddress: "module.net", Type: "aws_route", Name: "r", Change: &tfjson.Change{Actions: tfjson.Actions{tfjson.ActionCreate}}},
				{Address: "aws_subnet.a[0]", Type: "aws_subnet", Name: "a", ActionReason: tfjson.ActionReasonDeleteBecauseWrongRepetition, Change: &tfjson.Change{Actions: tfjson.Actions{tfjson.ActionDelete}}},
				{Address: `aws_subnet.a["x"]`, Type: "aws_subnet", Name: "a", Change: &tfjson.Change{Actions: tfjson.Actions{tfjson.ActionCreate}}},
			},
		},
	}

	anoms, err := det.Detect(ctx)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(anoms) != 2 {
		t.Fatalf("expected 2 anomalies, got %+v", anoms)
	}
	if anoms[0].Address != "aws_subnet.a" || anoms[0].ModuleManaged {
		t.Errorf("unexpected first anomaly: %+v", anoms[0])
	}
	if anoms[1].Address != "module.net.aws_route.r" || !anoms[1].ModuleManaged || anoms[1].RiskTier != model.RiskTierStateful {
		t.Errorf("unexpected second anomaly: %+v", anoms[1])
	}
}

func TestCountIndexShiftDetectorResourceRemovalAndInsertion(t *testing.T) {
	det := CountIndexShiftDetector{}

	// Empty managed list.
	if anoms, err := det.Detect(&detector.DetectContext{Config: config.Default(), AdapterData: &DetectData{}}); err != nil || len(anoms) != 0 {
		t.Fatalf("expected empty anomalies, got %+v err=%v", anoms, err)
	}

	t.Run("resource removal shift offset=2 and wrongRep suppression", func(t *testing.T) {
		cfg := config.Default()
		cfg.CountShiftSimilarity = 0 // exercise default 0.70 fallback
		ctx := &detector.DetectContext{
			Adapter: model.AdapterTerraform,
			Config:  cfg,
			Explained: map[string]struct{}{
				"aws_subnet.wrongrep[0]": {},
			},
			AdapterData: &DetectData{
				Managed: []*tfjson.ResourceChange{
					nil,
					{Address: "aws_subnet.wrongrep[0]", Type: "aws_subnet", Name: "wrongrep", Index: 0, ActionReason: tfjson.ActionReasonDeleteBecauseWrongRepetition, Change: &tfjson.Change{Actions: tfjson.Actions{tfjson.ActionDelete}}},
					{Address: "aws_subnet.wrongrep[1]", Type: "aws_subnet", Name: "wrongrep", Index: 1, Change: &tfjson.Change{Actions: tfjson.Actions{tfjson.ActionUpdate}}},
					{Address: `aws_subnet.foreach["a"]`, Type: "aws_subnet", Name: "foreach", Index: "a", Change: &tfjson.Change{Actions: tfjson.Actions{tfjson.ActionUpdate}}},
					// Removal of 2 elements from front of a 4-item list -> offset 2!
					{
						Address: "aws_subnet.priv[0]", Type: "aws_subnet", Name: "priv", Index: 0,
						Change: &tfjson.Change{
							Actions: tfjson.Actions{tfjson.ActionDelete, tfjson.ActionCreate},
							Before:  map[string]any{"cidr_block": "10.0.0.0/24", "az": "us-east-1a"},
							After:   map[string]any{"cidr_block": "10.0.2.0/24", "az": "us-east-1c"},
						},
					},
					{
						Address: "aws_subnet.priv[1]", Type: "aws_subnet", Name: "priv", Index: 1,
						Change: &tfjson.Change{
							Actions: tfjson.Actions{tfjson.ActionUpdate},
							Before:  map[string]any{"cidr_block": "10.0.1.0/24", "az": "us-east-1b"},
							After:   map[string]any{"cidr_block": "10.0.3.0/24", "az": "us-east-1d"},
						},
					},
					{
						Address: "aws_subnet.priv[2]", Type: "aws_subnet", Name: "priv", Index: 2,
						ActionReason: tfjson.ActionReasonDeleteBecauseCountIndex,
						Change: &tfjson.Change{
							Actions: tfjson.Actions{tfjson.ActionDelete},
							Before:  map[string]any{"cidr_block": "10.0.2.0/24", "az": "us-east-1c"},
						},
					},
					{
						Address: "aws_subnet.priv[3]", Type: "aws_subnet", Name: "priv", Index: 3,
						ActionReason: tfjson.ActionReasonNone,
						Change: &tfjson.Change{
							Actions: tfjson.Actions{tfjson.ActionDelete},
							Before:  map[string]any{"cidr_block": "10.0.3.0/24", "az": "us-east-1d"},
						},
					},
					// Another group with non-matching update (no shift).
					{
						Address: "aws_instance.unshifted[0]", Type: "aws_instance", Name: "unshifted", Index: 0,
						Change: &tfjson.Change{
							Actions: tfjson.Actions{tfjson.ActionUpdate},
							Before:  map[string]any{"name": "a"},
							After:   map[string]any{"name": "b"},
						},
					},
					{
						Address: "aws_instance.unshifted[1]", Type: "aws_instance", Name: "unshifted", Index: 1,
						ActionReason: tfjson.ActionReasonDeleteBecauseCountIndex,
						Change: &tfjson.Change{
							Actions: tfjson.Actions{tfjson.ActionDelete},
							Before:  map[string]any{"name": "z"},
						},
					},
				},
			},
		}

		anoms, err := det.Detect(ctx)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(anoms) != 1 {
			t.Fatalf("expected 1 anomaly, got %+v", anoms)
		}
		a := anoms[0]
		if a.Address != "aws_subnet.priv" || a.Severity != model.SeverityCritical {
			t.Errorf("unexpected anomaly header: %+v", a)
		}
		if a.Evidence["offset"] != 2 {
			t.Errorf("expected offset=2, got %v", a.Evidence["offset"])
		}
		tailEvents := a.Evidence["tail_events"].([]string)
		if len(tailEvents) != 2 || !strings.Contains(tailEvents[1], "(delete)") {
			t.Errorf("unexpected tail_events: %v", tailEvents)
		}
		if _, ok := ctx.Explained["aws_subnet.priv[0]"]; !ok {
			t.Error("expected involved addresses recorded in Explained")
		}
	})

	t.Run("resource insertion shift on standard tier", func(t *testing.T) {
		ctx := &detector.DetectContext{
			Adapter:   model.AdapterTerraform,
			Config:    config.Default(),
			Explained: map[string]struct{}{},
			AdapterData: &DetectData{
				Managed: []*tfjson.ResourceChange{
					{
						Address: "aws_instance.web[0]", Type: "aws_instance", Name: "web", Index: float64(0),
						Change: &tfjson.Change{
							Actions: tfjson.Actions{tfjson.ActionUpdate},
							Before:  map[string]any{"name": "srv-a", "ami": "ami-1"},
							After:   map[string]any{"name": "srv-new", "ami": "ami-0"},
						},
					},
					{
						Address: "aws_instance.web[1]", Type: "aws_instance", Name: "web", Index: float64(1),
						Change: &tfjson.Change{
							Actions: tfjson.Actions{tfjson.ActionCreate},
							After:   map[string]any{"name": "srv-a", "ami": "ami-1"},
						},
					},
				},
			},
		}
		anoms, err := det.Detect(ctx)
		if err != nil || len(anoms) != 1 {
			t.Fatalf("expected 1 insertion shift anomaly, got %+v err=%v", anoms, err)
		}
		if anoms[0].Severity != model.SeverityHigh || !strings.Contains(anoms[0].Summary, "Inserting") {
			t.Errorf("unexpected insertion anomaly: %+v", anoms[0])
		}
	})
}

func TestCountIndexShiftDetectorModuleLevelConsolidation(t *testing.T) {
	det := CountIndexShiftDetector{}
	ctx := &detector.DetectContext{
		Adapter:   model.AdapterTerraform,
		Config:    config.Default(),
		Explained: map[string]struct{}{},
		AdapterData: &DetectData{
			Managed: []*tfjson.ResourceChange{
				// Module-level shift across two relative resources: aws_instance.app (STANDARD) and nested aws_db_instance.db (STATEFUL).
				{
					Address: "module.svc[0].aws_instance.app", ModuleAddress: "module.svc[0]", Type: "aws_instance", Name: "app",
					Change: &tfjson.Change{
						Actions: tfjson.Actions{tfjson.ActionUpdate},
						Before:  map[string]any{"name": "app-0"},
						After:   map[string]any{"name": "app-1"},
					},
				},
				{
					Address: "module.svc[1].aws_instance.app", ModuleAddress: "module.svc[1]", Type: "aws_instance", Name: "app",
					ActionReason: tfjson.ActionReasonDeleteBecauseNoModule,
					Change: &tfjson.Change{
						Actions: tfjson.Actions{tfjson.ActionDelete},
						Before:  map[string]any{"name": "app-1"},
					},
				},
				{
					Address: `module.svc[0].module.data.aws_db_instance.db["main"]`, ModuleAddress: "module.svc[0].module.data", Type: "aws_db_instance", Name: "db", Index: "main",
					Change: &tfjson.Change{
						Actions: tfjson.Actions{tfjson.ActionUpdate},
						Before:  map[string]any{"name": "db-0"},
						After:   map[string]any{"name": "db-1"},
					},
				},
				{
					Address: `module.svc[1].module.data.aws_db_instance.db["main"]`, ModuleAddress: "module.svc[1].module.data", Type: "aws_db_instance", Name: "db", Index: "main",
					ActionReason: tfjson.ActionReasonDeleteBecauseNoModule,
					Change: &tfjson.Change{
						Actions: tfjson.Actions{tfjson.ActionDelete},
						Before:  map[string]any{"name": "db-1"},
					},
				},
				// Invalid module address and non-contiguous gap should be safely ignored.
				{
					Address: "bad.aws_instance.x", ModuleAddress: "invalid", Type: "aws_instance", Name: "x",
					Change: &tfjson.Change{Actions: tfjson.Actions{tfjson.ActionDelete}},
				},
				{
					Address: "module.gap[0].aws_instance.g", ModuleAddress: "module.gap[0]", Type: "aws_instance", Name: "g",
					Change: &tfjson.Change{Actions: tfjson.Actions{tfjson.ActionNoop}},
				},
				{
					Address: "module.gap[2].aws_instance.g", ModuleAddress: "module.gap[2]", Type: "aws_instance", Name: "g",
					Change: &tfjson.Change{Actions: tfjson.Actions{tfjson.ActionDelete}},
				},
			},
		},
	}

	anoms, err := det.Detect(ctx)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(anoms) != 1 {
		t.Fatalf("expected 1 consolidated module shift anomaly, got %+v", anoms)
	}
	a := anoms[0]
	if a.Address != "module.svc" || !a.ModuleManaged || a.RiskTier != model.RiskTierStateful || a.Severity != model.SeverityCritical {
		t.Errorf("unexpected consolidated module anomaly: %+v", a)
	}
	affected := a.Evidence["affected_resources"].([]string)
	if len(affected) != 2 {
		t.Errorf("expected 2 affected resources, got %v", affected)
	}
}

func TestRepetitionShiftHelpers(t *testing.T) {
	// parseNumericIndex across types.
	if n, ok := parseNumericIndex(nil); ok || n != 0 {
		t.Errorf("nil index = (%d, %v)", n, ok)
	}
	if n, ok := parseNumericIndex(float64(3)); !ok || n != 3 {
		t.Errorf("float64(3) = (%d, %v)", n, ok)
	}
	if _, ok := parseNumericIndex(float64(3.5)); ok {
		t.Error("expected false for non-integer float64")
	}
	if n, ok := parseNumericIndex(int(4)); !ok || n != 4 {
		t.Errorf("int(4) = (%d, %v)", n, ok)
	}
	if _, ok := parseNumericIndex(int(-1)); ok {
		t.Error("expected false for negative int")
	}
	if n, ok := parseNumericIndex(int64(5)); !ok || n != 5 {
		t.Errorf("int64(5) = (%d, %v)", n, ok)
	}
	if n, ok := parseNumericIndex(json.Number("6")); !ok || n != 6 {
		t.Errorf("json.Number(6) = (%d, %v)", n, ok)
	}
	if _, ok := parseNumericIndex(json.Number("bad")); ok {
		t.Error("expected false for invalid json.Number")
	}
	if _, ok := parseNumericIndex("0"); ok {
		t.Error("expected false for string index")
	}
	if _, ok := parseNumericIndex(struct{}{}); ok {
		t.Error("expected false for unknown type")
	}

	// formatResourceIndex across types.
	if got := formatResourceIndex(nil); got != "" {
		t.Errorf("nil = %q", got)
	}
	if got := formatResourceIndex("prod"); got != `["prod"]` {
		t.Errorf("string = %q", got)
	}
	if got := formatResourceIndex(float64(2)); got != "[2]" {
		t.Errorf("float64 = %q", got)
	}
	if got := formatResourceIndex(int(3)); got != "[3]" {
		t.Errorf("int = %q", got)
	}
	if got := formatResourceIndex(int64(4)); got != "[4]" {
		t.Errorf("int64 = %q", got)
	}
	if got := formatResourceIndex(json.Number("5")); got != "[5]" {
		t.Errorf("json.Number = %q", got)
	}
	if got := formatResourceIndex(true); got != "[true]" {
		t.Errorf("default = %q", got)
	}

	// formatRelativeResourceAddress.
	if got := formatRelativeResourceAddress("", "aws_s3_bucket", "b", 0); got != "aws_s3_bucket.b[0]" {
		t.Errorf("root rel = %q", got)
	}
	if got := formatRelativeResourceAddress("module.sub", "aws_s3_bucket", "b", "k"); got != `module.sub.aws_s3_bucket.b["k"]` {
		t.Errorf("sub rel = %q", got)
	}

	// isValidCountDeleteReason.
	if !isValidCountDeleteReason(tfjson.ActionReasonDeleteBecauseCountIndex, false) ||
		!isValidCountDeleteReason(tfjson.ActionReasonNone, false) ||
		!isValidCountDeleteReason(tfjson.ActionReasonDeleteBecauseNoModule, true) ||
		isValidCountDeleteReason(tfjson.ActionReasonDeleteBecauseNoModule, false) ||
		isValidCountDeleteReason(tfjson.ActionReasonDeleteBecauseWrongRepetition, true) {
		t.Error("unexpected isValidCountDeleteReason behavior")
	}

	// evaluateShiftGroup with < 2 items returns nil.
	if res := evaluateShiftGroup(map[int]*tfjson.ResourceChange{0: {}}, false, "", &detector.DetectContext{Config: config.Default()}, 0.7); res != nil {
		t.Errorf("expected nil for <2 items, got %+v", res)
	}
}
