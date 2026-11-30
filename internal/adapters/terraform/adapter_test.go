package terraform

import (
	"testing"

	"github.com/ardikabs/anydiff/internal/pipeline"
	"github.com/ardikabs/anydiff/pkg/config"
	"github.com/ardikabs/anydiff/pkg/hook"
	"github.com/ardikabs/anydiff/pkg/model"
	tfjson "github.com/hashicorp/terraform-json"
)

func buildTestPlanForAdapter() *Plan {
	return &Plan{
		PlanHash:         "sha256:abc123",
		FormatVersion:    "1.2",
		TerraformVersion: "1.9.0",
		PriorState: &PriorState{
			Values: &PriorStateValues{
				RootModule: &PriorStateModule{
					ChildModules: []*PriorStateModule{
						{Address: "module.existing"},
					},
				},
			},
		},
		ResourceChanges: []*tfjson.ResourceChange{
			{
				Address: "aws_instance.web",
				Mode:    tfjson.ManagedResourceMode,
				Type:    "aws_instance",
				Name:    "web",
				Change: &tfjson.Change{
					Actions:         tfjson.Actions{tfjson.ActionUpdate},
					Before:          map[string]any{"ami": "ami-1", "password": "old"},
					After:           map[string]any{"ami": "ami-2", "password": "new"},
					AfterSensitive:  map[string]any{"password": true},
					BeforeSensitive: map[string]any{"password": true},
				},
			},
			{
				Address: "aws_s3_bucket.imp",
				Mode:    tfjson.ManagedResourceMode,
				Type:    "aws_s3_bucket",
				Name:    "imp",
				Change: &tfjson.Change{
					Actions:   tfjson.Actions{tfjson.ActionNoop},
					After:     map[string]any{"bucket": "my-bucket"},
					Importing: &tfjson.Importing{ID: "my-bucket"},
				},
			},
		},
		ResourceDrift: []*tfjson.ResourceChange{
			{
				Address: "aws_security_group.drifted",
				Mode:    tfjson.ManagedResourceMode,
				Type:    "aws_security_group",
				Name:    "drifted",
				Change: &tfjson.Change{
					Actions: tfjson.Actions{tfjson.ActionUpdate},
					Before:  map[string]any{"description": "a"},
					After:   map[string]any{"description": "b"},
				},
			},
		},
		OutputChanges: map[string]*tfjson.Change{
			"endpoint": {
				Actions: tfjson.Actions{tfjson.ActionUpdate},
				Before:  "http://a",
				After:   "http://b",
			},
			"secret_out": {
				Actions:        tfjson.Actions{tfjson.ActionCreate},
				After:          "top-secret",
				AfterSensitive: true,
			},
		},
		Checks: []tfjson.CheckResultStatic{
			{
				Address: tfjson.CheckStaticAddress{ToDisplay: "check.health", Kind: "check"},
				Status:  tfjson.CheckStatusFail,
				Instances: []tfjson.CheckResultDynamic{
					{Status: tfjson.CheckStatusFail, Problems: []tfjson.CheckResultProblem{{Message: "unhealthy"}}},
				},
			},
			{
				Address: tfjson.CheckStaticAddress{Name: "fallback_check", Kind: "check"},
				Status:  tfjson.CheckStatusError,
			},
		},
	}
}

func TestAdapterLifecycleAndPreClassifyPatches(t *testing.T) {
	adapter := Adapter{}
	if adapter.Name() != model.AdapterTerraform {
		t.Fatalf("Name() = %q, want terraform", adapter.Name())
	}

	// InputMeta on nil/wrong type vs valid plan.
	if meta := adapter.InputMeta(nil); meta.InputHash != "" {
		t.Errorf("expected empty InputMeta for nil, got %+v", meta)
	}
	plan := buildTestPlanForAdapter()
	meta := adapter.InputMeta(plan)
	if meta.InputHash != "sha256:abc123" || meta.Tool != "terraform" || meta.ToolVersion != "1.9.0" || meta.FormatVersion != "1.2" {
		t.Fatalf("unexpected InputMeta: %+v", meta)
	}

	// Redact error on nil RawInput.
	if err := adapter.Redact(&pipeline.State{Config: config.Default()}); err == nil {
		t.Fatal("expected error for nil plan in Redact")
	}

	// getAdapterState fallback on nil/uninitialized state.
	if as := getAdapterState(nil); as == nil || as.PriorModules == nil {
		t.Fatal("expected initialized empty adapterState fallback")
	}

	// Full Redact -> BuildPreClassifyData -> untouched/drop patches -> touched patches -> Classify -> DetectContext -> Finalize.
	state := &pipeline.State{
		RawInput: plan,
		Config:   config.Default(),
	}
	if err := adapter.Redact(state); err != nil {
		t.Fatalf("Redact failed: %v", err)
	}

	pre := adapter.BuildPreClassifyData(state)
	if len(pre.Resources) != 2 || len(pre.Drift) != 1 || len(pre.Outputs) != 2 || len(pre.Checks) != 2 || len(pre.PriorModules) != 1 {
		t.Fatalf("unexpected PreClassifyData counts: res=%d drift=%d out=%d checks=%d prior=%d",
			len(pre.Resources), len(pre.Drift), len(pre.Outputs), len(pre.Checks), len(pre.PriorModules))
	}
	if pre.Resources[1].Importing == nil || pre.Resources[1].Importing.ID != "my-bucket" {
		t.Errorf("expected Importing view populated, got %+v", pre.Resources[1].Importing)
	}
	if !pre.Resources[0].Sensitive {
		t.Errorf("expected web resource marked Sensitive")
	}

	// 1) Untouched + empty dropSet (fast path).
	if err := adapter.ApplyPreClassifyPatch(state, pre, pipeline.PreClassifyTouched{}); err != nil {
		t.Fatalf("empty ApplyPreClassifyPatch failed: %v", err)
	}

	// 2) Untouched + DropAddresses drops resource, drift, output, and check.
	dropOnly := hook.PreClassifyData{
		DropAddresses: []string{"aws_s3_bucket.imp", "aws_security_group.drifted", "output.secret_out", "fallback_check", ""},
	}
	if err := adapter.ApplyPreClassifyPatch(state, dropOnly, pipeline.PreClassifyTouched{}); err != nil {
		t.Fatalf("drop-only ApplyPreClassifyPatch failed: %v", err)
	}
	as := getAdapterState(state)
	if len(as.ManagedItems) != 1 || len(as.DriftItems) != 0 || len(as.OutputItems) != 1 || len(as.Checks) != 1 {
		t.Fatalf("drop-only patch counts mismatch: res=%d drift=%d out=%d checks=%d",
			len(as.ManagedItems), len(as.DriftItems), len(as.OutputItems), len(as.Checks))
	}

	// 3) Re-redact fresh state and test touched=true edits + drops + risk tier override + prior_modules replacement.
	state2 := &pipeline.State{
		RawInput: buildTestPlanForAdapter(),
		Config:   config.Default(),
	}
	if err := adapter.Redact(state2); err != nil {
		t.Fatalf("Redact 2 failed: %v", err)
	}
	pre2 := adapter.BuildPreClassifyData(state2)
	pre2.Resources[0].After = map[string]any{"ami": "ami-patched", "password": "[REDACTED]"}
	pre2.Resources[0].RiskTier = model.RiskTierSecurity
	// Drop aws_s3_bucket.imp by omitting it from Resources and drop secret_out via DropAddresses.
	pre2.Resources = pre2.Resources[:1]
	pre2.Drift = nil
	pre2.Outputs["endpoint"] = hook.RedactedOutputView{Before: "http://x", After: "http://y"}
	delete(pre2.Outputs, "secret_out")
	pre2.Checks = pre2.Checks[:1]
	pre2.PriorModules = []string{"module.new_prior", ""}
	pre2.DropAddresses = []string{"nonexistent"}

	touchedAll := pipeline.PreClassifyTouched{
		Resources:    true,
		Drift:        true,
		Outputs:      true,
		Checks:       true,
		PriorModules: true,
	}
	if err := adapter.ApplyPreClassifyPatch(state2, pre2, touchedAll); err != nil {
		t.Fatalf("touched ApplyPreClassifyPatch failed: %v", err)
	}
	if state2.RiskOverrides["aws_instance.web"] != model.RiskTierSecurity {
		t.Errorf("expected RiskTier override SECURITY for aws_instance.web, got %v", state2.RiskOverrides)
	}

	// Also test touched=true when dropSet matches surviving resource/output/check.
	preDrop := adapter.BuildPreClassifyData(state2)
	preDrop.DropAddresses = []string{"aws_instance.web", "endpoint", "check.health"}
	if err := adapter.ApplyPreClassifyPatch(state2, preDrop, pipeline.PreClassifyTouched{
		Resources: true,
		Outputs:   true,
		Checks:    true,
	}); err != nil {
		t.Fatalf("touched+drop ApplyPreClassifyPatch failed: %v", err)
	}
	as2 := getAdapterState(state2)
	if len(as2.ManagedItems) != 0 || len(as2.OutputItems) != 0 || len(as2.Checks) != 0 {
		t.Fatalf("expected all dropped when touched+dropSet matched, got res=%d out=%d checks=%d",
			len(as2.ManagedItems), len(as2.OutputItems), len(as2.Checks))
	}

	// Classify, BuildDetectContext, DefaultDetectors, Finalize, EnsureDigestSlices on state.
	if err := adapter.Classify(state); err != nil {
		t.Fatalf("Classify failed: %v", err)
	}
	dctx := adapter.BuildDetectContext(state)
	if dctx == nil || dctx.Adapter != model.AdapterTerraform {
		t.Fatalf("unexpected DetectContext: %+v", dctx)
	}
	if reg := adapter.DefaultDetectors(); reg == nil || len(reg.Detectors()) != 11 {
		t.Fatalf("expected 11 default detectors")
	}
	adapter.Finalize(state)
	adapter.EnsureDigestSlices(state.Digest)
	if !state.Digest.HasChanges {
		t.Error("expected HasChanges=true after Classify and Finalize")
	}
}
