package pipeline_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/ardikabs/anydiff/internal/adapters/terraform"
	"github.com/ardikabs/anydiff/internal/pipeline"
	"github.com/ardikabs/anydiff/internal/render"
	"github.com/ardikabs/anydiff/internal/rule"
	"github.com/ardikabs/anydiff/pkg/config"
	"github.com/ardikabs/anydiff/pkg/detector"
	"github.com/ardikabs/anydiff/pkg/hook"
	"github.com/ardikabs/anydiff/pkg/model"
	tfjson "github.com/hashicorp/terraform-json"
)

func TestDefaultPipelineStageOrder(t *testing.T) {
	wantDefault := []string{
		"redact",
		"pre_classify_hook",
		"classify",
		"post_classify_hook",
		"detect",
		"finalize_digest",
		"pre_render_hook",
		"render",
		"post_render_hook",
	}
	defStages := pipeline.DefaultPipeline().Stages()
	if len(defStages) != len(wantDefault) {
		t.Fatalf("expected %d default stages, got %d", len(wantDefault), len(defStages))
	}
	for i, st := range defStages {
		if st.Name() != wantDefault[i] {
			t.Fatalf("default stage[%d] = %q, want %q", i, st.Name(), wantDefault[i])
		}
	}
}

type spyStage struct {
	name string
	fn   func(ctx context.Context, s *pipeline.State) error
}

func (st spyStage) Name() string { return st.name }
func (st spyStage) Run(ctx context.Context, s *pipeline.State) error {
	return st.fn(ctx, s)
}

func TestCustomPipelineCompositionAndShortCircuit(t *testing.T) {
	var order []string
	boom := errors.New("stage failure")

	p := pipeline.New(
		spyStage{name: "first", fn: func(_ context.Context, s *pipeline.State) error {
			order = append(order, "first")
			s.Meta["step1"] = true
			return nil
		}},
		spyStage{name: "second", fn: func(_ context.Context, s *pipeline.State) error {
			order = append(order, "second")
			if s.Meta["step1"] != true {
				return fmt.Errorf("expected step1 meta")
			}
			return boom
		}},
		spyStage{name: "third", fn: func(_ context.Context, s *pipeline.State) error {
			order = append(order, "third")
			return nil
		}},
	)

	st := &pipeline.State{}
	err := p.Run(context.Background(), st)
	if !errors.Is(err, boom) {
		t.Fatalf("expected error %v, got %v", boom, err)
	}
	if len(order) != 2 || order[0] != "first" || order[1] != "second" {
		t.Fatalf("expected short-circuit after second stage, got order=%v", order)
	}
}

func TestCoreStagesIsolatedExecution(t *testing.T) {
	plan, err := terraform.ParseFile("../../testdata/terraform/import_and_forget.json")
	if err != nil {
		t.Fatalf("parse fixture: %v", err)
	}

	s := &pipeline.State{
		Adapter:  terraform.Adapter{},
		RawInput: plan,
		Format:   "json",
		FailOn:   "CRITICAL",
	}
	p := pipeline.New(
		pipeline.RedactStage{},
		pipeline.ClassifyStage{},
		pipeline.DetectStage{},
		pipeline.FinalizeDigestStage{},
		pipeline.RenderStage{},
	)
	if err := p.Run(context.Background(), s); err != nil {
		t.Fatalf("core stages Run: %v", err)
	}
	if s.Digest == nil || !s.Digest.HasChanges {
		t.Fatalf("expected HasChanges=true on digest")
	}
	tc := model.TerraformChangesFromDigest(s.Digest)
	if tc == nil || len(tc.Destructions.Replacements) == 0 || len(tc.Creations.Imports) == 0 {
		t.Fatalf("expected populated TerraformChanges, got %+v", tc)
	}
	if s.ExitCode != 2 {
		t.Fatalf("expected ExitCode=2 for CRITICAL fail-on on import_and_forget, got %d", s.ExitCode)
	}
	var parsed map[string]any
	if err := json.Unmarshal(s.Output, &parsed); err != nil {
		t.Fatalf("expected valid rendered JSON, got err=%v", err)
	}
}

func TestPipelineValidationErrors(t *testing.T) {
	minimalPlan := &terraform.Plan{FormatVersion: "1.2"}
	if _, err := pipeline.Execute(context.Background(), minimalPlan, pipeline.Options{}); err == nil {
		t.Fatal("expected error for nil adapter")
	}
	if _, err := pipeline.Execute(context.Background(), nil, pipeline.Options{Adapter: terraform.Adapter{}}); err == nil {
		t.Fatal("expected error for nil input")
	}
	if _, err := pipeline.Execute(context.Background(), minimalPlan, pipeline.Options{Adapter: terraform.Adapter{}, Format: "yaml"}); err == nil {
		t.Fatal("expected error for unsupported format")
	}
	if _, err := pipeline.Execute(context.Background(), minimalPlan, pipeline.Options{Adapter: terraform.Adapter{}, FailOn: "BOGUS"}); err == nil {
		t.Fatal("expected error for invalid fail-on severity")
	}
	if _, err := pipeline.Execute(context.Background(), minimalPlan, pipeline.Options{Adapter: terraform.Adapter{}, MaxOutputBytes: -1}); err == nil {
		t.Fatal("expected error for negative max-output-bytes")
	}
}

func TestHooksZeroSensitiveLeakAcrossAllHookStages(t *testing.T) {
	plan, err := terraform.ParseFile("../../testdata/terraform/sensitive_redaction.json")
	if err != nil {
		t.Fatalf("parse fixture: %v", err)
	}

	runner := hook.NewRunner(nil)
	stagesObserved := make([]hook.Stage, 0, len(hook.AllStages()))

	for _, stage := range hook.AllStages() {
		st := stage
		runner.Register(st, "canary-check-"+string(st), "fail", func(_ context.Context, req *hook.HookRequest) (*hook.HookResponse, error) {
			stagesObserved = append(stagesObserved, req.Stage)
			if req.Context.Adapter != model.AdapterTerraform {
				t.Fatalf("stage %s: expected adapter=%s, got %q", req.Stage, model.AdapterTerraform, req.Context.Adapter)
			}
			if !req.Context.Redacted {
				t.Fatalf("stage %s: expected context.redacted=true", req.Stage)
			}
			if !strings.HasPrefix(req.Context.InputHash, "sha256:") {
				t.Fatalf("stage %s: expected sha256 input_hash, got %q", req.Stage, req.Context.InputHash)
			}
			rawBytes, err := json.Marshal(req)
			if err != nil {
				t.Fatalf("marshal request at %s: %v", req.Stage, err)
			}
			if strings.Contains(string(rawBytes), "SECRET_CANARY") {
				t.Fatalf("sensitive canary leaked into HookRequest at stage %s:\n%s", req.Stage, string(rawBytes))
			}
			return &hook.HookResponse{Action: "continue"}, nil
		})
	}

	res, err := pipeline.Execute(context.Background(), plan, pipeline.Options{
		Adapter:    terraform.Adapter{},
		Format:     "json",
		HookRunner: runner,
	})
	if err != nil {
		t.Fatalf("Execute with hooks: %v", err)
	}
	if len(stagesObserved) != len(hook.AllStages()) {
		t.Fatalf("expected all %d stages observed, got %v", len(hook.AllStages()), stagesObserved)
	}
	if res.Digest.Metadata.RedactedFieldsCount != 11 {
		t.Fatalf("expected 11 redacted fields, got %d", res.Digest.Metadata.RedactedFieldsCount)
	}
	if strings.Contains(string(res.Output), "SECRET_CANARY") {
		t.Fatalf("sensitive canary leaked into rendered output")
	}
}

func TestHooksMutationsAcrossStages(t *testing.T) {
	plan, err := terraform.ParseFile("../../testdata/terraform/count_shift_removal.json")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}

	runner := hook.NewRunner(nil)
	meta := make(map[string]any)

	// Stage 1: drop module.compute.aws_instance.worker[0] and elevate worker[1] to STATEFUL.
	runner.Register(hook.StagePreClassify, "pre-cls", "fail", func(_ context.Context, req *hook.HookRequest) (*hook.HookResponse, error) {
		return &hook.HookResponse{
			Action: "continue",
			Data: map[string]any{
				"drop_addresses": []string{"module.compute.aws_instance.worker[0]"},
				"risk_tier_overrides": map[string]any{
					"module.compute.aws_instance.worker[1]": "STATEFUL",
				},
			},
			Meta: map[string]any{"s1": "ok"},
		}, nil
	})

	// Stage 2: verify worker[0] dropped and worker[1] got STATEFUL risk_tier; add exclusions & meta.
	runner.Register(hook.StagePostClassify, "post-cls", "fail", func(_ context.Context, req *hook.HookRequest) (*hook.HookResponse, error) {
		if req.Meta["s1"] != "ok" {
			t.Fatalf("expected s1 meta at post_classify, got %+v", req.Meta)
		}
		var data hook.PostClassifyData
		if ok, err := hook.DecodeData(req.Data, &data); err != nil || !ok || data.Digest == nil {
			t.Fatalf("decode post_classify: ok=%v err=%v", ok, err)
		}
		tc := model.TerraformChangesFromDigest(data.Digest)
		if tc == nil {
			t.Fatalf("expected TerraformChanges in post_classify")
		}
		foundWorker1 := false
		for _, u := range tc.Updates {
			if u.Address == "module.compute.aws_instance.worker[1]" {
				foundWorker1 = true
				if u.RiskTier != model.RiskTierStateful {
					t.Fatalf("expected worker[1] RiskTier=STATEFUL, got %s", u.RiskTier)
				}
			}
		}
		if !foundWorker1 {
			t.Fatal("expected worker[1] in post_classify updates")
		}
		// Exclude module.network.aws_subnet.private from shift heuristics.
		return &hook.HookResponse{
			Action: "continue",
			Data: map[string]any{
				"excluded_from_heuristics": []string{
					"module.network.aws_subnet.private[1]",
					"module.network.aws_subnet.private[2]",
					"module.network.aws_subnet.private[3]",
					"module.network.aws_subnet.private[4]",
				},
			},
			Meta: map[string]any{"s2": 2},
		}, nil
	})

	// Detect: a registry detector sees accumulated meta and injects an anomaly.
	custom := &staticDetector{
		name: "custom",
		anomaly: model.Anomaly{
			Code:     "CUSTOM_DETECTOR",
			Severity: model.SeverityLow,
			Address:  "module.compute",
			Summary:  "Injected by a registry detector",
		},
		check: func(ctx *detector.DetectContext) {
			if ctx.Meta["s1"] != "ok" || ctx.Meta["s2"] != 2 {
				t.Fatalf("expected accumulated meta at detect, got %+v", ctx.Meta)
			}
		},
	}
	reg := rule.NewRegistry(terraform.Adapter{}.DefaultDetectors(), true, []detector.Detector{custom})

	// pre_render: verify private shift was suppressed by the post_classify exclusion.
	runner.Register(hook.StagePreRender, "pre-ren", "fail", func(_ context.Context, req *hook.HookRequest) (*hook.HookResponse, error) {
		if req.Meta["s1"] != "ok" || req.Meta["s2"] != 2 {
			t.Fatalf("expected accumulated meta across stages, got %+v", req.Meta)
		}
		var data hook.PreRenderData
		if ok, err := hook.DecodeData(req.Data, &data); err != nil || !ok || data.Digest == nil {
			t.Fatalf("decode pre_render: ok=%v err=%v", ok, err)
		}
		for _, a := range data.Digest.Anomalies {
			if a.Code == model.AnomalyCountIndexShift && a.Address == "module.network.aws_subnet.private" {
				t.Fatalf("expected private subnet shift excluded via post_classify, got %+v", a)
			}
		}
		return &hook.HookResponse{Action: "continue"}, nil
	})

	cfg := config.Default()
	res, err := pipeline.Execute(context.Background(), plan, pipeline.Options{
		Adapter:          terraform.Adapter{},
		Config:           cfg,
		DetectorRegistry: reg,
		HookRunner:       runner,
		HookMeta:         meta,
	})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	digest := res.Digest

	if digest.Stats[model.StatTotalEvaluated] != 10 {
		t.Fatalf("expected total_evaluated=10 after dropping worker[0], got %d", digest.Stats[model.StatTotalEvaluated])
	}

	var hasWorkerCritical, hasCustom bool
	for _, a := range digest.Anomalies {
		switch a.Code {
		case model.AnomalyCountIndexShift:
			if a.Address == "module.compute.aws_instance.worker" && a.Severity == model.SeverityCritical {
				hasWorkerCritical = true
			}
		case "CUSTOM_DETECTOR":
			hasCustom = true
		}
	}
	if !hasWorkerCritical || !hasCustom {
		t.Fatalf("missing expected anomalies (workerCrit=%v custom=%v): %+v",
			hasWorkerCritical, hasCustom, digest.Anomalies)
	}
}

func TestHooksStages5And6PreRenderAndPostRender(t *testing.T) {
	plan := &terraform.Plan{
		FormatVersion:    "1.2",
		TerraformVersion: "1.9.8",
		ResourceChanges: []*tfjson.ResourceChange{
			{
				Address:       "module.app.aws_instance.web",
				ModuleAddress: "module.app",
				Mode:          tfjson.ManagedResourceMode,
				Type:          "aws_instance",
				Name:          "web",
				Change: &tfjson.Change{
					Actions: tfjson.Actions{tfjson.ActionCreate},
					After:   map[string]any{"instance_type": "t3.small"},
				},
			},
		},
	}

	policy := &staticDetector{
		name: "policy",
		anomaly: model.Anomaly{
			Code:     "POLICY_VIOLATION",
			Severity: model.SeverityHigh,
			Address:  "module.app.aws_instance.web",
			Summary:  "Policy violation caught at detect",
		},
		desc: &model.AnomalyDescriptor{
			Code:        "POLICY_VIOLATION",
			Title:       "Policy Violation",
			Description: "Enforced by a registry detector.",
		},
	}
	reg := rule.NewRegistry(terraform.Adapter{}.DefaultDetectors(), true, []detector.Detector{policy})

	runner := hook.NewRunner(nil)
	runner.Register(hook.StagePreRender, "pre-ren", "fail", func(_ context.Context, req *hook.HookRequest) (*hook.HookResponse, error) {
		return &hook.HookResponse{
			Action: "continue",
			Data: map[string]any{
				"format": "markdown",
			},
			Meta: map[string]any{"rendered_via": "pre_render"},
		}, nil
	})
	runner.Register(hook.StagePostRender, "post-ren", "fail", func(_ context.Context, req *hook.HookRequest) (*hook.HookResponse, error) {
		var data hook.PostRenderData
		if ok, err := hook.DecodeData(req.Data, &data); err != nil || !ok {
			t.Fatalf("decode post_render: ok=%v err=%v", ok, err)
		}
		if data.Format != "markdown" || data.ExitCode != 2 {
			t.Fatalf("expected markdown format and exit_code=2 at post_render, got %+v", data)
		}
		if !strings.Contains(data.Output, "POLICY_VIOLATION") || !strings.Contains(data.Output, "Policy Violation") {
			t.Fatalf("expected detector anomaly and glossary inside markdown output:\n%s", data.Output)
		}
		if req.Meta["rendered_via"] != "pre_render" {
			t.Fatalf("expected meta propagated into post_render, got %+v", req.Meta)
		}
		return &hook.HookResponse{
			Action: "continue",
			Data: map[string]any{
				"output": "WRAPPED::\n" + data.Output,
			},
		}, nil
	})

	res, err := pipeline.Execute(context.Background(), plan, pipeline.Options{
		Adapter:          terraform.Adapter{},
		Format:           "json",
		FailOn:           "HIGH",
		DetectorRegistry: reg,
		HookRunner:       runner,
	})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if res.ExitCode != 2 {
		t.Fatalf("expected ExitCode=2, got %d", res.ExitCode)
	}
	if !strings.HasPrefix(string(res.Output), "WRAPPED::\n# anydiff Summary (terraform)") {
		t.Fatalf("expected wrapped markdown output, got:\n%s", string(res.Output))
	}
}

func TestTriggeredGlossaryWithRules(t *testing.T) {
	cfg := config.Default()
	cfg.CollapseCount = 5
	var changes []*tfjson.ResourceChange
	for i := 0; i < 6; i++ {
		changes = append(changes, &tfjson.ResourceChange{
			Address:       fmt.Sprintf("module.app.aws_instance.web[%d]", i),
			ModuleAddress: "module.app",
			Mode:          tfjson.ManagedResourceMode,
			Type:          "aws_instance",
			Name:          "web",
			Index:         i,
			Change: &tfjson.Change{
				Actions: tfjson.Actions{tfjson.ActionUpdate},
				Before:  map[string]any{"instance_type": "t3.micro"},
				After:   map[string]any{"instance_type": "t3.small"},
			},
		})
	}
	hookPlan := &terraform.Plan{FormatVersion: "1.2", ResourceChanges: changes}

	rules := []config.RuleConfig{
		{
			Name:     "custom-pre",
			Type:     "exec",
			OnError:  "fail",
			Code:     "CUSTOM_PRE_RULE",
			Severity: model.SeverityHigh,
			Command:  []string{"sh", "-c", `cat >/dev/null && printf '{"anomalies":[{"code":"CUSTOM_PRE_RULE","severity":"HIGH","address":"module.app.aws_instance.web[0]","summary":"web[0] flagged"}],"glossary":{"CUSTOM_PRE_RULE":{"title":"Custom Pre Rule","description":"Custom rule evaluated before collapsing."}}}'`},
		},
		{
			Name:        "custom-post",
			Type:        "expr",
			When:        "true",
			OnError:     "fail",
			Code:        "CUSTOM_POST_RULE",
			Severity:    model.SeverityLow,
			Address:     "module.app",
			Summary:     "post rule",
			Title:       "Custom Post Rule",
			Description: "Raised alongside the exec rule.",
		},
	}
	dets, err := rule.Build(model.AdapterTerraform, rules, rule.BuildOptions{EnableExec: true})
	if err != nil {
		t.Fatalf("rule.Build: %v", err)
	}

	res, err := pipeline.Execute(context.Background(), hookPlan, pipeline.Options{
		Adapter:          terraform.Adapter{},
		Config:           cfg,
		DetectorRegistry: rule.NewRegistry(terraform.Adapter{}.DefaultDetectors(), true, dets),
	})
	if err != nil {
		t.Fatalf("Execute with rule glossary: %v", err)
	}
	d := res.Digest
	tc := model.TerraformChangesFromDigest(d)

	// web[0] must stay uncollapsed due to the CUSTOM_PRE_RULE anomaly; web[1..5] collapse into 1 summary of count 5.
	if len(tc.Updates) != 2 {
		t.Fatalf("expected 1 collapsed update (count=5) + 1 protected web[0], got %+v", tc.Updates)
	}
	if d.AnomalyGlossary["CUSTOM_PRE_RULE"].Source != "rule:custom-pre" ||
		d.AnomalyGlossary["CUSTOM_POST_RULE"].Source != "rule:custom-post" {
		t.Fatalf("unexpected rule glossary entries: %+v", d.AnomalyGlossary)
	}

	mdBytes, err := render.Markdown(d, terraform.Adapter{})
	if err != nil {
		t.Fatalf("render markdown: %v", err)
	}
	mdStr := string(mdBytes)
	if !strings.Contains(mdStr, "### Anomaly Glossary") ||
		!strings.Contains(mdStr, "**CUSTOM_PRE_RULE** *(Custom Pre Rule — `rule:custom-pre`)*: Custom rule evaluated before collapsing.") ||
		!strings.Contains(mdStr, "**CUSTOM_POST_RULE** *(Custom Post Rule — `rule:custom-post`)*: Raised alongside the exec rule.") {
		t.Fatalf("expected Markdown Anomaly Glossary entries, got:\n%s", mdStr)
	}
}

func TestPreClassifyEditsAndPostClassifyDigestOverride(t *testing.T) {
	plan := &terraform.Plan{
		FormatVersion: "1.2",
		PriorState: &terraform.PriorState{
			Values: &terraform.PriorStateValues{
				RootModule: &terraform.PriorStateModule{
					ChildModules: []*terraform.PriorStateModule{{Address: "module.existing"}},
				},
			},
		},
		ResourceChanges: []*tfjson.ResourceChange{
			{
				Address:       "module.existing.aws_instance.app",
				ModuleAddress: "module.existing",
				Mode:          tfjson.ManagedResourceMode,
				Type:          "aws_instance",
				Name:          "app",
				Change: &tfjson.Change{
					Actions: tfjson.Actions{tfjson.ActionCreate},
					After:   map[string]any{"instance_type": "t3.micro"},
				},
			},
		},
		ResourceDrift: []*tfjson.ResourceChange{
			{
				Address: "module.existing.aws_instance.drifted",
				Mode:    tfjson.ManagedResourceMode,
				Type:    "aws_instance",
				Name:    "drifted",
				Change: &tfjson.Change{
					Actions: tfjson.Actions{tfjson.ActionUpdate},
					Before:  map[string]any{"tags": "a"},
					After:   map[string]any{"tags": "b"},
				},
			},
		},
		OutputChanges: map[string]*tfjson.Change{
			"drop_me": {Actions: tfjson.Actions{tfjson.ActionCreate}, After: "x"},
			"keep_me": {Actions: tfjson.Actions{tfjson.ActionCreate}, After: "y"},
		},
	}

	runner := hook.NewRunner(nil)
	runner.Register(hook.StagePreClassify, "edit-pre", "fail", func(_ context.Context, req *hook.HookRequest) (*hook.HookResponse, error) {
		var pre hook.PreClassifyData
		if ok, err := hook.DecodeData(req.Data, &pre); err != nil || !ok {
			t.Fatalf("decode pre_classify: ok=%v err=%v", ok, err)
		}
		// Remove module.existing from prior_modules so app is classified under fresh_modules,
		// drop output.drop_me, and mutate drift's after value.
		pre.Drift[0].After = map[string]any{"tags": "c", "note": "patched"}
		delete(pre.Outputs, "drop_me")
		return &hook.HookResponse{
			Action: "continue",
			Data: map[string]any{
				"drift":         pre.Drift,
				"outputs":       pre.Outputs,
				"prior_modules": []string{},
			},
		}, nil
	})
	runner.Register(hook.StagePostClassify, "patch-digest", "fail", func(_ context.Context, req *hook.HookRequest) (*hook.HookResponse, error) {
		var post hook.PostClassifyData
		if ok, err := hook.DecodeData(req.Data, &post); err != nil || !ok || post.Digest == nil {
			t.Fatalf("decode post_classify: ok=%v err=%v", ok, err)
		}
		post.Digest.Metadata.ToolVersion = "1.9.9-patched"
		return &hook.HookResponse{
			Action: "continue",
			Data:   map[string]any{"digest": post.Digest},
		}, nil
	})

	res, err := pipeline.Execute(context.Background(), plan, pipeline.Options{
		Adapter:    terraform.Adapter{},
		HookRunner: runner,
	})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	d := res.Digest
	tc := model.TerraformChangesFromDigest(d)
	if d.Metadata.ToolVersion != "1.9.9-patched" {
		t.Fatalf("expected post_classify digest patch applied, got %q", d.Metadata.ToolVersion)
	}
	if len(tc.Creations.FreshModules) != 1 || tc.Creations.FreshModules[0].ModuleAddress != "module.existing" {
		t.Fatalf("expected module.existing treated as fresh after empty prior_modules patch, got %+v", tc.Creations.FreshModules)
	}
	if len(tc.OutputChanges) != 1 || tc.OutputChanges[0].Name != "keep_me" {
		t.Fatalf("expected only keep_me output after drop, got %+v", tc.OutputChanges)
	}
	if len(tc.Drift) != 1 || len(tc.Drift[0].ChangedKeys) != 2 {
		t.Fatalf("expected patched drift changed keys (note, tags), got %+v", tc.Drift)
	}
}

func TestHookAbortAndOnErrorPoliciesInPipeline(t *testing.T) {
	plan := &terraform.Plan{FormatVersion: "1.2"}

	// Warn/ignore policies do not break pipeline while abort stops subsequent stages.
	var stderr bytes.Buffer
	runner := hook.NewRunner(&stderr)
	runner.Register(hook.StagePreClassify, "warn-err", "warn", func(_ context.Context, _ *hook.HookRequest) (*hook.HookResponse, error) {
		return nil, errors.New("non-fatal warn error")
	})
	runner.Register(hook.StagePreRender, "abort-hook", "fail", func(_ context.Context, _ *hook.HookRequest) (*hook.HookResponse, error) {
		return &hook.HookResponse{Action: "abort", Message: "stopped at pre_render"}, nil
	})
	postRenderCalled := false
	runner.Register(hook.StagePostRender, "never-runs", "fail", func(_ context.Context, _ *hook.HookRequest) (*hook.HookResponse, error) {
		postRenderCalled = true
		return &hook.HookResponse{Action: "continue"}, nil
	})

	_, err := pipeline.Execute(context.Background(), plan, pipeline.Options{
		Adapter:    terraform.Adapter{},
		HookRunner: runner,
	})
	var abortErr *hook.AbortError
	if !errors.As(err, &abortErr) || abortErr.Stage != hook.StagePreRender {
		t.Fatalf("expected AbortError at pre_render, got %v", err)
	}
	if postRenderCalled {
		t.Fatal("post_render should not execute after pre_render abort")
	}
	if !strings.Contains(stderr.String(), "non-fatal warn error") {
		t.Fatalf("expected warn policy message on stderr, got %q", stderr.String())
	}
}

func generate50MBPlanBytesForPipeline(b testing.TB) []byte {
	b.Helper()

	var sb strings.Builder
	sb.Grow(52 * 1024 * 1024)

	largeBlob := strings.Repeat("attr-padding-value-0123456789abcdef-", 305) // ~11 KB per copy
	sb.WriteString(`{"format_version":"1.2","terraform_version":"1.9.8",`)

	sb.WriteString(`"planned_values":{"root_module":{"resources":[`)
	for i := 0; i < 2400; i++ {
		if i > 0 {
			sb.WriteByte(',')
		}
		fmt.Fprintf(&sb, `{"address":"module.svc.aws_instance.node[%d]","values":{"id":"i-%06d","blob":"%s"}}`, i, i, largeBlob)
	}
	sb.WriteString(`]}},`)

	sb.WriteString(`"prior_state":{"format_version":"1.0","values":{"root_module":{"child_modules":[{"address":"module.svc","resources":[`)
	for i := 0; i < 2400; i++ {
		if i > 0 {
			sb.WriteByte(',')
		}
		fmt.Fprintf(&sb, `{"address":"module.svc.aws_instance.node[%d]","values":{"id":"i-%06d","blob":"%s"}}`, i, i, largeBlob)
	}
	sb.WriteString(`]}]}}},`)

	sb.WriteString(`"resource_changes":[`)
	for i := 0; i < 2400; i++ {
		if i > 0 {
			sb.WriteByte(',')
		}
		switch {
		case i%50 == 0:
			fmt.Fprintf(&sb, `{"address":"module.svc.aws_db_instance.db[%d]","module_address":"module.svc","mode":"managed","type":"aws_db_instance","name":"db","index":%d,"change":{"actions":["update"],"before":{"identifier":"db-%d","password":"secret-%d"},"after":{"identifier":"db-%d","password":"new-secret-%d"},"before_sensitive":{"password":true},"after_sensitive":{"password":true}}}`, i, i, i, i, i, i)
		case i%40 == 1:
			fmt.Fprintf(&sb, `{"address":"module.new_mod.aws_subnet.sub[%d]","module_address":"module.new_mod","mode":"managed","type":"aws_subnet","name":"sub","index":%d,"change":{"actions":["create"],"before":null,"after":{"cidr_block":"10.1.%d.0/24"},"after_unknown":{"id":true}}}`, i, i, i%250)
		case i%60 == 2:
			fmt.Fprintf(&sb, `{"address":"module.svc.aws_s3_bucket.imp[%d]","module_address":"module.svc","mode":"managed","type":"aws_s3_bucket","name":"imp","index":%d,"change":{"actions":["no-op"],"importing":{"id":"b-%d"},"before":{"bucket":"b-%d"},"after":{"bucket":"b-%d"}}}`, i, i, i, i, i)
		default:
			fmt.Fprintf(&sb, `{"address":"module.svc.aws_instance.node[%d]","module_address":"module.svc","mode":"managed","type":"aws_instance","name":"node","index":%d,"change":{"actions":["no-op"],"before":{"id":"i-%06d","instance_type":"t3.medium"},"after":{"id":"i-%06d","instance_type":"t3.medium"}}}`, i, i, i, i)
		}
	}
	sb.WriteString(`]}`)

	data := []byte(sb.String())
	if len(data) < 50*1024*1024 {
		b.Fatalf("expected >= 50 MiB synthetic plan, got %d bytes", len(data))
	}
	return data
}

func BenchmarkPipeline50MBPlan(b *testing.B) {
	data := generate50MBPlanBytesForPipeline(b)
	b.Logf("synthetic plan size: %.2f MB", float64(len(data))/(1024*1024))
	b.ReportAllocs()
	b.ResetTimer()

	ctx := context.Background()
	for i := 0; i < b.N; i++ {
		plan, err := terraform.ParseBytes(data)
		if err != nil {
			b.Fatalf("parse: %v", err)
		}
		res, err := pipeline.Execute(ctx, plan, pipeline.Options{
			Adapter: terraform.Adapter{},
			Format:  "json",
		})
		if err != nil {
			b.Fatalf("execute pipeline: %v", err)
		}
		if len(res.Output) == 0 {
			b.Fatal("expected non-empty output")
		}
	}
}

func TestPostClassifyExcludedFromHeuristics(t *testing.T) {
	plan, err := terraform.ParseFile("../../testdata/terraform/count_shift_removal.json")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}

	runner := hook.NewRunner(nil)
	runner.Register(hook.StagePostClassify, "exclude-private", "fail", func(_ context.Context, _ *hook.HookRequest) (*hook.HookResponse, error) {
		return &hook.HookResponse{
			Action: "continue",
			Data: map[string]any{
				"excluded_from_heuristics": []string{
					"module.network.aws_subnet.private[1]",
					"module.network.aws_subnet.private[2]",
					"module.network.aws_subnet.private[3]",
					"module.network.aws_subnet.private[4]",
				},
			},
		}, nil
	})

	res, err := pipeline.Execute(context.Background(), plan, pipeline.Options{
		Adapter:    terraform.Adapter{},
		Config:     config.Default(),
		HookRunner: runner,
	})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	var sawWorkerShift bool
	for _, a := range res.Digest.Anomalies {
		if a.Code != model.AnomalyCountIndexShift {
			continue
		}
		if a.Address == "module.network.aws_subnet.private" {
			t.Fatalf("expected private subnet shift excluded via post_classify, got %+v", a)
		}
		if a.Address == "module.compute.aws_instance.worker" {
			sawWorkerShift = true
		}
	}
	if !sawWorkerShift {
		t.Fatalf("expected non-excluded worker shift to remain reported, got %+v", res.Digest.Anomalies)
	}
}

type staticDetector struct {
	name    string
	anomaly model.Anomaly
	desc    *model.AnomalyDescriptor
	check   func(ctx *detector.DetectContext)
}

func (d *staticDetector) Name() string { return d.name }

func (d *staticDetector) Descriptors() []model.AnomalyDescriptor {
	if d.desc == nil {
		return nil
	}
	return []model.AnomalyDescriptor{*d.desc}
}

func (d *staticDetector) Detect(ctx *detector.DetectContext) ([]model.Anomaly, error) {
	if d.check != nil {
		d.check(ctx)
	}
	return []model.Anomaly{d.anomaly}, nil
}

func anomalyGuardPlan() *terraform.Plan {
	return &terraform.Plan{
		FormatVersion:    "1.2",
		TerraformVersion: "1.9.8",
		ResourceChanges: []*tfjson.ResourceChange{
			{
				Address:       "module.app.aws_instance.web",
				ModuleAddress: "module.app",
				Mode:          tfjson.ManagedResourceMode,
				Type:          "aws_instance",
				Name:          "web",
				Change: &tfjson.Change{
					Actions: tfjson.Actions{tfjson.ActionCreate},
					After:   map[string]any{"instance_type": "t3.small"},
				},
			},
		},
	}
}

func anomalyGuardRegistry() *detector.Registry {
	policy := &staticDetector{
		name: "policy",
		anomaly: model.Anomaly{
			Code:     "POLICY_VIOLATION",
			Severity: model.SeverityHigh,
			Address:  "module.app.aws_instance.web",
			Summary:  "Policy violation caught at detect",
		},
	}
	return rule.NewRegistry(terraform.Adapter{}.DefaultDetectors(), true, []detector.Detector{policy})
}

func anomalyCodes(d *model.Digest) []string {
	codes := make([]string, 0, len(d.Anomalies))
	for _, a := range d.Anomalies {
		codes = append(codes, a.Code+"@"+a.Address)
	}
	return codes
}

func TestPostClassifyDigestPatchCannotAddAnomalies(t *testing.T) {
	runner := hook.NewRunner(nil)
	runner.Register(hook.StagePostClassify, "inject", "fail", func(_ context.Context, req *hook.HookRequest) (*hook.HookResponse, error) {
		var data hook.PostClassifyData
		if ok, err := hook.DecodeData(req.Data, &data); err != nil || !ok || data.Digest == nil {
			t.Fatalf("decode post_classify: ok=%v err=%v", ok, err)
		}
		data.Digest.Anomalies = append(data.Digest.Anomalies, model.Anomaly{
			Code:     "HOOK_INJECTED",
			Severity: model.SeverityCritical,
			Address:  "module.app.aws_instance.web",
			Summary:  "hooks must not raise anomalies",
		})
		data.Digest.AnomalyGlossary = map[string]model.AnomalyDescriptor{
			"HOOK_INJECTED": {Code: "HOOK_INJECTED", Title: "Injected"},
		}
		return &hook.HookResponse{Action: "continue", Data: map[string]any{"digest": data.Digest}}, nil
	})

	baseline, err := pipeline.Execute(context.Background(), anomalyGuardPlan(), pipeline.Options{
		Adapter:          terraform.Adapter{},
		DetectorRegistry: anomalyGuardRegistry(),
	})
	if err != nil {
		t.Fatalf("Execute baseline: %v", err)
	}
	res, err := pipeline.Execute(context.Background(), anomalyGuardPlan(), pipeline.Options{
		Adapter:          terraform.Adapter{},
		DetectorRegistry: anomalyGuardRegistry(),
		HookRunner:       runner,
	})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if got, want := strings.Join(anomalyCodes(res.Digest), ","), strings.Join(anomalyCodes(baseline.Digest), ","); got != want {
		t.Fatalf("post_classify digest patch changed anomalies: got %s, want %s", got, want)
	}
	if _, ok := res.Digest.AnomalyGlossary["HOOK_INJECTED"]; ok {
		t.Fatalf("post_classify digest patch leaked glossary entry: %+v", res.Digest.AnomalyGlossary)
	}
}

func TestPreRenderDigestPatchCannotChangeAnomalies(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(d *model.Digest)
	}{
		{
			name: "append",
			mutate: func(d *model.Digest) {
				d.Anomalies = append(d.Anomalies, model.Anomaly{
					Code:     "HOOK_INJECTED",
					Severity: model.SeverityCritical,
					Address:  "module.app.aws_instance.web",
					Summary:  "hooks must not raise anomalies",
				})
			},
		},
		{
			name: "remove",
			mutate: func(d *model.Digest) {
				kept := d.Anomalies[:0]
				for _, a := range d.Anomalies {
					if a.Code != "POLICY_VIOLATION" {
						kept = append(kept, a)
					}
				}
				d.Anomalies = kept
			},
		},
	}

	baseline, err := pipeline.Execute(context.Background(), anomalyGuardPlan(), pipeline.Options{
		Adapter:          terraform.Adapter{},
		DetectorRegistry: anomalyGuardRegistry(),
	})
	if err != nil {
		t.Fatalf("Execute baseline: %v", err)
	}
	want := strings.Join(anomalyCodes(baseline.Digest), ",")
	if !strings.Contains(want, "POLICY_VIOLATION") {
		t.Fatalf("baseline missing POLICY_VIOLATION: %s", want)
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			runner := hook.NewRunner(nil)
			runner.Register(hook.StagePreRender, "tamper", "fail", func(_ context.Context, req *hook.HookRequest) (*hook.HookResponse, error) {
				var data hook.PreRenderData
				if ok, err := hook.DecodeData(req.Data, &data); err != nil || !ok || data.Digest == nil {
					t.Fatalf("decode pre_render: ok=%v err=%v", ok, err)
				}
				tc.mutate(data.Digest)
				return &hook.HookResponse{Action: "continue", Data: map[string]any{"digest": data.Digest}}, nil
			})
			res, err := pipeline.Execute(context.Background(), anomalyGuardPlan(), pipeline.Options{
				Adapter:          terraform.Adapter{},
				DetectorRegistry: anomalyGuardRegistry(),
				HookRunner:       runner,
			})
			if err != nil {
				t.Fatalf("Execute: %v", err)
			}
			if got := strings.Join(anomalyCodes(res.Digest), ","); got != want {
				t.Fatalf("pre_render digest patch changed anomalies: got %s, want %s", got, want)
			}
		})
	}
}

// In-process Go hooks receive the live digest pointer; mutating its anomalies in
// place (without returning a patch) must not reach the output either.
func TestInProcessHooksCannotMutateAnomaliesInPlace(t *testing.T) {
	baseline, err := pipeline.Execute(context.Background(), anomalyGuardPlan(), pipeline.Options{
		Adapter:          terraform.Adapter{},
		DetectorRegistry: anomalyGuardRegistry(),
	})
	if err != nil {
		t.Fatalf("Execute baseline: %v", err)
	}
	want := strings.Join(anomalyCodes(baseline.Digest), ",")
	wantSev := map[string]model.Severity{}
	for _, a := range baseline.Digest.Anomalies {
		wantSev[a.Code] = a.Severity
	}

	inject := func(d *model.Digest) {
		d.Anomalies = append(d.Anomalies, model.Anomaly{
			Code: "HOOK_INJECTED", Severity: model.SeverityCritical, Address: "x", Summary: "no",
		})
		if d.AnomalyGlossary == nil {
			d.AnomalyGlossary = map[string]model.AnomalyDescriptor{}
		}
		d.AnomalyGlossary["HOOK_INJECTED"] = model.AnomalyDescriptor{Code: "HOOK_INJECTED"}
	}
	cases := []struct {
		name  string
		stage hook.Stage
		fn    hook.HookFunc
	}{
		{"post_classify append", hook.StagePostClassify, func(_ context.Context, req *hook.HookRequest) (*hook.HookResponse, error) {
			inject(req.Data.(hook.PostClassifyData).Digest)
			return &hook.HookResponse{Action: "continue"}, nil
		}},
		{"pre_render append", hook.StagePreRender, func(_ context.Context, req *hook.HookRequest) (*hook.HookResponse, error) {
			inject(req.Data.(hook.PreRenderData).Digest)
			return &hook.HookResponse{Action: "continue"}, nil
		}},
		{"pre_render downgrade in place", hook.StagePreRender, func(_ context.Context, req *hook.HookRequest) (*hook.HookResponse, error) {
			d := req.Data.(hook.PreRenderData).Digest
			for i := range d.Anomalies {
				d.Anomalies[i].Severity = model.SeverityLow
			}
			return &hook.HookResponse{Action: "continue"}, nil
		}},
		{"pre_render remove in place", hook.StagePreRender, func(_ context.Context, req *hook.HookRequest) (*hook.HookResponse, error) {
			req.Data.(hook.PreRenderData).Digest.Anomalies = nil
			return &hook.HookResponse{Action: "continue"}, nil
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			runner := hook.NewRunner(nil)
			runner.Register(tc.stage, "tamper", "fail", tc.fn)
			res, err := pipeline.Execute(context.Background(), anomalyGuardPlan(), pipeline.Options{
				Adapter:          terraform.Adapter{},
				DetectorRegistry: anomalyGuardRegistry(),
				HookRunner:       runner,
			})
			if err != nil {
				t.Fatalf("Execute: %v", err)
			}
			if got := strings.Join(anomalyCodes(res.Digest), ","); got != want {
				t.Fatalf("anomalies changed by in-process hook: got %s, want %s", got, want)
			}
			for _, a := range res.Digest.Anomalies {
				if a.Severity != wantSev[a.Code] {
					t.Fatalf("severity of %s changed: got %s, want %s", a.Code, a.Severity, wantSev[a.Code])
				}
			}
			if _, ok := res.Digest.AnomalyGlossary["HOOK_INJECTED"]; ok {
				t.Fatalf("glossary leaked HOOK_INJECTED")
			}
		})
	}
}

func TestExecuteTableFormat(t *testing.T) {
	plan, err := terraform.ParseFile("../../testdata/terraform/import_and_forget.json")
	if err != nil {
		t.Fatalf("parse fixture: %v", err)
	}
	res, err := pipeline.Execute(context.Background(), plan, pipeline.Options{Adapter: terraform.Adapter{}, Format: "table"})
	if err != nil {
		t.Fatalf("Execute table: %v", err)
	}
	if !strings.Contains(string(res.Output), "anydiff Summary") {
		t.Fatalf("expected table summary output, got:\n%s", res.Output)
	}
	if bytes.Contains(res.Output, []byte("\x1b")) {
		t.Fatalf("expected no escape bytes without Color, got:\n%q", res.Output)
	}

	colored, err := pipeline.Execute(context.Background(), plan, pipeline.Options{Adapter: terraform.Adapter{}, Format: "table", Color: true})
	if err != nil {
		t.Fatalf("Execute table with colour: %v", err)
	}
	if !bytes.Contains(colored.Output, []byte("\x1b[")) {
		t.Fatalf("expected escape sequences with Color, got:\n%s", colored.Output)
	}
}

func TestExecuteUnsupportedFormatListsTable(t *testing.T) {
	minimalPlan := &terraform.Plan{FormatVersion: "1.2"}
	_, err := pipeline.Execute(context.Background(), minimalPlan, pipeline.Options{Adapter: terraform.Adapter{}, Format: "yaml"})
	if err == nil || !strings.Contains(err.Error(), "(supported: json, markdown, table, sarif)") {
		t.Fatalf("expected supported-format list in error, got %v", err)
	}
}

func TestPreRenderHookSwitchesToTable(t *testing.T) {
	plan, err := terraform.ParseFile("../../testdata/terraform/import_and_forget.json")
	if err != nil {
		t.Fatalf("parse fixture: %v", err)
	}
	runner := hook.NewRunner(nil)
	runner.Register(hook.StagePreRender, "to-table", "fail", func(_ context.Context, _ *hook.HookRequest) (*hook.HookResponse, error) {
		return &hook.HookResponse{Action: "continue", Data: map[string]any{"format": "TABLE"}}, nil
	})
	res, err := pipeline.Execute(context.Background(), plan, pipeline.Options{
		Adapter:    terraform.Adapter{},
		Format:     "json",
		HookRunner: runner,
	})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if out := string(res.Output); !strings.Contains(out, "anydiff Summary") || strings.HasPrefix(out, "{") || strings.HasPrefix(out, "# ") {
		t.Fatalf("expected pre_render to switch output to table, got:\n%s", res.Output)
	}
}

func TestApplyAnomalyPolicyLegacyCodes(t *testing.T) {
	tests := []struct {
		name         string
		disabled     map[string]bool
		overrides    map[string]model.Severity
		wantRemoved  bool
		wantSeverity model.Severity
	}{
		{
			name:        "legacy code disables",
			disabled:    map[string]bool{"FAILED_CHECK": true},
			wantRemoved: true,
		},
		{
			name:        "new code disables",
			disabled:    map[string]bool{"TF_FAILED_CHECK": true},
			wantRemoved: true,
		},
		{
			name:         "legacy code overrides severity",
			overrides:    map[string]model.Severity{"FAILED_CHECK": model.SeverityLow},
			wantSeverity: model.SeverityLow,
		},
		{
			name: "new code override wins over legacy",
			overrides: map[string]model.Severity{
				"FAILED_CHECK":    model.SeverityLow,
				"TF_FAILED_CHECK": model.SeverityCritical,
			},
			wantSeverity: model.SeverityCritical,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			digest := &model.Digest{Anomalies: []model.Anomaly{
				{Code: model.AnomalyFailedCheck, Severity: model.SeverityHigh},
			}}
			cfg := config.Default()
			for k, v := range tt.disabled {
				cfg.DisabledAnomalies[k] = v
			}
			for k, v := range tt.overrides {
				cfg.SeverityOverrides[k] = v
			}

			pipeline.ApplyAnomalyPolicy(digest, cfg)

			if tt.wantRemoved {
				if len(digest.Anomalies) != 0 {
					t.Fatalf("expected anomaly removed, got %+v", digest.Anomalies)
				}
				return
			}
			if len(digest.Anomalies) != 1 {
				t.Fatalf("expected 1 anomaly, got %+v", digest.Anomalies)
			}
			if got := digest.Anomalies[0].Severity; got != tt.wantSeverity {
				t.Fatalf("severity = %s, want %s", got, tt.wantSeverity)
			}
		})
	}
}
