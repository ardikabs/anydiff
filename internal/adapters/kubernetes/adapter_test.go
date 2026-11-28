package kubernetes

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/ardikabs/anydiff/internal/pipeline"
	"github.com/ardikabs/anydiff/internal/render"
	"github.com/ardikabs/anydiff/pkg/config"
	"github.com/ardikabs/anydiff/pkg/hook"
	"github.com/ardikabs/anydiff/pkg/model"
)

func TestSnapshotAndDiffFixturesCoverAllEightDetectorsAndCollapsing(t *testing.T) {
	// 1. Snapshot risks fixture: fires Privileged, ClusterAdmin, UnpinnedImage, HPAReplicaConflict, MissingResourceLimits, DefaultNamespace.
	snapMS, err := ParseFile("../../../testdata/k8s/snapshot_risks.yaml")
	if err != nil {
		t.Fatalf("parse snapshot_risks.yaml: %v", err)
	}
	snapRes, err := pipeline.Execute(context.Background(), NewSnapshotInput(snapMS), pipeline.Options{
		Adapter: Adapter{},
		Format:  "json",
		FailOn:  "CRITICAL",
	})
	if err != nil {
		t.Fatalf("execute snapshot: %v", err)
	}
	if snapRes.ExitCode != 2 {
		t.Fatalf("expected exit code 2 for CRITICAL fail-on, got %d", snapRes.ExitCode)
	}
	if snapRes.Digest.HasChanges {
		t.Fatalf("expected HasChanges=false in snapshot mode")
	}
	snapKC := model.KubernetesChangesFromDigest(snapRes.Digest)
	if snapKC.Mode != model.K8sModeSnapshot || len(snapKC.Inspected) != 6 {
		t.Fatalf("expected mode=snapshot with 6 inspected resources, got mode=%q len=%d", snapKC.Mode, len(snapKC.Inspected))
	}

	wantSnapCodes := map[string]bool{
		model.AnomalyK8sPrivilegedContainer:   false,
		model.AnomalyK8sClusterAdminBinding:   false,
		model.AnomalyK8sUnpinnedImage:         false,
		model.AnomalyK8sHPAReplicaConflict:    false,
		model.AnomalyK8sMissingResourceLimits: false,
		model.AnomalyK8sDefaultNamespace:      false,
	}
	for _, a := range snapRes.Digest.Anomalies {
		if _, wanted := wantSnapCodes[a.Code]; wanted {
			wantSnapCodes[a.Code] = true
		}
		if _, ok := snapRes.Digest.AnomalyGlossary[a.Code]; !ok {
			t.Fatalf("missing glossary entry for triggered code %s", a.Code)
		}
	}
	for code, seen := range wantSnapCodes {
		if !seen {
			t.Fatalf("snapshot fixture did not trigger %s", code)
		}
	}

	// 2. Diff fixture: fires ImmutableFieldChange, StatefulWorkloadRemoval, Secret rotation, clean ConfigMap update, and 6-ConfigMap collapse.
	baseMS, err := ParseFile("../../../testdata/k8s/diff_base.yaml")
	if err != nil {
		t.Fatal(err)
	}
	headMS, err := ParseFile("../../../testdata/k8s/diff_head.yaml")
	if err != nil {
		t.Fatal(err)
	}
	diffRes, err := pipeline.Execute(context.Background(), NewDiffInput(baseMS, headMS), pipeline.Options{
		Adapter: Adapter{},
		Format:  "json",
		FailOn:  "CRITICAL",
	})
	if err != nil {
		t.Fatalf("execute diff: %v", err)
	}
	if diffRes.ExitCode != 2 || !diffRes.Digest.HasChanges {
		t.Fatalf("expected ExitCode=2 and HasChanges=true, got exit=%d hasChanges=%v", diffRes.ExitCode, diffRes.Digest.HasChanges)
	}
	diffKC := model.KubernetesChangesFromDigest(diffRes.Digest)
	if diffKC.Mode != model.K8sModeDiff {
		t.Fatalf("expected mode=diff, got %q", diffKC.Mode)
	}
	if len(diffKC.Created) != 1 || !diffKC.Created[0].Collapsed || diffKC.Created[0].Count != 6 {
		t.Fatalf("expected 6 ConfigMap creates collapsed into 1 entry, got %+v", diffKC.Created)
	}
	if len(diffKC.Created[0].SampleAddresses) != 2 ||
		diffKC.Created[0].SampleAddresses[0] != "v1/ConfigMap/prod/shard-01" ||
		diffKC.Created[0].SampleAddresses[1] != "v1/ConfigMap/prod/shard-02" {
		t.Fatalf("unexpected collapsed sample addresses: %+v", diffKC.Created[0].SampleAddresses)
	}
	if diffRes.Digest.Stats[model.K8sStatNoOpSkipped] != 1 {
		t.Fatalf("expected 1 no_op_skipped (Service/prod/api), got %d", diffRes.Digest.Stats[model.K8sStatNoOpSkipped])
	}

	wantDiffCodes := map[string]bool{
		model.AnomalyK8sImmutableFieldChange:    false,
		model.AnomalyK8sStatefulWorkloadRemoval: false,
	}
	for _, a := range diffRes.Digest.Anomalies {
		if _, wanted := wantDiffCodes[a.Code]; wanted {
			wantDiffCodes[a.Code] = true
		}
	}
	for code, seen := range wantDiffCodes {
		if !seen {
			t.Fatalf("diff fixture did not trigger %s", code)
		}
	}
}

func TestStatefulAndAnomalousNeverCollapseAndFilterBoundaries(t *testing.T) {
	var docs []string
	// 6 STATEFUL PVCs in prod -> must NOT collapse.
	for i := 1; i <= 6; i++ {
		docs = append(docs, fmt.Sprintf(`apiVersion: v1
kind: PersistentVolumeClaim
metadata:
  name: data-%02d
  namespace: prod
spec:
  accessModes: ["ReadWriteOnce"]
`, i))
	}
	// 6 SECURITY Secrets in prod -> non-anomalous SECURITY collapses!
	for i := 1; i <= 6; i++ {
		docs = append(docs, fmt.Sprintf(`apiVersion: v1
kind: Secret
metadata:
  name: sec-%02d
  namespace: prod
data:
  k: c2VjcmV0
`, i))
	}
	// 6 ConfigMaps in prod-v2 (boundary check for --filter prod)
	for i := 1; i <= 6; i++ {
		docs = append(docs, fmt.Sprintf(`apiVersion: v1
kind: ConfigMap
metadata:
  name: cfg-%02d
  namespace: prod-v2
data:
  k: v
`, i))
	}

	ms, err := ParseBytes([]byte(strings.Join(docs, "---\n")))
	if err != nil {
		t.Fatal(err)
	}

	// Without filter: PVCs stay 6 uncollapsed, Secrets collapse to 1 (x6), ConfigMaps collapse to 1 (x6).
	dAll, err := Analyze(NewSnapshotInput(ms), Options{})
	if err != nil {
		t.Fatal(err)
	}
	kcAll := model.KubernetesChangesFromDigest(dAll)
	if len(kcAll.Inspected) != 8 {
		t.Fatalf("expected 6 uncollapsed PVCs + 1 collapsed Secret + 1 collapsed ConfigMap = 8, got %d (%+v)", len(kcAll.Inspected), kcAll.Inspected)
	}

	// Filter "prod" must match prod PVCs + prod Secrets, and MUST NOT match prod-v2 ConfigMaps!
	dProd, err := Analyze(NewSnapshotInput(ms), Options{Filter: "prod"})
	if err != nil {
		t.Fatal(err)
	}
	kcProd := model.KubernetesChangesFromDigest(dProd)
	if len(kcProd.Inspected) != 7 {
		t.Fatalf("expected 6 PVCs + 1 collapsed Secret in prod (excluding prod-v2), got %d (%+v)", len(kcProd.Inspected), kcProd.Inspected)
	}

	// Filter "PersistentVolumeClaim" matches only PVCs.
	dPVC, err := Analyze(NewSnapshotInput(ms), Options{Filter: "PersistentVolumeClaim"})
	if err != nil {
		t.Fatal(err)
	}
	kcPVC := model.KubernetesChangesFromDigest(dPVC)
	if len(kcPVC.Inspected) != 6 {
		t.Fatalf("expected 6 PVCs when filtering by kind, got %d", len(kcPVC.Inspected))
	}
}

func TestBudgetTrimmingPreservesAnomaliesAndGlossary(t *testing.T) {
	baseMS, err := ParseFile("../../../testdata/k8s/diff_base.yaml")
	if err != nil {
		t.Fatal(err)
	}
	headMS, err := ParseFile("../../../testdata/k8s/diff_head.yaml")
	if err != nil {
		t.Fatal(err)
	}

	res, err := pipeline.Execute(context.Background(), NewDiffInput(baseMS, headMS), pipeline.Options{
		Adapter:        Adapter{},
		Format:         "json",
		VerboseDiffs:   true,
		MaxOutputBytes: 3200,
	})
	if err != nil {
		t.Fatalf("Execute with budget: %v", err)
	}
	if !res.Truncated {
		t.Fatalf("expected res.Truncated=true under 3200 byte budget")
	}
	if res.Digest.Metadata.Truncated {
		t.Fatalf("budgeted rendering must not mutate res.Digest.Metadata.Truncated")
	}
	if len(res.Output) > 3200 {
		t.Fatalf("expected trimmed JSON <= 3200 bytes, got %d", len(res.Output))
	}

	var decoded model.Digest
	if err := json.Unmarshal(res.Output, &decoded); err != nil {
		t.Fatalf("unmarshal trimmed output: %v", err)
	}
	if !decoded.Metadata.Truncated || decoded.Metadata.OmittedCount == 0 {
		t.Fatalf("expected metadata.truncated=true and omitted_count>0 in JSON output, got %+v", decoded.Metadata)
	}
	if len(decoded.Anomalies) != 3 || len(decoded.AnomalyGlossary) != 2 {
		t.Fatalf("expected anomalies and glossary preserved in trimmed JSON, got anoms=%d glossary=%d",
			len(decoded.Anomalies), len(decoded.AnomalyGlossary))
	}

	mdBytes, mdTrunc, err := render.RenderWithBudget(res.Digest, "markdown", 2500, Adapter{})
	if err != nil {
		t.Fatalf("RenderWithBudget markdown: %v", err)
	}
	if !mdTrunc || !strings.Contains(string(mdBytes), "Truncated:") {
		t.Fatalf("expected markdown truncation banner, got trunc=%v:\n%s", mdTrunc, string(mdBytes))
	}
	if len(mdBytes) > 2500 {
		t.Fatalf("expected trimmed Markdown <= 2500 bytes, got %d", len(mdBytes))
	}
	if !strings.Contains(string(mdBytes), "K8S_IMMUTABLE_FIELD_CHANGE") || !strings.Contains(string(mdBytes), "K8S_STATEFUL_WORKLOAD_REMOVAL") {
		t.Fatalf("expected anomalies preserved in trimmed Markdown:\n%s", string(mdBytes))
	}
}

func TestHookMutationsAcrossAllSixStages(t *testing.T) {
	ms, err := ParseFile("../../../testdata/k8s/snapshot_risks.yaml")
	if err != nil {
		t.Fatal(err)
	}

	runner := hook.NewRunner(nil)

	// Stage 1: pre_classify drops default-ns Service and elevates Deployment web to STATEFUL.
	runner.Register(hook.StagePreClassify, "pre-cls", "fail", func(_ context.Context, req *hook.HookRequest) (*hook.HookResponse, error) {
		return &hook.HookResponse{
			Action: "continue",
			Data: map[string]any{
				"drop_addresses": []string{"v1/Service/default/legacy-svc"},
				"risk_tier_overrides": map[string]any{
					"apps/v1/Deployment/prod/web": "STATEFUL",
				},
			},
		}, nil
	})

	// Stage 2: post_classify verifies drop & risk tier override and returns updated digest.
	runner.Register(hook.StagePostClassify, "post-cls", "fail", func(_ context.Context, req *hook.HookRequest) (*hook.HookResponse, error) {
		var post hook.PostClassifyData
		if ok, err := hook.DecodeData(req.Data, &post); err != nil || !ok || post.Digest == nil {
			t.Fatalf("decode post_classify: ok=%v err=%v", ok, err)
		}
		raw, _ := json.Marshal(post.Digest.Changes)
		if strings.Contains(string(raw), "legacy-svc") {
			t.Fatalf("expected legacy-svc dropped in post_classify")
		}
		return &hook.HookResponse{
			Action: "continue",
			Data:   map[string]any{"digest": post.Digest},
			Anomalies: []model.Anomaly{
				{
					Code:     "K8S_CUSTOM_POLICY",
					Severity: model.SeverityHigh,
					Address:  "apps/v1/Deployment/prod/web",
					Summary:  "Custom post_classify policy triggered.",
				},
			},
			Glossary: map[string]model.AnomalyDescriptor{
				"K8S_CUSTOM_POLICY": {
					Title:       "Custom K8s Policy",
					Description: "Injected by post_classify hook.",
				},
			},
		}, nil
	})

	// Stage 3: pre_analyze excludes HPA from heuristics.
	runner.Register(hook.StagePreAnalyze, "pre-anl", "fail", func(_ context.Context, _ *hook.HookRequest) (*hook.HookResponse, error) {
		return &hook.HookResponse{
			Action: "continue",
			Data: map[string]any{
				"excluded_from_heuristics": []string{"autoscaling/v2/HorizontalPodAutoscaler/prod/web-hpa"},
			},
		}, nil
	})

	// Stage 4: post_analyze verifies HPA conflict was excluded and custom anomaly survived.
	runner.Register(hook.StagePostAnalyze, "post-anl", "fail", func(_ context.Context, req *hook.HookRequest) (*hook.HookResponse, error) {
		var post hook.PostAnalyzeData
		if ok, err := hook.DecodeData(req.Data, &post); err != nil || !ok || post.Digest == nil {
			t.Fatalf("decode post_analyze: ok=%v err=%v", ok, err)
		}
		for _, a := range post.Digest.Anomalies {
			if a.Code == model.AnomalyK8sHPAReplicaConflict {
				t.Fatalf("expected HPA conflict excluded by pre_analyze, got %+v", a)
			}
		}
		return &hook.HookResponse{Action: "continue"}, nil
	})

	// Stage 5: pre_render switches format to markdown.
	runner.Register(hook.StagePreRender, "pre-ren", "fail", func(_ context.Context, _ *hook.HookRequest) (*hook.HookResponse, error) {
		return &hook.HookResponse{
			Action: "continue",
			Data:   map[string]any{"format": "markdown"},
		}, nil
	})

	// Stage 6: post_render wraps rendered markdown.
	runner.Register(hook.StagePostRender, "post-ren", "fail", func(_ context.Context, req *hook.HookRequest) (*hook.HookResponse, error) {
		var post hook.PostRenderData
		if ok, err := hook.DecodeData(req.Data, &post); err != nil || !ok {
			t.Fatalf("decode post_render: ok=%v err=%v", ok, err)
		}
		return &hook.HookResponse{
			Action: "continue",
			Data:   map[string]any{"output": "K8S_WRAPPER\n" + post.Output},
		}, nil
	})

	res, err := pipeline.Execute(context.Background(), NewSnapshotInput(ms), pipeline.Options{
		Adapter:    Adapter{},
		Format:     "json",
		HookRunner: runner,
	})
	if err != nil {
		t.Fatalf("pipeline Execute with 6 hooks: %v", err)
	}
	outStr := string(res.Output)
	if !strings.HasPrefix(outStr, "K8S_WRAPPER\n# anydiff Summary (kubernetes)") {
		t.Fatalf("expected wrapped markdown output, got:\n%s", outStr)
	}
	if !strings.Contains(outStr, "K8S_CUSTOM_POLICY") || !strings.Contains(outStr, "Custom K8s Policy") {
		t.Fatalf("expected custom hook anomaly and glossary in output:\n%s", outStr)
	}
	kc := model.KubernetesChangesFromDigest(res.Digest)
	foundWebStateful := false
	for _, e := range kc.Inspected {
		if e.Address == "apps/v1/Deployment/prod/web" && e.RiskTier == model.RiskTierStateful {
			foundWebStateful = true
		}
	}
	if !foundWebStateful {
		t.Fatalf("expected web Deployment RiskTier overridden to STATEFUL: %+v", kc.Inspected)
	}
}

func TestConfigOverridesAndDisabledAnomalies(t *testing.T) {
	ms, err := ParseFile("../../../testdata/k8s/snapshot_risks.yaml")
	if err != nil {
		t.Fatal(err)
	}

	cfg := config.Default()
	cfg.DisabledAnomalies[model.AnomalyK8sDefaultNamespace] = true
	cfg.SeverityOverrides[model.AnomalyK8sMissingResourceLimits] = model.SeverityHigh
	cfg.RiskTiers.Stateful = append(cfg.RiskTiers.Stateful, "Deployment")

	digest, err := Analyze(NewSnapshotInput(ms), Options{Config: cfg})
	if err != nil {
		t.Fatalf("Analyze with custom config: %v", err)
	}

	foundLimitsHigh := false
	for _, a := range digest.Anomalies {
		if a.Code == model.AnomalyK8sDefaultNamespace {
			t.Fatalf("expected K8S_DEFAULT_NAMESPACE disabled by config")
		}
		if a.Code == model.AnomalyK8sMissingResourceLimits {
			if a.Severity != model.SeverityHigh {
				t.Fatalf("expected K8S_MISSING_RESOURCE_LIMITS overridden to HIGH, got %s", a.Severity)
			}
			foundLimitsHigh = true
		}
	}
	if !foundLimitsHigh {
		t.Fatalf("expected K8S_MISSING_RESOURCE_LIMITS anomaly")
	}

	kc := model.KubernetesChangesFromDigest(digest)
	for _, e := range kc.Inspected {
		if e.Kind == "Deployment" && e.RiskTier != model.RiskTierStateful {
			t.Fatalf("expected Deployment elevated to STATEFUL via config.RiskTiers, got %s", e.RiskTier)
		}
	}
}
