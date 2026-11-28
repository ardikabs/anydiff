package repo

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

func TestSecretRedactionAcrossAllSixHookStagesAndPlaceholders(t *testing.T) {
	rawDiff := `diff --git a/config/secrets.yaml b/config/secrets.yaml
new file mode 100644
index 000..111
--- /dev/null
+++ b/config/secrets.yaml
@@ -0,0 +1,11 @@
+aws_key: "AKIACANARY9876543210"
+gh_token: "ghp_CanaryGitHubToken1234567890"
+slack_tok: "xoxb-1234567890-canarytoken"
+api_key: "super_canary_api_key_value"
+db_password = "canary_password_12345"
+placeholder_example: "example_secret_value"
+placeholder_changeme: "changeme_123"
+placeholder_dummy: "dummy_password_99"
+placeholder_env: "${MY_APP_SECRET}"
+placeholder_redacted: "[REDACTED]"
+removed_note: "safe"
diff --git a/certs/old.pem b/certs/old.pem
deleted file mode 100644
index 222..000
--- a/certs/old.pem
+++ /dev/null
@@ -1,3 +0,0 @@
------BEGIN OPENSSH PRIVATE KEY-----
-CANARYREMOVEDKEYBODY123456
------END OPENSSH PRIVATE KEY-----
`

	diff, err := ParseBytes([]byte(rawDiff))
	if err != nil {
		t.Fatalf("ParseBytes: %v", err)
	}

	canaries := []string{
		"AKIACANARY9876543210",
		"ghp_CanaryGitHubToken1234567890",
		"xoxb-1234567890-canarytoken",
		"super_canary_api_key_value",
		"canary_password_12345",
		"BEGIN OPENSSH PRIVATE KEY",
		"CANARYREMOVEDKEYBODY123456",
	}

	runner := hook.NewRunner(nil)
	stagesObserved := make([]hook.Stage, 0, 6)
	for _, stage := range hook.AllStages() {
		st := stage
		runner.Register(st, "canary-check-"+string(st), "fail", func(_ context.Context, req *hook.HookRequest) (*hook.HookResponse, error) {
			stagesObserved = append(stagesObserved, req.Stage)
			if req.Context.Adapter != model.AdapterRepo {
				t.Fatalf("stage %s: expected adapter=%s, got %q", req.Stage, model.AdapterRepo, req.Context.Adapter)
			}
			if !req.Context.Redacted {
				t.Fatalf("stage %s: expected redacted=true", req.Stage)
			}
			if !strings.HasPrefix(req.Context.InputHash, "sha256:") {
				t.Fatalf("stage %s: expected sha256 input_hash, got %q", req.Stage, req.Context.InputHash)
			}
			b, err := json.Marshal(req)
			if err != nil {
				t.Fatalf("marshal HookRequest at %s: %v", req.Stage, err)
			}
			payload := string(b)
			for _, canary := range canaries {
				if strings.Contains(payload, canary) {
					t.Fatalf("canary %q leaked into HookRequest at stage %s:\n%s", canary, req.Stage, payload)
				}
			}
			return &hook.HookResponse{Action: "continue"}, nil
		})
	}

	res, err := pipeline.Execute(context.Background(), diff, pipeline.Options{
		Adapter:    Adapter{},
		Format:     "json",
		FailOn:     "CRITICAL",
		HookRunner: runner,
	})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}

	if len(stagesObserved) != 6 {
		t.Fatalf("expected all 6 hook stages invoked, got %v", stagesObserved)
	}
	if res.ExitCode != 2 {
		t.Fatalf("expected ExitCode=2 on CRITICAL secret finding, got %d", res.ExitCode)
	}
	// 5 added secrets + 1 removed private key = 6 redacted fields; placeholders ignored.
	if res.Digest.Metadata.RedactedFieldsCount != 6 {
		t.Fatalf("expected 6 redacted fields (5 added + 1 removed), got %d", res.Digest.Metadata.RedactedFieldsCount)
	}

	// Ensure removed private key did NOT emit REPO_POSSIBLE_SECRET_ADDED.
	for _, a := range res.Digest.Anomalies {
		if a.Address == "certs/old.pem" && a.Code == model.AnomalyRepoPossibleSecretAdded {
			t.Fatalf("removed private key should not emit REPO_POSSIBLE_SECRET_ADDED: %+v", a)
		}
	}

	// Verify in-memory diff was scrubbed too.
	for _, f := range diff.Files {
		for _, h := range f.Hunks {
			for _, l := range h.Lines {
				for _, canary := range canaries {
					if strings.Contains(l.Content, canary) {
						t.Fatalf("canary %q remained in memory diff line %+v", canary, l)
					}
				}
			}
		}
	}

	mdBytes, err := render.Markdown(res.Digest, Adapter{})
	if err != nil {
		t.Fatalf("render.Markdown: %v", err)
	}
	for _, canary := range canaries {
		if strings.Contains(string(res.Output), canary) || strings.Contains(string(mdBytes), canary) {
			t.Fatalf("canary %q leaked in rendered output", canary)
		}
	}
}

func TestPipelineHookMutationsAcrossStages1To6(t *testing.T) {
	diff, err := ParseFile("../../../testdata/repo/version_drift_and_major.diff")
	if err != nil {
		t.Fatalf("parse fixture: %v", err)
	}

	runner := hook.NewRunner(nil)
	runner.Register(hook.StagePreClassify, "pre-cls", "fail", func(_ context.Context, req *hook.HookRequest) (*hook.HookResponse, error) {
		var pre hook.PreClassifyData
		if ok, err := hook.DecodeData(req.Data, &pre); err != nil || !ok {
			t.Fatalf("decode pre_classify: ok=%v err=%v", ok, err)
		}
		if len(pre.Resources) != 4 {
			t.Fatalf("expected 4 files in PreClassifyData.Resources, got %d", len(pre.Resources))
		}
		return &hook.HookResponse{
			Action: "continue",
			Data: map[string]any{
				"drop_addresses": []string{"package-lock.json"},
				"risk_tier_overrides": map[string]any{
					"go.mod": "SECURITY",
				},
			},
			Meta: map[string]any{"s1": "ok"},
		}, nil
	})

	runner.Register(hook.StagePostClassify, "post-cls", "fail", func(_ context.Context, req *hook.HookRequest) (*hook.HookResponse, error) {
		if req.Meta["s1"] != "ok" {
			t.Fatalf("expected s1 meta at post_classify, got %+v", req.Meta)
		}
		return &hook.HookResponse{
			Action: "continue",
			Anomalies: []model.Anomaly{
				{
					Code:     "REPO_CUSTOM_POLICY",
					Severity: model.SeverityLow,
					Address:  "go.mod",
					Summary:  "Custom post_classify note",
				},
			},
			Glossary: map[string]model.AnomalyDescriptor{
				"REPO_CUSTOM_POLICY": {
					Title:       "Custom Repo Policy",
					Description: "Injected during post_classify.",
				},
			},
		}, nil
	})

	runner.Register(hook.StagePreAnalyze, "pre-anl", "fail", func(_ context.Context, _ *hook.HookRequest) (*hook.HookResponse, error) {
		return &hook.HookResponse{
			Action: "continue",
			Data: map[string]any{
				"excluded_from_heuristics": []string{"Dockerfile"},
			},
		}, nil
	})

	runner.Register(hook.StagePostAnalyze, "post-anl", "fail", func(_ context.Context, _ *hook.HookRequest) (*hook.HookResponse, error) {
		return &hook.HookResponse{
			Action: "continue",
			Anomalies: []model.Anomaly{
				{
					Code:     "REPO_POST_ANALYZE",
					Severity: model.SeverityMedium,
					Address:  "go.mod",
					Summary:  "Post analyze check",
				},
			},
		}, nil
	})

	runner.Register(hook.StagePreRender, "pre-ren", "fail", func(_ context.Context, _ *hook.HookRequest) (*hook.HookResponse, error) {
		return &hook.HookResponse{
			Action: "continue",
			Data: map[string]any{
				"format": "markdown",
			},
		}, nil
	})

	runner.Register(hook.StagePostRender, "post-ren", "fail", func(_ context.Context, req *hook.HookRequest) (*hook.HookResponse, error) {
		var data hook.PostRenderData
		if ok, err := hook.DecodeData(req.Data, &data); err != nil || !ok {
			t.Fatalf("decode post_render: ok=%v err=%v", ok, err)
		}
		return &hook.HookResponse{
			Action: "continue",
			Data: map[string]any{
				"output": "PREFIX::\n" + data.Output,
			},
		}, nil
	})

	res, err := pipeline.Execute(context.Background(), diff, pipeline.Options{
		Adapter:    Adapter{},
		Format:     "json",
		HookRunner: runner,
	})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}

	rc := model.RepoChangesFromDigest(res.Digest)
	if len(rc.LockfileSummaries) != 0 {
		t.Fatalf("expected package-lock.json dropped in pre_classify, got %+v", rc.LockfileSummaries)
	}
	var goModFound bool
	for _, f := range rc.Files {
		if f.Path == "go.mod" {
			goModFound = true
			if f.RiskTier != model.RiskTierSecurity {
				t.Fatalf("expected go.mod RiskTier overridden to SECURITY, got %s", f.RiskTier)
			}
		}
	}
	if !goModFound {
		t.Fatal("missing go.mod in Files")
	}

	for _, a := range res.Digest.Anomalies {
		if a.Address == "Dockerfile" {
			t.Fatalf("expected Dockerfile excluded via pre_analyze, got %+v", a)
		}
	}
	if desc, ok := res.Digest.AnomalyGlossary["REPO_CUSTOM_POLICY"]; !ok || desc.Source != "hook:post-cls" {
		t.Fatalf("expected REPO_CUSTOM_POLICY glossary entry with hook source, got %+v", res.Digest.AnomalyGlossary)
	}
	if !strings.HasPrefix(string(res.Output), "PREFIX::\n# anydiff Summary (repo)") {
		t.Fatalf("expected pre_render format=markdown and post_render wrap, got:\n%s", string(res.Output))
	}
}

func TestFilterBoundariesAndBudgetTrimming(t *testing.T) {
	if !MatchesPathPrefix("docs/a.md", "docs") ||
		!MatchesPathPrefix("docs/a.md", "docs/") ||
		!MatchesPathPrefix("go.mod", "go.mod") ||
		MatchesPathPrefix("docs-extra/a.md", "docs") ||
		MatchesPathPrefix("go.mod.bak", "go.mod") {
		t.Fatal("MatchesPathPrefix failed clean path boundary check")
	}

	diff, err := ParseFile("../../../testdata/repo/version_drift_and_major.diff")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	filtered, err := Analyze(diff, Options{Filter: "Dockerfile"})
	if err != nil {
		t.Fatalf("analyze filtered: %v", err)
	}
	if filtered.Stats[model.StatRepoFilesChanged] != 4 {
		t.Fatalf("expected full stats preserved when filtering, got %+v", filtered.Stats)
	}
	frc := model.RepoChangesFromDigest(filtered)
	if len(frc.Files) != 1 || frc.Files[0].Path != "Dockerfile" {
		t.Fatalf("expected only Dockerfile in filtered Files, got %+v", frc.Files)
	}
	var hasDrift, hasGoMod bool
	for _, a := range filtered.Anomalies {
		if a.Code == model.AnomalyRepoVersionDrift {
			hasDrift = true
		}
		if a.Address == "go.mod" {
			hasGoMod = true
		}
	}
	if !hasDrift || hasGoMod {
		t.Fatalf("expected REPO_VERSION_DRIFT preserved for Dockerfile and go.mod excluded, got %+v", filtered.Anomalies)
	}

	// Build a large synthetic digest to exercise progressive budget trimming across JSON & Markdown.
	d := model.NewRepoDigest()
	d.HasChanges = true
	d.Metadata.ToolVersion = "git"
	d.Metadata.FormatVersion = "unified-diff"
	d.Stats[model.StatRepoFilesChanged] = 32
	d.Anomalies = []model.Anomaly{
		{
			Code:     model.AnomalyRepoSensitiveFileModified,
			Severity: model.SeverityHigh,
			Address:  ".github/workflows/ci.yml",
			RiskTier: model.RiskTierSecurity,
			Summary:  "Workflow modified.",
		},
	}
	rc := model.RepoChangesFromDigest(d)
	rc.Files = append(rc.Files, model.RepoFileChange{
		Path: ".github/workflows/ci.yml", Status: "modified", Category: "ci", RiskTier: model.RiskTierSecurity, Additions: 5, Deletions: 2,
	})
	for i := 0; i < 30; i++ {
		rc.Files = append(rc.Files, model.RepoFileChange{
			Path: fmt.Sprintf("pkg/mod%02d/handler.go", i), Status: "modified", Category: "code", RiskTier: model.RiskTierStandard, Additions: 10, Deletions: 3,
		})
	}
	for i := 0; i < 5; i++ {
		rc.LockfileSummaries = append(rc.LockfileSummaries, model.RepoLockfileSummary{
			Path: fmt.Sprintf("svc%d/package-lock.json", i), Ecosystem: "npm", Additions: 100, Deletions: 50, HasMatchingManifest: true,
		})
	}
	for i := 0; i < 5; i++ {
		rc.VersionChanges = append(rc.VersionChanges, model.RepoVersionChange{
			File: fmt.Sprintf("svc%d/package.json", i), Ecosystem: "npm", Component: "react", FromVersion: "18.0.0", ToVersion: "18.2.0", BumpType: "minor", Direct: true,
		})
	}

	jsonOut, err := render.JSONWithBudget(d, 1400, Adapter{})
	if err != nil {
		t.Fatalf("JSONWithBudget: %v", err)
	}
	if len(jsonOut) > 1400 {
		t.Fatalf("expected JSON <= 1400 bytes, got %d", len(jsonOut))
	}
	var decoded model.Digest
	if err := json.Unmarshal(jsonOut, &decoded); err != nil {
		t.Fatalf("unmarshal budgeted JSON: %v", err)
	}
	if !decoded.Metadata.Truncated || decoded.Metadata.OmittedCount == 0 || len(decoded.Anomalies) != 1 {
		t.Fatalf("expected truncated=true, omitted_count>0, anomalies preserved: %+v", decoded)
	}

	mdOut, err := render.MarkdownWithBudget(d, 1100, Adapter{})
	if err != nil {
		t.Fatalf("MarkdownWithBudget: %v", err)
	}
	if len(mdOut) > 1100 {
		t.Fatalf("expected Markdown <= 1100 bytes, got %d\n%s", len(mdOut), string(mdOut))
	}
	if !strings.Contains(string(mdOut), "**Truncated:**") || !strings.Contains(string(mdOut), "REPO_SENSITIVE_FILE_MODIFIED") {
		t.Fatalf("expected truncation notice and anomaly preserved in Markdown:\n%s", string(mdOut))
	}

	// Ensure original digest was not mutated.
	if d.Metadata.Truncated || len(rc.Files) != 31 {
		t.Fatal("budgeted rendering mutated caller Digest")
	}

	// Verify RepoChanges.Clone & EnsureSlices directly.
	var nilRC *model.RepoChanges
	nilRC.EnsureSlices()
	nilRC.Sort()
	if nilRC.Clone() != nil {
		t.Fatal("expected nil RepoChanges Clone to return nil")
	}
	uninit := &model.RepoChanges{}
	uninit.EnsureSlices()
	if uninit.Files == nil || uninit.VersionChanges == nil || uninit.LockfileSummaries == nil {
		t.Fatal("EnsureSlices failed to initialize nil slices")
	}
}

func TestConfigPolicyOverridesForRepo(t *testing.T) {
	cfg, err := config.LoadBytes([]byte(`
anomalies:
  disabled:
    - REPO_LOCKFILE_ONLY_CHANGE
  severity_overrides:
    REPO_VERSION_DRIFT: HIGH
`))
	if err != nil {
		t.Fatalf("LoadBytes: %v", err)
	}
	diff, err := ParseFile("../../../testdata/repo/version_drift_and_major.diff")
	if err != nil {
		t.Fatalf("ParseFile: %v", err)
	}
	digest, err := Analyze(diff, Options{Config: cfg})
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	for _, a := range digest.Anomalies {
		if a.Code == model.AnomalyRepoLockfileOnlyChange {
			t.Fatal("expected REPO_LOCKFILE_ONLY_CHANGE disabled")
		}
		if a.Code == model.AnomalyRepoVersionDrift && a.Severity != model.SeverityHigh {
			t.Fatalf("expected REPO_VERSION_DRIFT overridden to HIGH, got %s", a.Severity)
		}
	}
}
