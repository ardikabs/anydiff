package anydiff_test

import (
	"bytes"
	"context"
	"os"
	"strings"
	"testing"

	"github.com/ardikabs/anydiff/pkg/anydiff"
	"github.com/ardikabs/anydiff/pkg/config"
	"github.com/ardikabs/anydiff/pkg/hook"
	"github.com/ardikabs/anydiff/pkg/model"
)

func TestDigestTerraformInputModes(t *testing.T) {
	planPath := "../../testdata/terraform/import_and_forget.json"
	planBytes, err := os.ReadFile(planPath)
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}

	cases := []struct {
		name string
		opt  anydiff.Option
	}{
		{name: "path", opt: anydiff.WithInputPath(planPath)},
		{name: "bytes", opt: anydiff.WithInputBytes(planBytes)},
		{name: "reader", opt: anydiff.WithInputReader(bytes.NewReader(planBytes))},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res, err := anydiff.Digest(context.Background(), anydiff.ModeTerraform,
				tc.opt,
				anydiff.WithFormat(anydiff.FormatJSON),
				anydiff.WithFailOn(model.SeverityCritical),
			)
			if err != nil {
				t.Fatalf("Digest: %v", err)
			}
			if res.Digest == nil || res.Digest.Adapter != model.AdapterTerraform {
				t.Fatalf("unexpected digest: %+v", res.Digest)
			}
			if res.Digest.SchemaVersion != model.DigestSchemaVersion {
				t.Fatalf("schema_version = %q, want %q", res.Digest.SchemaVersion, model.DigestSchemaVersion)
			}
			if res.ExitCode != 2 {
				t.Fatalf("ExitCode = %d, want 2 on CRITICAL anomaly", res.ExitCode)
			}
			if len(res.Output) == 0 {
				t.Fatal("expected non-empty JSON output")
			}
		})
	}
}

func TestDigestKubernetesSnapshotAndDiff(t *testing.T) {
	basePath := "../../testdata/k8s/diff_base.yaml"
	headPath := "../../testdata/k8s/diff_head.yaml"
	baseBytes, err := os.ReadFile(basePath)
	if err != nil {
		t.Fatalf("read base fixture: %v", err)
	}
	headBytes, err := os.ReadFile(headPath)
	if err != nil {
		t.Fatalf("read head fixture: %v", err)
	}

	t.Run("snapshot", func(t *testing.T) {
		res, err := anydiff.Digest(context.Background(), anydiff.ModeKubernetes,
			anydiff.WithInputPath("../../testdata/k8s/snapshot_risks.yaml"),
			anydiff.WithFormat(anydiff.FormatMarkdown),
		)
		if err != nil {
			t.Fatalf("Digest snapshot: %v", err)
		}
		if res.Digest.Adapter != model.AdapterKubernetes || res.Digest.HasChanges {
			t.Fatalf("unexpected snapshot digest: adapter=%q has_changes=%v", res.Digest.Adapter, res.Digest.HasChanges)
		}
		if !strings.Contains(string(res.Output), "# anydiff Summary (kubernetes)") {
			t.Fatalf("unexpected markdown:\n%s", string(res.Output))
		}
	})

	t.Run("diff via paths", func(t *testing.T) {
		res, err := anydiff.Digest(context.Background(), anydiff.ModeKubernetes,
			anydiff.WithBasePath(basePath),
			anydiff.WithInputPath(headPath),
			anydiff.WithFormat(anydiff.FormatJSON),
		)
		if err != nil {
			t.Fatalf("Digest diff path: %v", err)
		}
		if !res.Digest.HasChanges {
			t.Fatal("expected HasChanges=true in diff mode")
		}
	})

	t.Run("diff via bytes and readers", func(t *testing.T) {
		resBytes, err := anydiff.Digest(context.Background(), anydiff.ModeKubernetes,
			anydiff.WithBaseBytes(baseBytes),
			anydiff.WithInputBytes(headBytes),
		)
		if err != nil {
			t.Fatalf("Digest diff bytes: %v", err)
		}
		resReaders, err := anydiff.Digest(context.Background(), anydiff.ModeKubernetes,
			anydiff.WithBaseReader(bytes.NewReader(baseBytes)),
			anydiff.WithInputReader(bytes.NewReader(headBytes)),
		)
		if err != nil {
			t.Fatalf("Digest diff readers: %v", err)
		}
		if !bytes.Equal(resBytes.Output, resReaders.Output) {
			t.Fatalf("expected identical deterministic output between bytes and readers")
		}
	})
}

func TestDigestRepoWithHooksConfigAndOverrides(t *testing.T) {
	diffPath := "../../testdata/repo/version_drift_and_major.diff"
	diffBytes, err := os.ReadFile(diffPath)
	if err != nil {
		t.Fatalf("read repo fixture: %v", err)
	}

	callerCfg := config.Default()
	origCollapse := callerCfg.CollapseCount

	var stderr bytes.Buffer
	res, err := anydiff.Digest(context.Background(), anydiff.ModeRepo,
		anydiff.WithInputReader(bytes.NewReader(diffBytes)),
		anydiff.WithConfig(callerCfg),
		anydiff.WithCollapseThreshold(2),
		anydiff.WithMaxDiffBytes(2048),
		anydiff.WithMaxOutputBytes(0),
		anydiff.WithVerboseDiffs(true),
		anydiff.WithFilter("go.mod"),
		anydiff.WithHookStderr(&stderr),
		anydiff.WithHookMeta(map[string]any{"ticket": "PLAT-42"}),
		anydiff.WithHook(hook.StagePreAnalyze, "custom-go-hook", func(_ context.Context, req *hook.HookRequest) (*hook.HookResponse, error) {
			return &hook.HookResponse{
				Action: "continue",
				Anomalies: []model.Anomaly{
					{
						Code:     "CUSTOM_GO_RULE",
						Severity: model.SeverityHigh,
						Address:  "go.mod",
						Summary:  "Custom in-process Go hook triggered.",
					},
				},
				Meta: map[string]any{"hook_ran": true},
			}, nil
		}),
	)
	if err != nil {
		t.Fatalf("Digest repo: %v", err)
	}
	if callerCfg.CollapseCount != origCollapse {
		t.Fatalf("caller Config mutated: CollapseCount=%d, want %d", callerCfg.CollapseCount, origCollapse)
	}
	if res.Meta["ticket"] != "PLAT-42" || res.Meta["hook_ran"] != true {
		t.Fatalf("unexpected Meta: %+v", res.Meta)
	}
	foundCustom := false
	for _, a := range res.Digest.Anomalies {
		if a.Code == "CUSTOM_GO_RULE" {
			foundCustom = true
		}
	}
	if !foundCustom {
		t.Fatalf("expected CUSTOM_GO_RULE anomaly, got %+v", res.Digest.Anomalies)
	}
}

func TestDigestConfigLoadersAndHookRunner(t *testing.T) {
	t.Run("WithConfigFile", func(t *testing.T) {
		res, err := anydiff.Digest(context.Background(), anydiff.ModeRepo,
			anydiff.WithInputPath("../../testdata/repo/version_drift_and_major.diff"),
			anydiff.WithConfigFile("../../rules/repo.yaml"),
		)
		if err != nil {
			t.Fatalf("Digest with config file: %v", err)
		}
		if res.Digest == nil {
			t.Fatal("expected non-nil digest")
		}
	})

	t.Run("WithConfigBytes", func(t *testing.T) {
		cfgYAML := []byte("anomalies:\n  disabled:\n    - REPO_MAJOR_VERSION_BUMP\n")
		res, err := anydiff.Digest(context.Background(), anydiff.ModeRepo,
			anydiff.WithInputPath("../../testdata/repo/version_drift_and_major.diff"),
			anydiff.WithConfigBytes(cfgYAML),
		)
		if err != nil {
			t.Fatalf("Digest with config bytes: %v", err)
		}
		for _, a := range res.Digest.Anomalies {
			if a.Code == model.AnomalyRepoMajorVersionBump {
				t.Fatalf("expected REPO_MAJOR_VERSION_BUMP to be disabled")
			}
		}
	})

	t.Run("WithHookRunner and WithHookPolicy warn", func(t *testing.T) {
		var stderr bytes.Buffer
		runner := hook.NewRunner(&stderr)
		res, err := anydiff.Digest(context.Background(), anydiff.ModeRepo,
			anydiff.WithInputBytes([]byte("")),
			anydiff.WithHookRunner(runner),
			anydiff.WithHookPolicy(hook.StagePostAnalyze, "warn-hook", "warn", func(_ context.Context, _ *hook.HookRequest) (*hook.HookResponse, error) {
				return &hook.HookResponse{Action: "bogus"}, nil
			}),
		)
		if err != nil {
			t.Fatalf("unexpected error with warn policy: %v", err)
		}
		if res.Digest.HasChanges {
			t.Fatal("expected HasChanges=false on empty diff")
		}
		if !strings.Contains(stderr.String(), "warn-hook") {
			t.Fatalf("expected warning on stderr, got %q", stderr.String())
		}
	})
}

func TestDigestValidationErrors(t *testing.T) {
	cases := []struct {
		name    string
		mode    anydiff.Mode
		opts    []anydiff.Option
		wantSub string
	}{
		{
			name:    "empty mode",
			mode:    "",
			opts:    []anydiff.Option{anydiff.WithInputBytes([]byte("{}"))},
			wantSub: "mode is required",
		},
		{
			name:    "unknown mode",
			mode:    "pulumi",
			opts:    []anydiff.Option{anydiff.WithInputBytes([]byte("{}"))},
			wantSub: "unsupported mode",
		},
		{
			name:    "missing input",
			mode:    anydiff.ModeTerraform,
			opts:    nil,
			wantSub: "input is required",
		},
		{
			name:    "base input on non-k8s",
			mode:    anydiff.ModeTerraform,
			opts:    []anydiff.Option{anydiff.WithInputBytes([]byte("{}")), anydiff.WithBaseBytes([]byte("{}"))},
			wantSub: "only supported for kubernetes",
		},
		{
			name:    "invalid format",
			mode:    anydiff.ModeRepo,
			opts:    []anydiff.Option{anydiff.WithInputBytes([]byte("")), anydiff.WithFormat("xml")},
			wantSub: "unsupported format",
		},
		{
			name:    "invalid fail-on",
			mode:    anydiff.ModeRepo,
			opts:    []anydiff.Option{anydiff.WithInputBytes([]byte("")), anydiff.WithFailOn("BOGUS")},
			wantSub: "invalid fail-on severity",
		},
		{
			name:    "negative collapse threshold",
			mode:    anydiff.ModeRepo,
			opts:    []anydiff.Option{anydiff.WithInputBytes([]byte("")), anydiff.WithCollapseThreshold(-1)},
			wantSub: "collapse-threshold",
		},
		{
			name:    "negative max-diff-bytes",
			mode:    anydiff.ModeRepo,
			opts:    []anydiff.Option{anydiff.WithInputBytes([]byte("")), anydiff.WithMaxDiffBytes(-1)},
			wantSub: "max-diff-bytes",
		},
		{
			name:    "negative max-output-bytes",
			mode:    anydiff.ModeRepo,
			opts:    []anydiff.Option{anydiff.WithInputBytes([]byte("")), anydiff.WithMaxOutputBytes(-1)},
			wantSub: "max-output-bytes",
		},
		{
			name:    "nil input reader",
			mode:    anydiff.ModeTerraform,
			opts:    []anydiff.Option{anydiff.WithInputReader(nil)},
			wantSub: "input reader is nil",
		},
		{
			name:    "empty input path",
			mode:    anydiff.ModeRepo,
			opts:    []anydiff.Option{anydiff.WithInputPath("")},
			wantSub: "input path is empty",
		},
		{
			name:    "nil base reader",
			mode:    anydiff.ModeKubernetes,
			opts:    []anydiff.Option{anydiff.WithInputPath("../../testdata/k8s/diff_head.yaml"), anydiff.WithBaseReader(nil)},
			wantSub: "base reader is nil",
		},
		{
			name:    "empty config path",
			mode:    anydiff.ModeRepo,
			opts:    []anydiff.Option{anydiff.WithInputBytes([]byte("")), anydiff.WithConfigFile("")},
			wantSub: "config file path is empty",
		},
		{
			name:    "invalid inline hook stage",
			mode:    anydiff.ModeRepo,
			opts:    []anydiff.Option{anydiff.WithInputBytes([]byte("")), anydiff.WithHook("unknown_stage", "bad", func(context.Context, *hook.HookRequest) (*hook.HookResponse, error) { return nil, nil })},
			wantSub: "invalid hook stage",
		},
		{
			name:    "nil inline hook func",
			mode:    anydiff.ModeRepo,
			opts:    []anydiff.Option{anydiff.WithInputBytes([]byte("")), anydiff.WithHook(hook.StagePreAnalyze, "nil-fn", nil)},
			wantSub: "hook function is nil",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := anydiff.Digest(context.Background(), tc.mode, tc.opts...)
			if err == nil || !strings.Contains(err.Error(), tc.wantSub) {
				t.Fatalf("got err=%v, want substring %q", err, tc.wantSub)
			}
		})
	}
}

func TestRenderStandalone(t *testing.T) {
	res, err := anydiff.Digest(context.Background(), anydiff.ModeTerraform,
		anydiff.WithInputPath("../../testdata/terraform/import_and_forget.json"),
	)
	if err != nil {
		t.Fatalf("Digest: %v", err)
	}

	md, truncated, err := anydiff.Render(res.Digest, anydiff.FormatMarkdown, 0)
	if err != nil {
		t.Fatalf("Render markdown: %v", err)
	}
	if truncated || !strings.Contains(string(md), "# anydiff Summary (terraform)") {
		t.Fatalf("unexpected markdown render: truncated=%v output=%s", truncated, string(md))
	}

	if _, _, err := anydiff.Render(res.Digest, "yaml", 0); err == nil {
		t.Fatal("expected error for unsupported format")
	}
	if _, _, err := anydiff.Render(res.Digest, anydiff.FormatJSON, -5); err == nil {
		t.Fatal("expected error for negative maxOutputBytes")
	}
}
