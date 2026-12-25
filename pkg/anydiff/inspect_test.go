package anydiff_test

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"github.com/ardikabs/anydiff/pkg/anydiff"
	"github.com/ardikabs/anydiff/pkg/hook"
	"github.com/ardikabs/anydiff/pkg/model"
)

func TestInspectAdapters(t *testing.T) {
	cases := []struct {
		name string
		mode anydiff.Mode
		path string
		base string
	}{
		{"tf", anydiff.ModeTerraform, filepath.Join("..", "..", "testdata", "terraform", "drift_and_moves.json"), ""},
		{"k8s", anydiff.ModeKubernetes, filepath.Join("..", "..", "testdata", "k8s", "diff_head.yaml"), filepath.Join("..", "..", "testdata", "k8s", "diff_base.yaml")},
		{"repo", anydiff.ModeRepo, filepath.Join("..", "..", "testdata", "repo", "version_drift_and_major.diff"), ""},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			opts := []anydiff.Option{anydiff.WithInputPath(tc.path)}
			if tc.base != "" {
				opts = append(opts, anydiff.WithBasePath(tc.base))
			}
			res, err := anydiff.Inspect(context.Background(), tc.mode, opts...)
			if err != nil {
				t.Fatalf("Inspect(%s): %v", tc.name, err)
			}
			if res.Request == nil {
				t.Fatal("expected non-nil Request")
			}
			if res.Request.Stage != hook.StageDetect {
				t.Errorf("stage = %q, want %q", res.Request.Stage, hook.StageDetect)
			}
			data, ok := res.Request.Data.(map[string]any)
			if !ok {
				t.Fatalf("data type = %T, want map[string]any", res.Request.Data)
			}
			if data["digest"] == nil {
				t.Error("expected data.digest to be set")
			}
			if data["anomalies"] == nil {
				t.Error("expected data.anomalies to be set")
			}
		})
	}
}

func TestInspectRunsConfigRulesAndStopsBeforeRender(t *testing.T) {
	var postRenderCalled bool
	cfgYAML := []byte(`
rules:
  - name: always-flag
    adapter: repo
    when: "true"
    code: REPO_INSPECT_TEST
    severity: LOW
    summary: "test finding"
`)
	res, err := anydiff.Inspect(
		context.Background(),
		anydiff.ModeRepo,
		anydiff.WithInputPath(filepath.Join("..", "..", "testdata", "repo", "version_drift_and_major.diff")),
		anydiff.WithConfigBytes(cfgYAML),
		anydiff.WithHook(hook.StagePostRender, "nope", func(context.Context, *hook.HookRequest) (*hook.HookResponse, error) {
			postRenderCalled = true
			return nil, nil
		}),
	)
	if err != nil {
		t.Fatalf("Inspect: %v", err)
	}
	if postRenderCalled {
		t.Fatal("expected post_render hook not to run during Inspect")
	}

	data := res.Request.Data.(map[string]any)
	anomalies, ok := data["anomalies"].([]model.Anomaly)
	if !ok {
		t.Fatalf("data.anomalies type = %T, want []model.Anomaly", data["anomalies"])
	}
	found := false
	for _, a := range anomalies {
		if a.Code == "REPO_INSPECT_TEST" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected REPO_INSPECT_TEST in data.anomalies, got %+v", anomalies)
	}
}

func TestInspectFailFastOnRuleError(t *testing.T) {
	cfgYAML := []byte(`
rules:
  - name: bad-field
    adapter: tf
    when: "size(data.digest.changes.updatez ?? []) > 0"
    code: TF_TEST
    severity: LOW
    summary: "typo"
`)
	_, err := anydiff.Inspect(
		context.Background(),
		anydiff.ModeTerraform,
		anydiff.WithInputPath(filepath.Join("..", "..", "testdata", "terraform", "drift_and_moves.json")),
		anydiff.WithConfigBytes(cfgYAML),
		anydiff.WithFailFast(true),
	)
	var rp *model.RuleProblemError
	if !errors.As(err, &rp) {
		t.Fatalf("expected *model.RuleProblemError, got %T: %v", err, err)
	}
}
