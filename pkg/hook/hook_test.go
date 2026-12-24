package hook

import (
	"bytes"
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/ardikabs/anydiff/pkg/config"
	"github.com/ardikabs/anydiff/pkg/model"
)

func TestParseStageAndCLIHookFlag(t *testing.T) {
	for _, s := range AllStages() {
		parsed, ok := ParseStage(strings.ToUpper(string(s)))
		if !ok || parsed != s {
			t.Fatalf("ParseStage(%q) = (%q, %v)", s, parsed, ok)
		}
	}
	if _, ok := ParseStage("pre_redact"); ok {
		t.Fatal("pre_redact stage must never exist")
	}

	spec, err := ParseCLIHookFlag(`post_classify=sh -c "cat >/dev/null && echo '{\"action\":\"continue\"}'"`)
	if err != nil {
		t.Fatalf("ParseCLIHookFlag: %v", err)
	}
	wantCmd := []string{"sh", "-c", `cat >/dev/null && echo '{"action":"continue"}'`}
	if spec.Stage != StagePostClassify || !reflect.DeepEqual(spec.Command, wantCmd) {
		t.Fatalf("unexpected CLIHookSpec: %+v", spec)
	}

	badFlags := []string{
		"noequals",
		"=cmd",
		"post_classify=",
		"bogus_stage=echo hi",
		`post_classify=sh -c "unclosed`,
		`post_classify=echo trailing\`,
	}
	for _, raw := range badFlags {
		if _, err := ParseCLIHookFlag(raw); err == nil {
			t.Fatalf("expected error for invalid --hook %q", raw)
		}
	}
}

func TestExprHookCompilationAndEvaluation(t *testing.T) {
	badCfg := map[string][]config.HookConfig{
		string(StagePostClassify): {
			{Name: "bad", Type: "expr", When: "data.digest === 1", OnError: "fail"},
		},
	}
	if _, err := BuildRunner(badCfg, nil, false, nil); err == nil {
		t.Fatal("expected eager compile failure for invalid expr syntax")
	}

	goodCfg := map[string][]config.HookConfig{
		string(StagePostClassify): {
			{
				Name:    "unpinned-git",
				Type:    "expr",
				When:    `any(data.digest.changes.creations.fresh_modules, {.source startsWith "git::" && !(.source contains "?ref=")})`,
				Action:  "continue",
				OnError: "fail",
				SetMeta: map[string]any{"unpinned_detected": true},
			},
		},
	}

	r, err := BuildRunner(goodCfg, nil, false, nil)
	if err != nil {
		t.Fatalf("BuildRunner: %v", err)
	}
	if !r.HasStage(StagePostClassify) || r.HasStage(StagePreClassify) {
		t.Fatalf("unexpected HasStage flags")
	}

	d := model.NewTerraformDigest()
	tc := model.TerraformChangesFromDigest(d)
	tc.Creations.FreshModules = []model.FreshModule{
		{ModuleAddress: "module.unpinned", Source: "git::https://example.com/mod.git"},
	}

	meta := map[string]any{}
	if _, err := r.RunStage(context.Background(), StagePostClassify, HookContext{Format: "json"}, PostClassifyData{Digest: d}, meta, nil); err != nil {
		t.Fatalf("RunStage: %v", err)
	}
	if meta["unpinned_detected"] != true {
		t.Fatalf("expected meta[unpinned_detected]=true, got %+v", meta)
	}

	// Pinned git source must not match.
	tc.Creations.FreshModules[0].Source = "git::https://example.com/mod.git?ref=v1.2.3"
	meta2 := map[string]any{}
	if _, err := r.RunStage(context.Background(), StagePostClassify, HookContext{Format: "json"}, PostClassifyData{Digest: d}, meta2, nil); err != nil {
		t.Fatalf("RunStage pinned: %v", err)
	}
	if len(meta2) != 0 {
		t.Fatalf("expected no match for pinned module, got meta=%+v", meta2)
	}
}

func TestExecHookEnableGateEmptyStdoutTimeoutAndOnError(t *testing.T) {
	cfgHooks := map[string][]config.HookConfig{
		string(StagePostClassify): {
			{
				Name:    "cfg-exec",
				Type:    "exec",
				Command: []string{"sh", "-c", `cat >/dev/null`},
				Timeout: 2 * time.Second,
				OnError: "fail",
			},
		},
	}

	var stderr bytes.Buffer
	// Without enableConfigExec, config exec hook must be skipped with warning.
	rDisabled, err := BuildRunner(cfgHooks, nil, false, &stderr)
	if err != nil {
		t.Fatalf("BuildRunner disabled: %v", err)
	}
	if rDisabled.HasStage(StagePostClassify) {
		t.Fatal("expected config exec hook skipped when enableConfigExec=false")
	}
	if !strings.Contains(stderr.String(), "skipping config exec hook") {
		t.Fatalf("expected stderr skip warning, got %q", stderr.String())
	}

	// With enableConfigExec=true, empty stdout on exit 0 -> continue.
	stderr.Reset()
	rEnabled, err := BuildRunner(cfgHooks, nil, true, &stderr)
	if err != nil {
		t.Fatalf("BuildRunner enabled: %v", err)
	}
	if !rEnabled.HasStage(StagePostClassify) {
		t.Fatal("expected config exec hook registered when enableConfigExec=true")
	}
	if _, err := rEnabled.RunStage(context.Background(), StagePostClassify, HookContext{}, map[string]any{}, map[string]any{}, nil); err != nil {
		t.Fatalf("expected empty stdout exit 0 to continue, got %v", err)
	}

	// Env, stderr forwarding, timeout, and on_error policies (fail, warn, ignore).
	timeoutHooks := map[string][]config.HookConfig{
		string(StagePreRender): {
			// Stderr forwarding and the timeout are checked by separate hooks:
			// a hook that logs and then times out only logs if its shell starts
			// within the timeout, which does not hold under load.
			{
				Name:    "stderr-log",
				Type:    "exec",
				Command: []string{"sh", "-c", `cat >/dev/null; echo "hook stderr log" >&2`},
				Timeout: 2 * time.Second,
				OnError: "warn",
			},
			{
				Name:    "slow-warn",
				Type:    "exec",
				Command: []string{"sh", "-c", `exec sleep 1`},
				Timeout: 60 * time.Millisecond,
				OnError: "warn",
			},
			{
				Name:    "fail-ignore",
				Type:    "exec",
				Command: []string{"sh", "-c", `exit 3`},
				Timeout: 2 * time.Second,
				OnError: "ignore",
			},
			{
				Name:    "env-check",
				Type:    "exec",
				Command: []string{"sh", "-c", `cat >/dev/null; printf '{"action":"continue","meta":{"env_val":"%s"}}' "$MY_HOOK_VAR"`},
				Timeout: 2 * time.Second,
				OnError: "fail",
				Env:     map[string]string{"MY_HOOK_VAR": "trusted-token"},
			},
		},
	}

	stderr.Reset()
	rErrs, err := BuildRunner(timeoutHooks, nil, true, &stderr)
	if err != nil {
		t.Fatalf("BuildRunner timeout/errors: %v", err)
	}
	meta := map[string]any{}
	if _, err := rErrs.RunStage(context.Background(), StagePreRender, HookContext{}, map[string]any{}, meta, nil); err != nil {
		t.Fatalf("expected warn/ignore errors to continue to env-check hook, got %v", err)
	}
	if !strings.Contains(stderr.String(), "hook stderr log") || !strings.Contains(stderr.String(), "timed out") {
		t.Fatalf("expected forwarded stderr and timeout warning, got %q", stderr.String())
	}
	if meta["env_val"] != "trusted-token" {
		t.Fatalf("expected env_val propagated into meta, got %+v", meta)
	}

	// Timeout with on_error: fail must fail.
	failHooks := map[string][]config.HookConfig{
		string(StagePreRender): {
			{
				Name:    "slow-fail",
				Type:    "exec",
				Command: []string{"sh", "-c", `sleep 1`},
				Timeout: 50 * time.Millisecond,
				OnError: "fail",
			},
		},
	}
	rFail, _ := BuildRunner(failHooks, nil, true, &stderr)
	if _, err := rFail.RunStage(context.Background(), StagePreRender, HookContext{}, map[string]any{}, map[string]any{}, nil); err == nil || !strings.Contains(err.Error(), "timed out") {
		t.Fatalf("expected timeout failure, got %v", err)
	}

	// Sequential meta + data chaining + abort error.
	rChain := NewRunner(&stderr)
	rChain.Register(StagePostClassify, "first", "fail", func(_ context.Context, req *HookRequest) (*HookResponse, error) {
		return &HookResponse{
			Action: "continue",
			Meta:   map[string]any{"step1": "done"},
			Data:   map[string]any{"tag": "from-1"},
		}, nil
	})
	rChain.Register(StagePostClassify, "second", "fail", func(_ context.Context, req *HookRequest) (*HookResponse, error) {
		if req.Meta["step1"] != "done" {
			t.Fatalf("expected step1 meta forwarded to second hook, got %+v", req.Meta)
		}
		var dataMap map[string]any
		if ok, err := DecodeData(req.Data, &dataMap); err != nil || !ok || dataMap["tag"] != "from-1" {
			t.Fatalf("expected chained data forwarded to second hook, got %+v err=%v", req.Data, err)
		}
		return &HookResponse{Action: "abort", Message: "blocked by policy"}, nil
	})

	_, err = rChain.RunStage(
		context.Background(),
		StagePostClassify,
		HookContext{},
		map[string]any{"tag": "init"},
		map[string]any{},
		func(_ string, _ any, raw any) (any, error) {
			var m map[string]any
			if _, err := DecodeData(raw, &m); err != nil {
				return nil, err
			}
			return m, nil
		},
	)
	var abortErr *AbortError
	if err == nil || !isAbortError(err, &abortErr) || abortErr.Message != "blocked by policy" {
		t.Fatalf("expected AbortError, got %v", err)
	}
	_ = json.Marshal // keep import used if needed
}

func TestBuildRunnerAdapterFiltering(t *testing.T) {
	cfgHooks := map[string][]config.HookConfig{
		string(StagePostClassify): {
			{Name: "tf-only", Adapter: model.AdapterTerraform, Type: "expr", When: "true"},
			{Name: "k8s-only", Adapter: model.AdapterKubernetes, Type: "expr", When: "true"},
			{Name: "shared", Adapter: "", Type: "expr", When: "true"},
		},
	}

	tfRunner, err := BuildRunnerForAdapter(model.AdapterTerraform, cfgHooks, nil, false, nil)
	if err != nil {
		t.Fatalf("BuildRunnerForAdapter tf: %v", err)
	}
	if len(tfRunner.stages[StagePostClassify]) != 2 ||
		tfRunner.stages[StagePostClassify][0].name != "tf-only" ||
		tfRunner.stages[StagePostClassify][1].name != "shared" {
		t.Fatalf("unexpected tf hooks: %+v", tfRunner.stages[StagePostClassify])
	}

	repoRunner, err := BuildRunnerForAdapter(model.AdapterRepo, cfgHooks, nil, false, nil)
	if err != nil {
		t.Fatalf("BuildRunnerForAdapter repo: %v", err)
	}
	if len(repoRunner.stages[StagePostClassify]) != 1 || repoRunner.stages[StagePostClassify][0].name != "shared" {
		t.Fatalf("unexpected repo hooks: %+v", repoRunner.stages[StagePostClassify])
	}
}

func isAbortError(err error, target **AbortError) bool {
	ae, ok := err.(*AbortError)
	if ok {
		*target = ae
	}
	return ok
}

func TestAnalyzeStagesUnknown(t *testing.T) {
	for _, stage := range []string{"pre_analyze", "post_analyze"} {
		if _, ok := ParseStage(stage); ok {
			t.Fatalf("ParseStage(%q) must reject removed stage", stage)
		}
		_, err := ParseCLIHookFlag(stage + "=echo hi")
		if err == nil || !strings.Contains(err.Error(), "invalid hook stage") {
			t.Fatalf("expected invalid hook stage error for %s, got %v", stage, err)
		}
	}
	for _, s := range AllStages() {
		if s == "pre_analyze" || s == "post_analyze" {
			t.Fatalf("AllStages must not contain %s", s)
		}
	}
}

func TestNormalizeAnomaliesErrorText(t *testing.T) {
	_, err := NormalizeAnomalies([]model.Anomaly{{Code: "", Severity: model.SeverityLow}})
	if err == nil || err.Error() != "anomaly[0]: code is required" {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestNormalizeGlossaryUsesCallerSource(t *testing.T) {
	got, err := NormalizeGlossary(map[string]model.AnomalyDescriptor{
		"x": {Title: "X"},
		"y": {Title: "Y", Source: "custom"},
	}, "rule:demo")
	if err != nil {
		t.Fatalf("NormalizeGlossary: %v", err)
	}
	if got["X"].Source != "rule:demo" {
		t.Fatalf("expected empty Source to default to caller source, got %q", got["X"].Source)
	}
	if got["Y"].Source != "custom" {
		t.Fatalf("expected explicit Source kept, got %q", got["Y"].Source)
	}

	_, err = NormalizeGlossary(map[string]model.AnomalyDescriptor{" ": {}}, "rule:demo")
	if err == nil || strings.Contains(err.Error(), "hook") || !strings.Contains(err.Error(), "rule:demo") {
		t.Fatalf("unexpected empty-code error: %v", err)
	}
	_, err = NormalizeGlossary(map[string]model.AnomalyDescriptor{"z": {DefaultSeverity: "urgent"}}, "rule:demo")
	if err == nil || strings.Contains(err.Error(), "hook") || !strings.Contains(err.Error(), "rule:demo") {
		t.Fatalf("unexpected severity error: %v", err)
	}
}
