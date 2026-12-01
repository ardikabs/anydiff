package hook

import (
	"context"
	"reflect"
	"strings"
	"testing"

	"github.com/ardikabs/anydiff/pkg/config"
)

func preClassifyFixture() PreClassifyData {
	return PreClassifyData{
		Resources: []RedactedResourceView{
			{Address: "module.monitoring.aws_cloudwatch_dashboard.api", ModuleAddress: "module.monitoring", Type: "aws_cloudwatch_dashboard", Actions: []string{"update"}},
			{Address: "aws_db_instance.main", Type: "aws_db_instance", Actions: []string{"delete"}},
		},
		Drift: []RedactedResourceView{
			{Address: "module.monitoring.aws_sns_topic.alerts", ModuleAddress: "module.monitoring", Type: "aws_sns_topic", Actions: []string{"update"}},
		},
		DropAddresses: []string{},
	}
}

func runDropWhere(t *testing.T, hc config.HookConfig, meta map[string]any) (dropped []string, err error) {
	t.Helper()
	hc.Type, hc.OnError = "expr", "fail"
	if hc.Name == "" {
		hc.Name = "drop"
	}
	r, err := BuildRunner(map[string][]config.HookConfig{string(StagePreClassify): {hc}}, nil, false, nil)
	if err != nil {
		return nil, err
	}
	_, err = r.RunStage(context.Background(), StagePreClassify, HookContext{Filter: ""}, preClassifyFixture(), meta,
		func(_ string, cur any, raw any) (any, error) {
			var patch PreClassifyData
			if _, err := DecodeData(raw, &patch); err != nil {
				return nil, err
			}
			dropped = append(dropped, patch.DropAddresses...)
			return cur, nil
		})
	return dropped, err
}

func TestDropWhereReturnsMatchingAddressesFromResourcesAndDrift(t *testing.T) {
	got, err := runDropWhere(t, config.HookConfig{DropWhere: `.module_address == "module.monitoring" && "update" in .actions`}, nil)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"module.monitoring.aws_cloudwatch_dashboard.api", "module.monitoring.aws_sns_topic.alerts"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("dropped = %v, want %v", got, want)
	}
}

func TestDropWhereSeesContextAndMeta(t *testing.T) {
	got, err := runDropWhere(t, config.HookConfig{DropWhere: `meta.noisy == .type && context.filter == ""`},
		map[string]any{"noisy": "aws_db_instance"})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, []string{"aws_db_instance.main"}) {
		t.Fatalf("dropped = %v", got)
	}
}

func TestDropWhereGatedByWhen(t *testing.T) {
	got, err := runDropWhere(t, config.HookConfig{When: "false", DropWhere: "true"}, nil)
	if err != nil || len(got) != 0 {
		t.Fatalf("expected no drops when 'when' is false, got %v (err %v)", got, err)
	}
}

func TestDropWhereNoMatchReturnsNoData(t *testing.T) {
	called := false
	hc := config.HookConfig{Name: "drop", Type: "expr", OnError: "fail", DropWhere: `.type == "nothing"`}
	r, err := BuildRunner(map[string][]config.HookConfig{string(StagePreClassify): {hc}}, nil, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.RunStage(context.Background(), StagePreClassify, HookContext{}, preClassifyFixture(), nil,
		func(_ string, cur any, _ any) (any, error) { called = true; return cur, nil }); err != nil {
		t.Fatal(err)
	}
	if called {
		t.Fatal("expected no data patch when nothing matches")
	}
}

func TestDropWhereErrors(t *testing.T) {
	if _, err := runDropWhere(t, config.HookConfig{DropWhere: ".type ==="}, nil); err == nil {
		t.Fatal("expected compile error for invalid drop_where")
	}
	_, err := runDropWhere(t, config.HookConfig{Name: "bad-type", DropWhere: ".type"}, nil)
	if err == nil || !strings.Contains(err.Error(), "bad-type") || !strings.Contains(err.Error(), "drop_where") {
		t.Fatalf("expected non-boolean drop_where error naming the hook, got %v", err)
	}
}

func TestRunStagePassesHookName(t *testing.T) {
	r := NewRunner(nil)
	r.Register(StagePreClassify, "first", "fail", func(context.Context, *HookRequest) (*HookResponse, error) {
		return &HookResponse{Data: map[string]any{"drop_addresses": []string{"a"}}}, nil
	})
	var names []string
	if _, err := r.RunStage(context.Background(), StagePreClassify, HookContext{}, PreClassifyData{}, nil,
		func(name string, cur any, _ any) (any, error) { names = append(names, name); return cur, nil }); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(names, []string{"first"}) {
		t.Fatalf("names = %v", names)
	}
}

func TestDropWhereRejectsWrapperBreakout(t *testing.T) {
	// Closes the wrapper early and appends a fake ["injected", true] pair.
	_, err := runDropWhere(t, config.HookConfig{DropWhere: `false)]}) | concat([["injected", true]]) ?? map([], {[.address, (true`}, nil)
	if err == nil || !strings.Contains(err.Error(), "single condition") {
		t.Fatalf("expected breakout to be rejected, got %v", err)
	}
}

func TestDropWhereAllowsTrailingComment(t *testing.T) {
	got, err := runDropWhere(t, config.HookConfig{DropWhere: ".type == \"aws_db_instance\" // the noisy one"}, nil)
	if err != nil || !reflect.DeepEqual(got, []string{"aws_db_instance.main"}) {
		t.Fatalf("dropped = %v, err = %v", got, err)
	}
}

func TestDropWhereNonBooleanMessage(t *testing.T) {
	_, err := runDropWhere(t, config.HookConfig{Name: "bad", DropWhere: ".type"}, nil)
	if err == nil || !strings.Contains(err.Error(), "must evaluate to a boolean") {
		t.Fatalf("expected boolean error, got %v", err)
	}
}
