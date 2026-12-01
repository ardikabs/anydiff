package terraform

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/ardikabs/anydiff/internal/pipeline"
	"github.com/ardikabs/anydiff/pkg/config"
	"github.com/ardikabs/anydiff/pkg/hook"
	"github.com/ardikabs/anydiff/pkg/model"
)

func digestWithHooks(t *testing.T, r *hook.Runner) *model.Digest {
	t.Helper()
	plan, err := ParseFile("../../../testdata/terraform/import_and_forget.json")
	if err != nil {
		t.Fatal(err)
	}
	res, err := pipeline.Execute(context.Background(), plan, pipeline.Options{
		Adapter: Adapter{}, Config: config.Default(), Format: "json", HookRunner: r,
	})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	return res.Digest
}

func TestDropWhereHookDropsAndRecordsAddresses(t *testing.T) {
	cfg, err := config.LoadBytes([]byte(`
hooks:
  pre_classify:
    - name: drop-legacy-imports
      adapter: tf
      type: expr
      drop_where: '.module_address == "module.legacy" && .importing != nil'
`))
	if err != nil {
		t.Fatal(err)
	}
	r, err := hook.BuildRunnerForAdapter(model.AdapterTerraform, cfg.Hooks, nil, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	d := digestWithHooks(t, r)

	if len(d.Metadata.Dropped) != 1 {
		t.Fatalf("expected one dropped group, got %+v", d.Metadata.Dropped)
	}
	g := d.Metadata.Dropped[0]
	if g.Hook != "drop-legacy-imports" || g.Count != len(g.Addresses) || g.Count == 0 {
		t.Fatalf("unexpected dropped group: %+v", g)
	}
	changes, _ := json.Marshal(d.Changes)
	for _, a := range g.Addresses {
		if !strings.HasPrefix(a, "module.legacy.") {
			t.Fatalf("dropped unexpected address %q", a)
		}
		if strings.Contains(string(changes), `"`+a+`"`) {
			t.Fatalf("dropped address %q still in changes", a)
		}
	}
	if d.Stats[model.StatImport] != 0 {
		t.Fatalf("expected imports dropped from stats, got %d", d.Stats[model.StatImport])
	}
}

func TestDroppedRecordsOnlyRealAddressesOncePerHook(t *testing.T) {
	r := hook.NewRunner(nil)
	drop := func(addrs ...string) hook.HookFunc {
		return func(context.Context, *hook.HookRequest) (*hook.HookResponse, error) {
			return &hook.HookResponse{Data: map[string]any{"drop_addresses": addrs}}, nil
		}
	}
	r.Register(hook.StagePreClassify, "first", "fail", drop("module.legacy.aws_s3_bucket.archive", "does.not.exist"))
	r.Register(hook.StagePreClassify, "second", "fail", drop("module.legacy.aws_s3_bucket.archive", "module.legacy.aws_security_group.imported_sg"))
	d := digestWithHooks(t, r)

	want := []model.DroppedByHook{
		{Hook: "first", Count: 1, Addresses: []string{"module.legacy.aws_s3_bucket.archive"}},
		{Hook: "second", Count: 1, Addresses: []string{"module.legacy.aws_security_group.imported_sg"}},
	}
	if !reflect.DeepEqual(d.Metadata.Dropped, want) {
		t.Fatalf("dropped = %+v, want %+v", d.Metadata.Dropped, want)
	}
}

func TestNoDropsLeavesMetadataEmpty(t *testing.T) {
	d := digestWithHooks(t, nil)
	if d.Metadata.Dropped != nil {
		t.Fatalf("expected no dropped metadata, got %+v", d.Metadata.Dropped)
	}
	out, _ := json.Marshal(d.Metadata)
	if strings.Contains(string(out), "dropped") {
		t.Fatalf("expected dropped omitted from JSON: %s", out)
	}
}

func TestFailedPatchUnderWarnDropsNothing(t *testing.T) {
	r := hook.NewRunner(nil)
	r.Register(hook.StagePreClassify, "bad", "warn", func(context.Context, *hook.HookRequest) (*hook.HookResponse, error) {
		return &hook.HookResponse{Data: map[string]any{
			"drop_addresses":      []string{"module.legacy.aws_s3_bucket.archive"},
			"risk_tier_overrides": map[string]any{"x": "BOGUS"},
		}}, nil
	})
	d := digestWithHooks(t, r)
	changes, _ := json.Marshal(d.Changes)
	if !strings.Contains(string(changes), `"module.legacy.aws_s3_bucket.archive"`) {
		t.Fatal("a failed patch must not drop anything")
	}
	if d.Metadata.Dropped != nil {
		t.Fatalf("expected nothing recorded, got %+v", d.Metadata.Dropped)
	}
}

func TestRewriteRemovalIsRecorded(t *testing.T) {
	r := hook.NewRunner(nil)
	r.Register(hook.StagePreClassify, "rewrite", "fail", func(_ context.Context, req *hook.HookRequest) (*hook.HookResponse, error) {
		data := req.Data.(hook.PreClassifyData)
		kept := []hook.RedactedResourceView{}
		for _, res := range data.Resources {
			if res.Address != "module.legacy.aws_s3_bucket.archive" {
				kept = append(kept, res)
			}
		}
		return &hook.HookResponse{Data: map[string]any{"resources": kept}}, nil
	})
	d := digestWithHooks(t, r)
	want := []model.DroppedByHook{{Hook: "rewrite", Count: 1, Addresses: []string{"module.legacy.aws_s3_bucket.archive"}}}
	if !reflect.DeepEqual(d.Metadata.Dropped, want) {
		t.Fatalf("dropped = %+v, want %+v", d.Metadata.Dropped, want)
	}
}
