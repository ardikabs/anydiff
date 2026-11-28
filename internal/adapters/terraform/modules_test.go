package terraform

import (
	"reflect"
	"testing"

	tfjson "github.com/hashicorp/terraform-json"
)

func TestParseModuleCallNames(t *testing.T) {
	cases := []struct {
		addr string
		want []string
	}{
		{"", nil},
		{"module.vpc", []string{"vpc"}},
		{"module.a.module.b[0]", []string{"a", "b"}},
		{`module.app["prod"]`, []string{"app"}},
		{`module.app["us.east.1"].module.sub[2]`, []string{"app", "sub"}},
		{`module.a["x\"y[0]"].module.b["z.1"]`, []string{"a", "b"}},
	}

	for _, tc := range cases {
		got := ParseModuleCallNames(tc.addr)
		if !reflect.DeepEqual(got, tc.want) {
			t.Errorf("ParseModuleCallNames(%q) = %v, want %v", tc.addr, got, tc.want)
		}
	}
}

func TestResolveModuleMetaAndPriorSet(t *testing.T) {
	cfg := &tfjson.Config{
		RootModule: &tfjson.ConfigModule{
			ModuleCalls: map[string]*tfjson.ModuleCall{
				"a": {
					Source: "./modules/a",
					Module: &tfjson.ConfigModule{
						ModuleCalls: map[string]*tfjson.ModuleCall{
							"b": {
								Source:            "terraform-aws-modules/vpc/aws",
								VersionConstraint: "~> 5.0",
							},
						},
					},
				},
			},
		},
	}

	meta := ResolveModuleMeta(cfg, "module.a.module.b[0]")
	if meta.Source != "terraform-aws-modules/vpc/aws" || meta.VersionConstraint != "~> 5.0" {
		t.Fatalf("unexpected module meta: %+v", meta)
	}

	ps := &PriorState{
		Values: &PriorStateValues{
			RootModule: &PriorStateModule{
				ChildModules: []*PriorStateModule{
					{
						Address: "module.a",
						ChildModules: []*PriorStateModule{
							{Address: "module.a.module.b[0]"},
						},
					},
				},
			},
		},
	}
	prior := BuildPriorModuleSet(ps)
	if _, ok := prior["module.a"]; !ok {
		t.Fatal("expected module.a in prior module set")
	}
	if _, ok := prior["module.a.module.b[0]"]; !ok {
		t.Fatal("expected module.a.module.b[0] in prior module set")
	}
}
