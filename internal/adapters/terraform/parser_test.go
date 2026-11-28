package terraform

import (
	"testing"

	tfjson "github.com/hashicorp/terraform-json"
)

func TestParseBytesSupportedVersionsAndOpenTofu(t *testing.T) {
	cases := []struct {
		name string
		json string
	}{
		{
			name: "format 1.0",
			json: `{"format_version":"1.0","terraform_version":"1.0.11","resource_changes":[]}`,
		},
		{
			name: "format 1.1",
			json: `{"format_version":"1.1","terraform_version":"1.4.0","resource_changes":[]}`,
		},
		{
			name: "format 1.2",
			json: `{"format_version":"1.2","terraform_version":"1.9.8","resource_changes":[]}`,
		},
		{
			name: "opentofu plan with unknown fields and ephemeral mode",
			json: `{
				"format_version": "1.2",
				"terraform_version": "1.8.0",
				"opentofu_metadata": {"encryption": {"enabled": true}},
				"planned_values": {"root_module": {"resources": [{"values": {"secret": "IGNORED"}}]}},
				"prior_state": {
					"format_version": "1.0",
					"values": {
						"outputs": {"ignored": {"value": "IGNORED"}},
						"root_module": {
							"resources": [{"address": "null_resource.x", "values": {"secret": "IGNORED"}}],
							"child_modules": [
								{"address": "module.vpc", "resources": [{"values": {"cidr": "10.0.0.0/16"}}]}
							]
						}
					}
				},
				"resource_changes": [
					{
						"address": "ephemeral.vault_kv_secret_v2.tmp",
						"mode": "ephemeral",
						"type": "vault_kv_secret_v2",
						"name": "tmp",
						"extra_tofu_field": {"nested": [1, 2, 3]},
						"change": {"actions": ["open"]}
					}
				]
			}`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			plan, err := ParseBytes([]byte(tc.json))
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if plan.FormatVersion == "" {
				t.Fatal("expected format_version to be populated")
			}
			if tc.name == "opentofu plan with unknown fields and ephemeral mode" {
				if len(plan.ResourceChanges) != 1 || plan.ResourceChanges[0].Mode != tfjson.ResourceMode("ephemeral") {
					t.Fatalf("expected ephemeral resource mode preserved, got %+v", plan.ResourceChanges)
				}
				if plan.PriorState == nil || plan.PriorState.Values == nil || plan.PriorState.Values.RootModule == nil {
					t.Fatal("expected prior_state root_module to be decoded")
				}
				if len(plan.PriorState.Values.RootModule.ChildModules) != 1 ||
					plan.PriorState.Values.RootModule.ChildModules[0].Address != "module.vpc" {
					t.Fatalf("unexpected prior_state child modules: %+v", plan.PriorState.Values.RootModule.ChildModules)
				}
			}
		})
	}
}

func TestParseBytesInvalidInputs(t *testing.T) {
	cases := []struct {
		name string
		json string
	}{
		{name: "empty", json: "   "},
		{name: "null root", json: "null"},
		{name: "array root", json: "[]"},
		{name: "malformed json", json: "{"},
		{name: "missing format_version", json: `{"terraform_version":"1.9.8"}`},
		{name: "unsupported format 2.0", json: `{"format_version":"2.0"}`},
		{name: "invalid format version", json: `{"format_version":"abc"}`},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseBytes([]byte(tc.json)); err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
		})
	}
}
