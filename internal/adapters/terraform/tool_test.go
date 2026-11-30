package terraform

import "testing"

func TestDigestNamesTool(t *testing.T) {
	cases := []struct {
		fixture, tool, version string
	}{
		{"import_and_forget.json", "terraform", "1.10.2"},
		{"opentofu_plan.json", "opentofu", "1.8.3"},
	}
	for _, tc := range cases {
		t.Run(tc.fixture, func(t *testing.T) {
			plan, err := ParseFile("../../../testdata/terraform/" + tc.fixture)
			if err != nil {
				t.Fatal(err)
			}
			meta := Adapter{}.InputMeta(plan)
			if meta.Tool != tc.tool || meta.ToolVersion != tc.version {
				t.Fatalf("InputMeta tool = %q %q, want %q %q", meta.Tool, meta.ToolVersion, tc.tool, tc.version)
			}
			d := runDigest(t, plan, testOpts{})
			if d.Metadata.Tool != tc.tool || d.Metadata.ToolVersion != tc.version {
				t.Fatalf("digest tool = %q %q, want %q %q", d.Metadata.Tool, d.Metadata.ToolVersion, tc.tool, tc.version)
			}
		})
	}
}
