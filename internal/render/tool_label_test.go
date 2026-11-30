package render

import (
	"strings"
	"testing"

	"github.com/ardikabs/anydiff/pkg/model"
)

func TestToolLabel(t *testing.T) {
	cases := []struct {
		name, tool, version, want string
	}{
		{"name and version", "terraform", "1.10.2", "terraform 1.10.2"},
		{"name only", "git", "", "git"},
		{"version only", "", "1.9.8", "1.9.8"},
		{"neither", "", "", "unknown"},
		{"whitespace trimmed", " kubernetes ", " ", "kubernetes"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := model.Metadata{Tool: tc.tool, ToolVersion: tc.version}
			if got := ToolLabel(m); got != tc.want {
				t.Fatalf("ToolLabel() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestMarkdownShowsToolName(t *testing.T) {
	d := model.NewDigest("terraform")
	d.Metadata.Tool = "opentofu"
	d.Metadata.ToolVersion = "1.8.3"
	out, err := Markdown(d)
	if err != nil {
		t.Fatal(err)
	}
	if want := "- **Tool:** `opentofu 1.8.3` |"; !strings.Contains(string(out), want) {
		t.Fatalf("markdown missing %q:\n%s", want, out)
	}
}
