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

func droppedDigest() *model.Digest {
	d := model.NewDigest("terraform")
	d.Metadata.Dropped = []model.DroppedByHook{
		{Hook: "drop-monitoring", Count: 3, Addresses: []string{"a", "b", "c"}},
		{Hook: "drop-docs", Count: 1, Addresses: []string{"d"}},
	}
	return d
}

func TestMarkdownShowsDroppedByHooks(t *testing.T) {
	out, err := Markdown(droppedDigest())
	if err != nil {
		t.Fatal(err)
	}
	if want := "- **Dropped by hooks:** `drop-monitoring` (3), `drop-docs` (1)\n"; !strings.Contains(string(out), want) {
		t.Fatalf("markdown missing %q:\n%s", want, out)
	}
}

func TestTableShowsDroppedByHooks(t *testing.T) {
	out, err := Table(droppedDigest(), Options{})
	if err != nil {
		t.Fatal(err)
	}
	if want := "Dropped 4 by hooks: drop-monitoring (3), drop-docs (1)\n"; !strings.Contains(string(out), want) {
		t.Fatalf("table missing %q:\n%s", want, out)
	}
	one := model.NewDigest("terraform")
	one.Metadata.Dropped = []model.DroppedByHook{{Hook: "drop-monitoring", Count: 3, Addresses: []string{"a", "b", "c"}}}
	out, _ = Table(one, Options{})
	if want := "Dropped 3 by hook drop-monitoring\n"; !strings.Contains(string(out), want) {
		t.Fatalf("table missing %q:\n%s", want, out)
	}
}
