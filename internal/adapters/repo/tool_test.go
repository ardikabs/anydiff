package repo

import "testing"

func TestDigestNamesTool(t *testing.T) {
	diff, err := ParseBytes([]byte(""))
	if err != nil {
		t.Fatal(err)
	}
	meta := Adapter{}.InputMeta(diff)
	if meta.Tool != "git" || meta.ToolVersion != "" {
		t.Fatalf("InputMeta tool = %q %q, want git with no version", meta.Tool, meta.ToolVersion)
	}
	d := runDigest(t, diff, testOpts{})
	if d.Metadata.Tool != "git" || d.Metadata.ToolVersion != "" {
		t.Fatalf("digest tool = %q %q, want git with no version", d.Metadata.Tool, d.Metadata.ToolVersion)
	}
}
