package kubernetes

import "testing"

func TestDigestNamesTool(t *testing.T) {
	in := &Input{Current: &ManifestSet{}}
	meta := Adapter{}.InputMeta(in)
	if meta.Tool != "kubernetes" || meta.ToolVersion != "" {
		t.Fatalf("InputMeta tool = %q %q, want kubernetes with no version", meta.Tool, meta.ToolVersion)
	}
	d := runDigest(t, in, testOpts{})
	if d.Metadata.Tool != "kubernetes" || d.Metadata.ToolVersion != "" {
		t.Fatalf("digest tool = %q %q, want kubernetes with no version", d.Metadata.Tool, d.Metadata.ToolVersion)
	}
}
