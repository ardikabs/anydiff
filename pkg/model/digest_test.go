package model

import (
	"encoding/json"
	"reflect"
	"testing"
)

func TestNormalizeAdapter(t *testing.T) {
	tests := []struct {
		input string
		want  string
		ok    bool
	}{
		{"", "", true},
		{"   ", "", true},
		{"tf", AdapterTerraform, true},
		{"TF", AdapterTerraform, true},
		{" terraform ", AdapterTerraform, true},
		{"k8s", AdapterKubernetes, true},
		{"Kubernetes", AdapterKubernetes, true},
		{"repo", AdapterRepo, true},
		{" REPO ", AdapterRepo, true},
		{"unknown", "", false},
		{"helm", "", false},
	}
	for _, tc := range tests {
		got, ok := NormalizeAdapter(tc.input)
		if got != tc.want || ok != tc.ok {
			t.Errorf("NormalizeAdapter(%q) = (%q, %v), want (%q, %v)", tc.input, got, ok, tc.want, tc.ok)
		}
	}
}

func TestParseSeverityAndRank(t *testing.T) {
	tests := []struct {
		input    string
		want     Severity
		ok       bool
		wantRank int
	}{
		{"critical", SeverityCritical, true, 4},
		{" HIGH ", SeverityHigh, true, 3},
		{"Medium", SeverityMedium, true, 2},
		{"low", SeverityLow, true, 1},
		{"", "", false, 0},
		{"info", "", false, 0},
	}
	for _, tc := range tests {
		got, ok := ParseSeverity(tc.input)
		if got != tc.want || ok != tc.ok {
			t.Errorf("ParseSeverity(%q) = (%q, %v), want (%q, %v)", tc.input, got, ok, tc.want, tc.ok)
		}
		if r := SeverityRank(got); r != tc.wantRank {
			t.Errorf("SeverityRank(%q) = %d, want %d", got, r, tc.wantRank)
		}
	}
	if r := SeverityRank(Severity("UNKNOWN")); r != 0 {
		t.Errorf("SeverityRank(UNKNOWN) = %d, want 0", r)
	}
}

func TestParseRiskTierAndRank(t *testing.T) {
	tests := []struct {
		input    string
		want     RiskTier
		ok       bool
		wantRank int
	}{
		{"stateful", RiskTierStateful, true, 4},
		{" SECURITY ", RiskTierSecurity, true, 3},
		{"Network", RiskTierNetwork, true, 2},
		{"standard", RiskTierStandard, true, 1},
		{"", "", false, 0},
		{"custom", "", false, 0},
	}
	for _, tc := range tests {
		got, ok := ParseRiskTier(tc.input)
		if got != tc.want || ok != tc.ok {
			t.Errorf("ParseRiskTier(%q) = (%q, %v), want (%q, %v)", tc.input, got, ok, tc.want, tc.ok)
		}
		if r := RiskTierRank(got); r != tc.wantRank {
			t.Errorf("RiskTierRank(%q) = %d, want %d", got, r, tc.wantRank)
		}
	}
	if r := RiskTierRank(RiskTier("OTHER")); r != 0 {
		t.Errorf("RiskTierRank(OTHER) = %d, want 0", r)
	}
}

func TestNewDigest(t *testing.T) {
	d := NewDigest(AdapterTerraform)
	if d.SchemaVersion != DigestSchemaVersion {
		t.Errorf("SchemaVersion = %q, want %q", d.SchemaVersion, DigestSchemaVersion)
	}
	if d.Adapter != AdapterTerraform || d.Metadata.Adapter != AdapterTerraform {
		t.Errorf("Adapter mismatch: digest=%q metadata=%q", d.Adapter, d.Metadata.Adapter)
	}
	if d.Metadata.AnalyzerVersion != AnalyzerVersion {
		t.Errorf("AnalyzerVersion = %q, want %q", d.Metadata.AnalyzerVersion, AnalyzerVersion)
	}
	if d.Stats == nil || d.Anomalies == nil {
		t.Fatalf("expected non-nil Stats and Anomalies")
	}
}

type spySortable struct {
	sorted bool
}

func (s *spySortable) Sort() {
	s.sorted = true
}

func TestDigestSort(t *testing.T) {
	// Nil receiver should be a no-op.
	var nilDigest *Digest
	nilDigest.Sort()

	spy := &spySortable{}
	d := NewDigest(AdapterTerraform)
	d.Changes = spy
	d.Anomalies = []Anomaly{
		{Severity: SeverityLow, Address: "a", Code: "C1", Summary: "s1"},
		{Severity: SeverityHigh, Address: "b", Code: "C1", Summary: "s1"},
		{Severity: SeverityHigh, Address: "a", Code: "C2", Summary: "s1"},
		{Severity: SeverityHigh, Address: "a", Code: "C1", Summary: "s2"},
		{Severity: SeverityHigh, Address: "a", Code: "C1", Summary: "s1"},
		{Severity: SeverityCritical, Address: "z", Code: "C9", Summary: "s9"},
	}

	d.Sort()

	if !spy.sorted {
		t.Fatal("expected Digest.Sort to delegate to Sortable Changes")
	}

	wantOrder := []struct {
		sev     Severity
		addr    string
		code    string
		summary string
	}{
		{SeverityCritical, "z", "C9", "s9"},
		{SeverityHigh, "a", "C1", "s1"},
		{SeverityHigh, "a", "C1", "s2"},
		{SeverityHigh, "a", "C2", "s1"},
		{SeverityHigh, "b", "C1", "s1"},
		{SeverityLow, "a", "C1", "s1"},
	}
	for i, w := range wantOrder {
		got := d.Anomalies[i]
		if got.Severity != w.sev || got.Address != w.addr || got.Code != w.code || got.Summary != w.summary {
			t.Errorf("Anomalies[%d] = %+v, want %+v", i, got, w)
		}
	}
}

func TestDigestClone(t *testing.T) {
	var nilDigest *Digest
	if nilDigest.Clone() != nil {
		t.Fatal("expected nil clone for nil digest")
	}

	d := NewRepoDigest()
	d.HasChanges = true
	d.Stats[StatRepoFilesChanged] = 2
	d.Anomalies = []Anomaly{{Code: "A1", Severity: SeverityHigh, Address: "f1"}}
	d.AnomalyGlossary = map[string]AnomalyDescriptor{
		"A1": {Code: "A1", Title: "Title"},
	}
	d.Metadata.Extra = map[string]any{"branch": "main"}
	rc := RepoChangesFromDigest(d)
	rc.Files = []RepoFileChange{{Path: "go.mod", RiskTier: RiskTierSecurity}}

	cp := d.Clone()
	if cp == d {
		t.Fatal("expected distinct pointer from Clone")
	}

	// Mutate clone and verify original is unaffected.
	cp.Stats[StatRepoFilesChanged] = 99
	cp.Anomalies[0].Code = "MUTATED"
	cp.AnomalyGlossary["A1"] = AnomalyDescriptor{Code: "A1", Title: "Changed"}
	cp.Metadata.Extra["branch"] = "dev"
	cpRC := RepoChangesFromDigest(cp)
	cpRC.Files[0].Path = "changed.mod"

	if d.Stats[StatRepoFilesChanged] != 2 {
		t.Errorf("original Stats mutated: %d", d.Stats[StatRepoFilesChanged])
	}
	if d.Anomalies[0].Code != "A1" {
		t.Errorf("original Anomalies mutated: %q", d.Anomalies[0].Code)
	}
	if d.AnomalyGlossary["A1"].Title != "Title" {
		t.Errorf("original AnomalyGlossary mutated: %q", d.AnomalyGlossary["A1"].Title)
	}
	if d.Metadata.Extra["branch"] != "main" {
		t.Errorf("original Metadata.Extra mutated: %v", d.Metadata.Extra["branch"])
	}
	if rc.Files[0].Path != "go.mod" {
		t.Errorf("original Changes mutated: %q", rc.Files[0].Path)
	}

	// Clone with nil Stats and non-Cloneable Changes.
	minimal := &Digest{Adapter: "custom", Changes: map[string]any{"k": "v"}}
	minClone := minimal.Clone()
	if minClone.Stats != nil {
		t.Errorf("expected nil Stats on minimal clone, got %v", minClone.Stats)
	}
	if minClone.AnomalyGlossary != nil || minClone.Metadata.Extra != nil {
		t.Errorf("expected nil glossary/extra on minimal clone")
	}
}

func TestDigestUnmarshalJSON(t *testing.T) {
	t.Run("invalid top-level JSON", func(t *testing.T) {
		var d Digest
		if err := json.Unmarshal([]byte(`{bad`), &d); err == nil {
			t.Fatal("expected error for invalid JSON")
		}
	})

	t.Run("null and missing changes", func(t *testing.T) {
		for _, payload := range []string{
			`{"schema_version":"1","adapter":"terraform","changes":null}`,
			`{"schema_version":"1","adapter":"terraform"}`,
		} {
			var d Digest
			if err := json.Unmarshal([]byte(payload), &d); err != nil {
				t.Fatalf("unexpected error for %s: %v", payload, err)
			}
			if d.Changes != nil {
				t.Fatalf("expected nil Changes, got %#v", d.Changes)
			}
		}
	})

	t.Run("terraform adapter and metadata fallback", func(t *testing.T) {
		payload := `{"schema_version":"1","metadata":{"adapter":"tf"},"changes":{"updates":[{"address":"aws_s3_bucket.b"}]}}`
		var d Digest
		if err := json.Unmarshal([]byte(payload), &d); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		tc := TerraformChangesFromDigest(&d)
		if tc == nil || len(tc.Updates) != 1 || tc.Updates[0].Address != "aws_s3_bucket.b" {
			t.Fatalf("unexpected TerraformChanges: %#v", d.Changes)
		}
		if tc.Creations.FreshModules == nil || tc.Moves == nil {
			t.Fatal("expected EnsureSlices to initialize nil slices")
		}
	})

	t.Run("kubernetes adapter", func(t *testing.T) {
		payload := `{"schema_version":"1","adapter":"k8s","changes":{"mode":"diff","created":[{"kind":"Deployment","name":"web"}]}}`
		var d Digest
		if err := json.Unmarshal([]byte(payload), &d); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		kc := KubernetesChangesFromDigest(&d)
		if kc == nil || kc.Mode != "diff" || len(kc.Created) != 1 || kc.Updated == nil {
			t.Fatalf("unexpected KubernetesChanges: %#v", d.Changes)
		}
	})

	t.Run("repo adapter", func(t *testing.T) {
		payload := `{"schema_version":"1","adapter":"repo","changes":{"files":[{"path":"README.md","status":"modified"}]}}`
		var d Digest
		if err := json.Unmarshal([]byte(payload), &d); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		rc := RepoChangesFromDigest(&d)
		if rc == nil || len(rc.Files) != 1 || rc.VersionChanges == nil {
			t.Fatalf("unexpected RepoChanges: %#v", d.Changes)
		}
	})

	t.Run("invalid typed changes", func(t *testing.T) {
		cases := []string{
			`{"adapter":"terraform","changes":{"updates":"not-an-array"}}`,
			`{"adapter":"kubernetes","changes":{"created":"not-an-array"}}`,
			`{"adapter":"repo","changes":{"files":"not-an-array"}}`,
		}
		for _, payload := range cases {
			var d Digest
			if err := json.Unmarshal([]byte(payload), &d); err == nil {
				t.Errorf("expected error for invalid typed changes: %s", payload)
			}
		}
	})

	t.Run("unknown or empty adapter falls back to generic", func(t *testing.T) {
		for _, payload := range []string{
			`{"adapter":"custom","changes":{"foo":"bar"}}`,
			`{"adapter":"","changes":{"foo":"bar"}}`,
		} {
			var d Digest
			if err := json.Unmarshal([]byte(payload), &d); err != nil {
				t.Fatalf("unexpected error for %s: %v", payload, err)
			}
			want := map[string]any{"foo": "bar"}
			if !reflect.DeepEqual(d.Changes, want) {
				t.Fatalf("Changes = %#v, want %#v", d.Changes, want)
			}
		}
	})
}
