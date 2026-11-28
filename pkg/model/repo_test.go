package model

import "testing"

func TestRepoConstructorsAndHelpers(t *testing.T) {
	d := NewRepoDigest()
	if d.Adapter != AdapterRepo {
		t.Fatalf("Adapter = %q, want %q", d.Adapter, AdapterRepo)
	}
	if _, ok := d.Stats[StatRepoFilesChanged]; !ok {
		t.Fatalf("expected initialized stats map, got %v", d.Stats)
	}
	rc := RepoChangesFromDigest(d)
	if rc == nil {
		t.Fatal("expected non-nil *RepoChanges")
	}

	if RepoChangesFromDigest(nil) != nil {
		t.Error("expected nil for nil Digest")
	}
	if RepoChangesFromDigest(&Digest{}) != nil {
		t.Error("expected nil for Digest with nil Changes")
	}
	if RepoChangesFromDigest(&Digest{Changes: NewTerraformChanges()}) != nil {
		t.Error("expected nil for wrong Changes type")
	}

	var nilRC *RepoChanges
	nilRC.EnsureSlices()

	empty := &RepoChanges{}
	empty.EnsureSlices()
	if empty.Files == nil || empty.VersionChanges == nil || empty.LockfileSummaries == nil {
		t.Fatal("expected EnsureSlices to initialize all slices")
	}
}

func TestRepoChangesClone(t *testing.T) {
	var nilRC *RepoChanges
	if nilRC.Clone() != nil {
		t.Fatal("expected nil clone for nil RepoChanges")
	}

	orig := &RepoChanges{
		Files: []RepoFileChange{
			{Path: "src/a.go", SamplePaths: []string{"src/a.go", "src/b.go"}},
			{Path: "go.mod"},
		},
		VersionChanges:    []RepoVersionChange{{File: "go.mod", Component: "x", FromVersion: "1.0.0", ToVersion: "2.0.0"}},
		LockfileSummaries: []RepoLockfileSummary{{Path: "go.sum", Ecosystem: "go"}},
	}

	cp, ok := orig.Clone().(*RepoChanges)
	if !ok || cp == nil {
		t.Fatalf("expected *RepoChanges clone, got %T", orig.Clone())
	}

	cp.Files[0].SamplePaths[0] = "mutated"
	cp.VersionChanges[0].Component = "mutated"
	cp.LockfileSummaries[0].Path = "mutated"

	if orig.Files[0].SamplePaths[0] != "src/a.go" ||
		orig.VersionChanges[0].Component != "x" ||
		orig.LockfileSummaries[0].Path != "go.sum" {
		t.Fatal("mutating cloned RepoChanges affected original")
	}
}

func TestRepoChangesSort(t *testing.T) {
	var nilRC *RepoChanges
	nilRC.Sort()

	rc := &RepoChanges{
		Files: []RepoFileChange{
			{RiskTier: RiskTierStandard, Path: "b.go", Status: "modified", OldPath: ""},
			{RiskTier: RiskTierStandard, Path: "a.go", Status: "renamed", OldPath: "z.go"},
			{RiskTier: RiskTierStandard, Path: "a.go", Status: "renamed", OldPath: "m.go"},
			{RiskTier: RiskTierStandard, Path: "a.go", Status: "added", OldPath: ""},
			{RiskTier: RiskTierSecurity, Path: "z.yml", Status: "modified"},
		},
		VersionChanges: []RepoVersionChange{
			{File: "package.json", Ecosystem: "npm", Component: "react", BumpType: "minor", FromVersion: "18.1.0", ToVersion: "18.3.0"},
			{File: "package.json", Ecosystem: "npm", Component: "react", BumpType: "minor", FromVersion: "18.1.0", ToVersion: "18.2.0"},
			{File: "package.json", Ecosystem: "npm", Component: "react", BumpType: "minor", FromVersion: "18.0.0", ToVersion: "18.2.0"},
			{File: "package.json", Ecosystem: "npm", Component: "react", BumpType: "major", FromVersion: "17.0.0", ToVersion: "18.0.0"},
			{File: "package.json", Ecosystem: "npm", Component: "axios", BumpType: "patch", FromVersion: "1.0.0", ToVersion: "1.0.1"},
			{File: "package.json", Ecosystem: "docker", Component: "node", BumpType: "minor", FromVersion: "20.0", ToVersion: "20.1"},
			{File: "Dockerfile", Ecosystem: "docker", Component: "alpine", BumpType: "minor", FromVersion: "3.18", ToVersion: "3.19"},
		},
		LockfileSummaries: []RepoLockfileSummary{
			{Path: "yarn.lock", Ecosystem: "npm"},
			{Path: "go.sum", Ecosystem: "go-alt"},
			{Path: "go.sum", Ecosystem: "go"},
		},
	}

	rc.Sort()

	if rc.Files[0].RiskTier != RiskTierSecurity ||
		rc.Files[1].Status != "added" ||
		rc.Files[2].OldPath != "m.go" ||
		rc.Files[3].OldPath != "z.go" ||
		rc.Files[4].Path != "b.go" {
		t.Errorf("unexpected Files order: %+v", rc.Files)
	}

	if rc.VersionChanges[0].File != "Dockerfile" ||
		rc.VersionChanges[1].Ecosystem != "docker" ||
		rc.VersionChanges[2].Component != "axios" ||
		rc.VersionChanges[3].BumpType != "major" ||
		rc.VersionChanges[4].FromVersion != "18.0.0" ||
		rc.VersionChanges[5].ToVersion != "18.2.0" ||
		rc.VersionChanges[6].ToVersion != "18.3.0" {
		t.Errorf("unexpected VersionChanges order: %+v", rc.VersionChanges)
	}

	if rc.LockfileSummaries[0].Path != "go.sum" || rc.LockfileSummaries[0].Ecosystem != "go" ||
		rc.LockfileSummaries[1].Ecosystem != "go-alt" ||
		rc.LockfileSummaries[2].Path != "yarn.lock" {
		t.Errorf("unexpected LockfileSummaries order: %+v", rc.LockfileSummaries)
	}
}
