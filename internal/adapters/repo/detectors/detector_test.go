package detectors

import (
	"reflect"
	"testing"

	"github.com/ardikabs/anydiff/internal/detector"
	"github.com/ardikabs/anydiff/pkg/config"
	"github.com/ardikabs/anydiff/pkg/model"
)

func TestDefaultRegistryOrderAndGlossaryCoverage(t *testing.T) {
	reg := DefaultRegistry()

	wantOrder := []string{
		"possible_secret_added",
		"major_version_bump",
		"version_downgrade",
		"sensitive_file_modified",
		"version_drift",
		"unpinned_dependency",
		"lockfile_only_change",
	}

	gotOrder := make([]string, 0, len(reg.Detectors()))
	for _, d := range reg.Detectors() {
		gotOrder = append(gotOrder, d.Name())
	}
	if !reflect.DeepEqual(gotOrder, wantOrder) {
		t.Fatalf("detector registration order mismatch:\ngot:  %v\nwant: %v", gotOrder, wantOrder)
	}

	wantCodes := []string{
		model.AnomalyRepoPossibleSecretAdded,
		model.AnomalyRepoMajorVersionBump,
		model.AnomalyRepoVersionDowngrade,
		model.AnomalyRepoSensitiveFileModified,
		model.AnomalyRepoVersionDrift,
		model.AnomalyRepoUnpinnedDependency,
		model.AnomalyRepoLockfileOnlyChange,
	}

	glossary := reg.Glossary()
	if len(glossary) != len(wantCodes) {
		t.Fatalf("expected %d glossary entries, got %d (%+v)", len(wantCodes), len(glossary), glossary)
	}
	for _, code := range wantCodes {
		desc, ok := glossary[code]
		if !ok {
			t.Fatalf("missing glossary descriptor for %s", code)
		}
		if desc.Code != code || desc.Title == "" || desc.Description == "" ||
			desc.DefaultSeverity == "" || desc.Recommendation == "" || desc.Source != "builtin" {
			t.Fatalf("incomplete descriptor for %s: %+v", code, desc)
		}
	}
}

func TestCompareVersionBumpAndSemverHelpers(t *testing.T) {
	cases := []struct {
		from string
		to   string
		want string
	}{
		{"v1.2.3", "v2.0.0", "major"},
		{"^1.2.3", "^2.0.0", "major"},
		{"~> 4.0", "~> 5.0", "major"},
		{"1.24", "1.26", "minor"},
		{"~1.2.3", "~1.3.0", "minor"},
		{"1.2.3", "1.2.4", "patch"},
		{"1.2.3-rc1", "1.2.3", "patch"},
		{"v2.0.0", "v1.9.9", "downgrade"},
		{"1.26", "1.24", "downgrade"},
		{">= 1.6.0", ">= 1.5.0", "downgrade"},
		{"", "v1.0.0", "added"},
		{"v1.0.0", "", "removed"},
		{"3.19", "latest", "unpinned"},
		{"", "main", "unpinned"},
		{"v4", "master", "unpinned"},
		{"1.0.0", "*", "unpinned"},
		{"", "untagged", "unpinned"},
		{"sha256:aaa", "sha256:bbb", "changed"},
		{"1.24-alpine", "1.24-bookworm", "changed"},
		{"v1.2.3", "v1.2.3", ""},
	}
	for _, tc := range cases {
		if got := CompareVersionBump(tc.from, tc.to); got != tc.want {
			t.Errorf("CompareVersionBump(%q, %q) = %q, want %q", tc.from, tc.to, got, tc.want)
		}
	}
}

func TestIndividualDetectorsInIsolation(t *testing.T) {
	cfg := config.Default()

	t.Run("PossibleSecretAdded ignores removed-only secrets", func(t *testing.T) {
		d := model.NewRepoDigest()
		rc := model.RepoChangesFromDigest(d)
		rc.Files = []model.RepoFileChange{
			{Path: "config/app.env", Status: "added", Category: "other", RiskTier: model.RiskTierStandard},
		}
		ctx := &detector.DetectContext{
			Adapter: model.AdapterRepo,
			Config:  cfg,
			Digest:  d,
			AdapterData: &DetectData{
				RedactedSecrets: []RedactedSecretInfo{
					{File: "config/app.env", Pattern: "aws_access_key", LineNumber: 2, Added: true},
					{File: "config/old.env", Pattern: "github_token", LineNumber: 5, Added: false},
				},
			},
		}
		anoms, err := (PossibleSecretAddedDetector{}).Detect(ctx)
		if err != nil || len(anoms) != 1 {
			t.Fatalf("expected 1 added secret anomaly, got anoms=%+v err=%v", anoms, err)
		}
		if anoms[0].Severity != model.SeverityCritical || anoms[0].Address != "config/app.env" {
			t.Fatalf("unexpected secret anomaly: %+v", anoms[0])
		}
	})

	t.Run("MajorVersionBump and VersionDowngrade", func(t *testing.T) {
		d := model.NewRepoDigest()
		rc := model.RepoChangesFromDigest(d)
		rc.VersionChanges = []model.RepoVersionChange{
			{File: "go.mod", Ecosystem: "go", Component: "github.com/a/b", FromVersion: "v1.0.0", ToVersion: "v2.0.0", BumpType: "major", Direct: true},
			{File: "go.mod", Ecosystem: "go", Component: "github.com/c/d", FromVersion: "v1.0.0", ToVersion: "v2.0.0", BumpType: "major", Direct: false},
			{File: "Chart.yaml", Ecosystem: "helm", Component: "postgresql", FromVersion: "13.0.0", ToVersion: "12.5.0", BumpType: "downgrade", Direct: true},
		}
		ctx := &detector.DetectContext{Adapter: model.AdapterRepo, Config: cfg, Digest: d}

		maj, err := (MajorVersionBumpDetector{}).Detect(ctx)
		if err != nil || len(maj) != 1 || maj[0].Address != "go.mod" {
			t.Fatalf("expected 1 direct major bump, got %+v err=%v", maj, err)
		}
		down, err := (VersionDowngradeDetector{}).Detect(ctx)
		if err != nil || len(down) != 1 || down[0].Address != "Chart.yaml" {
			t.Fatalf("expected 1 downgrade, got %+v err=%v", down, err)
		}
	})

	t.Run("SensitiveFileModified", func(t *testing.T) {
		d := model.NewRepoDigest()
		rc := model.RepoChangesFromDigest(d)
		rc.Files = []model.RepoFileChange{
			{Path: ".github/workflows/ci.yml", Status: "modified", Category: "ci", RiskTier: model.RiskTierSecurity, Additions: 3, Deletions: 1},
			{Path: "README.md", Status: "modified", Category: "docs", RiskTier: model.RiskTierStandard, Additions: 1},
		}
		ctx := &detector.DetectContext{Adapter: model.AdapterRepo, Config: cfg, Digest: d}
		anoms, err := (SensitiveFileModifiedDetector{}).Detect(ctx)
		if err != nil || len(anoms) != 1 || anoms[0].Address != ".github/workflows/ci.yml" || anoms[0].Severity != model.SeverityHigh {
			t.Fatalf("unexpected sensitive file anomalies: %+v err=%v", anoms, err)
		}
	})

	t.Run("VersionDrift across ecosystems and compatible equivalence", func(t *testing.T) {
		d := model.NewRepoDigest()
		rc := model.RepoChangesFromDigest(d)
		rc.VersionChanges = []model.RepoVersionChange{
			{File: "go.mod", Ecosystem: "go", Component: "go", ToVersion: "1.26", BumpType: "minor", Direct: true},
			{File: "Dockerfile", Ecosystem: "docker", Component: "golang", ToVersion: "1.24-alpine", BumpType: "minor", Direct: true},
			{File: ".github/workflows/ci.yml", Ecosystem: "github-actions", Component: "go", ToVersion: "1.23", BumpType: "minor", Direct: true},
			// Compatible node versions across files should NOT drift.
			{File: "Dockerfile", Ecosystem: "docker", Component: "node", ToVersion: "20-slim", BumpType: "added", Direct: true},
			{File: ".github/workflows/ci.yml", Ecosystem: "github-actions", Component: "node", ToVersion: "20", BumpType: "added", Direct: true},
		}
		ctx := &detector.DetectContext{Adapter: model.AdapterRepo, Config: cfg, Digest: d}
		anoms, err := (VersionDriftDetector{}).Detect(ctx)
		if err != nil || len(anoms) != 1 || anoms[0].Address != "go" || anoms[0].Severity != model.SeverityMedium {
			t.Fatalf("expected strictly 1 version drift anomaly for go, got %+v err=%v", anoms, err)
		}
	})

	t.Run("UnpinnedDependency and LockfileOnlyChange", func(t *testing.T) {
		d := model.NewRepoDigest()
		rc := model.RepoChangesFromDigest(d)
		rc.VersionChanges = []model.RepoVersionChange{
			{File: "Dockerfile", Ecosystem: "docker", Component: "alpine", ToVersion: "latest", BumpType: "unpinned", Direct: true},
		}
		rc.LockfileSummaries = []model.RepoLockfileSummary{
			{Path: "go.sum", Ecosystem: "go", Additions: 10, Deletions: 2, HasMatchingManifest: true},
			{Path: "package-lock.json", Ecosystem: "npm", Additions: 20, Deletions: 5, HasMatchingManifest: false},
		}
		ctx := &detector.DetectContext{Adapter: model.AdapterRepo, Config: cfg, Digest: d}

		unpinned, err := (UnpinnedDependencyDetector{}).Detect(ctx)
		if err != nil || len(unpinned) != 1 || unpinned[0].Address != "Dockerfile" {
			t.Fatalf("unexpected unpinned anomalies: %+v err=%v", unpinned, err)
		}
		lockOnly, err := (LockfileOnlyChangeDetector{}).Detect(ctx)
		if err != nil || len(lockOnly) != 1 || lockOnly[0].Address != "package-lock.json" {
			t.Fatalf("unexpected lockfile-only anomalies: %+v err=%v", lockOnly, err)
		}
	})
}
