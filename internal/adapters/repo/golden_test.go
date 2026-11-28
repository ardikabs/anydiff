package repo

import (
	"bytes"
	"crypto/sha256"
	"flag"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/ardikabs/anydiff/internal/render"
	"github.com/ardikabs/anydiff/pkg/model"
)

var updateGolden = flag.Bool("update", false, "update golden files in testdata/repo/golden")

func TestGoldenFixturesAndSHA256Determinism(t *testing.T) {
	fixtures, err := filepath.Glob("../../../testdata/repo/*.diff")
	if err != nil {
		t.Fatalf("glob fixtures: %v", err)
	}
	sort.Strings(fixtures)
	if len(fixtures) != 2 {
		t.Fatalf("expected 2 synthetic fixtures in testdata/repo/, got %d (%v)", len(fixtures), fixtures)
	}

	goldenDir := "../../../testdata/repo/golden"
	if *updateGolden {
		if err := os.MkdirAll(goldenDir, 0o755); err != nil {
			t.Fatalf("mkdir golden dir: %v", err)
		}
	}

	for _, fixturePath := range fixtures {
		base := strings.TrimSuffix(filepath.Base(fixturePath), ".diff")
		t.Run(base, func(t *testing.T) {
			runFormats := func() ([]byte, []byte) {
				diff, err := ParseFile(fixturePath)
				if err != nil {
					t.Fatalf("parse %s: %v", fixturePath, err)
				}
				digest, err := Analyze(diff, Options{})
				if err != nil {
					t.Fatalf("analyze %s: %v", fixturePath, err)
				}
				jBytes, err := render.JSON(digest)
				if err != nil {
					t.Fatalf("render json %s: %v", fixturePath, err)
				}
				mBytes, err := render.Markdown(digest, Adapter{})
				if err != nil {
					t.Fatalf("render markdown %s: %v", fixturePath, err)
				}
				return jBytes, mBytes
			}

			j1, m1 := runFormats()
			j2, m2 := runFormats()
			if sha256.Sum256(j1) != sha256.Sum256(j2) {
				t.Fatalf("non-deterministic JSON output for %s", base)
			}
			if sha256.Sum256(m1) != sha256.Sum256(m2) {
				t.Fatalf("non-deterministic Markdown output for %s", base)
			}

			jsonGoldenPath := filepath.Join(goldenDir, base+".golden.json")
			mdGoldenPath := filepath.Join(goldenDir, base+".golden.md")

			if *updateGolden {
				if err := os.WriteFile(jsonGoldenPath, j1, 0o644); err != nil {
					t.Fatalf("write %s: %v", jsonGoldenPath, err)
				}
				if err := os.WriteFile(mdGoldenPath, m1, 0o644); err != nil {
					t.Fatalf("write %s: %v", mdGoldenPath, err)
				}
				return
			}

			wantJSON, err := os.ReadFile(jsonGoldenPath)
			if err != nil {
				t.Fatalf("read %s: %v (run go test -update to generate)", jsonGoldenPath, err)
			}
			if !bytes.Equal(j1, wantJSON) {
				t.Fatalf("JSON golden mismatch for %s\ngot:\n%s\nwant:\n%s", base, string(j1), string(wantJSON))
			}

			wantMD, err := os.ReadFile(mdGoldenPath)
			if err != nil {
				t.Fatalf("read %s: %v (run go test -update to generate)", mdGoldenPath, err)
			}
			if !bytes.Equal(m1, wantMD) {
				t.Fatalf("Markdown golden mismatch for %s\ngot:\n%s\nwant:\n%s", base, string(m1), string(wantMD))
			}
		})
	}
}

func TestFixturesTriggerAllSevenDetectorsAndCollapsing(t *testing.T) {
	seenCodes := make(map[string]bool)

	d1, err := ParseFile("../../../testdata/repo/version_drift_and_major.diff")
	if err != nil {
		t.Fatalf("parse drift fixture: %v", err)
	}
	dig1, err := Analyze(d1, Options{})
	if err != nil {
		t.Fatalf("analyze drift fixture: %v", err)
	}
	for _, a := range dig1.Anomalies {
		seenCodes[a.Code] = true
	}

	d2, err := ParseFile("../../../testdata/repo/secret_and_collapsing.diff")
	if err != nil {
		t.Fatalf("parse secret fixture: %v", err)
	}
	dig2, err := Analyze(d2, Options{})
	if err != nil {
		t.Fatalf("analyze secret fixture: %v", err)
	}
	for _, a := range dig2.Anomalies {
		seenCodes[a.Code] = true
	}

	all7 := []string{
		model.AnomalyRepoMajorVersionBump,
		model.AnomalyRepoVersionDowngrade,
		model.AnomalyRepoVersionDrift,
		model.AnomalyRepoUnpinnedDependency,
		model.AnomalyRepoLockfileOnlyChange,
		model.AnomalyRepoSensitiveFileModified,
		model.AnomalyRepoPossibleSecretAdded,
	}
	for _, code := range all7 {
		if !seenCodes[code] {
			t.Errorf("expected anomaly code %s to trigger across fixtures; seen=%+v", code, seenCodes)
		}
	}

	// Verify 6 docs files collapsed into 1 collapsed group in secret_and_collapsing.diff.
	rc2 := model.RepoChangesFromDigest(dig2)
	var collapsedCount int
	for _, f := range rc2.Files {
		if f.Collapsed {
			collapsedCount++
			if f.Count != 6 || f.Path != "docs" || f.Category != "docs" || len(f.SamplePaths) != 2 {
				t.Fatalf("unexpected collapsed docs entry: %+v", f)
			}
		}
	}
	if collapsedCount != 1 {
		t.Fatalf("expected 1 collapsed docs group, got %d (%+v)", collapsedCount, rc2.Files)
	}

	// Verify zero raw secrets in rendered outputs of secret_and_collapsing.diff.
	j2, _ := render.JSON(dig2)
	m2, _ := render.Markdown(dig2, Adapter{})
	for _, leak := range []string{"AKIACANARY0123456789", "BEGIN RSA PRIVATE KEY", "CANARYPRIVATEKEYBODY"} {
		if strings.Contains(string(j2), leak) || strings.Contains(string(m2), leak) {
			t.Fatalf("secret %q leaked in fixture output", leak)
		}
	}
}
