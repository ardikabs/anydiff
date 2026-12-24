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
			runFormats := func() ([]byte, []byte, []byte, []byte) {
				diff, err := ParseFile(fixturePath)
				if err != nil {
					t.Fatalf("parse %s: %v", fixturePath, err)
				}
				digest := runDigest(t, diff, testOpts{})
				jBytes, err := render.JSON(digest)
				if err != nil {
					t.Fatalf("render json %s: %v", fixturePath, err)
				}
				mBytes, err := render.Markdown(digest, Adapter{})
				if err != nil {
					t.Fatalf("render markdown %s: %v", fixturePath, err)
				}
				tBytes, err := render.Table(digest, render.Options{})
				if err != nil {
					t.Fatalf("render table %s: %v", fixturePath, err)
				}
				sBytes, err := render.SARIF(digest)
				if err != nil {
					t.Fatalf("render sarif %s: %v", fixturePath, err)
				}
				return jBytes, mBytes, tBytes, sBytes
			}

			j1, m1, t1, s1 := runFormats()
			j2, m2, t2, s2 := runFormats()
			if sha256.Sum256(j1) != sha256.Sum256(j2) {
				t.Fatalf("non-deterministic JSON output for %s", base)
			}
			if sha256.Sum256(m1) != sha256.Sum256(m2) {
				t.Fatalf("non-deterministic Markdown output for %s", base)
			}
			if !bytes.Equal(t1, t2) {
				t.Fatalf("non-deterministic table output for %s", base)
			}
			if !bytes.Equal(s1, s2) {
				t.Fatalf("non-deterministic SARIF output for %s", base)
			}

			jsonGoldenPath := filepath.Join(goldenDir, base+".golden.json")
			mdGoldenPath := filepath.Join(goldenDir, base+".golden.md")
			tableGoldenPath := filepath.Join(goldenDir, base+".golden.table")
			sarifGoldenPath := filepath.Join(goldenDir, base+".golden.sarif")

			if *updateGolden {
				if err := os.WriteFile(jsonGoldenPath, j1, 0o644); err != nil {
					t.Fatalf("write %s: %v", jsonGoldenPath, err)
				}
				if err := os.WriteFile(mdGoldenPath, m1, 0o644); err != nil {
					t.Fatalf("write %s: %v", mdGoldenPath, err)
				}
				if err := os.WriteFile(tableGoldenPath, t1, 0o644); err != nil {
					t.Fatalf("write %s: %v", tableGoldenPath, err)
				}
				if err := os.WriteFile(sarifGoldenPath, s1, 0o644); err != nil {
					t.Fatalf("write %s: %v", sarifGoldenPath, err)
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

			wantTable, err := os.ReadFile(tableGoldenPath)
			if err != nil {
				t.Fatalf("read %s: %v (run go test -update to generate)", tableGoldenPath, err)
			}
			if !bytes.Equal(t1, wantTable) {
				t.Fatalf("table golden mismatch for %s\ngot:\n%s\nwant:\n%s", base, string(t1), string(wantTable))
			}

			wantSARIF, err := os.ReadFile(sarifGoldenPath)
			if err != nil {
				t.Fatalf("read %s: %v (run go test -update to generate)", sarifGoldenPath, err)
			}
			if !bytes.Equal(s1, wantSARIF) {
				t.Fatalf("SARIF golden mismatch for %s\ngot:\n%s\nwant:\n%s", base, string(s1), string(wantSARIF))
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
	dig1 := runDigest(t, d1, testOpts{})
	for _, a := range dig1.Anomalies {
		seenCodes[a.Code] = true
	}

	d2, err := ParseFile("../../../testdata/repo/secret_and_collapsing.diff")
	if err != nil {
		t.Fatalf("parse secret fixture: %v", err)
	}
	dig2 := runDigest(t, d2, testOpts{})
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
	s2, _ := render.SARIF(dig2)
	for _, leak := range []string{"AKIACANARY0123456789", "BEGIN RSA PRIVATE KEY", "CANARYPRIVATEKEYBODY"} {
		if strings.Contains(string(j2), leak) || strings.Contains(string(m2), leak) || strings.Contains(string(s2), leak) {
			t.Fatalf("secret %q leaked in fixture output", leak)
		}
	}
}
