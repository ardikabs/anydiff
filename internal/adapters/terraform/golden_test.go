package terraform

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

var updateGolden = flag.Bool("update", false, "update golden files in testdata/terraform/golden")

func TestGoldenFixturesAndSHA256Determinism(t *testing.T) {
	fixtures, err := filepath.Glob("../../../testdata/terraform/*.json")
	if err != nil {
		t.Fatalf("glob fixtures: %v", err)
	}
	sort.Strings(fixtures)
	if len(fixtures) != 10 {
		t.Fatalf("expected 10 synthetic fixtures in testdata/terraform/, got %d (%v)", len(fixtures), fixtures)
	}

	goldenDir := "../../../testdata/terraform/golden"
	if *updateGolden {
		if err := os.MkdirAll(goldenDir, 0o755); err != nil {
			t.Fatalf("mkdir golden dir: %v", err)
		}
	}

	for _, fixturePath := range fixtures {
		base := strings.TrimSuffix(filepath.Base(fixturePath), ".json")
		t.Run(base, func(t *testing.T) {
			runFormats := func() ([]byte, []byte, []byte, []byte) {
				plan, err := ParseFile(fixturePath)
				if err != nil {
					t.Fatalf("parse %s: %v", fixturePath, err)
				}
				digest := runDigest(t, plan, testOpts{})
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

func TestOpenTofuPlanFixture(t *testing.T) {
	plan, err := ParseFile("../../../testdata/terraform/opentofu_plan.json")
	if err != nil {
		t.Fatalf("parse opentofu plan: %v", err)
	}
	digest := runDigest(t, plan, testOpts{})
	tc := model.TerraformChangesFromDigest(digest)
	if digest.Stats[model.StatTotalEvaluated] != 3 ||
		digest.Stats[model.StatCreate] != 1 ||
		digest.Stats[model.StatUpdate] != 1 ||
		digest.Stats[model.StatForget] != 1 {
		t.Fatalf("unexpected OpenTofu stats (expected ephemeral/data skipped): %+v", digest.Stats)
	}
	if len(tc.Creations.FreshModules) != 1 || tc.Creations.FreshModules[0].ModuleAddress != "module.k8s" {
		t.Fatalf("expected module.k8s fresh module, got %+v", tc.Creations.FreshModules)
	}
	if len(tc.Updates) != 1 || tc.Updates[0].Diff["assume_role_policy"].JSONDiff == nil {
		t.Fatalf("expected IAM assume_role_policy json_diff, got %+v", tc.Updates)
	}
	if len(tc.Destructions.Forgets) != 1 {
		t.Fatalf("expected 1 forget entry, got %+v", tc.Destructions.Forgets)
	}
}
