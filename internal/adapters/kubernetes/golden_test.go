package kubernetes

import (
	"bytes"
	"crypto/sha256"
	"flag"
	"os"
	"path/filepath"
	"testing"

	"github.com/ardikabs/anydiff/internal/render"
)

var updateGolden = flag.Bool("update", false, "update golden files in testdata/k8s/golden")

func TestGoldenFixturesAndSHA256Determinism(t *testing.T) {
	goldenDir := "../../../testdata/k8s/golden"
	if *updateGolden {
		if err := os.MkdirAll(goldenDir, 0o755); err != nil {
			t.Fatalf("mkdir golden dir: %v", err)
		}
	}

	cases := []struct {
		name string
		run  func(t *testing.T) ([]byte, []byte, []byte, []byte, error)
	}{
		{
			name: "snapshot_risks",
			run: func(t *testing.T) ([]byte, []byte, []byte, []byte, error) {
				ms, err := ParseFile("../../../testdata/k8s/snapshot_risks.yaml")
				if err != nil {
					return nil, nil, nil, nil, err
				}
				d := runDigest(t, NewSnapshotInput(ms), testOpts{})
				jb, err := render.JSON(d)
				if err != nil {
					return nil, nil, nil, nil, err
				}
				mb, err := render.Markdown(d, Adapter{})
				if err != nil {
					return nil, nil, nil, nil, err
				}
				tb, err := render.Table(d, render.Options{})
				if err != nil {
					return nil, nil, nil, nil, err
				}
				sb, err := render.SARIF(d)
				if err != nil {
					return nil, nil, nil, nil, err
				}
				return jb, mb, tb, sb, nil
			},
		},
		{
			name: "diff_pair",
			run: func(t *testing.T) ([]byte, []byte, []byte, []byte, error) {
				baseMS, err := ParseFile("../../../testdata/k8s/diff_base.yaml")
				if err != nil {
					return nil, nil, nil, nil, err
				}
				headMS, err := ParseFile("../../../testdata/k8s/diff_head.yaml")
				if err != nil {
					return nil, nil, nil, nil, err
				}
				d := runDigest(t, NewDiffInput(baseMS, headMS), testOpts{})
				jb, err := render.JSON(d)
				if err != nil {
					return nil, nil, nil, nil, err
				}
				mb, err := render.Markdown(d, Adapter{})
				if err != nil {
					return nil, nil, nil, nil, err
				}
				tb, err := render.Table(d, render.Options{})
				if err != nil {
					return nil, nil, nil, nil, err
				}
				sb, err := render.SARIF(d)
				if err != nil {
					return nil, nil, nil, nil, err
				}
				return jb, mb, tb, sb, nil
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			j1, m1, t1, s1, err := tc.run(t)
			if err != nil {
				t.Fatalf("run 1: %v", err)
			}
			j2, m2, t2, s2, err := tc.run(t)
			if err != nil {
				t.Fatalf("run 2: %v", err)
			}
			if sha256.Sum256(j1) != sha256.Sum256(j2) {
				t.Fatalf("non-deterministic JSON output for %s", tc.name)
			}
			if sha256.Sum256(m1) != sha256.Sum256(m2) {
				t.Fatalf("non-deterministic Markdown output for %s", tc.name)
			}
			if !bytes.Equal(t1, t2) {
				t.Fatalf("non-deterministic table output for %s", tc.name)
			}
			if !bytes.Equal(s1, s2) {
				t.Fatalf("non-deterministic SARIF output for %s", tc.name)
			}

			jsonGoldenPath := filepath.Join(goldenDir, tc.name+".golden.json")
			mdGoldenPath := filepath.Join(goldenDir, tc.name+".golden.md")
			tableGoldenPath := filepath.Join(goldenDir, tc.name+".golden.table")
			sarifGoldenPath := filepath.Join(goldenDir, tc.name+".golden.sarif")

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
				t.Fatalf("JSON golden mismatch for %s\ngot:\n%s\nwant:\n%s", tc.name, string(j1), string(wantJSON))
			}

			wantMD, err := os.ReadFile(mdGoldenPath)
			if err != nil {
				t.Fatalf("read %s: %v (run go test -update to generate)", mdGoldenPath, err)
			}
			if !bytes.Equal(m1, wantMD) {
				t.Fatalf("Markdown golden mismatch for %s\ngot:\n%s\nwant:\n%s", tc.name, string(m1), string(wantMD))
			}

			wantTable, err := os.ReadFile(tableGoldenPath)
			if err != nil {
				t.Fatalf("read %s: %v (run go test -update to generate)", tableGoldenPath, err)
			}
			if !bytes.Equal(t1, wantTable) {
				t.Fatalf("table golden mismatch for %s\ngot:\n%s\nwant:\n%s", tc.name, string(t1), string(wantTable))
			}

			wantSARIF, err := os.ReadFile(sarifGoldenPath)
			if err != nil {
				t.Fatalf("read %s: %v (run go test -update to generate)", sarifGoldenPath, err)
			}
			if !bytes.Equal(s1, wantSARIF) {
				t.Fatalf("SARIF golden mismatch for %s\ngot:\n%s\nwant:\n%s", tc.name, string(s1), string(wantSARIF))
			}
		})
	}
}
