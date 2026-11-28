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
		run  func() ([]byte, []byte, error)
	}{
		{
			name: "snapshot_risks",
			run: func() ([]byte, []byte, error) {
				ms, err := ParseFile("../../../testdata/k8s/snapshot_risks.yaml")
				if err != nil {
					return nil, nil, err
				}
				d, err := Analyze(NewSnapshotInput(ms), Options{})
				if err != nil {
					return nil, nil, err
				}
				jb, err := render.JSON(d)
				if err != nil {
					return nil, nil, err
				}
				mb, err := render.Markdown(d, Adapter{})
				if err != nil {
					return nil, nil, err
				}
				return jb, mb, nil
			},
		},
		{
			name: "diff_pair",
			run: func() ([]byte, []byte, error) {
				baseMS, err := ParseFile("../../../testdata/k8s/diff_base.yaml")
				if err != nil {
					return nil, nil, err
				}
				headMS, err := ParseFile("../../../testdata/k8s/diff_head.yaml")
				if err != nil {
					return nil, nil, err
				}
				d, err := Analyze(NewDiffInput(baseMS, headMS), Options{})
				if err != nil {
					return nil, nil, err
				}
				jb, err := render.JSON(d)
				if err != nil {
					return nil, nil, err
				}
				mb, err := render.Markdown(d, Adapter{})
				if err != nil {
					return nil, nil, err
				}
				return jb, mb, nil
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			j1, m1, err := tc.run()
			if err != nil {
				t.Fatalf("run 1: %v", err)
			}
			j2, m2, err := tc.run()
			if err != nil {
				t.Fatalf("run 2: %v", err)
			}
			if sha256.Sum256(j1) != sha256.Sum256(j2) {
				t.Fatalf("non-deterministic JSON output for %s", tc.name)
			}
			if sha256.Sum256(m1) != sha256.Sum256(m2) {
				t.Fatalf("non-deterministic Markdown output for %s", tc.name)
			}

			jsonGoldenPath := filepath.Join(goldenDir, tc.name+".golden.json")
			mdGoldenPath := filepath.Join(goldenDir, tc.name+".golden.md")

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
				t.Fatalf("JSON golden mismatch for %s\ngot:\n%s\nwant:\n%s", tc.name, string(j1), string(wantJSON))
			}

			wantMD, err := os.ReadFile(mdGoldenPath)
			if err != nil {
				t.Fatalf("read %s: %v (run go test -update to generate)", mdGoldenPath, err)
			}
			if !bytes.Equal(m1, wantMD) {
				t.Fatalf("Markdown golden mismatch for %s\ngot:\n%s\nwant:\n%s", tc.name, string(m1), string(wantMD))
			}
		})
	}
}
