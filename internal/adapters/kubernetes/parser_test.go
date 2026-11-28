package kubernetes

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ardikabs/anydiff/pkg/model"
)

func TestParseMultiDocAndListExpansionAndNoiseStripping(t *testing.T) {
	yamlData := `
# comment before first doc
---
apiVersion: v1
kind: List
items:
  - apiVersion: v1
    kind: ConfigMap
    metadata:
      name: cfg-a
      namespace: prod
      resourceVersion: "42"
      uid: "abc"
      generation: 3
      creationTimestamp: "2026-01-01T00:00:00Z"
      managedFields:
        - manager: kubectl
    data:
      k: v
    status:
      ignored: true
  - apiVersion: apps/v1
    kind: Deployment
    metadata:
      name: worker
    spec:
      replicas: 1
---
# empty trailing doc
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: admins
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: cluster-admin
`
	ms, err := ParseReader(strings.NewReader(yamlData))
	if err != nil {
		t.Fatalf("ParseReader: %v", err)
	}
	if !strings.HasPrefix(ms.InputHash, "sha256:") {
		t.Fatalf("expected sha256 InputHash, got %q", ms.InputHash)
	}
	if len(ms.Resources) != 3 {
		t.Fatalf("expected 3 expanded resources, got %d", len(ms.Resources))
	}

	cm := ms.Resources[0]
	if cm.Address != "v1/ConfigMap/prod/cfg-a" {
		t.Fatalf("unexpected ConfigMap address: %q", cm.Address)
	}
	if _, hasStatus := cm.Object["status"]; hasStatus {
		t.Fatal("expected top-level status stripped")
	}
	meta := cm.Object["metadata"].(map[string]any)
	for _, noisy := range []string{"resourceVersion", "uid", "generation", "managedFields", "creationTimestamp"} {
		if _, exists := meta[noisy]; exists {
			t.Fatalf("expected noisy metadata.%s stripped", noisy)
		}
	}

	dep := ms.Resources[1]
	if dep.Namespace != "default" || dep.RawNamespace != "" || dep.Address != "apps/v1/Deployment/default/worker" {
		t.Fatalf("unexpected default namespace resolution: %+v", dep)
	}

	crb := ms.Resources[2]
	if !crb.IsClusterScoped || crb.Namespace != "" || crb.Address != "rbac.authorization.k8s.io/v1/ClusterRoleBinding/admins" {
		t.Fatalf("unexpected cluster-scoped resource: %+v", crb)
	}
}

func TestParseDirDeterministicOrderAndAPIVersionDiffMatch(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "b.yml"), []byte(`apiVersion: v1
kind: ConfigMap
metadata:
  name: second
  namespace: prod
data:
  a: "1"
`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "sub", "a.yaml"), []byte(`apiVersion: networking.k8s.io/v1beta1
kind: Ingress
metadata:
  name: edge
  namespace: prod
`), 0o644); err != nil {
		t.Fatal(err)
	}
	// Non-YAML files should be ignored cleanly.
	if err := os.WriteFile(filepath.Join(dir, "README.md"), []byte("# ignore"), 0o644); err != nil {
		t.Fatal(err)
	}

	ms1, err := ParsePath(dir)
	if err != nil {
		t.Fatalf("ParsePath dir: %v", err)
	}
	ms2, err := ParseDir(dir)
	if err != nil {
		t.Fatalf("ParseDir: %v", err)
	}
	if ms1.InputHash != ms2.InputHash {
		t.Fatalf("non-deterministic dir InputHash: %q vs %q", ms1.InputHash, ms2.InputHash)
	}
	if len(ms1.Resources) != 2 {
		t.Fatalf("expected 2 resources, got %d", len(ms1.Resources))
	}
	// "b.yml" comes before "sub/a.yaml" lexicographically.
	if ms1.Resources[0].Name != "second" || ms1.Resources[1].Name != "edge" {
		t.Fatalf("unexpected deterministic order: %s, %s", ms1.Resources[0].Name, ms1.Resources[1].Name)
	}

	// Verify API version upgrade within same group matches canonical key (group/kind, namespace, name).
	cur, err := ParseBytes([]byte(`apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: edge
  namespace: prod
`))
	if err != nil {
		t.Fatal(err)
	}
	baseIng := &ManifestSet{Resources: []*Resource{ms1.Resources[1]}, InputHash: "sha256:base"}
	digest, err := Analyze(NewDiffInput(baseIng, cur), Options{})
	if err != nil {
		t.Fatal(err)
	}
	kc := model.KubernetesChangesFromDigest(digest)
	if len(kc.Created) != 0 || len(kc.Deleted) != 0 || len(kc.Updated) != 1 {
		t.Fatalf("expected API version bump matched as update, got created=%d updated=%d deleted=%d",
			len(kc.Created), len(kc.Updated), len(kc.Deleted))
	}
}

func TestParseValidationErrors(t *testing.T) {
	if _, err := ParseBytes([]byte("   \n")); err == nil {
		t.Fatal("expected error for empty input")
	}
	if _, err := ParseBytes([]byte("kind: ConfigMap\nmetadata:\n  name: no-api\n")); err == nil {
		t.Fatal("expected error for missing apiVersion")
	}
	if _, err := ParseBytes([]byte("apiVersion: v1\nkind: ConfigMap\nmetadata:\n  namespace: prod\n")); err == nil {
		t.Fatal("expected error for missing metadata.name")
	}
	if _, err := ParseDir(t.TempDir()); err == nil {
		t.Fatal("expected error for directory with no YAML files")
	}
}
