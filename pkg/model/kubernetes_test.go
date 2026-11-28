package model

import (
	"testing"
)

func TestKubernetesConstructorsAndHelpers(t *testing.T) {
	kcDefault := NewKubernetesChanges("")
	if kcDefault.Mode != K8sModeSnapshot {
		t.Fatalf("default Mode = %q, want %q", kcDefault.Mode, K8sModeSnapshot)
	}
	if kcDefault.Created == nil || kcDefault.Updated == nil || kcDefault.Deleted == nil || kcDefault.Inspected == nil {
		t.Fatal("expected initialized empty slices")
	}

	d := NewKubernetesDigest(K8sModeDiff)
	if d.Adapter != AdapterKubernetes {
		t.Fatalf("Adapter = %q, want %q", d.Adapter, AdapterKubernetes)
	}
	if _, ok := d.Stats[K8sStatTotalEvaluated]; !ok {
		t.Fatalf("expected initialized stats map, got %v", d.Stats)
	}
	kc := KubernetesChangesFromDigest(d)
	if kc == nil || kc.Mode != K8sModeDiff {
		t.Fatalf("unexpected KubernetesChanges: %+v", kc)
	}

	if KubernetesChangesFromDigest(nil) != nil {
		t.Error("expected nil for nil Digest")
	}
	if KubernetesChangesFromDigest(&Digest{}) != nil {
		t.Error("expected nil for Digest with nil Changes")
	}
	if KubernetesChangesFromDigest(&Digest{Changes: NewRepoChanges()}) != nil {
		t.Error("expected nil for wrong Changes type")
	}

	var nilKC *KubernetesChanges
	nilKC.EnsureSlices()

	empty := &KubernetesChanges{}
	empty.EnsureSlices()
	if empty.Created == nil || empty.Updated == nil || empty.Deleted == nil || empty.Inspected == nil {
		t.Fatal("expected EnsureSlices to initialize all slices")
	}
}

func TestKubernetesChangesClone(t *testing.T) {
	var nilKC *KubernetesChanges
	if nilKC.Clone() != nil {
		t.Fatal("expected nil clone for nil KubernetesChanges")
	}
	if cloneAnyMap(nil) != nil {
		t.Fatal("expected nil for cloneAnyMap(nil)")
	}

	vc := true
	orig := &KubernetesChanges{
		Mode: K8sModeDiff,
		Created: []K8sResourceEntry{{
			Address:         "prod/Deployment/web",
			Kind:            "Deployment",
			SampleAddresses: []string{"prod/Deployment/web-1"},
			KeyAttributes: map[string]any{
				"replicas": 3,
				"labels":   map[string]any{"app": "web"},
				"images":   []string{"nginx:1.25"},
				"ports":    []any{map[string]any{"port": 80}, "http"},
			},
		}},
		Updated: []K8sUpdateEntry{{
			Address:         "prod/Deployment/api",
			ChangedKeys:     []string{"spec.replicas"},
			SampleAddresses: []string{"prod/Deployment/api"},
			Diff: map[string]AttrDiff{
				"spec.replicas": {Before: 2, After: 4, Redacted: true, ValueChanged: &vc},
			},
		}},
		Deleted:   []K8sResourceEntry{{Address: "prod/Service/old"}},
		Inspected: []K8sResourceEntry{{Address: "prod/ConfigMap/cfg"}},
	}

	cp, ok := orig.Clone().(*KubernetesChanges)
	if !ok || cp == nil {
		t.Fatalf("expected *KubernetesChanges clone, got %T", orig.Clone())
	}

	// Mutate nested structures on clone.
	cp.Created[0].SampleAddresses[0] = "mutated"
	cp.Created[0].KeyAttributes["labels"].(map[string]any)["app"] = "mutated"
	cp.Created[0].KeyAttributes["images"].([]string)[0] = "mutated"
	cp.Created[0].KeyAttributes["ports"].([]any)[0].(map[string]any)["port"] = 9999
	cp.Updated[0].ChangedKeys[0] = "mutated"
	cp.Updated[0].SampleAddresses[0] = "mutated"
	*cp.Updated[0].Diff["spec.replicas"].ValueChanged = false
	cp.Deleted[0].Address = "mutated"
	cp.Inspected[0].Address = "mutated"

	if orig.Created[0].SampleAddresses[0] != "prod/Deployment/web-1" ||
		orig.Created[0].KeyAttributes["labels"].(map[string]any)["app"] != "web" ||
		orig.Created[0].KeyAttributes["images"].([]string)[0] != "nginx:1.25" ||
		orig.Created[0].KeyAttributes["ports"].([]any)[0].(map[string]any)["port"] != 80 ||
		orig.Updated[0].ChangedKeys[0] != "spec.replicas" ||
		orig.Updated[0].SampleAddresses[0] != "prod/Deployment/api" ||
		!*orig.Updated[0].Diff["spec.replicas"].ValueChanged ||
		orig.Deleted[0].Address != "prod/Service/old" ||
		orig.Inspected[0].Address != "prod/ConfigMap/cfg" {
		t.Fatal("mutating cloned KubernetesChanges affected original")
	}
}

func TestKubernetesChangesSort(t *testing.T) {
	var nilKC *KubernetesChanges
	nilKC.Sort()

	kc := &KubernetesChanges{
		Mode: K8sModeDiff,
		Created: []K8sResourceEntry{
			{RiskTier: RiskTierStandard, Address: "", Kind: "ConfigMap", Namespace: "b", APIVersion: "v1", SampleAddresses: []string{"z"}},
			{RiskTier: RiskTierStandard, Address: "", Kind: "ConfigMap", Namespace: "b", APIVersion: "v1", SampleAddresses: []string{"a"}},
			{RiskTier: RiskTierStandard, Address: "", Kind: "ConfigMap", Namespace: "b", APIVersion: "v1"},
			{RiskTier: RiskTierStandard, Address: "", Kind: "ConfigMap", Namespace: "b", APIVersion: "apps/v1"},
			{RiskTier: RiskTierStandard, Address: "", Kind: "ConfigMap", Namespace: "a", APIVersion: "v1"},
			{RiskTier: RiskTierStandard, Address: "", Kind: "ClusterRole", Namespace: "z", APIVersion: "v1"},
			{RiskTier: RiskTierStandard, Address: "a/addr", Kind: "Service", Namespace: "z", APIVersion: "v1"},
			{RiskTier: RiskTierStateful, Address: "z/pvc", Kind: "PersistentVolumeClaim", Namespace: "prod", APIVersion: "v1"},
		},
		Updated: []K8sUpdateEntry{
			{RiskTier: RiskTierStandard, Address: "b"},
			{RiskTier: RiskTierStandard, Address: "a"},
			{RiskTier: RiskTierSecurity, Address: "z"},
		},
		Deleted: []K8sResourceEntry{
			{RiskTier: RiskTierNetwork, Address: "b"},
			{RiskTier: RiskTierStateful, Address: "z"},
		},
		Inspected: []K8sResourceEntry{
			{RiskTier: RiskTierStandard, Address: "b"},
			{RiskTier: RiskTierSecurity, Address: "a"},
		},
	}

	kc.Sort()

	if kc.Created[0].RiskTier != RiskTierStateful {
		t.Errorf("expected STATEFUL first, got %+v", kc.Created[0])
	}
	if kc.Created[1].Kind != "ClusterRole" {
		t.Errorf("expected empty address + ClusterRole second, got %+v", kc.Created[1])
	}
	if kc.Created[2].Namespace != "a" {
		t.Errorf("expected namespace 'a' before 'b', got %+v", kc.Created[2])
	}
	if kc.Created[3].APIVersion != "apps/v1" {
		t.Errorf("expected apiVersion 'apps/v1' before 'v1', got %+v", kc.Created[3])
	}
	if len(kc.Created[4].SampleAddresses) != 0 || kc.Created[5].SampleAddresses[0] != "a" || kc.Created[6].SampleAddresses[0] != "z" {
		t.Errorf("unexpected sample tie-breaker ordering: %+v", kc.Created[4:7])
	}
	if kc.Created[7].Address != "a/addr" {
		t.Errorf("expected non-empty address last among same tier, got %+v", kc.Created[7])
	}
	if kc.Updated[0].RiskTier != RiskTierSecurity || kc.Updated[1].Address != "a" {
		t.Errorf("unexpected Updated order: %+v", kc.Updated)
	}
	if kc.Deleted[0].RiskTier != RiskTierStateful {
		t.Errorf("unexpected Deleted order: %+v", kc.Deleted)
	}
	if kc.Inspected[0].RiskTier != RiskTierSecurity {
		t.Errorf("unexpected Inspected order: %+v", kc.Inspected)
	}
}
