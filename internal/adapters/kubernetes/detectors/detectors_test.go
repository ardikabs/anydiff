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
		"immutable_field_change",
		"stateful_workload_removal",
		"privileged_container",
		"cluster_admin_binding",
		"unpinned_image",
		"hpa_replica_conflict",
		"missing_resource_limits",
		"default_namespace",
	}

	gotOrder := make([]string, 0, len(reg.Detectors()))
	for _, d := range reg.Detectors() {
		gotOrder = append(gotOrder, d.Name())
	}
	if !reflect.DeepEqual(gotOrder, wantOrder) {
		t.Fatalf("detector order mismatch:\ngot:  %v\nwant: %v", gotOrder, wantOrder)
	}

	wantCodes := []string{
		model.AnomalyK8sImmutableFieldChange,
		model.AnomalyK8sStatefulWorkloadRemoval,
		model.AnomalyK8sPrivilegedContainer,
		model.AnomalyK8sClusterAdminBinding,
		model.AnomalyK8sUnpinnedImage,
		model.AnomalyK8sHPAReplicaConflict,
		model.AnomalyK8sMissingResourceLimits,
		model.AnomalyK8sDefaultNamespace,
	}

	glossary := reg.Glossary()
	if len(glossary) != len(wantCodes) {
		t.Fatalf("expected %d glossary entries, got %d (%+v)", len(wantCodes), len(glossary), glossary)
	}
	for _, code := range wantCodes {
		desc, ok := glossary[code]
		if !ok {
			t.Fatalf("missing glossary entry for %s", code)
		}
		if desc.Code != code || desc.Title == "" || desc.Description == "" ||
			desc.DefaultSeverity == "" || desc.Recommendation == "" || desc.Source != "builtin" {
			t.Fatalf("incomplete glossary descriptor for %s: %+v", code, desc)
		}
	}
}

func TestImmutableFieldChangeDetector(t *testing.T) {
	ctx := &detector.DetectContext{
		Adapter: model.AdapterKubernetes,
		Config:  config.Default(),
		AdapterData: &DetectData{
			Mode: model.K8sModeDiff,
			Changes: []ClassifiedChange{
				{
					Action:   "update",
					Address:  "apps/v1/Deployment/prod/api",
					Kind:     "Deployment",
					RiskTier: model.RiskTierStandard,
					Base:     map[string]any{"spec": map[string]any{"selector": map[string]any{"matchLabels": map[string]any{"app": "api"}}}},
					Current:  map[string]any{"spec": map[string]any{"selector": map[string]any{"matchLabels": map[string]any{"app": "web"}}}},
				},
				{
					Action:   "update",
					Address:  "apps/v1/StatefulSet/prod/db",
					Kind:     "StatefulSet",
					RiskTier: model.RiskTierStateful,
					Base:     map[string]any{"spec": map[string]any{"volumeClaimTemplates": []any{map[string]any{"metadata": map[string]any{"name": "data"}}}}},
					Current:  map[string]any{"spec": map[string]any{"volumeClaimTemplates": []any{map[string]any{"metadata": map[string]any{"name": "data-v2"}}}}},
				},
				{
					Action:   "update",
					Address:  "v1/Service/prod/svc",
					Kind:     "Service",
					RiskTier: model.RiskTierNetwork,
					Base:     map[string]any{"spec": map[string]any{"clusterIP": "10.96.0.10"}},
					Current:  map[string]any{"spec": map[string]any{"clusterIP": "10.96.0.20"}},
				},
				{
					Action:   "update",
					Address:  "v1/PersistentVolumeClaim/prod/pvc",
					Kind:     "PersistentVolumeClaim",
					RiskTier: model.RiskTierStateful,
					Base:     map[string]any{"spec": map[string]any{"storageClassName": "gp2", "accessModes": []any{"ReadWriteOnce"}}},
					Current:  map[string]any{"spec": map[string]any{"storageClassName": "gp3", "accessModes": []any{"ReadWriteMany"}}},
				},
				{
					Action:   "update",
					Address:  "batch/v1/Job/prod/migrate",
					Kind:     "Job",
					RiskTier: model.RiskTierStandard,
					Base:     map[string]any{"spec": map[string]any{"template": map[string]any{"spec": map[string]any{"restartPolicy": "Never"}}}},
					Current:  map[string]any{"spec": map[string]any{"template": map[string]any{"spec": map[string]any{"restartPolicy": "OnFailure"}}}},
				},
				{
					Action:   "update",
					Address:  "apps/v1/Deployment/prod/safe",
					Kind:     "Deployment",
					RiskTier: model.RiskTierStandard,
					Base:     map[string]any{"spec": map[string]any{"replicas": 2, "selector": map[string]any{"matchLabels": map[string]any{"app": "safe"}}}},
					Current:  map[string]any{"spec": map[string]any{"replicas": 4, "selector": map[string]any{"matchLabels": map[string]any{"app": "safe"}}}},
				},
			},
		},
	}

	anoms, err := (ImmutableFieldChangeDetector{}).Detect(ctx)
	if err != nil {
		t.Fatalf("Detect: %v", err)
	}
	if len(anoms) != 5 {
		t.Fatalf("expected 5 immutable field anomalies, got %d: %+v", len(anoms), anoms)
	}
	for _, a := range anoms {
		if a.Code != model.AnomalyK8sImmutableFieldChange || a.Severity != model.SeverityCritical {
			t.Fatalf("unexpected anomaly metadata: %+v", a)
		}
		if a.Address == "apps/v1/Deployment/prod/safe" {
			t.Fatalf("mutable replica change should not trigger immutable detector")
		}
	}
}

func TestStatefulWorkloadRemovalDetector(t *testing.T) {
	ctx := &detector.DetectContext{
		Adapter: model.AdapterKubernetes,
		Config:  config.Default(),
		AdapterData: &DetectData{
			Mode: model.K8sModeDiff,
			Changes: []ClassifiedChange{
				{Action: "delete", Address: "apps/v1/StatefulSet/prod/db", Kind: "StatefulSet", RiskTier: model.RiskTierStateful},
				{Action: "delete", Address: "v1/PersistentVolumeClaim/prod/pvc", Kind: "PersistentVolumeClaim", RiskTier: model.RiskTierStateful},
				{Action: "delete", Address: "v1/PersistentVolume/pv-1", Kind: "PersistentVolume", RiskTier: model.RiskTierStateful},
				{Action: "delete", Address: "v1/Namespace/prod", Kind: "Namespace", RiskTier: model.RiskTierStateful},
				{Action: "delete", Address: "apiextensions.k8s.io/v1/CustomResourceDefinition/widgets.example.io", Kind: "CustomResourceDefinition", RiskTier: model.RiskTierStateful},
				{Action: "delete", Address: "v1/ConfigMap/prod/cfg", Kind: "ConfigMap", RiskTier: model.RiskTierStandard},
			},
		},
	}

	anoms, err := (StatefulWorkloadRemovalDetector{}).Detect(ctx)
	if err != nil {
		t.Fatalf("Detect: %v", err)
	}
	if len(anoms) != 5 {
		t.Fatalf("expected 5 stateful removal anomalies, got %d: %+v", len(anoms), anoms)
	}
	for _, a := range anoms {
		if a.Code != model.AnomalyK8sStatefulWorkloadRemoval || a.Severity != model.SeverityCritical {
			t.Fatalf("unexpected anomaly: %+v", a)
		}
	}
}

func TestPrivilegedContainerDetector(t *testing.T) {
	ctx := &detector.DetectContext{
		Adapter: model.AdapterKubernetes,
		Config:  config.Default(),
		AdapterData: &DetectData{
			Mode: model.K8sModeSnapshot,
			Changes: []ClassifiedChange{
				{
					Action:  "inspect",
					Address: "v1/Pod/prod/host-ns-init",
					Kind:    "Pod",
					Current: map[string]any{
						"kind": "Pod",
						"spec": map[string]any{
							"hostPID": true,
							"initContainers": []any{
								map[string]any{
									"name":            "init-sysctl",
									"securityContext": map[string]any{"capabilities": map[string]any{"add": []any{"SYS_ADMIN"}}},
								},
							},
							"ephemeralContainers": []any{
								map[string]any{
									"name":            "debug",
									"securityContext": map[string]any{"allowPrivilegeEscalation": true},
								},
							},
						},
					},
				},
				{
					Action:  "inspect",
					Address: "batch/v1/CronJob/prod/hardened",
					Kind:    "CronJob",
					Current: map[string]any{
						"kind": "CronJob",
						"spec": map[string]any{
							"jobTemplate": map[string]any{
								"spec": map[string]any{
									"template": map[string]any{
										"spec": map[string]any{
											"securityContext": map[string]any{"runAsNonRoot": true, "runAsUser": 1000},
											"containers": []any{
												map[string]any{
													"name":            "job",
													"securityContext": map[string]any{"allowPrivilegeEscalation": true},
												},
											},
										},
									},
								},
							},
						},
					},
				},
			},
		},
	}

	anoms, err := (PrivilegedContainerDetector{}).Detect(ctx)
	if err != nil {
		t.Fatalf("Detect: %v", err)
	}
	if len(anoms) != 1 || anoms[0].Address != "v1/Pod/prod/host-ns-init" || anoms[0].Severity != model.SeverityCritical {
		t.Fatalf("expected only v1/Pod/prod/host-ns-init flagged, got %+v", anoms)
	}
}

func TestClusterAdminBindingDetector(t *testing.T) {
	ctx := &detector.DetectContext{
		Adapter: model.AdapterKubernetes,
		Config:  config.Default(),
		AdapterData: &DetectData{
			Mode: model.K8sModeSnapshot,
			Changes: []ClassifiedChange{
				{
					Action:  "inspect",
					Address: "rbac.authorization.k8s.io/v1/RoleBinding/prod/admin-rb",
					Kind:    "RoleBinding",
					Current: map[string]any{
						"roleRef":  map[string]any{"kind": "ClusterRole", "name": "cluster-admin"},
						"subjects": []any{map[string]any{"kind": "ServiceAccount", "name": "ci", "namespace": "prod"}},
					},
				},
				{
					Action:  "inspect",
					Address: "rbac.authorization.k8s.io/v1/ClusterRole/wildcard-role",
					Kind:    "ClusterRole",
					Current: map[string]any{
						"rules": []any{
							map[string]any{"apiGroups": []any{"*"}, "resources": []any{"*"}, "verbs": []any{"*"}},
						},
					},
				},
				{
					Action:  "inspect",
					Address: "rbac.authorization.k8s.io/v1/Role/prod/reader",
					Kind:    "Role",
					Current: map[string]any{
						"rules": []any{
							map[string]any{"apiGroups": []any{""}, "resources": []any{"pods"}, "verbs": []any{"get", "list"}},
						},
					},
				},
			},
		},
	}

	anoms, err := (ClusterAdminBindingDetector{}).Detect(ctx)
	if err != nil {
		t.Fatalf("Detect: %v", err)
	}
	if len(anoms) != 2 {
		t.Fatalf("expected 2 RBAC anomalies, got %d: %+v", len(anoms), anoms)
	}
}

func TestUnpinnedImageDetector(t *testing.T) {
	ctx := &detector.DetectContext{
		Adapter: model.AdapterKubernetes,
		Config:  config.Default(),
		AdapterData: &DetectData{
			Mode: model.K8sModeSnapshot,
			Changes: []ClassifiedChange{
				{
					Action:  "inspect",
					Address: "apps/v1/Deployment/prod/mixed",
					Kind:    "Deployment",
					Current: map[string]any{
						"kind": "Deployment",
						"spec": map[string]any{
							"template": map[string]any{
								"spec": map[string]any{
									"containers": []any{
										map[string]any{"name": "latest-c", "image": "nginx:latest"},
										map[string]any{"name": "notag-port", "image": "localhost:5000/myapp"},
										map[string]any{"name": "digest-ok", "image": "ghcr.io/org/ok@sha256:abcdef0123456789"},
										map[string]any{"name": "tag-ok", "image": "localhost:5000/ok:v1.2.3"},
									},
								},
							},
						},
					},
				},
			},
		},
	}

	anoms, err := (UnpinnedImageDetector{}).Detect(ctx)
	if err != nil {
		t.Fatalf("Detect: %v", err)
	}
	if len(anoms) != 1 || anoms[0].Code != model.AnomalyK8sUnpinnedImage || anoms[0].Severity != model.SeverityMedium {
		t.Fatalf("expected 1 unpinned image anomaly, got %+v", anoms)
	}
	imgs := anoms[0].Evidence["containers"].([]string)
	if len(imgs) != 2 || imgs[0] != "latest-c=nginx:latest" || imgs[1] != "notag-port=localhost:5000/myapp" {
		t.Fatalf("unexpected unpinned images evidence: %v", imgs)
	}
}

func TestHPAReplicaConflictAndLimitsAndDefaultNamespace(t *testing.T) {
	ctx := &detector.DetectContext{
		Adapter: model.AdapterKubernetes,
		Config:  config.Default(),
		AdapterData: &DetectData{
			Mode: model.K8sModeDiff,
			Changes: []ClassifiedChange{
				{
					Action:       "create",
					Address:      "autoscaling/v2/HorizontalPodAutoscaler/prod/sts-hpa",
					Kind:         "HorizontalPodAutoscaler",
					Namespace:    "prod",
					RawNamespace: "prod",
					RiskTier:     model.RiskTierStandard,
					Current: map[string]any{
						"spec": map[string]any{
							"scaleTargetRef": map[string]any{"apiVersion": "apps/v1", "kind": "StatefulSet", "name": "cache"},
						},
					},
				},
				{
					Action:       "no-op",
					Address:      "apps/v1/StatefulSet/prod/cache",
					Kind:         "StatefulSet",
					Namespace:    "prod",
					RawNamespace: "prod",
					RiskTier:     model.RiskTierStateful,
					Current: map[string]any{
						"kind": "StatefulSet",
						"spec": map[string]any{"replicas": 3},
					},
				},
				{
					Action:          "create",
					Address:         "v1/Pod/default/explicit-default",
					Kind:            "Pod",
					Namespace:       "default",
					RawNamespace:    "default",
					IsClusterScoped: false,
					Current: map[string]any{
						"kind": "Pod",
						"spec": map[string]any{
							"containers": []any{
								map[string]any{
									"name":      "app",
									"image":     "app:1.0.0",
									"resources": map[string]any{"limits": map[string]any{"cpu": "100m"}},
								},
							},
						},
					},
				},
				{
					Action:          "create",
					Address:         "v1/Namespace/payments",
					Kind:            "Namespace",
					IsClusterScoped: true,
					Current:         map[string]any{"kind": "Namespace"},
				},
			},
			Current: []ResourceSnapshot{
				{
					Address:   "autoscaling/v2/HorizontalPodAutoscaler/prod/sts-hpa",
					Group:     "autoscaling",
					Kind:      "HorizontalPodAutoscaler",
					Namespace: "prod",
					Name:      "sts-hpa",
					Object: map[string]any{
						"spec": map[string]any{
							"scaleTargetRef": map[string]any{"apiVersion": "apps/v1", "kind": "StatefulSet", "name": "cache"},
						},
					},
				},
				{
					Address:   "apps/v1/StatefulSet/prod/cache",
					Group:     "apps",
					Kind:      "StatefulSet",
					Namespace: "prod",
					Name:      "cache",
					Object: map[string]any{
						"kind": "StatefulSet",
						"spec": map[string]any{"replicas": 3},
					},
				},
			},
		},
	}

	hpaAnoms, err := (HPAReplicaConflictDetector{}).Detect(ctx)
	if err != nil || len(hpaAnoms) != 1 || hpaAnoms[0].Evidence["target_address"] != "apps/v1/StatefulSet/prod/cache" {
		t.Fatalf("unexpected HPA conflict anomalies: %+v err=%v", hpaAnoms, err)
	}

	limAnoms, err := (MissingResourceLimitsDetector{}).Detect(ctx)
	if err != nil || len(limAnoms) != 1 || limAnoms[0].Address != "v1/Pod/default/explicit-default" {
		t.Fatalf("unexpected missing limits anomalies: %+v err=%v", limAnoms, err)
	}

	nsAnoms, err := (DefaultNamespaceDetector{}).Detect(ctx)
	if err != nil || len(nsAnoms) != 1 || nsAnoms[0].Address != "v1/Pod/default/explicit-default" {
		t.Fatalf("unexpected default namespace anomalies (cluster-scoped Namespace must be excluded): %+v err=%v", nsAnoms, err)
	}
	if nsAnoms[0].Evidence["omitted"] != false {
		t.Fatalf("expected omitted=false for explicit default namespace, got %+v", nsAnoms[0].Evidence)
	}
}
