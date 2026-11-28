package detectors

import (
	"fmt"

	"github.com/ardikabs/anydiff/internal/detector"
	"github.com/ardikabs/anydiff/pkg/model"
)

// HPAReplicaConflictDetector flags a HorizontalPodAutoscaler targeting a Deployment or StatefulSet
// in the same manifest set that explicitly declares spec.replicas.
type HPAReplicaConflictDetector struct{}

func (HPAReplicaConflictDetector) Name() string {
	return "hpa_replica_conflict"
}

func (HPAReplicaConflictDetector) Descriptors() []model.AnomalyDescriptor {
	return []model.AnomalyDescriptor{
		{
			Code:            model.AnomalyK8sHPAReplicaConflict,
			Title:           "HPA Replica Count Conflict",
			Description:     "A HorizontalPodAutoscaler targets a Deployment or StatefulSet in the same manifest set that explicitly sets spec.replicas, causing GitOps/apply drift and unexpected scaling resets.",
			DefaultSeverity: model.SeverityMedium,
			Recommendation:  "Omit spec.replicas on HPA-managed Deployments/StatefulSets so horizontal autoscaling controls replica count.",
			Source:          "builtin",
		},
	}
}

func (HPAReplicaConflictDetector) Detect(ctx *detector.DetectContext) ([]model.Anomaly, error) {
	data := extractDetectData(ctx)
	if len(data.Current) == 0 {
		return nil, nil
	}

	type targetKey struct {
		group     string
		kind      string
		namespace string
		name      string
	}
	type targetFallbackKey struct {
		kind      string
		namespace string
		name      string
	}

	activeAddrs := make(map[string]bool, len(data.Changes))
	for _, c := range data.Changes {
		if c.Action == "inspect" || c.Action == "create" || c.Action == "update" {
			activeAddrs[c.Address] = true
		}
	}

	targetsByGroup := make(map[targetKey]ResourceSnapshot)
	targetsByKind := make(map[targetFallbackKey]ResourceSnapshot)
	for _, snap := range data.Current {
		if snap.Kind != "Deployment" && snap.Kind != "StatefulSet" {
			continue
		}
		targetsByGroup[targetKey{
			group:     snap.Group,
			kind:      snap.Kind,
			namespace: snap.Namespace,
			name:      snap.Name,
		}] = snap
		targetsByKind[targetFallbackKey{
			kind:      snap.Kind,
			namespace: snap.Namespace,
			name:      snap.Name,
		}] = snap
	}

	var anomalies []model.Anomaly
	for _, snap := range data.Current {
		if snap.Kind != "HorizontalPodAutoscaler" || isExcluded(ctx, snap.Address) {
			continue
		}
		spec := asMap(snap.Object["spec"])
		if spec == nil {
			continue
		}
		ref := asMap(spec["scaleTargetRef"])
		if ref == nil {
			continue
		}
		targetKind, _ := ref["kind"].(string)
		targetName, _ := ref["name"].(string)
		targetAPIVersion, _ := ref["apiVersion"].(string)
		if (targetKind != "Deployment" && targetKind != "StatefulSet") || targetName == "" {
			continue
		}

		var target ResourceSnapshot
		var found bool
		if targetAPIVersion != "" {
			target, found = targetsByGroup[targetKey{
				group:     extractAPIGroup(targetAPIVersion),
				kind:      targetKind,
				namespace: snap.Namespace,
				name:      targetName,
			}]
		}
		if !found {
			target, found = targetsByKind[targetFallbackKey{
				kind:      targetKind,
				namespace: snap.Namespace,
				name:      targetName,
			}]
		}
		if !found || isExcluded(ctx, target.Address) {
			continue
		}

		// In diff mode, only flag when at least one side (HPA or target workload) is created or updated.
		if data.Mode == model.K8sModeDiff && !activeAddrs[snap.Address] && !activeAddrs[target.Address] {
			continue
		}

		targetSpec := asMap(target.Object["spec"])
		if targetSpec == nil {
			continue
		}
		replicas, hasReplicas := targetSpec["replicas"]
		if !hasReplicas || replicas == nil {
			continue
		}

		anomalies = append(anomalies, model.Anomaly{
			Code:     model.AnomalyK8sHPAReplicaConflict,
			Severity: model.SeverityMedium,
			Address:  snap.Address,
			RiskTier: snap.RiskTier,
			Summary:  fmt.Sprintf("HorizontalPodAutoscaler %s targets %s which explicitly sets spec.replicas=%v.", snap.Address, target.Address, replicas),
			Evidence: map[string]any{
				"target_address": target.Address,
				"target_kind":    target.Kind,
				"target_name":    target.Name,
				"replicas":       replicas,
			},
			Recommendation: "Omit spec.replicas on HPA-managed Deployments/StatefulSets so horizontal autoscaling controls replica count.",
		})
	}

	return anomalies, nil
}
