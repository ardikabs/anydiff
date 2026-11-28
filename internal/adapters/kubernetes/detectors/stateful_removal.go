package detectors

import (
	"fmt"

	"github.com/ardikabs/anydiff/internal/detector"
	"github.com/ardikabs/anydiff/pkg/model"
)

var destructiveStatefulKinds = map[string]struct{}{
	"StatefulSet":              {},
	"PersistentVolumeClaim":    {},
	"PersistentVolume":         {},
	"Namespace":                {},
	"CustomResourceDefinition": {},
}

// StatefulWorkloadRemovalDetector flags deletions of stateful Kubernetes objects
// (StatefulSet, PersistentVolumeClaim, PersistentVolume, Namespace, CustomResourceDefinition) in diff mode.
type StatefulWorkloadRemovalDetector struct{}

func (StatefulWorkloadRemovalDetector) Name() string {
	return "stateful_workload_removal"
}

func (StatefulWorkloadRemovalDetector) Descriptors() []model.AnomalyDescriptor {
	return []model.AnomalyDescriptor{
		{
			Code:            model.AnomalyK8sStatefulWorkloadRemoval,
			Title:           "Stateful Workload or Namespace Removal",
			Description:     "A StatefulSet, PersistentVolumeClaim, PersistentVolume, Namespace, or CustomResourceDefinition is absent from the target manifests and scheduled for deletion, risking data loss or cascading teardown.",
			DefaultSeverity: model.SeverityCritical,
			Recommendation:  "Verify persistent backups, reclaim policies, and downstream dependents before deleting stateful Kubernetes resources.",
			Source:          "builtin",
		},
	}
}

func (StatefulWorkloadRemovalDetector) Detect(ctx *detector.DetectContext) ([]model.Anomaly, error) {
	data := extractDetectData(ctx)
	var anomalies []model.Anomaly

	for _, c := range data.Changes {
		if c.Action != "delete" || isExcluded(ctx, c.Address) {
			continue
		}
		if _, match := destructiveStatefulKinds[c.Kind]; !match {
			continue
		}
		anomalies = append(anomalies, model.Anomaly{
			Code:           model.AnomalyK8sStatefulWorkloadRemoval,
			Severity:       model.SeverityCritical,
			Address:        c.Address,
			RiskTier:       c.RiskTier,
			Summary:        fmt.Sprintf("Stateful resource %s (%s) is removed in target manifests.", c.Address, c.Kind),
			Evidence:       map[string]any{"kind": c.Kind},
			Recommendation: "Verify persistent backups, reclaim policies, and downstream dependents before deleting stateful Kubernetes resources.",
		})
	}

	return anomalies, nil
}
