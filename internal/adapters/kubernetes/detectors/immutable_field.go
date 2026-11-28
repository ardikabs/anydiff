package detectors

import (
	"fmt"
	"strings"

	"github.com/ardikabs/anydiff/internal/detector"
	"github.com/ardikabs/anydiff/internal/redact"
	"github.com/ardikabs/anydiff/pkg/model"
)

// ImmutableFieldChangeDetector flags diff-mode updates to immutable Kubernetes fields
// such as workload spec.selector, StatefulSet volumeClaimTemplates, Service clusterIP,
// PVC storageClassName/accessModes, or Job spec.selector/template.
type ImmutableFieldChangeDetector struct{}

func (ImmutableFieldChangeDetector) Name() string {
	return "immutable_field_change"
}

func (ImmutableFieldChangeDetector) Descriptors() []model.AnomalyDescriptor {
	return []model.AnomalyDescriptor{
		{
			Code:            model.AnomalyK8sImmutableFieldChange,
			Title:           "Immutable Field Change",
			Description:     "An updated Kubernetes manifest modifies an immutable field (such as spec.selector, StatefulSet volumeClaimTemplates, Service clusterIP, PVC storageClassName/accessModes, or Job template), which Kubernetes API server admission will reject unless the resource is recreated.",
			DefaultSeverity: model.SeverityCritical,
			Recommendation:  "Revert immutable field edits or plan a controlled replacement/migration (for example, blue-green deployment or orphan+recreate).",
			Source:          "builtin",
		},
	}
}

func (ImmutableFieldChangeDetector) Detect(ctx *detector.DetectContext) ([]model.Anomaly, error) {
	data := extractDetectData(ctx)
	var anomalies []model.Anomaly

	for _, c := range data.Changes {
		if c.Action != "update" || c.Base == nil || c.Current == nil || isExcluded(ctx, c.Address) {
			continue
		}

		paths := immutablePathsForKind(c.Kind)
		if len(paths) == 0 {
			continue
		}

		var changedFields []string
		for _, p := range paths {
			bVal, hasB := nestedValue(c.Base, p...)
			cVal, hasC := nestedValue(c.Current, p...)
			if hasB != hasC || !redact.ValuesEqual(bVal, cVal) {
				changedFields = append(changedFields, strings.Join(p, "."))
			}
		}

		if len(changedFields) == 0 {
			continue
		}

		anomalies = append(anomalies, model.Anomaly{
			Code:           model.AnomalyK8sImmutableFieldChange,
			Severity:       model.SeverityCritical,
			Address:        c.Address,
			RiskTier:       c.RiskTier,
			Summary:        fmt.Sprintf("%s %s modifies immutable field(s): %s.", c.Kind, c.Address, strings.Join(changedFields, ", ")),
			Evidence:       map[string]any{"immutable_fields": changedFields},
			Recommendation: "Revert immutable field edits or plan a controlled replacement/migration (for example, blue-green deployment or orphan+recreate).",
		})
	}

	return anomalies, nil
}

func immutablePathsForKind(kind string) [][]string {
	switch kind {
	case "Deployment", "DaemonSet":
		return [][]string{{"spec", "selector"}}
	case "StatefulSet":
		return [][]string{{"spec", "selector"}, {"spec", "volumeClaimTemplates"}}
	case "Service":
		return [][]string{{"spec", "clusterIP"}}
	case "PersistentVolumeClaim":
		return [][]string{{"spec", "storageClassName"}, {"spec", "accessModes"}}
	case "Job":
		return [][]string{{"spec", "selector"}, {"spec", "template"}}
	default:
		return nil
	}
}
