package detectors

import (
	"fmt"

	"github.com/ardikabs/anydiff/internal/detector"
	"github.com/ardikabs/anydiff/pkg/model"
)

// DefaultNamespaceDetector flags namespaced resources that omit metadata.namespace
// or explicitly target the "default" namespace.
type DefaultNamespaceDetector struct{}

func (DefaultNamespaceDetector) Name() string {
	return "default_namespace"
}

func (DefaultNamespaceDetector) Descriptors() []model.AnomalyDescriptor {
	return []model.AnomalyDescriptor{
		{
			Code:            model.AnomalyK8sDefaultNamespace,
			Title:           "Default Namespace Resource Placement",
			Description:     "A namespaced Kubernetes resource omits metadata.namespace or explicitly uses \"default\", weakening namespace isolation and risking accidental cross-environment deploys.",
			DefaultSeverity: model.SeverityLow,
			Recommendation:  "Set an explicit non-default metadata.namespace on every namespaced manifest.",
			Source:          "builtin",
		},
	}
}

func (DefaultNamespaceDetector) Detect(ctx *detector.DetectContext) ([]model.Anomaly, error) {
	var anomalies []model.Anomaly

	forEachActiveChange(ctx, func(c ClassifiedChange) {
		if c.IsClusterScoped {
			return
		}
		if c.RawNamespace != "" && c.RawNamespace != "default" {
			return
		}

		omitted := c.RawNamespace == ""
		reason := "explicitly targets the \"default\" namespace"
		if omitted {
			reason = "omits metadata.namespace (defaults to \"default\")"
		}

		anomalies = append(anomalies, model.Anomaly{
			Code:     model.AnomalyK8sDefaultNamespace,
			Severity: model.SeverityLow,
			Address:  c.Address,
			RiskTier: c.RiskTier,
			Summary:  fmt.Sprintf("%s %s %s.", c.Kind, c.Address, reason),
			Evidence: map[string]any{
				"namespace": "default",
				"omitted":   omitted,
			},
			Recommendation: "Set an explicit non-default metadata.namespace on every namespaced manifest.",
		})
	})

	return anomalies, nil
}
