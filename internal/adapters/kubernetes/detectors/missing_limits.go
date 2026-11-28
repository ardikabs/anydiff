package detectors

import (
	"fmt"
	"strings"

	"github.com/ardikabs/anydiff/internal/detector"
	"github.com/ardikabs/anydiff/pkg/model"
)

// MissingResourceLimitsDetector flags containers missing resources.limits.memory,
// resources.limits.cpu, or resources.requests.
type MissingResourceLimitsDetector struct{}

func (MissingResourceLimitsDetector) Name() string {
	return "missing_resource_limits"
}

func (MissingResourceLimitsDetector) Descriptors() []model.AnomalyDescriptor {
	return []model.AnomalyDescriptor{
		{
			Code:            model.AnomalyK8sMissingResourceLimits,
			Title:           "Missing Container Resource Limits or Requests",
			Description:     "A container omits resources.limits.memory, resources.limits.cpu, or resources.requests, risking noisy-neighbor contention, OOM kills, or unreliable scheduling.",
			DefaultSeverity: model.SeverityLow,
			Recommendation:  "Define explicit resources.requests and resources.limits (cpu and memory) for every container.",
			Source:          "builtin",
		},
	}
}

func (MissingResourceLimitsDetector) Detect(ctx *detector.DetectContext) ([]model.Anomaly, error) {
	var anomalies []model.Anomaly

	forEachActiveChange(ctx, func(c ClassifiedChange) {
		podSpec, ok := extractPodSpec(c.Current)
		if !ok {
			return
		}

		var missing []string
		for _, cont := range collectContainers(podSpec, false) {
			var gaps []string
			res := asMap(cont.Spec["resources"])
			if res == nil {
				gaps = append(gaps, "limits.cpu", "limits.memory", "requests")
			} else {
				limits := asMap(res["limits"])
				if limits == nil || !isNonEmptyValue(limits["cpu"]) {
					gaps = append(gaps, "limits.cpu")
				}
				if limits == nil || !isNonEmptyValue(limits["memory"]) {
					gaps = append(gaps, "limits.memory")
				}
				requests := asMap(res["requests"])
				if !hasNonEmptyEntry(requests) {
					gaps = append(gaps, "requests")
				}
			}
			if len(gaps) > 0 {
				missing = append(missing, fmt.Sprintf("%s(%s)", cont.Name, strings.Join(gaps, ",")))
			}
		}

		if len(missing) == 0 {
			return
		}

		anomalies = append(anomalies, model.Anomaly{
			Code:           model.AnomalyK8sMissingResourceLimits,
			Severity:       model.SeverityLow,
			Address:        c.Address,
			RiskTier:       c.RiskTier,
			Summary:        fmt.Sprintf("%s %s has container(s) missing resource specifications: %s.", c.Kind, c.Address, strings.Join(missing, "; ")),
			Evidence:       map[string]any{"missing": missing},
			Recommendation: "Define explicit resources.requests and resources.limits (cpu and memory) for every container.",
		})
	})

	return anomalies, nil
}

func hasNonEmptyEntry(m map[string]any) bool {
	for _, v := range m {
		if isNonEmptyValue(v) {
			return true
		}
	}
	return false
}
