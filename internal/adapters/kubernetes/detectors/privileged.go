package detectors

import (
	"fmt"
	"strings"

	"github.com/ardikabs/anydiff/internal/detector"
	"github.com/ardikabs/anydiff/pkg/model"
)

var dangerousCapabilities = map[string]struct{}{
	"SYS_ADMIN": {},
	"NET_ADMIN": {},
	"ALL":       {},
}

// PrivilegedContainerDetector flags pods or workload templates using privileged containers,
// host namespaces (hostNetwork, hostPID, hostIPC), root allowPrivilegeEscalation, or
// dangerous capabilities (SYS_ADMIN, NET_ADMIN, ALL) across containers, initContainers,
// and ephemeralContainers.
type PrivilegedContainerDetector struct{}

func (PrivilegedContainerDetector) Name() string {
	return "privileged_container"
}

func (PrivilegedContainerDetector) Descriptors() []model.AnomalyDescriptor {
	return []model.AnomalyDescriptor{
		{
			Code:            model.AnomalyK8sPrivilegedContainer,
			Title:           "Privileged Container or Host Namespace Access",
			Description:     "A Pod or workload grants privileged container execution, hostNetwork/hostPID/hostIPC sharing, root privilege escalation, or dangerous Linux capabilities (SYS_ADMIN, NET_ADMIN, ALL).",
			DefaultSeverity: model.SeverityCritical,
			Recommendation:  "Disable privileged mode and host namespaces, enforce allowPrivilegeEscalation: false and runAsNonRoot: true, and drop ALL capabilities.",
			Source:          "builtin",
		},
	}
}

func (PrivilegedContainerDetector) Detect(ctx *detector.DetectContext) ([]model.Anomaly, error) {
	var anomalies []model.Anomaly

	forEachActiveChange(ctx, func(c ClassifiedChange) {
		podSpec, ok := extractPodSpec(c.Current)
		if !ok {
			return
		}

		var triggers []string
		for _, field := range []string{"hostNetwork", "hostPID", "hostIPC"} {
			if b, ok := asBool(podSpec[field]); ok && b {
				triggers = append(triggers, field+"=true")
			}
		}

		podSC := asMap(podSpec["securityContext"])
		for _, cont := range collectContainers(podSpec, true) {
			sc := asMap(cont.Spec["securityContext"])
			if sc == nil {
				continue
			}
			if b, ok := asBool(sc["privileged"]); ok && b {
				triggers = append(triggers, fmt.Sprintf("%s:privileged=true", cont.Name))
			}
			if b, ok := asBool(sc["allowPrivilegeEscalation"]); ok && b && runsAsRoot(podSC, sc) {
				triggers = append(triggers, fmt.Sprintf("%s:allowPrivilegeEscalation=true(root)", cont.Name))
			}
			if caps := asMap(sc["capabilities"]); caps != nil {
				for _, rawCap := range asSlice(caps["add"]) {
					capStr, _ := rawCap.(string)
					norm := strings.ToUpper(strings.TrimSpace(capStr))
					norm = strings.TrimPrefix(norm, "CAP_")
					if _, bad := dangerousCapabilities[norm]; bad {
						triggers = append(triggers, fmt.Sprintf("%s:capability=%s", cont.Name, strings.ToUpper(strings.TrimSpace(capStr))))
					}
				}
			}
		}

		if len(triggers) == 0 {
			return
		}

		anomalies = append(anomalies, model.Anomaly{
			Code:           model.AnomalyK8sPrivilegedContainer,
			Severity:       model.SeverityCritical,
			Address:        c.Address,
			RiskTier:       c.RiskTier,
			Summary:        fmt.Sprintf("%s %s configures privileged or host-level security settings (%s).", c.Kind, c.Address, strings.Join(triggers, ", ")),
			Evidence:       map[string]any{"triggers": triggers},
			Recommendation: "Disable privileged mode and host namespaces, enforce allowPrivilegeEscalation: false and runAsNonRoot: true, and drop ALL capabilities.",
		})
	})

	return anomalies, nil
}

func runsAsRoot(podSC, contSC map[string]any) bool {
	if contSC != nil {
		if uid, ok := asInt64(contSC["runAsUser"]); ok {
			return uid == 0
		}
		if nonRoot, ok := asBool(contSC["runAsNonRoot"]); ok {
			if !nonRoot {
				return true
			}
			if podSC != nil {
				if pUID, ok := asInt64(podSC["runAsUser"]); ok && pUID == 0 {
					return true
				}
			}
			return false
		}
	}
	if podSC != nil {
		if uid, ok := asInt64(podSC["runAsUser"]); ok {
			return uid == 0
		}
		if nonRoot, ok := asBool(podSC["runAsNonRoot"]); ok {
			return !nonRoot
		}
	}
	return true
}
