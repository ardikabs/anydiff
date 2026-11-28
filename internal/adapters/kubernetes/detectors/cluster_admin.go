package detectors

import (
	"fmt"

	"github.com/ardikabs/anydiff/internal/detector"
	"github.com/ardikabs/anydiff/pkg/model"
)

// ClusterAdminBindingDetector flags RoleBindings/ClusterRoleBindings referencing cluster-admin
// and Roles/ClusterRoles granting wildcard (*) on both verbs and resources.
type ClusterAdminBindingDetector struct{}

func (ClusterAdminBindingDetector) Name() string {
	return "cluster_admin_binding"
}

func (ClusterAdminBindingDetector) Descriptors() []model.AnomalyDescriptor {
	return []model.AnomalyDescriptor{
		{
			Code:            model.AnomalyK8sClusterAdminBinding,
			Title:           "Cluster-Admin or Wildcard RBAC Grant",
			Description:     "A RoleBinding or ClusterRoleBinding binds subjects to cluster-admin, or a Role/ClusterRole grants wildcard (*) permissions on both verbs and resources.",
			DefaultSeverity: model.SeverityHigh,
			Recommendation:  "Replace cluster-admin or wildcard RBAC rules with least-privilege roles scoped to explicit API groups, resources, and verbs.",
			Source:          "builtin",
		},
	}
}

func (ClusterAdminBindingDetector) Detect(ctx *detector.DetectContext) ([]model.Anomaly, error) {
	var anomalies []model.Anomaly

	forEachActiveChange(ctx, func(c ClassifiedChange) {
		switch c.Kind {
		case "ClusterRoleBinding", "RoleBinding":
			ref := asMap(c.Current["roleRef"])
			if ref == nil {
				return
			}
			refName, _ := ref["name"].(string)
			if refName != "cluster-admin" {
				return
			}
			refKind, _ := ref["kind"].(string)
			roleRefLabel := refName
			if refKind != "" {
				roleRefLabel = refKind + "/" + refName
			}

			var subjects []string
			for _, rawSub := range asSlice(c.Current["subjects"]) {
				sub := asMap(rawSub)
				if sub == nil {
					continue
				}
				sk, _ := sub["kind"].(string)
				sn, _ := sub["name"].(string)
				sns, _ := sub["namespace"].(string)
				if sn == "" {
					continue
				}
				if sns != "" {
					subjects = append(subjects, fmt.Sprintf("%s:%s/%s", sk, sns, sn))
				} else {
					subjects = append(subjects, fmt.Sprintf("%s:%s", sk, sn))
				}
			}

			evidence := map[string]any{"role_ref": roleRefLabel}
			if len(subjects) > 0 {
				evidence["subjects"] = subjects
			}

			anomalies = append(anomalies, model.Anomaly{
				Code:           model.AnomalyK8sClusterAdminBinding,
				Severity:       model.SeverityHigh,
				Address:        c.Address,
				RiskTier:       c.RiskTier,
				Summary:        fmt.Sprintf("%s %s grants cluster-admin privileges via roleRef %s.", c.Kind, c.Address, roleRefLabel),
				Evidence:       evidence,
				Recommendation: "Replace cluster-admin or wildcard RBAC rules with least-privilege roles scoped to explicit API groups, resources, and verbs.",
			})

		case "ClusterRole", "Role":
			wildcardRules := 0
			for _, rawRule := range asSlice(c.Current["rules"]) {
				rule := asMap(rawRule)
				if rule == nil {
					continue
				}
				if sliceContainsString(asSlice(rule["verbs"]), "*") &&
					sliceContainsString(asSlice(rule["resources"]), "*") {
					wildcardRules++
				}
			}
			if wildcardRules == 0 {
				return
			}
			anomalies = append(anomalies, model.Anomaly{
				Code:           model.AnomalyK8sClusterAdminBinding,
				Severity:       model.SeverityHigh,
				Address:        c.Address,
				RiskTier:       c.RiskTier,
				Summary:        fmt.Sprintf("%s %s grants wildcard (*) verbs and resources in %d RBAC rule(s).", c.Kind, c.Address, wildcardRules),
				Evidence:       map[string]any{"wildcard_rule_count": wildcardRules},
				Recommendation: "Replace cluster-admin or wildcard RBAC rules with least-privilege roles scoped to explicit API groups, resources, and verbs.",
			})
		}
	})

	return anomalies, nil
}

func sliceContainsString(items []any, target string) bool {
	for _, item := range items {
		if s, ok := item.(string); ok && s == target {
			return true
		}
	}
	return false
}
