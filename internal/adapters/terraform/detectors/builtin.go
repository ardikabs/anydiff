package detectors

import (
	"fmt"
	"strings"

	"github.com/ardikabs/anydiff/internal/detector"
	"github.com/ardikabs/anydiff/internal/diff"
	"github.com/ardikabs/anydiff/internal/redact"
	"github.com/ardikabs/anydiff/pkg/model"
	tfjson "github.com/hashicorp/terraform-json"
)

// DestructiveStatefulDetector flags replacements and pure removals of STATEFUL resources.
type DestructiveStatefulDetector struct{}

func (DestructiveStatefulDetector) Name() string {
	return "destructive_stateful"
}

func (DestructiveStatefulDetector) Descriptors() []model.AnomalyDescriptor {
	return []model.AnomalyDescriptor{
		{
			Code:            model.AnomalyDestructiveStatefulChange,
			Title:           "Destructive Stateful Change",
			Description:     "A stateful resource (database, storage bucket, disk, or encryption key) is scheduled for permanent deletion or replacement, risking data loss or service disruption.",
			DefaultSeverity: model.SeverityCritical,
			Recommendation:  "Verify backups, lifecycle prevent_destroy, or moved blocks before applying.",
			Source:          "builtin",
		},
	}
}

func (DestructiveStatefulDetector) Detect(ctx *detector.DetectContext) ([]model.Anomaly, error) {
	tc := model.TerraformChangesFromDigest(ctx.Digest)
	if tc == nil {
		return nil, nil
	}

	var anomalies []model.Anomaly
	for _, r := range tc.Destructions.Replacements {
		if r.RiskTier != model.RiskTierStateful {
			continue
		}
		sev := model.SeverityCritical
		summary := fmt.Sprintf("Stateful resource %s is scheduled for destroy-before-create replacement.", r.Address)
		if r.Order == "create_before_destroy" {
			sev = model.SeverityHigh
			summary = fmt.Sprintf("Stateful resource %s is scheduled for create-before-destroy replacement (original instance is destroyed; check data-loss and naming-collision risk).", r.Address)
		}
		anomalies = append(anomalies, model.Anomaly{
			Code:           model.AnomalyDestructiveStatefulChange,
			Severity:       sev,
			Address:        r.Address,
			ModuleManaged:  r.ModuleAddress != "",
			RiskTier:       r.RiskTier,
			Summary:        summary,
			Recommendation: "Verify backups, lifecycle prevent_destroy, or moved blocks before applying.",
		})
	}

	for _, r := range tc.Destructions.PureRemovals {
		if r.RiskTier != model.RiskTierStateful {
			continue
		}
		anomalies = append(anomalies, model.Anomaly{
			Code:           model.AnomalyDestructiveStatefulChange,
			Severity:       model.SeverityCritical,
			Address:        r.Address,
			ModuleManaged:  r.ModuleAddress != "",
			RiskTier:       r.RiskTier,
			Summary:        fmt.Sprintf("Stateful resource %s is scheduled for permanent destruction.", r.Address),
			Recommendation: "Verify backups or use a removed block if the resource should only leave Terraform state.",
		})
	}

	return anomalies, nil
}

// UnknownReplaceTriggerDetector flags replacements triggered by attributes whose
// new value is not known until apply.
type UnknownReplaceTriggerDetector struct{}

func (UnknownReplaceTriggerDetector) Name() string {
	return "unknown_replace_trigger"
}

func (UnknownReplaceTriggerDetector) Descriptors() []model.AnomalyDescriptor {
	return []model.AnomalyDescriptor{
		{
			Code:            model.AnomalyUnknownReplaceTrigger,
			Title:           "Unknown Replace Trigger",
			Description:     "A force-new attribute listed in replace_paths resolves to (known after apply), indicating an upstream computed change may cascade into resource replacement.",
			DefaultSeverity: model.SeverityMedium,
			Recommendation:  "Verify upstream computed dependencies causing replacement before applying.",
			Source:          "builtin",
		},
	}
}

func (UnknownReplaceTriggerDetector) Detect(ctx *detector.DetectContext) ([]model.Anomaly, error) {
	tc := model.TerraformChangesFromDigest(ctx.Digest)
	if tc == nil {
		return nil, nil
	}

	var anomalies []model.Anomaly
	for _, r := range tc.Destructions.Replacements {
		if !r.UnknownReplaceTrigger {
			continue
		}
		anomalies = append(anomalies, model.Anomaly{
			Code:           model.AnomalyUnknownReplaceTrigger,
			Severity:       model.SeverityMedium,
			Address:        r.Address,
			ModuleManaged:  r.ModuleAddress != "",
			RiskTier:       r.RiskTier,
			Summary:        fmt.Sprintf("Replacement of %s is triggered by an attribute that is (known after apply).", r.Address),
			Evidence:       map[string]any{"replace_paths": r.ReplacePaths},
			Recommendation: "Verify upstream computed dependencies causing replacement before applying.",
		})
	}
	return anomalies, nil
}

// StandaloneNewResourceDetector flags non-allowlisted resources created directly
// in the root module outside any module call.
type StandaloneNewResourceDetector struct{}

func (StandaloneNewResourceDetector) Name() string {
	return "standalone_new_resource"
}

func (StandaloneNewResourceDetector) Descriptors() []model.AnomalyDescriptor {
	return []model.AnomalyDescriptor{
		{
			Code:            model.AnomalyStandaloneNewResource,
			Title:           "Standalone New Root Resource",
			Description:     "A non-allowlisted resource is being created directly in the root module instead of inside a reusable module.",
			DefaultSeverity: model.SeverityMedium,
			Recommendation:  "Encapsulate root resources inside a reusable module unless intentionally standalone.",
			Source:          "builtin",
		},
	}
}

func (StandaloneNewResourceDetector) Detect(ctx *detector.DetectContext) ([]model.Anomaly, error) {
	tc := model.TerraformChangesFromDigest(ctx.Digest)
	if tc == nil {
		return nil, nil
	}

	var anomalies []model.Anomaly
	for _, s := range tc.Creations.StandaloneRoot {
		if ctx.Config.IsStandaloneAllowlisted(s.Type, s.Address) {
			continue
		}
		sev := model.SeverityMedium
		if s.RiskTier == model.RiskTierStateful || s.RiskTier == model.RiskTierSecurity {
			sev = model.SeverityHigh
		}
		anomalies = append(anomalies, model.Anomaly{
			Code:           model.AnomalyStandaloneNewResource,
			Severity:       sev,
			Address:        s.Address,
			ModuleManaged:  false,
			RiskTier:       s.RiskTier,
			Summary:        fmt.Sprintf("New resource %s created directly in root module outside any module.", s.Address),
			Recommendation: "Encapsulate root resources inside a reusable module unless intentionally standalone.",
		})
	}
	return anomalies, nil
}

// StandaloneResourceChangeDetector flags non-allowlisted root-level resources
// undergoing updates, replacements, or deletions.
type StandaloneResourceChangeDetector struct{}

func (StandaloneResourceChangeDetector) Name() string {
	return "standalone_resource_change"
}

func (StandaloneResourceChangeDetector) Descriptors() []model.AnomalyDescriptor {
	return []model.AnomalyDescriptor{
		{
			Code:            model.AnomalyStandaloneResourceChange,
			Title:           "Standalone Root Resource Change",
			Description:     "An existing non-allowlisted resource defined directly in the root module is being updated, replaced, or deleted.",
			DefaultSeverity: model.SeverityLow,
			Recommendation:  "Verify root-level infrastructure changes directly or migrate to a module.",
			Source:          "builtin",
		},
	}
}

func (StandaloneResourceChangeDetector) Detect(ctx *detector.DetectContext) ([]model.Anomaly, error) {
	tc := model.TerraformChangesFromDigest(ctx.Digest)
	if tc == nil {
		return nil, nil
	}

	var anomalies []model.Anomaly
	emit := func(moduleAddr, resType, addr string, tier model.RiskTier, verb string) {
		if moduleAddr != "" || ctx.Config.IsStandaloneAllowlisted(resType, addr) {
			return
		}
		sev := model.SeverityLow
		if tier == model.RiskTierStateful || tier == model.RiskTierSecurity {
			sev = model.SeverityMedium
		}
		anomalies = append(anomalies, model.Anomaly{
			Code:           model.AnomalyStandaloneResourceChange,
			Severity:       sev,
			Address:        addr,
			ModuleManaged:  false,
			RiskTier:       tier,
			Summary:        fmt.Sprintf("Root-level standalone resource %s is being %s.", addr, verb),
			Recommendation: "Verify root-level infrastructure changes directly or migrate to a module.",
		})
	}

	for _, u := range tc.Updates {
		if u.Collapsed {
			continue
		}
		emit(u.ModuleAddress, u.Type, u.Address, u.RiskTier, "updated")
	}
	for _, r := range tc.Destructions.Replacements {
		emit(r.ModuleAddress, r.Type, r.Address, r.RiskTier, "replaced")
	}
	for _, r := range tc.Destructions.PureRemovals {
		if r.Collapsed {
			continue
		}
		emit(r.ModuleAddress, r.Type, r.Address, r.RiskTier, "deleted")
	}

	return anomalies, nil
}

// MovedWithMutationDetector flags resources carrying a previous_address that
// simultaneously update, replace, or delete state.
type MovedWithMutationDetector struct{}

func (MovedWithMutationDetector) Name() string {
	return "moved_with_mutation"
}

func (MovedWithMutationDetector) Descriptors() []model.AnomalyDescriptor {
	return []model.AnomalyDescriptor{
		{
			Code:            model.AnomalyMovedWithMutation,
			Title:           "Moved Resource With Mutation",
			Description:     "A resource addressed via a moved block also undergoes an update, replacement, or deletion in the same plan rather than a pure state-only rename.",
			DefaultSeverity: model.SeverityMedium,
			Recommendation:  "Verify that attribute mutations or replacements accompanying this moved block are intentional.",
			Source:          "builtin",
		},
	}
}

func (MovedWithMutationDetector) Detect(ctx *detector.DetectContext) ([]model.Anomaly, error) {
	tc := model.TerraformChangesFromDigest(ctx.Digest)
	if tc == nil {
		return nil, nil
	}
	data := extractDetectData(ctx)

	byAddr := make(map[string]*tfjson.ResourceChange, len(data.Managed))
	for _, rc := range data.Managed {
		if rc != nil {
			byAddr[rc.Address] = rc
		}
	}

	var anomalies []model.Anomaly
	for _, m := range tc.Moves {
		if !m.HasMutation {
			continue
		}
		moduleManaged := strings.HasPrefix(m.Address, "module.")
		var riskTier model.RiskTier
		if rc, ok := byAddr[m.Address]; ok {
			moduleManaged = rc.ModuleAddress != ""
			riskTier = ResolveRiskTier(ctx.Config, ctx.RiskTierOverrides, rc)
		}
		anomalies = append(anomalies, model.Anomaly{
			Code:           model.AnomalyMovedWithMutation,
			Severity:       model.SeverityMedium,
			Address:        m.Address,
			ModuleManaged:  moduleManaged,
			RiskTier:       riskTier,
			Summary:        fmt.Sprintf("Resource moved from %s to %s with accompanying state/attribute changes.", m.PreviousAddress, m.Address),
			Recommendation: "Verify that attribute mutations or replacements accompanying this moved block are intentional.",
		})
	}
	return anomalies, nil
}

// OutOfBandDriftDetector flags managed resources exhibiting out-of-band drift.
type OutOfBandDriftDetector struct{}

func (OutOfBandDriftDetector) Name() string {
	return "out_of_band_drift"
}

func (OutOfBandDriftDetector) Descriptors() []model.AnomalyDescriptor {
	return []model.AnomalyDescriptor{
		{
			Code:            model.AnomalyOutOfBandDrift,
			Title:           "Out-of-Band Drift",
			Description:     "Live cloud infrastructure differs from the prior Terraform state due to changes made outside Terraform.",
			DefaultSeverity: model.SeverityMedium,
			Recommendation:  "Review external console/API changes before reconciling state.",
			Source:          "builtin",
		},
	}
}

func (OutOfBandDriftDetector) Detect(ctx *detector.DetectContext) ([]model.Anomaly, error) {
	tc := model.TerraformChangesFromDigest(ctx.Digest)
	if tc == nil {
		return nil, nil
	}
	data := extractDetectData(ctx)

	driftByAddr := make(map[string]*tfjson.ResourceChange, len(data.Drift))
	for _, rd := range data.Drift {
		if rd != nil {
			driftByAddr[rd.Address] = rd
		}
	}
	managedByAddr := make(map[string]*tfjson.ResourceChange, len(data.Managed))
	for _, rc := range data.Managed {
		if rc != nil {
			managedByAddr[rc.Address] = rc
		}
	}

	var anomalies []model.Anomaly
	for _, dr := range tc.Drift {
		rd := driftByAddr[dr.Address]
		if rd != nil && rd.Change != nil {
			var red redact.Result
			if data.DriftRedactions != nil {
				red = data.DriftRedactions[dr.Address]
			}
			keys := dr.ChangedKeys
			if len(keys) == 0 && !rd.Change.Actions.Delete() && !rd.Change.Actions.Create() && !rd.Change.Actions.Replace() {
				keys = diff.Compute(rd.Change.Before, rd.Change.After, rd.Change.AfterUnknown, red, 0, false).ChangedKeys
			}
			if _, meaningful := FilterMeaningfulDriftKeys(rd, keys, red, data.Config, managedByAddr[dr.Address], ctx.Config); !meaningful {
				continue
			}
		} else if len(dr.ChangedKeys) > 0 && ctx.Config != nil {
			resType := ""
			if rd != nil {
				resType = rd.Type
			}
			hasMeaningful := false
			for _, k := range dr.ChangedKeys {
				if !ctx.Config.IsDriftAttributeIgnored(resType, k) && !ctx.Config.IsProviderManagedDriftAttribute(resType, k) {
					hasMeaningful = true
					break
				}
			}
			if !hasMeaningful {
				continue
			}
		}

		sev := model.SeverityMedium
		if dr.RiskTier == model.RiskTierSecurity || dr.RiskTier == model.RiskTierNetwork {
			sev = model.SeverityHigh
		}
		moduleManaged := strings.HasPrefix(dr.Address, "module.")
		if rd != nil {
			moduleManaged = rd.ModuleAddress != ""
		}
		anomalies = append(anomalies, model.Anomaly{
			Code:           model.AnomalyOutOfBandDrift,
			Severity:       sev,
			Address:        dr.Address,
			ModuleManaged:  moduleManaged,
			RiskTier:       dr.RiskTier,
			Summary:        fmt.Sprintf("Out-of-band drift detected on %s.", dr.Address),
			Recommendation: "Review external console/API changes before reconciling state.",
		})
	}
	return anomalies, nil
}

// BreakingOutputDetector flags deleted root outputs that may break downstream remote state consumers.
type BreakingOutputDetector struct{}

func (BreakingOutputDetector) Name() string {
	return "breaking_output_change"
}

func (BreakingOutputDetector) Descriptors() []model.AnomalyDescriptor {
	return []model.AnomalyDescriptor{
		{
			Code:            model.AnomalyBreakingOutputChange,
			Title:           "Breaking Output Change",
			Description:     "A root module output is being deleted, which can break downstream workspaces reading it via terraform_remote_state.",
			DefaultSeverity: model.SeverityMedium,
			Recommendation:  "Verify no downstream workspaces consume this output via terraform_remote_state.",
			Source:          "builtin",
		},
	}
}

func (BreakingOutputDetector) Detect(ctx *detector.DetectContext) ([]model.Anomaly, error) {
	tc := model.TerraformChangesFromDigest(ctx.Digest)
	if tc == nil {
		return nil, nil
	}

	var anomalies []model.Anomaly
	for _, oc := range tc.OutputChanges {
		if len(oc.Actions) == 1 && oc.Actions[0] == "delete" {
			anomalies = append(anomalies, model.Anomaly{
				Code:           model.AnomalyBreakingOutputChange,
				Severity:       model.SeverityMedium,
				Address:        "output." + oc.Name,
				ModuleManaged:  false,
				Summary:        fmt.Sprintf("Root output %q is being deleted.", oc.Name),
				Recommendation: "Verify no downstream workspaces consume this output via terraform_remote_state.",
			})
		}
	}
	return anomalies, nil
}

// FailedCheckDetector flags failed or errored check blocks, preconditions, and postconditions.
type FailedCheckDetector struct{}

func (FailedCheckDetector) Name() string {
	return "failed_check"
}

func (FailedCheckDetector) Descriptors() []model.AnomalyDescriptor {
	return []model.AnomalyDescriptor{
		{
			Code:            model.AnomalyFailedCheck,
			Title:           "Failed Condition Check",
			Description:     "A Terraform check block, precondition, or postcondition evaluated to fail or error during planning.",
			DefaultSeverity: model.SeverityHigh,
			Recommendation:  "Resolve the failing check condition before applying.",
			Source:          "builtin",
		},
	}
}

func (FailedCheckDetector) Detect(ctx *detector.DetectContext) ([]model.Anomaly, error) {
	tc := model.TerraformChangesFromDigest(ctx.Digest)
	if tc == nil {
		return nil, nil
	}
	data := extractDetectData(ctx)

	checksByAddr := make(map[string]tfjson.CheckResultStatic, len(data.Checks))
	for _, chk := range data.Checks {
		addr := chk.Address.ToDisplay
		if addr == "" {
			addr = chk.Address.Name
		}
		checksByAddr[addr] = chk
	}

	var anomalies []model.Anomaly
	for _, fc := range tc.FailedChecks {
		moduleManaged := strings.HasPrefix(fc.Address, "module.")
		if chk, ok := checksByAddr[fc.Address]; ok {
			moduleManaged = chk.Address.Module != ""
		}
		anomalies = append(anomalies, model.Anomaly{
			Code:           model.AnomalyFailedCheck,
			Severity:       model.SeverityHigh,
			Address:        fc.Address,
			ModuleManaged:  moduleManaged,
			Summary:        fmt.Sprintf("Terraform check %s reported status %q.", fc.Address, fc.Status),
			Evidence:       map[string]any{"messages": fc.Messages},
			Recommendation: "Resolve the failing check condition before applying.",
		})
	}
	return anomalies, nil
}
