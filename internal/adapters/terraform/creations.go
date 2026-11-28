package terraform

import (
	"github.com/ardikabs/anydiff/internal/diff"
	"github.com/ardikabs/anydiff/internal/redact"
	"github.com/ardikabs/anydiff/pkg/config"
	"github.com/ardikabs/anydiff/pkg/model"
	tfjson "github.com/hashicorp/terraform-json"
)

type freshModuleAcc struct {
	moduleAddress     string
	source            string
	versionConstraint string
	resourceCount     int
	riskTiers         map[model.RiskTier]struct{}
}

func handleImport(
	rc *tfjson.ResourceChange,
	red redact.Result,
	riskTier model.RiskTier,
	cfg *config.Config,
	verboseDiffs bool,
	tc *model.TerraformChanges,
) {
	importID := rc.Change.Importing.ID
	if importID == "" && rc.Change.Importing.Unknown {
		importID = "(unknown)"
	}

	entry := model.ImportEntry{
		Address:       rc.Address,
		ModuleAddress: rc.ModuleAddress,
		Type:          rc.Type,
		RiskTier:      riskTier,
		ImportID:      importID,
		Actions:       ActionsToStrings(rc.Change.Actions),
	}

	actions := rc.Change.Actions
	if actions.Update() || actions.Replace() {
		diffRes := diff.Compute(rc.Change.Before, rc.Change.After, rc.Change.AfterUnknown, red, cfg.MaxDiffBytes, verboseDiffs)
		entry.ChangedKeys = diffRes.ChangedKeys
		if riskTier != model.RiskTierStandard || verboseDiffs || actions.Replace() {
			entry.DiffTruncated = diffRes.DiffTruncated
			entry.Diff = diffRes.Diff
		}
	}

	tc.Creations.Imports = append(tc.Creations.Imports, entry)

	// Route any accompanying state mutation or destruction through its classification
	// bucket without double-counting stats (stats.import already accounts for this resource).
	switch {
	case actions.Update():
		handleUpdate(rc, red, riskTier, cfg, verboseDiffs, tc)
	case actions.Replace():
		handleReplacement(rc, red, riskTier, cfg, verboseDiffs, tc)
	case actions.Delete():
		handlePureRemoval(rc, riskTier, cfg, tc)
	case actions.Forget():
		handleForget(rc, riskTier, tc)
	}
}

func handleCreate(
	rc *tfjson.ResourceChange,
	riskTier model.RiskTier,
	cfg *config.Config,
	planConfig *tfjson.Config,
	priorModules map[string]struct{},
	freshModules map[string]*freshModuleAcc,
	tc *model.TerraformChanges,
) {
	if rc.ModuleAddress != "" {
		if _, exists := priorModules[rc.ModuleAddress]; !exists {
			acc, ok := freshModules[rc.ModuleAddress]
			if !ok {
				meta := ResolveModuleMeta(planConfig, rc.ModuleAddress)
				acc = &freshModuleAcc{
					moduleAddress:     rc.ModuleAddress,
					source:            meta.Source,
					versionConstraint: meta.VersionConstraint,
					riskTiers:         make(map[model.RiskTier]struct{}),
				}
				freshModules[rc.ModuleAddress] = acc
			}
			acc.resourceCount++
			acc.riskTiers[riskTier] = struct{}{}
			return
		}

		tc.Creations.ExistingModuleAdditions = append(
			tc.Creations.ExistingModuleAdditions,
			model.ModuleAddition{
				Address:       rc.Address,
				ModuleAddress: rc.ModuleAddress,
				Type:          rc.Type,
				RiskTier:      riskTier,
				KeyAttributes: diff.ExtractKeyAttributes(rc.Change.After, cfg.IdentityFields),
			},
		)
		return
	}

	tc.Creations.StandaloneRoot = append(
		tc.Creations.StandaloneRoot,
		model.StandaloneCreation{
			Address:       rc.Address,
			Type:          rc.Type,
			RiskTier:      riskTier,
			KeyAttributes: diff.ExtractKeyAttributes(rc.Change.After, cfg.IdentityFields),
		},
	)
}

func finalizeFreshModules(freshMap map[string]*freshModuleAcc, tc *model.TerraformChanges) {
	for _, acc := range freshMap {
		tiers := make([]model.RiskTier, 0, len(acc.riskTiers))
		for t := range acc.riskTiers {
			tiers = append(tiers, t)
		}
		tc.Creations.FreshModules = append(tc.Creations.FreshModules, model.FreshModule{
			ModuleAddress:     acc.moduleAddress,
			Source:            acc.source,
			VersionConstraint: acc.versionConstraint,
			ResourceCount:     acc.resourceCount,
			RiskTiers:         tiers,
		})
	}
}
