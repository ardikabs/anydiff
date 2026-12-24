package terraform

import (
	"sort"
	"strings"

	"github.com/ardikabs/anydiff/internal/adapters/terraform/detectors"
	"github.com/ardikabs/anydiff/internal/diff"
	"github.com/ardikabs/anydiff/internal/redact"
	"github.com/ardikabs/anydiff/pkg/config"
	"github.com/ardikabs/anydiff/pkg/model"
	tfjson "github.com/hashicorp/terraform-json"
)

func analyzeDrift(
	drifts []RedactedResourceItem,
	planConfig *tfjson.Config,
	managedChanges []*tfjson.ResourceChange,
	cfg *config.Config,
	riskOverrides map[string]model.RiskTier,
	digest *model.Digest,
	tc *model.TerraformChanges,
) {
	if len(drifts) == 0 {
		return
	}
	managedByAddr := make(map[string]*tfjson.ResourceChange, len(managedChanges))
	for _, rc := range managedChanges {
		if rc != nil {
			managedByAddr[rc.Address] = rc
		}
	}

	for _, item := range drifts {
		rd := item.RC
		if rd == nil || rd.Change == nil {
			continue
		}
		riskTier := detectors.ResolveRiskTier(cfg, riskOverrides, rd)
		diffRes := diff.Compute(rd.Change.Before, rd.Change.After, rd.Change.AfterUnknown, item.Red, cfg.MaxDiffBytes, false)

		meaningfulKeys, ok := detectors.FilterMeaningfulDriftKeys(
			rd, diffRes.ChangedKeys, item.Red, planConfig, managedByAddr[rd.Address], cfg,
		)
		if !ok {
			continue
		}

		tc.Drift = append(tc.Drift, model.DriftEntry{
			Address:     rd.Address,
			RiskTier:    riskTier,
			Actions:     ActionsToStrings(rd.Change.Actions),
			ChangedKeys: meaningfulKeys,
		})
		digest.Stats[model.StatDrift]++
	}
}

func analyzeOutputs(outputs []RedactedOutputItem, tc *model.TerraformChanges) {
	for _, item := range outputs {
		name := item.Name
		oc := item.OC
		if oc == nil {
			continue
		}
		redRes := item.Red

		sensitive := IsOutputSensitive(oc, redRes)
		entry := model.OutputChangeEntry{
			Name:      name,
			Actions:   ActionsToStrings(oc.Actions),
			Sensitive: sensitive,
		}
		if sensitive {
			if redRes.Root != nil {
				entry.AfterUnknown = redRes.Root.AfterUnknown || redRes.Root.DescendantUnknown
				entry.ValueChanged = redRes.Root.ValueChanged
			} else {
				entry.AfterUnknown = redact.ContainsUnknown(oc.AfterUnknown)
			}
		}

		tc.OutputChanges = append(tc.OutputChanges, entry)
	}
}

// IsOutputSensitive reports whether an output value has sensitive markers or redacted fields.
func IsOutputSensitive(oc *tfjson.Change, red redact.Result) bool {
	if red.RedactedCount > 0 {
		return true
	}
	if b, ok := oc.BeforeSensitive.(bool); ok && b {
		return true
	}
	if b, ok := oc.AfterSensitive.(bool); ok && b {
		return true
	}
	return false
}

// CollectCheckMessages extracts non-empty failure or warning messages from a check block.
func CollectCheckMessages(chk tfjson.CheckResultStatic) []string {
	var messages []string
	for _, inst := range chk.Instances {
		for _, prob := range inst.Problems {
			if prob.Message != "" {
				messages = append(messages, prob.Message)
			}
		}
	}
	if messages == nil {
		messages = []string{}
	}
	return messages
}

func analyzeChecks(checks []tfjson.CheckResultStatic, tc *model.TerraformChanges) {
	for _, chk := range checks {
		if chk.Status != tfjson.CheckStatusFail && chk.Status != tfjson.CheckStatusError {
			continue
		}
		messages := CollectCheckMessages(chk)

		addr := chk.Address.ToDisplay
		if addr == "" {
			addr = chk.Address.Name
		}

		tc.FailedChecks = append(tc.FailedChecks, model.FailedCheckEntry{
			Address:  addr,
			Status:   string(chk.Status),
			Messages: messages,
		})
	}
}

// collapseRepetitiveResources collapses repetitive changes across existing_module_additions,
// updates, and pure_removals. It runs after anomaly detection and policy filtering.
func collapseRepetitiveResources(digest *model.Digest, tc *model.TerraformChanges, explained map[string]struct{}, cfg *config.Config) {
	if tc == nil || cfg == nil {
		return
	}
	threshold := cfg.CollapseCount
	if threshold <= 0 {
		return
	}

	anomalousAddrs := collectAnomalousAddresses(digest, explained)
	tc.Creations.ExistingModuleAdditions = collapseModuleAdditions(tc.Creations.ExistingModuleAdditions, anomalousAddrs, threshold)
	tc.Updates = collapseUpdates(tc.Updates, anomalousAddrs, threshold)
	tc.Destructions.PureRemovals = collapsePureRemovals(tc.Destructions.PureRemovals, anomalousAddrs, threshold)
}

func collectAnomalousAddresses(digest *model.Digest, explained map[string]struct{}) map[string]bool {
	out := make(map[string]bool, len(digest.Anomalies)+len(explained))
	for addr := range explained {
		out[addr] = true
	}
	for _, a := range digest.Anomalies {
		if a.Address != "" {
			out[a.Address] = true
		}
		if a.Evidence != nil {
			for _, key := range []string{"delete_address", "create_address"} {
				if v, ok := a.Evidence[key].(string); ok && v != "" {
					out[v] = true
				}
			}
			for _, key := range []string{"delete_addresses", "create_addresses"} {
				if sl, ok := a.Evidence[key].([]string); ok {
					for _, v := range sl {
						if v != "" {
							out[v] = true
						}
					}
				}
			}
		}
	}
	return out
}

type collapseGroupKey struct {
	ModuleAddress string
	Type          string
	RiskTier      model.RiskTier
	ChangedKeys   string
}

func isCollapseEligible(tier model.RiskTier, allowSecNet bool, addr string, alreadyCollapsed bool, anomalous map[string]bool) bool {
	if alreadyCollapsed || addr == "" || anomalous[addr] {
		return false
	}
	switch tier {
	case model.RiskTierStandard:
		return true
	case model.RiskTierNetwork, model.RiskTierSecurity:
		return allowSecNet
	default: // STATEFUL never collapses
		return false
	}
}

func collapseModuleAdditions(items []model.ModuleAddition, anomalous map[string]bool, threshold int) []model.ModuleAddition {
	if len(items) < threshold {
		return items
	}
	var out []model.ModuleAddition
	groups := make(map[collapseGroupKey][]model.ModuleAddition)
	var order []collapseGroupKey

	for _, item := range items {
		if !isCollapseEligible(item.RiskTier, true, item.Address, item.Collapsed, anomalous) {
			out = append(out, item)
			continue
		}
		key := collapseGroupKey{
			ModuleAddress: item.ModuleAddress,
			Type:          item.Type,
			RiskTier:      item.RiskTier,
		}
		if _, exists := groups[key]; !exists {
			order = append(order, key)
		}
		groups[key] = append(groups[key], item)
	}

	for _, key := range order {
		grp := groups[key]
		if len(grp) < threshold {
			out = append(out, grp...)
			continue
		}
		sort.Slice(grp, func(i, j int) bool { return grp[i].Address < grp[j].Address })
		samples := make([]string, 0, 2)
		for i := 0; i < len(grp) && i < 2; i++ {
			samples = append(samples, grp[i].Address)
		}
		out = append(out, model.ModuleAddition{
			Collapsed:       true,
			ModuleAddress:   key.ModuleAddress,
			Type:            key.Type,
			RiskTier:        key.RiskTier,
			Count:           len(grp),
			SampleAddresses: samples,
		})
	}
	if out == nil {
		return []model.ModuleAddition{}
	}
	return out
}

func collapseUpdates(items []model.UpdateEntry, anomalous map[string]bool, threshold int) []model.UpdateEntry {
	if len(items) < threshold {
		return items
	}
	var out []model.UpdateEntry
	groups := make(map[collapseGroupKey][]model.UpdateEntry)
	var order []collapseGroupKey

	for _, item := range items {
		if !isCollapseEligible(item.RiskTier, true, item.Address, item.Collapsed, anomalous) {
			out = append(out, item)
			continue
		}
		ck := make([]string, len(item.ChangedKeys))
		copy(ck, item.ChangedKeys)
		sort.Strings(ck)

		key := collapseGroupKey{
			ModuleAddress: item.ModuleAddress,
			Type:          item.Type,
			RiskTier:      item.RiskTier,
			ChangedKeys:   strings.Join(ck, "\x00"),
		}
		if _, exists := groups[key]; !exists {
			order = append(order, key)
		}
		groups[key] = append(groups[key], item)
	}

	for _, key := range order {
		grp := groups[key]
		if len(grp) < threshold {
			out = append(out, grp...)
			continue
		}
		sort.Slice(grp, func(i, j int) bool { return grp[i].Address < grp[j].Address })
		samples := make([]string, 0, 2)
		for i := 0; i < len(grp) && i < 2; i++ {
			samples = append(samples, grp[i].Address)
		}
		out = append(out, model.UpdateEntry{
			Collapsed:       true,
			ModuleAddress:   key.ModuleAddress,
			Type:            key.Type,
			RiskTier:        key.RiskTier,
			ChangedKeys:     grp[0].ChangedKeys,
			Count:           len(grp),
			SampleAddresses: samples,
		})
	}
	if out == nil {
		return []model.UpdateEntry{}
	}
	return out
}

func collapsePureRemovals(items []model.RemovalEntry, anomalous map[string]bool, threshold int) []model.RemovalEntry {
	if len(items) < threshold {
		return items
	}
	var out []model.RemovalEntry
	groups := make(map[collapseGroupKey][]model.RemovalEntry)
	var order []collapseGroupKey

	for _, item := range items {
		// Only STANDARD tier is eligible for collapsing pure removals.
		if !isCollapseEligible(item.RiskTier, false, item.Address, item.Collapsed, anomalous) {
			out = append(out, item)
			continue
		}
		key := collapseGroupKey{
			ModuleAddress: item.ModuleAddress,
			Type:          item.Type,
			RiskTier:      item.RiskTier,
		}
		if _, exists := groups[key]; !exists {
			order = append(order, key)
		}
		groups[key] = append(groups[key], item)
	}

	for _, key := range order {
		grp := groups[key]
		if len(grp) < threshold {
			out = append(out, grp...)
			continue
		}
		sort.Slice(grp, func(i, j int) bool { return grp[i].Address < grp[j].Address })
		samples := make([]string, 0, 2)
		for i := 0; i < len(grp) && i < 2; i++ {
			samples = append(samples, grp[i].Address)
		}
		out = append(out, model.RemovalEntry{
			Collapsed:       true,
			ModuleAddress:   key.ModuleAddress,
			Type:            key.Type,
			RiskTier:        key.RiskTier,
			Count:           len(grp),
			SampleAddresses: samples,
		})
	}
	if out == nil {
		return []model.RemovalEntry{}
	}
	return out
}

// MatchesAddressPrefix reports whether addr matches prefix on a clean Terraform
// address boundary (exact match, or followed by '.' or '[').
func MatchesAddressPrefix(addr, prefix string) bool {
	if prefix == "" {
		return true
	}
	if addr == prefix {
		return true
	}
	if !strings.HasPrefix(addr, prefix) {
		return false
	}
	if strings.HasSuffix(prefix, ".") || strings.HasSuffix(prefix, "[") {
		return true
	}
	next := addr[len(prefix)]
	return next == '.' || next == '['
}

func applyFilter(digest *model.Digest, tc *model.TerraformChanges, prefix string) {
	prefix = strings.TrimSpace(prefix)
	if prefix == "" || digest == nil || tc == nil {
		return
	}

	filteredAnomalies := make([]model.Anomaly, 0, len(digest.Anomalies))
	for _, a := range digest.Anomalies {
		if anomalyMatchesFilter(a, prefix) {
			filteredAnomalies = append(filteredAnomalies, a)
		}
	}
	digest.Anomalies = filteredAnomalies

	filteredFresh := make([]model.FreshModule, 0, len(tc.Creations.FreshModules))
	for _, fm := range tc.Creations.FreshModules {
		if MatchesAddressPrefix(fm.ModuleAddress, prefix) || MatchesAddressPrefix(prefix, fm.ModuleAddress) {
			filteredFresh = append(filteredFresh, fm)
		}
	}
	tc.Creations.FreshModules = filteredFresh

	filteredAdd := make([]model.ModuleAddition, 0, len(tc.Creations.ExistingModuleAdditions))
	for _, item := range tc.Creations.ExistingModuleAdditions {
		if item.Collapsed {
			if matchesCollapsed(item.ModuleAddress, item.Type, item.SampleAddresses, prefix) {
				filteredAdd = append(filteredAdd, item)
			}
		} else if MatchesAddressPrefix(item.Address, prefix) {
			filteredAdd = append(filteredAdd, item)
		}
	}
	tc.Creations.ExistingModuleAdditions = filteredAdd

	filteredStandalone := make([]model.StandaloneCreation, 0, len(tc.Creations.StandaloneRoot))
	for _, item := range tc.Creations.StandaloneRoot {
		if MatchesAddressPrefix(item.Address, prefix) {
			filteredStandalone = append(filteredStandalone, item)
		}
	}
	tc.Creations.StandaloneRoot = filteredStandalone

	filteredImports := make([]model.ImportEntry, 0, len(tc.Creations.Imports))
	for _, item := range tc.Creations.Imports {
		if MatchesAddressPrefix(item.Address, prefix) {
			filteredImports = append(filteredImports, item)
		}
	}
	tc.Creations.Imports = filteredImports

	filteredReplacements := make([]model.ReplacementEntry, 0, len(tc.Destructions.Replacements))
	for _, item := range tc.Destructions.Replacements {
		if MatchesAddressPrefix(item.Address, prefix) {
			filteredReplacements = append(filteredReplacements, item)
		}
	}
	tc.Destructions.Replacements = filteredReplacements

	filteredRemovals := make([]model.RemovalEntry, 0, len(tc.Destructions.PureRemovals))
	for _, item := range tc.Destructions.PureRemovals {
		if item.Collapsed {
			if matchesCollapsed(item.ModuleAddress, item.Type, item.SampleAddresses, prefix) {
				filteredRemovals = append(filteredRemovals, item)
			}
		} else if MatchesAddressPrefix(item.Address, prefix) {
			filteredRemovals = append(filteredRemovals, item)
		}
	}
	tc.Destructions.PureRemovals = filteredRemovals

	filteredForgets := make([]model.ForgetEntry, 0, len(tc.Destructions.Forgets))
	for _, item := range tc.Destructions.Forgets {
		if MatchesAddressPrefix(item.Address, prefix) {
			filteredForgets = append(filteredForgets, item)
		}
	}
	tc.Destructions.Forgets = filteredForgets

	filteredUpdates := make([]model.UpdateEntry, 0, len(tc.Updates))
	for _, item := range tc.Updates {
		if item.Collapsed {
			if matchesCollapsed(item.ModuleAddress, item.Type, item.SampleAddresses, prefix) {
				filteredUpdates = append(filteredUpdates, item)
			}
		} else if MatchesAddressPrefix(item.Address, prefix) {
			filteredUpdates = append(filteredUpdates, item)
		}
	}
	tc.Updates = filteredUpdates

	filteredMoves := make([]model.MoveEntry, 0, len(tc.Moves))
	for _, item := range tc.Moves {
		if MatchesAddressPrefix(item.Address, prefix) || MatchesAddressPrefix(item.PreviousAddress, prefix) {
			filteredMoves = append(filteredMoves, item)
		}
	}
	tc.Moves = filteredMoves

	filteredDrift := make([]model.DriftEntry, 0, len(tc.Drift))
	for _, item := range tc.Drift {
		if MatchesAddressPrefix(item.Address, prefix) {
			filteredDrift = append(filteredDrift, item)
		}
	}
	tc.Drift = filteredDrift

	filteredOutputs := make([]model.OutputChangeEntry, 0, len(tc.OutputChanges))
	for _, item := range tc.OutputChanges {
		if MatchesAddressPrefix(item.Name, prefix) || MatchesAddressPrefix("output."+item.Name, prefix) {
			filteredOutputs = append(filteredOutputs, item)
		}
	}
	tc.OutputChanges = filteredOutputs

	filteredChecks := make([]model.FailedCheckEntry, 0, len(tc.FailedChecks))
	for _, item := range tc.FailedChecks {
		if MatchesAddressPrefix(item.Address, prefix) {
			filteredChecks = append(filteredChecks, item)
		}
	}
	tc.FailedChecks = filteredChecks
}

func anomalyMatchesFilter(a model.Anomaly, prefix string) bool {
	if MatchesAddressPrefix(a.Address, prefix) {
		return true
	}
	// Base-address structural anomalies (e.g. TF_COUNT_INDEX_SHIFT on module.net.aws_subnet.private)
	// should remain visible when drilling into a child instance like ...private[1].
	if (a.Code == model.AnomalyCountIndexShift || a.Code == model.AnomalyIncompleteRepetitionMigration) &&
		MatchesAddressPrefix(prefix, a.Address) {
		return true
	}
	if a.Evidence != nil {
		for _, k := range []string{"delete_address", "create_address"} {
			if s, ok := a.Evidence[k].(string); ok && MatchesAddressPrefix(s, prefix) {
				return true
			}
		}
		for _, k := range []string{"delete_addresses", "create_addresses"} {
			if sl, ok := a.Evidence[k].([]string); ok {
				for _, s := range sl {
					if MatchesAddressPrefix(s, prefix) {
						return true
					}
				}
			}
		}
	}
	return false
}

func matchesCollapsed(moduleAddr, resType string, samples []string, prefix string) bool {
	if moduleAddr != "" && MatchesAddressPrefix(moduleAddr, prefix) {
		return true
	}
	typeBase := resType
	if moduleAddr != "" {
		typeBase = moduleAddr + "." + resType
	}
	if MatchesAddressPrefix(typeBase, prefix) {
		return true
	}
	for _, s := range samples {
		if MatchesAddressPrefix(s, prefix) {
			return true
		}
	}
	return false
}
