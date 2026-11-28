package detectors

import (
	"encoding/json"
	"fmt"
	"sort"

	"github.com/ardikabs/anydiff/internal/detector"
	"github.com/ardikabs/anydiff/internal/diff"
	"github.com/ardikabs/anydiff/pkg/model"
	tfjson "github.com/hashicorp/terraform-json"
)

type baseResourceKey struct {
	ModuleAddress string
	Type          string
	Name          string
}

type moduleCountGroupKey struct {
	BaseModuleAddress string
	RelativeResource  string
}

type shiftPairRecord struct {
	From                  string
	To                    string
	Similarity            float64
	MatchedIdentityFields []string
	RelResource           string
}

type shiftCandidateResult struct {
	Direction       diff.ShiftDirection
	Offset          int
	TailEvents      []string
	Pairs           []shiftPairRecord
	AvgSimilarity   float64
	InvolvedAddrs   []string
	HighestRiskTier model.RiskTier
}

type moduleShiftConsolidation struct {
	BaseModuleAddress string
	RiskTier          model.RiskTier
	Offset            int
	TailEvents        map[string]struct{}
	Pairs             []shiftPairRecord
	AffectedResources map[string]struct{}
}

// RepetitionMigrationDetector detects count-to-for_each (or reverse) switches
// lacking moved blocks by pairing delete_because_wrong_repetition with creates.
type RepetitionMigrationDetector struct{}

func (RepetitionMigrationDetector) Name() string {
	return "repetition_migration"
}

func (RepetitionMigrationDetector) Descriptors() []model.AnomalyDescriptor {
	return []model.AnomalyDescriptor{
		{
			Code:            model.AnomalyIncompleteRepetitionMigration,
			Title:           "Incomplete Repetition Migration",
			Description:     "A resource switched between count and for_each (or single-instance) without moved blocks, causing Terraform to delete old state instances and create new ones.",
			DefaultSeverity: model.SeverityHigh,
			Recommendation:  "Add moved blocks to migrate existing state instances across count/for_each repetition modes without destruction.",
			Source:          "builtin",
		},
	}
}

func (RepetitionMigrationDetector) Detect(ctx *detector.DetectContext) ([]model.Anomaly, error) {
	data := extractDetectData(ctx)
	if len(data.Managed) == 0 {
		return nil, nil
	}

	type repAcc struct {
		wrongRepDeletes []*tfjson.ResourceChange
		creates         []*tfjson.ResourceChange
	}

	groups := make(map[baseResourceKey]*repAcc)
	for _, rc := range data.Managed {
		if rc == nil || rc.Change == nil || rc.PreviousAddress != "" || rc.Change.Importing != nil {
			continue
		}
		if _, skip := ctx.Explained[rc.Address]; skip {
			continue
		}
		key := baseResourceKey{ModuleAddress: rc.ModuleAddress, Type: rc.Type, Name: rc.Name}
		acc, exists := groups[key]
		if !exists {
			acc = &repAcc{}
			groups[key] = acc
		}
		switch {
		case rc.Change.Actions.Delete() && rc.ActionReason == tfjson.ActionReasonDeleteBecauseWrongRepetition:
			acc.wrongRepDeletes = append(acc.wrongRepDeletes, rc)
		case rc.Change.Actions.Create():
			acc.creates = append(acc.creates, rc)
		}
	}

	keys := make([]baseResourceKey, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		return formatResourceBaseAddress(keys[i].ModuleAddress, keys[i].Type, keys[i].Name) <
			formatResourceBaseAddress(keys[j].ModuleAddress, keys[j].Type, keys[j].Name)
	})

	var anomalies []model.Anomaly
	for _, key := range keys {
		acc := groups[key]
		if len(acc.wrongRepDeletes) == 0 || len(acc.creates) == 0 {
			continue
		}

		delAddrs := make([]string, 0, len(acc.wrongRepDeletes))
		for _, rc := range acc.wrongRepDeletes {
			delAddrs = append(delAddrs, rc.Address)
			ctx.Explained[rc.Address] = struct{}{}
		}
		sort.Strings(delAddrs)

		createAddrs := make([]string, 0, len(acc.creates))
		for _, rc := range acc.creates {
			createAddrs = append(createAddrs, rc.Address)
			ctx.Explained[rc.Address] = struct{}{}
		}
		sort.Strings(createAddrs)

		baseAddr := formatResourceBaseAddress(key.ModuleAddress, key.Type, key.Name)
		tier := ctx.Config.ClassifyRiskTier(key.Type)
		for _, rc := range acc.wrongRepDeletes {
			rt := ResolveRiskTier(ctx.Config, ctx.RiskTierOverrides, rc)
			if model.RiskTierRank(rt) > model.RiskTierRank(tier) {
				tier = rt
			}
		}
		for _, rc := range acc.creates {
			rt := ResolveRiskTier(ctx.Config, ctx.RiskTierOverrides, rc)
			if model.RiskTierRank(rt) > model.RiskTierRank(tier) {
				tier = rt
			}
		}

		anomalies = append(anomalies, model.Anomaly{
			Code:          model.AnomalyIncompleteRepetitionMigration,
			Severity:      model.SeverityHigh,
			Address:       baseAddr,
			ModuleManaged: key.ModuleAddress != "",
			RiskTier:      tier,
			Summary:       fmt.Sprintf("Repetition mode switched on %s without moved blocks (%d delete, %d create).", baseAddr, len(delAddrs), len(createAddrs)),
			Evidence: map[string]any{
				"delete_addresses": delAddrs,
				"create_addresses": createAddrs,
			},
			Recommendation: "Add moved blocks to migrate existing state instances across count/for_each repetition modes without destruction.",
		})
	}

	return anomalies, nil
}

// CountIndexShiftDetector detects mid-list count removals or insertions across
// both resource-level and module-level numeric count indices.
type CountIndexShiftDetector struct{}

func (CountIndexShiftDetector) Name() string {
	return "count_index_shift"
}

func (CountIndexShiftDetector) Descriptors() []model.AnomalyDescriptor {
	return []model.AnomalyDescriptor{
		{
			Code:            model.AnomalyCountIndexShift,
			Title:           "Count Index Shift",
			Description:     "Removing or inserting an element in a count-indexed resource or module shifted subsequent numeric indices, causing unexpected updates or replacements.",
			DefaultSeverity: model.SeverityHigh,
			Recommendation:  "Hold apply. Refactor from count (list) to for_each (map keyed by stable identifier) and add moved blocks.",
			Source:          "builtin",
		},
	}
}

func (CountIndexShiftDetector) Detect(ctx *detector.DetectContext) ([]model.Anomaly, error) {
	data := extractDetectData(ctx)
	if len(data.Managed) == 0 {
		return nil, nil
	}

	threshold := ctx.Config.CountShiftSimilarity
	if threshold <= 0 {
		threshold = 0.70
	}

	var anomalies []model.Anomaly

	// Resource-level numeric count grouping.
	resGroups := make(map[baseResourceKey]map[int]*tfjson.ResourceChange)
	wrongRepKeys := make(map[baseResourceKey]bool)
	for _, rc := range data.Managed {
		if rc == nil || rc.Change == nil || rc.PreviousAddress != "" || rc.Change.Importing != nil {
			continue
		}
		key := baseResourceKey{ModuleAddress: rc.ModuleAddress, Type: rc.Type, Name: rc.Name}
		if _, skip := ctx.Explained[rc.Address]; skip {
			if rc.Change.Actions.Delete() && rc.ActionReason == tfjson.ActionReasonDeleteBecauseWrongRepetition {
				wrongRepKeys[key] = true
			}
			continue
		}
		idx, ok := parseNumericIndex(rc.Index)
		if !ok {
			continue
		}
		m, exists := resGroups[key]
		if !exists {
			m = make(map[int]*tfjson.ResourceChange)
			resGroups[key] = m
		}
		m[idx] = rc
	}

	resKeys := make([]baseResourceKey, 0, len(resGroups))
	for k := range resGroups {
		if wrongRepKeys[k] {
			continue
		}
		resKeys = append(resKeys, k)
	}
	sort.Slice(resKeys, func(i, j int) bool {
		return formatResourceBaseAddress(resKeys[i].ModuleAddress, resKeys[i].Type, resKeys[i].Name) <
			formatResourceBaseAddress(resKeys[j].ModuleAddress, resKeys[j].Type, resKeys[j].Name)
	})

	for _, key := range resKeys {
		items := resGroups[key]
		res := evaluateShiftGroup(items, false, "", ctx, threshold)
		if res == nil {
			continue
		}

		baseAddr := formatResourceBaseAddress(key.ModuleAddress, key.Type, key.Name)
		riskTier := res.HighestRiskTier
		sev := shiftSeverity(riskTier)

		pairs := make([]map[string]any, 0, len(res.Pairs))
		for _, p := range res.Pairs {
			pm := map[string]any{
				"from":                   p.From,
				"to":                     p.To,
				"changed_key_similarity": p.Similarity,
			}
			if len(p.MatchedIdentityFields) > 0 {
				pm["matched_identity_fields"] = p.MatchedIdentityFields
			}
			pairs = append(pairs, pm)
		}

		anomalies = append(anomalies, model.Anomaly{
			Code:          model.AnomalyCountIndexShift,
			Severity:      sev,
			Address:       baseAddr,
			ModuleManaged: key.ModuleAddress != "",
			RiskTier:      riskTier,
			Summary:       buildShiftSummary(res.Direction, res.Offset, len(res.TailEvents), baseAddr),
			Evidence: map[string]any{
				"offset":        res.Offset,
				"tail_events":   res.TailEvents,
				"shifted_pairs": pairs,
			},
			Recommendation: "Hold apply. Refactor from count (list) to for_each (map keyed by stable identifier) and add moved blocks.",
		})

		for _, addr := range res.InvolvedAddrs {
			ctx.Explained[addr] = struct{}{}
		}
	}

	// Module-level numeric count grouping and consolidation.
	modGroups := make(map[moduleCountGroupKey]map[int]*tfjson.ResourceChange)
	for _, rc := range data.Managed {
		if rc == nil || rc.Change == nil || rc.PreviousAddress != "" || rc.Change.Importing != nil || rc.ModuleAddress == "" {
			continue
		}
		if _, skip := ctx.Explained[rc.Address]; skip {
			continue
		}
		segs := ParseModuleSegments(rc.ModuleAddress)
		if len(segs) == 0 {
			continue
		}
		for segIdx, seg := range segs {
			if !seg.IsNumericIndex {
				continue
			}
			baseSegs := make([]ModuleSegment, segIdx+1)
			copy(baseSegs, segs[:segIdx+1])
			baseSegs[segIdx].RawIndex = ""
			baseSegs[segIdx].IsNumericIndex = false
			baseModAddr := FormatModuleSegments(baseSegs)

			subModAddr := FormatModuleSegments(segs[segIdx+1:])
			relRes := formatRelativeResourceAddress(subModAddr, rc.Type, rc.Name, rc.Index)
			gk := moduleCountGroupKey{
				BaseModuleAddress: baseModAddr,
				RelativeResource:  relRes,
			}
			m, exists := modGroups[gk]
			if !exists {
				m = make(map[int]*tfjson.ResourceChange)
				modGroups[gk] = m
			}
			m[seg.NumericIndex] = rc
		}
	}

	modKeys := make([]moduleCountGroupKey, 0, len(modGroups))
	for k := range modGroups {
		modKeys = append(modKeys, k)
	}
	sort.Slice(modKeys, func(i, j int) bool {
		if modKeys[i].BaseModuleAddress != modKeys[j].BaseModuleAddress {
			return modKeys[i].BaseModuleAddress < modKeys[j].BaseModuleAddress
		}
		return modKeys[i].RelativeResource < modKeys[j].RelativeResource
	})

	consolidated := make(map[string]*moduleShiftConsolidation)
	for _, gk := range modKeys {
		items := modGroups[gk]
		res := evaluateShiftGroup(items, true, gk.RelativeResource, ctx, threshold)
		if res == nil {
			continue
		}

		cons, exists := consolidated[gk.BaseModuleAddress]
		if !exists {
			cons = &moduleShiftConsolidation{
				BaseModuleAddress: gk.BaseModuleAddress,
				RiskTier:          res.HighestRiskTier,
				Offset:            res.Offset,
				TailEvents:        make(map[string]struct{}),
				AffectedResources: make(map[string]struct{}),
			}
			consolidated[gk.BaseModuleAddress] = cons
		} else {
			if model.RiskTierRank(res.HighestRiskTier) > model.RiskTierRank(cons.RiskTier) {
				cons.RiskTier = res.HighestRiskTier
			}
			if res.Offset > cons.Offset {
				cons.Offset = res.Offset
			}
		}

		for _, te := range res.TailEvents {
			cons.TailEvents[te] = struct{}{}
		}
		cons.Pairs = append(cons.Pairs, res.Pairs...)
		cons.AffectedResources[gk.RelativeResource] = struct{}{}

		for _, addr := range res.InvolvedAddrs {
			ctx.Explained[addr] = struct{}{}
		}
	}

	consKeys := make([]string, 0, len(consolidated))
	for k := range consolidated {
		consKeys = append(consKeys, k)
	}
	sort.Strings(consKeys)

	for _, baseModAddr := range consKeys {
		cons := consolidated[baseModAddr]
		tailEvents := make([]string, 0, len(cons.TailEvents))
		for te := range cons.TailEvents {
			tailEvents = append(tailEvents, te)
		}
		sort.Strings(tailEvents)

		affected := make([]string, 0, len(cons.AffectedResources))
		for r := range cons.AffectedResources {
			affected = append(affected, r)
		}
		sort.Strings(affected)

		sort.Slice(cons.Pairs, func(i, j int) bool {
			if cons.Pairs[i].RelResource != cons.Pairs[j].RelResource {
				return cons.Pairs[i].RelResource < cons.Pairs[j].RelResource
			}
			if cons.Pairs[i].From != cons.Pairs[j].From {
				return cons.Pairs[i].From < cons.Pairs[j].From
			}
			return cons.Pairs[i].To < cons.Pairs[j].To
		})

		pairs := make([]map[string]any, 0, len(cons.Pairs))
		for _, p := range cons.Pairs {
			pm := map[string]any{
				"resource":               p.RelResource,
				"from":                   p.From,
				"to":                     p.To,
				"changed_key_similarity": p.Similarity,
			}
			if len(p.MatchedIdentityFields) > 0 {
				pm["matched_identity_fields"] = p.MatchedIdentityFields
			}
			pairs = append(pairs, pm)
		}

		sev := shiftSeverity(cons.RiskTier)
		anomalies = append(anomalies, model.Anomaly{
			Code:          model.AnomalyCountIndexShift,
			Severity:      sev,
			Address:       baseModAddr,
			ModuleManaged: true,
			RiskTier:      cons.RiskTier,
			Summary:       fmt.Sprintf("Module-level count index shift detected on %s (offset %d across %d resource group(s)).", baseModAddr, cons.Offset, len(affected)),
			Evidence: map[string]any{
				"offset":             cons.Offset,
				"tail_events":        tailEvents,
				"affected_resources": affected,
				"shifted_pairs":      pairs,
			},
			Recommendation: "Hold apply. Refactor from count (list) to for_each (map keyed by stable identifier) and add moved blocks.",
		})
	}

	return anomalies, nil
}

func evaluateShiftGroup(
	items map[int]*tfjson.ResourceChange,
	isModuleLevel bool,
	relResource string,
	ctx *detector.DetectContext,
	threshold float64,
) *shiftCandidateResult {
	if len(items) < 2 {
		return nil
	}

	indices := make([]int, 0, len(items))
	for idx := range items {
		indices = append(indices, idx)
	}
	sort.Ints(indices)

	if res := tryEvaluateDirection(items, indices, diff.ShiftRemoval, isModuleLevel, relResource, ctx, threshold); res != nil {
		return res
	}
	return tryEvaluateDirection(items, indices, diff.ShiftInsertion, isModuleLevel, relResource, ctx, threshold)
}

func tryEvaluateDirection(
	items map[int]*tfjson.ResourceChange,
	indices []int,
	dir diff.ShiftDirection,
	isModuleLevel bool,
	relResource string,
	ctx *detector.DetectContext,
	threshold float64,
) *shiftCandidateResult {
	tailStartPos := -1
	for pos := len(indices) - 1; pos >= 0; pos-- {
		idx := indices[pos]
		rc := items[idx]
		if pos < len(indices)-1 && indices[pos+1] != idx+1 {
			break
		}
		matchesTail := false
		if dir == diff.ShiftRemoval {
			matchesTail = rc.Change.Actions.Delete() && isValidCountDeleteReason(rc.ActionReason, isModuleLevel)
		} else {
			matchesTail = rc.Change.Actions.Create()
		}
		if !matchesTail {
			break
		}
		tailStartPos = pos
	}

	if tailStartPos <= 0 {
		return nil
	}

	tailStartIdx := indices[tailStartPos]
	k := len(indices) - tailStartPos

	var lowerUpdateIndices []int
	for _, idx := range indices[:tailStartPos] {
		actions := items[idx].Change.Actions
		if actions.Update() || actions.Replace() {
			lowerUpdateIndices = append(lowerUpdateIndices, idx)
		}
	}
	if len(lowerUpdateIndices) == 0 {
		return nil
	}

	var best *shiftCandidateResult
	for offset := 1; offset <= k; offset++ {
		var pairs []shiftPairRecord
		simSum := 0.0

		for _, lowIdx := range lowerUpdateIndices {
			highRC, exists := items[lowIdx+offset]
			if !exists {
				continue
			}
			lowRC := items[lowIdx]
			ev := diff.CheckShiftPair(
				asMap(lowRC.Change.Before),
				asMap(lowRC.Change.After),
				asMap(lowRC.Change.AfterUnknown),
				asMap(highRC.Change.Before),
				asMap(highRC.Change.After),
				asMap(highRC.Change.AfterUnknown),
				dir,
				ctx.Config.IdentityFields,
				threshold,
			)
			if !ev.Confirmed {
				continue
			}

			var fromStr, toStr string
			if dir == diff.ShiftRemoval {
				fromStr = fmt.Sprintf("index[%d].before", lowIdx+offset)
				toStr = fmt.Sprintf("index[%d].after", lowIdx)
			} else {
				fromStr = fmt.Sprintf("index[%d].before", lowIdx)
				toStr = fmt.Sprintf("index[%d].after", lowIdx+offset)
			}

			pairs = append(pairs, shiftPairRecord{
				From:                  fromStr,
				To:                    toStr,
				Similarity:            ev.Similarity,
				MatchedIdentityFields: ev.MatchedIdentityFields,
				RelResource:           relResource,
			})
			simSum += ev.Similarity
		}

		if len(pairs) == 0 {
			continue
		}

		avgSim := simSum / float64(len(pairs))
		if best == nil ||
			len(pairs) > len(best.Pairs) ||
			(len(pairs) == len(best.Pairs) && avgSim > best.AvgSimilarity) {
			tailEvents := make([]string, 0, k)
			for _, idx := range indices[tailStartPos:] {
				tailEvents = append(tailEvents, formatTailEvent(items[idx]))
			}

			involved := make([]string, 0, len(indices))
			highestTier := model.RiskTierStandard
			for _, idx := range indices {
				rc := items[idx]
				if idx >= tailStartIdx || rc.Change.Actions.Update() || rc.Change.Actions.Replace() {
					involved = append(involved, rc.Address)
				}
				tier := ResolveRiskTier(ctx.Config, ctx.RiskTierOverrides, rc)
				if model.RiskTierRank(tier) > model.RiskTierRank(highestTier) {
					highestTier = tier
				}
			}

			best = &shiftCandidateResult{
				Direction:       dir,
				Offset:          offset,
				TailEvents:      tailEvents,
				Pairs:           pairs,
				AvgSimilarity:   avgSim,
				InvolvedAddrs:   involved,
				HighestRiskTier: highestTier,
			}
		}
	}

	return best
}

func isValidCountDeleteReason(reason tfjson.ActionReason, isModuleLevel bool) bool {
	if reason == tfjson.ActionReasonDeleteBecauseCountIndex || reason == tfjson.ActionReasonNone {
		return true
	}
	if isModuleLevel && reason == tfjson.ActionReasonDeleteBecauseNoModule {
		return true
	}
	return false
}

func shiftSeverity(tier model.RiskTier) model.Severity {
	if tier == model.RiskTierStateful || tier == model.RiskTierNetwork {
		return model.SeverityCritical
	}
	return model.SeverityHigh
}

func buildShiftSummary(dir diff.ShiftDirection, offset, tailCount int, baseAddr string) string {
	if dir == diff.ShiftRemoval {
		return fmt.Sprintf("Removing %d tail count element(s) on %s caused lower indices to shift by offset %d.", tailCount, baseAddr, offset)
	}
	return fmt.Sprintf("Inserting count element(s) on %s caused existing indices to shift by offset %d (%d tail creation(s)).", baseAddr, offset, tailCount)
}

func formatTailEvent(rc *tfjson.ResourceChange) string {
	if rc.Change.Actions.Create() {
		return fmt.Sprintf("%s (create)", rc.Address)
	}
	if rc.ActionReason != "" {
		return fmt.Sprintf("%s (%s)", rc.Address, rc.ActionReason)
	}
	return fmt.Sprintf("%s (delete)", rc.Address)
}

func formatRelativeResourceAddress(subModAddr, resType, resName string, index any) string {
	rel := resType + "." + resName + formatResourceIndex(index)
	if subModAddr == "" {
		return rel
	}
	return subModAddr + "." + rel
}

func formatResourceIndex(index any) string {
	if index == nil {
		return ""
	}
	switch v := index.(type) {
	case string:
		b, err := json.Marshal(v)
		if err != nil {
			return fmt.Sprintf("[%q]", v)
		}
		return "[" + string(b) + "]"
	case float64:
		return fmt.Sprintf("[%d]", int(v))
	case int:
		return fmt.Sprintf("[%d]", v)
	case int64:
		return fmt.Sprintf("[%d]", v)
	case json.Number:
		return "[" + string(v) + "]"
	default:
		return fmt.Sprintf("[%v]", v)
	}
}

func parseNumericIndex(index any) (int, bool) {
	if index == nil {
		return 0, false
	}
	switch v := index.(type) {
	case float64:
		if v >= 0 && v == float64(int(v)) {
			return int(v), true
		}
	case int:
		if v >= 0 {
			return v, true
		}
	case int64:
		if v >= 0 {
			return int(v), true
		}
	case json.Number:
		if n, err := v.Int64(); err == nil && n >= 0 {
			return int(n), true
		}
	case string:
		return 0, false
	}
	return 0, false
}
