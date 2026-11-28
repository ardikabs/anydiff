package terraform

import (
	"github.com/ardikabs/anydiff/internal/render"
	"github.com/ardikabs/anydiff/pkg/model"
)

// TrimForBudget progressively trims low-priority Terraform change details on work
// until encode(work) fits within maxBytes, preserving metadata, stats, anomalies,
// and anomaly_glossary.
func (Adapter) TrimForBudget(
	work *model.Digest,
	anomalous map[string]bool,
	maxBytes int,
	encode func(*model.Digest) ([]byte, error),
) ([]byte, bool, error) {
	tc := model.TerraformChangesFromDigest(work)
	if tc == nil {
		out, err := encode(work)
		return out, true, err
	}

	// Step 1: Strip diff bodies from STANDARD updates first.
	changed := false
	for i := range tc.Updates {
		if tc.Updates[i].RiskTier == model.RiskTierStandard && len(tc.Updates[i].Diff) > 0 {
			tc.Updates[i].Diff = nil
			tc.Updates[i].DiffTruncated = true
			changed = true
		}
	}
	if changed {
		out, err := encode(work)
		if err != nil {
			return nil, false, err
		}
		if len(out) <= maxBytes {
			return out, true, nil
		}
	}

	// Step 2: Trim non-anomalous STANDARD entries across updates, additions, and pure removals.
	if out, done, err := trimStandardNonAnomalous(work, tc, anomalous, maxBytes, encode); err != nil {
		return nil, false, err
	} else if done {
		return out, true, nil
	}

	// Step 3: Strip verbose diff bodies from all non-STATEFUL entries (preserving changed_keys/metadata).
	changed = false
	for i := range tc.Updates {
		if tc.Updates[i].RiskTier != model.RiskTierStateful && len(tc.Updates[i].Diff) > 0 {
			tc.Updates[i].Diff = nil
			tc.Updates[i].DiffTruncated = true
			changed = true
		}
	}
	for i := range tc.Creations.Imports {
		if tc.Creations.Imports[i].RiskTier != model.RiskTierStateful && len(tc.Creations.Imports[i].Diff) > 0 {
			tc.Creations.Imports[i].Diff = nil
			tc.Creations.Imports[i].DiffTruncated = true
			changed = true
		}
	}
	for i := range tc.Destructions.Replacements {
		if tc.Destructions.Replacements[i].RiskTier != model.RiskTierStateful && len(tc.Destructions.Replacements[i].Diff) > 0 {
			tc.Destructions.Replacements[i].Diff = make(map[string]model.AttrDiff)
			tc.Destructions.Replacements[i].DiffTruncated = true
			changed = true
		}
	}
	if changed {
		out, err := encode(work)
		if err != nil {
			return nil, false, err
		}
		if len(out) <= maxBytes {
			return out, true, nil
		}
	}

	// Step 4: Trim remaining non-anomalous entries across non-anomaly sections.
	if out, done, err := trimRemainingNonAnomalous(work, tc, anomalous, maxBytes, encode); err != nil {
		return nil, false, err
	} else if done {
		return out, true, nil
	}

	// Step 5: Strip remaining STATEFUL diff bodies as a last resort before trimming items.
	changed = false
	for i := range tc.Updates {
		if len(tc.Updates[i].Diff) > 0 {
			tc.Updates[i].Diff = nil
			tc.Updates[i].DiffTruncated = true
			changed = true
		}
	}
	for i := range tc.Creations.Imports {
		if len(tc.Creations.Imports[i].Diff) > 0 {
			tc.Creations.Imports[i].Diff = nil
			tc.Creations.Imports[i].DiffTruncated = true
			changed = true
		}
	}
	for i := range tc.Destructions.Replacements {
		if len(tc.Destructions.Replacements[i].Diff) > 0 {
			tc.Destructions.Replacements[i].Diff = make(map[string]model.AttrDiff)
			tc.Destructions.Replacements[i].DiffTruncated = true
			changed = true
		}
	}
	if changed {
		out, err := encode(work)
		if err != nil {
			return nil, false, err
		}
		if len(out) <= maxBytes {
			return out, true, nil
		}
	}

	// Step 6: Trim remaining non-anomaly sections from lowest priority up.
	return trimAnyRemainingDetails(work, tc, maxBytes, encode)
}

func trimStandardNonAnomalous(
	work *model.Digest,
	tc *model.TerraformChanges,
	anomalous map[string]bool,
	maxBytes int,
	encode func(*model.Digest) ([]byte, error),
) ([]byte, bool, error) {
	if out, done, err := render.TrimTailMatches(&tc.Updates, func(u model.UpdateEntry) (bool, int) {
		return u.RiskTier == model.RiskTierStandard && !anomalous[u.Address], render.MaxOne(u.Count)
	}, work, maxBytes, encode); err != nil || done {
		return out, done, err
	}
	if out, done, err := render.TrimTailMatches(&tc.Creations.ExistingModuleAdditions, func(m model.ModuleAddition) (bool, int) {
		return m.RiskTier == model.RiskTierStandard && !anomalous[m.Address], render.MaxOne(m.Count)
	}, work, maxBytes, encode); err != nil || done {
		return out, done, err
	}
	if out, done, err := render.TrimTailMatches(&tc.Destructions.PureRemovals, func(r model.RemovalEntry) (bool, int) {
		return r.RiskTier == model.RiskTierStandard && !anomalous[r.Address], render.MaxOne(r.Count)
	}, work, maxBytes, encode); err != nil || done {
		return out, done, err
	}
	return nil, false, nil
}

func trimRemainingNonAnomalous(
	work *model.Digest,
	tc *model.TerraformChanges,
	anomalous map[string]bool,
	maxBytes int,
	encode func(*model.Digest) ([]byte, error),
) ([]byte, bool, error) {
	if out, done, err := render.TrimTailMatches(&tc.Moves, func(m model.MoveEntry) (bool, int) {
		return !anomalous[m.Address] && !anomalous[m.PreviousAddress], 1
	}, work, maxBytes, encode); err != nil || done {
		return out, done, err
	}
	if out, done, err := render.TrimTailMatches(&tc.Updates, func(u model.UpdateEntry) (bool, int) {
		return !anomalous[u.Address], render.MaxOne(u.Count)
	}, work, maxBytes, encode); err != nil || done {
		return out, done, err
	}
	if out, done, err := render.TrimTailMatches(&tc.Creations.ExistingModuleAdditions, func(m model.ModuleAddition) (bool, int) {
		return !anomalous[m.Address], render.MaxOne(m.Count)
	}, work, maxBytes, encode); err != nil || done {
		return out, done, err
	}
	if out, done, err := render.TrimTailMatches(&tc.Creations.StandaloneRoot, func(s model.StandaloneCreation) (bool, int) {
		return !anomalous[s.Address], 1
	}, work, maxBytes, encode); err != nil || done {
		return out, done, err
	}
	if out, done, err := render.TrimTailMatches(&tc.Creations.Imports, func(im model.ImportEntry) (bool, int) {
		return !anomalous[im.Address], 1
	}, work, maxBytes, encode); err != nil || done {
		return out, done, err
	}
	if out, done, err := render.TrimTailMatches(&tc.Creations.FreshModules, func(fm model.FreshModule) (bool, int) {
		return !anomalous[fm.ModuleAddress], render.MaxOne(fm.ResourceCount)
	}, work, maxBytes, encode); err != nil || done {
		return out, done, err
	}
	if out, done, err := render.TrimTailMatches(&tc.Destructions.Forgets, func(f model.ForgetEntry) (bool, int) {
		return !anomalous[f.Address], 1
	}, work, maxBytes, encode); err != nil || done {
		return out, done, err
	}
	if out, done, err := render.TrimTailMatches(&tc.Destructions.PureRemovals, func(r model.RemovalEntry) (bool, int) {
		return !anomalous[r.Address], render.MaxOne(r.Count)
	}, work, maxBytes, encode); err != nil || done {
		return out, done, err
	}
	if out, done, err := render.TrimTailMatches(&tc.Destructions.Replacements, func(r model.ReplacementEntry) (bool, int) {
		return !anomalous[r.Address], 1
	}, work, maxBytes, encode); err != nil || done {
		return out, done, err
	}
	if out, done, err := render.TrimTailMatches(&tc.OutputChanges, func(o model.OutputChangeEntry) (bool, int) {
		return !anomalous["output."+o.Name], 1
	}, work, maxBytes, encode); err != nil || done {
		return out, done, err
	}
	return nil, false, nil
}

func trimAnyRemainingDetails(
	work *model.Digest,
	tc *model.TerraformChanges,
	maxBytes int,
	encode func(*model.Digest) ([]byte, error),
) ([]byte, bool, error) {
	always := func() bool { return true }
	if out, done, err := render.TrimTailMatches(&tc.Moves, func(model.MoveEntry) (bool, int) { return always(), 1 }, work, maxBytes, encode); err != nil || done {
		return out, done, err
	}
	if out, done, err := render.TrimTailMatches(&tc.Updates, func(u model.UpdateEntry) (bool, int) { return always(), render.MaxOne(u.Count) }, work, maxBytes, encode); err != nil || done {
		return out, done, err
	}
	if out, done, err := render.TrimTailMatches(&tc.Creations.ExistingModuleAdditions, func(m model.ModuleAddition) (bool, int) { return always(), render.MaxOne(m.Count) }, work, maxBytes, encode); err != nil || done {
		return out, done, err
	}
	if out, done, err := render.TrimTailMatches(&tc.Creations.StandaloneRoot, func(model.StandaloneCreation) (bool, int) { return always(), 1 }, work, maxBytes, encode); err != nil || done {
		return out, done, err
	}
	if out, done, err := render.TrimTailMatches(&tc.Creations.Imports, func(model.ImportEntry) (bool, int) { return always(), 1 }, work, maxBytes, encode); err != nil || done {
		return out, done, err
	}
	if out, done, err := render.TrimTailMatches(&tc.Creations.FreshModules, func(fm model.FreshModule) (bool, int) {
		return always(), render.MaxOne(fm.ResourceCount)
	}, work, maxBytes, encode); err != nil || done {
		return out, done, err
	}
	if out, done, err := render.TrimTailMatches(&tc.Destructions.Forgets, func(model.ForgetEntry) (bool, int) { return always(), 1 }, work, maxBytes, encode); err != nil || done {
		return out, done, err
	}
	if out, done, err := render.TrimTailMatches(&tc.Destructions.PureRemovals, func(r model.RemovalEntry) (bool, int) { return always(), render.MaxOne(r.Count) }, work, maxBytes, encode); err != nil || done {
		return out, done, err
	}
	if out, done, err := render.TrimTailMatches(&tc.Destructions.Replacements, func(model.ReplacementEntry) (bool, int) { return always(), 1 }, work, maxBytes, encode); err != nil || done {
		return out, done, err
	}
	if out, done, err := render.TrimTailMatches(&tc.Drift, func(model.DriftEntry) (bool, int) { return always(), 1 }, work, maxBytes, encode); err != nil || done {
		return out, done, err
	}
	if out, done, err := render.TrimTailMatches(&tc.OutputChanges, func(model.OutputChangeEntry) (bool, int) { return always(), 1 }, work, maxBytes, encode); err != nil || done {
		return out, done, err
	}
	if out, done, err := render.TrimTailMatches(&tc.FailedChecks, func(model.FailedCheckEntry) (bool, int) { return always(), 1 }, work, maxBytes, encode); err != nil || done {
		return out, done, err
	}
	out, err := encode(work)
	return out, true, err
}
