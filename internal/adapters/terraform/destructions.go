package terraform

import (
	"github.com/ardikabs/anydiff/internal/diff"
	"github.com/ardikabs/anydiff/internal/redact"
	"github.com/ardikabs/anydiff/pkg/config"
	"github.com/ardikabs/anydiff/pkg/model"
	tfjson "github.com/hashicorp/terraform-json"
)

func handleReplacement(
	rc *tfjson.ResourceChange,
	red redact.Result,
	riskTier model.RiskTier,
	cfg *config.Config,
	verboseDiffs bool,
	tc *model.TerraformChanges,
) {
	order := "destroy_before_create"
	note := ""
	if rc.Change.Actions.CreateBeforeDestroy() {
		order = "create_before_destroy"
		note = "Create-before-destroy replacement: original instance is still destroyed and may face naming-collision or overlap risks."
	}

	replacePaths := NormalizeReplacePaths(rc.Change.ReplacePaths)
	unknownTrigger := HasUnknownReplaceTrigger(replacePaths, rc.Change.AfterUnknown)
	diffRes := diff.Compute(rc.Change.Before, rc.Change.After, rc.Change.AfterUnknown, red, cfg.MaxDiffBytes, verboseDiffs)

	tc.Destructions.Replacements = append(tc.Destructions.Replacements, model.ReplacementEntry{
		Address:               rc.Address,
		ModuleAddress:         rc.ModuleAddress,
		Type:                  rc.Type,
		Order:                 order,
		ActionReason:          string(rc.ActionReason),
		ReplacePaths:          replacePaths,
		UnknownReplaceTrigger: unknownTrigger,
		RiskTier:              riskTier,
		Note:                  note,
		DiffTruncated:         diffRes.DiffTruncated,
		Diff:                  diffRes.Diff,
	})
}

func handlePureRemoval(
	rc *tfjson.ResourceChange,
	riskTier model.RiskTier,
	cfg *config.Config,
	tc *model.TerraformChanges,
) {
	tc.Destructions.PureRemovals = append(tc.Destructions.PureRemovals, model.RemovalEntry{
		Address:       rc.Address,
		ModuleAddress: rc.ModuleAddress,
		Type:          rc.Type,
		ActionReason:  string(rc.ActionReason),
		RiskTier:      riskTier,
		KeyAttributes: diff.ExtractKeyAttributes(rc.Change.Before, cfg.IdentityFields),
	})
}

func handleForget(
	rc *tfjson.ResourceChange,
	riskTier model.RiskTier,
	tc *model.TerraformChanges,
) {
	tc.Destructions.Forgets = append(tc.Destructions.Forgets, model.ForgetEntry{
		Address:       rc.Address,
		ModuleAddress: rc.ModuleAddress,
		Type:          rc.Type,
		RiskTier:      riskTier,
		Note:          "Removed from state only; real infrastructure untouched.",
	})
}

// NormalizeReplacePaths converts raw plan replace_paths into typed slices of path segments.
func NormalizeReplacePaths(raw []any) [][]any {
	out := make([][]any, 0, len(raw))
	for _, p := range raw {
		if pathSlice, ok := p.([]any); ok {
			out = append(out, pathSlice)
		}
	}
	return out
}

// HasUnknownReplaceTrigger reports whether any path in replace_paths resolves to
// unknown (true) in change.after_unknown.
func HasUnknownReplaceTrigger(paths [][]any, afterUnknown any) bool {
	if afterUnknown == nil || len(paths) == 0 {
		return false
	}
	for _, path := range paths {
		if pathIsUnknown(afterUnknown, path) {
			return true
		}
	}
	return false
}

func pathIsUnknown(node any, path []any) bool {
	curr := node
	for _, seg := range path {
		if b, ok := curr.(bool); ok && b {
			return true
		}
		switch key := seg.(type) {
		case string:
			m, ok := curr.(map[string]any)
			if !ok {
				return false
			}
			curr = m[key]
		default:
			idx, ok := toIndexInt(seg)
			if !ok {
				return false
			}
			sl, ok := curr.([]any)
			if !ok || idx < 0 || idx >= len(sl) {
				return false
			}
			curr = sl[idx]
		}
	}
	return redact.ContainsUnknown(curr)
}

func toIndexInt(v any) (int, bool) {
	switch n := v.(type) {
	case int:
		return n, true
	case int64:
		return int(n), true
	case float64:
		if n == float64(int(n)) {
			return int(n), true
		}
	}
	return 0, false
}
