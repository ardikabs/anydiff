package detectors

import (
	"github.com/ardikabs/anydiff/internal/redact"
	"github.com/ardikabs/anydiff/pkg/config"
	tfjson "github.com/hashicorp/terraform-json"
)

// ResolveConfigResource locates the HCL ConfigResource in plan.configuration
// corresponding to rc (handling root and nested/indexed module addresses).
// Returns nil when planConfig is absent or no matching resource block exists.
func ResolveConfigResource(planConfig *tfjson.Config, rc *tfjson.ResourceChange) *tfjson.ConfigResource {
	if planConfig == nil || planConfig.RootModule == nil || rc == nil {
		return nil
	}

	curr := planConfig.RootModule
	if rc.ModuleAddress != "" {
		segs := ParseModuleSegments(rc.ModuleAddress)
		if len(segs) == 0 {
			return nil
		}
		for _, seg := range segs {
			if curr == nil || curr.ModuleCalls == nil {
				return nil
			}
			call := curr.ModuleCalls[seg.CallName]
			if call == nil || call.Module == nil {
				return nil
			}
			curr = call.Module
		}
	}

	if curr == nil {
		return nil
	}

	wantMode := rc.Mode
	if wantMode == "" {
		wantMode = tfjson.ManagedResourceMode
	}

	for _, res := range curr.Resources {
		if res == nil {
			continue
		}
		if res.Mode != "" && res.Mode != wantMode {
			continue
		}
		if rc.Type != "" && rc.Name != "" {
			if res.Type == rc.Type && res.Name == rc.Name {
				return res
			}
			continue
		}
		if rc.Address != "" && res.Address == rc.Address {
			return res
		}
	}

	return nil
}

// FilterMeaningfulDriftKeys filters a drifted resource's changed keys down to
// meaningful user-relevant changes, suppressing:
//  1. Attributes matching user-defined drift.ignore_attributes patterns.
//  2. Provider/system-managed read-only attributes (drift.provider_managed_attributes)
//     unless explicitly configured in plan.configuration.
//  3. Unconfigured attributes absent from plan.configuration expressions (when
//     drift.ignore_unconfigured is enabled) unless actively reconciled to a concrete
//     value in plan.resource_changes.
//  4. Null <-> empty/zero value normalizations (null <-> [], {}, false, "", 0),
//     both at top level and recursively inside nested maps/slices (when
//     drift.ignore_null_to_empty is enabled).
//
// Resource-level out-of-band deletions, creations, or replacements are always
// treated as meaningful drift.
func FilterMeaningfulDriftKeys(
	rd *tfjson.ResourceChange,
	changedKeys []string,
	red redact.Result,
	planConfig *tfjson.Config,
	plannedRC *tfjson.ResourceChange,
	cfg *config.Config,
) ([]string, bool) {
	if rd == nil || rd.Change == nil {
		return nil, false
	}
	if cfg == nil {
		cfg = config.Default()
	}

	// Whole-resource out-of-band delete/create/replace is always meaningful.
	if rd.Change.Actions.Delete() || rd.Change.Actions.Create() || rd.Change.Actions.Replace() {
		out := make([]string, len(changedKeys))
		copy(out, changedKeys)
		return out, true
	}

	if len(changedKeys) == 0 {
		return nil, false
	}

	cfgRes := ResolveConfigResource(planConfig, rd)
	hasConfig := cfgRes != nil
	bMap := asMap(rd.Change.Before)
	aMap := asMap(rd.Change.After)

	meaningful := make([]string, 0, len(changedKeys))
	for _, k := range changedKeys {
		// 1. Explicit user-defined whitelist always wins, even if configured in HCL.
		if cfg.IsDriftAttributeIgnored(rd.Type, k) {
			continue
		}

		isConfigured := hasConfig && cfgRes.Expressions != nil && cfgRes.Expressions[k] != nil

		// 2. Built-in / configured provider-managed attributes are ignored unless
		// explicitly configured by the user in HCL.
		if !isConfigured && cfg.IsProviderManagedDriftAttribute(rd.Type, k) {
			continue
		}

		// 3. When plan.configuration is available, attributes not written in HCL are
		// provider/system-managed unless Terraform is actively reverting them to a
		// concrete value in resource_changes (e.g. via a dynamic block).
		if cfg.Drift.IgnoreUnconfigured && hasConfig && !isConfigured {
			if !isAttributeConcretelyReconciled(plannedRC, k, cfg) {
				continue
			}
		}

		// 4. Sensitive / redacted metadata handling.
		var meta *redact.MetaNode
		if red.Root != nil && red.Root.Children != nil {
			meta = red.Root.Children[k]
		}
		if meta != nil && meta.Redacted {
			if meta.AfterUnknown || (meta.ValueChanged != nil && *meta.ValueChanged) {
				meaningful = append(meaningful, k)
			}
			continue
		}
		if meta != nil && (meta.DescendantChanged || meta.DescendantUnknown) {
			meaningful = append(meaningful, k)
			continue
		}

		// 5. Unknown after value (not already filtered by ignore/provider/config checks)
		// cannot be proven equivalent.
		if isKeyAfterUnknown(rd.Change.AfterUnknown, k) {
			meaningful = append(meaningful, k)
			continue
		}

		// 6. Value equivalence check (null <-> empty/zero normalizations and nested
		// ignored/provider-managed fields).
		bVal, hasB := bMap[k]
		aVal, hasA := aMap[k]
		if !hasB {
			bVal = nil
		}
		if !hasA {
			aVal = nil
		}
		if valuesDriftEquivalent(bVal, aVal, rd.Type, k, cfg) {
			continue
		}

		meaningful = append(meaningful, k)
	}

	return meaningful, len(meaningful) > 0
}

func isKeyAfterUnknown(afterUnknown any, k string) bool {
	if b, ok := afterUnknown.(bool); ok && b {
		return true
	}
	if auMap := asMap(afterUnknown); auMap != nil {
		return redact.ContainsUnknown(auMap[k])
	}
	return false
}

// isAttributeConcretelyReconciled reports whether plannedRC (from plan.resource_changes)
// schedules a concrete non-unknown, non-empty-normalization reconciliation for key k.
func isAttributeConcretelyReconciled(plannedRC *tfjson.ResourceChange, k string, cfg *config.Config) bool {
	if plannedRC == nil || plannedRC.Change == nil || plannedRC.Change.Actions.NoOp() {
		return false
	}

	// If the planned value for k is (known after apply), Terraform is not reconciling
	// a user-specified value back; the provider is recomputing it.
	if b, ok := plannedRC.Change.AfterUnknown.(bool); ok && b {
		return false
	}
	if auMap := asMap(plannedRC.Change.AfterUnknown); auMap != nil {
		if redact.ContainsUnknown(auMap[k]) {
			return false
		}
	}

	pbMap := asMap(plannedRC.Change.Before)
	paMap := asMap(plannedRC.Change.After)
	if pbMap == nil && paMap == nil {
		return false
	}
	return !valuesDriftEquivalent(pbMap[k], paMap[k], plannedRC.Type, k, cfg)
}

// valuesDriftEquivalent compares two non-redacted drift values recursively, treating:
//   - null <-> empty/zero values ([], {}, false, "", 0) as equivalent when IgnoreNullToEmpty is true
//   - nested child keys matching user ignore or provider-managed patterns as noise
func valuesDriftEquivalent(a, b any, resourceType, attrPath string, cfg *config.Config) bool {
	// Never collapse redacted sentinels to equal when redaction metadata wasn't supplied.
	if isRedactedSentinel(a) || isRedactedSentinel(b) {
		return false
	}

	if a == nil && b == nil {
		return true
	}
	if a == nil {
		return cfg.Drift.IgnoreNullToEmpty && isEmptyOrZeroValue(b, resourceType, attrPath, cfg)
	}
	if b == nil {
		return cfg.Drift.IgnoreNullToEmpty && isEmptyOrZeroValue(a, resourceType, attrPath, cfg)
	}

	if am, aOk := a.(map[string]any); aOk {
		bm, bOk := b.(map[string]any)
		if !bOk {
			return false
		}
		for subKey, av := range am {
			subPath := joinAttrPath(attrPath, subKey)
			if cfg.IsDriftAttributeIgnored(resourceType, subPath) || cfg.IsProviderManagedDriftAttribute(resourceType, subPath) {
				continue
			}
			bv, exists := bm[subKey]
			if !exists {
				if !cfg.Drift.IgnoreNullToEmpty {
					return false
				}
				bv = nil
			}
			if !valuesDriftEquivalent(av, bv, resourceType, subPath, cfg) {
				return false
			}
		}
		for subKey, bv := range bm {
			if _, exists := am[subKey]; exists {
				continue
			}
			subPath := joinAttrPath(attrPath, subKey)
			if cfg.IsDriftAttributeIgnored(resourceType, subPath) || cfg.IsProviderManagedDriftAttribute(resourceType, subPath) {
				continue
			}
			if !cfg.Drift.IgnoreNullToEmpty {
				return false
			}
			if !valuesDriftEquivalent(nil, bv, resourceType, subPath, cfg) {
				return false
			}
		}
		return true
	}

	if as, aOk := a.([]any); aOk {
		bs, bOk := b.([]any)
		if !bOk || len(as) != len(bs) {
			return false
		}
		for i := range as {
			if !valuesDriftEquivalent(as[i], bs[i], resourceType, attrPath, cfg) {
				return false
			}
		}
		return true
	}

	return redact.ValuesEqual(a, b)
}

func isEmptyOrZeroValue(v any, resourceType, attrPath string, cfg *config.Config) bool {
	if v == nil {
		return true
	}
	switch val := v.(type) {
	case bool:
		return !val
	case string:
		return val == ""
	case float64:
		return val == 0
	case float32:
		return val == 0
	case int:
		return val == 0
	case int64:
		return val == 0
	case int32:
		return val == 0
	case uint:
		return val == 0
	case uint64:
		return val == 0
	case []any:
		return len(val) == 0
	case map[string]any:
		for subKey, child := range val {
			subPath := joinAttrPath(attrPath, subKey)
			if cfg.IsDriftAttributeIgnored(resourceType, subPath) || cfg.IsProviderManagedDriftAttribute(resourceType, subPath) {
				continue
			}
			if !isEmptyOrZeroValue(child, resourceType, subPath, cfg) {
				return false
			}
		}
		return true
	default:
		return false
	}
}

func isRedactedSentinel(v any) bool {
	s, ok := v.(string)
	return ok && s == redact.RedactedSentinel
}

func joinAttrPath(parent, child string) string {
	if parent == "" {
		return child
	}
	return parent + "." + child
}
