package diff

import (
	"encoding/json"
	"sort"
	"unicode/utf8"

	"github.com/ardikabs/anydiff/internal/redact"
	"github.com/ardikabs/anydiff/pkg/model"
)

// Result contains computed attribute diffs and changed keys for a resource change.
type Result struct {
	ChangedKeys         []string
	Diff                map[string]model.AttrDiff
	DiffTruncated       bool
	FormattingOnlyCount int
}

// Compute builds minimal attribute diffs for pre-redacted before/after attribute trees,
// respecting after_unknown, embedded JSON diffs, and redaction metadata,
// bounded by maxDiffBytes.
func Compute(before, after, afterUnknown any, red redact.Result, maxDiffBytes int, verboseDiffs bool) Result {
	res := Result{
		ChangedKeys: []string{},
		Diff:        make(map[string]model.AttrDiff),
	}
	if before == nil && after == nil && afterUnknown == nil {
		return res
	}

	bMap, _ := before.(map[string]any)
	aMap, _ := after.(map[string]any)
	auMap, _ := afterUnknown.(map[string]any)
	auRootTrue := isTrue(afterUnknown)

	keySet := make(map[string]struct{}, len(bMap)+len(aMap)+len(auMap))
	for k := range bMap {
		keySet[k] = struct{}{}
	}
	for k := range aMap {
		keySet[k] = struct{}{}
	}
	for k := range auMap {
		keySet[k] = struct{}{}
	}

	keys := make([]string, 0, len(keySet))
	for k := range keySet {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	for _, k := range keys {
		bVal, hasB := bMap[k]
		aVal, hasA := aMap[k]

		var auVal any
		if auRootTrue {
			auVal = true
		} else if auMap != nil {
			auVal = auMap[k]
		}

		var meta *redact.MetaNode
		if red.Root != nil && red.Root.Children != nil {
			meta = red.Root.Children[k]
		}

		entry, changed, suppressedFmt := diffAttribute(bVal, hasB, aVal, hasA, auVal, meta, verboseDiffs)
		if suppressedFmt {
			res.FormattingOnlyCount++
		}
		if changed {
			res.ChangedKeys = append(res.ChangedKeys, k)
			res.Diff[k] = entry
		}
	}

	if maxDiffBytes > 0 && len(res.Diff) > 0 {
		res.DiffTruncated = truncateDiff(&res.Diff, maxDiffBytes)
	}

	return res
}

func diffAttribute(bVal any, hasB bool, aVal any, hasA bool, auVal any, meta *redact.MetaNode, verboseDiffs bool) (model.AttrDiff, bool, bool) {
	isRedactedLeaf := meta != nil && meta.Redacted
	hasDescendantChange := meta != nil && meta.DescendantChanged
	hasDescendantUnknown := meta != nil && meta.DescendantUnknown
	auDirectTrue := isTrue(auVal)
	auContainsTrue := redact.ContainsUnknown(auVal)

	if isRedactedLeaf {
		if meta.AfterUnknown {
			return model.AttrDiff{
				Before:       bVal,
				AfterUnknown: true,
				Redacted:     true,
				ValueChanged: nil,
			}, true, false
		}
		if meta.ValueChanged != nil && !*meta.ValueChanged {
			return model.AttrDiff{}, false, false
		}
		vc := true
		return model.AttrDiff{
			Before:       bVal,
			After:        aVal,
			Redacted:     true,
			ValueChanged: &vc,
		}, true, false
	}

	if auDirectTrue || (meta != nil && meta.AfterUnknown) {
		return model.AttrDiff{
			Before:       bVal,
			AfterUnknown: true,
		}, true, false
	}

	if auContainsTrue || hasDescendantUnknown {
		return model.AttrDiff{
			Before:       bVal,
			After:        aVal,
			AfterUnknown: true,
		}, true, false
	}

	if hasDescendantChange {
		vc := true
		return model.AttrDiff{
			Before:       bVal,
			After:        aVal,
			Redacted:     true,
			ValueChanged: &vc,
		}, true, false
	}

	if hasB == hasA && redact.ValuesEqual(bVal, aVal) {
		return model.AttrDiff{}, false, false
	}

	if hasB && hasA {
		if jd, fmtOnly, isJSON := TryJSONDiff(bVal, aVal); isJSON {
			if fmtOnly {
				if !verboseDiffs {
					return model.AttrDiff{}, false, true
				}
				return model.AttrDiff{
					Before: bVal,
					After:  aVal,
				}, true, true
			}
			return model.AttrDiff{
				JSONDiff: jd,
			}, true, false
		}
	}

	return model.AttrDiff{
		Before: bVal,
		After:  aVal,
	}, true, false
}

func isTrue(v any) bool {
	b, ok := v.(bool)
	return ok && b
}

func truncateDiff(diffPtr *map[string]model.AttrDiff, maxBytes int) bool {
	diffMap := *diffPtr
	encoded, err := json.Marshal(diffMap)
	if err != nil || len(encoded) <= maxBytes {
		return false
	}

	// First pass: shrink long string values within individual entries cleanly on UTF-8 rune boundaries.
	type sizedKey struct {
		key  string
		size int
	}
	keys := make([]sizedKey, 0, len(diffMap))
	for k, v := range diffMap {
		vb, _ := json.Marshal(v)
		keys = append(keys, sizedKey{key: k, size: len(vb)})
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].size != keys[j].size {
			return keys[i].size > keys[j].size
		}
		return keys[i].key > keys[j].key
	})

	for _, sk := range keys {
		entry := diffMap[sk.key]
		changed := false
		if s, ok := entry.Before.(string); ok && len(s) > 96 && s != redact.RedactedSentinel {
			entry.Before = truncateUTF8(s, 64) + "...[truncated]"
			changed = true
		}
		if s, ok := entry.After.(string); ok && len(s) > 96 && s != redact.RedactedSentinel {
			entry.After = truncateUTF8(s, 64) + "...[truncated]"
			changed = true
		}
		if changed {
			diffMap[sk.key] = entry
			encoded, err = json.Marshal(diffMap)
			if err == nil && len(encoded) <= maxBytes {
				return true
			}
		}
	}

	// Second pass: drop largest entries deterministically until within budget.
	keys = keys[:0]
	for k, v := range diffMap {
		vb, _ := json.Marshal(v)
		keys = append(keys, sizedKey{key: k, size: len(vb)})
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].size != keys[j].size {
			return keys[i].size > keys[j].size
		}
		return keys[i].key > keys[j].key
	})

	for _, sk := range keys {
		if len(encoded) <= maxBytes {
			break
		}
		delete(diffMap, sk.key)
		encoded, err = json.Marshal(diffMap)
		if err != nil {
			break
		}
	}

	return true
}

func truncateUTF8(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

// ExtractKeyAttributes extracts non-empty identifying attributes from a pre-redacted
// resource value map according to the configured identity field priority list.
func ExtractKeyAttributes(vals any, fields []string) map[string]any {
	m, ok := vals.(map[string]any)
	if !ok || len(m) == 0 {
		return nil
	}

	out := make(map[string]any)
	for _, f := range fields {
		v, exists := m[f]
		if !exists || v == nil {
			continue
		}
		if s, ok := v.(string); ok && s == "" {
			continue
		}
		out[f] = v
	}
	if len(out) == 0 {
		if id, exists := m["id"]; exists && id != nil && id != "" {
			out["id"] = id
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}
