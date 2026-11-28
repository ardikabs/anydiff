package diff

import (
	"encoding/json"
	"fmt"
	"math"
	"sort"

	"github.com/ardikabs/anydiff/internal/redact"
)

// ShiftDirection indicates whether a count shift was triggered by a removal or insertion.
type ShiftDirection int

const (
	ShiftRemoval ShiftDirection = iota
	ShiftInsertion
)

// ShiftEvidence captures changed-key similarity and identity matches for a shifted pair.
type ShiftEvidence struct {
	ChangedKeyCount       int
	MatchedKeyCount       int
	Similarity            float64
	MatchedIdentityFields []string
	Confirmed             bool
}

// CheckShiftPair evaluates the changed-key shift heuristic between lower resource
// (index i) and neighbor resource (index i + offset).
// For removal: compares low.after[k] == high.before[k] over keys changed on low.
// For insertion: compares low.before[k] == high.after[k] over keys changed on low.
func CheckShiftPair(
	lowBefore, lowAfter, lowAfterUnknown map[string]any,
	highBefore, highAfter, highAfterUnknown map[string]any,
	dir ShiftDirection,
	identityFields []string,
	threshold float64,
) ShiftEvidence {
	if threshold <= 0 {
		threshold = 0.70
	}

	idSet := make(map[string]struct{}, len(identityFields))
	for _, f := range identityFields {
		idSet[f] = struct{}{}
	}

	changedKeys := extractChangedKnownKeys(lowBefore, lowAfter, lowAfterUnknown)
	if len(changedKeys) == 0 {
		return ShiftEvidence{}
	}

	matched := 0
	comparable := 0
	var matchedIDs []string

	for _, k := range changedKeys {
		var lowVal, highVal any
		var highUnknown bool

		if dir == ShiftRemoval {
			lowVal = lowAfter[k]
			highVal = highBefore[k]
		} else {
			lowVal = lowBefore[k]
			highVal = highAfter[k]
			highUnknown = isUnknownKey(highAfterUnknown, k)
		}

		if highUnknown || highVal == nil || containsRedacted(highVal) {
			continue
		}

		comparable++
		if redact.ValuesEqual(lowVal, highVal) {
			matched++
			if _, isID := idSet[k]; isID {
				matchedIDs = append(matchedIDs, fmt.Sprintf("%s=%s", k, formatEvidenceValue(highVal)))
			}
		}
	}

	if comparable == 0 {
		return ShiftEvidence{ChangedKeyCount: len(changedKeys)}
	}

	sim := float64(matched) / float64(comparable)
	sim = math.Round(sim*10000) / 10000
	sort.Strings(matchedIDs)

	confirmed := (comparable >= 1 && sim >= threshold) || len(matchedIDs) > 0
	return ShiftEvidence{
		ChangedKeyCount:       len(changedKeys),
		MatchedKeyCount:       matched,
		Similarity:            sim,
		MatchedIdentityFields: matchedIDs,
		Confirmed:             confirmed,
	}
}

func extractChangedKnownKeys(before, after, afterUnknown map[string]any) []string {
	keySet := make(map[string]struct{}, len(before)+len(after))
	for k := range before {
		keySet[k] = struct{}{}
	}
	for k := range after {
		keySet[k] = struct{}{}
	}

	keys := make([]string, 0, len(keySet))
	for k := range keySet {
		if isUnknownKey(afterUnknown, k) {
			continue
		}
		bVal, hasB := before[k]
		aVal, hasA := after[k]
		if !hasB || !hasA || bVal == nil || aVal == nil {
			continue
		}
		if containsRedacted(bVal) || containsRedacted(aVal) {
			continue
		}
		if !redact.ValuesEqual(bVal, aVal) {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	return keys
}

// ComputeRenameSimilarity computes normalized attribute similarity between a deleted
// resource's before attributes and a created resource's after attributes.
// Returns (score, hasIdentityConflict).
func ComputeRenameSimilarity(
	delBefore, createAfter, createAfterUnknown map[string]any,
	identityFields []string,
) (float64, bool) {
	for _, idField := range identityFields {
		if isUnknownKey(createAfterUnknown, idField) {
			continue
		}
		dVal, hasD := delBefore[idField]
		cVal, hasC := createAfter[idField]
		if !hasD || !hasC || !isConcreteIdentityVal(dVal) || !isConcreteIdentityVal(cVal) {
			continue
		}
		if !redact.ValuesEqual(dVal, cVal) {
			return 0, true
		}
	}

	keySet := make(map[string]struct{}, len(delBefore)+len(createAfter))
	for k := range delBefore {
		keySet[k] = struct{}{}
	}
	for k := range createAfter {
		keySet[k] = struct{}{}
	}

	comparable := 0
	matched := 0
	for k := range keySet {
		if isUnknownKey(createAfterUnknown, k) {
			continue
		}
		dVal, hasD := delBefore[k]
		cVal, hasC := createAfter[k]
		if containsRedacted(dVal) || containsRedacted(cVal) {
			continue
		}
		if dVal == nil && cVal == nil {
			continue
		}
		comparable++
		if hasD && hasC && redact.ValuesEqual(dVal, cVal) {
			matched++
		}
	}

	if comparable == 0 {
		return 0, false
	}
	return float64(matched) / float64(comparable), false
}

// RenameCandidate represents a scored (delete, create) pairing for 1-to-1 matching.
type RenameCandidate struct {
	DeleteIdx  int
	CreateIdx  int
	DeleteAddr string
	CreateAddr string
	Similarity float64
}

// MatchRenamesGreedy performs deterministic 1-to-1 greedy matching sorted by
// descending similarity score, then delete address and create address ascending.
func MatchRenamesGreedy(candidates []RenameCandidate, threshold float64) []RenameCandidate {
	if threshold <= 0 {
		threshold = 0.75
	}

	eligible := make([]RenameCandidate, 0, len(candidates))
	for _, c := range candidates {
		if c.Similarity >= threshold {
			eligible = append(eligible, c)
		}
	}

	sort.Slice(eligible, func(i, j int) bool {
		if eligible[i].Similarity != eligible[j].Similarity {
			return eligible[i].Similarity > eligible[j].Similarity
		}
		if eligible[i].DeleteAddr != eligible[j].DeleteAddr {
			return eligible[i].DeleteAddr < eligible[j].DeleteAddr
		}
		return eligible[i].CreateAddr < eligible[j].CreateAddr
	})

	usedDel := make(map[int]bool)
	usedCreate := make(map[int]bool)
	var matches []RenameCandidate

	for _, c := range eligible {
		if usedDel[c.DeleteIdx] || usedCreate[c.CreateIdx] {
			continue
		}
		usedDel[c.DeleteIdx] = true
		usedCreate[c.CreateIdx] = true
		matches = append(matches, c)
	}
	return matches
}

// ExtractIdentityTokens returns canonical "field=value" tokens for pre-bucketing
// large rename groups without O(C*D) pairwise comparisons.
func ExtractIdentityTokens(vals, afterUnknown map[string]any, identityFields []string) []string {
	if len(vals) == 0 {
		return nil
	}
	var tokens []string
	for _, f := range identityFields {
		if isUnknownKey(afterUnknown, f) {
			continue
		}
		v, ok := vals[f]
		if !ok || !isConcreteIdentityVal(v) {
			continue
		}
		tokens = append(tokens, f+"="+formatEvidenceValue(v))
	}
	return tokens
}

func isConcreteIdentityVal(v any) bool {
	if v == nil || containsRedacted(v) {
		return false
	}
	if s, ok := v.(string); ok && s == "" {
		return false
	}
	return true
}

func isUnknownKey(afterUnknown map[string]any, key string) bool {
	if afterUnknown == nil {
		return false
	}
	v, exists := afterUnknown[key]
	if !exists {
		return false
	}
	return redact.ContainsUnknown(v)
}

func containsRedacted(v any) bool {
	switch val := v.(type) {
	case string:
		return val == redact.RedactedSentinel
	case map[string]any:
		for _, elem := range val {
			if containsRedacted(elem) {
				return true
			}
		}
	case []any:
		for _, elem := range val {
			if containsRedacted(elem) {
				return true
			}
		}
	}
	return false
}

func formatEvidenceValue(v any) string {
	switch val := v.(type) {
	case string:
		return val
	default:
		b, err := json.Marshal(val)
		if err != nil {
			return fmt.Sprintf("%v", val)
		}
		return string(b)
	}
}
