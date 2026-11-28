package redact

import (
	"math"
	"reflect"
	"sort"
)

// RedactedSentinel replaces all sensitive values in before/after trees.
const RedactedSentinel = "[REDACTED]"

// MetaNode records per-path redaction status, unknown awareness, and pre-redaction
// change comparison without retaining plaintext secret values.
type MetaNode struct {
	Redacted          bool
	AfterUnknown      bool
	ValueChanged      *bool
	DescendantChanged bool
	DescendantUnknown bool
	Children          map[string]*MetaNode
	Elements          []*MetaNode
}

// Result summarizes all redactions applied to a before/after value pair.
type Result struct {
	RedactedCount int
	Root          *MetaNode
}

// Tree performs two-sided union redaction across beforeSensitive and afterSensitive,
// returning redaction metadata alongside the redacted before and after trees.
func Tree(before, after, beforeSensitive, afterSensitive, afterUnknown any) (Result, any, any) {
	node, newBefore, newAfter, count := redactNode(
		before,
		after,
		beforeSensitive,
		afterSensitive,
		afterUnknown,
	)
	return Result{
		RedactedCount: count,
		Root:          node,
	}, newBefore, newAfter
}

func redactNode(before, after, bs, as, au any) (*MetaNode, any, any, int) {
	if isTrueBool(bs) || isTrueBool(as) {
		afterUnknown := ContainsUnknown(au)
		var valueChanged *bool
		if !afterUnknown {
			changed := !ValuesEqual(before, after)
			valueChanged = &changed
		}

		// Replace both sides in memory when present; nil indicates absence (e.g. create/delete).
		newBefore := before
		if before != nil {
			newBefore = RedactedSentinel
		}
		newAfter := after
		if after != nil {
			newAfter = RedactedSentinel
		}

		node := &MetaNode{
			Redacted:          true,
			AfterUnknown:      afterUnknown,
			ValueChanged:      valueChanged,
			DescendantChanged: valueChanged != nil && *valueChanged,
			DescendantUnknown: afterUnknown,
		}
		return node, newBefore, newAfter, 1
	}

	bsMap, bsIsMap := bs.(map[string]any)
	asMap, asIsMap := as.(map[string]any)
	if bsIsMap || asIsMap {
		return redactMap(before, after, bsMap, asMap, au)
	}

	bsSlice, bsIsSlice := bs.([]any)
	asSlice, asIsSlice := as.([]any)
	if bsIsSlice || asIsSlice {
		return redactSlice(before, after, bsSlice, asSlice, au)
	}

	return nil, before, after, 0
}

func redactMap(before, after any, bsMap, asMap map[string]any, au any) (*MetaNode, any, any, int) {
	keySet := make(map[string]struct{}, len(bsMap)+len(asMap))
	for k := range bsMap {
		keySet[k] = struct{}{}
	}
	for k := range asMap {
		keySet[k] = struct{}{}
	}
	if len(keySet) == 0 {
		return nil, before, after, 0
	}

	keys := make([]string, 0, len(keySet))
	for k := range keySet {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	bMap, bIsMap := before.(map[string]any)
	aMap, aIsMap := after.(map[string]any)
	auMap, _ := au.(map[string]any)
	auRootUnknown := isTrueBool(au)

	node := &MetaNode{}
	totalCount := 0

	for _, k := range keys {
		var bVal, aVal any
		var hasB, hasA bool
		if bIsMap {
			bVal, hasB = bMap[k]
		}
		if aIsMap {
			aVal, hasA = aMap[k]
		}

		var auChild any
		if auRootUnknown {
			auChild = true
		} else if auMap != nil {
			auChild = auMap[k]
		}

		childNode, newB, newA, count := redactNode(bVal, aVal, bsMap[k], asMap[k], auChild)
		if bIsMap && hasB {
			bMap[k] = newB
		}
		if aIsMap && hasA {
			aMap[k] = newA
		}

		totalCount += count
		if childNode != nil {
			if node.Children == nil {
				node.Children = make(map[string]*MetaNode)
			}
			node.Children[k] = childNode
			if childNode.DescendantChanged {
				node.DescendantChanged = true
			}
			if childNode.DescendantUnknown {
				node.DescendantUnknown = true
			}
		}
	}

	if totalCount == 0 && node.Children == nil {
		return nil, before, after, 0
	}
	return node, before, after, totalCount
}

func redactSlice(before, after any, bsSlice, asSlice []any, au any) (*MetaNode, any, any, int) {
	maxLen := len(bsSlice)
	if len(asSlice) > maxLen {
		maxLen = len(asSlice)
	}
	if maxLen == 0 {
		return nil, before, after, 0
	}

	bSlice, bIsSlice := before.([]any)
	aSlice, aIsSlice := after.([]any)
	auSlice, _ := au.([]any)
	auRootUnknown := isTrueBool(au)

	node := &MetaNode{
		Elements: make([]*MetaNode, maxLen),
	}
	totalCount := 0

	for i := 0; i < maxLen; i++ {
		var bVal, aVal, bsVal, asVal, auVal any
		if bIsSlice && i < len(bSlice) {
			bVal = bSlice[i]
		}
		if aIsSlice && i < len(aSlice) {
			aVal = aSlice[i]
		}
		if i < len(bsSlice) {
			bsVal = bsSlice[i]
		}
		if i < len(asSlice) {
			asVal = asSlice[i]
		}
		if auRootUnknown {
			auVal = true
		} else if i < len(auSlice) {
			auVal = auSlice[i]
		}

		elemNode, newB, newA, count := redactNode(bVal, aVal, bsVal, asVal, auVal)
		if bIsSlice && i < len(bSlice) {
			bSlice[i] = newB
		}
		if aIsSlice && i < len(aSlice) {
			aSlice[i] = newA
		}

		totalCount += count
		node.Elements[i] = elemNode
		if elemNode != nil {
			if elemNode.DescendantChanged {
				node.DescendantChanged = true
			}
			if elemNode.DescendantUnknown {
				node.DescendantUnknown = true
			}
		}
	}

	if totalCount == 0 {
		return nil, before, after, 0
	}
	return node, before, after, totalCount
}

func isTrueBool(v any) bool {
	b, ok := v.(bool)
	return ok && b
}

// ContainsUnknown reports whether v is true or contains any nested boolean true.
func ContainsUnknown(v any) bool {
	switch val := v.(type) {
	case bool:
		return val
	case map[string]any:
		for _, child := range val {
			if ContainsUnknown(child) {
				return true
			}
		}
	case []any:
		for _, elem := range val {
			if ContainsUnknown(elem) {
				return true
			}
		}
	}
	return false
}

// ValuesEqual compares two JSON-compatible values recursively, handling numeric
// conversions cleanly across int/float64 representations.
func ValuesEqual(a, b any) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}

	if af, aOk := toFloat64(a); aOk {
		if bf, bOk := toFloat64(b); bOk {
			if math.IsNaN(af) && math.IsNaN(bf) {
				return true
			}
			return af == bf
		}
		return false
	}

	switch av := a.(type) {
	case map[string]any:
		bv, ok := b.(map[string]any)
		if !ok || len(av) != len(bv) {
			return false
		}
		for k, v := range av {
			bVal, exists := bv[k]
			if !exists || !ValuesEqual(v, bVal) {
				return false
			}
		}
		return true
	case []any:
		bv, ok := b.([]any)
		if !ok || len(av) != len(bv) {
			return false
		}
		for i := range av {
			if !ValuesEqual(av[i], bv[i]) {
				return false
			}
		}
		return true
	default:
		return reflect.DeepEqual(a, b)
	}
}

func toFloat64(v any) (float64, bool) {
	switch n := v.(type) {
	case float64:
		return n, true
	case float32:
		return float64(n), true
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	case int32:
		return float64(n), true
	case uint:
		return float64(n), true
	case uint64:
		return float64(n), true
	default:
		return 0, false
	}
}
