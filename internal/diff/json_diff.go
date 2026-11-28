package diff

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"sort"
	"strings"

	"github.com/ardikabs/anydiff/internal/redact"
	"github.com/ardikabs/anydiff/pkg/model"
)

// TryJSONDiff checks whether beforeVal and afterVal are both JSON object/array strings.
// If so, it returns (jsonDiff, isFormattingOnly, true). Non-JSON or redacted inputs return (_, false, false).
func TryJSONDiff(beforeVal, afterVal any) (*model.JSONDiff, bool, bool) {
	bDoc, bOk := parseJSONContainer(beforeVal)
	aDoc, aOk := parseJSONContainer(afterVal)
	if !bOk || !aOk {
		return nil, false, false
	}

	out := &model.JSONDiff{}
	diffJSONNode("", "", bDoc, aDoc, out)

	if len(out.Added) == 0 && len(out.Removed) == 0 && len(out.Modified) == 0 {
		return nil, true, true
	}

	sortJSONDiff(out)
	return out, false, true
}

func parseJSONContainer(raw any) (any, bool) {
	s, ok := raw.(string)
	if !ok || s == "" || s == redact.RedactedSentinel {
		return nil, false
	}
	trimmed := strings.TrimSpace(s)
	if len(trimmed) < 2 {
		return nil, false
	}
	isObj := trimmed[0] == '{' && trimmed[len(trimmed)-1] == '}'
	isArr := trimmed[0] == '[' && trimmed[len(trimmed)-1] == ']'
	if !isObj && !isArr {
		return nil, false
	}

	dec := json.NewDecoder(strings.NewReader(trimmed))
	dec.UseNumber()
	var doc any
	if err := dec.Decode(&doc); err != nil {
		return nil, false
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return nil, false
	}

	switch doc.(type) {
	case map[string]any, []any:
		return doc, true
	default:
		return nil, false
	}
}

func diffJSONNode(path, keyName string, before, after any, out *model.JSONDiff) {
	bMap, bIsMap := before.(map[string]any)
	aMap, aIsMap := after.(map[string]any)
	if bIsMap && aIsMap {
		keySet := make(map[string]struct{}, len(bMap)+len(aMap))
		for k := range bMap {
			keySet[k] = struct{}{}
		}
		for k := range aMap {
			keySet[k] = struct{}{}
		}
		keys := make([]string, 0, len(keySet))
		for k := range keySet {
			keys = append(keys, k)
		}
		sort.Strings(keys)

		for _, k := range keys {
			childPath := k
			if path != "" {
				childPath = path + "." + k
			}
			bv, hasB := bMap[k]
			av, hasA := aMap[k]
			switch {
			case !hasB && hasA:
				out.Added = append(out.Added, model.JSONDiffEntry{Path: childPath, Value: av})
			case hasB && !hasA:
				out.Removed = append(out.Removed, model.JSONDiffEntry{Path: childPath, Value: bv})
			default:
				diffJSONNode(childPath, k, bv, av, out)
			}
		}
		return
	}

	bSlice, bIsSlice := before.([]any)
	aSlice, aIsSlice := after.([]any)
	if bIsSlice && aIsSlice {
		if shouldMatchBySidOrHash(keyName, bSlice, aSlice) {
			diffStatementArray(path, bSlice, aSlice, out)
			return
		}
		minLen := len(bSlice)
		if len(aSlice) < minLen {
			minLen = len(aSlice)
		}
		for i := 0; i < minLen; i++ {
			diffJSONNode(fmt.Sprintf("%s[%d]", path, i), "", bSlice[i], aSlice[i], out)
		}
		for i := minLen; i < len(aSlice); i++ {
			out.Added = append(out.Added, model.JSONDiffEntry{
				Path:  fmt.Sprintf("%s[%d]", path, i),
				Value: aSlice[i],
			})
		}
		for i := minLen; i < len(bSlice); i++ {
			out.Removed = append(out.Removed, model.JSONDiffEntry{
				Path:  fmt.Sprintf("%s[%d]", path, i),
				Value: bSlice[i],
			})
		}
		return
	}

	if !jsonValuesEqual(before, after) {
		out.Modified = append(out.Modified, model.JSONDiffEntry{
			Path:     path,
			Before:   before,
			After:    after,
			IsChange: true,
		})
	}
}

func shouldMatchBySidOrHash(keyName string, bSlice, aSlice []any) bool {
	if keyName == "Statement" {
		return true
	}
	if len(bSlice) == 0 && len(aSlice) == 0 {
		return false
	}
	hasAny := false
	for _, elem := range bSlice {
		m, ok := elem.(map[string]any)
		if !ok {
			return false
		}
		sid, ok := m["Sid"].(string)
		if !ok || sid == "" {
			return false
		}
		hasAny = true
	}
	for _, elem := range aSlice {
		m, ok := elem.(map[string]any)
		if !ok {
			return false
		}
		sid, ok := m["Sid"].(string)
		if !ok || sid == "" {
			return false
		}
		hasAny = true
	}
	return hasAny
}

func diffStatementArray(path string, bSlice, aSlice []any, out *model.JSONDiff) {
	bSidCount := countSids(bSlice)
	aSidCount := countSids(aSlice)

	bBySid := make(map[string]any)
	aBySid := make(map[string]any)
	var bRem []indexedElem
	var aRem []indexedElem

	for i, elem := range bSlice {
		if sid, ok := extractSid(elem); ok && bSidCount[sid] == 1 && aSidCount[sid] <= 1 {
			bBySid[sid] = elem
		} else {
			bRem = append(bRem, indexedElem{idx: i, val: elem, hash: canonicalJSONHash(elem)})
		}
	}
	for i, elem := range aSlice {
		if sid, ok := extractSid(elem); ok && aSidCount[sid] == 1 && bSidCount[sid] <= 1 {
			aBySid[sid] = elem
		} else {
			aRem = append(aRem, indexedElem{idx: i, val: elem, hash: canonicalJSONHash(elem)})
		}
	}

	sidSet := make(map[string]struct{}, len(bBySid)+len(aBySid))
	for s := range bBySid {
		sidSet[s] = struct{}{}
	}
	for s := range aBySid {
		sidSet[s] = struct{}{}
	}
	sids := make([]string, 0, len(sidSet))
	for s := range sidSet {
		sids = append(sids, s)
	}
	sort.Strings(sids)

	for _, sid := range sids {
		elemPath := fmt.Sprintf("%s[Sid=%s]", path, sid)
		bv, hasB := bBySid[sid]
		av, hasA := aBySid[sid]
		switch {
		case !hasB && hasA:
			out.Added = append(out.Added, model.JSONDiffEntry{Path: elemPath, Value: av})
		case hasB && !hasA:
			out.Removed = append(out.Removed, model.JSONDiffEntry{Path: elemPath, Value: bv})
		default:
			diffJSONNode(elemPath, "", bv, av, out)
		}
	}

	// Match remaining elements 1-to-1 by canonical hash so reordered anonymous
	// statements do not emit noisy index diffs.
	aMatched := make([]bool, len(aRem))
	var bUnmatched []indexedElem
	for _, bItem := range bRem {
		matched := false
		for ai, aItem := range aRem {
			if !aMatched[ai] && bItem.hash == aItem.hash {
				aMatched[ai] = true
				matched = true
				break
			}
		}
		if !matched {
			bUnmatched = append(bUnmatched, bItem)
		}
	}
	var aUnmatched []indexedElem
	for ai, aItem := range aRem {
		if !aMatched[ai] {
			aUnmatched = append(aUnmatched, aItem)
		}
	}

	if len(bUnmatched) == 1 && len(aUnmatched) == 1 {
		elemPath := fmt.Sprintf("%s[%d]", path, bUnmatched[0].idx)
		diffJSONNode(elemPath, "", bUnmatched[0].val, aUnmatched[0].val, out)
		return
	}

	for _, bItem := range bUnmatched {
		out.Removed = append(out.Removed, model.JSONDiffEntry{
			Path:  fmt.Sprintf("%s[%d]", path, bItem.idx),
			Value: bItem.val,
		})
	}
	for _, aItem := range aUnmatched {
		out.Added = append(out.Added, model.JSONDiffEntry{
			Path:  fmt.Sprintf("%s[%d]", path, aItem.idx),
			Value: aItem.val,
		})
	}
}

type indexedElem struct {
	idx  int
	val  any
	hash string
}

func countSids(slice []any) map[string]int {
	counts := make(map[string]int)
	for _, elem := range slice {
		if sid, ok := extractSid(elem); ok {
			counts[sid]++
		}
	}
	return counts
}

func extractSid(elem any) (string, bool) {
	m, ok := elem.(map[string]any)
	if !ok {
		return "", false
	}
	sid, ok := m["Sid"].(string)
	if !ok || sid == "" {
		return "", false
	}
	return sid, true
}

func canonicalJSONHash(v any) string {
	var buf strings.Builder
	writeCanonical(&buf, "", v)
	sum := sha256.Sum256([]byte(buf.String()))
	return hex.EncodeToString(sum[:])
}

func writeCanonical(buf *strings.Builder, keyName string, v any) {
	switch val := v.(type) {
	case nil:
		buf.WriteString("null")
	case bool:
		if val {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
	case json.Number:
		if f, err := val.Float64(); err == nil && !math.IsNaN(f) && !math.IsInf(f, 0) {
			b, _ := json.Marshal(f)
			buf.Write(b)
		} else {
			buf.WriteString(val.String())
		}
	case float64:
		b, _ := json.Marshal(val)
		buf.Write(b)
	case string:
		b, _ := json.Marshal(val)
		buf.Write(b)
	case map[string]any:
		keys := make([]string, 0, len(val))
		for k := range val {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		buf.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			kb, _ := json.Marshal(k)
			buf.Write(kb)
			buf.WriteByte(':')
			writeCanonical(buf, k, val[k])
		}
		buf.WriteByte('}')
	case []any:
		parts := make([]string, len(val))
		for i, elem := range val {
			var elemBuf strings.Builder
			writeCanonical(&elemBuf, "", elem)
			parts[i] = elemBuf.String()
		}
		if keyName == "Statement" {
			sort.Strings(parts)
		}
		buf.WriteByte('[')
		for i, p := range parts {
			if i > 0 {
				buf.WriteByte(',')
			}
			buf.WriteString(p)
		}
		buf.WriteByte(']')
	default:
		b, _ := json.Marshal(val)
		buf.Write(b)
	}
}

func jsonValuesEqual(a, b any) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	if an, aOk := a.(json.Number); aOk {
		if bn, bOk := b.(json.Number); bOk {
			if an.String() == bn.String() {
				return true
			}
			af, aErr := an.Float64()
			bf, bErr := bn.Float64()
			return aErr == nil && bErr == nil && af == bf
		}
		return false
	}
	return redact.ValuesEqual(a, b)
}

func sortJSONDiff(d *model.JSONDiff) {
	sortEntries := func(entries []model.JSONDiffEntry) {
		sort.Slice(entries, func(i, j int) bool {
			return entries[i].Path < entries[j].Path
		})
	}
	sortEntries(d.Added)
	sortEntries(d.Removed)
	sortEntries(d.Modified)
}
