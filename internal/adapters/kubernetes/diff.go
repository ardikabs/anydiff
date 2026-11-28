package kubernetes

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/ardikabs/anydiff/internal/diff"
	"github.com/ardikabs/anydiff/internal/redact"
	"github.com/ardikabs/anydiff/pkg/config"
	"github.com/ardikabs/anydiff/pkg/model"
)

// ComputeDiff calculates deterministic leaf-level attribute diffs between pre-redacted
// baseObj and curObj Kubernetes objects, preserving pre-redaction value_changed flags
// and bounding serialized diff size by maxDiffBytes.
func ComputeDiff(
	baseObj, curObj map[string]any,
	valueChanged map[string]bool,
	maxDiffBytes int,
	verboseDiffs bool,
) diff.Result {
	res := diff.Result{
		ChangedKeys: []string{},
		Diff:        make(map[string]model.AttrDiff),
	}
	if baseObj == nil && curObj == nil {
		return res
	}

	diffK8sMap("", baseObj, curObj, valueChanged, verboseDiffs, &res)
	sort.Strings(res.ChangedKeys)

	if maxDiffBytes > 0 && len(res.Diff) > 0 {
		res.DiffTruncated = truncateK8sDiff(&res.Diff, maxDiffBytes)
	}
	return res
}

func diffK8sMap(
	prefix string,
	bMap, cMap map[string]any,
	valueChanged map[string]bool,
	verboseDiffs bool,
	res *diff.Result,
) {
	keySet := make(map[string]struct{}, len(bMap)+len(cMap))
	for k := range bMap {
		keySet[k] = struct{}{}
	}
	for k := range cMap {
		keySet[k] = struct{}{}
	}

	keys := make([]string, 0, len(keySet))
	for k := range keySet {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	for _, k := range keys {
		path := joinMapPath(prefix, k)
		bVal, hasB := bMap[k]
		cVal, hasC := cMap[k]
		diffK8sNode(path, bVal, hasB, cVal, hasC, valueChanged, verboseDiffs, res)
	}
}

func diffK8sNode(
	path string,
	bVal any, hasB bool,
	cVal any, hasC bool,
	valueChanged map[string]bool,
	verboseDiffs bool,
	res *diff.Result,
) {
	if changed, isRedacted := valueChanged[path]; isRedacted {
		if !changed {
			return
		}
		vc := true
		res.ChangedKeys = append(res.ChangedKeys, path)
		res.Diff[path] = model.AttrDiff{
			Before:       bVal,
			After:        cVal,
			Redacted:     true,
			ValueChanged: &vc,
		}
		return
	}

	bMap, bIsMap := bVal.(map[string]any)
	cMap, cIsMap := cVal.(map[string]any)
	if (bIsMap || bVal == nil) && (cIsMap || cVal == nil) && (len(bMap) > 0 || len(cMap) > 0) {
		diffK8sMap(path, bMap, cMap, valueChanged, verboseDiffs, res)
		return
	}

	if hasB && hasC {
		bSlice, bIsSlice := bVal.([]any)
		cSlice, cIsSlice := cVal.([]any)
		if bIsSlice && cIsSlice {
			diffK8sSlice(path, bSlice, cSlice, valueChanged, verboseDiffs, res)
			return
		}
	}

	// Even when added/removed on one side, if it is a map/slice that might contain redacted fields,
	// ensure redacted fields are already "[REDACTED]" (they are, from RedactInput!).
	if hasB == hasC && redact.ValuesEqual(bVal, cVal) {
		return
	}

	if hasB && hasC {
		if jd, fmtOnly, isJSON := diff.TryJSONDiff(bVal, cVal); isJSON {
			if fmtOnly {
				res.FormattingOnlyCount++
				if !verboseDiffs {
					return
				}
				res.ChangedKeys = append(res.ChangedKeys, path)
				res.Diff[path] = model.AttrDiff{
					Before: bVal,
					After:  cVal,
				}
				return
			}
			res.ChangedKeys = append(res.ChangedKeys, path)
			res.Diff[path] = model.AttrDiff{
				JSONDiff: jd,
			}
			return
		}
	}

	res.ChangedKeys = append(res.ChangedKeys, path)
	res.Diff[path] = model.AttrDiff{
		Before: bVal,
		After:  cVal,
	}
}

func diffK8sSlice(
	path string,
	bSlice, cSlice []any,
	valueChanged map[string]bool,
	verboseDiffs bool,
	res *diff.Result,
) {
	if isScalarSlice(bSlice) && isScalarSlice(cSlice) {
		if !redact.ValuesEqual(bSlice, cSlice) {
			res.ChangedKeys = append(res.ChangedKeys, path)
			res.Diff[path] = model.AttrDiff{
				Before: bSlice,
				After:  cSlice,
			}
		}
		return
	}

	if uniqueNamesInSlice(bSlice) && uniqueNamesInSlice(cSlice) {
		bByName := make(map[string]map[string]any, len(bSlice))
		cByName := make(map[string]map[string]any, len(cSlice))
		nameSet := make(map[string]struct{}, len(bSlice)+len(cSlice))
		for _, item := range bSlice {
			m := item.(map[string]any)
			name := strings.TrimSpace(m["name"].(string))
			bByName[name] = m
			nameSet[name] = struct{}{}
		}
		for _, item := range cSlice {
			m := item.(map[string]any)
			name := strings.TrimSpace(m["name"].(string))
			cByName[name] = m
			nameSet[name] = struct{}{}
		}
		names := make([]string, 0, len(nameSet))
		for n := range nameSet {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, n := range names {
			elemPath := fmt.Sprintf("%s[name=%s]", path, n)
			bm, hasB := bByName[n]
			cm, hasC := cByName[n]
			diffK8sNode(elemPath, bm, hasB, cm, hasC, valueChanged, verboseDiffs, res)
		}
		return
	}

	maxLen := len(bSlice)
	if len(cSlice) > maxLen {
		maxLen = len(cSlice)
	}
	for i := 0; i < maxLen; i++ {
		elemPath := fmt.Sprintf("%s[%d]", path, i)
		var bVal, cVal any
		hasB := i < len(bSlice)
		hasC := i < len(cSlice)
		if hasB {
			bVal = bSlice[i]
		}
		if hasC {
			cVal = cSlice[i]
		}
		diffK8sNode(elemPath, bVal, hasB, cVal, hasC, valueChanged, verboseDiffs, res)
	}
}

func isScalarSlice(sl []any) bool {
	for _, item := range sl {
		switch item.(type) {
		case map[string]any, []any:
			return false
		}
	}
	return true
}

func truncateK8sDiff(diffPtr *map[string]model.AttrDiff, maxBytes int) bool {
	diffMap := *diffPtr
	encoded, err := json.Marshal(diffMap)
	if err != nil || len(encoded) <= maxBytes {
		return false
	}

	type sizedKey struct {
		key  string
		size int
	}
	sortedSized := func() []sizedKey {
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
		return keys
	}

	for _, sk := range sortedSized() {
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

	for _, sk := range sortedSized() {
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

// ExtractKeyAttributes extracts deterministic, non-sensitive identifying attributes
// from an already-redacted Kubernetes resource.
func ExtractKeyAttributes(res *Resource, cfg *config.Config) map[string]any {
	if res == nil || len(res.Object) == 0 {
		return nil
	}
	out := make(map[string]any)
	obj := res.Object
	spec, _ := obj["spec"].(map[string]any)

	var images []string
	VisitPodSpecs(obj, func(_ string, podSpec map[string]any) {
		for _, listKey := range []string{"containers", "initContainers"} {
			rawList, _ := podSpec[listKey].([]any)
			for _, rawC := range rawList {
				cMap, ok := rawC.(map[string]any)
				if !ok || cMap == nil {
					continue
				}
				if img, _ := cMap["image"].(string); img != "" {
					images = append(images, img)
				}
			}
		}
	})
	if len(images) > 0 {
		out["images"] = images
	}

	if spec != nil {
		if reps, exists := spec["replicas"]; exists && reps != nil {
			out["replicas"] = reps
		}
		if res.Kind == "Service" {
			if st, _ := spec["type"].(string); st != "" {
				out["service_type"] = st
			}
			if cip, _ := spec["clusterIP"].(string); cip != "" {
				out["cluster_ip"] = cip
			}
		}
		if res.Kind == "PersistentVolumeClaim" || res.Kind == "PersistentVolume" {
			if sc, _ := spec["storageClassName"].(string); sc != "" {
				out["storage_class"] = sc
			}
		}
		if res.Kind == "HorizontalPodAutoscaler" {
			if ref, ok := spec["scaleTargetRef"].(map[string]any); ok {
				rk, _ := ref["kind"].(string)
				rn, _ := ref["name"].(string)
				if rk != "" && rn != "" {
					out["scale_target"] = rk + "/" + rn
				}
			}
		}
	}

	if res.Kind == "StorageClass" {
		if prov, _ := obj["provisioner"].(string); prov != "" {
			out["provisioner"] = prov
		}
	}

	if res.Kind == "RoleBinding" || res.Kind == "ClusterRoleBinding" {
		if ref, ok := obj["roleRef"].(map[string]any); ok {
			rk, _ := ref["kind"].(string)
			rn, _ := ref["name"].(string)
			if rn != "" {
				if rk != "" {
					out["role_ref"] = rk + "/" + rn
				} else {
					out["role_ref"] = rn
				}
			}
		}
	}

	if res.Kind == "ConfigMap" || res.Kind == "Secret" {
		keySet := make(map[string]struct{})
		for _, field := range []string{"data", "stringData"} {
			if m, ok := obj[field].(map[string]any); ok {
				for k := range m {
					keySet[k] = struct{}{}
				}
			}
		}
		if len(keySet) > 0 {
			keys := make([]string, 0, len(keySet))
			for k := range keySet {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			out["data_keys"] = keys
		}
	}

	if cfg != nil && len(cfg.IdentityFields) > 0 {
		meta, _ := obj["metadata"].(map[string]any)
		labels, _ := meta["labels"].(map[string]any)
		for _, field := range cfg.IdentityFields {
			if field == "name" {
				continue
			}
			if val, ok := obj[field]; ok && val != nil && val != "" {
				if _, already := out[field]; !already {
					out[field] = val
				}
			} else if labels != nil {
				if val, ok := labels[field]; ok && val != nil && val != "" {
					if _, already := out[field]; !already {
						out[field] = val
					}
				}
			}
		}
	}

	if len(out) == 0 {
		return nil
	}
	return out
}
