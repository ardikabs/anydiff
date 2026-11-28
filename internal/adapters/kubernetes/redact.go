package kubernetes

import (
	"fmt"
	"sort"
	"strings"

	"github.com/ardikabs/anydiff/internal/redact"
	"github.com/ardikabs/anydiff/pkg/model"
)

const lastAppliedConfigAnnotation = "kubectl.kubernetes.io/last-applied-configuration"

var secretEnvKeywords = []string{
	"PASSWORD",
	"SECRET",
	"TOKEN",
	"API_KEY",
	"PRIVATE_KEY",
}

// IsSecretEnvName reports whether an environment variable name looks like a credential/secret.
func IsSecretEnvName(name string) bool {
	upper := strings.ToUpper(strings.TrimSpace(name))
	if upper == "" {
		return false
	}
	for _, kw := range secretEnvKeywords {
		if strings.Contains(upper, kw) {
			return true
		}
	}
	return false
}

// RedactedItem represents a matched (diff mode) or single (snapshot mode) Kubernetes
// resource after mandatory secret redaction has wiped all sensitive values.
type RedactedItem struct {
	Key             CanonicalKey
	Address         string
	APIVersion      string
	Group           string
	Kind            string
	Namespace       string
	RawNamespace    string
	Name            string
	IsClusterScoped bool
	Action          string // "inspect", "create", "update", "delete"
	Base            *Resource
	Current         *Resource
	RedactedCount   int
	ValueChanged    map[string]bool
}

// RedactInput clones input resources, performs mandatory secret redaction immediately
// (Secret data/stringData, Secret last-applied-configuration annotation, and inline secret-like
// container env literal values), tracks pre-redaction value_changed booleans, discards all raw
// secret values, and increments digest.Metadata.RedactedFieldsCount.
func RedactInput(in *Input, digest *model.Digest) ([]RedactedItem, string, error) {
	if in == nil {
		return nil, "", fmt.Errorf("kubernetes input is nil")
	}
	if in.Current == nil {
		return nil, "", fmt.Errorf("kubernetes current manifest set is nil")
	}

	if in.Base == nil {
		items := make([]RedactedItem, 0, len(in.Current.Resources))
		for _, r := range in.Current.Resources {
			if r == nil {
				continue
			}
			curClone := cloneResource(r)
			count, changed := redactPair(nil, curClone)
			if digest != nil {
				digest.Metadata.RedactedFieldsCount += count
			}
			items = append(items, RedactedItem{
				Key:             curClone.Key,
				Address:         curClone.Address,
				APIVersion:      curClone.APIVersion,
				Group:           curClone.Group,
				Kind:            curClone.Kind,
				Namespace:       curClone.Namespace,
				RawNamespace:    curClone.RawNamespace,
				Name:            curClone.Name,
				IsClusterScoped: curClone.IsClusterScoped,
				Action:          "inspect",
				Current:         curClone,
				RedactedCount:   count,
				ValueChanged:    changed,
			})
		}
		return items, model.K8sModeSnapshot, nil
	}

	baseByKey := make(map[string]*Resource, len(in.Base.Resources))
	var order []string
	for _, b := range in.Base.Resources {
		if b == nil {
			continue
		}
		k := b.Key.String()
		baseByKey[k] = b
		order = append(order, k)
	}

	curByKey := make(map[string]*Resource, len(in.Current.Resources))
	for _, c := range in.Current.Resources {
		if c == nil {
			continue
		}
		k := c.Key.String()
		curByKey[k] = c
		if _, exists := baseByKey[k]; !exists {
			order = append(order, k)
		}
	}

	items := make([]RedactedItem, 0, len(order))
	for _, k := range order {
		bRaw := baseByKey[k]
		cRaw := curByKey[k]

		bClone := cloneResource(bRaw)
		cClone := cloneResource(cRaw)
		count, changed := redactPair(bClone, cClone)
		if digest != nil {
			digest.Metadata.RedactedFieldsCount += count
		}

		primary := cClone
		action := "create"
		switch {
		case bClone != nil && cClone != nil:
			action = "update"
			primary = cClone
		case bClone != nil && cClone == nil:
			action = "delete"
			primary = bClone
		}

		items = append(items, RedactedItem{
			Key:             primary.Key,
			Address:         primary.Address,
			APIVersion:      primary.APIVersion,
			Group:           primary.Group,
			Kind:            primary.Kind,
			Namespace:       primary.Namespace,
			RawNamespace:    primary.RawNamespace,
			Name:            primary.Name,
			IsClusterScoped: primary.IsClusterScoped,
			Action:          action,
			Base:            bClone,
			Current:         cClone,
			RedactedCount:   count,
			ValueChanged:    changed,
		})
	}

	return items, model.K8sModeDiff, nil
}

func cloneResource(r *Resource) *Resource {
	if r == nil {
		return nil
	}
	cp := *r
	cp.Object = CloneObject(r.Object)
	return &cp
}

func redactPair(baseRes, curRes *Resource) (int, map[string]bool) {
	baseSecrets := make(map[string]any)
	curSecrets := make(map[string]any)

	if baseRes != nil && baseRes.Object != nil {
		redactObjectInPlace(baseRes.Kind, baseRes.Object, baseSecrets)
	}
	if curRes != nil && curRes.Object != nil {
		redactObjectInPlace(curRes.Kind, curRes.Object, curSecrets)
	}

	if len(baseSecrets) == 0 && len(curSecrets) == 0 {
		return 0, nil
	}

	allPaths := make(map[string]struct{}, len(baseSecrets)+len(curSecrets))
	for p := range baseSecrets {
		allPaths[p] = struct{}{}
	}
	for p := range curSecrets {
		allPaths[p] = struct{}{}
	}

	paths := make([]string, 0, len(allPaths))
	for p := range allPaths {
		paths = append(paths, p)
	}
	sort.Strings(paths)

	valueChanged := make(map[string]bool, len(paths))
	for _, p := range paths {
		bVal, hasB := baseSecrets[p]
		cVal, hasC := curSecrets[p]
		if hasB != hasC {
			valueChanged[p] = true
		} else {
			valueChanged[p] = !redact.ValuesEqual(bVal, cVal)
		}
	}

	return len(paths), valueChanged
}

func redactObjectInPlace(kind string, obj map[string]any, captured map[string]any) {
	if kind == "Secret" {
		redactSecretMapField(obj, "data", captured)
		redactSecretMapField(obj, "stringData", captured)
		scrubSecretLastApplied(obj, captured)
	}

	VisitPodSpecs(obj, func(specPath string, podSpec map[string]any) {
		for _, listKey := range []string{"containers", "initContainers", "ephemeralContainers"} {
			rawList, ok := podSpec[listKey].([]any)
			if !ok || len(rawList) == 0 {
				continue
			}
			listPath := joinMapPath(specPath, listKey)
			useContainerName := uniqueNamesInSlice(rawList)

			for ci, rawContainer := range rawList {
				cMap, ok := rawContainer.(map[string]any)
				if !ok || cMap == nil {
					continue
				}
				cSeg := fmt.Sprintf("[%d]", ci)
				if useContainerName {
					if cname, _ := cMap["name"].(string); cname != "" {
						cSeg = fmt.Sprintf("[name=%s]", cname)
					}
				}
				cPath := listPath + cSeg

				rawEnv, ok := cMap["env"].([]any)
				if !ok || len(rawEnv) == 0 {
					continue
				}
				envListPath := joinMapPath(cPath, "env")
				useEnvName := uniqueNamesInSlice(rawEnv)

				for ei, rawEnvItem := range rawEnv {
					envMap, ok := rawEnvItem.(map[string]any)
					if !ok || envMap == nil {
						continue
					}
					envName, _ := envMap["name"].(string)
					if !IsSecretEnvName(envName) {
						continue
					}
					if _, hasValueFrom := envMap["valueFrom"]; hasValueFrom {
						continue
					}
					rawVal, hasVal := envMap["value"]
					if !hasVal || rawVal == nil {
						continue
					}

					eSeg := fmt.Sprintf("[%d]", ei)
					if useEnvName && envName != "" {
						eSeg = fmt.Sprintf("[name=%s]", envName)
					}
					valPath := joinMapPath(envListPath+eSeg, "value")
					captured[valPath] = rawVal
					envMap["value"] = redact.RedactedSentinel
				}
			}
		}
	})
}

func redactSecretMapField(obj map[string]any, field string, captured map[string]any) {
	m, ok := obj[field].(map[string]any)
	if !ok || len(m) == 0 {
		return
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	for _, k := range keys {
		val := m[k]
		if val == nil {
			continue
		}
		path := joinMapPath(field, k)
		captured[path] = val
		m[k] = redact.RedactedSentinel
	}
}

func scrubSecretLastApplied(obj map[string]any, captured map[string]any) {
	meta, ok := obj["metadata"].(map[string]any)
	if !ok || meta == nil {
		return
	}
	ann, ok := meta["annotations"].(map[string]any)
	if !ok || ann == nil {
		return
	}
	val, exists := ann[lastAppliedConfigAnnotation]
	if !exists || val == nil {
		return
	}
	path := joinMapPath(joinMapPath("metadata", "annotations"), lastAppliedConfigAnnotation)
	captured[path] = val
	ann[lastAppliedConfigAnnotation] = redact.RedactedSentinel
}

func uniqueNamesInSlice(items []any) bool {
	if len(items) == 0 {
		return false
	}
	seen := make(map[string]struct{}, len(items))
	for _, item := range items {
		m, ok := item.(map[string]any)
		if !ok || m == nil {
			return false
		}
		name, ok := m["name"].(string)
		name = strings.TrimSpace(name)
		if !ok || name == "" {
			return false
		}
		if _, dup := seen[name]; dup {
			return false
		}
		seen[name] = struct{}{}
	}
	return true
}
