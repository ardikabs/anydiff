package detectors

import (
	"fmt"
	"strings"

	"github.com/ardikabs/anydiff/internal/detector"
	"github.com/ardikabs/anydiff/pkg/model"
)

// ResourceSnapshot represents a redacted Kubernetes resource in snapshot or current state.
type ResourceSnapshot struct {
	Address         string
	APIVersion      string
	Group           string
	Kind            string
	Namespace       string
	RawNamespace    string
	Name            string
	IsClusterScoped bool
	RiskTier        model.RiskTier
	Object          map[string]any
}

// ClassifiedChange represents a single Kubernetes manifest item for detector inspection.
type ClassifiedChange struct {
	Action          string // "inspect", "create", "update", "delete", "no-op"
	Address         string
	APIVersion      string
	Group           string
	Kind            string
	Namespace       string
	RawNamespace    string
	Name            string
	IsClusterScoped bool
	RiskTier        model.RiskTier
	Base            map[string]any
	Current         map[string]any
	ChangedKeys     []string
}

// DetectData holds Kubernetes-specific redacted state passed via DetectContext.AdapterData.
type DetectData struct {
	Mode    string
	Changes []ClassifiedChange
	Current []ResourceSnapshot
}

// DefaultRegistry returns a Registry populated with all 8 built-in Kubernetes detectors
// in deterministic execution order.
func DefaultRegistry() *detector.Registry {
	r := detector.NewRegistry()
	r.Register(ImmutableFieldChangeDetector{})
	r.Register(StatefulWorkloadRemovalDetector{})
	r.Register(PrivilegedContainerDetector{})
	r.Register(ClusterAdminBindingDetector{})
	r.Register(UnpinnedImageDetector{})
	r.Register(HPAReplicaConflictDetector{})
	r.Register(MissingResourceLimitsDetector{})
	r.Register(DefaultNamespaceDetector{})
	return r
}

func extractDetectData(ctx *detector.DetectContext) *DetectData {
	if ctx == nil || ctx.AdapterData == nil {
		return &DetectData{}
	}
	if dd, ok := ctx.AdapterData.(*DetectData); ok && dd != nil {
		return dd
	}
	return &DetectData{}
}

func isExcluded(ctx *detector.DetectContext, addr string) bool {
	if ctx == nil || ctx.Explained == nil || addr == "" {
		return false
	}
	_, ok := ctx.Explained[addr]
	return ok
}

func forEachActiveChange(ctx *detector.DetectContext, fn func(ClassifiedChange)) {
	data := extractDetectData(ctx)
	for _, c := range data.Changes {
		if c.Current == nil {
			continue
		}
		if c.Action != "inspect" && c.Action != "create" && c.Action != "update" {
			continue
		}
		if isExcluded(ctx, c.Address) {
			continue
		}
		fn(c)
	}
}

func extractPodSpec(obj map[string]any) (map[string]any, bool) {
	if len(obj) == 0 {
		return nil, false
	}
	kind, _ := obj["kind"].(string)
	spec := asMap(obj["spec"])
	if len(spec) == 0 {
		return nil, false
	}
	if kind == "Pod" {
		return spec, true
	}
	if kind == "CronJob" {
		jt := asMap(spec["jobTemplate"])
		jSpec := asMap(jt["spec"])
		tmpl := asMap(jSpec["template"])
		podSpec := asMap(tmpl["spec"])
		return podSpec, len(podSpec) > 0
	}
	tmpl := asMap(spec["template"])
	podSpec := asMap(tmpl["spec"])
	return podSpec, len(podSpec) > 0
}

type containerEntry struct {
	ListName string
	Index    int
	Name     string
	Spec     map[string]any
}

func collectContainers(podSpec map[string]any, includeEphemeral bool) []containerEntry {
	if len(podSpec) == 0 {
		return nil
	}
	listKeys := []string{"containers", "initContainers"}
	if includeEphemeral {
		listKeys = append(listKeys, "ephemeralContainers")
	}

	var out []containerEntry
	for _, key := range listKeys {
		items := asSlice(podSpec[key])
		for idx, raw := range items {
			cm := asMap(raw)
			if cm == nil {
				continue
			}
			cname, _ := cm["name"].(string)
			if cname == "" {
				cname = fmt.Sprintf("%s[%d]", key, idx)
			}
			out = append(out, containerEntry{
				ListName: key,
				Index:    idx,
				Name:     cname,
				Spec:     cm,
			})
		}
	}
	return out
}

func asMap(v any) map[string]any {
	if m, ok := v.(map[string]any); ok {
		return m
	}
	return nil
}

func asSlice(v any) []any {
	if s, ok := v.([]any); ok {
		return s
	}
	return nil
}

func asBool(v any) (bool, bool) {
	b, ok := v.(bool)
	return b, ok
}

func asInt64(v any) (int64, bool) {
	switch n := v.(type) {
	case int:
		return int64(n), true
	case int64:
		return n, true
	case int32:
		return int64(n), true
	case uint:
		return int64(n), true
	case uint64:
		return int64(n), true
	case float64:
		if n == float64(int64(n)) {
			return int64(n), true
		}
	}
	return 0, false
}

func nestedValue(obj map[string]any, path ...string) (any, bool) {
	var cur any = obj
	for _, seg := range path {
		m := asMap(cur)
		if m == nil {
			return nil, false
		}
		val, exists := m[seg]
		if !exists {
			return nil, false
		}
		cur = val
	}
	return cur, true
}

func isNonEmptyValue(v any) bool {
	if v == nil {
		return false
	}
	if s, ok := v.(string); ok {
		return strings.TrimSpace(s) != ""
	}
	return true
}

func extractAPIGroup(apiVersion string) string {
	if idx := strings.IndexByte(apiVersion, '/'); idx >= 0 {
		return apiVersion[:idx]
	}
	return ""
}
