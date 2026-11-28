package kubernetes

import (
	"fmt"
	"strings"

	"github.com/ardikabs/anydiff/pkg/config"
	"github.com/ardikabs/anydiff/pkg/model"
)

// CanonicalKey uniquely identifies a Kubernetes resource across API version revisions
// using (group, kind, effective_namespace, name).
type CanonicalKey struct {
	Group     string
	Kind      string
	Namespace string
	Name      string
}

// String returns a deterministic key string for map indexing and diagnostics.
func (k CanonicalKey) String() string {
	return k.Group + "|" + k.Kind + "|" + k.Namespace + "|" + k.Name
}

// Resource represents a single parsed Kubernetes YAML resource object.
type Resource struct {
	APIVersion      string
	Group           string
	Kind            string
	Namespace       string // Effective namespace ("default" for namespaced kinds when omitted, "" for cluster-scoped)
	RawNamespace    string // Verbatim metadata.namespace from YAML ("" if omitted)
	Name            string
	Address         string
	Key             CanonicalKey
	IsClusterScoped bool
	SourcePath      string
	Object          map[string]any
}

// ManifestSet holds a deterministically ordered set of parsed Kubernetes manifests.
type ManifestSet struct {
	Resources []*Resource
	InputHash string
	Source    string
}

// Input represents either a snapshot run (Base == nil, Current != nil)
// or a manifest diff run (Base != nil, Current != nil).
type Input struct {
	Base      *ManifestSet
	Current   *ManifestSet
	InputHash string
}

// NewSnapshotInput wraps a single ManifestSet for snapshot inspection mode.
func NewSnapshotInput(current *ManifestSet) *Input {
	in := &Input{Current: current}
	if current != nil {
		in.InputHash = current.InputHash
	}
	return in
}

// NewDiffInput pairs base and current ManifestSets for diff mode.
func NewDiffInput(base, current *ManifestSet) *Input {
	return &Input{
		Base:    base,
		Current: current,
	}
}

var clusterScopedKinds = map[string]struct{}{
	"APIService":                       {},
	"CertificateSigningRequest":        {},
	"ClusterIssuer":                    {},
	"ClusterPolicy":                    {},
	"ClusterRole":                      {},
	"ClusterRoleBinding":               {},
	"CSIDriver":                        {},
	"CSINode":                          {},
	"CustomResourceDefinition":         {},
	"FlowSchema":                       {},
	"GatewayClass":                     {},
	"IngressClass":                     {},
	"MutatingWebhookConfiguration":     {},
	"Namespace":                        {},
	"Node":                             {},
	"PersistentVolume":                 {},
	"PriorityClass":                    {},
	"PriorityLevelConfiguration":       {},
	"RuntimeClass":                     {},
	"StorageClass":                     {},
	"ValidatingAdmissionPolicy":        {},
	"ValidatingAdmissionPolicyBinding": {},
	"ValidatingWebhookConfiguration":   {},
	"VolumeAttachment":                 {},
}

// IsClusterScopedKind reports whether a Kubernetes Kind is cluster-scoped.
func IsClusterScopedKind(kind string) bool {
	_, ok := clusterScopedKinds[kind]
	return ok
}

// ExtractAPIGroup returns the API group portion of apiVersion ("" for core "v1").
func ExtractAPIGroup(apiVersion string) string {
	if idx := strings.IndexByte(apiVersion, '/'); idx >= 0 {
		return apiVersion[:idx]
	}
	return ""
}

// FormatAddress builds the canonical Kubernetes resource address:
// <apiVersion>/<Kind>/<namespace>/<name> for namespaced resources or
// <apiVersion>/<Kind>/<name> for cluster-scoped resources.
func FormatAddress(apiVersion, kind, effectiveNamespace, name string, clusterScoped bool) string {
	api := strings.TrimSpace(apiVersion)
	if api == "" {
		api = "v1"
	}
	if clusterScoped || effectiveNamespace == "" {
		return api + "/" + kind + "/" + name
	}
	return api + "/" + kind + "/" + effectiveNamespace + "/" + name
}

var builtinRiskTiers = map[string]model.RiskTier{
	// STATEFUL
	"StatefulSet":              model.RiskTierStateful,
	"PersistentVolumeClaim":    model.RiskTierStateful,
	"PersistentVolume":         model.RiskTierStateful,
	"StorageClass":             model.RiskTierStateful,
	"CustomResourceDefinition": model.RiskTierStateful,
	"Namespace":                model.RiskTierStateful,

	// SECURITY
	"Secret":                         model.RiskTierSecurity,
	"ServiceAccount":                 model.RiskTierSecurity,
	"Role":                           model.RiskTierSecurity,
	"RoleBinding":                    model.RiskTierSecurity,
	"ClusterRole":                    model.RiskTierSecurity,
	"ClusterRoleBinding":             model.RiskTierSecurity,
	"NetworkPolicy":                  model.RiskTierSecurity,
	"ValidatingWebhookConfiguration": model.RiskTierSecurity,
	"MutatingWebhookConfiguration":   model.RiskTierSecurity,

	// NETWORK
	"Service":       model.RiskTierNetwork,
	"Ingress":       model.RiskTierNetwork,
	"Gateway":       model.RiskTierNetwork,
	"HTTPRoute":     model.RiskTierNetwork,
	"EndpointSlice": model.RiskTierNetwork,
}

// ClassifyRiskTier maps a Kubernetes Kind to its built-in RiskTier.
func ClassifyRiskTier(kind string) model.RiskTier {
	if tier, ok := builtinRiskTiers[kind]; ok {
		return tier
	}
	return model.RiskTierStandard
}

// ResolveRiskTier determines the final RiskTier for a Kubernetes resource, honoring
// pre_classify overrides first, then non-default config patterns, then built-in Kind tiers.
func ResolveRiskTier(cfg *config.Config, overrides map[string]model.RiskTier, kind, address string) model.RiskTier {
	if overrides != nil {
		if tier, ok := overrides[address]; ok && tier != "" {
			return tier
		}
	}
	if cfg != nil {
		if tier := cfg.ClassifyRiskTier(kind); tier != model.RiskTierStandard {
			return tier
		}
		if address != "" {
			if tier := cfg.ClassifyRiskTier(address); tier != model.RiskTierStandard {
				return tier
			}
		}
	}
	return ClassifyRiskTier(kind)
}

// PodSpecEntry pairs a dotted path prefix with a Kubernetes PodSpec map.
type PodSpecEntry struct {
	Path string
	Spec map[string]any
}

// VisitPodSpecs invokes fn for every PodSpec contained in obj (Pod, Deployment,
// StatefulSet, DaemonSet, ReplicaSet, Job, CronJob, ReplicationController, or CRDs with spec.template.spec).
func VisitPodSpecs(obj map[string]any, fn func(specPath string, podSpec map[string]any)) {
	if len(obj) == 0 || fn == nil {
		return
	}
	kind, _ := obj["kind"].(string)
	spec, _ := obj["spec"].(map[string]any)
	if len(spec) == 0 {
		return
	}

	if kind == "Pod" {
		fn("spec", spec)
		return
	}
	if kind == "CronJob" {
		if jt, ok := spec["jobTemplate"].(map[string]any); ok {
			if jSpec, ok := jt["spec"].(map[string]any); ok {
				if tmpl, ok := jSpec["template"].(map[string]any); ok {
					if podSpec, ok := tmpl["spec"].(map[string]any); ok {
						fn("spec.jobTemplate.spec.template.spec", podSpec)
					}
				}
			}
		}
		return
	}
	if tmpl, ok := spec["template"].(map[string]any); ok {
		if podSpec, ok := tmpl["spec"].(map[string]any); ok {
			fn("spec.template.spec", podSpec)
		}
	}
}

// CloneObject deep-clones a normalized Kubernetes object map.
func CloneObject(src map[string]any) map[string]any {
	if src == nil {
		return nil
	}
	dst := make(map[string]any, len(src))
	for k, v := range src {
		dst[k] = cloneVal(v)
	}
	return dst
}

func cloneVal(v any) any {
	switch val := v.(type) {
	case map[string]any:
		return CloneObject(val)
	case []any:
		cp := make([]any, len(val))
		for i, item := range val {
			cp[i] = cloneVal(item)
		}
		return cp
	default:
		return val
	}
}

func joinMapPath(prefix, key string) string {
	needsQuote := strings.ContainsAny(key, ".[]/ \t\n")
	if prefix == "" {
		if needsQuote {
			return fmt.Sprintf("[%q]", key)
		}
		return key
	}
	if needsQuote {
		return fmt.Sprintf("%s[%q]", prefix, key)
	}
	return prefix + "." + key
}
