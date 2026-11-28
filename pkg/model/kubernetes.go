package model

import (
	"maps"
	"sort"
)

// Built-in Kubernetes anomaly code constants emitted by the Kubernetes adapter.
const (
	AnomalyK8sImmutableFieldChange    = "K8S_IMMUTABLE_FIELD_CHANGE"
	AnomalyK8sStatefulWorkloadRemoval = "K8S_STATEFUL_WORKLOAD_REMOVAL"
	AnomalyK8sPrivilegedContainer     = "K8S_PRIVILEGED_CONTAINER"
	AnomalyK8sClusterAdminBinding     = "K8S_CLUSTER_ADMIN_BINDING"
	AnomalyK8sUnpinnedImage           = "K8S_UNPINNED_IMAGE"
	AnomalyK8sMissingResourceLimits   = "K8S_MISSING_RESOURCE_LIMITS"
	AnomalyK8sHPAReplicaConflict      = "K8S_HPA_REPLICA_CONFLICT"
	AnomalyK8sDefaultNamespace        = "K8S_DEFAULT_NAMESPACE"
)

// Kubernetes execution modes recorded in KubernetesChanges.Mode.
const (
	K8sModeSnapshot = "snapshot"
	K8sModeDiff     = "diff"
)

// Kubernetes stat metric keys reported in Digest.Stats.
const (
	K8sStatTotalEvaluated = "total_evaluated"
	K8sStatInspected      = "inspected"
	K8sStatCreate         = "create"
	K8sStatUpdate         = "update"
	K8sStatDelete         = "delete"
	K8sStatNoOpSkipped    = "no_op_skipped"
)

// KubernetesChanges holds classified Kubernetes manifest snapshot or diff entries inside Digest.Changes.
type KubernetesChanges struct {
	Mode      string             `json:"mode"`
	Created   []K8sResourceEntry `json:"created"`
	Updated   []K8sUpdateEntry   `json:"updated"`
	Deleted   []K8sResourceEntry `json:"deleted"`
	Inspected []K8sResourceEntry `json:"inspected"`
}

// K8sResourceEntry represents a created, deleted, or snapshot-inspected Kubernetes resource
// (or a collapsed summary of repetitive identical resources).
type K8sResourceEntry struct {
	Collapsed       bool           `json:"collapsed,omitempty"`
	Address         string         `json:"address,omitempty"`
	APIVersion      string         `json:"api_version"`
	Kind            string         `json:"kind"`
	Namespace       string         `json:"namespace,omitempty"`
	Name            string         `json:"name,omitempty"`
	RiskTier        RiskTier       `json:"risk_tier"`
	KeyAttributes   map[string]any `json:"key_attributes,omitempty"`
	Count           int            `json:"count,omitempty"`
	SampleAddresses []string       `json:"sample_addresses,omitempty"`
}

// K8sUpdateEntry represents an in-place update between base and current Kubernetes manifests
// (or a collapsed summary of repetitive identical updates).
type K8sUpdateEntry struct {
	Collapsed       bool                `json:"collapsed,omitempty"`
	Address         string              `json:"address,omitempty"`
	APIVersion      string              `json:"api_version"`
	Kind            string              `json:"kind"`
	Namespace       string              `json:"namespace,omitempty"`
	Name            string              `json:"name,omitempty"`
	RiskTier        RiskTier            `json:"risk_tier"`
	ChangedKeys     []string            `json:"changed_keys,omitempty"`
	DiffTruncated   bool                `json:"diff_truncated,omitempty"`
	Diff            map[string]AttrDiff `json:"diff,omitempty"`
	Count           int                 `json:"count,omitempty"`
	SampleAddresses []string            `json:"sample_addresses,omitempty"`
}

// NewKubernetesChanges constructs an initialized KubernetesChanges with empty non-nil slices.
func NewKubernetesChanges(mode string) *KubernetesChanges {
	if mode == "" {
		mode = K8sModeSnapshot
	}
	return &KubernetesChanges{
		Mode:      mode,
		Created:   []K8sResourceEntry{},
		Updated:   []K8sUpdateEntry{},
		Deleted:   []K8sResourceEntry{},
		Inspected: []K8sResourceEntry{},
	}
}

// NewKubernetesDigest constructs an initialized Digest configured for the Kubernetes adapter.
func NewKubernetesDigest(mode string) *Digest {
	d := NewDigest(AdapterKubernetes)
	d.Stats = map[string]int{
		K8sStatTotalEvaluated: 0,
		K8sStatInspected:      0,
		K8sStatCreate:         0,
		K8sStatUpdate:         0,
		K8sStatDelete:         0,
		K8sStatNoOpSkipped:    0,
	}
	d.Changes = NewKubernetesChanges(mode)
	return d
}

// KubernetesChangesFromDigest returns the typed *KubernetesChanges payload from d.Changes, or nil if absent.
func KubernetesChangesFromDigest(d *Digest) *KubernetesChanges {
	if d == nil || d.Changes == nil {
		return nil
	}
	kc, _ := d.Changes.(*KubernetesChanges)
	return kc
}

// EnsureSlices replaces nil slice fields on KubernetesChanges with empty slices
// so JSON serialization deterministically emits [] instead of null.
func (kc *KubernetesChanges) EnsureSlices() {
	if kc == nil {
		return
	}
	if kc.Created == nil {
		kc.Created = []K8sResourceEntry{}
	}
	if kc.Updated == nil {
		kc.Updated = []K8sUpdateEntry{}
	}
	if kc.Deleted == nil {
		kc.Deleted = []K8sResourceEntry{}
	}
	if kc.Inspected == nil {
		kc.Inspected = []K8sResourceEntry{}
	}
}

// Clone returns a deep copy of KubernetesChanges.
func (kc *KubernetesChanges) Clone() any {
	if kc == nil {
		return nil
	}
	cp := &KubernetesChanges{
		Mode:      kc.Mode,
		Created:   cloneK8sResourceEntries(kc.Created),
		Updated:   cloneK8sUpdateEntries(kc.Updated),
		Deleted:   cloneK8sResourceEntries(kc.Deleted),
		Inspected: cloneK8sResourceEntries(kc.Inspected),
	}
	return cp
}

func cloneK8sResourceEntries(src []K8sResourceEntry) []K8sResourceEntry {
	out := make([]K8sResourceEntry, len(src))
	for i, e := range src {
		e.SampleAddresses = append([]string{}, e.SampleAddresses...)
		if e.KeyAttributes != nil {
			e.KeyAttributes = cloneAnyMap(e.KeyAttributes)
		}
		out[i] = e
	}
	return out
}

func cloneK8sUpdateEntries(src []K8sUpdateEntry) []K8sUpdateEntry {
	out := make([]K8sUpdateEntry, len(src))
	for i, u := range src {
		u.ChangedKeys = append([]string{}, u.ChangedKeys...)
		u.SampleAddresses = append([]string{}, u.SampleAddresses...)
		if u.Diff != nil {
			u.Diff = cloneAttrDiffMap(u.Diff)
		}
		out[i] = u
	}
	return out
}

func cloneAttrDiffMap(src map[string]AttrDiff) map[string]AttrDiff {
	dst := make(map[string]AttrDiff, len(src))
	for k, ad := range src {
		if ad.ValueChanged != nil {
			vc := *ad.ValueChanged
			ad.ValueChanged = &vc
		}
		dst[k] = ad
	}
	return dst
}

func cloneAnyMap(src map[string]any) map[string]any {
	if src == nil {
		return nil
	}
	dst := maps.Clone(src)
	for k, v := range dst {
		dst[k] = cloneAnyValue(v)
	}
	return dst
}

func cloneAnyValue(v any) any {
	switch val := v.(type) {
	case map[string]any:
		return cloneAnyMap(val)
	case []any:
		cp := make([]any, len(val))
		for i, item := range val {
			cp[i] = cloneAnyValue(item)
		}
		return cp
	case []string:
		return append([]string{}, val...)
	default:
		return val
	}
}

// Sort deterministically orders every slice in KubernetesChanges by risk tier descending then address ascending.
func (kc *KubernetesChanges) Sort() {
	if kc == nil {
		return
	}
	sortK8sResourceEntries(kc.Created)
	sortK8sUpdateEntries(kc.Updated)
	sortK8sResourceEntries(kc.Deleted)
	sortK8sResourceEntries(kc.Inspected)
}

func sortK8sResourceEntries(entries []K8sResourceEntry) {
	sort.Slice(entries, func(i, j int) bool {
		ri, rj := RiskTierRank(entries[i].RiskTier), RiskTierRank(entries[j].RiskTier)
		if ri != rj {
			return ri > rj
		}
		return compareK8sEntryIdentity(
			entries[i].Address, entries[i].Kind, entries[i].Namespace, entries[i].APIVersion, entries[i].SampleAddresses,
			entries[j].Address, entries[j].Kind, entries[j].Namespace, entries[j].APIVersion, entries[j].SampleAddresses,
		)
	})
}

func sortK8sUpdateEntries(entries []K8sUpdateEntry) {
	sort.Slice(entries, func(i, j int) bool {
		ri, rj := RiskTierRank(entries[i].RiskTier), RiskTierRank(entries[j].RiskTier)
		if ri != rj {
			return ri > rj
		}
		return compareK8sEntryIdentity(
			entries[i].Address, entries[i].Kind, entries[i].Namespace, entries[i].APIVersion, entries[i].SampleAddresses,
			entries[j].Address, entries[j].Kind, entries[j].Namespace, entries[j].APIVersion, entries[j].SampleAddresses,
		)
	})
}

func compareK8sEntryIdentity(
	addrA, kindA, nsA, apiA string, samplesA []string,
	addrB, kindB, nsB, apiB string, samplesB []string,
) bool {
	if addrA != addrB {
		return addrA < addrB
	}
	if kindA != kindB {
		return kindA < kindB
	}
	if nsA != nsB {
		return nsA < nsB
	}
	if apiA != apiB {
		return apiA < apiB
	}
	sa, sb := "", ""
	if len(samplesA) > 0 {
		sa = samplesA[0]
	}
	if len(samplesB) > 0 {
		sb = samplesB[0]
	}
	return sa < sb
}
