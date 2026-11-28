package kubernetes

import (
	"fmt"
	"sort"
	"strings"

	"github.com/ardikabs/anydiff/internal/adapters/kubernetes/detectors"
	"github.com/ardikabs/anydiff/internal/detector"
	"github.com/ardikabs/anydiff/internal/pipeline"
	"github.com/ardikabs/anydiff/pkg/config"
	"github.com/ardikabs/anydiff/pkg/model"
)

var defaultDetectorRegistry = detectors.DefaultRegistry()

// DefaultDetectorRegistry returns the shared default registry containing all 8 built-in Kubernetes detectors.
func DefaultDetectorRegistry() *detector.Registry {
	return defaultDetectorRegistry
}

// Options controls standalone Kubernetes manifest analysis behavior.
type Options struct {
	Config           *config.Config
	VerboseDiffs     bool
	Filter           string
	DetectorRegistry *detector.Registry
}

// ClassifiedItem captures a classified Kubernetes resource alongside its action and diff keys.
type ClassifiedItem struct {
	Item        RedactedItem
	Action      string // "inspect", "create", "update", "delete", "no-op"
	RiskTier    model.RiskTier
	ChangedKeys []string
}

// Analyze processes a Kubernetes Input (snapshot or base+current diff) into a semantic Digest,
// redacting secrets first, classifying resources, running registered detectors, and finalizing
// the sorted digest.
func Analyze(in *Input, opts Options) (*model.Digest, error) {
	if in == nil {
		return nil, fmt.Errorf("kubernetes input is nil")
	}
	cfg := opts.Config
	if cfg == nil {
		cfg = config.Default()
	}
	reg := opts.DetectorRegistry
	if reg == nil {
		reg = defaultDetectorRegistry
	}

	mode := model.K8sModeSnapshot
	if in.Base != nil {
		mode = model.K8sModeDiff
	}
	digest := model.NewKubernetesDigest(mode)
	digest.Metadata.ToolVersion = k8sToolVersion
	digest.Metadata.FormatVersion = k8sFormatVersion

	items, resolvedMode, err := RedactInput(in, digest)
	if err != nil {
		return nil, err
	}

	classified := Classify(items, resolvedMode, cfg, nil, opts.VerboseDiffs, digest)
	detectCtx := BuildDetectContext(classified, resolvedMode, digest, cfg, nil, nil)

	detected, err := reg.RunAll(detectCtx)
	if err != nil {
		return nil, err
	}
	digest.Anomalies = append(digest.Anomalies, detected...)

	FinalizeDigest(digest, detectCtx.Explained, cfg, opts.Filter, reg, nil)
	return digest, nil
}

// Classify populates Digest.Changes and Digest.Stats from redacted Kubernetes items.
func Classify(
	items []RedactedItem,
	mode string,
	cfg *config.Config,
	riskOverrides map[string]model.RiskTier,
	verboseDiffs bool,
	digest *model.Digest,
) []ClassifiedItem {
	if cfg == nil {
		cfg = config.Default()
	}
	if mode == "" {
		mode = model.K8sModeSnapshot
	}
	kc := ensureKubernetesChanges(digest, mode)
	kc.Mode = mode

	classified := make([]ClassifiedItem, 0, len(items))

	for _, item := range items {
		digest.Stats[model.K8sStatTotalEvaluated]++
		riskTier := ResolveRiskTier(cfg, riskOverrides, item.Kind, item.Address)

		if mode == model.K8sModeSnapshot {
			digest.Stats[model.K8sStatInspected]++
			kc.Inspected = append(kc.Inspected, model.K8sResourceEntry{
				Address:       item.Address,
				APIVersion:    item.APIVersion,
				Kind:          item.Kind,
				Namespace:     item.Namespace,
				Name:          item.Name,
				RiskTier:      riskTier,
				KeyAttributes: ExtractKeyAttributes(item.Current, cfg),
			})
			classified = append(classified, ClassifiedItem{
				Item:     item,
				Action:   "inspect",
				RiskTier: riskTier,
			})
			continue
		}

		switch {
		case item.Base == nil && item.Current != nil:
			digest.Stats[model.K8sStatCreate]++
			kc.Created = append(kc.Created, model.K8sResourceEntry{
				Address:       item.Address,
				APIVersion:    item.APIVersion,
				Kind:          item.Kind,
				Namespace:     item.Namespace,
				Name:          item.Name,
				RiskTier:      riskTier,
				KeyAttributes: ExtractKeyAttributes(item.Current, cfg),
			})
			classified = append(classified, ClassifiedItem{
				Item:     item,
				Action:   "create",
				RiskTier: riskTier,
			})

		case item.Base != nil && item.Current == nil:
			digest.Stats[model.K8sStatDelete]++
			kc.Deleted = append(kc.Deleted, model.K8sResourceEntry{
				Address:       item.Address,
				APIVersion:    item.APIVersion,
				Kind:          item.Kind,
				Namespace:     item.Namespace,
				Name:          item.Name,
				RiskTier:      riskTier,
				KeyAttributes: ExtractKeyAttributes(item.Base, cfg),
			})
			classified = append(classified, ClassifiedItem{
				Item:     item,
				Action:   "delete",
				RiskTier: riskTier,
			})

		case item.Base != nil && item.Current != nil:
			diffRes := ComputeDiff(item.Base.Object, item.Current.Object, item.ValueChanged, cfg.MaxDiffBytes, verboseDiffs)
			if len(diffRes.ChangedKeys) == 0 {
				digest.Stats[model.K8sStatNoOpSkipped]++
				classified = append(classified, ClassifiedItem{
					Item:     item,
					Action:   "no-op",
					RiskTier: riskTier,
				})
				continue
			}

			digest.Stats[model.K8sStatUpdate]++
			entry := model.K8sUpdateEntry{
				Address:     item.Address,
				APIVersion:  item.APIVersion,
				Kind:        item.Kind,
				Namespace:   item.Namespace,
				Name:        item.Name,
				RiskTier:    riskTier,
				ChangedKeys: diffRes.ChangedKeys,
			}
			if riskTier != model.RiskTierStandard || verboseDiffs {
				entry.DiffTruncated = diffRes.DiffTruncated
				entry.Diff = diffRes.Diff
			}
			kc.Updated = append(kc.Updated, entry)
			classified = append(classified, ClassifiedItem{
				Item:        item,
				Action:      "update",
				RiskTier:    riskTier,
				ChangedKeys: diffRes.ChangedKeys,
			})
		}
	}

	return classified
}

// BuildDetectContext constructs the read-mostly DetectContext passed to registered Kubernetes detectors.
func BuildDetectContext(
	classified []ClassifiedItem,
	mode string,
	digest *model.Digest,
	cfg *config.Config,
	riskOverrides map[string]model.RiskTier,
	preExcluded map[string]struct{},
) *detector.DetectContext {
	explained := make(map[string]struct{}, len(preExcluded))
	for addr := range preExcluded {
		explained[addr] = struct{}{}
	}

	changes := make([]detectors.ClassifiedChange, 0, len(classified))
	currentSnaps := make([]detectors.ResourceSnapshot, 0, len(classified))

	for _, c := range classified {
		var baseObj, curObj map[string]any
		if c.Item.Base != nil {
			baseObj = c.Item.Base.Object
		}
		if c.Item.Current != nil {
			curObj = c.Item.Current.Object
			currentSnaps = append(currentSnaps, detectors.ResourceSnapshot{
				Address:         c.Item.Address,
				APIVersion:      c.Item.APIVersion,
				Group:           c.Item.Group,
				Kind:            c.Item.Kind,
				Namespace:       c.Item.Namespace,
				RawNamespace:    c.Item.RawNamespace,
				Name:            c.Item.Name,
				IsClusterScoped: c.Item.IsClusterScoped,
				RiskTier:        c.RiskTier,
				Object:          curObj,
			})
		}

		changes = append(changes, detectors.ClassifiedChange{
			Action:          c.Action,
			Address:         c.Item.Address,
			APIVersion:      c.Item.APIVersion,
			Group:           c.Item.Group,
			Kind:            c.Item.Kind,
			Namespace:       c.Item.Namespace,
			RawNamespace:    c.Item.RawNamespace,
			Name:            c.Item.Name,
			IsClusterScoped: c.Item.IsClusterScoped,
			RiskTier:        c.RiskTier,
			Base:            baseObj,
			Current:         curObj,
			ChangedKeys:     c.ChangedKeys,
		})
	}

	return &detector.DetectContext{
		Adapter:           model.AdapterKubernetes,
		Digest:            digest,
		Config:            cfg,
		RiskTierOverrides: riskOverrides,
		Explained:         explained,
		AdapterData: &detectors.DetectData{
			Mode:    mode,
			Changes: changes,
			Current: currentSnaps,
		},
	}
}

// FinalizeDigest applies anomaly policy, collapses repetitive entries, filters by prefix,
// updates HasChanges, populates the triggered anomaly glossary, and sorts deterministically.
func FinalizeDigest(
	digest *model.Digest,
	explained map[string]struct{},
	cfg *config.Config,
	filter string,
	reg *detector.Registry,
	hookGlossary map[string]model.AnomalyDescriptor,
) {
	if digest == nil {
		return
	}
	if cfg == nil {
		cfg = config.Default()
	}

	pipeline.ApplyAnomalyPolicy(digest, cfg)
	FinalizeChanges(digest, explained, cfg, filter)
	pipeline.PopulateTriggeredGlossary(digest, pipeline.BuildGlossaryCatalog(reg, hookGlossary))
	digest.Sort()
}

// FinalizeChanges collapses repetitive non-anomalous resources, applies --filter,
// and computes Digest.HasChanges.
func FinalizeChanges(digest *model.Digest, explained map[string]struct{}, cfg *config.Config, filter string) {
	if digest == nil {
		return
	}
	if cfg == nil {
		cfg = config.Default()
	}
	kc := ensureKubernetesChanges(digest, "")
	collapseRepetitiveK8s(digest, kc, explained, cfg)
	if strings.TrimSpace(filter) != "" {
		applyK8sFilter(digest, kc, filter)
	}

	digest.HasChanges = digest.Stats[model.K8sStatCreate]+
		digest.Stats[model.K8sStatUpdate]+
		digest.Stats[model.K8sStatDelete] > 0
}

func ensureKubernetesChanges(d *model.Digest, defaultMode string) *model.KubernetesChanges {
	if d == nil {
		return nil
	}
	if d.Stats == nil {
		d.Stats = make(map[string]int)
	}
	if kc := model.KubernetesChangesFromDigest(d); kc != nil {
		if kc.Mode == "" && defaultMode != "" {
			kc.Mode = defaultMode
		}
		kc.EnsureSlices()
		return kc
	}
	kc := model.NewKubernetesChanges(defaultMode)
	d.Changes = kc
	return kc
}

func collapseRepetitiveK8s(digest *model.Digest, kc *model.KubernetesChanges, explained map[string]struct{}, cfg *config.Config) {
	if kc == nil || cfg == nil || cfg.CollapseCount <= 0 {
		return
	}
	anomalous := collectK8sAnomalousAddresses(digest, explained)
	kc.Created = collapseK8sResourceEntries(kc.Created, anomalous, cfg.CollapseCount)
	kc.Deleted = collapseK8sResourceEntries(kc.Deleted, anomalous, cfg.CollapseCount)
	kc.Inspected = collapseK8sResourceEntries(kc.Inspected, anomalous, cfg.CollapseCount)
	kc.Updated = collapseK8sUpdateEntries(kc.Updated, anomalous, cfg.CollapseCount)
}

func collectK8sAnomalousAddresses(digest *model.Digest, explained map[string]struct{}) map[string]bool {
	out := make(map[string]bool, len(digest.Anomalies)+len(explained))
	for addr := range explained {
		out[addr] = true
	}
	for _, a := range digest.Anomalies {
		if a.Address != "" {
			out[a.Address] = true
		}
		if a.Evidence != nil {
			for _, key := range []string{"target_address", "delete_address", "create_address"} {
				if v, ok := a.Evidence[key].(string); ok && v != "" {
					out[v] = true
				}
			}
			for _, key := range []string{"delete_addresses", "create_addresses"} {
				if sl, ok := a.Evidence[key].([]string); ok {
					for _, v := range sl {
						if v != "" {
							out[v] = true
						}
					}
				}
			}
		}
	}
	return out
}

func isK8sCollapseEligible(tier model.RiskTier, addr string, collapsed bool, anomalous map[string]bool) bool {
	if collapsed || addr == "" || anomalous[addr] {
		return false
	}
	// Never collapse STATEFUL resources; STANDARD/NETWORK/SECURITY collapse when >= threshold.
	return tier != model.RiskTierStateful
}

type k8sCollapseKey struct {
	APIVersion  string
	Kind        string
	Namespace   string
	RiskTier    model.RiskTier
	ChangedKeys string
}

func collapseK8sResourceEntries(items []model.K8sResourceEntry, anomalous map[string]bool, threshold int) []model.K8sResourceEntry {
	if len(items) < threshold {
		return items
	}
	var out []model.K8sResourceEntry
	groups := make(map[k8sCollapseKey][]model.K8sResourceEntry)
	var order []k8sCollapseKey

	for _, item := range items {
		if !isK8sCollapseEligible(item.RiskTier, item.Address, item.Collapsed, anomalous) {
			out = append(out, item)
			continue
		}
		key := k8sCollapseKey{
			APIVersion: item.APIVersion,
			Kind:       item.Kind,
			Namespace:  item.Namespace,
			RiskTier:   item.RiskTier,
		}
		if _, exists := groups[key]; !exists {
			order = append(order, key)
		}
		groups[key] = append(groups[key], item)
	}

	for _, key := range order {
		grp := groups[key]
		if len(grp) < threshold {
			out = append(out, grp...)
			continue
		}
		sort.Slice(grp, func(i, j int) bool { return grp[i].Address < grp[j].Address })
		samples := make([]string, 0, 2)
		for i := 0; i < len(grp) && i < 2; i++ {
			samples = append(samples, grp[i].Address)
		}
		out = append(out, model.K8sResourceEntry{
			Collapsed:       true,
			APIVersion:      key.APIVersion,
			Kind:            key.Kind,
			Namespace:       key.Namespace,
			RiskTier:        key.RiskTier,
			Count:           len(grp),
			SampleAddresses: samples,
		})
	}
	if out == nil {
		return []model.K8sResourceEntry{}
	}
	return out
}

func collapseK8sUpdateEntries(items []model.K8sUpdateEntry, anomalous map[string]bool, threshold int) []model.K8sUpdateEntry {
	if len(items) < threshold {
		return items
	}
	var out []model.K8sUpdateEntry
	groups := make(map[k8sCollapseKey][]model.K8sUpdateEntry)
	var order []k8sCollapseKey

	for _, item := range items {
		if !isK8sCollapseEligible(item.RiskTier, item.Address, item.Collapsed, anomalous) {
			out = append(out, item)
			continue
		}
		ck := append([]string(nil), item.ChangedKeys...)
		sort.Strings(ck)
		key := k8sCollapseKey{
			APIVersion:  item.APIVersion,
			Kind:        item.Kind,
			Namespace:   item.Namespace,
			RiskTier:    item.RiskTier,
			ChangedKeys: strings.Join(ck, "\x00"),
		}
		if _, exists := groups[key]; !exists {
			order = append(order, key)
		}
		groups[key] = append(groups[key], item)
	}

	for _, key := range order {
		grp := groups[key]
		if len(grp) < threshold {
			out = append(out, grp...)
			continue
		}
		sort.Slice(grp, func(i, j int) bool { return grp[i].Address < grp[j].Address })
		samples := make([]string, 0, 2)
		for i := 0; i < len(grp) && i < 2; i++ {
			samples = append(samples, grp[i].Address)
		}
		out = append(out, model.K8sUpdateEntry{
			Collapsed:       true,
			APIVersion:      key.APIVersion,
			Kind:            key.Kind,
			Namespace:       key.Namespace,
			RiskTier:        key.RiskTier,
			ChangedKeys:     grp[0].ChangedKeys,
			Count:           len(grp),
			SampleAddresses: samples,
		})
	}
	if out == nil {
		return []model.K8sUpdateEntry{}
	}
	return out
}

// MatchesFilter reports whether a Kubernetes resource matches prefix on clean
// address, namespace, or kind boundaries.
func MatchesFilter(addr, apiVersion, kind, namespace, name, prefix string) bool {
	clean := strings.TrimSpace(prefix)
	if clean == "" {
		return true
	}
	if addr != "" && matchesSlashPrefix(addr, clean) {
		return true
	}
	groupBase := apiVersion + "/" + kind
	if namespace != "" {
		groupBase += "/" + namespace
	}
	if matchesSlashPrefix(groupBase, clean) {
		return true
	}
	if !strings.Contains(clean, "/") {
		if namespace != "" && namespace == clean {
			return true
		}
		if kind != "" && strings.EqualFold(kind, clean) {
			return true
		}
	}
	if namespace != "" && name != "" && matchesSlashPrefix(namespace+"/"+name, clean) {
		return true
	}
	if kind != "" {
		if namespace != "" && matchesSlashPrefix(kind+"/"+namespace+"/"+name, clean) {
			return true
		}
		if matchesSlashPrefix(kind+"/"+name, clean) {
			return true
		}
	}
	return false
}

// MatchesAddressFilter parses components from a canonical Kubernetes address and checks MatchesFilter.
func MatchesAddressFilter(addr, prefix string) bool {
	clean := strings.TrimSpace(prefix)
	if clean == "" {
		return true
	}
	apiVersion, kind, namespace, name := parseCanonicalAddress(addr)
	return MatchesFilter(addr, apiVersion, kind, namespace, name, clean)
}

func parseCanonicalAddress(addr string) (apiVersion, kind, namespace, name string) {
	parts := strings.Split(addr, "/")
	switch len(parts) {
	case 3:
		// v1/ClusterRoleBinding/admins
		return parts[0], parts[1], "", parts[2]
	case 4:
		// either apps/v1/ClusterRoleBinding/admins OR v1/Deployment/prod/api
		if IsClusterScopedKind(parts[2]) {
			return parts[0] + "/" + parts[1], parts[2], "", parts[3]
		}
		return parts[0], parts[1], parts[2], parts[3]
	case 5:
		// apps/v1/Deployment/prod/api
		return parts[0] + "/" + parts[1], parts[2], parts[3], parts[4]
	default:
		return "", "", "", ""
	}
}

func matchesSlashPrefix(target, prefix string) bool {
	if target == "" || prefix == "" {
		return false
	}
	clean := strings.TrimSuffix(prefix, "/")
	if clean == "" {
		return false
	}
	if target == clean {
		return true
	}
	return strings.HasPrefix(target, clean+"/")
}

func applyK8sFilter(digest *model.Digest, kc *model.KubernetesChanges, prefix string) {
	prefix = strings.TrimSpace(prefix)
	if prefix == "" || digest == nil || kc == nil {
		return
	}

	filteredAnomalies := make([]model.Anomaly, 0, len(digest.Anomalies))
	for _, a := range digest.Anomalies {
		if anomalyMatchesK8sFilter(a, prefix) {
			filteredAnomalies = append(filteredAnomalies, a)
		}
	}
	digest.Anomalies = filteredAnomalies

	kc.Created = filterResourceEntries(kc.Created, prefix)
	kc.Deleted = filterResourceEntries(kc.Deleted, prefix)
	kc.Inspected = filterResourceEntries(kc.Inspected, prefix)
	kc.Updated = filterUpdateEntries(kc.Updated, prefix)
}

func anomalyMatchesK8sFilter(a model.Anomaly, prefix string) bool {
	if MatchesAddressFilter(a.Address, prefix) {
		return true
	}
	if a.Evidence != nil {
		for _, k := range []string{"target_address", "delete_address", "create_address"} {
			if s, ok := a.Evidence[k].(string); ok && MatchesAddressFilter(s, prefix) {
				return true
			}
		}
	}
	return false
}

func filterResourceEntries(items []model.K8sResourceEntry, prefix string) []model.K8sResourceEntry {
	out := make([]model.K8sResourceEntry, 0, len(items))
	for _, item := range items {
		if item.Collapsed {
			if collapsedMatchesFilter(item.APIVersion, item.Kind, item.Namespace, item.SampleAddresses, prefix) {
				out = append(out, item)
			}
		} else if MatchesFilter(item.Address, item.APIVersion, item.Kind, item.Namespace, item.Name, prefix) {
			out = append(out, item)
		}
	}
	return out
}

func filterUpdateEntries(items []model.K8sUpdateEntry, prefix string) []model.K8sUpdateEntry {
	out := make([]model.K8sUpdateEntry, 0, len(items))
	for _, item := range items {
		if item.Collapsed {
			if collapsedMatchesFilter(item.APIVersion, item.Kind, item.Namespace, item.SampleAddresses, prefix) {
				out = append(out, item)
			}
		} else if MatchesFilter(item.Address, item.APIVersion, item.Kind, item.Namespace, item.Name, prefix) {
			out = append(out, item)
		}
	}
	return out
}

func collapsedMatchesFilter(apiVersion, kind, namespace string, samples []string, prefix string) bool {
	if MatchesFilter("", apiVersion, kind, namespace, "", prefix) {
		return true
	}
	for _, s := range samples {
		if MatchesAddressFilter(s, prefix) {
			return true
		}
	}
	return false
}
