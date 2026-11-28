package kubernetes

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"

	"github.com/ardikabs/anydiff/internal/detector"
	"github.com/ardikabs/anydiff/internal/pipeline"
	"github.com/ardikabs/anydiff/pkg/config"
	"github.com/ardikabs/anydiff/pkg/hook"
	"github.com/ardikabs/anydiff/pkg/model"
)

const (
	k8sToolVersion   = "kubernetes"
	k8sFormatVersion = "yaml/v1"
)

// Adapter implements pipeline.Adapter and pipeline.InputMetadataProvider
// for plain Kubernetes YAML manifest streams and base/current diffs.
type Adapter struct{}

type adapterState struct {
	Mode       string
	Items      []RedactedItem
	Classified []ClassifiedItem
}

// Name returns the canonical adapter identifier.
func (Adapter) Name() string {
	return model.AdapterKubernetes
}

// InputMeta computes input hash and version metadata for HookContext prior to redaction.
func (Adapter) InputMeta(rawInput any) pipeline.InputMetadata {
	in := normalizeRawInput(rawInput)
	if in == nil {
		return pipeline.InputMetadata{}
	}
	return pipeline.InputMetadata{
		InputHash:     computeInputHash(in),
		ToolVersion:   k8sToolVersion,
		FormatVersion: k8sFormatVersion,
	}
}

// Redact clones and redacts sensitive Kubernetes manifest fields prior to any hook or detector.
func (Adapter) Redact(s *pipeline.State) error {
	in := normalizeRawInput(s.RawInput)
	if in == nil {
		return fmt.Errorf("kubernetes input is nil or invalid (%T)", s.RawInput)
	}
	mode := model.K8sModeSnapshot
	if in.Base != nil {
		mode = model.K8sModeDiff
	}
	s.Digest = model.NewKubernetesDigest(mode)
	s.Digest.Metadata.ToolVersion = k8sToolVersion
	s.Digest.Metadata.FormatVersion = k8sFormatVersion

	items, resolvedMode, err := RedactInput(in, s.Digest)
	if err != nil {
		return err
	}
	s.AdapterData = &adapterState{
		Mode:  resolvedMode,
		Items: items,
	}
	return nil
}

// BuildPreClassifyData exposes already-redacted Kubernetes resource views to pre_classify hooks.
func (Adapter) BuildPreClassifyData(s *pipeline.State) hook.PreClassifyData {
	as := getAdapterState(s)
	views := make([]hook.RedactedResourceView, 0, len(as.Items))
	for _, item := range as.Items {
		var beforeObj, afterObj any
		if item.Base != nil {
			beforeObj = CloneObject(item.Base.Object)
		}
		if item.Current != nil {
			afterObj = CloneObject(item.Current.Object)
		}
		views = append(views, hook.RedactedResourceView{
			Address:       item.Address,
			ModuleAddress: item.Namespace,
			Mode:          as.Mode,
			Type:          item.Kind,
			Name:          item.Name,
			ProviderName:  item.APIVersion,
			Actions:       []string{item.Action},
			Before:        beforeObj,
			After:         afterObj,
			RiskTier:      ResolveRiskTier(s.Config, s.RiskOverrides, item.Kind, item.Address),
			Sensitive:     item.RedactedCount > 0,
		})
	}
	return hook.PreClassifyData{
		Resources:         views,
		DropAddresses:     []string{},
		RiskTierOverrides: make(map[string]model.RiskTier),
	}
}

// ApplyPreClassifyPatch applies drop_addresses, risk_tier_overrides, and attribute patches from pre_classify hooks.
func (Adapter) ApplyPreClassifyPatch(s *pipeline.State, data hook.PreClassifyData, touched pipeline.PreClassifyTouched) error {
	as := getAdapterState(s)

	dropSet := make(map[string]bool, len(data.DropAddresses))
	for _, addr := range data.DropAddresses {
		if addr != "" {
			dropSet[addr] = true
		}
	}

	if s.RiskOverrides == nil {
		s.RiskOverrides = make(map[string]model.RiskTier, len(data.RiskTierOverrides))
	}

	as.Items = applyK8sResourceViewPatch(as.Items, data.Resources, touched.Resources, dropSet, s.Config, s.RiskOverrides)
	return nil
}

// Classify buckets redacted Kubernetes items into s.Digest.
func (Adapter) Classify(s *pipeline.State) error {
	as := getAdapterState(s)
	ensureKubernetesChanges(s.Digest, as.Mode)
	as.Classified = Classify(as.Items, as.Mode, s.Config, s.RiskOverrides, s.VerboseDiffs, s.Digest)
	return nil
}

// BuildDetectContext prepares the Kubernetes detector context for DetectStage.
func (Adapter) BuildDetectContext(s *pipeline.State) *detector.DetectContext {
	as := getAdapterState(s)
	return BuildDetectContext(as.Classified, as.Mode, s.Digest, s.Config, s.RiskOverrides, s.PreExcluded)
}

// DefaultDetectors returns the 8 built-in Kubernetes anomaly detectors.
func (Adapter) DefaultDetectors() *detector.Registry {
	return DefaultDetectorRegistry()
}

// Finalize collapses repetitive low-risk entries, applies address/namespace/kind filtering, and sets HasChanges.
func (Adapter) Finalize(s *pipeline.State) {
	FinalizeChanges(s.Digest, s.Explained, s.Config, s.Filter)
}

// EnsureDigestSlices ensures non-nil slices across Digest.Changes and converts generic JSON map
// representations back into *model.KubernetesChanges when unmarshaled across hook boundaries.
func (Adapter) EnsureDigestSlices(d *model.Digest) {
	if d == nil {
		return
	}
	if d.Stats == nil {
		d.Stats = make(map[string]int)
	}
	switch ch := d.Changes.(type) {
	case *model.KubernetesChanges:
		ch.EnsureSlices()
	case model.KubernetesChanges:
		cp := ch
		cp.EnsureSlices()
		d.Changes = &cp
	case map[string]any:
		raw, err := json.Marshal(ch)
		if err == nil {
			var kc model.KubernetesChanges
			if err := json.Unmarshal(raw, &kc); err == nil {
				kc.EnsureSlices()
				d.Changes = &kc
				return
			}
		}
		d.Changes = model.NewKubernetesChanges(model.K8sModeSnapshot)
	case nil:
		d.Changes = model.NewKubernetesChanges(model.K8sModeSnapshot)
	}
}

func getAdapterState(s *pipeline.State) *adapterState {
	if s != nil {
		if as, ok := s.AdapterData.(*adapterState); ok && as != nil {
			return as
		}
	}
	return &adapterState{Mode: model.K8sModeSnapshot}
}

func normalizeRawInput(rawInput any) *Input {
	switch v := rawInput.(type) {
	case *Input:
		return v
	case Input:
		cp := v
		return &cp
	case *ManifestSet:
		if v == nil {
			return nil
		}
		return NewSnapshotInput(v)
	default:
		return nil
	}
}

func computeInputHash(in *Input) string {
	if in == nil {
		return ""
	}
	if in.InputHash != "" {
		return in.InputHash
	}
	if in.Base == nil && in.Current != nil {
		return in.Current.InputHash
	}
	h := sha256.New()
	if in.Base != nil {
		h.Write([]byte("base:" + in.Base.InputHash + "\n"))
	}
	if in.Current != nil {
		h.Write([]byte("current:" + in.Current.InputHash + "\n"))
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil))
}

func applyK8sResourceViewPatch(
	items []RedactedItem,
	views []hook.RedactedResourceView,
	touched bool,
	dropSet map[string]bool,
	cfg *config.Config,
	riskOverrides map[string]model.RiskTier,
) []RedactedItem {
	if !touched {
		if len(dropSet) == 0 {
			return items
		}
		filtered := make([]RedactedItem, 0, len(items))
		for _, item := range items {
			if !dropSet[item.Address] {
				filtered = append(filtered, item)
			}
		}
		return filtered
	}

	surviving := make(map[string]hook.RedactedResourceView, len(views))
	for _, v := range views {
		surviving[v.Address] = v
	}

	filtered := make([]RedactedItem, 0, len(items))
	for _, item := range items {
		if dropSet[item.Address] {
			continue
		}
		v, ok := surviving[item.Address]
		if !ok {
			continue
		}
		if item.Base != nil {
			if bm, ok := v.Before.(map[string]any); ok {
				item.Base.Object = bm
			}
		}
		if item.Current != nil {
			if cm, ok := v.After.(map[string]any); ok {
				item.Current.Object = cm
			}
		}
		defaultTier := ResolveRiskTier(cfg, nil, item.Kind, item.Address)
		if v.RiskTier != "" && v.RiskTier != defaultTier {
			if _, explicit := riskOverrides[item.Address]; !explicit {
				if parsed, okTier := model.ParseRiskTier(string(v.RiskTier)); okTier {
					riskOverrides[item.Address] = parsed
				}
			}
		}
		filtered = append(filtered, item)
	}
	return filtered
}
