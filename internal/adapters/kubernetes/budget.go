package kubernetes

import (
	"github.com/ardikabs/anydiff/internal/render"
	"github.com/ardikabs/anydiff/pkg/model"
)

// TrimForBudget progressively trims low-priority Kubernetes change details on work
// until encode(work) fits within maxBytes, preserving metadata, stats, anomalies,
// and anomaly_glossary.
func (Adapter) TrimForBudget(
	work *model.Digest,
	anomalous map[string]bool,
	maxBytes int,
	encode func(*model.Digest) ([]byte, error),
) ([]byte, bool, error) {
	kc := model.KubernetesChangesFromDigest(work)
	if kc == nil {
		out, err := encode(work)
		return out, true, err
	}

	// Step 1: Strip diff bodies from STANDARD updates first.
	changed := false
	for i := range kc.Updated {
		if kc.Updated[i].RiskTier == model.RiskTierStandard && len(kc.Updated[i].Diff) > 0 {
			kc.Updated[i].Diff = nil
			kc.Updated[i].DiffTruncated = true
			changed = true
		}
	}
	if changed {
		out, err := encode(work)
		if err != nil {
			return nil, false, err
		}
		if len(out) <= maxBytes {
			return out, true, nil
		}
	}

	// Step 2: Trim non-anomalous STANDARD entries across inspected, updated, created, deleted.
	if out, done, err := trimK8sByPredicate(work, kc, func(tier model.RiskTier, addr string) bool {
		return tier == model.RiskTierStandard && !anomalous[addr]
	}, maxBytes, encode); err != nil || done {
		return out, done, err
	}

	// Step 3: Strip verbose diff bodies from all non-STATEFUL updates (preserving changed_keys).
	changed = false
	for i := range kc.Updated {
		if kc.Updated[i].RiskTier != model.RiskTierStateful && len(kc.Updated[i].Diff) > 0 {
			kc.Updated[i].Diff = nil
			kc.Updated[i].DiffTruncated = true
			changed = true
		}
	}
	if changed {
		out, err := encode(work)
		if err != nil {
			return nil, false, err
		}
		if len(out) <= maxBytes {
			return out, true, nil
		}
	}

	// Step 4: Trim remaining non-anomalous entries across all sections.
	if out, done, err := trimK8sByPredicate(work, kc, func(_ model.RiskTier, addr string) bool {
		return !anomalous[addr]
	}, maxBytes, encode); err != nil || done {
		return out, done, err
	}

	// Step 5: Strip remaining STATEFUL diff bodies as a last resort before trimming items.
	changed = false
	for i := range kc.Updated {
		if len(kc.Updated[i].Diff) > 0 {
			kc.Updated[i].Diff = nil
			kc.Updated[i].DiffTruncated = true
			changed = true
		}
	}
	if changed {
		out, err := encode(work)
		if err != nil {
			return nil, false, err
		}
		if len(out) <= maxBytes {
			return out, true, nil
		}
	}

	// Step 6: Trim any remaining change entries from lowest priority up.
	if out, done, err := trimK8sByPredicate(work, kc, func(model.RiskTier, string) bool {
		return true
	}, maxBytes, encode); err != nil || done {
		return out, done, err
	}

	out, err := encode(work)
	return out, true, err
}

func trimK8sByPredicate(
	work *model.Digest,
	kc *model.KubernetesChanges,
	match func(tier model.RiskTier, addr string) bool,
	maxBytes int,
	encode func(*model.Digest) ([]byte, error),
) ([]byte, bool, error) {
	if out, done, err := render.TrimTailMatches(&kc.Inspected, func(e model.K8sResourceEntry) (bool, int) {
		return match(e.RiskTier, e.Address), render.MaxOne(e.Count)
	}, work, maxBytes, encode); err != nil || done {
		return out, done, err
	}
	if out, done, err := render.TrimTailMatches(&kc.Updated, func(u model.K8sUpdateEntry) (bool, int) {
		return match(u.RiskTier, u.Address), render.MaxOne(u.Count)
	}, work, maxBytes, encode); err != nil || done {
		return out, done, err
	}
	if out, done, err := render.TrimTailMatches(&kc.Created, func(e model.K8sResourceEntry) (bool, int) {
		return match(e.RiskTier, e.Address), render.MaxOne(e.Count)
	}, work, maxBytes, encode); err != nil || done {
		return out, done, err
	}
	if out, done, err := render.TrimTailMatches(&kc.Deleted, func(e model.K8sResourceEntry) (bool, int) {
		return match(e.RiskTier, e.Address), render.MaxOne(e.Count)
	}, work, maxBytes, encode); err != nil || done {
		return out, done, err
	}
	return nil, false, nil
}
