package detectors

import (
	"github.com/ardikabs/anydiff/internal/detector"
	"github.com/ardikabs/anydiff/pkg/model"
)

// RedactedSecretInfo summarizes a scrubbed secret without retaining raw secret material.
type RedactedSecretInfo struct {
	File       string
	Pattern    string
	LineNumber int
	Added      bool
}

// DetectData holds repo-specific redacted metadata passed via DetectContext.AdapterData.
type DetectData struct {
	RedactedSecrets []RedactedSecretInfo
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

// DefaultRegistry returns a Registry populated with all 7 built-in Repository detectors
// in deterministic execution order.
func DefaultRegistry() *detector.Registry {
	r := detector.NewRegistry()
	r.Register(PossibleSecretAddedDetector{})
	r.Register(MajorVersionBumpDetector{})
	r.Register(VersionDowngradeDetector{})
	r.Register(SensitiveFileModifiedDetector{})
	r.Register(VersionDriftDetector{})
	r.Register(UnpinnedDependencyDetector{})
	r.Register(LockfileOnlyChangeDetector{})
	return r
}

func fileRiskTierMap(rc *model.RepoChanges, overrides map[string]model.RiskTier) map[string]model.RiskTier {
	tiers := make(map[string]model.RiskTier)
	if rc != nil {
		for _, f := range rc.Files {
			if !f.Collapsed && f.Path != "" {
				tiers[f.Path] = f.RiskTier
			}
		}
	}
	for addr, tier := range overrides {
		if tier != "" {
			tiers[addr] = tier
		}
	}
	return tiers
}

func lookupRiskTier(tiers map[string]model.RiskTier, path string) model.RiskTier {
	if t, ok := tiers[path]; ok && t != "" {
		return t
	}
	return model.RiskTierStandard
}
