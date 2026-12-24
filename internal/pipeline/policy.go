package pipeline

import (
	"strings"

	"github.com/ardikabs/anydiff/pkg/config"
	"github.com/ardikabs/anydiff/pkg/detector"
	"github.com/ardikabs/anydiff/pkg/model"
)

// ApplyAnomalyPolicy removes anomalies listed in cfg.DisabledAnomalies and
// applies configured severity overrides. Listed legacy (unprefixed) Terraform
// codes also match their TF_-prefixed successors, and an override on the new
// code takes precedence.
func ApplyAnomalyPolicy(digest *model.Digest, cfg *config.Config) {
	if digest == nil || len(digest.Anomalies) == 0 || cfg == nil {
		return
	}
	if len(cfg.DisabledAnomalies) == 0 && len(cfg.SeverityOverrides) == 0 {
		return
	}

	filtered := make([]model.Anomaly, 0, len(digest.Anomalies))
	for _, a := range digest.Anomalies {
		normCode := strings.ToUpper(strings.TrimSpace(a.Code))
		legacy, hasLegacy := model.LegacyCodeFor(normCode)
		if cfg.DisabledAnomalies[normCode] || (hasLegacy && cfg.DisabledAnomalies[legacy]) {
			continue
		}
		if sev, ok := cfg.SeverityOverrides[normCode]; ok {
			a.Severity = sev
		} else if hasLegacy {
			if sev, ok := cfg.SeverityOverrides[legacy]; ok {
				a.Severity = sev
			}
		}
		filtered = append(filtered, a)
	}
	digest.Anomalies = filtered
}

// BuildGlossaryCatalog combines registry detector descriptors with descriptors
// collected at run time (exec rules), letting run-time descriptors override
// registry entries on matching codes.
func BuildGlossaryCatalog(reg *detector.Registry, hookGlossary map[string]model.AnomalyDescriptor) map[string]model.AnomalyDescriptor {
	catalog := make(map[string]model.AnomalyDescriptor)
	if reg != nil {
		for code, desc := range reg.Glossary() {
			catalog[code] = desc
		}
	}
	for code, desc := range hookGlossary {
		catalog[code] = desc
	}
	return catalog
}

// PopulateTriggeredGlossary populates digest.AnomalyGlossary with descriptors for
// only the anomaly codes present in digest.Anomalies, setting it to nil when empty.
func PopulateTriggeredGlossary(digest *model.Digest, catalog map[string]model.AnomalyDescriptor) {
	if digest == nil {
		return
	}
	if len(digest.Anomalies) == 0 || len(catalog) == 0 {
		digest.AnomalyGlossary = nil
		return
	}
	glossary := make(map[string]model.AnomalyDescriptor)
	for _, a := range digest.Anomalies {
		if _, exists := glossary[a.Code]; exists {
			continue
		}
		if desc, ok := catalog[a.Code]; ok {
			desc.Code = a.Code
			glossary[a.Code] = desc
		}
	}
	if len(glossary) == 0 {
		digest.AnomalyGlossary = nil
		return
	}
	digest.AnomalyGlossary = glossary
}

// RefreshPolicyGlossaryAndSort reapplies anomaly policy rules, updates the triggered
// anomaly glossary, and sorts all digest slices deterministically.
func RefreshPolicyGlossaryAndSort(s *State) {
	if s == nil || s.Digest == nil {
		return
	}
	ApplyAnomalyPolicy(s.Digest, s.Config)
	reg := s.Registry
	if reg == nil && s.Adapter != nil {
		reg = s.Adapter.DefaultDetectors()
	}
	PopulateTriggeredGlossary(s.Digest, BuildGlossaryCatalog(reg, s.HookGlossary))
	s.Digest.Sort()
}
