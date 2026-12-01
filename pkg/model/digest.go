package model

import (
	"bytes"
	"encoding/json"
	"sort"
	"strings"
)

// DigestSchemaVersion identifies the top-level Digest JSON envelope version.
const DigestSchemaVersion = "1"

// AnalyzerVersion identifies the semantic version of anydiff emitted in metadata.
// It may be overridden at build time via -ldflags "-X github.com/ardikabs/anydiff/pkg/model.AnalyzerVersion=...".
var AnalyzerVersion = "0.1.0"

// Canonical adapter identifiers supported by anydiff.
const (
	AdapterTerraform  = "terraform"
	AdapterKubernetes = "kubernetes"
	AdapterRepo       = "repo"
)

// NormalizeAdapter canonicalizes known adapter names and aliases ("tf", "k8s", etc.).
// An empty string is valid and returns ("", true) for matching all adapters.
func NormalizeAdapter(s string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "":
		return "", true
	case "tf", "terraform":
		return AdapterTerraform, true
	case "k8s", "kubernetes":
		return AdapterKubernetes, true
	case "repo":
		return AdapterRepo, true
	default:
		return "", false
	}
}

// Severity represents anomaly severity levels ordered from highest to lowest.
type Severity string

const (
	SeverityCritical Severity = "CRITICAL"
	SeverityHigh     Severity = "HIGH"
	SeverityMedium   Severity = "MEDIUM"
	SeverityLow      Severity = "LOW"
)

// ParseSeverity parses and normalizes a severity string.
func ParseSeverity(s string) (Severity, bool) {
	switch Severity(strings.ToUpper(strings.TrimSpace(s))) {
	case SeverityCritical:
		return SeverityCritical, true
	case SeverityHigh:
		return SeverityHigh, true
	case SeverityMedium:
		return SeverityMedium, true
	case SeverityLow:
		return SeverityLow, true
	default:
		return "", false
	}
}

// SeverityRank maps Severity to an integer rank for descending sorting and threshold checks.
func SeverityRank(s Severity) int {
	switch s {
	case SeverityCritical:
		return 4
	case SeverityHigh:
		return 3
	case SeverityMedium:
		return 2
	case SeverityLow:
		return 1
	default:
		return 0
	}
}

// RiskTier classifies resource sensitivity/blast radius.
type RiskTier string

const (
	RiskTierStateful RiskTier = "STATEFUL"
	RiskTierSecurity RiskTier = "SECURITY"
	RiskTierNetwork  RiskTier = "NETWORK"
	RiskTierStandard RiskTier = "STANDARD"
)

// ParseRiskTier parses and normalizes a RiskTier string.
func ParseRiskTier(s string) (RiskTier, bool) {
	switch RiskTier(strings.ToUpper(strings.TrimSpace(s))) {
	case RiskTierStateful:
		return RiskTierStateful, true
	case RiskTierSecurity:
		return RiskTierSecurity, true
	case RiskTierNetwork:
		return RiskTierNetwork, true
	case RiskTierStandard:
		return RiskTierStandard, true
	default:
		return "", false
	}
}

// RiskTierRank maps RiskTier to an integer rank for deterministic descending sorting.
func RiskTierRank(r RiskTier) int {
	switch r {
	case RiskTierStateful:
		return 4
	case RiskTierSecurity:
		return 3
	case RiskTierNetwork:
		return 2
	case RiskTierStandard:
		return 1
	default:
		return 0
	}
}

// AnomalyDescriptor provides human- and agent-readable metadata explaining an anomaly code.
type AnomalyDescriptor struct {
	Code            string   `json:"code"`
	Title           string   `json:"title"`
	Description     string   `json:"description"`
	DefaultSeverity Severity `json:"default_severity,omitempty"`
	Recommendation  string   `json:"recommendation,omitempty"`
	Source          string   `json:"source,omitempty"`
}

// Anomaly represents a high-signal risk or structural finding.
type Anomaly struct {
	Code           string         `json:"code"`
	Severity       Severity       `json:"severity"`
	Address        string         `json:"address"`
	ModuleManaged  bool           `json:"module_managed"`
	RiskTier       RiskTier       `json:"risk_tier,omitempty"`
	Summary        string         `json:"summary"`
	Evidence       map[string]any `json:"evidence,omitempty"`
	Recommendation string         `json:"recommendation,omitempty"`
}

// Metadata contains adapter version, redaction count, and budget truncation state.
type Metadata struct {
	Adapter             string         `json:"adapter"`
	Tool                string         `json:"tool"`
	ToolVersion         string         `json:"tool_version"`
	FormatVersion       string         `json:"format_version"`
	AnalyzerVersion     string         `json:"analyzer_version"`
	RedactedFieldsCount int            `json:"redacted_fields_count"`
	Truncated           bool           `json:"truncated"`
	OmittedCount        int            `json:"omitted_count"`
	Extra               map[string]any `json:"extra,omitempty"`
	// Dropped records, per hook and in run order, the input addresses that
	// pre_classify hooks removed before classification.
	Dropped []DroppedByHook `json:"dropped,omitempty"`
}

// DroppedByHook lists the input addresses one pre_classify hook dropped.
type DroppedByHook struct {
	Hook      string   `json:"hook"`
	Count     int      `json:"count"`
	Addresses []string `json:"addresses"`
}

// Sortable is implemented by adapter-specific Changes payloads for deterministic ordering.
type Sortable interface {
	Sort()
}

// Cloneable is implemented by adapter-specific Changes payloads to support non-mutating budget trimming.
type Cloneable interface {
	Clone() any
}

// Digest is the unified top-level semantic digest envelope emitted by anydiff.
type Digest struct {
	SchemaVersion   string                       `json:"schema_version"`
	Adapter         string                       `json:"adapter"`
	HasChanges      bool                         `json:"has_changes"`
	Metadata        Metadata                     `json:"metadata"`
	Stats           map[string]int               `json:"stats"`
	Anomalies       []Anomaly                    `json:"anomalies"`
	AnomalyGlossary map[string]AnomalyDescriptor `json:"anomaly_glossary,omitempty"`
	Changes         any                          `json:"changes"`
}

// NewDigest constructs an initialized Digest envelope for the named adapter.
func NewDigest(adapter string) *Digest {
	return &Digest{
		SchemaVersion: DigestSchemaVersion,
		Adapter:       adapter,
		Metadata: Metadata{
			Adapter:         adapter,
			AnalyzerVersion: AnalyzerVersion,
		},
		Stats:     make(map[string]int),
		Anomalies: []Anomaly{},
	}
}

// Sort deterministically orders Anomalies and delegates Changes sorting via Sortable.
func (d *Digest) Sort() {
	if d == nil {
		return
	}
	sort.Slice(d.Anomalies, func(i, j int) bool {
		ri, rj := SeverityRank(d.Anomalies[i].Severity), SeverityRank(d.Anomalies[j].Severity)
		if ri != rj {
			return ri > rj
		}
		if d.Anomalies[i].Address != d.Anomalies[j].Address {
			return d.Anomalies[i].Address < d.Anomalies[j].Address
		}
		if d.Anomalies[i].Code != d.Anomalies[j].Code {
			return d.Anomalies[i].Code < d.Anomalies[j].Code
		}
		return d.Anomalies[i].Summary < d.Anomalies[j].Summary
	})

	if sortable, ok := d.Changes.(Sortable); ok && sortable != nil {
		sortable.Sort()
	}
}

// Clone returns a deep copy of Digest so budget trimming never mutates caller state.
func (d *Digest) Clone() *Digest {
	if d == nil {
		return nil
	}
	dst := *d
	if d.Stats != nil {
		dst.Stats = make(map[string]int, len(d.Stats))
		for k, v := range d.Stats {
			dst.Stats[k] = v
		}
	}
	dst.Anomalies = append([]Anomaly{}, d.Anomalies...)
	if len(d.AnomalyGlossary) > 0 {
		dst.AnomalyGlossary = make(map[string]AnomalyDescriptor, len(d.AnomalyGlossary))
		for k, v := range d.AnomalyGlossary {
			dst.AnomalyGlossary[k] = v
		}
	}
	if len(d.Metadata.Extra) > 0 {
		dst.Metadata.Extra = make(map[string]any, len(d.Metadata.Extra))
		for k, v := range d.Metadata.Extra {
			dst.Metadata.Extra[k] = v
		}
	}
	if len(d.Metadata.Dropped) > 0 {
		dst.Metadata.Dropped = make([]DroppedByHook, len(d.Metadata.Dropped))
		for i, g := range d.Metadata.Dropped {
			g.Addresses = append([]string{}, g.Addresses...)
			dst.Metadata.Dropped[i] = g
		}
	}
	if cloner, ok := d.Changes.(Cloneable); ok && cloner != nil {
		dst.Changes = cloner.Clone()
	}
	return &dst
}

// UnmarshalJSON decodes a Digest envelope losslessly across adapter-specific Changes payloads.
func (d *Digest) UnmarshalJSON(data []byte) error {
	type digestWire struct {
		SchemaVersion   string                       `json:"schema_version"`
		Adapter         string                       `json:"adapter"`
		HasChanges      bool                         `json:"has_changes"`
		Metadata        Metadata                     `json:"metadata"`
		Stats           map[string]int               `json:"stats"`
		Anomalies       []Anomaly                    `json:"anomalies"`
		AnomalyGlossary map[string]AnomalyDescriptor `json:"anomaly_glossary,omitempty"`
		Changes         json.RawMessage              `json:"changes"`
	}

	var w digestWire
	if err := json.Unmarshal(data, &w); err != nil {
		return err
	}

	d.SchemaVersion = w.SchemaVersion
	d.Adapter = w.Adapter
	d.HasChanges = w.HasChanges
	d.Metadata = w.Metadata
	d.Stats = w.Stats
	d.Anomalies = w.Anomalies
	d.AnomalyGlossary = w.AnomalyGlossary

	trimmed := bytes.TrimSpace(w.Changes)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		d.Changes = nil
		return nil
	}

	adapterName := strings.TrimSpace(w.Adapter)
	if adapterName == "" {
		adapterName = strings.TrimSpace(w.Metadata.Adapter)
	}
	normAdapter, ok := NormalizeAdapter(adapterName)
	if ok {
		switch normAdapter {
		case AdapterTerraform:
			var tc TerraformChanges
			if err := json.Unmarshal(trimmed, &tc); err != nil {
				return err
			}
			tc.EnsureSlices()
			d.Changes = &tc
			return nil
		case AdapterKubernetes:
			var kc KubernetesChanges
			if err := json.Unmarshal(trimmed, &kc); err != nil {
				return err
			}
			kc.EnsureSlices()
			d.Changes = &kc
			return nil
		case AdapterRepo:
			var rc RepoChanges
			if err := json.Unmarshal(trimmed, &rc); err != nil {
				return err
			}
			rc.EnsureSlices()
			d.Changes = &rc
			return nil
		}
	}

	var generic any
	if err := json.Unmarshal(trimmed, &generic); err != nil {
		return err
	}
	d.Changes = generic
	return nil
}
