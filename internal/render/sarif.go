package render

import (
	"bytes"
	"encoding/json"
	"net/url"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/ardikabs/anydiff/pkg/model"
)

const (
	sarifSchemaURI      = "https://json.schemastore.org/sarif-2.1.0.json"
	sarifVersion        = "2.1.0"
	sarifToolName       = "anydiff"
	sarifInformationURI = "https://github.com/ardikabs/anydiff"
	sarifSrcRoot        = "SRCROOT"
)

// SARIF renders a Digest as a SARIF 2.1.0 log without a byte budget.
func SARIF(d *model.Digest) ([]byte, error) {
	out, _, err := RenderWithOptions(d, FormatSARIF, 0, Options{})
	return out, err
}

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool       sarifTool     `json:"tool"`
	Results    []sarifResult `json:"results"`
	Properties sarifRunProps `json:"properties"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version,omitempty"`
	InformationURI string      `json:"informationUri"`
	Rules          []sarifRule `json:"rules"`
}

type sarifText struct {
	Text string `json:"text"`
}

type sarifRule struct {
	ID                   string           `json:"id"`
	Name                 string           `json:"name,omitempty"`
	ShortDescription     sarifText        `json:"shortDescription"`
	FullDescription      *sarifText       `json:"fullDescription,omitempty"`
	Help                 *sarifText       `json:"help,omitempty"`
	DefaultConfiguration *sarifRuleConfig `json:"defaultConfiguration,omitempty"`
	DeprecatedIDs        []string         `json:"deprecatedIds,omitempty"`
	Properties           sarifRuleProps   `json:"properties"`
}

type sarifRuleConfig struct {
	Level string `json:"level"`
}

type sarifRuleProps struct {
	Tags             []string `json:"tags"`
	Source           string   `json:"source,omitempty"`
	SecuritySeverity string   `json:"security-severity,omitempty"`
}

type sarifResult struct {
	RuleID     string           `json:"ruleId"`
	RuleIndex  int              `json:"ruleIndex"`
	Level      string           `json:"level,omitempty"`
	Message    sarifText        `json:"message"`
	Locations  []sarifLocation  `json:"locations,omitempty"`
	Properties sarifResultProps `json:"properties"`
}

type sarifResultProps struct {
	Severity       model.Severity `json:"severity"`
	RiskTier       model.RiskTier `json:"risk_tier,omitempty"`
	ModuleManaged  bool           `json:"module_managed"`
	Recommendation string         `json:"recommendation,omitempty"`
	Evidence       map[string]any `json:"evidence,omitempty"`
}

type sarifLocation struct {
	PhysicalLocation *sarifPhysicalLocation `json:"physicalLocation,omitempty"`
	LogicalLocations []sarifLogicalLocation `json:"logicalLocations,omitempty"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
}

type sarifArtifactLocation struct {
	URI       string `json:"uri"`
	URIBaseID string `json:"uriBaseId,omitempty"`
}

type sarifLogicalLocation struct {
	FullyQualifiedName string `json:"fullyQualifiedName"`
	Kind               string `json:"kind,omitempty"`
}

type sarifRunProps struct {
	Adapter             string                `json:"adapter,omitempty"`
	Tool                string                `json:"tool,omitempty"`
	ToolVersion         string                `json:"tool_version,omitempty"`
	FormatVersion       string                `json:"format_version,omitempty"`
	HasChanges          bool                  `json:"has_changes"`
	RedactedFieldsCount int                   `json:"redacted_fields_count,omitempty"`
	OmittedCount        int                   `json:"omitted_count,omitempty"`
	Stats               map[string]int        `json:"stats,omitempty"`
	Dropped             []model.DroppedByHook `json:"dropped,omitempty"`
}

func encodeSARIF(d *model.Digest) ([]byte, error) {
	d = d.Clone()
	if d == nil {
		d = model.NewDigest("")
	}
	d.Sort()

	adapter := d.Adapter
	if adapter == "" {
		adapter = d.Metadata.Adapter
	}

	rules, ruleIndex := buildSARIFRules(d, adapter)
	files := repoFilePaths(d)

	results := make([]sarifResult, 0, len(d.Anomalies))
	for _, a := range d.Anomalies {
		results = append(results, sarifResult{
			RuleID:    a.Code,
			RuleIndex: ruleIndex[a.Code],
			Level:     sarifLevel(a.Severity),
			Message:   sarifText{Text: a.Summary},
			Locations: sarifLocations(a.Address, adapter, files),
			Properties: sarifResultProps{
				Severity:       a.Severity,
				RiskTier:       a.RiskTier,
				ModuleManaged:  a.ModuleManaged,
				Recommendation: a.Recommendation,
				Evidence:       a.Evidence,
			},
		})
	}

	log := sarifLog{
		Schema:  sarifSchemaURI,
		Version: sarifVersion,
		Runs: []sarifRun{{
			Tool: sarifTool{Driver: sarifDriver{
				Name:           sarifToolName,
				Version:        model.AnalyzerVersion,
				InformationURI: sarifInformationURI,
				Rules:          rules,
			}},
			Results: results,
			Properties: sarifRunProps{
				Adapter:             adapter,
				Tool:                d.Metadata.Tool,
				ToolVersion:         d.Metadata.ToolVersion,
				FormatVersion:       d.Metadata.FormatVersion,
				HasChanges:          d.HasChanges,
				RedactedFieldsCount: d.Metadata.RedactedFieldsCount,
				OmittedCount:        d.Metadata.OmittedCount,
				Stats:               d.Stats,
				Dropped:             d.Metadata.Dropped,
			},
		}},
	}

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(log); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// buildSARIFRules returns one rule per distinct anomaly code, sorted by id,
// and the index of each code within that slice.
func buildSARIFRules(d *model.Digest, adapter string) ([]sarifRule, map[string]int) {
	seen := make(map[string]struct{}, len(d.Anomalies))
	codes := make([]string, 0, len(d.Anomalies))
	for _, a := range d.Anomalies {
		if _, ok := seen[a.Code]; ok {
			continue
		}
		seen[a.Code] = struct{}{}
		codes = append(codes, a.Code)
	}
	sort.Strings(codes)

	tags := []string{sarifToolName}
	if adapter != "" {
		tags = append(tags, adapter)
	}

	rules := make([]sarifRule, 0, len(codes))
	index := make(map[string]int, len(codes))
	for i, code := range codes {
		index[code] = i
		g, hasGlossary := d.AnomalyGlossary[code]

		rule := sarifRule{
			ID:               code,
			Name:             sarifRuleName(code),
			ShortDescription: sarifText{Text: code},
			Properties:       sarifRuleProps{Tags: tags},
		}
		if legacy, ok := model.LegacyCodeFor(code); ok {
			rule.DeprecatedIDs = []string{legacy}
		}
		if hasGlossary {
			if g.Title != "" {
				rule.ShortDescription.Text = g.Title
			}
			if g.Description != "" {
				rule.FullDescription = &sarifText{Text: g.Description}
			}
			if g.Recommendation != "" {
				rule.Help = &sarifText{Text: g.Recommendation}
			}
			rule.Properties.Source = g.Source
			if sev, ok := model.ParseSeverity(string(g.DefaultSeverity)); ok {
				rule.DefaultConfiguration = &sarifRuleConfig{Level: sarifLevel(sev)}
				rule.Properties.SecuritySeverity = sarifSecuritySeverity(sev)
			}
		}
		rules = append(rules, rule)
	}
	return rules, index
}

// sarifRuleName turns an anomaly code into a PascalCase rule name
// (TF_OUT_OF_BAND_DRIFT -> TfOutOfBandDrift).
func sarifRuleName(code string) string {
	var b strings.Builder
	for _, part := range strings.Split(code, "_") {
		if part == "" {
			continue
		}
		r, size := utf8.DecodeRuneInString(part)
		b.WriteRune(unicode.ToUpper(r))
		b.WriteString(strings.ToLower(part[size:]))
	}
	return b.String()
}

// sarifLevel maps an anydiff severity to a SARIF result level. Unknown
// severities return "" so the field is omitted and SARIF's default applies.
func sarifLevel(s model.Severity) string {
	switch s {
	case model.SeverityCritical, model.SeverityHigh:
		return "error"
	case model.SeverityMedium:
		return "warning"
	case model.SeverityLow:
		return "note"
	default:
		return ""
	}
}

func sarifSecuritySeverity(s model.Severity) string {
	switch s {
	case model.SeverityCritical:
		return "9.5"
	case model.SeverityHigh:
		return "8.0"
	case model.SeverityMedium:
		return "5.5"
	case model.SeverityLow:
		return "2.0"
	default:
		return ""
	}
}

// repoFilePaths returns the set of file paths (current and pre-rename) recorded
// in the digest's repo changes. Collapsed entries name a directory, not a file.
func repoFilePaths(d *model.Digest) map[string]struct{} {
	rc := model.RepoChangesFromDigest(d)
	if rc == nil {
		return nil
	}
	paths := make(map[string]struct{}, len(rc.Files)*2)
	for _, f := range rc.Files {
		if f.Collapsed {
			continue
		}
		if f.Path != "" {
			paths[f.Path] = struct{}{}
		}
		if f.OldPath != "" {
			paths[f.OldPath] = struct{}{}
		}
	}
	return paths
}

func sarifLocations(address, adapter string, files map[string]struct{}) []sarifLocation {
	if address == "" {
		return nil
	}
	if _, ok := files[address]; ok {
		u := url.URL{Path: address}
		return []sarifLocation{{PhysicalLocation: &sarifPhysicalLocation{
			ArtifactLocation: sarifArtifactLocation{URI: u.String(), URIBaseID: sarifSrcRoot},
		}}}
	}
	return []sarifLocation{{LogicalLocations: []sarifLogicalLocation{{
		FullyQualifiedName: address,
		Kind:               sarifLogicalKind(address, adapter),
	}}}}
}

func sarifLogicalKind(address, adapter string) string {
	switch adapter {
	case model.AdapterKubernetes:
		return "resource"
	case model.AdapterTerraform:
		return terraformAddressKind(address)
	default:
		return "object"
	}
}

// terraformAddressKind classifies a Terraform address: "module" for a
// module-only address, "object" for outputs and checks, "resource" otherwise.
func terraformAddressKind(address string) string {
	segs := splitTerraformAddress(address)
	i := 0
	for i+1 < len(segs) && segs[i] == "module" {
		i += 2
	}
	switch {
	case i == len(segs) && i > 0:
		return "module"
	case i < len(segs) && (segs[i] == "output" || segs[i] == "check"):
		return "object"
	default:
		return "resource"
	}
}

// splitTerraformAddress splits an address on dots that sit outside index
// brackets and quoted keys, then strips each segment's [...] index suffixes
// (module.a["x.y"].module.b -> [module a module b]).
func splitTerraformAddress(address string) []string {
	var segs []string
	var cur strings.Builder
	depth, inQuote := 0, false
	flush := func() {
		segs = append(segs, cur.String())
		cur.Reset()
	}
	for i := 0; i < len(address); i++ {
		c := address[i]
		switch {
		case inQuote:
			if c == '\\' && i+1 < len(address) {
				i++
			} else if c == '"' {
				inQuote = false
			}
		case c == '"' && depth > 0:
			inQuote = true
		case c == '[':
			depth++
		case c == ']' && depth > 0:
			depth--
		case c == '.' && depth == 0:
			flush()
		case depth == 0:
			cur.WriteByte(c)
		}
	}
	flush()
	return segs
}
