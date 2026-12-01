package render

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/ardikabs/anydiff/pkg/model"
)

// Markdown renders a Digest into a compact, deterministic Markdown report.
func Markdown(d *model.Digest, adapters ...Adapter) ([]byte, error) {
	return MarkdownWithBudget(d, 0, adapters...)
}

// MarkdownWithBudget renders a Digest into deterministic Markdown, trimming
// lowest-priority details if maxOutputBytes > 0 and exceeded.
func MarkdownWithBudget(d *model.Digest, maxOutputBytes int, adapters ...Adapter) ([]byte, error) {
	adapter := firstAdapter(adapters)
	return renderWithBudget(d, maxOutputBytes, adapter, func(dig *model.Digest) ([]byte, error) {
		return encodeMarkdownRaw(dig, adapter)
	})
}

func encodeMarkdownRaw(d *model.Digest, adapter Adapter) ([]byte, error) {
	var b strings.Builder

	adapterLabel := d.Adapter
	if adapterLabel == "" {
		adapterLabel = d.Metadata.Adapter
	}
	if adapterLabel == "" {
		b.WriteString("# anydiff Summary\n\n")
	} else {
		fmt.Fprintf(&b, "# anydiff Summary (%s)\n\n", adapterLabel)
	}

	toolVer := ToolLabel(d.Metadata)
	fmtVer := d.Metadata.FormatVersion
	if fmtVer == "" {
		fmtVer = "unknown"
	}
	fmt.Fprintf(&b, "- **Tool:** `%s` | **Format:** `%s` | **Analyzer:** `%s`\n",
		toolVer, fmtVer, d.Metadata.AnalyzerVersion)
	if len(d.Metadata.Extra) > 0 {
		fmt.Fprintf(&b, "- **Context:** %s\n", FormatSortedMap(d.Metadata.Extra))
	}
	if d.Metadata.RedactedFieldsCount > 0 {
		fmt.Fprintf(&b, "- **Redacted Sensitive Fields:** `%d`\n", d.Metadata.RedactedFieldsCount)
	}
	if len(d.Metadata.Dropped) > 0 {
		parts := make([]string, 0, len(d.Metadata.Dropped))
		for _, g := range d.Metadata.Dropped {
			parts = append(parts, fmt.Sprintf("`%s` (%d)", strings.ReplaceAll(sanitizeLine(g.Hook), "`", "'"), g.Count))
		}
		fmt.Fprintf(&b, "- **Dropped by hooks:** %s\n", strings.Join(parts, ", "))
	}
	if !d.HasChanges {
		b.WriteString("- **Status:** No changes detected.\n")
	} else {
		b.WriteString("- **Status:** Changes detected.\n")
	}
	if d.Metadata.Truncated {
		fmt.Fprintf(&b, "\n> **Truncated:** Output exceeded budget; %d low-priority item(s) omitted. Re-run with `--filter <address>` to inspect omitted details.\n",
			d.Metadata.OmittedCount)
	}

	if len(d.Stats) > 0 {
		keys := make([]string, 0, len(d.Stats))
		for k := range d.Stats {
			keys = append(keys, k)
		}
		sort.Strings(keys)

		b.WriteByte('\n')
		for _, k := range keys {
			fmt.Fprintf(&b, "| %s ", k)
		}
		b.WriteString("|\n")
		for range keys {
			b.WriteString("| ---: ")
		}
		b.WriteString("|\n")
		for _, k := range keys {
			fmt.Fprintf(&b, "| %d ", d.Stats[k])
		}
		b.WriteString("|\n")
	}

	if len(d.Anomalies) > 0 {
		fmt.Fprintf(&b, "\n## Anomalies (%d)\n\n", len(d.Anomalies))
		for _, a := range d.Anomalies {
			tierLabel := ""
			if a.RiskTier != "" {
				tierLabel = fmt.Sprintf(" (%s)", a.RiskTier)
			}
			fmt.Fprintf(&b, "- **[%s] %s** `%s`%s: %s\n", a.Severity, a.Code, a.Address, tierLabel, a.Summary)
			if len(a.Evidence) > 0 {
				fmt.Fprintf(&b, "  - Evidence: %s\n", FormatSortedMap(a.Evidence))
			}
			if a.Recommendation != "" {
				fmt.Fprintf(&b, "  - Recommendation: %s\n", a.Recommendation)
			}
		}
		if len(d.AnomalyGlossary) > 0 {
			writeMarkdownGlossary(&b, d.Anomalies, d.AnomalyGlossary)
		}
	} else if len(d.AnomalyGlossary) > 0 {
		writeMarkdownGlossary(&b, d.Anomalies, d.AnomalyGlossary)
	}

	if adapter != nil {
		adapter.RenderMarkdownChanges(&b, d)
	}

	return []byte(b.String()), nil
}

// glossaryOrder returns the glossary keys ordered by the highest severity
// each code triggered (descending), then by code.
func glossaryOrder(anomalies []model.Anomaly, glossary map[string]model.AnomalyDescriptor) []string {
	maxSev := make(map[string]model.Severity, len(glossary))
	for _, a := range anomalies {
		if cur, ok := maxSev[a.Code]; !ok || model.SeverityRank(a.Severity) > model.SeverityRank(cur) {
			maxSev[a.Code] = a.Severity
		}
	}

	codes := make([]string, 0, len(glossary))
	for code := range glossary {
		codes = append(codes, code)
	}
	sort.Slice(codes, func(i, j int) bool {
		ri := model.SeverityRank(maxSev[codes[i]])
		rj := model.SeverityRank(maxSev[codes[j]])
		if ri != rj {
			return ri > rj
		}
		return codes[i] < codes[j]
	})
	return codes
}

func writeMarkdownGlossary(b *strings.Builder, anomalies []model.Anomaly, glossary map[string]model.AnomalyDescriptor) {
	b.WriteString("\n### Anomaly Glossary\n\n")
	for _, code := range glossaryOrder(anomalies, glossary) {
		desc := glossary[code]
		displayCode := desc.Code
		if displayCode == "" {
			displayCode = code
		}
		title := strings.TrimSpace(desc.Title)
		source := strings.TrimSpace(desc.Source)
		detail := strings.TrimSpace(desc.Description)

		fmt.Fprintf(b, "- **%s**", displayCode)
		switch {
		case title != "" && source != "":
			fmt.Fprintf(b, " *(%s — `%s`)*", title, source)
		case title != "":
			fmt.Fprintf(b, " *(%s)*", title)
		case source != "":
			fmt.Fprintf(b, " *(`%s`)*", source)
		}
		if detail != "" {
			fmt.Fprintf(b, ": %s", detail)
		}
		b.WriteByte('\n')
	}
}

// FormatSortedMap renders map entries sorted by key as inline Markdown backtick pairs.
func FormatSortedMap(m map[string]any) string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("`%s=%s`", k, CompactJSON(m[k])))
	}
	return strings.Join(parts, ", ")
}

// FormatAddressList renders a slice of addresses as comma-separated backtick tokens.
func FormatAddressList(addrs []string) string {
	quoted := make([]string, len(addrs))
	for i, a := range addrs {
		quoted[i] = fmt.Sprintf("`%s`", a)
	}
	return strings.Join(quoted, ", ")
}

// CompactJSON encodes v into single-line JSON without HTML escaping.
func CompactJSON(v any) string {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return fmt.Sprintf("%v", v)
	}
	return strings.TrimSuffix(buf.String(), "\n")
}

// ToolLabel names the tool that produced the input, followed by its version
// when known (e.g. "terraform 1.10.2", "kubernetes", "git"), or "unknown".
func ToolLabel(m model.Metadata) string {
	label := strings.TrimSpace(strings.TrimSpace(m.Tool) + " " + strings.TrimSpace(m.ToolVersion))
	if label == "" {
		return "unknown"
	}
	return label
}
