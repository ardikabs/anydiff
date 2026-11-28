package render

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/ardikabs/anydiff/pkg/model"
)

type mockChanges struct {
	Items []string `json:"items"`
}

func (m *mockChanges) Clone() any {
	return &mockChanges{Items: append([]string{}, m.Items...)}
}

type mockAdapter struct{}

func (mockAdapter) RenderMarkdownChanges(b *strings.Builder, d *model.Digest) {
	mc, ok := d.Changes.(*mockChanges)
	if !ok || len(mc.Items) == 0 {
		return
	}
	fmt.Fprintf(b, "\n## Items (%d)\n\n", len(mc.Items))
	for _, it := range mc.Items {
		fmt.Fprintf(b, "- `%s`\n", it)
	}
}

func (mockAdapter) TrimForBudget(work *model.Digest, anomalous map[string]bool, maxBytes int, encode func(*model.Digest) ([]byte, error)) ([]byte, bool, error) {
	mc, ok := work.Changes.(*mockChanges)
	if !ok {
		out, err := encode(work)
		return out, true, err
	}
	if out, done, err := TrimTailMatches(&mc.Items, func(item string) (bool, int) {
		return !anomalous[item], 1
	}, work, maxBytes, encode); err != nil || done {
		return out, true, err
	}
	out, err := encode(work)
	return out, true, err
}

func TestMarkdownDeterministicNoChangesAndSections(t *testing.T) {
	emptyDigest := model.NewDigest("terraform")
	emptyDigest.Metadata.ToolVersion = "1.9.8"
	emptyDigest.Metadata.FormatVersion = "1.2"
	out, err := Markdown(emptyDigest)
	if err != nil {
		t.Fatalf("render empty markdown: %v", err)
	}
	s := string(out)
	if !strings.Contains(s, "# anydiff Summary (terraform)") || !strings.Contains(s, "No changes detected.") {
		t.Fatalf("expected adapter header and no-changes indicator, got:\n%s", s)
	}
	if strings.Contains(s, "## Anomalies") {
		t.Fatalf("expected empty anomalies section omitted, got:\n%s", s)
	}

	d := model.NewDigest("custom")
	d.HasChanges = true
	d.Metadata.ToolVersion = "2.0.0"
	d.Metadata.FormatVersion = "1.0"
	d.Metadata.RedactedFieldsCount = 2
	d.Metadata.Extra = map[string]any{"scope": "prod"}
	d.Stats = map[string]int{
		"create": 2,
		"delete": 1,
	}
	d.Anomalies = []model.Anomaly{
		{
			Code:           "CRITICAL_FINDING",
			Severity:       model.SeverityCritical,
			Address:        "item.critical",
			RiskTier:       model.RiskTierStateful,
			Summary:        "Critical change.",
			Evidence:       map[string]any{"b": 2, "a": 1},
			Recommendation: "Verify backups.",
		},
		{
			Code:     "NO_TITLE_NO_SOURCE",
			Severity: model.SeverityLow,
			Address:  "item.low",
			Summary:  "Minor check.",
		},
	}
	d.AnomalyGlossary = map[string]model.AnomalyDescriptor{
		"CRITICAL_FINDING": {
			Code:        "CRITICAL_FINDING",
			Title:       "Critical Finding",
			Description: "High risk item.",
			Source:      "builtin",
		},
		"NO_TITLE_NO_SOURCE": {
			Code:        "NO_TITLE_NO_SOURCE",
			Description: "Graceful fallback without title or source.",
		},
	}
	d.Changes = &mockChanges{Items: []string{"item.critical", "item.low"}}

	md1, err := Markdown(d, mockAdapter{})
	if err != nil {
		t.Fatalf("markdown 1: %v", err)
	}
	md2, err := Markdown(d, mockAdapter{})
	if err != nil {
		t.Fatalf("markdown 2: %v", err)
	}
	if !bytes.Equal(md1, md2) {
		t.Fatal("expected byte-identical deterministic markdown")
	}
	mdStr := string(md1)
	if !strings.Contains(mdStr, "# anydiff Summary (custom)") ||
		!strings.Contains(mdStr, "- **Context:** `scope=\"prod\"`") ||
		!strings.Contains(mdStr, "| create | delete |") ||
		!strings.Contains(mdStr, "## Anomalies (2)") ||
		!strings.Contains(mdStr, "### Anomaly Glossary") ||
		!strings.Contains(mdStr, "- **CRITICAL_FINDING** *(Critical Finding — `builtin`)*: High risk item.") ||
		!strings.Contains(mdStr, "- **NO_TITLE_NO_SOURCE**: Graceful fallback without title or source.") ||
		!strings.Contains(mdStr, "## Items (2)") {
		t.Fatalf("missing expected markdown sections:\n%s", mdStr)
	}
	if strings.Index(mdStr, "CRITICAL_FINDING**") > strings.Index(mdStr, "NO_TITLE_NO_SOURCE**") {
		t.Fatalf("expected glossary ordered by highest triggered severity desc:\n%s", mdStr)
	}
}

func TestOutputBudgetDelegationAndCallerImmutability(t *testing.T) {
	items := make([]string, 30)
	for i := range items {
		items[i] = fmt.Sprintf("item-%02d-%s", i, strings.Repeat("x", 40))
	}
	d := model.NewDigest("custom")
	d.HasChanges = true
	d.Stats = map[string]int{"total": 30}
	d.Anomalies = []model.Anomaly{
		{Code: "PIN_ITEM", Severity: model.SeverityHigh, Address: items[0], Summary: "Keep anomalous item."},
	}
	d.Changes = &mockChanges{Items: items}

	out, err := JSONWithBudget(d, 700, mockAdapter{})
	if err != nil {
		t.Fatalf("JSONWithBudget: %v", err)
	}
	if len(out) > 700 {
		t.Fatalf("expected JSON <= 700 bytes, got %d", len(out))
	}
	var decoded model.Digest
	if err := json.Unmarshal(out, &decoded); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if !decoded.Metadata.Truncated || decoded.Metadata.OmittedCount == 0 {
		t.Fatalf("expected truncated=true and omitted_count>0, got %+v", decoded.Metadata)
	}
	if len(decoded.Anomalies) != 1 {
		t.Fatalf("expected anomalies preserved, got %+v", decoded.Anomalies)
	}
	// Caller's Digest must remain untouched.
	if d.Metadata.Truncated || len(d.Changes.(*mockChanges).Items) != 30 {
		t.Fatal("budgeted rendering must not mutate caller's Digest")
	}

	mdOut, err := MarkdownWithBudget(d, 700, mockAdapter{})
	if err != nil {
		t.Fatalf("MarkdownWithBudget: %v", err)
	}
	if len(mdOut) > 700 {
		t.Fatalf("expected Markdown <= 700 bytes, got %d", len(mdOut))
	}
	if !strings.Contains(string(mdOut), "**Truncated:**") {
		t.Fatalf("expected truncation notice in Markdown:\n%s", string(mdOut))
	}
}
