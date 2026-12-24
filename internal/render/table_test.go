package render

import (
	"bytes"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"testing"

	"github.com/mattn/go-runewidth"
	"github.com/pterm/pterm"

	"github.com/ardikabs/anydiff/pkg/model"
)

// renderTable renders d and checks the invariants every table output must hold.
func renderTable(t *testing.T, d *model.Digest, opts Options) string {
	t.Helper()
	out, err := Table(d, opts)
	if err != nil {
		t.Fatalf("Table: %v", err)
	}
	s := string(out)
	if !strings.HasSuffix(s, "\n") || strings.HasSuffix(s, "\n\n") {
		t.Fatalf("output must end with exactly one newline:\n%q", s)
	}
	for i, line := range strings.Split(strings.TrimSuffix(s, "\n"), "\n") {
		if line != strings.TrimRight(line, " \t") {
			t.Fatalf("line %d has trailing whitespace: %q", i+1, line)
		}
	}
	return s
}

func anomaly(code string, sev model.Severity, addr, summary string) model.Anomaly {
	return model.Anomaly{Code: code, Severity: sev, Address: addr, Summary: summary}
}

func fullDigest() *model.Digest {
	d := model.NewDigest("terraform")
	d.HasChanges = true
	d.Metadata.Tool = "terraform"
	d.Metadata.ToolVersion = "1.10.2"
	d.Metadata.FormatVersion = "1.2"
	d.Metadata.RedactedFieldsCount = 2
	d.Metadata.Extra = map[string]any{"env": "prod"}
	d.Stats = map[string]int{"create": 0, "delete": 1, "import": 3}
	d.Anomalies = []model.Anomaly{
		anomaly("DESTROY_STATEFUL", model.SeverityCritical, "aws_db_instance.main", "Database will be destroyed."),
		anomaly("REPLACE", model.SeverityHigh, "aws_instance.web", "Instance will be replaced."),
	}
	d.AnomalyGlossary = map[string]model.AnomalyDescriptor{
		"DESTROY_STATEFUL": {Code: "DESTROY_STATEFUL", Title: "Stateful destroy", Description: "A stateful resource is destroyed.", Source: "builtin"},
		"REPLACE":          {Code: "REPLACE", Title: "Replacement", Description: "A resource is replaced.", Source: "builtin"},
	}
	return d
}

func TestTableSectionsInOrder(t *testing.T) {
	out := renderTable(t, fullDigest(), Options{})

	markers := []string{
		"anydiff Summary · terraform",
		"● CHANGES DETECTED",
		"Tool ",
		"Anomalies (",
		"Anomaly Glossary (",
		"Details: re-run",
	}
	prev := -1
	for _, m := range markers {
		idx := strings.Index(out, m)
		if idx < 0 {
			t.Fatalf("missing %q in:\n%s", m, out)
		}
		if idx <= prev {
			t.Fatalf("%q out of order in:\n%s", m, out)
		}
		prev = idx
	}

	for _, want := range []string{
		"Tool terraform 1.10.2 · Format 1.2 · Analyzer " + model.AnalyzerVersion + " · Redacted fields 2\n",
		"Context: env=\"prod\"\n",
		"Details: re-run with -f markdown or -f json for per-change details and evidence.\n",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in:\n%s", want, out)
		}
	}
}

func TestTableHeaderFallbacks(t *testing.T) {
	d := model.NewDigest("terraform")
	out := renderTable(t, d, Options{})
	want := "Tool unknown · Format unknown · Analyzer " + model.AnalyzerVersion + "\n"
	if !strings.Contains(out, want) {
		t.Fatalf("missing %q in:\n%s", want, out)
	}
	for _, unwanted := range []string{"Redacted fields", "Context:", "Truncated:"} {
		if strings.Contains(out, unwanted) {
			t.Fatalf("unexpected %q in:\n%s", unwanted, out)
		}
	}
}

func TestTableStatusBadge(t *testing.T) {
	four := []model.Anomaly{
		anomaly("A", model.SeverityCritical, "a", "s"),
		anomaly("B", model.SeverityHigh, "b", "s"),
		anomaly("C", model.SeverityLow, "c", "s"),
		anomaly("D", model.SeverityMedium, "d", "s"),
	}
	tests := []struct {
		name      string
		changes   bool
		anomalies []model.Anomaly
		want      string
	}{
		{"changes with anomalies", true, four, "● CHANGES DETECTED   4 anomalies · highest CRITICAL"},
		{"changes without anomalies", true, nil, "● CHANGES DETECTED   no anomalies"},
		{"no changes", false, nil, "✓ NO CHANGES   no anomalies"},
		{"single anomaly", true, []model.Anomaly{anomaly("L", model.SeverityLow, "l", "s")}, "1 anomaly · highest LOW"},
		{"no changes with anomalies", false, []model.Anomaly{anomaly("L", model.SeverityLow, "l", "s")}, " ● NO CHANGES   1 anomaly · highest LOW"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			d := model.NewDigest("terraform")
			d.HasChanges = tc.changes
			d.Anomalies = tc.anomalies
			out := renderTable(t, d, Options{})
			if !strings.Contains(out, tc.want) {
				t.Fatalf("missing %q in:\n%s", tc.want, out)
			}
		})
	}
}

func TestTableBadgeColourFollowsSeverity(t *testing.T) {
	setPrintColor(t, false)
	tests := []struct {
		name      string
		changes   bool
		anomalies []model.Anomaly
		want      string
	}{
		{"high is red", true, []model.Anomaly{anomaly("H", model.SeverityHigh, "h", "s")}, "\x1b[1;30;41m ● CHANGES DETECTED \x1b[0m"},
		{"medium is yellow", true, []model.Anomaly{anomaly("M", model.SeverityMedium, "m", "s")}, "\x1b[1;30;43m"},
		{"low only is yellow", true, []model.Anomaly{anomaly("L", model.SeverityLow, "l", "s")}, "\x1b[1;30;43m ● CHANGES DETECTED \x1b[0m"},
		{"changes without anomalies is yellow", true, nil, "\x1b[1;30;43m ● CHANGES DETECTED \x1b[0m"},
		{"no changes is green", false, nil, "\x1b[1;30;42m ✓ NO CHANGES \x1b[0m"},
		{"no changes with high anomaly is red", false, []model.Anomaly{anomaly("H", model.SeverityHigh, "h", "s")}, "\x1b[1;30;41m ● NO CHANGES \x1b[0m"},
		{"no changes with medium anomaly is yellow", false, []model.Anomaly{anomaly("M", model.SeverityMedium, "m", "s")}, "\x1b[1;30;43m ● NO CHANGES \x1b[0m"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			d := model.NewDigest("terraform")
			d.HasChanges = tc.changes
			d.Anomalies = tc.anomalies
			out := renderTable(t, d, Options{Color: true})
			if !strings.Contains(out, tc.want) {
				t.Fatalf("missing %q in:\n%q", tc.want, out)
			}
		})
	}
}

func TestTableAnomalyHeadingCounts(t *testing.T) {
	d := model.NewDigest("terraform")
	d.HasChanges = true
	d.Anomalies = []model.Anomaly{
		anomaly("A", model.SeverityCritical, "a", "s"),
		anomaly("B", model.SeverityHigh, "b", "s"),
		anomaly("C", model.SeverityHigh, "c", "s"),
		anomaly("D", model.SeverityMedium, "d", "s"),
	}
	out := renderTable(t, d, Options{})
	want := "Anomalies (4) · 1 CRITICAL · 2 HIGH · 1 MEDIUM\n"
	if !strings.Contains(out, want) {
		t.Fatalf("missing %q in:\n%s", want, out)
	}
	if strings.Contains(out, "LOW") {
		t.Fatalf("severity with zero findings must not appear:\n%s", out)
	}
}

func TestTableTierColumnOnlyWhenPresent(t *testing.T) {
	d := model.NewDigest("terraform")
	d.HasChanges = true
	d.Anomalies = []model.Anomaly{anomaly("A", model.SeverityHigh, "a", "s")}
	if out := renderTable(t, d, Options{}); strings.Contains(out, "TIER") {
		t.Fatalf("TIER column without any tier:\n%s", out)
	}
	d.Anomalies[0].RiskTier = model.RiskTierStateful
	out := renderTable(t, d, Options{})
	if !strings.Contains(out, "TIER") || !strings.Contains(out, "STATEFUL") {
		t.Fatalf("missing TIER column:\n%s", out)
	}
}

func TestTableNoAnomalies(t *testing.T) {
	d := model.NewDigest("terraform")
	d.HasChanges = true
	out := renderTable(t, d, Options{})
	if !strings.Contains(out, "No anomalies.") {
		t.Fatalf("missing No anomalies.:\n%s", out)
	}
	if strings.Contains(out, "SEVERITY") {
		t.Fatalf("unexpected anomaly table:\n%s", out)
	}
}

// cellSegments returns the trimmed text of column col (0-based) for every
// table line that has a cell at that column.
func cellSegments(out string, col int) []string {
	var segs []string
	for _, line := range strings.Split(out, "\n") {
		if !strings.HasPrefix(line, "│") || strings.HasPrefix(line, "│ ─") {
			continue
		}
		inner := strings.TrimSuffix(strings.TrimPrefix(line, "│"), "│")
		cells := strings.Split(inner, "│")
		if col < len(cells) {
			segs = append(segs, strings.TrimSpace(cells[col]))
		}
	}
	return segs
}

func TestTableWrapsLongSummary(t *testing.T) {
	summary := strings.Repeat("lorem ipsum dolor sit amet ", 5)[:120]
	if len(summary) != 120 {
		t.Fatalf("summary is %d chars", len(summary))
	}
	words := strings.Fields(summary)

	d := model.NewDigest("terraform")
	d.HasChanges = true
	d.Anomalies = []model.Anomaly{anomaly("A", model.SeverityHigh, "a", summary)}
	out := renderTable(t, d, Options{})

	segs := cellSegments(out, 3)
	if len(segs) < 2 {
		t.Fatalf("expected the summary to wrap:\n%s", out)
	}
	var got []string
	for _, s := range segs[1:] { // skip header
		if w := runewidth.StringWidth(s); w > 36 {
			t.Fatalf("segment %q is %d columns, want <= 36", s, w)
		}
		got = append(got, strings.Fields(s)...)
	}
	if strings.Join(got, " ") != strings.Join(words, " ") {
		t.Fatalf("words lost or reordered:\ngot  %v\nwant %v", got, words)
	}
	if len(segs) < 4 { // header + at least 3 lines for 120 chars at width 36
		t.Fatalf("expected at least 3 summary lines:\n%s", out)
	}
}

func TestTableWrapsByDisplayWidth(t *testing.T) {
	addr := strings.Repeat("資", 30) // 60 display columns
	d := model.NewDigest("terraform")
	d.HasChanges = true
	d.Anomalies = []model.Anomaly{anomaly("A", model.SeverityHigh, addr, "s")}
	out := renderTable(t, d, Options{})

	segs := cellSegments(out, 2)
	joined := ""
	for _, s := range segs[1:] {
		if w := runewidth.StringWidth(s); w > 36 {
			t.Fatalf("segment %q is %d columns, want <= 36", s, w)
		}
		joined += s
	}
	if joined != addr {
		t.Fatalf("address not preserved: %q", joined)
	}

	width := -1
	for _, line := range strings.Split(out, "\n") {
		if !strings.HasPrefix(line, "│") && !strings.HasPrefix(line, "╭") && !strings.HasPrefix(line, "╰") {
			continue
		}
		w := runewidth.StringWidth(line)
		if width < 0 {
			width = w
		} else if w != width {
			t.Fatalf("table line %q is %d columns, want %d:\n%s", line, w, width, out)
		}
	}
}

func TestTableGlossaryRecommendationFallback(t *testing.T) {
	d := model.NewDigest("terraform")
	d.HasChanges = true
	a1 := anomaly("FALLBACK", model.SeverityHigh, "a", "s")
	a1.Recommendation = "anomaly-level advice"
	a2 := anomaly("OWN", model.SeverityLow, "b", "s")
	a2.Recommendation = "should not appear"
	d.Anomalies = []model.Anomaly{a1, a2}
	d.AnomalyGlossary = map[string]model.AnomalyDescriptor{
		"FALLBACK": {Code: "FALLBACK", Title: "Fallback"},
		"OWN":      {Code: "OWN", Title: "Own", Recommendation: "descriptor advice"},
	}
	out := renderTable(t, d, Options{})
	for _, want := range []string{"anomaly-level advice", "descriptor advice", "Anomaly Glossary (2)"} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "should not appear") {
		t.Fatalf("descriptor recommendation must win:\n%s", out)
	}
	if strings.Index(out, "│ FALLBACK") > strings.Index(out, "│ OWN") {
		t.Fatalf("glossary must be ordered by highest severity:\n%s", out)
	}
}

func TestTableNoEscapesWhenColourOff(t *testing.T) {
	setPrintColor(t, true)

	out := renderTable(t, fullDigest(), Options{})
	if n := bytes.Count([]byte(out), []byte("\x1b")); n != 0 {
		t.Fatalf("found %d escape bytes with colour off:\n%q", n, out)
	}
}

func TestTableSeverityColouredWhenOn(t *testing.T) {
	setPrintColor(t, false)
	out := renderTable(t, fullDigest(), Options{Color: true})
	for _, want := range []string{
		"\x1b[1;31mCRITICAL\x1b[0m",
		"\x1b[31mHIGH\x1b[0m",
		"\x1b[1mAnomalies (2)\x1b[0m",
		"\x1b[1mAnomaly Glossary (2)\x1b[0m",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in:\n%q", want, out)
		}
	}
}

func TestTableSanitizesControlCharacters(t *testing.T) {
	d := model.NewDigest("terraform")
	d.HasChanges = true
	d.Anomalies = []model.Anomaly{anomaly("A", model.SeverityHigh, "addr\x1b]0;x\x07", "evil\x1b[2Jtext\r")}
	out := renderTable(t, d, Options{})
	if strings.ContainsAny(out, "\x1b\r\x07") {
		t.Fatalf("control characters leaked:\n%q", out)
	}
	if !strings.Contains(out, "evil\uFFFD[2Jtext\uFFFD") {
		t.Fatalf("expected replacement characters:\n%s", out)
	}

	d.Anomalies = []model.Anomaly{anomaly("A", model.SeverityHigh, "a", "tab\there csi\u009bx first\r\nsecond")}
	out = renderTable(t, d, Options{})
	if strings.ContainsAny(out, "\r\t\u009b") {
		t.Fatalf("control characters leaked:\n%q", out)
	}
	segs := cellSegments(out, 3)
	want := []string{"SUMMARY", "tab here csi\uFFFDx first", "second"}
	if strings.Join(segs, "|") != strings.Join(want, "|") {
		t.Fatalf("summary segments = %q, want %q", segs, want)
	}
}

func TestTableTrimsSummaryAndAddress(t *testing.T) {
	d := model.NewDigest("terraform")
	d.HasChanges = true
	d.Anomalies = []model.Anomaly{anomaly("A", model.SeverityHigh, "  aws_instance.web\n", "Instance will be replaced.\n")}
	out := renderTable(t, d, Options{})
	segs := cellSegments(out, 3)
	want := []string{"SUMMARY", "Instance will be replaced."}
	if strings.Join(segs, "|") != strings.Join(want, "|") {
		t.Fatalf("summary segments = %q, want %q (blank trailing row?):\n%s", segs, want, out)
	}
	if addr := cellSegments(out, 2); len(addr) != 2 || addr[1] != "aws_instance.web" {
		t.Fatalf("address segments = %q", addr)
	}
}

func TestTableEmptyDigest(t *testing.T) {
	for name, d := range map[string]*model.Digest{"nil": nil, "empty": model.NewDigest("")} {
		t.Run(name, func(t *testing.T) {
			out := renderTable(t, d, Options{})
			for _, want := range []string{"anydiff Summary", "NO CHANGES", "No anomalies.", "Details: re-run"} {
				if !strings.Contains(out, want) {
					t.Fatalf("missing %q in:\n%s", want, out)
				}
			}
		})
	}
}

func TestTableTruncationNotice(t *testing.T) {
	d := fullDigest()
	d.Metadata.Truncated = true
	d.Metadata.OmittedCount = 3
	out := renderTable(t, d, Options{})
	want := "Truncated: 3 low-priority item(s) omitted. Re-run with --filter <address> to inspect omitted details.\n"
	if !strings.Contains(out, want) {
		t.Fatalf("missing %q in:\n%s", want, out)
	}
}

func TestRenderWithOptionsTable(t *testing.T) {
	d := fullDigest()
	want, err := Table(d, Options{})
	if err != nil {
		t.Fatal(err)
	}
	got, truncated, err := RenderWithOptions(d, FormatTable, 0, Options{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if truncated {
		t.Fatal("unexpected truncation")
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("RenderWithOptions differs from Table:\n%s\n---\n%s", got, want)
	}

	if _, _, err := RenderWithOptions(d, "yaml", 0, Options{}, nil); err == nil ||
		!strings.Contains(err.Error(), "(supported: "+SupportedFormatsText+")") {
		t.Fatalf("expected unsupported format error, got %v", err)
	}
}

func TestSupportedFormat(t *testing.T) {
	for _, f := range []string{"json", "markdown", "table", "sarif"} {
		if !SupportedFormat(f) {
			t.Fatalf("%q should be supported", f)
		}
	}
	if SupportedFormat("yaml") {
		t.Fatal("yaml should not be supported")
	}
}

func TestTableWrapsGlossaryColumns(t *testing.T) {
	long := strings.Repeat("lorem ipsum dolor sit amet ", 4)
	code := "A_VERY_LONG_ANOMALY_CODE_WITHOUT_SPACES_AT_ALL"
	source := "rules/some/deeply/nested/path/to/a/rule-file.yaml"
	d := model.NewDigest("terraform")
	d.HasChanges = true
	d.Anomalies = []model.Anomaly{anomaly(code, model.SeverityHigh, "a", "s")}
	d.AnomalyGlossary = map[string]model.AnomalyDescriptor{
		code: {Code: code, Title: long, Source: source, Description: long, Recommendation: long},
	}
	out := renderTable(t, d, Options{})
	glossary := out[strings.Index(out, "Anomaly Glossary ("):]

	limits := map[int]int{1: 20, 3: 30, 4: 30} // TITLE, DESCRIPTION, RECOMMENDATION
	for col, limit := range limits {
		segs := cellSegments(glossary, col)
		if len(segs) < 3 {
			t.Fatalf("column %d did not wrap:\n%s", col, glossary)
		}
		for _, s := range segs[1:] {
			if w := runewidth.StringWidth(s); w > limit {
				t.Fatalf("column %d segment %q is %d columns, want <= %d", col, s, w, limit)
			}
		}
	}
	if !strings.Contains(glossary, "│ "+code+" │") || !strings.Contains(glossary, "│ "+source+" │") {
		t.Fatalf("CODE and SOURCE must not wrap:\n%s", glossary)
	}
}

func TestTableStatsOnlyNonZero(t *testing.T) {
	d := model.NewDigest("terraform")
	d.HasChanges = true
	d.Stats = map[string]int{"create": 0, "delete": 1, "import": 3, "update": 0}
	out := renderTable(t, d, Options{})
	header := cellSegments(out, 0)
	if len(header) == 0 || header[0] != "delete" {
		t.Fatalf("stats must start with the first non-zero key:\n%s", out)
	}
	stats := out[:strings.Index(out, "Anomalies (")]
	if !strings.Contains(stats, "│ delete │ import │") || strings.Contains(stats, "create") || strings.Contains(stats, "update") {
		t.Fatalf("stats must show only non-zero keys, sorted:\n%s", out)
	}

	for name, s := range map[string]map[string]int{"all zero": {"create": 0, "update": 0}, "empty": {}} {
		d.Stats = s
		out := renderTable(t, d, Options{})
		if strings.Contains(out[:strings.Index(out, "Anomalies (")], "╭") {
			t.Fatalf("%s: stats table must be omitted:\n%s", name, out)
		}
	}
}

func TestTableBreaksIdentifiersAtSeparators(t *testing.T) {
	addr := "module.legacy.aws_db_instance.imported_replace"
	d := model.NewDigest("terraform")
	d.HasChanges = true
	d.Anomalies = []model.Anomaly{anomaly("A", model.SeverityHigh, addr, "s")}
	out := renderTable(t, d, Options{})
	got := cellSegments(out, 2)[1:]
	want := []string{"module.legacy.aws_db_instance.", "imported_replace"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("address segments = %q, want %q:\n%s", got, want, out)
	}
}

func TestTableHardBreaksWordWithoutSeparators(t *testing.T) {
	addr := strings.Repeat("abcdefghij", 5) // 50 columns, no separators
	d := model.NewDigest("terraform")
	d.HasChanges = true
	d.Anomalies = []model.Anomaly{anomaly("A", model.SeverityHigh, addr, "s")}
	out := renderTable(t, d, Options{})
	got := cellSegments(out, 2)[1:]
	if len(got) != 2 || runewidth.StringWidth(got[0]) != 36 || strings.Join(got, "") != addr {
		t.Fatalf("address segments = %q, want a 36-column hard break of %q", got, addr)
	}
}

// tableBlocks returns each boxed table in out as its lines.
func tableBlocks(out string) [][]string {
	var blocks [][]string
	var cur []string
	for _, line := range strings.Split(out, "\n") {
		switch {
		case strings.HasPrefix(line, "╭"):
			cur = []string{line}
		case cur != nil:
			cur = append(cur, line)
			if strings.HasPrefix(line, "╰") {
				blocks = append(blocks, cur)
				cur = nil
			}
		}
	}
	return blocks
}

func TestTableRowSeparators(t *testing.T) {
	d := fullDigest()
	d.Anomalies = append(d.Anomalies, anomaly("REPLACE", model.SeverityMedium, "aws_instance.api",
		strings.Repeat("a long summary that wraps ", 4)))
	out := renderTable(t, d, Options{})

	blocks := tableBlocks(out)
	if len(blocks) != 3 {
		t.Fatalf("expected stats, anomalies and glossary tables, got %d:\n%s", len(blocks), out)
	}
	// stats: header separator only; anomalies: 3 rows; glossary: 2 rows.
	wantSeparators := []int{1, 3, 2}
	for i, block := range blocks {
		seps := 0
		for _, line := range block {
			if strings.HasPrefix(line, "│ ─") {
				seps++
			}
			if w, w0 := runewidth.StringWidth(line), runewidth.StringWidth(block[0]); w != w0 {
				t.Fatalf("table %d line %q is %d columns, want %d", i, line, w, w0)
			}
		}
		if seps != wantSeparators[i] {
			t.Fatalf("table %d has %d separator lines, want %d:\n%s", i, seps, wantSeparators[i], strings.Join(block, "\n"))
		}
		if last := block[len(block)-2]; strings.HasPrefix(last, "│ ─") {
			t.Fatalf("table %d must not end with a row separator:\n%s", i, strings.Join(block, "\n"))
		}
	}
}

// setPrintColor sets pterm's global colour switch for one test. Tests that
// call it must not run in parallel.
func setPrintColor(t *testing.T, on bool) {
	t.Helper()
	prev := pterm.PrintColor
	pterm.PrintColor = on
	t.Cleanup(func() { pterm.PrintColor = prev })
}

var sgrPattern = regexp.MustCompile("\x1b\\[[0-9;]*m")

func TestTableColourOnlyAddsSGR(t *testing.T) {
	for _, printColor := range []bool{false, true} {
		setPrintColor(t, printColor)
		d := fullDigest()
		d.Anomalies = append(d.Anomalies,
			anomaly("M", model.SeverityMedium, "m", strings.Repeat("wrapped summary text ", 4)),
			anomaly("L", model.SeverityLow, "l", "s"))
		plain := renderTable(t, d, Options{})
		colour := renderTable(t, d, Options{Color: true})
		if plain == colour {
			t.Fatalf("PrintColor=%v: colour output has no SGR", printColor)
		}
		if got := sgrPattern.ReplaceAllString(colour, ""); got != plain {
			t.Fatalf("PrintColor=%v: visible text differs:\n%s\n---\n%s", printColor, got, plain)
		}
		for _, want := range []string{"│ \x1b[33mMEDIUM\x1b[0m   │", "│ \x1b[2mLOW\x1b[0m      │"} {
			if !strings.Contains(colour, want) {
				t.Fatalf("PrintColor=%v: missing %q in:\n%q", printColor, want, colour)
			}
		}
	}
}

func TestTableConcurrentRenders(t *testing.T) {
	d := fullDigest()
	want := map[bool][]byte{}
	for _, c := range []bool{false, true} {
		out, err := Table(d.Clone(), Options{Color: c})
		if err != nil {
			t.Fatal(err)
		}
		want[c] = out
	}

	var wg sync.WaitGroup
	errs := make(chan string, 64)
	for i := 0; i < 32; i++ {
		c := i%2 == 0
		wg.Add(1)
		go func() {
			defer wg.Done()
			out, err := Table(d.Clone(), Options{Color: c})
			if err != nil || !bytes.Equal(out, want[c]) {
				errs <- fmt.Sprintf("color=%v: err=%v, output differs", c, err)
			}
		}()
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Fatal(e)
	}
}

func TestTableSanitizesFormatCharacters(t *testing.T) {
	d := model.NewDigest("terraform")
	d.HasChanges = true
	d.Anomalies = []model.Anomaly{anomaly("A", model.SeverityHigh, "a", "x\u202ey\u200bz\u2066w\u200fv")}
	out := renderTable(t, d, Options{})
	if !strings.Contains(out, "x\uFFFDy\uFFFDz\uFFFDw\uFFFDv") {
		t.Fatalf("format characters must become U+FFFD:\n%q", out)
	}
}

func TestTableUnknownAnalyzerVersion(t *testing.T) {
	d := model.NewDigest("terraform")
	d.Metadata.AnalyzerVersion = ""
	out := renderTable(t, d, Options{})
	if !strings.Contains(out, "Tool unknown · Format unknown · Analyzer unknown\n") {
		t.Fatalf("missing unknown analyzer version:\n%s", out)
	}
}
