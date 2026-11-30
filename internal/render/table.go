package render

import (
	"fmt"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/mattn/go-runewidth"
	"github.com/pterm/pterm"

	"github.com/ardikabs/anydiff/pkg/model"
)

// Fixed wrap widths, in display columns, for the table encoder's long cells.
const (
	wrapWidthSummary      = 36
	wrapWidthAddress      = 36
	wrapWidthGlossaryText = 30 // DESCRIPTION, RECOMMENDATION
	wrapWidthTitle        = 20
	// CODE and SOURCE are never wrapped: codes have no spaces.
)

const (
	tableFooter      = "Details: re-run with -f markdown or -f json for per-change details and evidence."
	tableNoAnomalies = "No anomalies."
)

// severityOrder lists severities from highest to lowest rank.
var severityOrder = []model.Severity{
	model.SeverityCritical,
	model.SeverityHigh,
	model.SeverityMedium,
	model.SeverityLow,
}

// Table renders a Digest as a terminal summary dashboard without a byte budget.
func Table(d *model.Digest, opts Options) ([]byte, error) {
	out, _, err := RenderWithOptions(d, FormatTable, 0, opts)
	return out, err
}

func encodeTableRaw(d *model.Digest, opts Options) ([]byte, error) {
	if d == nil {
		d = model.NewDigest("")
	}
	color := opts.Color
	var b strings.Builder

	adapterLabel := d.Adapter
	if adapterLabel == "" {
		adapterLabel = d.Metadata.Adapter
	}
	if adapterLabel == "" {
		b.WriteString(sgr(color, sgrBold, "anydiff Summary"))
	} else {
		b.WriteString(sgr(color, sgrBold, "anydiff Summary · "+sanitizeLine(adapterLabel)))
	}
	b.WriteString("\n\n")

	writeTableStatus(&b, d, color)
	b.WriteString("\n\n")

	writeTableVersions(&b, d)

	if d.Metadata.Truncated {
		fmt.Fprintf(&b, "\nTruncated: %d low-priority item(s) omitted. Re-run with --filter <address> to inspect omitted details.\n",
			d.Metadata.OmittedCount)
	}

	if tbl, err := tableStats(d.Stats); err != nil {
		return nil, err
	} else if tbl != "" {
		b.WriteByte('\n')
		b.WriteString(tbl)
		b.WriteByte('\n')
	}

	b.WriteByte('\n')
	if err := writeTableAnomalies(&b, d.Anomalies, color); err != nil {
		return nil, err
	}

	if len(d.AnomalyGlossary) > 0 {
		b.WriteByte('\n')
		if err := writeTableGlossary(&b, d.Anomalies, d.AnomalyGlossary, color); err != nil {
			return nil, err
		}
	}

	b.WriteByte('\n')
	b.WriteString(tableFooter)
	b.WriteByte('\n')

	return []byte(trimTrailingSpace(b.String())), nil
}

func writeTableStatus(b *strings.Builder, d *model.Digest, color bool) {
	var highest model.Severity
	for _, a := range d.Anomalies {
		if model.SeverityRank(a.Severity) > model.SeverityRank(highest) {
			highest = a.Severity
		}
	}

	// Green only when there is nothing to look at. Otherwise the badge
	// follows the highest severity; "● NO CHANGES" covers anomalies found
	// without changes (for example Kubernetes snapshot mode).
	badge, code := " ✓ NO CHANGES ", sgrBadgeGrn
	if d.HasChanges || len(d.Anomalies) > 0 {
		badge, code = " ● NO CHANGES ", sgrBadgeYel
		if d.HasChanges {
			badge = " ● CHANGES DETECTED "
		}
		if model.SeverityRank(highest) >= model.SeverityRank(model.SeverityHigh) {
			code = sgrBadgeRed
		}
	}
	b.WriteString(sgr(color, code, badge))
	b.WriteString("  ")

	switch n := len(d.Anomalies); n {
	case 0:
		b.WriteString("no anomalies")
	default:
		noun := "anomalies"
		if n == 1 {
			noun = "anomaly"
		}
		sev := sanitizeLine(string(highest))
		if highest == "" {
			sev = "unknown"
		}
		fmt.Fprintf(b, "%d %s · highest %s", n, noun, sgr(color, severityCode(highest), sev))
	}
}

func writeTableVersions(b *strings.Builder, d *model.Digest) {
	toolVer := ToolLabel(d.Metadata)
	fmtVer := d.Metadata.FormatVersion
	if fmtVer == "" {
		fmtVer = "unknown"
	}
	analyzerVer := d.Metadata.AnalyzerVersion
	if analyzerVer == "" {
		analyzerVer = "unknown"
	}
	line := fmt.Sprintf("Tool %s · Format %s · Analyzer %s", toolVer, fmtVer, analyzerVer)
	if d.Metadata.RedactedFieldsCount > 0 {
		line += fmt.Sprintf(" · Redacted fields %d", d.Metadata.RedactedFieldsCount)
	}
	b.WriteString(sanitizeLine(line))
	b.WriteByte('\n')

	if len(d.Metadata.Extra) > 0 {
		keys := make([]string, 0, len(d.Metadata.Extra))
		for k := range d.Metadata.Extra {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		parts := make([]string, 0, len(keys))
		for _, k := range keys {
			parts = append(parts, k+"="+CompactJSON(d.Metadata.Extra[k]))
		}
		b.WriteString("Context: ")
		b.WriteString(sanitizeLine(strings.Join(parts, ", ")))
		b.WriteByte('\n')
	}

	if line := droppedLine(d.Metadata.Dropped); line != "" {
		b.WriteString(sanitizeLine(line))
		b.WriteByte('\n')
	}
}

// droppedLine summarizes pre_classify hook drops, e.g.
// "Dropped 3 by hook drop-noise" or "Dropped 4 by hooks: a (3), b (1)".
func droppedLine(groups []model.DroppedByHook) string {
	if len(groups) == 0 {
		return ""
	}
	if len(groups) == 1 {
		return fmt.Sprintf("Dropped %d by hook %s", groups[0].Count, groups[0].Hook)
	}
	total := 0
	parts := make([]string, 0, len(groups))
	for _, g := range groups {
		total += g.Count
		parts = append(parts, fmt.Sprintf("%s (%d)", g.Hook, g.Count))
	}
	return fmt.Sprintf("Dropped %d by hooks: %s", total, strings.Join(parts, ", "))
}

// tableStats renders the non-zero stats, sorted by key, or "" when there are none.
func tableStats(stats map[string]int) (string, error) {
	keys := make([]string, 0, len(stats))
	for k, v := range stats {
		if v != 0 {
			keys = append(keys, k)
		}
	}
	if len(keys) == 0 {
		return "", nil
	}
	sort.Strings(keys)

	header := make([]string, len(keys))
	values := make([]string, len(keys))
	for i, k := range keys {
		header[i] = wrapCell(k, 0)
		values[i] = fmt.Sprintf("%d", stats[k])
	}
	return boxedTable([][]string{header, values}, true, false)
}

func writeTableAnomalies(b *strings.Builder, anomalies []model.Anomaly, color bool) error {
	counts := make(map[model.Severity]int, len(severityOrder))
	hasTier := false
	for _, a := range anomalies {
		counts[a.Severity]++
		if a.RiskTier != "" {
			hasTier = true
		}
	}

	b.WriteString(sgr(color, sgrBold, fmt.Sprintf("Anomalies (%d)", len(anomalies))))
	for _, sev := range severityOrder {
		if counts[sev] > 0 {
			b.WriteString(" · ")
			b.WriteString(sgr(color, severityCode(sev), fmt.Sprintf("%d %s", counts[sev], sev)))
		}
	}
	b.WriteByte('\n')

	if len(anomalies) == 0 {
		b.WriteString(tableNoAnomalies)
		b.WriteByte('\n')
		return nil
	}

	header := []string{"SEVERITY", "CODE", "ADDRESS"}
	if hasTier {
		header = append(header, "TIER")
	}
	header = append(header, "SUMMARY")
	rows := [][]string{header}
	for _, a := range anomalies {
		row := []string{
			wrapCell(string(a.Severity), 0),
			wrapCell(a.Code, 0),
			wrapCell(a.Address, wrapWidthAddress),
		}
		if hasTier {
			row = append(row, wrapCell(string(a.RiskTier), 0))
		}
		row = append(row, wrapCell(a.Summary, wrapWidthSummary))
		rows = append(rows, row)
	}

	tbl, err := boxedTable(rows, false, true)
	if err != nil {
		return err
	}
	b.WriteString(colourSeverityCells(tbl, color))
	b.WriteByte('\n')
	return nil
}

func writeTableGlossary(b *strings.Builder, anomalies []model.Anomaly, glossary map[string]model.AnomalyDescriptor, color bool) error {
	fallback := make(map[string]string, len(glossary))
	for _, a := range anomalies {
		rec := strings.TrimSpace(a.Recommendation)
		if _, ok := fallback[a.Code]; !ok && rec != "" {
			fallback[a.Code] = rec
		}
	}

	rows := [][]string{{"CODE", "TITLE", "SOURCE", "DESCRIPTION", "RECOMMENDATION"}}
	for _, code := range glossaryOrder(anomalies, glossary) {
		desc := glossary[code]
		displayCode := desc.Code
		if displayCode == "" {
			displayCode = code
		}
		rec := strings.TrimSpace(desc.Recommendation)
		if rec == "" {
			rec = fallback[code]
		}
		rows = append(rows, []string{
			wrapCell(displayCode, 0),
			wrapCell(strings.TrimSpace(desc.Title), wrapWidthTitle),
			wrapCell(strings.TrimSpace(desc.Source), 0),
			wrapCell(strings.TrimSpace(desc.Description), wrapWidthGlossaryText),
			wrapCell(rec, wrapWidthGlossaryText),
		})
	}

	tbl, err := boxedTable(rows, false, true)
	if err != nil {
		return err
	}
	b.WriteString(sgr(color, sgrBold, fmt.Sprintf("Anomaly Glossary (%d)", len(glossary))))
	b.WriteByte('\n')
	b.WriteString(tbl)
	b.WriteByte('\n')
	return nil
}

// colourSeverityCells colours the severity word in the first cell of each
// anomaly-table row. Colour is applied to the finished table rather than to
// cell text because pterm strips SGR from cells when its global PrintColor is
// false. Only a first cell that is exactly a known severity is coloured, so
// headers, continuation lines and widths are unchanged.
func colourSeverityCells(tbl string, color bool) string {
	if !color {
		return tbl
	}
	const border = "│ "
	lines := strings.Split(tbl, "\n")
	for i, line := range lines {
		rest, ok := strings.CutPrefix(line, border)
		if !ok {
			continue
		}
		end := strings.Index(rest, " │")
		if end < 0 {
			continue
		}
		word := strings.TrimRight(rest[:end], " ")
		code := severityCode(model.Severity(word))
		if code == "" {
			continue
		}
		lines[i] = border + sgr(true, code, word) + rest[len(word):]
	}
	return strings.Join(lines, "\n")
}

// boxedTable renders rows (the first is the header) as a boxed pterm table.
// rowSeparators draws a "─" line between data rows so multi-line rows stay
// distinct.
// Every pterm style is set to an empty style so pterm's global colour state
// never adds escape codes. Cells are plain text: severity colour is added to
// the finished table by colourSeverityCells.
func boxedTable(rows [][]string, rightAlign, rowSeparators bool) (string, error) {
	empty := pterm.NewStyle()
	box := pterm.DefaultBox.WithBoxStyle(empty).WithTextStyle(empty)
	tbl := pterm.DefaultTable.
		WithHasHeader().
		WithBoxed().
		WithHeaderRowSeparator("─").
		WithStyle(empty).
		WithHeaderStyle(empty).
		WithSeparatorStyle(empty).
		WithHeaderRowSeparatorStyle(empty).
		WithRowSeparatorStyle(empty).
		WithBoxPrinter(*box).
		WithData(rows)
	if rightAlign {
		tbl = tbl.WithRightAlignment()
	}
	if rowSeparators {
		tbl = tbl.WithRowSeparator("─")
	}
	out, err := tbl.Srender()
	if err != nil {
		return "", fmt.Errorf("render table: %w", err)
	}
	return out, nil
}

// sanitize replaces C0/C1 control characters, DEL and Unicode format
// characters (bidi overrides, zero-width marks) with U+FFFD so user text
// cannot drive the terminal or disguise itself. Newlines are kept, CRLF becomes LF, and
// tabs become spaces. Invalid UTF-8 also becomes U+FFFD.
func sanitize(s string) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case r == '\n':
			b.WriteRune(r)
		case r == '\t':
			b.WriteByte(' ')
		case r < 0x20, r == 0x7f, r >= 0x80 && r <= 0x9f, unicode.Is(unicode.Cf, r):
			b.WriteRune('�')
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// sanitizeLine sanitizes s for a single output line.
func sanitizeLine(s string) string {
	return strings.ReplaceAll(sanitize(s), "\n", " ")
}

// wrapCell sanitizes and trims s, then word-wraps it to width display
// columns, joining the lines with "\n" (pterm renders these as multi-line
// rows). Trimming after sanitizing drops leading/trailing blank rows while a
// stray control character still shows as U+FFFD. Words wider than width are
// hard-broken. width <= 0 only splits on embedded newlines.
func wrapCell(s string, width int) string {
	paragraphs := strings.Split(strings.TrimSpace(sanitize(s)), "\n")
	lines := make([]string, 0, len(paragraphs))
	for _, p := range paragraphs {
		if width <= 0 {
			lines = append(lines, strings.TrimSpace(p))
			continue
		}
		lines = append(lines, wrapParagraph(p, width)...)
	}
	return strings.Join(lines, "\n")
}

func wrapParagraph(p string, width int) []string {
	words := strings.Fields(p)
	if len(words) == 0 {
		return []string{""}
	}
	var lines []string
	cur, curW := "", 0
	for _, w := range words {
		ww := runewidth.StringWidth(w)
		if cur != "" && curW+1+ww <= width {
			cur += " " + w
			curW += 1 + ww
			continue
		}
		if cur != "" {
			lines = append(lines, cur)
		}
		for ww > width {
			head, rest := splitAtWidth(w, width)
			lines = append(lines, head)
			w = rest
			ww = runewidth.StringWidth(w)
		}
		cur, curW = w, ww
	}
	if cur != "" {
		lines = append(lines, cur)
	}
	return lines
}

// splitAtWidth splits s so the head is at most width display columns and
// holds at least one rune.
// When s is wider than width, the head ends after the last identifier
// separator (. / _ -) that fits, and is hard-broken only when none fits.
func splitAtWidth(s string, width int) (string, string) {
	w, lastSep := 0, -1
	for i, r := range s {
		rw := runewidth.RuneWidth(r)
		if w+rw > width && i > 0 {
			if lastSep > 0 {
				return s[:lastSep], s[lastSep:]
			}
			return s[:i], s[i:]
		}
		w += rw
		if strings.ContainsRune("./_-", r) {
			lastSep = i + utf8.RuneLen(r)
		}
	}
	return s, ""
}

// trimTrailingSpace removes trailing spaces and tabs from every line and
// ensures the text ends with exactly one newline.
func trimTrailingSpace(s string) string {
	lines := strings.Split(s, "\n")
	for i, l := range lines {
		lines[i] = strings.TrimRight(l, " \t")
	}
	return strings.TrimRight(strings.Join(lines, "\n"), "\n") + "\n"
}
