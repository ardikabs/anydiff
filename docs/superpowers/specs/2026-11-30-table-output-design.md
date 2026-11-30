# Table Output Format — Design

**Date:** 2026-11-30
**Status:** Approved approach (summary dashboard, caller-controlled colour); this doc pending review

## Intent

Users asked whether anydiff can show its results as a table. Today there are two formats: JSON for agents and tools, and Markdown for PR comments. Neither reads well in a terminal. This adds a third format, `table`, built with `github.com/pterm/pterm`. It gives a quick, readable summary in a terminal and follows the Markdown report's order: header and stats first, then anomalies, then the anomaly glossary.

## Goals

- `-f table` / `--format table` on `tf`, `k8s`, `repo`; `anydiff.FormatTable` in the SDK; `table` accepted by the `pre_render` hook's format switch.
- A dashboard that is easy to scan: header, stats, anomalies, glossary.
- Optional colour that the caller controls. The renderer itself stays deterministic.

## Non-goals

- Per-adapter change details (replacements, removals, drift, …) as tables. That is option B, deferred. `table` shows no change sections, and the docs point to Markdown/JSON for details.
- Interactive or paged terminal UI.
- Fitting tables to the terminal width. Widths are fixed, so output does not depend on where it runs.

## Anti-goals

- Output that changes with the environment when colour is off. The same digest must always produce the same bytes (goldens, hooks, SDK).
- Changing `pterm`'s global state (`pterm.PrintColor`, `DisableStyling`). Concurrent SDK renders must not race.

## Approaches considered

- **A. Caller decides colour (chosen).** The renderer is plain by default, and colour is a render option. The CLI turns it on for a TTY unless `NO_COLOR` is set or `--no-color` is passed. The SDK uses `WithColor(true)`.
- **B. Never colour.** Simplest, but it wastes most of what `pterm` adds over `text/tabwriter`.
- **C. Let `pterm` decide from the terminal.** Rejected: it is non-deterministic, and the spike showed `pterm` colours even piped output by default.

## Spike findings (pterm v0.12.84)

- Every `pterm` style is a global-aware `*Style`. Setting **all** of them to `pterm.NewStyle()`, both the table's (`Style`, `HeaderStyle`, `SeparatorStyle`, `HeaderRowSeparatorStyle`, `RowSeparatorStyle`) and the box printer's (`BoxStyle`, `TextStyle`), gives output with zero escape bytes even when `pterm.PrintColor == true`.
- ANSI codes embedded in cell text are passed through, and column widths ignore them, so alignment stays correct.
- Rows carry trailing padding spaces. The renderer trims trailing whitespace per line.

## Layout

```
anydiff Summary · terraform

 ● CHANGES DETECTED   4 anomalies · highest CRITICAL

Tool 1.10.2 · Format 1.2 · Analyzer 0.1.0 · Redacted fields 2
Context: env="prod"

╭──────────────────────────────────────────────────────────────╮
│ create │ delete │ forget │ import │ replace │ update         │
│ ──────────────────────────────────────────────────────────── │
│      0 │      1 │      1 │      3 │       3 │      0         │
╰──────────────────────────────────────────────────────────────╯

Anomalies (4) · 1 CRITICAL · 2 HIGH · 1 MEDIUM
╭──────────┬─────────────────────────────┬──────────────────┬─────────────────────────╮
│ SEVERITY │ CODE                        │ ADDRESS          │ SUMMARY                 │
│ ... (wrapped multi-line cells)                                                     │
╰─────────────────────────────────────────────────────────────────────────────────────╯

Anomaly Glossary (3)
╭───────────────┬────────────┬─────────┬──────────────────────┬────────────────────────╮
│ CODE          │ TITLE      │ SOURCE  │ DESCRIPTION          │ RECOMMENDATION         │
╰──────────────────────────────────────────────────────────────────────────────────────╯
```

(The sketch shows structure; exact borders are whatever `pterm`'s boxed table draws.)

- **Status badge.** This is the focal line, on its own with a blank line before and after. It has two parts:
  - **The badge:** ` ● CHANGES DETECTED ` or ` ✓ NO CHANGES `, in upper case.
  - **The verdict:** when there are anomalies, `N anomalies · highest <SEVERITY>`; when there are none, `no anomalies`. One anomaly reads `1 anomaly`.
  Without colour, the symbol, upper case and spacing make the line stand out. With colour, the badge becomes a filled block (see Colour).
- **Header lines.** The title with the adapter goes above the badge. Below it: a versions line that includes `Redacted fields N` only when N > 0. `Context:` only when `metadata.extra` is set. Values reuse Markdown's fallbacks (`unknown` for empty tool/format versions).
- **Truncation notice.** When `metadata.truncated` is set: `Truncated: N low-priority item(s) omitted. Re-run with --filter <address> to inspect omitted details.`
- **Stats.** One boxed table with the keys sorted as headers (same order as Markdown) and the counts right-aligned. Omitted when stats is empty.
- **Anomalies.** The heading carries the total and per-severity counts in rank order (CRITICAL, HIGH, MEDIUM, LOW), listing only severities that are present. Columns: `SEVERITY`, `CODE`, `ADDRESS`, `SUMMARY`. A `TIER` column appears only when at least one anomaly has a risk tier. Row order is the digest order, which is already sorted. When there are none, show `No anomalies.` instead of a table.
- **Glossary.** Shown when the glossary is non-empty, ordered as in Markdown (highest triggered severity, then code). Columns: `CODE`, `TITLE`, `SOURCE`, `DESCRIPTION`, `RECOMMENDATION`. `RECOMMENDATION` uses the descriptor's recommendation, falling back to the first anomaly's recommendation for that code. Per-anomaly recommendations and evidence are not shown; the footer points to Markdown/JSON.
- **Footer.** One line: `Details: re-run with -f markdown or -f json for per-change details and evidence.`
- **Cell wrapping.** Long text is word-wrapped (not truncated) at fixed per-column widths: SUMMARY/DESCRIPTION/RECOMMENDATION 48, ADDRESS 40, TITLE 28. Cells become multi-line rows. A single word longer than the width is hard-broken.

## Colour

Colour applies only when the caller enables it, and only for `table`. JSON and Markdown never change.

- Severity cells and the severity counts in the heading: CRITICAL bold red, HIGH red, MEDIUM yellow, LOW dim.
- Section headings bold.
- **Status badge:** bold black text on a filled background. Yellow means changes with no anomaly at HIGH or above. Red means changes with a HIGH or CRITICAL anomaly. Green means no changes. The `highest <SEVERITY>` word in the verdict uses that severity's colour.
- Borders stay unstyled.
- ANSI codes are written by anydiff's own small helper (a fixed SGR table), not by `pterm`'s styles.

**Switches**

- **CLI:** colour is on when `--format table`, stdout is a terminal (`golang.org/x/term.IsTerminal`; `x/term` is already a `pterm` dependency), `NO_COLOR` is unset or empty, and `--no-color` is not passed. `--no-color` is a new boolean flag on all three subcommands.
- **SDK:** `anydiff.WithColor(bool)`, default false. `anydiff.Render` stays plain.
- **Pipeline:** `pipeline.Options.Color bool` is threaded to the render stage.

## Byte budget

`--max-output-bytes` works for `table` the same way it does for Markdown: the adapter's `TrimForBudget` re-encodes with the table encoder. When colour is on, escape bytes count toward the budget. That can trim slightly earlier, which is acceptable: colour is only on in an interactive terminal, where a budget is rarely set.

## Plumbing

- `internal/render`: add `encodeTableRaw(d, color)` in a new `table.go` and a `"table"` case in `RenderWithBudget`. Pass colour through a render options value; the current signature only takes `format`.
- Format validation in `internal/pipeline/pipeline.go`, `internal/pipeline/stages_hooks.go` (pre_render format switch), and `pkg/anydiff/anydiff.go` (`normalizeFormat`) accepts `table`, and the error messages list `json, markdown, table`.
- The `pkg/anydiff` options: `FormatTable Format = "table"`, `WithColor`.
- `cmd/anydiff`: update the `--format` usage text and add `--no-color` and the TTY / `NO_COLOR` decision.
- `go.mod`: add `github.com/pterm/pterm`, pinned to the latest release.

## Testing

- Unit tests in `internal/render/table_test.go`:
  - section presence and order;
  - the status badge and verdict text for: changes with anomalies, changes without anomalies, no changes, and a single anomaly;
  - the badge background follows the highest severity when colour is on;
  - `No anomalies.`;
  - the TIER column only when a tier is present;
  - wrapping at the fixed widths;
  - glossary recommendation fallback;
  - zero `\x1b` bytes when colour is off, even with `pterm.PrintColor = true`;
  - colour codes present on severity cells when colour is on;
  - no trailing whitespace on any line.
- Golden: plain `table` output per adapter alongside the existing JSON/Markdown goldens, plus the determinism check.
- Budget: a `table` render with a small `max_output_bytes` sets `truncated` and shows the notice.
- CLI: `--no-color` and the non-TTY case produce no escape codes (the test runs without a TTY).

## Docs

- `references.md`: `--format table` and `--no-color`.
- `user-guide.md`: a short "Table view" section with an example and the colour rules.
- `sdk.md`: `FormatTable` and `WithColor`.
- `README.md`: the format list.

## Left to the builder

- Exact `pterm` option calls and how to keep table construction in one helper.
- The SGR constant names.
- How the render options value is shaped internally, as long as `anydiff.Render`'s public signature is unchanged.
