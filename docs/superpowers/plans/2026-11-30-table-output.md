# Table Output Format Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add a `table` output format: a terminal summary dashboard built with pterm, with an optional colour mode that the caller turns on.

**Architecture:** A new encoder `internal/render/table.go` sits beside the JSON and Markdown encoders. It goes through the same budget framework, so each adapter's `TrimForBudget` works unchanged. Colour is a render option threaded from the CLI and SDK through `pipeline.Options`. The encoder builds every pterm table with all styles empty, so pterm's global colour state never leaks into the output. Colour comes only from anydiff's own SGR helper.

**Tech Stack:** Go 1.26, `github.com/pterm/pterm` v0.12.84, `golang.org/x/term` (a direct dependency for TTY detection), urfave/cli/v3.

**Spec:** `docs/superpowers/specs/2026-11-30-table-output-design.md`

## Global Constraints

- The format name is `table`. Accepted formats are `json`, `markdown`, and `table`. Every "unsupported format" error lists `(supported: json, markdown, table)`.
- With colour off, the output contains zero `\x1b` bytes, even when `pterm.PrintColor == true`. Never call `pterm.DisableStyling`, `pterm.EnableStyling`, `pterm.DisableColor`, or `pterm.EnableColor`, and never assign `pterm.PrintColor` outside tests.
- No line of table output ends in whitespace. The output ends with exactly one `\n`.
- Wrap widths in display columns: SUMMARY, DESCRIPTION, and RECOMMENDATION 48; ADDRESS 40; TITLE 28. Wrap at word boundaries and hard-break a single word longer than the width. Never truncate.
- Badge text: ` ● CHANGES DETECTED ` or ` ✓ NO CHANGES `. The verdict is `N anomalies · highest <SEV>`, `1 anomaly · highest <SEV>`, or `no anomalies`. Badge and verdict are separated by three spaces.
- Badge colour: bold black on red when changes exist and the highest severity is HIGH or CRITICAL; bold black on yellow when changes exist otherwise; bold black on green when there are no changes.
- Severity colours: CRITICAL bold red (`1;31`), HIGH red (`31`), MEDIUM yellow (`33`), LOW dim (`2`). Badge backgrounds: red `1;30;41`, yellow `1;30;43`, green `1;30;42`. Headings bold (`1`). Reset `0`.
- Footer: `Details: re-run with -f markdown or -f json for per-change details and evidence.`
- Truncation line: `Truncated: N low-priority item(s) omitted. Re-run with --filter <address> to inspect omitted details.`
- CLI colour is on only when all of these hold: the format is `table`, stdout is a terminal, the env var `NO_COLOR` is unset or empty, and `--no-color` is not passed.
- `anydiff.Render`'s public signature is unchanged. It always renders without colour.
- Commits end with `Co-Authored-By: Claude Sonnet 5.5 <noreply@anthropic.com>`.

## Review Focus

1. **Control characters in user-supplied text.** A rule `summary`, title, or address can contain ESC, `\r`, or other control characters. They must not reach the terminal: the encoder replaces every C0/C1 control except `\n` (and `\t`, which becomes a space) with `�`, before wrapping. Newlines inside text become wrap breaks. *Test:* Task 1, `TestTableSanitizesControlCharacters`.
2. **Wide and multibyte text.** CJK or emoji in addresses and summaries must wrap by display width, not bytes, and columns must stay aligned. Use `github.com/mattn/go-runewidth`, which pterm already pulls in. *Test:* Task 1, `TestTableWrapsByDisplayWidth`.
3. **Nil or empty digest.** `Table` on a nil digest, or one with no stats, anomalies, or glossary, must render the header, badge, `No anomalies.`, and footer without panicking. *Test:* Task 1, `TestTableEmptyDigest`.
4. **A budget smaller than the header.** With a small `max_output_bytes`, the output still renders, `truncated` is true, and the truncation line appears. *Test:* Task 3, the budget test.
5. **`NO_COLOR` set but empty.** An empty value must not disable colour, per the no-color.org convention. *Test:* Task 2, `TestColorDecision`.

---

### Task 1: Table encoder in `internal/render`

**Files:**
- Create: `internal/render/table.go`, `internal/render/ansi.go`, `internal/render/table_test.go`
- Modify: `internal/render/budget.go` (the format switch and the new options entry point), `go.mod`, `go.sum`

**Interfaces:**
- Produces:
  - `type Options struct { Color bool }` in package `render`.
  - `func Table(d *model.Digest, opts Options) ([]byte, error)`, which renders without a budget.
  - `func RenderWithOptions(d *model.Digest, format string, maxOutputBytes int, opts Options, adapters ...Adapter) ([]byte, bool, error)`.
  - The existing `RenderWithBudget(d, format, max, adapters...)` becomes a call to `RenderWithOptions(..., Options{}, ...)`.
  - `const FormatTable = "table"`, `func SupportedFormat(format string) bool` (true for `json`, `markdown`, `table`), and `const SupportedFormatsText = "json, markdown, table"`.
- Consumes: `model.Digest`, `model.SeverityRank`, and `FormatSortedMap`, the existing helpers from `markdown.go`. Reuse the glossary ordering by extracting it from `writeMarkdownGlossary` into `glossaryOrder(anomalies, glossary) []string` and calling that from both encoders.

- [ ] **Step 1: Add the dependency.** Run `go get github.com/pterm/pterm@v0.12.84`.

- [ ] **Step 2: Write the failing tests in `internal/render/table_test.go`.** Build digests with `model.NewDigest("terraform")`, then set `HasChanges`, `Stats`, `Anomalies`, and `AnomalyGlossary`. Every test also asserts that no line has trailing whitespace and that the output ends with a single `\n`.
  - `TestTableSectionsInOrder`: the indexes of `anydiff Summary · terraform`, `● CHANGES DETECTED`, `Tool `, `Anomalies (`, `Anomaly Glossary (`, and `Details: re-run` are strictly increasing.
  - `TestTableStatusBadge`, table-driven:
    - changes with 4 anomalies, highest CRITICAL, gives `● CHANGES DETECTED   4 anomalies · highest CRITICAL`;
    - changes with no anomalies gives `● CHANGES DETECTED   no anomalies`;
    - no changes gives `✓ NO CHANGES   no anomalies`;
    - one LOW anomaly gives `1 anomaly · highest LOW`.
  - `TestTableBadgeColourFollowsSeverity`, with `Options{Color: true}`:
    - a HIGH anomaly gives `\x1b[1;30;41m ● CHANGES DETECTED \x1b[0m`;
    - a MEDIUM anomaly gives `\x1b[1;30;43m`;
    - no changes gives `\x1b[1;30;42m ✓ NO CHANGES \x1b[0m`.
  - `TestTableAnomalyHeadingCounts`: 1 CRITICAL, 2 HIGH, and 1 MEDIUM give `Anomalies (4) · 1 CRITICAL · 2 HIGH · 1 MEDIUM`. Severities with zero findings don't appear.
  - `TestTableTierColumnOnlyWhenPresent`: the header contains `TIER` only when some anomaly has a `RiskTier`.
  - `TestTableNoAnomalies`: the output contains `No anomalies.` and does not contain `SEVERITY`.
  - `TestTableWrapsLongSummary`: a 120-character summary of short words is split across rows, no cell segment is longer than 48 display columns, and every word still appears in order.
  - `TestTableWrapsByDisplayWidth`: an address of 30 CJK characters (60 columns) wraps into segments of at most 40 columns, and every table line has the same display width.
  - `TestTableGlossaryRecommendationFallback`: a descriptor without `Recommendation` shows the first matching anomaly's recommendation; a descriptor with one shows its own.
  - `TestTableNoEscapesWhenColourOff`: set `pterm.PrintColor = true` (restored with `t.Cleanup`), render with `Options{}`, and assert that `bytes.Count(out, []byte("\x1b")) == 0`.
  - `TestTableSeverityColouredWhenOn`: the output contains `\x1b[1;31mCRITICAL\x1b[0m`.
  - `TestTableSanitizesControlCharacters`: a summary of `"evil\x1b[2Jtext\r"` renders with no `\x1b` (colour off) and no `\r`.
  - `TestTableEmptyDigest`: `Table(nil, Options{})` and an empty digest both succeed and contain `NO CHANGES` and `No anomalies.`.
  - `TestTableTruncationNotice`: `Metadata.Truncated=true` with `OmittedCount=3` gives the truncation line with `3`.
  - `TestRenderWithOptionsTable`: `RenderWithOptions(d, "table", 0, Options{}, nil)` equals `Table(d, Options{})`, and an unknown format errors.

- [ ] **Step 3: Run them.** Run `go test ./internal/render/ -run 'Table|RenderWithOptions' -count=1`. Expect FAIL (undefined: `Table`).

- [ ] **Step 4: Implement `ansi.go`.** Write an unexported `sgr(on bool, code, text string) string` that returns `text` unchanged when `on` is false, and otherwise `"\x1b[" + code + "m" + text + "\x1b[0m"`. Add named constants for the codes in Global Constraints, plus `severityCode(model.Severity) string`.

- [ ] **Step 5: Implement `table.go`.**
  - `Table` and `encodeTableRaw(d, opts)` write, in order, the sections from the spec's Layout section.
  - Build every table with one helper, `boxedTable(rows [][]string, rightAlign bool) string`. It uses `pterm.DefaultTable.WithHasHeader().WithBoxed().WithHeaderRowSeparator("─")` and sets **every** style to `pterm.NewStyle()`: Style, HeaderStyle, SeparatorStyle, HeaderRowSeparatorStyle, RowSeparatorStyle, and the box printer via `pterm.DefaultBox.WithBoxStyle(empty).WithTextStyle(empty)`.
  - Use `RightAlignment` for the stats table.
  - Multi-line cells: join wrapped segments with `\n`. If pterm v0.12.84 does not render `\n` in a cell as extra lines, expand the row into continuation rows instead (blank cells in the other columns) and say so in the report.
  - Sanitize all user text before wrapping (Review Focus 1). Wrap by `runewidth.StringWidth`.
  - Finally, trim trailing whitespace from every line, and make the output end with one `\n`.
  - In `budget.go`, add `case FormatTable:` to `RenderWithOptions`, using `encodeTableRaw` with `opts`.

- [ ] **Step 6: Run the package tests.** Run `go test ./internal/render/ -count=1`. Expect PASS, including the existing JSON and Markdown tests.

- [ ] **Step 7: Lint and commit.** Run `make lint` (expect 0 issues), then `git add go.mod go.sum internal/render && git commit -m "feat(render): add table summary format built on pterm"`.

### Task 2: Wire `table` and colour through the pipeline, SDK, and CLI

**Files:**
- Modify: `internal/pipeline/pipeline.go`, `internal/pipeline/stages_core.go`, `internal/pipeline/stages_hooks.go`, `pkg/anydiff/options.go`, `pkg/anydiff/anydiff.go`, `cmd/anydiff/main.go`, `go.mod`
- Test: `internal/pipeline/*_test.go` (wherever format validation is tested now), `pkg/anydiff/anydiff_test.go`, `cmd/anydiff/main_test.go` (or the existing CLI test file)

**Interfaces:**
- Consumes (Task 1): `render.Options`, `render.RenderWithOptions`, `render.SupportedFormat`, `render.SupportedFormatsText`, `render.FormatTable`.
- Produces:
  - `pipeline.Options.Color bool` and `pipeline.State.Color bool`. RenderStage calls `render.RenderWithOptions(s.Digest, format, s.MaxOutputBytes, render.Options{Color: s.Color}, renderAdapter)`.
  - `anydiff.FormatTable Format = "table"` and `func WithColor(enabled bool) Option`, which sets `options.color` and passes it as `pipeline.Options.Color`.
  - In `cmd/anydiff`, `func colorEnabled(format string, noColor bool, stdoutIsTTY bool, getenv func(string) string) bool`.

- [ ] **Step 1: Write the failing tests.**
  - Pipeline: `Execute` with `Format: "table"` succeeds and its output contains `anydiff Summary`. An unsupported format's error contains `(supported: json, markdown, table)`. A pre_render expr or Go hook that sets the format to `table` makes the output a table.
  - SDK: `TestDigestTableFormat`: `Digest(ctx, ModeTerraform, WithInputPath("../../testdata/terraform/import_and_forget.json"), WithFormat(FormatTable))` contains `CHANGES DETECTED` and has no `\x1b`. With `WithColor(true)` added, the output contains `\x1b[`. `Render(d, FormatTable, 0)` succeeds with no `\x1b`.
  - CLI: `TestColorDecision`, table-driven, with all cases going through `colorEnabled`:
    - table, TTY, `NO_COLOR` unset gives true;
    - table, TTY, `NO_COLOR=1` gives false;
    - table, TTY, `NO_COLOR=""` gives true;
    - table, TTY, `--no-color` gives false;
    - table, not a TTY gives false;
    - markdown, TTY gives false.
  - CLI run: `tf -f table --no-color -i <fixture>` exits 0 with no `\x1b`.

- [ ] **Step 2: Run them.** Run `go test ./internal/pipeline/ ./pkg/anydiff/ ./cmd/anydiff/ -count=1`. Expect FAIL.

- [ ] **Step 3: Implement.**
  - Replace the three hard-coded `json`/`markdown` checks (`pipeline.go:202`, `stages_hooks.go:176`, `anydiff.go:175`) with `render.SupportedFormat`. The `pkg/anydiff` check normalizes, then calls it.
  - Update the error texts to use `render.SupportedFormatsText`.
  - Thread `Color` from `Options` to `State` to RenderStage.
  - SDK: add `FormatTable` and `WithColor` with doc comments. The `WithColor` comment says it only affects `FormatTable` and defaults to false. Update the `WithFormat` comment to list `FormatTable`.
  - CLI: change the `--format` usage to `Output format: json, markdown, or table`. Add `&cli.BoolFlag{Name: "no-color", Usage: "Disable colour in table output (also honours NO_COLOR)"}`. In the run function, call `anydiff.WithColor(colorEnabled(cmd.String("format"), cmd.Bool("no-color"), isTTY(stdout), os.Getenv))`. `isTTY(w io.Writer) bool` returns `term.IsTerminal(int(f.Fd()))` when `w` is an `*os.File`, and false otherwise. Make `golang.org/x/term` a direct requirement in `go.mod` (`go mod tidy`).

- [ ] **Step 4: Run everything.** Run `go test ./... -count=1` (expect PASS), then `make lint` (expect 0 issues).

- [ ] **Step 5: Commit.** Run `git commit -am "feat: add table output format with caller-controlled colour"`.

### Task 3: Goldens, budget check, and docs

**Files:**
- Modify: `internal/adapters/{terraform,kubernetes,repo}/golden_test.go`, `testdata/*/golden/*.golden.table` (new), `README.md`, `docs/anydiff/{references,user-guide,sdk,getting-started}.md`
- Test: the golden tests above, plus a budget test in `internal/render/table_test.go` or the terraform budget tests

**Interfaces:**
- Consumes: `render.Table(digest, render.Options{})` (Task 1), `--no-color` and `anydiff.WithColor` (Task 2).

- [ ] **Step 1: Extend each adapter's golden test.**
  - Each fixture also renders `render.Table(digest, render.Options{})` twice. Assert the two outputs are byte-identical.
  - Compare against `<base>.golden.table`, written when `-update` is set.
  - Generate the files with `make update-golden` and inspect a few by eye. Each should have the badge, stats, anomalies and glossary, and no trailing whitespace.

- [ ] **Step 2: Add the budget test.** Write `TestTableBudgetTrims`: use the terraform adapter and a large fixture digest. `RenderWithOptions(d, "table", 600, Options{}, terraform.Adapter{})` returns `truncated == true`, and the output contains `Truncated:`. Put the test where the terraform adapter is importable without a cycle, for example `internal/adapters/terraform`.

- [ ] **Step 3: Run the tests.** Run `go test ./... -count=1` (expect PASS) and `make test-golden` (expect PASS).

- [ ] **Step 4: Update the docs.**
  - **`references.md`:** the `--format` row lists `table`, and there is a new `--no-color` row stating the colour rules (TTY only, `NO_COLOR`, `--no-color`).
  - **`user-guide.md`:**
    - Add a "Table view" section with a plain example copied from a real golden table output.
    - State that colour turns on in a terminal, and that the table shows a summary only: use `-f markdown` or `-f json` for per-change details.
  - **`sdk.md`:** Output Options lists `FormatTable` and `WithColor(true)`, and notes that `Render` is always plain.
  - **`getting-started.md`:** one example, `terraform show -json tfplan | anydiff tf -f table`.
  - **`README.md`:** the format list includes `table`.
  - Every mention says "json, markdown, or table".

- [ ] **Step 5: Lint and commit.** Run `make lint` (expect 0 issues), then `git add -A testdata internal/adapters README.md docs/anydiff && git commit -m "docs: document table output; add table goldens"`.
