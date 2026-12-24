# SARIF Output & Consistent Anomaly Codes Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add a spec-conformant SARIF 2.1.0 output format (`--format sarif`) and rename the 11 Terraform built-in anomaly codes to `TF_…` so anomaly codes can be used as-is as SARIF rule IDs.

**Architecture:** A new encoder `internal/render/sarif.go` maps `*model.Digest` to a SARIF log, wired into `render.RenderWithOptions` like `table` (no output budget). Code renames change constant values in `pkg/model/terraform.go`; a legacy-code map keeps old codes working in `pipeline.ApplyAnomalyPolicy` and feeds SARIF `deprecatedIds`.

**Tech Stack:** Go 1.26, `encoding/json`, test-only `github.com/santhosh-tekuri/jsonschema/v6`, vendored OASIS SARIF 2.1.0 schema.

**Spec:** `docs/superpowers/specs/2026-12-24-sarif-output-design.md` — read it; its "SARIF mapping" section is normative for Task 2.

## Global Constraints

- Branch: `feat/sarif-output` (already checked out). Do not push.
- SARIF `version` is exactly `"2.1.0"`; `$schema` is exactly `"https://json.schemastore.org/sarif-2.1.0.json"`.
- `tool.driver.name` is `"anydiff"`, `informationUri` is `"https://github.com/ardikabs/anydiff"`.
- Rule `id` = anomaly code as-is. No prefixing like `tf:`.
- Level map: CRITICAL/HIGH → `error`, MEDIUM → `warning`, LOW → `note`.
- `security-severity` (string): CRITICAL `"9.5"`, HIGH `"8.0"`, MEDIUM `"5.5"`, LOW `"2.0"`.
- Output deterministic; HTML escaping disabled (same as `encodeJSONRaw`).
- The jsonschema library is imported only from `_test.go` files.
- Commit messages end with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`. Conventional-commit style (`feat:`, `feat!:`, `docs:`, `test:`).
- After each task: `go build ./... && go vet ./... && go test ./...` must pass.

## Review Focus

- A repo anomaly whose `Address` is a component name, not a file (`REPO_VERSION_DRIFT` → `go`), must produce a logical location, never a fake `artifactLocation` — test in Task 2.
- An anomaly code with no glossary entry (e.g. a hook-added code) must still get a rule so `ruleIndex` resolves — test in Task 2.
- A config that lists both `FAILED_CHECK` and `TF_FAILED_CHECK` in `severity_overrides` with different severities: the new code wins — test in Task 1.
- A digest with zero anomalies must still yield a schema-valid log (`results: []`, `rules: []`) — test in Task 2.
- Summaries containing `<`, `>` or `&` (Kubernetes/IAM text) must render unescaped and stay deterministic — test in Task 2.

---

### Task 1: Rename Terraform built-in codes to `TF_…` with legacy aliases

**Files:**
- Modify: `pkg/model/terraform.go:12-22` (constant values), add legacy map + helper (same file).
- Modify: `internal/pipeline/policy.go` (`ApplyAnomalyPolicy`).
- Modify: every test/golden/doc containing an old literal code (find with the grep in Step 6).
- Test: `pkg/model/terraform_test.go`, `internal/pipeline/pipeline_test.go`.

**Interfaces:**
- Produces: `model.LegacyAnomalyCodes map[string]string` (new code → old code, 11 entries); `func model.LegacyCodeFor(code string) (string, bool)` (input is upper-cased/trimmed before lookup).

- [ ] **Step 1: Write failing tests**
  - `TestLegacyCodeFor` in `pkg/model/terraform_test.go`: `LegacyCodeFor("TF_OUT_OF_BAND_DRIFT")` → `("OUT_OF_BAND_DRIFT", true)`; `LegacyCodeFor(" tf_failed_check ")` → `("FAILED_CHECK", true)`; `LegacyCodeFor("K8S_UNPINNED_IMAGE")` → `("", false)`; `len(LegacyAnomalyCodes) == 11`; and `model.AnomalyOutOfBandDrift == "TF_OUT_OF_BAND_DRIFT"`.
  - `TestApplyAnomalyPolicyLegacyCodes` in `internal/pipeline/pipeline_test.go` (table test, digest anomalies with code `TF_FAILED_CHECK` sev HIGH):
    - `DisabledAnomalies{"FAILED_CHECK": true}` → anomaly removed.
    - `SeverityOverrides{"FAILED_CHECK": LOW}` → severity LOW.
    - `SeverityOverrides{"FAILED_CHECK": LOW, "TF_FAILED_CHECK": CRITICAL}` → CRITICAL (new code wins).
    - `DisabledAnomalies{"TF_FAILED_CHECK": true}` → removed.
- [ ] **Step 2: Run** `go test ./pkg/model/ ./internal/pipeline/ -run 'Legacy' -v` — expect FAIL (undefined `LegacyCodeFor`).
- [ ] **Step 3: Implement** — change the 11 constant values per the spec's rename table; add `LegacyAnomalyCodes` and `LegacyCodeFor`. In `ApplyAnomalyPolicy`, compute `legacy, hasLegacy := model.LegacyCodeFor(normCode)`; disabled if `cfg.DisabledAnomalies[normCode] || (hasLegacy && cfg.DisabledAnomalies[legacy])`; override uses the new-code entry if present, else the legacy entry.
- [ ] **Step 4: Run** the Step 2 command — expect PASS.
- [ ] **Step 5: Regenerate goldens** — `make update-golden`, then inspect `git diff --stat testdata/` (only terraform goldens should change, and only code strings).
- [ ] **Step 6: Replace remaining old literals** — `grep -rnwE 'COUNT_INDEX_SHIFT|INCOMPLETE_REPETITION_MIGRATION|DESTRUCTIVE_STATEFUL_CHANGE|STANDALONE_NEW_RESOURCE|STANDALONE_RESOURCE_CHANGE|POSSIBLE_MISSING_MOVED_BLOCK|MOVED_WITH_MUTATION|UNKNOWN_REPLACE_TRIGGER|OUT_OF_BAND_DRIFT|BREAKING_OUTPUT_CHANGE|FAILED_CHECK' --exclude-dir=.git .` and update every hit to the `TF_` form, **except** the old-name column in `pkg/model/terraform.go`'s legacy map, the legacy test cases, and `docs/superpowers/`. This includes `internal/adapters/terraform/extras.go`, Go tests, `README.md`, `docs/anydiff/*.md`, `rules/`, `.agents/skills/`. (`-w` prevents matching inside `TF_…`.) Note: Terraform JSON field values such as `delete_because_count_index` are not codes — leave them.
- [ ] **Step 7: Verify** — `go build ./... && go vet ./... && go test ./...` PASS; re-run the Step 6 grep and confirm only the allowed exceptions remain.
- [ ] **Step 8: Commit**

```bash
git add -A
git commit -m "feat!: prefix Terraform built-in anomaly codes with TF_

Old codes remain accepted in anomalies.disabled and severity_overrides.
BREAKING CHANGE: Terraform anomaly codes in output are now TF_-prefixed.

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
```

---

### Task 2: SARIF encoder in `internal/render`

**Files:**
- Create: `internal/render/sarif.go`, `internal/render/sarif_test.go`, `testdata/sarif/sarif-schema-2.1.0.json`.
- Modify: `internal/render/budget.go` (format constant, `SupportedFormatsText`, `SupportedFormat`, `RenderWithOptions` case), `go.mod`/`go.sum`.
- Modify: existing tests asserting `"json, markdown, table"` (`internal/render/table_test.go` `TestSupportedFormat` etc.).

**Interfaces:**
- Consumes: `model.LegacyCodeFor` (Task 1); `model.RepoChangesFromDigest(d) *RepoChanges`.
- Produces: `render.FormatSARIF = "sarif"`; `SupportedFormatsText = "json, markdown, table, sarif"`; `func render.SARIF(d *model.Digest) ([]byte, error)`; test helper `validateSARIF(t *testing.T, data []byte)` in `internal/render/sarif_test.go` (compiles the vendored schema once via `sync.Once`).

- [ ] **Step 1: Vendor the schema** — download `https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json` to `testdata/sarif/sarif-schema-2.1.0.json` (if unreachable, use `https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json`); confirm it parses as JSON. `go get github.com/santhosh-tekuri/jsonschema/v6`. Register the schema in the compiler under its own `$id` so the `$schema` URI in our output does not trigger a network fetch.
- [ ] **Step 2: Write failing tests** in `sarif_test.go` (every rendered output also goes through `validateSARIF`):
  - `TestSARIFEmptyDigest`: `model.NewDigest("terraform")` → `version == "2.1.0"`, one run, `results` is `[]` (not null), `tool.driver.rules` is `[]`, driver name `anydiff`.
  - `TestSARIFLevelMapping`: anomalies at CRITICAL/HIGH/MEDIUM/LOW → levels `error,error,warning,note`.
  - `TestSARIFRuleFromGlossary`: glossary entry for `TF_OUT_OF_BAND_DRIFT` (Title, Description, Recommendation, DefaultSeverity MEDIUM, Source `builtin`) → rule `id` `TF_OUT_OF_BAND_DRIFT`, `name` `TfOutOfBandDrift`, `shortDescription.text` = Title, `fullDescription.text` = Description, `help.text` = Recommendation, `defaultConfiguration.level` `warning`, `deprecatedIds` `["OUT_OF_BAND_DRIFT"]`, `properties.security-severity` `"5.5"`, `properties.tags` `["anydiff","terraform"]`, `properties.source` `builtin`; result `ruleIndex` points at it.
  - `TestSARIFRuleWithoutGlossary`: anomaly `CUSTOM_X`, no glossary → rule `{id: CUSTOM_X, name: CustomX, shortDescription.text: CUSTOM_X}`, no `deprecatedIds`, no `defaultConfiguration`.
  - `TestSARIFRulesSortedAndDeduped`: three anomalies over two codes → two rules sorted by id; each result's `ruleIndex` matches its rule.
  - `TestSARIFLocations` (table): repo digest with `RepoChanges.Files` `[{Path:"go.mod"},{Path:"new.go", OldPath:"old.go"}]`: address `go.mod` → `physicalLocation.artifactLocation {uri:"go.mod", uriBaseId:"SRCROOT"}`; address `old.go` → physical; address `go` → `logicalLocations[0] {fullyQualifiedName:"go", kind:"object"}`. Terraform: `aws_s3_bucket.b` → kind `resource`; `module.net.aws_subnet.a[0]` → `resource`; `module.net` and `module.a["x"].module.b` → `module`. Kubernetes: `apps/v1/Deployment/prod/api` → `resource`. Empty address → no `locations` key.
  - `TestSARIFResultProperties`: anomaly with RiskTier SECURITY, ModuleManaged true, Recommendation, Evidence `{"k":"v"}` → `properties` has `severity`, `risk_tier`, `module_managed`, `recommendation`, `evidence`; `message.text` = Summary.
  - `TestSARIFRunProperties`: metadata (Tool `terraform`, ToolVersion, FormatVersion, RedactedFieldsCount 2, OmittedCount 1, Dropped one group) + Stats → `runs[0].properties` contains `adapter`, `tool`, `tool_version`, `format_version`, `has_changes`, `redacted_fields_count`, `omitted_count`, `stats`, `dropped`.
  - `TestSARIFNoHTMLEscapingAndDeterministic`: summary `a <b> & c` appears literally in bytes; rendering twice is byte-equal.
  - `TestRenderWithOptionsSARIFIgnoresBudget`: `RenderWithOptions(d, "sarif", 10, Options{}, nil)` → no error, `truncated == false`, all results present.
  - Update `TestSupportedFormat` to include `sarif`, and unsupported-format message assertions to `json, markdown, table, sarif`.
- [ ] **Step 3: Run** `go test ./internal/render/ -run 'SARIF|SupportedFormat' -v` — expect FAIL.
- [ ] **Step 4: Implement `render.SARIF`** in `sarif.go` with unexported typed structs (`omitempty` on optional fields; `Results`/`Rules` slices always non-nil so they encode as `[]`). Call `d.Clone()` then `Sort()` first, as other encoders do. Rule `name`: split code on `_`, Title-case each part lower-cased (`K8S` → `K8s`, `TF` → `Tf`). Terraform module-only address: every dot-separated segment pair is `module.<name>` after stripping `[...]` index suffixes. Adapter for tags/kind decisions: `d.Adapter`, falling back to `d.Metadata.Adapter`. Wire `FormatSARIF` into `budget.go`, rendering via `renderWithBudgetMeta(d, 0, nil, encodeSARIF)` like `table`.
- [ ] **Step 5: Run** the Step 3 command and then `go test ./...` — expect PASS.
- [ ] **Step 6: Commit** — `feat: add SARIF 2.1.0 renderer` (+ Co-Authored-By trailer).

---

### Task 3: Expose `sarif` in SDK and CLI, and add SARIF goldens

**Files:**
- Modify: `pkg/anydiff/options.go` (add `FormatSARIF Format = "sarif"`, update `WithFormat` doc comment), `cmd/anydiff/main.go:108` (usage string `json, markdown, table, or sarif`).
- Modify: `internal/adapters/{terraform,kubernetes,repo}/golden_test.go` — render SARIF too, determinism check, write/compare `<base>.golden.sarif`.
- Modify: `pkg/anydiff/anydiff_test.go` (`TestUnsupportedFormatListsTable` expected text), `cmd/anydiff/main_test.go`.
- Modify: `internal/render/sarif_test.go` — add golden-schema test.
- Create: `testdata/*/golden/*.golden.sarif` (generated).

**Interfaces:**
- Consumes: `render.SARIF`, `render.FormatSARIF`, `validateSARIF` (Task 2).
- Produces: `anydiff.FormatSARIF`.

- [ ] **Step 1: Write failing tests**
  - `TestDigestSARIFFormat` in `pkg/anydiff/anydiff_test.go`: repo mode on a small diff that triggers `REPO_SENSITIVE_FILE_MODIFIED` (e.g. a `Makefile` change) with `WithFormat(anydiff.FormatSARIF)` → output unmarshals, `version == "2.1.0"`, a result with `ruleId` `REPO_SENSITIVE_FILE_MODIFIED`.
  - `TestCLISARIFFormat` in `cmd/anydiff/main_test.go`, following the existing CLI test harness: `repo -f sarif` with the same diff on stdin → exit 0, stdout parses as JSON with `version` `2.1.0`.
  - Update unsupported-format expectations to `(supported: json, markdown, table, sarif)`.
  - `TestGoldenSARIFFilesValidateAgainstSchema` in `internal/render/sarif_test.go`: glob `../../testdata/*/golden/*.golden.sarif`, require ≥ 1 match per adapter dir (terraform, k8s, repo), `validateSARIF` each.
  - Golden tests: extend each adapter's `runFormats` to return SARIF bytes via `render.SARIF(digest)`; add determinism check and golden compare against `<base>.golden.sarif`, mirroring the existing JSON branch.
- [ ] **Step 2: Run** `go test ./... 2>&1 | tail -30` — expect FAIL (missing `FormatSARIF`, missing goldens).
- [ ] **Step 3: Implement** the SDK constant and CLI usage string.
- [ ] **Step 4: Generate goldens** — `make update-golden`; confirm `git status` shows only new `.golden.sarif` files (no changes to existing goldens). Spot-check one Terraform golden: TF resource addresses are logical locations; one repo golden: file addresses are physical locations.
- [ ] **Step 5: Verify** — `go build ./... && go vet ./... && go test ./...` PASS; `go run ./cmd/anydiff tf -i testdata/terraform/drift_and_moves.json -f sarif | head -c 400` prints a SARIF log.
- [ ] **Step 6: Commit** — `feat: support --format sarif in CLI and SDK` (+ trailer).

---

### Task 4: Documentation

**Files:**
- Modify: `README.md`, `docs/anydiff/user-guide.md`, `docs/anydiff/getting-started.md`, `docs/anydiff/sdk.md`, `docs/anydiff/anomaly-codes.md`, `rules/README.md`, `.agents/skills/anydiff-review/SKILL.md` (only if it lists formats).

- [ ] **Step 1: Format docs** — everywhere formats are listed (`grep -rn "markdown, or table\|json, markdown" README.md docs rules .agents`), add `sarif`. README: one-line description in the intro and a CI example `git diff origin/main...HEAD | anydiff repo -f sarif > anydiff.sarif`. `sdk.md`: mention `anydiff.FormatSARIF`.
- [ ] **Step 2: `anomaly-codes.md`** — add sections:
  - "Renamed Terraform codes": the 11-row old→new table; old codes still accepted in `anomalies.disabled` / `severity_overrides`; hook/rule `expr` conditions and external tooling matching old codes must be updated.
  - "SARIF output": rule `id` = anomaly code; `name` PascalCase; level mapping table; `security-severity` values; location rules (repo file → `physicalLocation` with `uriBaseId: SRCROOT`; Terraform/Kubernetes addresses and repo components → `logicalLocations`); `--max-output-bytes` does not apply.
  - "Naming custom rule codes": recommend `TF_` / `K8S_` / `REPO_` prefixes so SARIF rule IDs stay unique across adapters; built-in codes always use them.
- [ ] **Step 3: Rules packs** — in `rules/README.md` add the prefix recommendation. The 14 codes in `rules/terraform.yaml` lack a prefix (`UNPINNED_GIT_MODULE` … `BULK_REPLACEMENT_GUARD`): rename each to `TF_<code>` in the YAML, in `docs/anydiff/anomaly-codes.md` §4, and in any test asserting them (`grep -rnw` each old code; `cmd/anydiff/main_test.go` loads this pack). K8s and repo packs are already prefixed.
- [ ] **Step 4: Verify** — `go test ./...` PASS (rule packs may be loaded by tests); grep shows `sarif` in README and user guide.
- [ ] **Step 5: Commit** — `docs: document SARIF output and TF_ code prefix` (+ trailer).
