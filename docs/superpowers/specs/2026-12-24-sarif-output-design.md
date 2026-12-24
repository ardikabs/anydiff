# SARIF output format & consistent anomaly codes — design

Status: approved in conversation, 2026-12-24.

## Intent

Add `--format sarif` (CLI) / `anydiff.FormatSARIF` (SDK) next to `json`, `markdown`, `table`.
It emits a SARIF 2.1.0 log whose content conforms exactly to the OASIS SARIF 2.1.0
specification and validates against its JSON schema, so anydiff findings flow into
any SARIF consumer (code-scanning dashboards, aggregators) without a converter.

Anomaly codes are used **as-is** as SARIF rule IDs. To make that ID space consistent,
the 11 Terraform built-in codes gain the `TF_` prefix that Kubernetes (`K8S_`) and
repo (`REPO_`) codes already have.

## Goals

- `sarif` accepted everywhere a format is (CLI flag help/validation, `render.SupportedFormat`,
  `SupportedFormatsText`, SDK `Format` constant, docs).
- Output validates against the official SARIF 2.1.0 JSON schema (enforced by a test).
- Deterministic output (same input → byte-identical SARIF), covered by golden files.
- Terraform built-ins renamed: `OUT_OF_BAND_DRIFT` → `TF_OUT_OF_BAND_DRIFT`, etc. (all 11).
- Old Terraform codes keep working in `anomalies.disabled` and `anomalies.severity_overrides`
  (config file and SDK-built `config.Config`).
- Docs recommend that custom `rules:` codes use an adapter prefix (`TF_`, `K8S_`, `REPO_`).

## Non-goals

- No prefixing/namespacing of IDs (`tf:...`) — rejected in favour of consistent codes.
- No enforcement of prefixes on user rule codes; it is a documented recommendation only.
- No source-file/line tracking for Terraform or Kubernetes findings.
- No GitHub upload integration, `automationDetails`, or `partialFingerprints`.

## Anti-goals

- SARIF that a strict schema validator rejects.
- Silently breaking existing `.anydiff.yaml` files that disable/override old TF codes.
- Dropping findings from SARIF to meet `--max-output-bytes` (security consumers must see all).

## Approaches considered

1. Keep codes, add PascalCase `name` only — no breakage, TF codes stay unprefixed.
2. **Rename TF built-ins to `TF_…`, keep old codes as aliases + SARIF `deprecatedIds`** — chosen.
3. Numbered IDs (`TF001`) — larger break, IDs stop being self-describing.
4. Adapter-namespaced IDs only in SARIF (`tf:CODE`) — avoids renaming but makes SARIF IDs
   diverge from config codes (`k8s:K8S_…` redundancy); user chose consistent codes instead.

## Code rename

`pkg/model/terraform.go` constants change value (Go constant names unchanged):

| Old | New |
| --- | --- |
| COUNT_INDEX_SHIFT | TF_COUNT_INDEX_SHIFT |
| INCOMPLETE_REPETITION_MIGRATION | TF_INCOMPLETE_REPETITION_MIGRATION |
| DESTRUCTIVE_STATEFUL_CHANGE | TF_DESTRUCTIVE_STATEFUL_CHANGE |
| STANDALONE_NEW_RESOURCE | TF_STANDALONE_NEW_RESOURCE |
| STANDALONE_RESOURCE_CHANGE | TF_STANDALONE_RESOURCE_CHANGE |
| POSSIBLE_MISSING_MOVED_BLOCK | TF_POSSIBLE_MISSING_MOVED_BLOCK |
| MOVED_WITH_MUTATION | TF_MOVED_WITH_MUTATION |
| UNKNOWN_REPLACE_TRIGGER | TF_UNKNOWN_REPLACE_TRIGGER |
| OUT_OF_BAND_DRIFT | TF_OUT_OF_BAND_DRIFT |
| BREAKING_OUTPUT_CHANGE | TF_BREAKING_OUTPUT_CHANGE |
| FAILED_CHECK | TF_FAILED_CHECK |

- `model.LegacyAnomalyCodes map[string]string` (new → old) plus a helper
  `model.LegacyCodeFor(code) (string, bool)` used by both SARIF (`deprecatedIds`) and policy.
- Alias resolution lives in `pipeline.ApplyAnomalyPolicy` (so it covers config files and the SDK):
  an anomaly is disabled/overridden if its code **or its legacy code** is listed. The new code
  wins when both are set in `severity_overrides`.
- Every hard-coded old code in tests, goldens (`make update-golden`), docs, README, rules packs
  and `.agents/skills` is updated.
- Breaking change, called out in the commit (`feat!:`) and docs: hook/rule `expr` conditions or
  external tooling that string-match the old TF codes in output must be updated.

## SARIF mapping (`internal/render/sarif.go`)

Top level: `{"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0", "runs": [one run]}`.

`runs[0].tool.driver`:
- `name: "anydiff"`, `version: model.AnalyzerVersion`, `informationUri: "https://github.com/ardikabs/anydiff"`.
- `rules`: one `reportingDescriptor` per distinct anomaly code in the digest, sorted by `id`:
  - `id`: the code as-is.
  - `name`: PascalCase of the code (`TF_OUT_OF_BAND_DRIFT` → `TfOutOfBandDrift`).
  - `shortDescription.text`: glossary `Title` (fallback: the code).
  - `fullDescription.text`: glossary `Description` (omit if empty).
  - `help.text`: glossary `Recommendation` (omit if empty).
  - `defaultConfiguration.level`: from glossary `DefaultSeverity` (omit if unknown).
  - `deprecatedIds`: `[legacy code]` for renamed TF built-ins.
  - `properties`: `{"tags": ["anydiff", <adapter>], "source": <glossary source>, "security-severity": "<n>"}`
    (security-severity from default severity: CRITICAL 9.5, HIGH 8.0, MEDIUM 5.5, LOW 2.0; omitted if unknown).
- Codes with no glossary entry still get a rule (id, name, shortDescription = code) so every
  result's `ruleId`/`ruleIndex` resolves.

`runs[0].results`, in digest sort order (`Digest.Sort`):
- `ruleId`, `ruleIndex`, `message.text` = `Summary`.
- `level`: CRITICAL/HIGH → `error`, MEDIUM → `warning`, LOW → `note` (reflects severity overrides).
- `locations` (one entry):
  - Repo adapter, when `Address` is a file path present in the repo changes (`path`/`old_path`):
    `physicalLocation.artifactLocation {uri: <path>, uriBaseId: "SRCROOT"}`.
  - Otherwise (Terraform resource/module addresses, Kubernetes object addresses, repo component
    names such as `REPO_VERSION_DRIFT`'s `go`): `logicalLocations: [{fullyQualifiedName: <address>, kind: <kind>}]`
    with kind `resource` (tf resources, k8s objects), `module` (tf module-only addresses),
    `object` otherwise. Empty address → omit `locations`.
- `properties`: `severity`, `risk_tier` (if set), `module_managed`, `recommendation` (if set), `evidence` (if set).

`runs[0].properties`: `{"adapter", "tool", "tool_version", "format_version", "has_changes",
"redacted_fields_count", "omitted_count", "stats", "dropped"}` (empties omitted).

Rendering rules: `--max-output-bytes` does not apply to SARIF (same treatment as `table`);
`truncated` is false. HTML escaping disabled, map keys sorted (encoding/json default) → deterministic.
`--fail-on` exit-code behaviour unchanged.

## Verification

- SARIF golden files `*.golden.sarif` for every existing fixture in all three adapters' golden tests,
  plus the existing SHA-256 determinism check extended to SARIF.
- Schema test: every golden SARIF validates against the vendored OASIS schema
  `testdata/sarif/sarif-schema-2.1.0.json`, using `github.com/santhosh-tekuri/jsonschema/v6`
  (test-only import; the binary gains no dependency).
- Unit tests: severity→level, PascalCase name, location selection (repo file vs component, tf, k8s,
  empty), rule without glossary, `deprecatedIds`, legacy-code aliasing in `ApplyAnomalyPolicy`.
- CLI test: `-f sarif` accepted; unknown format error lists `sarif`.
- `make fmt vet lint test` green.

## Docs

- README, `docs/anydiff/user-guide.md`, `getting-started.md`, `sdk.md`: add `sarif` format, short example.
- `docs/anydiff/anomaly-codes.md`: new TF code names, a "Renamed codes" table, a SARIF section
  (rule ID = code, level mapping, locations), and the recommendation to prefix custom rule codes.
- `rules/README.md` and rule packs: recommend/adopt adapter prefixes for codes.

## Builder's calls (made by Claude, open to change)

Alias handling in policy layer; `$schema` URI; security-severity numbers; logical-location kinds;
SARIF ignores output budget; test-only schema validator dependency.
