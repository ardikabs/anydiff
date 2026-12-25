# anydiff User Guide

`anydiff` turns verbose **Terraform/OpenTofu JSON plans**, **Kubernetes YAML manifests**, and **Git repository diffs** into compact, deterministic, secret-redacted semantic digests for AI review agents, pull request summaries, and CI/CD gates.

New to `anydiff`? Start with [Getting Started](../getting-started.md). For the complete list of all **26 built-in anomaly codes** and curated opt-in rule packs, see the dedicated [Anomaly Codes & Rule Catalog](anomaly-codes.md).

---

## 1. Installation & Build

Requires **Go 1.26+**. `anydiff` compiles to a single static binary with zero runtime dependencies.

```bash
# Build locally into bin/anydiff
make build

# Install to $(GOPATH)/bin
make install

# Cross-compile static binaries for darwin/linux (amd64/arm64) + checksums
make build-dist VERSION=v0.1.0
```

---

## 2. Subcommands & Workflows

### `anydiff tf` — Terraform & OpenTofu Plans

```bash
# Pipe directly from Terraform or OpenTofu
terraform show -json tfplan | anydiff tf
tofu show -json tfplan | anydiff tf --format markdown > plan-summary.md

# With .anydiff.yaml and CI gate
anydiff tf -i plan.json -c .anydiff.yaml --fail-on HIGH
```

### `anydiff k8s` — Plain Kubernetes YAML Manifests

Supports **snapshot mode** (inspecting a manifest file, directory, or stdin stream) and **diff mode** (comparing `--base` against `--input` matched by `(group, kind, namespace, name)`):

```bash
# Snapshot inspection of a file, directory, or kustomize/helm output
anydiff k8s --input manifests/ --format markdown
kustomize build overlays/prod | anydiff k8s --fail-on CRITICAL

# Before/after manifest diff mode
anydiff k8s --base release-v1/ --input release-v2/ --format markdown --fail-on HIGH
```

### `anydiff repo` — Unified Git Repository Diffs

Parses standard unified `git diff` output purely from `stdin` or a patch file (never shells out to `git`):

```bash
# Pipe directly from git diff
git diff origin/main...HEAD | anydiff repo --format markdown

# Inspect a saved patch file with custom opt-in rules
anydiff repo -i pr.diff -c rules/repo.yaml --fail-on HIGH
```

### Table View (`-f table`)

`-f table` prints a summary dashboard for reading in a terminal: a header, a change status, a stats table, an anomalies table, and a glossary of the anomaly codes that fired. Long text wraps inside its cell and is never cut off. The table shows a summary only, not each change: use `-f markdown` or `-f json` for per-change details and evidence.

`--max-output-bytes` does not apply to `-f table`, which is already a short summary.

```bash
anydiff tf -i testdata/terraform/repetition_migration.json -f table
```

```text
anydiff Summary · terraform

 ● CHANGES DETECTED   1 anomaly · highest HIGH

Tool terraform 1.9.8 · Format 1.2 · Analyzer 0.1.0

╭───────────────────────────────────╮
│ create │ delete │ total_evaluated │
│ ───────────────────────────────── │
│      2 │      2 │               4 │
╰───────────────────────────────────╯

Anomalies (1) · 1 HIGH
╭───────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────╮
│ SEVERITY │ CODE                               │ ADDRESS                            │ TIER    │ SUMMARY                            │
│ ───────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────── │
│ HIGH     │ TF_INCOMPLETE_REPETITION_MIGRATION │ module.network.aws_subnet.isolated │ NETWORK │ Repetition mode switched on        │
│          │                                    │                                    │         │ module.network.aws_subnet.isolated │
│          │                                    │                                    │         │ without moved blocks (2 delete, 2  │
│          │                                    │                                    │         │ create).                           │
╰───────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────╯

Anomaly Glossary (1)
╭────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────╮
│ CODE                               │ TITLE                │ SOURCE  │ DESCRIPTION                    │ RECOMMENDATION              │
│ ────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────── │
│ TF_INCOMPLETE_REPETITION_MIGRATION │ Incomplete           │ builtin │ A resource switched between    │ Add moved blocks to migrate │
│                                    │ Repetition Migration │         │ count and for_each (or         │ existing state instances    │
│                                    │                      │         │ single-instance) without moved │ across count/for_each       │
│                                    │                      │         │ blocks, causing Terraform to   │ repetition modes without    │
│                                    │                      │         │ delete old state instances and │ destruction.                │
│                                    │                      │         │ create new ones.               │                             │
╰────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────╯

Details: re-run with -f markdown or -f json for per-change details and evidence.
```

In a terminal, the status badge and the severities are coloured (CRITICAL bold red, HIGH red, MEDIUM yellow, LOW dim). Colour turns on only when `stdout` is a terminal, so piped or redirected output stays plain. Set `NO_COLOR` or pass `--no-color` to turn it off. JSON, Markdown, and SARIF output never contain colour.

### SARIF Output (`-f sarif`)

`-f sarif` writes a [SARIF 2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html) log with one result per anomaly, so findings can be loaded into SARIF viewers and aggregators. Each distinct anomaly code becomes a rule: the rule `id` is the anomaly code, and its description and help text come from the glossary. The result `level` follows the anomaly severity (`CRITICAL` and `HIGH` map to `error`, `MEDIUM` to `warning`, `LOW` to `note`), including any `anomalies.severity_overrides`.

`--max-output-bytes` does not apply to `-f sarif`: findings are never dropped. `--fail-on` and its exit codes work the same as for the other formats. See [SARIF Output](anomaly-codes.md#6-sarif-output) for the full field mapping and location rules.

```bash
# Repository diff -> SARIF file for a SARIF upload step
git diff origin/main...HEAD | anydiff repo -f sarif > anydiff.sarif

anydiff tf -i testdata/terraform/repetition_migration.json -f sarif
```

GitHub code scanning only displays results with a physical file location, so only repo file findings appear there. See [Behavior Notes](anomaly-codes.md#66-behavior-notes) for the details.

Abridged output of the second command (descriptions, `evidence`, `stats`, and some other fields are omitted):

```json
{
  "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
  "version": "2.1.0",
  "runs": [
    {
      "tool": {
        "driver": {
          "name": "anydiff",
          "rules": [
            {
              "id": "TF_INCOMPLETE_REPETITION_MIGRATION",
              "name": "TfIncompleteRepetitionMigration",
              "shortDescription": { "text": "Incomplete Repetition Migration" },
              "defaultConfiguration": { "level": "error" },
              "deprecatedIds": ["INCOMPLETE_REPETITION_MIGRATION"],
              "properties": { "tags": ["anydiff", "terraform"], "source": "builtin", "security-severity": "8.0" }
            }
          ]
        }
      },
      "results": [
        {
          "ruleId": "TF_INCOMPLETE_REPETITION_MIGRATION",
          "ruleIndex": 0,
          "level": "error",
          "message": { "text": "Repetition mode switched on module.network.aws_subnet.isolated without moved blocks (2 delete, 2 create)." },
          "locations": [
            {
              "logicalLocations": [
                { "fullyQualifiedName": "module.network.aws_subnet.isolated", "kind": "resource" }
              ]
            }
          ],
          "properties": { "severity": "HIGH", "risk_tier": "NETWORK", "module_managed": true }
        }
      ],
      "properties": { "adapter": "terraform", "tool": "terraform", "tool_version": "1.9.8", "has_changes": true }
    }
  ]
}
```

### AI Agent Two-Step Drill-Down Workflow

Instead of feeding megabytes of raw plans or diffs into an LLM context window:

1. Run with a global budget cap: `anydiff tf -i plan.json --max-output-bytes 24000` (or `anydiff k8s` / `anydiff repo`).
2. Inspect `has_changes`, `anomalies`, `anomaly_glossary`, `changes`, and `metadata.truncated`.
3. Drill down selectively without reading raw inputs:
   * Terraform: `anydiff tf -i plan.json --filter module.network.aws_subnet --verbose-diffs`
   * Kubernetes: `anydiff k8s -i manifests/ --filter apps/v1/Deployment/prod`
   * Repo: `anydiff repo -i pr.diff --filter .github/workflows`
4. Read underlying `.tf`, `.yaml`, or source files only when anomalies or high-risk changes occur.

---

## 3. CLI Flags, Precedence & Exit Codes

**Precedence:** Explicit CLI flags override `.anydiff.yaml`, which overrides built-in defaults.

| Flag | Short | Default | Description |
| :--- | :---: | :--- | :--- |
| `--input` | `-i` | `-` (stdin) | Input file path (or directory for `anydiff k8s`). |
| `--base` | `-b` | `""` | *(`anydiff k8s` only)* Base manifest file or directory to diff against `--input`. |
| `--format` | `-f` | `json` | Output format: `json`, `markdown`, `table`, or `sarif`. See [Table View](#table-view--f-table) and [SARIF Output](#sarif-output--f-sarif). |
| `--no-color` | — | `false` | Disable colour in `table` output. Colour is on only when `stdout` is a terminal and `NO_COLOR` is unset or empty. |
| `--config` | `-c` | `""` | Path to `.anydiff.yaml`. |
| `--filter` | — | `""` | Clean boundary prefix filter (address, namespace/kind, or file path). |
| `--collapse-threshold` | — | `5` | Collapse repetitive identical changes at or above this count (`0` disables). |
| `--max-diff-bytes` | — | `4096` | Max serialized bytes per resource diff before UTF-8 safe truncation (`0` = unlimited). |
| `--max-output-bytes` | — | `0` | Global output byte cap (`0` = unlimited). Preserves `metadata`, `stats`, `anomalies`, and `anomaly_glossary`. Does not apply to `-f table` or `-f sarif`. |
| `--verbose-diffs` | — | `false` | Include full before/after values for `STANDARD` updates and formatting-only diffs. |
| `--fail-on` | — | `""` | Exit with code `2` if any anomaly meets or exceeds `LOW`, `MEDIUM`, `HIGH`, or `CRITICAL`. |
| `--enable-hooks` | — | `false` | Opt-in gate required to execute `type: exec` hooks and rules declared in `.anydiff.yaml`. |
| `--fail-fast` | — | `false` | Stop the run on any custom rule problem instead of warning on `stderr`. See [Rule Problems and Fail-Fast](#rule-problems-and-fail-fast). |
| `--hook` | — | `""` | Repeatable ad-hoc trusted `exec` hook in `<stage>=<command>` form. |

### Streams & Exit Codes

* **`stdout`:** Exclusively contains the rendered JSON, Markdown, table, or SARIF digest.
* **`stderr`:** Exclusively contains warnings, hook and rule stderr, and errors.
* **`0`:** Success (or `--help` / `--version`).
* **`1`:** Flag, parse, config, runtime, or hook error / `abort`. Also a rule problem under `--fail-fast`, `rules_fail_fast`, or `on_error: fail`.
* **`2`:** Analysis succeeded (`stdout` populated), and at least one anomaly met or exceeded `--fail-on`. Without `--fail-on`, `anydiff` never returns exit code `2`.

---

## 4. Configuration (`.anydiff.yaml`)

For the complete `.anydiff.yaml` schema, built-in default lists, `rules:` fields, and all `type: expr` / `type: exec` hook fields (including `set_meta`, `action`, `on_error`, `timeout`, and `env`), see [Configuration & CLI Reference](../reference/index.md).

By default (`replace_defaults: false`), list fields (`identity_fields`, `standalone_allowlist`, `risk_tiers`) **extend** built-in defaults and deduplicate cleanly. Set `replace_defaults: true` to replace specified lists outright.

A single `.anydiff.yaml` in a monorepo can configure rules and hooks for all three adapters using the optional `adapter:` field (`tf`, `k8s`, `repo`, or omitted for all):

```yaml
replace_defaults: false

thresholds:
  count_shift_similarity: 0.70
  unmapped_rename_similarity: 0.75
  collapse_count: 5
  max_diff_bytes: 4096
  max_output_bytes: 0

anomalies:
  disabled:
    - TF_STANDALONE_RESOURCE_CHANGE
  severity_overrides:
    K8S_UNPINNED_IMAGE: HIGH

rules:
  - name: unpinned-git-module
    adapter: tf
    when: 'any(data.digest.changes.creations.fresh_modules, {(.source ?? "") startsWith "git::" && !((.source ?? "") contains "?ref=")})'
    code: TF_UNPINNED_GIT_MODULE
    severity: HIGH
    title: "Unpinned Git Module Source"
    description: "Fresh Terraform modules fetched over Git without an immutable ?ref= can silently drift."
    summary: "Fresh module uses an unpinned git source."
    recommendation: "Pin ?ref= to a release tag or commit SHA."

  - name: binary-file-check
    adapter: repo
    when: 'any(data.digest.changes.files, {(.binary ?? false) && (.status ?? "") == "added"})'
    code: REPO_BINARY_FILE_ADDED
    severity: MEDIUM
    title: "Binary File Added"
    description: "Binary files bloat Git history and cannot be audited line by line."
    summary: "A binary file was added in this diff."
    recommendation: "Store binary artifacts outside Git."
```

---

## 5. Writing Rules (`rules:`)

Rules are how a team raises findings in its own terms: its own code, title, summary, and recommendation. They are declared under the top-level `rules:` key and run in the pipeline's `detect` stage, right after the built-in detectors, in declaration order.

Rules are the only way to raise findings, and most teams need nothing else. To shape data, gate a run, or integrate with other systems, see [Do I Need a Hook?](#do-i-need-a-hook).

```text
Parse ─▶ Secret Redaction ─▶ [pre_classify] ─▶ Classify ─▶ [post_classify]
                          ─▶ Detect (built-in detectors, then rules:) ─▶ Finalize (policy, collapse, --filter)
                          ─▶ [pre_render]   ─▶ Render   ─▶ [post_render]
```

### Rule Schema

| Field | Applies to | Description |
| :--- | :--- | :--- |
| `name` | both | Required and unique. The glossary `source` becomes `rule:<name>`. |
| `adapter` | both | `tf`, `k8s`, `repo`, or omitted for all adapters. |
| `type` | both | `expr` (default) or `exec`. |
| `when` | `expr` | Required boolean expression. The rule raises one anomaly when it is `true`. |
| `command`, `timeout`, `env` | `exec` | Executable argv, timeout (default `5s`), and extra environment variables. |
| `on_error` | both | `warn` (default), `ignore`, or `fail`. See [Rule Problems and Fail-Fast](#rule-problems-and-fail-fast). |
| `code`, `severity`, `summary` | both | Required for `expr`. For `exec`, defaults for anomalies that leave them out. |
| `address`, `risk_tier`, `recommendation` | both | Optional anomaly fields (also defaults for `exec`). |
| `title`, `description` | both | Glossary entry for `code` (`title` defaults to the code, `description` to `summary`). |

A rule whose `code` equals a built-in code (for example `REPO_LOCKFILE_ONLY_CHANGE`) overrides that code's glossary entry: the built-in's title and description are replaced by the rule's `title`, `description`, and `recommendation`, and the entry's `source` becomes `rule:<name>`.

See [Configuration & CLI Reference](../reference/index.md#29-top-level-rules) for validation details.

### What a Rule Sees

Rules see the same envelope as hooks (`context`, `meta`, `stage: "detect"`) with this `data`:

* **`data.digest`:** The classified digest **before** collapsing and `--filter`, so every resource or file is visible. It uses the `--format json` schema, but `has_changes` covers every classified change (the final output recomputes it after `--filter`) and `data.digest.anomalies` holds only findings recorded before the `detect` stage. Read built-in and earlier-rule findings from `data.anomalies`.
* **`data.anomalies`:** Anomalies raised so far by built-in detectors and earlier rules. Always a list (possibly empty), so you can correlate findings: `any(data.anomalies, {.code == "K8S_PRIVILEGED_CONTAINER"})`.

Per-adapter `changes` and `stats` fields are listed in the [Hook & Data Schema Reference](../reference/hook-data-reference.md).

> **Null fields in `expr`:** Reading a field off a `null` parent is an evaluation error. Guard optional parents with `?.` or `??`, for example `(.key_attributes ?? {}).replicas` or `data.digest.changes?.updated ?? []`.

### Discovering Fields (`schema` and `inspect`)

Two commands let you explore the exact data a rule sees without guessing field names:

* **`anydiff schema <tf|k8s|repo> [PATH] [--recursive]`** works like `kubectl explain`. It prints every field name, its type (`string`, `number`, `boolean`, `object`, `any`, `[]T`, `map[string]T`), and whether it may be missing (`omitempty`). No input file is needed. Lists step into their elements automatically (`updates.diff` = `updates[].diff`), and any map key steps into the value schema (`diff.*.value_changed`).
* **`anydiff inspect <tf|k8s|repo> -i <input> [PATH]`** runs the pipeline through the `detect` stage, stops before finalize/render/`pre_render`/`post_render`, and prints the exact `HookRequest` JSON a rule receives. Pass `-c .anydiff.yaml` to include your own rules' findings in `data.anomalies`. Concrete list indexes are supported (e.g., `data.digest.changes.updates[0].diff`).

```bash
# Browse the Terraform rule schema
anydiff schema tf data.digest.changes.updates
anydiff schema repo data.digest.changes --recursive

# Inspect the live detect payload for a real plan
anydiff inspect tf -i plan.json
anydiff inspect tf -i plan.json data.digest.changes.updates[0].diff
anydiff inspect k8s -b old.yaml -i new.yaml -c .anydiff.yaml data.anomalies
```

`inspect` accepts the flags that affect what rules see (`-i/--input`, `-b/--base`, `-c/--config`, `--enable-hooks`, `--fail-fast`, `--hook`, `--verbose-diffs`, `--max-diff-bytes`). Post-detect flags (`--format`, `--filter`, `--collapse-threshold`, `--max-output-bytes`, `--fail-on`) are omitted.

### `expr` vs. `exec` Rules

* **`type: expr`** rules are sandboxed and always run. They raise a single static anomaly built from the rule's fields, so `address` is a display label, not a data path.
* **`type: exec`** rules run a program that reads the request JSON on `stdin` and prints `{"anomalies": [...], "glossary": {...}}` on `stdout` (empty `stdout` means no findings). Use them for per-resource findings with dynamic `address` values. Anomaly fields left empty fall back to the rule's configured `code`, `severity`, `summary`, `recommendation`, `risk_tier`, and `address`. Exec rules from `.anydiff.yaml` **only run with `--enable-hooks`**; without it they are skipped with a `stderr` warning.

```python
#!/usr/bin/env python3
import json, sys

req = json.load(sys.stdin)
anomalies = []
for f in req["data"]["digest"].get("changes", {}).get("files", []):
    if f.get("path", "").endswith(".env"):
        anomalies.append({
            "address": f["path"],
            "summary": f"Environment file {f['path']} committed to Git.",
        })

json.dump({"anomalies": anomalies}, sys.stdout)
```

```yaml
rules:
  - name: env-file-committed
    adapter: repo
    type: exec
    command: ["python3", "check_env.py"]
    code: REPO_ENV_FILE_COMMITTED
    severity: CRITICAL
    title: "Dotenv File Committed"
    description: "Committing .env files frequently leaks credentials into repository history."
    recommendation: "Remove .env files from Git and add them to .gitignore."
```

```bash
git diff origin/main...HEAD | anydiff repo -c .anydiff.yaml --enable-hooks --fail-on CRITICAL
```

### Rule Problems and Fail-Fast

A rule that does not work must not go unnoticed, and must never crash `anydiff`. Every problem with an `expr` or `exec` rule is printed on `stderr`, except runtime problems of a rule with `on_error: ignore`, which are silenced unless `--fail-fast` is on. By default the run then continues: the digest is rendered and the exit code is unchanged.

| Problem | Found | Default | `--fail-fast` |
| :--- | :--- | :--- | :--- |
| `when` names a field that does not exist (see [The Field Check](#the-field-check)) | Config load | Warning; the rule still runs | Error; the run stops before the input is parsed |
| `when` does not compile | Config load | Error; the rule is skipped | Error; the run stops |
| `expr` evaluation error | Detect stage | Error; the rule raises nothing | Error; the run stops |
| `exec` rule fails: non-zero exit, timeout, invalid `stdout` JSON, or invalid anomalies | Detect stage | Error; the rule raises nothing | Error; the run stops |
| Panic while handling a rule | Config load or detect stage | Recovered and reported (`panicked: ...`); a rule that panics at load is skipped, like one that does not compile | Recovered, error; the run stops |

Not problems: an `exec` rule skipped because `--enable-hooks` is missing only prints its usual `skipping config exec rule` line, even under `--fail-fast`. Invalid config structure (YAML errors, a missing `code`, an unknown `type`, a bad `on_error`, duplicate rule names) is a config error and always fails the run.

**Choosing how strict to be.** Two settings decide whether a problem stops the run:

* **Per rule, `on_error`** (default `warn`; hooks differ, see below): `warn` prints the problem and continues, `ignore` stays silent about errors raised while the rule runs, and `fail` stops the run on any problem with that rule.
* **For the whole run, `--fail-fast`** or `rules_fail_fast: true` at the top level of `.anydiff.yaml`. Either turns it on; a `true` in the config cannot be turned off from the CLI. Fail-fast wins over `on_error`, including `ignore`.

**In CI, turn fail-fast on.** By default a broken rule only prints a warning, so a CI gate such as `--fail-on HIGH` still passes when a rule it relies on cannot run. Set `rules_fail_fast: true` in the CI config (or pass `--fail-fast`) so a broken rule fails the job.

| `on_error` | Default | `--fail-fast` |
| :--- | :--- | :--- |
| `warn` (default) | Printed; the run continues | Printed; the run stops |
| `ignore` | Runtime problems are silent; load-time problems are still printed; the run continues | Printed; the run stops |
| `fail` | Printed; the run stops | Printed; the run stops |

Load-time problems (an unknown field, a `when` that does not compile) are printed even with `on_error: ignore`, because a rule that never ran should not be silent. When a problem is fatal, `anydiff` still reports each one, then exits `1` with a summary line and no stack trace. Every rule is checked at load, so all load-time problems appear first. A problem found while a rule runs stops the run at once, so later rules do not run:

```text
$ terraform show -json tfplan | anydiff tf -c .anydiff.yaml --fail-fast
anydiff: rule "flag-s3-update": unknown field "updatez" in data.digest.changes (known: creations, destructions, drift, failed_checks, moves, output_changes, updates)
anydiff tf: rule "flag-s3-update" stopped the run (fail-fast); 1 rule problem reported
```

The summary line names the rule whose problem stopped the run and why: `(fail-fast)`, or `(on_error: fail)` when only that rule's own setting made the problem fatal. It does not repeat the problem. The count covers every problem reported so far, warnings included, so it can be higher than the number of rules that stopped the run. A runtime stop looks the same:

```text
$ terraform show -json tfplan | anydiff tf -c .anydiff.yaml --enable-hooks
anydiff: rule "flaky-exec": command failed: exit status 3
anydiff tf: rule "flaky-exec" stopped the run (on_error: fail); 1 rule problem reported
```

**Hooks and Go detectors are unchanged.** `on_error` for hooks still defaults to `fail`, and `--fail-fast` does not cover hook failures. A Go detector registered with `anydiff.WithDetector` still aborts the run when it returns an error or panics.

#### The Field Check

An `expr` rule is compiled once, before any input is read. A misspelled field such as `data.digest.changes.updatez` would otherwise evaluate to `null` and the rule would never fire, with no sign that anything is wrong. To catch it, `anydiff` also checks each field the `when` reads against the data shape of the adapter being run, and reports unknown ones:

```text
anydiff: rule "flag-s3-update": unknown field "updatez" in data.digest.changes (known: creations, destructions, drift, failed_checks, moves, output_changes, updates)
```

By default this is a warning and the rule still runs, since it may fire for other reasons. A `when` that does not compile is reported too, and by default the rule is skipped. Both are fatal under `--fail-fast` or `on_error: fail`. In the reported path, `[]` stands for any list element and `<key>` for any map key.

The check follows `a.b.c`, `a?.b`, `a["b"]`, `a[0]`, the `.field` and `#.field` forms inside predicates (`any`, `all`, `filter`, `count`, and so on), and `let` and `??`. A list keeps its element type through `filter`, `sort`, `sortBy`, `reverse`, `take`, and slicing (`a[1:3]`), and `first`, `last`, `find`, and `findLast` return one element, so `any(sortBy(data.digest.changes.drift, .address), {.adress == "x"})` is caught. It works from the schema of the digest, not from your data, so a field that is empty and left out of the JSON is still known. It adds no cost when a rule evaluates.

A rule without `adapter:` runs on every adapter, so it is checked against the adapter being run. If the unknown field exists on another adapter, the message says so, and it is only a warning: it never stops the run, even under `--fail-fast` or `on_error: fail`, because the rule may be written for several adapters. A field that no adapter has is a real typo and is treated like any other unknown field:

```text
anydiff: rule "flag-s3-update": unknown field "files" in data.digest.changes (known: creations, destructions, drift, failed_checks, moves, output_changes, updates) (rule has no adapter:; set adapter: repo if it targets one adapter only)
```

**What the check cannot see.** It cannot look inside free-form values, so a typo there goes unreported:

* The contents of `meta`, `data.digest.metadata.extra`, and the `evidence` and `key_attributes` maps of anomalies and resources.
* Attribute values (`before`, `after`, `value`) in diffs.
* Map keys, such as the attribute names under `diff` and the keys of `stats` (`data.digest.stats.delete`). The fields under a key are still checked, so `.diff.acl.value_chagned` is reported.
* Anything after `map(...)`, `groupBy(...)`, `concat(...)`, `uniq(...)`, any other function call, arithmetic, or a dynamic index key, because the type is no longer known. Only the list builtins named above keep it.

Hooks are not field-checked.

### Built-in Detectors and Policy

Built-in detectors are optional. You can run your own rules alongside them, or turn them off and run only your rules.

**Turn off all built-in detectors.** Set `builtin_detectors: false` in `.anydiff.yaml` and pass the file with `-c`. There is no CLI flag for this setting.

```yaml
# .anydiff.yaml
builtin_detectors: false

rules:
  - name: guard-bulk-deletion
    adapter: tf
    when: '(data.digest.stats.delete ?? 0) >= 20'
    code: TF_TEAM_BULK_DELETE
    severity: HIGH
    summary: "Plan deletes 20 or more resources."
```

```bash
terraform show -json tfplan | anydiff tf -c .anydiff.yaml
```

**Turn off only some built-in detectors.** Keep `builtin_detectors` at its default (`true`) and list the codes you don't want under `anomalies.disabled`:

```yaml
anomalies:
  disabled:
    - K8S_DEFAULT_NAMESPACE
    - REPO_UNPINNED_DEPENDENCY
```

From Go, set `cfg.DisableBuiltinDetectors = true` (see the [Go SDK Guide](../developers/sdk.md#5-configuration)).

How policy applies:

* **`anomalies.disabled` and `anomalies.severity_overrides`** apply to rule codes exactly as they apply to built-in codes.
* The 11 Terraform built-in codes were renamed with a `TF_` prefix. The old unprefixed codes are still accepted in both lists; see [Renamed Terraform Codes](anomaly-codes.md#5-renamed-terraform-codes).
* Addresses flagged by rules are protected from collapsing, and rule anomalies honour `--filter`, like built-in anomalies.

### Rules from Go (SDK)

Rules come in three kinds that share one contract: `type: expr` and `type: exec` (declared under `rules:` in YAML or as `config.RuleConfig` in Go), and Go detectors registered with `anydiff.WithDetector`. All of them run in the `detect` stage, raise findings in your own terms, appear in the glossary as `rule:<name>`, and follow `anomalies.disabled`, `severity_overrides`, collapse protection, and `--filter`. See the [Go SDK Guide](../developers/sdk.md#6-rules) for examples and the Go detector contract. Config rules (`expr` and `exec`) follow the warn-or-stop behaviour in [Rule Problems and Fail-Fast](#rule-problems-and-fail-fast) from Go too, through `anydiff.WithFailFast` and `Result.RuleProblems` ([details](../developers/sdk.md#63-config-rule-problems)); Go detectors still abort the run on an error.

### Self-Describing Anomaly Glossary

Whenever any anomaly fires (built-in or rule), `anydiff` includes **only the triggered codes** in `anomaly_glossary` (JSON) and `### Anomaly Glossary` (Markdown). A rule's entry comes from its `title` and `description`. An exec rule can also return a `"glossary": { "<CODE>": { "title": "...", "description": "..." } }` map for extra codes it raises.

---

## 6. Pipeline Hooks (`type: expr` & `type: exec`)

Hooks transform data and integrate with other systems; they cannot raise, remove, or rewrite anomalies: `anydiff` restores the pre-hook `anomalies` after every `post_classify` and `pre_render` stage, whether a hook returned a `digest` patch or, as an in-process Go `HookFunc`, edited the live digest directly (use [rules](#5-writing-rules-rules) to raise them and `anomalies.disabled` to suppress them). `anydiff` runs **4 post-redaction hook stages** identically across `tf`, `k8s`, and `repo`:

| Stage | Typical Use |
| :--- | :--- |
| `pre_classify` | Drop addresses, override risk tiers, or edit redacted resources before classification. |
| `post_classify` | Edit the classified digest, or exclude addresses from built-in heuristic detectors (`excluded_from_heuristics`). |
| `pre_render` | Edit the final digest, switch format, or change `max_output_bytes`. |
| `post_render` | Rewrite or post the rendered output. |

Any hook can `abort` the run or set shared `meta`. What else a hook can do depends on its type:

| Hook type | Can do | Runs |
| :--- | :--- | :--- |
| `type: expr` | `action` (`continue` / `abort`, with `message`) and `set_meta` when its `when` matches, and on `pre_classify` only, dropping items with `drop_where`. It cannot override risk tiers, scrub values, set `excluded_from_heuristics`, or edit the digest, format, or output. | Always (sandboxed) |
| `type: exec` | Everything an `expr` hook can, plus a stage-specific `data` patch (the edits in the stage table above). | Only with `--enable-hooks` (config) or via `--hook <stage>=<command>` |
| Go `HookFunc` (SDK) | Same as `exec`, in process. | Always (registered in code) |

#### Dropping Noise with `drop_where`

A `pre_classify` `expr` hook can drop noisy items conditionally. `drop_where` is checked against every entry in `data.resources` and `data.drift`, with `.` as the item; `context`, `data`, and `meta` stay reachable, and `when` (optional here) gates the whole hook. Matching items are removed before classification, so changes, stats, detectors, and rules never see them.

```yaml
hooks:
  pre_classify:
    - name: drop-monitoring-updates
      adapter: tf
      type: expr
      drop_where: '.module_address startsWith "module.monitoring" && "update" in .actions'

    - name: drop-generated-dashboards
      adapter: k8s
      type: expr
      drop_where: '.type == "ConfigMap" && .name startsWith "grafana-dashboard-" && .module_address != "prod"'

    - name: drop-docs
      adapter: repo
      type: expr
      when: 'meta.docs_pr ?? false'
      drop_where: '.address startsWith "docs/"'
```

Every adapter uses the same item fields:

| Field | `tf` | `k8s` | `repo` |
| :--- | :--- | :--- | :--- |
| `.address` | Resource address | Object address | File path |
| `.module_address` | Module address | Namespace | Directory |
| `.type` | Resource type | Kind | File category |
| `.name` | Resource name | Object name | File name |
| `.actions` | Plan actions | `create` / `update` / `delete` / `inspect` | Diff status |

Drops are never silent. Every hook that removes something, of any type and whether through `drop_where`, `drop_addresses`, or a rewritten list, is listed in `metadata.dropped` with the addresses it removed, and the reports show `Dropped 3 by hook drop-monitoring-updates` (table) or `- **Dropped by hooks:** …` (Markdown), so a reviewer can see what a PR's config hid.

**For more flexibility, use a `type: exec` hook.** `drop_where` only matches items against fields already in the payload. An `exec` hook (or a Go hook in the SDK) can decide from anything: an ownership file, a service catalog, a change ticket, or an API. It can return `drop_addresses`, `risk_tier_overrides`, and edited resources in `pre_classify`, set `excluded_from_heuristics` in `post_classify`, and patch the digest or output in later stages. Config-defined `exec` hooks run only with `--enable-hooks`, so keep them to trusted pipelines.

For a single run, `--filter` narrows the output to one prefix; to silence a finding, use `anomalies.disabled`.

For the exact JSON schemas of every stage's `data` payload and `HookResponse.data` patch rules, see the [Hook & Data Schema Reference](../reference/hook-data-reference.md).

### Do I Need a Hook?

Usually not. Hooks are optional: if you only want findings in your team's own terms, `rules:` is all you need. Rules decide what gets reported; hooks control the data, the flow, and integrations.

| You want to… | Use | Hook type |
| :--- | :--- | :--- |
| Raise a finding with your own code, severity, and recommendation | A [rule](#5-writing-rules-rules) | — (no hook) |
| Silence or re-rank a finding | `anomalies.disabled` / `anomalies.severity_overrides` | — (no hook) |
| Tag the run with context that later hooks or rules read | Any hook with `set_meta` | `expr`, `exec`, or Go |
| Stop the run (for example, production changes without a ticket) | Any hook with `action: abort` | `expr`, `exec`, or Go |
| Drop noisy addresses by a condition | A `pre_classify` hook with `drop_where` | `expr`, `exec`, or Go |
| Drop by outside knowledge, override risk tiers, or scrub extra values before classification | A `pre_classify` hook | `exec` or Go |
| Keep addresses away from the built-in detectors | A `post_classify` hook (`excluded_from_heuristics`) | `exec` or Go |
| Adjust the digest, format, or output budget just before rendering | A `pre_render` hook | `exec` or Go |
| Send results elsewhere: wrap the output, audit logs, metrics, chat | A `post_render` hook | `exec` or Go |

Only the first five rows work from plain YAML without `--enable-hooks`. Anything that changes data or talks to other systems needs an `exec` hook (gated by `--enable-hooks`, so not for untrusted PRs) or an in-process Go hook.

Hooks and rules compose through `meta`: a hook records context, and a rule turns it into a finding. Rules read `meta` but cannot write it.

```yaml
hooks:
  post_classify:
    - name: mark-prod
      adapter: tf
      type: expr
      when: 'any(data.digest.changes?.destructions?.replacements ?? [], {.address startsWith "module.prod."})'
      set_meta:
        prod_touched: true

rules:
  - name: prod-replacement
    adapter: tf
    when: 'meta.prod_touched ?? false'
    code: TF_TEAM_PROD_REPLACEMENT
    severity: HIGH
    summary: "This plan replaces resources in the prod module."
    recommendation: "Get sign-off from the prod owners before applying."
```

### Security Model

1. **No `pre_redact` stage:** Mandatory secret redaction always executes before `pre_classify`. Every hook and rule receives `context.redacted: true`.
2. **Safe on untrusted PRs:** `type: expr` hooks and rules in `.anydiff.yaml` are sandboxed and always run without `--enable-hooks`. `type: exec` hooks and rules in `.anydiff.yaml` **only execute when `--enable-hooks` is passed** (skipped with a `stderr` warning otherwise). Ad-hoc CLI `--hook <stage>=<cmd>` hooks are trusted directly.

```bash
# Capture the post_render request (includes the rendered output) for an integration
anydiff tf -i plan.json -f markdown --hook 'post_render=sh -c "cat > /tmp/post-render.json"'
```

---

## 7. CI & GitOps Integration Recipes

Each adapter consumes a standard artifact that CI/GitOps pipelines already generate—no live cluster credentials are required for `anydiff k8s`, and `anydiff repo` never invokes `git` internally.

| Adapter | Main Input | Typical GitOps Role |
| :--- | :--- | :--- |
| **`anydiff tf`** | `terraform show -json` / `tofu show -json` plan output | Pre-apply IaC review & severity gate |
| **`anydiff k8s`** | Rendered plain Kubernetes YAML (file, directory, or multi-doc `---` stream), optionally paired with `--base` | Pre-merge ArgoCD / Flux / Helm / Kustomize review without cluster access |
| **`anydiff repo`** | Unified `git diff <base>...<head>` | Every PR: secrets, CI/control-plane edits, version drift, breaking bumps, lockfiles |

### 7.1 Producing Inputs for `anydiff k8s` in GitOps Repos

Use **diff mode** (`--base <old> --input <new>`) in pull requests so diff-only anomalies (`K8S_IMMUTABLE_FIELD_CHANGE`, `K8S_STATEFUL_WORKLOAD_REMOVAL`) fire alongside security and workload checks.

#### Plain YAML / Flux / ArgoCD Manifest Repo

```bash
git worktree add /tmp/base origin/main
anydiff k8s --base /tmp/base/clusters/prod --input ./clusters/prod \
  -c rules/kubernetes.yaml -f markdown --fail-on HIGH > k8s-summary.md
git worktree remove /tmp/base
```

#### Kustomize Overlay Repo

```bash
git worktree add /tmp/base origin/main
kustomize build /tmp/base/overlays/prod > /tmp/base.yaml
kustomize build ./overlays/prod         > /tmp/head.yaml
git worktree remove /tmp/base

anydiff k8s --base /tmp/base.yaml --input /tmp/head.yaml \
  -c .anydiff.yaml -f markdown --fail-on HIGH > k8s-summary.md
```

#### Helm Chart / Values Repo

```bash
git worktree add /tmp/base origin/main
helm template app /tmp/base/charts/app -f /tmp/base/values/prod.yaml > /tmp/base.yaml
helm template app ./charts/app         -f ./values/prod.yaml         > /tmp/head.yaml
git worktree remove /tmp/base

anydiff k8s --base /tmp/base.yaml --input /tmp/head.yaml \
  -c .anydiff.yaml -f markdown --fail-on HIGH > k8s-summary.md
```

#### ArgoCD Live vs. Desired Comparison (Optional)

```bash
argocd app manifests my-app --source live > /tmp/live.yaml
kustomize build ./overlays/prod           > /tmp/head.yaml
anydiff k8s --base /tmp/live.yaml --input /tmp/head.yaml -f markdown > k8s-drift.md
```

### 7.2 GitHub Actions Example (Combined Monorepo PR Workflow)

```yaml
name: anydiff PR Review
on:
  pull_request:
    branches: [main]

jobs:
  anydiff:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0 # required for git diff origin/main...HEAD and git worktree

      # 1. Repository git diff (always fast; catches secrets, CI edits, version drift)
      - name: Digest repo diff
        run: |
          git diff origin/${{ github.base_ref }}...HEAD \
            | anydiff repo -c .anydiff.yaml -f markdown --fail-on CRITICAL > repo.md

      # 2. Kubernetes manifests (Kustomize / Helm / plain YAML)
      - name: Digest Kubernetes manifests
        run: |
          git worktree add /tmp/base origin/${{ github.base_ref }}
          kustomize build /tmp/base/deploy/prod > /tmp/base.yaml
          kustomize build ./deploy/prod         > /tmp/head.yaml
          git worktree remove /tmp/base
          anydiff k8s --base /tmp/base.yaml --input /tmp/head.yaml \
            -c .anydiff.yaml -f markdown --fail-on HIGH > k8s.md

      # 3. Terraform / OpenTofu plan (run after terraform plan -out=tfplan)
      - name: Digest Terraform plan
        run: |
          terraform show -json tfplan \
            | anydiff tf -c .anydiff.yaml -f markdown --fail-on HIGH > tf.md
```

### 7.3 GitLab CI Example

```yaml
anydiff:mr-review:
  stage: test
  rules:
    - if: $CI_PIPELINE_SOURCE == "merge_request_event"
  variables:
    GIT_DEPTH: "0"
  script:
    - git fetch origin "$CI_MERGE_REQUEST_TARGET_BRANCH_NAME"
    - git diff "origin/$CI_MERGE_REQUEST_TARGET_BRANCH_NAME...HEAD" | anydiff repo -c .anydiff.yaml -f markdown --fail-on CRITICAL > repo-summary.md
    - |
      git worktree add /tmp/base "origin/$CI_MERGE_REQUEST_TARGET_BRANCH_NAME"
      helm template app /tmp/base/charts/app -f /tmp/base/values/prod.yaml > /tmp/base.yaml
      helm template app ./charts/app         -f ./values/prod.yaml         > /tmp/head.yaml
      git worktree remove /tmp/base
      anydiff k8s --base /tmp/base.yaml --input /tmp/head.yaml -c .anydiff.yaml -f markdown --fail-on HIGH > k8s-summary.md
  artifacts:
    when: always
    paths:
      - repo-summary.md
      - k8s-summary.md
```

> **AI Agent CI Tip:** Run the same commands with `-f json --max-output-bytes 24000` so an AI code review agent reads the compact structured digest + `anomaly_glossary` first and only drills down with `--filter` or inspects raw files when anomalies occur.

---

## 8. Glossary of Terms

| Term | Definition |
| :--- | :--- |
| **Adapter** | A domain-specific plugin (`terraform`, `kubernetes`, `repo`) implementing parsing, secret redaction, classification, built-in detectors, Markdown section rendering, and budget trimming on top of `anydiff`'s shared pipeline. |
| **Two-Sided Union Redaction** | In `anydiff tf`, redacting *both* `before` and `after` at any path where *either* `before_sensitive` or `after_sensitive` is `true`, preserving `value_changed` (`true`/`false`/`null` if unknown). |
| **Fresh Module vs. Existing Module** | In `anydiff tf`, newly created resources whose `module_address` is absent from `prior_state` are aggregated into `fresh_modules`; those in an existing `module_address` appear in `existing_module_additions`. |
| **State Forget (`removed` block)** | Terraform/OpenTofu `actions: ["forget"]` (`removed { lifecycle { destroy = false } }`): removes a resource from state without destroying live infrastructure. Not flagged as an anomaly by default. |
| **Snapshot vs. Diff Mode (`k8s`)** | `anydiff k8s -i <path>` inspects a single manifest set (`snapshot`); `anydiff k8s --base <old> -i <new>` diffs two manifest sets by `(group, kind, namespace, name)` (`diff`). |
| **Collapsed Group** | Five or more (configurable via `--collapse-threshold`) identical non-anomalous changes summarized into one entry (`collapsed: true`, `count`, `sample_addresses`/`sample_paths`). `STATEFUL` items and anomalous items never collapse. |
| **Anomaly Glossary** | Deduplicated `anomaly_glossary` map (JSON) and `### Anomaly Glossary` subsection (Markdown) explaining only the anomaly codes actually triggered in the current run. |
| **Input Hash (`input_hash`)** | Deterministic `"sha256:..."` hash of normalized input passed in `HookContext` for caching and traceability. |
