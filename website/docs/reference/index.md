# anydiff Configuration & CLI Reference

This document is the complete reference for `.anydiff.yaml` configuration fields, built-in defaults, `rules:` definitions, `type: expr` and `type: exec` hook definitions (including `set_meta` and `meta` propagation), and CLI subcommands/flags.

- For the exact JSON `data` schemas passed to hooks and per-adapter `changes` / `stats` fields, see [Hook & Data Schema Reference](hook-data-reference.md).
- For all 26 built-in anomaly codes, see [Anomaly Codes & Rule Catalog](../user-guide/anomaly-codes.md).

---

## 1. Configuration Loading & Precedence

`anydiff` only loads a config file when explicitly passed via `--config` / `-c` (there is no implicit auto-discovery).

**Precedence (highest to lowest):**

1. Explicit CLI flags (`--collapse-threshold`, `--max-diff-bytes`, `--max-output-bytes`)
2. `.anydiff.yaml` passed via `-c` / `--config`
3. Built-in defaults

### Full `.anydiff.yaml` Skeleton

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

identity_fields:
  - arn
  - cluster_name

standalone_allowlist:
  resource_types:
    - random_uuid
  address_prefixes:
    - local_file.

drift:
  ignore_attributes:
    - aws_ecs_service.desired_count
    - "*_custom_timestamp"
  provider_managed_attributes:
    - custom_computed_field
  ignore_unconfigured: true
  ignore_null_to_empty: true

risk_tiers:
  stateful:
    - custom_database_*
  security:
    - custom_iam_*
  network:
    - custom_gateway_*

builtin_detectors: true

rules_fail_fast: false

rules: []

hooks:
  pre_classify: []
  post_classify: []
  pre_render: []
  post_render: []
```

---

## 2. Core Configuration Sections

### 2.1 `replace_defaults`

| Field | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `replace_defaults` | `bool` | `false` | Controls how `identity_fields`, `standalone_allowlist`, `drift.provider_managed_attributes`, and `risk_tiers` merge with built-in defaults. When `false`, configured lists **extend** defaults (deduplicated). When `true`, any specified section replaces the built-in list outright. |

### 2.2 `thresholds`

| Field | Type | Default | Constraint | CLI Override | Used By |
| :--- | :--- | :---: | :--- | :--- | :--- |
| `count_shift_similarity` | `float` | `0.70` | `(0, 1]` | — | `tf` (`TF_COUNT_INDEX_SHIFT` detector) |
| `unmapped_rename_similarity` | `float` | `0.75` | `(0, 1]` | — | `tf` (`TF_POSSIBLE_MISSING_MOVED_BLOCK` detector) |
| `collapse_count` | `int` | `5` | `>= 0` (`0` disables) | `--collapse-threshold` | `tf`, `k8s`, `repo` |
| `max_diff_bytes` | `int` | `4096` | `>= 0` (`0` = unlimited) | `--max-diff-bytes` | `tf`, `k8s` |
| `max_output_bytes` | `int` | `0` | `>= 0` (`0` = unlimited) | `--max-output-bytes` | `tf`, `k8s`, `repo` |

### 2.3 `anomalies`

| Field | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `anomalies.disabled` | `string[]` | `[]` | Anomaly codes to suppress (case-insensitive, normalized to uppercase). Applies to both built-in detectors and `rules:`. |
| `anomalies.severity_overrides` | `map[string]Severity` | `{}` | Map of anomaly code to `LOW`, `MEDIUM`, `HIGH`, or `CRITICAL`. |

The 11 Terraform built-in codes carry a `TF_` prefix (for example `TF_OUT_OF_BAND_DRIFT`). The legacy unprefixed codes (`OUT_OF_BAND_DRIFT`) are still accepted in both `anomalies.disabled` and `anomalies.severity_overrides`. If a code is set in `severity_overrides` under both its new and legacy names, the new code wins. See [Renamed Terraform Codes](../user-guide/anomaly-codes.md#5-renamed-terraform-codes).

### 2.4 `identity_fields`

List of attribute names extracted into `key_attributes` (for `tf` and `k8s`) and used for identity-conflict checks in `tf` rename/shift heuristics.

**Built-in defaults:** `name`, `cidr_block`, `subnet_id`, `bucket`, `arn`, `key`, `hostname`, `endpoint`.

### 2.5 `standalone_allowlist` (`anydiff tf`)

Exempts root-module resources (`module_address == ""`) from `TF_STANDALONE_NEW_RESOURCE` and `TF_STANDALONE_RESOURCE_CHANGE`.

| Field | Type | Built-in Defaults | Matching Rule |
| :--- | :--- | :--- | :--- |
| `standalone_allowlist.resource_types` | `string[]` | `random_id`, `time_static`, `terraform_data` | Exact match or glob (`*`) against resource `type`. |
| `standalone_allowlist.address_prefixes` | `string[]` | `null_resource.` | Prefix match (`strings.HasPrefix`) against resource `address`. |

### 2.6 `drift` (`anydiff tf`)

Controls out-of-band drift noise filtering for `changes.drift` and `TF_OUT_OF_BAND_DRIFT` so provider-managed attributes and unset-to-zero normalizations do not trigger false-positive drift anomalies.

| Field | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `drift.ignore_attributes` | `string[]` | `[]` | User-defined glob patterns (`*`, `?`) of attribute names (e.g. `desired_count`, `*_custom_time`), dotted nested paths (e.g. `metadata.annotations`), or resource-type-scoped attributes (e.g. `aws_ecs_service.desired_count`) that are **always** ignored during drift analysis, even if configured in HCL. |
| `drift.provider_managed_attributes` | `string[]` | Built-in multi-cloud list | Glob patterns of provider/system-managed read-only attributes ignored unless explicitly configured in `plan.configuration`. Extends built-in defaults unless `replace_defaults: true`. |
| `drift.ignore_unconfigured` | `bool` | `true` | When `plan.configuration` is present for a resource, ignores drifted attributes absent from its HCL `expressions` unless `plan.resource_changes` concretely reconciles that attribute to a known value. Whole-resource out-of-band deletions/creations are always reported. |
| `drift.ignore_null_to_empty` | `bool` | `true` | Ignores `null <-> []`, `null <-> {}`, `null <-> false`, `null <-> ""`, and `null <-> 0` normalizations (both top-level and recursively inside nested blocks/maps/lists). Real changes (e.g. `null -> true`, `true -> false`, `null -> ["sg-1"]`, `["sg-1"] -> []`) are always preserved. |

**Built-in `drift.provider_managed_attributes` defaults:** `id`, `arn`, `uid`, `unique_id`, `self_link`, `*restorable_time`, `last_modified`, `last_modified_*`, `last_updated`, `last_updated_*`, `last_sync_time`, `last_transition_time`, `last_applied_time`, `created_at`, `updated_at`, `modified_at`, `create_time`, `update_time`, `modify_time`, `create_date`, `modified_date`, `creation_timestamp`, `deletion_timestamp`, `update_timestamp`, `modified_timestamp`, `etag`, `*_etag`, `fingerprint`, `*_fingerprint`, `resource_version`, `observed_generation`, `metageneration`, `generation`, `reconciling`.

### 2.7 `risk_tiers`

Glob patterns (`*` wildcard) classifying resource types/kinds into risk tiers. Evaluation precedence is strictly **`STATEFUL` > `SECURITY` > `NETWORK` > `STANDARD`**.

| Field | Built-in Defaults |
| :--- | :--- |
| `risk_tiers.stateful` | `aws_db_instance`, `aws_rds_cluster`, `aws_s3_bucket`, `aws_dynamodb_table`, `aws_ebs_volume`, `aws_kms_key`, `aws_efs_file_system`, `aws_elasticache_cluster`, `aws_elasticache_replication_group`, `aws_redshift_cluster`, `aws_opensearch_domain`, `google_sql_database_instance`, `google_storage_bucket`, `google_compute_disk`, `google_kms_crypto_key`, `google_spanner_instance`, `google_bigquery_dataset`, `azurerm_mssql_database`, `azurerm_storage_account`, `azurerm_managed_disk`, `azurerm_cosmosdb_account`, `azurerm_key_vault`, `kubernetes_persistent_volume_claim`, `kubernetes_persistent_volume` |
| `risk_tiers.security` | `aws_iam_*`, `aws_security_group*`, `aws_network_acl*`, `google_project_iam_*`, `google_folder_iam_*`, `google_organization_iam_*`, `google_service_account*`, `google_compute_firewall*`, `azurerm_role_assignment`, `azurerm_network_security_group*`, `azurerm_key_vault_access_policy`, `kubernetes_cluster_role*`, `kubernetes_role*`, `vault_*` |
| `risk_tiers.network` | `aws_vpc`, `aws_subnet`, `aws_route*`, `aws_ec2_transit_gateway*`, `aws_lb*`, `aws_alb*`, `aws_nat_gateway`, `aws_internet_gateway`, `aws_eip`, `google_compute_network`, `google_compute_subnetwork`, `google_compute_router*`, `google_compute_forwarding_rule*`, `azurerm_virtual_network`, `azurerm_subnet`, `azurerm_route*`, `azurerm_lb*`, `azurerm_application_gateway` |

*(For `anydiff k8s`, built-in Kind classifications such as `StatefulSet`, `Secret`, `ClusterRole`, `Ingress` are combined with `risk_tiers` globs. For `anydiff repo`, risk tiers are derived from file path categories unless overridden by `pre_classify` hooks.)*

### 2.8 `builtin_detectors`

| Field | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `builtin_detectors` | `bool` | `true` | Runs the 26 built-in detectors. Set `false` so only `rules:` run. To turn off individual codes, use `anomalies.disabled`. |

### 2.9 Top-Level `rules`

Rules raise anomalies in the `detect` stage. They run after the built-in detectors, in declaration order, and only for the matching adapter. See [Writing Rules](../user-guide/index.md#5-writing-rules-rules) for a walkthrough.

A problem with a rule is printed on `stderr` and, by default, the run continues. The top-level `rules_fail_fast` key (or `--fail-fast`) stops the run instead; see [Rule Problems and Fail-Fast](../user-guide/index.md#rule-problems-and-fail-fast).

| Field | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `rules_fail_fast` | `bool` | `false` | Top-level key. Stop the run (exit `1`) on any problem with a `rules:` entry instead of warning on `stderr`. Overrides every rule's `on_error`, including `ignore`. It is ORed with `--fail-fast` and `anydiff.WithFailFast`, so `true` here cannot be turned off from the CLI or SDK. Does not apply to hooks. |

Each entry under `rules:` has these fields:

| Field | Type | Required | Default | Description |
| :--- | :--- | :---: | :--- | :--- |
| `name` | `string` | **Yes** | — | Unique rule name. Used in diagnostics and as glossary `source: "rule:<name>"`. |
| `adapter` | `string` | No | `""` (all adapters) | `tf` / `terraform`, `k8s` / `kubernetes`, or `repo`. |
| `type` | `string` | No | `"expr"` | `"expr"` (sandboxed, always runs) or `"exec"` (subprocess, needs `--enable-hooks`). |
| `when` | `string` | `expr` only | — | Boolean [`expr-lang/expr`](https://expr-lang.org) expression over `{schema_version, stage, context, data, meta}`. Rejected on `exec` rules. Field names are checked against the adapter's data shape when the config loads (see [The Field Check](../user-guide/index.md#the-field-check)). |
| `command` | `string[]` | `exec` only | — | Executable and arguments (no shell). Rejected on `expr` rules. |
| `timeout` | `duration` | No | `"5s"` | `exec` only. Go duration string, `> 0`. |
| `env` | `map[string]string` | No | `{}` | `exec` only. Extra environment variables. |
| `on_error` | `string` | No | `"warn"` | `"warn"` (print the problem on `stderr` and continue), `"ignore"` (stay silent about errors raised while the rule runs; load-time problems such as an unknown field are still printed), or `"fail"` (any problem with this rule stops the run, exit `1`). `--fail-fast` and `rules_fail_fast` override it, including `"ignore"`. Unlike hooks (default `"fail"`), rules default to `"warn"`. |
| `code` | `string` | `expr` only | — | Anomaly code (normalized to uppercase). For `exec`, the default for anomalies without a code. |
| `severity` | `string` | `expr` only | — | `LOW`, `MEDIUM`, `HIGH`, or `CRITICAL`. For `exec`, the default severity. |
| `summary` | `string` | `expr` only | — | One-line finding summary. For `exec`, the default summary. |
| `address` | `string` | No | `""` | Static display label (e.g. `plan.forgets`, `k8s/rbac`), not a data path. Sets `module_managed: true` if it starts with `module.`. |
| `risk_tier` | `string` | No | `""` | `STATEFUL`, `SECURITY`, `NETWORK`, or `STANDARD`. |
| `title` | `string` | No | `code` | Glossary title for `code`. |
| `description` | `string` | No | `summary` | Glossary description for `code`. |
| `recommendation` | `string` | No | `""` | Suggested remediation (also copied into the glossary entry). |

Rule data (`data.digest`, `data.anomalies`) and the exec rule `stdin` / `stdout` contract are in the [Hook & Data Schema Reference](hook-data-reference.md#23-detect-stage-rules-payload).

#### Example Rules

```yaml
rules:
  - name: flag-large-k8s-deletion
    adapter: k8s
    when: '(data.digest.stats.delete ?? 0) >= 10'
    code: K8S_LARGE_MANIFEST_BLAST_RADIUS
    severity: HIGH
    address: k8s/diff
    title: "Large Kubernetes Deletion Blast Radius"
    summary: "This diff deletes 10 or more Kubernetes resources."
    recommendation: "Split the change or confirm the deletions are intended."

  - name: escalate-privileged-in-prod
    adapter: k8s
    when: 'any(data.anomalies, {.code == "K8S_PRIVILEGED_CONTAINER"}) && any(data.digest.changes?.updated ?? [], {(.namespace ?? "") == "prod"})'
    code: K8S_PROD_PRIVILEGED_CHANGE
    severity: CRITICAL
    summary: "A privileged container change touches the prod namespace."
```

---

## 3. Hook Configuration (`hooks.<stage>[]`)

Hooks transform data and integrate with other systems. They cannot raise, remove, or rewrite anomalies: a `digest` patch keeps the existing `anomalies` and `anomaly_glossary`. Use [`rules`](#29-top-level-rules) to raise anomalies and `anomalies.disabled` to suppress them.

Valid `<stage>` keys (executed in this order):

1. `pre_classify`
2. `post_classify`
3. `pre_render`
4. `post_render`

Within each stage, `.anydiff.yaml` hooks matching the active adapter execute first in declaration order, followed by ad-hoc CLI `--hook <stage>=<command>` hooks in flag order.

### 3.1 Common Fields (Both `type: expr` and `type: exec`)

| Field | Type | Required | Default | Description |
| :--- | :--- | :---: | :--- | :--- |
| `name` | `string` | No | `<stage>[<index>]` | Identifier used in diagnostics and error messages. |
| `adapter` | `string` | No | `""` (all adapters) | Restricts the hook to one adapter: `tf` / `terraform`, `k8s` / `kubernetes`, or `repo`. |
| `type` | `string` | **Yes** | — | `"expr"` (sandboxed in-process expression) or `"exec"` (external subprocess). |
| `on_error` | `string` | No | `"fail"` | Error policy on runtime, timeout, or response-decode errors: `"fail"` (abort pipeline, exit `1`), `"warn"` (log to `stderr` and continue), or `"ignore"` (silently continue). Does **not** suppress an explicit `action: "abort"`. Rules default to `"warn"` instead, and `--fail-fast` does not apply to hooks. |

---

### 3.2 `type: expr` Fields

Sandboxed in-process expressions compiled with [`expr-lang/expr`](https://expr-lang.org) (`expr.AsBool()`, `expr.AllowUndefinedVariables()`). They always execute without needing `--enable-hooks`.

| Field | Type | Required | Default | Description |
| :--- | :--- | :---: | :--- | :--- |
| `when` | `string` | **Yes**, unless `drop_where` is set | `true` with `drop_where` | Boolean expression evaluated against `{schema_version, stage, context, data, meta}`. If `false`, the hook returns `{action: "continue"}` with no side effects. |
| `drop_where` | `string` | No (`pre_classify` only) | — | Per-item condition over every entry in `data.resources` and `data.drift` (`.` is the item; `context`, `data`, `meta` stay reachable). Each match is dropped before classification, as if returned in `drop_addresses`, and recorded in `metadata.dropped`. |
| `action` | `string` | No | `"continue"` | Action when `when` evaluates to `true` (or always, when only `drop_where` is set): `"continue"` or `"abort"`. `abort` cannot be combined with `drop_where`. |
| `message` | `string` | No | `""` | Human-readable error message printed to `stderr` when `action: "abort"` triggers. |
| `set_meta` | `map[string]any` | No | `nil` | Key-value pairs shallow-merged into shared pipeline `meta` when `when` is `true` (see Section 4). |

**Disallowed / unused on `type: expr`:**

- `command`: rejected with a config validation error.
- `timeout`, `env`: parsed if present but unused (in-process evaluation).
- `response.data`: `type: expr` hooks cannot mutate stage `data`, except dropping items through `drop_where`. For anything more flexible (computing drops from external sources, risk-tier overrides, data edits), use `type: exec`.

#### Example `type: expr` Hook (Using `drop_where`)

```yaml
hooks:
  pre_classify:
    - name: drop-monitoring-updates
      adapter: tf
      type: expr
      when: 'context.filter == ""'
      drop_where: '.module_address startsWith "module.monitoring" && "update" in .actions'
```

`drop_where` must be a single condition that evaluates to a boolean for each item; a non-boolean result is a hook error (subject to `on_error`).

#### Example `type: expr` Hooks (Using `set_meta` and `action: abort`)

```yaml
hooks:
  post_classify:
    - name: tag-prod-k8s-change
      adapter: k8s
      type: expr
      when: 'any(data.digest.changes.updated, {(.namespace ?? "") == "prod"}) || any(data.digest.changes.deleted, {(.namespace ?? "") == "prod"})'
      set_meta:
        touches_prod: true
        required_approver: platform-sre

  pre_render:
    - name: block-prod-critical-anomalies
      adapter: k8s
      type: expr
      when: '(meta.touches_prod ?? false) && any(data.digest.anomalies, {.severity == "CRITICAL"})'
      action: abort
      message: "Blocked: CRITICAL anomaly detected on prod namespace."
```

---

### 3.3 `type: exec` Fields

External executable hooks communicating via `HookRequest` JSON on `stdin` and `HookResponse` JSON on `stdout` (`stderr` is forwarded directly to `anydiff`'s `stderr`).

> **Security gate:** `type: exec` hooks declared in `.anydiff.yaml` are **skipped with a `stderr` warning** unless `--enable-hooks` is passed.

| Field | Type | Required | Default | Description |
| :--- | :--- | :---: | :--- | :--- |
| `command` | `string[]` | **Yes** | — | Executable and arguments (`argv` slice, invoked directly via `exec.CommandContext` without a shell). First element must be non-empty. |
| `timeout` | `duration` | No | `"5s"` | Go duration string (e.g. `"500ms"`, `"10s"`, `"1m"`). Must be `> 0`. |
| `env` | `map[string]string` | No | `{}` | Extra environment variables appended (in sorted key order) on top of the current process environment. |

**Disallowed / dynamic on `type: exec`:**

- `when`: rejected with a config validation error.
- `action`, `message`, `set_meta`: not configured statically in YAML for `exec` hooks. Instead, the executable prints a `HookResponse` JSON object to `stdout` containing any of `action`, `message`, `data`, and `meta`. Empty `stdout` is treated as `{"action":"continue"}`.

#### Example `type: exec` Hook in `.anydiff.yaml`

```yaml
hooks:
  post_render:
    - name: wrap-pr-banner
      type: exec
      command: ["python3", "scripts/wrap_banner.py"]
      timeout: "10s"
      on_error: warn
      env:
        BANNER_TITLE: "Automated anydiff Digest"
```

#### Ad-Hoc CLI `--hook` Flag

`--hook <stage>=<command>` registers a trusted `type: exec` hook without requiring `--enable-hooks`:

- Repeatable; runs after `.anydiff.yaml` hooks for the same `<stage>`.
- `<command>` is tokenized with quote-aware splitting (single quotes, double quotes, and backslash escapes; no shell unless you invoke `sh -c "..."`).
- Defaults: `name = "cli-<stage>[<index>]"`, `timeout = 5s`, `on_error = "fail"`.

---

## 4. How `meta` & `set_meta` Work

`meta` is a free-form `map[string]any` shared across **all hooks and all 4 hook stages** of a single run. Rules can read it (`meta.<key>`) but cannot write it:

1. **Initialization:** Starts as `{}` in CLI runs (or seeded via `pipeline.Options.HookMeta` in Go library usage).
2. **Writing:**
   - `type: expr`: set statically via `set_meta:` (merged only when `when:` evaluates `true`).
   - `type: exec`: return `"meta": { ... }` in `HookResponse` JSON on `stdout`.
3. **Merging:** Shallow top-level key merge (`meta[k] = v`). Earlier keys persist across all subsequent hooks and stages; later hooks overwrite matching keys. If a hook returns `action: "abort"`, its `meta` is not merged.
4. **Reading:** Every hook receives a shallow clone in `req.meta` (`meta.<key>` in `type: expr`; `req["meta"]` in `type: exec`).
5. **Scope (important):** `meta` is **internal to hook coordination** (and returned to Go callers in `pipeline.Result.Meta`). It is **not** automatically printed in CLI JSON, Markdown, table, or SARIF output. To attach custom metadata to the rendered digest itself, set `data.digest.metadata.extra` from a `type: exec` hook (rendered as `- **Context:** ...` in Markdown; SARIF does not emit it).

---

## 5. CLI Quick Reference

### Subcommands & Aliases

| Subcommand | Aliases | Input |
| :--- | :--- | :--- |
| `anydiff tf` | `terraform` | `terraform show -json` / `tofu show -json` plan (`stdin` or `-i <file>`) |
| `anydiff k8s` | `kubernetes` | Plain Kubernetes YAML (`stdin`, file, or directory via `-i`; optional `--base` / `-b` for diff mode) |
| `anydiff repo` | `git` | Unified `git diff` patch (`stdin` or `-i <file>`) |
| `anydiff schema <tf\|k8s\|repo> [PATH]` | — | Print the `detect`-stage data schema and field types (no input required; supports `--recursive` / `-r`) |
| `anydiff inspect <tf\|k8s\|repo> [PATH]` | — | Run through `detect` and print the live `HookRequest` JSON payload (supports `-i`, `-b`, `-c`, `--enable-hooks`, `--fail-fast`, `--hook`, `--verbose-diffs`, `--max-diff-bytes`) |

### Shared Flags

| Flag | Short | Default | Description |
| :--- | :---: | :--- | :--- |
| `--input` | `-i` | `"-"` | Input file path (or directory for `k8s`); `"-"` reads `stdin`. |
| `--base` | `-b` | `""` | *(`k8s` only)* Base manifest file or directory to diff against `--input`. |
| `--format` | `-f` | `"json"` | Output format: `"json"`, `"markdown"`, `"table"`, or `"sarif"`. `table` is a terminal summary dashboard (header, status, stats, anomalies, glossary); use `markdown` or `json` for per-change details. `sarif` is a SARIF 2.1.0 log with one result per anomaly (see [SARIF Output](../user-guide/anomaly-codes.md#6-sarif-output)). |
| `--no-color` | — | `false` | Disable colour in `table` output. Colour is on only for `-f table` when `stdout` is a terminal (TTY), `NO_COLOR` is unset or empty, and `--no-color` is not passed. JSON, Markdown, and SARIF never contain colour. |
| `--config` | `-c` | `""` | Path to `.anydiff.yaml` (or a rule pack in `rules/`). |
| `--filter` | — | `""` | Boundary-aware prefix filter (resource address, namespace/kind, or file path). |
| `--collapse-threshold` | — | `5` | Collapse repetitive identical changes at or above N (`0` disables). Overrides `thresholds.collapse_count`. |
| `--max-diff-bytes` | — | `4096` | Max serialized bytes per resource diff (`0` = unlimited). Overrides `thresholds.max_diff_bytes`. |
| `--max-output-bytes` | — | `0` | Global output byte cap (`0` = unlimited). Overrides `thresholds.max_output_bytes`. Does not apply to `-f table`, which is already a short summary, or to `-f sarif`, which never drops findings. |
| `--verbose-diffs` | — | `false` | Include full before/after values for `STANDARD` updates and formatting-only diffs. |
| `--fail-on` | — | `""` | Exit with code `2` if any anomaly meets or exceeds `LOW`, `MEDIUM`, `HIGH`, or `CRITICAL`. |
| `--enable-hooks` | — | `false` | Required opt-in flag to execute `type: exec` hooks and rules declared in `.anydiff.yaml`. |
| `--fail-fast` | — | `false` | Stop the run on any custom rule problem instead of warning on `stderr`. Same as `rules_fail_fast: true`; the flag cannot turn off a `true` in the config. Fail-fast overrides a rule's `on_error`, including `ignore`. Does not apply to hooks. |
| `--hook` | — | `[]` | Repeatable ad-hoc trusted `exec` hook in `<stage>=<command>` form. |

### CLI Usage Notes

- **No positional file arguments:** Passing a bare filename (e.g. `anydiff tf plan.json`) exits with code `1`. Always use `-i`/`--input` or pipe via `stdin`.
- **Single `-c` / `--config` file:** `-c` accepts one file path (not repeatable). To combine rules from `rules/*.yaml` with your own `.anydiff.yaml`, merge the entries into a single config file.

### Exit Codes

| Code | Meaning |
| :---: | :--- |
| `0` | Success (including valid input with anomalies when `--fail-on` is unset or not breached). |
| `1` | CLI flag, config, parse, runtime, or hook error / `action: "abort"`. Also a rule problem under `--fail-fast`, `rules_fail_fast`, or `on_error: fail`. |
| `2` | Analysis succeeded (`stdout` populated) and at least one anomaly met or exceeded `--fail-on`. |

---

## 6. Adapter Behaviors, Redaction, Filtering, Collapsing & Budget Trimming

### 6.1 Shared Behaviors Across Adapters

- **`STANDARD` updates omit `diff` by default (`tf` & `k8s`):** In-place updates on `STANDARD`-tier resources emit only `changed_keys` (no before/after `diff` object) unless `--verbose-diffs` is passed. `STATEFUL`, `SECURITY`, and `NETWORK` updates always include `diff` (bounded by `--max-diff-bytes`).
- **Collapsing (`--collapse-threshold`, default `5`):** Repetitive non-anomalous entries sharing the same group key collapse into one summary entry (`collapsed: true`, `count`, up to 2 `sample_addresses`/`sample_paths`). Items referenced by any anomaly (including `rules:` anomalies) or `STATEFUL` items never collapse:
  - **`tf`:** Collapses `existing_module_additions` and `updates` for `STANDARD`/`NETWORK`/`SECURITY`; collapses `pure_removals` for `STANDARD` only. `replacements`, `forgets`, `standalone_root`, and `imports` never collapse.
  - **`k8s`:** Collapses `inspected`, `created`, `updated`, and `deleted` for `STANDARD`/`NETWORK`/`SECURITY` (never `STATEFUL`).
  - **`repo`:** Collapses `files` in the same directory + category + status for `STANDARD` only.
- **Progressive `--max-output-bytes` Trimming:** When serialized output exceeds `--max-output-bytes`, `metadata.truncated` is set to `true` and `metadata.omitted_count` tracks dropped items. **`metadata`, `stats`, `anomalies`, and `anomaly_glossary` are never dropped.** Trimming stops as soon as output fits:
  - **`tf`:** (1) Strip `STANDARD` update diffs -> (2) Drop non-anomalous `STANDARD` updates/additions/removals -> (3) Strip non-`STATEFUL` diffs -> (4) Drop remaining non-anomalous change entries -> (5) Strip `STATEFUL` diffs -> (6) Drop remaining change details lowest-priority first.
  - **`k8s`:** (1) Strip `STANDARD` update diffs -> (2) Drop non-anomalous `STANDARD` entries (`inspected`, `updated`, `created`, `deleted`) -> (3) Strip non-`STATEFUL` update diffs -> (4) Drop remaining non-anomalous entries -> (5) Strip `STATEFUL` update diffs -> (6) Drop remaining entries lowest-priority first.
  - **`repo`:** (1) Drop non-anomalous `STANDARD` files -> (2) Drop non-anomalous lockfile summaries -> (3) Drop remaining non-anomalous files -> (4) Drop non-anomalous version changes -> (5) Drop remaining change details (`files`, `lockfile_summaries`, `version_changes`) while preserving anomalies.

### 6.2 Terraform / OpenTofu (`anydiff tf`)

- **Data sources (`data.*`) are excluded from `changes`:** Only `mode == "managed"` resources are classified and analyzed. Sensitive attributes on `data.*` resources are still redacted and counted in `metadata.redacted_fields_count`.
- **Formatting-only JSON diffs are skipped by default:** Updates whose only difference is whitespace or key ordering inside an embedded JSON string (such as an IAM policy) are skipped (`stats.formatting_only_skipped++`) unless `--verbose-diffs` is set.
- **`has_changes` definition:** `true` when `create + update + replace + delete + forget + import + moved > 0` or `len(output_changes) > 0`. Drift-only or failed-check-only plans report `has_changes: false` (while still surfacing `drift`, `failed_checks`, and anomalies).
- **`--filter` syntax:** Clean Terraform address boundary prefix match (exact match, or followed by `.` or `[`). Example: `--filter module.network` matches `module.network.aws_subnet.a[0]` and `module.network[0].aws_vpc.main`, but not `module.networking.aws_vpc.main`.

### 6.3 Kubernetes (`anydiff k8s`)

- **`has_changes` in snapshot vs. diff mode:** Snapshot mode (`anydiff k8s -i ...` without `--base`) **always reports `has_changes: false`** because no diff is computed; resources appear in `changes.inspected` and anomalies still fire normally. Diff mode (`--base` + `--input`) sets `has_changes: true` when `create + update + delete > 0`.
- **Input parsing & strict errors:**
  - Directory inputs recursively walk only `*.yaml` and `*.yml` files in sorted relative-path order.
  - Empty input, directories containing zero YAML files, and duplicate `(group, kind, effective_namespace, name)` objects within the same manifest set return an error (exit `1`).
  - `List` and `*List` manifests with `items` are automatically expanded.
  - Namespaced objects omitting `metadata.namespace` default to effective namespace `"default"` (and trigger `K8S_DEFAULT_NAMESPACE`).
- **Auto-stripped volatile fields:** `status` and `metadata.{managedFields, resourceVersion, uid, generation, creationTimestamp, selfLink}` are stripped before diffing and classification.
- **Secret redaction rules:** Always redacts `Secret.data`, `Secret.stringData`, `Secret`'s `kubectl.kubernetes.io/last-applied-configuration` annotation, and any inline container/initContainer/ephemeralContainer `env[].value` literal whose `env[].name` contains `PASSWORD`, `SECRET`, `TOKEN`, `API_KEY`, or `PRIVATE_KEY` (case-insensitive).
- **Built-in Kind risk tiers:**
  - `STATEFUL`: `StatefulSet`, `PersistentVolumeClaim`, `PersistentVolume`, `StorageClass`, `CustomResourceDefinition`, `Namespace`
  - `SECURITY`: `Secret`, `ServiceAccount`, `Role`, `RoleBinding`, `ClusterRole`, `ClusterRoleBinding`, `NetworkPolicy`, `ValidatingWebhookConfiguration`, `MutatingWebhookConfiguration`
  - `NETWORK`: `Service`, `Ingress`, `Gateway`, `HTTPRoute`, `EndpointSlice`
  - Precedence: `pre_classify` hook overrides -> `.anydiff.yaml` `risk_tiers` globs (matched against both `Kind` and canonical `address`) -> built-in Kind tiers -> `STANDARD`.
- **Built-in cluster-scoped Kinds:** `APIService`, `CertificateSigningRequest`, `ClusterIssuer`, `ClusterPolicy`, `ClusterRole`, `ClusterRoleBinding`, `CSIDriver`, `CSINode`, `CustomResourceDefinition`, `FlowSchema`, `GatewayClass`, `IngressClass`, `MutatingWebhookConfiguration`, `Namespace`, `Node`, `PersistentVolume`, `PriorityClass`, `PriorityLevelConfiguration`, `RuntimeClass`, `StorageClass`, `ValidatingAdmissionPolicy`, `ValidatingAdmissionPolicyBinding`, `ValidatingWebhookConfiguration`, `VolumeAttachment`.
- **`--filter` syntax:** Matches on clean slash boundaries against any of:
  - Full canonical address (`apps/v1/Deployment/prod/api` or `rbac.authorization.k8s.io/v1/ClusterRole/admin`)
  - `<apiVersion>/<Kind>` or `<apiVersion>/<Kind>/<namespace>`
  - `<namespace>` (exact) or `<Kind>` (case-insensitive, e.g. `--filter Deployment`)
  - `<namespace>/<name>`, `<Kind>/<name>`, or `<Kind>/<namespace>/<name>`

### 6.4 Repository Git Diff (`anydiff repo`)

- **Built-in file path risk tiers (`.anydiff.yaml` `risk_tiers` does not apply to `repo`):**
  - `STATEFUL`: `migrations/*`, `*/migrations/*`, `*.sql`
  - `SECURITY`: `.github/workflows/*`, `CODEOWNERS`, `.gitlab-ci.yml`, `Jenkinsfile`, `Jenkinsfile.*`, `.anydiff.yaml`, `.anydiff.yml`, `Dockerfile*`, `*.dockerfile`, `SECURITY.md`, `Makefile`
  - `NETWORK`: `ingress*`, `nginx.conf`, `nginx*.conf`, `envoy*`, `haproxy*`
  - `STANDARD`: all other paths (override via `pre_classify` hook `risk_tier_overrides` if needed)
- **Secret scrubbing patterns:** Scans added and removed diff lines in-place for PEM private keys (header + multiline body + footer), AWS access keys (`AKIA[0-9A-Z]{16}`), GitHub tokens (`gh[pousr]_[A-Za-z0-9_]{20,}`), Slack tokens (`xox[baprs]-[A-Za-z0-9-]{10,}`), and quoted literal assignments (`>= 8` chars) for keys matching `password`, `secret`, `api_key`, or `token`. Only **added** lines trigger `REPO_POSSIBLE_SECRET_ADDED`; both added and removed lines are redacted to `[REDACTED]`.
- **Supported files for `version_changes`:** `go.mod`, `package.json`, `Dockerfile*` / `*.dockerfile`, `Chart.yaml` / `Chart.yml`, `.github/workflows/*.yml` / `*.yaml`, and `*.tf`.
- **Supported lockfiles for `lockfile_summaries`:** `go.sum`, `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `Cargo.lock`, `poetry.lock`, `Pipfile.lock`, `uv.lock`, `Gemfile.lock`, `composer.lock`, and `.terraform.lock.hcl`.
- **`--filter` syntax:** Clean directory/path prefix match (`--filter .github/workflows` matches `.github/workflows/ci.yml`; leading `./` and trailing `/` are normalized).
