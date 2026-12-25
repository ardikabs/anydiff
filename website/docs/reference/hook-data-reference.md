# Hook & Data Schema Reference

This document is the authoritative schema reference for every `data` payload passed to pipeline hooks and `rules:` (`type: expr` and `type: exec`), what each hook stage accepts back in `HookResponse.data`, what exec rules return, and the exact adapter-specific fields inside `data.digest.changes` and `data.digest.stats` for `terraform`, `kubernetes`, and `repo`.

For `.anydiff.yaml` configuration fields (`rules`, `set_meta`, `command`, `timeout`, `env`, `on_error`, `thresholds`, `risk_tiers`), see [Configuration & CLI Reference](index.md).

---

## 1. Hook Envelope (`schema_version: "1"`)

Every hook at every stage, and every rule in the `detect` stage, receives a `HookRequest` object.

### `HookRequest` (Input to Hooks)

```json
{
  "schema_version": "1",
  "stage": "post_classify",
  "context": {
    "adapter": "terraform",
    "input_hash": "sha256:...",
    "tool": "terraform",
    "tool_version": "1.9.8",
    "format_version": "1.2",
    "analyzer_version": "0.1.0",
    "format": "json",
    "filter": "",
    "fail_on": "HIGH",
    "max_output_bytes": 0,
    "redacted": true
  },
  "data": {},
  "meta": {}
}
```

- `context.adapter` is always canonicalized to `"terraform"`, `"kubernetes"`, or `"repo"`.
- `context.redacted` is always `true` because secret redaction always runs before the first hook stage (`pre_classify`).
- `meta` is a shallow-cloned `map[string]any` forwarded across hooks and stages (read-only for rules).
- `stage` is one of `pre_classify`, `post_classify`, `pre_render`, `post_render`, or `detect` (rules only).

### `HookResponse` (Output from Hooks)

```json
{
  "action": "continue",
  "message": "",
  "data": null,
  "meta": {}
}
```

| Field | Type | Description |
| :--- | :--- | :--- |
| `action` | `string` | `"continue"` (default when empty) or `"abort"` (immediately stops the pipeline with exit code `1`; `data` is not applied). |
| `message` | `string` | Optional message included in the abort error when `action: "abort"`. |
| `data` | `object \| null` | Stage-specific partial patch. Ignored when omitted or `null`. See Section 2. |
| `meta` | `map[string]any` | Merged key-by-key into shared pipeline `meta` for downstream hooks and stages. |

### `type: expr` vs. `type: exec`

| Capability | `type: expr` (`.anydiff.yaml`) | `type: exec` (`.anydiff.yaml` with `--enable-hooks`, or `--hook`) |
| :--- | :--- | :--- |
| Reads `schema_version`, `stage`, `context`, `data`, `meta` | Yes (via JSON-normalized expr env) | Yes (JSON on `stdin`) |
| Can emit `action` (`continue` / `abort`) & `message` | Yes (`action:`, `message:`) | Yes (`action`, `message`) |
| Can emit `meta` | Yes (static `set_meta:`) | Yes (dynamic `meta{}`) |
| Can emit `response.data` | **Only `drop_addresses`**, through `drop_where` on `pre_classify` | **Yes** (stage-specific partial patch in `data{}`) |

Hooks cannot raise, remove, or rewrite anomalies. A `digest` patch in `post_classify` or `pre_render` keeps the existing `anomalies` and `anomaly_glossary`; whatever the patch puts there is ignored. Findings come only from built-in detectors and `rules:` (Section 2.3), and suppression belongs to `anomalies.disabled`.

### How `HookResponse.data` Propagates

1. Hooks within a stage execute **sequentially**. When hook N returns non-null `data`, the stage's patch function updates `currentData`, and hook N+1 in the same stage receives the updated `data`.
2. Every stage treats `data` as a **partial patch**: omitted or `null` fields preserve the existing value, and unrecognized keys are ignored. Use top-level `meta` (not `data`) to pass custom state between hooks.
3. If decoding or validating `data` fails (for example, an invalid `risk_tier` or unsupported `format`), the hook's `on_error` policy applies (`fail` aborts the pipeline; `warn` logs to `stderr` and keeps the previous `currentData`; `ignore` silently keeps the previous `currentData`).

---

## 2. Stage-by-Stage `data` Schemas & Mutability

| Stage | Input `data` Fields | Mutable in `HookResponse.data` | Merge / Replace Semantics |
| :--- | :--- | :--- | :--- |
| **`pre_classify`** | `resources`, `drift`, `outputs`, `checks`, `prior_modules`, `drop_addresses`, `risk_tier_overrides`, `extra` | `drop_addresses`, `risk_tier_overrides`, `resources`, `drift`, `outputs`, `checks`, `prior_modules` (`extra` is not patched) | `drop_addresses` appends; `risk_tier_overrides` merges by address; `resources`/`drift`/`outputs`/`checks`/`prior_modules` replace the working list/map when present. |
| **`post_classify`** | `digest`, `excluded_from_heuristics` | `digest`, `excluded_from_heuristics` | Non-null `digest` replaces `State.Digest` except `anomalies` and `anomaly_glossary`, which are kept; `excluded_from_heuristics` appends and excludes those addresses from built-in heuristic detectors. |
| **`pre_render`** | `digest`, `format`, `max_output_bytes` | `digest`, `format`, `max_output_bytes` | Non-null `digest` replaces `State.Digest` except `anomalies` and `anomaly_glossary`, which are kept (triggers policy/glossary/sort refresh); `format` must be `"json"`, `"markdown"`, `"table"`, or `"sarif"` (CLI colour follows the original `--format` flag, so switching to `table` in a hook gives plain output); `max_output_bytes >= 0` overrides byte cap (`0` = unlimited). |
| **`post_render`** | `output`, `format`, `truncated`, `exit_code` | `output` only (`format`, `truncated`, `exit_code` are read-only) | Presence of `"output"` replaces the final bytes written to `stdout`. |

### 2.1 `pre_classify` Payload Details

`PreClassifyData` (`pkg/hook/types.go`):

```json
{
  "resources": [],
  "drift": [],
  "outputs": {},
  "checks": [],
  "prior_modules": [],
  "drop_addresses": [],
  "risk_tier_overrides": {},
  "extra": {}
}
```

#### `RedactedResourceView` (elements of `resources` and `drift`)

| Field | Type | `terraform` | `kubernetes` | `repo` |
| :--- | :--- | :--- | :--- | :--- |
| `address` | `string` | Terraform resource address (e.g. `module.db.aws_db_instance.main`) | Canonical address (`<apiVersion>/<Kind>/<ns>/<name>` or `<apiVersion>/<Kind>/<name>`) | File path (e.g. `go.mod`) |
| `previous_address` | `string` *(omitempty)* | `previous_address` from `moved` block | *(empty)* | `old_path` for renamed files |
| `module_address` | `string` | Terraform module address (`""` for root) | Kubernetes `namespace` (`""` for cluster-scoped) | Parent directory (`""` for repo root) |
| `mode` | `string` | `"managed"` or `"data"` | `"snapshot"` or `"diff"` | `"file"` |
| `type` | `string` | Terraform resource type (e.g. `aws_s3_bucket`) | Kubernetes `Kind` (e.g. `Deployment`) | File category (`manifest`, `lockfile`, `ci`, `container`, `iac`, `code`, `docs`, `other`) |
| `name` | `string` | Terraform resource name | Kubernetes `metadata.name` | File basename (e.g. `go.mod`) |
| `index` | `any` *(omitempty)* | `count` int or `for_each` string key | *(omitted)* | *(omitted)* |
| `provider_name` | `string` *(omitempty)* | Terraform provider name | Kubernetes `apiVersion` (e.g. `apps/v1`) | *(omitted)* |
| `action_reason` | `string` *(omitempty)* | Terraform `action_reason` | *(omitted)* | *(omitted)* |
| `actions` | `string[]` | e.g. `["create"]`, `["delete", "create"]`, `["update"]`, `["forget"]` | `["inspect"]`, `["create"]`, `["update"]`, `["delete"]`, or `["no-op"]` | `["added"]`, `["modified"]`, `["deleted"]`, or `["renamed"]` |
| `before` | `any` | Redacted `before` attribute map | Redacted base manifest object (or `null`) | `{"deletions": <int>, "binary": <bool>}` |
| `after` | `any` | Redacted `after` attribute map | Redacted current manifest object (or `null`) | `{"additions": <int>, "binary": <bool>}` |
| `after_unknown` | `any` *(omitempty)* | Terraform `after_unknown` tree | *(omitted)* | *(omitted)* |
| `replace_paths` | `[][]any` *(omitempty)* | Normalized `replace_paths` segments | *(omitted)* | *(omitted)* |
| `importing` | `{id, unknown}` *(omitempty)* | Present when `change.importing` is set | *(omitted)* | *(omitted)* |
| `risk_tier` | `string` | `STATEFUL`, `SECURITY`, `NETWORK`, or `STANDARD` | Same | Same |
| `sensitive` | `bool` | `true` if any attribute was redacted | `true` if any field was redacted | `true` if a secret was scrubbed in this file |

#### Additional `pre_classify` Fields (Terraform only)

- `drift` (`RedactedResourceView[]`): Redacted `plan.resource_drift` items.
- `outputs` (`map[string]RedactedOutputView`): Keyed by output name, each with `{actions, before, after, after_unknown?, sensitive}`.
- `checks` (`CheckView[]`): Each with `{address, kind, status, messages}`.
- `prior_modules` (`string[]`): Sorted module addresses present in `prior_state`.

#### `pre_classify` Patch Rules

- **No synthetic additions:** Returning a brand-new `address` in `resources` (or `drift`/`outputs`/`checks`) does not insert a new item; adapters match returned entries against already-parsed addresses.
- **Dropping items:** Add addresses to `drop_addresses` (for Terraform outputs, either `"output.<name>"` or `"<name>"` works) or omit them when returning a modified `resources`/`drift`/`outputs`/`checks` list. Both ways are recorded in `metadata.dropped`. `drop_addresses` does not remove items from `data.resources`, so later hooks in the same stage still see them; the first hook to drop an address gets the credit.
- **Rejected patches:** a patch with an invalid `risk_tier_overrides` value is rejected whole, so under `on_error: warn` or `ignore` none of its drops or overrides apply.
- **Editing `before`/`after`:** Supported by `terraform` (`resources`, `drift`, `outputs`) and `kubernetes` (`resources` when `before`/`after` is a JSON object). `repo` ignores `before`/`after` edits and only applies file filtering and `risk_tier` overrides.
- **Overriding `risk_tier`:** Either set `risk_tier_overrides: {"<address>": "STATEFUL"}` (highest precedence) or modify `risk_tier` on an item inside a returned `resources` list. Valid values: `STATEFUL`, `SECURITY`, `NETWORK`, `STANDARD`.

### 2.2 `post_classify`, `pre_render`, `post_render` Payloads

```json
// post_classify
{
  "digest": { /* Digest (Section 3) */ },
  "excluded_from_heuristics": []
}

// pre_render
{
  "digest": { /* Digest (Section 3) */ },
  "format": "json",
  "max_output_bytes": 0
}

// post_render
{
  "output": "...",
  "format": "markdown",
  "truncated": false,
  "exit_code": 0
}
```

### 2.3 `detect` Stage (Rules) Payload

Every rule under `rules:` receives a `HookRequest` with `stage: "detect"` and this `data`:

```json
{
  "digest": { /* Digest (Section 3), classified, not collapsed or filtered */ },
  "anomalies": [ /* Anomaly[] raised so far */ ]
}
```

- `data.digest` is the classified digest **before** collapsing and `--filter`, so every resource and file is listed individually. `data.digest.has_changes` reflects every classified change; the final output recomputes it after `--filter`.
- `data.digest.anomalies` holds only findings recorded before the `detect` stage, not the ones raised by built-in detectors or rules. Read `data.anomalies` instead.
- `data.anomalies` holds anomalies raised by the built-in detectors and by earlier rules in declaration order. It is always a list (`[]` when empty).
- `type: expr` rules read this through `when:`. `type: exec` rules get the full request as JSON on `stdin`.

#### Exec Rule Response (`stdout`)

```json
{
  "anomalies": [
    { "code": "REPO_ENV_FILE_COMMITTED", "severity": "CRITICAL", "address": "config/.env", "summary": "..." }
  ],
  "glossary": {
    "REPO_ENV_FILE_COMMITTED": { "title": "...", "description": "..." }
  }
}
```

| Field | Type | Description |
| :--- | :--- | :--- |
| `anomalies` | `Anomaly[]` | Findings to record. Empty `code`, `severity`, `summary`, `recommendation`, `risk_tier`, or `address` fall back to the rule's configured value. After that, `code` and `severity` are required. |
| `glossary` | `map[string]AnomalyDescriptor` | Optional extra glossary entries. `source` defaults to `"rule:<name>"`. |

Empty `stdout` means no findings. Rule anomalies then go through `anomalies.disabled`, `severity_overrides`, collapse protection, and `--filter` like built-in anomalies.

---

## 3. Shared `data.digest` Schema (`schema_version: "1"`)

`dropped` (omitted when empty) lists, per hook in run order, the input addresses each `pre_classify` hook removed, through `drop_where`, `drop_addresses`, or a rewritten `resources`/`drift`/`outputs`/`checks` list that leaves them out; only addresses present in the input are counted, each once, and outputs are listed as `output.<name>`. Later digest patches cannot change it.

`tool` names what produced the input: `terraform` or `opentofu` (from the plan's `opentofu_version`) for `tf`, `kubernetes` for `k8s`, and `git` for `repo`. `tool_version` holds that tool's version when the input records it (Terraform/OpenTofu plans), and is empty for `k8s` and `repo`. The same two fields appear in the hook `context`.

In `post_classify`, `detect` (rules), and `pre_render`, `data.digest` uses the same schema as `anydiff <tf|k8s|repo> --format json`, but its contents depend on the stage. In `post_classify` and `detect` it is not yet collapsed or filtered, so `has_changes` covers every classified change and `anomalies` holds only findings recorded before `detect` (rules read the detector findings from `data.anomalies`). In `pre_render` it is collapsed, filtered, and carries every anomaly.

```json
{
  "schema_version": "1",
  "adapter": "terraform | kubernetes | repo",
  "has_changes": true,
  "metadata": {
    "adapter": "terraform | kubernetes | repo",
    "tool": "terraform | opentofu | kubernetes | git",
    "tool_version": "1.9.8",
    "format_version": "1.2",
    "analyzer_version": "0.1.0",
    "redacted_fields_count": 0,
    "truncated": false,
    "omitted_count": 0,
    "extra": {},
    "dropped": [{"hook": "drop-monitoring-updates", "count": 2, "addresses": ["..."]}]
  },
  "stats": {},
  "anomalies": [],
  "anomaly_glossary": {},
  "changes": {}
}
```

### `Anomaly` (elements of `data.digest.anomalies`)

| Field | Type | Notes |
| :--- | :--- | :--- |
| `code` | `string` | Uppercase anomaly identifier (e.g. `TF_DESTRUCTIVE_STATEFUL_CHANGE`). |
| `severity` | `string` | `CRITICAL`, `HIGH`, `MEDIUM`, or `LOW`. |
| `address` | `string` | Affected resource address, file path, or custom label. |
| `module_managed` | `bool` | `true` when `address` starts with `module.` (or set by detector). |
| `risk_tier` | `string` *(omitempty)* | `STATEFUL`, `SECURITY`, `NETWORK`, or `STANDARD`. |
| `summary` | `string` | One-line human-readable description. |
| `evidence` | `map[string]any` *(omitempty)* | Structured detector evidence (keys vary by anomaly code). |
| `recommendation` | `string` *(omitempty)* | Suggested remediation action. |

### `AnomalyDescriptor` (values of `data.digest.anomaly_glossary`)

`{ "code", "title", "description", "default_severity"?, "recommendation"?, "source"? }`

### `AttrDiff` (values inside `diff` maps in Terraform and Kubernetes)

`AttrDiff` uses custom JSON serialization with four possible shapes:

```json
// 1. Standard known attribute change
{ "before": "t3.micro", "after": "t3.small" }

// 2. Attribute whose after value is unknown (computed at apply)
{ "before": "old", "after_unknown": true }

// 3. Redacted sensitive attribute (value_changed is true, false, or null if after_unknown)
{ "before": "[REDACTED]", "after": "[REDACTED]", "value_changed": true }
{ "before": "[REDACTED]", "after_unknown": true, "value_changed": null }

// 4. Embedded JSON string semantic diff (e.g. IAM policies)
{
  "json_diff": {
    "added":    [{ "path": "Statement[Sid=AllowS3]", "value": {} }],
    "removed":  [{ "path": "Statement[Sid=OldRule]", "value": {} }],
    "modified": [{ "path": "Statement[Sid=App].Action", "before": ["s3:GetObject"], "after": ["s3:*"] }]
  }
}
```

---

## 4. Adapter-Specific `data.digest.changes` & `data.digest.stats`

### 4.1 Terraform / OpenTofu (`adapter: "terraform"` / `tf`)

#### `data.digest.stats` Keys

| Key | Meaning |
| :--- | :--- |
| `total_evaluated` | Total managed resources evaluated in the plan. |
| `no_op_skipped` | Resources with `no-op` / `read` actions skipped. |
| `formatting_only_skipped` | Updates whose only diff was embedded JSON whitespace/key-order formatting. |
| `create` | Resources created. |
| `update` | Resources updated in place. |
| `replace` | Resources replaced (`delete`+`create` or `create`+`delete`). |
| `delete` | Pure deletions. |
| `forget` | State forgets (`removed { lifecycle { destroy = false } }`). |
| `import` | Resources with `importing` metadata. |
| `moved` | Resources with `previous_address != ""`. |
| `drift` | Non-`no-op` entries in `resource_drift`. |

#### `data.digest.changes` (`TerraformChanges`)

```json
{
  "creations": {
    "fresh_modules": [
      {
        "module_address": "module.vpc",
        "source": "registry.terraform.io/terraform-aws-modules/vpc/aws",
        "version_constraint": "~> 5.0",
        "resource_count": 12,
        "risk_tiers": ["NETWORK", "STANDARD"]
      }
    ],
    "existing_module_additions": [
      {
        "collapsed": false,
        "address": "module.app.aws_sqs_queue.dlq",
        "module_address": "module.app",
        "type": "aws_sqs_queue",
        "risk_tier": "STANDARD",
        "key_attributes": { "name": "app-dlq" },
        "count": 0,
        "sample_addresses": []
      }
    ],
    "standalone_root": [
      {
        "address": "aws_s3_bucket.logs",
        "type": "aws_s3_bucket",
        "risk_tier": "STATEFUL",
        "key_attributes": { "bucket": "my-logs" }
      }
    ],
    "imports": [
      {
        "address": "aws_iam_role.legacy",
        "module_address": "",
        "type": "aws_iam_role",
        "risk_tier": "SECURITY",
        "import_id": "legacy-role",
        "actions": ["no-op"],
        "changed_keys": [],
        "diff_truncated": false,
        "diff": {}
      }
    ]
  },
  "destructions": {
    "replacements": [
      {
        "address": "module.db.aws_db_instance.main",
        "module_address": "module.db",
        "type": "aws_db_instance",
        "order": "destroy_before_create | create_before_destroy",
        "action_reason": "replace_because_cannot_update",
        "replace_paths": [["engine_version"]],
        "unknown_replace_trigger": false,
        "risk_tier": "STATEFUL",
        "note": "",
        "diff_truncated": false,
        "diff": {}
      }
    ],
    "pure_removals": [
      {
        "collapsed": false,
        "address": "module.app.aws_cloudwatch_log_group.old",
        "module_address": "module.app",
        "type": "aws_cloudwatch_log_group",
        "action_reason": "delete_because_no_resource_config",
        "risk_tier": "STANDARD",
        "key_attributes": { "name": "/app/old" },
        "count": 0,
        "sample_addresses": []
      }
    ],
    "forgets": [
      {
        "address": "aws_s3_bucket.handed_off",
        "module_address": "",
        "type": "aws_s3_bucket",
        "risk_tier": "STATEFUL",
        "note": "Removed from state only; real infrastructure untouched."
      }
    ]
  },
  "updates": [
    {
      "collapsed": false,
      "address": "module.net.aws_security_group.api",
      "module_address": "module.net",
      "type": "aws_security_group",
      "risk_tier": "SECURITY",
      "changed_keys": ["ingress"],
      "diff_truncated": false,
      "diff": {},
      "count": 0,
      "sample_addresses": []
    }
  ],
  "moves": [
    {
      "previous_address": "aws_s3_bucket.old",
      "address": "module.storage.aws_s3_bucket.main",
      "has_mutation": false
    }
  ],
  "drift": [
    {
      "address": "module.net.aws_security_group.api",
      "risk_tier": "SECURITY",
      "actions": ["update"],
      "changed_keys": ["ingress"]
    }
  ],
  "output_changes": [
    {
      "name": "db_endpoint",
      "actions": ["update"],
      "sensitive": true,
      "after_unknown": false,
      "value_changed": true
    }
  ],
  "failed_checks": [
    {
      "address": "check.health",
      "status": "fail",
      "messages": ["endpoint returned 503"]
    }
  ]
}
```

> **Optional / conditional fields:**
> - For `STANDARD` updates (when `--verbose-diffs` is false), `diff` is omitted and only `changed_keys` is populated.
> - Collapsed entries (`existing_module_additions`, `pure_removals`, `updates`) have `collapsed: true`, `count`, and `sample_addresses`, while `address` is omitted.
> - `key_attributes` contains non-sensitive fields matching `identity_fields` from `.anydiff.yaml`.

---

### 4.2 Kubernetes (`adapter: "kubernetes"` / `k8s`)

#### `data.digest.stats` Keys

| Key | Meaning |
| :--- | :--- |
| `total_evaluated` | Total Kubernetes objects evaluated. |
| `inspected` | Objects inspected in `snapshot` mode. |
| `create` | Objects present only in `--input` (`diff` mode). |
| `update` | Objects modified between `--base` and `--input` (`diff` mode). |
| `delete` | Objects present only in `--base` (`diff` mode). |
| `no_op_skipped` | Identical objects skipped in `diff` mode. |

#### `data.digest.changes` (`KubernetesChanges`)

```json
{
  "mode": "snapshot | diff",
  "created": [
    {
      "collapsed": false,
      "address": "apps/v1/Deployment/prod/api",
      "api_version": "apps/v1",
      "kind": "Deployment",
      "namespace": "prod",
      "name": "api",
      "risk_tier": "STANDARD",
      "key_attributes": {
        "images": ["ghcr.io/org/api:1.4.2"],
        "replicas": 3
      },
      "count": 0,
      "sample_addresses": []
    }
  ],
  "updated": [
    {
      "collapsed": false,
      "address": "v1/Secret/prod/db-creds",
      "api_version": "v1",
      "kind": "Secret",
      "namespace": "prod",
      "name": "db-creds",
      "risk_tier": "SECURITY",
      "changed_keys": ["data.password"],
      "diff_truncated": false,
      "diff": {
        "data.password": {
          "before": "[REDACTED]",
          "after": "[REDACTED]",
          "value_changed": true
        }
      },
      "count": 0,
      "sample_addresses": []
    }
  ],
  "deleted": [],
  "inspected": []
}
```

#### `key_attributes` Keys Extracted for Kubernetes Objects

- Pod-bearing workloads (`Deployment`, `StatefulSet`, `DaemonSet`, `Job`, `CronJob`, `Pod`, etc.): `images` (`string[]`), `replicas` (`number`, when `spec.replicas` is set)
- `Service`: `service_type`, `cluster_ip`
- `PersistentVolumeClaim` / `PersistentVolume`: `storage_class`
- `HorizontalPodAutoscaler`: `scale_target` (`"<kind>/<name>"`)
- `StorageClass`: `provisioner`
- `RoleBinding` / `ClusterRoleBinding`: `role_ref` (`"<kind>/<name>"` or `"<name>"`)
- `ConfigMap` / `Secret`: `data_keys` (`string[]`, sorted key names only, never values)
- Plus any matching top-level or `metadata.labels` keys listed in `identity_fields` (excluding `"name"`).

> Note: `created`, `deleted`, and `inspected` all share the `K8sResourceEntry` schema. In `snapshot` mode, objects appear in `inspected`; in `diff` mode, they appear in `created`, `updated`, and `deleted`.

---

### 4.3 Repository Git Diff (`adapter: "repo"`)

#### `data.digest.stats` Keys

| Key | Meaning |
| :--- | :--- |
| `files_changed` | Total files in the diff. |
| `files_added` | Files with `status: "added"`. |
| `files_modified` | Files with `status: "modified"`. |
| `files_deleted` | Files with `status: "deleted"`. |
| `files_renamed` | Files with `status: "renamed"`. |
| `additions` | Total added lines across all files. |
| `deletions` | Total deleted lines across all files. |
| `version_changes` | Number of entries in `changes.version_changes`. |
| `lockfiles_changed` | Number of entries in `changes.lockfile_summaries`. |

#### `data.digest.changes` (`RepoChanges`)

```json
{
  "files": [
    {
      "collapsed": false,
      "path": "go.mod",
      "old_path": "",
      "status": "added | modified | deleted | renamed",
      "category": "manifest | lockfile | ci | container | iac | code | docs | other",
      "risk_tier": "STATEFUL | SECURITY | NETWORK | STANDARD",
      "additions": 4,
      "deletions": 2,
      "binary": false,
      "count": 0,
      "sample_paths": []
    }
  ],
  "version_changes": [
    {
      "file": "go.mod",
      "ecosystem": "go | npm | docker | helm | github-actions | terraform",
      "component": "github.com/gin-gonic/gin",
      "from_version": "v1.9.1",
      "to_version": "v2.0.0",
      "bump_type": "major | minor | patch | downgrade | added | removed | unpinned | changed",
      "direct": true
    }
  ],
  "lockfile_summaries": [
    {
      "path": "go.sum",
      "ecosystem": "go | npm | cargo | python | ruby | php | terraform | other",
      "additions": 48,
      "deletions": 12,
      "has_matching_manifest": true
    }
  ]
}
```

> Note: When low-risk (`STANDARD`) files in the same directory/category/status collapse (`collapsed: true`), `path` holds the directory path, `count` holds the collapsed file count, and `sample_paths` lists up to 2 sample file paths.

---

## 5. Practical Tips for Authoring Hooks

### Inspect a Live Stage Payload

Dump the exact `HookRequest` JSON your hook will receive at any stage without writing code:

```bash
# Terraform pre_classify payload
anydiff tf -i plan.json --hook 'pre_classify=sh -c "cat > /tmp/tf-pre-classify.json"' >/dev/null

# Kubernetes post_classify payload
anydiff k8s --base old.yaml -i new.yaml --hook 'post_classify=sh -c "cat > /tmp/k8s-post-classify.json"' >/dev/null

# Repo pre_render payload
git diff origin/main...HEAD | anydiff repo --hook 'pre_render=sh -c "cat > /tmp/repo-pre-render.json"' >/dev/null
```

To inspect the exact `detect` payload a rule receives without running a hook, use `anydiff inspect`:

```bash
anydiff inspect repo -i change.diff
anydiff inspect tf -i plan.json data.digest.changes.updates[0]
```

To browse all possible fields and types without an input file, use `anydiff schema`:

```bash
anydiff schema tf data.digest.changes
anydiff schema repo data.digest.changes --recursive
```

### Writing Safe `type: expr` Rules and Hooks

- **Guard `omitempty` and `null` fields with `??` or `?.`:** Reading a field off a `null` parent is an evaluation error. Fields like `diff`, `changed_keys`, `key_attributes`, `namespace`, `binary`, or `old_path` may be omitted in JSON (evaluating to `nil` in `expr`). Always coalesce: `(.binary ?? false)`, `(.changed_keys ?? [])`, `(.namespace ?? "")`, `(.key_attributes ?? {}).replicas`, `data.digest.changes?.updated`, `(data.digest.stats.delete ?? 0)`.
- **Remember when collapsing runs:**
  - `post_classify` hooks and `rules:` see **every individual resource/file** before collapsing and `--filter`.
  - `pre_render` sees **collapsed** entries (`collapsed: true`, where `address` may be absent on Terraform/Kubernetes entries) and `--filter` already applied.
- **Check exact `stats` key names:** Notice Terraform and Kubernetes use singular action keys (`create`, `update`, `delete`), while `repo` uses `files_added`, `files_modified`, `files_deleted`, `files_changed`.
