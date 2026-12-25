# Anomaly Codes Reference & Additional Rule Catalog

This document is the authoritative reference for every **built-in anomaly code** across `anydiff`'s three adapters (**Terraform/OpenTofu**, **Kubernetes**, and **Repository Git Diffs**), why each condition is flagged as an anomaly, and a curated collection of **additional well-known rules** you can drop directly into the `rules:` section of `.anydiff.yaml`.

Every triggered code—built-in or custom—is automatically included in `anomaly_glossary` (JSON) and rendered under `### Anomaly Glossary` (Markdown) so reviewers and AI agents always know *why* a finding matters.

---

## Severity Scale & CI Gating

| Severity | Rank | Triggered When `--fail-on` Is... |
| :--- | :---: | :--- |
| `CRITICAL` | `4` | `CRITICAL`, `HIGH`, `MEDIUM`, `LOW` |
| `HIGH` | `3` | `HIGH`, `MEDIUM`, `LOW` |
| `MEDIUM` | `2` | `MEDIUM`, `LOW` |
| `LOW` | `1` | `LOW` |

Any built-in or rule code can be suppressed (`anomalies.disabled`) or re-ranked (`anomalies.severity_overrides`) in `.anydiff.yaml`. Set `builtin_detectors: false` to turn off all built-in detectors and run only your `rules:`.

Every built-in code carries an adapter prefix: `TF_`, `K8S_`, or `REPO_`. The Terraform built-ins used to be unprefixed; see [Renamed Terraform Codes](#5-renamed-terraform-codes). For custom rule codes, see [Naming Custom Rule Codes](#7-naming-custom-rule-codes).

---

## 1. Terraform / OpenTofu Built-In Anomaly Codes (`anydiff tf` — 11 Codes)

| Code | Default Severity | Escalation | Why It Is an Anomaly | Trigger Condition | Remediation |
| :--- | :---: | :--- | :--- | :--- | :--- |
| **`TF_DESTRUCTIVE_STATEFUL_CHANGE`** | `CRITICAL` | `HIGH` if `create_before_destroy` | Deleting or replacing stateful infrastructure (databases, buckets, volumes, KMS keys) risks irreversible data loss, encryption key loss, or naming collisions. | Any `STATEFUL` resource undergoing `PURE_REMOVAL`, `REPLACE_DESTROY_FIRST`, or `REPLACE_CREATE_FIRST`. | Verify backups/snapshots, `prevent_destroy`, or use `moved`/`removed` blocks. |
| **`TF_COUNT_INDEX_SHIFT`** | `HIGH` | `CRITICAL` if `STATEFUL` or `NETWORK` | Removing or inserting an element in a `count`-indexed list shifts higher elements onto lower indices, causing cascading updates, replacements, or downtime on unrelated resources. | Contiguous tail `delete` (`delete_because_count_index`, `delete_because_no_module`, or format `1.0` empty reason) or tail `create` paired with lower-index mutations whose changed keys match the shifted neighbor (`>= 0.70`) or an identity attribute. Works on both resource-level and module-level `count`. | Hold apply; refactor `count` to `for_each` keyed by stable identifiers and add `moved` blocks. |
| **`TF_INCOMPLETE_REPETITION_MIGRATION`** | `HIGH` | — | Switching between `count`, `for_each`, and single-instance resources without `moved` blocks destroys existing infrastructure and recreates it from scratch. | Same `(module_address, type, name)` has both `delete` (`delete_because_wrong_repetition`) and `create` with no `previous_address`. | Add `moved` blocks to transition state instances in-place. |
| **`TF_FAILED_CHECK`** | `HIGH` | — | An explicit infrastructure invariant (`check`, `precondition`, or `postcondition`) failed during planning, signaling broken assumptions before apply. | Any entry in `plan.checks` with status `"fail"` or `"error"`. | Resolve the failing assertion before applying. |
| **`TF_OUT_OF_BAND_DRIFT`** | `MEDIUM` | `HIGH` if `SECURITY` or `NETWORK` | Live cloud resources were modified outside Terraform (console/CLI/API). Applying blindly can revert emergency hotfixes or hide unauthorized changes. | Managed resource in `plan.resource_drift` with out-of-band delete/create/replace or at least one meaningful user-managed drifted attribute (excluding `drift.ignore_attributes`, unconfigured/provider-managed attributes, and `null <-> []/{}/false/""/0` normalizations). | Audit external console/API changes before reconciling state. |
| **`TF_STANDALONE_NEW_RESOURCE`** | `MEDIUM` | `HIGH` if `STATEFUL` or `SECURITY` | Ad-hoc resources created directly in the root module bypass reusable module guardrails (encryption, logging, tagging, IAM defaults). | Non-allowlisted managed resource created with `module_address == ""`. | Encapsulate in a reusable module or allowlist in `.anydiff.yaml`. |
| **`TF_POSSIBLE_MISSING_MOVED_BLOCK`** | `MEDIUM` | — | Renaming or moving a resource across modules without a `moved` block causes Terraform to destroy and recreate an otherwise identical resource. | Unlinked 1-to-1 `delete` and non-import `create` of the same `type` (`previous_address == ""`, not explained by shift/migration) with attribute similarity `>= 0.75` and no identity-field conflict. | Add a `moved` block to preserve state instead of recreating. |
| **`TF_MOVED_WITH_MUTATION`** | `MEDIUM` | — | Combining a state refactor (`moved`) with attribute mutations or replacements makes it easy for unintended changes to slip past code review. | Resource has `previous_address != ""` and `actions` is not `["no-op"]`. | Verify the mutation accompanying the refactor is intentional, or split refactor and config change into separate PRs. |
| **`TF_UNKNOWN_REPLACE_TRIGGER`** | `MEDIUM` | — | A force-new attribute in `replace_paths` is `(known after apply)`, meaning an upstream computed change can unexpectedly cascade into replacing downstream resources. | Any path in `change.replace_paths` resolves to `true` in `change.after_unknown`. | Inspect upstream computed dependencies causing replacement before applying. |
| **`TF_BREAKING_OUTPUT_CHANGE`** | `MEDIUM` | — | Deleting a root module output breaks downstream Terraform workspaces or automation reading it via `terraform_remote_state`. | Output in `plan.output_changes` has `actions == ["delete"]`. | Verify no downstream workspaces consume this output before removing it. |
| **`TF_STANDALONE_RESOURCE_CHANGE`** | `LOW` | `MEDIUM` if `STATEFUL` or `SECURITY` | Direct mutations on root-level resources outside modules warrant verification in module-governed repositories. | Existing non-allowlisted root resource (`module_address == ""`) is updated, replaced, or deleted. | Verify root change directly or migrate the resource into a module. |

---

## 2. Kubernetes Plain Manifest Built-In Anomaly Codes (`anydiff k8s` — 8 Codes)

| Code | Default Severity | Mode | Why It Is an Anomaly | Trigger Condition | Remediation |
| :--- | :---: | :---: | :--- | :--- | :--- |
| **`K8S_IMMUTABLE_FIELD_CHANGE`** | `CRITICAL` | `diff` | Kubernetes rejects in-place updates to immutable spec fields; applying will fail or require deleting and recreating the workload or volume. | Diff modifies `Deployment`/`StatefulSet`/`DaemonSet` `spec.selector`, `StatefulSet.spec.volumeClaimTemplates`, `Service.spec.clusterIP`, `PersistentVolumeClaim.spec.storageClassName` or `accessModes`, or `Job.spec.selector`/`template`. | Plan a blue/green rollout or controlled migration instead of mutating immutable fields in place. |
| **`K8S_STATEFUL_WORKLOAD_REMOVAL`** | `CRITICAL` | `diff` | Removing stateful Kubernetes objects risks immediate data loss, orphaned volumes, or cascading deletion of every object inside a namespace or CRD. | Diff deletes a `StatefulSet`, `PersistentVolumeClaim`, `PersistentVolume`, `Namespace`, or `CustomResourceDefinition`. | Verify backups, reclaim policies, and downstream consumers before deleting. |
| **`K8S_PRIVILEGED_CONTAINER`** | `CRITICAL` | `snapshot`, `diff` | Privileged containers, host namespace sharing, or elevated Linux capabilities allow container escape and host node compromise. | Any `container`, `initContainer`, or `ephemeralContainer` sets `privileged: true`, `hostNetwork: true`, `hostPID: true`, `hostIPC: true`, dangerous capabilities (`SYS_ADMIN`, `NET_ADMIN`, `ALL`), or root (`runAsUser: 0`) with `allowPrivilegeEscalation: true`. | Drop elevated privileges, disable host namespaces, and enforce a restricted Pod Security Standard. |
| **`K8S_CLUSTER_ADMIN_BINDING`** | `HIGH` | `snapshot`, `diff` | Binding `cluster-admin` or granting wildcard (`*`) verbs across wildcard (`*`) resources gives unrestricted cluster-wide control. | `ClusterRoleBinding`/`RoleBinding` references `cluster-admin`, or `ClusterRole`/`Role` has a rule containing `*` in both `verbs` and `resources`. | Scope RBAC roles to least-privilege API groups, resources, and verbs. |
| **`K8S_UNPINNED_IMAGE`** | `MEDIUM` | `snapshot`, `diff` | Images tagged `:latest` or without a tag/digest can pull different code across nodes and restarts, breaking reproducibility and rollbacks. | Container image uses `:latest`, has no tag and no `@sha256:` digest. | Pin container images to immutable version tags or `@sha256:` digests. |
| **`K8S_HPA_REPLICA_CONFLICT`** | `MEDIUM` | `snapshot`, `diff` | Hardcoding `spec.replicas` on a workload managed by a `HorizontalPodAutoscaler` causes GitOps/apply runs to fight autoscaling and abruptly reset pod counts. | `HorizontalPodAutoscaler` targets a `Deployment` or `StatefulSet` in the same manifest set that explicitly sets `spec.replicas`. | Remove `spec.replicas` from the workload manifest so HPA owns scaling. |
| **`K8S_MISSING_RESOURCE_LIMITS`** | `LOW` | `snapshot`, `diff` | Containers without CPU/memory requests and limits cause poor scheduling decisions, noisy-neighbor contention, and unpredictable OOMKills. | Container omits `resources.requests`, `resources.limits.cpu`, or `resources.limits.memory`. | Define explicit `resources.requests` and `resources.limits` for CPU and memory. |
| **`K8S_DEFAULT_NAMESPACE`** | `LOW` | `snapshot`, `diff` | Deploying namespaced workloads into `default` (or omitting `metadata.namespace`) mixes unrelated apps, weakens RBAC/NetworkPolicy isolation, and depends on the caller's kubeconfig context. | Namespaced resource omits `metadata.namespace` or sets it to `default`. | Set an explicit dedicated `metadata.namespace` on every namespaced manifest. |

---

## 3. Repository Git-Diff Built-In Anomaly Codes (`anydiff repo` — 7 Codes)

| Code | Default Severity | Why It Is an Anomaly | Trigger Condition | Remediation |
| :--- | :---: | :--- | :--- | :--- |
| **`REPO_POSSIBLE_SECRET_ADDED`** | `CRITICAL` | Committing private keys, cloud access keys, or tokens into Git permanently exposes credentials in repository history. | An added diff line matched a high-confidence secret pattern (PEM private key, AWS `AKIA...`, GitHub `gh[pousr]_...`, Slack `xox...`, or literal secret assignment). Raw value is scrubbed to `[REDACTED]` before hooks or output. | Rotate the exposed credential immediately, remove it from Git history, and load secrets from a secret manager. |
| **`REPO_MAJOR_VERSION_BUMP`** | `HIGH` | Major semver upgrades commonly introduce breaking API, runtime, or schema changes that can be buried inside large dependency diffs. | Direct dependency, runtime, base image, or Helm chart version incremented its major semver component (`v1.x -> v2.x`). | Review upstream release notes and migration guides, and verify compatibility tests. |
| **`REPO_VERSION_DOWNGRADE`** | `HIGH` | Unintentional version downgrades can reintroduce patched vulnerabilities or revert required bug fixes. | Component version in `go.mod`, `package.json`, `Dockerfile`, `Chart.yaml`, CI workflow, or Terraform config decreased compared to the removed line. | Confirm the rollback is intentional and document why in the pull request. |
| **`REPO_SENSITIVE_FILE_MODIFIED`** | `HIGH` | Changes to CI workflows, `CODEOWNERS`, `Dockerfile`, `Makefile`, or `.anydiff.yaml` can alter build security, approval gates, or deployment privileges. | Diff modifies a security-sensitive repository control file (`.github/workflows/*`, `CODEOWNERS`, `.gitlab-ci.yml`, `Jenkinsfile`, `Dockerfile*`, `Makefile`, `.anydiff.yaml`). | Require explicit security/platform owner review before merging. |
| **`REPO_VERSION_DRIFT`** | `MEDIUM` | Conflicting versions for the same runtime/component across repo files cause "works in CI, fails in container/local" mismatches. | Two or more changed files in the diff specify different versions for the same runtime or component (e.g. `go` `1.26` in `go.mod`, `1.24` in `Dockerfile`, `1.23` in CI workflow). | Align component and runtime versions consistently across manifests, Dockerfiles, and CI workflows. |
| **`REPO_UNPINNED_DEPENDENCY`** | `MEDIUM` | Floating references (`@main`, `:latest`, `*`) introduce non-deterministic builds and supply-chain compromise risk. | Diff introduces a GitHub Action pinned to `@main`/`@master`, a Docker `FROM` with `:latest`/no tag, or a wildcard `*` dependency version. | Pin GitHub Actions to full commit SHAs and pin base images/dependencies to explicit versions or digests. |
| **`REPO_LOCKFILE_ONLY_CHANGE`** | `MEDIUM` | Modifying a lockfile without changing its manifest can silently alter transitive packages or indicate supply-chain tampering. | A lockfile (`go.sum`, `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `Cargo.lock`, `poetry.lock`, `.terraform.lock.hcl`) changed without its matching manifest in the same diff. | Verify the lockfile update was produced legitimately (e.g., `go mod tidy` / `npm audit fix`) and inspect transitive deltas. |

---

## 4. Curated Additional Rules (Community / Opt-In Catalog)

All rules below are `type: expr` entries under `rules:`. They run in-process in the `detect` stage after the built-in detectors, need no external runtime or `--enable-hooks`, and each includes `title` + `description` so it elaborates cleanly in `### Anomaly Glossary` (with `source: "rule:<name>"`). See [Writing Rules](index.md#5-writing-rules-rules) to write your own.

Ready-to-use YAML packs live in [`rules/`](https://github.com/ardikabs/anydiff/tree/main/rules/) (see [`rules/README.md`](rules.md)):

* [`rules/terraform.yaml`](https://github.com/ardikabs/anydiff/tree/main/rules/terraform.yaml)
* [`rules/kubernetes.yaml`](https://github.com/ardikabs/anydiff/tree/main/rules/kubernetes.yaml)
* [`rules/repo.yaml`](https://github.com/ardikabs/anydiff/tree/main/rules/repo.yaml)

### 4.1 Additional Terraform Rules (`adapter: tf`)

| Custom Code | Severity | Purpose |
| :--- | :---: | :--- |
| **`TF_UNPINNED_GIT_MODULE`** | `HIGH` | Flags fresh Git-sourced modules missing `?ref=` or pointing at `?ref=main`/`?ref=master`. |
| **`TF_UNPINNED_REGISTRY_MODULE`** | `MEDIUM` | Flags fresh remote registry modules missing an explicit `version_constraint`. |
| **`TF_HIGH_RISK_FRESH_MODULE_REVIEW`** | `MEDIUM` | Highlights brand-new modules provisioning both `STATEFUL` and `SECURITY` resources for architecture review. |
| **`TF_IMPORT_WITH_REPLACEMENT`** | `HIGH` | Flags `import {}` blocks simultaneously scheduled for destructive replacement (`actions` includes `delete`). |
| **`TF_ORPHANED_HIGH_RISK_RESOURCE`** | `MEDIUM` | Flags `removed { lifecycle { destroy = false } }` (`forget`) on `STATEFUL` or `SECURITY` resources so de-managed databases/IAM roles are reviewed. |
| **`TF_NETWORK_DESTROY_BEFORE_CREATE`** | `HIGH` | Flags `NETWORK` replacements using `destroy_before_create` (traffic outage risk). |
| **`TF_FORCED_RESOURCE_REPLACEMENT`** | `MEDIUM` | Flags replacements triggered by state taint (`replace_because_tainted`) or `-replace=` CLI flags (`replace_by_request`). |
| **`TF_PUBLIC_SG_INGRESS`** | `CRITICAL` | Flags updates to `aws_security_group*` resources touching `ingress` or `cidr_blocks` where `0.0.0.0/0` appears in `diff`. |
| **`TF_WILDCARD_IAM_POLICY_CHANGE`** | `CRITICAL` | Flags `SECURITY` policy/role updates introducing wildcard (`*`) statements in `json_diff` or `diff`. |
| **`TF_PUBLIC_STATEFUL_EXPOSURE`** | `CRITICAL` | Flags `STATEFUL` updates enabling `publicly_accessible`, `public-read` ACLs, or disabling S3 public-access blocks. |
| **`TF_STATEFUL_ENCRYPTION_MODIFIED`** | `HIGH` | Flags `STATEFUL` updates modifying `kms_key_id`, `encrypted`, `storage_encrypted`, or `server_side_encryption_configuration`. |
| **`TF_SENSITIVE_SECRET_ROTATED`** | `MEDIUM` | Flags `STATEFUL`/`SECURITY` updates where a Terraform-redacted sensitive credential rotated (`value_changed: true`). |
| **`TF_BULK_DELETION_GUARD`** | `CRITICAL` | Flags plans deleting 20+ resources at once to prevent accidental environment wipes. |
| **`TF_BULK_REPLACEMENT_GUARD`** | `HIGH` | Flags plans scheduling 10+ replacements at once (high rollout/outage risk). |

### 4.2 Additional Kubernetes Rules (`adapter: k8s`)

| Custom Code | Severity | Purpose |
| :--- | :---: | :--- |
| **`K8S_SINGLE_REPLICA_PROD`** | `MEDIUM` | Flags `Deployment` or `StatefulSet` in a `prod` namespace running with `replicas == 1` (single point of failure). |
| **`K8S_SECRET_ROTATED_ALERT`** | `MEDIUM` | Flags updated `kind: Secret` objects in diff mode so operators verify pods reload rotated credentials. |
| **`K8S_CRD_MUTATED`** | `HIGH` | Flags any creation or update of a `CustomResourceDefinition` (cluster-wide API schema impact). |
| **`K8S_CLUSTER_WIDE_RBAC_CREATED`** | `HIGH` | Flags any newly created `ClusterRole` or `ClusterRoleBinding` for security sign-off. |
| **`K8S_LARGE_MANIFEST_BLAST_RADIUS`** | `HIGH` | Flags diffs deleting 10+ Kubernetes resources in a single change. |

### 4.3 Additional Repository Rules (`adapter: repo`)

| Custom Code | Severity | Purpose |
| :--- | :---: | :--- |
| **`REPO_BINARY_FILE_ADDED`** | `MEDIUM` | Flags binary blobs added to Git (can bloat repo history or smuggle unaudited executables). |
| **`REPO_LARGE_DIFF_BLAST_RADIUS`** | `MEDIUM` | Flags PR diffs touching 50+ files, encouraging reviewers to split oversized PRs. |
| **`REPO_MULTI_MAJOR_BUMPS`** | `HIGH` | Escalates when a single PR bundles 2+ breaking major dependency upgrades together. |
| **`REPO_ANYDIFF_CONFIG_MODIFIED`** | `HIGH` | Flags edits to `.anydiff.yaml` so PRs cannot silently weaken anomaly thresholds or disable gates without review. |
| **`REPO_MIGRATION_DELETED`** | `CRITICAL` | Flags deleted `*.sql` / `migrations/*` files, which can break database migration checksum history. |

---

## 5. Renamed Terraform Codes

The 11 Terraform built-in codes gained a `TF_` prefix, matching the `K8S_` and `REPO_` prefixes the other adapters already use. Output now contains only the new codes.

| Old code | New code |
| :--- | :--- |
| `COUNT_INDEX_SHIFT` | `TF_COUNT_INDEX_SHIFT` |
| `INCOMPLETE_REPETITION_MIGRATION` | `TF_INCOMPLETE_REPETITION_MIGRATION` |
| `DESTRUCTIVE_STATEFUL_CHANGE` | `TF_DESTRUCTIVE_STATEFUL_CHANGE` |
| `STANDALONE_NEW_RESOURCE` | `TF_STANDALONE_NEW_RESOURCE` |
| `STANDALONE_RESOURCE_CHANGE` | `TF_STANDALONE_RESOURCE_CHANGE` |
| `POSSIBLE_MISSING_MOVED_BLOCK` | `TF_POSSIBLE_MISSING_MOVED_BLOCK` |
| `MOVED_WITH_MUTATION` | `TF_MOVED_WITH_MUTATION` |
| `UNKNOWN_REPLACE_TRIGGER` | `TF_UNKNOWN_REPLACE_TRIGGER` |
| `OUT_OF_BAND_DRIFT` | `TF_OUT_OF_BAND_DRIFT` |
| `BREAKING_OUTPUT_CHANGE` | `TF_BREAKING_OUTPUT_CHANGE` |
| `FAILED_CHECK` | `TF_FAILED_CHECK` |

* **Config keeps working.** The old codes are still accepted in `anomalies.disabled` and `anomalies.severity_overrides`, in a config file and in a `config.Config` built through the SDK. If `severity_overrides` sets both a code and its old name, the new code wins.
* **Update anything that matches the old codes in output.** Hook and rule `expr` conditions (for example `.code == "OUT_OF_BAND_DRIFT"`) and external tooling that string-matches codes in JSON, Markdown, table, or SARIF output no longer see the old names.
* **The rule pack changed too.** The 14 codes in [`rules/terraform.yaml`](https://github.com/ardikabs/anydiff/tree/main/rules/terraform.yaml) (section 4.1) are now `TF_`-prefixed as well. Those are rule codes, not built-ins, so they have no legacy aliases: rename any `anomalies.disabled` or `severity_overrides` entries that name them.
* **SARIF consumers can map the rename.** The SARIF rule for each renamed built-in lists its old code in `deprecatedIds`.

---

## 6. SARIF Output

`anydiff <tf|k8s|repo> -f sarif` (or `anydiff.FormatSARIF` in the Go SDK) writes a [SARIF 2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html) log, indented with two spaces, with one result per anomaly. The log has a single run whose `tool.driver.name` is `anydiff`. Output is deterministic: the same input gives byte-identical SARIF.

### 6.1 Rules

The run's `tool.driver.rules` holds one rule per distinct anomaly code in the digest, sorted by `id`. The anomaly code is used as the rule `id` as-is, so a rule id is the same string you use in `anomalies.disabled` and `severity_overrides`.

| SARIF field | Value |
| :--- | :--- |
| `id` | The anomaly code, unchanged. |
| `name` | The code in PascalCase (`TF_OUT_OF_BAND_DRIFT` becomes `TfOutOfBandDrift`). |
| `shortDescription.text` | Glossary `title` (the code itself when there is no glossary entry). |
| `fullDescription.text` | Glossary `description` (omitted when empty). |
| `help.text` | Glossary `recommendation` (omitted when empty). |
| `defaultConfiguration.level` | Level for the code's default severity (omitted when unknown). |
| `deprecatedIds` | The old code, for the renamed Terraform built-ins (see [Renamed Terraform Codes](#5-renamed-terraform-codes)). |
| `properties.tags` | `["anydiff", "<adapter>"]`. |
| `properties.source` | Glossary source, `builtin` or `rule:<name>`. |
| `properties.security-severity` | Score for the default severity (omitted when unknown). |

### 6.2 Severity Mapping

| Severity | Result `level` | `security-severity` |
| :---: | :---: | :---: |
| `CRITICAL` | `error` | `9.5` |
| `HIGH` | `error` | `8.0` |
| `MEDIUM` | `warning` | `5.5` |
| `LOW` | `note` | `2.0` |

A result's `level` follows the anomaly's own severity, so it reflects `anomalies.severity_overrides`. A rule's `defaultConfiguration.level` and `security-severity` come from the code's default severity.

### 6.3 Results

Each result has `ruleId`, `ruleIndex`, `level`, and `message.text` (the anomaly summary), in the digest's usual severity order. Its `properties` always carry `severity` and `module_managed`; `risk_tier`, `recommendation`, and `evidence` are omitted when empty. Results have no line or column `region`, because `anydiff` does not track source positions.

### 6.4 Locations

Each result has at most one location, chosen from the anomaly's `address`.

| Address | SARIF location |
| :--- | :--- |
| Repo adapter: a changed file (`.github/workflows/ci.yml`) | `physicalLocation.artifactLocation` with `uri` and `uriBaseId: "SRCROOT"`. `uri` is the path in URI form: characters not valid in a URI path (such as spaces, `%`, `#`, `?`, and non-ASCII characters) are percent-encoded. A path whose first segment contains `:` gets a `./` prefix (`a:b.md` becomes `./a:b.md`), so it is not read as a URI scheme ([RFC 3986](https://www.rfc-editor.org/rfc/rfc3986#section-4.2)). |
| Repo adapter: any other address, such as a component name (`go` for `REPO_VERSION_DRIFT`) or a collapsed directory group | `logicalLocations` entry with `fullyQualifiedName` and `kind: "object"`. |
| Terraform module-only address (`module.network`) | `logicalLocations` entry with `kind: "module"`. |
| Terraform output or check address (`output.legacy_endpoint`, `check.tls_cert_expiry`) | `logicalLocations` entry with `kind: "object"`. |
| Any other Terraform address, such as a resource (`module.network.aws_subnet.isolated`) | `logicalLocations` entry with `kind: "resource"`. |
| Any Kubernetes address (`apps/v1/Deployment/prod/api`) | `logicalLocations` entry with `kind: "resource"`. |
| Empty address | No `locations`. |

### 6.5 Run Properties

`runs[0].properties` carries `anydiff` metadata that SARIF has no field for: `adapter`, `tool`, `tool_version`, `format_version`, `has_changes`, `redacted_fields_count`, `omitted_count`, `stats`, and `dropped`. `has_changes` is always present; the other values are omitted when empty. `metadata.extra` is not emitted.

### 6.6 Behavior Notes

* **`--max-output-bytes` does not apply to SARIF.** Findings are never dropped to meet a byte budget, so a SARIF consumer always receives every anomaly.
* **`--fail-on` works the same as for the other formats.** SARIF is still written to `stdout`, and the exit code is `2` when an anomaly meets the threshold.
* **Consumer support varies.** The output is spec-conformant SARIF 2.1.0, but results have no line `region`. GitHub code scanning only displays results with a physical file location, so only repo file findings appear there. Terraform, Kubernetes, and repo component findings are carried as logical locations and are visible in tools that read `logicalLocations`.

---

## 7. Naming Custom Rule Codes

Because the anomaly code is the SARIF rule `id`, codes need to be unique across adapters in one SARIF stream. Start custom `rules:` codes with the adapter prefix: `TF_` for `adapter: tf`, `K8S_` for `adapter: k8s`, and `REPO_` for `adapter: repo` (for example `TF_BULK_DELETION_GUARD`, not `BULK_DELETION_GUARD`). Built-in codes and the packs in [`rules/`](rules.md) always use these prefixes.

This is a recommendation only; `anydiff` does not enforce it. Avoid reusing a built-in code for a different meaning.
