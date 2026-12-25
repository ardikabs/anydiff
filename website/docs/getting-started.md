# Getting Started with `anydiff`

`anydiff` is a single static Go CLI that turns noisy **Terraform/OpenTofu JSON plans**, **Kubernetes YAML manifests**, and **Git repository diffs** into compact, secret-redacted **JSON** (for AI review agents), **Markdown** (for PR comments and CI gates), a **table** summary (for terminals), or a **SARIF 2.1.0** log (for SARIF viewers and aggregators).

---

## 1. Build or Install

### Prebuilt Binary (macOS & Linux, `amd64`/`arm64`)

No Go toolchain or runtime dependencies required:

```bash
curl -fsSL https://raw.githubusercontent.com/ardikabs/anydiff/main/install.sh | bash

# Verify installation
anydiff --version
anydiff --help
```

*(Pass `--version v0.1.0` or `--install-dir /usr/local/bin` via `bash -s -- ...`, or set `ANYDIFF_VERSION` / `ANYDIFF_INSTALL_DIR`.)*

### Build from Source

Requires **Go 1.26+**. No runtime dependencies, no live cluster access, and no `git` binary required at runtime.

```bash
# Build a local static binary into bin/anydiff
make build

# Or install into $(GOPATH)/bin
make install
```

Or import `anydiff` directly in Go (`go get github.com/ardikabs/anydiff`):

```go
res, err := anydiff.Digest(ctx, anydiff.ModeKubernetes,
  anydiff.WithBasePath("release-v1/"),
  anydiff.WithInputPath("release-v2/"),
  anydiff.WithFormat(anydiff.FormatMarkdown),
)
```

See the [Go SDK Guide](developers/sdk.md) for options, configuration, rules (including Go detectors), and hooks.

---

## 2. Run Your First Digest

`anydiff` has three subcommands (`tf`, `k8s`, `repo`). Input always comes from `stdin` or `-i` / `--input` (positional file arguments are rejected).

### Terraform / OpenTofu Plan (`anydiff tf`)

```bash
# Pipe from terraform or tofu
terraform show -json tfplan | anydiff tf -f markdown

# Or print a summary table in the terminal
terraform show -json tfplan | anydiff tf -f table

# Or try it immediately with a bundled fixture
bin/anydiff tf -i testdata/terraform/count_shift_removal.json -f markdown
```

### Kubernetes YAML Manifests (`anydiff k8s`)

```bash
# Snapshot mode (inspect a file, directory, or rendered stream)
anydiff k8s -i manifests/ -f markdown

# Diff mode (compare base vs. head manifests without cluster access)
anydiff k8s --base release-v1/ --input release-v2/ -f markdown

# Or try it immediately with bundled fixtures
bin/anydiff k8s --base testdata/k8s/diff_base.yaml -i testdata/k8s/diff_head.yaml -f markdown
```

### Repository Git Diff (`anydiff repo`)

```bash
# Pipe from git diff
git diff origin/main...HEAD | anydiff repo -f markdown

# Or try it immediately with a bundled fixture
bin/anydiff repo -i testdata/repo/version_drift_and_major.diff -f markdown
```

### SARIF Output (`-f sarif`)

`-f sarif` writes a SARIF 2.1.0 log with one result per anomaly, for SARIF viewers and aggregators:

```bash
git diff origin/main...HEAD | anydiff repo -f sarif > anydiff.sarif
```

See [SARIF Output](user-guide/anomaly-codes.md#6-sarif-output) for how anomalies map to SARIF rules, levels, and locations, and for which consumers display which results.

---

## 3. Understand the Output & Drill Down

By default (`-f json`), every adapter emits the same `schema_version: "1"` envelope containing:

- **`has_changes`**: Whether real changes were detected (`false` in `k8s` snapshot mode or Terraform drift/check-only plans).
- **`stats`**: Compact counts per operation (`create`, `update`, `delete`, etc.).
- **`anomalies` + `anomaly_glossary`**: High-signal risks ordered by severity (`CRITICAL` > `HIGH` > `MEDIUM` > `LOW`), paired with definitions for only the codes triggered in this run.
- **`changes`**: Secret-redacted, noise-stripped structural changes (`STANDARD`-tier updates omit full before/after diffs unless `--verbose-diffs` is set).
- **`metadata.truncated` / `metadata.omitted_count`**: Populated when `--max-output-bytes` trims low-priority details (anomalies, glossary, stats, and metadata are always preserved).

### Two-Step Drill-Down (Ideal for Large PRs & AI Agents)

```bash
# 1. Start with a bounded overview
anydiff tf -i plan.json --max-output-bytes 24000

# 2. Drill into a specific module, Kubernetes namespace/kind, or directory with full diffs
anydiff tf   -i plan.json --filter module.network --verbose-diffs
anydiff k8s  --base old/ -i new/ --filter Deployment --verbose-diffs
anydiff repo -i pr.diff --filter .github/workflows
```

---

## 4. Add a CI Gate & Custom Rules

### Severity Gate (`--fail-on`)

Use `--fail-on` (`LOW`, `MEDIUM`, `HIGH`, or `CRITICAL`) to fail CI with exit code `2` when an anomaly meets or exceeds the threshold while still writing the full digest to `stdout`:

```bash
git diff origin/main...HEAD | anydiff repo -f markdown --fail-on HIGH > summary.md
```

| Exit Code | Meaning |
| :---: | :--- |
| `0` | Success (no anomalies breached `--fail-on`, or `--fail-on` not set). |
| `1` | Flag, config, parse, runtime, or hook error / `abort`. Also a rule problem under `--fail-fast`, `rules_fail_fast`, or `on_error: fail`. |
| `2` | Digest written to `stdout` and at least one anomaly breached `--fail-on`. |

A custom rule that breaks (a typo in its `when`, a failing `exec` command) only prints a warning by default, so the gate above can pass without it. In CI, add `--fail-fast` or set `rules_fail_fast: true` in `.anydiff.yaml` so a broken rule fails the job with exit code `1`.

### Enable a Curated Rule Pack or `.anydiff.yaml`

Pass a drop-in rule pack from [`rules/`](user-guide/rules.md) with `-c` / `--config` (sandboxed `type: expr` rules run safely without `--enable-hooks`):

```bash
terraform show -json tfplan | anydiff tf -c rules/terraform.yaml -f markdown --fail-on HIGH
```

Or create a project `.anydiff.yaml` to tune thresholds, override severities, or add your own rules:

```yaml
anomalies:
  disabled:
    - TF_STANDALONE_RESOURCE_CHANGE
  severity_overrides:
    K8S_UNPINNED_IMAGE: HIGH

rules:
  - name: guard-bulk-deletion
    adapter: tf
    when: '(data.digest.stats.delete ?? 0) >= 20'
    code: TF_BULK_DELETION_GUARD
    severity: CRITICAL
    address: plan.stats
    title: "Bulk Resource Deletion Guard"
    description: "Plans deleting 20+ resources at once require manual verification."
    summary: "Plan schedules 20 or more resource deletions."
    recommendation: "Confirm bulk decommissioning is intentional."
```

Run with `-c .anydiff.yaml` (`anydiff` never auto-loads config files implicitly).

---

## 5. Documentation Map

| Document | Best For |
| :--- | :--- |
| **[User Guide](user-guide/index.md)** | End-to-end workflows, GitOps recipes (Kustomize, Helm, ArgoCD, GitHub Actions, GitLab CI), writing rules, hooks, and term glossary. |
| **[Configuration & CLI Reference](reference/index.md)** | Complete `.anydiff.yaml` schema, built-in defaults, `rules:` fields, `type: expr` (`set_meta`, `action`) and `type: exec` hook fields, CLI flags, and adapter redaction/filtering/collapsing/budget details. |
| **[Anomaly Codes & Rule Catalog](user-guide/anomaly-codes.md)** | All 26 built-in anomaly codes across `tf`, `k8s`, and `repo`, plus the curated rule catalog. |
| **[Hook & Data Schema Reference](reference/hook-data-reference.md)** | Exact JSON `data` payloads per hook stage (`pre_classify` through `post_render`) and for rules (`detect`), `HookResponse.data` patch rules, and per-adapter `changes` / `stats` schemas. |
| **[Custom Rule Packs](user-guide/rules.md)** | Ready-to-use `rules/terraform.yaml`, `rules/kubernetes.yaml`, and `rules/repo.yaml` packs. |
| **[Developer Guide](developers/developer-guide.md)** | Package layout, 9-stage pipeline architecture, implementing new adapters/detectors, golden tests, and benchmarks. |
