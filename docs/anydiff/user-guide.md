# anydiff User Guide

`anydiff` turns verbose **Terraform/OpenTofu JSON plans**, **Kubernetes YAML manifests**, and **Git repository diffs** into compact, deterministic, secret-redacted semantic digests for AI review agents, pull request summaries, and CI/CD gates.

New to `anydiff`? Start with [Getting Started](getting-started.md). For the complete list of all **26 built-in anomaly codes** and curated extra `type: expr` rules, see the dedicated [Anomaly Codes & Rule Catalog](anomaly-codes.md).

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
| `--format` | `-f` | `json` | Output format: `json` or `markdown`. |
| `--config` | `-c` | `""` | Path to `.anydiff.yaml`. |
| `--filter` | — | `""` | Clean boundary prefix filter (address, namespace/kind, or file path). |
| `--collapse-threshold` | — | `5` | Collapse repetitive identical changes at or above this count (`0` disables). |
| `--max-diff-bytes` | — | `4096` | Max serialized bytes per resource diff before UTF-8 safe truncation (`0` = unlimited). |
| `--max-output-bytes` | — | `0` | Global output byte cap (`0` = unlimited). Preserves `metadata`, `stats`, `anomalies`, and `anomaly_glossary`. |
| `--verbose-diffs` | — | `false` | Include full before/after values for `STANDARD` updates and formatting-only diffs. |
| `--fail-on` | — | `""` | Exit with code `2` if any anomaly meets or exceeds `LOW`, `MEDIUM`, `HIGH`, or `CRITICAL`. |
| `--enable-hooks` | — | `false` | Opt-in gate required to execute `type: exec` hooks declared in `.anydiff.yaml`. |
| `--hook` | — | `""` | Repeatable ad-hoc trusted `exec` hook in `<stage>=<command>` form. |

### Streams & Exit Codes

* **`stdout`:** Exclusively contains the rendered JSON or Markdown digest.
* **`stderr`:** Exclusively contains warnings, hook stderr, and errors.
* **`0`:** Success (or `--help` / `--version`).
* **`1`:** Flag, parse, config, runtime, or hook error / `abort`.
* **`2`:** Analysis succeeded (`stdout` populated), and at least one anomaly met or exceeded `--fail-on`. Without `--fail-on`, `anydiff` never returns exit code `2`.

---

## 4. Configuration (`.anydiff.yaml`)

For the complete `.anydiff.yaml` schema, built-in default lists, and all `type: expr` / `type: exec` hook fields (including `set_meta`, `action`, `on_error`, `timeout`, and `env`), see [Configuration & CLI Reference](references.md).

By default (`replace_defaults: false`), list fields (`identity_fields`, `standalone_allowlist`, `risk_tiers`) **extend** built-in defaults and deduplicate cleanly. Set `replace_defaults: true` to replace specified lists outright.

A single `.anydiff.yaml` in a monorepo can configure hooks for all three adapters using the optional `adapter:` field (`tf`, `k8s`, `repo`, or omitted for all):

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
    - STANDALONE_RESOURCE_CHANGE
  severity_overrides:
    K8S_UNPINNED_IMAGE: HIGH

hooks:
  pre_analyze:
    - name: unpinned-git-module
      adapter: tf
      type: expr
      when: 'any(data.digest.changes.creations.fresh_modules, {.source startsWith "git::" && !(.source contains "?ref=")})'
      emit_anomaly:
        code: UNPINNED_GIT_MODULE
        severity: HIGH
        title: "Unpinned Git Module Source"
        description: "Fresh Terraform modules fetched over Git without an immutable ?ref= can silently drift."
        summary: "Fresh module uses an unpinned git source."
        recommendation: "Pin ?ref= to a release tag or commit SHA."

    - name: binary-file-check
      adapter: repo
      type: expr
      when: 'any(data.digest.changes.files, {(.binary ?? false) && (.status ?? "") == "added"})'
      emit_anomaly:
        code: REPO_BINARY_FILE_ADDED
        severity: MEDIUM
        title: "Binary File Added"
        description: "Binary files bloat Git history and cannot be audited line by line."
        summary: "A binary file was added in this diff."
        recommendation: "Store binary artifacts outside Git."
```

---

## 5. Pipeline Hooks (`type: expr` & `type: exec`)

`anydiff` runs **6 post-redaction hook stages** identically across `tf`, `k8s`, and `repo`. For the exact JSON schemas of every stage's `data` payload, `HookResponse.data` patch rules, and per-adapter `changes` / `stats` fields, see the [Hook & Data Schema Reference](hook-data-reference.md).

```text
Parse ─▶ Secret Redaction ─▶ [pre_classify] ─▶ Classify ─▶ [post_classify]
                          ─▶ [pre_analyze]  ─▶ Detect   ─▶ [post_analyze]
                          ─▶ [pre_render]   ─▶ Render   ─▶ [post_render]
```

### Security Model

1. **No `pre_redact` stage:** Mandatory secret redaction always executes before `pre_classify`. Every hook receives `context.redacted: true`.
2. **Safe on untrusted PRs:** `type: expr` hooks in `.anydiff.yaml` are sandboxed and always run without `--enable-hooks`. `type: exec` hooks in `.anydiff.yaml` **only execute when `--enable-hooks` is passed** (skipped with a `stderr` warning otherwise). Ad-hoc CLI `--hook <stage>=<cmd>` hooks are trusted directly.

### Choosing Between `pre_analyze` and `post_analyze`

* **`pre_analyze` *(Recommended for resource/file detectors)*:** Runs on the uncollapsed, unfiltered digest. Any anomaly emitted here automatically protects the flagged item from collapsing, respects `.anydiff.yaml` overrides, and is filtered by `--filter`.
* **`post_analyze`:** Runs after built-in detectors, policy, collapsing, and filtering—ideal for cross-anomaly correlation or plan-wide thresholds.

### Self-Describing Anomaly Glossary

Whenever any anomaly fires (built-in or custom), `anydiff` includes **only the triggered codes** in `anomaly_glossary` (JSON) and `### Anomaly Glossary` (Markdown):

* **`type: expr` hooks:** Set `emit_anomaly.title` and `emit_anomaly.description` in `.anydiff.yaml`.
* **`type: exec` hooks:** Return an optional `"glossary": { "<CODE>": { "title": "...", "description": "..." } }` map in `HookResponse`.

#### Example `type: exec` Hook (Python)

```python
#!/usr/bin/env python3
import json, sys

req = json.load(sys.stdin)
anomalies = []
for f in req["data"]["digest"].get("changes", {}).get("files", []):
    if f.get("path", "").endswith(".env"):
        anomalies.append({
            "code": "ENV_FILE_COMMITTED",
            "severity": "CRITICAL",
            "address": f["path"],
            "summary": f"Environment file {f['path']} committed to Git.",
            "recommendation": "Remove .env files from Git and add them to .gitignore."
        })

json.dump({
    "action": "continue",
    "anomalies": anomalies,
    "glossary": {
        "ENV_FILE_COMMITTED": {
            "title": "Dotenv File Committed",
            "description": "Committing .env files frequently leaks local or production credentials into repository history.",
            "default_severity": "CRITICAL"
        }
    }
}, sys.stdout)
```

```bash
git diff origin/main...HEAD | anydiff repo --hook "pre_analyze=python3 check_env.py" --fail-on CRITICAL
```

---

## 6. CI & GitOps Integration Recipes

Each adapter consumes a standard artifact that CI/GitOps pipelines already generate—no live cluster credentials are required for `anydiff k8s`, and `anydiff repo` never invokes `git` internally.

| Adapter | Main Input | Typical GitOps Role |
| :--- | :--- | :--- |
| **`anydiff tf`** | `terraform show -json` / `tofu show -json` plan output | Pre-apply IaC review & severity gate |
| **`anydiff k8s`** | Rendered plain Kubernetes YAML (file, directory, or multi-doc `---` stream), optionally paired with `--base` | Pre-merge ArgoCD / Flux / Helm / Kustomize review without cluster access |
| **`anydiff repo`** | Unified `git diff <base>...<head>` | Every PR: secrets, CI/control-plane edits, version drift, breaking bumps, lockfiles |

### 6.1 Producing Inputs for `anydiff k8s` in GitOps Repos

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

### 6.2 GitHub Actions Example (Combined Monorepo PR Workflow)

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

### 6.3 GitLab CI Example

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

## 7. Glossary of Terms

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
