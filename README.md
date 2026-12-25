<p align="center">
  <img src="docs/assets/wordmark.svg" alt="anydiff" height="72" />
</p>

<p align="center">
  Semantic change &amp; anomaly digester for Terraform/OpenTofu plans, Kubernetes YAML manifests, and Git repository diffs.
</p>

`anydiff` compiles to a single static Go binary with zero runtime dependencies. It strips out noise, redacts secrets up front, surfaces high-signal structural and security anomalies with an inline glossary, and outputs deterministic, token-budgeted **JSON** (for AI review agents), **Markdown** (for PR comments and CI gates), a **table** summary (for terminals), or a **SARIF 2.1.0** log (for SARIF viewers and aggregators).

---

## Why `anydiff`?

Raw `terraform show -json` plans, rendered Helm/Kustomize manifests, and lockfile `git diff` patches are huge, noisy, and dangerous to paste straight into an LLM or PR review:

- **Token bloat:** Unchanged resources, `prior_state` attributes, Kubernetes `managedFields`, and 10,000-line lockfile diffs bury the real changes.
- **Secret exposure:** Raw plans and manifests contain plaintext sensitive attributes, Kubernetes `Secret` payloads, or accidentally committed credentials.
- **Hidden failure modes:** `count` index shifts, immutable Kubernetes field edits (`spec.selector`, `PVC.storageClassName`), missing `moved` blocks, or cross-file version drift look ordinary in raw line diffs.

`anydiff` compresses raw artifacts into a compact semantic digest so **humans and AI review agents only read underlying source files when anomalies or high-risk changes occur**.

---

## Adapters & Built-In Detectors (26 Total)

| Subcommand | Input | Built-In Detectors | Key Capabilities |
| :--- | :--- | :---: | :--- |
| **`anydiff tf`** | `terraform show -json` / `tofu show -json` | **11** | Slim decoder (~267 ms on 51 MB plans), two-sided union secret redaction, module attribution, IAM JSON semantic diff, `count` shift & rename heuristics |
| **`anydiff k8s`** | Plain Kubernetes YAML (file, dir, stdin, or `--base` diff) | **8** | Multi-doc YAML & `List` expansion, `Secret` & inline env redaction, server metadata stripping, immutable field & workload/RBAC checks (no cluster needed) |
| **`anydiff repo`** | Unified `git diff` (stdin or patch file; no `git` exec) | **7** | Inline secret scrubbing, lockfile summarization, multi-ecosystem version & drift extraction (`go.mod`, `package.json`, `Dockerfile`, `Chart.yaml`, GitHub Actions, `.tf`) |

See [website/docs/user-guide/anomaly-codes.md](website/docs/user-guide/anomaly-codes.md) for the complete reference of all 26 built-in codes and why each is flagged.

---

## What Output Looks Like (`--format markdown`)

```markdown
# anydiff Summary (repo)

- **Tool:** `git` | **Format:** `unified-diff` | **Analyzer:** `0.1.0`
- **Status:** Changes detected.

## Anomalies (3)

- **[HIGH] REPO_MAJOR_VERSION_BUMP** `go.mod` (STANDARD): Major version upgrade for github.com/gin-gonic/gin (go) in go.mod: v1.9.1 -> v2.0.0.
  - Recommendation: Review upstream changelogs and breaking-change migration guides before merging.
- **[MEDIUM] REPO_VERSION_DRIFT** `go`: Version drift for go across 3 files (.github/workflows/ci.yml=1.23, Dockerfile=1.24, go.mod=1.26).
  - Recommendation: Align component and runtime versions across manifests, Dockerfiles, and CI workflows.
- **[MEDIUM] REPO_UNPINNED_DEPENDENCY** `Dockerfile` (SECURITY): Unpinned docker reference for alpine in Dockerfile (latest).
  - Recommendation: Pin to an immutable release tag, constrained version, or SHA digest for reproducible builds.

### Anomaly Glossary

- **REPO_MAJOR_VERSION_BUMP** *(Major Version Bump — `builtin`)*: A direct dependency, runtime, container base image, or Helm chart underwent a breaking major semantic version upgrade.
- **REPO_UNPINNED_DEPENDENCY** *(Unpinned Dependency Reference — `builtin`)*: A dependency, container base image, or GitHub Action uses a floating branch, :latest/untagged image, or wildcard version instead of a pinned version or digest.
- **REPO_VERSION_DRIFT** *(Cross-File Version Drift — `builtin`)*: Conflicting target versions were specified for the same runtime or component across multiple files in the diff.
```

Only anomaly codes **actually triggered** in the run appear in `anomaly_glossary` (JSON) and `### Anomaly Glossary` (Markdown), keeping output compact while remaining self-explanatory.

---

## Quick Start

### Install / Build

**Quick install (macOS & Linux, amd64/arm64):**

```bash
curl -fsSL https://raw.githubusercontent.com/ardikabs/anydiff/main/install.sh | bash
```

Pin a specific release or custom directory:

```bash
curl -fsSL https://raw.githubusercontent.com/ardikabs/anydiff/main/install.sh | bash -s -- --version v0.1.0 --install-dir /usr/local/bin
```

**Or build from source (requires Go 1.26+):**

```bash
# Build static binary into bin/anydiff
make build

# Install into $(GOPATH)/bin
make install

# Cross-compile static binaries for darwin/linux (amd64/arm64) + checksums
make build-dist VERSION=v0.1.0
```

### Use as a Go Package

```bash
go get github.com/ardikabs/anydiff
```

```go
package main

import (
	"context"
	"fmt"

	"github.com/ardikabs/anydiff/pkg/anydiff"
	"github.com/ardikabs/anydiff/pkg/model"
)

func main() {
	res, err := anydiff.Digest(context.Background(), anydiff.ModeTerraform,
		anydiff.WithInputPath("plan.json"), // or WithInputBytes / WithInputReader
		anydiff.WithFormat(anydiff.FormatMarkdown),
		anydiff.WithFailOn(model.SeverityHigh),
		anydiff.WithMaxOutputBytes(24000),
	)
	if err != nil {
		panic(err)
	}
	fmt.Print(string(res.Output))
}
```

Public packages: `pkg/anydiff` (`Digest`, `Render`, functional `With*` options), `pkg/model`, `pkg/config` (including `config.RuleConfig` for rules built in code), `pkg/detector` (implement `detector.Detector` and register it with `anydiff.WithDetector` to write rules in Go), and `pkg/hook` (for in-process Go `HookFunc`s). The SDK enforces the same contract as the CLI: rules come as `expr`, `exec`, or Go detectors; `WithConfig` validates code-built rules and hooks like `.anydiff.yaml`; and Go hooks cannot change anomalies. See the [Go SDK Guide](website/docs/developers/sdk.md).

### Everyday & GitOps Usage

```bash
# 1. Terraform / OpenTofu plan -> Markdown PR summary
terraform show -json tfplan | anydiff tf -f markdown > summary.md
tofu show -json tfplan      | anydiff tf -c .anydiff.yaml --fail-on HIGH

# 2. Kubernetes manifests (snapshot or GitOps base vs. head diff without cluster access)
anydiff k8s -i manifests/ -f markdown
git worktree add /tmp/base origin/main
kustomize build /tmp/base/overlays/prod > /tmp/base.yaml
kustomize build ./overlays/prod         > /tmp/head.yaml
anydiff k8s --base /tmp/base.yaml -i /tmp/head.yaml -f markdown --fail-on HIGH > k8s.md
git worktree remove /tmp/base

# 3. Repository PR diff
git diff origin/main...HEAD | anydiff repo -f markdown --fail-on HIGH > repo.md

# 4. SARIF log for SARIF viewers and aggregators
git diff origin/main...HEAD | anydiff repo -f sarif > anydiff.sarif

# 5. AI agent two-step drill-down (bounded overview -> targeted inspection)
anydiff tf -i plan.json --max-output-bytes 24000
anydiff tf -i plan.json --filter module.network.aws_subnet --verbose-diffs
```

---

## Custom Rules (`rules:`) & Pipeline Hooks

Extend `anydiff` without writing or recompiling Go. Everything runs strictly after secret redaction:

```text
Parse ─▶ Secret Redaction ─▶ [pre_classify] ─▶ Classify ─▶ [post_classify]
                          ─▶ Detect (built-in detectors, then rules:) ─▶ Finalize
                          ─▶ [pre_render]   ─▶ Render   ─▶ [post_render]
```

- **Rules (`rules:`)** raise findings in your team's own terms: code, severity, title, summary, and recommendation. They run in the detect stage after the 26 built-in detectors, which are optional: put `builtin_detectors: false` in the `.anydiff.yaml` you pass with `-c` to run only your rules, or list individual codes under `anomalies.disabled` (see [Built-in Detectors and Policy](website/docs/user-guide/index.md#built-in-detectors-and-policy)). Rules see the uncollapsed digest plus the anomalies raised so far, and go through the same `anomalies.disabled` / `severity_overrides` policy.
  - **`type: expr`** rules are evaluated in-process via [`expr-lang/expr`](https://expr-lang.org) and are safe to run on untrusted PRs without `--enable-hooks`.
  - **`type: exec`** rules run any executable over a JSON `stdin` → `stdout` contract and need `--enable-hooks`.
  - A rule that does not work is reported on `stderr` and the run continues; a misspelled field in a `when` is caught when the config loads instead of silently never firing. `--fail-fast` (or `rules_fail_fast: true`) stops the run on any rule problem. See [Rule Problems and Fail-Fast](website/docs/user-guide/index.md#rule-problems-and-fail-fast).
  - Ready-to-use packs live in [`rules/`](rules/):
    - [`rules/terraform.yaml`](rules/terraform.yaml) — unpinned Git modules, forgotten stateful/security resources, `0.0.0.0/0` SG ingress, bulk deletion guard
    - [`rules/kubernetes.yaml`](rules/kubernetes.yaml) — single-replica prod workloads, Secret rotation alerts, CRD mutations, cluster-wide RBAC, large deletion blast radius
    - [`rules/repo.yaml`](rules/repo.yaml) — added binaries, `.anydiff.yaml` modifications, deleted SQL migrations, bundled major upgrades, large PRs
- **Hooks (`hooks:`)** transform data and integrate with other systems at 4 stages (`pre_classify`, `post_classify`, `pre_render`, `post_render`). They can set shared `meta` or `abort`; `type: expr` hooks can also drop items conditionally with `drop_where` (`pre_classify`), and `exec` and Go hooks can patch any stage data, but no hook can change anomalies: a digest patch keeps the existing `anomalies`. Config-defined `exec` hooks require `--enable-hooks`; ad-hoc `--hook <stage>=<command>` flags run directly.

```bash
# Run with a curated custom rule pack
terraform show -json tfplan | anydiff tf -c rules/terraform.yaml -f markdown

# Run with an ad-hoc post_render wrapper
git diff origin/main...HEAD | anydiff repo -f markdown \
  --hook 'post_render=jq "{action:\"continue\", data:{output: (\"<!-- anydiff -->\\n\" + .data.output)}}"'
```

---

## CLI Reference

All flags below are shared across `anydiff tf`, `anydiff k8s`, and `anydiff repo`:

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--input`, `-i` | `-` (stdin) | Input file path (or directory for `anydiff k8s`). |
| `--base`, `-b` *(k8s only)* | `""` | Base Kubernetes manifest file or directory to diff against `--input`. |
| `--format`, `-f` | `json` | Output format: `json`, `markdown`, `table`, or `sarif`. `table` is a terminal summary (use `markdown` or `json` for per-change details); `sarif` emits a SARIF 2.1.0 log with one result per anomaly (see [SARIF output](website/docs/user-guide/anomaly-codes.md#6-sarif-output)). |
| `--no-color` | `false` | Disable colour in `table` output. Colour is on only when `stdout` is a terminal and `NO_COLOR` is unset or empty. |
| `--config`, `-c` | `""` | Optional `.anydiff.yaml` configuration or custom rule pack path. |
| `--filter` | `""` | Clean boundary prefix filter (address, namespace/kind, or file path). |
| `--collapse-threshold` | `5` | Collapse repetitive identical changes at or above this count (`0` disables). |
| `--max-diff-bytes` | `4096` | Max serialized bytes per resource diff before UTF-8 safe truncation (`0` = unlimited). |
| `--max-output-bytes` | `0` | Global output byte cap (`0` = unlimited); always preserves metadata, stats, anomalies, and glossary. Does not apply to `table` or `sarif`. |
| `--verbose-diffs` | `false` | Include full before/after diffs for `STANDARD` updates and formatting-only diffs. |
| `--fail-on` | `""` | Exit with code `2` if any anomaly meets or exceeds `LOW`, `MEDIUM`, `HIGH`, or `CRITICAL`. |
| `--enable-hooks` | `false` | Opt-in gate required to execute `type: exec` hooks and rules declared in `.anydiff.yaml`. |
| `--fail-fast` | `false` | Stop the run on any custom rule problem instead of warning on `stderr`. |
| `--hook` | `""` | Repeatable ad-hoc trusted `exec` hook in `<stage>=<command>` form. |

### Streams & Exit Codes

- **`stdout`:** Exclusively contains the rendered JSON, Markdown, table, or SARIF digest.
- **`stderr`:** Exclusively contains warnings, hook and rule stderr, and errors.
- **`0`:** Success (without `--fail-on`, `anydiff` always exits `0` on valid input even when anomalies are present).
- **`1`:** Runtime, parsing, flag, config, or hook error / `abort`. Also a rule problem under `--fail-fast`, `rules_fail_fast`, or `on_error: fail`.
- **`2`:** Analysis succeeded (`stdout` populated) and at least one anomaly met or exceeded `--fail-on`.

---

## Development & Verification

```bash
make test         # Race-enabled unit tests + coverage check
make test-golden  # Golden snapshot & SHA-256 determinism checks across tf, k8s, repo
make bench        # 50 MB synthetic Terraform plan benchmarks
make lint         # golangci-lint (installed locally to bin/)
```

## Documentation

- [Getting Started](website/docs/getting-started.md) — 5-minute onboarding: build, run your first `tf`/`k8s`/`repo` digest (including bundled testdata), drill down, and add CI gates.
- [Go SDK Guide](website/docs/developers/sdk.md) — Using `pkg/anydiff` from Go: inputs, output options, configuration, rules (`expr`, `exec`, and Go detectors via `WithDetector`), in-process hooks, errors, and guarantees.
- [User Guide](website/docs/user-guide/index.md) — Subcommand workflows, `.anydiff.yaml`, writing rules, hooks, GitHub Actions & GitLab CI GitOps recipes, and glossary of terms.
- [Configuration & CLI Reference](website/docs/reference/index.md) — Complete `.anydiff.yaml` schema, built-in defaults, `rules:` fields, `type: expr` (`when`, `set_meta`, `action`) & `type: exec` (`command`, `timeout`, `env`) hook fields, and CLI flags.
- [Anomaly Codes & Rule Catalog](website/docs/user-guide/anomaly-codes.md) — Complete reference of all 26 built-in anomaly codes and curated custom rules.
- [Hook & Data Schema Reference](website/docs/reference/hook-data-reference.md) — Exact JSON schemas for every hook stage (`pre_classify` through `post_render`) and for rules (`detect`), `HookResponse.data` patch semantics, and per-adapter `changes` / `stats` fields.
- [Custom Rule Packs](rules/README.md) — Drop-in `.yaml` rule packs for Terraform, Kubernetes, and Git diffs.
- [Developer Guide](website/docs/developers/developer-guide.md) — Multi-adapter architecture, `internal/pipeline` stages, `Detector` interface, rule detectors, hook JSON schemas, and adding new adapters.
