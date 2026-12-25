---
hide:
  - toc
---

<p align="center">
  <img src="assets/wordmark.svg" alt="anydiff" height="72" />
</p>

<p align="center">
  Semantic change &amp; anomaly digester for Terraform/OpenTofu plans, Kubernetes YAML manifests, and Git repository diffs.
</p>

`anydiff` compiles to a single static Go binary with zero runtime dependencies. It strips out noise, redacts secrets up front, surfaces high-signal structural and security anomalies with an inline glossary, and outputs deterministic, token-budgeted **JSON**, **Markdown**, a **table** summary, or **SARIF 2.1.0**.

## Quick Start

=== "Terraform / OpenTofu"

    ```bash
    terraform show -json tfplan | anydiff tf -f table
    ```

=== "Kubernetes"

    ```bash
    anydiff k8s --base old/ -i new/ -f markdown
    ```

=== "Git Diff"

    ```bash
    git diff origin/main...HEAD | anydiff repo -f sarif > anydiff.sarif
    ```

## Explore the Docs

<div class="grid cards" markdown>

-   **Getting Started**

    ---

    Install `anydiff`, run your first digest across `tf`, `k8s`, and `repo`, and set up a CI gate.

    [:octicons-arrow-right-24: Getting Started](getting-started.md)

-   **User Guide**

    ---

    Write custom `rules:` (with `anydiff schema` & `anydiff inspect`), configure `.anydiff.yaml`, and add pipeline hooks.

    [:octicons-arrow-right-24: User Guide](user-guide/index.md)

-   **Anomaly Codes**

    ---

    Browse all 26 built-in detectors, the severity scale, SARIF mappings, and curated rule packs.

    [:octicons-arrow-right-24: Anomaly Codes](user-guide/anomaly-codes.md)

-   **Go SDK**

    ---

    Embed `anydiff` directly in Go applications with custom detectors, config rules, and hooks.

    [:octicons-arrow-right-24: Go SDK](developers/sdk.md)

</div>

## Rule Authoring Helpers

Explore the exact `detect`-stage data shape without guessing field names:

```bash
# Browse the schema without an input file (like kubectl explain)
anydiff schema tf data.digest.changes.updates

# Inspect the live JSON payload a rule receives for a real plan
anydiff inspect tf -i plan.json data.digest.changes.updates[0]
```
