---
name: anydiff-review
description: Reviews Terraform/OpenTofu plans, Kubernetes YAML manifests, and Git repository diffs strictly from `anydiff` semantic digest output (`anydiff tf`, `anydiff k8s`, `anydiff repo`), relying on `anydiff`'s embedded `anomaly_glossary` for anomaly definitions, risk tiers, and change taxonomy.
compatibility: Works directly on any existing `anydiff` digest file (`.md` or `.json`) without running tools; requires `anydiff` CLI in PATH only when converting raw un-digested inputs.
metadata:
  author: platform-engineering
  version: "2.5.0"
  digest_schema_version: "1"
---

# Change Review via `anydiff`

Review infrastructure, Kubernetes, or repository changes using `anydiff` (`schema_version: "1"`). Goal: **high-signal risk detection at minimum token cost**.

## 1. Hard Boundaries

1. **Use the provided `anydiff` digest directly—do not re-run `anydiff` needlessly.**
   - In most cases, the user or CI already ran `anydiff` and provides a digest file (JSON or Markdown) or pasted summary. Read and justify the review result directly from that digest without invoking `anydiff` or other CLI tools.
   - **Only** run `anydiff` if given raw un-digested inputs (`plan.json`, `.tfplan`, raw multi-MB manifests, or a raw `git diff`) instead of a digest—never read raw `plan.json`, rendered manifests, or lockfile diffs directly up front:
     ```bash
     terraform show -json tfplan | anydiff tf -f json --max-output-bytes 24000
     anydiff k8s --base old.yaml -i new.yaml -f json --max-output-bytes 24000
     git diff origin/main...HEAD | anydiff repo -f json --max-output-bytes 24000
     ```
     Exit codes: `0` = success (even with anomalies if `--fail-on` is unset), `1` = runtime/parse/hook error (stop and report), or a rule problem under `--fail-fast` / `rules_fail_fast` / `on_error: fail` (otherwise rule problems are `stderr` warnings and the exit code stays `0`), `2` = breached `--fail-on`.
     If `metadata.truncated == true` and raw input is available, drill down via `anydiff <adapter> ... --filter <prefix> --verbose-diffs` before reading source files; if reviewing a standalone digest file only, note the truncation clearly in the review.
2. **Gate source inspection on Escalation Triggers.** Only inspect the targeted module, manifest, or file if:
   - Any anomaly in `anomalies[]` has severity `CRITICAL` or `HIGH`.
   - A `STATEFUL` deletion/replacement, `SECURITY`/`NETWORK` exposure widening, or `diff_truncated: true` occurs.
   - An attribute diff shows `(known after apply)` (`after_unknown: true`) on a replacement trigger that requires tracing upstream.
3. **Respect redaction & read-only scope.** Never request or reconstruct `"[REDACTED]"` values; use `metadata.redacted_fields_count` and `value_changed`. Never apply or mutate targets.

## 2. Review Workflow

1. **Triage scope (single digest vs. bulk PR/MR digests):**
   - **Single digest:** If `has_changes == false` and `anomalies[]` is empty, return **`LGTM`**.
   - **Multiple digests in one PR/MR** (e.g. multiple Terraform directories, clusters, or mixed `tf`/`k8s`/`repo` files): Scan every digest's highest anomaly severity and `STATEFUL`/`SECURITY`/`NETWORK` risk first. **Focus deep analysis strictly on the blocking/highest-severity files** (`CRITICAL`, then `HIGH`). If `CRITICAL` or `HIGH` findings exist, summarize clean (`LGTM`) and `LOW`/`MEDIUM` files in one compact rollup line/table and do **not** expand or escalate them; expand `MEDIUM`/`LOW` files only when no `CRITICAL`/`HIGH` issues exist across the PR.
2. **Follow `anomaly_glossary` (`### Anomaly Glossary` in Markdown) as your primary anomaly guide:**
   - `anydiff` dynamically emits definitions for every triggered code—both built-in detectors (`source: "builtin"`) and custom `rules:` entries (`source: "rule:<name>"`)—in `anomaly_glossary`.
   - Walk `anomalies[]` in severity order (`CRITICAL` -> `HIGH` -> `MEDIUM` -> `LOW`), citing `code`, `severity`, `address`, `risk_tier`, `evidence`, and grounding the explanation and remediation in `anomaly_glossary[code]` (`title`, `description`, `recommendation`, `source`) plus the anomaly's `summary` and `recommendation`.
3. **Load the matching adapter change-audit guide** in `references/` only for the file(s) under deep review:
   - `terraform` -> `references/terraform.md`
   - `kubernetes` -> `references/kubernetes.md`
   - `repo` -> `references/repo.md`
4. **Audit `changes` by risk tier** (`STATEFUL` > `SECURITY` > `NETWORK` > `STANDARD`), summarizing `collapsed: true` entries via `count` and samples.
5. **Escalate selectively** only when a Section 1.2 trigger fired, then emit the Section 3 report.

## 3. Review Recommendation Rubric & Output Format

> **Advisory Notice:** Every `Review Result` is a **recommendation, not a hard block**. Whenever the requester and a human reviewer explicitly acknowledge and agree on the stated caveat, drawback, or operational trade-off, accepting and applying/merging the change is fine (unless an external CI `--fail-on` policy gate enforces otherwise).

Assign exactly one overall recommendation (for multi-file PRs, rolled up from the **highest-severity finding across all digests**):
- **`Reject`** *(encouraged to be rejected)*: Any `CRITICAL` anomaly present in any digest.
- **`Suggest Changes`**: No `CRITICAL`, but any `HIGH` anomaly, unmitigated `destroy_before_create` downtime risk, or privilege/exposure widening requiring remediation.
- **`Looks Okay with <short specific caveat>`**: Only `MEDIUM` / `LOW` anomalies or advisory notes across the PR (e.g., `Looks Okay with consumer check on deleted output in prod/app`, `Looks Okay with image pinning follow-up`).
- **`LGTM`**: All digests are clean with zero anomalies and no unmitigated `STATEFUL` / `SECURITY` / `NETWORK` risks.

```markdown
## Review Result: <LGTM | Looks Okay with <specific caveat> | Suggest Changes | Reject>

**Recommendation Summary:** <1–2 crisp sentences explaining the PR/MR verdict and which target(s) drive it>

**Digest Scope:** <single digest stats + `redacted_fields_count` redacted | OR for multi-file PRs: N digests reviewed — X clean, Y low/medium, Z high/critical>

### PR/MR Triage & Follow-Up Targets *(Include for multi-file reviews; omit for single digest)*
- **Action Required:** `<file_or_stack>` (`CRITICAL` — <1-line reason>)
- **Clean / Non-Blocking:** <N clean (`LGTM`), M low/medium (`stack-a`, `stack-b` — summarized briefly without expansion)>

### Anomalies & Glossary Impact
- **[`<CODE>` | `<SEVERITY>` | `<risk_tier>`]** `<address>` *(include `<file_or_stack>` when multi-file)*
  - **Why / Evidence:** <Cite `evidence` + `anomaly_glossary[code].description` (`source`)>
  - **Action Required:** <Concrete remediation from `recommendation` / `anomaly_glossary[code].recommendation`>

*(Omit if `anomalies` is empty.)*

### Key Changes Breakdown
- **High-Risk (`STATEFUL` / `SECURITY` / `NETWORK`):** <Summary for focused file(s)>
- **Standard / Collapsed / Lockfiles:** <Concise summary>

*(Omit empty sub-bullets.)*

### Supplementary Signals (Drift, Moves, Checks, Outputs)
- <Summary if present on focused file(s); omit if none>

> *Note: This review result is advisory—if the requester and reviewer agree to accept the documented caveats and trade-offs, proceeding is fine.* *(Omit for `LGTM` and `Looks Okay with`)*
```
