# Rules as first-class detectors; hooks become transforms only

Date: 2026-11-30
Status: approved in conversation, ready to plan

## Intent

Early users value anydiff mainly because a team can raise findings in **its own
terms**: its own code, title, summary, and recommendation. kubesec and
kubeconform can't do this because their findings are fixed Kubernetes jargon.
anydiff is general purpose (Terraform, Kubernetes, git diff), so the project
should build out this flexibility instead of growing its built-in detector
catalog. This follows the in-tree to out-of-tree CSI model: the anydiff core
engine gets stronger and teams bring their own rules.

Today custom rules are `type: expr` hooks with `emit_anomaly`, and they can sit
in any of 6 hook stages. In practice `pre_analyze` and `post_analyze` can't be
told apart. Every shipped `post_analyze` rule (`K8S_LARGE_MANIFEST_BLAST_RADIUS`,
`BULK_DELETION_GUARD`, `REPO_LARGE_DIFF_BLAST_RADIUS`, `REPO_MULTI_MAJOR_BUMPS`, ...)
reads only `stats` or change lists. Collapsing and `--filter` don't change
those, so the rules would behave the same in `pre_analyze`. Users can't tell
where a rule belongs.

## Goals

1. **Rules** become a first-class top-level `rules:` section in `.anydiff.yaml`.
   They run inside the pipeline's detect stage next to the built-in detectors,
   and each rule owns its code and wording.
2. **Hooks** are only for data transforms and integrations. They can no longer
   raise anomalies.
3. The detect stage can be configured: users choose which detectors run, with
   the built-ins optional.
4. Adapter cleanup: drop the test-only `Analyze` entry points and fold the
   package-level `Classify` / `BuildDetectContext` / `FinalizeDigest` helpers into
   the adapter methods (or unexport them).

## Non-goals

- Moving the 26 built-in detectors into rule packs, or splitting "engine facts"
  from "rule verdicts". The built-ins stay in-tree and frozen: no new ones get
  added. This may come later.
- Fetching rule packs from a URL or registry, or composing packs with `include:`.
- Per-resource emission for expr rules (one anomaly per matching item). Exec
  rules already cover that case.
- A Go SDK API for defining rules in code. The SDK takes rules through config
  (`WithConfig*`).

## Anti-goals (legacy compat out of scope — alpha, per user)

- Keeping two ways to raise a finding. After this change the only places a
  finding can come from are rules and built-in detectors.
- (Dropped by user: no migration errors for old config; alpha, break freely.)
  `hooks.post_analyze`, or `emit_anomaly` must fail loudly, with a message that
  points to `rules:`.

## Constraints

- The project is at 0.1.x, so a breaking change is acceptable. Release it with a
  `feat!:` conventional commit so release-please bumps the version and records
  the change in the CHANGELOG.
- Redaction still runs before anything sees data. Rules only see redacted data.
- Output stays deterministic, and golden files have to be regenerated
  deliberately, not by accident.
- `type: exec` rules are gated by the same `--enable-hooks` opt-in as exec hooks
  today. Expr rules are sandboxed and always allowed.

## Approaches considered

| Approach | Trade-off | Outcome |
| :-- | :-- | :-- |
| A. Freeze built-ins and keep rules as hooks | Cheapest, but users still can't tell which stage a rule goes in | Rejected |
| B. Rules as their own detect-stage detectors; hooks become transforms only | Clean out-of-tree model with one place for findings. Breaks existing configs that emit from hooks | **Chosen** |
| C. Rules as a new section, but hooks can still emit too | Nothing breaks, but users still have to choose between "rule or hook?" | Rejected |

## Design

### Config schema

```yaml
builtin_detectors: true        # default true; false = only user rules run

rules:
  - name: flag-large-k8s-deletion          # required, unique
    adapter: k8s                           # optional; empty = all adapters
    type: expr                             # expr (default) | exec
    when: '(data.digest.stats.delete ?? 0) >= 10'   # expr only, required
    # command: ["./my-rule.py"]            # exec only, required
    # timeout: 5s                          # exec only
    on_error: fail                         # fail | warn | ignore
    code: K8S_LARGE_MANIFEST_BLAST_RADIUS  # required for expr; optional default for exec
    severity: HIGH                         # required for expr
    address: k8s/diff
    risk_tier: STANDARD
    title: "Large Kubernetes Deletion Blast Radius"
    description: "..."
    summary: "..."                         # required for expr
    recommendation: "..."
```

- Rule fields are flat. The old `emit_anomaly:` wrapper is removed.
- The fields are validated the same way `emit_anomaly` was validated in
  `pkg/config/config.go` (`validateHookEntry`). That covers code normalization,
  severity, risk tier, and required fields. On top of that, rule names must be
  unique.
- `anomalies.disabled` and `anomalies.severity_overrides` apply to codes that
  rules raise as well as to built-in codes. Policy runs after detection, so this
  already works.

### Detect stage

- One `detector.Registry` per run, in this order: the built-in detectors (only
  if `builtin_detectors` is true), then the user's rules in the order they are
  declared, filtered to the current adapter.
- Each rule is wrapped as a `detector.Detector`. Its `Descriptors()` returns the
  rule's glossary entry with `Source: "rule:<name>"`, so the triggered glossary
  works without hook glossary plumbing.
- What a rule sees, both as the expr env and as the exec stdin `data`:
  `data.digest` and `data.anomalies`.
  - `data.digest` is the classified digest before finalization (not collapsed,
    not filtered).
  - `data.anomalies` holds the anomalies raised so far by built-ins and by
    earlier rules.
  - The top-level `context` and `meta` match today's hook envelope.

  Exposing `data.anomalies` covers the cross-anomaly use case that only
  `post_analyze` used to support.
- Exec rule protocol: stdin takes the same `HookRequest`-style envelope with
  `stage: "detect"`. stdout returns `{ "anomalies": [...], "glossary": {...} }`.
  Any anomaly that leaves out code, severity, or text falls back to the rule's
  configured fields. Output goes through the existing `NormalizeAnomalies` and
  `NormalizeGlossary` checks.
- Anomalies raised by rules are recorded before finalization. Because of that,
  addresses they flag are protected from collapsing and they honour `--filter`,
  the same way built-in anomalies do today.

### Hooks after the change

- The stages left are `pre_classify`, `post_classify`, `pre_render` and
  `post_render`. `pre_analyze` and `post_analyze` are removed from
  `hook.Stage`, the config, the CLI `--hook` flag parsing, the pipeline stages (11 → 9),
  and the docs.
- `HookResponse` loses `anomalies` and `glossary`. Expr hooks lose
  `emit_anomaly` and keep `when`, `action`, `message`, and `set_meta`.
- `excluded_from_heuristics` used to be a `pre_analyze` output. It moves to the
  `post_classify` response, the last hook point before detection. The field and
  its behaviour stay the same (it feeds `State.PreExcluded`).
- These now fail at config load with a clear error:
  - `hooks.pre_analyze`, `hooks.post_analyze`
  - `emit_anomaly` on any hook
  - an exec hook response that contains `anomalies` (this one fails at
    runtime, and the existing `on_error` policy decides what happens)

### Adapter cleanup (terraform, kubernetes, repo)

- Delete `Analyze` and its `Options` type in all three adapters.
- Fold the package-level `Classify`, `BuildDetectContext` and `FinalizeDigest`
  into the `Adapter` methods, or unexport them. Delete `FinalizeDigest` if only
  `Analyze` used it. Apply the same rule to any other exported package-level
  helper whose only production caller is that adapter's own methods.
- Tests that called `Analyze` switch to one unexported helper per package. The
  helper runs the real `pipeline.Execute` with the package's `Adapter{}`, so
  tests cover the same path production runs.
- `pipeline.Adapter` keeps its current methods.

### Rule packs, docs, goldens

- Migrate `rules/terraform.yaml`, `rules/kubernetes.yaml` and `rules/repo.yaml`
  to the `rules:` format, keeping the same codes and wording.
- Update these docs: README, `docs/anydiff/{user-guide,references,hook-data-reference,developer-guide,anomaly-codes,getting-started}.md`, `rules/README.md`, and `.agents/skills/anydiff-review/**`.
  - Remove the "Choosing Between pre_analyze and post_analyze" section.
  - Add a "Writing rules" section.
- Regenerate golden files only where the output really changed. One expected
  change: the glossary `source` moves from `hook:<name>` to `rule:<name>`.

## Calls made by the designer (reviewable)

- The built-ins stay in-tree and frozen. Detect is configurable through
  `builtin_detectors` plus the existing `anomalies.disabled`.
- The flat rule schema (no `emit_anomaly` wrapper), and a top-level `rules:`
  instead of `detect.rules:`.
- Rules see the digest before finalization plus the anomalies raised so far.
- `excluded_from_heuristics` moves to `post_classify` instead of being dropped.
- Exec rules reuse the `--enable-hooks` gate.

## Left to the builder

- Package placement for the rule detectors. A suggestion is `internal/rule`,
  sharing the exec and expr env helpers taken out of `pkg/hook`.
- Exact error message wording, and naming of the test helpers.
