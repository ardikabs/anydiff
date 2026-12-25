# anydiff Developer Guide

This guide covers `anydiff`'s multi-adapter architecture, the stage-by-stage `internal/pipeline` engine, the pluggable `Detector` interface, `rules:` detectors, 4-stage hook payload contracts, and testing/benchmarking conventions.

---

## 1. Architecture & Package Layout

`anydiff` is a single static Go binary (`CGO_ENABLED=0`) using `github.com/urfave/cli/v3`, built as a domain-agnostic core plus self-contained adapters:

```text
anydiff/
├── cmd/anydiff/                    # urfave/cli/v3 CLI shell: tf, k8s, repo subcommands (delegates to pkg/anydiff)
├── pkg/
│   ├── anydiff/                  # Public Go SDK facade: Digest(ctx, mode, opts...), Render, With* functional options
│   ├── model/                    # Shared Digest envelope + TerraformChanges, KubernetesChanges, RepoChanges (stdlib only)
│   ├── config/                   # .anydiff.yaml loader, merge semantics, glob matcher, adapter-scoped rules & hooks
│   ├── hook/                     # 4-stage HookRequest/HookResponse engine (type: exec + type: expr + Go HookFunc)
│   └── detector/                 # Public Detector interface, DetectContext & Registry (built-ins and SDK Go rules)
├── internal/
│   ├── redact/                   # Generic recursive two-sided union redaction tree & value comparison
│   ├── diff/                     # Minimal attr diffs, UTF-8 safe truncation, IAM JSON diff, similarity scoring
│   ├── rule/                     # Wraps rules: entries (expr + exec) and SDK Go detectors for the detect stage
│   ├── render/                   # Shared deterministic JSON, Markdown, table & SARIF renderers + budget trimming framework
│   ├── pipeline/                 # Adapter interface, Stage interface, shared State, DefaultPipeline (9 stages) & Execute
│   └── adapters/
│       ├── terraform/            # Slim tfjson decoder, redaction, classification, Markdown/budget, 11 detectors
│       ├── kubernetes/           # Multi-doc YAML/dir parser, Secret/env redaction, snapshot+diff, 8 detectors
│       └── repo/                 # Pure unified git-diff parser, secret scrubbing, version/lockfile extractor, 7 detectors
├── rules/                        # Curated opt-in rules: packs (terraform, kubernetes, repo)
├── testdata/                     # Synthetic fixtures + golden JSON/Markdown/table/SARIF snapshots per adapter
└── docs/
    └── anydiff/                  # getting-started.md, user-guide.md, sdk.md, references.md, anomaly-codes.md, hook-data-reference.md, developer-guide.md
```

### Acyclic Dependency Graph

* `pkg/model`, `internal/redact` → stdlib only
* `pkg/config`, `pkg/hook`, `pkg/detector`, `internal/rule`, `internal/diff`, `internal/render` → core types only (zero adapter imports)
* `internal/pipeline` → core packages only; delegates all domain work through `pipeline.Adapter`
* `internal/adapters/{terraform,kubernetes,repo}` → implement `pipeline.Adapter` and `detector.Detector`
* `pkg/anydiff` → public Go facade wiring `pkg/{model,config,hook,detector}` with `internal/pipeline`, `internal/rule`, and built-in adapters
* `cmd/anydiff` → CLI wrapper calling `pkg/anydiff.Digest()`

---

## 2. Stage-by-Stage Pipeline (`internal/pipeline/`)

`pipeline.DefaultPipeline()` executes 9 deterministic stages sequentially over a shared `*pipeline.State`:

```mermaid
flowchart TD
    A["CLI Subcommand (tf / k8s / repo)"] --> B["1. RedactStage (Adapter.Redact)"]
    B --> C["2. PreClassifyHookStage (pre_classify)"]
    C --> D["3. ClassifyStage (Adapter.Classify)"]
    D --> E["4. PostClassifyHookStage (post_classify)"]
    E --> F["5. DetectStage (built-in detectors, then rules:)"]
    F --> G["6. FinalizeDigestStage (Policy -> Adapter.Finalize -> Triggered Glossary -> Sort)"]
    G --> H["7. PreRenderHookStage (pre_render)"]
    H --> I["8. RenderStage (Budget Trim -> JSON / Markdown -> fail-on ExitCode)"]
    I --> J["9. PostRenderHookStage (post_render)"]
```

The detect stage runs one `detector.Registry` per run, composed in `pkg/anydiff` by `rule.NewRegistry`: a clone of the adapter's built-in registry (unless `builtin_detectors: false`), followed by the adapter's `rules:` in declaration order. Each detector sees the anomalies raised before it in `DetectContext.Anomalies`.

### Implementing a New Adapter (`pipeline.Adapter`)

Every adapter implements `internal/pipeline/adapter.go`. Adapters have no separate `Analyze` entry point; the SDK and tests both run them through `pipeline.Execute`:

* `Name() string` — canonical adapter ID (`terraform`, `kubernetes`, `repo`, ...).
* `Redact(s *State) error` — mandatory secret redaction before any hook or detector runs.
* `BuildPreClassifyData(s *State) hook.PreClassifyData` & `ApplyPreClassifyPatch(...)` — expose redacted items and apply hook drops/overrides/scrubbing.
* `Classify(s *State) error` — populate `s.Digest.Changes` and `s.Digest.Stats` without emitting anomalies.
* `BuildDetectContext(s *State) *detector.DetectContext` & `DefaultDetectors() *detector.Registry` — supply detector inputs and built-in detectors.
* `Finalize(s *State)` — adapter-specific collapsing, `--filter`, and `HasChanges`.
* `EnsureDigestSlices(d *model.Digest)` — keep JSON arrays non-nil (`[]`) across hook round-trips.
* `RenderMarkdownChanges(b *strings.Builder, d *model.Digest)` & `TrimForBudget(...)` — Markdown body and progressive `--max-output-bytes` trimming.

Register the new `Changes` type in `model.Digest.UnmarshalJSON` (`pkg/model/digest.go`) so external `exec` hooks round-trip `data.digest` losslessly.

---

## 3. Unified Digest Envelope (`schema_version: "1"`)

Every adapter emits the exact same outer JSON structure:

```json
{
  "schema_version": "1",
  "adapter": "terraform",
  "has_changes": true,
  "metadata": {
    "adapter": "terraform",
    "tool": "terraform",
    "tool_version": "1.9.8",
    "format_version": "1.2",
    "analyzer_version": "0.1.0",
    "redacted_fields_count": 4,
    "truncated": false,
    "omitted_count": 0
  },
  "stats": { "total_evaluated": 10, "create": 2, "update": 1 },
  "anomalies": [],
  "anomaly_glossary": {},
  "changes": {}
}
```

* `anomaly_glossary` (`omitempty`) is populated exclusively with descriptors for codes actually present in `anomalies` (built-in descriptors merged with rule descriptors, with rule entries taking precedence).

---

## 4. Pluggable `Detector` Interface (`pkg/detector/`)

```go
type DetectContext struct {
    Ctx               context.Context
    Adapter           string
    Digest            *model.Digest
    Config            *config.Config
    RiskTierOverrides map[string]model.RiskTier
    Explained         map[string]struct{}
    AdapterData       any
    Anomalies         []model.Anomaly                    // findings raised so far
    Hook              hook.HookContext                   // envelope context for rules
    Meta              map[string]any                     // read-only hook meta
    Glossary          map[string]model.AnomalyDescriptor // run-time descriptors (exec rules)
}

type Detector interface {
    Name() string
    Descriptors() []model.AnomalyDescriptor
    Detect(ctx *DetectContext) ([]model.Anomaly, error)
}
```

* Built-in detector registries live in:
  * `internal/adapters/terraform/detectors` (11 detectors)
  * `internal/adapters/kubernetes/detectors` (8 detectors)
  * `internal/adapters/repo/detectors` (7 detectors)
* Built-in detectors are optional. Teams carry their own rules on demand (config `rules:` such as `rules/*.yaml`, or Go detectors through the SDK) and can run them alongside the built-ins or on their own. To turn the built-ins off, set `builtin_detectors: false` in `.anydiff.yaml` (or `cfg.DisableBuiltinDetectors = true` from Go); to turn off individual codes, list them under `anomalies.disabled`. See [Built-in Detectors and Policy](../user-guide/index.md#built-in-detectors-and-policy).
* `pkg/detector` is public: SDK users implement `Detector` and register it with `anydiff.WithDetector`. `rule.External` wraps each one so it sees a copy of the run state (no `AdapterData`), its anomalies are normalized, its descriptors default to `source: "rule:<Name()>"`, and panics become errors. SDK detectors run after the built-ins and config rules.
* `internal/rule` wraps each `rules:` entry as a `Detector` named `rule:<name>`. `Descriptors()` returns the rule's glossary entry with `source: "rule:<name>"`; exec rules may add more through `DetectContext.Glossary`. At load, `schema.go` and `fieldcheck.go` check each `expr` rule's `when` against the JSON shape of the adapter's digest and report unknown fields. A `Reporter` shared by a run's rule detectors writes each problem to stderr once, records it for `Result.RuleProblems`, and returns a `*model.RuleProblemError` when fail-fast or `on_error: fail` makes it fatal, and `expr` rules share one cached normalization of the digest instead of repeating the JSON round trip.

---

## 5. Hook Payload Contract (`pkg/hook/`, `schema_version: "1"`)

### `HookRequest`

```json
{
  "schema_version": "1",
  "stage": "post_classify",
  "context": {
    "adapter": "kubernetes",
    "input_hash": "sha256:...",
    "tool": "kubernetes",
    "tool_version": "",
    "format_version": "yaml/v1",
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

### `HookResponse`

```json
{
  "action": "continue",
  "message": "",
  "data": null,
  "meta": {}
}
```

| Stage | `data` Fields | Typical Mutations |
| :--- | :--- | :--- |
| `pre_classify` | `resources`, `drift`, `outputs`, `checks`, `prior_modules`, `drop_addresses`, `risk_tier_overrides`, `extra` | Drop noisy addresses, override risk tiers, extra scrubbing, set `meta` |
| `post_classify` | `digest`, `excluded_from_heuristics` | Inspect/patch classified digest, exclude addresses from heuristics |
| `pre_render` | `digest`, `format`, `max_output_bytes` | Final digest/format tweaks before budget trimming |
| `post_render` | `output`, `format`, `truncated`, `exit_code` | Wrap/transform rendered output string, emit audit logs/metrics |

Hooks cannot change anomalies: `PostClassifyHookStage` and `PreRenderHookStage` snapshot `Digest.Anomalies` and `AnomalyGlossary` before running hooks and restore them afterwards. This covers `digest` patches from exec/expr hooks and in-process Go `HookFunc`s that mutate the live `*model.Digest` they receive. Rules receive the same `HookRequest` with `stage: "detect"` and `data: {digest, anomalies}`.

For complete per-stage mutability rules, the exec rule response, `type: expr` vs. `type: exec` response semantics, and every adapter's exact `pre_classify`, `changes`, and `stats` schemas, see [Hook & Data Schema Reference](../reference/hook-data-reference.md).

---

## 6. Testing, Golden Files & Benchmarks

```bash
# Vet + full race test suite + coverage threshold (75%+)
make test

# Run golden fixture & SHA-256 determinism checks across all 3 adapters
make test-golden

# Regenerate golden files after intentional output changes
make update-golden

# Run 50 MB synthetic Terraform plan benchmarks (target: < 500 ms/op)
make bench

# Build static binary & cross-platform release artifacts
make build
make build-dist VERSION=v0.1.0
```
