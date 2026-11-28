# anydiff Developer Guide

This guide covers `anydiff`'s multi-adapter architecture, the stage-by-stage `internal/pipeline` engine, the pluggable `Detector` interface, 6-stage hook payload contracts, and testing/benchmarking conventions.

---

## 1. Architecture & Package Layout

`anydiff` is a single static Go binary (`CGO_ENABLED=0`) using `github.com/urfave/cli/v3`, built as a domain-agnostic core plus self-contained adapters:

```text
anydiff/
├── cmd/anydiff/                    # urfave/cli/v3 CLI shell: tf, k8s, repo subcommands (delegates to pkg/anydiff)
├── pkg/
│   ├── anydiff/                  # Public Go SDK facade: Digest(ctx, mode, opts...), Render, With* functional options
│   ├── model/                    # Shared Digest envelope + TerraformChanges, KubernetesChanges, RepoChanges (stdlib only)
│   ├── config/                   # .anydiff.yaml loader, merge semantics, glob matcher, adapter-scoped hooks
│   └── hook/                     # 6-stage HookRequest/HookResponse engine (type: exec + type: expr + Go HookFunc)
├── internal/
│   ├── redact/                   # Generic recursive two-sided union redaction tree & value comparison
│   ├── diff/                     # Minimal attr diffs, UTF-8 safe truncation, IAM JSON diff, similarity scoring
│   ├── detector/                 # Domain-agnostic Detector interface, DetectContext & Registry
│   ├── render/                   # Shared deterministic JSON & Markdown renderers + budget trimming framework
│   ├── pipeline/                 # Adapter interface, Stage interface, shared State, DefaultPipeline (11 stages) & Execute
│   └── adapters/
│       ├── terraform/            # Slim tfjson decoder, redaction, classification, Markdown/budget, 11 detectors
│       ├── kubernetes/           # Multi-doc YAML/dir parser, Secret/env redaction, snapshot+diff, 8 detectors
│       └── repo/                 # Pure unified git-diff parser, secret scrubbing, version/lockfile extractor, 7 detectors
├── rules/                        # Curated opt-in custom type: expr rule packs (terraform, kubernetes, repo)
├── testdata/                     # Synthetic fixtures + golden JSON/Markdown snapshots per adapter
└── docs/
    └── anydiff/                  # getting-started.md, user-guide.md, references.md, anomaly-codes.md, hook-data-reference.md, developer-guide.md
```

### Acyclic Dependency Graph

* `pkg/model`, `internal/redact` → stdlib only
* `pkg/config`, `pkg/hook`, `internal/detector`, `internal/diff`, `internal/render` → core types only (zero adapter imports)
* `internal/pipeline` → core packages only; delegates all domain work through `pipeline.Adapter`
* `internal/adapters/{terraform,kubernetes,repo}` → implement `pipeline.Adapter` and `detector.Detector`
* `pkg/anydiff` → public Go facade wiring `pkg/{model,config,hook}` with `internal/pipeline` and built-in adapters
* `cmd/anydiff` → CLI wrapper calling `pkg/anydiff.Digest()`

---

## 2. Stage-by-Stage Pipeline (`internal/pipeline/`)

`pipeline.DefaultPipeline()` executes 11 deterministic stages sequentially over a shared `*pipeline.State`:

```mermaid
flowchart TD
    A["CLI Subcommand (tf / k8s / repo)"] --> B["1. RedactStage (Adapter.Redact)"]
    B --> C["2. PreClassifyHookStage (pre_classify)"]
    C --> D["3. ClassifyStage (Adapter.Classify)"]
    D --> E["4. PostClassifyHookStage (post_classify)"]
    E --> F["5. PreAnalyzeHookStage (pre_analyze)"]
    F --> G["6. DetectStage (DetectorRegistry.RunAll)"]
    G --> H["7. FinalizeDigestStage (Policy -> Adapter.Finalize -> Triggered Glossary -> Sort)"]
    H --> I["8. PostAnalyzeHookStage (post_analyze)"]
    I --> J["9. PreRenderHookStage (pre_render)"]
    J --> K["10. RenderStage (Budget Trim -> JSON / Markdown -> fail-on ExitCode)"]
    K --> L["11. PostRenderHookStage (post_render)"]
```

### Implementing a New Adapter (`pipeline.Adapter`)

Every adapter implements `internal/pipeline/adapter.go`:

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

* `anomaly_glossary` (`omitempty`) is populated exclusively with descriptors for codes actually present in `anomalies` (built-in descriptors merged with hook descriptors, with hook entries taking precedence).

---

## 4. Pluggable `Detector` Interface (`internal/detector/`)

```go
type DetectContext struct {
    Adapter           string
    Digest            *model.Digest
    Config            *config.Config
    RiskTierOverrides map[string]model.RiskTier
    Explained         map[string]struct{}
    AdapterData       any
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
* Adding a new built-in detector: add the code constant in `pkg/model/{terraform,kubernetes,repo}.go`, implement `Detector` with a complete `AnomalyDescriptor`, register it in the adapter's `DefaultRegistry()`, add unit & golden tests, and document it in [docs/anydiff/anomaly-codes.md](anomaly-codes.md).

---

## 5. Hook Payload Contract (`pkg/hook/`, `schema_version: "1"`)

### `HookRequest`

```json
{
  "schema_version": "1",
  "stage": "pre_analyze",
  "context": {
    "adapter": "kubernetes",
    "input_hash": "sha256:...",
    "tool_version": "kubernetes",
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
  "anomalies": [],
  "glossary": {},
  "data": null,
  "meta": {}
}
```

| Stage | `data` Fields | Typical Mutations |
| :--- | :--- | :--- |
| `pre_classify` | `resources`, `drift`, `outputs`, `checks`, `prior_modules`, `drop_addresses`, `risk_tier_overrides`, `extra` | Drop noisy addresses, override risk tiers, extra scrubbing, set `meta` |
| `post_classify` | `digest` | Inspect/patch classified digest, append anomalies + `glossary` |
| `pre_analyze` | `digest`, `excluded_from_heuristics` | Emit custom resource-level anomalies + `glossary` (protects from collapsing!), exclude addresses from heuristics |
| `post_analyze` | `digest` | Cross-anomaly correlation, custom plan-level anomalies + `glossary`, `abort` gates |
| `pre_render` | `digest`, `format`, `max_output_bytes` | Final digest/format tweaks before budget trimming |
| `post_render` | `output`, `format`, `truncated`, `exit_code` | Wrap/transform rendered output string, emit audit logs/metrics |

For complete per-stage mutability rules, `type: expr` vs. `type: exec` response semantics, and every adapter's exact `pre_classify`, `changes`, and `stats` schemas, see [Hook & Data Schema Reference](hook-data-reference.md).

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
