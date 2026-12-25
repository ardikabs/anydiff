# anydiff Go SDK Guide

`pkg/anydiff` runs the same pipeline as the `anydiff` CLI from Go code: mandatory redaction, classification, anomaly detection (built-in detectors plus your own rules), hooks, and budget-aware rendering. The SDK and the CLI share one contract, so a rule or config that works in one works in the other.

---

## 1. Install & Import

```bash
go get github.com/ardikabs/anydiff
```

| Package | Use it for |
| :--- | :--- |
| `pkg/anydiff` | `Digest`, `Render`, and the functional `With*` options |
| `pkg/model` | The `Digest` envelope, `Anomaly`, `AnomalyDescriptor`, severities, and risk tiers |
| `pkg/config` | `.anydiff.yaml` loading, `config.Config`, and `config.RuleConfig` for rules built in code |
| `pkg/detector` | The `Detector` interface for writing rules in Go |
| `pkg/hook` | `HookFunc`, stage payload types, and `AbortError` for in-process hooks |

---

## 2. Quick Start

```go
package main

import (
  "context"
  "fmt"
  "os"

  "github.com/ardikabs/anydiff/pkg/anydiff"
  "github.com/ardikabs/anydiff/pkg/model"
)

func main() {
  res, err := anydiff.Digest(context.Background(), anydiff.ModeTerraform,
    anydiff.WithInputPath("plan.json"),
    anydiff.WithFormat(anydiff.FormatMarkdown),
    anydiff.WithFailOn(model.SeverityHigh),
  )
  if err != nil {
    fmt.Fprintln(os.Stderr, err)
    os.Exit(1)
  }
  fmt.Print(string(res.Output))
  os.Exit(res.ExitCode) // 2 when an anomaly at or above HIGH fired
}
```

`Digest` returns a `*anydiff.Result`:

| Field | Meaning |
| :--- | :--- |
| `Digest` | The structured `*model.Digest` (changes, stats, anomalies, triggered glossary). |
| `Output` | Rendered JSON, Markdown, table, or SARIF, after budget trimming and `post_render` hooks. |
| `Truncated` | `true` when `max_output_bytes` trimming removed content. |
| `ExitCode` | `2` when `WithFailOn` is set and breached, otherwise `0`. |
| `Meta` | The shared hook `meta` map after all stages. |
| `RuleProblems` | Every problem found with a config rule (`rules:` of type `expr` or `exec`) in a run that went on regardless: `[]model.RuleProblem` with `Rule`, `Phase` (`"load"` or `"detect"`), and `Message`. Empty when every rule is sound. See [6.3](#63-config-rule-problems). |

---

## 3. Inputs

Pick a mode and give one primary input:

| Mode | Input |
| :--- | :--- |
| `anydiff.ModeTerraform` | `terraform show -json` / `tofu show -json` output |
| `anydiff.ModeKubernetes` | Kubernetes YAML: a file, a directory, or a multi-doc stream |
| `anydiff.ModeRepo` | A unified `git diff` patch |

* **Primary input:** `WithInputPath(path)`, `WithInputBytes(b)`, or `WithInputReader(r)`. A directory path is accepted for `ModeKubernetes`.
* **Kubernetes diff mode:** add a base with `WithBasePath`, `WithBaseBytes`, or `WithBaseReader`. Base input is only accepted for `ModeKubernetes`.

```go
res, err := anydiff.Digest(ctx, anydiff.ModeKubernetes,
  anydiff.WithBasePath("release-v1/"),
  anydiff.WithInputPath("release-v2/"),
)
```

---

## 4. Output Options

| Option | Effect |
| :--- | :--- |
| `WithFormat(anydiff.FormatJSON \| anydiff.FormatMarkdown \| anydiff.FormatTable \| anydiff.FormatSARIF)` | Rendered format: json, markdown, table, or sarif (default JSON). `FormatTable` is a summary dashboard (header, status, stats, anomalies, glossary); use JSON or Markdown for per-change details. `FormatSARIF` is a SARIF 2.1.0 log with one result per anomaly (see [SARIF Output](../user-guide/anomaly-codes.md#6-sarif-output)). |
| `WithColor(true)` | Add ANSI colour to `FormatTable` output (default `false`). JSON, Markdown, and SARIF are unaffected. |
| `WithFilter(prefix)` | Keep only resources, namespaces/kinds, or file paths matching `prefix`. Anomalies are filtered the same way. |
| `WithFailOn(model.Severity)` | Set `Result.ExitCode` to `2` when an anomaly at or above this severity fires. |
| `WithMaxOutputBytes(n)` | Progressive output trimming budget (`0` disables). Does not apply to `FormatTable`, which is already a short summary, or to `FormatSARIF`, which never drops findings. |
| `WithMaxDiffBytes(n)` | Per-resource diff truncation (`0` disables). |
| `WithCollapseThreshold(n)` | Collapse repetitive low-risk entries (`0` disables). |
| `WithVerboseDiffs(true)` | Keep full before/after values for STANDARD updates and formatting-only diffs. |

`WithCollapseThreshold`, `WithMaxDiffBytes`, and `WithMaxOutputBytes` override the matching config values, like the CLI flags do.

To re-render a digest you already have (for example in a different format), call `anydiff.Render(res.Digest, anydiff.FormatJSON, 0)`; for a SARIF log, `out, _, err := anydiff.Render(res.Digest, anydiff.FormatSARIF, 0)`. `Render` always returns plain output: a table rendered this way has no colour.

---

## 5. Configuration

Supply configuration in one of three ways. Without any of them, `config.Default()` is used.

| Option | Source |
| :--- | :--- |
| `WithConfigFile(".anydiff.yaml")` | A YAML file. |
| `WithConfigBytes(yamlBytes)` | YAML held in memory. |
| `WithConfig(cfg)` | A `*config.Config` built or adjusted in Go. |

YAML is decoded strictly: an unknown key is an error. `WithConfig` copies the config and runs `(*config.Config).Validate()`, so rules and hooks built in Go get the same normalization (adapter aliases, upper-cased codes, defaults for `type`, `on_error`, and `timeout`) and the same errors as YAML. It never mutates the slices or maps you pass in.

### Turning Off Built-in Detectors

Built-in detectors are optional. `config.Config.DisableBuiltinDetectors` is the Go form of `builtin_detectors: false`. Its zero value keeps the built-in detectors on, so a hand-built `Config` behaves like `config.Default()`.

```go
// Run only your own rules.
cfg := config.Default()
cfg.DisableBuiltinDetectors = true

res, err := anydiff.Digest(ctx, anydiff.ModeTerraform,
  anydiff.WithInputPath("plan.json"),
  anydiff.WithConfig(cfg),
  anydiff.WithDetector(bulkDelete{threshold: 20}),
)
```

The same works from YAML with `WithConfigBytes([]byte("builtin_detectors: false\n"))` or a file passed to `WithConfigFile`. To turn off only some built-in codes, list them in `cfg.DisabledAnomalies` (YAML: `anomalies.disabled`), which takes upper-case codes as keys:

```go
cfg.DisabledAnomalies["K8S_DEFAULT_NAMESPACE"] = true
```

---

## 6. Rules

Rules let your team raise findings in its own terms: its own code, title, summary, and recommendation. You can run them alongside the built-in detectors or on their own with `DisableBuiltinDetectors`, so you are not tied to the built-in catalog.

Rules come in three kinds, all with one contract:

| Kind | Declared with | Logic |
| :--- | :--- | :--- |
| `expr` | `rules:` in YAML, or `config.RuleConfig` | A boolean `when` expression |
| `exec` | `rules:` in YAML, or `config.RuleConfig` | An external command; requires `WithEnableConfigExecHooks(true)` |
| Go detector | `anydiff.WithDetector(d)` | Any `detector.Detector` implementation |

Every rule:

* runs in the `detect` stage, after the built-in detectors, and sees the findings raised before it;
* can only add findings. It receives a copy of the run state, so it cannot edit the digest or earlier findings;
* appears in the glossary with `source: "rule:<name>"`;
* is subject to `anomalies.disabled`, `anomalies.severity_overrides`, collapse protection, and `--filter`, like built-in findings.

Order within the stage: built-in detectors, then config `rules:` in declaration order, then Go detectors in `WithDetector` order.

### 6.1 `expr` and `exec` Rules from Go

```go
cfg := config.Default()
cfg.Rules = append(cfg.Rules, config.RuleConfig{
  Name:     "flag-secret-rotated",
  Adapter:  "k8s",
  When:     `any(data.digest.changes?.updated ?? [], {.kind == "Secret"})`,
  Code:     "K8S_SECRET_ROTATED_ALERT",
  Severity: model.SeverityMedium,
  Summary:  "A Kubernetes Secret was modified.",
})

res, err := anydiff.Digest(ctx, anydiff.ModeKubernetes,
  anydiff.WithInputPath("k8s/"),
  anydiff.WithConfig(cfg),
)
```

The fields match the YAML `rules:` schema; see [Writing Rules](../user-guide/index.md#5-writing-rules-rules) and the [`rules` reference](../reference/index.md#29-top-level-rules). Rules from `WithConfigFile` / `WithConfigBytes` (such as the packs in `rules/*.yaml`) work the same way.

### 6.2 Go Detector Rules

For logic that does not fit an expression, implement `detector.Detector`, the same interface the built-in detectors use:

```go
type Detector interface {
  Name() string                                       // rule name, unique across rules
  Descriptors() []model.AnomalyDescriptor             // glossary entries for the codes it raises
  Detect(ctx *detector.DetectContext) ([]model.Anomaly, error)
}
```

```go
type bulkDelete struct{ threshold int }

func (bulkDelete) Name() string { return "bulk-delete" }

func (bulkDelete) Descriptors() []model.AnomalyDescriptor {
  return []model.AnomalyDescriptor{{
    Code:            "TF_TEAM_BULK_DELETE",
    Title:           "Bulk Delete",
    Description:     "The change deletes many resources at once.",
    DefaultSeverity: model.SeverityHigh,
  }}
}

func (b bulkDelete) Detect(ctx *detector.DetectContext) ([]model.Anomaly, error) {
  if ctx.Digest.Stats["delete"] < b.threshold {
    return nil, nil
  }
  return []model.Anomaly{{
    Code:           "TF_TEAM_BULK_DELETE",
    Severity:       model.SeverityHigh,
    Address:        "plan",
    Summary:        fmt.Sprintf("Plan deletes %d resources.", ctx.Digest.Stats["delete"]),
    Recommendation: "Confirm the deletion with the owning team.",
  }}, nil
}

res, err := anydiff.Digest(ctx, anydiff.ModeTerraform,
  anydiff.WithInputPath("plan.json"),
  anydiff.WithDetector(bulkDelete{threshold: 20}),
)
```

What a Go detector sees in `*detector.DetectContext`:

| Field | Content |
| :--- | :--- |
| `Ctx` | The run's `context.Context` (cancelled when the caller's context is). |
| `Adapter` | `terraform`, `kubernetes`, or `repo`. |
| `Digest` | A copy of the classified digest, before collapsing and `--filter`. |
| `Anomalies` | A copy of the findings raised so far (built-ins, config rules, earlier Go detectors). |
| `Config` | A copy of the run's config. |
| `Hook` | The run context (`adapter`, `input_hash`, `filter`, `fail_on`, ...). |
| `Meta` | A copy of the shared hook `meta`. |
| `Glossary` | Write here to describe extra codes you raise that are not in `Descriptors()`. |

Rules for Go detectors:

* `Name()` must be non-empty and unique across Go detectors and config rules.
* Returned anomalies are validated and normalized like exec rule output: the code is upper-cased, severity and risk tier must be valid, and `module.` addresses are marked module-managed.
* Descriptors without a `Source` are attributed to `rule:<Name()>`.
* An error or a panic fails the run, and the error names the rule. Unlike config rules (see [6.3](#63-config-rule-problems)), a Go detector is not covered by `WithFailFast` and has no `on_error`.
* A Go detector runs for whichever mode `Digest` is called with. Register it only on the calls it applies to.

### 6.3 Config Rule Problems

A config rule (`expr` or `exec`) can have a problem: a `when` that does not compile or names an unknown field, an evaluation error, a failing exec command, or a recovered panic. By default the run goes on. Each problem is written to the `WithHookStderr` writer, if one is set, and is listed in `Result.RuleProblems`, so nothing is lost when no writer is set. `WithFailFast` makes any problem stop the run instead.

| Setting | Effect |
| :--- | :--- |
| *(default)* | Problems go to `WithHookStderr` and `Result.RuleProblems`; `Digest` still returns a `*Result`. |
| `WithFailFast(true)` | Any rule problem stops the run, whatever the rule's `on_error` says (including `ignore`). The CLI's `--fail-fast`. |
| `cfg.RulesFailFast = true` | The same, from config (YAML: `rules_fail_fast: true`). It is ORed with `WithFailFast`, which cannot turn it off. |
| `on_error: fail` on a rule | That rule's problems stop the run. A rule's `on_error` defaults to `warn`; `ignore` leaves runtime problems out of `Result.RuleProblems` (load-time problems are always listed). |

```go
res, err := anydiff.Digest(ctx, anydiff.ModeTerraform,
  anydiff.WithInputPath("plan.json"),
  anydiff.WithConfigFile(".anydiff.yaml"),
  anydiff.WithFailFast(true),
)
var stopped *model.RuleProblemError
if errors.As(err, &stopped) {
  for _, p := range stopped.Problems {
    fmt.Printf("%s (%s): %s\n", p.Rule, p.Phase, p.Message)
  }
}
```

When a problem stops the run, `Digest` returns an error wrapping `*model.RuleProblemError` and no `Result`. Its `Problems` field carries every problem reported so far, warnings included, in order; the ones that stopped the run have `Fatal` set, and `Cause` is `model.RuleProblemCauseFailFast` (`"fail-fast"`) or `model.RuleProblemCauseOnErrorFail` (`"on_error: fail"`). The error text only names the rule that stopped the run, why, and how many problems were reported (`rule "rt-fail" stopped the run (on_error: fail); 3 rule problems reported`), because each problem has already been written to the `WithHookStderr` writer (when set), so read `Problems` for the details. Load-time problems are all reported before the run stops; a problem found while a rule runs stops it at once. Panics in rule handling are recovered and handled like any other problem, never crashing the caller.

`Result.RuleProblems` only exists when `Digest` returns a `Result`. When `Digest` fails for a reason unrelated to rules, such as an input parse error or a hook failure, it returns no `Result`, so the problems found up to that point are not available that way. Set `WithHookStderr` to see the rule warnings written before the failure.

Hooks and Go detectors are not affected: hooks keep their own `on_error` (default `fail`), and a Go detector's error still aborts the run.

### 6.4 Inspecting the Detect Payload

Use `anydiff.Inspect(ctx, mode, opts...)` to run redaction, classification, built-in detectors, and configured rules and stop immediately after the `detect` stage (before finalize, render, and `pre_render`/`post_render` hooks). It returns `*anydiff.InspectResult` containing the exact `*hook.HookRequest` a final rule receives, plus any non-fatal `RuleProblems`.

---

## 7. Hooks

Hooks transform data and integrate with other systems. They run at four stages: `pre_classify`, `post_classify`, `pre_render`, and `post_render`. They can drop or edit data, abort the run, and set shared `meta`, but they cannot raise, remove, or rewrite anomalies; use rules for findings and `anomalies.disabled` to suppress them. This holds for in-process Go hooks as well: `anydiff` restores the anomalies after the `post_classify` and `pre_render` stages.

| Option | Effect |
| :--- | :--- |
| `WithHook(stage, name, fn)` | Register an in-process `hook.HookFunc` (`on_error: fail`). |
| `WithHookPolicy(stage, name, onError, fn)` | Same, with `fail`, `warn`, or `ignore`. |
| `WithHookMeta(map[string]any{...})` | Seed the shared `meta` map; read it back from `Result.Meta`. |
| `WithEnableConfigExecHooks(true)` | Allow `type: exec` hooks and rules declared in config (the CLI's `--enable-hooks`). |
| `WithCLIHooks(specs...)` | Add ad-hoc exec hooks parsed with `hook.ParseCLIHookFlag("<stage>=<command>")`. |
| `WithHookRunner(r)` | Supply a pre-built `*hook.Runner` instead of building one from config. |
| `WithHookStderr(w)` | Writer for hook and rule warnings and exec stderr (default: discard). Rule problems are also kept in `Result.RuleProblems`. |

A Go hook receives the stage payload in `req.Data` (`hook.PreClassifyData`, `hook.PostClassifyData`, `hook.PreRenderData`, or `hook.PostRenderData`). This one blocks the run when a change touches production:

```go
guard := func(_ context.Context, req *hook.HookRequest) (*hook.HookResponse, error) {
  if strings.Contains(req.Context.Filter, "prod") {
    return &hook.HookResponse{Action: "abort", Message: "production changes need a change ticket"}, nil
  }
  return &hook.HookResponse{Action: "continue"}, nil
}

_, err := anydiff.Digest(ctx, anydiff.ModeTerraform,
  anydiff.WithInputPath("plan.json"),
  anydiff.WithFilter("module.prod"),
  anydiff.WithHook(hook.StagePreClassify, "prod-guard", guard),
)
var abort *hook.AbortError
if errors.As(err, &abort) {
  fmt.Println(abort.HookName, abort.Message)
}
```

Payload schemas for every stage are in the [Hook & Data Schema Reference](../reference/hook-data-reference.md).

---

## 8. Errors & Exit Codes

* `Digest` returns an error for invalid options or config, unreadable or malformed input, a failing Go detector, or a hook failure under `on_error: fail`.
* A problem with a config rule (`expr` or `exec`) does not fail the run by default: it goes to `Result.RuleProblems` and the `WithHookStderr` writer. It fails the run under `WithFailFast`, `rules_fail_fast: true`, or a rule's `on_error: fail`, with an error wrapping `*model.RuleProblemError` (use `errors.As`). See [6.3](#63-config-rule-problems).
* A hook `abort` returns a `*hook.AbortError` (use `errors.As`), carrying the stage, hook name, and message.
* Anomalies never cause an error. Use `WithFailOn` and `Result.ExitCode` (`2` on breach) to gate on them.

---

## 9. Guarantees

* **Redaction first:** secrets are redacted before any hook, rule, or detector sees data.
* **Findings come only from detectors and rules:** hooks cannot change anomalies, and rules can only add them.
* **Deterministic output:** the same input, config, and rules produce byte-identical output.
* **One contract for CLI and SDK:** the same config, rules, and policies give the same results from either.
