# Rules Engine Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make user `rules:` first-class detectors in the detect stage, turn hooks into transforms only (dropping `pre_analyze`/`post_analyze` and hook-emitted anomalies), and remove the test-only `Analyze` entry points from the adapters.

**Architecture:** Each rule in `.anydiff.yaml` is parsed into `config.RuleConfig`. `internal/rule` wraps each rule as a `detector.Detector`. `pkg/anydiff.Digest` then builds a per-run `detector.Registry` holding the built-ins (if enabled) followed by the rules. `DetectContext` gains the accumulated anomalies, the hook context, meta, and a glossary sink so rules can see earlier findings. The hook stages shrink to `pre_classify`, `post_classify`, `pre_render` and `post_render`.

**Tech Stack:** Go 1.26, `github.com/expr-lang/expr`, `gopkg.in/yaml.v3`, urfave/cli/v3. Tests: `go test ./...`. Lint: `make lint` (golangci).

**Spec:** `docs/superpowers/specs/2026-11-30-rules-engine-design.md`

## Global Constraints

- Breaking change is allowed (0.1.x). The final commit subject uses `feat!:`. Every commit ends with `Co-Authored-By: Claude Sonnet 5.5 <noreply@anthropic.com>`.
- Rules and hooks only ever see redacted data.
- Output stays deterministic. Golden files change only through `make update-golden`, and only where the spec expects it (the glossary `source` changes from `hook:<name>` to `rule:<name>`).
- `type: exec` rules are gated by the existing `--enable-hooks` / `WithEnableConfigExecHooks`. If the gate is off they are skipped with a stderr warning, not an error. Expr rules always run.
- Rule glossary `Source` is `"rule:<name>"`. Built-in detectors keep `"builtin"`.
- `go test ./...` and `make lint` pass at the end of every task.

## Review Focus

1. **Shared default registry mutation.** `terraform/kubernetes/repo.DefaultDetectorRegistry()` return package-level singletons. Adding rules to them would leak rules into later runs. Test (Task 3): two `Digest` calls in one process, the first with a rule config and the second without. The second must have no rule anomaly.
2. **Adapter scoping.** An `adapter: k8s` rule must never run under `tf`, and a rule with an empty adapter runs everywhere. Test (Task 3).
3. **Missing data paths.** An expr rule that reads a field that is absent for the current adapter or mode (for example `data.digest.changes.updated` in a k8s snapshot) evaluates to false. It must not error. Test (Task 3).
4. **Policy applies to rule codes.** `anomalies.disabled` and `severity_overrides` affect rule-emitted codes. Test (Task 3).
5. **Legacy config fails loudly.** `hooks.pre_analyze`, `hooks.post_analyze`, `emit_anomaly`, the `--hook post_analyze=...` CLI flag, and an exec hook stdout containing `"anomalies"` all produce errors that mention `rules:`. Test (Task 4).

---

### Task 1: Drop `Analyze`, fold adapter helpers into methods

**Files:**
- Modify: `internal/adapters/{terraform,kubernetes,repo}/classify.go`, `internal/adapters/{terraform,kubernetes,repo}/adapter.go`
- Create: `internal/adapters/{terraform,kubernetes,repo}/pipeline_helper_test.go`
- Modify every `*_test.go` in those three packages that calls `Analyze(`

**Interfaces:**
- Produces, per package (test-only):
  - terraform: `func runDigest(t *testing.T, plan *Plan, opts testOpts) *model.Digest`
  - kubernetes: `func runDigest(t *testing.T, in *Input, opts testOpts) *model.Digest`
  - repo: `func runDigest(t *testing.T, diff *Diff, opts testOpts) *model.Digest`
  - In each package, `type testOpts struct { Config *config.Config; VerboseDiffs bool; Filter string; DetectorRegistry *detector.Registry }`.
  - `runDigest` calls `pipeline.Execute(context.Background(), input, pipeline.Options{Adapter: Adapter{}, Config: ..., VerboseDiffs: ..., Filter: ..., DetectorRegistry: ..., Format: "json"})`, fails the test on error, and returns `res.Digest`.
- Removed: `Analyze` and `Options` in all three packages. The package-level `Classify`, `BuildDetectContext` and `FinalizeDigest` in all three packages are either deleted, inlined into the `Adapter` methods of the same name, or renamed to lowercase. `FinalizeDigest` is only used by `Analyze`, so delete it.
- Kept exported: `DefaultDetectorRegistry`, `FinalizeChanges`, and everything used by `pkg/anydiff`, `cmd/`, or `detectors/` subpackages. Check with `grep -rn "<pkg>\.<Name>" --include='*.go' .` before unexporting anything.

- [ ] **Step 1:** Add `pipeline_helper_test.go` with `runDigest` in each package. Replace every `Analyze(x, Options{...})` call with `runDigest(t, x, testOpts{...})`, and drop the now-redundant `err` checks.
- [ ] **Step 2:** Run `go test ./internal/adapters/... -count=1`. Expected: PASS with goldens unchanged. If a golden diff appears, `Analyze` and the pipeline disagreed. Investigate it instead of regenerating; the pipeline is the source of truth, so document the reason in the commit if a regen is needed.
- [ ] **Step 3:** Delete `Analyze`/`Options`/`FinalizeDigest`. Inline or unexport `Classify` and `BuildDetectContext`.
- [ ] **Step 4:** Run `go build ./... && go test ./... -count=1 && make lint`. Expected: PASS.
- [ ] **Step 5:** Commit `refactor(adapters): drop test-only Analyze and fold classify/detect helpers into Adapter methods`.

---

### Task 2: `rules:` and `builtin_detectors` config schema

**Files:**
- Modify: `pkg/config/config.go`
- Test: `pkg/config/config_test.go`

**Interfaces:**
- Produces:
  ```go
  type RuleConfig struct {
      Name, Adapter, Type string           // Type: "expr" | "exec"
      When    string                       // expr only
      Command []string                     // exec only
      Timeout time.Duration                // exec only, default 5s
      OnError string                       // fail | warn | ignore, default fail
      Env     map[string]string            // exec only
      Code    string                       // upper-cased
      Severity model.Severity
      Address string
      RiskTier model.RiskTier
      Title, Description, Summary, Recommendation string
  }
  func (r RuleConfig) MatchesAdapter(adapter string) bool // same semantics as HookConfig.MatchesAdapter
  // Config gains:
  Rules            []RuleConfig
  BuiltinDetectors bool // Default() = true
  ```
- YAML keys: `rules` (list) and `builtin_detectors` (`*bool`, nil keeps the default). Rule entry keys: `name, adapter, type, when, command, timeout, on_error, env, code, severity, address, risk_tier, title, description, summary, recommendation`.

Validation errors use the prefix `rules[<idx>] (<name>):`.
- `name` is required and must be unique.
- `type` defaults to `expr`.
- For expr rules, `when`, `code`, `severity` and `summary` are required, and `command` is rejected.
- For exec rules, `command` is required and `when` is rejected. `code`, `severity` and `summary` are optional, but if given they are validated.
- `severity` and `risk_tier` go through `model.ParseSeverity` and `model.ParseRiskTier`.
- Adapter names go through `model.NormalizeAdapter`.

Leave the hook parsing alone in this task. Task 4 removes the legacy parts.

- [ ] **Step 1: Failing tests** `TestLoadRulesConfig`. The YAML has one expr rule with `adapter: k8s` and lowercase `code: k8s_x`, plus one exec rule. Assert `len(cfg.Rules)==2`, `cfg.Rules[0].Code=="K8S_X"`, `cfg.Rules[0].Adapter=="kubernetes"`, `cfg.Rules[0].Type=="expr"`, `cfg.Rules[1].Timeout==5*time.Second`, and `cfg.BuiltinDetectors==true`. Then `TestBuiltinDetectorsToggle`: `builtin_detectors: false` gives `false`. Then table `TestInvalidRulesConfig`: missing name, duplicate name, expr missing when, expr missing summary, expr with command, exec missing command, exec with when, bad severity, bad risk_tier, bad adapter, bad on_error. Each must return a non-nil error containing `rules[`.
- [ ] **Step 2:** Run `go test ./pkg/config -run 'Rules|Builtin' -count=1`. Expected: FAIL (fields undefined).
- [ ] **Step 3:** Implement `rawRuleEntry`, `parseRulesConfig(raw []rawRuleEntry, cfg *Config) error`, and the new `Config` fields.
- [ ] **Step 4:** Run `go test ./pkg/config -count=1`. Expected: PASS.
- [ ] **Step 5:** Commit `feat(config): add rules and builtin_detectors schema`.

---

### Task 3: Rule detectors and per-run detect registry

**Files:**
- Modify: `internal/detector/detector.go` (DetectContext fields, `Registry.Clone`, RunAll accumulates)
- Modify: `pkg/hook/expr.go`, `pkg/hook/exec.go`, `pkg/hook/types.go` (export reusable helpers and `StageDetect`)
- Create: `internal/rule/rule.go`, `internal/rule/rule_test.go`
- Modify: `internal/pipeline/stages_core.go` (DetectStage fills new ctx fields and merges the glossary sink)
- Modify: `pkg/anydiff/anydiff.go` (compose registry)
- Test: `pkg/anydiff/anydiff_test.go`

**Interfaces:**
- Consumes: `config.RuleConfig` and `Config.BuiltinDetectors` (Task 2).
- Produces:
  ```go
  // internal/detector
  type DetectContext struct {
      // existing fields...
      Anomalies []model.Anomaly                     // findings so far; RunAll appends after each detector
      Hook      hook.HookContext                    // populated from State.HookCtx
      Meta      map[string]any                      // read-only copy of State.Meta
      Glossary  map[string]model.AnomalyDescriptor  // sink for dynamic descriptors (exec rules)
  }
  func (r *Registry) Clone() *Registry  // independent copy; Register on the clone never touches r

  // pkg/hook
  const StageDetect Stage = "detect"           // NOT added to AllStages/ParseStage
  func CompileWhen(name, when string) (*vm.Program, error)
  func EvalWhen(p *vm.Program, req *HookRequest) (bool, error)
  type ExecSpec struct { Name string; Command []string; Timeout time.Duration; Env map[string]string }
  func RunExec(ctx context.Context, spec ExecSpec, req *HookRequest, stderr io.Writer) ([]byte, error) // returns trimmed stdout
  // newExprHook/newExecHook are refactored onto these helpers with no behaviour change.

  // internal/rule
  func Build(adapter string, rules []config.RuleConfig, enableExec bool, stderr io.Writer) ([]detector.Detector, error)
  func NewRegistry(builtins *detector.Registry, includeBuiltins bool, rules []detector.Detector) *detector.Registry
  ```

Rule detector behaviour:
- `Name()` returns `"rule:"+name`.
- `Descriptors()` returns one descriptor `{Code, Title (fallback Code), Description (fallback Summary), DefaultSeverity, Recommendation, Source: "rule:"+name}` when `Code` is set, and nil otherwise.
- `Detect` builds a `HookRequest{SchemaVersion, Stage: StageDetect, Context: ctx.Hook, Data: map[string]any{"digest": ctx.Digest, "anomalies": ctx.Anomalies}, Meta: ctx.Meta}`.
  - **expr:** on a match, emit one anomaly from the rule fields, with `ModuleManaged = strings.HasPrefix(Address, "module.")` as in today's `newExprHook`.
  - **exec:** decode stdout `{"anomalies":[...],"glossary":{...}}`. Empty stdout means no findings. Each anomaly's empty `Code`, `Severity`, `Summary`, `Recommendation`, `RiskTier` and `Address` are filled from the rule. Then run `hook.NormalizeAnomalies`, and `hook.NormalizeGlossary(g, "rule:"+name)` into `ctx.Glossary`.
  - Errors are handled by `OnError`: `fail` returns the error, `warn` writes `anydiff: rule %q warning: %v` to stderr and returns nil, `ignore` returns nil.
- `Build` skips rules that don't match the adapter. It skips exec rules when `!enableExec` and writes `anydiff: skipping config exec rule %q (pass --enable-hooks to allow)` to stderr. It compiles expr rules eagerly, so a bad `when` fails `Build`.
- `NewRegistry` starts from `builtins.Clone()` when `includeBuiltins` is true and from `detector.NewRegistry()` otherwise, then registers the rules in order.
- `DetectStage`: before `RunAll`, set `Anomalies` to a copy of `s.Digest.Anomalies`, set `Hook` and `Meta`, and give `Glossary` a fresh map. After it, merge `detectCtx.Glossary` into `s.HookGlossary`.
- `pkg/anydiff.Digest`: build the rules with `rule.Build(adapterName, cfg.Rules, o.enableConfigExec, o.hookStderr)`, then `DetectorRegistry: rule.NewRegistry(adapter.DefaultDetectors(), cfg.BuiltinDetectors, rules)`.

- [ ] **Step 1: Failing unit tests** in `internal/rule/rule_test.go`:
  - `TestExprRuleEmitsWithGlossary`: rule `when: 'data.digest.stats.delete >= 1'` against a digest with `Stats{"delete":1}`. Assert one anomaly with the rule's code, and that `Descriptors()[0].Source == "rule:<name>"`.
  - `TestExprRuleSeesPriorAnomalies`: `when: 'any(data.anomalies, {.code == "PRIOR"})'`, with `ctx.Anomalies` holding `PRIOR`. It fires, and it does not fire when `ctx.Anomalies` is empty.
  - `TestExprRuleMissingPathIsFalse`: `when: '(data.digest.changes.nope ?? 0) > 1'` gives no anomaly and no error.
  - `TestBuildFiltersAdapter`: one `kubernetes` rule plus one rule with no adapter. `Build("terraform", ...)` returns 1 detector.
  - `TestBuildSkipsExecWhenDisabled`: returns 0 detectors and stderr contains `skipping config exec rule`.
  - `TestExecRuleFillsDefaults`: `command: ["sh","-c","cat >/dev/null; echo '{\"anomalies\":[{\"address\":\"a\"}]}'"]` with rule code `X`, severity `HIGH`, summary `s`. Gives one anomaly `{Code:"X", Severity:HIGH, Address:"a", Summary:"s"}`.
  - `TestExecRuleOnErrorWarn`: the command exits 1 with `on_error: warn`. Detect returns nil error and the stderr warning is written.
  - `TestNewRegistryDoesNotMutateBuiltins`: `len(builtins.Detectors())` is unchanged after `NewRegistry(builtins, true, rules)`.
- [ ] **Step 2: Failing SDK tests** in `pkg/anydiff/anydiff_test.go`:
  - `TestRulesDoNotLeakAcrossRuns` (Review Focus 1)
  - `TestBuiltinDetectorsFalseRunsOnlyRules`: a k8s fixture that normally fires `K8S_*` built-ins, run with `builtin_detectors: false` plus one rule. Only the rule code appears.
  - `TestRulePolicyOverrides` (Review Focus 4): `anomalies.disabled: [RULE_A]` removes it, and `severity_overrides: {RULE_B: LOW}` changes it.
  - `TestRuleAnomalyProtectsFromCollapse`: terraform plan with 6 identical creates and a rule whose `address` matches one of them. That address stays uncollapsed. Copy the shape of the existing `pre_analyze` collapse test at `internal/pipeline/pipeline_test.go:443-480`.
- [ ] **Step 3:** Run `go test ./internal/rule ./pkg/anydiff -count=1`. Expected: FAIL (package/functions missing).
- [ ] **Step 4:** Implement the detector, hook, rule, pipeline and SDK changes per the Interfaces above.
- [ ] **Step 5:** Run `go test ./... -count=1 && make lint`. Expected: PASS, goldens untouched.
- [ ] **Step 6:** Commit `feat(rules): run config rules as detectors in the detect stage`.

---

### Task 4: Hooks become transforms only; migrate rule packs

**Files:**
- Modify: `pkg/hook/types.go`, `pkg/hook/runner.go`, `pkg/hook/expr.go`, `pkg/hook/exec.go`, `pkg/hook/hook_test.go`
- Modify: `pkg/config/config.go`, `pkg/config/config_test.go`
- Modify: `internal/pipeline/pipeline.go`, `internal/pipeline/stages_hooks.go`, `internal/pipeline/pipeline_test.go`
- Modify: `internal/adapters/kubernetes/adapter_test.go:290-320`, `internal/adapters/repo/analyzer_test.go:185-270`
- Modify: `pkg/anydiff/anydiff_test.go`, `cmd/anydiff/main.go`, `cmd/anydiff/main_test.go`
- Modify: `rules/terraform.yaml`, `rules/kubernetes.yaml`, `rules/repo.yaml`

**Interfaces:**
- Consumes: the rule execution from Task 3.
- Removed:
  - `hook.StagePreAnalyze`, `hook.StagePostAnalyze`, `PreAnalyzeData`, `PostAnalyzeData`
  - `HookResponse.Anomalies`, `HookResponse.Glossary`, `StageOutcome.Anomalies`, `StageOutcome.Glossary`
  - `config.HookConfig.EmitAnomaly`, `config.HookAnomalyConfig`
  - `pipeline.PreAnalyzeHookStage`, `pipeline.PostAnalyzeHookStage`
  - `mergeGlossaryEntries` call sites in the hook stages (keep `State.HookGlossary`; the detect stage fills it now)
- Changed:
  - `hook.AllStages()` returns `[pre_classify, post_classify, pre_render, post_render]`.
  - `PostClassifyData` gains `ExcludedFromHeuristics []string \`json:"excluded_from_heuristics,omitempty"\``. `PostClassifyHookStage` copies a non-empty list into `s.PreExcluded`, using the same append semantics the pre_analyze stage used.
  - `DefaultPipeline()` has 7 stages: `redact, pre_classify_hook, classify, post_classify_hook, detect, finalize_digest, pre_render_hook, render, post_render_hook`. That is 9 entries, and the 9-name list goes in `pipeline_test.go:20-35`. Update the doc comments that say "11-stage".
- Legacy errors, exact substrings asserted in tests:
  - config `hooks.pre_analyze` / `hooks.post_analyze` → `hooks.post_analyze was removed; declare anomaly rules under top-level 'rules:'` (with the matching stage name)
  - config hook with `emit_anomaly` → `hooks.<stage>[<idx>] (<name>): emit_anomaly was removed; move this to top-level 'rules:'`
  - `hook.ParseCLIHookFlag("post_analyze=...")` → an error containing `rules:`
  - exec hook stdout JSON with a top-level `anomalies` key → `hooks can no longer emit anomalies; use a type: exec rule under 'rules:'`, handled by `on_error`

- [ ] **Step 1: Failing tests:**
  - `TestLegacyAnalyzeStagesRejected` (config)
  - `TestEmitAnomalyOnHookRejected` (config)
  - `TestParseCLIHookFlagRejectsAnalyzeStages` (hook)
  - `TestExecHookAnomaliesRejected` (hook): use `sh -c` to print `{"action":"continue","anomalies":[]}` with `on_error: fail`; RunStage errors with the substring
  - `TestPostClassifyExcludedFromHeuristics` (pipeline): port the existing pre_analyze exclusion assertion at `pipeline_test.go:261-300` to a `post_classify` hook. The shifted address is not reported as a shift anomaly.
- [ ] **Step 2:** Run `go test ./pkg/... ./internal/pipeline -count=1`. Expected: FAIL.
- [ ] **Step 3:** Remove and change per the Interfaces above. Port every existing test that used `StagePreAnalyze`/`StagePostAnalyze` or hook-emitted anomalies (see `grep -rn "StagePreAnalyze\|StagePostAnalyze\|post_analyze\|pre_analyze\|emit_anomaly\|Anomalies:" --include='*_test.go' .`):
  - exclusions → `post_classify` + `excluded_from_heuristics`
  - injected anomalies → a `rules:` entry or a `detector.Detector` in the registry
  - abort-at-post_analyze → abort at `pre_render`
  - expr `set_meta`/`abort` tests → keep them on the remaining stages
- [ ] **Step 4:** Rewrite `rules/{terraform,kubernetes,repo}.yaml` into the flat `rules:` format, keeping every code, severity, address, risk_tier and text unchanged. Use the hook `name` as the rule `name`. Update the header usage comments.
- [ ] **Step 5:** Run `go test ./... -count=1 && make lint`. Expected: PASS. Run `go run ./cmd/anydiff k8s -i testdata/k8s/diff_head.yaml --base testdata/k8s/diff_base.yaml -c rules/kubernetes.yaml -f markdown` and check that it exits 0 and that any triggered pack code shows `rule:` provenance in the glossary.
- [ ] **Step 6:** Commit `feat!: hooks are transforms only; anomaly rules move to top-level rules:` with a `BREAKING CHANGE:` footer that lists the removed stages, removed `emit_anomaly`, and the `excluded_from_heuristics` move to `post_classify`.

---

### Task 5: Docs, agent skill references, goldens

**Files:**
- Modify: `README.md`, `rules/README.md`, `docs/anydiff/{user-guide,references,hook-data-reference,developer-guide,anomaly-codes,getting-started}.md`, `.agents/skills/anydiff-review/**`
- Possibly modify: `testdata/*/golden/*` (only through `make update-golden`)

- [ ] **Step 1:** Run `grep -rn "pre_analyze\|post_analyze\|emit_anomaly\|11-stage\|11 stages\|6-stage\|6 stages\|Analyze(" README.md rules docs .agents`. Every hit must be rewritten or removed:
  - The hook docs describe 4 stages as transforms or integrations.
  - Add a **Writing rules** section to `user-guide.md`. It covers the schema, `data.digest` / `data.anomalies`, expr vs exec, `builtin_detectors`, `--enable-hooks` for exec rules, and the policy overrides.
  - `references.md` gains a field table for `rules:`.
  - `hook-data-reference.md` gets a `detect` (rules) payload section, and `excluded_from_heuristics` moves to `post_classify`.
  - The developer guide's mermaid flow and the Adapter section reflect Task 1 (no `Analyze`) and the 9-entry pipeline.
  - Delete the "Choosing Between pre_analyze and post_analyze" section.
- [ ] **Step 2:** Run `make update-golden`, then `git diff --stat testdata`. Expected: no changes, or only glossary `source` changes. Anything else is a regression; stop and investigate.
- [ ] **Step 3:** Run `go test ./... -count=1 && make lint`. Rerun the Step 1 grep; expected: no hits (except CHANGELOG.md, which is left alone).
- [ ] **Step 4:** Commit `docs: document rules: and transform-only hooks`.
