// Package anydiff provides a Go SDK for digesting Terraform/OpenTofu JSON plans,
// Kubernetes YAML manifests, and unified Git repository diffs into compact,
// secret-redacted semantic digests with built-in anomaly detection and pipeline hooks.
package anydiff

import (
	"context"
	"fmt"
	"strings"

	"github.com/ardikabs/anydiff/internal/adapters/kubernetes"
	"github.com/ardikabs/anydiff/internal/adapters/repo"
	"github.com/ardikabs/anydiff/internal/adapters/terraform"
	"github.com/ardikabs/anydiff/internal/pipeline"
	"github.com/ardikabs/anydiff/internal/render"
	"github.com/ardikabs/anydiff/internal/rule"
	"github.com/ardikabs/anydiff/pkg/config"
	"github.com/ardikabs/anydiff/pkg/detector"
	"github.com/ardikabs/anydiff/pkg/hook"
	"github.com/ardikabs/anydiff/pkg/model"
)

// Result contains the structured semantic digest, rendered output, truncation status,
// fail-on exit code, final hook metadata, and the problems found with config rules,
// returned by Digest.
type Result struct {
	Digest    *model.Digest
	Output    []byte
	Truncated bool
	ExitCode  int
	Meta      map[string]any
	// RuleProblems lists, in report order, every problem found with a config rule
	// (`rules:` of type expr or exec) in a run that went on regardless: a `when`
	// that does not compile or names an unknown field, an evaluation error, a
	// failing exec command, or a panic. The same problems are written to the
	// WithHookStderr writer when one is set. Problems of a rule with
	// on_error: ignore found while the rule runs are left out. Empty when every
	// rule is sound.
	RuleProblems []model.RuleProblem
}

// Digest parses the configured input for mode (ModeTerraform, ModeKubernetes, or ModeRepo),
// runs mandatory secret redaction, classification, anomaly detection, pipeline hooks, and
// budget-aware rendering, and returns the resulting semantic digest and rendered output.
//
// Callers must supply a primary input using WithInputBytes, WithInputReader, or WithInputPath.
// For Kubernetes diff mode, also supply a base manifest set using WithBaseBytes, WithBaseReader,
// or WithBasePath.
//
// A problem with a config rule does not fail the run by default: it is written to the
// WithHookStderr writer and listed in Result.RuleProblems. It does fail the run with
// WithFailFast or rules_fail_fast: true in the config, and when the rule has
// on_error: fail. Digest then returns an error and no Result. Each problem was already
// written once to the stderr writer, if any, so the error does not repeat the text;
// reach the problems with errors.As:
//
//	var rp *model.RuleProblemError
//	if errors.As(err, &rp) {
//		for _, p := range rp.Problems { /* p.Rule, p.Phase, p.Message */ }
//	}
func Digest(ctx context.Context, mode Mode, opts ...Option) (*Result, error) {
	if ctx == nil {
		ctx = context.Background()
	}

	var o options
	for _, fn := range opts {
		if fn != nil {
			fn(&o)
		}
	}

	adapterName, adapter, err := resolveMode(mode)
	if err != nil {
		return nil, err
	}

	if o.base.kind != inputNone && adapterName != model.AdapterKubernetes {
		return nil, fmt.Errorf("base input is only supported for kubernetes mode (got %q)", mode)
	}

	formatNorm, err := normalizeFormat(o.format)
	if err != nil {
		return nil, err
	}

	cfg, err := resolveConfig(&o)
	if err != nil {
		return nil, err
	}

	var failOn string
	if rawFail := strings.TrimSpace(string(o.failOn)); rawFail != "" {
		sev, ok := model.ParseSeverity(rawFail)
		if !ok {
			return nil, fmt.Errorf("invalid fail-on severity %q (expected LOW, MEDIUM, HIGH, or CRITICAL)", o.failOn)
		}
		failOn = string(sev)
	}

	runner, err := resolveHookRunner(adapterName, cfg, &o)
	if err != nil {
		return nil, err
	}

	reporter := rule.NewReporter(o.hookStderr, o.failFast || cfg.RulesFailFast)
	rules, err := rule.Build(adapterName, cfg.Rules, rule.BuildOptions{
		EnableExec: o.enableConfigExec,
		Reporter:   reporter,
	})
	if err != nil {
		return nil, err
	}
	sdkRules, err := resolveDetectors(cfg, o.detectors)
	if err != nil {
		return nil, err
	}
	rules = append(rules, sdkRules...)

	rawInput, err := parseAdapterInput(adapterName, o.input, o.base)
	if err != nil {
		return nil, err
	}

	res, err := pipeline.Execute(ctx, rawInput, pipeline.Options{
		Adapter:          adapter,
		Config:           cfg,
		VerboseDiffs:     o.verboseDiffs,
		Filter:           o.filter,
		Format:           formatNorm,
		Color:            o.color,
		FailOn:           failOn,
		MaxOutputBytes:   cfg.MaxOutputBytes,
		DetectorRegistry: rule.NewRegistry(adapter.DefaultDetectors(), !cfg.DisableBuiltinDetectors, rules),
		HookRunner:       runner,
		HookMeta:         o.hookMeta,
	})
	if err != nil {
		return nil, err
	}

	return &Result{
		Digest:       res.Digest,
		Output:       res.Output,
		Truncated:    res.Truncated,
		ExitCode:     res.ExitCode,
		Meta:         res.Meta,
		RuleProblems: reporter.Problems(),
	}, nil
}

// InspectResult contains the exact HookRequest a rule placed last in the detect
// stage receives, plus any non-fatal config rule problems encountered along the way.
type InspectResult struct {
	Request      *hook.HookRequest
	RuleProblems []model.RuleProblem
}

// Inspect parses the configured input for mode, runs redaction, pre_classify/post_classify
// hooks, classification, built-in detectors, and any configured rules, and stops immediately
// after the detect stage. Finalize, render, and pre_render/post_render hooks do not run.
//
// The returned Request is captured via a final detector registered after built-ins, config
// rules, and SDK detectors, so it reflects the exact envelope a rule receives (including
// prior findings in data.anomalies).
func Inspect(ctx context.Context, mode Mode, opts ...Option) (*InspectResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}

	var o options
	for _, fn := range opts {
		if fn != nil {
			fn(&o)
		}
	}

	adapterName, adapter, err := resolveMode(mode)
	if err != nil {
		return nil, err
	}

	if o.base.kind != inputNone && adapterName != model.AdapterKubernetes {
		return nil, fmt.Errorf("base input is only supported for kubernetes mode (got %q)", mode)
	}

	cfg, err := resolveConfig(&o)
	if err != nil {
		return nil, err
	}

	runner, err := resolveHookRunner(adapterName, cfg, &o)
	if err != nil {
		return nil, err
	}

	reporter := rule.NewReporter(o.hookStderr, o.failFast || cfg.RulesFailFast)
	rules, err := rule.Build(adapterName, cfg.Rules, rule.BuildOptions{
		EnableExec: o.enableConfigExec,
		Reporter:   reporter,
	})
	if err != nil {
		return nil, err
	}
	sdkRules, err := resolveDetectors(cfg, o.detectors)
	if err != nil {
		return nil, err
	}
	rules = append(rules, sdkRules...)

	capture := &inspectCaptureDetector{}
	rules = append(rules, capture)

	rawInput, err := parseAdapterInput(adapterName, o.input, o.base)
	if err != nil {
		return nil, err
	}

	if _, err := pipeline.Execute(ctx, rawInput, pipeline.Options{
		Adapter:          adapter,
		Config:           cfg,
		VerboseDiffs:     o.verboseDiffs,
		Filter:           o.filter,
		Format:           string(FormatJSON),
		MaxOutputBytes:   cfg.MaxOutputBytes,
		DetectorRegistry: rule.NewRegistry(adapter.DefaultDetectors(), !cfg.DisableBuiltinDetectors, rules),
		HookRunner:       runner,
		HookMeta:         o.hookMeta,
		StopAfter:        "detect",
	}); err != nil {
		return nil, err
	}

	return &InspectResult{
		Request:      capture.req,
		RuleProblems: reporter.Problems(),
	}, nil
}

// inspectCaptureDetector records the HookRequest envelope built at the end of detect
// and raises no anomalies.
type inspectCaptureDetector struct {
	req *hook.HookRequest
}

func (d *inspectCaptureDetector) Name() string { return "internal:inspect-capture" }

func (d *inspectCaptureDetector) Descriptors() []model.AnomalyDescriptor { return nil }

func (d *inspectCaptureDetector) Detect(ctx *detector.DetectContext) ([]model.Anomaly, error) {
	d.req = rule.NewDetectRequest(ctx)
	return nil, nil
}

// Render encodes an existing Digest into deterministic JSON, Markdown, table, or SARIF output
// (always without colour), applying optional progressive byte-budget trimming when
// maxOutputBytes > 0.
func Render(d *model.Digest, format Format, maxOutputBytes int) ([]byte, bool, error) {
	if maxOutputBytes < 0 {
		return nil, false, fmt.Errorf("max-output-bytes must be >= 0 (got %d)", maxOutputBytes)
	}
	formatNorm, err := normalizeFormat(format)
	if err != nil {
		return nil, false, err
	}

	var adapter render.Adapter
	if d != nil {
		name := d.Adapter
		if strings.TrimSpace(name) == "" {
			name = d.Metadata.Adapter
		}
		if _, a, resolveErr := resolveMode(Mode(name)); resolveErr == nil {
			adapter = a
		}
	}
	return render.RenderWithBudget(d, formatNorm, maxOutputBytes, adapter)
}

func resolveMode(mode Mode) (string, pipeline.Adapter, error) {
	raw := strings.TrimSpace(string(mode))
	if raw == "" {
		return "", nil, fmt.Errorf("mode is required (expected terraform, kubernetes, or repo)")
	}
	norm, ok := model.NormalizeAdapter(raw)
	if !ok || norm == "" {
		return "", nil, fmt.Errorf("unsupported mode %q (expected terraform, kubernetes, or repo)", mode)
	}
	switch norm {
	case model.AdapterTerraform:
		return norm, terraform.Adapter{}, nil
	case model.AdapterKubernetes:
		return norm, kubernetes.Adapter{}, nil
	case model.AdapterRepo:
		return norm, repo.Adapter{}, nil
	default:
		return "", nil, fmt.Errorf("unsupported mode %q (expected terraform, kubernetes, or repo)", mode)
	}
}

func normalizeFormat(format Format) (string, error) {
	norm := strings.ToLower(strings.TrimSpace(string(format)))
	if norm == "" {
		return string(FormatJSON), nil
	}
	if !render.SupportedFormat(norm) {
		return "", fmt.Errorf("unsupported format %q (supported: %s)", format, render.SupportedFormatsText)
	}
	return norm, nil
}

func resolveConfig(o *options) (*config.Config, error) {
	var (
		cfg *config.Config
		err error
	)
	switch o.cfgKind {
	case configObject:
		if o.cfg != nil {
			cp := *o.cfg
			cfg = &cp
			if err := cfg.Validate(); err != nil {
				return nil, fmt.Errorf("invalid config: %w", err)
			}
		} else {
			cfg = config.Default()
		}
	case configFile:
		if strings.TrimSpace(o.cfgPath) == "" {
			return nil, fmt.Errorf("config file path is empty")
		}
		cfg, err = config.LoadFile(o.cfgPath)
		if err != nil {
			return nil, err
		}
	case configBytes:
		cfg, err = config.LoadBytes(o.cfgBytes)
		if err != nil {
			return nil, err
		}
	default:
		cfg = config.Default()
	}

	if o.collapseThresholdSet {
		if o.collapseThreshold < 0 {
			return nil, fmt.Errorf("collapse-threshold must be >= 0 (got %d)", o.collapseThreshold)
		}
		cfg.CollapseCount = o.collapseThreshold
	}
	if o.maxDiffBytesSet {
		if o.maxDiffBytes < 0 {
			return nil, fmt.Errorf("max-diff-bytes must be >= 0 (got %d)", o.maxDiffBytes)
		}
		cfg.MaxDiffBytes = o.maxDiffBytes
	}
	if o.maxOutputBytesSet {
		if o.maxOutputBytes < 0 {
			return nil, fmt.Errorf("max-output-bytes must be >= 0 (got %d)", o.maxOutputBytes)
		}
		cfg.MaxOutputBytes = o.maxOutputBytes
	}

	return cfg, nil
}

// resolveDetectors validates SDK detectors registered with WithDetector and wraps
// each one with the rule contract. Names share one namespace with config rules,
// because both are reported as "rule:<name>".
func resolveDetectors(cfg *config.Config, dets []detector.Detector) ([]detector.Detector, error) {
	if len(dets) == 0 {
		return nil, nil
	}
	seen := make(map[string]struct{}, len(cfg.Rules)+len(dets))
	for _, rc := range cfg.Rules {
		seen[rc.Name] = struct{}{}
	}
	out := make([]detector.Detector, 0, len(dets))
	for i, d := range dets {
		if d == nil {
			return nil, fmt.Errorf("detector[%d]: nil detector", i)
		}
		name := strings.TrimSpace(d.Name())
		if name == "" {
			return nil, fmt.Errorf("detector[%d]: Name() must be non-empty", i)
		}
		if _, dup := seen[name]; dup {
			return nil, fmt.Errorf("detector[%d] (%s): duplicate rule name", i, name)
		}
		seen[name] = struct{}{}
		out = append(out, rule.External(d))
	}
	return out, nil
}

func resolveHookRunner(adapterName string, cfg *config.Config, o *options) (*hook.Runner, error) {
	runner := o.hookRunner
	if runner == nil {
		var err error
		runner, err = hook.BuildRunnerForAdapter(adapterName, cfg.Hooks, o.cliHooks, o.enableConfigExec, o.hookStderr)
		if err != nil {
			return nil, err
		}
	}
	for _, ih := range o.inlineHooks {
		if _, ok := hook.ParseStage(string(ih.stage)); !ok {
			return nil, fmt.Errorf("invalid hook stage %q for hook %q", ih.stage, ih.name)
		}
		if ih.fn == nil {
			return nil, fmt.Errorf("hook %q (%s): hook function is nil", ih.name, ih.stage)
		}
		runner.Register(ih.stage, ih.name, ih.onError, ih.fn)
	}
	return runner, nil
}

func parseAdapterInput(adapterName string, in inputSpec, base inputSpec) (any, error) {
	if in.kind == inputNone {
		return nil, fmt.Errorf("input is required (use WithInputBytes, WithInputReader, or WithInputPath)")
	}
	switch adapterName {
	case model.AdapterTerraform:
		return parseTerraformInput(in)
	case model.AdapterKubernetes:
		return parseKubernetesInput(in, base)
	case model.AdapterRepo:
		return parseRepoInput(in)
	default:
		return nil, fmt.Errorf("unsupported adapter %q", adapterName)
	}
}

func parseTerraformInput(in inputSpec) (*terraform.Plan, error) {
	switch in.kind {
	case inputBytes:
		return terraform.ParseBytes(in.data)
	case inputReader:
		if in.reader == nil {
			return nil, fmt.Errorf("input reader is nil")
		}
		return terraform.ParseReader(in.reader)
	case inputPath:
		if strings.TrimSpace(in.path) == "" {
			return nil, fmt.Errorf("input path is empty")
		}
		return terraform.ParseFile(in.path)
	default:
		return nil, fmt.Errorf("input is required")
	}
}

func parseKubernetesInput(in, base inputSpec) (*kubernetes.Input, error) {
	current, err := parseKubernetesManifestSet("input", in)
	if err != nil {
		return nil, err
	}
	if base.kind == inputNone {
		return kubernetes.NewSnapshotInput(current), nil
	}
	baseSet, err := parseKubernetesManifestSet("base", base)
	if err != nil {
		return nil, err
	}
	return kubernetes.NewDiffInput(baseSet, current), nil
}

func parseKubernetesManifestSet(label string, spec inputSpec) (*kubernetes.ManifestSet, error) {
	switch spec.kind {
	case inputBytes:
		return kubernetes.ParseBytes(spec.data)
	case inputReader:
		if spec.reader == nil {
			return nil, fmt.Errorf("%s reader is nil", label)
		}
		return kubernetes.ParseReader(spec.reader)
	case inputPath:
		if strings.TrimSpace(spec.path) == "" {
			return nil, fmt.Errorf("%s path is empty", label)
		}
		return kubernetes.ParsePath(spec.path)
	default:
		return nil, fmt.Errorf("%s is required", label)
	}
}

func parseRepoInput(in inputSpec) (*repo.Diff, error) {
	switch in.kind {
	case inputBytes:
		return repo.ParseBytes(in.data)
	case inputReader:
		if in.reader == nil {
			return nil, fmt.Errorf("input reader is nil")
		}
		return repo.ParseReader(in.reader)
	case inputPath:
		if strings.TrimSpace(in.path) == "" {
			return nil, fmt.Errorf("input path is empty")
		}
		return repo.ParseFile(in.path)
	default:
		return nil, fmt.Errorf("input is required")
	}
}
