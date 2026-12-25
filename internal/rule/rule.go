// Package rule turns `rules:` entries from .anydiff.yaml into detectors that run
// in the detect stage alongside the built-in detectors.
package rule

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/expr-lang/expr/vm"

	"github.com/ardikabs/anydiff/pkg/config"
	"github.com/ardikabs/anydiff/pkg/detector"
	"github.com/ardikabs/anydiff/pkg/hook"
	"github.com/ardikabs/anydiff/pkg/model"
)

// BuildOptions configures Build.
type BuildOptions struct {
	// EnableExec allows `type: exec` rules to be built; without it they are skipped.
	EnableExec bool
	// Reporter receives every rule problem and decides which are fatal. Nil means
	// a Reporter that writes nothing, records problems nobody reads, and is not
	// fail-fast.
	Reporter *Reporter
}

// Build turns the config rules that apply to adapter into detectors, in
// declaration order. An expr rule whose `when` does not compile, or whose
// loading panics, is reported (phase "load") and skipped. One that compiles is
// checked against the data shape of adapter, the adapter being run, whatever
// the rule's own adapter: says: every field it names that the shape lacks is
// reported too, and the rule is still built, because it may fire for other
// reasons. For a rule without adapter: a field that another adapter has is only
// a warning, never fatal, since the rule may be written for several adapters.
// Exec rules are skipped, with a note on stderr, unless opts.EnableExec is set.
//
// Build keeps going after a fatal problem so every rule gets reported, then
// returns a *model.RuleProblemError and no detectors.
func Build(adapter string, rules []config.RuleConfig, opts BuildOptions) ([]detector.Detector, error) {
	rep := opts.Reporter
	if rep == nil {
		rep = NewReporter(nil, false)
	}
	var (
		out    []detector.Detector
		stop   bool
		shared = &digestEnvCache{}
	)
	report := func(rc config.RuleConfig, err error) {
		if rep.Report(rc, model.RuleProblemPhaseLoad, err) != nil {
			stop = true
		}
	}
	for _, rc := range rules {
		if !rc.MatchesAdapter(adapter) {
			continue
		}
		d := &ruleDetector{cfg: rc, reporter: rep, digestEnv: shared}
		switch rc.Type {
		case "exec":
			if !opts.EnableExec {
				rep.notef("anydiff: skipping config exec rule %q (pass --enable-hooks to allow)\n", rc.Name)
				continue
			}
		default:
			program, warnings, err := loadExpr(adapter, rc)
			if err != nil {
				report(rc, err)
				continue
			}
			for _, w := range warnings {
				if w.otherAdapter {
					rep.Warn(rc, model.RuleProblemPhaseLoad, errors.New(w.message))
					continue
				}
				report(rc, errors.New(w.message))
			}
			d.program = program
		}
		out = append(out, d)
	}
	if stop {
		return nil, rep.stopError()
	}
	return out, nil
}

// fieldCheck is the load-time field check. A variable so a test can make it
// panic and exercise loadExpr's recover.
var fieldCheck = checkWhenFields

// fieldWarning is one unknown field found by the load-time check.
type fieldWarning struct {
	message string
	// otherAdapter is set when the rule has no adapter: and another adapter has
	// the field: the rule may be written for several adapters, so the warning
	// never stops the run.
	otherAdapter bool
}

// loadExpr compiles the `when` of an expr rule and field-checks it against the
// schema of adapter. It returns the program and one warning per unknown field,
// or an error when the rule cannot be used: the `when` does not compile, or
// loading it panicked, which is reported like a compile error.
func loadExpr(adapter string, rc config.RuleConfig) (program *vm.Program, warnings []fieldWarning, err error) {
	defer func() {
		if r := recover(); r != nil {
			program, warnings, err = nil, nil, fmt.Errorf("panicked: %v", r)
		}
	}()

	// expr's own error already shows the line with a caret, so the label does
	// not quote the whole `when` again.
	program, err = hook.CompileWhenUnquoted("when", rc.When)
	if err != nil {
		return nil, nil, err
	}
	issues, err := fieldCheck(rc.When, schemaForAdapter(adapter))
	if err != nil {
		return nil, nil, err
	}
	for _, issue := range issues {
		msg, otherAdapter := fieldIssueMessage(adapter, rc, issue)
		warnings = append(warnings, fieldWarning{message: msg, otherAdapter: otherAdapter})
	}
	return program, warnings, nil
}

// adapterAlias is the short form of an adapter that a rule's `adapter:` accepts.
var adapterAlias = map[string]string{
	model.AdapterTerraform:  "tf",
	model.AdapterKubernetes: "k8s",
	model.AdapterRepo:       "repo",
}

// fieldIssueMessage renders issue for rc. A rule without adapter: runs on every
// adapter, so when the unknown field exists on another adapter the message says
// which one the rule was probably written for, and otherAdapter is true.
func fieldIssueMessage(adapter string, rc config.RuleConfig, issue FieldIssue) (msg string, otherAdapter bool) {
	msg = issue.Message()
	if rc.Adapter == "" {
		if having := adaptersHavingPath(issue); len(having) > 0 {
			msg += fmt.Sprintf(" (rule has no adapter:; set adapter: %s if it targets one adapter only)", adapterAlias[having[0]])
			return msg, true
		}
	}
	if alias := adapterAlias[adapter]; alias != "" {
		if issue.Path == "" || issue.Path == "env" {
			msg += fmt.Sprintf("; see: anydiff schema %s", alias)
		} else {
			msg += fmt.Sprintf("; see: anydiff schema %s %s", alias, issue.Path)
		}
	}
	return msg, false
}

// NewRegistry composes a per-run registry: a clone of builtins when includeBuiltins
// is true (builtins itself is never modified), followed by rules in order.
func NewRegistry(builtins *detector.Registry, includeBuiltins bool, rules []detector.Detector) *detector.Registry {
	var reg *detector.Registry
	if includeBuiltins {
		reg = builtins.Clone()
	} else {
		reg = detector.NewRegistry()
	}
	for _, d := range rules {
		reg.Register(d)
	}
	return reg
}

type ruleDetector struct {
	cfg      config.RuleConfig
	program  *vm.Program // expr rules only
	reporter *Reporter

	// digestEnv is the normalized digest shared by every rule that one Build
	// call produced.
	digestEnv *digestEnvCache
}

func (d *ruleDetector) source() string { return "rule:" + d.cfg.Name }

func (d *ruleDetector) Name() string { return d.source() }

func (d *ruleDetector) Descriptors() []model.AnomalyDescriptor {
	if d.cfg.Code == "" {
		return nil
	}
	title := d.cfg.Title
	if title == "" {
		title = d.cfg.Code
	}
	desc := d.cfg.Description
	if desc == "" {
		desc = d.cfg.Summary
	}
	return []model.AnomalyDescriptor{{
		Code:            d.cfg.Code,
		Title:           title,
		Description:     desc,
		DefaultSeverity: d.cfg.Severity,
		Recommendation:  d.cfg.Recommendation,
		Source:          d.source(),
	}}
}

// Detect runs the rule. Every failure, including a panic, is a rule problem
// handed to the Reporter: it either ends the run (a returned error) or is
// reported and leaves the rule with no findings.
func (d *ruleDetector) Detect(ctx *detector.DetectContext) ([]model.Anomaly, error) {
	found, err := d.run(ctx)
	if err != nil {
		return nil, d.reporter.Report(d.cfg, model.RuleProblemPhaseDetect, err)
	}
	return found, nil
}

// run is the whole of rule handling, with a panic turned into an error so rule
// content can never crash the run.
func (d *ruleDetector) run(ctx *detector.DetectContext) (found []model.Anomaly, err error) {
	defer func() {
		if r := recover(); r != nil {
			found, err = nil, fmt.Errorf("panicked: %v", r)
		}
	}()

	if d.program != nil {
		return d.detectExpr(ctx)
	}
	return d.detectExec(ctx, newRequest(ctx, map[string]any{"digest": ctx.Digest}))
}

// NewDetectRequest builds the exact HookRequest envelope a rule receives in the
// detect stage. Callers use it to capture the live payload for `anydiff inspect`.
func NewDetectRequest(ctx *detector.DetectContext) *hook.HookRequest {
	return newRequest(ctx, map[string]any{"digest": ctx.Digest})
}

// newRequest builds the hook envelope a rule sees. data gains the findings
// raised so far, as of this call.
func newRequest(ctx *detector.DetectContext, data map[string]any) *hook.HookRequest {
	prior := ctx.Anomalies
	if prior == nil {
		prior = []model.Anomaly{} // encode as [] so list builtins like any() accept it
	}
	data["anomalies"] = prior
	return &hook.HookRequest{
		SchemaVersion: hook.SchemaVersion,
		Stage:         hook.StageDetect,
		Context:       ctx.Hook,
		Data:          data,
		Meta:          ctx.Meta,
	}
}

// exprEnv builds the env an expr rule runs against. The digest, the large part,
// comes from the cache shared by the run's rules; everything else, including
// data.anomalies, is normalized fresh so the rule sees the findings of the
// rules before it. The maps returned are this call's own.
func (d *ruleDetector) exprEnv(ctx *detector.DetectContext) (map[string]any, error) {
	digest, err := d.digestEnv.get(ctx.Digest)
	if err != nil {
		return nil, fmt.Errorf("normalize env: %w", err)
	}
	env, err := hook.ExprEnv(newRequest(ctx, map[string]any{}))
	if err != nil {
		return nil, fmt.Errorf("normalize env: %w", err)
	}
	data, ok := env["data"].(map[string]any)
	if !ok {
		return nil, errors.New("normalize env: data is not an object")
	}
	data["digest"] = digest
	return env, nil
}

func (d *ruleDetector) detectExpr(ctx *detector.DetectContext) ([]model.Anomaly, error) {
	env, err := d.exprEnv(ctx)
	if err != nil {
		return nil, fmt.Errorf("evaluate expr: %w", err)
	}
	matched, err := hook.EvalWhenEnv(d.program, env)
	if err != nil {
		return nil, fmt.Errorf("evaluate expr: %w", err)
	}
	if !matched {
		return nil, nil
	}
	return []model.Anomaly{{
		Code:           d.cfg.Code,
		Severity:       d.cfg.Severity,
		Address:        d.cfg.Address,
		ModuleManaged:  strings.HasPrefix(d.cfg.Address, "module."),
		RiskTier:       d.cfg.RiskTier,
		Summary:        d.cfg.Summary,
		Recommendation: d.cfg.Recommendation,
	}}, nil
}

func (d *ruleDetector) detectExec(ctx *detector.DetectContext, req *hook.HookRequest) ([]model.Anomaly, error) {
	spec := hook.ExecSpec{
		Name:    "command",
		Command: d.cfg.Command,
		Timeout: d.cfg.Timeout,
		Env:     d.cfg.Env,
	}
	runCtx := ctx.Ctx
	if runCtx == nil {
		runCtx = context.Background()
	}
	stdout, err := hook.RunExec(runCtx, spec, req, d.reporter.childStderr())
	if err != nil {
		return nil, err
	}
	if len(stdout) == 0 {
		return nil, nil
	}

	var resp struct {
		Anomalies []model.Anomaly                    `json:"anomalies"`
		Glossary  map[string]model.AnomalyDescriptor `json:"glossary"`
	}
	if err := json.Unmarshal(stdout, &resp); err != nil {
		return nil, fmt.Errorf("decode stdout JSON: %w", err)
	}

	for i := range resp.Anomalies {
		d.fillDefaults(&resp.Anomalies[i])
	}
	anomalies, err := hook.NormalizeAnomalies(resp.Anomalies)
	if err != nil {
		return nil, err
	}

	glossary, err := hook.NormalizeGlossary(resp.Glossary, d.source())
	if err != nil {
		return nil, err
	}
	if len(glossary) > 0 && ctx.Glossary == nil {
		ctx.Glossary = make(map[string]model.AnomalyDescriptor, len(glossary))
	}
	for code, desc := range glossary {
		ctx.Glossary[code] = desc
	}
	return anomalies, nil
}

func (d *ruleDetector) fillDefaults(a *model.Anomaly) {
	if a.Code == "" {
		a.Code = d.cfg.Code
	}
	if a.Severity == "" {
		a.Severity = d.cfg.Severity
	}
	if a.Summary == "" {
		a.Summary = d.cfg.Summary
	}
	if a.Recommendation == "" {
		a.Recommendation = d.cfg.Recommendation
	}
	if a.RiskTier == "" {
		a.RiskTier = d.cfg.RiskTier
	}
	if a.Address == "" {
		a.Address = d.cfg.Address
	}
}
