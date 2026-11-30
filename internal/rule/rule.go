// Package rule turns `rules:` entries from .anydiff.yaml into detectors that run
// in the detect stage alongside the built-in detectors.
package rule

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/expr-lang/expr/vm"

	"github.com/ardikabs/anydiff/internal/detector"
	"github.com/ardikabs/anydiff/pkg/config"
	"github.com/ardikabs/anydiff/pkg/hook"
	"github.com/ardikabs/anydiff/pkg/model"
)

// Build wraps every rule that applies to adapter as a detector, in declaration order.
// Expr rules are compiled up front, so an invalid `when` fails Build. Exec rules are
// skipped with a stderr warning unless enableExec is set.
func Build(adapter string, rules []config.RuleConfig, enableExec bool, stderr io.Writer) ([]detector.Detector, error) {
	if stderr == nil {
		stderr = io.Discard
	}
	var out []detector.Detector
	for _, rc := range rules {
		if !rc.MatchesAdapter(adapter) {
			continue
		}
		d := &ruleDetector{cfg: rc, stderr: stderr}
		switch rc.Type {
		case "exec":
			if !enableExec {
				_, _ = fmt.Fprintf(stderr, "anydiff: skipping config exec rule %q (pass --enable-hooks to allow)\n", rc.Name)
				continue
			}
		default:
			program, err := hook.CompileWhen(fmt.Sprintf("rule %q", rc.Name), rc.When)
			if err != nil {
				return nil, err
			}
			d.program = program
		}
		out = append(out, d)
	}
	return out, nil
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
	cfg     config.RuleConfig
	program *vm.Program // expr rules only
	stderr  io.Writer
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

func (d *ruleDetector) Detect(ctx *detector.DetectContext) ([]model.Anomaly, error) {
	prior := ctx.Anomalies
	if prior == nil {
		prior = []model.Anomaly{} // encode as [] so list builtins like any() accept it
	}
	req := &hook.HookRequest{
		SchemaVersion: hook.SchemaVersion,
		Stage:         hook.StageDetect,
		Context:       ctx.Hook,
		Data: map[string]any{
			"digest":    ctx.Digest,
			"anomalies": prior,
		},
		Meta: ctx.Meta,
	}

	var (
		found []model.Anomaly
		err   error
	)
	if d.program != nil {
		found, err = d.detectExpr(req)
	} else {
		found, err = d.detectExec(ctx, req)
	}
	if err == nil {
		return found, nil
	}

	switch d.cfg.OnError {
	case "warn":
		_, _ = fmt.Fprintf(d.stderr, "anydiff: rule %q warning: %v\n", d.cfg.Name, err)
		return nil, nil
	case "ignore":
		return nil, nil
	default:
		return nil, err
	}
}

func (d *ruleDetector) detectExpr(req *hook.HookRequest) ([]model.Anomaly, error) {
	matched, err := hook.EvalWhen(d.program, req)
	if err != nil {
		return nil, fmt.Errorf("evaluate expr rule %q: %w", d.cfg.Name, err)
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
		Name:    fmt.Sprintf("rule %q", d.cfg.Name),
		Command: d.cfg.Command,
		Timeout: d.cfg.Timeout,
		Env:     d.cfg.Env,
	}
	runCtx := ctx.Ctx
	if runCtx == nil {
		runCtx = context.Background()
	}
	stdout, err := hook.RunExec(runCtx, spec, req, d.stderr)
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
		return nil, fmt.Errorf("decode rule %q stdout JSON: %w", d.cfg.Name, err)
	}

	for i := range resp.Anomalies {
		d.fillDefaults(&resp.Anomalies[i])
	}
	anomalies, err := hook.NormalizeAnomalies(resp.Anomalies)
	if err != nil {
		return nil, fmt.Errorf("rule %q: %w", d.cfg.Name, err)
	}

	// NormalizeGlossary defaults an empty Source to "hook:<name>"; set it first so
	// dynamic descriptors carry the same "rule:<name>" source as configured ones.
	for code, desc := range resp.Glossary {
		if strings.TrimSpace(desc.Source) == "" {
			desc.Source = d.source()
			resp.Glossary[code] = desc
		}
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
