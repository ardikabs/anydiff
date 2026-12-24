package pipeline

import (
	"context"
	"fmt"
	"maps"
	"strings"

	"github.com/ardikabs/anydiff/internal/render"
	"github.com/ardikabs/anydiff/pkg/model"
)

// RedactStage delegates mandatory secret redaction to s.Adapter before any hook or detector runs.
type RedactStage struct{}

// Name returns the stage identifier.
func (RedactStage) Name() string { return "redact" }

// Run invokes s.Adapter.Redact and ensures Digest and HookCtx metadata are populated.
func (RedactStage) Run(_ context.Context, s *State) error {
	if s.Adapter == nil {
		return fmt.Errorf("pipeline adapter is nil")
	}
	if err := s.Adapter.Redact(s); err != nil {
		return err
	}
	if s.Digest == nil {
		s.Digest = model.NewDigest(s.Adapter.Name())
	}
	if s.HookCtx.Adapter == "" {
		s.HookCtx.Adapter = s.Adapter.Name()
	}
	if provider, ok := s.Adapter.(InputMetadataProvider); ok {
		meta := provider.InputMeta(s.RawInput)
		if s.HookCtx.InputHash == "" {
			s.HookCtx.InputHash = meta.InputHash
		}
		if s.HookCtx.Tool == "" {
			s.HookCtx.Tool = meta.Tool
		}
		if s.HookCtx.ToolVersion == "" {
			s.HookCtx.ToolVersion = meta.ToolVersion
		}
		if s.HookCtx.FormatVersion == "" {
			s.HookCtx.FormatVersion = meta.FormatVersion
		}
	}
	return nil
}

// ClassifyStage delegates domain-specific resource/change classification into s.Digest.
type ClassifyStage struct{}

// Name returns the stage identifier.
func (ClassifyStage) Name() string { return "classify" }

// Run invokes s.Adapter.Classify to populate Digest.Changes and Digest.Stats.
func (ClassifyStage) Run(_ context.Context, s *State) error {
	if s.Adapter == nil {
		return fmt.Errorf("pipeline adapter is nil")
	}
	if s.Digest == nil {
		s.Digest = model.NewDigest(s.Adapter.Name())
	}
	return s.Adapter.Classify(s)
}

// DetectStage executes every registered anomaly detector against the adapter's DetectContext.
type DetectStage struct{}

// Name returns the stage identifier.
func (DetectStage) Name() string { return "detect" }

// Run builds the detector context, executes detectors in registration order, and records findings.
func (DetectStage) Run(ctx context.Context, s *State) error {
	if s.Adapter == nil {
		return fmt.Errorf("pipeline adapter is nil")
	}
	if s.Digest == nil {
		s.Digest = model.NewDigest(s.Adapter.Name())
	}
	reg := s.Registry
	if reg == nil {
		reg = s.Adapter.DefaultDetectors()
	}
	detectCtx := s.Adapter.BuildDetectContext(s)
	if detectCtx != nil {
		detectCtx.Ctx = ctx
		detectCtx.Anomalies = append([]model.Anomaly(nil), s.Digest.Anomalies...)
		detectCtx.Hook = s.HookCtx
		detectCtx.Meta = maps.Clone(s.Meta)
		detectCtx.Glossary = make(map[string]model.AnomalyDescriptor)
	}
	detected, err := reg.RunAll(detectCtx)
	if err != nil {
		return err
	}
	s.Digest.Anomalies = append(s.Digest.Anomalies, detected...)
	if detectCtx != nil {
		s.Explained = detectCtx.Explained
		mergeGlossaryEntries(s.HookGlossary, detectCtx.Glossary)
	}
	return nil
}

// FinalizeDigestStage applies anomaly policy overrides, delegates adapter finalization
// (collapsing, filtering, HasChanges), populates the triggered glossary, and sorts deterministically.
type FinalizeDigestStage struct{}

// Name returns the stage identifier.
func (FinalizeDigestStage) Name() string { return "finalize_digest" }

// Run finalizes s.Digest using configured thresholds, anomaly policies, and adapter rules.
func (FinalizeDigestStage) Run(_ context.Context, s *State) error {
	if s.Digest == nil {
		return nil
	}
	ApplyAnomalyPolicy(s.Digest, s.Config)
	if s.Adapter != nil {
		s.Adapter.Finalize(s)
	}
	reg := s.Registry
	if reg == nil && s.Adapter != nil {
		reg = s.Adapter.DefaultDetectors()
	}
	PopulateTriggeredGlossary(s.Digest, BuildGlossaryCatalog(reg, s.HookGlossary))
	s.Digest.Sort()
	return nil
}

// RenderStage serializes s.Digest within the output byte budget and evaluates fail-on exit codes.
type RenderStage struct{}

// Name returns the stage identifier.
func (RenderStage) Name() string { return "render" }

// Run renders JSON, Markdown, table, or SARIF output and assigns s.ExitCode when fail-on thresholds breach.
func (RenderStage) Run(_ context.Context, s *State) error {
	format := normalizeFormat(s.Format)
	var renderAdapter render.Adapter
	if s.Adapter != nil {
		renderAdapter = s.Adapter
	}
	out, truncated, err := render.RenderWithOptions(s.Digest, format, s.MaxOutputBytes, render.Options{Color: s.Color}, renderAdapter)
	if err != nil {
		return fmt.Errorf("render %s: %w", format, err)
	}
	s.Output = out
	s.Truncated = truncated

	code, err := evaluateFailOn(s.Digest, s.FailOn)
	if err != nil {
		return err
	}
	s.ExitCode = code
	return nil
}

func evaluateFailOn(d *model.Digest, failOn string) (int, error) {
	if strings.TrimSpace(failOn) == "" {
		return 0, nil
	}
	threshold, ok := model.ParseSeverity(failOn)
	if !ok {
		return 1, fmt.Errorf("invalid fail-on severity %q", failOn)
	}
	if d != nil && breachesFailOn(d.Anomalies, threshold) {
		return 2, nil
	}
	return 0, nil
}

func breachesFailOn(anomalies []model.Anomaly, threshold model.Severity) bool {
	minRank := model.SeverityRank(threshold)
	for _, a := range anomalies {
		if model.SeverityRank(a.Severity) >= minRank {
			return true
		}
	}
	return false
}
