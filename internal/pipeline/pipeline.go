package pipeline

import (
	"context"
	"fmt"
	"strings"

	"github.com/ardikabs/anydiff/internal/render"
	"github.com/ardikabs/anydiff/pkg/config"
	"github.com/ardikabs/anydiff/pkg/detector"
	"github.com/ardikabs/anydiff/pkg/hook"
	"github.com/ardikabs/anydiff/pkg/model"
)

// Stage defines a single named unit of execution in an anydiff pipeline.
type Stage interface {
	Name() string
	Run(ctx context.Context, s *State) error
}

// State holds inputs, intermediate artifacts, and rendered outputs shared across pipeline stages.
type State struct {
	Adapter     Adapter
	RawInput    any
	AdapterData any

	Config       *config.Config
	Registry     *detector.Registry
	Hooks        *hook.Runner
	HookCtx      hook.HookContext
	Meta         map[string]any
	HookGlossary map[string]model.AnomalyDescriptor

	VerboseDiffs   bool
	Filter         string
	Format         string
	Color          bool
	FailOn         string
	MaxOutputBytes int

	RiskOverrides map[string]model.RiskTier
	PreExcluded   map[string]struct{}
	Explained     map[string]struct{}

	Digest    *model.Digest
	Output    []byte
	Truncated bool
	ExitCode  int
}

// Options configures a pipeline Execute run.
type Options struct {
	Adapter          Adapter
	Config           *config.Config
	VerboseDiffs     bool
	Filter           string
	Format           string
	Color            bool
	FailOn           string
	MaxOutputBytes   int
	DetectorRegistry *detector.Registry
	HookRunner       *hook.Runner
	HookMeta         map[string]any
	HookGlossary     map[string]model.AnomalyDescriptor
	// StopAfter, when non-empty, halts execution right after the named stage
	// completes (for example, "detect" stops before finalize, render, and
	// pre_render/post_render hooks). Unknown stage names return an error.
	StopAfter string
}

// Result contains the final artifacts produced by Execute.
type Result struct {
	Digest    *model.Digest
	Output    []byte
	Truncated bool
	ExitCode  int
	Meta      map[string]any
}

// Pipeline executes an ordered sequence of Stage implementations against shared State.
type Pipeline struct {
	stages []Stage
}

// New creates a Pipeline from the provided ordered stages.
func New(stages ...Stage) *Pipeline {
	cp := make([]Stage, len(stages))
	copy(cp, stages)
	return &Pipeline{stages: cp}
}

// Stages returns a copy of the stages configured on this Pipeline.
func (p *Pipeline) Stages() []Stage {
	if p == nil || len(p.stages) == 0 {
		return nil
	}
	cp := make([]Stage, len(p.stages))
	copy(cp, p.stages)
	return cp
}

// Run executes each stage in order against s, aborting on the first error.
func (p *Pipeline) Run(ctx context.Context, s *State) error {
	if p == nil {
		return nil
	}
	if s == nil {
		return fmt.Errorf("pipeline state is nil")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	ensureStateDefaults(s)
	for _, stage := range p.stages {
		if stage == nil {
			continue
		}
		if err := stage.Run(ctx, s); err != nil {
			return err
		}
	}
	return nil
}

// DefaultPipeline returns the standard 9-stage end-to-end execution pipeline
// covering redaction, classification, detection, digest finalization, hooks, and rendering.
func DefaultPipeline() *Pipeline {
	return New(
		RedactStage{},
		PreClassifyHookStage{},
		ClassifyStage{},
		PostClassifyHookStage{},
		DetectStage{},
		FinalizeDigestStage{},
		PreRenderHookStage{},
		RenderStage{},
		PostRenderHookStage{},
	)
}

// Execute runs the full 9-stage pipeline (analysis, hooks, budget-aware rendering, and fail-on checks).
// When opts.StopAfter is set, it runs stages up to and including the named stage and returns.
func Execute(ctx context.Context, rawInput any, opts Options) (*Result, error) {
	state, err := newState(rawInput, opts)
	if err != nil {
		return nil, err
	}
	p := DefaultPipeline()
	if stop := strings.TrimSpace(opts.StopAfter); stop != "" {
		truncated, err := p.until(stop)
		if err != nil {
			return nil, err
		}
		p = truncated
	}
	if err := p.Run(ctx, state); err != nil {
		return nil, err
	}
	return &Result{
		Digest:    state.Digest,
		Output:    state.Output,
		Truncated: state.Truncated,
		ExitCode:  state.ExitCode,
		Meta:      state.Meta,
	}, nil
}

// until returns a new Pipeline containing stages up to and including the named stage.
func (p *Pipeline) until(name string) (*Pipeline, error) {
	if p == nil {
		return nil, fmt.Errorf("unknown stop-after stage %q", name)
	}
	for i, stage := range p.stages {
		if stage != nil && stage.Name() == name {
			return New(p.stages[:i+1]...), nil
		}
	}
	return nil, fmt.Errorf("unknown stop-after stage %q", name)
}

// BuildHookContext constructs the immutable HookContext shared across all hook stages and rules.
func BuildHookContext(adapter Adapter, rawInput any, opts Options, cfg *config.Config) hook.HookContext {
	if cfg == nil {
		cfg = config.Default()
	}
	format := normalizeFormat(opts.Format)
	if format == "" {
		format = "json"
	}
	maxOutBytes := resolveMaxOutputBytes(cfg, opts.MaxOutputBytes)
	failOn := opts.FailOn
	if sev, ok := model.ParseSeverity(failOn); ok {
		failOn = string(sev)
	} else {
		failOn = strings.TrimSpace(failOn)
	}

	hCtx := hook.HookContext{
		AnalyzerVersion: model.AnalyzerVersion,
		Format:          format,
		Filter:          opts.Filter,
		FailOn:          failOn,
		MaxOutputBytes:  maxOutBytes,
		Redacted:        true,
	}
	if adapter != nil {
		hCtx.Adapter = adapter.Name()
		if provider, ok := adapter.(InputMetadataProvider); ok {
			meta := provider.InputMeta(rawInput)
			hCtx.InputHash = meta.InputHash
			hCtx.Tool = meta.Tool
			hCtx.ToolVersion = meta.ToolVersion
			hCtx.FormatVersion = meta.FormatVersion
		}
	}
	return hCtx
}

func newState(rawInput any, opts Options) (*State, error) {
	if opts.Adapter == nil {
		return nil, fmt.Errorf("pipeline adapter is nil")
	}
	if rawInput == nil {
		return nil, fmt.Errorf("input is nil")
	}
	cfg := opts.Config
	if cfg == nil {
		cfg = config.Default()
	}

	format := normalizeFormat(opts.Format)
	if !render.SupportedFormat(format) {
		return nil, fmt.Errorf("unsupported format %q (supported: %s)", opts.Format, render.SupportedFormatsText)
	}

	var failOn string
	if strings.TrimSpace(opts.FailOn) != "" {
		sev, ok := model.ParseSeverity(opts.FailOn)
		if !ok {
			return nil, fmt.Errorf("invalid fail-on severity %q (expected LOW, MEDIUM, HIGH, or CRITICAL)", opts.FailOn)
		}
		failOn = string(sev)
	}

	if opts.MaxOutputBytes < 0 {
		return nil, fmt.Errorf("max-output-bytes must be >= 0 (got %d)", opts.MaxOutputBytes)
	}
	maxOutBytes := resolveMaxOutputBytes(cfg, opts.MaxOutputBytes)

	reg := opts.DetectorRegistry
	if reg == nil {
		reg = opts.Adapter.DefaultDetectors()
	}

	meta := opts.HookMeta
	if meta == nil {
		meta = make(map[string]any)
	}
	hookGlossary := opts.HookGlossary
	if hookGlossary == nil {
		hookGlossary = make(map[string]model.AnomalyDescriptor)
	}

	optsNorm := opts
	optsNorm.Format = format
	optsNorm.FailOn = failOn
	optsNorm.MaxOutputBytes = maxOutBytes

	return &State{
		Adapter:        opts.Adapter,
		RawInput:       rawInput,
		Config:         cfg,
		Registry:       reg,
		Hooks:          opts.HookRunner,
		HookCtx:        BuildHookContext(opts.Adapter, rawInput, optsNorm, cfg),
		Meta:           meta,
		HookGlossary:   hookGlossary,
		VerboseDiffs:   opts.VerboseDiffs,
		Filter:         opts.Filter,
		Format:         format,
		Color:          opts.Color,
		FailOn:         failOn,
		MaxOutputBytes: maxOutBytes,
	}, nil
}

func ensureStateDefaults(s *State) {
	if s.Config == nil {
		s.Config = config.Default()
	}
	if s.Registry == nil && s.Adapter != nil {
		s.Registry = s.Adapter.DefaultDetectors()
	}
	if strings.TrimSpace(s.Format) == "" {
		s.Format = "json"
	}
	if s.Meta == nil {
		s.Meta = make(map[string]any)
	}
	if s.HookGlossary == nil {
		s.HookGlossary = make(map[string]model.AnomalyDescriptor)
	}
	if s.Digest == nil {
		adapterName := ""
		if s.Adapter != nil {
			adapterName = s.Adapter.Name()
		}
		s.Digest = model.NewDigest(adapterName)
	}
}

func normalizeFormat(format string) string {
	norm := strings.ToLower(strings.TrimSpace(format))
	if norm == "" {
		return "json"
	}
	return norm
}

func resolveMaxOutputBytes(cfg *config.Config, override int) int {
	if override > 0 {
		return override
	}
	if cfg != nil {
		return cfg.MaxOutputBytes
	}
	return 0
}
