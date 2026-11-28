package pipeline

import (
	"strings"

	"github.com/ardikabs/anydiff/internal/detector"
	"github.com/ardikabs/anydiff/pkg/hook"
	"github.com/ardikabs/anydiff/pkg/model"
)

// PreClassifyTouched tracks which fields of PreClassifyData were explicitly modified by hooks.
type PreClassifyTouched struct {
	Resources    bool
	Drift        bool
	Outputs      bool
	Checks       bool
	PriorModules bool
}

// InputMetadata describes adapter-level input identity and versions for HookContext.
type InputMetadata struct {
	InputHash     string
	ToolVersion   string
	FormatVersion string
}

// InputMetadataProvider may be implemented by Adapters to populate HookContext before redaction.
type InputMetadataProvider interface {
	InputMeta(rawInput any) InputMetadata
}

// Adapter encapsulates domain-specific redaction, classification, detection, finalization,
// Markdown section rendering, and output budget trimming for a single infrastructure/diff source.
type Adapter interface {
	Name() string
	Redact(s *State) error
	BuildPreClassifyData(s *State) hook.PreClassifyData
	ApplyPreClassifyPatch(s *State, data hook.PreClassifyData, touched PreClassifyTouched) error
	Classify(s *State) error
	BuildDetectContext(s *State) *detector.DetectContext
	DefaultDetectors() *detector.Registry
	Finalize(s *State)
	EnsureDigestSlices(d *model.Digest)
	RenderMarkdownChanges(b *strings.Builder, d *model.Digest)
	TrimForBudget(work *model.Digest, anomalous map[string]bool, maxBytes int, encode func(*model.Digest) ([]byte, error)) ([]byte, bool, error)
}
