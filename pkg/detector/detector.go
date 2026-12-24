package detector

import (
	"context"
	"errors"
	"fmt"

	"github.com/ardikabs/anydiff/pkg/config"
	"github.com/ardikabs/anydiff/pkg/hook"
	"github.com/ardikabs/anydiff/pkg/model"
)

// DetectContext carries already-redacted adapter inputs and the classified Digest
// passed to every registered Detector.
type DetectContext struct {
	// Ctx is the run's context; detectors that start external work (exec rules)
	// stop when it is cancelled. Nil means context.Background().
	Ctx context.Context

	Adapter           string
	Digest            *model.Digest
	Config            *config.Config
	RiskTierOverrides map[string]model.RiskTier
	Explained         map[string]struct{}
	AdapterData       any

	// Anomalies holds the findings raised so far in this run; RunAll appends each
	// detector's output before invoking the next one.
	Anomalies []model.Anomaly
	// Hook is the run's hook envelope context, exposed to rule detectors.
	Hook hook.HookContext
	// Meta is a read-only copy of the run's hook metadata.
	Meta map[string]any
	// Glossary collects descriptors that detectors only learn at run time (exec rules).
	Glossary map[string]model.AnomalyDescriptor
}

// Detector inspects a classified adapter context and emits zero or more anomalies.
type Detector interface {
	Name() string
	Descriptors() []model.AnomalyDescriptor
	Detect(ctx *DetectContext) ([]model.Anomaly, error)
}

// Registry maintains an ordered list of Detectors and their anomaly glossary descriptors.
type Registry struct {
	detectors []Detector
	glossary  map[string]model.AnomalyDescriptor
}

// NewRegistry returns an empty Detector Registry.
func NewRegistry() *Registry {
	return &Registry{
		glossary: make(map[string]model.AnomalyDescriptor),
	}
}

// Register appends a Detector and records its descriptors into the glossary catalog.
func (r *Registry) Register(d Detector) {
	if r == nil || d == nil {
		return
	}
	r.detectors = append(r.detectors, d)
	for _, desc := range d.Descriptors() {
		if desc.Code == "" {
			continue
		}
		if desc.Source == "" {
			desc.Source = "builtin"
		}
		r.glossary[desc.Code] = desc
	}
}

// Clone returns an independent copy of r; registering onto the clone never affects r.
func (r *Registry) Clone() *Registry {
	out := NewRegistry()
	if r == nil {
		return out
	}
	out.detectors = append(out.detectors, r.detectors...)
	for k, v := range r.glossary {
		out.glossary[k] = v
	}
	return out
}

// Detectors returns a copy of registered detectors in execution order.
func (r *Registry) Detectors() []Detector {
	if r == nil {
		return nil
	}
	out := make([]Detector, len(r.detectors))
	copy(out, r.detectors)
	return out
}

// Glossary returns a copy of all AnomalyDescriptors provided by registered detectors.
func (r *Registry) Glossary() map[string]model.AnomalyDescriptor {
	if r == nil || len(r.glossary) == 0 {
		return map[string]model.AnomalyDescriptor{}
	}
	out := make(map[string]model.AnomalyDescriptor, len(r.glossary))
	for k, v := range r.glossary {
		out[k] = v
	}
	return out
}

// RunAll executes every registered detector sequentially in registration order and
// returns only the anomalies they raised. ctx.Anomalies grows as detectors report.
func (r *Registry) RunAll(ctx *DetectContext) ([]model.Anomaly, error) {
	if r == nil || ctx == nil {
		return nil, nil
	}
	if ctx.Config == nil {
		ctx.Config = config.Default()
	}
	if ctx.Explained == nil {
		ctx.Explained = make(map[string]struct{})
	}
	if ctx.Digest == nil {
		ctx.Digest = model.NewDigest(ctx.Adapter)
	}

	var all []model.Anomaly
	for _, d := range r.detectors {
		found, err := d.Detect(ctx)
		if err != nil {
			// A rule-problem error names its rule itself, so the detector prefix
			// would only repeat it.
			var rpe *model.RuleProblemError
			if errors.As(err, &rpe) {
				return nil, err
			}
			return nil, fmt.Errorf("detector %s: %w", d.Name(), err)
		}
		all = append(all, found...)
		ctx.Anomalies = append(ctx.Anomalies, found...)
	}
	return all, nil
}
