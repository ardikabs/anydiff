package detector

import (
	"fmt"

	"github.com/ardikabs/anydiff/pkg/config"
	"github.com/ardikabs/anydiff/pkg/model"
)

// DetectContext carries already-redacted adapter inputs and the classified Digest
// passed to every registered Detector.
type DetectContext struct {
	Adapter           string
	Digest            *model.Digest
	Config            *config.Config
	RiskTierOverrides map[string]model.RiskTier
	Explained         map[string]struct{}
	AdapterData       any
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

// RunAll executes every registered detector sequentially in registration order.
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
			return nil, fmt.Errorf("detector %s: %w", d.Name(), err)
		}
		all = append(all, found...)
	}
	return all, nil
}
