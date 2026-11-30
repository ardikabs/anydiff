package rule

import (
	"fmt"
	"maps"
	"slices"

	"github.com/ardikabs/anydiff/pkg/detector"
	"github.com/ardikabs/anydiff/pkg/hook"
	"github.com/ardikabs/anydiff/pkg/model"
)

// External adapts a Detector supplied through the Go SDK (anydiff.WithDetector) to
// the same contract as expr and exec rules:
//   - it receives a copy of the run state, so it can only add findings by returning them;
//   - adapter-internal detector inputs (AdapterData) are not exposed;
//   - returned anomalies are validated and normalized like exec rule output;
//   - glossary descriptors without a Source are attributed to "rule:<name>";
//   - errors and panics fail the run with the rule's name attached.
func External(d detector.Detector) detector.Detector {
	return &externalDetector{inner: d}
}

type externalDetector struct {
	inner detector.Detector
}

func (e *externalDetector) Name() string { return e.inner.Name() }

func (e *externalDetector) source() string { return "rule:" + e.inner.Name() }

func (e *externalDetector) Descriptors() []model.AnomalyDescriptor {
	descs := slices.Clone(e.inner.Descriptors())
	for i := range descs {
		if descs[i].Source == "" {
			descs[i].Source = e.source()
		}
	}
	return descs
}

func (e *externalDetector) Detect(ctx *detector.DetectContext) (found []model.Anomaly, err error) {
	defer func() {
		if r := recover(); r != nil {
			found, err = nil, fmt.Errorf("rule %q panicked: %v", e.inner.Name(), r)
		}
	}()

	view := &detector.DetectContext{
		Ctx:               ctx.Ctx,
		Adapter:           ctx.Adapter,
		Digest:            ctx.Digest.Clone(),
		RiskTierOverrides: maps.Clone(ctx.RiskTierOverrides),
		Explained:         make(map[string]struct{}),
		Anomalies:         slices.Clone(ctx.Anomalies),
		Hook:              ctx.Hook,
		Meta:              maps.Clone(ctx.Meta),
		Glossary:          make(map[string]model.AnomalyDescriptor),
	}
	if ctx.Config != nil {
		cfg := *ctx.Config
		view.Config = &cfg
	}

	raw, err := e.inner.Detect(view)
	if err != nil {
		return nil, fmt.Errorf("rule %q: %w", e.inner.Name(), err)
	}
	anomalies, err := hook.NormalizeAnomalies(raw)
	if err != nil {
		return nil, fmt.Errorf("rule %q: %w", e.inner.Name(), err)
	}

	glossary, err := hook.NormalizeGlossary(view.Glossary, e.source())
	if err != nil {
		return nil, fmt.Errorf("rule %q: %w", e.inner.Name(), err)
	}
	if len(glossary) > 0 {
		if ctx.Glossary == nil {
			ctx.Glossary = make(map[string]model.AnomalyDescriptor, len(glossary))
		}
		maps.Copy(ctx.Glossary, glossary)
	}
	return anomalies, nil
}
