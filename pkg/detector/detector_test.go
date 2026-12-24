package detector

import (
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/ardikabs/anydiff/pkg/model"
)

type stubDetector struct {
	name        string
	descriptors []model.AnomalyDescriptor
	anomalies   []model.Anomaly
	err         error
	seenCtx     *DetectContext
}

func (s *stubDetector) Name() string { return s.name }
func (s *stubDetector) Descriptors() []model.AnomalyDescriptor {
	return s.descriptors
}
func (s *stubDetector) Detect(ctx *DetectContext) ([]model.Anomaly, error) {
	s.seenCtx = ctx
	if s.err != nil {
		return nil, s.err
	}
	return s.anomalies, nil
}

func TestRegistryOrderGlossaryAndRunAll(t *testing.T) {
	reg := NewRegistry()
	d1 := &stubDetector{
		name: "first",
		descriptors: []model.AnomalyDescriptor{
			{
				Code:            "CUSTOM_ONE",
				Title:           "First",
				Description:     "First finding",
				DefaultSeverity: model.SeverityHigh,
			},
		},
		anomalies: []model.Anomaly{
			{Code: "CUSTOM_ONE", Severity: model.SeverityHigh, Address: "res.a", Summary: "first"},
		},
	}
	d2 := &stubDetector{
		name: "second",
		descriptors: []model.AnomalyDescriptor{
			{
				Code:            "CUSTOM_TWO",
				Title:           "Second",
				Description:     "Second finding",
				DefaultSeverity: model.SeverityLow,
				Source:          "custom",
			},
		},
		anomalies: []model.Anomaly{
			{Code: "CUSTOM_TWO", Severity: model.SeverityLow, Address: "res.b", Summary: "second"},
		},
	}

	reg.Register(d1)
	reg.Register(d2)
	reg.Register(nil)

	gotNames := make([]string, 0, len(reg.Detectors()))
	for _, d := range reg.Detectors() {
		gotNames = append(gotNames, d.Name())
	}
	if !reflect.DeepEqual(gotNames, []string{"first", "second"}) {
		t.Fatalf("unexpected detector order: %v", gotNames)
	}

	glossary := reg.Glossary()
	if glossary["CUSTOM_ONE"].Source != "builtin" || glossary["CUSTOM_TWO"].Source != "custom" {
		t.Fatalf("unexpected glossary sources: %+v", glossary)
	}

	ctx := &DetectContext{
		Adapter:     "generic",
		AdapterData: "payload",
	}
	out, err := reg.RunAll(ctx)
	if err != nil {
		t.Fatalf("RunAll: %v", err)
	}
	if len(out) != 2 || ctx.Config == nil || ctx.Explained == nil || ctx.Digest == nil {
		t.Fatalf("unexpected RunAll result: out=%+v ctx=%+v", out, ctx)
	}
	if d1.seenCtx.AdapterData != "payload" {
		t.Fatalf("expected AdapterData propagated to detector")
	}

	errBoom := errors.New("boom")
	errReg := NewRegistry()
	errReg.Register(&stubDetector{name: "failing", err: errBoom})
	if _, err := errReg.RunAll(&DetectContext{}); !errors.Is(err, errBoom) {
		t.Fatalf("expected wrapped boom error, got %v", err)
	}
}

func TestRunAllErrorPrefix(t *testing.T) {
	t.Run("other errors name the detector", func(t *testing.T) {
		reg := NewRegistry()
		reg.Register(&stubDetector{name: "failing", err: errors.New("boom")})
		_, err := reg.RunAll(&DetectContext{})
		if err == nil || err.Error() != "detector failing: boom" {
			t.Fatalf("err = %v, want the detector name in front", err)
		}
	})

	t.Run("a rule problem error already names its rule", func(t *testing.T) {
		stop := &model.RuleProblemError{
			Problems: []model.RuleProblem{{Rule: "r", Fatal: true}},
			Cause:    model.RuleProblemCauseOnErrorFail,
		}
		reg := NewRegistry()
		reg.Register(&stubDetector{name: "rule:r", err: stop})
		_, err := reg.RunAll(&DetectContext{})
		if err != error(stop) {
			t.Fatalf("err = %v, want the RuleProblemError itself without a detector prefix", err)
		}
	})

	t.Run("a wrapped rule problem error is passed through too", func(t *testing.T) {
		stop := &model.RuleProblemError{Problems: []model.RuleProblem{{Rule: "r", Fatal: true}}}
		wrapped := fmt.Errorf("extra: %w", stop)
		reg := NewRegistry()
		reg.Register(&stubDetector{name: "rule:r", err: wrapped})
		_, err := reg.RunAll(&DetectContext{})
		var got *model.RuleProblemError
		if !errors.As(err, &got) || got != stop || strings.HasPrefix(err.Error(), "detector ") {
			t.Fatalf("err = %v, want it unprefixed and reachable with errors.As", err)
		}
	})
}
