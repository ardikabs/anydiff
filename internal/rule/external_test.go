package rule_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/ardikabs/anydiff/internal/rule"
	"github.com/ardikabs/anydiff/pkg/detector"
	"github.com/ardikabs/anydiff/pkg/model"
)

type fakeDetector struct {
	name   string
	descs  []model.AnomalyDescriptor
	detect func(ctx *detector.DetectContext) ([]model.Anomaly, error)
}

func (f *fakeDetector) Name() string                           { return f.name }
func (f *fakeDetector) Descriptors() []model.AnomalyDescriptor { return f.descs }
func (f *fakeDetector) Detect(ctx *detector.DetectContext) ([]model.Anomaly, error) {
	return f.detect(ctx)
}

func TestExternalDescriptorsUseRuleSource(t *testing.T) {
	d := rule.External(&fakeDetector{name: "bulk", descs: []model.AnomalyDescriptor{{Code: "BULK", Title: "Bulk"}}})
	got := d.Descriptors()
	if len(got) != 1 || got[0].Source != "rule:bulk" {
		t.Fatalf("descriptors = %+v, want source rule:bulk", got)
	}
	if d.Name() != "bulk" {
		t.Fatalf("Name = %q", d.Name())
	}
}

func TestExternalSeesCopyOfRunState(t *testing.T) {
	d := rule.External(&fakeDetector{name: "mut", detect: func(ctx *detector.DetectContext) ([]model.Anomaly, error) {
		if ctx.Digest.Stats["delete"] != 1 || len(ctx.Anomalies) != 1 || ctx.Meta["ticket"] != "OPS-1" || ctx.Hook.Adapter != "terraform" {
			t.Errorf("run state not visible: %+v", ctx)
		}
		if ctx.AdapterData != nil {
			t.Errorf("adapter-internal data leaked to external detector: %T", ctx.AdapterData)
		}
		ctx.Digest.Stats["delete"] = 99
		ctx.Digest.Anomalies = append(ctx.Digest.Anomalies, model.Anomaly{Code: "SNEAKY"})
		ctx.Anomalies[0].Severity = model.SeverityLow
		ctx.Meta["ticket"] = "changed"
		ctx.Explained["module.x"] = struct{}{}
		return nil, nil
	}})
	digest := &model.Digest{Stats: map[string]int{"delete": 1}}
	prior := []model.Anomaly{{Code: "PRIOR", Severity: model.SeverityHigh}}
	meta := map[string]any{"ticket": "OPS-1"}
	explained := map[string]struct{}{}
	ctx := &detector.DetectContext{
		Digest: digest, Anomalies: prior, Meta: meta, Explained: explained, AdapterData: struct{}{},
	}
	ctx.Hook.Adapter = "terraform"
	if _, err := d.Detect(ctx); err != nil {
		t.Fatalf("Detect: %v", err)
	}
	if digest.Stats["delete"] != 1 || len(digest.Anomalies) != 0 || prior[0].Severity != model.SeverityHigh ||
		meta["ticket"] != "OPS-1" || len(explained) != 0 {
		t.Fatalf("external detector mutated run state: stats=%v anomalies=%v prior=%v meta=%v explained=%v",
			digest.Stats, digest.Anomalies, prior, meta, explained)
	}
}

func TestExternalNormalizesAnomalies(t *testing.T) {
	d := rule.External(&fakeDetector{name: "norm", detect: func(*detector.DetectContext) ([]model.Anomaly, error) {
		return []model.Anomaly{{Code: "bulk_delete", Severity: "high", Address: "module.a.b", Summary: "s"}}, nil
	}})
	got, err := d.Detect(&detector.DetectContext{Digest: &model.Digest{}})
	if err != nil {
		t.Fatalf("Detect: %v", err)
	}
	if len(got) != 1 || got[0].Code != "BULK_DELETE" || got[0].Severity != model.SeverityHigh || !got[0].ModuleManaged {
		t.Fatalf("anomaly not normalized: %+v", got)
	}

	bad := rule.External(&fakeDetector{name: "bad", detect: func(*detector.DetectContext) ([]model.Anomaly, error) {
		return []model.Anomaly{{Code: "X", Severity: "urgent", Summary: "s"}}, nil
	}})
	if _, err := bad.Detect(&detector.DetectContext{Digest: &model.Digest{}}); err == nil || !strings.Contains(err.Error(), `rule "bad"`) {
		t.Fatalf("expected normalization error naming the rule, got %v", err)
	}
}

func TestExternalErrorsAndPanicsNameTheRule(t *testing.T) {
	for name, fn := range map[string]func(*detector.DetectContext) ([]model.Anomaly, error){
		"error": func(*detector.DetectContext) ([]model.Anomaly, error) { return nil, errors.New("boom") },
		"panic": func(*detector.DetectContext) ([]model.Anomaly, error) { panic("kaboom") },
	} {
		t.Run(name, func(t *testing.T) {
			d := rule.External(&fakeDetector{name: "explode", detect: fn})
			_, err := d.Detect(&detector.DetectContext{Digest: &model.Digest{}})
			if err == nil || !strings.Contains(err.Error(), `rule "explode"`) {
				t.Fatalf("err = %v, want error naming rule \"explode\"", err)
			}
		})
	}
}
