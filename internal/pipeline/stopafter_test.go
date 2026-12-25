package pipeline

import (
	"context"
	"strings"
	"testing"

	"github.com/ardikabs/anydiff/pkg/detector"
	"github.com/ardikabs/anydiff/pkg/hook"
	"github.com/ardikabs/anydiff/pkg/model"
)

type stopAfterStubAdapter struct {
	name      string
	finalized bool
}

func (a *stopAfterStubAdapter) Name() string                                    { return a.name }
func (a *stopAfterStubAdapter) Redact(*State) error                             { return nil }
func (a *stopAfterStubAdapter) BuildPreClassifyData(*State) hook.PreClassifyData { return hook.PreClassifyData{} }
func (a *stopAfterStubAdapter) ApplyPreClassifyPatch(*State, hook.PreClassifyData, PreClassifyTouched) error {
	return nil
}
func (a *stopAfterStubAdapter) Classify(*State) error                           { return nil }
func (a *stopAfterStubAdapter) DefaultDetectors() *detector.Registry            { return detector.NewRegistry() }
func (a *stopAfterStubAdapter) BuildDetectContext(s *State) *detector.DetectContext {
	return &detector.DetectContext{Digest: s.Digest}
}
func (a *stopAfterStubAdapter) Finalize(*State)                        { a.finalized = true }
func (a *stopAfterStubAdapter) EnsureDigestSlices(*model.Digest)       {}
func (a *stopAfterStubAdapter) RenderMarkdownChanges(*strings.Builder, *model.Digest) {}
func (a *stopAfterStubAdapter) TrimForBudget(*model.Digest, map[string]bool, int, func(*model.Digest) ([]byte, error)) ([]byte, bool, error) {
	return nil, false, nil
}

func TestPipelineStopAfterDetect(t *testing.T) {
	var postRenderCalled bool
	runner := hook.NewRunner(nil)
	runner.Register(hook.StagePostRender, "should-not-run", "fail", func(context.Context, *hook.HookRequest) (*hook.HookResponse, error) {
		postRenderCalled = true
		return nil, nil
	})

	adapter := &stopAfterStubAdapter{name: model.AdapterRepo}
	res, err := Execute(context.Background(), "raw", Options{
		Adapter:    adapter,
		Format:     "json",
		HookRunner: runner,
		StopAfter:  "detect",
	})
	if err != nil {
		t.Fatalf("Execute(StopAfter=detect): %v", err)
	}
	if postRenderCalled {
		t.Fatal("expected post_render hook not to run when StopAfter=detect")
	}
	if len(res.Output) != 0 {
		t.Fatalf("expected empty rendered Output when StopAfter=detect, got %d bytes", len(res.Output))
	}
	if adapter.finalized {
		t.Fatal("expected Finalize not to run when StopAfter=detect")
	}
}

func TestPipelineStopAfterUnknownStage(t *testing.T) {
	_, err := Execute(context.Background(), "raw", Options{
		Adapter:   &stopAfterStubAdapter{name: model.AdapterRepo},
		Format:    "json",
		StopAfter: "does_not_exist",
	})
	if err == nil {
		t.Fatal("expected error for unknown StopAfter stage")
	}
}
