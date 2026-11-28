package hook

import (
	"context"
	"fmt"
	"io"
	"maps"
	"strings"

	"github.com/ardikabs/anydiff/pkg/config"
	"github.com/ardikabs/anydiff/pkg/model"
)

// AbortError indicates a hook explicitly aborted the pipeline via action: "abort".
type AbortError struct {
	Stage    Stage
	HookName string
	Message  string
}

func (e *AbortError) Error() string {
	if e.Message != "" {
		return fmt.Sprintf("hook %q aborted at stage %s: %s", e.HookName, e.Stage, e.Message)
	}
	return fmt.Sprintf("hook %q aborted at stage %s", e.HookName, e.Stage)
}

type registeredHook struct {
	name    string
	onError string
	fn      HookFunc
}

// Runner orchestrates pipeline hook execution across all 6 post-redaction stages.
type Runner struct {
	stages map[Stage][]registeredHook
	stderr io.Writer
}

// NewRunner creates an empty hook Runner writing diagnostics to stderr.
func NewRunner(stderr io.Writer) *Runner {
	if stderr == nil {
		stderr = io.Discard
	}
	return &Runner{
		stages: make(map[Stage][]registeredHook),
		stderr: stderr,
	}
}

// BuildRunner constructs a deterministic Runner from .anydiff.yaml hooks followed by
// CLI --hook flags without filtering by adapter.
func BuildRunner(
	cfgHooks map[string][]config.HookConfig,
	cliHooks []CLIHookSpec,
	enableConfigExec bool,
	stderr io.Writer,
) (*Runner, error) {
	return BuildRunnerForAdapter("", cfgHooks, cliHooks, enableConfigExec, stderr)
}

// BuildRunnerForAdapter constructs a deterministic Runner from .anydiff.yaml hooks
// matching adapter (empty adapter runs all hooks), followed by CLI --hook flags.
// Config-defined exec hooks require enableConfigExec == true and are skipped with
// a stderr warning otherwise; config expr hooks and CLI --hook flags always register.
func BuildRunnerForAdapter(
	adapter string,
	cfgHooks map[string][]config.HookConfig,
	cliHooks []CLIHookSpec,
	enableConfigExec bool,
	stderr io.Writer,
) (*Runner, error) {
	r := NewRunner(stderr)

	for _, stage := range AllStages() {
		entries := cfgHooks[string(stage)]
		for _, hc := range entries {
			if adapter != "" && !hc.MatchesAdapter(adapter) {
				continue
			}
			switch hc.Type {
			case "expr":
				fn, err := newExprHook(hc)
				if err != nil {
					return nil, err
				}
				r.Register(stage, hc.Name, hc.OnError, fn)
			case "exec":
				if !enableConfigExec {
					_, _ = fmt.Fprintf(r.stderr, "anydiff: skipping config exec hook %q on stage %s (pass --enable-hooks to allow)\n", hc.Name, stage)
					continue
				}
				r.Register(stage, hc.Name, hc.OnError, newExecHook(hc, r.stderr))
			default:
				return nil, fmt.Errorf("unknown hook type %q for %q", hc.Type, hc.Name)
			}
		}
	}

	for idx, spec := range cliHooks {
		name := fmt.Sprintf("cli-%s[%d]", spec.Stage, idx)
		hc := config.HookConfig{
			Name:    name,
			Type:    "exec",
			Command: spec.Command,
			Timeout: defaultExecTimeout,
			OnError: "fail",
		}
		r.Register(spec.Stage, name, "fail", newExecHook(hc, r.stderr))
	}

	return r, nil
}

// Register appends a hook function to a stage in execution order.
func (r *Runner) Register(stage Stage, name, onError string, fn HookFunc) {
	if r == nil || fn == nil {
		return
	}
	policy := strings.ToLower(strings.TrimSpace(onError))
	if policy == "" {
		policy = "fail"
	}
	r.stages[stage] = append(r.stages[stage], registeredHook{
		name:    name,
		onError: policy,
		fn:      fn,
	})
}

// HasStage reports whether at least one hook is registered for stage.
// Callers use this to avoid building or marshaling stage payloads when unused.
func (r *Runner) HasStage(stage Stage) bool {
	return r != nil && len(r.stages[stage]) > 0
}

// StageOutcome holds collected anomalies, glossary descriptors, and final stage data
// after all hooks in a stage finish.
type StageOutcome struct {
	Anomalies []model.Anomaly
	Glossary  map[string]model.AnomalyDescriptor
	Data      any
}

// RunStage sequentially executes all hooks registered for stage, propagating
// meta, anomalies, and data updates forward. If updateData is provided and a hook
// returns non-nil resp.Data, updateData(currentData, resp.Data) produces the next
// data object piped to subsequent hooks and returned in StageOutcome.Data.
func (r *Runner) RunStage(
	ctx context.Context,
	stage Stage,
	reqCtx HookContext,
	initialData any,
	meta map[string]any,
	updateData func(current any, rawRespData any) (any, error),
) (*StageOutcome, error) {
	if !r.HasStage(stage) {
		return &StageOutcome{Data: initialData}, nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if meta == nil {
		meta = make(map[string]any)
	}

	reqCtx.Redacted = true
	currentData := initialData
	var allAnomalies []model.Anomaly
	var stageGlossary map[string]model.AnomalyDescriptor

	for _, h := range r.stages[stage] {
		req := &HookRequest{
			SchemaVersion: SchemaVersion,
			Stage:         stage,
			Context:       reqCtx,
			Data:          currentData,
			Meta:          cloneMeta(meta),
		}

		resp, err := h.fn(ctx, req)
		if err != nil {
			if handleErr := r.handleHookError(stage, h, err); handleErr != nil {
				return nil, handleErr
			}
			continue
		}
		if resp == nil {
			continue
		}

		action := strings.ToLower(strings.TrimSpace(resp.Action))
		if action == "" {
			action = "continue"
		}
		if action == "abort" {
			return nil, &AbortError{
				Stage:    stage,
				HookName: h.name,
				Message:  resp.Message,
			}
		}
		if action != "continue" {
			if handleErr := r.handleHookError(stage, h, fmt.Errorf("invalid action %q (expected continue or abort)", resp.Action)); handleErr != nil {
				return nil, handleErr
			}
			continue
		}

		if len(resp.Anomalies) > 0 {
			normAnoms, err := NormalizeAnomalies(resp.Anomalies)
			if err != nil {
				if handleErr := r.handleHookError(stage, h, err); handleErr != nil {
					return nil, handleErr
				}
				continue
			}
			allAnomalies = append(allAnomalies, normAnoms...)
		}

		if len(resp.Glossary) > 0 {
			normGlossary, err := NormalizeGlossary(resp.Glossary, h.name)
			if err != nil {
				if handleErr := r.handleHookError(stage, h, err); handleErr != nil {
					return nil, handleErr
				}
				continue
			}
			if stageGlossary == nil {
				stageGlossary = make(map[string]model.AnomalyDescriptor, len(normGlossary))
			}
			maps.Copy(stageGlossary, normGlossary)
		}

		maps.Copy(meta, resp.Meta)

		if resp.Data != nil && updateData != nil {
			nextData, err := updateData(currentData, resp.Data)
			if err != nil {
				if handleErr := r.handleHookError(stage, h, err); handleErr != nil {
					return nil, handleErr
				}
				continue
			}
			currentData = nextData
		}
	}

	return &StageOutcome{
		Anomalies: allAnomalies,
		Glossary:  stageGlossary,
		Data:      currentData,
	}, nil
}

func (r *Runner) handleHookError(stage Stage, h registeredHook, err error) error {
	switch h.onError {
	case "ignore":
		return nil
	case "warn":
		_, _ = fmt.Fprintf(r.stderr, "anydiff: hook %q (%s) warning: %v\n", h.name, stage, err)
		return nil
	default:
		return fmt.Errorf("hook %q (%s): %w", h.name, stage, err)
	}
}

func cloneMeta(src map[string]any) map[string]any {
	out := make(map[string]any, len(src))
	for k, v := range src {
		out[k] = v
	}
	return out
}
