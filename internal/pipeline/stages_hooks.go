package pipeline

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/ardikabs/anydiff/pkg/hook"
	"github.com/ardikabs/anydiff/pkg/model"
)

// PreClassifyHookStage runs registered pre_classify hooks against redacted adapter views.
type PreClassifyHookStage struct{}

// Name returns the stage identifier.
func (PreClassifyHookStage) Name() string { return "pre_classify_hook" }

// Run invokes pre_classify hooks if registered and applies dropped addresses, edits, and tier overrides.
func (PreClassifyHookStage) Run(ctx context.Context, s *State) error {
	if !s.Hooks.HasStage(hook.StagePreClassify) {
		return nil
	}
	if s.Adapter == nil {
		return fmt.Errorf("pipeline adapter is nil")
	}

	initData := s.Adapter.BuildPreClassifyData(s)
	if initData.DropAddresses == nil {
		initData.DropAddresses = []string{}
	}
	if initData.RiskTierOverrides == nil {
		initData.RiskTierOverrides = make(map[string]model.RiskTier)
	}

	patchState := &preClassifyPatchState{data: initData}
	outcome, err := s.Hooks.RunStage(
		ctx,
		hook.StagePreClassify,
		s.HookCtx,
		patchState.data,
		s.Meta,
		func(_ any, rawResp any) (any, error) {
			return applyPreClassifyPatch(patchState, rawResp)
		},
	)
	if err != nil {
		return err
	}
	s.Digest.Anomalies = append(s.Digest.Anomalies, outcome.Anomalies...)
	mergeGlossaryEntries(s.HookGlossary, outcome.Glossary)

	if s.RiskOverrides == nil {
		s.RiskOverrides = make(map[string]model.RiskTier, len(patchState.data.RiskTierOverrides))
	}
	for addr, tier := range patchState.data.RiskTierOverrides {
		if parsed, ok := model.ParseRiskTier(string(tier)); ok {
			s.RiskOverrides[addr] = parsed
		}
	}

	return s.Adapter.ApplyPreClassifyPatch(s, patchState.data, patchState.touched)
}

// PostClassifyHookStage runs registered post_classify hooks on the classified Digest.
type PostClassifyHookStage struct{}

// Name returns the stage identifier.
func (PostClassifyHookStage) Name() string { return "post_classify_hook" }

// Run invokes post_classify hooks when registered and integrates returned digest edits, anomalies, and glossary entries.
func (PostClassifyHookStage) Run(ctx context.Context, s *State) error {
	if !s.Hooks.HasStage(hook.StagePostClassify) {
		return nil
	}
	outcome, err := s.Hooks.RunStage(
		ctx,
		hook.StagePostClassify,
		s.HookCtx,
		hook.PostClassifyData{Digest: s.Digest},
		s.Meta,
		func(current any, rawResp any) (any, error) {
			nextDigest, hasDigest, err := decodeDigestPatch(rawResp, hook.StagePostClassify, s.Adapter)
			if err != nil {
				return nil, err
			}
			if !hasDigest {
				return current, nil
			}
			return hook.PostClassifyData{Digest: nextDigest}, nil
		},
	)
	if err != nil {
		return err
	}
	if d, ok := outcome.Data.(hook.PostClassifyData); ok && d.Digest != nil {
		s.Digest = d.Digest
	}
	s.Digest.Anomalies = append(s.Digest.Anomalies, outcome.Anomalies...)
	mergeGlossaryEntries(s.HookGlossary, outcome.Glossary)
	return nil
}

// PreAnalyzeHookStage runs registered pre_analyze hooks prior to built-in anomaly detectors.
type PreAnalyzeHookStage struct{}

// Name returns the stage identifier.
func (PreAnalyzeHookStage) Name() string { return "pre_analyze_hook" }

// Run invokes pre_analyze hooks when registered and records heuristic exclusions and anomalies.
func (PreAnalyzeHookStage) Run(ctx context.Context, s *State) error {
	if !s.Hooks.HasStage(hook.StagePreAnalyze) {
		return nil
	}
	initData := hook.PreAnalyzeData{
		Digest:                 s.Digest,
		ExcludedFromHeuristics: []string{},
	}
	outcome, err := s.Hooks.RunStage(
		ctx,
		hook.StagePreAnalyze,
		s.HookCtx,
		initData,
		s.Meta,
		func(current any, rawResp any) (any, error) {
			cur := current.(hook.PreAnalyzeData)
			var rawMap map[string]json.RawMessage
			ok, err := hook.DecodeData(rawResp, &rawMap)
			if err != nil {
				return nil, fmt.Errorf("decode pre_analyze response data: %w", err)
			}
			if !ok {
				return cur, nil
			}
			var patch hook.PreAnalyzeData
			if _, err := hook.DecodeData(rawResp, &patch); err != nil {
				return nil, fmt.Errorf("decode pre_analyze payload: %w", err)
			}
			if hasNonNullField(rawMap, "digest") && patch.Digest != nil {
				ensureDigestSlices(patch.Digest, s.Adapter)
				cur.Digest = patch.Digest
			}
			if _, hasExcl := rawMap["excluded_from_heuristics"]; hasExcl {
				cur.ExcludedFromHeuristics = append(cur.ExcludedFromHeuristics, patch.ExcludedFromHeuristics...)
			}
			return cur, nil
		},
	)
	if err != nil {
		return err
	}

	if d, ok := outcome.Data.(hook.PreAnalyzeData); ok {
		if d.Digest != nil {
			s.Digest = d.Digest
		}
		if len(d.ExcludedFromHeuristics) > 0 {
			s.PreExcluded = make(map[string]struct{}, len(d.ExcludedFromHeuristics))
			for _, addr := range d.ExcludedFromHeuristics {
				if addr != "" {
					s.PreExcluded[addr] = struct{}{}
				}
			}
		}
	}
	s.Digest.Anomalies = append(s.Digest.Anomalies, outcome.Anomalies...)
	mergeGlossaryEntries(s.HookGlossary, outcome.Glossary)
	return nil
}

// PostAnalyzeHookStage runs registered post_analyze hooks after digest finalization.
type PostAnalyzeHookStage struct{}

// Name returns the stage identifier.
func (PostAnalyzeHookStage) Name() string { return "post_analyze_hook" }

// Run invokes post_analyze hooks when registered and refreshes policy, glossary, and deterministic ordering.
func (PostAnalyzeHookStage) Run(ctx context.Context, s *State) error {
	if !s.Hooks.HasStage(hook.StagePostAnalyze) {
		return nil
	}
	outcome, err := s.Hooks.RunStage(
		ctx,
		hook.StagePostAnalyze,
		s.HookCtx,
		hook.PostAnalyzeData{Digest: s.Digest},
		s.Meta,
		func(current any, rawResp any) (any, error) {
			nextDigest, hasDigest, err := decodeDigestPatch(rawResp, hook.StagePostAnalyze, s.Adapter)
			if err != nil {
				return nil, err
			}
			if !hasDigest {
				return current, nil
			}
			return hook.PostAnalyzeData{Digest: nextDigest}, nil
		},
	)
	if err != nil {
		return err
	}
	if d, ok := outcome.Data.(hook.PostAnalyzeData); ok && d.Digest != nil {
		s.Digest = d.Digest
	}
	s.Digest.Anomalies = append(s.Digest.Anomalies, outcome.Anomalies...)
	mergeGlossaryEntries(s.HookGlossary, outcome.Glossary)
	RefreshPolicyGlossaryAndSort(s)
	return nil
}

// PreRenderHookStage runs registered pre_render hooks right before budget-aware rendering.
type PreRenderHookStage struct{}

// Name returns the stage identifier.
func (PreRenderHookStage) Name() string { return "pre_render_hook" }

// Run invokes pre_render hooks when registered and allows updating digest, format, or output budget.
func (PreRenderHookStage) Run(ctx context.Context, s *State) error {
	if !s.Hooks.HasStage(hook.StagePreRender) {
		return nil
	}
	initPre := hook.PreRenderData{
		Digest:         s.Digest,
		Format:         normalizeFormat(s.Format),
		MaxOutputBytes: s.MaxOutputBytes,
	}
	preMutated := false
	outcome, err := s.Hooks.RunStage(
		ctx,
		hook.StagePreRender,
		s.HookCtx,
		initPre,
		s.Meta,
		func(current any, rawResp any) (any, error) {
			cur := current.(hook.PreRenderData)
			var rawMap map[string]json.RawMessage
			ok, err := hook.DecodeData(rawResp, &rawMap)
			if err != nil {
				return nil, fmt.Errorf("decode pre_render response data: %w", err)
			}
			if !ok {
				return cur, nil
			}
			var patch hook.PreRenderData
			if _, err := hook.DecodeData(rawResp, &patch); err != nil {
				return nil, fmt.Errorf("decode pre_render payload: %w", err)
			}
			if hasNonNullField(rawMap, "digest") && patch.Digest != nil {
				ensureDigestSlices(patch.Digest, s.Adapter)
				cur.Digest = patch.Digest
				preMutated = true
			}
			if hasNonNullField(rawMap, "format") && patch.Format != "" {
				normFmt := strings.ToLower(strings.TrimSpace(patch.Format))
				if normFmt != "json" && normFmt != "markdown" {
					return nil, fmt.Errorf("pre_render invalid format %q", patch.Format)
				}
				cur.Format = normFmt
			}
			if _, hasMax := rawMap["max_output_bytes"]; hasMax && patch.MaxOutputBytes >= 0 {
				cur.MaxOutputBytes = patch.MaxOutputBytes
			}
			return cur, nil
		},
	)
	if err != nil {
		return err
	}
	if d, ok := outcome.Data.(hook.PreRenderData); ok {
		if d.Digest != nil {
			s.Digest = d.Digest
		}
		if d.Format != "" {
			s.Format = d.Format
		}
		s.MaxOutputBytes = d.MaxOutputBytes
	}
	mergeGlossaryEntries(s.HookGlossary, outcome.Glossary)
	if len(outcome.Anomalies) > 0 || len(outcome.Glossary) > 0 || preMutated {
		s.Digest.Anomalies = append(s.Digest.Anomalies, outcome.Anomalies...)
		RefreshPolicyGlossaryAndSort(s)
	}
	return nil
}

// PostRenderHookStage runs registered post_render hooks after rendering, allowing output transformation.
type PostRenderHookStage struct{}

// Name returns the stage identifier.
func (PostRenderHookStage) Name() string { return "post_render_hook" }

// Run invokes post_render hooks when registered and updates rendered output or fail-on exit code.
func (PostRenderHookStage) Run(ctx context.Context, s *State) error {
	if !s.Hooks.HasStage(hook.StagePostRender) {
		return nil
	}
	initPost := hook.PostRenderData{
		Output:    string(s.Output),
		Format:    normalizeFormat(s.Format),
		Truncated: s.Truncated,
		ExitCode:  s.ExitCode,
	}
	outcome, err := s.Hooks.RunStage(
		ctx,
		hook.StagePostRender,
		s.HookCtx,
		initPost,
		s.Meta,
		func(current any, rawResp any) (any, error) {
			cur := current.(hook.PostRenderData)
			var rawMap map[string]json.RawMessage
			ok, err := hook.DecodeData(rawResp, &rawMap)
			if err != nil {
				return nil, fmt.Errorf("decode post_render response data: %w", err)
			}
			if !ok {
				return cur, nil
			}
			var patch hook.PostRenderData
			if _, err := hook.DecodeData(rawResp, &patch); err != nil {
				return nil, fmt.Errorf("decode post_render payload: %w", err)
			}
			if _, hasOut := rawMap["output"]; hasOut {
				cur.Output = patch.Output
			}
			return cur, nil
		},
	)
	if err != nil {
		return err
	}
	if d, ok := outcome.Data.(hook.PostRenderData); ok {
		s.Output = []byte(d.Output)
	}
	mergeGlossaryEntries(s.HookGlossary, outcome.Glossary)
	if len(outcome.Anomalies) > 0 {
		s.Digest.Anomalies = append(s.Digest.Anomalies, outcome.Anomalies...)
		ApplyAnomalyPolicy(s.Digest, s.Config)
		code, err := evaluateFailOn(s.Digest, s.FailOn)
		if err != nil {
			return err
		}
		if code != 0 {
			s.ExitCode = code
		}
	}
	return nil
}

type preClassifyPatchState struct {
	data    hook.PreClassifyData
	touched PreClassifyTouched
}

func applyPreClassifyPatch(state *preClassifyPatchState, rawResp any) (any, error) {
	var rawMap map[string]json.RawMessage
	ok, err := hook.DecodeData(rawResp, &rawMap)
	if err != nil {
		return nil, fmt.Errorf("decode pre_classify response data: %w", err)
	}
	if !ok {
		return state.data, nil
	}

	var patch hook.PreClassifyData
	if _, err := hook.DecodeData(rawResp, &patch); err != nil {
		return nil, fmt.Errorf("decode pre_classify payload: %w", err)
	}

	if _, hasDrop := rawMap["drop_addresses"]; hasDrop {
		state.data.DropAddresses = append(state.data.DropAddresses, patch.DropAddresses...)
	}
	if _, hasOverrides := rawMap["risk_tier_overrides"]; hasOverrides {
		if state.data.RiskTierOverrides == nil {
			state.data.RiskTierOverrides = make(map[string]model.RiskTier)
		}
		for addr, tier := range patch.RiskTierOverrides {
			parsed, okTier := model.ParseRiskTier(string(tier))
			if !okTier {
				return nil, fmt.Errorf("invalid risk_tier override %q for %q", tier, addr)
			}
			state.data.RiskTierOverrides[addr] = parsed
		}
	}
	if _, hasRes := rawMap["resources"]; hasRes {
		if patch.Resources == nil {
			patch.Resources = []hook.RedactedResourceView{}
		}
		state.data.Resources = patch.Resources
		state.touched.Resources = true
	}
	if _, hasDrift := rawMap["drift"]; hasDrift {
		if patch.Drift == nil {
			patch.Drift = []hook.RedactedResourceView{}
		}
		state.data.Drift = patch.Drift
		state.touched.Drift = true
	}
	if _, hasOut := rawMap["outputs"]; hasOut {
		if patch.Outputs == nil {
			patch.Outputs = map[string]hook.RedactedOutputView{}
		}
		state.data.Outputs = patch.Outputs
		state.touched.Outputs = true
	}
	if _, hasChk := rawMap["checks"]; hasChk {
		if patch.Checks == nil {
			patch.Checks = []hook.CheckView{}
		}
		state.data.Checks = patch.Checks
		state.touched.Checks = true
	}
	if _, hasPrior := rawMap["prior_modules"]; hasPrior {
		if patch.PriorModules == nil {
			patch.PriorModules = []string{}
		}
		state.data.PriorModules = patch.PriorModules
		state.touched.PriorModules = true
	}

	return state.data, nil
}

func decodeDigestPatch(rawResp any, stage hook.Stage, adapter Adapter) (*model.Digest, bool, error) {
	var patch struct {
		Digest *model.Digest `json:"digest"`
	}
	ok, err := hook.DecodeData(rawResp, &patch)
	if err != nil {
		return nil, false, fmt.Errorf("decode %s response data: %w", stage, err)
	}
	if !ok || patch.Digest == nil {
		return nil, false, nil
	}
	ensureDigestSlices(patch.Digest, adapter)
	return patch.Digest, true, nil
}

func ensureDigestSlices(d *model.Digest, adapter Adapter) {
	if d == nil {
		return
	}
	if d.Anomalies == nil {
		d.Anomalies = []model.Anomaly{}
	}
	if d.Stats == nil {
		d.Stats = make(map[string]int)
	}
	if adapter != nil {
		adapter.EnsureDigestSlices(d)
	}
}

func hasNonNullField(rawMap map[string]json.RawMessage, key string) bool {
	val, exists := rawMap[key]
	if !exists {
		return false
	}
	return strings.TrimSpace(string(val)) != "null"
}

func mergeGlossaryEntries(dst, src map[string]model.AnomalyDescriptor) {
	if dst == nil || len(src) == 0 {
		return
	}
	for code, desc := range src {
		dst[code] = desc
	}
}
