package pipeline

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"sort"
	"strings"

	"github.com/ardikabs/anydiff/internal/render"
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
	drops := newDropRecorder(initData)
	if _, err := s.Hooks.RunStage(
		ctx,
		hook.StagePreClassify,
		s.HookCtx,
		patchState.data,
		s.Meta,
		func(hookName string, _ any, rawResp any) (any, error) {
			before := len(patchState.data.DropAddresses)
			next, err := applyPreClassifyPatch(patchState, rawResp)
			if err == nil {
				drops.record(hookName, patchState.data.DropAddresses[before:])
			}
			return next, err
		},
	); err != nil {
		return err
	}
	if s.Digest != nil {
		s.Digest.Metadata.Dropped = drops.groups()
	}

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

// Run invokes post_classify hooks when registered, integrates returned digest edits,
// and records addresses excluded from cross-resource heuristics.
func (PostClassifyHookStage) Run(ctx context.Context, s *State) error {
	if !s.Hooks.HasStage(hook.StagePostClassify) {
		return nil
	}
	guard := snapshotAnomalies(s.Digest)
	initData := hook.PostClassifyData{
		Digest:                 s.Digest,
		ExcludedFromHeuristics: []string{},
	}
	outcome, err := s.Hooks.RunStage(
		ctx,
		hook.StagePostClassify,
		s.HookCtx,
		initData,
		s.Meta,
		func(_ string, current any, rawResp any) (any, error) {
			cur := current.(hook.PostClassifyData)
			var rawMap map[string]json.RawMessage
			ok, err := hook.DecodeData(rawResp, &rawMap)
			if err != nil {
				return nil, fmt.Errorf("decode post_classify response data: %w", err)
			}
			if !ok {
				return cur, nil
			}
			var patch hook.PostClassifyData
			if _, err := hook.DecodeData(rawResp, &patch); err != nil {
				return nil, fmt.Errorf("decode post_classify payload: %w", err)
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

	if d, ok := outcome.Data.(hook.PostClassifyData); ok {
		if d.Digest != nil {
			s.Digest = d.Digest
		}
		guard.restore(s.Digest)
		if len(d.ExcludedFromHeuristics) > 0 {
			s.PreExcluded = make(map[string]struct{}, len(d.ExcludedFromHeuristics))
			for _, addr := range d.ExcludedFromHeuristics {
				if addr != "" {
					s.PreExcluded[addr] = struct{}{}
				}
			}
		}
	}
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
	guard := snapshotAnomalies(s.Digest)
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
		func(_ string, current any, rawResp any) (any, error) {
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
				if !render.SupportedFormat(normFmt) {
					return nil, fmt.Errorf("pre_render invalid format %q (supported: %s)", patch.Format, render.SupportedFormatsText)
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
		guard.restore(s.Digest)
		if d.Format != "" {
			s.Format = d.Format
		}
		s.MaxOutputBytes = d.MaxOutputBytes
	}
	if preMutated {
		RefreshPolicyGlossaryAndSort(s)
	}
	return nil
}

// PostRenderHookStage runs registered post_render hooks after rendering, allowing output transformation.
type PostRenderHookStage struct{}

// Name returns the stage identifier.
func (PostRenderHookStage) Name() string { return "post_render_hook" }

// Run invokes post_render hooks when registered and updates the rendered output.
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
		func(_ string, current any, rawResp any) (any, error) {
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

// anomalySnapshot holds a deep copy of a digest's anomalies and glossary taken
// before a transform hook stage. Hooks are transforms only: they can neither
// raise, suppress, nor rewrite anomalies (suppression belongs to
// anomalies.disabled). Restoring the snapshot after the stage enforces this for
// exec/expr digest patches and for in-process Go hooks that mutate the live
// digest in place alike.
type anomalySnapshot struct {
	anomalies []model.Anomaly
	glossary  map[string]model.AnomalyDescriptor
	dropped   []model.DroppedByHook
}

func snapshotAnomalies(d *model.Digest) anomalySnapshot {
	if d == nil {
		return anomalySnapshot{}
	}
	snap := anomalySnapshot{anomalies: make([]model.Anomaly, len(d.Anomalies))}
	for i, a := range d.Anomalies {
		if a.Evidence != nil {
			a.Evidence = maps.Clone(a.Evidence)
		}
		snap.anomalies[i] = a
	}
	if d.AnomalyGlossary != nil {
		snap.glossary = maps.Clone(d.AnomalyGlossary)
	}
	for _, g := range d.Metadata.Dropped {
		g.Addresses = append([]string{}, g.Addresses...)
		snap.dropped = append(snap.dropped, g)
	}
	return snap
}

func (snap anomalySnapshot) restore(d *model.Digest) {
	if d == nil {
		return
	}
	d.Anomalies = snap.anomalies
	d.AnomalyGlossary = snap.glossary
	d.Metadata.Dropped = snap.dropped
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

// dropRecorder attributes pre_classify drops to the hook that requested them,
// keeping only addresses present in the stage input and counting each once.
type dropRecorder struct {
	known  map[string]bool
	seen   map[string]bool
	order  []string
	byHook map[string][]string
}

func newDropRecorder(data hook.PreClassifyData) *dropRecorder {
	known := make(map[string]bool)
	for _, r := range data.Resources {
		known[r.Address] = true
	}
	for _, r := range data.Drift {
		known[r.Address] = true
	}
	for name := range data.Outputs {
		known[name] = true
		known["output."+name] = true
	}
	for _, c := range data.Checks {
		known[c.Address] = true
	}
	return &dropRecorder{known: known, seen: make(map[string]bool), byHook: make(map[string][]string)}
}

func (r *dropRecorder) record(hookName string, addrs []string) {
	for _, a := range addrs {
		if !r.known[a] || r.seen[a] {
			continue
		}
		r.seen[a] = true
		if _, ok := r.byHook[hookName]; !ok {
			r.order = append(r.order, hookName)
		}
		r.byHook[hookName] = append(r.byHook[hookName], a)
	}
}

func (r *dropRecorder) groups() []model.DroppedByHook {
	if len(r.order) == 0 {
		return nil
	}
	out := make([]model.DroppedByHook, 0, len(r.order))
	for _, name := range r.order {
		addrs := r.byHook[name]
		sort.Strings(addrs)
		out = append(out, model.DroppedByHook{Hook: name, Count: len(addrs), Addresses: addrs})
	}
	return out
}
