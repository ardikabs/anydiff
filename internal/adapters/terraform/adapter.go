package terraform

import (
	"fmt"
	"sort"

	"github.com/ardikabs/anydiff/internal/pipeline"
	"github.com/ardikabs/anydiff/internal/redact"
	"github.com/ardikabs/anydiff/pkg/config"
	"github.com/ardikabs/anydiff/pkg/detector"
	"github.com/ardikabs/anydiff/pkg/hook"
	"github.com/ardikabs/anydiff/pkg/model"
	tfjson "github.com/hashicorp/terraform-json"
)

// Adapter implements pipeline.Adapter for Terraform and OpenTofu JSON plans.
type Adapter struct{}

type adapterState struct {
	Plan           *Plan
	ManagedItems   []RedactedResourceItem
	DriftItems     []RedactedResourceItem
	OutputItems    []RedactedOutputItem
	Checks         []tfjson.CheckResultStatic
	PriorModules   map[string]struct{}
	ManagedChanges []*tfjson.ResourceChange
	DriftChanges   []*tfjson.ResourceChange
}

// Name returns the canonical adapter identifier.
func (Adapter) Name() string {
	return model.AdapterTerraform
}

// InputMeta extracts plan hash and version metadata for HookContext prior to redaction.
func (Adapter) InputMeta(rawInput any) pipeline.InputMetadata {
	plan, ok := rawInput.(*Plan)
	if !ok || plan == nil {
		return pipeline.InputMetadata{}
	}
	tool, version := plan.Tool()
	return pipeline.InputMetadata{
		InputHash:     plan.PlanHash,
		Tool:          tool,
		ToolVersion:   version,
		FormatVersion: plan.FormatVersion,
	}
}

// Redact redacts sensitive plan attributes and stores redacted items in pipeline state.
func (Adapter) Redact(s *pipeline.State) error {
	plan, ok := s.RawInput.(*Plan)
	if !ok || plan == nil {
		return fmt.Errorf("plan is nil")
	}
	s.Digest = model.NewTerraformDigest()
	redacted := RedactPlan(plan, s.Digest)
	s.AdapterData = &adapterState{
		Plan:         plan,
		ManagedItems: redacted.ManagedItems,
		DriftItems:   redacted.DriftItems,
		OutputItems:  redacted.OutputItems,
		Checks:       redacted.Checks,
		PriorModules: redacted.PriorModules,
	}
	return nil
}

// BuildPreClassifyData exposes redacted resource, drift, output, and check views to pre_classify hooks.
func (Adapter) BuildPreClassifyData(s *pipeline.State) hook.PreClassifyData {
	as := getAdapterState(s)
	resViews := make([]hook.RedactedResourceView, 0, len(as.ManagedItems))
	for _, item := range as.ManagedItems {
		resViews = append(resViews, toRedactedResourceView(item.RC, item.Red, s.Config.ClassifyRiskTier(item.RC.Type)))
	}
	driftViews := make([]hook.RedactedResourceView, 0, len(as.DriftItems))
	for _, item := range as.DriftItems {
		driftViews = append(driftViews, toRedactedResourceView(item.RC, item.Red, s.Config.ClassifyRiskTier(item.RC.Type)))
	}
	outViews := make(map[string]hook.RedactedOutputView, len(as.OutputItems))
	for _, item := range as.OutputItems {
		outViews[item.Name] = hook.RedactedOutputView{
			Actions:      ActionsToStrings(item.OC.Actions),
			Before:       item.OC.Before,
			After:        item.OC.After,
			AfterUnknown: item.OC.AfterUnknown,
			Sensitive:    IsOutputSensitive(item.OC, item.Red),
		}
	}
	checkViews := make([]hook.CheckView, 0, len(as.Checks))
	for _, chk := range as.Checks {
		checkViews = append(checkViews, hook.CheckView{
			Address:  checkAddress(chk),
			Kind:     string(chk.Address.Kind),
			Status:   string(chk.Status),
			Messages: CollectCheckMessages(chk),
		})
	}
	priorList := make([]string, 0, len(as.PriorModules))
	for modAddr := range as.PriorModules {
		priorList = append(priorList, modAddr)
	}
	sort.Strings(priorList)

	return hook.PreClassifyData{
		Resources:         resViews,
		Drift:             driftViews,
		Outputs:           outViews,
		Checks:            checkViews,
		PriorModules:      priorList,
		DropAddresses:     []string{},
		RiskTierOverrides: make(map[string]model.RiskTier),
	}
}

// ApplyPreClassifyPatch applies drop_addresses, risk_tier_overrides, and attribute edits from pre_classify hooks.
func (Adapter) ApplyPreClassifyPatch(s *pipeline.State, data hook.PreClassifyData, touched pipeline.PreClassifyTouched) error {
	as := getAdapterState(s)

	dropSet := make(map[string]bool, len(data.DropAddresses))
	for _, addr := range data.DropAddresses {
		if addr != "" {
			dropSet[addr] = true
		}
	}

	if s.RiskOverrides == nil {
		s.RiskOverrides = make(map[string]model.RiskTier, len(data.RiskTierOverrides))
	}
	as.ManagedItems = applyResourceViewPatch(as.ManagedItems, data.Resources, touched.Resources, dropSet, s.Config, s.RiskOverrides)
	as.DriftItems = applyResourceViewPatch(as.DriftItems, data.Drift, touched.Drift, dropSet, s.Config, s.RiskOverrides)
	as.OutputItems = applyOutputViewPatch(as.OutputItems, data.Outputs, touched.Outputs, dropSet)
	as.Checks = applyCheckViewPatch(as.Checks, data.Checks, touched.Checks, dropSet)

	if touched.PriorModules {
		nextPrior := make(map[string]struct{}, len(data.PriorModules))
		for _, m := range data.PriorModules {
			if m != "" {
				nextPrior[m] = struct{}{}
			}
		}
		as.PriorModules = nextPrior
	}
	return nil
}

// Classify buckets redacted Terraform resources, drift, outputs, and checks into s.Digest.
func (Adapter) Classify(s *pipeline.State) error {
	as := getAdapterState(s)
	ensureTerraformChanges(s.Digest)
	input := RedactedPlan{
		ManagedItems: as.ManagedItems,
		DriftItems:   as.DriftItems,
		OutputItems:  as.OutputItems,
		Checks:       as.Checks,
		PriorModules: as.PriorModules,
	}
	as.ManagedChanges, as.DriftChanges = classify(
		as.Plan, input, s.Config, s.RiskOverrides, s.VerboseDiffs, s.Digest,
	)
	return nil
}

// BuildDetectContext prepares the Terraform detector context for DetectStage.
func (Adapter) BuildDetectContext(s *pipeline.State) *detector.DetectContext {
	as := getAdapterState(s)
	var planConfig *tfjson.Config
	if as.Plan != nil {
		planConfig = as.Plan.Config
	}
	return buildDetectContext(
		as.ManagedChanges,
		as.DriftChanges,
		buildDriftRedactionMap(as.DriftItems),
		as.OutputItems,
		as.Checks,
		planConfig,
		s.Digest,
		s.Config,
		s.RiskOverrides,
		s.PreExcluded,
	)
}

// DefaultDetectors returns the 11 built-in Terraform anomaly detectors.
func (Adapter) DefaultDetectors() *detector.Registry {
	return DefaultDetectorRegistry()
}

// Finalize collapses repetitive low-risk resources, applies address prefix filtering, and computes HasChanges.
func (Adapter) Finalize(s *pipeline.State) {
	FinalizeChanges(s.Digest, s.Explained, s.Config, s.Filter)
}

// EnsureDigestSlices ensures non-nil slices across Digest.Changes for deterministic JSON marshaling.
func (Adapter) EnsureDigestSlices(d *model.Digest) {
	ensureTerraformChanges(d)
}

func getAdapterState(s *pipeline.State) *adapterState {
	if s != nil {
		if as, ok := s.AdapterData.(*adapterState); ok && as != nil {
			return as
		}
	}
	return &adapterState{PriorModules: make(map[string]struct{})}
}

func applyResourceViewPatch(
	items []RedactedResourceItem,
	views []hook.RedactedResourceView,
	touched bool,
	dropSet map[string]bool,
	cfg *config.Config,
	riskOverrides map[string]model.RiskTier,
) []RedactedResourceItem {
	if !touched {
		if len(dropSet) == 0 {
			return items
		}
		filtered := make([]RedactedResourceItem, 0, len(items))
		for _, item := range items {
			if !dropSet[item.RC.Address] {
				filtered = append(filtered, item)
			}
		}
		return filtered
	}

	surviving := make(map[string]hook.RedactedResourceView, len(views))
	for _, v := range views {
		surviving[v.Address] = v
	}
	filtered := make([]RedactedResourceItem, 0, len(items))
	for _, item := range items {
		if dropSet[item.RC.Address] {
			continue
		}
		v, ok := surviving[item.RC.Address]
		if !ok {
			continue
		}
		item.RC.Change.Before = v.Before
		item.RC.Change.After = v.After
		if v.RiskTier != "" && v.RiskTier != cfg.ClassifyRiskTier(item.RC.Type) {
			if _, explicit := riskOverrides[item.RC.Address]; !explicit {
				if parsed, okTier := model.ParseRiskTier(string(v.RiskTier)); okTier {
					riskOverrides[item.RC.Address] = parsed
				}
			}
		}
		filtered = append(filtered, item)
	}
	return filtered
}

func applyOutputViewPatch(
	items []RedactedOutputItem,
	views map[string]hook.RedactedOutputView,
	touched bool,
	dropSet map[string]bool,
) []RedactedOutputItem {
	if !touched {
		if len(dropSet) == 0 {
			return items
		}
		filtered := make([]RedactedOutputItem, 0, len(items))
		for _, item := range items {
			if !dropSet["output."+item.Name] && !dropSet[item.Name] {
				filtered = append(filtered, item)
			}
		}
		return filtered
	}

	filtered := make([]RedactedOutputItem, 0, len(items))
	for _, item := range items {
		if dropSet["output."+item.Name] || dropSet[item.Name] {
			continue
		}
		v, ok := views[item.Name]
		if !ok {
			continue
		}
		item.OC.Before = v.Before
		item.OC.After = v.After
		filtered = append(filtered, item)
	}
	return filtered
}

func applyCheckViewPatch(
	checks []tfjson.CheckResultStatic,
	views []hook.CheckView,
	touched bool,
	dropSet map[string]bool,
) []tfjson.CheckResultStatic {
	if !touched {
		if len(dropSet) == 0 {
			return checks
		}
		filtered := make([]tfjson.CheckResultStatic, 0, len(checks))
		for _, chk := range checks {
			if !dropSet[checkAddress(chk)] {
				filtered = append(filtered, chk)
			}
		}
		return filtered
	}

	surviving := make(map[string]bool, len(views))
	for _, cv := range views {
		surviving[cv.Address] = true
	}
	filtered := make([]tfjson.CheckResultStatic, 0, len(checks))
	for _, chk := range checks {
		addr := checkAddress(chk)
		if !dropSet[addr] && surviving[addr] {
			filtered = append(filtered, chk)
		}
	}
	return filtered
}

func checkAddress(chk tfjson.CheckResultStatic) string {
	if chk.Address.ToDisplay != "" {
		return chk.Address.ToDisplay
	}
	return chk.Address.Name
}

func toRedactedResourceView(rc *tfjson.ResourceChange, red redact.Result, tier model.RiskTier) hook.RedactedResourceView {
	var imp *hook.ImportView
	if rc.Change.Importing != nil {
		imp = &hook.ImportView{
			ID:      rc.Change.Importing.ID,
			Unknown: rc.Change.Importing.Unknown,
		}
	}
	return hook.RedactedResourceView{
		Address:         rc.Address,
		PreviousAddress: rc.PreviousAddress,
		ModuleAddress:   rc.ModuleAddress,
		Mode:            string(rc.Mode),
		Type:            rc.Type,
		Name:            rc.Name,
		Index:           rc.Index,
		ProviderName:    rc.ProviderName,
		ActionReason:    string(rc.ActionReason),
		Actions:         ActionsToStrings(rc.Change.Actions),
		Before:          rc.Change.Before,
		After:           rc.Change.After,
		AfterUnknown:    rc.Change.AfterUnknown,
		ReplacePaths:    NormalizeReplacePaths(rc.Change.ReplacePaths),
		Importing:       imp,
		RiskTier:        tier,
		Sensitive:       red.RedactedCount > 0,
	}
}
