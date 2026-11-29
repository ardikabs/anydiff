package terraform

import (
	"fmt"
	"sort"

	"github.com/ardikabs/anydiff/internal/adapters/terraform/detectors"
	"github.com/ardikabs/anydiff/internal/detector"
	"github.com/ardikabs/anydiff/internal/diff"
	"github.com/ardikabs/anydiff/internal/pipeline"
	"github.com/ardikabs/anydiff/internal/redact"
	"github.com/ardikabs/anydiff/pkg/config"
	"github.com/ardikabs/anydiff/pkg/model"
	tfjson "github.com/hashicorp/terraform-json"
)

var defaultDetectorRegistry = detectors.DefaultRegistry()

// DefaultDetectorRegistry returns the shared default registry containing all built-in Terraform detectors.
func DefaultDetectorRegistry() *detector.Registry {
	return defaultDetectorRegistry
}

// Options controls core plan analysis behavior.
type Options struct {
	Config           *config.Config
	VerboseDiffs     bool
	Filter           string
	DetectorRegistry *detector.Registry
}

// RedactedResourceItem pairs a managed or drift ResourceChange with its redaction summary.
type RedactedResourceItem struct {
	RC  *tfjson.ResourceChange
	Red redact.Result
}

// RedactedOutputItem pairs an output change name and Change with its redaction summary.
type RedactedOutputItem struct {
	Name string
	OC   *tfjson.Change
	Red  redact.Result
}

// RedactedPlan holds redacted plan inputs ready for classification or pipeline inspection.
type RedactedPlan struct {
	ManagedItems []RedactedResourceItem
	DriftItems   []RedactedResourceItem
	OutputItems  []RedactedOutputItem
	Checks       []tfjson.CheckResultStatic
	PriorModules map[string]struct{}
}

// Analyze processes a slim-decoded Terraform/OpenTofu plan into a semantic Digest,
// redacting sensitive values first, classifying resources, running registered
// anomaly detectors, and finalizing the sorted digest.
func Analyze(plan *Plan, opts Options) (*model.Digest, error) {
	if plan == nil {
		return nil, fmt.Errorf("plan is nil")
	}
	cfg := opts.Config
	if cfg == nil {
		cfg = config.Default()
	}
	reg := opts.DetectorRegistry
	if reg == nil {
		reg = defaultDetectorRegistry
	}

	digest := model.NewTerraformDigest()
	redacted := RedactPlan(plan, digest)
	managedChanges, driftChanges := Classify(plan, redacted, cfg, nil, opts.VerboseDiffs, digest)

	detectCtx := BuildDetectContext(
		managedChanges, driftChanges, buildDriftRedactionMap(redacted.DriftItems), redacted.OutputItems, redacted.Checks,
		plan.Config, digest, cfg, nil, nil,
	)

	detected, err := reg.RunAll(detectCtx)
	if err != nil {
		return nil, err
	}
	digest.Anomalies = append(digest.Anomalies, detected...)

	FinalizeDigest(digest, detectCtx.Explained, cfg, opts.Filter, reg, nil)
	return digest, nil
}

// RedactPlan redacts every resource change, drift entry, and output change before
// any downstream classification, diffing, hook invocation, or heuristic scoring.
func RedactPlan(plan *Plan, digest *model.Digest) RedactedPlan {
	if plan == nil {
		return RedactedPlan{PriorModules: make(map[string]struct{})}
	}
	if digest != nil {
		digest.Metadata.ToolVersion = plan.TerraformVersion
		digest.Metadata.FormatVersion = plan.FormatVersion
	}

	managedItems := make([]RedactedResourceItem, 0, len(plan.ResourceChanges))
	for _, rc := range plan.ResourceChanges {
		if rc == nil {
			continue
		}
		redRes := RedactChange(rc.Change)
		if digest != nil {
			digest.Metadata.RedactedFieldsCount += redRes.RedactedCount
		}
		if rc.Mode != tfjson.ManagedResourceMode || rc.Change == nil {
			continue
		}
		managedItems = append(managedItems, RedactedResourceItem{RC: rc, Red: redRes})
	}

	driftItems := make([]RedactedResourceItem, 0, len(plan.ResourceDrift))
	for _, rd := range plan.ResourceDrift {
		if rd == nil {
			continue
		}
		redRes := RedactChange(rd.Change)
		if digest != nil {
			digest.Metadata.RedactedFieldsCount += redRes.RedactedCount
		}
		if rd.Mode != tfjson.ManagedResourceMode || rd.Change == nil || rd.Change.Actions.NoOp() {
			continue
		}
		driftItems = append(driftItems, RedactedResourceItem{RC: rd, Red: redRes})
	}

	var outputItems []RedactedOutputItem
	if len(plan.OutputChanges) > 0 {
		names := make([]string, 0, len(plan.OutputChanges))
		for name := range plan.OutputChanges {
			names = append(names, name)
		}
		sort.Strings(names)
		outputItems = make([]RedactedOutputItem, 0, len(names))
		for _, name := range names {
			oc := plan.OutputChanges[name]
			if oc == nil {
				continue
			}
			redRes := RedactChange(oc)
			if digest != nil {
				digest.Metadata.RedactedFieldsCount += redRes.RedactedCount
			}
			if oc.Actions.NoOp() {
				continue
			}
			outputItems = append(outputItems, RedactedOutputItem{Name: name, OC: oc, Red: redRes})
		}
	}

	return RedactedPlan{
		ManagedItems: managedItems,
		DriftItems:   driftItems,
		OutputItems:  outputItems,
		Checks:       plan.Checks,
		PriorModules: BuildPriorModuleSet(plan.PriorState),
	}
}

// Classify populates digest sections and statistics from redacted plan items without
// executing anomaly detectors, returning managed and drift ResourceChange slices.
func Classify(
	plan *Plan,
	input RedactedPlan,
	cfg *config.Config,
	riskOverrides map[string]model.RiskTier,
	verboseDiffs bool,
	digest *model.Digest,
) (managedChanges []*tfjson.ResourceChange, driftChanges []*tfjson.ResourceChange) {
	if cfg == nil {
		cfg = config.Default()
	}
	tc := ensureTerraformChanges(digest)
	var planConfig *tfjson.Config
	if plan != nil {
		planConfig = plan.Config
	}

	freshModules := make(map[string]*freshModuleAcc)
	managedChanges = make([]*tfjson.ResourceChange, 0, len(input.ManagedItems))

	for _, item := range input.ManagedItems {
		rc := item.RC
		if rc == nil || rc.Change == nil {
			continue
		}
		redRes := item.Red
		managedChanges = append(managedChanges, rc)

		digest.Stats[model.StatTotalEvaluated]++
		riskTier := detectors.ResolveRiskTier(cfg, riskOverrides, rc)
		actions := rc.Change.Actions

		// Evaluate moves before no-op filtering so pure moves are preserved.
		if rc.PreviousAddress != "" {
			hasMutation := !actions.NoOp()
			tc.Moves = append(tc.Moves, model.MoveEntry{
				PreviousAddress: rc.PreviousAddress,
				Address:         rc.Address,
				HasMutation:     hasMutation,
			})
			if !hasMutation && rc.Change.Importing == nil {
				digest.Stats[model.StatMoved]++
				continue
			}
		}

		// Evaluate imports before no-op filtering so pure imports are preserved.
		if rc.Change.Importing != nil {
			digest.Stats[model.StatImport]++
			handleImport(rc, redRes, riskTier, cfg, verboseDiffs, tc)
			continue
		}

		if actions.NoOp() {
			digest.Stats[model.StatNoOpSkipped]++
			continue
		}

		switch {
		case actions.Create():
			digest.Stats[model.StatCreate]++
			handleCreate(rc, riskTier, cfg, planConfig, input.PriorModules, freshModules, tc)
		case actions.Update():
			if handleUpdate(rc, redRes, riskTier, cfg, verboseDiffs, tc) {
				digest.Stats[model.StatUpdate]++
			} else {
				digest.Stats[model.StatFormattingOnlySkipped]++
			}
		case actions.Replace():
			digest.Stats[model.StatReplace]++
			handleReplacement(rc, redRes, riskTier, cfg, verboseDiffs, tc)
		case actions.Delete():
			digest.Stats[model.StatDelete]++
			handlePureRemoval(rc, riskTier, cfg, tc)
		case actions.Forget():
			digest.Stats[model.StatForget]++
			handleForget(rc, riskTier, tc)
		}
	}

	finalizeFreshModules(freshModules, tc)
	analyzeDrift(input.DriftItems, planConfig, managedChanges, cfg, riskOverrides, digest, tc)
	analyzeOutputs(input.OutputItems, tc)
	analyzeChecks(input.Checks, tc)

	driftChanges = make([]*tfjson.ResourceChange, 0, len(input.DriftItems))
	for _, item := range input.DriftItems {
		driftChanges = append(driftChanges, item.RC)
	}
	return managedChanges, driftChanges
}

// BuildDetectContext constructs the read-mostly context passed to registered detectors.
func BuildDetectContext(
	managed []*tfjson.ResourceChange,
	drifts []*tfjson.ResourceChange,
	driftRedactions map[string]redact.Result,
	outputs []RedactedOutputItem,
	checks []tfjson.CheckResultStatic,
	planConfig *tfjson.Config,
	digest *model.Digest,
	cfg *config.Config,
	riskOverrides map[string]model.RiskTier,
	preExcluded map[string]struct{},
) *detector.DetectContext {
	outMap := make(map[string]*tfjson.Change, len(outputs))
	for _, item := range outputs {
		outMap[item.Name] = item.OC
	}
	explained := make(map[string]struct{}, len(preExcluded))
	for addr := range preExcluded {
		explained[addr] = struct{}{}
	}
	return &detector.DetectContext{
		Adapter:           model.AdapterTerraform,
		Digest:            digest,
		Config:            cfg,
		RiskTierOverrides: riskOverrides,
		Explained:         explained,
		AdapterData: &detectors.DetectData{
			Managed:         managed,
			Drift:           drifts,
			DriftRedactions: driftRedactions,
			Outputs:         outMap,
			Checks:          checks,
			Config:          planConfig,
		},
	}
}

func buildDriftRedactionMap(items []RedactedResourceItem) map[string]redact.Result {
	if len(items) == 0 {
		return nil
	}
	out := make(map[string]redact.Result, len(items))
	for _, item := range items {
		if item.RC != nil {
			out[item.RC.Address] = item.Red
		}
	}
	return out
}

// FinalizeDigest applies anomaly policy overrides, collapses repetitive low-risk resources,
// optionally applies an address prefix filter, refreshes HasChanges, populates the
// triggered anomaly glossary, and sorts digest slices deterministically.
func FinalizeDigest(
	digest *model.Digest,
	explained map[string]struct{},
	cfg *config.Config,
	filter string,
	reg *detector.Registry,
	hookGlossary map[string]model.AnomalyDescriptor,
) {
	if digest == nil {
		return
	}
	if cfg == nil {
		cfg = config.Default()
	}

	pipeline.ApplyAnomalyPolicy(digest, cfg)
	FinalizeChanges(digest, explained, cfg, filter)
	pipeline.PopulateTriggeredGlossary(digest, pipeline.BuildGlossaryCatalog(reg, hookGlossary))
	digest.Sort()
}

// FinalizeChanges performs Terraform-specific collapsing, address prefix filtering, and HasChanges calculation.
func FinalizeChanges(digest *model.Digest, explained map[string]struct{}, cfg *config.Config, filter string) {
	if digest == nil {
		return
	}
	if cfg == nil {
		cfg = config.Default()
	}
	tc := ensureTerraformChanges(digest)
	collapseRepetitiveResources(digest, tc, explained, cfg)
	if filter != "" {
		applyFilter(digest, tc, filter)
	}

	digest.HasChanges = digest.Stats[model.StatCreate]+
		digest.Stats[model.StatUpdate]+
		digest.Stats[model.StatReplace]+
		digest.Stats[model.StatDelete]+
		digest.Stats[model.StatForget]+
		digest.Stats[model.StatImport]+
		digest.Stats[model.StatMoved] > 0 ||
		len(tc.OutputChanges) > 0
}

func ensureTerraformChanges(d *model.Digest) *model.TerraformChanges {
	if d == nil {
		return nil
	}
	if d.Stats == nil {
		d.Stats = make(map[string]int)
	}
	if tc := model.TerraformChangesFromDigest(d); tc != nil {
		tc.EnsureSlices()
		return tc
	}
	tc := model.NewTerraformChanges()
	d.Changes = tc
	return tc
}

func handleUpdate(
	rc *tfjson.ResourceChange,
	red redact.Result,
	riskTier model.RiskTier,
	cfg *config.Config,
	verboseDiffs bool,
	tc *model.TerraformChanges,
) bool {
	diffRes := diff.Compute(rc.Change.Before, rc.Change.After, rc.Change.AfterUnknown, red, cfg.MaxDiffBytes, verboseDiffs)
	if len(diffRes.ChangedKeys) == 0 && diffRes.FormattingOnlyCount > 0 && !verboseDiffs {
		return false
	}

	entry := model.UpdateEntry{
		Address:       rc.Address,
		ModuleAddress: rc.ModuleAddress,
		Type:          rc.Type,
		RiskTier:      riskTier,
		ChangedKeys:   diffRes.ChangedKeys,
	}
	if riskTier != model.RiskTierStandard || verboseDiffs {
		entry.DiffTruncated = diffRes.DiffTruncated
		entry.Diff = diffRes.Diff
	}
	tc.Updates = append(tc.Updates, entry)
	return true
}

// ActionsToStrings converts terraform-json Actions into string action names.
func ActionsToStrings(actions tfjson.Actions) []string {
	out := make([]string, 0, len(actions))
	for _, a := range actions {
		out = append(out, string(a))
	}
	return out
}
