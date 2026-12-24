package model

import (
	"bytes"
	"encoding/json"
	"maps"
	"sort"
	"strings"
)

// Built-in Terraform anomaly code constants emitted by the Terraform adapter.
const (
	AnomalyCountIndexShift               = "TF_COUNT_INDEX_SHIFT"
	AnomalyIncompleteRepetitionMigration = "TF_INCOMPLETE_REPETITION_MIGRATION"
	AnomalyDestructiveStatefulChange     = "TF_DESTRUCTIVE_STATEFUL_CHANGE"
	AnomalyStandaloneNewResource         = "TF_STANDALONE_NEW_RESOURCE"
	AnomalyStandaloneResourceChange      = "TF_STANDALONE_RESOURCE_CHANGE"
	AnomalyPossibleMissingMovedBlock     = "TF_POSSIBLE_MISSING_MOVED_BLOCK"
	AnomalyMovedWithMutation             = "TF_MOVED_WITH_MUTATION"
	AnomalyUnknownReplaceTrigger         = "TF_UNKNOWN_REPLACE_TRIGGER"
	AnomalyOutOfBandDrift                = "TF_OUT_OF_BAND_DRIFT"
	AnomalyBreakingOutputChange          = "TF_BREAKING_OUTPUT_CHANGE"
	AnomalyFailedCheck                   = "TF_FAILED_CHECK"
)

// LegacyAnomalyCodes maps each built-in Terraform anomaly code to the
// unprefixed code it carried before the TF_ prefix was introduced. Policy
// resolution and SARIF deprecatedIds use it to keep old configs working.
var LegacyAnomalyCodes = map[string]string{
	AnomalyCountIndexShift:               "COUNT_INDEX_SHIFT",
	AnomalyIncompleteRepetitionMigration: "INCOMPLETE_REPETITION_MIGRATION",
	AnomalyDestructiveStatefulChange:     "DESTRUCTIVE_STATEFUL_CHANGE",
	AnomalyStandaloneNewResource:         "STANDALONE_NEW_RESOURCE",
	AnomalyStandaloneResourceChange:      "STANDALONE_RESOURCE_CHANGE",
	AnomalyPossibleMissingMovedBlock:     "POSSIBLE_MISSING_MOVED_BLOCK",
	AnomalyMovedWithMutation:             "MOVED_WITH_MUTATION",
	AnomalyUnknownReplaceTrigger:         "UNKNOWN_REPLACE_TRIGGER",
	AnomalyOutOfBandDrift:                "OUT_OF_BAND_DRIFT",
	AnomalyBreakingOutputChange:          "BREAKING_OUTPUT_CHANGE",
	AnomalyFailedCheck:                   "FAILED_CHECK",
}

// LegacyCodeFor returns the pre-TF_ code for a built-in Terraform anomaly code.
// The input is trimmed and upper-cased before lookup.
func LegacyCodeFor(code string) (string, bool) {
	legacy, ok := LegacyAnomalyCodes[strings.ToUpper(strings.TrimSpace(code))]
	return legacy, ok
}

// Terraform stat metric keys reported in Digest.Stats.
const (
	StatTotalEvaluated        = "total_evaluated"
	StatNoOpSkipped           = "no_op_skipped"
	StatFormattingOnlySkipped = "formatting_only_skipped"
	StatCreate                = "create"
	StatUpdate                = "update"
	StatReplace               = "replace"
	StatDelete                = "delete"
	StatForget                = "forget"
	StatImport                = "import"
	StatMoved                 = "moved"
	StatDrift                 = "drift"
)

// TerraformChanges holds classified Terraform/OpenTofu plan changes inside Digest.Changes.
type TerraformChanges struct {
	Creations     Creations           `json:"creations"`
	Destructions  Destructions        `json:"destructions"`
	Updates       []UpdateEntry       `json:"updates"`
	Moves         []MoveEntry         `json:"moves"`
	Drift         []DriftEntry        `json:"drift"`
	OutputChanges []OutputChangeEntry `json:"output_changes"`
	FailedChecks  []FailedCheckEntry  `json:"failed_checks"`
}

// NewTerraformChanges constructs an initialized TerraformChanges with empty non-nil slices.
func NewTerraformChanges() *TerraformChanges {
	return &TerraformChanges{
		Creations: Creations{
			FreshModules:            []FreshModule{},
			ExistingModuleAdditions: []ModuleAddition{},
			StandaloneRoot:          []StandaloneCreation{},
			Imports:                 []ImportEntry{},
		},
		Destructions: Destructions{
			Replacements: []ReplacementEntry{},
			PureRemovals: []RemovalEntry{},
			Forgets:      []ForgetEntry{},
		},
		Updates:       []UpdateEntry{},
		Moves:         []MoveEntry{},
		Drift:         []DriftEntry{},
		OutputChanges: []OutputChangeEntry{},
		FailedChecks:  []FailedCheckEntry{},
	}
}

// NewTerraformDigest constructs an initialized Digest configured for the Terraform adapter.
func NewTerraformDigest() *Digest {
	d := NewDigest(AdapterTerraform)
	d.Stats = map[string]int{
		StatTotalEvaluated:        0,
		StatNoOpSkipped:           0,
		StatFormattingOnlySkipped: 0,
		StatCreate:                0,
		StatUpdate:                0,
		StatReplace:               0,
		StatDelete:                0,
		StatForget:                0,
		StatImport:                0,
		StatMoved:                 0,
		StatDrift:                 0,
	}
	d.Changes = NewTerraformChanges()
	return d
}

// TerraformChangesFromDigest returns the typed *TerraformChanges payload from d.Changes, or nil if absent.
func TerraformChangesFromDigest(d *Digest) *TerraformChanges {
	if d == nil || d.Changes == nil {
		return nil
	}
	tc, _ := d.Changes.(*TerraformChanges)
	return tc
}

// EnsureSlices replaces nil slice fields on TerraformChanges with empty slices
// so JSON serialization deterministically emits [] instead of null.
func (tc *TerraformChanges) EnsureSlices() {
	if tc == nil {
		return
	}
	if tc.Creations.FreshModules == nil {
		tc.Creations.FreshModules = []FreshModule{}
	}
	if tc.Creations.ExistingModuleAdditions == nil {
		tc.Creations.ExistingModuleAdditions = []ModuleAddition{}
	}
	if tc.Creations.StandaloneRoot == nil {
		tc.Creations.StandaloneRoot = []StandaloneCreation{}
	}
	if tc.Creations.Imports == nil {
		tc.Creations.Imports = []ImportEntry{}
	}
	if tc.Destructions.Replacements == nil {
		tc.Destructions.Replacements = []ReplacementEntry{}
	}
	if tc.Destructions.PureRemovals == nil {
		tc.Destructions.PureRemovals = []RemovalEntry{}
	}
	if tc.Destructions.Forgets == nil {
		tc.Destructions.Forgets = []ForgetEntry{}
	}
	if tc.Updates == nil {
		tc.Updates = []UpdateEntry{}
	}
	if tc.Moves == nil {
		tc.Moves = []MoveEntry{}
	}
	if tc.Drift == nil {
		tc.Drift = []DriftEntry{}
	}
	if tc.OutputChanges == nil {
		tc.OutputChanges = []OutputChangeEntry{}
	}
	if tc.FailedChecks == nil {
		tc.FailedChecks = []FailedCheckEntry{}
	}
}

// Clone returns a deep copy of TerraformChanges.
func (tc *TerraformChanges) Clone() any {
	if tc == nil {
		return nil
	}
	cp := &TerraformChanges{
		Creations: Creations{
			FreshModules:            make([]FreshModule, len(tc.Creations.FreshModules)),
			ExistingModuleAdditions: make([]ModuleAddition, len(tc.Creations.ExistingModuleAdditions)),
			StandaloneRoot:          make([]StandaloneCreation, len(tc.Creations.StandaloneRoot)),
			Imports:                 make([]ImportEntry, len(tc.Creations.Imports)),
		},
		Destructions: Destructions{
			Replacements: make([]ReplacementEntry, len(tc.Destructions.Replacements)),
			PureRemovals: make([]RemovalEntry, len(tc.Destructions.PureRemovals)),
			Forgets:      append([]ForgetEntry{}, tc.Destructions.Forgets...),
		},
		Updates:       make([]UpdateEntry, len(tc.Updates)),
		Moves:         append([]MoveEntry{}, tc.Moves...),
		Drift:         make([]DriftEntry, len(tc.Drift)),
		OutputChanges: make([]OutputChangeEntry, len(tc.OutputChanges)),
		FailedChecks:  make([]FailedCheckEntry, len(tc.FailedChecks)),
	}

	for i, fm := range tc.Creations.FreshModules {
		fm.RiskTiers = append([]RiskTier{}, fm.RiskTiers...)
		cp.Creations.FreshModules[i] = fm
	}
	for i, ma := range tc.Creations.ExistingModuleAdditions {
		ma.SampleAddresses = append([]string{}, ma.SampleAddresses...)
		cp.Creations.ExistingModuleAdditions[i] = ma
	}
	copy(cp.Creations.StandaloneRoot, tc.Creations.StandaloneRoot)
	for i, imp := range tc.Creations.Imports {
		imp.Actions = append([]string{}, imp.Actions...)
		imp.ChangedKeys = append([]string{}, imp.ChangedKeys...)
		if imp.Diff != nil {
			imp.Diff = maps.Clone(imp.Diff)
		}
		cp.Creations.Imports[i] = imp
	}
	for i, rep := range tc.Destructions.Replacements {
		if rep.Diff != nil {
			rep.Diff = maps.Clone(rep.Diff)
		}
		cp.Destructions.Replacements[i] = rep
	}
	for i, rem := range tc.Destructions.PureRemovals {
		rem.SampleAddresses = append([]string{}, rem.SampleAddresses...)
		cp.Destructions.PureRemovals[i] = rem
	}
	for i, u := range tc.Updates {
		u.ChangedKeys = append([]string{}, u.ChangedKeys...)
		u.SampleAddresses = append([]string{}, u.SampleAddresses...)
		if u.Diff != nil {
			u.Diff = maps.Clone(u.Diff)
		}
		cp.Updates[i] = u
	}
	for i, dr := range tc.Drift {
		dr.Actions = append([]string{}, dr.Actions...)
		dr.ChangedKeys = append([]string{}, dr.ChangedKeys...)
		cp.Drift[i] = dr
	}
	for i, oc := range tc.OutputChanges {
		oc.Actions = append([]string{}, oc.Actions...)
		cp.OutputChanges[i] = oc
	}
	for i, fc := range tc.FailedChecks {
		fc.Messages = append([]string{}, fc.Messages...)
		cp.FailedChecks[i] = fc
	}

	return cp
}

// Sort deterministically orders every slice in TerraformChanges by risk tier descending then address ascending.
func (tc *TerraformChanges) Sort() {
	if tc == nil {
		return
	}

	for idx := range tc.Creations.FreshModules {
		sortRiskTiersDesc(tc.Creations.FreshModules[idx].RiskTiers)
	}
	sort.Slice(tc.Creations.FreshModules, func(i, j int) bool {
		ri := maxRiskTierRank(tc.Creations.FreshModules[i].RiskTiers)
		rj := maxRiskTierRank(tc.Creations.FreshModules[j].RiskTiers)
		if ri != rj {
			return ri > rj
		}
		return tc.Creations.FreshModules[i].ModuleAddress < tc.Creations.FreshModules[j].ModuleAddress
	})

	sort.Slice(tc.Creations.ExistingModuleAdditions, func(i, j int) bool {
		ri, rj := RiskTierRank(tc.Creations.ExistingModuleAdditions[i].RiskTier), RiskTierRank(tc.Creations.ExistingModuleAdditions[j].RiskTier)
		if ri != rj {
			return ri > rj
		}
		ai, aj := tc.Creations.ExistingModuleAdditions[i].Address, tc.Creations.ExistingModuleAdditions[j].Address
		if ai != aj {
			return ai < aj
		}
		return tc.Creations.ExistingModuleAdditions[i].ModuleAddress < tc.Creations.ExistingModuleAdditions[j].ModuleAddress
	})

	sort.Slice(tc.Creations.StandaloneRoot, func(i, j int) bool {
		ri, rj := RiskTierRank(tc.Creations.StandaloneRoot[i].RiskTier), RiskTierRank(tc.Creations.StandaloneRoot[j].RiskTier)
		if ri != rj {
			return ri > rj
		}
		return tc.Creations.StandaloneRoot[i].Address < tc.Creations.StandaloneRoot[j].Address
	})

	sort.Slice(tc.Creations.Imports, func(i, j int) bool {
		ri, rj := RiskTierRank(tc.Creations.Imports[i].RiskTier), RiskTierRank(tc.Creations.Imports[j].RiskTier)
		if ri != rj {
			return ri > rj
		}
		return tc.Creations.Imports[i].Address < tc.Creations.Imports[j].Address
	})

	sort.Slice(tc.Destructions.Replacements, func(i, j int) bool {
		ri, rj := RiskTierRank(tc.Destructions.Replacements[i].RiskTier), RiskTierRank(tc.Destructions.Replacements[j].RiskTier)
		if ri != rj {
			return ri > rj
		}
		return tc.Destructions.Replacements[i].Address < tc.Destructions.Replacements[j].Address
	})

	sort.Slice(tc.Destructions.PureRemovals, func(i, j int) bool {
		ri, rj := RiskTierRank(tc.Destructions.PureRemovals[i].RiskTier), RiskTierRank(tc.Destructions.PureRemovals[j].RiskTier)
		if ri != rj {
			return ri > rj
		}
		return tc.Destructions.PureRemovals[i].Address < tc.Destructions.PureRemovals[j].Address
	})

	sort.Slice(tc.Destructions.Forgets, func(i, j int) bool {
		ri, rj := RiskTierRank(tc.Destructions.Forgets[i].RiskTier), RiskTierRank(tc.Destructions.Forgets[j].RiskTier)
		if ri != rj {
			return ri > rj
		}
		return tc.Destructions.Forgets[i].Address < tc.Destructions.Forgets[j].Address
	})

	sort.Slice(tc.Updates, func(i, j int) bool {
		ri, rj := RiskTierRank(tc.Updates[i].RiskTier), RiskTierRank(tc.Updates[j].RiskTier)
		if ri != rj {
			return ri > rj
		}
		return tc.Updates[i].Address < tc.Updates[j].Address
	})

	sort.Slice(tc.Moves, func(i, j int) bool {
		if tc.Moves[i].Address != tc.Moves[j].Address {
			return tc.Moves[i].Address < tc.Moves[j].Address
		}
		return tc.Moves[i].PreviousAddress < tc.Moves[j].PreviousAddress
	})

	sort.Slice(tc.Drift, func(i, j int) bool {
		ri, rj := RiskTierRank(tc.Drift[i].RiskTier), RiskTierRank(tc.Drift[j].RiskTier)
		if ri != rj {
			return ri > rj
		}
		return tc.Drift[i].Address < tc.Drift[j].Address
	})

	sort.Slice(tc.OutputChanges, func(i, j int) bool {
		return tc.OutputChanges[i].Name < tc.OutputChanges[j].Name
	})

	sort.Slice(tc.FailedChecks, func(i, j int) bool {
		if tc.FailedChecks[i].Address != tc.FailedChecks[j].Address {
			return tc.FailedChecks[i].Address < tc.FailedChecks[j].Address
		}
		return tc.FailedChecks[i].Status < tc.FailedChecks[j].Status
	})
}

func sortRiskTiersDesc(tiers []RiskTier) {
	sort.Slice(tiers, func(i, j int) bool {
		ri, rj := RiskTierRank(tiers[i]), RiskTierRank(tiers[j])
		if ri != rj {
			return ri > rj
		}
		return tiers[i] < tiers[j]
	})
}

func maxRiskTierRank(tiers []RiskTier) int {
	best := 0
	for _, t := range tiers {
		if r := RiskTierRank(t); r > best {
			best = r
		}
	}
	return best
}

// Creations groups newly introduced resources and imports.
type Creations struct {
	FreshModules            []FreshModule        `json:"fresh_modules"`
	ExistingModuleAdditions []ModuleAddition     `json:"existing_module_additions"`
	StandaloneRoot          []StandaloneCreation `json:"standalone_root"`
	Imports                 []ImportEntry        `json:"imports"`
}

// FreshModule aggregates a newly introduced module address absent from prior_state.
type FreshModule struct {
	ModuleAddress     string     `json:"module_address"`
	Source            string     `json:"source"`
	VersionConstraint string     `json:"version_constraint"`
	ResourceCount     int        `json:"resource_count"`
	RiskTiers         []RiskTier `json:"risk_tiers"`
}

// ModuleAddition represents a resource added to a module already present in prior_state.
type ModuleAddition struct {
	Collapsed       bool           `json:"collapsed,omitempty"`
	Address         string         `json:"address,omitempty"`
	ModuleAddress   string         `json:"module_address"`
	Type            string         `json:"type"`
	RiskTier        RiskTier       `json:"risk_tier"`
	KeyAttributes   map[string]any `json:"key_attributes,omitempty"`
	Count           int            `json:"count,omitempty"`
	SampleAddresses []string       `json:"sample_addresses,omitempty"`
}

// StandaloneCreation represents a resource created directly in the root module.
type StandaloneCreation struct {
	Address       string         `json:"address"`
	Type          string         `json:"type"`
	RiskTier      RiskTier       `json:"risk_tier"`
	KeyAttributes map[string]any `json:"key_attributes,omitempty"`
}

// ImportEntry represents a resource with change.importing metadata.
type ImportEntry struct {
	Address       string              `json:"address"`
	ModuleAddress string              `json:"module_address"`
	Type          string              `json:"type"`
	RiskTier      RiskTier            `json:"risk_tier"`
	ImportID      string              `json:"import_id"`
	Actions       []string            `json:"actions"`
	ChangedKeys   []string            `json:"changed_keys,omitempty"`
	DiffTruncated bool                `json:"diff_truncated,omitempty"`
	Diff          map[string]AttrDiff `json:"diff,omitempty"`
}

// Destructions groups replacements, pure deletions, and state forgets.
type Destructions struct {
	Replacements []ReplacementEntry `json:"replacements"`
	PureRemovals []RemovalEntry     `json:"pure_removals"`
	Forgets      []ForgetEntry      `json:"forgets"`
}

// ReplacementEntry represents a destroy+create or create+delete replacement.
type ReplacementEntry struct {
	Address               string              `json:"address"`
	ModuleAddress         string              `json:"module_address"`
	Type                  string              `json:"type"`
	Order                 string              `json:"order"`
	ActionReason          string              `json:"action_reason"`
	ReplacePaths          [][]any             `json:"replace_paths"`
	UnknownReplaceTrigger bool                `json:"unknown_replace_trigger"`
	RiskTier              RiskTier            `json:"risk_tier"`
	Note                  string              `json:"note,omitempty"`
	DiffTruncated         bool                `json:"diff_truncated"`
	Diff                  map[string]AttrDiff `json:"diff"`
}

// RemovalEntry represents a pure delete operation.
type RemovalEntry struct {
	Collapsed       bool           `json:"collapsed,omitempty"`
	Address         string         `json:"address,omitempty"`
	ModuleAddress   string         `json:"module_address"`
	Type            string         `json:"type"`
	ActionReason    string         `json:"action_reason,omitempty"`
	RiskTier        RiskTier       `json:"risk_tier"`
	KeyAttributes   map[string]any `json:"key_attributes,omitempty"`
	Count           int            `json:"count,omitempty"`
	SampleAddresses []string       `json:"sample_addresses,omitempty"`
}

// ForgetEntry represents a state forget operation (removed block).
type ForgetEntry struct {
	Address       string   `json:"address"`
	ModuleAddress string   `json:"module_address"`
	Type          string   `json:"type"`
	RiskTier      RiskTier `json:"risk_tier"`
	Note          string   `json:"note"`
}

// UpdateEntry represents an in-place resource update.
type UpdateEntry struct {
	Collapsed       bool                `json:"collapsed,omitempty"`
	Address         string              `json:"address,omitempty"`
	ModuleAddress   string              `json:"module_address"`
	Type            string              `json:"type"`
	RiskTier        RiskTier            `json:"risk_tier"`
	ChangedKeys     []string            `json:"changed_keys,omitempty"`
	DiffTruncated   bool                `json:"diff_truncated,omitempty"`
	Diff            map[string]AttrDiff `json:"diff,omitempty"`
	Count           int                 `json:"count,omitempty"`
	SampleAddresses []string            `json:"sample_addresses,omitempty"`
}

// JSONDiff represents a structural diff for embedded JSON string attributes.
type JSONDiff struct {
	Added    []JSONDiffEntry `json:"added,omitempty"`
	Removed  []JSONDiffEntry `json:"removed,omitempty"`
	Modified []JSONDiffEntry `json:"modified,omitempty"`
}

// JSONDiffEntry represents one structural addition, removal, or modification
// inside an embedded JSON document.
type JSONDiffEntry struct {
	Path     string `json:"path"`
	Value    any    `json:"-"`
	Before   any    `json:"-"`
	After    any    `json:"-"`
	IsChange bool   `json:"-"`
}

// MarshalJSON deterministically encodes JSONDiffEntry without dropping explicit null values.
func (e JSONDiffEntry) MarshalJSON() ([]byte, error) {
	var buf bytes.Buffer
	buf.WriteByte('{')
	pb, err := json.Marshal(e.Path)
	if err != nil {
		return nil, err
	}
	buf.WriteString(`"path":`)
	buf.Write(pb)

	if e.IsChange {
		bb, err := json.Marshal(e.Before)
		if err != nil {
			return nil, err
		}
		ab, err := json.Marshal(e.After)
		if err != nil {
			return nil, err
		}
		buf.WriteString(`,"before":`)
		buf.Write(bb)
		buf.WriteString(`,"after":`)
		buf.Write(ab)
	} else {
		vb, err := json.Marshal(e.Value)
		if err != nil {
			return nil, err
		}
		buf.WriteString(`,"value":`)
		buf.Write(vb)
	}

	buf.WriteByte('}')
	return buf.Bytes(), nil
}

// UnmarshalJSON decodes JSONDiffEntry cleanly so digests round-trip through hooks.
func (e *JSONDiffEntry) UnmarshalJSON(data []byte) error {
	var raw struct {
		Path   string `json:"path"`
		Value  any    `json:"value"`
		Before any    `json:"before"`
		After  any    `json:"after"`
	}
	var keys map[string]json.RawMessage
	if err := json.Unmarshal(data, &keys); err != nil {
		return err
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	e.Path = raw.Path
	e.Value = raw.Value
	e.Before = raw.Before
	e.After = raw.After
	_, hasBefore := keys["before"]
	_, hasAfter := keys["after"]
	e.IsChange = hasBefore || hasAfter
	return nil
}

// AttrDiff represents a single attribute change, handling unknown, redacted, and JSON fields.
type AttrDiff struct {
	Before       any
	After        any
	AfterUnknown bool
	Redacted     bool
	ValueChanged *bool
	JSONDiff     *JSONDiff
}

// UnmarshalJSON decodes AttrDiff losslessly (including redacted value_changed: null)
// so digests round-trip cleanly through pipeline hooks.
func (d *AttrDiff) UnmarshalJSON(data []byte) error {
	var raw struct {
		Before       any       `json:"before"`
		After        any       `json:"after"`
		AfterUnknown bool      `json:"after_unknown"`
		ValueChanged *bool     `json:"value_changed"`
		JSONDiff     *JSONDiff `json:"json_diff"`
	}
	var keys map[string]json.RawMessage
	if err := json.Unmarshal(data, &keys); err != nil {
		return err
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	d.Before = raw.Before
	d.After = raw.After
	d.AfterUnknown = raw.AfterUnknown
	d.ValueChanged = raw.ValueChanged
	d.JSONDiff = raw.JSONDiff
	_, hasVC := keys["value_changed"]
	d.Redacted = hasVC
	return nil
}

// MarshalJSON deterministically encodes AttrDiff, preserving value_changed: null
// for redacted unknown values and omitting after when after_unknown is true.
func (d AttrDiff) MarshalJSON() ([]byte, error) {
	if d.JSONDiff != nil {
		return json.Marshal(struct {
			JSONDiff *JSONDiff `json:"json_diff"`
		}{
			JSONDiff: d.JSONDiff,
		})
	}

	var buf bytes.Buffer
	buf.WriteByte('{')
	first := true
	writeField := func(key string, val any) error {
		if !first {
			buf.WriteByte(',')
		}
		first = false
		kb, err := json.Marshal(key)
		if err != nil {
			return err
		}
		vb, err := json.Marshal(val)
		if err != nil {
			return err
		}
		buf.Write(kb)
		buf.WriteByte(':')
		buf.Write(vb)
		return nil
	}

	if err := writeField("before", d.Before); err != nil {
		return nil, err
	}
	if !d.AfterUnknown || d.After != nil {
		if !d.AfterUnknown {
			if err := writeField("after", d.After); err != nil {
				return nil, err
			}
		} else if !d.Redacted {
			if err := writeField("after", d.After); err != nil {
				return nil, err
			}
		}
	}
	if d.AfterUnknown {
		if err := writeField("after_unknown", true); err != nil {
			return nil, err
		}
	}
	if d.Redacted {
		if d.AfterUnknown {
			if err := writeField("value_changed", nil); err != nil {
				return nil, err
			}
		} else if d.ValueChanged != nil {
			if err := writeField("value_changed", *d.ValueChanged); err != nil {
				return nil, err
			}
		}
	}

	buf.WriteByte('}')
	return buf.Bytes(), nil
}

// MoveEntry represents a resource with a previous_address (moved block).
type MoveEntry struct {
	PreviousAddress string `json:"previous_address"`
	Address         string `json:"address"`
	HasMutation     bool   `json:"has_mutation"`
}

// DriftEntry represents a drifted resource from plan.resource_drift.
type DriftEntry struct {
	Address     string   `json:"address"`
	RiskTier    RiskTier `json:"risk_tier"`
	Actions     []string `json:"actions"`
	ChangedKeys []string `json:"changed_keys"`
}

// OutputChangeEntry represents a non-no-op output change in plan.output_changes.
type OutputChangeEntry struct {
	Name         string   `json:"name"`
	Actions      []string `json:"actions"`
	Sensitive    bool     `json:"sensitive"`
	AfterUnknown bool     `json:"after_unknown,omitempty"`
	ValueChanged *bool    `json:"value_changed,omitempty"`
}

// MarshalJSON encodes OutputChangeEntry cleanly, emitting value_changed: null for
// sensitive outputs whose after value is unknown.
func (o OutputChangeEntry) MarshalJSON() ([]byte, error) {
	type base struct {
		Name         string   `json:"name"`
		Actions      []string `json:"actions"`
		Sensitive    bool     `json:"sensitive"`
		AfterUnknown bool     `json:"after_unknown,omitempty"`
	}
	if !o.Sensitive {
		return json.Marshal(base{
			Name:         o.Name,
			Actions:      o.Actions,
			Sensitive:    o.Sensitive,
			AfterUnknown: o.AfterUnknown,
		})
	}

	var buf bytes.Buffer
	b, err := json.Marshal(base{
		Name:         o.Name,
		Actions:      o.Actions,
		Sensitive:    o.Sensitive,
		AfterUnknown: o.AfterUnknown,
	})
	if err != nil {
		return nil, err
	}
	if len(b) >= 2 && b[len(b)-1] == '}' {
		buf.Write(b[:len(b)-1])
		if o.AfterUnknown {
			buf.WriteString(`,"value_changed":null}`)
			return buf.Bytes(), nil
		}
		if o.ValueChanged != nil {
			vcBytes, err := json.Marshal(*o.ValueChanged)
			if err != nil {
				return nil, err
			}
			buf.WriteString(`,"value_changed":`)
			buf.Write(vcBytes)
			buf.WriteByte('}')
			return buf.Bytes(), nil
		}
		buf.WriteByte('}')
		return buf.Bytes(), nil
	}
	return b, nil
}

// FailedCheckEntry records a failed or errored check result from plan.checks.
type FailedCheckEntry struct {
	Address  string   `json:"address"`
	Status   string   `json:"status"`
	Messages []string `json:"messages"`
}
