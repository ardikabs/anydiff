package model

import (
	"encoding/json"
	"strings"
	"testing"
)

func boolPtr(v bool) *bool { return &v }

func TestTerraformConstructorsAndHelpers(t *testing.T) {
	d := NewTerraformDigest()
	if d.Adapter != AdapterTerraform {
		t.Fatalf("Adapter = %q, want %q", d.Adapter, AdapterTerraform)
	}
	if _, ok := d.Stats[StatTotalEvaluated]; !ok {
		t.Fatalf("expected initialized stats map, got %v", d.Stats)
	}
	tc := TerraformChangesFromDigest(d)
	if tc == nil {
		t.Fatal("expected non-nil *TerraformChanges")
	}

	if TerraformChangesFromDigest(nil) != nil {
		t.Error("expected nil for nil Digest")
	}
	if TerraformChangesFromDigest(&Digest{}) != nil {
		t.Error("expected nil for Digest with nil Changes")
	}
	if TerraformChangesFromDigest(&Digest{Changes: NewRepoChanges()}) != nil {
		t.Error("expected nil for wrong Changes type")
	}

	var nilTC *TerraformChanges
	nilTC.EnsureSlices()

	empty := &TerraformChanges{}
	empty.EnsureSlices()
	if empty.Creations.FreshModules == nil ||
		empty.Creations.ExistingModuleAdditions == nil ||
		empty.Creations.StandaloneRoot == nil ||
		empty.Creations.Imports == nil ||
		empty.Destructions.Replacements == nil ||
		empty.Destructions.PureRemovals == nil ||
		empty.Destructions.Forgets == nil ||
		empty.Updates == nil ||
		empty.Moves == nil ||
		empty.Drift == nil ||
		empty.OutputChanges == nil ||
		empty.FailedChecks == nil {
		t.Fatal("expected EnsureSlices to initialize all slices")
	}
}

func TestTerraformChangesClone(t *testing.T) {
	var nilTC *TerraformChanges
	if nilTC.Clone() != nil {
		t.Fatal("expected nil clone for nil TerraformChanges")
	}

	orig := &TerraformChanges{
		Creations: Creations{
			FreshModules:            []FreshModule{{ModuleAddress: "module.a", RiskTiers: []RiskTier{RiskTierStateful}}},
			ExistingModuleAdditions: []ModuleAddition{{ModuleAddress: "module.b", SampleAddresses: []string{"module.b.r[0]"}}},
			StandaloneRoot:          []StandaloneCreation{{Address: "aws_s3_bucket.b"}},
			Imports: []ImportEntry{{
				Address:     "aws_iam_role.r",
				Actions:     []string{"no-op"},
				ChangedKeys: []string{"tags"},
				Diff:        map[string]AttrDiff{"tags": {Before: "a", After: "b"}},
			}},
		},
		Destructions: Destructions{
			Replacements: []ReplacementEntry{{
				Address: "aws_db_instance.db",
				Diff:    map[string]AttrDiff{"engine": {Before: "14", After: "15"}},
			}},
			PureRemovals: []RemovalEntry{{Address: "aws_sqs_queue.q", SampleAddresses: []string{"aws_sqs_queue.q[0]"}}},
			Forgets:      []ForgetEntry{{Address: "aws_s3_bucket.old"}},
		},
		Updates: []UpdateEntry{{
			Address:         "aws_instance.app",
			ChangedKeys:     []string{"ami"},
			SampleAddresses: []string{"aws_instance.app[0]"},
			Diff:            map[string]AttrDiff{"ami": {Before: "ami-1", After: "ami-2"}},
		}},
		Moves:         []MoveEntry{{PreviousAddress: "a", Address: "b"}},
		Drift:         []DriftEntry{{Address: "aws_sg.s", Actions: []string{"update"}, ChangedKeys: []string{"ingress"}}},
		OutputChanges: []OutputChangeEntry{{Name: "out", Actions: []string{"update"}}},
		FailedChecks:  []FailedCheckEntry{{Address: "check.c", Status: "fail", Messages: []string{"boom"}}},
	}

	cloned, ok := orig.Clone().(*TerraformChanges)
	if !ok || cloned == nil {
		t.Fatalf("expected *TerraformChanges clone, got %T", orig.Clone())
	}

	// Mutate every cloned slice/map and ensure orig is unchanged.
	cloned.Creations.FreshModules[0].RiskTiers[0] = RiskTierStandard
	cloned.Creations.ExistingModuleAdditions[0].SampleAddresses[0] = "mutated"
	cloned.Creations.StandaloneRoot[0].Address = "mutated"
	cloned.Creations.Imports[0].Actions[0] = "mutated"
	cloned.Creations.Imports[0].ChangedKeys[0] = "mutated"
	cloned.Creations.Imports[0].Diff["tags"] = AttrDiff{Before: "x", After: "y"}
	cloned.Destructions.Replacements[0].Diff["engine"] = AttrDiff{Before: "x", After: "y"}
	cloned.Destructions.PureRemovals[0].SampleAddresses[0] = "mutated"
	cloned.Destructions.Forgets[0].Address = "mutated"
	cloned.Updates[0].ChangedKeys[0] = "mutated"
	cloned.Updates[0].SampleAddresses[0] = "mutated"
	cloned.Updates[0].Diff["ami"] = AttrDiff{Before: "x", After: "y"}
	cloned.Moves[0].Address = "mutated"
	cloned.Drift[0].Actions[0] = "mutated"
	cloned.Drift[0].ChangedKeys[0] = "mutated"
	cloned.OutputChanges[0].Actions[0] = "mutated"
	cloned.FailedChecks[0].Messages[0] = "mutated"

	if orig.Creations.FreshModules[0].RiskTiers[0] != RiskTierStateful ||
		orig.Creations.ExistingModuleAdditions[0].SampleAddresses[0] != "module.b.r[0]" ||
		orig.Creations.StandaloneRoot[0].Address != "aws_s3_bucket.b" ||
		orig.Creations.Imports[0].Actions[0] != "no-op" ||
		orig.Creations.Imports[0].ChangedKeys[0] != "tags" ||
		orig.Creations.Imports[0].Diff["tags"].After != "b" ||
		orig.Destructions.Replacements[0].Diff["engine"].After != "15" ||
		orig.Destructions.PureRemovals[0].SampleAddresses[0] != "aws_sqs_queue.q[0]" ||
		orig.Destructions.Forgets[0].Address != "aws_s3_bucket.old" ||
		orig.Updates[0].ChangedKeys[0] != "ami" ||
		orig.Updates[0].SampleAddresses[0] != "aws_instance.app[0]" ||
		orig.Updates[0].Diff["ami"].After != "ami-2" ||
		orig.Moves[0].Address != "b" ||
		orig.Drift[0].Actions[0] != "update" ||
		orig.Drift[0].ChangedKeys[0] != "ingress" ||
		orig.OutputChanges[0].Actions[0] != "update" ||
		orig.FailedChecks[0].Messages[0] != "boom" {
		t.Fatal("mutating cloned TerraformChanges affected original")
	}
}

func TestTerraformChangesSort(t *testing.T) {
	var nilTC *TerraformChanges
	nilTC.Sort()

	tc := &TerraformChanges{
		Creations: Creations{
			FreshModules: []FreshModule{
				{ModuleAddress: "module.b", RiskTiers: []RiskTier{RiskTierStandard, RiskTier("Z"), RiskTier("A")}},
				{ModuleAddress: "module.a", RiskTiers: []RiskTier{RiskTierStandard, RiskTierStateful}},
				{ModuleAddress: "module.c", RiskTiers: []RiskTier{RiskTierStateful}},
				{ModuleAddress: "module.empty", RiskTiers: nil},
			},
			ExistingModuleAdditions: []ModuleAddition{
				{Address: "", ModuleAddress: "module.z", RiskTier: RiskTierStandard},
				{Address: "", ModuleAddress: "module.a", RiskTier: RiskTierStandard},
				{Address: "b", ModuleAddress: "module.m", RiskTier: RiskTierSecurity},
				{Address: "a", ModuleAddress: "module.m", RiskTier: RiskTierSecurity},
			},
			StandaloneRoot: []StandaloneCreation{
				{Address: "b", RiskTier: RiskTierStandard},
				{Address: "a", RiskTier: RiskTierStandard},
				{Address: "z", RiskTier: RiskTierStateful},
			},
			Imports: []ImportEntry{
				{Address: "b", RiskTier: RiskTierNetwork},
				{Address: "a", RiskTier: RiskTierNetwork},
				{Address: "z", RiskTier: RiskTierSecurity},
			},
		},
		Destructions: Destructions{
			Replacements: []ReplacementEntry{
				{Address: "b", RiskTier: RiskTierNetwork},
				{Address: "a", RiskTier: RiskTierNetwork},
				{Address: "z", RiskTier: RiskTierStateful},
			},
			PureRemovals: []RemovalEntry{
				{Address: "b", RiskTier: RiskTierStandard},
				{Address: "a", RiskTier: RiskTierStandard},
				{Address: "z", RiskTier: RiskTierSecurity},
			},
			Forgets: []ForgetEntry{
				{Address: "b", RiskTier: RiskTierStandard},
				{Address: "a", RiskTier: RiskTierStandard},
				{Address: "z", RiskTier: RiskTierStateful},
			},
		},
		Updates: []UpdateEntry{
			{Address: "b", RiskTier: RiskTierStandard},
			{Address: "a", RiskTier: RiskTierStandard},
			{Address: "z", RiskTier: RiskTierSecurity},
		},
		Moves: []MoveEntry{
			{Address: "b", PreviousAddress: "p1"},
			{Address: "a", PreviousAddress: "p2"},
			{Address: "a", PreviousAddress: "p1"},
		},
		Drift: []DriftEntry{
			{Address: "b", RiskTier: RiskTierNetwork},
			{Address: "a", RiskTier: RiskTierNetwork},
			{Address: "z", RiskTier: RiskTierStateful},
		},
		OutputChanges: []OutputChangeEntry{
			{Name: "z_out"},
			{Name: "a_out"},
		},
		FailedChecks: []FailedCheckEntry{
			{Address: "check.b", Status: "fail"},
			{Address: "check.a", Status: "fail"},
			{Address: "check.a", Status: "error"},
		},
	}

	tc.Sort()

	if tc.Creations.FreshModules[0].ModuleAddress != "module.a" ||
		tc.Creations.FreshModules[1].ModuleAddress != "module.c" ||
		tc.Creations.FreshModules[2].ModuleAddress != "module.b" ||
		tc.Creations.FreshModules[3].ModuleAddress != "module.empty" {
		t.Errorf("unexpected FreshModules order: %+v", tc.Creations.FreshModules)
	}
	if tc.Creations.FreshModules[0].RiskTiers[0] != RiskTierStateful {
		t.Errorf("expected RiskTiers sorted descending, got %v", tc.Creations.FreshModules[0].RiskTiers)
	}
	if tc.Creations.FreshModules[2].RiskTiers[1] != RiskTier("A") || tc.Creations.FreshModules[2].RiskTiers[2] != RiskTier("Z") {
		t.Errorf("expected tie-breaker alphabetical on unknown RiskTiers, got %v", tc.Creations.FreshModules[2].RiskTiers)
	}
	if tc.Creations.ExistingModuleAdditions[0].Address != "a" ||
		tc.Creations.ExistingModuleAdditions[1].Address != "b" ||
		tc.Creations.ExistingModuleAdditions[2].ModuleAddress != "module.a" ||
		tc.Creations.ExistingModuleAdditions[3].ModuleAddress != "module.z" {
		t.Errorf("unexpected ExistingModuleAdditions order: %+v", tc.Creations.ExistingModuleAdditions)
	}
	if tc.Creations.StandaloneRoot[0].Address != "z" || tc.Creations.StandaloneRoot[1].Address != "a" {
		t.Errorf("unexpected StandaloneRoot order: %+v", tc.Creations.StandaloneRoot)
	}
	if tc.Creations.Imports[0].Address != "z" || tc.Creations.Imports[1].Address != "a" {
		t.Errorf("unexpected Imports order: %+v", tc.Creations.Imports)
	}
	if tc.Destructions.Replacements[0].Address != "z" || tc.Destructions.Replacements[1].Address != "a" {
		t.Errorf("unexpected Replacements order: %+v", tc.Destructions.Replacements)
	}
	if tc.Destructions.PureRemovals[0].Address != "z" || tc.Destructions.PureRemovals[1].Address != "a" {
		t.Errorf("unexpected PureRemovals order: %+v", tc.Destructions.PureRemovals)
	}
	if tc.Destructions.Forgets[0].Address != "z" || tc.Destructions.Forgets[1].Address != "a" {
		t.Errorf("unexpected Forgets order: %+v", tc.Destructions.Forgets)
	}
	if tc.Updates[0].Address != "z" || tc.Updates[1].Address != "a" {
		t.Errorf("unexpected Updates order: %+v", tc.Updates)
	}
	if tc.Moves[0].Address != "a" || tc.Moves[0].PreviousAddress != "p1" || tc.Moves[1].PreviousAddress != "p2" {
		t.Errorf("unexpected Moves order: %+v", tc.Moves)
	}
	if tc.Drift[0].Address != "z" || tc.Drift[1].Address != "a" {
		t.Errorf("unexpected Drift order: %+v", tc.Drift)
	}
	if tc.OutputChanges[0].Name != "a_out" {
		t.Errorf("unexpected OutputChanges order: %+v", tc.OutputChanges)
	}
	if tc.FailedChecks[0].Address != "check.a" || tc.FailedChecks[0].Status != "error" || tc.FailedChecks[1].Status != "fail" {
		t.Errorf("unexpected FailedChecks order: %+v", tc.FailedChecks)
	}
}

func TestJSONDiffEntryMarshalUnmarshal(t *testing.T) {
	t.Run("value entry including explicit null", func(t *testing.T) {
		e := JSONDiffEntry{Path: "a.b", Value: nil}
		b, err := json.Marshal(e)
		if err != nil {
			t.Fatalf("Marshal failed: %v", err)
		}
		if string(b) != `{"path":"a.b","value":null}` {
			t.Fatalf("got %s, want explicit null value", string(b))
		}
		var round JSONDiffEntry
		if err := json.Unmarshal(b, &round); err != nil {
			t.Fatalf("Unmarshal failed: %v", err)
		}
		if round.Path != "a.b" || round.IsChange || round.Value != nil {
			t.Fatalf("unexpected round-trip entry: %+v", round)
		}
	})

	t.Run("change entry round-trip", func(t *testing.T) {
		e := JSONDiffEntry{Path: "Statement[0].Resource", Before: nil, After: "*", IsChange: true}
		b, err := json.Marshal(e)
		if err != nil {
			t.Fatalf("Marshal failed: %v", err)
		}
		if string(b) != `{"path":"Statement[0].Resource","before":null,"after":"*"}` {
			t.Fatalf("got %s", string(b))
		}
		var round JSONDiffEntry
		if err := json.Unmarshal(b, &round); err != nil {
			t.Fatalf("Unmarshal failed: %v", err)
		}
		if !round.IsChange || round.Before != nil || round.After != "*" {
			t.Fatalf("unexpected round-trip change entry: %+v", round)
		}
	})

	t.Run("marshal and unmarshal error paths", func(t *testing.T) {
		badVal := make(chan int)
		if _, err := (JSONDiffEntry{Path: "p", Value: badVal}).MarshalJSON(); err == nil {
			t.Error("expected error marshaling bad Value")
		}
		if _, err := (JSONDiffEntry{Path: "p", Before: badVal, IsChange: true}).MarshalJSON(); err == nil {
			t.Error("expected error marshaling bad Before")
		}
		if _, err := (JSONDiffEntry{Path: "p", After: badVal, IsChange: true}).MarshalJSON(); err == nil {
			t.Error("expected error marshaling bad After")
		}

		var e JSONDiffEntry
		if err := e.UnmarshalJSON([]byte(`not-json`)); err == nil {
			t.Error("expected error unmarshaling invalid JSON")
		}
		if err := e.UnmarshalJSON([]byte(`{"path":123}`)); err == nil {
			t.Error("expected error unmarshaling wrong path type")
		}
	})
}

func TestAttrDiffMarshalUnmarshal(t *testing.T) {
	tests := []struct {
		name         string
		in           AttrDiff
		wantJSON     string
		wantRedacted bool
	}{
		{
			name:     "json diff",
			in:       AttrDiff{JSONDiff: &JSONDiff{Added: []JSONDiffEntry{{Path: "k", Value: "v"}}}},
			wantJSON: `{"json_diff":{"added":[{"path":"k","value":"v"}]}}`,
		},
		{
			name:     "simple before and after",
			in:       AttrDiff{Before: "old", After: "new"},
			wantJSON: `{"before":"old","after":"new"}`,
		},
		{
			name:     "after unknown with nil after omits after",
			in:       AttrDiff{Before: "old", AfterUnknown: true},
			wantJSON: `{"before":"old","after_unknown":true}`,
		},
		{
			name:     "after unknown non-redacted with partial after keeps after",
			in:       AttrDiff{Before: "old", After: "partial", AfterUnknown: true},
			wantJSON: `{"before":"old","after":"partial","after_unknown":true}`,
		},
		{
			name:         "redacted after unknown emits value_changed null and omits after",
			in:           AttrDiff{Before: "[REDACTED]", After: "[REDACTED]", AfterUnknown: true, Redacted: true},
			wantJSON:     `{"before":"[REDACTED]","after_unknown":true,"value_changed":null}`,
			wantRedacted: true,
		},
		{
			name:         "redacted with value_changed true",
			in:           AttrDiff{Before: "[REDACTED]", After: "[REDACTED]", Redacted: true, ValueChanged: boolPtr(true)},
			wantJSON:     `{"before":"[REDACTED]","after":"[REDACTED]","value_changed":true}`,
			wantRedacted: true,
		},
		{
			name:         "redacted with value_changed false",
			in:           AttrDiff{Before: "[REDACTED]", After: "[REDACTED]", Redacted: true, ValueChanged: boolPtr(false)},
			wantJSON:     `{"before":"[REDACTED]","after":"[REDACTED]","value_changed":false}`,
			wantRedacted: true,
		},
		{
			name:         "redacted without value_changed omits value_changed",
			in:           AttrDiff{Before: "[REDACTED]", After: "[REDACTED]", Redacted: true},
			wantJSON:     `{"before":"[REDACTED]","after":"[REDACTED]"}`,
			wantRedacted: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			b, err := json.Marshal(tc.in)
			if err != nil {
				t.Fatalf("Marshal failed: %v", err)
			}
			if string(b) != tc.wantJSON {
				t.Fatalf("got %s, want %s", string(b), tc.wantJSON)
			}

			var out AttrDiff
			if err := json.Unmarshal(b, &out); err != nil {
				t.Fatalf("Unmarshal failed: %v", err)
			}
			if out.Redacted != tc.wantRedacted {
				t.Errorf("round-trip Redacted = %v, want %v", out.Redacted, tc.wantRedacted)
			}
			if out.AfterUnknown != tc.in.AfterUnknown {
				t.Errorf("round-trip AfterUnknown = %v, want %v", out.AfterUnknown, tc.in.AfterUnknown)
			}
		})
	}

	// Error paths
	badVal := make(chan int)
	if _, err := (AttrDiff{Before: badVal}).MarshalJSON(); err == nil {
		t.Error("expected error marshaling bad Before")
	}
	if _, err := (AttrDiff{After: badVal}).MarshalJSON(); err == nil {
		t.Error("expected error marshaling bad After")
	}
	if _, err := (AttrDiff{After: badVal, AfterUnknown: true}).MarshalJSON(); err == nil {
		t.Error("expected error marshaling bad partial After")
	}

	var out AttrDiff
	if err := out.UnmarshalJSON([]byte(`bad`)); err == nil {
		t.Error("expected error unmarshaling bad JSON")
	}
	if err := out.UnmarshalJSON([]byte(`{"after_unknown":"wrong"}`)); err == nil {
		t.Error("expected error unmarshaling wrong field type")
	}
}

func TestOutputChangeEntryMarshalJSON(t *testing.T) {
	tests := []struct {
		name string
		in   OutputChangeEntry
		want string
	}{
		{
			name: "non-sensitive",
			in:   OutputChangeEntry{Name: "endpoint", Actions: []string{"update"}, Sensitive: false, ValueChanged: boolPtr(true)},
			want: `{"name":"endpoint","actions":["update"],"sensitive":false}`,
		},
		{
			name: "sensitive after unknown",
			in:   OutputChangeEntry{Name: "db_pass", Actions: []string{"create"}, Sensitive: true, AfterUnknown: true},
			want: `{"name":"db_pass","actions":["create"],"sensitive":true,"after_unknown":true,"value_changed":null}`,
		},
		{
			name: "sensitive value changed true",
			in:   OutputChangeEntry{Name: "api_key", Actions: []string{"update"}, Sensitive: true, ValueChanged: boolPtr(true)},
			want: `{"name":"api_key","actions":["update"],"sensitive":true,"value_changed":true}`,
		},
		{
			name: "sensitive value changed false",
			in:   OutputChangeEntry{Name: "api_key", Actions: []string{"update"}, Sensitive: true, ValueChanged: boolPtr(false)},
			want: `{"name":"api_key","actions":["update"],"sensitive":true,"value_changed":false}`,
		},
		{
			name: "sensitive nil value_changed",
			in:   OutputChangeEntry{Name: "token", Actions: []string{"delete"}, Sensitive: true},
			want: `{"name":"token","actions":["delete"],"sensitive":true}`,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			b, err := json.Marshal(tc.in)
			if err != nil {
				t.Fatalf("Marshal failed: %v", err)
			}
			if string(b) != tc.want {
				t.Fatalf("got %s, want %s", string(b), tc.want)
			}
			if tc.in.Sensitive && tc.in.AfterUnknown && !strings.Contains(string(b), `"value_changed":null`) {
				t.Fatalf("expected value_changed:null, got %s", string(b))
			}
		})
	}
}

func TestLegacyCodeFor(t *testing.T) {
	tests := []struct {
		name   string
		code   string
		want   string
		wantOK bool
	}{
		{name: "new code maps to old", code: "TF_OUT_OF_BAND_DRIFT", want: "OUT_OF_BAND_DRIFT", wantOK: true},
		{name: "input is trimmed and upper-cased", code: " tf_failed_check ", want: "FAILED_CHECK", wantOK: true},
		{name: "non-terraform code has no legacy alias", code: "K8S_UNPINNED_IMAGE", want: "", wantOK: false},
		{name: "old code has no legacy alias", code: "FAILED_CHECK", want: "", wantOK: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := LegacyCodeFor(tt.code)
			if got != tt.want || ok != tt.wantOK {
				t.Fatalf("LegacyCodeFor(%q) = (%q, %v), want (%q, %v)", tt.code, got, ok, tt.want, tt.wantOK)
			}
		})
	}

	if got := len(LegacyAnomalyCodes); got != 11 {
		t.Fatalf("len(LegacyAnomalyCodes) = %d, want 11", got)
	}
	if AnomalyOutOfBandDrift != "TF_OUT_OF_BAND_DRIFT" {
		t.Fatalf("AnomalyOutOfBandDrift = %q, want TF_OUT_OF_BAND_DRIFT", AnomalyOutOfBandDrift)
	}
}
