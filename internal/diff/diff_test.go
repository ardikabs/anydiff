package diff

import (
	"encoding/json"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/ardikabs/anydiff/internal/redact"
	"github.com/ardikabs/anydiff/pkg/model"
)

func boolPtr(v bool) *bool { return &v }

func TestComputeAllNil(t *testing.T) {
	res := Compute(nil, nil, nil, redact.Result{}, 0, false)
	if len(res.ChangedKeys) != 0 || len(res.Diff) != 0 || res.DiffTruncated || res.FormattingOnlyCount != 0 {
		t.Fatalf("expected empty Result for all-nil inputs, got %+v", res)
	}
}

func TestComputeBasicAndAfterUnknown(t *testing.T) {
	before := map[string]any{
		"unchanged": "same",
		"modified":  "v1",
		"removed":   "gone",
		"unknown":   "old-arn",
		"nested":    map[string]any{"a": "1"},
	}
	after := map[string]any{
		"unchanged": "same",
		"modified":  "v2",
		"added":     "new",
		"nested":    map[string]any{"a": "1", "b": nil},
	}
	afterUnknown := map[string]any{
		"unknown": true,
		"nested":  map[string]any{"b": true},
	}

	res := Compute(before, after, afterUnknown, redact.Result{}, 0, false)

	wantKeys := []string{"added", "modified", "nested", "removed", "unknown"}
	if len(res.ChangedKeys) != len(wantKeys) {
		t.Fatalf("ChangedKeys = %v, want %v", res.ChangedKeys, wantKeys)
	}
	for i, k := range wantKeys {
		if res.ChangedKeys[i] != k {
			t.Errorf("ChangedKeys[%d] = %q, want %q", i, res.ChangedKeys[i], k)
		}
	}
	if !res.Diff["unknown"].AfterUnknown || res.Diff["unknown"].After != nil {
		t.Errorf("expected direct after_unknown without after value, got %+v", res.Diff["unknown"])
	}
	if !res.Diff["nested"].AfterUnknown || res.Diff["nested"].After == nil {
		t.Errorf("expected nested after_unknown preserving partial after, got %+v", res.Diff["nested"])
	}

	// Root-level afterUnknown == true marks all keys unknown.
	rootRes := Compute(map[string]any{"x": "1"}, nil, true, redact.Result{}, 0, false)
	if len(rootRes.ChangedKeys) != 1 || !rootRes.Diff["x"].AfterUnknown {
		t.Fatalf("expected root after_unknown to mark x unknown, got %+v", rootRes)
	}
}

func TestComputeRedactionMetadataPaths(t *testing.T) {
	before := map[string]any{
		"redacted_same":      redact.RedactedSentinel,
		"redacted_changed":   redact.RedactedSentinel,
		"redacted_unknown":   redact.RedactedSentinel,
		"meta_unknown":       "old",
		"descendant_unknown": map[string]any{"k": "v"},
		"descendant_changed": map[string]any{"k": redact.RedactedSentinel},
	}
	after := map[string]any{
		"redacted_same":      redact.RedactedSentinel,
		"redacted_changed":   redact.RedactedSentinel,
		"redacted_unknown":   redact.RedactedSentinel,
		"meta_unknown":       nil,
		"descendant_unknown": map[string]any{"k": "v"},
		"descendant_changed": map[string]any{"k": redact.RedactedSentinel},
	}
	red := redact.Result{
		Root: &redact.MetaNode{
			Children: map[string]*redact.MetaNode{
				"redacted_same":      {Redacted: true, ValueChanged: boolPtr(false)},
				"redacted_changed":   {Redacted: true, ValueChanged: boolPtr(true)},
				"redacted_unknown":   {Redacted: true, AfterUnknown: true},
				"meta_unknown":       {AfterUnknown: true},
				"descendant_unknown": {DescendantUnknown: true},
				"descendant_changed": {DescendantChanged: true},
			},
		},
	}

	res := Compute(before, after, nil, red, 0, false)

	if _, exists := res.Diff["redacted_same"]; exists {
		t.Error("expected unchanged redacted leaf to be omitted")
	}
	if rc := res.Diff["redacted_changed"]; !rc.Redacted || rc.ValueChanged == nil || !*rc.ValueChanged {
		t.Errorf("unexpected redacted_changed entry: %+v", rc)
	}
	if ru := res.Diff["redacted_unknown"]; !ru.Redacted || !ru.AfterUnknown || ru.ValueChanged != nil {
		t.Errorf("unexpected redacted_unknown entry: %+v", ru)
	}
	if mu := res.Diff["meta_unknown"]; !mu.AfterUnknown || mu.Redacted {
		t.Errorf("unexpected meta_unknown entry: %+v", mu)
	}
	if du := res.Diff["descendant_unknown"]; !du.AfterUnknown || du.After == nil {
		t.Errorf("unexpected descendant_unknown entry: %+v", du)
	}
	if dc := res.Diff["descendant_changed"]; !dc.Redacted || dc.ValueChanged == nil || !*dc.ValueChanged {
		t.Errorf("unexpected descendant_changed entry: %+v", dc)
	}
}

func TestComputeEmbeddedJSONDiffAndVerbose(t *testing.T) {
	before := map[string]any{
		"fmt_only": `{"b": 2, "a": 1}`,
		"semantic": `{"Version":"2012-10-17","Effect":"Allow"}`,
	}
	after := map[string]any{
		"fmt_only": `{"a":1,"b":2}`,
		"semantic": `{"Version":"2012-10-17","Effect":"Deny"}`,
	}

	res := Compute(before, after, nil, redact.Result{}, 0, false)
	if res.FormattingOnlyCount != 1 {
		t.Errorf("FormattingOnlyCount = %d, want 1", res.FormattingOnlyCount)
	}
	if _, exists := res.Diff["fmt_only"]; exists {
		t.Error("expected formatting-only JSON diff to be suppressed when verboseDiffs=false")
	}
	if sem := res.Diff["semantic"]; sem.JSONDiff == nil || len(sem.JSONDiff.Modified) != 1 {
		t.Errorf("expected semantic JSONDiff, got %+v", sem)
	}

	verboseRes := Compute(before, after, nil, redact.Result{}, 0, true)
	if verboseRes.FormattingOnlyCount != 1 {
		t.Errorf("verbose FormattingOnlyCount = %d, want 1", verboseRes.FormattingOnlyCount)
	}
	if _, exists := verboseRes.Diff["fmt_only"]; !exists {
		t.Error("expected formatting-only JSON diff to be included when verboseDiffs=true")
	}
}

func TestTruncateDiffPassesAndUTF8(t *testing.T) {
	// Within budget: not truncated.
	small := map[string]model.AttrDiff{"a": {Before: "1", After: "2"}}
	if truncateDiff(&small, 1024) {
		t.Fatal("expected small diff not to truncate")
	}

	// First pass: shrink long string values cleanly on UTF-8 boundary without dropping entry.
	longUTF8 := strings.Repeat("é", 60) // 120 bytes, 2 bytes per rune
	pass1 := map[string]model.AttrDiff{
		"bio": {Before: longUTF8, After: longUTF8 + "x"},
		"sec": {Before: redact.RedactedSentinel, After: redact.RedactedSentinel},
	}
	if !truncateDiff(&pass1, 260) {
		t.Fatal("expected pass1 truncation to trigger")
	}
	bioBefore, _ := pass1["bio"].Before.(string)
	bioAfter, _ := pass1["bio"].After.(string)
	if !strings.HasSuffix(bioBefore, "...[truncated]") || !strings.HasSuffix(bioAfter, "...[truncated]") {
		t.Fatalf("expected long strings to be truncated in pass1, got before=%q after=%q", bioBefore, bioAfter)
	}
	if !utf8.ValidString(bioBefore) || !utf8.ValidString(bioAfter) {
		t.Fatalf("truncated strings must remain valid UTF-8")
	}

	// Second pass: drop largest entries when budget is still exceeded.
	pass2 := map[string]model.AttrDiff{
		"a": {Before: "1111111111", After: "2222222222"},
		"b": {Before: "1111111111", After: "2222222222"},
		"c": {Before: strings.Repeat("z", 120), After: strings.Repeat("y", 120)},
	}
	if !truncateDiff(&pass2, 60) {
		t.Fatal("expected pass2 truncation to trigger")
	}
	b, _ := json.Marshal(pass2)
	if len(b) > 60 {
		t.Fatalf("expected truncated diff <= 60 bytes, got %d (%s)", len(b), string(b))
	}
	if _, hasC := pass2["c"]; hasC {
		t.Errorf("expected largest entry 'c' to be dropped first, got %+v", pass2)
	}

	// Direct truncateUTF8 edge cases.
	if got := truncateUTF8("hello", 10); got != "hello" {
		t.Errorf("truncateUTF8 short = %q, want hello", got)
	}
	if got := truncateUTF8("aé", 2); got != "a" || !utf8.ValidString(got) {
		t.Errorf("truncateUTF8 mid-rune = %q, want a", got)
	}
}

func TestExtractKeyAttributes(t *testing.T) {
	if ExtractKeyAttributes(nil, []string{"name"}) != nil {
		t.Error("expected nil for nil input")
	}
	if ExtractKeyAttributes("not-a-map", []string{"name"}) != nil {
		t.Error("expected nil for non-map input")
	}
	if ExtractKeyAttributes(map[string]any{}, []string{"name"}) != nil {
		t.Error("expected nil for empty map")
	}

	vals := map[string]any{
		"name":   "app-db",
		"empty":  "",
		"nilval": nil,
		"port":   5432,
	}
	got := ExtractKeyAttributes(vals, []string{"missing", "empty", "nilval", "name", "port"})
	if len(got) != 2 || got["name"] != "app-db" || got["port"] != 5432 {
		t.Fatalf("unexpected ExtractKeyAttributes result: %+v", got)
	}

	// Fallback to id when no configured fields match.
	idFallback := ExtractKeyAttributes(map[string]any{"id": "res-123", "other": "v"}, []string{"name"})
	if len(idFallback) != 1 || idFallback["id"] != "res-123" {
		t.Fatalf("expected id fallback, got %+v", idFallback)
	}

	// Neither configured fields nor id match -> nil.
	if ExtractKeyAttributes(map[string]any{"id": "", "other": "v"}, []string{"name"}) != nil {
		t.Error("expected nil when no fields and empty id")
	}
}
