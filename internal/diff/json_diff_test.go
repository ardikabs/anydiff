package diff

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/ardikabs/anydiff/internal/redact"
)

func TestTryJSONDiffFormattingOnlyAndStatementReordering(t *testing.T) {
	policyBefore := `{
		"Version": "2012-10-17",
		"Statement": [
			{"Sid": "ReadBuckets", "Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::app/*"},
			{"Effect": "Allow", "Action": "logs:CreateLogStream", "Resource": "*"}
		]
	}`
	policyAfter := `{"Statement":[{"Resource":"*","Action":"logs:CreateLogStream","Effect":"Allow"},{"Resource":"arn:aws:s3:::app/*","Action":"s3:GetObject","Effect":"Allow","Sid":"ReadBuckets"}],"Version":"2012-10-17"}`

	jd, fmtOnly, ok := TryJSONDiff(policyBefore, policyAfter)
	if !ok || !fmtOnly || jd != nil {
		t.Fatalf("expected formatting-only suppression, got ok=%v fmtOnly=%v jd=%+v", ok, fmtOnly, jd)
	}
}

func TestTryJSONDiffSemanticChangeAndStatementInsertion(t *testing.T) {
	policyBefore := `{
		"Version": "2012-10-17",
		"Statement": [
			{"Sid": "ReadBuckets", "Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::app/*"},
			{"Sid": "ListBuckets", "Effect": "Allow", "Action": "s3:ListBucket", "Resource": "arn:aws:s3:::app"}
		]
	}`
	policyAfter := `{
		"Version": "2012-10-17",
		"Statement": [
			{"Sid": "ListBuckets", "Effect": "Allow", "Action": "s3:ListBucket", "Resource": "arn:aws:s3:::app"},
			{"Sid": "AdminWrite", "Effect": "Allow", "Action": "s3:PutObject", "Resource": "*"},
			{"Sid": "ReadBuckets", "Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}
		]
	}`

	jd, fmtOnly, ok := TryJSONDiff(policyBefore, policyAfter)
	if !ok || fmtOnly || jd == nil {
		t.Fatalf("expected semantic json_diff, got ok=%v fmtOnly=%v jd=%+v", ok, fmtOnly, jd)
	}
	if len(jd.Added) != 1 || jd.Added[0].Path != "Statement[Sid=AdminWrite]" {
		t.Fatalf("expected AdminWrite added, got %+v", jd.Added)
	}
	if len(jd.Removed) != 0 {
		t.Fatalf("expected no removed statements, got %+v", jd.Removed)
	}
	if len(jd.Modified) != 1 || jd.Modified[0].Path != "Statement[Sid=ReadBuckets].Resource" ||
		jd.Modified[0].Before != "arn:aws:s3:::app/*" || jd.Modified[0].After != "*" {
		t.Fatalf("expected ReadBuckets.Resource modified, got %+v", jd.Modified)
	}
}

func TestTryJSONDiffNonJSONStringsIgnored(t *testing.T) {
	if _, _, ok := TryJSONDiff("plain text", "{not valid json}"); ok {
		t.Fatal("expected non-JSON strings not to be handled as JSON diff")
	}
	if _, _, ok := TryJSONDiff(`"just a string"`, `"another string"`); ok {
		t.Fatal("expected primitive JSON strings not to be handled as JSON object/array diff")
	}
	if _, _, ok := TryJSONDiff(123, `{"a":1}`); ok {
		t.Fatal("expected non-string value to be ignored")
	}
	if _, _, ok := TryJSONDiff("", `{"a":1}`); ok {
		t.Fatal("expected empty string to be ignored")
	}
	if _, _, ok := TryJSONDiff(redact.RedactedSentinel, `{"a":1}`); ok {
		t.Fatal("expected redacted sentinel to be ignored")
	}
	if _, _, ok := TryJSONDiff("{", `{"a":1}`); ok {
		t.Fatal("expected short string to be ignored")
	}
	if _, _, ok := TryJSONDiff(`{"a":1}{"b":2}`, `{"a":1}`); ok {
		t.Fatal("expected trailing JSON tokens to be ignored")
	}
	if _, _, ok := TryJSONDiff(`{"a":bad}`, `{"a":1}`); ok {
		t.Fatal("expected invalid JSON syntax to be ignored")
	}
}

func TestTryJSONDiffObjectsArraysAndNumbers(t *testing.T) {
	before := `{
		"keep": 1,
		"num_same": 10,
		"num_diff": 10,
		"removed_key": "bye",
		"null_to_val": null,
		"items": [1, 2, 3],
		"shorter": ["a"],
		"empty": [],
		"rules": [
			{"Sid": "R1", "Allow": true},
			{"Sid": "R2", "Allow": false}
		],
		"mixed": [
			{"Sid": "M1"},
			"not-a-map"
		],
		"mixed2": [
			{"Sid": "M1"},
			{"Sid": ""}
		]
	}`
	after := `{
		"keep": 1.0,
		"num_same": 10.0,
		"num_diff": "10",
		"added_key": "hi",
		"null_to_val": "present",
		"items": [1, 9],
		"shorter": ["a", "b"],
		"empty": [],
		"rules": [
			{"Sid": "R2", "Allow": true},
			{"Sid": "R3", "Allow": false}
		],
		"mixed": [
			{"Sid": "M1"},
			"still-not-a-map"
		],
		"mixed2": [
			{"Sid": "M1"},
			{"Sid": "M2"}
		]
	}`

	jd, fmtOnly, ok := TryJSONDiff(before, after)
	if !ok || fmtOnly || jd == nil {
		t.Fatalf("expected semantic json diff, got ok=%v fmtOnly=%v jd=%+v", ok, fmtOnly, jd)
	}

	hasPath := func(entries []struct{ p string }, path string) bool {
		for _, e := range entries {
			if e.p == path {
				return true
			}
		}
		return false
	}
	_ = hasPath

	var addedPaths, removedPaths, modPaths []string
	for _, e := range jd.Added {
		addedPaths = append(addedPaths, e.Path)
	}
	for _, e := range jd.Removed {
		removedPaths = append(removedPaths, e.Path)
	}
	for _, e := range jd.Modified {
		modPaths = append(modPaths, e.Path)
	}

	if !strings.Contains(strings.Join(addedPaths, ","), "added_key") ||
		!strings.Contains(strings.Join(addedPaths, ","), "shorter[1]") ||
		!strings.Contains(strings.Join(addedPaths, ","), "rules[Sid=R3]") {
		t.Errorf("unexpected Added paths: %v", addedPaths)
	}
	if !strings.Contains(strings.Join(removedPaths, ","), "removed_key") ||
		!strings.Contains(strings.Join(removedPaths, ","), "items[2]") ||
		!strings.Contains(strings.Join(removedPaths, ","), "rules[Sid=R1]") {
		t.Errorf("unexpected Removed paths: %v", removedPaths)
	}
	if !strings.Contains(strings.Join(modPaths, ","), "num_diff") ||
		!strings.Contains(strings.Join(modPaths, ","), "null_to_val") ||
		!strings.Contains(strings.Join(modPaths, ","), "items[1]") ||
		!strings.Contains(strings.Join(modPaths, ","), "rules[Sid=R2].Allow") {
		t.Errorf("unexpected Modified paths: %v", modPaths)
	}
	if strings.Contains(strings.Join(modPaths, ","), "keep") || strings.Contains(strings.Join(modPaths, ","), "num_same") {
		t.Errorf("equivalent JSON numbers should not be reported as modified: %v", modPaths)
	}
}

func TestTryJSONDiffStatementEdgeCases(t *testing.T) {
	t.Run("single anonymous statement modified in-place", func(t *testing.T) {
		before := `{"Statement":[{"Effect":"Allow","Action":"s3:GetObject","Flag":false,"Empty":null,"Nested":[1,true]}]}`
		after := `{"Statement":[{"Effect":"Deny","Action":"s3:GetObject","Flag":false,"Empty":null,"Nested":[1,true]}]}`
		jd, fmtOnly, ok := TryJSONDiff(before, after)
		if !ok || fmtOnly || jd == nil {
			t.Fatalf("expected semantic diff, got ok=%v fmtOnly=%v", ok, fmtOnly)
		}
		if len(jd.Modified) != 1 || jd.Modified[0].Path != "Statement[0].Effect" {
			t.Fatalf("expected single in-place modification at Statement[0].Effect, got %+v", jd)
		}
	})

	t.Run("duplicate Sids and multiple unmatched anonymous statements", func(t *testing.T) {
		before := `{"Statement":[
			{"Sid":"Dup","Action":"a","N":1},
			{"Sid":"Dup","Action":"b","N":2},
			{"Action":"same","Statement":[{"k":"v"}]}
		]}`
		after := `{"Statement":[
			{"Action":"same","Statement":[{"k":"v"}]},
			{"Sid":"Dup","Action":"c","N":3},
			{"Sid":"Dup","Action":"d","N":4}
		]}`
		jd, fmtOnly, ok := TryJSONDiff(before, after)
		if !ok || fmtOnly || jd == nil {
			t.Fatalf("expected semantic diff, got ok=%v fmtOnly=%v", ok, fmtOnly)
		}
		if len(jd.Removed) != 2 || len(jd.Added) != 2 {
			t.Fatalf("expected 2 removed and 2 added for multiple unmatched statements, got removed=%d added=%d", len(jd.Removed), len(jd.Added))
		}
	})

	t.Run("shouldMatchBySidOrHash non-map in after slice", func(t *testing.T) {
		if shouldMatchBySidOrHash("custom", []any{map[string]any{"Sid": "A"}}, []any{"not-map"}) {
			t.Error("expected false when after slice contains non-map")
		}
		if shouldMatchBySidOrHash("custom", []any{map[string]any{"Sid": "A"}}, []any{map[string]any{"Sid": ""}}) {
			t.Error("expected false when after slice contains empty Sid")
		}
	})

	t.Run("writeCanonical and jsonValuesEqual direct edge cases", func(t *testing.T) {
		var buf strings.Builder
		writeCanonical(&buf, "", map[string]any{
			"nil":    nil,
			"t":      true,
			"f":      false,
			"num":    json.Number("42"),
			"badnum": json.Number("not-a-number"),
			"flt":    3.5,
			"str":    "hi",
			"other":  7,
			"Statement": []any{
				map[string]any{"b": 2},
				map[string]any{"a": 1},
			},
		})
		if buf.Len() == 0 {
			t.Fatal("expected non-empty canonical output")
		}
		if !jsonValuesEqual(nil, nil) {
			t.Error("expected nil == nil")
		}
		if jsonValuesEqual(nil, "a") || jsonValuesEqual("a", nil) {
			t.Error("expected nil != non-nil")
		}
		if !jsonValuesEqual(json.Number("5"), json.Number("5.0")) {
			t.Error("expected 5 == 5.0")
		}
		if jsonValuesEqual(json.Number("5"), "5") {
			t.Error("expected json.Number != string")
		}
	})
}
