package redact

import "testing"

func TestTreeRootLevelAndOneSidedRedaction(t *testing.T) {
	res, newBefore, newAfter := Tree("SECRET_OLD", "SECRET_NEW", false, true, false)
	if res.RedactedCount != 1 {
		t.Fatalf("expected 1 redacted field, got %d", res.RedactedCount)
	}
	if newBefore != RedactedSentinel || newAfter != RedactedSentinel {
		t.Fatalf("expected both sides redacted, got before=%v after=%v", newBefore, newAfter)
	}
	if res.Root == nil || !res.Root.Redacted || res.Root.AfterUnknown {
		t.Fatalf("unexpected root meta: %+v", res.Root)
	}
	if res.Root.ValueChanged == nil || !*res.Root.ValueChanged {
		t.Fatalf("expected ValueChanged=true, got %v", res.Root.ValueChanged)
	}
}

func TestTreeBeforeOnlySensitiveAndUnchangedAndUnknown(t *testing.T) {
	sharedMap := map[string]any{
		"shared_secret": "SECRET_SHARED",
	}

	before := map[string]any{
		"before_only":   "SECRET_BEFORE_ONLY",
		"unchanged":     "SECRET_SAME",
		"unknown_after": "SECRET_KNOWN_BEFORE",
		"shared":        sharedMap,
	}
	after := map[string]any{
		"before_only":   "plaintext_now",
		"unchanged":     "SECRET_SAME",
		"unknown_after": nil,
		"shared":        sharedMap,
	}
	bs := map[string]any{
		"before_only":   true,
		"unchanged":     true,
		"unknown_after": true,
		"shared":        map[string]any{"shared_secret": true},
	}
	as := map[string]any{
		"unchanged":     true,
		"unknown_after": true,
	}
	au := map[string]any{
		"unknown_after": true,
	}

	res, bOut, aOut := Tree(before, after, bs, as, au)
	if res.RedactedCount != 4 {
		t.Fatalf("expected 4 redacted fields, got %d", res.RedactedCount)
	}

	bMap := bOut.(map[string]any)
	aMap := aOut.(map[string]any)

	if bMap["before_only"] != RedactedSentinel || aMap["before_only"] != RedactedSentinel {
		t.Fatalf("expected before_only both redacted, got %v / %v", bMap["before_only"], aMap["before_only"])
	}
	if res.Root.Children["unchanged"].ValueChanged == nil || *res.Root.Children["unchanged"].ValueChanged {
		t.Fatalf("expected unchanged secret ValueChanged=false, got %+v", res.Root.Children["unchanged"])
	}
	unk := res.Root.Children["unknown_after"]
	if !unk.AfterUnknown || unk.ValueChanged != nil {
		t.Fatalf("expected unknown_after AfterUnknown=true and ValueChanged=nil, got %+v", unk)
	}
	if aMap["unknown_after"] != nil {
		t.Fatalf("expected nil after for unknown field to stay nil, got %v", aMap["unknown_after"])
	}
	if sharedMap["shared_secret"] != RedactedSentinel {
		t.Fatalf("expected shared map value redacted, got %v", sharedMap["shared_secret"])
	}
	if res.Root.Children["shared"].DescendantChanged {
		t.Fatalf("expected shared identical pre-redaction value not to mark DescendantChanged")
	}
}

func TestTreeNestedSlicesMismatchedLengths(t *testing.T) {
	before := map[string]any{
		"items": []any{
			map[string]any{"k": "public", "secret": "SECRET_0"},
			map[string]any{"k": "old", "secret": "SECRET_1"},
		},
	}
	after := map[string]any{
		"items": []any{
			map[string]any{"k": "public", "secret": "SECRET_0_NEW"},
		},
	}
	bs := map[string]any{
		"items": []any{
			map[string]any{"secret": true},
			map[string]any{"secret": true},
		},
	}
	as := map[string]any{
		"items": []any{
			map[string]any{"secret": true},
		},
	}

	res, bOut, aOut := Tree(before, after, bs, as, nil)
	if res.RedactedCount != 2 {
		t.Fatalf("expected 2 redacted slice items, got %d", res.RedactedCount)
	}
	bItems := bOut.(map[string]any)["items"].([]any)
	aItems := aOut.(map[string]any)["items"].([]any)
	if bItems[0].(map[string]any)["secret"] != RedactedSentinel ||
		bItems[1].(map[string]any)["secret"] != RedactedSentinel ||
		aItems[0].(map[string]any)["secret"] != RedactedSentinel {
		t.Fatalf("expected all sensitive slice values redacted: before=%v after=%v", bItems, aItems)
	}
	if !res.Root.Children["items"].DescendantChanged {
		t.Fatal("expected DescendantChanged=true for modified sensitive slice element")
	}
}
