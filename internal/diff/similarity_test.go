package diff

import (
	"testing"

	"github.com/ardikabs/anydiff/internal/redact"
)

func TestCheckShiftPairRemovalAndBoilerplateRejection(t *testing.T) {
	idFields := []string{"name", "cidr_block", "subnet_id"}

	// Shifted subnet: cidr_block changed on [1] and matches [2].before despite shared vpc_id.
	lowBefore := map[string]any{
		"vpc_id":     "vpc-123",
		"cidr_block": "10.0.2.0/24",
		"tags":       map[string]any{"env": "prod"},
	}
	lowAfter := map[string]any{
		"vpc_id":     "vpc-123",
		"cidr_block": "10.0.3.0/24",
		"tags":       map[string]any{"env": "prod"},
	}
	highBefore := map[string]any{
		"vpc_id":     "vpc-123",
		"cidr_block": "10.0.3.0/24",
		"tags":       map[string]any{"env": "prod"},
	}

	ev := CheckShiftPair(lowBefore, lowAfter, nil, highBefore, nil, nil, ShiftRemoval, idFields, 0.70)
	if !ev.Confirmed || ev.Similarity != 1.0 {
		t.Fatalf("expected confirmed shift with similarity 1.0, got %+v", ev)
	}
	if len(ev.MatchedIdentityFields) != 1 || ev.MatchedIdentityFields[0] != "cidr_block=10.0.3.0/24" {
		t.Fatalf("expected matched_identity_fields [cidr_block=10.0.3.0/24], got %v", ev.MatchedIdentityFields)
	}

	// Non-shift: [0] updates tags only while [2] is legitimately deleted; shared vpc_id must not trigger false positive.
	nonShiftLowBefore := map[string]any{
		"vpc_id":     "vpc-123",
		"cidr_block": "10.0.1.0/24",
		"tags":       map[string]any{"team": "a"},
	}
	nonShiftLowAfter := map[string]any{
		"vpc_id":     "vpc-123",
		"cidr_block": "10.0.1.0/24",
		"tags":       map[string]any{"team": "b"},
	}
	nonShiftHighBefore := map[string]any{
		"vpc_id":     "vpc-123",
		"cidr_block": "10.0.3.0/24",
		"tags":       map[string]any{"team": "a"},
	}

	ev2 := CheckShiftPair(nonShiftLowBefore, nonShiftLowAfter, nil, nonShiftHighBefore, nil, nil, ShiftRemoval, idFields, 0.70)
	if ev2.Confirmed {
		t.Fatalf("expected non-shift boilerplate update NOT to confirm shift, got %+v", ev2)
	}
}

func TestCheckShiftPairInsertionAndExclusions(t *testing.T) {
	idFields := []string{"cidr_block"}

	// Insertion at [1] pushes old [1] (10.0.3.0/24) to [2].after; redacted/unknown fields excluded.
	lowBefore := map[string]any{
		"cidr_block": "10.0.3.0/24",
		"secret":     redact.RedactedSentinel,
		"arn":        "arn:old",
	}
	lowAfter := map[string]any{
		"cidr_block": "10.0.2.0/24",
		"secret":     redact.RedactedSentinel,
		"arn":        nil,
	}
	lowUnknown := map[string]any{"arn": true}
	highAfter := map[string]any{
		"cidr_block": "10.0.3.0/24",
		"secret":     redact.RedactedSentinel,
	}

	ev := CheckShiftPair(lowBefore, lowAfter, lowUnknown, nil, highAfter, nil, ShiftInsertion, idFields, 0.70)
	if !ev.Confirmed || ev.ChangedKeyCount != 1 || ev.Similarity != 1.0 {
		t.Fatalf("expected confirmed insertion shift with 1 comparable changed key, got %+v", ev)
	}

	// Neighbor with redacted/unknown/nil target values excludes those keys from denominator.
	evUnknownTarget := CheckShiftPair(
		map[string]any{"a": "x", "b": "y"},
		map[string]any{"a": "x2", "b": "y2"},
		nil,
		map[string]any{"a": redact.RedactedSentinel, "b": "y2"},
		nil,
		nil,
		ShiftRemoval,
		nil,
		0.70,
	)
	if !evUnknownTarget.Confirmed || evUnknownTarget.Similarity != 1.0 {
		t.Fatalf("expected redacted neighbor key excluded from denominator yielding similarity=1.0, got %+v", evUnknownTarget)
	}
}

func TestComputeRenameSimilarityConflictAndGreedyMatching(t *testing.T) {
	idFields := []string{"name", "cidr_block", "bucket"}

	// Same identity + attributes -> high score, no conflict.
	delA := map[string]any{
		"bucket":        "corp-logs",
		"acl":           "private",
		"force_destroy": true,
		"secret":        redact.RedactedSentinel,
	}
	createA := map[string]any{
		"bucket":        "corp-logs",
		"acl":           "private",
		"force_destroy": true,
		"secret":        redact.RedactedSentinel,
		"arn":           nil,
	}
	createUnknown := map[string]any{"arn": true}

	score, conflict := ComputeRenameSimilarity(delA, createA, createUnknown, idFields)
	if conflict || score != 1.0 {
		t.Fatalf("expected score=1.0 and conflict=false, got score=%v conflict=%v", score, conflict)
	}

	// Conflicting identity field (different cidr_block) despite shared boilerplate -> conflict=true.
	delSub := map[string]any{
		"vpc_id":     "vpc-1",
		"cidr_block": "10.0.1.0/24",
		"az":         "us-east-1a",
		"tags":       map[string]any{"env": "prod"},
	}
	createSub := map[string]any{
		"vpc_id":     "vpc-1",
		"cidr_block": "10.0.2.0/24",
		"az":         "us-east-1a",
		"tags":       map[string]any{"env": "prod"},
	}
	score2, conflict2 := ComputeRenameSimilarity(delSub, createSub, nil, idFields)
	if !conflict2 || score2 != 0 {
		t.Fatalf("expected conflict=true for different cidr_block, got score=%v conflict=%v", score2, conflict2)
	}

	// 1-to-1 greedy matching ensures each delete/create matches at most once.
	cands := []RenameCandidate{
		{DeleteIdx: 0, CreateIdx: 0, DeleteAddr: "aws_s3_bucket.d0", CreateAddr: "aws_s3_bucket.c0", Similarity: 0.85},
		{DeleteIdx: 0, CreateIdx: 1, DeleteAddr: "aws_s3_bucket.d0", CreateAddr: "aws_s3_bucket.c1", Similarity: 0.95},
		{DeleteIdx: 1, CreateIdx: 1, DeleteAddr: "aws_s3_bucket.d1", CreateAddr: "aws_s3_bucket.c1", Similarity: 0.80},
		{DeleteIdx: 1, CreateIdx: 0, DeleteAddr: "aws_s3_bucket.d1", CreateAddr: "aws_s3_bucket.c0", Similarity: 0.78},
	}
	matches := MatchRenamesGreedy(cands, 0.75)
	if len(matches) != 2 {
		t.Fatalf("expected 2 1-to-1 greedy matches, got %+v", matches)
	}
	if matches[0].DeleteIdx != 0 || matches[0].CreateIdx != 1 || matches[1].DeleteIdx != 1 || matches[1].CreateIdx != 0 {
		t.Fatalf("unexpected greedy pairing order: %+v", matches)
	}
}

func TestSimilarityEdgeCasesAndIdentityTokens(t *testing.T) {
	// Default threshold (<= 0) and no changed keys.
	if ev := CheckShiftPair(map[string]any{"a": "1"}, map[string]any{"a": "1"}, nil, nil, nil, nil, ShiftRemoval, nil, 0); ev.Confirmed || ev.ChangedKeyCount != 0 {
		t.Fatalf("expected empty ShiftEvidence when no keys changed, got %+v", ev)
	}

	// All changed keys excluded on neighbor (comparable == 0).
	evZero := CheckShiftPair(
		map[string]any{"a": "1"},
		map[string]any{"a": "2"},
		nil,
		nil,
		map[string]any{"a": "1"},
		map[string]any{"a": true},
		ShiftInsertion,
		[]string{"a"},
		0,
	)
	if evZero.Confirmed || evZero.ChangedKeyCount != 1 || evZero.MatchedKeyCount != 0 {
		t.Fatalf("expected unconfirmed evidence with comparable=0, got %+v", evZero)
	}

	// Nested redacted values in maps/slices excluded.
	if !containsRedacted(map[string]any{"nested": []any{redact.RedactedSentinel}}) {
		t.Error("expected containsRedacted to detect sentinel nested in map/slice")
	}
	if containsRedacted(map[string]any{"nested": []any{"ok"}}) {
		t.Error("expected containsRedacted false for clean nested values")
	}

	// ComputeRenameSimilarity edge cases: unknown identity skipped, nil/nil skipped, comparable==0.
	score, conflict := ComputeRenameSimilarity(
		map[string]any{"name": "a", "opt": nil, "secret": redact.RedactedSentinel},
		map[string]any{"name": "b", "opt": nil, "secret": redact.RedactedSentinel},
		map[string]any{"name": true},
		[]string{"name"},
	)
	if conflict || score != 0 {
		t.Fatalf("expected (0, false) when comparable==0 and identity is unknown, got (%v, %v)", score, conflict)
	}

	// MatchRenamesGreedy default threshold and tie-breakers (DeleteAddr, CreateAddr).
	tieCands := []RenameCandidate{
		{DeleteIdx: 2, CreateIdx: 2, DeleteAddr: "r.b", CreateAddr: "r.c2", Similarity: 0.9},
		{DeleteIdx: 1, CreateIdx: 1, DeleteAddr: "r.a", CreateAddr: "r.c2", Similarity: 0.9},
		{DeleteIdx: 0, CreateIdx: 0, DeleteAddr: "r.a", CreateAddr: "r.c1", Similarity: 0.9},
		{DeleteIdx: 3, CreateIdx: 3, DeleteAddr: "r.z", CreateAddr: "r.cz", Similarity: 0.5},
	}
	tieMatches := MatchRenamesGreedy(tieCands, 0)
	if len(tieMatches) != 3 || tieMatches[0].CreateAddr != "r.c1" || tieMatches[1].CreateAddr != "r.c2" || tieMatches[2].DeleteAddr != "r.b" {
		t.Fatalf("unexpected tie-breaker order: %+v", tieMatches)
	}

	// ExtractIdentityTokens covering empty, unknown, nil, empty string, redacted, string, and non-string.
	if toks := ExtractIdentityTokens(nil, nil, []string{"name"}); toks != nil {
		t.Fatalf("expected nil tokens for empty vals, got %v", toks)
	}
	toks := ExtractIdentityTokens(
		map[string]any{
			"name":     "web",
			"port":     8080,
			"empty":    "",
			"secret":   redact.RedactedSentinel,
			"computed": "x",
		},
		map[string]any{"computed": true},
		[]string{"name", "port", "empty", "secret", "computed", "missing"},
	)
	if len(toks) != 2 || toks[0] != "name=web" || toks[1] != "port=8080" {
		t.Fatalf("unexpected identity tokens: %v", toks)
	}

	// formatEvidenceValue fallback when json.Marshal fails.
	ch := make(chan int)
	if s := formatEvidenceValue(ch); s == "" {
		t.Error("expected non-empty fallback string from formatEvidenceValue")
	}
}
