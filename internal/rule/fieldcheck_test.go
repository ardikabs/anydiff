package rule

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/ardikabs/anydiff/pkg/config"
	"github.com/ardikabs/anydiff/pkg/hook"
	"github.com/ardikabs/anydiff/pkg/model"
)

type issueKey struct{ Field, Path string }

func keysOf(issues []FieldIssue) []issueKey {
	out := make([]issueKey, 0, len(issues))
	for _, i := range issues {
		out = append(out, issueKey{i.Field, i.Path})
	}
	return out
}

func TestCheckWhenFields(t *testing.T) {
	const (
		tf   = model.AdapterTerraform
		k8s  = model.AdapterKubernetes
		repo = model.AdapterRepo
	)
	cases := []struct {
		name    string
		adapter string
		when    string
		want    []issueKey
	}{
		{
			name: "typo in collection", adapter: tf,
			when: `any(data.digest.changes.updatez ?? [], {true})`,
			want: []issueKey{{"updatez", "data.digest.changes"}},
		},
		{
			name: "typo in predicate field", adapter: tf,
			when: `any(data.digest.changes.updates ?? [], {.typ == "x"})`,
			want: []issueKey{{"typ", "data.digest.changes.updates[]"}},
		},
		{
			name: "hash pointer field ok", adapter: tf,
			when: `any(data.digest.changes.updates, {#.type startsWith "aws_"})`,
		},
		{
			name: "hash pointer field typo", adapter: tf,
			when: `any(data.digest.changes.updates, {#.typ startsWith "aws_"})`,
			want: []issueKey{{"typ", "data.digest.changes.updates[]"}},
		},
		{
			name: "omitempty fields are known", adapter: tf,
			when: `any(data.digest.changes.creations.fresh_modules, {(.source ?? "") startsWith "git::" && (.version_constraint ?? "") == ""})`,
		},
		{
			name: "typed map value fields", adapter: tf,
			when: `any(data.digest.changes.updates, {(.diff ?? {}).acl.after == "x" || .diff.acl.json_diff != nil})`,
		},
		{
			name: "typed map value typo", adapter: tf,
			when: `any(data.digest.changes.updates, {.diff.acl.aftr == "x"})`,
			want: []issueKey{{"aftr", "data.digest.changes.updates[].diff.<key>"}},
		},
		{
			name: "AttrDiff redacted flag has no json key", adapter: tf,
			when: `any(data.digest.changes.updates, {.diff.acl.redacted == true})`,
			want: []issueKey{{"redacted", "data.digest.changes.updates[].diff.<key>"}},
		},
		{
			name: "AttrDiff override keys", adapter: tf,
			when: `any(data.digest.changes.updates, {.diff.a.before == 1 && .diff.a.after_unknown && .diff.a.value_changed == nil && len(.diff.a.json_diff.added) > 0})`,
		},
		{
			name: "JSONDiffEntry override keys", adapter: tf,
			when: `any(data.digest.changes.updates, {.diff.a.json_diff.modified[0].before == 1 && .diff.a.json_diff.added[0].value == 1 && .diff.a.json_diff.removed[0].path == ""})`,
		},
		{
			name: "JSONDiffEntry typo", adapter: tf,
			when: `any(data.digest.changes.updates, {.diff.a.json_diff.modified[0].valu == 1})`,
			want: []issueKey{{"valu", "data.digest.changes.updates[].diff.<key>.json_diff.modified[]"}},
		},
		{
			name: "OutputChangeEntry override keys", adapter: tf,
			when: `any(data.digest.changes.output_changes, {.value_changed == nil && .after_unknown && .sensitive && .name != "" && len(.actions) > 0})`,
		},
		{
			name: "OutputChangeEntry typo", adapter: tf,
			when: `any(data.digest.changes.output_changes, {.value == nil})`,
			want: []issueKey{{"value", "data.digest.changes.output_changes[]"}},
		},
		{
			name: "free-form metadata extra", adapter: tf,
			when: `data.digest.metadata.extra.anything.deep == 1`,
		},
		{
			name: "free-form meta", adapter: tf,
			when: `meta.whatever == 1`,
		},
		{
			name: "context known", adapter: tf,
			when: `context.adapter == "terraform"`,
		},
		{
			name: "context typo", adapter: tf,
			when: `context.adaptr == ""`,
			want: []issueKey{{"adaptr", "context"}},
		},
		{
			name: "unknown root", adapter: tf,
			when: `dat.digest == nil`,
			want: []issueKey{{"dat", "env"}},
		},
		{
			name: "builtin names are not unknown roots", adapter: tf,
			when: `len(meta) >= 0 && $env != nil`,
		},
		{
			name: "let binds collection type", adapter: tf,
			when: `let u = data.digest.changes.updates; any(u, {.typ == ""})`,
			want: []issueKey{{"typ", "data.digest.changes.updates[]"}},
		},
		{
			name: "let with unknown value stays unchecked", adapter: tf,
			when: `let u = meta.updates; any(u, {.typ == ""}) && u.anything == 1`,
		},
		{
			name: "let can shadow env root", adapter: tf,
			when: `let data = 1; data.digest.nope == nil`,
		},
		{
			name: "let bound name is not an unknown root", adapter: tf,
			when: `let n = 3; n > 2`,
		},
		{
			name: "filter and first keep element type", adapter: tf,
			when: `len(filter(data.digest.changes.updates, {.risk_tier == "SECURITY"})) > 0 && first(data.digest.changes.updates).addres == ""`,
			want: []issueKey{{"addres", "data.digest.changes.updates[]"}},
		},
		{
			name: "filter result keeps type for a later predicate", adapter: tf,
			when: `any(filter(data.digest.changes.updates, {.risk_tier == "SECURITY"}), {.nope == 1})`,
			want: []issueKey{{"nope", "data.digest.changes.updates[]"}},
		},
		{
			name: "last find findLast keep element type", adapter: tf,
			when: `last(data.digest.changes.updates).a == 1 || find(data.digest.changes.updates, {true}).b == 1 || findLast(data.digest.changes.updates, {true}).c == 1`,
			want: []issueKey{
				{"a", "data.digest.changes.updates[]"},
				{"b", "data.digest.changes.updates[]"},
				{"c", "data.digest.changes.updates[]"},
			},
		},
		{
			name: "index access ok", adapter: tf,
			when: `data.digest.changes.updates[0].address != ""`,
		},
		{
			name: "negative index keeps element type", adapter: tf,
			when: `data.digest.changes.updates[-1].adress != ""`,
			want: []issueKey{{"adress", "data.digest.changes.updates[]"}},
		},
		{
			name: "string literal index ok", adapter: tf,
			when: `data.digest.changes["updates"] != nil`,
		},
		{
			name: "string literal index typo", adapter: tf,
			when: `data.digest.changes["updatez"] != nil`,
			want: []issueKey{{"updatez", "data.digest.changes"}},
		},
		{
			name: "slice index then typo", adapter: tf,
			when: `data.digest.changes.updates[0].adress == ""`,
			want: []issueKey{{"adress", "data.digest.changes.updates[]"}},
		},
		{
			name: "optional chaining typo", adapter: tf,
			when: `data.digest.changes?.updatez == nil`,
			want: []issueKey{{"updatez", "data.digest.changes"}},
		},
		{
			name: "optional chaining ok", adapter: tf,
			when: `data?.digest?.changes?.updates?.[0]?.address == nil`,
		},
		{
			name: "nested predicates resolve against own element", adapter: tf,
			when: `any(data.digest.changes.updates, {any(.changed_keys ?? [], {# == "x"}) && .nope == 1})`,
			want: []issueKey{{"nope", "data.digest.changes.updates[]"}},
		},
		{
			name: "nested predicate over another typed collection", adapter: tf,
			when: `any(data.digest.changes.updates, {.address in map(data.digest.changes.moves, {.previous_addres})})`,
			want: []issueKey{{"previous_addres", "data.digest.changes.moves[]"}},
		},
		{
			name: "scalar element is not checked", adapter: tf,
			when: `any(data.digest.changes.updates, {any(.changed_keys, {#.whatever == 1})})`,
		},
		{
			name: "map result is unknown", adapter: tf,
			when: `any(map(data.digest.changes.updates, {.address}), {.whatever == 1})`,
		},
		{
			name: "dynamic index is unknown", adapter: tf,
			when: `data.digest.changes[meta.k].whatever == 1`,
		},
		{
			name: "function call result is unknown", adapter: tf,
			when: `concat(data.digest.changes.updates, data.digest.changes.drift)[0].whatever == 1`,
		},
		{
			name: "arithmetic result is unknown", adapter: tf,
			when: `(data.digest.stats.update + 1).whatever == 1`,
		},
		{
			name: "slice of an unknown value stays unknown", adapter: tf,
			when: `meta.items[1:][0].whatever == 1 && any(meta.items[:2], {.whatever == 1})`,
		},
		{
			name: "slice of a typed list keeps element type", adapter: tf,
			when: `data.digest.changes.updates[1:][0].whatever == 1 && any(data.digest.changes.updates[:3], {.nope == 1})`,
			want: []issueKey{
				{"whatever", "data.digest.changes.updates[]"},
				{"nope", "data.digest.changes.updates[]"},
			},
		},
		{
			name: "slice of a typed list with valid fields", adapter: tf,
			when: `data.digest.changes.updates[1:][0].address != "" && any(data.digest.changes.updates[:3], {.type == "x"}) && data.digest.metadata.adapter[:2] == "tf"`,
		},
		{
			name: "sortBy keeps element type", adapter: tf,
			when: `any(sortBy(data.digest.changes.drift, .address), {.adress == "x"})`,
			want: []issueKey{{"adress", "data.digest.changes.drift[]"}},
		},
		{
			name: "sortBy with order keeps element type", adapter: tf,
			when: `first(sortBy(data.digest.changes.updates, .count, "desc")).addres == ""`,
			want: []issueKey{{"addres", "data.digest.changes.updates[]"}},
		},
		{
			name: "sortBy predicate is checked against the element", adapter: tf,
			when: `len(sortBy(data.digest.changes.updates, .typ)) > 0`,
			want: []issueKey{{"typ", "data.digest.changes.updates[]"}},
		},
		{
			name: "sort reverse and take keep element type", adapter: tf,
			when: `any(sort(data.digest.changes.updates), {.a == 1}) || any(reverse(data.digest.changes.updates), {.b == 1}) || any(take(data.digest.changes.updates, 2), {.c == 1})`,
			want: []issueKey{
				{"a", "data.digest.changes.updates[]"},
				{"b", "data.digest.changes.updates[]"},
				{"c", "data.digest.changes.updates[]"},
			},
		},
		{
			name: "chained list builtins keep element type", adapter: tf,
			when: `first(take(reverse(sortBy(filter(data.digest.changes.updates, {.count > 1}), .address)), 3)).addres == ""`,
			want: []issueKey{{"addres", "data.digest.changes.updates[]"}},
		},
		{
			name: "pipe form keeps element type", adapter: tf,
			when: `data.digest.changes.updates | sortBy(.address) | take(2) | any({.nope == 1})`,
			want: []issueKey{{"nope", "data.digest.changes.updates[]"}},
		},
		{
			name: "list builtins with valid fields are not flagged", adapter: tf,
			when: `any(sortBy(data.digest.changes.drift, .address), {.address == "x"}) && len(take(reverse(data.digest.changes.updates), 2)) > 0 && first(sort(data.digest.changes.updates[0].changed_keys ?? [])) == "x" && first(sortBy(data.digest.changes.updates, .count, "desc")).address != ""`,
		},
		{
			name: "list builtins over an unknown value stay unchecked", adapter: tf,
			when: `any(sortBy(meta.items, .x), {.anything == 1}) && any(take(meta.items, 2), {.anything == 1}) && any(reverse(meta.items), {.anything == 1}) && any(sort(meta.items), {.anything == 1})`,
		},
		{
			name: "list builtins over a scalar list yield no element fields", adapter: tf,
			when: `any(take(data.digest.changes.updates[0].changed_keys ?? [], 2), {#.anything == 1})`,
		},
		{
			name: "unknown callee is not an unknown root", adapter: tf,
			when: `foo(data.digest.changes.updatez)`,
			want: []issueKey{{"updatez", "data.digest.changes"}},
		},
		{
			name: "method property is not checked", adapter: tf,
			when: `data.digest.changes.updates.nosuch(1) == nil`,
		},
		{
			name: "coalesce takes left type", adapter: tf,
			when: `(data.digest.changes.updates ?? [])[0].nope == 1`,
			want: []issueKey{{"nope", "data.digest.changes.updates[]"}},
		},
		{
			name: "coalesce falls back to right type", adapter: tf,
			when: `first(meta.items ?? data.digest.changes.updates).addres == ""`,
			want: []issueKey{{"addres", "data.digest.changes.updates[]"}},
		},
		{
			name: "ternary with agreeing branches keeps type", adapter: tf,
			when: `(meta.x ? data.digest.changes.updates : data.digest.changes.updates)[0].foo == 1`,
			want: []issueKey{{"foo", "data.digest.changes.updates[]"}},
		},
		{
			name: "ternary with differing branches is unknown", adapter: tf,
			when: `(meta.x ? data.digest.changes.updates : data.digest.changes.moves)[0].foo == 1`,
		},
		{
			name: "pipe form checks predicate", adapter: tf,
			when: `data.digest.changes.updates | filter({.typ == "x"}) | len() > 0`,
			want: []issueKey{{"typ", "data.digest.changes.updates[]"}},
		},
		{
			name: "free-form map stops checking", adapter: tf,
			when: `any(data.digest.changes.creations.standalone_root, {.key_attributes.anything.deeper == 1})`,
		},
		{
			name: "stats keys are free", adapter: tf,
			when: `data.digest.stats.anything >= 1`,
		},
		{
			name: "anomalies typo", adapter: tf,
			when: `any(data.anomalies, {.codee == "X"})`,
			want: []issueKey{{"codee", "data.anomalies[]"}},
		},
		{
			name: "digest typo", adapter: tf,
			when: `data.digest.metadat.adapter == "x"`,
			want: []issueKey{{"metadat", "data.digest"}},
		},
		{
			name: "data typo", adapter: tf,
			when: `data.digests == nil`,
			want: []issueKey{{"digests", "data"}},
		},
		{
			name: "duplicate issues collapse", adapter: tf,
			when: `data.digest.changes.updatez == nil || data.digest.changes.updatez == []`,
			want: []issueKey{{"updatez", "data.digest.changes"}},
		},
		{
			name: "issues ordered by position", adapter: tf,
			when: `context.aaa == 1 && data.digest.changes.zzz == 1 && data.digest.changes.mmm == 1`,
			want: []issueKey{{"aaa", "context"}, {"zzz", "data.digest.changes"}, {"mmm", "data.digest.changes"}},
		},
		{
			name: "odd shapes do not break the walk", adapter: tf,
			when: `let x = [1, 2]; x[0] + 1 > 0 && [1, 2, 3][1:] != nil && {a: 1, (meta.k): 2}.a == 1 && (true ? 1 : 2) == 1 && 1..3 != nil && "a" matches "b" && not false`,
		},
		{
			name: "reduce keeps checking predicate", adapter: tf,
			when: `reduce(data.digest.changes.updates, {#acc + #.count}, 0) > 0 && reduce(data.digest.changes.updates, {#acc + #.cnt}, 0) > 0`,
			want: []issueKey{{"cnt", "data.digest.changes.updates[]"}},
		},
		{
			name: "k8s updated ok", adapter: k8s,
			when: `any(data.digest.changes.updated, {.kind == "Deployment"})`,
		},
		{
			name: "k8s terraform-only field", adapter: k8s,
			when: `data.digest.changes.creations == nil`,
			want: []issueKey{{"creations", "data.digest.changes"}},
		},
		{
			name: "k8s free-form key attributes", adapter: k8s,
			when: `any(data.digest.changes.created, {(.key_attributes ?? {}).replicas == 1})`,
		},
		{
			name: "terraform-only field on repo", adapter: repo,
			when: `any(data.digest.changes.updates, {.type == ""})`,
			want: []issueKey{{"updates", "data.digest.changes"}},
		},
		{
			name: "repo files typo", adapter: repo,
			when: `any(data.digest.changes.files, {.pth == ""})`,
			want: []issueKey{{"pth", "data.digest.changes.files[]"}},
		},
		{
			name: "repo anomaly evidence is free-form", adapter: repo,
			when: `any(data.anomalies, {.code == "REPO_X" && .evidence.anything == 1})`,
		},
		{
			name: "unknown adapter leaves changes free-form", adapter: "other",
			when: `data.digest.changes.anything.deep == 1 && data.digest.metadat == nil`,
			want: []issueKey{{"metadat", "data.digest"}},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			issues, err := checkWhenFields(tc.when, schemaForAdapter(tc.adapter))
			if err != nil {
				t.Fatalf("checkWhenFields(%q): %v", tc.when, err)
			}
			got := keysOf(issues)
			if len(got) == 0 {
				got = nil
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("checkWhenFields(%q)\n got %v\nwant %v", tc.when, got, tc.want)
			}
			for i := 1; i < len(issues); i++ {
				if issues[i-1].Pos > issues[i].Pos {
					t.Fatalf("issues not sorted by Pos: %v", issues)
				}
			}
		})
	}
}

func TestFieldIssuePositionAndKnown(t *testing.T) {
	tfSchema := schemaForAdapter(model.AdapterTerraform)

	t.Run("dot access points at the property", func(t *testing.T) {
		when := `data.digest.changes.updatez == nil`
		issues, err := checkWhenFields(when, tfSchema)
		if err != nil || len(issues) != 1 {
			t.Fatalf("issues=%v err=%v", issues, err)
		}
		if !strings.HasPrefix(when[issues[0].Pos:], "updatez") {
			t.Fatalf("Pos %d does not point at the field in %q", issues[0].Pos, when)
		}
		want := []string{"creations", "destructions", "drift", "failed_checks", "moves", "output_changes", "updates"}
		if !slices.Equal(issues[0].Known, want) {
			t.Fatalf("Known = %v, want %v", issues[0].Known, want)
		}
	})

	t.Run("string literal index points at the literal", func(t *testing.T) {
		when := `data.digest.changes["updatez"] == nil`
		issues, _ := checkWhenFields(when, tfSchema)
		if len(issues) != 1 || when[issues[0].Pos] != '"' {
			t.Fatalf("issues=%v", issues)
		}
	})

	t.Run("unknown root points at the identifier and lists env roots", func(t *testing.T) {
		when := `1 == 1 && dat.digest == nil`
		issues, _ := checkWhenFields(when, tfSchema)
		if len(issues) != 1 || !strings.HasPrefix(when[issues[0].Pos:], "dat") {
			t.Fatalf("issues=%v", issues)
		}
		want := []string{"context", "data", "meta", "schema_version", "stage"}
		if !slices.Equal(issues[0].Known, want) {
			t.Fatalf("Known = %v, want %v", issues[0].Known, want)
		}
	})

	t.Run("known list is a copy", func(t *testing.T) {
		issues, _ := checkWhenFields(`data.digest.changes.a == 1`, tfSchema)
		issues[0].Known[0] = "mutated"
		again, _ := checkWhenFields(`data.digest.changes.a == 1`, tfSchema)
		if again[0].Known[0] == "mutated" {
			t.Fatal("mutating an issue's Known list changed the schema")
		}
	})
}

func TestFieldIssueMessage(t *testing.T) {
	got := FieldIssue{Field: "updatez", Path: "data.digest.changes", Known: []string{"creations", "updates"}}.Message()
	want := `unknown field "updatez" in data.digest.changes (known: creations, updates)`
	if got != want {
		t.Fatalf("Message() = %q, want %q", got, want)
	}
}

func TestCheckWhenFieldsParseError(t *testing.T) {
	issues, err := checkWhenFields(`any(`, schemaForAdapter(model.AdapterTerraform))
	if err == nil {
		t.Fatalf("expected a parse error, got issues %v", issues)
	}
	if issues != nil {
		t.Fatalf("issues = %v, want nil on error", issues)
	}
}

func TestCheckWhenFieldsNilSchema(t *testing.T) {
	issues, err := checkWhenFields(`data.digest.whatever`, nil)
	if err != nil || issues != nil {
		t.Fatalf("issues=%v err=%v, want neither", issues, err)
	}
	if _, err := checkWhenFields(`any(`, nil); err == nil {
		t.Fatal("expected a parse error even without a schema")
	}
}

func TestSchemaForAdapterIsCachedAndConcurrencySafe(t *testing.T) {
	first := schemaForAdapter(model.AdapterTerraform)
	if first == nil {
		t.Fatal("nil schema")
	}
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if schemaForAdapter(model.AdapterTerraform) != first {
				t.Error("schema was rebuilt instead of cached")
			}
			if schemaForAdapter("tf") != first {
				t.Error("adapter alias did not resolve to the same schema")
			}
		}()
	}
	wg.Wait()
	if schemaForAdapter(model.AdapterKubernetes) == first {
		t.Fatal("different adapters share one schema")
	}
}

func TestAdaptersHavingPath(t *testing.T) {
	cases := []struct {
		name  string
		issue FieldIssue
		want  []string
	}{
		{"terraform only", FieldIssue{Field: "updates", Path: "data.digest.changes"}, []string{model.AdapterTerraform}},
		{"kubernetes only", FieldIssue{Field: "created", Path: "data.digest.changes"}, []string{model.AdapterKubernetes}},
		{"repo only", FieldIssue{Field: "files", Path: "data.digest.changes"}, []string{model.AdapterRepo}},
		{"typo exists nowhere", FieldIssue{Field: "updatez", Path: "data.digest.changes"}, nil},
		{"element path", FieldIssue{Field: "changed_keys", Path: "data.digest.changes.updates[]"}, []string{model.AdapterTerraform}},
		{"element path with wrong field", FieldIssue{Field: "nope", Path: "data.digest.changes.updates[]"}, nil},
		{"map value path", FieldIssue{Field: "after", Path: "data.digest.changes.updates[].diff.<key>"}, []string{model.AdapterTerraform}},
		{"path missing in other adapters", FieldIssue{Field: "kind", Path: "data.digest.changes.updated[]"}, []string{model.AdapterKubernetes}},
		{"shared path", FieldIssue{Field: "adapter", Path: "context"}, []string{model.AdapterTerraform, model.AdapterKubernetes, model.AdapterRepo}},
		{"env roots", FieldIssue{Field: "data", Path: "env"}, []string{model.AdapterTerraform, model.AdapterKubernetes, model.AdapterRepo}},
		{"env typo", FieldIssue{Field: "dat", Path: "env"}, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := adaptersHavingPath(tc.issue)
			if !slices.Equal(got, tc.want) {
				t.Fatalf("adaptersHavingPath(%+v) = %v, want %v", tc.issue, got, tc.want)
			}
		})
	}
}

func TestAdaptersHavingPathFromRealIssue(t *testing.T) {
	issues, err := checkWhenFields(`any(data.digest.changes.updates, {.address == ""})`, schemaForAdapter(model.AdapterKubernetes))
	if err != nil || len(issues) != 1 {
		t.Fatalf("issues=%v err=%v", issues, err)
	}
	if got := adaptersHavingPath(issues[0]); !slices.Equal(got, []string{model.AdapterTerraform}) {
		t.Fatalf("adaptersHavingPath = %v, want [terraform]", got)
	}
}

func TestRulePacksHaveNoFieldIssues(t *testing.T) {
	packs := map[string]string{
		"terraform.yaml":  model.AdapterTerraform,
		"kubernetes.yaml": model.AdapterKubernetes,
		"repo.yaml":       model.AdapterRepo,
	}
	total := 0
	for file, adapter := range packs {
		cfg, err := config.LoadFile(filepath.Join("..", "..", "rules", file))
		if err != nil {
			t.Fatalf("load %s: %v", file, err)
		}
		for _, rc := range cfg.Rules {
			if rc.Type != "expr" {
				continue
			}
			total++
			issues, err := checkWhenFields(rc.When, schemaForAdapter(adapter))
			if err != nil {
				t.Errorf("%s rule %q: %v", file, rc.Name, err)
			}
			for _, issue := range issues {
				t.Errorf("%s rule %q: %s", file, rc.Name, issue.Message())
			}
		}
	}
	if total != 24 {
		t.Fatalf("checked %d expr rules, want 24 (did a rule pack change?)", total)
	}
}

// coverValue fails for every object key in v that the schema does not know.
func coverValue(t *testing.T, s *fieldSchema, v any, path string) {
	t.Helper()
	if s == nil {
		return
	}
	switch val := v.(type) {
	case map[string]any:
		switch s.kind {
		case kindObject:
			for k, child := range val {
				f, ok := s.fields[k]
				if !ok {
					t.Errorf("%s: key %q missing from schema (known: %v)", path, k, s.names)
					continue
				}
				coverValue(t, f, child, path+"."+k)
			}
		case kindMap:
			for _, child := range val {
				coverValue(t, s.elem, child, path+".<key>")
			}
		}
	case []any:
		if s.kind == kindArray {
			for _, e := range val {
				coverValue(t, s.elem, e, path+"[]")
			}
		}
	}
}

func TestSchemaCoversGoldenDigests(t *testing.T) {
	dirs := map[string]string{
		"terraform": model.AdapterTerraform,
		"k8s":       model.AdapterKubernetes,
		"repo":      model.AdapterRepo,
	}
	checked := 0
	for dir, adapter := range dirs {
		files, err := filepath.Glob(filepath.Join("..", "..", "testdata", dir, "golden", "*.json"))
		if err != nil {
			t.Fatal(err)
		}
		digest := schemaForAdapter(adapter).fields["data"].fields["digest"]
		for _, f := range files {
			raw, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			var v any
			if err := json.Unmarshal(raw, &v); err != nil {
				t.Fatalf("%s: %v", f, err)
			}
			coverValue(t, digest, v, filepath.Base(f))
			checked++
		}
	}
	if checked < 10 {
		t.Fatalf("only %d golden digests found", checked)
	}
}

// marshalKeys returns the top-level keys of v's JSON encoding.
func marshalKeys(t *testing.T, v any) []string {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal %T: %v", v, err)
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("unmarshal %s: %v", raw, err)
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

func TestCustomMarshalOverridesMatchOutput(t *testing.T) {
	yes := true
	jd := &model.JSONDiff{Added: []model.JSONDiffEntry{{Path: "a", Value: 1}}}

	cases := []struct {
		typ    reflect.Type
		values []any
	}{
		{
			typ: reflect.TypeFor[model.AttrDiff](),
			values: []any{
				model.AttrDiff{Before: 1, After: 2},
				model.AttrDiff{Before: nil, After: nil},
				model.AttrDiff{Before: 1, AfterUnknown: true},
				model.AttrDiff{Before: 1, After: "x", AfterUnknown: true},
				model.AttrDiff{Before: 1, AfterUnknown: true, Redacted: true},
				model.AttrDiff{Before: 1, After: "x", AfterUnknown: true, Redacted: true},
				model.AttrDiff{Before: 1, After: 2, Redacted: true, ValueChanged: &yes},
				model.AttrDiff{Before: 1, After: 2, Redacted: true},
				model.AttrDiff{JSONDiff: jd},
				model.AttrDiff{Before: 1, After: 2, JSONDiff: jd},
			},
		},
		{
			typ: reflect.TypeFor[model.JSONDiffEntry](),
			values: []any{
				model.JSONDiffEntry{Path: "a", Value: 1},
				model.JSONDiffEntry{Path: "a", Value: nil},
				model.JSONDiffEntry{Path: "a", Before: 1, After: 2, IsChange: true},
				model.JSONDiffEntry{Path: "a", Before: nil, After: nil, IsChange: true},
			},
		},
		{
			typ: reflect.TypeFor[model.OutputChangeEntry](),
			values: []any{
				model.OutputChangeEntry{Name: "o", Actions: []string{"update"}},
				model.OutputChangeEntry{Name: "o", AfterUnknown: true},
				model.OutputChangeEntry{Name: "o", Sensitive: true},
				model.OutputChangeEntry{Name: "o", Sensitive: true, AfterUnknown: true},
				model.OutputChangeEntry{Name: "o", Sensitive: true, ValueChanged: &yes},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.typ.Name(), func(t *testing.T) {
			s := newSchemaBuilder().of(tc.typ)
			if s.kind != kindObject {
				t.Fatalf("%s did not resolve to an object schema", tc.typ)
			}
			union := map[string]bool{}
			for _, v := range tc.values {
				for _, k := range marshalKeys(t, v) {
					union[k] = true
					if _, ok := s.fields[k]; !ok {
						t.Errorf("%s emits %q for %+v, but the override omits it", tc.typ, k, v)
					}
				}
			}
			for k := range s.fields {
				if !union[k] {
					t.Errorf("%s override lists %q, but no representative value emits it", tc.typ, k)
				}
			}
		})
	}
}

func TestSchemaHasNoUnhandledCustomMarshalers(t *testing.T) {
	marshalerType := reflect.TypeFor[json.Marshaler]()
	seen := map[reflect.Type]bool{}
	var visit func(rt reflect.Type)
	visit = func(rt reflect.Type) {
		for {
			switch rt.Kind() {
			case reflect.Pointer, reflect.Slice, reflect.Array, reflect.Map:
				rt = rt.Elem()
				continue
			}
			break
		}
		if seen[rt] {
			return
		}
		seen[rt] = true
		if _, overridden := marshalOverrides[rt]; overridden {
			return
		}
		if rt.Implements(marshalerType) || reflect.PointerTo(rt).Implements(marshalerType) {
			t.Errorf("%s has a custom MarshalJSON but no schema override", rt)
			return
		}
		if rt.Kind() == reflect.Struct {
			for i := range rt.NumField() {
				visit(rt.Field(i).Type)
			}
		}
	}
	for _, rt := range []reflect.Type{
		reflect.TypeFor[hook.HookRequest](),
		reflect.TypeFor[hook.HookContext](),
		reflect.TypeFor[model.Digest](),
		reflect.TypeFor[model.Anomaly](),
		reflect.TypeFor[model.TerraformChanges](),
		reflect.TypeFor[model.KubernetesChanges](),
		reflect.TypeFor[model.RepoChanges](),
		reflect.TypeFor[model.JSONDiff](),
	} {
		visit(rt)
	}
	for rt := range marshalOverrides {
		if !rt.Implements(reflect.TypeFor[json.Marshaler]()) {
			t.Errorf("override for %s, which has no MarshalJSON", rt)
		}
	}
}

func TestSchemaBuilderHonoursTagsAndEmbedding(t *testing.T) {
	type Inner struct {
		FromInner string `json:"from_inner"`
	}
	type hidden struct {
		FromHidden string `json:"from_hidden"`
	}
	type sample struct {
		Inner
		hidden
		Renamed  string `json:"renamed,omitempty"`
		Untagged int
		Skipped  string `json:"-"`
		private  string
		Ptr      *Inner           `json:"ptr"`
		Items    []Inner          `json:"items"`
		Fixed    [2]Inner         `json:"fixed"`
		Lookup   map[string]Inner `json:"lookup"`
		Free     any              `json:"free"`
		FreeMap  map[string]any   `json:"free_map"`
		Raw      json.RawMessage  `json:"raw"`
	}
	_ = sample{}.private // keep the unexported field referenced for vet

	s := newSchemaBuilder().of(reflect.TypeFor[sample]())
	if s.kind != kindObject {
		t.Fatalf("kind = %v", s.kind)
	}
	for _, name := range []string{"from_inner", "from_hidden", "renamed", "Untagged", "ptr", "items", "fixed", "lookup", "free", "free_map", "raw"} {
		if _, ok := s.fields[name]; !ok {
			t.Errorf("field %q missing; have %v", name, s.names)
		}
	}
	for _, name := range []string{"Skipped", "private", "Inner", "hidden", "Renamed"} {
		if _, ok := s.fields[name]; ok {
			t.Errorf("field %q must not be present", name)
		}
	}
	if !slices.IsSorted(s.names) {
		t.Errorf("names not sorted: %v", s.names)
	}
	if s.fields["ptr"].kind != kindObject || s.fields["items"].kind != kindArray || s.fields["fixed"].kind != kindArray || s.fields["lookup"].kind != kindMap {
		t.Errorf("composite kinds wrong: ptr=%v items=%v fixed=%v lookup=%v",
			s.fields["ptr"].kind, s.fields["items"].kind, s.fields["fixed"].kind, s.fields["lookup"].kind)
	}
	if s.fields["lookup"].elem.kind != kindObject {
		t.Errorf("map value type not resolved: %v", s.fields["lookup"].elem.kind)
	}
	if s.fields["free"].kind != kindFree || s.fields["raw"].kind != kindFree || s.fields["free_map"].elem.kind != kindFree {
		t.Error("any / RawMessage must be free-form")
	}
	if s.fields["renamed"].kind != kindScalar {
		t.Errorf("string field kind = %v", s.fields["renamed"].kind)
	}
}

func TestSchemaBuilderDashTags(t *testing.T) {
	type skipped struct {
		Skipped string `json:"-"`
		Kept    string `json:"kept"`
	}
	type literal struct {
		Literal string `json:"-,"`
	}
	if got := newSchemaBuilder().of(reflect.TypeFor[skipped]()).names; !slices.Equal(got, []string{"kept"}) {
		t.Fatalf(`json:"-" must be skipped, names = %v`, got)
	}
	if got := newSchemaBuilder().of(reflect.TypeFor[literal]()).names; !slices.Equal(got, []string{"-"}) {
		t.Fatalf(`json:"-," must be named "-", names = %v`, got)
	}
}
