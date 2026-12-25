package rule

import (
	"slices"
	"strings"
	"testing"

	"github.com/ardikabs/anydiff/pkg/config"
	"github.com/ardikabs/anydiff/pkg/model"
)

func TestSchemaRootAndAdapters(t *testing.T) {
	for _, tc := range []struct {
		alias      string
		changesKey string
	}{
		{"tf", "updates"},
		{"k8s", "updated"},
		{"repo", "files"},
	} {
		t.Run(tc.alias, func(t *testing.T) {
			root, err := Schema(tc.alias)
			if err != nil {
				t.Fatalf("Schema(%q): %v", tc.alias, err)
			}
			if root.Type() != "object" {
				t.Fatalf("root.Type() = %q, want object", root.Type())
			}
			fieldNames := make([]string, 0, len(root.Fields()))
			for _, f := range root.Fields() {
				fieldNames = append(fieldNames, f.Name)
			}
			for _, want := range []string{"context", "data", "meta", "schema_version", "stage"} {
				if !slices.Contains(fieldNames, want) {
					t.Errorf("root fields %v missing %q", fieldNames, want)
				}
			}

			changes, err := root.Lookup("data.digest.changes." + tc.changesKey)
			if err != nil {
				t.Fatalf("Lookup(data.digest.changes.%s): %v", tc.changesKey, err)
			}
			if !strings.HasPrefix(changes.Type(), "[]") {
				t.Errorf("changes.%s type = %q, want slice", tc.changesKey, changes.Type())
			}
		})
	}

	if _, err := Schema("bogus"); err == nil {
		t.Fatal("expected error for unknown adapter")
	}
}

func TestSchemaLookupImplicitArraysAndMaps(t *testing.T) {
	root, err := Schema("tf")
	if err != nil {
		t.Fatalf("Schema(tf): %v", err)
	}

	for _, path := range []string{
		"data.digest.changes.updates.diff.acl.value_changed",
		"data.digest.changes.updates[].diff.<key>.value_changed",
		"data.digest.changes.updates[0].diff.*.value_changed",
	} {
		node, err := root.Lookup(path)
		if err != nil {
			t.Fatalf("Lookup(%q): %v", path, err)
		}
		if node.Type() != "boolean" {
			t.Errorf("Lookup(%q).Type() = %q, want boolean", path, node.Type())
		}
	}

	// Scalar types
	addr, err := root.Lookup("data.digest.changes.updates.address")
	if err != nil {
		t.Fatalf("Lookup(address): %v", err)
	}
	if addr.Type() != "string" {
		t.Errorf("address.Type() = %q, want string", addr.Type())
	}

	repo, err := Schema("repo")
	if err != nil {
		t.Fatalf("Schema(repo): %v", err)
	}
	adds, err := repo.Lookup("data.digest.changes.files.additions")
	if err != nil {
		t.Fatalf("Lookup(additions): %v", err)
	}
	if adds.Type() != "number" {
		t.Errorf("additions.Type() = %q, want number", adds.Type())
	}
}

func TestSchemaOptionalFlags(t *testing.T) {
	root, err := Schema("tf")
	if err != nil {
		t.Fatalf("Schema(tf): %v", err)
	}

	updates, err := root.Lookup("data.digest.changes.updates")
	if err != nil {
		t.Fatalf("Lookup(updates): %v", err)
	}
	byName := map[string]SchemaField{}
	for _, f := range updates.Fields() {
		byName[f.Name] = f
	}
	if !byName["diff"].Optional {
		t.Error("expected updates.diff to be optional")
	}
	if byName["type"].Optional {
		t.Error("expected updates.type to be required")
	}

	// marshalOverrides: OutputChangeEntry
	out, err := root.Lookup("data.digest.changes.output_changes")
	if err != nil {
		t.Fatalf("Lookup(output_changes): %v", err)
	}
	outByName := map[string]SchemaField{}
	for _, f := range out.Fields() {
		outByName[f.Name] = f
	}
	if outByName["name"].Optional {
		t.Error("expected output_changes.name to be required")
	}
	if !outByName["after_unknown"].Optional {
		t.Error("expected output_changes.after_unknown to be optional")
	}
	if !outByName["value_changed"].Optional {
		t.Error("expected output_changes.value_changed to be optional")
	}
}

func TestSchemaLookupUnknownFieldError(t *testing.T) {
	root, err := Schema("tf")
	if err != nil {
		t.Fatalf("Schema(tf): %v", err)
	}
	_, err = root.Lookup("data.digest.changes.updatez")
	if err == nil {
		t.Fatal("expected error for unknown field")
	}
	want := `unknown field "updatez" in data.digest.changes (known: creations, destructions, drift, failed_checks, moves, output_changes, updates)`
	if err.Error() != want {
		t.Fatalf("got %q, want %q", err.Error(), want)
	}
}

func TestFieldIssueMessageIncludesSchemaHint(t *testing.T) {
	rc := config.RuleConfig{Name: "typo", Adapter: "tf"}
	issue := FieldIssue{
		Field: "updatez",
		Path:  "data.digest.changes",
		Known: []string{"creations", "updates"},
	}
	msg, other := fieldIssueMessage(model.AdapterTerraform, rc, issue)
	if other {
		t.Fatal("expected otherAdapter=false when rule sets adapter")
	}
	wantSuffix := "; see: anydiff schema tf data.digest.changes"
	if !strings.HasSuffix(msg, wantSuffix) {
		t.Fatalf("got %q, want suffix %q", msg, wantSuffix)
	}
}
