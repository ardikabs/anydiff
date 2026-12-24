package render

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/ardikabs/anydiff/pkg/model"
)

const sarifSchemaPath = "../../testdata/sarif/sarif-schema-2.1.0.json"

var (
	sarifSchemaOnce sync.Once
	sarifSchema     *jsonschema.Schema
	sarifSchemaErr  error
)

// loadSARIFSchema compiles the vendored OASIS schema once. It is registered
// under its own id so no network fetch is attempted.
func loadSARIFSchema() (*jsonschema.Schema, error) {
	sarifSchemaOnce.Do(func() {
		f, err := os.Open(sarifSchemaPath)
		if err != nil {
			sarifSchemaErr = err
			return
		}
		defer f.Close()
		doc, err := jsonschema.UnmarshalJSON(f)
		if err != nil {
			sarifSchemaErr = err
			return
		}
		const id = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"
		c := jsonschema.NewCompiler()
		if err := c.AddResource(id, doc); err != nil {
			sarifSchemaErr = err
			return
		}
		sarifSchema, sarifSchemaErr = c.Compile(id)
	})
	return sarifSchema, sarifSchemaErr
}

func sarifValidationError(data []byte) error {
	sch, err := loadSARIFSchema()
	if err != nil {
		return fmt.Errorf("load SARIF schema: %w", err)
	}
	inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(data))
	if err != nil {
		return fmt.Errorf("output is not valid JSON: %w", err)
	}
	return sch.Validate(inst)
}

// validateSARIF fails t unless data validates against the vendored SARIF 2.1.0 schema.
func validateSARIF(t *testing.T, data []byte) {
	t.Helper()
	if err := sarifValidationError(data); err != nil {
		t.Fatalf("SARIF does not validate against the 2.1.0 schema: %v\n%s", err, data)
	}
}

func TestValidateSARIFRejectsInvalid(t *testing.T) {
	for name, doc := range map[string]string{
		"missing version": `{"runs":[]}`,
		"wrong version":   `{"version":"2.0.0","runs":[]}`,
		"bad level":       `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"x"}},"results":[{"level":"fatal","message":{"text":"m"}}]}]}`,
		"missing message": `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"x"}},"results":[{"level":"error"}]}]}`,
		"not json":        `nope`,
	} {
		if err := sarifValidationError([]byte(doc)); err == nil {
			t.Errorf("%s: expected a validation error", name)
		}
	}
	if err := sarifValidationError([]byte(`{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"x"}}}]}`)); err != nil {
		t.Errorf("minimal valid log rejected: %v", err)
	}
}

// renderSARIFDoc renders d, validates it against the schema, and returns the decoded log.
func renderSARIFDoc(t *testing.T, d *model.Digest) map[string]any {
	t.Helper()
	out, err := SARIF(d)
	if err != nil {
		t.Fatalf("SARIF: %v", err)
	}
	validateSARIF(t, out)
	var doc map[string]any
	if err := json.Unmarshal(out, &doc); err != nil {
		t.Fatalf("unmarshal: %v\n%s", err, out)
	}
	return doc
}

// at walks a decoded JSON value by map keys (string) and slice indexes (int).
func at(t *testing.T, v any, path ...any) any {
	t.Helper()
	for _, p := range path {
		switch k := p.(type) {
		case string:
			m, ok := v.(map[string]any)
			if !ok {
				t.Fatalf("at %v: %T is not an object", path, v)
			}
			v, ok = m[k]
			if !ok {
				t.Fatalf("at %v: missing key %q", path, k)
			}
		case int:
			s, ok := v.([]any)
			if !ok || k >= len(s) {
				t.Fatalf("at %v: %T has no index %d", path, v, k)
			}
			v = s[k]
		}
	}
	return v
}

func hasKey(t *testing.T, v any, path ...any) bool {
	t.Helper()
	parent := at(t, v, path[:len(path)-1]...)
	m, ok := parent.(map[string]any)
	if !ok {
		t.Fatalf("hasKey %v: parent %T is not an object", path, parent)
	}
	_, found := m[path[len(path)-1].(string)]
	return found
}

func oneRun(t *testing.T, doc map[string]any) map[string]any {
	t.Helper()
	runs, ok := doc["runs"].([]any)
	if !ok || len(runs) != 1 {
		t.Fatalf("want exactly one run, got %v", doc["runs"])
	}
	return runs[0].(map[string]any)
}

func sarifDigest(adapter string, anoms ...model.Anomaly) *model.Digest {
	d := model.NewDigest(adapter)
	d.HasChanges = true
	d.Anomalies = anoms
	return d
}

func TestSARIFEmptyDigest(t *testing.T) {
	doc := renderSARIFDoc(t, model.NewDigest("terraform"))

	if got := at(t, doc, "version"); got != "2.1.0" {
		t.Errorf("version = %v, want 2.1.0", got)
	}
	if got := at(t, doc, "$schema"); got != "https://json.schemastore.org/sarif-2.1.0.json" {
		t.Errorf("$schema = %v", got)
	}
	run := oneRun(t, doc)
	if results, ok := run["results"].([]any); !ok || len(results) != 0 {
		t.Errorf("results = %#v, want empty non-null array", run["results"])
	}
	if rules, ok := at(t, run, "tool", "driver", "rules").([]any); !ok || len(rules) != 0 {
		t.Errorf("rules = %#v, want empty non-null array", at(t, run, "tool", "driver", "rules"))
	}
	if got := at(t, run, "tool", "driver", "name"); got != "anydiff" {
		t.Errorf("driver name = %v", got)
	}
	if got := at(t, run, "tool", "driver", "informationUri"); got != "https://github.com/ardikabs/anydiff" {
		t.Errorf("informationUri = %v", got)
	}
	if got := at(t, run, "tool", "driver", "version"); got != model.AnalyzerVersion {
		t.Errorf("driver version = %v, want %v", got, model.AnalyzerVersion)
	}
}

func TestSARIFNilDigest(t *testing.T) {
	out, err := SARIF(nil)
	if err != nil {
		t.Fatalf("SARIF(nil): %v", err)
	}
	validateSARIF(t, out)
}

func TestSARIFLevelMapping(t *testing.T) {
	d := sarifDigest("terraform",
		anomaly("C_LOW", model.SeverityLow, "a.low", "low"),
		anomaly("C_CRIT", model.SeverityCritical, "a.crit", "crit"),
		anomaly("C_MED", model.SeverityMedium, "a.med", "med"),
		anomaly("C_HIGH", model.SeverityHigh, "a.high", "high"),
	)
	run := oneRun(t, renderSARIFDoc(t, d))

	var levels []string
	for i := range run["results"].([]any) {
		levels = append(levels, at(t, run, "results", i, "level").(string))
	}
	want := []string{"error", "error", "warning", "note"}
	if !reflect.DeepEqual(levels, want) {
		t.Fatalf("levels = %v, want %v (digest sort order CRITICAL, HIGH, MEDIUM, LOW)", levels, want)
	}
}

func TestSARIFUnknownSeverityOmitsLevel(t *testing.T) {
	d := sarifDigest("terraform", anomaly("C_X", model.Severity(""), "a.b", "s"))
	run := oneRun(t, renderSARIFDoc(t, d))
	if hasKey(t, run, "results", 0, "level") {
		t.Errorf("level should be omitted for an unknown severity")
	}
}

func TestSARIFRuleFromGlossary(t *testing.T) {
	d := sarifDigest("terraform", anomaly("TF_OUT_OF_BAND_DRIFT", model.SeverityMedium, "aws_s3_bucket.b", "drift"))
	d.AnomalyGlossary = map[string]model.AnomalyDescriptor{
		"TF_OUT_OF_BAND_DRIFT": {
			Code:            "TF_OUT_OF_BAND_DRIFT",
			Title:           "Out-of-band drift",
			Description:     "Resource changed outside Terraform.",
			Recommendation:  "Reconcile the drift.",
			DefaultSeverity: model.SeverityMedium,
			Source:          "builtin",
		},
	}
	run := oneRun(t, renderSARIFDoc(t, d))
	rule := at(t, run, "tool", "driver", "rules", 0).(map[string]any)

	checks := map[string]any{
		"id":                           "TF_OUT_OF_BAND_DRIFT",
		"name":                         "TfOutOfBandDrift",
		"shortDescription.text":        "Out-of-band drift",
		"fullDescription.text":         "Resource changed outside Terraform.",
		"help.text":                    "Reconcile the drift.",
		"defaultConfiguration.level":   "warning",
		"properties.security-severity": "5.5",
		"properties.source":            "builtin",
	}
	for path, want := range checks {
		var cur any = rule
		for _, k := range strings.Split(path, ".") {
			cur = at(t, cur, k)
		}
		if cur != want {
			t.Errorf("rule %s = %v, want %v", path, cur, want)
		}
	}
	if got := at(t, rule, "deprecatedIds"); !reflect.DeepEqual(got, []any{"OUT_OF_BAND_DRIFT"}) {
		t.Errorf("deprecatedIds = %v", got)
	}
	if got := at(t, rule, "properties", "tags"); !reflect.DeepEqual(got, []any{"anydiff", "terraform"}) {
		t.Errorf("tags = %v", got)
	}
	if got := at(t, run, "results", 0, "ruleId"); got != "TF_OUT_OF_BAND_DRIFT" {
		t.Errorf("ruleId = %v", got)
	}
	if got := at(t, run, "results", 0, "ruleIndex"); got != float64(0) {
		t.Errorf("ruleIndex = %v, want 0", got)
	}
}

func TestSARIFSecuritySeverityMapping(t *testing.T) {
	want := map[model.Severity]string{
		model.SeverityCritical: "9.5",
		model.SeverityHigh:     "8.0",
		model.SeverityMedium:   "5.5",
		model.SeverityLow:      "2.0",
	}
	wantLevel := map[model.Severity]string{
		model.SeverityCritical: "error",
		model.SeverityHigh:     "error",
		model.SeverityMedium:   "warning",
		model.SeverityLow:      "note",
	}
	for sev, ss := range want {
		d := sarifDigest("terraform", anomaly("C_X", sev, "a.b", "s"))
		d.AnomalyGlossary = map[string]model.AnomalyDescriptor{"C_X": {Code: "C_X", Title: "t", DefaultSeverity: sev}}
		run := oneRun(t, renderSARIFDoc(t, d))
		if got := at(t, run, "tool", "driver", "rules", 0, "properties", "security-severity"); got != ss {
			t.Errorf("%s: security-severity = %v, want %s", sev, got, ss)
		}
		if got := at(t, run, "tool", "driver", "rules", 0, "defaultConfiguration", "level"); got != wantLevel[sev] {
			t.Errorf("%s: default level = %v, want %s", sev, got, wantLevel[sev])
		}
	}
}

func TestSARIFRuleWithoutGlossary(t *testing.T) {
	d := sarifDigest("kubernetes", anomaly("CUSTOM_X", model.SeverityHigh, "v1/Pod/default/p", "s"))
	run := oneRun(t, renderSARIFDoc(t, d))
	rule := at(t, run, "tool", "driver", "rules", 0).(map[string]any)

	if rule["id"] != "CUSTOM_X" || rule["name"] != "CustomX" {
		t.Errorf("rule id/name = %v/%v", rule["id"], rule["name"])
	}
	if got := at(t, rule, "shortDescription", "text"); got != "CUSTOM_X" {
		t.Errorf("shortDescription.text = %v, want the code", got)
	}
	for _, k := range []string{"deprecatedIds", "defaultConfiguration", "fullDescription", "help"} {
		if _, ok := rule[k]; ok {
			t.Errorf("rule should omit %q: %v", k, rule)
		}
	}
	if hasKey(t, rule, "properties", "security-severity") || hasKey(t, rule, "properties", "source") {
		t.Errorf("properties should omit security-severity and source without a glossary entry: %v", rule["properties"])
	}
	if got := at(t, rule, "properties", "tags"); !reflect.DeepEqual(got, []any{"anydiff", "kubernetes"}) {
		t.Errorf("tags = %v", got)
	}
}

func TestSARIFRulesSortedAndDeduped(t *testing.T) {
	d := sarifDigest("terraform",
		anomaly("ZED", model.SeverityCritical, "a", "z1"),
		anomaly("ALPHA", model.SeverityHigh, "b", "a1"),
		anomaly("ZED", model.SeverityLow, "c", "z2"),
	)
	run := oneRun(t, renderSARIFDoc(t, d))

	rules := at(t, run, "tool", "driver", "rules").([]any)
	if len(rules) != 2 || rules[0].(map[string]any)["id"] != "ALPHA" || rules[1].(map[string]any)["id"] != "ZED" {
		t.Fatalf("rules = %v, want [ALPHA ZED]", rules)
	}
	results := run["results"].([]any)
	if len(results) != 3 {
		t.Fatalf("results = %d, want 3", len(results))
	}
	for i, r := range results {
		res := r.(map[string]any)
		idx := int(res["ruleIndex"].(float64))
		if got := rules[idx].(map[string]any)["id"]; got != res["ruleId"] {
			t.Errorf("result %d: ruleIndex %d resolves to %v, ruleId is %v", i, idx, got, res["ruleId"])
		}
	}
}

func TestSARIFRuleName(t *testing.T) {
	for code, want := range map[string]string{
		"TF_OUT_OF_BAND_DRIFT": "TfOutOfBandDrift",
		"K8S_PRIVILEGED":       "K8sPrivileged",
		"REPO_VERSION_DRIFT":   "RepoVersionDrift",
		"CUSTOM_X":             "CustomX",
		"lower_case":           "LowerCase",
		"DOUBLE__UNDERSCORE":   "DoubleUnderscore",
		"_LEADING":             "Leading",
		"SINGLE":               "Single",
		"":                     "",
	} {
		if got := sarifRuleName(code); got != want {
			t.Errorf("sarifRuleName(%q) = %q, want %q", code, got, want)
		}
	}
}

func TestSARIFLocations(t *testing.T) {
	repoChanges := &model.RepoChanges{Files: []model.RepoFileChange{
		{Path: "go.mod"},
		{Path: "new.go", OldPath: "old.go"},
		{Path: "docs/my file.md"},
		{Path: "pkg", Collapsed: true, Count: 5},
	}}

	tests := []struct {
		name     string
		adapter  string
		changes  any
		address  string
		wantURI  string // non-empty: physical location expected
		wantFQN  string
		wantKind string
		wantNone bool
	}{
		{name: "repo file", adapter: "repo", changes: repoChanges, address: "go.mod", wantURI: "go.mod"},
		{name: "repo renamed new path", adapter: "repo", changes: repoChanges, address: "new.go", wantURI: "new.go"},
		{name: "repo renamed old path", adapter: "repo", changes: repoChanges, address: "old.go", wantURI: "old.go"},
		{name: "repo uri escaped", adapter: "repo", changes: repoChanges, address: "docs/my file.md", wantURI: "docs/my%20file.md"},
		{name: "repo component", adapter: "repo", changes: repoChanges, address: "go", wantFQN: "go", wantKind: "object"},
		{name: "repo collapsed dir is not a file", adapter: "repo", changes: repoChanges, address: "pkg", wantFQN: "pkg", wantKind: "object"},
		{name: "repo without changes payload", adapter: "repo", address: "go.mod", wantFQN: "go.mod", wantKind: "object"},
		{name: "tf resource", adapter: "terraform", address: "aws_s3_bucket.b", wantFQN: "aws_s3_bucket.b", wantKind: "resource"},
		{name: "tf indexed module resource", adapter: "terraform", address: "module.net.aws_subnet.a[0]", wantFQN: "module.net.aws_subnet.a[0]", wantKind: "resource"},
		{name: "tf data source", adapter: "terraform", address: "data.aws_ami.x", wantFQN: "data.aws_ami.x", wantKind: "resource"},
		{name: "tf module", adapter: "terraform", address: "module.net", wantFQN: "module.net", wantKind: "module"},
		{name: "tf nested keyed module", adapter: "terraform", address: `module.a["x"].module.b`, wantFQN: `module.a["x"].module.b`, wantKind: "module"},
		{name: "tf module key with dots", adapter: "terraform", address: `module.a["x.y"]`, wantFQN: `module.a["x.y"]`, wantKind: "module"},
		{name: "tf module key with escaped quote", adapter: "terraform", address: `module.a["x\".y"].module.b[0]`, wantFQN: `module.a["x\".y"].module.b[0]`, wantKind: "module"},
		{name: "tf output", adapter: "terraform", address: "output.url", wantFQN: "output.url", wantKind: "object"},
		{name: "tf module output", adapter: "terraform", address: "module.net.output.url", wantFQN: "module.net.output.url", wantKind: "object"},
		{name: "tf check", adapter: "terraform", address: "check.health", wantFQN: "check.health", wantKind: "object"},
		{name: "k8s object", adapter: "kubernetes", address: "apps/v1/Deployment/prod/api", wantFQN: "apps/v1/Deployment/prod/api", wantKind: "resource"},
		{name: "unknown adapter", adapter: "custom", address: "thing", wantFQN: "thing", wantKind: "object"},
		{name: "empty address", adapter: "terraform", address: "", wantNone: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			d := sarifDigest(tc.adapter, anomaly("C_X", model.SeverityHigh, tc.address, "s"))
			d.Changes = tc.changes
			run := oneRun(t, renderSARIFDoc(t, d))

			if tc.wantNone {
				if hasKey(t, run, "results", 0, "locations") {
					t.Fatalf("locations should be omitted: %v", at(t, run, "results", 0))
				}
				return
			}
			if n := len(at(t, run, "results", 0, "locations").([]any)); n != 1 {
				t.Fatalf("locations = %d entries, want 1", n)
			}
			loc := at(t, run, "results", 0, "locations", 0).(map[string]any)
			if tc.wantURI != "" {
				if got := at(t, loc, "physicalLocation", "artifactLocation", "uri"); got != tc.wantURI {
					t.Errorf("uri = %v, want %v", got, tc.wantURI)
				}
				if got := at(t, loc, "physicalLocation", "artifactLocation", "uriBaseId"); got != "SRCROOT" {
					t.Errorf("uriBaseId = %v, want SRCROOT", got)
				}
				if _, ok := loc["logicalLocations"]; ok {
					t.Errorf("physical location must not also carry logicalLocations")
				}
				return
			}
			if _, ok := loc["physicalLocation"]; ok {
				t.Errorf("unexpected physicalLocation: %v", loc)
			}
			if got := at(t, loc, "logicalLocations", 0, "fullyQualifiedName"); got != tc.wantFQN {
				t.Errorf("fullyQualifiedName = %v, want %v", got, tc.wantFQN)
			}
			if got := at(t, loc, "logicalLocations", 0, "kind"); got != tc.wantKind {
				t.Errorf("kind = %v, want %v", got, tc.wantKind)
			}
		})
	}
}

func TestSARIFResultProperties(t *testing.T) {
	a := model.Anomaly{
		Code:           "C_X",
		Severity:       model.SeverityHigh,
		Address:        "aws_iam_role.r",
		ModuleManaged:  true,
		RiskTier:       model.RiskTierSecurity,
		Summary:        "role changed",
		Recommendation: "review it",
		Evidence:       map[string]any{"k": "v"},
	}
	run := oneRun(t, renderSARIFDoc(t, sarifDigest("terraform", a)))

	if got := at(t, run, "results", 0, "message", "text"); got != "role changed" {
		t.Errorf("message.text = %v", got)
	}
	props := at(t, run, "results", 0, "properties").(map[string]any)
	want := map[string]any{
		"severity":       "HIGH",
		"risk_tier":      "SECURITY",
		"module_managed": true,
		"recommendation": "review it",
		"evidence":       map[string]any{"k": "v"},
	}
	if !reflect.DeepEqual(props, want) {
		t.Errorf("properties = %v, want %v", props, want)
	}

	bare := oneRun(t, renderSARIFDoc(t, sarifDigest("terraform", anomaly("C_X", model.SeverityLow, "a.b", "s"))))
	got := at(t, bare, "results", 0, "properties").(map[string]any)
	if !reflect.DeepEqual(got, map[string]any{"severity": "LOW", "module_managed": false}) {
		t.Errorf("bare properties = %v, want only severity and module_managed", got)
	}
}

func TestSARIFRunProperties(t *testing.T) {
	d := sarifDigest("terraform", anomaly("C_X", model.SeverityLow, "a.b", "s"))
	d.Metadata.Tool = "terraform"
	d.Metadata.ToolVersion = "1.9.8"
	d.Metadata.FormatVersion = "1.2"
	d.Metadata.RedactedFieldsCount = 2
	d.Metadata.OmittedCount = 1
	d.Metadata.Dropped = []model.DroppedByHook{{Hook: "h", Count: 2, Addresses: []string{"a", "b"}}}
	d.Stats = map[string]int{"create": 3}
	run := oneRun(t, renderSARIFDoc(t, d))

	props := at(t, run, "properties").(map[string]any)
	want := map[string]any{
		"adapter":               "terraform",
		"tool":                  "terraform",
		"tool_version":          "1.9.8",
		"format_version":        "1.2",
		"has_changes":           true,
		"redacted_fields_count": float64(2),
		"omitted_count":         float64(1),
		"stats":                 map[string]any{"create": float64(3)},
		"dropped": []any{map[string]any{
			"hook": "h", "count": float64(2), "addresses": []any{"a", "b"},
		}},
	}
	if !reflect.DeepEqual(props, want) {
		t.Errorf("run properties = %v\nwant %v", props, want)
	}

	empty := oneRun(t, renderSARIFDoc(t, model.NewDigest("kubernetes")))
	eprops := at(t, empty, "properties").(map[string]any)
	for _, k := range []string{"tool", "tool_version", "format_version", "redacted_fields_count", "omitted_count", "stats", "dropped"} {
		if _, ok := eprops[k]; ok {
			t.Errorf("empty value %q should be omitted: %v", k, eprops)
		}
	}
}

func TestSARIFAdapterFallsBackToMetadata(t *testing.T) {
	d := sarifDigest("", anomaly("C_X", model.SeverityLow, "a.b", "s"))
	d.Metadata.Adapter = "terraform"
	run := oneRun(t, renderSARIFDoc(t, d))
	if got := at(t, run, "tool", "driver", "rules", 0, "properties", "tags"); !reflect.DeepEqual(got, []any{"anydiff", "terraform"}) {
		t.Errorf("tags = %v", got)
	}
	if got := at(t, run, "properties", "adapter"); got != "terraform" {
		t.Errorf("adapter = %v", got)
	}
}

func TestSARIFNoHTMLEscapingAndDeterministic(t *testing.T) {
	d := sarifDigest("terraform",
		anomaly("C_X", model.SeverityHigh, "a.b", "a <b> & c"),
		anomaly("C_Y", model.SeverityLow, "a.c", "other"),
	)
	d.Anomalies[0].Evidence = map[string]any{"z": 1, "a": []string{"<x>"}, "m": map[string]any{"q": "&"}}
	d.Stats = map[string]int{"b": 1, "a": 2}

	first, err := SARIF(d)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(first, []byte("a <b> & c")) {
		t.Errorf("summary must appear unescaped:\n%s", first)
	}
	if bytes.Contains(first, []byte("\\u003c")) || bytes.Contains(first, []byte("\\u0026")) {
		t.Errorf("HTML escaping must be disabled:\n%s", first)
	}
	if !bytes.HasSuffix(first, []byte("\n")) {
		t.Errorf("output should end with a newline")
	}
	for i := 0; i < 5; i++ {
		again, err := SARIF(d)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(first, again) {
			t.Fatalf("render %d differs:\n%s\n---\n%s", i, first, again)
		}
	}
}

func TestRenderWithOptionsSARIFIgnoresBudget(t *testing.T) {
	var anoms []model.Anomaly
	for i := 0; i < 20; i++ {
		anoms = append(anoms, anomaly("C_X", model.SeverityHigh, fmt.Sprintf("aws_s3_bucket.b%02d", i), "summary"))
	}
	d := sarifDigest("terraform", anoms...)

	out, truncated, err := RenderWithOptions(d, FormatSARIF, 10, Options{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if truncated {
		t.Error("SARIF must not be truncated by the output budget")
	}
	validateSARIF(t, out)
	var doc map[string]any
	if err := json.Unmarshal(out, &doc); err != nil {
		t.Fatal(err)
	}
	if n := len(oneRun(t, doc)["results"].([]any)); n != 20 {
		t.Errorf("results = %d, want all 20", n)
	}
}

func TestGoldenSARIFFilesValidateAgainstSchema(t *testing.T) {
	for _, dir := range []string{"terraform", "k8s", "repo"} {
		files, err := filepath.Glob(filepath.Join("..", "..", "testdata", dir, "golden", "*.golden.sarif"))
		if err != nil {
			t.Fatalf("glob %s goldens: %v", dir, err)
		}
		if len(files) == 0 {
			t.Fatalf("no SARIF goldens found for %s (run make update-golden)", dir)
		}
		for _, f := range files {
			t.Run(dir+"/"+filepath.Base(f), func(t *testing.T) {
				data, err := os.ReadFile(f)
				if err != nil {
					t.Fatalf("read %s: %v", f, err)
				}
				validateSARIF(t, data)
			})
		}
	}
}
