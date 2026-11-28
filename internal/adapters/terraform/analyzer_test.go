package terraform

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/ardikabs/anydiff/internal/redact"
	"github.com/ardikabs/anydiff/internal/render"
	"github.com/ardikabs/anydiff/pkg/config"
	"github.com/ardikabs/anydiff/pkg/model"
	tfjson "github.com/hashicorp/terraform-json"
)

func TestSensitiveRedactionFixture(t *testing.T) {
	plan, err := ParseFile("../../../testdata/terraform/sensitive_redaction.json")
	if err != nil {
		t.Fatalf("parse fixture: %v", err)
	}

	digest, err := Analyze(plan, Options{})
	if err != nil {
		t.Fatalf("analyze fixture: %v", err)
	}

	outBytes, err := render.JSON(digest)
	if err != nil {
		t.Fatalf("render JSON: %v", err)
	}
	outStr := string(outBytes)

	if strings.Contains(outStr, "SECRET_CANARY") {
		t.Fatalf("sensitive canary string leaked in serialized output:\n%s", outStr)
	}

	if digest.Metadata.RedactedFieldsCount != 11 {
		t.Fatalf("expected 11 redacted fields across changes, no-op, drift, and outputs, got %d", digest.Metadata.RedactedFieldsCount)
	}

	tc := model.TerraformChangesFromDigest(digest)
	if tc == nil || len(tc.Updates) != 2 {
		t.Fatalf("expected 2 updates, got %+v", tc)
	}

	var dbUpdate *model.UpdateEntry
	for i := range tc.Updates {
		if tc.Updates[i].Address == "module.db.aws_db_instance.primary" {
			dbUpdate = &tc.Updates[i]
		}
	}
	if dbUpdate == nil {
		t.Fatal("missing primary db update entry")
	}
	for _, k := range dbUpdate.ChangedKeys {
		if k == "unchanged_secret" {
			t.Fatal("unchanged_secret should not appear in changed_keys")
		}
	}

	pwDiff, ok := dbUpdate.Diff["password"]
	if !ok || pwDiff.Before != redact.RedactedSentinel || pwDiff.After != redact.RedactedSentinel ||
		pwDiff.ValueChanged == nil || !*pwDiff.ValueChanged {
		t.Fatalf("unexpected password diff: %+v", pwDiff)
	}

	rotDiff, ok := dbUpdate.Diff["rotated_key"]
	if !ok || rotDiff.Before != redact.RedactedSentinel || !rotDiff.AfterUnknown || rotDiff.ValueChanged != nil {
		t.Fatalf("unexpected rotated_key unknown redacted diff: %+v", rotDiff)
	}

	// Verify serialized JSON explicitly emits "value_changed": null for rotated_key.
	var decoded map[string]any
	if err := json.Unmarshal(outBytes, &decoded); err != nil {
		t.Fatalf("unmarshal rendered output: %v", err)
	}
	updates := decoded["changes"].(map[string]any)["updates"].([]any)
	var rawDB map[string]any
	for _, u := range updates {
		um := u.(map[string]any)
		if um["address"] == "module.db.aws_db_instance.primary" {
			rawDB = um
		}
	}
	rawRot := rawDB["diff"].(map[string]any)["rotated_key"].(map[string]any)
	if val, exists := rawRot["value_changed"]; !exists || val != nil {
		t.Fatalf("expected rotated_key value_changed to be JSON null, got exists=%v val=%v", exists, val)
	}
	if _, hasAfter := rawRot["after"]; hasAfter {
		t.Fatalf("expected rotated_key after to be omitted when after_unknown=true, got %v", rawRot["after"])
	}

	if len(tc.Drift) != 1 || tc.Drift[0].Address != "module.app.aws_secretsmanager_secret_version.api" {
		t.Fatalf("unexpected drift entries: %+v", tc.Drift)
	}
	if len(tc.OutputChanges) != 2 {
		t.Fatalf("expected 2 output_changes, got %d", len(tc.OutputChanges))
	}
}

func TestFreshVsExistingModuleFixture(t *testing.T) {
	plan, err := ParseFile("../../../testdata/terraform/fresh_vs_existing_module.json")
	if err != nil {
		t.Fatalf("parse fixture: %v", err)
	}

	digest, err := Analyze(plan, Options{})
	if err != nil {
		t.Fatalf("analyze fixture: %v", err)
	}
	tc := model.TerraformChangesFromDigest(digest)

	if len(tc.Creations.FreshModules) != 2 {
		t.Fatalf("expected 2 fresh modules (module.app[\"prod\"], module.a.module.flow_logs), got %+v", tc.Creations.FreshModules)
	}

	freshByAddr := make(map[string]model.FreshModule)
	for _, fm := range tc.Creations.FreshModules {
		freshByAddr[fm.ModuleAddress] = fm
	}

	appMod, ok := freshByAddr[`module.app["prod"]`]
	if !ok {
		t.Fatalf(`missing fresh module module.app["prod"]: %+v`, freshByAddr)
	}
	if appMod.Source != "registry.terraform.io/corp/service-app/aws" ||
		appMod.VersionConstraint != "~> 2.0" ||
		appMod.ResourceCount != 2 {
		t.Fatalf("unexpected app module metadata: %+v", appMod)
	}

	flowMod, ok := freshByAddr["module.a.module.flow_logs"]
	if !ok {
		t.Fatalf("missing fresh child module module.a.module.flow_logs: %+v", freshByAddr)
	}
	if flowMod.Source != "git::https://example.com/terraform-flow-logs.git?ref=v1.4.0" ||
		flowMod.VersionConstraint != ">= 1.4.0" ||
		flowMod.ResourceCount != 2 {
		t.Fatalf("unexpected flow_logs module metadata: %+v", flowMod)
	}

	if len(tc.Creations.ExistingModuleAdditions) != 1 ||
		tc.Creations.ExistingModuleAdditions[0].ModuleAddress != "module.a.module.b[0]" {
		t.Fatalf("expected module.a.module.b[0] in existing_module_additions, got %+v", tc.Creations.ExistingModuleAdditions)
	}

	if len(tc.Creations.StandaloneRoot) != 2 {
		t.Fatalf("expected 2 standalone_root creations, got %+v", tc.Creations.StandaloneRoot)
	}

	hasNewAnomaly := false
	hasChangeAnomaly := false
	for _, a := range digest.Anomalies {
		if a.Code == model.AnomalyStandaloneNewResource {
			if a.Address == "random_id.suffix" {
				t.Fatal("allowlisted random_id.suffix should not emit STANDALONE_NEW_RESOURCE")
			}
			if a.Address == "aws_s3_bucket.adhoc_exports" && a.Severity == model.SeverityHigh {
				hasNewAnomaly = true
			}
		}
		if a.Code == model.AnomalyStandaloneResourceChange && a.Address == "aws_instance.legacy_bastion" && a.Severity == model.SeverityLow {
			hasChangeAnomaly = true
		}
	}
	if !hasNewAnomaly || !hasChangeAnomaly {
		t.Fatalf("expected standalone anomalies for root creation and update, got %+v", digest.Anomalies)
	}
}

func TestImportAndForgetFixture(t *testing.T) {
	plan, err := ParseFile("../../../testdata/terraform/import_and_forget.json")
	if err != nil {
		t.Fatalf("parse fixture: %v", err)
	}

	digest, err := Analyze(plan, Options{})
	if err != nil {
		t.Fatalf("analyze fixture: %v", err)
	}
	tc := model.TerraformChangesFromDigest(digest)

	if digest.Stats[model.StatTotalEvaluated] != 8 {
		t.Fatalf("expected 8 managed resources evaluated (skipping data and ephemeral), got %d", digest.Stats[model.StatTotalEvaluated])
	}
	if digest.Stats[model.StatNoOpSkipped] != 0 {
		t.Fatalf("expected pure no-op import not to increment no_op_skipped, got %d", digest.Stats[model.StatNoOpSkipped])
	}
	if digest.Stats[model.StatImport] != 3 || digest.Stats[model.StatReplace] != 3 || digest.Stats[model.StatDelete] != 1 || digest.Stats[model.StatForget] != 1 {
		t.Fatalf("unexpected mutually exclusive stats: %+v", digest.Stats)
	}

	sum := digest.Stats[model.StatNoOpSkipped] + digest.Stats[model.StatFormattingOnlySkipped] +
		digest.Stats[model.StatCreate] + digest.Stats[model.StatUpdate] + digest.Stats[model.StatReplace] +
		digest.Stats[model.StatDelete] + digest.Stats[model.StatForget] + digest.Stats[model.StatImport] + digest.Stats[model.StatMoved]
	if sum != digest.Stats[model.StatTotalEvaluated] {
		t.Fatalf("stats sum %d != total_evaluated %d", sum, digest.Stats[model.StatTotalEvaluated])
	}

	if len(tc.Creations.Imports) != 3 {
		t.Fatalf("expected 3 imports, got %+v", tc.Creations.Imports)
	}

	foundNoOpImport := false
	for _, imp := range tc.Creations.Imports {
		if imp.Address == "module.legacy.aws_s3_bucket.archive" &&
			imp.ImportID == "corp-legacy-archive" &&
			len(imp.Actions) == 1 && imp.Actions[0] == "no-op" {
			foundNoOpImport = true
		}
	}
	if !foundNoOpImport {
		t.Fatalf("pure no-op import missing from creations.imports: %+v", tc.Creations.Imports)
	}

	if len(tc.Updates) != 1 || tc.Updates[0].Address != "module.legacy.aws_security_group.imported_sg" {
		t.Fatalf("expected accompanying update from import in updates, got %+v", tc.Updates)
	}

	if len(tc.Destructions.Replacements) != 4 {
		t.Fatalf("expected 4 replacements (3 pure + 1 from import), got %d", len(tc.Destructions.Replacements))
	}
	if len(tc.Destructions.PureRemovals) != 1 || tc.Destructions.PureRemovals[0].ActionReason != "delete_because_count_index" {
		t.Fatalf("unexpected pure removals: %+v", tc.Destructions.PureRemovals)
	}
	if len(tc.Destructions.Forgets) != 1 || tc.Destructions.Forgets[0].Address != "module.legacy.aws_sqs_queue.deprecated" {
		t.Fatalf("unexpected forgets: %+v", tc.Destructions.Forgets)
	}

	var hasCriticalDB, hasHighCreateFirst, hasUnknownTrigger bool
	for _, a := range digest.Anomalies {
		switch {
		case a.Code == model.AnomalyDestructiveStatefulChange &&
			a.Address == "module.legacy.aws_db_instance.imported_replace" &&
			a.Severity == model.SeverityCritical:
			hasCriticalDB = true
		case a.Code == model.AnomalyDestructiveStatefulChange &&
			a.Address == "module.legacy.aws_s3_bucket.staging_logs" &&
			a.Severity == model.SeverityHigh:
			hasHighCreateFirst = true
		case a.Code == model.AnomalyUnknownReplaceTrigger &&
			a.Address == "module.network.aws_subnet.cascade":
			hasUnknownTrigger = true
		}
	}
	if !hasCriticalDB || !hasHighCreateFirst || !hasUnknownTrigger {
		t.Fatalf("missing expected anomalies (db=%v s3=%v unk=%v): %+v",
			hasCriticalDB, hasHighCreateFirst, hasUnknownTrigger, digest.Anomalies)
	}
}

func TestImportsAllActionsMovesChecksOutputsAndDeterminism(t *testing.T) {
	rawPlan := `{
		"format_version": "1.0",
		"terraform_version": "1.1.9",
		"resource_changes": [
			{
				"address": "module.a.aws_instance.imp_create",
				"module_address": "module.a",
				"mode": "managed",
				"type": "aws_instance",
				"name": "imp_create",
				"change": {
					"actions": ["create"],
					"importing": {"id": "i-123"},
					"before": null,
					"after": {"ami": "ami-1"}
				}
			},
			{
				"address": "module.a.aws_s3_bucket.imp_cbd",
				"module_address": "module.a",
				"mode": "managed",
				"type": "aws_s3_bucket",
				"name": "imp_cbd",
				"change": {
					"actions": ["create", "delete"],
					"importing": {"id": "bucket-cbd"},
					"before": {"bucket": "old"},
					"after": {"bucket": "new"}
				}
			},
			{
				"address": "module.a.aws_iam_role.jobs_worker",
				"module_address": "module.a",
				"mode": "managed",
				"type": "aws_iam_role",
				"name": "jobs_worker",
				"previous_address": "module.a.aws_iam_role.worker",
				"change": {
					"actions": ["no-op"],
					"before": {"name": "worker"},
					"after": {"name": "worker"}
				}
			},
			{
				"address": "module.a.aws_iam_role.mutated_move",
				"module_address": "module.a",
				"mode": "managed",
				"type": "aws_iam_role",
				"name": "mutated_move",
				"previous_address": "module.a.aws_iam_role.old_move",
				"change": {
					"actions": ["update"],
					"before": {"name": "old"},
					"after": {"name": "new"}
				}
			}
		],
		"output_changes": {
			"legacy_endpoint": {
				"actions": ["delete"],
				"before": "https://old.example.com",
				"after": null
			}
		},
		"checks": [
			{
				"address": {"to_display": "check.tls_cert_expiry", "kind": "check", "name": "tls_cert_expiry"},
				"status": "fail",
				"instances": [
					{
						"address": {"to_display": "check.tls_cert_expiry"},
						"status": "fail",
						"problems": [{"message": "Certificate expires in less than 14 days."}]
					}
				]
			}
		]
	}`

	runOnce := func() [32]byte {
		plan, err := ParseBytes([]byte(rawPlan))
		if err != nil {
			t.Fatalf("parse: %v", err)
		}
		digest, err := Analyze(plan, Options{})
		if err != nil {
			t.Fatalf("analyze: %v", err)
		}
		out, err := render.JSON(digest)
		if err != nil {
			t.Fatalf("render: %v", err)
		}
		return sha256.Sum256(out)
	}

	h1 := runOnce()
	h2 := runOnce()
	if h1 != h2 {
		t.Fatalf("non-deterministic output: %x != %x", h1, h2)
	}
}

func TestDiffTruncationUTF8Safe(t *testing.T) {
	cfg := config.Default()
	cfg.MaxDiffBytes = 150

	plan := &Plan{
		FormatVersion:    "1.2",
		TerraformVersion: "1.9.8",
		ResourceChanges: []*tfjson.ResourceChange{
			{
				Address:       "module.app.aws_iam_policy.big",
				ModuleAddress: "module.app",
				Mode:          tfjson.ManagedResourceMode,
				Type:          "aws_iam_policy",
				Name:          "big",
				Change: &tfjson.Change{
					Actions: tfjson.Actions{tfjson.ActionUpdate},
					Before: map[string]any{
						"description": strings.Repeat("こんにちは世界🚀", 30),
						"name":        "old-name",
					},
					After: map[string]any{
						"description": strings.Repeat("Updated-日本語-🔒", 30),
						"name":        "new-name",
					},
				},
			},
		},
	}

	digest, err := Analyze(plan, Options{Config: cfg})
	if err != nil {
		t.Fatalf("analyze: %v", err)
	}
	tc := model.TerraformChangesFromDigest(digest)
	if len(tc.Updates) != 1 || !tc.Updates[0].DiffTruncated {
		t.Fatalf("expected DiffTruncated=true, got %+v", tc.Updates)
	}
	out, err := render.JSON(digest)
	if err != nil {
		t.Fatalf("render JSON: %v", err)
	}
	if !utf8.Valid(out) {
		t.Fatal("rendered JSON is not valid UTF-8")
	}
}

func generate50MBPlanBytes(t testing.TB) []byte {
	t.Helper()

	var sb strings.Builder
	sb.Grow(52 * 1024 * 1024)

	largeBlob := strings.Repeat("attr-padding-value-0123456789abcdef-", 305) // ~11 KB per copy
	sb.WriteString(`{"format_version":"1.2","terraform_version":"1.9.8",`)

	// Large planned_values (~24 MB) to verify the slim parser skips it efficiently.
	sb.WriteString(`"planned_values":{"root_module":{"resources":[`)
	for i := 0; i < 2400; i++ {
		if i > 0 {
			sb.WriteByte(',')
		}
		fmt.Fprintf(&sb, `{"address":"module.svc.aws_instance.node[%d]","values":{"id":"i-%06d","blob":"%s"}}`, i, i, largeBlob)
	}
	sb.WriteString(`]}},`)

	// Large prior_state with heavy resources[].values (~24 MB) plus child modules.
	sb.WriteString(`"prior_state":{"format_version":"1.0","values":{"root_module":{"child_modules":[{"address":"module.svc","resources":[`)
	for i := 0; i < 2400; i++ {
		if i > 0 {
			sb.WriteByte(',')
		}
		fmt.Fprintf(&sb, `{"address":"module.svc.aws_instance.node[%d]","values":{"id":"i-%06d","blob":"%s"}}`, i, i, largeBlob)
	}
	sb.WriteString(`]}]}}},`)

	// 2,400 managed resource_changes (mix of no-op, create, update, replace, import).
	sb.WriteString(`"resource_changes":[`)
	for i := 0; i < 2400; i++ {
		if i > 0 {
			sb.WriteByte(',')
		}
		switch {
		case i%50 == 0:
			fmt.Fprintf(&sb, `{"address":"module.svc.aws_db_instance.db[%d]","module_address":"module.svc","mode":"managed","type":"aws_db_instance","name":"db","index":%d,"change":{"actions":["update"],"before":{"identifier":"db-%d","password":"secret-%d"},"after":{"identifier":"db-%d","password":"new-secret-%d"},"before_sensitive":{"password":true},"after_sensitive":{"password":true}}}`, i, i, i, i, i, i)
		case i%40 == 1:
			fmt.Fprintf(&sb, `{"address":"module.new_mod.aws_subnet.sub[%d]","module_address":"module.new_mod","mode":"managed","type":"aws_subnet","name":"sub","index":%d,"change":{"actions":["create"],"before":null,"after":{"cidr_block":"10.1.%d.0/24"},"after_unknown":{"id":true}}}`, i, i, i%250)
		case i%60 == 2:
			fmt.Fprintf(&sb, `{"address":"module.svc.aws_s3_bucket.imp[%d]","module_address":"module.svc","mode":"managed","type":"aws_s3_bucket","name":"imp","index":%d,"change":{"actions":["no-op"],"importing":{"id":"b-%d"},"before":{"bucket":"b-%d"},"after":{"bucket":"b-%d"}}}`, i, i, i, i, i)
		default:
			fmt.Fprintf(&sb, `{"address":"module.svc.aws_instance.node[%d]","module_address":"module.svc","mode":"managed","type":"aws_instance","name":"node","index":%d,"change":{"actions":["no-op"],"before":{"id":"i-%06d","instance_type":"t3.medium"},"after":{"id":"i-%06d","instance_type":"t3.medium"}}}`, i, i, i, i)
		}
	}
	sb.WriteString(`]}`)

	data := []byte(sb.String())
	if len(data) < 50*1024*1024 {
		t.Fatalf("expected >= 50 MiB synthetic plan, got %d bytes", len(data))
	}
	return data
}

func BenchmarkTerraform50MBPlan(b *testing.B) {
	data := generate50MBPlanBytes(b)
	b.Logf("synthetic plan size: %.2f MB", float64(len(data))/(1024*1024))
	b.ReportAllocs()
	b.ResetTimer()

	for i := 0; i < b.N; i++ {
		plan, err := ParseBytes(data)
		if err != nil {
			b.Fatalf("parse: %v", err)
		}
		digest, err := Analyze(plan, Options{})
		if err != nil {
			b.Fatalf("analyze: %v", err)
		}
		if _, err := render.JSON(digest); err != nil {
			b.Fatalf("render: %v", err)
		}
	}
}

func TestAttrDiffAndJSONDiffRoundTripLossless(t *testing.T) {
	plan, err := ParseFile("../../../testdata/terraform/sensitive_redaction.json")
	if err != nil {
		t.Fatalf("parse sensitive: %v", err)
	}
	origDigest, err := Analyze(plan, Options{})
	if err != nil {
		t.Fatalf("analyze: %v", err)
	}
	b, err := json.Marshal(origDigest)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var roundTripped model.Digest
	if err := json.Unmarshal(b, &roundTripped); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if _, ok := roundTripped.Changes.(*model.TerraformChanges); !ok {
		t.Fatalf("expected round-tripped Changes decoded as *model.TerraformChanges, got %T", roundTripped.Changes)
	}
	b2, err := json.Marshal(&roundTripped)
	if err != nil {
		t.Fatalf("remarshal: %v", err)
	}
	if string(b) != string(b2) {
		t.Fatalf("lossy roundtrip on redacted AttrDiff:\n1: %s\n2: %s", string(b), string(b2))
	}

	// Also test JSONDiffEntry roundtrip on embedded_json_policy.json.
	p2, err := ParseFile("../../../testdata/terraform/embedded_json_policy.json")
	if err != nil {
		t.Fatalf("parse policy: %v", err)
	}
	d2, err := Analyze(p2, Options{})
	if err != nil {
		t.Fatalf("analyze policy: %v", err)
	}
	jb1, _ := json.Marshal(d2)
	var rt2 model.Digest
	if err := json.Unmarshal(jb1, &rt2); err != nil {
		t.Fatalf("unmarshal policy digest: %v", err)
	}
	jb2, _ := json.Marshal(&rt2)
	if string(jb1) != string(jb2) {
		t.Fatalf("lossy roundtrip on JSONDiff:\n1: %s\n2: %s", string(jb1), string(jb2))
	}
}

func TestTriggeredGlossaryWithoutHooks(t *testing.T) {
	// 1. Clean plan with zero anomalies must omit anomaly_glossary completely.
	cleanPlan := &Plan{
		FormatVersion: "1.2",
		ResourceChanges: []*tfjson.ResourceChange{
			{
				Address:       "module.app.aws_instance.ok",
				ModuleAddress: "module.app",
				Mode:          tfjson.ManagedResourceMode,
				Type:          "aws_instance",
				Name:          "ok",
				Change: &tfjson.Change{
					Actions: tfjson.Actions{tfjson.ActionUpdate},
					Before:  map[string]any{"instance_type": "t3.micro"},
					After:   map[string]any{"instance_type": "t3.small"},
				},
			},
		},
	}
	cleanDigest, err := Analyze(cleanPlan, Options{})
	if err != nil {
		t.Fatalf("Analyze clean: %v", err)
	}
	if cleanDigest.AnomalyGlossary != nil {
		t.Fatalf("expected nil AnomalyGlossary on clean plan, got %+v", cleanDigest.AnomalyGlossary)
	}
	cleanJSON, _ := render.JSON(cleanDigest)
	if strings.Contains(string(cleanJSON), "anomaly_glossary") {
		t.Fatalf("expected anomaly_glossary omitted on clean plan JSON: %s", string(cleanJSON))
	}

	// 2. Built-in plan triggers ONLY OUT_OF_BAND_DRIFT -> glossary contains ONLY OUT_OF_BAND_DRIFT.
	sensPlan, err := ParseFile("../../../testdata/terraform/sensitive_redaction.json")
	if err != nil {
		t.Fatalf("parse sensitive: %v", err)
	}
	sensDigest, err := Analyze(sensPlan, Options{})
	if err != nil {
		t.Fatalf("analyze sensitive: %v", err)
	}
	if len(sensDigest.AnomalyGlossary) != 1 {
		t.Fatalf("expected strictly 1 triggered glossary entry, got %+v", sensDigest.AnomalyGlossary)
	}
	if _, ok := sensDigest.AnomalyGlossary[model.AnomalyOutOfBandDrift]; !ok {
		t.Fatalf("expected OUT_OF_BAND_DRIFT in glossary, got %+v", sensDigest.AnomalyGlossary)
	}
	if _, ok := sensDigest.AnomalyGlossary[model.AnomalyCountIndexShift]; ok {
		t.Fatal("untriggered COUNT_INDEX_SHIFT must not appear in anomaly_glossary")
	}
}

func TestTerraformMarkdownAndBudgetEnforcement(t *testing.T) {
	d := model.NewTerraformDigest()
	d.HasChanges = true
	d.Metadata.ToolVersion = "1.9.8"
	d.Metadata.FormatVersion = "1.2"
	d.Stats[model.StatTotalEvaluated] = 25
	d.Stats[model.StatUpdate] = 25
	d.Anomalies = []model.Anomaly{
		{
			Code:     model.AnomalyDestructiveStatefulChange,
			Severity: model.SeverityCritical,
			Address:  "aws_db_instance.primary",
			RiskTier: model.RiskTierStateful,
			Summary:  "Critical DB replacement.",
		},
	}
	tc := model.TerraformChangesFromDigest(d)
	tc.Creations.FreshModules = []model.FreshModule{
		{
			ModuleAddress:     "module.audit",
			Source:            "git::https://example.com/audit.git",
			VersionConstraint: "~> 1.0",
			ResourceCount:     3,
			RiskTiers:         []model.RiskTier{model.RiskTierStateful, model.RiskTierSecurity},
		},
	}
	tc.Creations.ExistingModuleAdditions = []model.ModuleAddition{
		{
			Collapsed:       true,
			ModuleAddress:   "module.network",
			Type:            "aws_route",
			RiskTier:        model.RiskTierNetwork,
			Count:           10,
			SampleAddresses: []string{`module.network.aws_route.r["a"]`, `module.network.aws_route.r["b"]`},
		},
	}
	tc.Destructions.Replacements = []model.ReplacementEntry{
		{
			Address:      "aws_db_instance.primary",
			Type:         "aws_db_instance",
			Order:        "destroy_before_create",
			RiskTier:     model.RiskTierStateful,
			ReplacePaths: [][]any{{"engine"}},
			Diff: map[string]model.AttrDiff{
				"engine": {Before: "postgres", After: "mysql"},
			},
		},
	}
	vc := true
	tc.Updates = append(tc.Updates, model.UpdateEntry{
		Address:     "module.db.aws_db_instance.primary",
		RiskTier:    model.RiskTierStateful,
		ChangedKeys: []string{"password"},
		Diff: map[string]model.AttrDiff{
			"password": {Before: "[REDACTED]", After: "[REDACTED]", Redacted: true, ValueChanged: &vc},
		},
	})
	for i := 0; i < 20; i++ {
		tc.Updates = append(tc.Updates, model.UpdateEntry{
			Address:     fmt.Sprintf("module.app.aws_instance.worker[%02d]", i),
			Type:        "aws_instance",
			RiskTier:    model.RiskTierStandard,
			ChangedKeys: []string{"user_data"},
			Diff: map[string]model.AttrDiff{
				"user_data": {Before: strings.Repeat("a", 80), After: strings.Repeat("b", 80)},
			},
		})
	}

	mdFull, err := render.Markdown(d, Adapter{})
	if err != nil {
		t.Fatalf("Markdown: %v", err)
	}
	if !strings.Contains(string(mdFull), "### Fresh Modules (1)") ||
		!strings.Contains(string(mdFull), "[COLLAPSED x10]") ||
		!strings.Contains(string(mdFull), "`password`: `[REDACTED]` -> `[REDACTED]` (value_changed: true)") {
		t.Fatalf("missing expected Terraform markdown sections:\n%s", string(mdFull))
	}

	jsonOut, err := render.JSONWithBudget(d, 1700, Adapter{})
	if err != nil {
		t.Fatalf("JSONWithBudget: %v", err)
	}
	if len(jsonOut) > 1700 {
		t.Fatalf("expected JSON length <= 1700, got %d", len(jsonOut))
	}
	var decoded model.Digest
	if err := json.Unmarshal(jsonOut, &decoded); err != nil {
		t.Fatalf("unmarshal budgeted JSON: %v", err)
	}
	if !decoded.Metadata.Truncated || decoded.Metadata.OmittedCount == 0 {
		t.Fatalf("expected truncated=true and omitted_count>0, got %+v", decoded.Metadata)
	}
	if decoded.Stats[model.StatTotalEvaluated] != 25 || len(decoded.Anomalies) != 1 {
		t.Fatalf("expected stats and anomalies preserved, stats=%+v anoms=%+v", decoded.Stats, decoded.Anomalies)
	}

	mdOut, err := render.MarkdownWithBudget(d, 1300, Adapter{})
	if err != nil {
		t.Fatalf("MarkdownWithBudget: %v", err)
	}
	if len(mdOut) > 1300 {
		t.Fatalf("expected Markdown length <= 1300, got %d\n%s", len(mdOut), string(mdOut))
	}
	if !strings.Contains(string(mdOut), "**Truncated:**") || !strings.Contains(string(mdOut), "DESTRUCTIVE_STATEFUL_CHANGE") {
		t.Fatalf("expected truncation notice and preserved anomaly in Markdown:\n%s", string(mdOut))
	}

	// Original digest passed by caller must remain untouched.
	if d.Metadata.Truncated || len(tc.Updates) != 21 {
		t.Fatal("budgeted rendering must not mutate caller's Digest")
	}
}
