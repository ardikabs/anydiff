package render

import (
	"bytes"
	"testing"

	"github.com/ardikabs/anydiff/pkg/model"
)

func TestJSONDeterministicAndNoHTMLEscape(t *testing.T) {
	d := model.NewTerraformDigest()
	d.Anomalies = append(d.Anomalies,
		model.Anomaly{
			Code:     model.AnomalyStandaloneResourceChange,
			Severity: model.SeverityLow,
			Address:  "aws_instance.z",
			Summary:  "low",
		},
		model.Anomaly{
			Code:     model.AnomalyDestructiveStatefulChange,
			Severity: model.SeverityCritical,
			Address:  `module.app["a&b"].aws_s3_bucket.data`,
			Summary:  "a -> b & <tag>",
		},
	)

	out1, err := JSON(d)
	if err != nil {
		t.Fatalf("render 1: %v", err)
	}
	out2, err := JSON(d)
	if err != nil {
		t.Fatalf("render 2: %v", err)
	}
	if !bytes.Equal(out1, out2) {
		t.Fatal("expected identical output across consecutive renders")
	}
	if bytes.Contains(out1, []byte(`\u0026`)) || bytes.Contains(out1, []byte(`\u003c`)) {
		t.Fatalf("HTML escaping should be disabled, got %s", string(out1))
	}
	if !bytes.Contains(out1, []byte(`"schema_version":"1"`)) || !bytes.Contains(out1, []byte(`"adapter":"terraform"`)) {
		t.Fatalf("expected digest envelope fields, got %s", string(out1))
	}
	if !bytes.Contains(out1, []byte(`"updates":[]`)) {
		t.Fatalf("expected empty non-nil slices as [], got %s", string(out1))
	}
	// Verify CRITICAL anomaly appears before LOW anomaly.
	idxCrit := bytes.Index(out1, []byte(`"CRITICAL"`))
	idxLow := bytes.Index(out1, []byte(`"LOW"`))
	if idxCrit < 0 || idxLow < 0 || idxCrit > idxLow {
		t.Fatalf("expected CRITICAL sorted before LOW, got %s", string(out1))
	}
}
