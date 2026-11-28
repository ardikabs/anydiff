package detectors

import (
	"fmt"
	"testing"

	"github.com/ardikabs/anydiff/internal/detector"
	"github.com/ardikabs/anydiff/pkg/config"
	"github.com/ardikabs/anydiff/pkg/model"
	tfjson "github.com/hashicorp/terraform-json"
)

func TestUnmappedRenameDetectorSmallAndBucketed(t *testing.T) {
	det := UnmappedRenameDetector{}

	// Empty managed list.
	if anoms, err := det.Detect(&detector.DetectContext{Config: config.Default(), AdapterData: &DetectData{}}); err != nil || len(anoms) != 0 {
		t.Fatalf("expected no anomalies for empty managed list, got %+v err=%v", anoms, err)
	}

	t.Run("small group pairwise matching with conflict exclusion and overrides", func(t *testing.T) {
		cfg := config.Default()
		cfg.UnmappedRenameSimilarity = 0 // default 0.75
		ctx := &detector.DetectContext{
			Adapter:   model.AdapterTerraform,
			Config:    cfg,
			Explained: map[string]struct{}{"aws_s3_bucket.explained": {}},
			RiskTierOverrides: map[string]model.RiskTier{
				"module.app.aws_s3_bucket.new_logs": model.RiskTierSecurity,
			},
			AdapterData: &DetectData{
				Managed: []*tfjson.ResourceChange{
					nil,
					{Address: "aws_s3_bucket.explained", Type: "aws_s3_bucket", Change: &tfjson.Change{Actions: tfjson.Actions{tfjson.ActionDelete}}},
					{Address: "aws_s3_bucket.moved", PreviousAddress: "aws_s3_bucket.prev", Type: "aws_s3_bucket", Change: &tfjson.Change{Actions: tfjson.Actions{tfjson.ActionCreate}}},
					{Address: "aws_s3_bucket.imported", Type: "aws_s3_bucket", Change: &tfjson.Change{Actions: tfjson.Actions{tfjson.ActionCreate}, Importing: &tfjson.Importing{ID: "b"}}},
					// Matching rename pair.
					{
						Address: "module.app.aws_s3_bucket.old_logs", ModuleAddress: "module.app", Type: "aws_s3_bucket",
						Change: &tfjson.Change{
							Actions: tfjson.Actions{tfjson.ActionDelete},
							Before:  map[string]any{"bucket": "prod-logs", "acl": "private", "versioning": true},
						},
					},
					{
						Address: "module.app.aws_s3_bucket.new_logs", ModuleAddress: "module.app", Type: "aws_s3_bucket",
						Change: &tfjson.Change{
							Actions: tfjson.Actions{tfjson.ActionCreate},
							After:   map[string]any{"bucket": "prod-logs", "acl": "private", "versioning": true},
						},
					},
					// Conflicting identity pair (different bucket name) -> should not match.
					{
						Address: "aws_s3_bucket.del_other", Type: "aws_s3_bucket",
						Change: &tfjson.Change{
							Actions: tfjson.Actions{tfjson.ActionDelete},
							Before:  map[string]any{"bucket": "bucket-a", "acl": "private"},
						},
					},
					{
						Address: "aws_s3_bucket.create_other", Type: "aws_s3_bucket",
						Change: &tfjson.Change{
							Actions: tfjson.Actions{tfjson.ActionCreate},
							After:   map[string]any{"bucket": "bucket-b", "acl": "private"},
						},
					},
				},
			},
		}

		anoms, err := det.Detect(ctx)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(anoms) != 1 {
			t.Fatalf("expected 1 rename anomaly, got %+v", anoms)
		}
		if anoms[0].Address != "module.app.aws_s3_bucket.new_logs" || !anoms[0].ModuleManaged || anoms[0].RiskTier != model.RiskTierSecurity {
			t.Errorf("unexpected anomaly: %+v", anoms[0])
		}
		if anoms[0].Evidence["delete_address"] != "module.app.aws_s3_bucket.old_logs" {
			t.Errorf("unexpected evidence: %+v", anoms[0].Evidence)
		}
	})

	t.Run("large group triggers bucketed rename matching", func(t *testing.T) {
		// 51 deletes x 51 creates = 2601 > maxRenamePairwiseEvaluations (2500).
		const n = 51
		managed := make([]*tfjson.ResourceChange, 0, n*2)
		for i := 0; i < n; i++ {
			id := fmt.Sprintf("res-%03d", i)
			managed = append(managed,
				&tfjson.ResourceChange{
					Address: fmt.Sprintf("aws_sqs_queue.old_%03d", i),
					Type:    "aws_sqs_queue",
					Change: &tfjson.Change{
						Actions: tfjson.Actions{tfjson.ActionDelete},
						Before:  map[string]any{"name": id, "bucket": "shared", "delay": 5},
					},
				},
				&tfjson.ResourceChange{
					Address: fmt.Sprintf("aws_sqs_queue.new_%03d", i),
					Type:    "aws_sqs_queue",
					Change: &tfjson.Change{
						Actions: tfjson.Actions{tfjson.ActionCreate},
						After:   map[string]any{"name": id, "bucket": "shared", "delay": 5},
					},
				},
			)
		}
		// Make pair 50 conflict on another identity field while sharing bucket="shared".
		managed[len(managed)-1].Change.After = map[string]any{"name": "conflict-name", "bucket": "shared", "delay": 5}

		ctx := &detector.DetectContext{
			Adapter:     model.AdapterTerraform,
			Config:      config.Default(),
			Explained:   map[string]struct{}{},
			AdapterData: &DetectData{Managed: managed},
		}

		anoms, err := det.Detect(ctx)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(anoms) == 0 {
			t.Fatal("expected bucketed matching to detect renames")
		}
	})
}
