package rule_test

import (
	"fmt"
	"testing"

	"github.com/ardikabs/anydiff/internal/rule"
	"github.com/ardikabs/anydiff/pkg/config"
	"github.com/ardikabs/anydiff/pkg/detector"
	"github.com/ardikabs/anydiff/pkg/model"
)

// largeCtx returns a detect context over a synthetic Terraform digest with n
// update entries, sized like a big plan.
func largeCtx(n int) *detector.DetectContext {
	tc := model.NewTerraformChanges()
	for i := range n {
		tc.Updates = append(tc.Updates, model.UpdateEntry{
			Address:       fmt.Sprintf("module.app.aws_instance.web[%d]", i),
			ModuleAddress: "module.app",
			Type:          "aws_instance",
			RiskTier:      model.RiskTier("STATEFUL"),
			ChangedKeys:   []string{"ami", "instance_type", "tags"},
			Diff: map[string]model.AttrDiff{
				"ami":           {Before: "ami-old", After: "ami-new"},
				"instance_type": {Before: "t3.small", After: "t3.large"},
			},
		})
	}
	ctx := newCtx()
	ctx.Digest.Changes = tc
	return ctx
}

// BenchmarkExprRules runs 14 expr rules, the size of the shipped terraform
// rule set, over one large digest per iteration.
func BenchmarkExprRules(b *testing.B) {
	rules := make([]config.RuleConfig, 0, 14)
	for i := range 14 {
		rules = append(rules, exprRule(fmt.Sprintf("r%d", i),
			`any(data.digest.changes.updates, {(.type ?? "") == "nope"})`))
	}
	dets, err := rule.Build(model.AdapterTerraform, rules, rule.BuildOptions{})
	if err != nil {
		b.Fatalf("Build: %v", err)
	}
	ctx := largeCtx(2000)

	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		reg := detector.NewRegistry()
		for _, d := range dets {
			reg.Register(d)
		}
		// A fresh Digest pointer per iteration stands for a new run, so the
		// shared digest env is rebuilt once per iteration rather than cached
		// for the whole benchmark.
		run := *ctx.Digest
		ctx.Digest = &run
		ctx.Anomalies = nil
		if _, err := reg.RunAll(ctx); err != nil {
			b.Fatalf("RunAll: %v", err)
		}
	}
}
