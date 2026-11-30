package terraform

import (
	"context"
	"testing"

	"github.com/ardikabs/anydiff/internal/detector"
	"github.com/ardikabs/anydiff/internal/pipeline"
	"github.com/ardikabs/anydiff/pkg/config"
	"github.com/ardikabs/anydiff/pkg/model"
)

type testOpts struct {
	Config           *config.Config
	VerboseDiffs     bool
	Filter           string
	DetectorRegistry *detector.Registry
}

func runDigest(t *testing.T, plan *Plan, opts testOpts) *model.Digest {
	t.Helper()
	res, err := pipeline.Execute(context.Background(), plan, pipeline.Options{
		Adapter:          Adapter{},
		Config:           opts.Config,
		VerboseDiffs:     opts.VerboseDiffs,
		Filter:           opts.Filter,
		DetectorRegistry: opts.DetectorRegistry,
		Format:           "json",
	})
	if err != nil {
		t.Fatalf("pipeline.Execute: %v", err)
	}
	return res.Digest
}
