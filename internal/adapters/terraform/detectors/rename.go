package detectors

import (
	"fmt"
	"math"
	"sort"

	"github.com/ardikabs/anydiff/internal/detector"
	"github.com/ardikabs/anydiff/internal/diff"
	"github.com/ardikabs/anydiff/pkg/model"
	tfjson "github.com/hashicorp/terraform-json"
)

const maxRenamePairwiseEvaluations = 2500

// UnmappedRenameDetector matches unlinked creates and deletes of the same resource type
// using normalized attribute similarity and identity conflict guards, skipping resources
// already explained by count-shift or repetition-migration detectors.
type UnmappedRenameDetector struct{}

func (UnmappedRenameDetector) Name() string {
	return "unmapped_rename"
}

func (UnmappedRenameDetector) Descriptors() []model.AnomalyDescriptor {
	return []model.AnomalyDescriptor{
		{
			Code:            model.AnomalyPossibleMissingMovedBlock,
			Title:           "Possible Missing Moved Block",
			Description:     "An unlinked delete and create of the same resource type share high attribute similarity without conflicting identity fields, suggesting a rename or refactor missing a moved block.",
			DefaultSeverity: model.SeverityMedium,
			Recommendation:  "Add a moved block to preserve state instead of destroying and recreating the resource.",
			Source:          "builtin",
		},
	}
}

func (UnmappedRenameDetector) Detect(ctx *detector.DetectContext) ([]model.Anomaly, error) {
	data := extractDetectData(ctx)
	if len(data.Managed) == 0 {
		return nil, nil
	}

	threshold := ctx.Config.UnmappedRenameSimilarity
	if threshold <= 0 {
		threshold = 0.75
	}

	createsByType := make(map[string][]*tfjson.ResourceChange)
	deletesByType := make(map[string][]*tfjson.ResourceChange)

	for _, rc := range data.Managed {
		if rc == nil || rc.Change == nil || rc.PreviousAddress != "" {
			continue
		}
		if _, skip := ctx.Explained[rc.Address]; skip {
			continue
		}
		if rc.Change.Actions.Create() && rc.Change.Importing == nil {
			createsByType[rc.Type] = append(createsByType[rc.Type], rc)
		} else if rc.Change.Actions.Delete() {
			deletesByType[rc.Type] = append(deletesByType[rc.Type], rc)
		}
	}

	types := make([]string, 0, len(createsByType))
	for resType := range createsByType {
		if len(deletesByType[resType]) > 0 {
			types = append(types, resType)
		}
	}
	sort.Strings(types)

	var anomalies []model.Anomaly
	for _, resType := range types {
		creates := createsByType[resType]
		deletes := deletesByType[resType]
		sort.Slice(creates, func(i, j int) bool { return creates[i].Address < creates[j].Address })
		sort.Slice(deletes, func(i, j int) bool { return deletes[i].Address < deletes[j].Address })

		var candidates []diff.RenameCandidate
		if len(creates)*len(deletes) <= maxRenamePairwiseEvaluations {
			candidates = scoreAllRenamePairs(deletes, creates, ctx.Config.IdentityFields)
		} else {
			candidates = scoreBucketedRenamePairs(deletes, creates, ctx.Config.IdentityFields)
		}

		matches := diff.MatchRenamesGreedy(candidates, threshold)
		for _, m := range matches {
			del := deletes[m.DeleteIdx]
			create := creates[m.CreateIdx]
			riskTier := ResolveRiskTier(ctx.Config, ctx.RiskTierOverrides, create)
			anomalies = append(anomalies, model.Anomaly{
				Code:          model.AnomalyPossibleMissingMovedBlock,
				Severity:      model.SeverityMedium,
				Address:       create.Address,
				ModuleManaged: create.ModuleAddress != "",
				RiskTier:      riskTier,
				Summary: fmt.Sprintf(
					"Unlinked delete %s and create %s of %s share %.0f%% attribute similarity; a moved block may be missing.",
					del.Address, create.Address, resType, m.Similarity*100,
				),
				Evidence: map[string]any{
					"delete_address": del.Address,
					"create_address": create.Address,
					"similarity":     math.Round(m.Similarity*1000) / 1000,
				},
				Recommendation: "Add a moved block to preserve state instead of destroying and recreating the resource.",
			})
		}
	}

	return anomalies, nil
}

func scoreAllRenamePairs(deletes, creates []*tfjson.ResourceChange, identityFields []string) []diff.RenameCandidate {
	var candidates []diff.RenameCandidate
	for dIdx, del := range deletes {
		delBefore := asMap(del.Change.Before)
		for cIdx, create := range creates {
			score, conflict := diff.ComputeRenameSimilarity(
				delBefore,
				asMap(create.Change.After),
				asMap(create.Change.AfterUnknown),
				identityFields,
			)
			if conflict || score == 0 {
				continue
			}
			candidates = append(candidates, diff.RenameCandidate{
				DeleteIdx:  dIdx,
				CreateIdx:  cIdx,
				DeleteAddr: del.Address,
				CreateAddr: create.Address,
				Similarity: score,
			})
		}
	}
	return candidates
}

func scoreBucketedRenamePairs(deletes, creates []*tfjson.ResourceChange, identityFields []string) []diff.RenameCandidate {
	delBuckets := make(map[string][]int)
	for dIdx, del := range deletes {
		tokens := diff.ExtractIdentityTokens(asMap(del.Change.Before), nil, identityFields)
		for _, tok := range tokens {
			delBuckets[tok] = append(delBuckets[tok], dIdx)
		}
	}

	type pairIdx struct {
		d int
		c int
	}
	seen := make(map[pairIdx]struct{})
	var candidates []diff.RenameCandidate

	for cIdx, create := range creates {
		createAfter := asMap(create.Change.After)
		createUnknown := asMap(create.Change.AfterUnknown)
		tokens := diff.ExtractIdentityTokens(createAfter, createUnknown, identityFields)
		for _, tok := range tokens {
			for _, dIdx := range delBuckets[tok] {
				pk := pairIdx{d: dIdx, c: cIdx}
				if _, ok := seen[pk]; ok {
					continue
				}
				seen[pk] = struct{}{}
				if len(seen) > maxRenamePairwiseEvaluations {
					return candidates
				}
				del := deletes[dIdx]
				score, conflict := diff.ComputeRenameSimilarity(
					asMap(del.Change.Before),
					createAfter,
					createUnknown,
					identityFields,
				)
				if conflict || score == 0 {
					continue
				}
				candidates = append(candidates, diff.RenameCandidate{
					DeleteIdx:  dIdx,
					CreateIdx:  cIdx,
					DeleteAddr: del.Address,
					CreateAddr: create.Address,
					Similarity: score,
				})
			}
		}
	}

	return candidates
}
