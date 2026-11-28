package repo

import (
	"github.com/ardikabs/anydiff/internal/render"
	"github.com/ardikabs/anydiff/pkg/model"
)

// TrimForBudget progressively trims low-priority repository change details on work
// until encode(work) fits within maxBytes, preserving metadata, stats, anomalies,
// and anomaly_glossary.
func (Adapter) TrimForBudget(
	work *model.Digest,
	anomalous map[string]bool,
	maxBytes int,
	encode func(*model.Digest) ([]byte, error),
) ([]byte, bool, error) {
	rc := model.RepoChangesFromDigest(work)
	if rc == nil {
		out, err := encode(work)
		return out, true, err
	}

	protected := make(map[string]bool, len(anomalous))
	for k, v := range anomalous {
		if v {
			protected[k] = true
		}
	}
	for _, a := range work.Anomalies {
		if a.Evidence != nil {
			if files, ok := a.Evidence["files"].([]string); ok {
				for _, f := range files {
					if f != "" {
						protected[f] = true
					}
				}
			}
		}
	}

	// Step 1: Trim non-anomalous STANDARD files from the tail.
	if out, done, err := render.TrimTailMatches(&rc.Files, func(f model.RepoFileChange) (bool, int) {
		return f.RiskTier == model.RiskTierStandard && !protected[f.Path], render.MaxOne(f.Count)
	}, work, maxBytes, encode); err != nil || done {
		return out, done, err
	}

	// Step 2: Trim non-anomalous lockfile summaries.
	if out, done, err := render.TrimTailMatches(&rc.LockfileSummaries, func(ls model.RepoLockfileSummary) (bool, int) {
		return !protected[ls.Path], 1
	}, work, maxBytes, encode); err != nil || done {
		return out, done, err
	}

	// Step 3: Trim remaining non-anomalous files (NETWORK/SECURITY/STATEFUL without anomalies).
	if out, done, err := render.TrimTailMatches(&rc.Files, func(f model.RepoFileChange) (bool, int) {
		return !protected[f.Path], render.MaxOne(f.Count)
	}, work, maxBytes, encode); err != nil || done {
		return out, done, err
	}

	// Step 4: Trim non-anomalous version changes.
	if out, done, err := render.TrimTailMatches(&rc.VersionChanges, func(vc model.RepoVersionChange) (bool, int) {
		return !protected[vc.File], 1
	}, work, maxBytes, encode); err != nil || done {
		return out, done, err
	}

	// Step 5: Trim any remaining change entries from lowest priority up while keeping anomalies.
	if out, done, err := render.TrimTailMatches(&rc.Files, func(f model.RepoFileChange) (bool, int) {
		return true, render.MaxOne(f.Count)
	}, work, maxBytes, encode); err != nil || done {
		return out, done, err
	}
	if out, done, err := render.TrimTailMatches(&rc.LockfileSummaries, func(model.RepoLockfileSummary) (bool, int) {
		return true, 1
	}, work, maxBytes, encode); err != nil || done {
		return out, done, err
	}
	if out, done, err := render.TrimTailMatches(&rc.VersionChanges, func(model.RepoVersionChange) (bool, int) {
		return true, 1
	}, work, maxBytes, encode); err != nil || done {
		return out, done, err
	}

	out, err := encode(work)
	return out, true, err
}
