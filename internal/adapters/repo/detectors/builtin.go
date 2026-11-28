package detectors

import (
	"fmt"
	"sort"
	"strings"

	"github.com/ardikabs/anydiff/internal/detector"
	"github.com/ardikabs/anydiff/pkg/model"
)

// PossibleSecretAddedDetector flags high-confidence secrets detected and redacted on added diff lines.
type PossibleSecretAddedDetector struct{}

func (PossibleSecretAddedDetector) Name() string {
	return "possible_secret_added"
}

func (PossibleSecretAddedDetector) Descriptors() []model.AnomalyDescriptor {
	return []model.AnomalyDescriptor{
		{
			Code:            model.AnomalyRepoPossibleSecretAdded,
			Title:           "Possible Secret Added",
			Description:     "A high-confidence secret pattern (private key header, cloud access key, token, or credential assignment) was detected on an added diff line and immediately redacted.",
			DefaultSeverity: model.SeverityCritical,
			Recommendation:  "Revoke and rotate the exposed credential immediately, remove it from git history, and inject secrets via a secret manager.",
			Source:          "builtin",
		},
	}
}

func (PossibleSecretAddedDetector) Detect(ctx *detector.DetectContext) ([]model.Anomaly, error) {
	data := extractDetectData(ctx)
	rc := model.RepoChangesFromDigest(ctx.Digest)
	tiers := fileRiskTierMap(rc, ctx.RiskTierOverrides)

	type groupKey struct {
		File    string
		Pattern string
	}
	grouped := make(map[groupKey][]int)
	var order []groupKey

	for _, s := range data.RedactedSecrets {
		if !s.Added {
			continue
		}
		k := groupKey{File: s.File, Pattern: s.Pattern}
		if _, exists := grouped[k]; !exists {
			order = append(order, k)
		}
		grouped[k] = append(grouped[k], s.LineNumber)
	}

	sort.Slice(order, func(i, j int) bool {
		if order[i].File != order[j].File {
			return order[i].File < order[j].File
		}
		return order[i].Pattern < order[j].Pattern
	})

	var anomalies []model.Anomaly
	for _, k := range order {
		lines := grouped[k]
		sort.Ints(lines)
		anomalies = append(anomalies, model.Anomaly{
			Code:     model.AnomalyRepoPossibleSecretAdded,
			Severity: model.SeverityCritical,
			Address:  k.File,
			RiskTier: lookupRiskTier(tiers, k.File),
			Summary: fmt.Sprintf("Detected and redacted %d added %s secret match(es) in %s.",
				len(lines), k.Pattern, k.File),
			Evidence: map[string]any{
				"pattern":      k.Pattern,
				"occurrences":  len(lines),
				"line_numbers": lines,
			},
			Recommendation: "Revoke and rotate the exposed credential immediately, remove it from git history, and inject secrets via a secret manager.",
		})
	}
	return anomalies, nil
}

// MajorVersionBumpDetector flags breaking major semver upgrades on direct dependencies, runtimes, or charts.
type MajorVersionBumpDetector struct{}

func (MajorVersionBumpDetector) Name() string {
	return "major_version_bump"
}

func (MajorVersionBumpDetector) Descriptors() []model.AnomalyDescriptor {
	return []model.AnomalyDescriptor{
		{
			Code:            model.AnomalyRepoMajorVersionBump,
			Title:           "Major Version Bump",
			Description:     "A direct dependency, runtime, container base image, or Helm chart underwent a breaking major semantic version upgrade.",
			DefaultSeverity: model.SeverityHigh,
			Recommendation:  "Review upstream changelogs and breaking-change migration guides before merging.",
			Source:          "builtin",
		},
	}
}

func (MajorVersionBumpDetector) Detect(ctx *detector.DetectContext) ([]model.Anomaly, error) {
	rc := model.RepoChangesFromDigest(ctx.Digest)
	if rc == nil {
		return nil, nil
	}
	tiers := fileRiskTierMap(rc, ctx.RiskTierOverrides)

	var anomalies []model.Anomaly
	for _, vc := range rc.VersionChanges {
		if vc.BumpType != "major" || !vc.Direct {
			continue
		}
		if _, skip := ctx.Explained[vc.File]; skip {
			continue
		}
		anomalies = append(anomalies, model.Anomaly{
			Code:     model.AnomalyRepoMajorVersionBump,
			Severity: model.SeverityHigh,
			Address:  vc.File,
			RiskTier: lookupRiskTier(tiers, vc.File),
			Summary: fmt.Sprintf("Major version upgrade for %s (%s) in %s: %s -> %s.",
				vc.Component, vc.Ecosystem, vc.File, vc.FromVersion, vc.ToVersion),
			Evidence: map[string]any{
				"ecosystem":    vc.Ecosystem,
				"component":    vc.Component,
				"from_version": vc.FromVersion,
				"to_version":   vc.ToVersion,
			},
			Recommendation: "Review upstream changelogs and breaking-change migration guides before merging.",
		})
	}
	return anomalies, nil
}

// VersionDowngradeDetector flags dependency, runtime, image, or chart version downgrades.
type VersionDowngradeDetector struct{}

func (VersionDowngradeDetector) Name() string {
	return "version_downgrade"
}

func (VersionDowngradeDetector) Descriptors() []model.AnomalyDescriptor {
	return []model.AnomalyDescriptor{
		{
			Code:            model.AnomalyRepoVersionDowngrade,
			Title:           "Version Downgrade",
			Description:     "A dependency, runtime, container base image, or Helm chart version was downgraded to an older release.",
			DefaultSeverity: model.SeverityHigh,
			Recommendation:  "Verify the downgrade is an intentional rollback and does not reintroduce known bugs or CVEs.",
			Source:          "builtin",
		},
	}
}

func (VersionDowngradeDetector) Detect(ctx *detector.DetectContext) ([]model.Anomaly, error) {
	rc := model.RepoChangesFromDigest(ctx.Digest)
	if rc == nil {
		return nil, nil
	}
	tiers := fileRiskTierMap(rc, ctx.RiskTierOverrides)

	var anomalies []model.Anomaly
	for _, vc := range rc.VersionChanges {
		if vc.BumpType != "downgrade" {
			continue
		}
		if _, skip := ctx.Explained[vc.File]; skip {
			continue
		}
		anomalies = append(anomalies, model.Anomaly{
			Code:     model.AnomalyRepoVersionDowngrade,
			Severity: model.SeverityHigh,
			Address:  vc.File,
			RiskTier: lookupRiskTier(tiers, vc.File),
			Summary: fmt.Sprintf("Version downgrade for %s (%s) in %s: %s -> %s.",
				vc.Component, vc.Ecosystem, vc.File, vc.FromVersion, vc.ToVersion),
			Evidence: map[string]any{
				"ecosystem":    vc.Ecosystem,
				"component":    vc.Component,
				"from_version": vc.FromVersion,
				"to_version":   vc.ToVersion,
			},
			Recommendation: "Verify the downgrade is an intentional rollback and does not reintroduce known bugs or CVEs.",
		})
	}
	return anomalies, nil
}

// SensitiveFileModifiedDetector flags modifications to security-sensitive repository files.
type SensitiveFileModifiedDetector struct{}

func (SensitiveFileModifiedDetector) Name() string {
	return "sensitive_file_modified"
}

func (SensitiveFileModifiedDetector) Descriptors() []model.AnomalyDescriptor {
	return []model.AnomalyDescriptor{
		{
			Code:            model.AnomalyRepoSensitiveFileModified,
			Title:           "Sensitive File Modified",
			Description:     "A security-sensitive repository control file (CI workflow, CODEOWNERS, Dockerfile, Makefile, or anydiff configuration) was added, modified, renamed, or deleted.",
			DefaultSeverity: model.SeverityHigh,
			Recommendation:  "Require security or codeowner approval to verify CI/CD, build, and policy integrity.",
			Source:          "builtin",
		},
	}
}

func (SensitiveFileModifiedDetector) Detect(ctx *detector.DetectContext) ([]model.Anomaly, error) {
	rc := model.RepoChangesFromDigest(ctx.Digest)
	if rc == nil {
		return nil, nil
	}

	var anomalies []model.Anomaly
	for _, f := range rc.Files {
		if f.Collapsed || f.RiskTier != model.RiskTierSecurity {
			continue
		}
		if _, skip := ctx.Explained[f.Path]; skip {
			continue
		}
		anomalies = append(anomalies, model.Anomaly{
			Code:     model.AnomalyRepoSensitiveFileModified,
			Severity: model.SeverityHigh,
			Address:  f.Path,
			RiskTier: f.RiskTier,
			Summary: fmt.Sprintf("Security-sensitive %s file %s was %s (+%d/-%d).",
				f.Category, f.Path, f.Status, f.Additions, f.Deletions),
			Evidence: map[string]any{
				"status":    f.Status,
				"category":  f.Category,
				"additions": f.Additions,
				"deletions": f.Deletions,
			},
			Recommendation: "Require security or codeowner approval to verify CI/CD, build, and policy integrity.",
		})
	}
	return anomalies, nil
}

// VersionDriftDetector flags conflicting target versions for the same component or runtime across diff files.
type VersionDriftDetector struct{}

func (VersionDriftDetector) Name() string {
	return "version_drift"
}

func (VersionDriftDetector) Descriptors() []model.AnomalyDescriptor {
	return []model.AnomalyDescriptor{
		{
			Code:            model.AnomalyRepoVersionDrift,
			Title:           "Cross-File Version Drift",
			Description:     "Conflicting target versions were specified for the same runtime or component across multiple files in the diff.",
			DefaultSeverity: model.SeverityMedium,
			Recommendation:  "Align component and runtime versions across manifests, Dockerfiles, and CI workflows.",
			Source:          "builtin",
		},
	}
}

func (VersionDriftDetector) Detect(ctx *detector.DetectContext) ([]model.Anomaly, error) {
	rc := model.RepoChangesFromDigest(ctx.Digest)
	if rc == nil {
		return nil, nil
	}

	type driftEntry struct {
		File       string
		Ecosystem  string
		RawVersion string
		Norm       string
	}
	type driftGroup struct {
		DisplayName string
		Entries     []driftEntry
	}

	groups := make(map[string]*driftGroup)
	var keys []string

	for _, vc := range rc.VersionChanges {
		if vc.ToVersion == "" || vc.BumpType == "removed" {
			continue
		}
		if _, skip := ctx.Explained[vc.File]; skip {
			continue
		}
		key, display := driftGroupKey(vc.Ecosystem, vc.Component)
		grp, exists := groups[key]
		if !exists {
			grp = &driftGroup{DisplayName: display}
			groups[key] = grp
			keys = append(keys, key)
		}
		grp.Entries = append(grp.Entries, driftEntry{
			File:       vc.File,
			Ecosystem:  vc.Ecosystem,
			RawVersion: vc.ToVersion,
			Norm:       NormalizeComparableVersion(vc.ToVersion),
		})
	}

	sort.Strings(keys)

	var anomalies []model.Anomaly
	for _, key := range keys {
		grp := groups[key]
		distinctFiles := make(map[string]struct{})
		distinctNorms := make(map[string]struct{})
		for _, e := range grp.Entries {
			distinctFiles[e.File] = struct{}{}
			distinctNorms[e.Norm] = struct{}{}
		}
		if len(distinctFiles) < 2 || len(distinctNorms) < 2 {
			continue
		}

		sort.Slice(grp.Entries, func(i, j int) bool {
			if grp.Entries[i].File != grp.Entries[j].File {
				return grp.Entries[i].File < grp.Entries[j].File
			}
			if grp.Entries[i].Ecosystem != grp.Entries[j].Ecosystem {
				return grp.Entries[i].Ecosystem < grp.Entries[j].Ecosystem
			}
			return grp.Entries[i].RawVersion < grp.Entries[j].RawVersion
		})

		files := make([]string, 0, len(distinctFiles))
		for f := range distinctFiles {
			files = append(files, f)
		}
		sort.Strings(files)

		versionsEvidence := make([]map[string]any, 0, len(grp.Entries))
		summaryParts := make([]string, 0, len(grp.Entries))
		for _, e := range grp.Entries {
			versionsEvidence = append(versionsEvidence, map[string]any{
				"file":      e.File,
				"ecosystem": e.Ecosystem,
				"version":   e.RawVersion,
			})
			summaryParts = append(summaryParts, fmt.Sprintf("%s=%s", e.File, e.RawVersion))
		}

		anomalies = append(anomalies, model.Anomaly{
			Code:     model.AnomalyRepoVersionDrift,
			Severity: model.SeverityMedium,
			Address:  grp.DisplayName,
			Summary: fmt.Sprintf("Version drift for %s across %d files (%s).",
				grp.DisplayName, len(files), strings.Join(summaryParts, ", ")),
			Evidence: map[string]any{
				"component": grp.DisplayName,
				"files":     files,
				"versions":  versionsEvidence,
			},
			Recommendation: "Align component and runtime versions across manifests, Dockerfiles, and CI workflows.",
		})
	}
	return anomalies, nil
}

func driftGroupKey(ecosystem, component string) (string, string) {
	comp := strings.ToLower(strings.TrimSpace(component))
	// Strip registry prefix for known runtime base images (e.g., docker.io/library/golang -> golang).
	baseComp := comp
	if idx := strings.LastIndexByte(baseComp, '/'); idx >= 0 {
		baseComp = baseComp[idx+1:]
	}

	switch {
	case (ecosystem == "go" && comp == "go") ||
		(ecosystem == "github-actions" && comp == "go") ||
		(ecosystem == "docker" && (baseComp == "golang" || baseComp == "go")):
		return "runtime:go", "go"
	case (ecosystem == "github-actions" && comp == "node") ||
		(ecosystem == "docker" && (baseComp == "node" || baseComp == "nodejs")):
		return "runtime:node", "node"
	case (ecosystem == "github-actions" && comp == "python") ||
		(ecosystem == "docker" && (baseComp == "python" || baseComp == "python3")):
		return "runtime:python", "python"
	case (ecosystem == "terraform" && comp == "terraform") ||
		(ecosystem == "docker" && baseComp == "terraform"):
		return "runtime:terraform", "terraform"
	default:
		return ecosystem + ":" + comp, component
	}
}

// UnpinnedDependencyDetector flags floating tags, branches, or wildcard dependency versions.
type UnpinnedDependencyDetector struct{}

func (UnpinnedDependencyDetector) Name() string {
	return "unpinned_dependency"
}

func (UnpinnedDependencyDetector) Descriptors() []model.AnomalyDescriptor {
	return []model.AnomalyDescriptor{
		{
			Code:            model.AnomalyRepoUnpinnedDependency,
			Title:           "Unpinned Dependency Reference",
			Description:     "A dependency, container base image, or GitHub Action uses a floating branch, :latest/untagged image, or wildcard version instead of a pinned version or digest.",
			DefaultSeverity: model.SeverityMedium,
			Recommendation:  "Pin to an immutable release tag, constrained version, or SHA digest for reproducible builds.",
			Source:          "builtin",
		},
	}
}

func (UnpinnedDependencyDetector) Detect(ctx *detector.DetectContext) ([]model.Anomaly, error) {
	rc := model.RepoChangesFromDigest(ctx.Digest)
	if rc == nil {
		return nil, nil
	}
	tiers := fileRiskTierMap(rc, ctx.RiskTierOverrides)

	var anomalies []model.Anomaly
	for _, vc := range rc.VersionChanges {
		if vc.BumpType != "unpinned" {
			continue
		}
		if _, skip := ctx.Explained[vc.File]; skip {
			continue
		}
		anomalies = append(anomalies, model.Anomaly{
			Code:     model.AnomalyRepoUnpinnedDependency,
			Severity: model.SeverityMedium,
			Address:  vc.File,
			RiskTier: lookupRiskTier(tiers, vc.File),
			Summary: fmt.Sprintf("Unpinned %s reference for %s in %s (%s).",
				vc.Ecosystem, vc.Component, vc.File, vc.ToVersion),
			Evidence: map[string]any{
				"ecosystem": vc.Ecosystem,
				"component": vc.Component,
				"version":   vc.ToVersion,
			},
			Recommendation: "Pin to an immutable release tag, constrained version, or SHA digest for reproducible builds.",
		})
	}
	return anomalies, nil
}

// LockfileOnlyChangeDetector flags lockfile modifications lacking a matching manifest change in the same diff.
type LockfileOnlyChangeDetector struct{}

func (LockfileOnlyChangeDetector) Name() string {
	return "lockfile_only_change"
}

func (LockfileOnlyChangeDetector) Descriptors() []model.AnomalyDescriptor {
	return []model.AnomalyDescriptor{
		{
			Code:            model.AnomalyRepoLockfileOnlyChange,
			Title:           "Lockfile-Only Modification",
			Description:     "A dependency lockfile was modified without a corresponding manifest change in the same diff.",
			DefaultSeverity: model.SeverityMedium,
			Recommendation:  "Verify why the lockfile changed independently of its manifest and inspect resolved dependency checksums or sources.",
			Source:          "builtin",
		},
	}
}

func (LockfileOnlyChangeDetector) Detect(ctx *detector.DetectContext) ([]model.Anomaly, error) {
	rc := model.RepoChangesFromDigest(ctx.Digest)
	if rc == nil {
		return nil, nil
	}
	tiers := fileRiskTierMap(rc, ctx.RiskTierOverrides)

	var anomalies []model.Anomaly
	for _, ls := range rc.LockfileSummaries {
		if ls.HasMatchingManifest {
			continue
		}
		if _, skip := ctx.Explained[ls.Path]; skip {
			continue
		}
		anomalies = append(anomalies, model.Anomaly{
			Code:     model.AnomalyRepoLockfileOnlyChange,
			Severity: model.SeverityMedium,
			Address:  ls.Path,
			RiskTier: lookupRiskTier(tiers, ls.Path),
			Summary: fmt.Sprintf("Lockfile %s (%s) changed (+%d/-%d) without a corresponding manifest change.",
				ls.Path, ls.Ecosystem, ls.Additions, ls.Deletions),
			Evidence: map[string]any{
				"ecosystem": ls.Ecosystem,
				"additions": ls.Additions,
				"deletions": ls.Deletions,
			},
			Recommendation: "Verify why the lockfile changed independently of its manifest and inspect resolved dependency checksums or sources.",
		})
	}
	return anomalies, nil
}
