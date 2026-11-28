package repo

import (
	"fmt"
	"path"
	"sort"
	"strings"

	"github.com/ardikabs/anydiff/internal/adapters/repo/detectors"
	"github.com/ardikabs/anydiff/internal/detector"
	"github.com/ardikabs/anydiff/internal/pipeline"
	"github.com/ardikabs/anydiff/pkg/config"
	"github.com/ardikabs/anydiff/pkg/model"
)

var defaultDetectorRegistry = detectors.DefaultRegistry()

// DefaultDetectorRegistry returns the shared default registry containing all 7 built-in Repo detectors.
func DefaultDetectorRegistry() *detector.Registry {
	return defaultDetectorRegistry
}

// Options controls standalone repo diff analysis behavior.
type Options struct {
	Config           *config.Config
	Filter           string
	DetectorRegistry *detector.Registry
}

// Analyze processes a parsed git diff into a semantic Digest, redacting secrets first,
// classifying changed files, extracting version changes and lockfile summaries, running
// registered anomaly detectors, and finalizing the sorted digest.
func Analyze(diff *Diff, opts Options) (*model.Digest, error) {
	if diff == nil {
		return nil, fmt.Errorf("diff is nil")
	}
	cfg := opts.Config
	if cfg == nil {
		cfg = config.Default()
	}
	reg := opts.DetectorRegistry
	if reg == nil {
		reg = defaultDetectorRegistry
	}

	digest := model.NewRepoDigest()
	digest.Metadata.ToolVersion = "git"
	digest.Metadata.FormatVersion = "unified-diff"

	redactedSecrets := RedactDiff(diff, digest)
	Classify(diff.Files, nil, digest)

	detectCtx := BuildDetectContext(redactedSecrets, digest, cfg, nil, nil)
	detected, err := reg.RunAll(detectCtx)
	if err != nil {
		return nil, err
	}
	digest.Anomalies = append(digest.Anomalies, detected...)

	FinalizeDigest(digest, detectCtx.Explained, cfg, opts.Filter, reg, nil)
	return digest, nil
}

// Classify populates Digest.Changes and Digest.Stats from redacted diff files without
// executing anomaly detectors.
func Classify(files []*DiffFile, riskOverrides map[string]model.RiskTier, digest *model.Digest) {
	rc := ensureRepoChanges(digest)

	changedPaths := make(map[string]bool, len(files))
	for _, f := range files {
		if f == nil || f.Path == "" {
			continue
		}
		changedPaths[f.Path] = true
	}

	var lockfiles []*DiffFile
	for _, f := range files {
		if f == nil {
			continue
		}
		cat := ClassifyFileCategory(f.Path)
		tier := resolveFileRiskTier(f.Path, riskOverrides)

		entry := model.RepoFileChange{
			Path:      f.Path,
			OldPath:   f.OldPath,
			Status:    f.Status,
			Category:  cat,
			RiskTier:  tier,
			Additions: f.Additions,
			Deletions: f.Deletions,
			Binary:    f.Binary,
		}
		rc.Files = append(rc.Files, entry)

		digest.Stats[model.StatRepoFilesChanged]++
		digest.Stats[model.StatRepoAdditions] += f.Additions
		digest.Stats[model.StatRepoDeletions] += f.Deletions
		switch f.Status {
		case "added":
			digest.Stats[model.StatRepoFilesAdded]++
		case "modified":
			digest.Stats[model.StatRepoFilesModified]++
		case "deleted":
			digest.Stats[model.StatRepoFilesDeleted]++
		case "renamed":
			digest.Stats[model.StatRepoFilesRenamed]++
		}

		if cat == "lockfile" {
			lockfiles = append(lockfiles, f)
		}
	}

	rc.VersionChanges = append(rc.VersionChanges, ExtractVersionChanges(files)...)
	digest.Stats[model.StatRepoVersionChanges] = len(rc.VersionChanges)

	for _, lf := range lockfiles {
		eco, hasMatch := summarizeLockfile(lf, changedPaths)
		rc.LockfileSummaries = append(rc.LockfileSummaries, model.RepoLockfileSummary{
			Path:                lf.Path,
			Ecosystem:           eco,
			Additions:           lf.Additions,
			Deletions:           lf.Deletions,
			HasMatchingManifest: hasMatch,
		})
	}
	digest.Stats[model.StatRepoLockfiles] = len(rc.LockfileSummaries)
	rc.EnsureSlices()
}

// BuildDetectContext constructs the detector context passed to registered Repo detectors.
func BuildDetectContext(
	secrets []RedactedSecret,
	digest *model.Digest,
	cfg *config.Config,
	riskOverrides map[string]model.RiskTier,
	preExcluded map[string]struct{},
) *detector.DetectContext {
	explained := make(map[string]struct{}, len(preExcluded))
	for addr := range preExcluded {
		explained[addr] = struct{}{}
	}
	info := make([]detectors.RedactedSecretInfo, len(secrets))
	for i, s := range secrets {
		info[i] = detectors.RedactedSecretInfo{
			File:       s.File,
			Pattern:    s.Pattern,
			LineNumber: s.LineNumber,
			Added:      s.Added,
		}
	}
	return &detector.DetectContext{
		Adapter:           model.AdapterRepo,
		Digest:            digest,
		Config:            cfg,
		RiskTierOverrides: riskOverrides,
		Explained:         explained,
		AdapterData: &detectors.DetectData{
			RedactedSecrets: info,
		},
	}
}

// FinalizeDigest applies anomaly policy overrides, collapses repetitive low-risk files,
// applies optional path prefix filtering, updates HasChanges, populates the triggered
// glossary, and sorts digest slices deterministically.
func FinalizeDigest(
	digest *model.Digest,
	explained map[string]struct{},
	cfg *config.Config,
	filter string,
	reg *detector.Registry,
	hookGlossary map[string]model.AnomalyDescriptor,
) {
	if digest == nil {
		return
	}
	if cfg == nil {
		cfg = config.Default()
	}

	pipeline.ApplyAnomalyPolicy(digest, cfg)
	FinalizeChanges(digest, explained, cfg, filter)
	pipeline.PopulateTriggeredGlossary(digest, pipeline.BuildGlossaryCatalog(reg, hookGlossary))
	digest.Sort()
}

// FinalizeChanges performs Repo-specific collapsing, path prefix filtering, and HasChanges calculation.
func FinalizeChanges(digest *model.Digest, explained map[string]struct{}, cfg *config.Config, filter string) {
	if digest == nil {
		return
	}
	if cfg == nil {
		cfg = config.Default()
	}
	rc := ensureRepoChanges(digest)
	collapseRepetitiveFiles(digest, rc, explained, cfg)
	if strings.TrimSpace(filter) != "" {
		applyFilter(digest, rc, filter)
	}

	digest.HasChanges = digest.Stats[model.StatRepoFilesChanged] > 0 ||
		len(rc.Files) > 0 ||
		len(rc.VersionChanges) > 0 ||
		len(rc.LockfileSummaries) > 0
}

func ensureRepoChanges(d *model.Digest) *model.RepoChanges {
	if d == nil {
		return nil
	}
	if d.Stats == nil {
		d.Stats = make(map[string]int)
	}
	if rc := model.RepoChangesFromDigest(d); rc != nil {
		rc.EnsureSlices()
		return rc
	}
	rc := model.NewRepoChanges()
	d.Changes = rc
	return rc
}

// ClassifyFileCategory categorizes a repository file path into one of:
// "manifest", "lockfile", "ci", "container", "iac", "code", "docs", or "other".
func ClassifyFileCategory(p string) string {
	norm := normalizeRepoPath(p)
	base := path.Base(norm)
	lowerBase := strings.ToLower(base)

	if _, isLock := lockfileRegistry[base]; isLock {
		return "lockfile"
	}
	if isManifestFile(norm, base, lowerBase) {
		return "manifest"
	}
	if isCIFile(norm, base, lowerBase) {
		return "ci"
	}
	if isContainerFile(base, lowerBase) {
		return "container"
	}
	if isIaCFile(lowerBase) {
		return "iac"
	}
	if isDocsFile(norm, lowerBase) {
		return "docs"
	}
	if isCodeFile(lowerBase) {
		return "code"
	}
	return "other"
}

// ClassifyFileRiskTier assigns a RiskTier to a repository file path:
// STATEFUL > SECURITY > NETWORK > STANDARD.
func ClassifyFileRiskTier(p string) model.RiskTier {
	norm := normalizeRepoPath(p)
	base := path.Base(norm)
	lowerNorm := strings.ToLower(norm)
	lowerBase := strings.ToLower(base)

	// STATEFUL: migrations/*, *.sql
	if strings.HasPrefix(lowerNorm, "migrations/") ||
		strings.Contains(lowerNorm, "/migrations/") ||
		strings.HasSuffix(lowerBase, ".sql") {
		return model.RiskTierStateful
	}

	// SECURITY: .github/workflows/*, CODEOWNERS, .gitlab-ci.yml, Jenkinsfile,
	// .anydiff.yaml, Dockerfile*, SECURITY.md, Makefile
	if strings.HasPrefix(norm, ".github/workflows/") ||
		strings.Contains(norm, "/.github/workflows/") ||
		base == "CODEOWNERS" ||
		base == ".gitlab-ci.yml" ||
		base == "Jenkinsfile" || strings.HasPrefix(base, "Jenkinsfile.") ||
		base == ".anydiff.yaml" || base == ".anydiff.yml" ||
		isDockerfileName(base) ||
		strings.EqualFold(base, "SECURITY.md") ||
		base == "Makefile" {
		return model.RiskTierSecurity
	}

	// NETWORK: ingress*, nginx.conf, envoy*, haproxy*
	if strings.HasPrefix(lowerBase, "ingress") ||
		lowerBase == "nginx.conf" ||
		(strings.HasPrefix(lowerBase, "nginx") && strings.HasSuffix(lowerBase, ".conf")) ||
		strings.HasPrefix(lowerBase, "envoy") ||
		strings.HasPrefix(lowerBase, "haproxy") {
		return model.RiskTierNetwork
	}

	return model.RiskTierStandard
}

func resolveFileRiskTier(p string, overrides map[string]model.RiskTier) model.RiskTier {
	if overrides != nil {
		if t, ok := overrides[p]; ok && t != "" {
			return t
		}
	}
	return ClassifyFileRiskTier(p)
}

func normalizeRepoPath(p string) string {
	p = strings.TrimSpace(p)
	p = strings.TrimPrefix(p, "./")
	return p
}

func isDockerfileName(base string) bool {
	lower := strings.ToLower(base)
	return base == "Dockerfile" ||
		strings.HasPrefix(base, "Dockerfile.") ||
		strings.HasPrefix(base, "Dockerfile-") ||
		strings.HasSuffix(lower, ".dockerfile")
}

func isGitHubWorkflowPath(p string) bool {
	norm := normalizeRepoPath(p)
	lower := strings.ToLower(norm)
	return (strings.HasPrefix(norm, ".github/workflows/") || strings.Contains(norm, "/.github/workflows/")) &&
		(strings.HasSuffix(lower, ".yml") || strings.HasSuffix(lower, ".yaml"))
}

func isManifestFile(norm, base, lowerBase string) bool {
	switch base {
	case "go.mod", "package.json", "Chart.yaml", "Chart.yml", "Cargo.toml",
		"pyproject.toml", "requirements.txt", "Pipfile", "Gemfile",
		"pom.xml", "build.gradle", "build.gradle.kts", "composer.json":
		return true
	}
	if strings.HasPrefix(lowerBase, "requirements-") && strings.HasSuffix(lowerBase, ".txt") {
		return true
	}
	if strings.Contains(strings.ToLower(norm), "/requirements/") && strings.HasSuffix(lowerBase, ".txt") {
		return true
	}
	return false
}

func isCIFile(norm, base, lowerBase string) bool {
	if strings.HasPrefix(norm, ".github/workflows/") ||
		strings.Contains(norm, "/.github/workflows/") ||
		strings.HasPrefix(norm, ".github/actions/") ||
		strings.Contains(norm, "/.github/actions/") ||
		strings.HasPrefix(norm, ".circleci/") ||
		strings.Contains(norm, "/.circleci/") {
		return true
	}
	switch base {
	case ".gitlab-ci.yml", ".travis.yml", "azure-pipelines.yml", "Jenkinsfile":
		return true
	}
	return strings.HasPrefix(base, "Jenkinsfile.") || lowerBase == ".buildkite.yml"
}

func isContainerFile(base, lowerBase string) bool {
	if isDockerfileName(base) || base == "Containerfile" || strings.HasPrefix(base, "Containerfile.") || base == ".dockerignore" {
		return true
	}
	return (strings.HasPrefix(lowerBase, "docker-compose") || lowerBase == "compose.yml" || lowerBase == "compose.yaml") &&
		(strings.HasSuffix(lowerBase, ".yml") || strings.HasSuffix(lowerBase, ".yaml"))
}

func isIaCFile(lowerBase string) bool {
	return strings.HasSuffix(lowerBase, ".tf") ||
		strings.HasSuffix(lowerBase, ".tfvars") ||
		strings.HasSuffix(lowerBase, ".hcl") ||
		strings.HasSuffix(lowerBase, ".bicep") ||
		lowerBase == "kustomization.yaml" ||
		lowerBase == "kustomization.yml" ||
		lowerBase == "helmfile.yaml" ||
		lowerBase == "helmfile.yml"
}

func isDocsFile(norm, lowerBase string) bool {
	if strings.HasSuffix(lowerBase, ".md") ||
		strings.HasSuffix(lowerBase, ".mdx") ||
		strings.HasSuffix(lowerBase, ".rst") ||
		strings.HasSuffix(lowerBase, ".adoc") ||
		strings.HasPrefix(lowerBase, "readme") ||
		strings.HasPrefix(lowerBase, "changelog") ||
		strings.HasPrefix(lowerBase, "license") {
		return true
	}
	lowerNorm := strings.ToLower(norm)
	return (strings.HasPrefix(lowerNorm, "docs/") || strings.Contains(lowerNorm, "/docs/")) &&
		strings.HasSuffix(lowerBase, ".txt")
}

func isCodeFile(lowerBase string) bool {
	for _, ext := range []string{
		".go", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs",
		".py", ".rs", ".java", ".kt", ".kts", ".rb", ".php",
		".c", ".cc", ".cpp", ".h", ".hpp", ".cs", ".swift",
		".sh", ".bash", ".zsh", ".sql",
	} {
		if strings.HasSuffix(lowerBase, ext) {
			return true
		}
	}
	return false
}

type lockfileSpec struct {
	Ecosystem string
	Manifests []string
	Workspace bool
}

var lockfileRegistry = map[string]lockfileSpec{
	"go.sum":              {Ecosystem: "go", Manifests: []string{"go.mod"}},
	"package-lock.json":   {Ecosystem: "npm", Manifests: []string{"package.json"}, Workspace: true},
	"pnpm-lock.yaml":      {Ecosystem: "npm", Manifests: []string{"package.json"}, Workspace: true},
	"yarn.lock":           {Ecosystem: "npm", Manifests: []string{"package.json"}, Workspace: true},
	"Cargo.lock":          {Ecosystem: "cargo", Manifests: []string{"Cargo.toml"}, Workspace: true},
	"poetry.lock":         {Ecosystem: "python", Manifests: []string{"pyproject.toml"}},
	"Pipfile.lock":        {Ecosystem: "python", Manifests: []string{"Pipfile"}},
	"uv.lock":             {Ecosystem: "python", Manifests: []string{"pyproject.toml"}, Workspace: true},
	"Gemfile.lock":        {Ecosystem: "ruby", Manifests: []string{"Gemfile"}},
	"composer.lock":       {Ecosystem: "php", Manifests: []string{"composer.json"}},
	".terraform.lock.hcl": {Ecosystem: "terraform", Manifests: nil},
}

func summarizeLockfile(lf *DiffFile, changedPaths map[string]bool) (string, bool) {
	base := path.Base(lf.Path)
	spec, ok := lockfileRegistry[base]
	if !ok {
		return "other", false
	}

	lockDir := path.Dir(lf.Path)
	if base == ".terraform.lock.hcl" {
		for cp := range changedPaths {
			if path.Dir(cp) == lockDir && strings.HasSuffix(strings.ToLower(path.Base(cp)), ".tf") {
				return spec.Ecosystem, true
			}
		}
		return spec.Ecosystem, false
	}

	for _, manifest := range spec.Manifests {
		expected := manifest
		if lockDir != "." {
			expected = path.Join(lockDir, manifest)
		}
		if changedPaths[expected] {
			return spec.Ecosystem, true
		}
		if spec.Workspace {
			prefix := ""
			if lockDir != "." {
				prefix = lockDir + "/"
			}
			for cp := range changedPaths {
				if path.Base(cp) == manifest && (prefix == "" || strings.HasPrefix(cp, prefix)) {
					return spec.Ecosystem, true
				}
			}
		}
	}
	return spec.Ecosystem, false
}

// --- Collapsing ---

type fileCollapseKey struct {
	Dir      string
	Category string
	Status   string
}

func collapseRepetitiveFiles(digest *model.Digest, rc *model.RepoChanges, explained map[string]struct{}, cfg *config.Config) {
	if rc == nil || cfg == nil || cfg.CollapseCount <= 0 {
		return
	}
	threshold := cfg.CollapseCount
	if len(rc.Files) < threshold {
		return
	}

	anomalous := collectAnomalousPaths(digest, explained)
	groups := make(map[fileCollapseKey][]model.RepoFileChange)
	var order []fileCollapseKey
	var out []model.RepoFileChange

	for _, f := range rc.Files {
		if f.Collapsed || f.Path == "" || f.RiskTier != model.RiskTierStandard || anomalous[f.Path] {
			out = append(out, f)
			continue
		}
		key := fileCollapseKey{
			Dir:      path.Dir(f.Path),
			Category: f.Category,
			Status:   f.Status,
		}
		if _, exists := groups[key]; !exists {
			order = append(order, key)
		}
		groups[key] = append(groups[key], f)
	}

	for _, key := range order {
		grp := groups[key]
		if len(grp) < threshold {
			out = append(out, grp...)
			continue
		}
		sort.Slice(grp, func(i, j int) bool { return grp[i].Path < grp[j].Path })
		samples := make([]string, 0, 2)
		for i := 0; i < len(grp) && i < 2; i++ {
			samples = append(samples, grp[i].Path)
		}
		totalAdd, totalDel := 0, 0
		for _, item := range grp {
			totalAdd += item.Additions
			totalDel += item.Deletions
		}
		out = append(out, model.RepoFileChange{
			Collapsed:   true,
			Path:        key.Dir,
			Status:      key.Status,
			Category:    key.Category,
			RiskTier:    model.RiskTierStandard,
			Additions:   totalAdd,
			Deletions:   totalDel,
			Count:       len(grp),
			SamplePaths: samples,
		})
	}

	if out == nil {
		out = []model.RepoFileChange{}
	}
	rc.Files = out
}

func collectAnomalousPaths(digest *model.Digest, explained map[string]struct{}) map[string]bool {
	out := make(map[string]bool, len(digest.Anomalies)+len(explained))
	for addr := range explained {
		out[addr] = true
	}
	for _, a := range digest.Anomalies {
		if a.Address != "" {
			out[a.Address] = true
		}
		if a.Evidence != nil {
			if files, ok := a.Evidence["files"].([]string); ok {
				for _, f := range files {
					if f != "" {
						out[f] = true
					}
				}
			}
		}
	}
	return out
}

// --- Path prefix filtering ---

// MatchesPathPrefix reports whether filePath matches prefix on a clean directory/path boundary.
func MatchesPathPrefix(filePath, prefix string) bool {
	prefix = strings.TrimSpace(prefix)
	if prefix == "" {
		return true
	}
	prefix = strings.TrimPrefix(prefix, "./")
	cleanPrefix := strings.TrimSuffix(prefix, "/")
	if cleanPrefix == "" || cleanPrefix == "." {
		return true
	}

	normPath := normalizeRepoPath(filePath)
	if normPath == cleanPrefix {
		return true
	}
	return strings.HasPrefix(normPath, cleanPrefix+"/")
}

func applyFilter(digest *model.Digest, rc *model.RepoChanges, prefix string) {
	prefix = strings.TrimSpace(prefix)
	if prefix == "" || digest == nil || rc == nil {
		return
	}

	filteredAnomalies := make([]model.Anomaly, 0, len(digest.Anomalies))
	for _, a := range digest.Anomalies {
		if anomalyMatchesFilter(a, prefix) {
			filteredAnomalies = append(filteredAnomalies, a)
		}
	}
	digest.Anomalies = filteredAnomalies

	filteredFiles := make([]model.RepoFileChange, 0, len(rc.Files))
	for _, f := range rc.Files {
		if f.Collapsed {
			if matchesCollapsedFile(f, prefix) {
				filteredFiles = append(filteredFiles, f)
			}
			continue
		}
		if MatchesPathPrefix(f.Path, prefix) || (f.OldPath != "" && MatchesPathPrefix(f.OldPath, prefix)) {
			filteredFiles = append(filteredFiles, f)
		}
	}
	rc.Files = filteredFiles

	filteredVersions := make([]model.RepoVersionChange, 0, len(rc.VersionChanges))
	for _, vc := range rc.VersionChanges {
		if MatchesPathPrefix(vc.File, prefix) {
			filteredVersions = append(filteredVersions, vc)
		}
	}
	rc.VersionChanges = filteredVersions

	filteredLockfiles := make([]model.RepoLockfileSummary, 0, len(rc.LockfileSummaries))
	for _, ls := range rc.LockfileSummaries {
		if MatchesPathPrefix(ls.Path, prefix) {
			filteredLockfiles = append(filteredLockfiles, ls)
		}
	}
	rc.LockfileSummaries = filteredLockfiles
}

func anomalyMatchesFilter(a model.Anomaly, prefix string) bool {
	if MatchesPathPrefix(a.Address, prefix) {
		return true
	}
	if a.Evidence != nil {
		switch files := a.Evidence["files"].(type) {
		case []string:
			for _, f := range files {
				if MatchesPathPrefix(f, prefix) {
					return true
				}
			}
		case []any:
			for _, raw := range files {
				if f, ok := raw.(string); ok && MatchesPathPrefix(f, prefix) {
					return true
				}
			}
		}
	}
	return false
}

func matchesCollapsedFile(f model.RepoFileChange, prefix string) bool {
	if f.Path != "" && f.Path != "." && (MatchesPathPrefix(f.Path, prefix) || MatchesPathPrefix(prefix, f.Path)) {
		return true
	}
	for _, s := range f.SamplePaths {
		if MatchesPathPrefix(s, prefix) {
			return true
		}
	}
	return false
}
