package model

import (
	"sort"
)

// Built-in Repository anomaly code constants emitted by the Repo adapter.
const (
	AnomalyRepoMajorVersionBump      = "REPO_MAJOR_VERSION_BUMP"
	AnomalyRepoVersionDowngrade      = "REPO_VERSION_DOWNGRADE"
	AnomalyRepoVersionDrift          = "REPO_VERSION_DRIFT"
	AnomalyRepoUnpinnedDependency    = "REPO_UNPINNED_DEPENDENCY"
	AnomalyRepoLockfileOnlyChange    = "REPO_LOCKFILE_ONLY_CHANGE"
	AnomalyRepoSensitiveFileModified = "REPO_SENSITIVE_FILE_MODIFIED"
	AnomalyRepoPossibleSecretAdded   = "REPO_POSSIBLE_SECRET_ADDED"
)

// Repo stat metric keys reported in Digest.Stats.
const (
	StatRepoFilesChanged   = "files_changed"
	StatRepoFilesAdded     = "files_added"
	StatRepoFilesModified  = "files_modified"
	StatRepoFilesDeleted   = "files_deleted"
	StatRepoFilesRenamed   = "files_renamed"
	StatRepoAdditions      = "additions"
	StatRepoDeletions      = "deletions"
	StatRepoVersionChanges = "version_changes"
	StatRepoLockfiles      = "lockfiles_changed"
)

// RepoChanges holds classified repository git-diff changes inside Digest.Changes.
type RepoChanges struct {
	Files             []RepoFileChange      `json:"files"`
	VersionChanges    []RepoVersionChange   `json:"version_changes"`
	LockfileSummaries []RepoLockfileSummary `json:"lockfile_summaries"`
}

// RepoFileChange describes a single changed file (or collapsed group of low-risk files) in a git diff.
type RepoFileChange struct {
	Collapsed   bool     `json:"collapsed,omitempty"`
	Path        string   `json:"path"`
	OldPath     string   `json:"old_path,omitempty"`
	Status      string   `json:"status"`
	Category    string   `json:"category"`
	RiskTier    RiskTier `json:"risk_tier"`
	Additions   int      `json:"additions"`
	Deletions   int      `json:"deletions"`
	Binary      bool     `json:"binary,omitempty"`
	Count       int      `json:"count,omitempty"`
	SamplePaths []string `json:"sample_paths,omitempty"`
}

// RepoVersionChange records a structured dependency, runtime, image, or chart version transition.
type RepoVersionChange struct {
	File        string `json:"file"`
	Ecosystem   string `json:"ecosystem"`
	Component   string `json:"component"`
	FromVersion string `json:"from_version"`
	ToVersion   string `json:"to_version"`
	BumpType    string `json:"bump_type"`
	Direct      bool   `json:"direct"`
}

// RepoLockfileSummary summarizes a modified lockfile without dumping raw lockfile hunks.
type RepoLockfileSummary struct {
	Path                string `json:"path"`
	Ecosystem           string `json:"ecosystem"`
	Additions           int    `json:"additions"`
	Deletions           int    `json:"deletions"`
	HasMatchingManifest bool   `json:"has_matching_manifest"`
}

// NewRepoChanges constructs an initialized RepoChanges with empty non-nil slices.
func NewRepoChanges() *RepoChanges {
	return &RepoChanges{
		Files:             []RepoFileChange{},
		VersionChanges:    []RepoVersionChange{},
		LockfileSummaries: []RepoLockfileSummary{},
	}
}

// NewRepoDigest constructs an initialized Digest configured for the Repo adapter.
func NewRepoDigest() *Digest {
	d := NewDigest(AdapterRepo)
	d.Stats = map[string]int{
		StatRepoFilesChanged:   0,
		StatRepoFilesAdded:     0,
		StatRepoFilesModified:  0,
		StatRepoFilesDeleted:   0,
		StatRepoFilesRenamed:   0,
		StatRepoAdditions:      0,
		StatRepoDeletions:      0,
		StatRepoVersionChanges: 0,
		StatRepoLockfiles:      0,
	}
	d.Changes = NewRepoChanges()
	return d
}

// RepoChangesFromDigest returns the typed *RepoChanges payload from d.Changes, or nil if absent.
func RepoChangesFromDigest(d *Digest) *RepoChanges {
	if d == nil || d.Changes == nil {
		return nil
	}
	rc, _ := d.Changes.(*RepoChanges)
	return rc
}

// EnsureSlices replaces nil slice fields on RepoChanges with empty slices
// so JSON serialization deterministically emits [] instead of null.
func (rc *RepoChanges) EnsureSlices() {
	if rc == nil {
		return
	}
	if rc.Files == nil {
		rc.Files = []RepoFileChange{}
	}
	if rc.VersionChanges == nil {
		rc.VersionChanges = []RepoVersionChange{}
	}
	if rc.LockfileSummaries == nil {
		rc.LockfileSummaries = []RepoLockfileSummary{}
	}
}

// Clone returns a deep copy of RepoChanges.
func (rc *RepoChanges) Clone() any {
	if rc == nil {
		return nil
	}
	cp := &RepoChanges{
		Files:             make([]RepoFileChange, len(rc.Files)),
		VersionChanges:    make([]RepoVersionChange, len(rc.VersionChanges)),
		LockfileSummaries: make([]RepoLockfileSummary, len(rc.LockfileSummaries)),
	}
	for i, f := range rc.Files {
		if f.SamplePaths != nil {
			f.SamplePaths = append([]string{}, f.SamplePaths...)
		}
		cp.Files[i] = f
	}
	copy(cp.VersionChanges, rc.VersionChanges)
	copy(cp.LockfileSummaries, rc.LockfileSummaries)
	return cp
}

// Sort deterministically orders every slice in RepoChanges.
func (rc *RepoChanges) Sort() {
	if rc == nil {
		return
	}

	sort.Slice(rc.Files, func(i, j int) bool {
		ri, rj := RiskTierRank(rc.Files[i].RiskTier), RiskTierRank(rc.Files[j].RiskTier)
		if ri != rj {
			return ri > rj
		}
		if rc.Files[i].Path != rc.Files[j].Path {
			return rc.Files[i].Path < rc.Files[j].Path
		}
		if rc.Files[i].Status != rc.Files[j].Status {
			return rc.Files[i].Status < rc.Files[j].Status
		}
		return rc.Files[i].OldPath < rc.Files[j].OldPath
	})

	sort.Slice(rc.VersionChanges, func(i, j int) bool {
		a, b := rc.VersionChanges[i], rc.VersionChanges[j]
		if a.File != b.File {
			return a.File < b.File
		}
		if a.Ecosystem != b.Ecosystem {
			return a.Ecosystem < b.Ecosystem
		}
		if a.Component != b.Component {
			return a.Component < b.Component
		}
		if a.BumpType != b.BumpType {
			return a.BumpType < b.BumpType
		}
		if a.FromVersion != b.FromVersion {
			return a.FromVersion < b.FromVersion
		}
		return a.ToVersion < b.ToVersion
	})

	sort.Slice(rc.LockfileSummaries, func(i, j int) bool {
		if rc.LockfileSummaries[i].Path != rc.LockfileSummaries[j].Path {
			return rc.LockfileSummaries[i].Path < rc.LockfileSummaries[j].Path
		}
		return rc.LockfileSummaries[i].Ecosystem < rc.LockfileSummaries[j].Ecosystem
	})
}
