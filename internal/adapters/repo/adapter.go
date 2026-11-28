package repo

import (
	"fmt"
	"path"

	"github.com/ardikabs/anydiff/internal/detector"
	"github.com/ardikabs/anydiff/internal/pipeline"
	"github.com/ardikabs/anydiff/pkg/hook"
	"github.com/ardikabs/anydiff/pkg/model"
)

// Adapter implements pipeline.Adapter and pipeline.InputMetadataProvider for unified git diffs.
type Adapter struct{}

type adapterState struct {
	Diff            *Diff
	Files           []*DiffFile
	RedactedSecrets []RedactedSecret
}

// Name returns the canonical adapter identifier.
func (Adapter) Name() string {
	return model.AdapterRepo
}

// InputMeta extracts diff hash and format metadata for HookContext prior to redaction.
func (Adapter) InputMeta(rawInput any) pipeline.InputMetadata {
	diff, ok := rawInput.(*Diff)
	if !ok || diff == nil {
		return pipeline.InputMetadata{}
	}
	return pipeline.InputMetadata{
		InputHash:     diff.InputHash,
		ToolVersion:   "git",
		FormatVersion: "unified-diff",
	}
}

// Redact scrubs secrets across all added and removed diff lines before any hook or detector runs.
func (Adapter) Redact(s *pipeline.State) error {
	diff, ok := s.RawInput.(*Diff)
	if !ok || diff == nil {
		return fmt.Errorf("diff is nil")
	}
	s.Digest = model.NewRepoDigest()
	s.Digest.Metadata.ToolVersion = "git"
	s.Digest.Metadata.FormatVersion = "unified-diff"

	redactedSecrets := RedactDiff(diff, s.Digest)
	filesCopy := make([]*DiffFile, 0, len(diff.Files))
	for _, f := range diff.Files {
		if f != nil {
			filesCopy = append(filesCopy, f)
		}
	}

	s.AdapterData = &adapterState{
		Diff:            diff,
		Files:           filesCopy,
		RedactedSecrets: redactedSecrets,
	}
	return nil
}

// BuildPreClassifyData exposes redacted file views (never raw secret diff text) to pre_classify hooks.
func (Adapter) BuildPreClassifyData(s *pipeline.State) hook.PreClassifyData {
	as := getAdapterState(s)

	secretFiles := make(map[string]bool, len(as.RedactedSecrets))
	for _, sec := range as.RedactedSecrets {
		secretFiles[sec.File] = true
	}

	resViews := make([]hook.RedactedResourceView, 0, len(as.Files))
	for _, f := range as.Files {
		if f == nil {
			continue
		}
		dir := path.Dir(f.Path)
		if dir == "." {
			dir = ""
		}
		resViews = append(resViews, hook.RedactedResourceView{
			Address:         f.Path,
			PreviousAddress: f.OldPath,
			ModuleAddress:   dir,
			Mode:            "file",
			Type:            ClassifyFileCategory(f.Path),
			Name:            path.Base(f.Path),
			Actions:         []string{f.Status},
			Before: map[string]any{
				"deletions": f.Deletions,
				"binary":    f.Binary,
			},
			After: map[string]any{
				"additions": f.Additions,
				"binary":    f.Binary,
			},
			RiskTier:  ClassifyFileRiskTier(f.Path),
			Sensitive: secretFiles[f.Path],
		})
	}

	return hook.PreClassifyData{
		Resources:         resViews,
		DropAddresses:     []string{},
		RiskTierOverrides: make(map[string]model.RiskTier),
	}
}

// ApplyPreClassifyPatch applies drop_addresses, risk_tier_overrides, and resource edits from pre_classify hooks.
func (Adapter) ApplyPreClassifyPatch(s *pipeline.State, data hook.PreClassifyData, touched pipeline.PreClassifyTouched) error {
	as := getAdapterState(s)

	dropSet := make(map[string]bool, len(data.DropAddresses))
	for _, addr := range data.DropAddresses {
		if addr != "" {
			dropSet[addr] = true
		}
	}

	if s.RiskOverrides == nil {
		s.RiskOverrides = make(map[string]model.RiskTier, len(data.RiskTierOverrides))
	}

	if !touched.Resources {
		if len(dropSet) > 0 {
			filtered := make([]*DiffFile, 0, len(as.Files))
			for _, f := range as.Files {
				if f != nil && !dropSet[f.Path] {
					filtered = append(filtered, f)
				}
			}
			as.Files = filtered
		}
	} else {
		surviving := make(map[string]hook.RedactedResourceView, len(data.Resources))
		for _, v := range data.Resources {
			surviving[v.Address] = v
		}
		filtered := make([]*DiffFile, 0, len(as.Files))
		for _, f := range as.Files {
			if f == nil || dropSet[f.Path] {
				continue
			}
			v, ok := surviving[f.Path]
			if !ok {
				continue
			}
			if v.RiskTier != "" && v.RiskTier != ClassifyFileRiskTier(f.Path) {
				if _, explicit := s.RiskOverrides[f.Path]; !explicit {
					if parsed, okTier := model.ParseRiskTier(string(v.RiskTier)); okTier {
						s.RiskOverrides[f.Path] = parsed
					}
				}
			}
			filtered = append(filtered, f)
		}
		as.Files = filtered
	}

	if len(dropSet) > 0 && len(as.RedactedSecrets) > 0 {
		survivingFiles := make(map[string]bool, len(as.Files))
		for _, f := range as.Files {
			if f != nil {
				survivingFiles[f.Path] = true
			}
		}
		keptSecrets := make([]RedactedSecret, 0, len(as.RedactedSecrets))
		for _, sec := range as.RedactedSecrets {
			if !dropSet[sec.File] && survivingFiles[sec.File] {
				keptSecrets = append(keptSecrets, sec)
			}
		}
		as.RedactedSecrets = keptSecrets
	}

	return nil
}

// Classify populates Digest.Changes and Digest.Stats from redacted diff files.
func (Adapter) Classify(s *pipeline.State) error {
	as := getAdapterState(s)
	ensureRepoChanges(s.Digest)
	Classify(as.Files, s.RiskOverrides, s.Digest)
	return nil
}

// BuildDetectContext prepares the Repo detector context for DetectStage.
func (Adapter) BuildDetectContext(s *pipeline.State) *detector.DetectContext {
	as := getAdapterState(s)
	return BuildDetectContext(as.RedactedSecrets, s.Digest, s.Config, s.RiskOverrides, s.PreExcluded)
}

// DefaultDetectors returns the 7 built-in Repository anomaly detectors.
func (Adapter) DefaultDetectors() *detector.Registry {
	return DefaultDetectorRegistry()
}

// Finalize collapses repetitive low-risk files, applies path prefix filtering, and computes HasChanges.
func (Adapter) Finalize(s *pipeline.State) {
	FinalizeChanges(s.Digest, s.Explained, s.Config, s.Filter)
}

// EnsureDigestSlices ensures non-nil slices across Digest.Changes for deterministic JSON marshaling.
func (Adapter) EnsureDigestSlices(d *model.Digest) {
	ensureRepoChanges(d)
}

func getAdapterState(s *pipeline.State) *adapterState {
	if s != nil {
		if as, ok := s.AdapterData.(*adapterState); ok && as != nil {
			return as
		}
	}
	return &adapterState{}
}
