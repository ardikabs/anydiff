package detectors

import (
	"fmt"
	"strings"

	"github.com/ardikabs/anydiff/internal/detector"
	"github.com/ardikabs/anydiff/pkg/model"
)

// UnpinnedImageDetector flags containers whose image uses :latest or lacks both a tag and @sha256: digest.
type UnpinnedImageDetector struct{}

func (UnpinnedImageDetector) Name() string {
	return "unpinned_image"
}

func (UnpinnedImageDetector) Descriptors() []model.AnomalyDescriptor {
	return []model.AnomalyDescriptor{
		{
			Code:            model.AnomalyK8sUnpinnedImage,
			Title:           "Unpinned Container Image",
			Description:     "A container references an image with :latest or omits both an explicit version tag and an immutable @sha256: digest, risking non-reproducible rollouts.",
			DefaultSeverity: model.SeverityMedium,
			Recommendation:  "Pin container images to an explicit immutable tag and/or @sha256: digest.",
			Source:          "builtin",
		},
	}
}

func (UnpinnedImageDetector) Detect(ctx *detector.DetectContext) ([]model.Anomaly, error) {
	var anomalies []model.Anomaly

	forEachActiveChange(ctx, func(c ClassifiedChange) {
		podSpec, ok := extractPodSpec(c.Current)
		if !ok {
			return
		}

		var unpinned []string
		for _, cont := range collectContainers(podSpec, true) {
			img, _ := cont.Spec["image"].(string)
			if isUnpinnedImage(img) {
				unpinned = append(unpinned, fmt.Sprintf("%s=%s", cont.Name, strings.TrimSpace(img)))
			}
		}

		if len(unpinned) == 0 {
			return
		}

		anomalies = append(anomalies, model.Anomaly{
			Code:           model.AnomalyK8sUnpinnedImage,
			Severity:       model.SeverityMedium,
			Address:        c.Address,
			RiskTier:       c.RiskTier,
			Summary:        fmt.Sprintf("%s %s uses unpinned container image(s): %s.", c.Kind, c.Address, strings.Join(unpinned, ", ")),
			Evidence:       map[string]any{"containers": unpinned},
			Recommendation: "Pin container images to an explicit immutable tag and/or @sha256: digest.",
		})
	})

	return anomalies, nil
}

func isUnpinnedImage(image string) bool {
	trimmed := strings.TrimSpace(image)
	if trimmed == "" {
		return false
	}
	if idx := strings.Index(trimmed, "@sha256:"); idx >= 0 && len(trimmed) > idx+len("@sha256:") {
		return false
	}
	// Strip any non-sha256 @digest suffix if malformed/partial, then inspect final path segment for :tag.
	noDigest := trimmed
	if idx := strings.IndexByte(noDigest, '@'); idx >= 0 {
		noDigest = noDigest[:idx]
	}
	lastSlash := strings.LastIndexByte(noDigest, '/')
	ref := noDigest[lastSlash+1:]
	colonIdx := strings.IndexByte(ref, ':')
	if colonIdx < 0 {
		return true
	}
	tag := ref[colonIdx+1:]
	return tag == "" || tag == "latest"
}
