package kubernetes

import (
	"fmt"
	"sort"
	"strings"

	"github.com/ardikabs/anydiff/internal/render"
	"github.com/ardikabs/anydiff/pkg/model"
)

// RenderMarkdownChanges writes Kubernetes-specific snapshot or diff sections into b.
func (Adapter) RenderMarkdownChanges(b *strings.Builder, d *model.Digest) {
	kc := model.KubernetesChangesFromDigest(d)
	if kc == nil {
		return
	}

	if kc.Mode != "" {
		fmt.Fprintf(b, "\n**Mode:** `%s`\n", kc.Mode)
	}

	if len(kc.Deleted) > 0 {
		fmt.Fprintf(b, "\n## Deleted (%d)\n\n", len(kc.Deleted))
		renderK8sResourceSection(b, kc.Deleted)
	}

	if len(kc.Created) > 0 {
		fmt.Fprintf(b, "\n## Created (%d)\n\n", len(kc.Created))
		renderK8sResourceSection(b, kc.Created)
	}

	if len(kc.Updated) > 0 {
		fmt.Fprintf(b, "\n## Updated (%d)\n\n", len(kc.Updated))
		for _, u := range kc.Updated {
			if u.Collapsed {
				nsLabel := u.Namespace
				if nsLabel == "" {
					nsLabel = "cluster-scoped"
				}
				fmt.Fprintf(b, "- `[COLLAPSED x%d]` `%s/%s` (`%s`, `%s`) keys: `%s` samples: %s\n",
					u.Count, u.APIVersion, u.Kind, nsLabel, u.RiskTier,
					strings.Join(u.ChangedKeys, "`, `"), render.FormatAddressList(u.SampleAddresses))
				continue
			}
			fmt.Fprintf(b, "- `%s` (`%s`)", u.Address, u.RiskTier)
			if len(u.ChangedKeys) > 0 {
				fmt.Fprintf(b, " keys: `%s`", strings.Join(u.ChangedKeys, "`, `"))
			}
			b.WriteByte('\n')
			if len(u.Diff) > 0 {
				fmt.Fprintf(b, "  - Diff: %s\n", formatK8sDiffSummary(u.Diff, u.DiffTruncated))
			} else if u.DiffTruncated {
				b.WriteString("  - Diff: `(truncated)`\n")
			}
		}
	}

	if len(kc.Inspected) > 0 {
		fmt.Fprintf(b, "\n## Inspected Resources (%d)\n\n", len(kc.Inspected))
		renderK8sResourceSection(b, kc.Inspected)
	}
}

func renderK8sResourceSection(b *strings.Builder, entries []model.K8sResourceEntry) {
	for _, e := range entries {
		if e.Collapsed {
			nsLabel := e.Namespace
			if nsLabel == "" {
				nsLabel = "cluster-scoped"
			}
			fmt.Fprintf(b, "- `[COLLAPSED x%d]` `%s/%s` (`%s`, `%s`) samples: %s\n",
				e.Count, e.APIVersion, e.Kind, nsLabel, e.RiskTier, render.FormatAddressList(e.SampleAddresses))
			continue
		}
		fmt.Fprintf(b, "- `%s` (`%s`)", e.Address, e.RiskTier)
		if len(e.KeyAttributes) > 0 {
			fmt.Fprintf(b, " [%s]", render.FormatSortedMap(e.KeyAttributes))
		}
		b.WriteByte('\n')
	}
}

func formatK8sDiffSummary(diffMap map[string]model.AttrDiff, truncated bool) string {
	keys := make([]string, 0, len(diffMap))
	for k := range diffMap {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		ad := diffMap[k]
		switch {
		case ad.JSONDiff != nil:
			parts = append(parts, fmt.Sprintf("`%s`: %s", k, formatK8sJSONDiffInline(ad.JSONDiff)))
		case ad.Redacted && ad.AfterUnknown:
			parts = append(parts, fmt.Sprintf("`%s`: `[REDACTED]` -> `(known after apply)` (value_changed: null)", k))
		case ad.Redacted && ad.ValueChanged != nil:
			parts = append(parts, fmt.Sprintf("`%s`: `[REDACTED]` -> `[REDACTED]` (value_changed: %t)", k, *ad.ValueChanged))
		case ad.AfterUnknown:
			parts = append(parts, fmt.Sprintf("`%s`: `%s` -> `(known after apply)`", k, render.CompactJSON(ad.Before)))
		default:
			parts = append(parts, fmt.Sprintf("`%s`: `%s` -> `%s`", k, render.CompactJSON(ad.Before), render.CompactJSON(ad.After)))
		}
	}
	if truncated {
		parts = append(parts, "`(diff truncated)`")
	}
	return strings.Join(parts, "; ")
}

func formatK8sJSONDiffInline(jd *model.JSONDiff) string {
	var parts []string
	for _, e := range jd.Added {
		parts = append(parts, fmt.Sprintf("+%s=%s", e.Path, render.CompactJSON(e.Value)))
	}
	for _, e := range jd.Removed {
		parts = append(parts, fmt.Sprintf("-%s=%s", e.Path, render.CompactJSON(e.Value)))
	}
	for _, e := range jd.Modified {
		parts = append(parts, fmt.Sprintf("~%s: %s -> %s", e.Path, render.CompactJSON(e.Before), render.CompactJSON(e.After)))
	}
	return strings.Join(parts, ", ")
}
