package terraform

import (
	"fmt"
	"sort"
	"strings"

	"github.com/ardikabs/anydiff/internal/render"
	"github.com/ardikabs/anydiff/pkg/model"
)

// RenderMarkdownChanges writes Terraform-specific change sections into b.
func (Adapter) RenderMarkdownChanges(b *strings.Builder, d *model.Digest) {
	tc := model.TerraformChangesFromDigest(d)
	if tc == nil {
		return
	}

	hasDestructions := len(tc.Destructions.Replacements) > 0 || len(tc.Destructions.PureRemovals) > 0 || len(tc.Destructions.Forgets) > 0
	if hasDestructions {
		b.WriteString("\n## Destructions & Replacements\n")
		if len(tc.Destructions.Replacements) > 0 {
			fmt.Fprintf(b, "\n### Replacements (%d)\n\n", len(tc.Destructions.Replacements))
			for _, r := range tc.Destructions.Replacements {
				fmt.Fprintf(b, "- `%s` (`%s`, `%s`", r.Address, r.Order, r.RiskTier)
				if r.ActionReason != "" {
					fmt.Fprintf(b, ", reason: `%s`", r.ActionReason)
				}
				if r.UnknownReplaceTrigger {
					b.WriteString(", unknown_replace_trigger: `true`")
				}
				b.WriteString(")\n")
				if len(r.ReplacePaths) > 0 {
					fmt.Fprintf(b, "  - Replace paths: `%s`\n", render.CompactJSON(r.ReplacePaths))
				}
				if r.Note != "" {
					fmt.Fprintf(b, "  - Note: %s\n", r.Note)
				}
				if len(r.Diff) > 0 {
					fmt.Fprintf(b, "  - Diff: %s\n", formatDiffSummary(r.Diff, r.DiffTruncated))
				} else if r.DiffTruncated {
					b.WriteString("  - Diff: `(truncated)`\n")
				}
			}
		}
		if len(tc.Destructions.PureRemovals) > 0 {
			fmt.Fprintf(b, "\n### Pure Removals (%d)\n\n", len(tc.Destructions.PureRemovals))
			for _, r := range tc.Destructions.PureRemovals {
				if r.Collapsed {
					fmt.Fprintf(b, "- `[COLLAPSED x%d]` `%s` (`%s`, `%s`) samples: %s\n",
						r.Count, r.ModuleAddress, r.Type, r.RiskTier, render.FormatAddressList(r.SampleAddresses))
					continue
				}
				fmt.Fprintf(b, "- `%s` (`%s`", r.Address, r.RiskTier)
				if r.ActionReason != "" {
					fmt.Fprintf(b, ", reason: `%s`", r.ActionReason)
				}
				b.WriteString(")")
				if len(r.KeyAttributes) > 0 {
					fmt.Fprintf(b, " [%s]", render.FormatSortedMap(r.KeyAttributes))
				}
				b.WriteByte('\n')
			}
		}
		if len(tc.Destructions.Forgets) > 0 {
			fmt.Fprintf(b, "\n### Forgets (%d)\n\n", len(tc.Destructions.Forgets))
			for _, f := range tc.Destructions.Forgets {
				fmt.Fprintf(b, "- `%s` (`%s`): %s\n", f.Address, f.RiskTier, f.Note)
			}
		}
	}

	hasCreations := len(tc.Creations.FreshModules) > 0 ||
		len(tc.Creations.ExistingModuleAdditions) > 0 ||
		len(tc.Creations.StandaloneRoot) > 0 ||
		len(tc.Creations.Imports) > 0
	if hasCreations {
		b.WriteString("\n## Creations & Imports\n")
		if len(tc.Creations.FreshModules) > 0 {
			fmt.Fprintf(b, "\n### Fresh Modules (%d)\n\n", len(tc.Creations.FreshModules))
			b.WriteString("| Module | Source | Version | Resources | Risk Tiers |\n")
			b.WriteString("| :--- | :--- | :--- | ---: | :--- |\n")
			for _, fm := range tc.Creations.FreshModules {
				tiers := make([]string, len(fm.RiskTiers))
				for i, t := range fm.RiskTiers {
					tiers[i] = string(t)
				}
				ver := fm.VersionConstraint
				if ver == "" {
					ver = "-"
				}
				src := fm.Source
				if src == "" {
					src = "-"
				}
				fmt.Fprintf(b, "| `%s` | `%s` | `%s` | %d | %s |\n",
					fm.ModuleAddress, src, ver, fm.ResourceCount, strings.Join(tiers, ", "))
			}
		}
		if len(tc.Creations.ExistingModuleAdditions) > 0 {
			fmt.Fprintf(b, "\n### Existing Module Additions (%d)\n\n", len(tc.Creations.ExistingModuleAdditions))
			for _, a := range tc.Creations.ExistingModuleAdditions {
				if a.Collapsed {
					fmt.Fprintf(b, "- `[COLLAPSED x%d]` `%s` (`%s`, `%s`) samples: %s\n",
						a.Count, a.ModuleAddress, a.Type, a.RiskTier, render.FormatAddressList(a.SampleAddresses))
					continue
				}
				fmt.Fprintf(b, "- `%s` (`%s`)", a.Address, a.RiskTier)
				if len(a.KeyAttributes) > 0 {
					fmt.Fprintf(b, " [%s]", render.FormatSortedMap(a.KeyAttributes))
				}
				b.WriteByte('\n')
			}
		}
		if len(tc.Creations.StandaloneRoot) > 0 {
			fmt.Fprintf(b, "\n### Standalone Root Creations (%d)\n\n", len(tc.Creations.StandaloneRoot))
			for _, s := range tc.Creations.StandaloneRoot {
				fmt.Fprintf(b, "- `%s` (`%s`)", s.Address, s.RiskTier)
				if len(s.KeyAttributes) > 0 {
					fmt.Fprintf(b, " [%s]", render.FormatSortedMap(s.KeyAttributes))
				}
				b.WriteByte('\n')
			}
		}
		if len(tc.Creations.Imports) > 0 {
			fmt.Fprintf(b, "\n### Imports (%d)\n\n", len(tc.Creations.Imports))
			for _, imp := range tc.Creations.Imports {
				fmt.Fprintf(b, "- `%s` (id: `%s`, actions: `%s`, `%s`)\n",
					imp.Address, imp.ImportID, strings.Join(imp.Actions, ","), imp.RiskTier)
				if len(imp.ChangedKeys) > 0 {
					fmt.Fprintf(b, "  - Changed keys: `%s`\n", strings.Join(imp.ChangedKeys, "`, `"))
				}
				if len(imp.Diff) > 0 {
					fmt.Fprintf(b, "  - Diff: %s\n", formatDiffSummary(imp.Diff, imp.DiffTruncated))
				}
			}
		}
	}

	if len(tc.Updates) > 0 {
		fmt.Fprintf(b, "\n## Updates (%d)\n\n", len(tc.Updates))
		for _, u := range tc.Updates {
			if u.Collapsed {
				fmt.Fprintf(b, "- `[COLLAPSED x%d]` `%s` (`%s`, `%s`) keys: `%s` samples: %s\n",
					u.Count, u.ModuleAddress, u.Type, u.RiskTier, strings.Join(u.ChangedKeys, "`, `"), render.FormatAddressList(u.SampleAddresses))
				continue
			}
			fmt.Fprintf(b, "- `%s` (`%s`)", u.Address, u.RiskTier)
			if len(u.ChangedKeys) > 0 {
				fmt.Fprintf(b, " keys: `%s`", strings.Join(u.ChangedKeys, "`, `"))
			}
			b.WriteByte('\n')
			if len(u.Diff) > 0 {
				fmt.Fprintf(b, "  - Diff: %s\n", formatDiffSummary(u.Diff, u.DiffTruncated))
			} else if u.DiffTruncated {
				b.WriteString("  - Diff: `(truncated)`\n")
			}
		}
	}

	if len(tc.Moves) > 0 {
		fmt.Fprintf(b, "\n## Moves (%d)\n\n", len(tc.Moves))
		for _, m := range tc.Moves {
			if m.HasMutation {
				fmt.Fprintf(b, "- `%s` -> `%s` `[MUTATION]`\n", m.PreviousAddress, m.Address)
			} else {
				fmt.Fprintf(b, "- `%s` -> `%s`\n", m.PreviousAddress, m.Address)
			}
		}
	}

	if len(tc.Drift) > 0 {
		fmt.Fprintf(b, "\n## Out-of-Band Drift (%d)\n\n", len(tc.Drift))
		for _, dr := range tc.Drift {
			fmt.Fprintf(b, "- `%s` (`%s`, actions: `%s`, keys: `%s`)\n",
				dr.Address, dr.RiskTier, strings.Join(dr.Actions, ","), strings.Join(dr.ChangedKeys, "`, `"))
		}
	}

	if len(tc.OutputChanges) > 0 {
		fmt.Fprintf(b, "\n## Output Changes (%d)\n\n", len(tc.OutputChanges))
		for _, oc := range tc.OutputChanges {
			fmt.Fprintf(b, "- `%s` (actions: `%s`, sensitive: `%t`", oc.Name, strings.Join(oc.Actions, ","), oc.Sensitive)
			if oc.Sensitive {
				if oc.AfterUnknown {
					b.WriteString(", after_unknown: `true`, value_changed: `null`")
				} else if oc.ValueChanged != nil {
					fmt.Fprintf(b, ", value_changed: `%t`", *oc.ValueChanged)
				}
			}
			b.WriteString(")\n")
		}
	}

	if len(tc.FailedChecks) > 0 {
		fmt.Fprintf(b, "\n## Failed Checks (%d)\n\n", len(tc.FailedChecks))
		for _, fc := range tc.FailedChecks {
			fmt.Fprintf(b, "- `%s` (`%s`)\n", fc.Address, fc.Status)
			for _, msg := range fc.Messages {
				fmt.Fprintf(b, "  - %s\n", msg)
			}
		}
	}
}

func formatDiffSummary(diffMap map[string]model.AttrDiff, truncated bool) string {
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
			parts = append(parts, fmt.Sprintf("`%s`: %s", k, formatJSONDiffInline(ad.JSONDiff)))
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

func formatJSONDiffInline(jd *model.JSONDiff) string {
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
