package repo

import (
	"fmt"
	"strings"

	"github.com/ardikabs/anydiff/internal/render"
	"github.com/ardikabs/anydiff/pkg/model"
)

// RenderMarkdownChanges writes Repository git-diff change sections into b deterministically.
func (Adapter) RenderMarkdownChanges(b *strings.Builder, d *model.Digest) {
	rc := model.RepoChangesFromDigest(d)
	if rc == nil {
		return
	}

	if len(rc.VersionChanges) > 0 {
		fmt.Fprintf(b, "\n## Version Changes (%d)\n\n", len(rc.VersionChanges))
		b.WriteString("| File | Ecosystem | Component | From | To | Bump | Direct |\n")
		b.WriteString("| :--- | :--- | :--- | :--- | :--- | :--- | :--- |\n")
		for _, vc := range rc.VersionChanges {
			fromVer := vc.FromVersion
			if fromVer == "" {
				fromVer = "-"
			}
			toVer := vc.ToVersion
			if toVer == "" {
				toVer = "-"
			}
			fmt.Fprintf(b, "| `%s` | `%s` | `%s` | `%s` | `%s` | `%s` | `%t` |\n",
				vc.File, vc.Ecosystem, vc.Component, fromVer, toVer, vc.BumpType, vc.Direct)
		}
	}

	if len(rc.LockfileSummaries) > 0 {
		fmt.Fprintf(b, "\n## Lockfile Summaries (%d)\n\n", len(rc.LockfileSummaries))
		b.WriteString("| Path | Ecosystem | Additions | Deletions | Matching Manifest |\n")
		b.WriteString("| :--- | :--- | ---: | ---: | :--- |\n")
		for _, ls := range rc.LockfileSummaries {
			fmt.Fprintf(b, "| `%s` | `%s` | %d | %d | `%t` |\n",
				ls.Path, ls.Ecosystem, ls.Additions, ls.Deletions, ls.HasMatchingManifest)
		}
	}

	if len(rc.Files) > 0 {
		fmt.Fprintf(b, "\n## Changed Files (%d)\n\n", len(rc.Files))
		for _, f := range rc.Files {
			if f.Collapsed {
				fmt.Fprintf(b, "- `[COLLAPSED x%d]` `%s` (`%s`, `%s`, `%s`, +%d/-%d) samples: %s\n",
					f.Count, f.Path, f.Status, f.Category, f.RiskTier, f.Additions, f.Deletions, render.FormatAddressList(f.SamplePaths))
				continue
			}
			if f.Status == "renamed" && f.OldPath != "" {
				fmt.Fprintf(b, "- `%s` -> `%s` (`%s`, `%s`, `%s`",
					f.OldPath, f.Path, f.Status, f.Category, f.RiskTier)
			} else {
				fmt.Fprintf(b, "- `%s` (`%s`, `%s`, `%s`",
					f.Path, f.Status, f.Category, f.RiskTier)
			}
			if f.Binary {
				b.WriteString(", `binary`)\n")
			} else {
				fmt.Fprintf(b, ", +%d/-%d)\n", f.Additions, f.Deletions)
			}
		}
	}
}
