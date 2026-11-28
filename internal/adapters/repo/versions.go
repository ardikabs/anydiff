package repo

import (
	"path"
	"regexp"
	"strings"

	"github.com/ardikabs/anydiff/internal/adapters/repo/detectors"
	"github.com/ardikabs/anydiff/pkg/model"
)

type rawVersionSpec struct {
	Ecosystem string
	Component string
	Version   string
	Direct    bool
}

// ExtractVersionChanges extracts structured dependency, runtime, base-image, and chart
// version transitions from already-redacted diff files.
func ExtractVersionChanges(files []*DiffFile) []model.RepoVersionChange {
	var out []model.RepoVersionChange
	for _, f := range files {
		if f == nil || f.Binary {
			continue
		}
		if ClassifyFileCategory(f.Path) == "lockfile" {
			continue
		}
		out = append(out, extractFileVersionChanges(f)...)
	}
	return out
}

func extractFileVersionChanges(f *DiffFile) []model.RepoVersionChange {
	base := path.Base(f.Path)
	switch {
	case base == "go.mod":
		return pairVersionSpecs(f.Path, extractGoModSpecs(f))
	case base == "package.json":
		return pairVersionSpecs(f.Path, extractPackageJSONSpecs(f))
	case isDockerfileName(base):
		return pairVersionSpecs(f.Path, extractDockerfileSpecs(f))
	case base == "Chart.yaml" || base == "Chart.yml":
		return pairVersionSpecs(f.Path, extractChartYAMLSpecs(f))
	case isGitHubWorkflowPath(f.Path):
		return pairVersionSpecs(f.Path, extractGitHubWorkflowSpecs(f))
	case strings.HasSuffix(base, ".tf"):
		return pairVersionSpecs(f.Path, extractTerraformSpecs(f))
	default:
		return nil
	}
}

type directionalSpecs struct {
	Removed []rawVersionSpec
	Added   []rawVersionSpec
}

func pairVersionSpecs(filePath string, ds directionalSpecs) []model.RepoVersionChange {
	type specKey struct {
		Ecosystem string
		Component string
	}

	remByKey := make(map[specKey][]rawVersionSpec)
	addByKey := make(map[specKey][]rawVersionSpec)
	var keyOrder []specKey
	seenKey := make(map[specKey]bool)

	recordKey := func(k specKey) {
		if !seenKey[k] {
			seenKey[k] = true
			keyOrder = append(keyOrder, k)
		}
	}

	for _, r := range ds.Removed {
		k := specKey{Ecosystem: r.Ecosystem, Component: r.Component}
		recordKey(k)
		remByKey[k] = append(remByKey[k], r)
	}
	for _, a := range ds.Added {
		k := specKey{Ecosystem: a.Ecosystem, Component: a.Component}
		recordKey(k)
		addByKey[k] = append(addByKey[k], a)
	}

	var out []model.RepoVersionChange
	for _, k := range keyOrder {
		rems := remByKey[k]
		adds := addByKey[k]
		maxN := len(rems)
		if len(adds) > maxN {
			maxN = len(adds)
		}
		for i := 0; i < maxN; i++ {
			var fromVer, toVer string
			direct := true
			switch {
			case i < len(rems) && i < len(adds):
				fromVer = rems[i].Version
				toVer = adds[i].Version
				direct = adds[i].Direct
			case i < len(adds):
				toVer = adds[i].Version
				direct = adds[i].Direct
			case i < len(rems):
				fromVer = rems[i].Version
				direct = rems[i].Direct
			}

			bump := detectors.CompareVersionBump(fromVer, toVer)
			if bump == "" {
				continue
			}
			out = append(out, model.RepoVersionChange{
				File:        filePath,
				Ecosystem:   k.Ecosystem,
				Component:   k.Component,
				FromVersion: fromVer,
				ToVersion:   toVer,
				BumpType:    bump,
				Direct:      direct,
			})
		}
	}
	return out
}

// --- go.mod extractor ---

var (
	reGoDirective  = regexp.MustCompile(`^go\s+([0-9]+\.[0-9]+(?:\.[0-9]+)?(?:rc[0-9]+)?)\s*$`)
	reGoModRequire = regexp.MustCompile(`^(?:require\s+)?([A-Za-z0-9._~-]+/[A-Za-z0-9._~/-]+)\s+(v[0-9][^\s/]*)(?:\s*//\s*(.*))?$`)
)

func extractGoModSpecs(f *DiffFile) directionalSpecs {
	var ds directionalSpecs
	for _, hunk := range f.Hunks {
		block := "" // "", "require", "replace", "exclude", "retract"
		for _, line := range hunk.Lines {
			raw := strings.TrimSpace(line.Content)
			if raw == "" || strings.HasPrefix(raw, "//") {
				continue
			}

			if strings.HasPrefix(raw, "require (") || raw == "require(" {
				block = "require"
				continue
			}
			if strings.HasPrefix(raw, "replace (") || raw == "replace(" {
				block = "replace"
				continue
			}
			if strings.HasPrefix(raw, "exclude (") || raw == "exclude(" {
				block = "exclude"
				continue
			}
			if strings.HasPrefix(raw, "retract (") || raw == "retract(" {
				block = "retract"
				continue
			}
			if raw == ")" {
				block = ""
				continue
			}

			if line.Kind == LineContext {
				continue
			}
			if block == "replace" || block == "exclude" || block == "retract" || strings.Contains(raw, "=>") {
				continue
			}

			var spec *rawVersionSpec
			if m := reGoDirective.FindStringSubmatch(raw); m != nil {
				spec = &rawVersionSpec{
					Ecosystem: "go",
					Component: "go",
					Version:   m[1],
					Direct:    true,
				}
			} else if (block == "" || block == "require") && !strings.HasPrefix(raw, "replace ") && !strings.HasPrefix(raw, "exclude ") && !strings.HasPrefix(raw, "retract ") {
				if m := reGoModRequire.FindStringSubmatch(raw); m != nil {
					direct := !strings.Contains(strings.ToLower(m[3]), "indirect")
					spec = &rawVersionSpec{
						Ecosystem: "go",
						Component: m[1],
						Version:   m[2],
						Direct:    direct,
					}
				}
			}

			if spec != nil {
				switch line.Kind {
				case LineRemoved:
					ds.Removed = append(ds.Removed, *spec)
				case LineAdded:
					ds.Added = append(ds.Added, *spec)
				}
			}
		}
	}
	return ds
}

// --- package.json extractor ---

var (
	reJSONSection = regexp.MustCompile(`^"([^"]+)"\s*:\s*\{\s*$`)
	reJSONKV      = regexp.MustCompile(`^"([^"]+)"\s*:\s*"([^"]+)"\s*,?\s*$`)
)

var nonDepPackageJSONKeys = map[string]bool{
	"name": true, "version": true, "description": true, "main": true, "module": true,
	"types": true, "typings": true, "license": true, "author": true, "homepage": true,
	"repository": true, "packageManager": true, "type": true,
}

func extractPackageJSONSpecs(f *DiffFile) directionalSpecs {
	var ds directionalSpecs
	for _, hunk := range f.Hunks {
		section := ""
		depth := 0
		for _, line := range hunk.Lines {
			trimmed := strings.TrimSpace(line.Content)
			if trimmed == "" {
				continue
			}
			if m := reJSONSection.FindStringSubmatch(trimmed); m != nil {
				section = m[1]
				depth = 1
				continue
			}
			if depth > 0 {
				if strings.HasPrefix(trimmed, "}") {
					depth--
					if depth <= 0 {
						section = ""
						depth = 0
					}
					continue
				}
				if strings.HasSuffix(trimmed, "{") {
					depth++
				}
			}

			if line.Kind == LineContext {
				continue
			}
			m := reJSONKV.FindStringSubmatch(trimmed)
			if m == nil {
				continue
			}
			pkgName, ver := m[1], m[2]
			inDeps := section == "dependencies" || section == "devDependencies" ||
				section == "peerDependencies" || section == "optionalDependencies"
			if section != "" && !inDeps {
				continue
			}
			if section == "" {
				if nonDepPackageJSONKeys[pkgName] || !looksLikeVersionRange(ver) {
					continue
				}
			}
			spec := rawVersionSpec{
				Ecosystem: "npm",
				Component: pkgName,
				Version:   ver,
				Direct:    true,
			}
			switch line.Kind {
			case LineRemoved:
				ds.Removed = append(ds.Removed, spec)
			case LineAdded:
				ds.Added = append(ds.Added, spec)
			}
		}
	}
	return ds
}

func looksLikeVersionRange(v string) bool {
	v = strings.TrimSpace(v)
	if v == "" {
		return false
	}
	if detectors.IsUnpinnedVersion(v) {
		return true
	}
	if strings.HasPrefix(v, "^") || strings.HasPrefix(v, "~") || strings.HasPrefix(v, ">=") ||
		strings.HasPrefix(v, "<=") || strings.HasPrefix(v, ">") || strings.HasPrefix(v, "<") ||
		strings.HasPrefix(v, "=") {
		return true
	}
	return detectors.IsValidSemver(v)
}

// --- Dockerfile extractor ---

func extractDockerfileSpecs(f *DiffFile) directionalSpecs {
	var ds directionalSpecs
	for _, hunk := range f.Hunks {
		for _, line := range hunk.Lines {
			if line.Kind != LineAdded && line.Kind != LineRemoved {
				continue
			}
			comp, ver, ok := parseDockerfileFrom(line.Content)
			if !ok {
				continue
			}
			spec := rawVersionSpec{
				Ecosystem: "docker",
				Component: comp,
				Version:   ver,
				Direct:    true,
			}
			if line.Kind == LineRemoved {
				ds.Removed = append(ds.Removed, spec)
			} else {
				ds.Added = append(ds.Added, spec)
			}
		}
	}
	return ds
}

func parseDockerfileFrom(line string) (string, string, bool) {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" || strings.HasPrefix(trimmed, "#") {
		return "", "", false
	}
	fields := strings.Fields(trimmed)
	if len(fields) < 2 || !strings.EqualFold(fields[0], "FROM") {
		return "", "", false
	}
	idx := 1
	for idx < len(fields) && strings.HasPrefix(fields[idx], "--") {
		if !strings.Contains(fields[idx], "=") && idx+1 < len(fields) {
			idx++
		}
		idx++
	}
	if idx >= len(fields) {
		return "", "", false
	}
	imgRef := fields[idx]
	if imgRef == "scratch" || strings.HasPrefix(imgRef, "$") {
		return "", "", false
	}

	var digestPart string
	if atIdx := strings.Index(imgRef, "@"); atIdx >= 0 {
		digestPart = imgRef[atIdx+1:]
		imgRef = imgRef[:atIdx]
	}

	lastSlash := strings.LastIndexByte(imgRef, '/')
	colonIdx := strings.LastIndexByte(imgRef, ':')

	var component, tag string
	if colonIdx > lastSlash {
		component = imgRef[:colonIdx]
		tag = imgRef[colonIdx+1:]
	} else {
		component = imgRef
	}
	if component == "" {
		return "", "", false
	}

	var version string
	switch {
	case tag != "" && digestPart != "":
		version = tag + "@" + digestPart
	case tag != "":
		version = tag
	case digestPart != "":
		version = digestPart
	default:
		version = "untagged"
	}
	return component, version, true
}

// --- Chart.yaml extractor ---

func extractChartYAMLSpecs(f *DiffFile) directionalSpecs {
	var ds directionalSpecs
	for _, hunk := range f.Hunks {
		inDeps := false
		depsIndent := -1
		depNameRemoved := ""
		depNameAdded := ""

		for _, line := range hunk.Lines {
			trimmed := stripYAMLComment(strings.TrimSpace(line.Content))
			if trimmed == "" {
				continue
			}
			indent := countLeadingSpaces(line.Content)

			if trimmed == "dependencies:" {
				inDeps = true
				depsIndent = indent
				depNameRemoved = ""
				depNameAdded = ""
				continue
			}
			if inDeps && indent <= depsIndent && !strings.HasPrefix(trimmed, "-") {
				inDeps = false
				depNameRemoved = ""
				depNameAdded = ""
			}

			if inDeps {
				if strings.HasPrefix(trimmed, "- ") {
					item := strings.TrimSpace(strings.TrimPrefix(trimmed, "- "))
					if k, v, ok := splitYAMLScalar(item); ok && k == "name" {
						setDepName(line.Kind, v, &depNameRemoved, &depNameAdded)
						continue
					}
				}
				if k, v, ok := splitYAMLScalar(trimmed); ok {
					switch k {
					case "name":
						setDepName(line.Kind, v, &depNameRemoved, &depNameAdded)
						continue
					case "version":
						if line.Kind == LineRemoved && depNameRemoved != "" {
							ds.Removed = append(ds.Removed, rawVersionSpec{
								Ecosystem: "helm",
								Component: depNameRemoved,
								Version:   v,
								Direct:    true,
							})
						} else if line.Kind == LineAdded && depNameAdded != "" {
							ds.Added = append(ds.Added, rawVersionSpec{
								Ecosystem: "helm",
								Component: depNameAdded,
								Version:   v,
								Direct:    true,
							})
						}
						continue
					}
				}
			}

			if line.Kind != LineAdded && line.Kind != LineRemoved {
				continue
			}
			if indent == 0 {
				if k, v, ok := splitYAMLScalar(trimmed); ok {
					var comp string
					switch k {
					case "version":
						comp = "chart"
					case "appVersion":
						comp = "appVersion"
					}
					if comp != "" {
						spec := rawVersionSpec{
							Ecosystem: "helm",
							Component: comp,
							Version:   v,
							Direct:    true,
						}
						if line.Kind == LineRemoved {
							ds.Removed = append(ds.Removed, spec)
						} else {
							ds.Added = append(ds.Added, spec)
						}
					}
				}
			}
		}
	}
	return ds
}

func setDepName(kind LineKind, name string, rem, add *string) {
	switch kind {
	case LineContext:
		*rem = name
		*add = name
	case LineRemoved:
		*rem = name
	case LineAdded:
		*add = name
	}
}

// --- GitHub Workflows extractor ---

func extractGitHubWorkflowSpecs(f *DiffFile) directionalSpecs {
	var ds directionalSpecs
	for _, hunk := range f.Hunks {
		for _, line := range hunk.Lines {
			if line.Kind != LineAdded && line.Kind != LineRemoved {
				continue
			}
			trimmed := stripYAMLComment(strings.TrimSpace(line.Content))
			trimmed = strings.TrimSpace(strings.TrimPrefix(trimmed, "- "))
			k, v, ok := splitYAMLScalar(trimmed)
			if !ok {
				continue
			}

			var spec *rawVersionSpec
			switch k {
			case "uses":
				if strings.HasPrefix(v, "./") || strings.HasPrefix(v, "../") || strings.Contains(v, "${{") {
					continue
				}
				if strings.HasPrefix(v, "docker://") {
					imgRef := strings.TrimPrefix(v, "docker://")
					comp, ver, okImg := parseDockerfileFrom("FROM " + imgRef)
					if okImg {
						spec = &rawVersionSpec{
							Ecosystem: "github-actions",
							Component: "docker://" + comp,
							Version:   ver,
							Direct:    true,
						}
					}
				} else if at := strings.LastIndexByte(v, '@'); at > 0 && at < len(v)-1 {
					spec = &rawVersionSpec{
						Ecosystem: "github-actions",
						Component: v[:at],
						Version:   v[at+1:],
						Direct:    true,
					}
				}
			case "go-version":
				if !isDynamicWorkflowExpr(v) {
					spec = &rawVersionSpec{
						Ecosystem: "github-actions",
						Component: "go",
						Version:   v,
						Direct:    true,
					}
				}
			case "node-version":
				if !isDynamicWorkflowExpr(v) {
					spec = &rawVersionSpec{
						Ecosystem: "github-actions",
						Component: "node",
						Version:   v,
						Direct:    true,
					}
				}
			}

			if spec != nil {
				if line.Kind == LineRemoved {
					ds.Removed = append(ds.Removed, *spec)
				} else {
					ds.Added = append(ds.Added, *spec)
				}
			}
		}
	}
	return ds
}

func isDynamicWorkflowExpr(v string) bool {
	return v == "" || strings.Contains(v, "${{") || strings.HasPrefix(v, "[") || v == "|" || v == ">"
}

// --- Terraform (.tf) extractor ---

var (
	reTFRequiredVersion = regexp.MustCompile(`^required_version\s*=\s*"([^"]+)"\s*$`)
	reTFVersion         = regexp.MustCompile(`^version\s*=\s*"([^"]+)"\s*$`)
	reTFModuleHeader    = regexp.MustCompile(`^module\s+"([^"]+)"\s*\{\s*$`)
	reTFProviderAssign  = regexp.MustCompile(`^([A-Za-z0-9_-]+)\s*=\s*\{\s*$`)
)

func extractTerraformSpecs(f *DiffFile) directionalSpecs {
	var ds directionalSpecs
	for _, hunk := range f.Hunks {
		var scopeStack []string
		for _, line := range hunk.Lines {
			trimmed := stripTFComment(strings.TrimSpace(line.Content))
			if trimmed == "" {
				continue
			}

			if m := reTFModuleHeader.FindStringSubmatch(trimmed); m != nil {
				scopeStack = append(scopeStack, "module."+m[1])
				continue
			}
			if m := reTFProviderAssign.FindStringSubmatch(trimmed); m != nil {
				scopeStack = append(scopeStack, m[1])
				continue
			}
			if strings.HasSuffix(trimmed, "{") {
				scopeStack = append(scopeStack, "")
				continue
			}
			if trimmed == "}" {
				if len(scopeStack) > 0 {
					scopeStack = scopeStack[:len(scopeStack)-1]
				}
				continue
			}

			if line.Kind != LineAdded && line.Kind != LineRemoved {
				continue
			}

			var spec *rawVersionSpec
			if m := reTFRequiredVersion.FindStringSubmatch(trimmed); m != nil {
				spec = &rawVersionSpec{
					Ecosystem: "terraform",
					Component: "terraform",
					Version:   m[1],
					Direct:    true,
				}
			} else if m := reTFVersion.FindStringSubmatch(trimmed); m != nil {
				comp := nearestNamedScope(scopeStack)
				if comp == "" {
					comp = "provider"
				}
				spec = &rawVersionSpec{
					Ecosystem: "terraform",
					Component: comp,
					Version:   m[1],
					Direct:    true,
				}
			}

			if spec != nil {
				if line.Kind == LineRemoved {
					ds.Removed = append(ds.Removed, *spec)
				} else {
					ds.Added = append(ds.Added, *spec)
				}
			}
		}
	}
	return ds
}

func nearestNamedScope(stack []string) string {
	for i := len(stack) - 1; i >= 0; i-- {
		if stack[i] != "" {
			return stack[i]
		}
	}
	return ""
}

// --- Shared YAML/HCL helpers ---

func splitYAMLScalar(s string) (string, string, bool) {
	colon := strings.IndexByte(s, ':')
	if colon <= 0 {
		return "", "", false
	}
	key := strings.TrimSpace(s[:colon])
	if key == "" || strings.ContainsAny(key, " \t\"'") {
		return "", "", false
	}
	val := strings.TrimSpace(s[colon+1:])
	if val == "" {
		return "", "", false
	}
	val = unquoteScalar(val)
	if val == "" {
		return "", "", false
	}
	return key, val, true
}

func unquoteScalar(v string) string {
	if len(v) >= 2 {
		if (v[0] == '"' && v[len(v)-1] == '"') || (v[0] == '\'' && v[len(v)-1] == '\'') {
			return v[1 : len(v)-1]
		}
	}
	return v
}

func stripYAMLComment(s string) string {
	var quote byte
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if quote != 0 {
			if ch == quote {
				quote = 0
			}
			continue
		}
		if ch == '"' || ch == '\'' {
			quote = ch
			continue
		}
		if ch == '#' && (i == 0 || s[i-1] == ' ' || s[i-1] == '\t') {
			return strings.TrimSpace(s[:i])
		}
	}
	return s
}

func stripTFComment(s string) string {
	for _, marker := range []string{"#", "//"} {
		if idx := strings.Index(s, marker); idx >= 0 {
			before := s[:idx]
			if strings.Count(before, `"`)%2 == 0 {
				s = strings.TrimSpace(before)
			}
		}
	}
	return s
}

func countLeadingSpaces(s string) int {
	n := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case ' ':
			n++
		case '\t':
			n += 2
		default:
			return n
		}
	}
	return n
}
