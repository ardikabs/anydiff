package detectors

import (
	"strconv"
	"strings"
)

type semver struct {
	Major        int
	Minor        int
	Patch        int
	IsPrerelease bool
	Suffix       string
	Variant      string
}

// CompareVersionBump classifies the transition from fromVer to toVer into one of:
// "major", "minor", "patch", "downgrade", "added", "removed", "unpinned", "changed", or "" if unchanged.
func CompareVersionBump(fromVer, toVer string) string {
	fromVer = strings.TrimSpace(fromVer)
	toVer = strings.TrimSpace(toVer)

	if toVer == "" && fromVer != "" {
		return "removed"
	}
	if toVer != "" && IsUnpinnedVersion(toVer) {
		if fromVer == toVer {
			return ""
		}
		return "unpinned"
	}
	if fromVer == "" && toVer != "" {
		return "added"
	}
	if fromVer == toVer {
		return ""
	}

	fromSem, okFrom := parseSemver(fromVer)
	toSem, okTo := parseSemver(toVer)
	if !okFrom || !okTo {
		return "changed"
	}

	if toSem.Major < fromSem.Major {
		return "downgrade"
	}
	if toSem.Major > fromSem.Major {
		return "major"
	}
	if toSem.Minor < fromSem.Minor {
		return "downgrade"
	}
	if toSem.Minor > fromSem.Minor {
		return "minor"
	}
	if toSem.Patch < fromSem.Patch {
		return "downgrade"
	}
	if toSem.Patch > fromSem.Patch {
		return "patch"
	}

	if fromSem.IsPrerelease && !toSem.IsPrerelease {
		return "patch"
	}
	if !fromSem.IsPrerelease && toSem.IsPrerelease {
		return "downgrade"
	}
	if fromSem.IsPrerelease && toSem.IsPrerelease && fromSem.Suffix != toSem.Suffix {
		if toSem.Suffix < fromSem.Suffix {
			return "downgrade"
		}
		return "patch"
	}
	return "changed"
}

// IsUnpinnedVersion reports whether a version, tag, or ref floats instead of pinning a release.
func IsUnpinnedVersion(v string) bool {
	norm := strings.ToLower(strings.TrimSpace(v))
	switch norm {
	case "", "*", "x", "latest", "untagged", "main", "master", "head", "trunk", "develop", "dev", "canary", "nightly", "edge", "next":
		return true
	}
	if strings.Contains(norm, "*") || strings.HasSuffix(norm, ".x") {
		return true
	}
	return false
}

// IsValidSemver reports whether s parses as a numeric semantic version or range.
func IsValidSemver(s string) bool {
	_, ok := parseSemver(s)
	return ok
}

// NormalizeComparableVersion returns a canonical comparable representation for cross-file drift detection.
func NormalizeComparableVersion(v string) string {
	v = strings.TrimSpace(v)
	if s, ok := parseSemver(v); ok {
		base := strconv.Itoa(s.Major) + "." + strconv.Itoa(s.Minor) + "." + strconv.Itoa(s.Patch)
		if s.IsPrerelease && s.Suffix != "" {
			return base + "-" + s.Suffix
		}
		return base
	}
	return strings.ToLower(v)
}

func parseSemver(raw string) (semver, bool) {
	s := strings.TrimSpace(raw)
	if s == "" || strings.HasPrefix(s, "sha256:") {
		return semver{}, false
	}

	// Strip optional Docker @sha256:... suffix after tag.
	if atIdx := strings.Index(s, "@sha256:"); atIdx >= 0 {
		s = s[:atIdx]
	}

	s = stripRangePrefix(s)
	if comma := strings.IndexByte(s, ','); comma >= 0 {
		s = stripRangePrefix(s[:comma])
	}

	if len(s) >= 2 && (s[0] == 'v' || s[0] == 'V') && s[1] >= '0' && s[1] <= '9' {
		s = s[1:]
	}
	if plus := strings.IndexByte(s, '+'); plus >= 0 {
		s = s[:plus]
	}

	var suffix string
	if dash := strings.IndexByte(s, '-'); dash >= 0 {
		suffix = s[dash+1:]
		s = s[:dash]
	}

	parts := strings.Split(s, ".")
	if len(parts) < 1 || len(parts) > 3 {
		return semver{}, false
	}

	maj, err := strconv.Atoi(parts[0])
	if err != nil || maj < 0 {
		return semver{}, false
	}
	var min, pat int
	if len(parts) >= 2 {
		min, err = strconv.Atoi(parts[1])
		if err != nil || min < 0 {
			return semver{}, false
		}
	}
	if len(parts) == 3 {
		pat, err = strconv.Atoi(parts[2])
		if err != nil || pat < 0 {
			return semver{}, false
		}
	}

	isPre := false
	lowerSuf := strings.ToLower(suffix)
	for _, pre := range []string{"alpha", "beta", "rc", "pre", "dev", "preview", "snapshot"} {
		if strings.HasPrefix(lowerSuf, pre) {
			isPre = true
			break
		}
	}

	out := semver{
		Major:        maj,
		Minor:        min,
		Patch:        pat,
		IsPrerelease: isPre,
	}
	if isPre {
		out.Suffix = lowerSuf
	} else {
		out.Variant = lowerSuf
	}
	return out, true
}

func stripRangePrefix(s string) string {
	s = strings.TrimSpace(s)
	for _, op := range []string{"~>", ">=", "<=", "==", "!=", "^", "~", ">", "<", "="} {
		if strings.HasPrefix(s, op) {
			return strings.TrimSpace(strings.TrimPrefix(s, op))
		}
	}
	return s
}
