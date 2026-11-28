package config

// MatchGlob reports whether s matches pattern supporting '*' (zero or more chars)
// and '?' (single rune) wildcards without treating '/' specially.
func MatchGlob(pattern, s string) bool {
	pr := []rune(pattern)
	sr := []rune(s)

	pi, si := 0, 0
	starIdx := -1
	matchIdx := 0

	for si < len(sr) {
		if pi < len(pr) && (pr[pi] == '?' || pr[pi] == sr[si]) {
			pi++
			si++
		} else if pi < len(pr) && pr[pi] == '*' {
			starIdx = pi
			matchIdx = si
			pi++
		} else if starIdx != -1 {
			pi = starIdx + 1
			matchIdx++
			si = matchIdx
		} else {
			return false
		}
	}

	for pi < len(pr) && pr[pi] == '*' {
		pi++
	}
	return pi == len(pr)
}
