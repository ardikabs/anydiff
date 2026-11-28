package repo

import (
	"regexp"
	"strings"

	"github.com/ardikabs/anydiff/internal/redact"
	"github.com/ardikabs/anydiff/pkg/model"
)

// RedactedSecret records metadata for a detected and scrubbed secret without retaining raw secret material.
type RedactedSecret struct {
	File       string
	Pattern    string
	LineNumber int
	Added      bool
}

var (
	rePrivateKeyHeader = regexp.MustCompile(`-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----`)
	rePrivateKeyFooter = regexp.MustCompile(`-----END (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----`)
	reAWSAccessKey     = regexp.MustCompile(`AKIA[0-9A-Z]{16}`)
	reGitHubToken      = regexp.MustCompile(`gh[pousr]_[A-Za-z0-9_]{20,}`)
	reSlackToken       = regexp.MustCompile(`xox[baprs]-[A-Za-z0-9-]{10,}`)
	reSecretAssign     = regexp.MustCompile(`(?i)\b([a-z0-9_.-]*(?:password|secret|api_key|token))["']?\s*[:=]\s*(["'])([^"']{8,})(["'])`)
)

// RedactDiff scans all added and removed diff lines in-place, replacing matched high-confidence
// secrets with "[REDACTED]" immediately, incrementing digest.Metadata.RedactedFieldsCount,
// and returning safe redacted match metadata (never raw secret values).
func RedactDiff(diff *Diff, digest *model.Digest) []RedactedSecret {
	if diff == nil {
		return nil
	}

	var matches []RedactedSecret
	totalRedacted := 0

	for _, file := range diff.Files {
		if file == nil {
			continue
		}
		for hi := range file.Hunks {
			hunk := &file.Hunks[hi]
			inAddedPEM := false
			inRemovedPEM := false

			for li := range hunk.Lines {
				line := &hunk.Lines[li]
				if line.Kind != LineAdded && line.Kind != LineRemoved {
					continue
				}

				isAdded := line.Kind == LineAdded
				inPEM := &inAddedPEM
				if !isAdded {
					inPEM = &inRemovedPEM
				}

				if *inPEM {
					trimmed := strings.TrimSpace(line.Content)
					if rePrivateKeyFooter.MatchString(line.Content) {
						line.Content = redact.RedactedSentinel
						*inPEM = false
						continue
					}
					if isLikelyPEMBodyLine(trimmed) {
						line.Content = redact.RedactedSentinel
						continue
					}
					*inPEM = false
				}

				scrubbed, lineMatches, startedPEM := redactLine(line.Content, file.Path, line.LineNum, isAdded)
				line.Content = scrubbed
				if startedPEM {
					*inPEM = true
				}
				if len(lineMatches) > 0 {
					totalRedacted += len(lineMatches)
					matches = append(matches, lineMatches...)
				}
			}
		}
	}

	if digest != nil {
		digest.Metadata.RedactedFieldsCount += totalRedacted
	}
	return matches
}

func redactLine(content, filePath string, lineNum int, isAdded bool) (string, []RedactedSecret, bool) {
	var found []RedactedSecret
	startedPEM := false

	// 1. Private key headers.
	if rePrivateKeyHeader.MatchString(content) {
		trimmed := strings.TrimSpace(content)
		if strings.HasPrefix(trimmed, "-----BEGIN ") {
			startedPEM = !rePrivateKeyFooter.MatchString(content)
			content = redact.RedactedSentinel
		} else {
			content = rePrivateKeyHeader.ReplaceAllString(content, redact.RedactedSentinel)
		}
		found = append(found, RedactedSecret{
			File:       filePath,
			Pattern:    "private_key",
			LineNumber: lineNum,
			Added:      isAdded,
		})
	}

	// 2. AWS access keys.
	if locs := reAWSAccessKey.FindAllStringIndex(content, -1); len(locs) > 0 {
		content = reAWSAccessKey.ReplaceAllString(content, redact.RedactedSentinel)
		for range locs {
			found = append(found, RedactedSecret{
				File:       filePath,
				Pattern:    "aws_access_key",
				LineNumber: lineNum,
				Added:      isAdded,
			})
		}
	}

	// 3. GitHub tokens.
	if locs := reGitHubToken.FindAllStringIndex(content, -1); len(locs) > 0 {
		content = reGitHubToken.ReplaceAllString(content, redact.RedactedSentinel)
		for range locs {
			found = append(found, RedactedSecret{
				File:       filePath,
				Pattern:    "github_token",
				LineNumber: lineNum,
				Added:      isAdded,
			})
		}
	}

	// 4. Slack tokens.
	if locs := reSlackToken.FindAllStringIndex(content, -1); len(locs) > 0 {
		content = reSlackToken.ReplaceAllString(content, redact.RedactedSentinel)
		for range locs {
			found = append(found, RedactedSecret{
				File:       filePath,
				Pattern:    "slack_token",
				LineNumber: lineNum,
				Added:      isAdded,
			})
		}
	}

	// 5. High-confidence secret assignments (excluding obvious placeholders and already-redacted values).
	if submatches := reSecretAssign.FindAllStringSubmatchIndex(content, -1); len(submatches) > 0 {
		var b strings.Builder
		last := 0
		for _, idx := range submatches {
			openQuote := content[idx[4]:idx[5]]
			closeQuote := content[idx[8]:idx[9]]
			valStart, valEnd := idx[6], idx[7]
			val := content[valStart:valEnd]

			if openQuote != closeQuote || isPlaceholderSecret(val) {
				continue
			}

			b.WriteString(content[last:valStart])
			b.WriteString(redact.RedactedSentinel)
			last = valEnd
			found = append(found, RedactedSecret{
				File:       filePath,
				Pattern:    "secret_assignment",
				LineNumber: lineNum,
				Added:      isAdded,
			})
		}
		if last > 0 {
			b.WriteString(content[last:])
			content = b.String()
		}
	}

	return content, found, startedPEM
}

func isLikelyPEMBodyLine(trimmed string) bool {
	if trimmed == "" {
		return false
	}
	if strings.ContainsAny(trimmed, `"'{};=<>`) || strings.Contains(trimmed, " ") {
		return false
	}
	return true
}

func isPlaceholderSecret(val string) bool {
	trimmed := strings.TrimSpace(val)
	if trimmed == "" {
		return true
	}
	if strings.Contains(val, "${") || strings.Contains(val, "{{") {
		return true
	}
	upper := strings.ToUpper(trimmed)
	for _, marker := range []string{"REDACTED", "EXAMPLE", "CHANGEME", "DUMMY", "PLACEHOLDER"} {
		if strings.Contains(upper, marker) {
			return true
		}
	}
	if strings.HasPrefix(trimmed, "<") && strings.HasSuffix(trimmed, ">") {
		return true
	}
	if isRepeatedMask(trimmed) {
		return true
	}
	return false
}

func isRepeatedMask(s string) bool {
	if len(s) == 0 {
		return true
	}
	first := s[0]
	for i := 1; i < len(s); i++ {
		if s[i] != first {
			return false
		}
	}
	return first == '*' || first == 'x' || first == 'X' || first == '.' || first == '-' || first == '0'
}
