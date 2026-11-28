package repo

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
)

// LineKind identifies whether a diff hunk line is context, added, or removed.
type LineKind string

const (
	LineContext LineKind = "context"
	LineAdded   LineKind = "added"
	LineRemoved LineKind = "removed"
)

// DiffLine represents a single parsed line inside a unified diff hunk.
type DiffLine struct {
	Kind    LineKind
	Content string
	LineNum int
}

// DiffHunk represents a single `@@ ... @@` hunk inside a file diff.
type DiffHunk struct {
	OldStart int
	OldCount int
	NewStart int
	NewCount int
	Header   string
	Lines    []DiffLine
}

// DiffFile represents a single file entry parsed from unified git diff output.
type DiffFile struct {
	Path      string
	OldPath   string
	Status    string
	Binary    bool
	Additions int
	Deletions int
	Hunks     []DiffHunk
}

// Diff is the parsed in-memory representation of a unified git diff.
type Diff struct {
	InputHash string
	Files     []*DiffFile
}

// ParseFile reads and parses a unified git diff file without invoking git.
func ParseFile(path string) (*Diff, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read git diff file %q: %w", path, err)
	}
	return ParseBytes(data)
}

// ParseReader reads and parses a unified git diff stream from r without invoking git.
func ParseReader(r io.Reader) (*Diff, error) {
	if r == nil {
		return nil, errors.New("diff reader is nil")
	}
	data, err := io.ReadAll(r)
	if err != nil {
		return nil, fmt.Errorf("read git diff input: %w", err)
	}
	return ParseBytes(data)
}

// ParseBytes parses raw unified git diff bytes and computes a deterministic InputHash.
func ParseBytes(data []byte) (*Diff, error) {
	trimmed := bytes.TrimSpace(data)
	sum := sha256.Sum256(trimmed)
	hash := "sha256:" + hex.EncodeToString(sum[:])

	if len(trimmed) == 0 {
		return &Diff{
			InputHash: hash,
			Files:     []*DiffFile{},
		}, nil
	}

	rawStr := strings.ReplaceAll(string(data), "\r\n", "\n")
	lines := strings.Split(rawStr, "\n")

	var files []*DiffFile
	var curFile *DiffFile
	var curHunk *DiffHunk
	inHunk := false
	oldRemaining := 0
	newRemaining := 0
	oldLine := 0
	newLine := 0

	flushHunk := func() {
		if curFile != nil && curHunk != nil {
			curFile.Hunks = append(curFile.Hunks, *curHunk)
		}
		curHunk = nil
		inHunk = false
		oldRemaining = 0
		newRemaining = 0
	}

	flushFile := func() {
		flushHunk()
		if curFile == nil {
			return
		}
		if curFile.Status == "" {
			curFile.Status = "modified"
		}
		if curFile.Status != "renamed" || curFile.OldPath == curFile.Path {
			curFile.OldPath = ""
		}
		files = append(files, curFile)
		curFile = nil
	}

	for _, line := range lines {
		if strings.HasPrefix(line, "diff --git ") {
			flushFile()
			oldP, newP := parseDiffGitHeader(line)
			curFile = &DiffFile{
				Path:    newP,
				OldPath: oldP,
			}
			continue
		}

		if curFile == nil {
			continue
		}

		if inHunk {
			if line == `\ No newline at end of file` {
				continue
			}

			// When expected hunk line counts reach zero, check whether a new hunk or header begins.
			if oldRemaining <= 0 && newRemaining <= 0 {
				if strings.HasPrefix(line, "@@ ") {
					if h, ok := parseHunkHeader(line); ok {
						flushHunk()
						curHunk = h
						inHunk = true
						oldRemaining = h.OldCount
						newRemaining = h.NewCount
						oldLine = h.OldStart
						newLine = h.NewStart
						continue
					}
				}
				if isFileMetadataLine(line) {
					flushHunk()
					// Fall through to metadata handling below.
				} else if !isHunkBodyLine(line) {
					flushHunk()
					continue
				}
			}

			if inHunk {
				switch {
				case strings.HasPrefix(line, "+"):
					curHunk.Lines = append(curHunk.Lines, DiffLine{
						Kind:    LineAdded,
						Content: line[1:],
						LineNum: newLine,
					})
					curFile.Additions++
					newLine++
					if newRemaining > 0 {
						newRemaining--
					}
				case strings.HasPrefix(line, "-"):
					curHunk.Lines = append(curHunk.Lines, DiffLine{
						Kind:    LineRemoved,
						Content: line[1:],
						LineNum: oldLine,
					})
					curFile.Deletions++
					oldLine++
					if oldRemaining > 0 {
						oldRemaining--
					}
				case strings.HasPrefix(line, " "):
					curHunk.Lines = append(curHunk.Lines, DiffLine{
						Kind:    LineContext,
						Content: line[1:],
						LineNum: newLine,
					})
					oldLine++
					newLine++
					if oldRemaining > 0 {
						oldRemaining--
					}
					if newRemaining > 0 {
						newRemaining--
					}
				case line == "":
					// Tolerate blank trailing newline at end of diff or stripped context blank lines.
					if oldRemaining > 0 || newRemaining > 0 {
						curHunk.Lines = append(curHunk.Lines, DiffLine{
							Kind:    LineContext,
							Content: "",
							LineNum: newLine,
						})
						oldLine++
						newLine++
						if oldRemaining > 0 {
							oldRemaining--
						}
						if newRemaining > 0 {
							newRemaining--
						}
					} else {
						flushHunk()
					}
				default:
					flushHunk()
				}
				if inHunk {
					continue
				}
			}
		}

		// File-level metadata headers outside hunks.
		switch {
		case strings.HasPrefix(line, "new file mode "):
			curFile.Status = "added"
		case strings.HasPrefix(line, "deleted file mode "):
			curFile.Status = "deleted"
		case strings.HasPrefix(line, "rename from "):
			curFile.Status = "renamed"
			curFile.OldPath = unquoteGitPath(strings.TrimPrefix(line, "rename from "))
		case strings.HasPrefix(line, "rename to "):
			curFile.Status = "renamed"
			curFile.Path = unquoteGitPath(strings.TrimPrefix(line, "rename to "))
		case strings.HasPrefix(line, "copy from "):
			if curFile.Status == "" {
				curFile.Status = "added"
			}
		case strings.HasPrefix(line, "copy to "):
			curFile.Path = unquoteGitPath(strings.TrimPrefix(line, "copy to "))
		case strings.HasPrefix(line, "Binary files ") && strings.HasSuffix(line, " differ"):
			curFile.Binary = true
			parseBinaryFilesLine(line, curFile)
		case line == "GIT binary patch":
			curFile.Binary = true
		case strings.HasPrefix(line, "--- "):
			raw := strings.TrimPrefix(line, "--- ")
			if raw == "/dev/null" {
				if curFile.Status == "" {
					curFile.Status = "added"
				}
			} else {
				p := stripDiffPrefix(unquoteGitPath(stripDiffTimestamp(raw)), "a/")
				if curFile.Status == "deleted" && p != "" {
					curFile.Path = p
				} else if curFile.OldPath == "" && p != "" {
					curFile.OldPath = p
				}
			}
		case strings.HasPrefix(line, "+++ "):
			raw := strings.TrimPrefix(line, "+++ ")
			if raw == "/dev/null" {
				if curFile.Status == "" {
					curFile.Status = "deleted"
				}
			} else {
				p := stripDiffPrefix(unquoteGitPath(stripDiffTimestamp(raw)), "b/")
				if p != "" {
					curFile.Path = p
				}
			}
		case strings.HasPrefix(line, "@@ "):
			if h, ok := parseHunkHeader(line); ok {
				curHunk = h
				inHunk = true
				oldRemaining = h.OldCount
				newRemaining = h.NewCount
				oldLine = h.OldStart
				newLine = h.NewStart
			}
		}
	}

	flushFile()

	if len(files) == 0 {
		return nil, errors.New("unexpected git diff input: no diff --git headers found")
	}

	return &Diff{
		InputHash: hash,
		Files:     files,
	}, nil
}

func isHunkBodyLine(line string) bool {
	return strings.HasPrefix(line, "+") ||
		strings.HasPrefix(line, "-") ||
		strings.HasPrefix(line, " ") ||
		line == `\ No newline at end of file`
}

func isFileMetadataLine(line string) bool {
	prefixes := []string{
		"diff --git ",
		"index ",
		"new file mode ",
		"deleted file mode ",
		"old mode ",
		"new mode ",
		"similarity index ",
		"dissimilarity index ",
		"rename from ",
		"rename to ",
		"copy from ",
		"copy to ",
		"Binary files ",
		"GIT binary patch",
		"--- ",
		"+++ ",
	}
	for _, p := range prefixes {
		if strings.HasPrefix(line, p) {
			return true
		}
	}
	return false
}

func parseDiffGitHeader(line string) (string, string) {
	rest := strings.TrimPrefix(line, "diff --git ")
	if strings.Contains(rest, `"`) {
		t1, rem := nextGitHeaderToken(rest)
		t2, _ := nextGitHeaderToken(rem)
		return stripDiffPrefix(t1, "a/"), stripDiffPrefix(t2, "b/")
	}

	// Fast exact path for `a/<same> b/<same>` even when path contains spaces.
	if strings.HasPrefix(rest, "a/") && len(rest) >= 5 && (len(rest)-1)%2 == 0 {
		mid := (len(rest) - 1) / 2
		if rest[mid] == ' ' && strings.HasPrefix(rest[mid+1:], "b/") && rest[2:mid] == rest[mid+3:] {
			p := rest[2:mid]
			return p, p
		}
	}

	if idx := strings.Index(rest, " b/"); idx >= 0 {
		left := stripDiffPrefix(rest[:idx], "a/")
		right := stripDiffPrefix(rest[idx+1:], "b/")
		return left, right
	}

	parts := strings.Fields(rest)
	if len(parts) >= 2 {
		return stripDiffPrefix(parts[0], "a/"), stripDiffPrefix(parts[1], "b/")
	}
	if len(parts) == 1 {
		p := stripDiffPrefix(parts[0], "a/")
		return p, p
	}
	return "", ""
}

func nextGitHeaderToken(s string) (string, string) {
	s = strings.TrimLeft(s, " ")
	if s == "" {
		return "", ""
	}
	if s[0] != '"' {
		if idx := strings.IndexByte(s, ' '); idx >= 0 {
			return s[:idx], s[idx+1:]
		}
		return s, ""
	}

	var b strings.Builder
	i := 1
	for i < len(s) {
		ch := s[i]
		if ch == '"' {
			return unquoteBytes(b.String()), s[i+1:]
		}
		if ch == '\\' && i+1 < len(s) {
			b.WriteByte(ch)
			b.WriteByte(s[i+1])
			i += 2
			continue
		}
		b.WriteByte(ch)
		i++
	}
	return unquoteBytes(b.String()), ""
}

func parseBinaryFilesLine(line string, cur *DiffFile) {
	mid := strings.TrimPrefix(line, "Binary files ")
	mid = strings.TrimSuffix(mid, " differ")
	parts := strings.SplitN(mid, " and ", 2)
	if len(parts) != 2 {
		return
	}
	left := strings.TrimSpace(parts[0])
	right := strings.TrimSpace(parts[1])
	if left == "/dev/null" {
		if cur.Status == "" {
			cur.Status = "added"
		}
		if p := stripDiffPrefix(unquoteGitPath(right), "b/"); p != "" {
			cur.Path = p
		}
	} else if right == "/dev/null" {
		if cur.Status == "" {
			cur.Status = "deleted"
		}
		if p := stripDiffPrefix(unquoteGitPath(left), "a/"); p != "" {
			cur.Path = p
		}
	}
}

func parseHunkHeader(line string) (*DiffHunk, bool) {
	if !strings.HasPrefix(line, "@@ ") {
		return nil, false
	}
	rest := strings.TrimPrefix(line, "@@ ")
	endIdx := strings.Index(rest, " @@")
	if endIdx < 0 {
		return nil, false
	}
	ranges := strings.TrimSpace(rest[:endIdx])
	header := strings.TrimSpace(rest[endIdx+3:])

	parts := strings.Fields(ranges)
	if len(parts) < 2 {
		return nil, false
	}
	oldStart, oldCount, okOld := parseHunkRange(parts[0], '-')
	newStart, newCount, okNew := parseHunkRange(parts[1], '+')
	if !okOld || !okNew {
		return nil, false
	}
	return &DiffHunk{
		OldStart: oldStart,
		OldCount: oldCount,
		NewStart: newStart,
		NewCount: newCount,
		Header:   header,
	}, true
}

func parseHunkRange(token string, prefix byte) (int, int, bool) {
	if len(token) < 2 || token[0] != prefix {
		return 0, 0, false
	}
	body := token[1:]
	if comma := strings.IndexByte(body, ','); comma >= 0 {
		start, err1 := strconv.Atoi(body[:comma])
		count, err2 := strconv.Atoi(body[comma+1:])
		if err1 != nil || err2 != nil || start < 0 || count < 0 {
			return 0, 0, false
		}
		return start, count, true
	}
	start, err := strconv.Atoi(body)
	if err != nil || start < 0 {
		return 0, 0, false
	}
	return start, 1, true
}

func stripDiffPrefix(p, prefix string) string {
	return strings.TrimPrefix(p, prefix)
}

func stripDiffTimestamp(s string) string {
	if idx := strings.IndexByte(s, '\t'); idx >= 0 {
		return s[:idx]
	}
	return s
}

func unquoteGitPath(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		return unquoteBytes(s[1 : len(s)-1])
	}
	return s
}

func unquoteBytes(s string) string {
	if !strings.ContainsRune(s, '\\') {
		return s
	}
	var out []byte
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' || i+1 >= len(s) {
			out = append(out, s[i])
			continue
		}
		i++
		switch s[i] {
		case 'a':
			out = append(out, '\a')
		case 'b':
			out = append(out, '\b')
		case 'f':
			out = append(out, '\f')
		case 'n':
			out = append(out, '\n')
		case 'r':
			out = append(out, '\r')
		case 't':
			out = append(out, '\t')
		case 'v':
			out = append(out, '\v')
		case '\\':
			out = append(out, '\\')
		case '"':
			out = append(out, '"')
		default:
			if s[i] >= '0' && s[i] <= '7' && i+2 < len(s) &&
				s[i+1] >= '0' && s[i+1] <= '7' &&
				s[i+2] >= '0' && s[i+2] <= '7' {
				val, err := strconv.ParseUint(s[i:i+3], 8, 8)
				if err == nil {
					out = append(out, byte(val))
					i += 2
					continue
				}
			}
			out = append(out, s[i])
		}
	}
	return string(out)
}
