package detectors

import (
	"strconv"
	"strings"

	"github.com/ardikabs/anydiff/internal/detector"
	"github.com/ardikabs/anydiff/internal/redact"
	"github.com/ardikabs/anydiff/pkg/config"
	"github.com/ardikabs/anydiff/pkg/model"
	tfjson "github.com/hashicorp/terraform-json"
)

// DetectData holds Terraform-specific redacted plan items passed via DetectContext.AdapterData.
type DetectData struct {
	Managed         []*tfjson.ResourceChange
	Drift           []*tfjson.ResourceChange
	DriftRedactions map[string]redact.Result
	Outputs         map[string]*tfjson.Change
	Checks          []tfjson.CheckResultStatic
	Config          *tfjson.Config
}

func extractDetectData(ctx *detector.DetectContext) *DetectData {
	if ctx == nil || ctx.AdapterData == nil {
		return &DetectData{}
	}
	if dd, ok := ctx.AdapterData.(*DetectData); ok && dd != nil {
		return dd
	}
	return &DetectData{}
}

// DefaultRegistry returns a Registry populated with all 11 built-in Terraform detectors
// in deterministic execution order.
func DefaultRegistry() *detector.Registry {
	r := detector.NewRegistry()
	r.Register(RepetitionMigrationDetector{})
	r.Register(CountIndexShiftDetector{})
	r.Register(UnmappedRenameDetector{})
	r.Register(DestructiveStatefulDetector{})
	r.Register(UnknownReplaceTriggerDetector{})
	r.Register(StandaloneNewResourceDetector{})
	r.Register(StandaloneResourceChangeDetector{})
	r.Register(MovedWithMutationDetector{})
	r.Register(OutOfBandDriftDetector{})
	r.Register(BreakingOutputDetector{})
	r.Register(FailedCheckDetector{})
	return r
}

// ResolveRiskTier returns the risk tier for rc honoring any pre-classification override.
func ResolveRiskTier(cfg *config.Config, overrides map[string]model.RiskTier, rc *tfjson.ResourceChange) model.RiskTier {
	if rc == nil {
		return model.RiskTierStandard
	}
	if overrides != nil {
		if tier, ok := overrides[rc.Address]; ok && tier != "" {
			return tier
		}
	}
	return cfg.ClassifyRiskTier(rc.Type)
}

// ModuleSegment represents a parsed `module.<call_name>[<index>]` segment.
type ModuleSegment struct {
	CallName       string
	RawIndex       string
	NumericIndex   int
	IsNumericIndex bool
}

// ParseModuleSegments parses a module_address into structured segments, preserving
// raw indices and identifying numeric count indices versus string for_each keys.
func ParseModuleSegments(moduleAddr string) []ModuleSegment {
	if moduleAddr == "" {
		return nil
	}

	var segs []ModuleSegment
	i := 0
	n := len(moduleAddr)

	for i < n {
		if moduleAddr[i] == '.' {
			i++
			continue
		}
		if !strings.HasPrefix(moduleAddr[i:], "module.") {
			return nil
		}
		i += len("module.")

		start := i
		for i < n && moduleAddr[i] != '[' && moduleAddr[i] != '.' {
			i++
		}
		if i == start {
			return nil
		}

		seg := ModuleSegment{
			CallName: moduleAddr[start:i],
		}
		if i < n && moduleAddr[i] == '[' {
			endIdx := skipBracketIndex(moduleAddr, i)
			seg.RawIndex = moduleAddr[i:endIdx]
			if len(seg.RawIndex) >= 3 && seg.RawIndex[len(seg.RawIndex)-1] == ']' {
				inner := seg.RawIndex[1 : len(seg.RawIndex)-1]
				if num, err := strconv.Atoi(inner); err == nil && num >= 0 {
					seg.NumericIndex = num
					seg.IsNumericIndex = true
				}
			}
			i = endIdx
		}
		segs = append(segs, seg)
	}

	return segs
}

// FormatModuleSegments renders a slice of ModuleSegment back into a module address.
func FormatModuleSegments(segs []ModuleSegment) string {
	if len(segs) == 0 {
		return ""
	}
	var b strings.Builder
	for i, seg := range segs {
		if i > 0 {
			b.WriteByte('.')
		}
		b.WriteString("module.")
		b.WriteString(seg.CallName)
		b.WriteString(seg.RawIndex)
	}
	return b.String()
}

func skipBracketIndex(s string, openIdx int) int {
	i := openIdx + 1
	inQuote := false
	escaped := false

	for i < len(s) {
		ch := s[i]
		if escaped {
			escaped = false
			i++
			continue
		}
		if inQuote {
			switch ch {
			case '\\':
				escaped = true
			case '"':
				inQuote = false
			}
			i++
			continue
		}
		switch ch {
		case '"':
			inQuote = true
		case ']':
			return i + 1
		}
		i++
	}

	return len(s)
}

func asMap(v any) map[string]any {
	if m, ok := v.(map[string]any); ok {
		return m
	}
	return nil
}

func formatResourceBaseAddress(moduleAddr, resType, resName string) string {
	rel := resType + "." + resName
	if moduleAddr == "" {
		return rel
	}
	return moduleAddr + "." + rel
}
