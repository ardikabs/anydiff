package hook

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"unicode"

	"github.com/ardikabs/anydiff/pkg/model"
)

// SchemaVersion identifies the HookRequest/HookResponse JSON envelope version.
const SchemaVersion = "1"

// Stage identifies one of the 6 post-redaction hook execution points.
type Stage string

const (
	StagePreClassify  Stage = "pre_classify"
	StagePostClassify Stage = "post_classify"
	StagePreAnalyze   Stage = "pre_analyze"
	StagePostAnalyze  Stage = "post_analyze"
	StagePreRender    Stage = "pre_render"
	StagePostRender   Stage = "post_render"

	// StageDetect labels requests sent to config rules during the detect stage.
	// It is not a hook stage, so AllStages and ParseStage do not include it.
	StageDetect Stage = "detect"
)

// AllStages returns the 6 pipeline stages in deterministic execution order.
func AllStages() []Stage {
	return []Stage{
		StagePreClassify,
		StagePostClassify,
		StagePreAnalyze,
		StagePostAnalyze,
		StagePreRender,
		StagePostRender,
	}
}

// ParseStage parses and validates a pipeline stage name.
func ParseStage(s string) (Stage, bool) {
	switch Stage(strings.ToLower(strings.TrimSpace(s))) {
	case StagePreClassify:
		return StagePreClassify, true
	case StagePostClassify:
		return StagePostClassify, true
	case StagePreAnalyze:
		return StagePreAnalyze, true
	case StagePostAnalyze:
		return StagePostAnalyze, true
	case StagePreRender:
		return StagePreRender, true
	case StagePostRender:
		return StagePostRender, true
	default:
		return "", false
	}
}

// HookContext carries adapter, input, and CLI execution metadata across every hook stage.
type HookContext struct {
	Adapter         string `json:"adapter"`
	InputHash       string `json:"input_hash"`
	ToolVersion     string `json:"tool_version"`
	FormatVersion   string `json:"format_version"`
	AnalyzerVersion string `json:"analyzer_version"`
	Format          string `json:"format"`
	Filter          string `json:"filter"`
	FailOn          string `json:"fail_on"`
	MaxOutputBytes  int    `json:"max_output_bytes"`
	Redacted        bool   `json:"redacted"`
}

// HookRequest is the unified JSON envelope passed to hooks at every stage.
type HookRequest struct {
	SchemaVersion string         `json:"schema_version"`
	Stage         Stage          `json:"stage"`
	Context       HookContext    `json:"context"`
	Data          any            `json:"data"`
	Meta          map[string]any `json:"meta"`
}

// HookResponse is the unified JSON response returned by hooks.
type HookResponse struct {
	Action    string                             `json:"action"`
	Message   string                             `json:"message,omitempty"`
	Anomalies []model.Anomaly                    `json:"anomalies,omitempty"`
	Glossary  map[string]model.AnomalyDescriptor `json:"glossary,omitempty"`
	Data      any                                `json:"data,omitempty"`
	Meta      map[string]any                     `json:"meta,omitempty"`
}

// HookFunc executes a single hook invocation against a HookRequest.
type HookFunc func(ctx context.Context, req *HookRequest) (*HookResponse, error)

// RedactedResourceView exposes an already-redacted ResourceChange/ResourceDrift view.
type RedactedResourceView struct {
	Address         string         `json:"address"`
	PreviousAddress string         `json:"previous_address,omitempty"`
	ModuleAddress   string         `json:"module_address"`
	Mode            string         `json:"mode"`
	Type            string         `json:"type"`
	Name            string         `json:"name"`
	Index           any            `json:"index,omitempty"`
	ProviderName    string         `json:"provider_name,omitempty"`
	ActionReason    string         `json:"action_reason,omitempty"`
	Actions         []string       `json:"actions"`
	Before          any            `json:"before"`
	After           any            `json:"after"`
	AfterUnknown    any            `json:"after_unknown,omitempty"`
	ReplacePaths    [][]any        `json:"replace_paths,omitempty"`
	Importing       *ImportView    `json:"importing,omitempty"`
	RiskTier        model.RiskTier `json:"risk_tier"`
	Sensitive       bool           `json:"sensitive"`
}

// ImportView holds redacted import metadata for pre_classify hooks.
type ImportView struct {
	ID      string `json:"id,omitempty"`
	Unknown bool   `json:"unknown,omitempty"`
}

// RedactedOutputView exposes an already-redacted OutputChange view.
type RedactedOutputView struct {
	Actions      []string `json:"actions"`
	Before       any      `json:"before"`
	After        any      `json:"after"`
	AfterUnknown any      `json:"after_unknown,omitempty"`
	Sensitive    bool     `json:"sensitive"`
}

// CheckView exposes conditional check status and failure messages.
type CheckView struct {
	Address  string   `json:"address"`
	Kind     string   `json:"kind"`
	Status   string   `json:"status"`
	Messages []string `json:"messages"`
}

// PreClassifyData is the stage 1 payload emitted right after mandatory secret redaction.
type PreClassifyData struct {
	Resources         []RedactedResourceView        `json:"resources"`
	Drift             []RedactedResourceView        `json:"drift,omitempty"`
	Outputs           map[string]RedactedOutputView `json:"outputs,omitempty"`
	Checks            []CheckView                   `json:"checks,omitempty"`
	PriorModules      []string                      `json:"prior_modules,omitempty"`
	DropAddresses     []string                      `json:"drop_addresses,omitempty"`
	RiskTierOverrides map[string]model.RiskTier     `json:"risk_tier_overrides,omitempty"`
	Extra             map[string]any                `json:"extra,omitempty"`
}

// PostClassifyData is the stage 2 payload right after classification.
type PostClassifyData struct {
	Digest *model.Digest `json:"digest"`
}

// PreAnalyzeData is the stage 3 payload right before cross-resource heuristics.
type PreAnalyzeData struct {
	Digest                 *model.Digest `json:"digest"`
	ExcludedFromHeuristics []string      `json:"excluded_from_heuristics,omitempty"`
}

// PostAnalyzeData is the stage 4 payload after heuristics, policy, collapsing, and filtering.
type PostAnalyzeData struct {
	Digest *model.Digest `json:"digest"`
}

// PreRenderData is the stage 5 payload right before budget trimming and rendering.
type PreRenderData struct {
	Digest         *model.Digest `json:"digest"`
	Format         string        `json:"format"`
	MaxOutputBytes int           `json:"max_output_bytes"`
}

// PostRenderData is the stage 6 payload containing the rendered output and exit code.
type PostRenderData struct {
	Output    string `json:"output"`
	Format    string `json:"format"`
	Truncated bool   `json:"truncated"`
	ExitCode  int    `json:"exit_code"`
}

// CLIHookSpec represents an ad-hoc `--hook <stage>=<command>` CLI flag.
type CLIHookSpec struct {
	Stage   Stage
	Command []string
}

// ParseCLIHookFlag parses a `--hook <stage>=<command>` argument with quote-aware splitting.
func ParseCLIHookFlag(raw string) (CLIHookSpec, error) {
	eqIdx := strings.IndexByte(raw, '=')
	if eqIdx <= 0 || eqIdx == len(raw)-1 {
		return CLIHookSpec{}, fmt.Errorf("invalid --hook %q: expected <stage>=<command>", raw)
	}
	stageStr := raw[:eqIdx]
	cmdStr := raw[eqIdx+1:]

	stage, ok := ParseStage(stageStr)
	if !ok {
		return CLIHookSpec{}, fmt.Errorf("invalid hook stage %q in --hook %q", stageStr, raw)
	}
	cmd, err := SplitCommandArgs(cmdStr)
	if err != nil {
		return CLIHookSpec{}, fmt.Errorf("invalid command in --hook %q: %w", raw, err)
	}
	return CLIHookSpec{Stage: stage, Command: cmd}, nil
}

// SplitCommandArgs splits a command string into argv tokens respecting single quotes,
// double quotes, and backslash escapes.
func SplitCommandArgs(s string) ([]string, error) {
	var args []string
	var cur strings.Builder
	inToken := false
	var quote rune
	escaped := false

	for _, r := range s {
		if escaped {
			cur.WriteRune(r)
			escaped = false
			inToken = true
			continue
		}
		if r == '\\' && quote != '\'' {
			escaped = true
			inToken = true
			continue
		}
		if quote != 0 {
			if r == quote {
				quote = 0
			} else {
				cur.WriteRune(r)
			}
			inToken = true
			continue
		}
		if r == '\'' || r == '"' {
			quote = r
			inToken = true
			continue
		}
		if unicode.IsSpace(r) {
			if inToken {
				args = append(args, cur.String())
				cur.Reset()
				inToken = false
			}
			continue
		}
		cur.WriteRune(r)
		inToken = true
	}

	if escaped {
		return nil, fmt.Errorf("trailing backslash escape")
	}
	if quote != 0 {
		return nil, fmt.Errorf("unclosed %c quote", quote)
	}
	if inToken {
		args = append(args, cur.String())
	}
	if len(args) == 0 {
		return nil, fmt.Errorf("command is empty")
	}
	return args, nil
}

// DecodeData decodes HookResponse.Data (raw JSON or in-memory struct/map) into target.
// Returns (false, nil) when data is nil or JSON null.
func DecodeData(data any, target any) (bool, error) {
	if data == nil {
		return false, nil
	}
	if raw, ok := data.(json.RawMessage); ok {
		trimmed := bytes.TrimSpace(raw)
		if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
			return false, nil
		}
		if err := json.Unmarshal(trimmed, target); err != nil {
			return false, err
		}
		return true, nil
	}

	encoded, err := json.Marshal(data)
	if err != nil {
		return false, err
	}
	trimmed := bytes.TrimSpace(encoded)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return false, nil
	}
	if err := json.Unmarshal(trimmed, target); err != nil {
		return false, err
	}
	return true, nil
}

// NormalizeAnomalies validates and normalizes anomalies emitted by hooks.
func NormalizeAnomalies(anoms []model.Anomaly) ([]model.Anomaly, error) {
	if len(anoms) == 0 {
		return nil, nil
	}
	out := make([]model.Anomaly, 0, len(anoms))
	for i, a := range anoms {
		code := strings.ToUpper(strings.TrimSpace(a.Code))
		if code == "" {
			return nil, fmt.Errorf("hook anomaly[%d]: code is required", i)
		}
		sev, ok := model.ParseSeverity(string(a.Severity))
		if !ok {
			return nil, fmt.Errorf("hook anomaly[%d] (%s): invalid severity %q", i, code, a.Severity)
		}
		tier := a.RiskTier
		if strings.TrimSpace(string(tier)) != "" {
			parsedTier, okTier := model.ParseRiskTier(string(tier))
			if !okTier {
				return nil, fmt.Errorf("hook anomaly[%d] (%s): invalid risk_tier %q", i, code, tier)
			}
			tier = parsedTier
		}
		a.Code = code
		a.Severity = sev
		a.RiskTier = tier
		if !a.ModuleManaged && strings.HasPrefix(a.Address, "module.") {
			a.ModuleManaged = true
		}
		out = append(out, a)
	}
	return out, nil
}

// NormalizeGlossary normalizes hook-provided anomaly glossary descriptors,
// filling Code from the map key, defaulting Source to "hook:<hookName>",
// and validating optional DefaultSeverity.
func NormalizeGlossary(raw map[string]model.AnomalyDescriptor, hookName string) (map[string]model.AnomalyDescriptor, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	out := make(map[string]model.AnomalyDescriptor, len(raw))
	for rawKey, desc := range raw {
		code := strings.ToUpper(strings.TrimSpace(rawKey))
		if code == "" {
			code = strings.ToUpper(strings.TrimSpace(desc.Code))
		}
		if code == "" {
			return nil, fmt.Errorf("hook %q glossary entry has empty code", hookName)
		}
		desc.Code = code
		if strings.TrimSpace(string(desc.DefaultSeverity)) != "" {
			sev, ok := model.ParseSeverity(string(desc.DefaultSeverity))
			if !ok {
				return nil, fmt.Errorf("hook %q glossary %s: invalid default_severity %q", hookName, code, desc.DefaultSeverity)
			}
			desc.DefaultSeverity = sev
		}
		if strings.TrimSpace(desc.Source) == "" && hookName != "" {
			desc.Source = "hook:" + hookName
		}
		out[code] = desc
	}
	return out, nil
}
