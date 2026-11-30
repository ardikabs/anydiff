package hook

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"strings"

	"github.com/ardikabs/anydiff/pkg/config"
	"github.com/ardikabs/anydiff/pkg/model"

	"github.com/expr-lang/expr"
	"github.com/expr-lang/expr/vm"
)

// CompileWhen compiles a boolean expr-lang `when` expression against the
// HookRequest envelope (schema_version, stage, context, data, meta). Unknown
// identifiers and missing map keys evaluate to nil; member access on a nil value
// still errors unless the expression uses ?. (for example data.x?.y).
// label names the owner in error messages, for example `hook "x"`.
func CompileWhen(label, when string) (*vm.Program, error) {
	protoEnv := map[string]any{
		"schema_version": "",
		"stage":          "",
		"context":        map[string]any{},
		"data":           map[string]any{},
		"meta":           map[string]any{},
	}

	program, err := expr.Compile(
		when,
		expr.Env(protoEnv),
		expr.AllowUndefinedVariables(),
		expr.AsBool(),
	)
	if err != nil {
		return nil, fmt.Errorf("compile expr %s (%q): %w", label, when, err)
	}
	return program, nil
}

// EvalWhen runs a program compiled by CompileWhen against req, converted to its
// JSON form so expressions use the same snake_case keys hooks receive on stdin.
func EvalWhen(p *vm.Program, req *HookRequest) (bool, error) {
	envMap, err := requestToExprEnv(req)
	if err != nil {
		return false, fmt.Errorf("normalize env: %w", err)
	}
	out, err := expr.Run(p, envMap)
	if err != nil {
		return false, err
	}
	matched, ok := out.(bool)
	if !ok {
		return false, fmt.Errorf("returned non-boolean %T", out)
	}
	return matched, nil
}

func newExprHook(cfg config.HookConfig) (HookFunc, error) {
	program, err := CompileWhen(fmt.Sprintf("hook %q", cfg.Name), cfg.When)
	if err != nil {
		return nil, err
	}

	action := strings.ToLower(strings.TrimSpace(cfg.Action))
	if action == "" {
		action = "continue"
	}

	return func(ctx context.Context, req *HookRequest) (*HookResponse, error) {
		matched, err := EvalWhen(program, req)
		if err != nil {
			return nil, fmt.Errorf("evaluate expr hook %q: %w", cfg.Name, err)
		}
		if !matched {
			return &HookResponse{Action: "continue"}, nil
		}

		resp := &HookResponse{
			Action:  action,
			Message: cfg.Message,
		}
		if cfg.EmitAnomaly != nil {
			resp.Anomalies = []model.Anomaly{
				{
					Code:           cfg.EmitAnomaly.Code,
					Severity:       cfg.EmitAnomaly.Severity,
					Address:        cfg.EmitAnomaly.Address,
					ModuleManaged:  strings.HasPrefix(cfg.EmitAnomaly.Address, "module."),
					RiskTier:       cfg.EmitAnomaly.RiskTier,
					Summary:        cfg.EmitAnomaly.Summary,
					Recommendation: cfg.EmitAnomaly.Recommendation,
				},
			}
			if cfg.EmitAnomaly.Title != "" || cfg.EmitAnomaly.Description != "" {
				title := cfg.EmitAnomaly.Title
				if title == "" {
					title = cfg.EmitAnomaly.Code
				}
				desc := cfg.EmitAnomaly.Description
				if desc == "" {
					desc = cfg.EmitAnomaly.Summary
				}
				resp.Glossary = map[string]model.AnomalyDescriptor{
					cfg.EmitAnomaly.Code: {
						Code:            cfg.EmitAnomaly.Code,
						Title:           title,
						Description:     desc,
						DefaultSeverity: cfg.EmitAnomaly.Severity,
						Recommendation:  cfg.EmitAnomaly.Recommendation,
						Source:          "hook:" + cfg.Name,
					},
				}
			}
		}
		if len(cfg.SetMeta) > 0 {
			metaCopy := make(map[string]any, len(cfg.SetMeta))
			maps.Copy(metaCopy, cfg.SetMeta)
			resp.Meta = metaCopy
		}
		return resp, nil
	}, nil
}

func requestToExprEnv(req *HookRequest) (map[string]any, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(req); err != nil {
		return nil, err
	}
	var env map[string]any
	if err := json.Unmarshal(buf.Bytes(), &env); err != nil {
		return nil, err
	}
	if env == nil {
		env = make(map[string]any)
	}
	if _, ok := env["meta"]; !ok || env["meta"] == nil {
		env["meta"] = map[string]any{}
	}
	if _, ok := env["data"]; !ok || env["data"] == nil {
		env["data"] = map[string]any{}
	}
	if _, ok := env["context"]; !ok || env["context"] == nil {
		env["context"] = map[string]any{}
	}
	return env, nil
}
