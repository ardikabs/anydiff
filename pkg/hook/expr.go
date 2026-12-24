package hook

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"strings"

	"github.com/ardikabs/anydiff/pkg/config"

	"github.com/expr-lang/expr"
	"github.com/expr-lang/expr/ast"
	"github.com/expr-lang/expr/parser"
	"github.com/expr-lang/expr/vm"
)

// CompileWhen compiles a boolean expr-lang `when` expression against the
// HookRequest envelope (schema_version, stage, context, data, meta). Unknown
// identifiers and missing map keys evaluate to nil; member access on a nil value
// still errors unless the expression uses ?. (for example data.x?.y).
// label names the owner in error messages, for example `hook "x"`, and the error
// quotes the whole expression after it, which suits the short `when` of a hook.
func CompileWhen(label, when string) (*vm.Program, error) {
	return compileWhen(label, when, true)
}

// CompileWhenUnquoted is CompileWhen without the quoted expression in the error.
// expr's own error already prints the offending line with a caret under the
// problem, so quoting a long `when` as well only doubles the message.
func CompileWhenUnquoted(label, when string) (*vm.Program, error) {
	return compileWhen(label, when, false)
}

func compileWhen(label, when string, quote bool) (*vm.Program, error) {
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
		if quote {
			return nil, fmt.Errorf("compile expr %s (%q): %w", label, when, err)
		}
		return nil, fmt.Errorf("compile expr %s: %w", label, err)
	}
	return program, nil
}

// dropWhereItems is the list a drop_where condition is evaluated over.
const dropWhereItems = "concat(data.resources ?? [], data.drift ?? [])"

// compileDropWhere compiles a per-item drop_where condition into a program that
// returns one [address, condition] pair for every item in data.resources and
// data.drift. Inside the condition `.` is the item, and context, data, and meta
// stay reachable. The newline ends any trailing // comment in the condition,
// and the shape check rejects a condition that closes the wrapper early.
func compileDropWhere(label, cond string) (*vm.Program, error) {
	wrapped := "map(" + dropWhereItems + ", {[.address, (" + cond + "\n)]})"
	tree, err := parser.Parse(wrapped)
	if err != nil {
		return nil, fmt.Errorf("compile drop_where of %s (%q): %w", label, cond, err)
	}
	if !isDropWhereShape(tree.Node) {
		return nil, fmt.Errorf("compile drop_where of %s (%q): drop_where must be a single condition", label, cond)
	}
	protoEnv := map[string]any{
		"schema_version": "",
		"stage":          "",
		"context":        map[string]any{},
		"data":           map[string]any{},
		"meta":           map[string]any{},
	}
	program, err := expr.Compile(wrapped, expr.Env(protoEnv), expr.AllowUndefinedVariables())
	if err != nil {
		return nil, fmt.Errorf("compile drop_where of %s (%q): %w", label, cond, err)
	}
	return program, nil
}

// isDropWhereShape reports whether node is still
// map(<dropWhereItems>, {[.address, <condition>]}), i.e. the condition stayed
// inside its slot.
func isDropWhereShape(node ast.Node) bool {
	m, ok := node.(*ast.BuiltinNode)
	if !ok || m.Name != "map" || len(m.Arguments) != 2 {
		return false
	}
	items, err := parser.Parse(dropWhereItems)
	if err != nil || m.Arguments[0].String() != items.Node.String() {
		return false
	}
	predicate, ok := m.Arguments[1].(*ast.PredicateNode)
	if !ok {
		return false
	}
	pair, ok := predicate.Node.(*ast.ArrayNode)
	if !ok || len(pair.Nodes) != 2 {
		return false
	}
	addr, ok := pair.Nodes[0].(*ast.MemberNode)
	if !ok {
		return false
	}
	_, isPointer := addr.Node.(*ast.PointerNode)
	prop, isString := addr.Property.(*ast.StringNode)
	return isPointer && isString && prop.Value == "address"
}

// evalDropWhere returns the addresses whose condition holds, from a program
// built by compileDropWhere. A non-boolean condition is an error; items
// without a string address are skipped.
func evalDropWhere(p *vm.Program, req *HookRequest) ([]string, error) {
	envMap, err := ExprEnv(req)
	if err != nil {
		return nil, fmt.Errorf("normalize env: %w", err)
	}
	out, err := expr.Run(p, envMap)
	if err != nil {
		return nil, err
	}
	pairs, ok := out.([]any)
	if !ok {
		return nil, fmt.Errorf("returned %T, expected a list", out)
	}
	var addrs []string
	for _, raw := range pairs {
		pair, ok := raw.([]any)
		if !ok || len(pair) != 2 {
			return nil, fmt.Errorf("unexpected item result %T", raw)
		}
		addr, _ := pair[0].(string)
		matched, ok := pair[1].(bool)
		if !ok {
			return nil, fmt.Errorf("drop_where must evaluate to a boolean, got %T for %q", pair[1], addr)
		}
		if matched && addr != "" {
			addrs = append(addrs, addr)
		}
	}
	return addrs, nil
}

// EvalWhen runs a program compiled by CompileWhen against req, converted to its
// JSON form so expressions use the same snake_case keys hooks receive on stdin.
func EvalWhen(p *vm.Program, req *HookRequest) (bool, error) {
	envMap, err := ExprEnv(req)
	if err != nil {
		return false, fmt.Errorf("normalize env: %w", err)
	}
	return EvalWhenEnv(p, envMap)
}

// EvalWhenEnv runs a compiled `when` program against an env already built by
// ExprEnv. It lets a caller that evaluates many programs over the same request
// build the env once, or share its large parts.
func EvalWhenEnv(p *vm.Program, env map[string]any) (bool, error) {
	out, err := expr.Run(p, env)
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
	label := fmt.Sprintf("hook %q", cfg.Name)
	when := cfg.When
	if strings.TrimSpace(when) == "" {
		when = "true" // a drop_where-only hook always applies
	}
	program, err := CompileWhen(label, when)
	if err != nil {
		return nil, err
	}
	var dropProgram *vm.Program
	if strings.TrimSpace(cfg.DropWhere) != "" {
		dropProgram, err = compileDropWhere(label, cfg.DropWhere)
		if err != nil {
			return nil, err
		}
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
		if len(cfg.SetMeta) > 0 {
			metaCopy := make(map[string]any, len(cfg.SetMeta))
			maps.Copy(metaCopy, cfg.SetMeta)
			resp.Meta = metaCopy
		}
		if dropProgram != nil {
			addrs, err := evalDropWhere(dropProgram, req)
			if err != nil {
				return nil, fmt.Errorf("evaluate drop_where of expr hook %q: %w", cfg.Name, err)
			}
			if len(addrs) > 0 {
				resp.Data = map[string]any{"drop_addresses": addrs}
			}
		}
		return resp, nil
	}, nil
}

// ExprEnv converts req into the variable map expr programs run against: the
// request round-tripped through JSON, so every value is a generic JSON value
// (map[string]any, []any, float64, string, bool, nil) and fields are addressed by
// their JSON names. meta, data and context are never nil. The returned maps are
// the caller's to modify.
func ExprEnv(req *HookRequest) (map[string]any, error) {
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
