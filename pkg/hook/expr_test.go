package hook

import (
	"strconv"
	"strings"
	"testing"
)

// EvalWhenEnv over an env built by ExprEnv is what EvalWhen does, so callers
// that build the env themselves get identical results.
func TestEvalWhenEnvMatchesEvalWhen(t *testing.T) {
	program, err := CompileWhen("when", `data.n >= 2 && context.adapter == "terraform" && meta.k == "v"`)
	if err != nil {
		t.Fatalf("CompileWhen: %v", err)
	}
	for _, tc := range []struct {
		name string
		n    int
		want bool
	}{{"matches", 2, true}, {"does not match", 1, false}} {
		t.Run(tc.name, func(t *testing.T) {
			req := &HookRequest{
				SchemaVersion: SchemaVersion,
				Stage:         StageDetect,
				Context:       HookContext{Adapter: "terraform"},
				Data:          map[string]any{"n": tc.n},
				Meta:          map[string]any{"k": "v"},
			}
			viaReq, err := EvalWhen(program, req)
			if err != nil {
				t.Fatalf("EvalWhen: %v", err)
			}
			env, err := ExprEnv(req)
			if err != nil {
				t.Fatalf("ExprEnv: %v", err)
			}
			viaEnv, err := EvalWhenEnv(program, env)
			if err != nil {
				t.Fatalf("EvalWhenEnv: %v", err)
			}
			if viaReq != tc.want || viaEnv != tc.want {
				t.Fatalf("EvalWhen = %v, EvalWhenEnv = %v, want %v", viaReq, viaEnv, tc.want)
			}
		})
	}
}

func TestExprEnvNeverNilSections(t *testing.T) {
	env, err := ExprEnv(&HookRequest{})
	if err != nil {
		t.Fatalf("ExprEnv: %v", err)
	}
	for _, key := range []string{"meta", "data", "context"} {
		if m, ok := env[key].(map[string]any); !ok || m == nil {
			t.Fatalf("env[%q] = %#v, want a non-nil object", key, env[key])
		}
	}
}

// A hook's compile error quotes its `when`; the unquoted variant leaves that
// to expr's own caret-marked snippet so a long `when` is not printed twice.
func TestCompileWhenQuotingOfCompileErrors(t *testing.T) {
	const when = `any(data.items, {.a == "x"`

	_, quoted := CompileWhen(`hook "h"`, when)
	if quoted == nil {
		t.Fatal("CompileWhen accepted a broken expression")
	}
	if got := quoted.Error(); !strings.HasPrefix(got, `compile expr hook "h" (`+strconv.Quote(when)+`): `) {
		t.Fatalf("CompileWhen error = %q, want the quoted expression after the label", got)
	}

	_, bare := CompileWhenUnquoted("when", when)
	if bare == nil {
		t.Fatal("CompileWhenUnquoted accepted a broken expression")
	}
	got := bare.Error()
	if !strings.HasPrefix(got, "compile expr when: ") {
		t.Fatalf("CompileWhenUnquoted error = %q, want the label and nothing quoted", got)
	}
	if strings.Contains(got, strconv.Quote(when)) {
		t.Fatalf("CompileWhenUnquoted error quotes the expression: %q", got)
	}
	if !strings.Contains(got, "^") {
		t.Fatalf("CompileWhenUnquoted error lost expr's own snippet: %q", got)
	}

	if _, err := CompileWhenUnquoted("when", `data.n > 1`); err != nil {
		t.Fatalf("CompileWhenUnquoted rejected a valid expression: %v", err)
	}
}
