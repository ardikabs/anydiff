package config

import (
	"strings"
	"testing"
)

func TestDropWhereHookConfig(t *testing.T) {
	cfg, err := LoadBytes([]byte(`
hooks:
  pre_classify:
    - name: drop-monitoring
      adapter: tf
      type: expr
      drop_where: '.module_address startsWith "module.monitoring"'
`))
	if err != nil {
		t.Fatalf("LoadBytes: %v", err)
	}
	h := cfg.Hooks["pre_classify"][0]
	if h.DropWhere != `.module_address startsWith "module.monitoring"` || h.When != "" {
		t.Fatalf("unexpected hook: %+v", h)
	}

	// Validate round-trips a code-built hook with drop_where and no when.
	built := Default()
	built.Hooks = map[string][]HookConfig{"pre_classify": {{Name: "x", Type: "expr", DropWhere: ".type == \"a\""}}}
	if err := built.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if built.Hooks["pre_classify"][0].DropWhere != `.type == "a"` {
		t.Fatalf("Validate lost drop_where: %+v", built.Hooks["pre_classify"][0])
	}
}

func TestDropWhereHookConfigRejected(t *testing.T) {
	cases := map[string]struct{ yaml, want string }{
		"other stage": {`
hooks:
  post_classify:
    - name: a
      type: expr
      drop_where: 'true'
`, "drop_where is only supported on pre_classify hooks"},
		"exec hook": {`
hooks:
  pre_classify:
    - name: a
      type: exec
      command: ["true"]
      drop_where: 'true'
`, "exec hook cannot specify 'drop_where'"},
		"abort with drop_where": {`
hooks:
  pre_classify:
    - name: a
      type: expr
      action: abort
      drop_where: 'true'
`, "drop_where cannot be combined with action: abort"},
		"expr without when or drop_where": {`
hooks:
  pre_classify:
    - name: a
      type: expr
`, "expr hook requires a non-empty 'when' or 'drop_where' expression"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := LoadBytes([]byte(tc.yaml))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want containing %q", err, tc.want)
			}
		})
	}
}
