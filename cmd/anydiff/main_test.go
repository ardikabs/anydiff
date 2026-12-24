package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestTopLevelDispatchHelpVersionAndSubcommands(t *testing.T) {
	for _, helpArgs := range [][]string{{"--help"}, {"-h"}, {"help"}} {
		var stdout, stderr bytes.Buffer
		code := run(helpArgs, strings.NewReader(""), &stdout, &stderr)
		if code != 0 || stderr.Len() != 0 {
			t.Fatalf("args %v: expected exit 0 and empty stderr, got code=%d stderr=%q", helpArgs, code, stderr.String())
		}
		out := stdout.String()
		if !strings.Contains(out, "tf") || !strings.Contains(out, "k8s") || !strings.Contains(out, "repo") {
			t.Fatalf("expected subcommands tf, k8s, repo in help output:\n%s", out)
		}
	}

	// --version -> exit 0 with version on stdout.
	{
		var stdout, stderr bytes.Buffer
		if code := run([]string{"--version"}, strings.NewReader(""), &stdout, &stderr); code != 0 || !strings.Contains(stdout.String(), "anydiff version") {
			t.Fatalf("expected exit 0 and version string, code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
		}
	}

	// No args -> exit 1 with usage on stderr.
	var stdout, stderr bytes.Buffer
	if code := run(nil, strings.NewReader(""), &stdout, &stderr); code != 1 || stdout.Len() != 0 || !strings.Contains(stderr.String(), "USAGE:") {
		t.Fatalf("expected exit 1 and usage on stderr for empty args, code=%d stderr=%q", code, stderr.String())
	}

	// Unknown subcommand -> exit 1 with error on stderr.
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"bogus"}, strings.NewReader(""), &stdout, &stderr); code != 1 || !strings.Contains(stderr.String(), `unknown subcommand "bogus"`) {
		t.Fatalf("expected unknown subcommand error, code=%d stderr=%q", code, stderr.String())
	}

	// Subcommand help for tf, k8s, repo.
	for _, sub := range []string{"tf", "k8s", "repo"} {
		stdout.Reset()
		stderr.Reset()
		if code := run([]string{sub, "--help"}, strings.NewReader(""), &stdout, &stderr); code != 0 || !strings.Contains(stdout.String(), "anydiff "+sub) {
			t.Fatalf("expected exit 0 help for %s --help, code=%d stdout=%q stderr=%q", sub, code, stdout.String(), stderr.String())
		}
	}
}

func TestCLIK8sAndRepoSubcommandsEndToEnd(t *testing.T) {
	// 1. anydiff k8s snapshot mode (JSON + CRITICAL fail-on exit 2).
	{
		var stdout, stderr bytes.Buffer
		code := run(
			[]string{"k8s", "-i", "../../testdata/k8s/snapshot_risks.yaml", "-f", "json", "--fail-on", "CRITICAL"},
			strings.NewReader(""),
			&stdout,
			&stderr,
		)
		if code != 2 || stderr.Len() != 0 {
			t.Fatalf("expected k8s snapshot exit 2, got code=%d stderr=%q", code, stderr.String())
		}
		var parsed map[string]any
		if err := json.Unmarshal(stdout.Bytes(), &parsed); err != nil {
			t.Fatalf("invalid k8s JSON output: %v", err)
		}
		if parsed["adapter"] != "kubernetes" || parsed["schema_version"] != "1" {
			t.Fatalf("unexpected k8s envelope: %+v", parsed)
		}
	}

	// 2. anydiff k8s diff mode (--base + --input, Markdown with Anomaly Glossary).
	{
		var stdout, stderr bytes.Buffer
		code := run(
			[]string{"k8s", "--base", "../../testdata/k8s/diff_base.yaml", "--input", "../../testdata/k8s/diff_head.yaml", "-f", "markdown"},
			strings.NewReader(""),
			&stdout,
			&stderr,
		)
		if code != 0 || stderr.Len() != 0 {
			t.Fatalf("expected k8s diff exit 0, got code=%d stderr=%q", code, stderr.String())
		}
		md := stdout.String()
		if !strings.Contains(md, "# anydiff Summary (kubernetes)") ||
			!strings.Contains(md, "K8S_IMMUTABLE_FIELD_CHANGE") ||
			!strings.Contains(md, "### Anomaly Glossary") {
			t.Fatalf("unexpected k8s diff markdown:\n%s", md)
		}
	}

	// 3. anydiff repo unified git diff (JSON + CRITICAL secret fail-on exit 2, Markdown).
	{
		var stdout, stderr bytes.Buffer
		code := run(
			[]string{"repo", "-i", "../../testdata/repo/secret_and_collapsing.diff", "--fail-on", "CRITICAL"},
			strings.NewReader(""),
			&stdout,
			&stderr,
		)
		if code != 2 || stderr.Len() != 0 {
			t.Fatalf("expected repo secret diff exit 2, got code=%d stderr=%q", code, stderr.String())
		}
		var parsed map[string]any
		if err := json.Unmarshal(stdout.Bytes(), &parsed); err != nil {
			t.Fatalf("invalid repo JSON output: %v", err)
		}
		if parsed["adapter"] != "repo" || parsed["schema_version"] != "1" {
			t.Fatalf("unexpected repo envelope: %+v", parsed)
		}
	}

	{
		var stdout, stderr bytes.Buffer
		code := run(
			[]string{"repo", "-i", "../../testdata/repo/version_drift_and_major.diff", "-f", "markdown"},
			strings.NewReader(""),
			&stdout,
			&stderr,
		)
		if code != 0 || stderr.Len() != 0 {
			t.Fatalf("expected repo version diff exit 0, got code=%d stderr=%q", code, stderr.String())
		}
		md := stdout.String()
		if !strings.Contains(md, "# anydiff Summary (repo)") ||
			!strings.Contains(md, "REPO_MAJOR_VERSION_BUMP") ||
			!strings.Contains(md, "### Anomaly Glossary") {
			t.Fatalf("unexpected repo markdown:\n%s", md)
		}
	}
}

func TestCLIFileInputAndFailOnExitCodes(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run([]string{"tf", "--input", "../../testdata/terraform/import_and_forget.json", "--format", "json"}, strings.NewReader(""), &stdout, &stderr)
	if code != 0 {
		t.Fatalf("expected exit code 0, got %d, stderr=%s", code, stderr.String())
	}
	if stderr.Len() != 0 {
		t.Fatalf("expected empty stderr, got %s", stderr.String())
	}
	var parsed map[string]any
	if err := json.Unmarshal(stdout.Bytes(), &parsed); err != nil {
		t.Fatalf("invalid JSON on stdout: %v", err)
	}
	if parsed["schema_version"] != "1" || parsed["adapter"] != "terraform" {
		t.Fatalf("expected schema_version=1 and adapter=terraform, got %+v", parsed)
	}

	// Breach --fail-on CRITICAL -> exit code 2, valid JSON still written to stdout.
	stdout.Reset()
	stderr.Reset()
	code = run([]string{"tf", "-i", "../../testdata/terraform/import_and_forget.json", "-f", "json", "--fail-on", "CRITICAL"}, strings.NewReader(""), &stdout, &stderr)
	if code != 2 {
		t.Fatalf("expected exit code 2 on CRITICAL breach, got %d, stderr=%s", code, stderr.String())
	}
	if stdout.Len() == 0 {
		t.Fatal("expected JSON digest on stdout even when --fail-on breaches")
	}

	// Below threshold (HIGH threshold when only MEDIUM/LOW exist) -> exit code 0.
	stdout.Reset()
	stderr.Reset()
	code = run([]string{"tf", "-i", "../../testdata/terraform/sensitive_redaction.json", "--fail-on", "CRITICAL"}, strings.NewReader(""), &stdout, &stderr)
	if code != 0 {
		t.Fatalf("expected exit code 0 when no CRITICAL anomaly exists, got %d", code)
	}
}

func TestCLIStdinVerboseDiffsAndErrors(t *testing.T) {
	stdinPlan := `{
		"format_version": "1.2",
		"terraform_version": "1.9.8",
		"resource_changes": [
			{
				"address": "module.app.aws_instance.web",
				"module_address": "module.app",
				"mode": "managed",
				"type": "aws_instance",
				"name": "web",
				"change": {
					"actions": ["update"],
					"before": {"instance_type": "t3.micro"},
					"after": {"instance_type": "t3.small"}
				}
			}
		]
	}`

	var stdout, stderr bytes.Buffer
	code := run([]string{"tf", "--verbose-diffs"}, strings.NewReader(stdinPlan), &stdout, &stderr)
	if code != 0 {
		t.Fatalf("expected exit code 0, got %d, stderr=%s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), `"t3.small"`) {
		t.Fatalf("expected --verbose-diffs to include full diff values, got %s", stdout.String())
	}

	// Invalid --fail-on -> exit code 1 on stderr, nothing on stdout.
	stdout.Reset()
	stderr.Reset()
	code = run([]string{"tf", "--fail-on", "BOGUS"}, strings.NewReader(stdinPlan), &stdout, &stderr)
	if code != 1 {
		t.Fatalf("expected exit code 1, got %d", code)
	}
	if stdout.Len() != 0 || stderr.Len() == 0 {
		t.Fatalf("expected error on stderr and empty stdout, stdout=%q stderr=%q", stdout.String(), stderr.String())
	}

	// Unsupported format -> exit code 1 on stderr.
	stdout.Reset()
	stderr.Reset()
	code = run([]string{"tf", "-f", "xml"}, strings.NewReader(stdinPlan), &stdout, &stderr)
	if code != 1 || stdout.Len() != 0 || stderr.Len() == 0 {
		t.Fatalf("expected exit code 1 for unsupported format, code=%d stderr=%q", code, stderr.String())
	}
}

func TestCLIConfigFlagPrecedenceAndCollapseThreshold(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), ".anydiff.yaml")
	cfgYAML := `
thresholds:
  collapse_count: 5
anomalies:
  severity_overrides:
    TF_STANDALONE_NEW_RESOURCE: CRITICAL
`
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	// Config overrides TF_STANDALONE_NEW_RESOURCE -> CRITICAL, so --fail-on CRITICAL returns exit 2.
	var stdout, stderr bytes.Buffer
	code := run(
		[]string{"tf", "-i", "../../testdata/terraform/fresh_vs_existing_module.json", "-c", cfgPath, "--fail-on", "CRITICAL"},
		strings.NewReader(""),
		&stdout,
		&stderr,
	)
	if code != 2 {
		t.Fatalf("expected exit 2 from overridden CRITICAL anomaly, got %d stderr=%s", code, stderr.String())
	}

	// Explicit --collapse-threshold overrides .anydiff.yaml's collapse_count (5 -> 100 disables collapse on 20 routes).
	stdout.Reset()
	stderr.Reset()
	code = run(
		[]string{"tf", "-i", "../../testdata/terraform/drift_and_moves.json", "--config", cfgPath, "--collapse-threshold", "100"},
		strings.NewReader(""),
		&stdout,
		&stderr,
	)
	if code != 0 {
		t.Fatalf("expected exit 0, got %d stderr=%s", code, stderr.String())
	}
	var parsed map[string]any
	if err := json.Unmarshal(stdout.Bytes(), &parsed); err != nil {
		t.Fatalf("invalid json: %v", err)
	}
	creations := parsed["changes"].(map[string]any)["creations"].(map[string]any)
	additions := creations["existing_module_additions"].([]any)
	if len(additions) != 20 {
		t.Fatalf("expected --collapse-threshold 100 to override config and keep 20 uncollapsed additions, got %d", len(additions))
	}
}

func TestCLIMarkdownFilterAndMaxOutputBytes(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run(
		[]string{"tf", "-i", "../../testdata/terraform/drift_and_moves.json", "-f", "markdown", "--filter", "module.app"},
		strings.NewReader(""),
		&stdout,
		&stderr,
	)
	if code != 0 || stderr.Len() != 0 {
		t.Fatalf("expected exit 0, got %d stderr=%s", code, stderr.String())
	}
	md := stdout.String()
	if !strings.Contains(md, "# anydiff Summary (terraform)") || !strings.Contains(md, "module.app.aws_instance.api") {
		t.Fatalf("unexpected filtered markdown output:\n%s", md)
	}
	if strings.Contains(md, "aws_s3_bucket.retired") {
		t.Fatalf("expected filtered markdown to exclude module.legacy:\n%s", md)
	}

	// Verify --max-output-bytes truncates while preserving anomalies and metadata.truncated=true.
	cfgPath := filepath.Join(t.TempDir(), ".anydiff.yaml")
	if err := os.WriteFile(cfgPath, []byte("thresholds:\n  max_output_bytes: 50000\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	stderr.Reset()
	code = run(
		[]string{"tf", "-i", "../../testdata/terraform/import_and_forget.json", "-c", cfgPath, "--max-output-bytes", "2200"},
		strings.NewReader(""),
		&stdout,
		&stderr,
	)
	if code != 0 {
		t.Fatalf("expected exit 0, got %d stderr=%s", code, stderr.String())
	}
	var parsed map[string]any
	if err := json.Unmarshal(stdout.Bytes(), &parsed); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	meta := parsed["metadata"].(map[string]any)
	if meta["truncated"] != true || meta["omitted_count"].(float64) <= 0 {
		t.Fatalf("expected truncated metadata with omitted_count > 0, got %+v", meta)
	}
	anoms := parsed["anomalies"].([]any)
	if len(anoms) == 0 {
		t.Fatal("expected anomalies preserved under --max-output-bytes truncation")
	}

	// Invalid negative --max-output-bytes -> exit 1.
	stdout.Reset()
	stderr.Reset()
	code = run([]string{"tf", "-i", "../../testdata/terraform/import_and_forget.json", "--max-output-bytes", "-5"}, strings.NewReader(""), &stdout, &stderr)
	if code != 1 || stderr.Len() == 0 {
		t.Fatalf("expected exit 1 for negative --max-output-bytes, got %d", code)
	}
}

func TestCLIRulesAndHooksExecGateEndToEnd(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), ".anydiff.yaml")
	cfgYAML := `
rules:
  - name: unpinned-git-expr
    adapter: tf
    type: expr
    when: 'any(data.digest.changes.creations.fresh_modules, {.source startsWith "git::" && !(.source contains "?ref=")})'
    code: UNPINNED_MODULE_SOURCE
    severity: CRITICAL
    title: "Unpinned Git Module Source"
    description: "Module source uses git:: without an immutable ?ref= tag or SHA."
    summary: "Git module source missing ?ref="
  - name: k8s-ignored-rule
    adapter: k8s
    type: exec
    command: ["sh", "-c", "exit 99"]
  - name: config-exec-rule
    type: exec
    command: ["sh", "-c", "cat >/dev/null && printf '{\"anomalies\":[{\"code\":\"EXEC_CFG_RULE\",\"severity\":\"HIGH\",\"address\":\"module.a\",\"summary\":\"from cfg exec\"}]}'"]
hooks:
  post_classify:
    - name: config-exec-hook
      type: exec
      command: ["sh", "-c", "cat >/dev/null"]
`
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	planJSON := `{
		"format_version": "1.2",
		"terraform_version": "1.9.8",
		"configuration": {
			"root_module": {
				"module_calls": {
					"unpinned": {"source": "git::https://example.com/mod.git"}
				}
			}
		},
		"resource_changes": [
			{
				"address": "module.unpinned.aws_instance.app",
				"module_address": "module.unpinned",
				"mode": "managed",
				"type": "aws_instance",
				"name": "app",
				"change": {"actions": ["create"], "before": null, "after": {"ami": "ami-1"}}
			}
		]
	}`

	// 1. Without --enable-hooks: config expr rule executes (triggers CRITICAL -> exit 2),
	//    while config exec rule and exec hook are skipped with warnings on stderr.
	var stdout, stderr bytes.Buffer
	code := run([]string{"tf", "-c", cfgPath, "--fail-on", "CRITICAL"}, strings.NewReader(planJSON), &stdout, &stderr)
	if code != 2 {
		t.Fatalf("expected exit 2 from expr CRITICAL anomaly, got %d stderr=%s", code, stderr.String())
	}
	if !strings.Contains(stderr.String(), `skipping config exec rule "config-exec-rule"`) ||
		!strings.Contains(stderr.String(), `skipping config exec hook "config-exec-hook"`) {
		t.Fatalf("expected stderr warnings for skipped config exec rule and hook, got %q", stderr.String())
	}
	if !strings.Contains(stdout.String(), "UNPINNED_MODULE_SOURCE") || strings.Contains(stdout.String(), "EXEC_CFG_RULE") {
		t.Fatalf("unexpected stdout with disabled config exec rule: %s", stdout.String())
	}
	if !strings.Contains(stdout.String(), `"anomaly_glossary"`) || !strings.Contains(stdout.String(), `"Unpinned Git Module Source"`) {
		t.Fatalf("expected expr rule title/description in anomaly_glossary: %s", stdout.String())
	}

	// Verify Markdown output from expr rule includes ### Anomaly Glossary.
	var mdOut, mdErr bytes.Buffer
	mdCode := run([]string{"tf", "-c", cfgPath, "-f", "markdown"}, strings.NewReader(planJSON), &mdOut, &mdErr)
	if mdCode != 0 || !strings.Contains(mdOut.String(), "### Anomaly Glossary") ||
		!strings.Contains(mdOut.String(), "**UNPINNED_MODULE_SOURCE** *(Unpinned Git Module Source — `rule:unpinned-git-expr`)*") {
		t.Fatalf("expected Markdown Anomaly Glossary from expr rule, code=%d out=\n%s", mdCode, mdOut.String())
	}

	// 2. With --enable-hooks: config exec rule executes too (while k8s-ignored-rule is filtered by adapter).
	stdout.Reset()
	stderr.Reset()
	code = run([]string{"tf", "-c", cfgPath, "--enable-hooks", "--fail-on", "HIGH"}, strings.NewReader(planJSON), &stdout, &stderr)
	if code != 2 {
		t.Fatalf("expected exit 2, got %d stderr=%s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "EXEC_CFG_RULE") {
		t.Fatalf("expected EXEC_CFG_RULE when --enable-hooks passed, got %s", stdout.String())
	}

	// 3. Ad-hoc CLI --hook works without --enable-hooks, supports pre_render + post_render wrapping and meta propagation.
	//    Hooks are transforms only: anomalies a hook returns are ignored.
	stdout.Reset()
	stderr.Reset()
	preRenderCmd := `pre_render=sh -c 'cat >/dev/null && printf "{\"action\":\"continue\",\"meta\":{\"pre_render_seen\":true},\"anomalies\":[{\"code\":\"PRE_RENDER_ANOM\",\"severity\":\"HIGH\",\"address\":\"module.unpinned\",\"summary\":\"pre render check\"}]}"'`
	postRenderSh := `post_render=sh -c 'inp=$(cat); case "$inp" in *"\"exit_code\":2"*"\"pre_render_seen\":true"*) printf "{\"action\":\"continue\",\"data\":{\"output\":\"WRAPPED_OK\"}}" ;; *) echo "missing meta/exit_code: $inp" >&2; exit 1 ;; esac'`

	var preOut, preErr bytes.Buffer
	preCode := run([]string{"tf", "--fail-on", "HIGH", "--hook", preRenderCmd}, strings.NewReader(planJSON), &preOut, &preErr)
	if preCode != 0 || strings.Contains(preOut.String(), "PRE_RENDER_ANOM") {
		t.Fatalf("expected hook-returned anomalies ignored, code=%d out=%s err=%s", preCode, preOut.String(), preErr.String())
	}

	code = run([]string{"tf", "-c", cfgPath, "--fail-on", "HIGH", "--hook", preRenderCmd, "--hook", postRenderSh}, strings.NewReader(planJSON), &stdout, &stderr)
	if code != 2 {
		t.Fatalf("expected exit 2 from CRITICAL rule anomaly, got %d stderr=%s", code, stderr.String())
	}
	if stdout.String() != "WRAPPED_OK" {
		t.Fatalf("expected post_render wrapped output 'WRAPPED_OK', got %q (stderr=%s)", stdout.String(), stderr.String())
	}

	// 4. Hook action: "abort" exits with code 1 and error on stderr.
	stdout.Reset()
	stderr.Reset()
	abortHook := `post_classify=sh -c 'cat >/dev/null && printf "{\"action\":\"abort\",\"message\":\"policy rejected\"}"'`
	code = run([]string{"tf", "--hook", abortHook}, strings.NewReader(planJSON), &stdout, &stderr)
	if code != 1 || stdout.Len() != 0 || !strings.Contains(stderr.String(), "policy rejected") {
		t.Fatalf("expected abort exit 1 with empty stdout and stderr message, code=%d stdout=%q stderr=%q",
			code, stdout.String(), stderr.String())
	}
}

func TestExampleRulePacksCompileAndExecute(t *testing.T) {
	cases := []struct {
		name      string
		args      []string
		wantCode  string
		wantTitle string
	}{
		{
			name:      "terraform-custom-rules-fresh-module",
			args:      []string{"tf", "-i", "../../testdata/terraform/fresh_vs_existing_module.json", "-c", "../../rules/terraform.yaml", "-f", "markdown"},
			wantCode:  "TF_HIGH_RISK_FRESH_MODULE_REVIEW",
			wantTitle: "High-Risk Fresh Module Provisioning",
		},
		{
			name:      "terraform-custom-rules-wildcard-iam",
			args:      []string{"tf", "-i", "../../testdata/terraform/embedded_json_policy.json", "-c", "../../rules/terraform.yaml", "-f", "markdown"},
			wantCode:  "TF_WILDCARD_IAM_POLICY_CHANGE",
			wantTitle: "Wildcard IAM Policy Escalation",
		},
		{
			name:      "terraform-custom-rules-network-replace",
			args:      []string{"tf", "-i", "../../testdata/terraform/count_shift_removal.json", "-c", "../../rules/terraform.yaml", "-f", "markdown"},
			wantCode:  "TF_NETWORK_DESTROY_BEFORE_CREATE",
			wantTitle: "Network Resource Destroy-Before-Create Replacement",
		},
		{
			name:      "terraform-custom-rules-import-replace",
			args:      []string{"tf", "-i", "../../testdata/terraform/import_and_forget.json", "-c", "../../rules/terraform.yaml", "-f", "markdown"},
			wantCode:  "TF_IMPORT_WITH_REPLACEMENT",
			wantTitle: "Imported Resource Scheduled for Replacement",
		},
		{
			name:      "terraform-custom-rules-secret-rotated",
			args:      []string{"tf", "-i", "../../testdata/terraform/sensitive_redaction.json", "-c", "../../rules/terraform.yaml", "-f", "markdown"},
			wantCode:  "TF_SENSITIVE_SECRET_ROTATED",
			wantTitle: "Sensitive Credential Value Rotated",
		},
		{
			name:      "kubernetes-custom-rules",
			args:      []string{"k8s", "--base", "../../testdata/k8s/diff_base.yaml", "-i", "../../testdata/k8s/diff_head.yaml", "-c", "../../rules/kubernetes.yaml", "-f", "markdown"},
			wantCode:  "K8S_SECRET_ROTATED_ALERT",
			wantTitle: "Kubernetes Secret Modified",
		},
		{
			name:      "repo-custom-rules",
			args:      []string{"repo", "-i", "../../testdata/repo/version_drift_and_major.diff", "-c", "../../rules/repo.yaml", "-f", "markdown"},
			wantCode:  "REPO_MULTI_MAJOR_BUMPS",
			wantTitle: "Multiple Breaking Major Upgrades Bundled",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := run(tc.args, strings.NewReader(""), &stdout, &stderr)
			if code != 0 || stderr.Len() != 0 {
				t.Fatalf("%s: expected exit 0 and empty stderr, got code=%d stderr=%q", tc.name, code, stderr.String())
			}
			out := stdout.String()
			if !strings.Contains(out, tc.wantCode) || !strings.Contains(out, tc.wantTitle) {
				t.Fatalf("%s: expected %q and %q in markdown output:\n%s", tc.name, tc.wantCode, tc.wantTitle, out)
			}
			if !strings.Contains(out, tc.wantTitle+" — `rule:") {
				t.Fatalf("%s: expected rule: provenance for %q in glossary:\n%s", tc.name, tc.wantCode, out)
			}
		})
	}
}

func TestColorDecision(t *testing.T) {
	env := func(vals map[string]string) func(string) string {
		return func(k string) string { return vals[k] }
	}
	cases := []struct {
		name    string
		format  string
		noColor bool
		tty     bool
		getenv  func(string) string
		want    bool
	}{
		{name: "table tty NO_COLOR unset", format: "table", tty: true, getenv: env(nil), want: true},
		{name: "table tty NO_COLOR=1", format: "table", tty: true, getenv: env(map[string]string{"NO_COLOR": "1"}), want: false},
		{name: "table tty NO_COLOR empty", format: "table", tty: true, getenv: env(map[string]string{"NO_COLOR": ""}), want: true},
		{name: "table tty --no-color", format: "table", noColor: true, tty: true, getenv: env(nil), want: false},
		{name: "table not a tty", format: "table", tty: false, getenv: env(nil), want: false},
		{name: "markdown tty", format: "markdown", tty: true, getenv: env(nil), want: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := colorEnabled(tc.format, tc.noColor, tc.tty, tc.getenv); got != tc.want {
				t.Fatalf("colorEnabled(%q, %v, %v) = %v, want %v", tc.format, tc.noColor, tc.tty, got, tc.want)
			}
		})
	}
}

func TestCLITableFormatNoColor(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run(
		[]string{"tf", "-f", "table", "--no-color", "-i", "../../testdata/terraform/import_and_forget.json"},
		strings.NewReader(""), &stdout, &stderr,
	)
	if code != 0 {
		t.Fatalf("expected exit 0, got code=%d stderr=%q", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "CHANGES DETECTED") {
		t.Fatalf("expected table output, got:\n%s", stdout.String())
	}
	if strings.Contains(stdout.String(), "\x1b") {
		t.Fatalf("expected no escape bytes, got:\n%q", stdout.String())
	}
}

func TestCLISARIFFormat(t *testing.T) {
	const diff = "diff --git a/Makefile b/Makefile\n" +
		"index 1111111..2222222 100644\n" +
		"--- a/Makefile\n" +
		"+++ b/Makefile\n" +
		"@@ -1,3 +1,3 @@\n" +
		" all:\n" +
		"-\tgo build ./...\n" +
		"+\tgo build -trimpath ./...\n" +
		" \n"

	var stdout, stderr bytes.Buffer
	code := run([]string{"repo", "-f", "sarif"}, strings.NewReader(diff), &stdout, &stderr)
	if code != 0 || stderr.Len() != 0 {
		t.Fatalf("expected exit 0, got code=%d stderr=%q", code, stderr.String())
	}
	var parsed map[string]any
	if err := json.Unmarshal(stdout.Bytes(), &parsed); err != nil {
		t.Fatalf("stdout is not valid JSON: %v\n%s", err, stdout.String())
	}
	if parsed["version"] != "2.1.0" {
		t.Fatalf("unexpected SARIF version: %v", parsed["version"])
	}
	if !strings.Contains(stdout.String(), "REPO_SENSITIVE_FILE_MODIFIED") {
		t.Fatalf("expected REPO_SENSITIVE_FILE_MODIFIED in SARIF output:\n%s", stdout.String())
	}
}

// typoRulesYAML holds the three silent-typo rules from the rule-safety design
// plus one valid rule that must keep firing.
const typoRulesYAML = `
rules:
  - name: typo-coalesce
    adapter: tf
    when: 'any(data.digest.changes.updatez ?? [], {true})'
    code: TYPO_COALESCE
    severity: low
    summary: s
  - name: typo-predicate
    adapter: tf
    when: 'any(data.digest.changes.updates, {.typ == "aws_s3_bucket"})'
    code: TYPO_PREDICATE
    severity: low
    summary: s
  - name: typo-bare
    adapter: tf
    when: 'any(data.digest.changes.updatez, {true})'
    code: TYPO_BARE
    severity: low
    summary: s
  - name: always
    adapter: tf
    when: "true"
    code: TF_ALWAYS
    severity: low
    summary: s
`

const driftPlanPath = "../../testdata/terraform/drift_and_moves.json"

func writeTypoConfig(t *testing.T, extra string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), ".anydiff.yaml")
	if err := os.WriteFile(path, []byte(extra+typoRulesYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestCLIRuleProblemsWarnByDefault(t *testing.T) {
	cfgPath := writeTypoConfig(t, "")

	var stdout, stderr bytes.Buffer
	code := run([]string{"tf", "-c", cfgPath, "-i", driftPlanPath}, strings.NewReader(""), &stdout, &stderr)
	if code != 0 {
		t.Fatalf("expected exit 0, got %d stderr=%q", code, stderr.String())
	}
	for _, rule := range []string{"typo-coalesce", "typo-predicate", "typo-bare"} {
		if !strings.Contains(stderr.String(), `anydiff: rule "`+rule+`": `) {
			t.Fatalf("stderr has no line for rule %s:\n%s", rule, stderr.String())
		}
	}
	if !strings.Contains(stderr.String(), `unknown field "updatez"`) || !strings.Contains(stderr.String(), `unknown field "typ"`) {
		t.Fatalf("stderr is missing the unknown-field warnings:\n%s", stderr.String())
	}
	// Four problems (three at load, the bare rule's evaluation error at run), each
	// once. The evaluation error continues on indented lines with the expression.
	var problemLines []string
	for _, line := range strings.Split(stderr.String(), "\n") {
		if strings.HasPrefix(line, "anydiff") {
			problemLines = append(problemLines, line)
		}
	}
	if len(problemLines) != 4 {
		t.Fatalf("stderr has %d problem lines, want 4:\n%s", len(problemLines), stderr.String())
	}
	for _, line := range problemLines {
		if !strings.HasPrefix(line, `anydiff: rule "`) || strings.Count(stderr.String(), line) != 1 {
			t.Fatalf("line %q is malformed or printed more than once:\n%s", line, stderr.String())
		}
	}
	for _, want := range []string{"TF_ALWAYS", "TF_OUT_OF_BAND_DRIFT"} {
		if !strings.Contains(stdout.String(), want) {
			t.Fatalf("stdout lost %s:\n%s", want, stdout.String())
		}
	}
}

func TestCLIFailFast(t *testing.T) {
	cases := []struct {
		name string
		args []string
		yaml string
	}{
		{"flag", []string{"--fail-fast"}, ""},
		{"config key", nil, "rules_fail_fast: true\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfgPath := writeTypoConfig(t, tc.yaml)
			args := append([]string{"tf", "-c", cfgPath, "-i", driftPlanPath}, tc.args...)

			var stdout, stderr bytes.Buffer
			code := run(args, strings.NewReader(""), &stdout, &stderr)
			if code != 1 {
				t.Fatalf("expected exit 1, got %d stderr=%q", code, stderr.String())
			}
			if stdout.Len() != 0 {
				t.Fatalf("a failed run must not write a digest, got %q", stdout.String())
			}
			out := stderr.String()
			if strings.Contains(out, "panic:") || strings.Contains(out, "goroutine ") {
				t.Fatalf("stderr carries a Go panic:\n%s", out)
			}
			lines := strings.Split(strings.TrimRight(out, "\n"), "\n")
			// The three load problems, then one short line saying why the run stopped.
			if len(lines) != 4 {
				t.Fatalf("stderr has %d lines, want 4:\n%s", len(lines), out)
			}
			for _, line := range lines {
				if !strings.HasPrefix(line, "anydiff") || strings.Count(out, line) != 1 {
					t.Fatalf("line %q is malformed or printed more than once:\n%s", line, out)
				}
			}
			want := `anydiff tf: rule "typo-coalesce" stopped the run (fail-fast); 3 rule problems reported`
			if last := lines[len(lines)-1]; last != want {
				t.Fatalf("last line = %q, want %q", last, want)
			}
		})
	}
}

// A warning among the problems counts but is not named: the stop line names the
// rule with on_error: fail and says that is why the run stopped.
func TestCLIOnErrorFailAmongWarnings(t *testing.T) {
	const rules = `
rules:
  - name: warn-one
    adapter: tf
    when: 'data.digest.changes.updatez > 1'
    code: TF_W
    severity: low
    summary: w
  - name: rt-fail
    adapter: tf
    on_error: fail
    when: 'len(meta.nothing) > 0'
    code: TF_A
    severity: high
    summary: a
`
	cfgPath := filepath.Join(t.TempDir(), ".anydiff.yaml")
	if err := os.WriteFile(cfgPath, []byte(rules), 0o600); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	code := run([]string{"tf", "-c", cfgPath, "-i", driftPlanPath}, strings.NewReader(""), &stdout, &stderr)
	if code != 1 || stdout.Len() != 0 {
		t.Fatalf("code=%d stdout=%q stderr=%q, want exit 1 and no digest", code, stdout.String(), stderr.String())
	}
	out := stderr.String()
	lines := strings.Split(strings.TrimRight(out, "\n"), "\n")
	if last, want := lines[len(lines)-1], `anydiff tf: rule "rt-fail" stopped the run (on_error: fail); 3 rule problems reported`; last != want {
		t.Fatalf("last line = %q, want %q\n%s", last, want, out)
	}
	if strings.Count(out, `rule "warn-one"`) != 2 || strings.Contains(out, "detector rule:") {
		t.Fatalf("stderr =\n%s\nwant two warn-one problem lines and no detector prefix", out)
	}
}

func TestCLIFailFastFlagOnEverySubcommand(t *testing.T) {
	for _, sub := range []string{"tf", "k8s", "repo"} {
		var stdout, stderr bytes.Buffer
		if code := run([]string{sub, "--help"}, strings.NewReader(""), &stdout, &stderr); code != 0 ||
			!strings.Contains(stdout.String(), "--fail-fast") ||
			!strings.Contains(stdout.String(), "Stop the run on any custom rule problem instead of warning on stderr") {
			t.Fatalf("%s --help does not document --fail-fast: code=%d\n%s", sub, code, stdout.String())
		}
	}
}
