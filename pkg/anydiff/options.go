package anydiff

import (
	"io"

	"github.com/ardikabs/anydiff/pkg/config"
	"github.com/ardikabs/anydiff/pkg/detector"
	"github.com/ardikabs/anydiff/pkg/hook"
	"github.com/ardikabs/anydiff/pkg/model"
)

// Mode identifies the input adapter executed by Digest.
type Mode string

const (
	// ModeTerraform digests Terraform or OpenTofu JSON plans (terraform show -json).
	ModeTerraform Mode = model.AdapterTerraform
	// ModeKubernetes digests plain Kubernetes YAML manifests (snapshot or base diff).
	ModeKubernetes Mode = model.AdapterKubernetes
	// ModeRepo digests unified Git repository diffs (git diff).
	ModeRepo Mode = model.AdapterRepo
)

// Format identifies the rendered output format produced by Digest and Render.
type Format string

const (
	// FormatJSON renders deterministic compact JSON.
	FormatJSON Format = "json"
	// FormatMarkdown renders human-readable Markdown suitable for PR comments.
	FormatMarkdown Format = "markdown"
	// FormatTable renders a terminal summary dashboard (header, stats, anomalies, glossary).
	FormatTable Format = "table"
	// FormatSARIF renders a SARIF 2.1.0 log (one result per anomaly) for SARIF viewers and aggregators.
	FormatSARIF Format = "sarif"
)

// Option configures a Digest execution.
type Option func(*options)

type inputKind uint8

const (
	inputNone inputKind = iota
	inputBytes
	inputReader
	inputPath
)

type inputSpec struct {
	kind   inputKind
	data   []byte
	reader io.Reader
	path   string
}

type configKind uint8

const (
	configDefault configKind = iota
	configObject
	configFile
	configBytes
)

type inlineHook struct {
	stage   hook.Stage
	name    string
	onError string
	fn      hook.HookFunc
}

type options struct {
	input inputSpec
	base  inputSpec

	cfgKind  configKind
	cfg      *config.Config
	cfgPath  string
	cfgBytes []byte

	format Format
	color  bool
	filter string

	collapseThresholdSet bool
	collapseThreshold    int
	maxDiffBytesSet      bool
	maxDiffBytes         int
	maxOutputBytesSet    bool
	maxOutputBytes       int

	verboseDiffs bool
	failOn       model.Severity

	detectors []detector.Detector
	failFast  bool

	hookRunner       *hook.Runner
	inlineHooks      []inlineHook
	cliHooks         []hook.CLIHookSpec
	enableConfigExec bool
	hookMeta         map[string]any
	hookStderr       io.Writer
}

// WithInputBytes provides the primary input directly as raw bytes.
func WithInputBytes(data []byte) Option {
	return func(o *options) {
		o.input = inputSpec{kind: inputBytes, data: data}
	}
}

// WithInputReader provides the primary input from an io.Reader.
func WithInputReader(r io.Reader) Option {
	return func(o *options) {
		o.input = inputSpec{kind: inputReader, reader: r}
	}
}

// WithInputPath provides the primary input from a file path (or directory path for ModeKubernetes).
func WithInputPath(path string) Option {
	return func(o *options) {
		o.input = inputSpec{kind: inputPath, path: path}
	}
}

// WithBaseBytes provides the base Kubernetes manifests as raw YAML bytes for diff mode.
// Only supported when mode is ModeKubernetes.
func WithBaseBytes(data []byte) Option {
	return func(o *options) {
		o.base = inputSpec{kind: inputBytes, data: data}
	}
}

// WithBaseReader provides the base Kubernetes manifests from an io.Reader for diff mode.
// Only supported when mode is ModeKubernetes.
func WithBaseReader(r io.Reader) Option {
	return func(o *options) {
		o.base = inputSpec{kind: inputReader, reader: r}
	}
}

// WithBasePath provides the base Kubernetes manifests from a file or directory path for diff mode.
// Only supported when mode is ModeKubernetes.
func WithBasePath(path string) Option {
	return func(o *options) {
		o.base = inputSpec{kind: inputPath, path: path}
	}
}

// WithDetector registers a Go rule: any detector.Detector implementation. It runs in
// the detect stage after the built-in detectors and the config `rules:`, in
// registration order, and follows the same contract as expr and exec rules:
//   - it receives a copy of the run state (digest, findings so far in
//     ctx.Anomalies, hook context, and meta), so it can only add findings by
//     returning them;
//   - returned anomalies are validated and normalized (code upper-cased,
//     severity/risk tier parsed);
//   - glossary descriptors without a Source are attributed to "rule:<Name()>";
//   - anomalies.disabled, severity_overrides, collapse protection, and --filter
//     apply to its codes;
//   - an error or panic fails the run.
//
// Name() must be non-empty and unique across SDK detectors and config rules.
// The detector runs for whichever mode Digest is called with, so register it
// only on the calls it applies to.
func WithDetector(d detector.Detector) Option {
	return func(o *options) {
		o.detectors = append(o.detectors, d)
	}
}

// WithFailFast makes any problem with a config rule (`rules:` of type expr or exec)
// stop the run, whatever the rule's on_error says. Without it a problem is written
// to the WithHookStderr writer, listed in Result.RuleProblems, and the run goes on;
// a rule with on_error: fail still stops it. A config with rules_fail_fast: true
// is fail-fast too, and this option cannot turn that off. Hooks and WithDetector
// detectors are not affected. See Digest for the error a stopped run returns.
func WithFailFast(enabled bool) Option {
	return func(o *options) {
		o.failFast = enabled
	}
}

// WithConfig supplies a preloaded Config. Passing nil falls back to config.Default().
// The Config is copied and validated with (*config.Config).Validate, so rules and
// hooks built in Go code are normalized and rejected exactly like .anydiff.yaml.
func WithConfig(cfg *config.Config) Option {
	return func(o *options) {
		o.cfgKind = configObject
		o.cfg = cfg
	}
}

// WithConfigFile loads a .anydiff.yaml configuration file from path.
func WithConfigFile(path string) Option {
	return func(o *options) {
		o.cfgKind = configFile
		o.cfgPath = path
	}
}

// WithConfigBytes parses a .anydiff.yaml configuration from raw YAML bytes.
func WithConfigBytes(data []byte) Option {
	return func(o *options) {
		o.cfgKind = configBytes
		o.cfgBytes = data
	}
}

// WithFormat selects the rendered output format (FormatJSON, FormatMarkdown, FormatTable, or FormatSARIF).
// Defaults to FormatJSON when omitted.
func WithFormat(format Format) Option {
	return func(o *options) {
		o.format = format
	}
}

// WithColor enables ANSI colour in rendered output. It only affects FormatTable;
// JSON, Markdown, and SARIF output never change. Defaults to false.
func WithColor(enabled bool) Option {
	return func(o *options) {
		o.color = enabled
	}
}

// WithFilter restricts output to resources, namespaces/kinds, or file paths matching prefix.
func WithFilter(prefix string) Option {
	return func(o *options) {
		o.filter = prefix
	}
}

// WithCollapseThreshold overrides Config.CollapseCount (0 disables collapsing).
func WithCollapseThreshold(n int) Option {
	return func(o *options) {
		o.collapseThresholdSet = true
		o.collapseThreshold = n
	}
}

// WithMaxDiffBytes overrides Config.MaxDiffBytes (0 disables per-resource diff truncation).
func WithMaxDiffBytes(n int) Option {
	return func(o *options) {
		o.maxDiffBytesSet = true
		o.maxDiffBytes = n
	}
}

// WithMaxOutputBytes overrides Config.MaxOutputBytes (0 disables global output trimming).
func WithMaxOutputBytes(n int) Option {
	return func(o *options) {
		o.maxOutputBytesSet = true
		o.maxOutputBytes = n
	}
}

// WithVerboseDiffs includes full before/after values for STANDARD updates and formatting-only diffs.
func WithVerboseDiffs(enabled bool) Option {
	return func(o *options) {
		o.verboseDiffs = enabled
	}
}

// WithFailOn sets the minimum anomaly severity that sets Result.ExitCode to 2.
func WithFailOn(severity model.Severity) Option {
	return func(o *options) {
		o.failOn = severity
	}
}

// WithHookRunner supplies a pre-built hook.Runner instead of auto-building one from Config.Hooks.
func WithHookRunner(r *hook.Runner) Option {
	return func(o *options) {
		o.hookRunner = r
	}
}

// WithHook registers an in-process Go hook function on stage with onError="fail".
func WithHook(stage hook.Stage, name string, fn hook.HookFunc) Option {
	return WithHookPolicy(stage, name, "fail", fn)
}

// WithHookPolicy registers an in-process Go hook function on stage with an explicit onError policy
// ("fail", "warn", or "ignore").
func WithHookPolicy(stage hook.Stage, name, onError string, fn hook.HookFunc) Option {
	return func(o *options) {
		o.inlineHooks = append(o.inlineHooks, inlineHook{
			stage:   stage,
			name:    name,
			onError: onError,
			fn:      fn,
		})
	}
}

// WithCLIHooks registers ad-hoc exec hook specifications (typically parsed via hook.ParseCLIHookFlag).
func WithCLIHooks(specs ...hook.CLIHookSpec) Option {
	return func(o *options) {
		o.cliHooks = append(o.cliHooks, specs...)
	}
}

// WithEnableConfigExecHooks opts into executing type: exec hooks declared in Config.Hooks
// and type: exec rules declared in Config.Rules. When disabled, exec rules are skipped
// with a warning on the hook stderr writer.
func WithEnableConfigExecHooks(enabled bool) Option {
	return func(o *options) {
		o.enableConfigExec = enabled
	}
}

// WithHookMeta seeds the initial shared meta map passed to hooks across all stages.
func WithHookMeta(meta map[string]any) Option {
	return func(o *options) {
		o.hookMeta = meta
	}
}

// WithHookStderr sets the writer receiving hook warnings and exec hook stderr output.
// Defaults to io.Discard when omitted.
func WithHookStderr(w io.Writer) Option {
	return func(o *options) {
		o.hookStderr = w
	}
}
