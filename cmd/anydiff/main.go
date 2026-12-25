package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/samber/lo"
	"github.com/urfave/cli/v3"
	"golang.org/x/term"

	"github.com/ardikabs/anydiff/pkg/anydiff"
	"github.com/ardikabs/anydiff/pkg/config"
	"github.com/ardikabs/anydiff/pkg/hook"
	"github.com/ardikabs/anydiff/pkg/model"
)

type cliExitError struct {
	code int
	msg  string
}

func (e *cliExitError) Error() string {
	return e.msg
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	app := buildApp(stdin, stdout, stderr)

	argv := make([]string, 0, len(args)+1)
	argv = append(argv, "anydiff")
	argv = append(argv, args...)

	err := app.Run(context.Background(), argv)
	if err == nil {
		return 0
	}

	if exitErr, ok := errors.AsType[*cliExitError](err); ok {
		if exitErr.msg != "" {
			lo.Must(fmt.Fprintln(stderr, exitErr.msg))
		}
		return exitErr.code
	}

	lo.Must(fmt.Fprintf(stderr, "anydiff: %v\n", err))
	return 1
}

func buildApp(stdin io.Reader, stdout, stderr io.Writer) *cli.Command {
	return &cli.Command{
		Name:                      "anydiff",
		Usage:                     "Semantic change & anomaly digester for Terraform, Kubernetes, and Git repositories",
		Version:                   model.AnalyzerVersion,
		Writer:                    stdout,
		ErrWriter:                 stderr,
		DisableSliceFlagSeparator: true,
		ExitErrHandler:            func(context.Context, *cli.Command, error) {},
		Action: func(_ context.Context, cmd *cli.Command) error {
			if cmd.Args().Len() > 0 {
				bad := cmd.Args().First()
				lo.Must(fmt.Fprintf(stderr, "anydiff: unknown subcommand %q\n\n", bad))
				writeUsageTo(stderr, cmd)
				return &cliExitError{code: 1}
			}
			writeUsageTo(stderr, cmd)
			return &cliExitError{code: 1}
		},
		CommandNotFound: func(_ context.Context, cmd *cli.Command, name string) {
			lo.Must(fmt.Fprintf(stderr, "anydiff: unknown subcommand %q\n\n", name))
			writeUsageTo(stderr, cmd)
		},
		Commands: []*cli.Command{
			buildTFCommand(stdin, stdout, stderr),
			buildK8sCommand(stdin, stdout, stderr),
			buildRepoCommand(stdin, stdout, stderr),
			buildSchemaCommand(stdout),
			buildInspectCommand(stdin, stdout, stderr),
		},
	}
}

func writeUsageTo(w io.Writer, cmd *cli.Command) {
	orig := cmd.Writer
	cmd.Writer = w
	lo.Must0(cli.ShowRootCommandHelp(cmd))
	cmd.Writer = orig
}

func sharedFlags(inputUsage string) []cli.Flag {
	defaults := config.Default()
	return []cli.Flag{
		&cli.StringFlag{
			Name:    "input",
			Aliases: []string{"i"},
			Value:   "-",
			Usage:   inputUsage,
		},
		&cli.StringFlag{
			Name:    "format",
			Aliases: []string{"f"},
			Value:   "json",
			Usage:   "Output format: json, markdown, table, or sarif",
		},
		&cli.BoolFlag{
			Name:  "no-color",
			Usage: "Disable colour in table output (also honours NO_COLOR)",
		},
		&cli.StringFlag{
			Name:    "config",
			Aliases: []string{"c"},
			Usage:   "Optional .anydiff.yaml configuration path",
		},
		&cli.StringFlag{
			Name:  "filter",
			Usage: "Optional address, namespace, or file path prefix filter for targeted drill-down",
		},
		&cli.IntFlag{
			Name:  "collapse-threshold",
			Value: defaults.CollapseCount,
			Usage: "Collapse repetitive identical changes at or above this count (0 disables)",
		},
		&cli.IntFlag{
			Name:  "max-diff-bytes",
			Value: defaults.MaxDiffBytes,
			Usage: "Maximum serialized byte size per resource diff before truncating (0 = unlimited)",
		},
		&cli.IntFlag{
			Name:  "max-output-bytes",
			Value: defaults.MaxOutputBytes,
			Usage: "Optional global output budget in bytes (0 = unlimited)",
		},
		&cli.BoolFlag{
			Name:  "verbose-diffs",
			Usage: "Include full before/after values for STANDARD-tier updates and formatting-only diffs",
		},
		&cli.StringFlag{
			Name:  "fail-on",
			Usage: "Exit with code 2 if any anomaly meets or exceeds severity (LOW, MEDIUM, HIGH, CRITICAL)",
		},
		&cli.BoolFlag{
			Name:  "enable-hooks",
			Usage: "Opt-in gate required to execute type: exec hooks and rules declared in .anydiff.yaml",
		},
		&cli.BoolFlag{
			Name:  "fail-fast",
			Usage: "Stop the run on any custom rule problem instead of warning on stderr",
		},
		&cli.StringSliceFlag{
			Name:  "hook",
			Usage: "Ad-hoc trusted exec hook in <stage>=<command> form (repeatable)",
		},
	}
}

func buildTFCommand(stdin io.Reader, stdout, stderr io.Writer) *cli.Command {
	return &cli.Command{
		Name:                      "tf",
		Aliases:                   []string{"terraform"},
		Usage:                     "Digest Terraform / OpenTofu JSON plans (terraform show -json)",
		UsageText:                 "anydiff tf [flags]",
		DisableSliceFlagSeparator: true,
		Flags:                     sharedFlags("Path to terraform show -json file ('-' for stdin)"),
		Action: func(ctx context.Context, cmd *cli.Command) error {
			return executeAdapterCommand(ctx, cmd, "tf", anydiff.ModeTerraform, "", stdin, stdout, stderr)
		},
	}
}

func buildK8sCommand(stdin io.Reader, stdout, stderr io.Writer) *cli.Command {
	flags := append(
		sharedFlags("Path to Kubernetes YAML manifest file or directory ('-' for stdin)"),
		&cli.StringFlag{
			Name:    "base",
			Aliases: []string{"b"},
			Usage:   "Optional base Kubernetes manifest file or directory to diff against --input",
		},
	)

	return &cli.Command{
		Name:                      "k8s",
		Aliases:                   []string{"kubernetes"},
		Usage:                     "Digest plain Kubernetes YAML manifests (snapshot or --base diff)",
		UsageText:                 "anydiff k8s [flags]",
		DisableSliceFlagSeparator: true,
		Flags:                     flags,
		Action: func(ctx context.Context, cmd *cli.Command) error {
			basePath := strings.TrimSpace(cmd.String("base"))
			return executeAdapterCommand(ctx, cmd, "k8s", anydiff.ModeKubernetes, basePath, stdin, stdout, stderr)
		},
	}
}

func buildRepoCommand(stdin io.Reader, stdout, stderr io.Writer) *cli.Command {
	return &cli.Command{
		Name:                      "repo",
		Aliases:                   []string{"git"},
		Usage:                     "Digest unified Git repository diffs (git diff)",
		UsageText:                 "anydiff repo [flags]",
		DisableSliceFlagSeparator: true,
		Flags:                     sharedFlags("Path to unified git diff file ('-' for stdin)"),
		Action: func(ctx context.Context, cmd *cli.Command) error {
			return executeAdapterCommand(ctx, cmd, "repo", anydiff.ModeRepo, "", stdin, stdout, stderr)
		},
	}
}

func executeAdapterCommand(
	ctx context.Context,
	cmd *cli.Command,
	subName string,
	mode anydiff.Mode,
	basePath string,
	stdin io.Reader,
	stdout, stderr io.Writer,
) error {
	prefix := "anydiff " + subName

	if cmd.Args().Len() > 0 {
		return &cliExitError{
			code: 1,
			msg:  fmt.Sprintf("%s: unexpected positional arguments %v (use --input)", prefix, cmd.Args().Slice()),
		}
	}

	opts := []anydiff.Option{
		anydiff.WithFormat(anydiff.Format(cmd.String("format"))),
		anydiff.WithColor(colorEnabled(cmd.String("format"), cmd.Bool("no-color"), isTTY(stdout), os.Getenv)),
		anydiff.WithFilter(cmd.String("filter")),
		anydiff.WithVerboseDiffs(cmd.Bool("verbose-diffs")),
		anydiff.WithEnableConfigExecHooks(cmd.Bool("enable-hooks")),
		anydiff.WithFailFast(cmd.Bool("fail-fast")),
		anydiff.WithHookStderr(stderr),
	}

	inputPath := cmd.String("input")
	if inputPath == "" || inputPath == "-" {
		opts = append(opts, anydiff.WithInputReader(stdin))
	} else {
		opts = append(opts, anydiff.WithInputPath(inputPath))
	}
	if basePath != "" {
		opts = append(opts, anydiff.WithBasePath(basePath))
	}

	if cfgPath := cmd.String("config"); cfgPath != "" {
		opts = append(opts, anydiff.WithConfigFile(cfgPath))
	}
	if cmd.IsSet("collapse-threshold") {
		opts = append(opts, anydiff.WithCollapseThreshold(cmd.Int("collapse-threshold")))
	}
	if cmd.IsSet("max-diff-bytes") {
		opts = append(opts, anydiff.WithMaxDiffBytes(cmd.Int("max-diff-bytes")))
	}
	if cmd.IsSet("max-output-bytes") {
		opts = append(opts, anydiff.WithMaxOutputBytes(cmd.Int("max-output-bytes")))
	}
	if failOn := strings.TrimSpace(cmd.String("fail-on")); failOn != "" {
		opts = append(opts, anydiff.WithFailOn(model.Severity(failOn)))
	}

	rawHooks := cmd.StringSlice("hook")
	if len(rawHooks) > 0 {
		cliHooks := make([]hook.CLIHookSpec, 0, len(rawHooks))
		for _, raw := range rawHooks {
			spec, parseErr := hook.ParseCLIHookFlag(raw)
			if parseErr != nil {
				return &cliExitError{code: 1, msg: fmt.Sprintf("%s: %v", prefix, parseErr)}
			}
			cliHooks = append(cliHooks, spec)
		}
		opts = append(opts, anydiff.WithCLIHooks(cliHooks...))
	}

	res, err := anydiff.Digest(ctx, mode, opts...)
	if err != nil {
		return &cliExitError{code: 1, msg: fmt.Sprintf("%s: %v", prefix, err)}
	}

	if _, err := stdout.Write(res.Output); err != nil {
		return &cliExitError{code: 1, msg: fmt.Sprintf("%s: write output: %v", prefix, err)}
	}

	if res.ExitCode != 0 {
		return &cliExitError{code: res.ExitCode}
	}
	return nil
}

// colorEnabled reports whether table output should carry ANSI colour: only for the table
// format, only on a terminal, and never when NO_COLOR is set non-empty or --no-color is passed.
func colorEnabled(format string, noColor bool, stdoutIsTTY bool, getenv func(string) string) bool {
	if strings.ToLower(strings.TrimSpace(format)) != string(anydiff.FormatTable) {
		return false
	}
	if noColor || !stdoutIsTTY {
		return false
	}
	return getenv("NO_COLOR") == ""
}

// isTTY reports whether w is an *os.File attached to a terminal.
func isTTY(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	return term.IsTerminal(int(f.Fd()))
}
