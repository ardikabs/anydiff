package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/samber/lo"
	"github.com/urfave/cli/v3"

	"github.com/ardikabs/anydiff/internal/rule"
	"github.com/ardikabs/anydiff/pkg/anydiff"
	"github.com/ardikabs/anydiff/pkg/config"
	"github.com/ardikabs/anydiff/pkg/hook"
	"github.com/ardikabs/anydiff/pkg/model"
)

func inspectSharedFlags(inputUsage string) []cli.Flag {
	defaults := config.Default()
	return []cli.Flag{
		&cli.StringFlag{
			Name:    "input",
			Aliases: []string{"i"},
			Value:   "-",
			Usage:   inputUsage,
		},
		&cli.StringFlag{
			Name:    "config",
			Aliases: []string{"c"},
			Usage:   "Optional .anydiff.yaml configuration path",
		},
		&cli.IntFlag{
			Name:  "max-diff-bytes",
			Value: defaults.MaxDiffBytes,
			Usage: "Maximum serialized byte size per resource diff before truncating (0 = unlimited)",
		},
		&cli.BoolFlag{
			Name:  "verbose-diffs",
			Usage: "Include full before/after values for STANDARD-tier updates and formatting-only diffs",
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

func buildInspectCommand(stdin io.Reader, stdout, stderr io.Writer) *cli.Command {
	k8sFlags := append(
		inspectSharedFlags("Path to Kubernetes YAML manifest file or directory ('-' for stdin)"),
		&cli.StringFlag{
			Name:    "base",
			Aliases: []string{"b"},
			Usage:   "Optional base Kubernetes manifest file or directory to diff against --input",
		},
	)

	return &cli.Command{
		Name:                      "inspect",
		Usage:                     "Run through the detect stage and print the JSON payload a rule receives",
		UsageText:                 "anydiff inspect <tf|k8s|repo> -i <input> [PATH] [flags]",
		DisableSliceFlagSeparator: true,
		Commands: []*cli.Command{
			{
				Name:                      "tf",
				Aliases:                   []string{"terraform"},
				Usage:                     "Inspect the detect payload for a Terraform / OpenTofu JSON plan",
				UsageText:                 "anydiff inspect tf -i <plan.json> [PATH] [flags]",
				DisableSliceFlagSeparator: true,
				Flags:                     inspectSharedFlags("Path to terraform show -json file ('-' for stdin)"),
				Action: func(ctx context.Context, cmd *cli.Command) error {
					return executeInspectCommand(ctx, cmd, "tf", anydiff.ModeTerraform, "", stdin, stdout, stderr)
				},
			},
			{
				Name:                      "k8s",
				Aliases:                   []string{"kubernetes"},
				Usage:                     "Inspect the detect payload for Kubernetes YAML manifests",
				UsageText:                 "anydiff inspect k8s [-b <base>] -i <manifests> [PATH] [flags]",
				DisableSliceFlagSeparator: true,
				Flags:                     k8sFlags,
				Action: func(ctx context.Context, cmd *cli.Command) error {
					basePath := strings.TrimSpace(cmd.String("base"))
					return executeInspectCommand(ctx, cmd, "k8s", anydiff.ModeKubernetes, basePath, stdin, stdout, stderr)
				},
			},
			{
				Name:                      "repo",
				Aliases:                   []string{"git"},
				Usage:                     "Inspect the detect payload for a unified Git diff",
				UsageText:                 "anydiff inspect repo -i <diff> [PATH] [flags]",
				DisableSliceFlagSeparator: true,
				Flags:                     inspectSharedFlags("Path to unified git diff file ('-' for stdin)"),
				Action: func(ctx context.Context, cmd *cli.Command) error {
					return executeInspectCommand(ctx, cmd, "repo", anydiff.ModeRepo, "", stdin, stdout, stderr)
				},
			},
		},
	}
}

func executeInspectCommand(
	ctx context.Context,
	cmd *cli.Command,
	subName string,
	mode anydiff.Mode,
	basePath string,
	stdin io.Reader,
	stdout, stderr io.Writer,
) error {
	prefix := "anydiff inspect " + subName

	args := cmd.Args().Slice()
	if len(args) > 1 {
		return &cliExitError{
			code: 1,
			msg:  fmt.Sprintf("%s: unexpected extra arguments %v (expected at most one PATH)", prefix, args[1:]),
		}
	}
	var path string
	if len(args) == 1 {
		path = strings.TrimSpace(args[0])
	}

	opts := []anydiff.Option{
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
	if cmd.IsSet("max-diff-bytes") {
		opts = append(opts, anydiff.WithMaxDiffBytes(cmd.Int("max-diff-bytes")))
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

	res, err := anydiff.Inspect(ctx, mode, opts...)
	if err != nil {
		return &cliExitError{code: 1, msg: fmt.Sprintf("%s: %v", prefix, err)}
	}

	rawJSON, err := json.Marshal(res.Request)
	if err != nil {
		return &cliExitError{code: 1, msg: fmt.Sprintf("%s: marshal payload: %v", prefix, err)}
	}

	var value any = res.Request
	if path != "" && path != "env" {
		var generic any
		if err := json.Unmarshal(rawJSON, &generic); err != nil {
			return &cliExitError{code: 1, msg: fmt.Sprintf("%s: decode payload: %v", prefix, err)}
		}
		val, found, err := resolveInspectPath(string(mode), path, generic)
		if err != nil {
			return &cliExitError{code: 1, msg: fmt.Sprintf("%s: %v", prefix, err)}
		}
		if !found {
			lo.Must(fmt.Fprintf(stderr, "%s: %s is empty in this input (left out of the JSON)\n", prefix, path))
			value = nil
		} else {
			value = val
		}
	}

	out, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return &cliExitError{code: 1, msg: fmt.Sprintf("%s: format output: %v", prefix, err)}
	}
	if _, err := fmt.Fprintln(stdout, string(out)); err != nil {
		return &cliExitError{code: 1, msg: fmt.Sprintf("%s: write output: %v", prefix, err)}
	}
	return nil
}

// resolveInspectPath walks a JSON-decoded payload using a dotted path with
// optional concrete array indexes (e.g. data.digest.changes.updates[0].diff).
// When a key is missing, it checks the path against rule.Schema(adapter) to
// distinguish an empty omitempty field (found=false, err=nil) from a typo (err!=nil).
func resolveInspectPath(adapter, path string, root any) (val any, found bool, err error) {
	norm, _ := model.NormalizeAdapter(adapter)
	schema, schemaErr := rule.Schema(norm)
	if schemaErr != nil {
		return nil, false, schemaErr
	}

	cur := root
	walked := ""
	for seg := range strings.SplitSeq(path, ".") {
		name, indexes, parseErr := parseInspectSegment(seg)
		if parseErr != nil {
			return nil, false, parseErr
		}
		obj, ok := cur.(map[string]any)
		if !ok {
			// Check schema so an unknown field gives the standard schema error.
			if _, lErr := schema.Lookup(path); lErr != nil {
				return nil, false, lErr
			}
			return nil, false, fmt.Errorf("cannot read %q in %s (value is not an object)", name, walkedOrEnv(walked))
		}
		next, exists := obj[name]
		walked = joinPath(walked, name)
		if !exists {
			if _, lErr := schema.Lookup(path); lErr != nil {
				return nil, false, lErr
			}
			return nil, false, nil
		}
		cur = next

		for _, idx := range indexes {
			arr, ok := cur.([]any)
			if !ok {
				if _, lErr := schema.Lookup(path); lErr != nil {
					return nil, false, lErr
				}
				return nil, false, fmt.Errorf("%s is not a list", walked)
			}
			if idx < 0 || idx >= len(arr) {
				return nil, false, fmt.Errorf("index %d out of range for %s (length %d)", idx, walked, len(arr))
			}
			cur = arr[idx]
			walked += fmt.Sprintf("[%d]", idx)
		}
	}
	return cur, true, nil
}

func parseInspectSegment(seg string) (name string, indexes []int, err error) {
	if seg == "" {
		return "", nil, fmt.Errorf("empty segment in path")
	}
	name = seg
	var rev []int
	for {
		open := strings.LastIndexByte(name, '[')
		if open < 0 || !strings.HasSuffix(name, "]") {
			break
		}
		idxStr := name[open+1 : len(name)-1]
		idx, convErr := strconv.Atoi(idxStr)
		if convErr != nil || idx < 0 {
			return "", nil, fmt.Errorf("invalid index %q in path segment %q (expected non-negative integer)", idxStr, seg)
		}
		rev = append(rev, idx)
		name = name[:open]
	}
	if name == "" {
		return "", nil, fmt.Errorf("empty field name in path segment %q", seg)
	}
	for i := len(rev) - 1; i >= 0; i-- {
		indexes = append(indexes, rev[i])
	}
	return name, indexes, nil
}

func walkedOrEnv(walked string) string {
	if walked == "" {
		return "env"
	}
	return walked
}

func joinPath(walked, seg string) string {
	if walked == "" {
		return seg
	}
	return walked + "." + seg
}
