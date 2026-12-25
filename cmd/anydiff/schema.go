package main

import (
	"context"
	"fmt"
	"io"
	"strings"

	"github.com/samber/lo"
	"github.com/urfave/cli/v3"

	"github.com/ardikabs/anydiff/internal/rule"
	"github.com/ardikabs/anydiff/pkg/model"
)

func buildSchemaCommand(stdout io.Writer) *cli.Command {
	return &cli.Command{
		Name:                      "schema",
		Usage:                     "Inspect the data schema exposed to rules in the detect stage",
		UsageText:                 "anydiff schema <tf|k8s|repo> [PATH] [--recursive]",
		DisableSliceFlagSeparator: true,
		Flags: []cli.Flag{
			&cli.BoolFlag{
				Name:    "recursive",
				Aliases: []string{"r"},
				Usage:   "Print nested fields recursively",
			},
		},
		Action: func(_ context.Context, cmd *cli.Command) error {
			args := cmd.Args().Slice()
			if len(args) == 0 {
				return &cliExitError{
					code: 1,
					msg:  "anydiff schema: missing adapter (expected tf, k8s, or repo)",
				}
			}
			if len(args) > 2 {
				return &cliExitError{
					code: 1,
					msg:  fmt.Sprintf("anydiff schema: unexpected extra arguments %v (usage: anydiff schema <tf|k8s|repo> [PATH])", args[2:]),
				}
			}

			rawAdapter := args[0]
			normAdapter, ok := model.NormalizeAdapter(rawAdapter)
			if !ok {
				return &cliExitError{
					code: 1,
					msg:  fmt.Sprintf("anydiff schema: unknown adapter %q (expected tf, k8s, or repo)", rawAdapter),
				}
			}
			alias := shortAdapterName(normAdapter)

			var path string
			if len(args) == 2 {
				path = strings.TrimSpace(args[1])
			}

			root, err := rule.Schema(normAdapter)
			if err != nil {
				return &cliExitError{code: 1, msg: fmt.Sprintf("anydiff schema %s: %v", alias, err)}
			}
			node, err := root.Lookup(path)
			if err != nil {
				return &cliExitError{code: 1, msg: fmt.Sprintf("anydiff schema %s: %v", alias, err)}
			}

			if cmd.Bool("recursive") {
				renderSchemaRecursive(stdout, node)
				return nil
			}
			renderSchemaHeader(stdout, alias, path, node)
			return nil
		},
	}
}

func shortAdapterName(norm string) string {
	switch norm {
	case model.AdapterTerraform:
		return "tf"
	case model.AdapterKubernetes:
		return "k8s"
	case model.AdapterRepo:
		return "repo"
	default:
		return norm
	}
}

func renderSchemaHeader(w io.Writer, alias, path string, node rule.SchemaNode) {
	if path == "" {
		path = "(root)"
	}
	lo.Must(fmt.Fprintf(w, "ADAPTER: %s\n", alias))
	lo.Must(fmt.Fprintf(w, "PATH:    %s\n", path))
	lo.Must(fmt.Fprintf(w, "TYPE:    %s\n", node.Type()))

	fields := node.Fields()
	if len(fields) == 0 {
		return
	}

	maxName := 0
	maxType := 0
	hasOptional := false
	for _, f := range fields {
		if len(f.Name) > maxName {
			maxName = len(f.Name)
		}
		if t := f.Node.Type(); len(t) > maxType {
			maxType = len(t)
		}
		if f.Optional {
			hasOptional = true
		}
	}

	lo.Must(fmt.Fprintln(w, "\nFIELDS:"))
	for _, f := range fields {
		typ := f.Node.Type()
		if f.Optional {
			lo.Must(fmt.Fprintf(w, "  %-*s  %-*s  (may be missing)\n", maxName, f.Name, maxType, typ))
		} else {
			lo.Must(fmt.Fprintf(w, "  %-*s  %s\n", maxName, f.Name, typ))
		}
	}
	if hasOptional {
		lo.Must(fmt.Fprintln(w, "\nFields marked \"may be missing\" are left out of the JSON when empty. In expr, guard them with ?? or ?. (for example: (.diff ?? {}))."))
	}
}

func renderSchemaRecursive(w io.Writer, node rule.SchemaNode) {
	fields := node.Fields()
	if len(fields) == 0 {
		lo.Must(fmt.Fprintln(w, node.Type()))
		return
	}
	visited := map[uintptr]bool{}
	if id := node.ID(); id != 0 {
		visited[id] = true
	}
	writeRecursiveFields(w, fields, 0, visited)
}

func writeRecursiveFields(w io.Writer, fields []rule.SchemaField, depth int, visited map[uintptr]bool) {
	indent := strings.Repeat("  ", depth)
	maxName := 0
	maxType := 0
	for _, f := range fields {
		if len(f.Name) > maxName {
			maxName = len(f.Name)
		}
		if t := f.Node.Type(); len(t) > maxType {
			maxType = len(t)
		}
	}
	for _, f := range fields {
		typ := f.Node.Type()
		id := f.Node.ID()
		isCycle := id != 0 && visited[id]
		var notes []string
		if f.Optional {
			notes = append(notes, "(may be missing)")
		}
		if isCycle {
			notes = append(notes, "(recursive)")
		}
		if len(notes) > 0 {
			lo.Must(fmt.Fprintf(w, "%s%-*s  %-*s  %s\n", indent, maxName, f.Name, maxType, typ, strings.Join(notes, " ")))
		} else {
			lo.Must(fmt.Fprintf(w, "%s%-*s  %s\n", indent, maxName, f.Name, typ))
		}
		if !isCycle && f.Node.IsObject() {
			if id != 0 {
				visited[id] = true
			}
			writeRecursiveFields(w, f.Node.Fields(), depth+1, visited)
			if id != 0 {
				delete(visited, id)
			}
		}
	}
}
