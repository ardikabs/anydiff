package render

import (
	"fmt"
	"strings"

	"github.com/ardikabs/anydiff/pkg/model"
)

// Adapter provides domain-specific Markdown section rendering and output budget trimming.
type Adapter interface {
	RenderMarkdownChanges(b *strings.Builder, d *model.Digest)
	TrimForBudget(work *model.Digest, anomalous map[string]bool, maxBytes int, encode func(*model.Digest) ([]byte, error)) ([]byte, bool, error)
}

type encodeFunc func(*model.Digest) ([]byte, error)

// Format names accepted by RenderWithOptions.
const (
	FormatJSON     = "json"
	FormatMarkdown = "markdown"
	FormatTable    = "table"
	FormatSARIF    = "sarif"
)

// SupportedFormatsText lists the accepted formats for error messages.
const SupportedFormatsText = "json, markdown, table, sarif"

// SupportedFormat reports whether format is one RenderWithOptions accepts by name.
func SupportedFormat(format string) bool {
	switch format {
	case FormatJSON, FormatMarkdown, FormatTable, FormatSARIF:
		return true
	default:
		return false
	}
}

// Options controls encoder behaviour that is not part of the digest.
type Options struct {
	// Color enables ANSI colour in the table format. Other formats ignore it.
	Color bool
}

// RenderWithBudget renders d in the requested format without colour,
// returning (bytes, truncated, error).
func RenderWithBudget(d *model.Digest, format string, maxOutputBytes int, adapters ...Adapter) ([]byte, bool, error) {
	return RenderWithOptions(d, format, maxOutputBytes, Options{}, adapters...)
}

// RenderWithOptions renders d in the requested format ("json", "markdown",
// "table" or "sarif"; "" means json), returning (bytes, truncated, error).
func RenderWithOptions(d *model.Digest, format string, maxOutputBytes int, opts Options, adapters ...Adapter) ([]byte, bool, error) {
	adapter := firstAdapter(adapters)
	switch format {
	case "", FormatJSON:
		return renderWithBudgetMeta(d, maxOutputBytes, adapter, encodeJSONRaw)
	case FormatMarkdown:
		return renderWithBudgetMeta(d, maxOutputBytes, adapter, func(dig *model.Digest) ([]byte, error) {
			return encodeMarkdownRaw(dig, adapter)
		})
	case FormatTable:
		// The table is already a short summary and never shows the change
		// entries a budget trims, so maxOutputBytes does not apply.
		return renderWithBudgetMeta(d, 0, nil, func(dig *model.Digest) ([]byte, error) {
			return encodeTableRaw(dig, opts)
		})
	case FormatSARIF:
		return renderWithBudgetMeta(d, 0, nil, encodeSARIF)
	default:
		return nil, false, fmt.Errorf("unsupported format %q (supported: %s)", format, SupportedFormatsText)
	}
}

func renderWithBudget(d *model.Digest, maxOutputBytes int, adapter Adapter, encode encodeFunc) ([]byte, error) {
	out, _, err := renderWithBudgetMeta(d, maxOutputBytes, adapter, encode)
	return out, err
}

func renderWithBudgetMeta(d *model.Digest, maxOutputBytes int, adapter Adapter, encode encodeFunc) ([]byte, bool, error) {
	if d == nil {
		d = model.NewDigest("")
	}
	d.Sort()

	out, err := encode(d)
	if err != nil {
		return nil, false, err
	}
	if maxOutputBytes <= 0 || len(out) <= maxOutputBytes {
		return out, d.Metadata.Truncated, nil
	}

	work := d.Clone()
	anomalous := CollectAnomalousSet(work)
	work.Metadata.Truncated = true

	if adapter != nil {
		return adapter.TrimForBudget(work, anomalous, maxOutputBytes, encode)
	}

	out, err = encode(work)
	return out, true, err
}

// TrimTailMatches removes matching elements from the end of slice while incrementing
// work.Metadata.OmittedCount, stopping as soon as encoded output fits within maxBytes.
func TrimTailMatches[T any](
	slice *[]T,
	pred func(T) (bool, int),
	work *model.Digest,
	maxBytes int,
	encode func(*model.Digest) ([]byte, error),
) ([]byte, bool, error) {
	items := *slice
	for i := len(items) - 1; i >= 0; i-- {
		ok, count := pred(items[i])
		if !ok {
			continue
		}
		items = append(items[:i], items[i+1:]...)
		*slice = items
		work.Metadata.OmittedCount += count

		out, err := encode(work)
		if err != nil {
			return nil, false, err
		}
		if len(out) <= maxBytes {
			return out, true, nil
		}
	}
	return nil, false, nil
}

// MaxOne returns n if n > 1, otherwise 1.
func MaxOne(n int) int {
	if n > 1 {
		return n
	}
	return 1
}

// CollectAnomalousSet gathers resource/entity addresses referenced by anomalies or
// shift/rename evidence so progressive trimming preserves anomalous items longer.
func CollectAnomalousSet(d *model.Digest) map[string]bool {
	if d == nil {
		return map[string]bool{}
	}
	out := make(map[string]bool, len(d.Anomalies))
	for _, a := range d.Anomalies {
		if a.Address != "" {
			out[a.Address] = true
		}
		if a.Evidence != nil {
			for _, k := range []string{"delete_address", "create_address"} {
				if v, ok := a.Evidence[k].(string); ok && v != "" {
					out[v] = true
				}
			}
			for _, k := range []string{"delete_addresses", "create_addresses"} {
				if sl, ok := a.Evidence[k].([]string); ok {
					for _, v := range sl {
						if v != "" {
							out[v] = true
						}
					}
				}
			}
		}
	}
	return out
}

func firstAdapter(adapters []Adapter) Adapter {
	for _, a := range adapters {
		if a != nil {
			return a
		}
	}
	return nil
}
