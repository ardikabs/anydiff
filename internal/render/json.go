package render

import (
	"bytes"
	"encoding/json"

	"github.com/ardikabs/anydiff/pkg/model"
)

// JSON renders a Digest into deterministic compact JSON bytes.
// It sorts all digest slices beforehand and disables HTML escaping so
// addresses and resource attributes render cleanly.
func JSON(d *model.Digest) ([]byte, error) {
	return JSONWithBudget(d, 0)
}

// JSONWithBudget renders a Digest to deterministic compact JSON bytes,
// trimming lowest-priority details when maxOutputBytes > 0 and exceeded.
func JSONWithBudget(d *model.Digest, maxOutputBytes int, adapters ...Adapter) ([]byte, error) {
	return renderWithBudget(d, maxOutputBytes, firstAdapter(adapters), func(dig *model.Digest) ([]byte, error) {
		return encodeJSONRaw(dig)
	})
}

func encodeJSONRaw(d *model.Digest) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(d); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
