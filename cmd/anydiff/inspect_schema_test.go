package main

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
)

func TestSchemaCLI(t *testing.T) {
	t.Run("root", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := run([]string{"schema", "tf"}, strings.NewReader(""), &stdout, &stderr)
		if code != 0 {
			t.Fatalf("exit %d, stderr=%s", code, stderr.String())
		}
		out := stdout.String()
		if !strings.Contains(out, "ADAPTER: tf") || !strings.Contains(out, "PATH:    (root)") {
			t.Fatalf("unexpected header:\n%s", out)
		}
	})

	t.Run("nested", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := run([]string{"schema", "tf", "data.digest.changes.updates"}, strings.NewReader(""), &stdout, &stderr)
		if code != 0 {
			t.Fatalf("exit %d, stderr=%s", code, stderr.String())
		}
		out := stdout.String()
		if !strings.Contains(out, "TYPE:    []object") || !strings.Contains(out, "module_address") || !strings.Contains(out, "(may be missing)") {
			t.Fatalf("unexpected output:\n%s", out)
		}
	})

	t.Run("recursive", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := run([]string{"schema", "repo", "data.digest.changes", "--recursive"}, strings.NewReader(""), &stdout, &stderr)
		if code != 0 {
			t.Fatalf("exit %d, stderr=%s", code, stderr.String())
		}
		out := stdout.String()
		if !strings.Contains(out, "files") || !strings.Contains(out, "additions") {
			t.Fatalf("unexpected recursive output:\n%s", out)
		}
	})

	t.Run("unknown field", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := run([]string{"schema", "tf", "data.digest.changes.updatez"}, strings.NewReader(""), &stdout, &stderr)
		if code != 1 {
			t.Fatalf("exit %d, want 1", code)
		}
		if !strings.Contains(stderr.String(), `unknown field "updatez" in data.digest.changes`) {
			t.Fatalf("unexpected stderr: %s", stderr.String())
		}
	})
}

func TestInspectCLI(t *testing.T) {
	tfPlan := filepath.Join("..", "..", "testdata", "terraform", "drift_and_moves.json")

	t.Run("full payload", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := run([]string{"inspect", "tf", "-i", tfPlan}, strings.NewReader(""), &stdout, &stderr)
		if code != 0 {
			t.Fatalf("exit %d, stderr=%s", code, stderr.String())
		}
		var req map[string]any
		if err := json.Unmarshal(stdout.Bytes(), &req); err != nil {
			t.Fatalf("invalid json: %v\n%s", err, stdout.String())
		}
		if req["stage"] != "detect" {
			t.Errorf("stage = %v, want detect", req["stage"])
		}
	})

	t.Run("path with index", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := run([]string{"inspect", "tf", "-i", tfPlan, "data.digest.changes.moves[0]"}, strings.NewReader(""), &stdout, &stderr)
		if code != 0 {
			t.Fatalf("exit %d, stderr=%s", code, stderr.String())
		}
		var entry map[string]any
		if err := json.Unmarshal(stdout.Bytes(), &entry); err != nil {
			t.Fatalf("invalid json: %v\n%s", err, stdout.String())
		}
		if entry["address"] == nil || entry["previous_address"] == nil {
			t.Errorf("unexpected move entry: %v", entry)
		}
	})

	t.Run("empty omitempty field", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := run([]string{"inspect", "tf", "-i", tfPlan, "data.digest.changes.updates[0].collapsed"}, strings.NewReader(""), &stdout, &stderr)
		if code != 0 {
			t.Fatalf("exit %d, want 0; stderr=%s", code, stderr.String())
		}
		if strings.TrimSpace(stdout.String()) != "null" {
			t.Errorf("stdout = %q, want null", stdout.String())
		}
		if !strings.Contains(stderr.String(), "empty in this input") {
			t.Errorf("stderr = %q, want empty in this input note", stderr.String())
		}
	})

	t.Run("unknown field", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := run([]string{"inspect", "tf", "-i", tfPlan, "data.digest.changes.updatez"}, strings.NewReader(""), &stdout, &stderr)
		if code != 1 {
			t.Fatalf("exit %d, want 1", code)
		}
		if !strings.Contains(stderr.String(), `unknown field "updatez"`) {
			t.Fatalf("unexpected stderr: %s", stderr.String())
		}
	})

	t.Run("index out of range", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := run([]string{"inspect", "tf", "-i", tfPlan, "data.digest.changes.moves[99]"}, strings.NewReader(""), &stdout, &stderr)
		if code != 1 {
			t.Fatalf("exit %d, want 1", code)
		}
		if !strings.Contains(stderr.String(), "out of range") {
			t.Fatalf("unexpected stderr: %s", stderr.String())
		}
	})

	t.Run("digest-only flag rejected", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := run([]string{"inspect", "tf", "-i", tfPlan, "--format", "markdown"}, strings.NewReader(""), &stdout, &stderr)
		if code != 1 {
			t.Fatalf("exit %d, want 1 for --format on inspect", code)
		}
	})
}
