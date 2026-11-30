package hook

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"sort"
	"time"

	"github.com/ardikabs/anydiff/pkg/config"
	"github.com/ardikabs/anydiff/pkg/model"
)

const defaultExecTimeout = 5 * time.Second

// ExecSpec describes an external command that receives a HookRequest on stdin.
type ExecSpec struct {
	// Name labels the command in error messages, for example `hook "x"`.
	Name    string
	Command []string
	// Timeout bounds the run; zero or negative means 5s.
	Timeout time.Duration
	// Env entries are appended to the inherited environment in sorted key order.
	Env map[string]string
}

// RunExec encodes req as JSON on the command's stdin, streams its stderr to
// stderr (nil discards it), and returns stdout with surrounding whitespace trimmed.
func RunExec(ctx context.Context, spec ExecSpec, req *HookRequest, stderr io.Writer) ([]byte, error) {
	if len(spec.Command) == 0 {
		return nil, fmt.Errorf("%s has no command", spec.Name)
	}
	timeout := spec.Timeout
	if timeout <= 0 {
		timeout = defaultExecTimeout
	}
	if stderr == nil {
		stderr = io.Discard
	}

	var reqBuf bytes.Buffer
	enc := json.NewEncoder(&reqBuf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(req); err != nil {
		return nil, fmt.Errorf("marshal hook request: %w", err)
	}

	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(runCtx, spec.Command[0], spec.Command[1:]...)
	cmd.Stdin = &reqBuf
	var stdoutBuf bytes.Buffer
	cmd.Stdout = &stdoutBuf
	cmd.Stderr = stderr

	if len(spec.Env) > 0 {
		env := os.Environ()
		keys := make([]string, 0, len(spec.Env))
		for k := range spec.Env {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			env = append(env, k+"="+spec.Env[k])
		}
		cmd.Env = env
	}

	if err := cmd.Run(); err != nil {
		if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
			return nil, fmt.Errorf("%s timed out after %s", spec.Name, timeout)
		}
		return nil, fmt.Errorf("%s failed: %w", spec.Name, err)
	}
	return bytes.TrimSpace(stdoutBuf.Bytes()), nil
}

func newExecHook(cfg config.HookConfig, stderr io.Writer) HookFunc {
	spec := ExecSpec{
		Name:    fmt.Sprintf("hook %q", cfg.Name),
		Command: append([]string{}, cfg.Command...),
		Timeout: cfg.Timeout,
		Env:     cfg.Env,
	}

	return func(ctx context.Context, req *HookRequest) (*HookResponse, error) {
		trimmed, err := RunExec(ctx, spec, req, stderr)
		if err != nil {
			return nil, err
		}
		if len(trimmed) == 0 {
			return &HookResponse{Action: "continue"}, nil
		}

		var raw struct {
			Action    string                             `json:"action"`
			Message   string                             `json:"message,omitempty"`
			Anomalies []model.Anomaly                    `json:"anomalies,omitempty"`
			Glossary  map[string]model.AnomalyDescriptor `json:"glossary,omitempty"`
			Data      json.RawMessage                    `json:"data,omitempty"`
			Meta      map[string]any                     `json:"meta,omitempty"`
		}
		if err := json.Unmarshal(trimmed, &raw); err != nil {
			return nil, fmt.Errorf("decode hook %q stdout JSON: %w", cfg.Name, err)
		}

		resp := &HookResponse{
			Action:    raw.Action,
			Message:   raw.Message,
			Anomalies: raw.Anomalies,
			Glossary:  raw.Glossary,
			Meta:      raw.Meta,
		}
		if len(bytes.TrimSpace(raw.Data)) > 0 && !bytes.Equal(bytes.TrimSpace(raw.Data), []byte("null")) {
			resp.Data = raw.Data
		}
		return resp, nil
	}
}
