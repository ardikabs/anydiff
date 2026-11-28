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

func newExecHook(cfg config.HookConfig, stderr io.Writer) HookFunc {
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = defaultExecTimeout
	}
	cmdArgs := append([]string{}, cfg.Command...)
	envOverrides := cfg.Env
	if stderr == nil {
		stderr = io.Discard
	}

	return func(ctx context.Context, req *HookRequest) (*HookResponse, error) {
		var reqBuf bytes.Buffer
		enc := json.NewEncoder(&reqBuf)
		enc.SetEscapeHTML(false)
		if err := enc.Encode(req); err != nil {
			return nil, fmt.Errorf("marshal hook request: %w", err)
		}

		runCtx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()

		cmd := exec.CommandContext(runCtx, cmdArgs[0], cmdArgs[1:]...)
		cmd.Stdin = &reqBuf
		var stdoutBuf bytes.Buffer
		cmd.Stdout = &stdoutBuf
		cmd.Stderr = stderr

		if len(envOverrides) > 0 {
			env := os.Environ()
			keys := make([]string, 0, len(envOverrides))
			for k := range envOverrides {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				env = append(env, k+"="+envOverrides[k])
			}
			cmd.Env = env
		}

		if err := cmd.Run(); err != nil {
			if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
				return nil, fmt.Errorf("hook %q timed out after %s", cfg.Name, timeout)
			}
			return nil, fmt.Errorf("hook %q failed: %w", cfg.Name, err)
		}

		trimmed := bytes.TrimSpace(stdoutBuf.Bytes())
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
