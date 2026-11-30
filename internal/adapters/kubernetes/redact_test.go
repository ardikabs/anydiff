package kubernetes

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/ardikabs/anydiff/internal/pipeline"
	"github.com/ardikabs/anydiff/internal/redact"
	"github.com/ardikabs/anydiff/internal/render"
	"github.com/ardikabs/anydiff/pkg/hook"
	"github.com/ardikabs/anydiff/pkg/model"
)

func TestZeroSecretLeakAcrossAllHookStagesAndOutputs(t *testing.T) {
	ms, err := ParseFile("../../../testdata/k8s/snapshot_risks.yaml")
	if err != nil {
		t.Fatalf("parse snapshot_risks.yaml: %v", err)
	}

	runner := hook.NewRunner(nil)
	observed := make([]hook.Stage, 0, len(hook.AllStages()))

	for _, st := range hook.AllStages() {
		stage := st
		runner.Register(stage, "canary-"+string(stage), "fail", func(_ context.Context, req *hook.HookRequest) (*hook.HookResponse, error) {
			observed = append(observed, req.Stage)
			if req.Context.Adapter != model.AdapterKubernetes {
				t.Fatalf("stage %s: expected adapter=%s, got %q", req.Stage, model.AdapterKubernetes, req.Context.Adapter)
			}
			if !req.Context.Redacted {
				t.Fatalf("stage %s: expected context.redacted=true", req.Stage)
			}
			if !strings.HasPrefix(req.Context.InputHash, "sha256:") {
				t.Fatalf("stage %s: expected sha256 input_hash, got %q", req.Stage, req.Context.InputHash)
			}
			raw, err := json.Marshal(req)
			if err != nil {
				t.Fatalf("marshal HookRequest at %s: %v", req.Stage, err)
			}
			if strings.Contains(string(raw), "CANARY_") || strings.Contains(string(raw), "Q0FOQVJZ") {
				t.Fatalf("secret canary leaked into HookRequest at stage %s:\n%s", req.Stage, string(raw))
			}
			return &hook.HookResponse{Action: "continue"}, nil
		})
	}

	res, err := pipeline.Execute(context.Background(), NewSnapshotInput(ms), pipeline.Options{
		Adapter:    Adapter{},
		Format:     "json",
		HookRunner: runner,
	})
	if err != nil {
		t.Fatalf("pipeline Execute: %v", err)
	}
	if len(observed) != len(hook.AllStages()) {
		t.Fatalf("expected all %d hook stages invoked, got %v", len(hook.AllStages()), observed)
	}

	// Secret: 2 data + 1 stringData + 1 last-applied-configuration = 4
	// Deployment: 1 literal DB_PASSWORD env = 1 (API_TOKEN uses valueFrom -> not redacted)
	if res.Digest.Metadata.RedactedFieldsCount != 5 {
		t.Fatalf("expected RedactedFieldsCount=5, got %d", res.Digest.Metadata.RedactedFieldsCount)
	}
	if strings.Contains(string(res.Output), "CANARY_") || strings.Contains(string(res.Output), "Q0FOQVJZ") {
		t.Fatalf("secret canary leaked into JSON output:\n%s", string(res.Output))
	}

	mdBytes, err := render.Markdown(res.Digest, Adapter{})
	if err != nil {
		t.Fatalf("render Markdown: %v", err)
	}
	if strings.Contains(string(mdBytes), "CANARY_") || strings.Contains(string(mdBytes), "Q0FOQVJZ") {
		t.Fatalf("secret canary leaked into Markdown output:\n%s", string(mdBytes))
	}
}

func TestSecretDiffRotationTracksValueChangedWithoutLeaking(t *testing.T) {
	baseMS, err := ParseFile("../../../testdata/k8s/diff_base.yaml")
	if err != nil {
		t.Fatalf("parse diff_base.yaml: %v", err)
	}
	headMS, err := ParseFile("../../../testdata/k8s/diff_head.yaml")
	if err != nil {
		t.Fatalf("parse diff_head.yaml: %v", err)
	}

	// Run twice on same Input to verify pure/idempotent redaction without mutating raw input.
	in := NewDiffInput(baseMS, headMS)
	for runIdx := 0; runIdx < 2; runIdx++ {
		res, err := pipeline.Execute(context.Background(), in, pipeline.Options{
			Adapter: Adapter{},
			Format:  "json",
		})
		if err != nil {
			t.Fatalf("run %d pipeline Execute: %v", runIdx, err)
		}
		outStr := string(res.Output)
		if strings.Contains(outStr, "CANARY_") || strings.Contains(outStr, "Q0FOQVJZ") {
			t.Fatalf("run %d leaked secret canary in JSON output:\n%s", runIdx, outStr)
		}

		kc := model.KubernetesChangesFromDigest(res.Digest)
		var secUpdate *model.K8sUpdateEntry
		for i := range kc.Updated {
			if kc.Updated[i].Address == "v1/Secret/prod/db-creds" {
				secUpdate = &kc.Updated[i]
			}
		}
		if secUpdate == nil {
			t.Fatalf("run %d missing v1/Secret/prod/db-creds update", runIdx)
		}
		if len(secUpdate.ChangedKeys) != 1 || secUpdate.ChangedKeys[0] != "data.password" {
			t.Fatalf("run %d expected only data.password in changed_keys, got %v", runIdx, secUpdate.ChangedKeys)
		}
		pwDiff, ok := secUpdate.Diff["data.password"]
		if !ok || pwDiff.Before != redact.RedactedSentinel || pwDiff.After != redact.RedactedSentinel ||
			!pwDiff.Redacted || pwDiff.ValueChanged == nil || !*pwDiff.ValueChanged {
			t.Fatalf("run %d unexpected password diff: %+v", runIdx, pwDiff)
		}
		if res.Digest.Metadata.RedactedFieldsCount != 3 {
			t.Fatalf("run %d expected RedactedFieldsCount=3 (password, username, last-applied-configuration), got %d",
				runIdx, res.Digest.Metadata.RedactedFieldsCount)
		}
	}
}

func TestInlineEnvSecretKeywordsAndValueFromPreserved(t *testing.T) {
	baseYAML := `
apiVersion: apps/v1
kind: Deployment
metadata:
  name: svc
  namespace: prod
spec:
  template:
    spec:
      containers:
        - name: app
          image: app:v1
          env:
            - name: MY_API_KEY
              value: old-secret-key
            - name: TLS_PRIVATE_KEY
              value: same-private-key
            - name: NORMAL_HOST
              value: db.prod.internal
            - name: AUTH_TOKEN
              valueFrom:
                secretKeyRef:
                  name: auth
                  key: token
`
	headYAML := `
apiVersion: apps/v1
kind: Deployment
metadata:
  name: svc
  namespace: prod
spec:
  template:
    spec:
      containers:
        - name: app
          image: app:v1
          env:
            - name: MY_API_KEY
              value: new-secret-key
            - name: TLS_PRIVATE_KEY
              value: same-private-key
            - name: NORMAL_HOST
              value: db2.prod.internal
            - name: AUTH_TOKEN
              valueFrom:
                secretKeyRef:
                  name: auth
                  key: token
`
	baseMS, err := ParseBytes([]byte(baseYAML))
	if err != nil {
		t.Fatal(err)
	}
	headMS, err := ParseBytes([]byte(headYAML))
	if err != nil {
		t.Fatal(err)
	}

	digest := runDigest(t, NewDiffInput(baseMS, headMS), testOpts{VerboseDiffs: true})
	outBytes, err := render.JSON(digest)
	if err != nil {
		t.Fatal(err)
	}
	outStr := string(outBytes)
	for _, secret := range []string{"old-secret-key", "new-secret-key", "same-private-key"} {
		if strings.Contains(outStr, secret) {
			t.Fatalf("leaked inline env secret %q in output:\n%s", secret, outStr)
		}
	}
	if !strings.Contains(outStr, "db2.prod.internal") {
		t.Fatalf("expected non-secret NORMAL_HOST diff preserved, got:\n%s", outStr)
	}
	if digest.Metadata.RedactedFieldsCount != 2 {
		t.Fatalf("expected 2 redacted inline env fields (MY_API_KEY, TLS_PRIVATE_KEY), got %d", digest.Metadata.RedactedFieldsCount)
	}
	kc := model.KubernetesChangesFromDigest(digest)
	if len(kc.Updated) != 1 {
		t.Fatalf("expected 1 update, got %+v", kc.Updated)
	}
	u := kc.Updated[0]
	apiDiff, ok := u.Diff["spec.template.spec.containers[name=app].env[name=MY_API_KEY].value"]
	if !ok || apiDiff.ValueChanged == nil || !*apiDiff.ValueChanged {
		t.Fatalf("expected MY_API_KEY diff with value_changed=true, got %+v", u.Diff)
	}
	if _, exists := u.Diff["spec.template.spec.containers[name=app].env[name=TLS_PRIVATE_KEY].value"]; exists {
		t.Fatalf("unchanged TLS_PRIVATE_KEY should not appear in diff")
	}
}
