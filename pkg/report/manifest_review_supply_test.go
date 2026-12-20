package report

import (
	"strings"
	"testing"

	"github.com/radmike78/scanner/pkg/kube"
)

const aiProject = `apiVersion: v1
kind: Pod
metadata: {namespace: demo, name: service}
spec:
  automountServiceAccountToken: false
  volumes:
  - name: model
    image:
      reference: example.invalid/private-repository:latest
  - name: key
    secret:
      secretName: private-credential
  containers:
  - name: runner
    image: example.invalid/ai/vllm-openai@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
    args:
    - --model=/weights/private-file
    - --allowed-local-media-path=/inputs
    - --enable-auto-tool-choice
    securityContext:
      capabilities:
        add: [SYS_ADMIN]
    volumeMounts:
    - {name: model, mountPath: /weights}
    - {name: key, mountPath: /inputs/private-file, readOnly: true}
    env:
    - {name: LANGSMITH_TRACING, value: "true"}
    - {name: LANGSMITH_ENDPOINT, value: "http://private-endpoint.invalid"}
  - name: metrics
    image: example.invalid/metrics:1
    volumeMounts:
    - {name: model, mountPath: /unused}
`

func TestManifestReviewArtifact(t *testing.T) {
	ids := reviewIDs(t, aiProject)
	for _, id := range []string{"runner/volume-pin", "metrics/volume-pin", "runner/model-volume", "runner/tool-isolation", "runner/media-credential", "runner/trace-content", "runner/trace-transport", "runner/tool-credentials"} {
		if !ids[id] {
			t.Errorf("missing %s", id)
		}
	}
	for _, id := range []string{"runner/model-storage", "runner/secret-storage", "runner/model-writer", "runner/model-revision", "metrics/model-volume", "metrics/trace-transport", "metrics/tool-credentials"} {
		if ids[id] {
			t.Errorf("unjustified %s", id)
		}
	}
	// Replacing a pinned serving container cannot fix an independently
	// selected model. A reviewed volume digest is a separate change.
	change, err := kube.PreviewChange([]byte(aiProject), "runner", "sha256:"+strings.Repeat("b", 64), false)
	if err != nil {
		t.Fatal(err)
	}
	candidate, err := kube.RenderCandidate([]byte(aiProject), change)
	if err != nil || !reviewIDs(t, string(candidate))["runner/model-volume"] {
		t.Fatal("image proposal lost model evidence")
	}
	for _, tc := range []struct {
		ref  string
		warn bool
	}{
		{"example.invalid/private-repository@sha256:" + strings.Repeat("d", 64), false},
		{"example.invalid/private-repository@sha256:" + strings.Repeat("0", 64), true},
		{"invalid repository@sha256:" + strings.Repeat("d", 64), true},
		{"example.invalid/private-repository:1", true},
	} {
		ids := reviewIDs(t, strings.Replace(aiProject, "example.invalid/private-repository:latest", tc.ref, 1))
		if ids["runner/model-volume"] != tc.warn || ids["metrics/volume-pin"] != tc.warn || !ids["runner/model-trust"] {
			t.Error("incorrect artifact pin or trust conclusion")
		}
	}
}

func TestManifestReviewScope(t *testing.T) {
	for _, tc := range []struct {
		before, after, id string
		want              bool
	}{
		{"path=/inputs", "path=/input", "media-credential", false},
		{"path=/inputs", "path=/inputs/private-file/x", "media-credential", true},
		{"path=/inputs", "path=$(UNRESOLVED)", "media-credential", false},
		{"path=/inputs", "path=$(UNRESOLVED)", "model-coverage", true},
		{"--model=/weights", "--model=/weights-old", "model-volume", false},
		{"--enable-auto-tool-choice", "--enable-auto-tool-choice=false", "tool-isolation", false},
		{"SYS_ADMIN", "NET_BIND_SERVICE", "tool-isolation", false},
		{"SYS_ADMIN", "ALL", "tool-isolation", true},
		{"http://", "https://", "trace-transport", false},
		{"http://", "https://", "trace-content", true},
		{"LANGSMITH_TRACING", "LANGCHAIN_TRACING_V2", "trace-transport", true},
		{"LANGSMITH_TRACING", "OTHER", "trace-transport", false},
		{"value: \"true\"", "value: \"false\"", "trace-content", false},
		{"value: \"true\"", "valueFrom: {secretKeyRef: {name: private-feature, key: flag}}", "trace-content", false},
	} {
		if reviewIDs(t, strings.Replace(aiProject, tc.before, tc.after, 1))["runner/"+tc.id] != tc.want {
			t.Errorf("incorrect %s for %q", tc.id, tc.after)
		}
	}
}

func TestManifestReviewModelRevision(t *testing.T) {
	pin := strings.Repeat("a", 40)
	other := strings.Repeat("b", 40)
	const project = `apiVersion: v1
kind: Pod
metadata: {name: test}
spec:
  containers:
  - name: serve
    image: example.invalid/application:1
    command: ["vllm", "serve"]
    args: ["private-owner/private-model"`
	for _, tc := range []struct {
		options string
		warn    bool
	}{
		{"", true},
		{", \"--revision\", \"main\"", true},
		{`, "--revision=` + pin + `"`, false},
		{`, "--revision=` + pin + `", "--code-revision=main"`, true},
		{`, "--revision=` + pin + `", "--tokenizer-revision=` + pin + `"`, false},
		{`, "--revision=` + pin + `", "--revision=other"`, true},
		{`, "--revision=` + pin + `", "--code-revision=` + other + `"`, false},
		{`, "--revision=` + pin + `", "--tokenizer=private-tokenizer/sample", "--tokenizer-revision=` + other + `"`, false},
		{`, "--revision=` + pin + `", "--tokenizer=private-tokenizer/sample"`, true},
		{`, "--revision=` + pin + `", "--revision=` + other + `"`, true},
	} {
		if reviewIDs(t, project+tc.options+"]\n")["serve/model-revision"] != tc.warn {
			t.Error("wrong source state")
		}
	}
	ordinary := strings.Replace(project, `command: ["vllm", "serve"]`, `command: ["serve"]`, 1)
	if reviewIDs(t, ordinary+`, "--revision=main"]`)["serve/model-revision"] {
		t.Fatal("unrelated application revision")
	}
}

func TestModelEvidenceRemediation(t *testing.T) {
	hash := strings.Repeat("a", 64)
	for _, tc := range []struct {
		sig, format, state, action string
		measured                   bool
	}{
		{"", "safetensors", "missing", "Capture", false},
		{"invalid", "onnx", "review", "Isolate", false},
		{"unsigned", "pickle", "review", "unsigned", false},
		{"verified", "safetensors", "reported", "verify-model", false},
		{"verified", "PyTorch_Pickle", "review", "Recheck the producer", true},
	} {
		m := ModelEvidence{Name: "weights", Digest: hash, Provenance: hash, Signature: tc.sig, Format: tc.format}
		if tc.measured {
			m.Measurement = &ModelMeasurement{SPKI: hash, Envelope: hash, Builder: hash, Bytes: 5}
		}
		a := assessment{workload: workload{Kind: "ai_inference"}}
		if !a.ai(&AIEvidence{Models: []ModelEvidence{m}}) {
			t.Fatal("invalid inventory")
		}
		check := a.checks[len(a.checks)-1]
		if check.Status != tc.state || !strings.Contains(check.Action, tc.action) || !strings.Contains(check.Action, "LLM03:2025") || strings.Contains(check.Action, "data-only") != strings.Contains(strings.ToLower(tc.format), "pickle") {
			t.Errorf("wrong remedy for %s %s", tc.sig, tc.format)
		}
	}
}

func TestInferenceAccessEvidence(t *testing.T) {
	on, off := true, false
	for _, tc := range []struct {
		public, auth *bool
		status       string
		combined     bool
	}{
		{&on, &off, "review", true}, {&off, &off, "review", false}, {nil, &off, "review", false},
		{&on, &on, "reported", false}, {&on, nil, "missing", false},
	} {
		a := assessment{workload: workload{Kind: "ai_inference"}}
		if !a.ai(&AIEvidence{Public: tc.public, Authentication: tc.auth}) {
			t.Fatal("invalid inference input")
		}
		var authentication Check
		for _, check := range a.checks {
			if check.Topic == "Inference authentication" {
				authentication = check
			}
		}
		if authentication.Status != tc.status || strings.Contains(authentication.Action, "If no gateway") != tc.combined {
			t.Fatalf("misstated authentication evidence %v", authentication)
		}
	}
}
