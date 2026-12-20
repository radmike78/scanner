package report

import (
	"crypto/sha256"
	"encoding/json/v2"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/radmike78/scanner/pkg/kube"
)

const inferenceDeployment = `apiVersion: apps/v1
kind: Deployment
metadata:
  name: inference
  namespace: review
spec:
  template:
    spec:
      hostNetwork: true
      securityContext:
        runAsUser: 0
        seccompProfile:
          type: Unconfined
        appArmorProfile:
          type: Unconfined
      containers:
      - name: server
        image: example.invalid/vllm/vllm-openai:stable
        resources:
          limits: {nvidia.com/gpu: 1}
        args:
        - --host=0.0.0.0
        - --model
        - path-private/sample.pkl
        - --enable-log-requests
        - --trust-remote-code
        - --enable-auto-tool-choice
        securityContext:
          privileged: true
          capabilities:
            add: [SYS_ADMIN]
        volumeMounts:
        - {name: data, mountPath: /models}
        - {name: api, mountPath: /keys}
        env:
        - {name: WEBUI_AUTH, value: "false"}
        - {name: FLASK_DEBUG, value: "true"}
        - {name: NODE_TLS_REJECT_UNAUTHORIZED, value: "0"}
        - {name: API_TOKEN, value: redacted-private}
      initContainers:
      - name: prepare
        image: example.invalid/prepare:1
        volumeMounts:
        - {name: external, mountPath: /prepare}
      volumes:
      - {name: external, hostPath: {path: /private}}
      - {name: data, emptyDir: {}}
      - {name: api, projected: {sources: [{secret: {name: key-private}}]}}
`

func TestManifestReview(t *testing.T) {
	src := []byte(inferenceDeployment)
	r, err := ReviewWorkload(src)
	if err != nil {
		t.Fatal(err)
	}
	if !r.AI || r.Containers != 2 || r.Kind != "Deployment" || r.Name != "inference" || r.Namespace != "review" || r.SHA256 != fmt.Sprintf("%x", sha256.Sum256(src)) {
		t.Fatal("missing context")
	}
	seen := map[string]bool{}
	previous := ""
	for _, f := range r.Findings {
		key := f.Scope + "/" + f.ID
		if seen[key] || f.Title == "" || f.Why == "" || f.Action == "" || f.Verify == "" || f.Reference == "" || !slices.Contains([]string{"high", "review"}, f.Priority) || f.Priority < previous {
			t.Fatalf("incomplete or duplicate %s", key)
		}
		seen[key] = true
		previous = f.Priority
	}
	for _, id := range []string{"Workload/host-namespace", "Workload/token", "server/loader", "server/serialization", "server/requests", "server/listener", "server/tools", "server/literal", "server/auth", "server/debug", "server/tls", "server/model-storage", "server/secret-storage", "server/privileged", "server/capabilities", "server/uid-zero", "server/seccomp", "server/apparmor", "server/accelerator", "prepare/host-path", "prepare/uid-zero"} {
		if !seen[id] {
			t.Errorf("missing %s", id)
		}
	}
	if seen["server/host-path"] || seen["prepare/loader"] {
		t.Fatal("mixed container scopes")
	}
	encoded, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	for _, private := range []string{"-private", "/private", "example.invalid", "SYS_ADMIN", "API_TOKEN", "0.0.0.0"} {
		if strings.Contains(string(encoded), private) {
			t.Fatal("untrusted data in response")
		}
	}
}

func TestManifestReviewInheritance(t *testing.T) {
	s := `{"apiVersion":"v1","kind":"Pod","metadata":{"name":"vllm"},"spec":{
        "automountServiceAccountToken":false,
        "securityContext":{"runAsNonRoot":true,"runAsUser":0,"seccompProfile":{"type":"RuntimeDefault"}},
        "containers":[{"name":"vllm","image":"example.invalid/nonai@sha256:` + strings.Repeat("a", 64) + `",
            "resources":{"limits":{"cpu":1,"memory":"1Gi"}},
            "securityContext":{"runAsUser":1001,"allowPrivilegeEscalation":false,"readOnlyRootFilesystem":true,"capabilities":{"add":["NET_BIND_SERVICE"],"drop":["ALL"]}},
            "env":[{"name":"API_KEY","valueFrom":{"secretKeyRef":{"name":"key","key":"value"}}}]}]}}`
	r, err := ReviewWorkload([]byte(s))
	if err != nil || r.AI || len(r.Findings) != 0 {
		t.Fatalf("unjustified findings %+v %v", r, err)
	}
	altered := strings.Replace(s, `"containers"`, `"ephemeralContainers":[{"image":"example.invalid/qdrant","name":"probe"}],"containers"`, 1)
	r, err = ReviewWorkload([]byte(altered))
	if err != nil || !r.AI || !slices.ContainsFunc(r.Findings, func(f ManifestFinding) bool { return f.Scope == "probe" && f.ID == "vector" }) {
		t.Fatal("missed ephemeral container")
	}
	for _, f := range r.Findings {
		if f.ID == "limits" {
			t.Error("ephemeral containers cannot specify limits")
		}
	}
}

func TestManifestReviewRefusals(t *testing.T) {
	for _, s := range []string{"", "kind: Secret", inferenceDeployment + "---\nkind: Pod", strings.Replace(inferenceDeployment, "hostNetwork: true", "hostNetwork: private", 1), strings.Replace(inferenceDeployment, "prepare\n", "server\n", 1), strings.Replace(inferenceDeployment, "namespace: review", "namespace: bad/private", 1), strings.Replace(inferenceDeployment, "hostNetwork: true", "os: {name: windows}", 1), strings.Repeat("x", 1<<20)} {
		if r, err := ReviewWorkload([]byte(s)); r != nil || err != invalidManifest || strings.Contains(err.Error(), "private") {
			t.Fatal("unexpected acceptance or disclosure")
		}
	}
}

func TestManifestReviewChange(t *testing.T) {
	src := []byte(`apiVersion: v1
kind: Pod
metadata:
  namespace: example
  name: inference
spec:
  automountServiceAccountToken: false
  containers:
  - name: server
    image: example.invalid/ai/vllm-openai@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
    args: ["--host=0.0.0.0", "--trust-remote-code"]
    resources:
      limits:
        memory: 4Gi
        cpu: 2
`)
	before, err := ReviewWorkload(src)
	if err != nil {
		t.Fatal(err)
	}
	change, err := kube.PreviewChange(src, "server", "", true)
	if err != nil {
		t.Fatal(err)
	}
	candidate, err := kube.RenderCandidate(src, change)
	if err != nil {
		t.Fatal(err)
	}
	after, err := ReviewWorkload(candidate)
	if err != nil {
		t.Fatal(err)
	}
	if before.SHA256 != change.SourceSHA256 || after.SHA256 != change.CandidateSHA256 || before.SHA256 == after.SHA256 {
		t.Fatal("change has no matching evidence")
	}
	has := func(r *ManifestReview, id string) bool {
		return slices.ContainsFunc(r.Findings, func(f ManifestFinding) bool { return f.ID == id })
	}
	for _, id := range []string{"non-root", "escalation", "drop", "filter"} {
		if !has(before, id) || has(after, id) {
			t.Errorf("unexpected change for %s", id)
		}
	}
	for _, id := range []string{"model-trust", "listener", "loader"} {
		if !has(before, id) || !has(after, id) {
			t.Errorf("lost unrelated AI finding %s", id)
		}
	}
}
