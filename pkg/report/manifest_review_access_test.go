package report

import (
	"encoding/json/v2"
	"reflect"
	"strings"
	"testing"
)

// Synthetic configuration, never deployed or dereferenced.
const sharedModel = `apiVersion: apps/v1
kind: StatefulSet
metadata: {name: retrieval, namespace: evaluation}
spec:
  volumeClaimTemplates:
  - metadata: {name: data}
  template:
    spec:
      automountServiceAccountToken: false
      shareProcessNamespace: true
      volumes:
      - name: scoped
        projected:
          sources:
          - serviceAccountToken: {audience: private-audience, path: token}
      initContainers:
      - name: loader
        image: example.invalid/downloader:1
        volumeMounts:
        - {name: data, mountPath: /tmp/private-loader, subPath: assets}
      containers:
      - name: serve
        image: example.invalid/vllm-openai:1
        args:
        - --model=/mnt/private-weights/model
        - --enable-lora
        - --allowed-local-media-path=/tmp/private-media
        - --enable-auto-tool-choice
        env:
        - {name: VLLM_ALLOW_RUNTIME_LORA_UPDATING, value: "True"}
        - {name: NVIDIA_VISIBLE_DEVICES, value: all}
        ports: [{hostPort: 3000, containerPort: 3000}]
        readinessProbe: {httpGet: {host: private-destination, path: /ready, port: 3000}}
        securityContext: {procMount: Unmasked}
        volumeMounts:
        - {name: data, mountPath: /mnt/private-weights, subPath: assets/model, readOnly: true}
        - {name: scoped, mountPath: /secrets}
      - name: sidecar
        image: example.invalid/demo:1
        envFrom: [{secretRef: {name: private-secret}}]
        lifecycle: {postStart: {httpGet: {host: private-hook, port: 8123}}}
        volumeMounts:
        - {name: data, mountPath: /scratch, subPath: scratch, mountPropagation: Bidirectional}
`

func reviewIDs(t *testing.T, src string) map[string]bool {
	t.Helper()
	r, err := ReviewWorkload([]byte(src))
	if err != nil {
		t.Fatal(err)
	}
	next, err := ReviewWorkload([]byte(src))
	if err != nil || !reflect.DeepEqual(r, next) {
		t.Fatal("unstable declaration review")
	}
	result := map[string]bool{}
	for _, f := range r.Findings {
		id := f.Scope + "/" + f.ID
		if result[id] || f.Title == "" || f.Action == "" || f.Why == "" || f.Verify == "" || f.Reference == "" {
			t.Fatalf("duplicate or incomplete finding %s", id)
		}
		result[id] = true
	}
	encoded, err := json.Marshal(r)
	if err != nil || strings.Contains(string(encoded), "private-") {
		t.Fatal("unsafe projection")
	}
	return result
}

func TestManifestReviewSharedStorage(t *testing.T) {
	ids := reviewIDs(t, sharedModel)
	for _, id := range []string{"Workload/shared-processes", "serve/projected-token", "serve/probe-host", "serve/host-port", "serve/proc-mount", "serve/tool-credentials", "serve/model-writer", "serve/local-media", "serve/adapter-updates", "serve/gpu-visibility", "sidecar/secret-env-all", "sidecar/propagation", "sidecar/probe-host"} {
		if !ids[id] {
			t.Errorf("missing %s", id)
		}
	}
	for _, id := range []string{"Workload/token", "serve/model-storage", "serve/secret-env-all", "serve/secret-storage", "loader/model-writer", "sidecar/tool-credentials", "loader/host-port", "sidecar/gpu-visibility"} {
		if ids[id] {
			t.Errorf("wrong scope %s", id)
		}
	}
	for _, tc := range []struct {
		old, new         string
		writer, writable bool
	}{
		{"subPath: assets}", "subPath: assets/model/parts}", true, false},
		{"subPath: assets}", "subPath: assets/model-old}", false, false},
		{"subPath: assets}", "subPathExpr: dynamic}", false, false},
		{"subPath: assets}", "subPath: assets, readOnly: true}", false, false},
		{"mountPath: /mnt/private-weights", "mountPath: /mnt/private-weight", false, false},
		{"readOnly: true", "readOnly: false", true, true},
		{"--model=/mnt/private-weights", "--model=/mnt/private-weights-two", false, false},
	} {
		ids := reviewIDs(t, strings.Replace(sharedModel, tc.old, tc.new, 1))
		if ids["serve/model-writer"] != tc.writer || ids["serve/model-storage"] != tc.writable {
			t.Errorf("wrong storage overlap for %q", tc.new)
		}
	}
}

func TestManifestReviewDeclaredRights(t *testing.T) {
	for _, tc := range []struct{ old, new, id string }{
		{"hostPort: 3000", "hostPort: 0", "host-port"},
		{"host: private-destination", "host: \"\"", "probe-host"},
		{"procMount: Unmasked", "procMount: Default", "proc-mount"},
		{"--allowed-local-media-path=/tmp/private-media", "--allowed-local-media-path=", "local-media"},
		{"--enable-lora", "--enable-lora=false", "adapter-updates"},
		{"value: \"True\"", "value: \"false\"", "adapter-updates"},
		{"value: all", "value: none", "gpu-visibility"},
		{"--enable-auto-tool-choice", "--enable-auto-tool-choice=false", "tool-credentials"},
		{"{name: scoped, mountPath: /secrets}", "{name: data, mountPath: /cache}", "tool-credentials"},
	} {
		ids := reviewIDs(t, strings.Replace(sharedModel, tc.old, tc.new, 1))
		if ids["serve/"+tc.id] {
			t.Errorf("unjustified %s", tc.id)
		}
	}
	src := strings.Replace(sharedModel, "{name: scoped, mountPath: /secrets}", "{name: data, mountPath: /cache}", 1)
	src = strings.Replace(src, "- {name: NVIDIA_VISIBLE_DEVICES, value: all}", "- {name: TOKEN, valueFrom: {secretKeyRef: {name: private-secret, key: redacted}}}", 1)
	ids := reviewIDs(t, src)
	if !ids["serve/tool-credentials"] || ids["serve/literal"] {
		t.Fatal("wrong reference-only credential semantics")
	}
}

func TestManifestReviewModelMountSelection(t *testing.T) {
	const mount = "        - {name: data, mountPath: /mnt/private-weights, subPath: assets/model, readOnly: true}"
	nested := strings.Replace(sharedModel, mount, mount+"\n        - {name: data, mountPath: /mnt}", 1)
	ids := reviewIDs(t, nested)
	if ids["serve/model-storage"] || !ids["serve/model-writer"] {
		t.Error("writable parent masked the model volume")
	}
	dynamic := strings.Replace(sharedModel, "subPath: assets}", "subPathExpr: dynamic}", 1)
	ids = reviewIDs(t, dynamic)
	if !ids["serve/model-coverage"] || ids["serve/model-writer"] {
		t.Error("dynamic mount uncertainty lost")
	}
	// A CSI read-only declaration overrides write intent on a volume mount.
	mountOnly := `apiVersion: v1
kind: Pod
metadata: {name: serving}
spec:
  containers:
  - name: main
    image: example.invalid/ollama:1
    volumeMounts:
    - {name: storage, mountPath: /models}
  volumes:
  - name: storage
    csi:
      driver: example.invalid
      readOnly: true
`
	if reviewIDs(t, mountOnly)["main/model-storage"] || !reviewIDs(t, strings.Replace(mountOnly, "true", "false", 1))["main/model-storage"] {
		t.Error("CSI read-only constraint lost")
	}
}
