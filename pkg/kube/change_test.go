package kube

import (
	"bytes"
	"encoding/json"
	v2 "encoding/json/v2"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

const firstImage = "registry.example/team/web@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
const nextDigest = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

const webTemplate = `apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
  namespace: team
spec:
  selector:
    matchLabels: {app: web}
  template:
    metadata:
      labels: {app: web}
    spec:
      containers:
      - name: web
        image: ` + firstImage + `
        env:
        - {name: TEST, value: withheld}
        securityContext:
          runAsUser: 10001
          privileged: true
          readOnlyRootFilesystem: true
          capabilities: {add: [NET_ADMIN]}
          seccompProfile: {type: Unconfined}
      - name: help
        image: ` + firstImage + "\n"

func TestChangeReview(t *testing.T) {
	manifest := []byte(webTemplate)
	review, err := PreviewChange(manifest, "web", nextDigest, true)
	if err != nil {
		t.Fatal(err)
	}
	b, err := v2.Marshal(review)
	if err != nil || bytes.Contains(b, []byte("withheld")) || !bytes.Contains(b, []byte(`"value":false`)) {
		t.Fatalf("unsafe or missing operation %s %v", b, err)
	}
	var received ChangeReview
	if err = json.Unmarshal(b, &received); err != nil {
		t.Fatal(err)
	}
	candidate, err := RenderCandidate(manifest, received)
	if err != nil {
		t.Fatal(err)
	}
	if checksum(manifest) != received.SourceSHA256 || checksum(candidate) != received.CandidateSHA256 || received.Workload != "Deployment/team/web" || len(received.Changes) != 6 {
		t.Fatalf("incorrect bindings %+v", received)
	}
	m, err := Manifest(candidate)
	if err != nil {
		t.Fatal(err)
	}
	spec, err := PodTemplate(m)
	if err != nil {
		t.Fatal(err)
	}
	first, _, err := selectContainer(m, spec, "web")
	if err != nil {
		t.Fatal(err)
	}
	expected := map[string]any{
		"runAsUser": json.Number("10001"), "privileged": false, "readOnlyRootFilesystem": true,
		"runAsNonRoot": true, "allowPrivilegeEscalation": false,
		"capabilities":   map[string]any{"drop": []any{"ALL"}},
		"seccompProfile": map[string]any{"type": "RuntimeDefault"},
	}
	sidecar, _, err := selectContainer(m, spec, "help")
	if err != nil || sidecar["image"] != firstImage || sidecar["securityContext"] != nil || !reflect.DeepEqual(expected, first["securityContext"]) || first["image"] != "registry.example/team/web@"+nextDigest || !bytes.Contains(candidate, []byte("withheld")) {
		t.Fatalf("unexpected mutation %v", m)
	}
	if _, err := PreviewChange(candidate, "web", nextDigest, true); err == nil {
		t.Error("proposed a no-op")
	}
	if _, err := RenderCandidate(append(manifest, '\n'), received); err == nil {
		t.Error("accepted different source bytes")
	}
	for _, tamper := range []func(*ChangeReview){
		func(r *ChangeReview) { r.RollbackPatch[0].Value = "Service" },
		func(r *ChangeReview) { r.Patch[1].Op = "remove" },
		func(r *ChangeReview) { r.Container = "help" },
		func(r *ChangeReview) { r.ProposalSHA256 = review.SourceSHA256 },
	} {
		var modified ChangeReview
		if err := json.Unmarshal(b, &modified); err != nil {
			t.Fatal(err)
		}
		tamper(&modified)
		if _, err = RenderCandidate(manifest, modified); err == nil {
			t.Fatal("accepted a substituted proposal")
		}
	}
}

func TestTemplatePathsAndInit(t *testing.T) {
	for _, x := range []struct{ kind, version, prefix string }{
		{"Pod", "v1", "/spec"},
		{"Deployment", "apps/v1", "/spec/template/spec"},
		{"StatefulSet", "apps/v1", "/spec/template/spec"},
		{"DaemonSet", "apps/v1", "/spec/template/spec"},
		{"ReplicaSet", "apps/v1", "/spec/template/spec"},
		{"Job", "batch/v1", "/spec/template/spec"},
		{"CronJob", "batch/v1", "/spec/jobTemplate/spec/template/spec"},
	} {
		t.Run(x.kind, func(t *testing.T) {
			input := map[string]any{"apiVersion": x.version, "kind": x.kind, "metadata": map[string]string{"name": "web", "namespace": "apps"}}
			spec := input
			for path := range strings.SplitSeq(x.prefix[1:], "/") {
				next := map[string]any{}
				spec[path] = next
				spec = next
			}
			spec["securityContext"] = map[string]any{"seccompProfile": map[string]any{"type": "Localhost", "localhostProfile": "profiles/web.json"}}
			spec["containers"] = []any{map[string]string{"name": "main", "image": firstImage}}
			spec["initContainers"] = []any{map[string]string{"name": "init", "image": firstImage}}
			raw, err := json.Marshal(input)
			if err != nil {
				t.Fatal(err)
			}
			r, err := PreviewChange(raw, "init", "", true)
			if err != nil {
				t.Fatal(err)
			}
			reverse := r.RollbackPatch[len(r.RollbackPatch)-1]
			if reverse.Op != "remove" || reverse.Path != x.prefix+"/initContainers/0/securityContext" {
				t.Fatalf("wrong reverse operation %+v", reverse)
			}
			candidate, err := RenderCandidate(raw, r)
			if err != nil || bytes.Contains(candidate, []byte("RuntimeDefault")) || !bytes.Contains(candidate, []byte("profiles/web.json")) {
				t.Fatal("lost custom profile", err)
			}
		})
	}
}

func TestUnsafeOrAmbiguousChange(t *testing.T) {
	for i, pair := range [][2]string{
		{"kind: Deployment", "kind: Deployment\nkind: Pod"},
		{"apps/v1", "extensions/v1beta1"},
		{"namespace: team", "namespace: ''"},
		{"runAsUser: 10001", "runAsUser: 0"},
		{"containers:", "os: {name: windows}\n      containers:"},
		{"name: help", "name: web"},
		{"privileged: true", "privileged: 'false'"},
		{"NET_ADMIN", "withheld"},
		{firstImage, "registry.example/team/web:latest"},
		{firstImage, "registry.example/team/web:tag@" + nextDigest},
		{firstImage, "user:withheld@registry.example/team/web@" + nextDigest},
		{firstImage, "registry.example/team/../web@" + nextDigest},
		{"value: withheld", "value: &token withheld"},
		{"value: withheld", "true: withheld"},
		{"value: withheld", "value: ["},
	} {
		input := strings.Replace(webTemplate, pair[0], pair[1], 1)
		if _, err := PreviewChange([]byte(input), "web", nextDigest, true); err == nil || strings.Contains(err.Error(), "withheld") {
			t.Errorf("case %d: %v", i, err)
		}
	}
	for _, input := range []string{
		webTemplate + "---\n" + webTemplate,
		strings.Repeat(" ", 256<<10) + webTemplate,
		fmt.Sprintf(`{"kind":"Pod","kind":"Pod","apiVersion":"v1","spec":{"containers":[{"name":"main","image":%q}]}}`, firstImage),
	} {
		if _, err := Manifest([]byte(input)); err == nil {
			t.Error("accepted an ambiguous manifest")
		}
	}
	for _, target := range []string{"", nextDigest + "/other", "tag", "sha256:aa"} {
		if _, err := PreviewChange([]byte(webTemplate), "web", target, false); err == nil {
			t.Error("invalid digest accepted")
		}
	}
	if _, err := PreviewChange([]byte(webTemplate), "missing", nextDigest, false); err == nil {
		t.Error("missing target accepted")
	}
}
