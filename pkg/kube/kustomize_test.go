package kube

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

// Exercise only this local fixture with the reviewed tool in the dependency
// check. Never run Kustomize over a customer directory or plugin.
func TestKustomizeReviewRoundTrip(t *testing.T) {
	if os.Getenv("KRINO_TEST_KUSTOMIZE") != "1" {
		t.Skip("requires the pinned Kustomize in the dependency check")
	}
	render := func(raw []byte, ops []PatchOperation, shouldPass bool) []byte {
		t.Helper()
		dir := t.TempDir()
		patch, err := json.Marshal(ops)
		if err != nil {
			t.Fatal(err)
		}
		const config = `apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization
resources:
- deployment.yaml
patches:
- path: changes.json
  target:
    group: apps
    version: v1
    kind: Deployment
    namespace: team
    name: web
`
		for path, data := range map[string][]byte{"deployment.yaml": raw, "changes.json": patch, "kustomization.yaml": []byte(config)} {
			if err := os.WriteFile(filepath.Join(dir, path), data, 0600); err != nil {
				t.Fatal(err)
			}
		}
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, "kustomize", "build", ".")
		cmd.Dir = dir
		cmd.Env = []string{"HOME=" + dir}
		out, err := cmd.CombinedOutput()
		if (err == nil) != shouldPass || ctx.Err() != nil || (!shouldPass && !strings.Contains(string(out), "test failed")) {
			t.Fatalf("Kustomize output %s error %v", out, err)
		}
		return out
	}
	equal := func(a, b []byte) {
		t.Helper()
		want, e1 := Manifest(a)
		got, e2 := Manifest(b)
		if e1 != nil || e2 != nil || !reflect.DeepEqual(want, got) {
			t.Fatalf("unexpected render %s %v %v", b, e1, e2)
		}
	}
	for _, target := range []string{"web", "help"} {
		input := []byte(webTemplate)
		r, err := PreviewChange(input, target, nextDigest, true)
		if err != nil {
			t.Fatal(err)
		}
		candidate, err := RenderCandidate(input, r)
		if err != nil {
			t.Fatal(err)
		}
		reviewed := render(input, r.Patch, true)
		equal(candidate, reviewed)
		equal(input, render(reviewed, r.RollbackPatch, true))
		render(reviewed, r.Patch, false)
		render(input, r.RollbackPatch, false)
	}
}
