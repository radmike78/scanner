package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestManifestOwnerRoute(t *testing.T) {
	const old = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	raw := "apiVersion: v1\nkind: Pod\nmetadata: {name: api, namespace: lab}\nspec:\n  containers:\n  - name: app\n    image: registry.example/team/web@" + old + "\n"
	p := testSource("kubernetes", "workload.yaml", raw, "unused")
	p.Targets = nil
	p.Digest = "sha256:" + strings.Repeat("b", 64)
	p.Container = "app"
	add := func(name, doc string) {
		p.Files[name] = []byte(doc)
		p.Hashes[name] = fmt.Sprintf("%x", sha256.Sum256([]byte(doc)))
	}
	add("values.yaml", "image: registry.example/team/web@"+old+"\nother: withheld\n")
	add("candidate.rendered.yaml", strings.Replace(raw, old, p.Digest, 1))
	add("recovered.rendered.yaml", raw)
	w := projectCall(t, p, "analyst")
	var output manifestComparison
	if w.Code != 200 || strings.Contains(w.Body.String(), "withheld") || json.Unmarshal(w.Body.Bytes(), &output) != nil || output.Owner == nil || output.Owner.RecoveryRender == "" || output.Owner.Proposal != output.Change.ProposalSHA256 || output.Owner.Edit.Source != p.Hashes["values.yaml"] {
		t.Fatal(w.Code)
	}
	if projectCall(t, p, "approver").Code != 403 {
		t.Fatal("role bypass")
	}
	p.Authorized = false
	if projectCall(t, p, "analyst").Code != 400 {
		t.Fatal("authorization bypass")
	}
	p.Authorized = true
	add("candidate.rendered.yaml", raw)
	w = projectCall(t, p, "analyst")
	if w.Code != 422 || strings.Contains(w.Body.String(), "withheld") {
		t.Fatal(w.Code)
	}
	p.Files["values.yaml"][0] = 'x'
	if projectCall(t, p, "analyst").Code != 400 {
		t.Fatal("unbound source")
	}
}
