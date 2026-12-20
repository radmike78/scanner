package main

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json/v2"
	"strings"
	"testing"
	"time"

	"github.com/radmike78/scanner/pkg/kube"
)

func TestSignedReceiptBoundToPreview(t *testing.T) {
	const original = `{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"namespace":"krino-trial-local","name":"web","uid":"cfe84741-6881-4686-9519-26b3f1dbd16a","resourceVersion":"100","generation":1,"labels":{"krino.dev/disposable":"true"}},"spec":{"replicas":1,"selector":{"matchLabels":{"app":"trial"}},"template":{"metadata":{"labels":{"app":"trial"}},"spec":{"automountServiceAccountToken":false,"containers":[{"name":"web","image":"registry.example/team/web@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","securityContext":{"runAsNonRoot":true,"privileged":false,"allowPrivilegeEscalation":false,"capabilities":{"drop":["ALL"]},"seccompProfile":{"type":"RuntimeDefault"}},"resources":{"limits":{"cpu":"250m","memory":"128Mi"}},"readinessProbe":{"httpGet":{"path":"/ready","port":8080}},"livenessProbe":{"httpGet":{"path":"/live","port":8080}}}]}}},"status":{"observedGeneration":1,"replicas":1,"readyReplicas":1,"updatedReplicas":1,"availableReplicas":1,"conditions":[{"type":"Available","status":"True"},{"type":"Progressing","status":"True","reason":"NewReplicaSetAvailable"}]}}`
	p := testSource("kubernetes", "deployment.json", original, "unused")
	p.Targets = nil
	p.Container = "web"
	p.Harden = true
	p.Digest = "sha256:" + strings.Repeat("b", 64)
	v, err := kube.PreviewChange([]byte(original), p.Container, p.Digest, true)
	if err != nil {
		t.Fatal(err)
	}
	key, signer, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	p.Recorder = hex.EncodeToString(key)
	now := time.Now().UTC()
	r := kube.RolloutResult{Tenant: "local", Workload: v.Workload, Container: v.Container, SourceSHA256: v.SourceSHA256, CandidateSHA256: v.CandidateSHA256, ProposalSHA256: v.ProposalSHA256, DecisionSHA256: strings.Repeat("c", 64), State: "failed-recovered", Started: now, Finished: now, DryRun: true, Attempted: true, RecoveryDryRun: true, Recovered: true}
	sign := func(r kube.RolloutResult) []byte {
		data, e := json.Marshal(r, json.Deterministic(true))
		if e != nil {
			t.Fatal(e)
		}
		sig := ed25519.Sign(signer, append([]byte("krino/disposable-observation/v1\n"), data...))
		doc, e := json.Marshal(map[string]any{"result": r, "signature": sig})
		if e != nil {
			t.Fatal(e)
		}
		return doc
	}
	p.Receipt = sign(r)
	w := projectCall(t, p, "analyst")
	if w.Code != 200 || !strings.Contains(w.Body.String(), "failed-recovered") {
		t.Fatal(w.Code, w.Body.String())
	}
	if projectCall(t, p, "approver").Code != 403 {
		t.Fatal("wrong role")
	}
	for _, bad := range []func(*kube.RolloutResult){
		func(r *kube.RolloutResult) { r.Tenant = "other"; r.Workload = "Deployment/krino-trial-other/web" },
		func(r *kube.RolloutResult) { r.Container = "sidecar" },
		func(r *kube.RolloutResult) { r.SourceSHA256 = r.DecisionSHA256 },
		func(r *kube.RolloutResult) { r.CandidateSHA256 = r.DecisionSHA256 },
		func(r *kube.RolloutResult) { r.ProposalSHA256 = r.DecisionSHA256 },
	} {
		other := r
		bad(&other)
		p.Receipt = sign(other)
		if w = projectCall(t, p, "analyst"); w.Code != 422 || strings.Contains(w.Body.String(), "failed-recovered") {
			t.Fatal("unbound receipt")
		}
	}
	p.Receipt = sign(r)
	p.Recorder = strings.Repeat("0", 64)
	if projectCall(t, p, "analyst").Code != 422 {
		t.Fatal("wrong signer")
	}
	p.Receipt = make([]byte, 8193)
	if projectCall(t, p, "analyst").Code != 400 {
		t.Fatal("oversized receipt")
	}
}
