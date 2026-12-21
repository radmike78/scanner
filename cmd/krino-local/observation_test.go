package main

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json/v2"
	"encoding/pem"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/radmike78/scanner/pkg/kube"
	"github.com/radmike78/scanner/pkg/report"
)

func TestDeploymentReview(t *testing.T) {
	now := time.Now().UTC()
	scope := report.DeploymentScope{Cluster: "dev", Reader: strings.Repeat("a", 64), Namespace: "billing", Pod: "invoice", UID: "pod-uid", Container: "api", Repository: "reg.example/team/app", Image: strings.Repeat("b", 64)}
	p := projectRequest{Reader: scope.Cluster, ReaderIdentity: scope.Reader}
	trial := report.TrialReview{Runtime: &report.RuntimeComparison{State: "matched"}, Deployment: &scope, Checks: []report.TrialCheck{{}}, Observed: now.Add(-time.Second), Expires: now.Add(time.Minute)}
	d, ok := p.deployment(&trial, now)
	if !ok {
		t.Fatal("current observation rejected")
	}
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	snap := kube.ReaderSnapshot{Scope: kube.ReaderScope{Alias: scope.Cluster, Namespace: scope.Namespace, Identity: scope.Reader, SystemUID: "sys", NamespaceUID: "ns"}, Captured: now}
	snap.Inventory = []byte(`{"apiVersion":"v1","kind":"Pod","metadata":{"name":"invoice","namespace":"billing","uid":"pod-uid"},"spec":{"containers":[{"name":"api","image":"reg.example/team/app:v1"}]},"status":{"phase":"Running","containerStatuses":[{"name":"api","ready":true,"state":{"running":{}},"imageID":"reg.example/team/app@sha256:` + scope.Image + `"}]}}`)
	nonce := kube.FreshQuery("refresh", scope.Cluster, scope.Reader)
	compare := func(s kube.ReaderSnapshot) *workloadComparison {
		t.Helper()
		data, err := json.Marshal(kube.ReaderReply{Query: nonce, Snapshot: &s})
		if err != nil {
			t.Fatal(err)
		}
		record := kube.ReaderRecord{Key: pub, Message: data, Signature: ed25519.Sign(priv, append([]byte("krino/runtime-collector/v1\n"), data...))}
		reply, err := record.Verify(nonce, fmt.Sprintf("%x", sha256.Sum256(pub)))
		if err != nil {
			t.Fatal(err)
		}
		return d.compare(reply.Snapshot, record, now)
	}
	okMatch := compare(snap)
	if okMatch == nil || okMatch.State != "matched" || okMatch.Relay == "" || okMatch.Inventory == "" {
		t.Fatal(okMatch)
	}
	for _, v := range [][3]string{{"pod-uid", "other", "pod replaced"}, {"billing", "outside", ""}, {"invoice", "different", "not found"}, {scope.Image, strings.Repeat("c", 64), "image unconfirmed"}, {`"ready":true`, `"ready":false`, "not ready"}} {
		s := snap
		s.Inventory = []byte(strings.Replace(string(snap.Inventory), v[0], v[1], 1))
		x := compare(s)
		if x == nil && v[2] != "" || x != nil && x.State != v[2] {
			t.Fatal(v, x)
		}
	}
	s := snap
	s.Scope.SystemUID = ""
	if compare(s) != nil {
		t.Fatal("unbound reader")
	}
	s = snap
	s.Captured = now.Add(-3 * time.Second)
	if compare(s) != nil {
		t.Fatal("pre-observation collection")
	}
	d.observer = okMatch.Relay
	if compare(snap) != nil {
		t.Fatal("reader used as observer")
	}
	trial.Observed = now.Add(-6 * time.Minute)
	if _, ok := p.deployment(&trial, now); ok {
		t.Fatal("stale observation")
	}
	trial.Observed = now
	trial.Runtime.State = "missing"
	if _, ok := p.deployment(&trial, now); ok {
		t.Fatal("missing runtime")
	}
	trial.Runtime.State = "matched"
	p.Reader = "elsewhere"
	if _, ok := p.deployment(&trial, now); ok {
		t.Fatal("reader substituted")
	}
}

func TestDeploymentRequiresSignedConsent(t *testing.T) {
	now := time.Now().UTC()
	scope := report.DeploymentScope{Cluster: "east", Reader: strings.Repeat("a", 64), Namespace: "billing", Pod: "invoice", UID: "pod-uid", Container: "api", Repository: "reg.example/team/app", Image: strings.Repeat("b", 64)}
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	rev := strings.Repeat("f", 64)
	policy, err := json.Marshal(map[string]any{
		"schema": "krino.routes/v1", "basis": "lab", "deployment": scope, "revision_sha256": rev, "application": "billing",
		"observer_pem": string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})),
		"issued":       now.Add(-time.Minute), "expires": now.Add(time.Minute),
		"cases": []map[string]any{{"id": "billing", "route": "summary", "control": "normal", "expected_status": 200}},
	})
	if err != nil {
		t.Fatal(err)
	}
	pin := fmt.Sprintf("%x", sha256.Sum256(policy))
	raw, err := report.ObserveDeployedRoutes(t.Context(), policy, pin, rev, map[string]report.RouteTest{
		"billing": func(context.Context) (report.RouteObservation, error) {
			return report.RouteObservation{Status: 200}, nil
		},
	}, scope)
	if err != nil {
		t.Fatal(err)
	}
	p := projectRequest{Authorized: true, Kind: "routes", TrialPin: pin, Hashes: map[string]string{},
		Files: map[string][]byte{"plan.json": policy, "observations.json": raw, "signature.txt": []byte(base64.StdEncoding.EncodeToString(ed25519.Sign(key, raw)))},
	}
	for k, v := range p.Files {
		p.Hashes[k] = fmt.Sprintf("%x", sha256.Sum256(v))
	}
	t.Setenv("KRINO_CLUSTER_PIN", "")
	w := projectCall(t, p, "analyst")
	if w.Code != 200 || strings.Contains(w.Body.String(), `"inventory"`) || !strings.Contains(w.Body.String(), `"deployment"`) {
		t.Fatal("offline comparison", w.Code)
	}
	p.Reader = scope.Cluster
	if projectCall(t, p, "analyst").Code != 400 {
		t.Fatal("partial selection accepted")
	}
	p.ReaderIdentity = strings.Repeat("c", 64)
	if projectCall(t, p, "analyst").Code != 422 {
		t.Fatal("wrong reader dispatched")
	}
	p.ReaderIdentity = scope.Reader
	if projectCall(t, p, "analyst").Code != 503 || projectCall(t, p, "approver").Code != 403 {
		t.Fatal("reader unavailable or wrong role accepted")
	}
	p.Authorized = false
	if projectCall(t, p, "analyst").Code != 400 {
		t.Fatal("missing authorization")
	}
}
