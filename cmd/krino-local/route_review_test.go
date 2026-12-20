package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestSignedRouteAccess(t *testing.T) {
	pub, key, e := ed25519.GenerateKey(nil)
	if e != nil {
		t.Fatal(e)
	}
	der, e := x509.MarshalPKIXPublicKey(pub)
	if e != nil {
		t.Fatal(e)
	}
	now := time.Now().UTC()
	revision := strings.Repeat("c", 64)
	encode := func(v any) []byte {
		raw, e := json.Marshal(v)
		if e != nil {
			t.Fatal(e)
		}
		return raw
	}
	hash := func(v []byte) string { return fmt.Sprintf("%x", sha256.Sum256(v)) }
	plan := encode(map[string]any{"schema": "krino.routes/v1", "application": "billing", "revision_sha256": revision, "basis": "synthetic", "observer_pem": string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})), "issued": now.Add(-time.Minute), "expires": now.Add(time.Hour),
		"cases": []any{map[string]any{"id": "denied", "route": "orders", "control": "role", "expected_status": 403}}})
	run := encode(map[string]any{"schema": "krino.route-results/v1", "plan_sha256": hash(plan), "revision_sha256": revision, "results": []any{map[string]any{"id": "denied", "started": now.Add(-time.Millisecond), "finished": now, "status": 200}}})
	p := projectRequest{Kind: "routes", Authorized: true, TrialPin: hash(plan), Files: map[string][]byte{"plan.json": plan, "observations.json": run, "signature.txt": []byte(base64.StdEncoding.EncodeToString(ed25519.Sign(key, run)))}, Hashes: map[string]string{}}
	for name, b := range p.Files {
		p.Hashes[name] = hash(b)
	}
	w := projectCall(t, p, "analyst")
	if w.Code != 200 || !strings.Contains(w.Body.String(), "mismatch") || strings.Contains(w.Body.String(), "PUBLIC KEY") || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal(w.Code, w.Body.String())
	}
	if projectCall(t, p, "approver").Code != 403 {
		t.Fatal("cross-role review")
	}
	p.Authorized = false
	if projectCall(t, p, "analyst").Code != 400 {
		t.Fatal("missing authorization")
	}
	p.Authorized = true
	p.Kind = "trial"
	if projectCall(t, p, "analyst").Code != 422 {
		t.Fatal("cross-purpose")
	}
	p.Kind = "routes"
	p.TrialPin = revision
	if projectCall(t, p, "analyst").Code != 422 {
		t.Fatal("wrong plan")
	}
}
