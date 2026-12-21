package main

import (
	"crypto/sha256"
	"fmt"
	"strings"
	"testing"
)

func TestAccountReviewAccess(t *testing.T) {
	raw := `{"apiVersion":"v1","kind":"Pod","metadata":{"name":"api","namespace":"lab"},"spec":{"containers":[{"name":"web","image":"app:v1"}]}}`
	account := `{"apiVersion":"v1","kind":"ServiceAccount","metadata":{"name":"default","namespace":"lab","annotations":{"note":"withheld"}},"automountServiceAccountToken":false}`
	p := testSource("kube-policy-grants", "workload.yaml", raw, "unused")
	p.Targets = nil
	p.Files["context-0.yaml"] = []byte(account)
	p.Hashes["context-0.yaml"] = fmt.Sprintf("%x", sha256.Sum256([]byte(account)))
	w := projectCall(t, p, "analyst")
	if w.Code != 200 || !strings.Contains(w.Body.String(), "lab/default") || strings.Contains(w.Body.String(), "withheld") {
		t.Fatal(w.Code, w.Body)
	}
	if projectCall(t, p, "approver").Code != 403 {
		t.Fatal("role bypass")
	}
	p.Authorized = false
	if projectCall(t, p, "analyst").Code != 400 {
		t.Fatal("consent bypass")
	}
	p.Authorized = true
	p.Files["context-0.yaml"] = []byte(account + " ")
	if projectCall(t, p, "analyst").Code != 400 {
		t.Fatal("digest bypass")
	}
}
