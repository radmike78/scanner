package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/radmike78/scanner/pkg/kube"
)

func TestPolicyEditAccess(t *testing.T) {
	raw := `{"apiVersion":"v1","kind":"Pod","metadata":{"name":"app","namespace":"test","labels":{"app":"api"}},"spec":{"containers":[{"name":"web","image":"web:1"}]}}`
	policy := `{"apiVersion":"networking.k8s.io/v1","kind":"NetworkPolicy","metadata":{"name":"traffic","namespace":"test","annotations":{"example":"withheld"}},"spec":{"podSelector":{"matchLabels":{"app":"api"}},"policyTypes":["Ingress"],"ingress":[{}]}}`
	p := testSource("kube-policy-ingress", "workload.yaml", raw, "unused")
	p.Targets = nil
	p.Files["policy.json"] = []byte(policy)
	p.Hashes["policy.json"] = fmt.Sprintf("%x", sha256.Sum256([]byte(policy)))
	w := projectCall(t, p, "analyst")
	var x kube.PolicyEdit
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &x) != nil || x.Before != 1 || x.After != 0 || x.Edit.Source != p.Hashes["policy.json"] || strings.Contains(w.Body.String(), "withheld") {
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
	p.Kind = "kube-policy-egress"
	if projectCall(t, p, "analyst").Code != 422 {
		t.Fatal("direction mismatch")
	}
	p.Files["policy.json"][0] = ' '
	if projectCall(t, p, "analyst").Code != 400 {
		t.Fatal("source substitution")
	}
}
