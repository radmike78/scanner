package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/radmike78/scanner/internal/platform"
	"github.com/radmike78/scanner/pkg/report"
)

func TestContextRequiresAuthorizedLink(t *testing.T) {
	now := time.Now()
	id := "01000000-0000-0000-0000-000000000001"
	req := httptest.NewRequest("GET", "/local/linked/"+id+"/"+id+"/assessment.json?tenant=other", nil)
	s := localService{contextRoot: t.TempDir()}
	p := new(report.Portfolio)
	s.interpret(req, p, now)
	if p.ContextNotice != "" || p.Workload != nil {
		t.Fatal("URL conferred authority")
	}
	l := platform.ImageLink{ID: id, Due: now.Add(time.Hour)}
	s.interpret(req.WithContext(withImage(req.Context(), l)), p, now)
	if p.ContextNotice != "Historical mapping. Reassess the current deployment." {
		t.Fatal(p.ContextNotice)
	}
	l.Current = true
	if err := os.WriteFile(s.contextRoot+"/"+id+".current", []byte("tampered"), 0600); err != nil {
		t.Fatal(err)
	}
	s.interpret(req.WithContext(withImage(req.Context(), l)), p, now)
	if p.ContextNotice != "Workload evidence missing, expired or inconsistent. Refresh and revalidate." || p.Workload != nil {
		t.Fatal(p.ContextNotice)
	}
}

// Verify both pins with real, independent disposable keys. Even another
// encoding of the same signed documents needs administrator reapproval.
func TestCurrentContextPins(t *testing.T) {
	dir := t.TempDir() + "/context"
	l := platform.ImageLink{ID: "01000000-0000-0000-0000-000000000001", Registry: "east", Authority: "registry.example", Repository: "payments/api", Snapshot: strings.Repeat("b", 64), Current: true}
	l.Image.Digest = "sha256:" + strings.Repeat("a", 64)
	l.Image.Platform = "linux/amd64"
	key := func() ([]byte, ed25519.PrivateKey, string) {
		pub, k, e := ed25519.GenerateKey(nil)
		if e != nil {
			t.Fatal(e)
		}
		der, e := x509.MarshalPKIXPublicKey(pub)
		if e != nil {
			t.Fatal(e)
		}
		return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), k, fmt.Sprintf("%x", sha256.Sum256(der))
	}
	marshal := func(a any) []byte {
		b, e := json.Marshal(a)
		if e != nil {
			t.Fatal(e)
		}
		return b
	}
	hash := func(b []byte) string { return fmt.Sprintf("%x", sha256.Sum256(b)) }
	operator, k, pin := key()
	review, r, _ := key()
	now := time.Now().UTC()
	l.Due = now.Add(time.Minute)
	policy := marshal(report.PodPolicy{Schema: "krino.pod-policy/v1", Cluster: "controlled-lab", Namespace: "payments", UID: "demo", Generation: 1, App: "Lab checkout", Producer: pin, From: now.Add(-time.Hour), Expires: now.Add(time.Hour), MaxAge: 600})
	pods, e := report.PodSnapshot(policy, now, []report.PodRecord{{UID: "pod-1", Containers: 1, Images: []string{l.Image.Digest[7:]}}})
	if e != nil {
		t.Fatal(e)
	}
	scope := report.ContextScope{Tenant: "local", Link: l.ID, Authority: l.Authority, Repository: l.Repository, Registry: l.Registry, Manifest: l.Image.Digest, Platform: l.Image.Platform, Snapshot: l.Snapshot}
	threshold := 0.01
	doc := marshal(report.WorkloadReview{Schema: "krino.workload-review/v1", Scope: scope, Policy: hash(policy), Inventory: hash(pods), Reviewer: "Synthetic lab reviewer", Observed: now, Expires: now.Add(time.Hour), Reference: "Synthetic permissions test", Pod: "pod-1", Revision: "r7", Container: "checkout", Service: "payments", Account: "checkout", Permissions: []string{"read checkout records"}, Business: "critical", Data: "synthetic records", Exposure: "internet", Dependents: []string{"lab-orders"}, FastEPSS: &threshold})
	body := marshal(report.WorkloadBundle{Document: doc, Signature: ed25519.Sign(r, doc), OperatorKey: operator, Inventory: pods, InventorySignature: ed25519.Sign(k, pods), Policy: policy})
	if e := os.Mkdir(dir, 0700); e != nil {
		t.Fatal(e)
	}
	write := func(name string, b []byte) {
		if e := os.WriteFile(dir+"/"+name, b, 0600); e != nil {
			t.Fatal(e)
		}
	}
	write("reviewer.pem", review)
	write(l.ID+".json", body)
	write(l.ID+".current", []byte(hash(body)+" "+hash(pods)+"\n"))

	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	check := func(want bool) {
		t.Helper()
		p := report.Portfolio{Digest: l.Snapshot, Captured: now, Totals: report.Counts{Assets: 1}, Coverage: []report.RunCoverage{{Asset: l.Image.Digest}}}
		err := applyCurrent(root, l, &p, now)
		if (err == nil) != want || (p.Workload != nil) != want {
			t.Fatalf("want accepted=%t, error %v", want, err)
		}
		if want && !p.Workload.Until.Equal(l.Due) {
			t.Fatal("registry expiry ignored")
		}
	}
	check(true)
	write(l.ID+".json", append(body, ' '))
	check(false)
	write(l.ID+".json", body)
	write(l.ID+".current", []byte(hash(body)+" "+hash(policy)+"\n"))
	check(false)
	write(l.ID+".current", []byte(hash(body)+" "+hash(pods)+"\n"))
	write("reviewer.pem", operator)
	check(false)
	write("reviewer.pem", review)
	l.Current = false
	check(false)
	l.Current = true
	now = l.Due
	check(false)
}

func TestPublicRevisionReplay(t *testing.T) {
	dir := t.TempDir()
	var c platform.ResearchCache
	now := time.Now().UTC()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	write := func(name string, b []byte) {
		if err := os.WriteFile(dir+"/"+name, b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("research.pem", pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	stage := func(at time.Time) string {
		record := []byte(`{"cveMetadata":{"state":"PUBLISHED","cveId":"CVE-2014-0160","datePublished":"2014-04-07T00:00:00Z","dateUpdated":"2025-10-22T00:05:38Z"}}`)
		doc, err := json.Marshal(map[string]any{"schema": "krino.research/v1", "retrieved": at, "expires": at.Add(time.Hour), "entries": []any{map[string]any{"source": "cveawg.mitre.org", "record": record}}})
		if err != nil {
			t.Fatal(err)
		}
		hash := fmt.Sprintf("%x", sha256.Sum256(doc))
		write(hash+".json", doc)
		write(hash+".sig", ed25519.Sign(priv, doc))
		write("research.current", []byte(hash+"\n"))
		return hash
	}
	check := func(at time.Time, want string) {
		t.Helper()
		var p report.Portfolio
		index, notice := c.Load(t.Context(), nil, dir, at, false)
		p.ResearchNotice = notice
		p.AttachResearch(index, at)
		if want == "" {
			if p.Research != nil || p.ResearchNotice == "" {
				t.Fatal("unexpected active research")
			}
			return
		}
		if p.Research == nil || len(p.Research.Records) > 0 || p.Research.Digest != want {
			t.Fatal("revision mismatch or leaked unused records")
		}
	}
	a := stage(now.Add(-time.Minute))
	check(now, a)
	b := stage(now)
	check(now, b)
	check(now.Add(time.Hour), "")
	write("research.current", []byte(a+"\n"))
	check(now, "")
	write("research.current", []byte(b+"\n"))
	check(now, b)
	write("research.pem", []byte("revoked"))
	check(now, "")
}
