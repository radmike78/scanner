package platform

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json/v2"
	"encoding/pem"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/radmike78/scanner/pkg/report"
)

func verifySoftware(t *testing.T, s *Store) {
	t.Helper()
	ctx := t.Context()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	reader, other, processor := database(t, "read_a"), database(t, "app_b"), database(t, "work_a")
	b, err := os.ReadFile("../../testdata/software-review.json")
	must(err)
	budget := Budget{CPU: 250, Memory: 128}
	worker, err := processor.Register(ctx, budget)
	must(err)
	process := func() {
		state, err := worker.Process(ctx)
		must(err)
		if state != "partial" {
			t.Fatal(state)
		}
	}
	rec, err := s.Submit(ctx, Request{Source: b, Format: "results", Feed: strings.Repeat("b", 64), Need: budget, Timeout: 300, Attempts: 2})
	must(err)
	process()
	trust, sign := reviewSigner(t)
	c, err := reader.SoftwareContext(ctx, rec.Job)
	must(err)
	now := time.Now().UTC().Truncate(time.Second)
	a := c.Review
	a.Issued = now.Add(-time.Minute)
	a.Expires = now.Add(time.Hour)
	a.Feed = strings.Repeat("c", 64)
	a.Source = "Synthetic review"
	a.Observations = []report.Observation{{Component: "abc", Installed: "2", Disposition: "affected", Advisory: "EXAMPLE-1", Severity: "high"}}
	a.Lifecycle = []report.SupportWindow{{Component: "abc", End: "2027-01-01", Reference: "Example lifecycle"}}
	body, sig := sign(a)
	reject := func(db *Store, b, sig []byte) {
		if _, err := db.ApplySoftware(ctx, rec.Job, trust, b, sig); err == nil {
			t.Fatal("invalid review accepted")
		}
	}
	reject(reader, body, sig)
	reject(other, body, sig)
	reject(s, append(body, ' '), sig)
	for _, alter := range []func(*report.SoftwareReview){
		func(v *report.SoftwareReview) { v.Tenant = "green" },
		func(v *report.SoftwareReview) { v.Expires = now },
		func(v *report.SoftwareReview) { v.PreviousSHA = strings.Repeat("d", 64) },
		func(v *report.SoftwareReview) {
			v.Lifecycle = []report.SupportWindow{{Component: "missing", End: "2027-01-01", Reference: "Example"}}
		},
	} {
		bad := a
		alter(&bad)
		b, sig := sign(bad)
		reject(s, b, sig)
	}
	var results [2]SoftwareEvent
	var wg sync.WaitGroup
	for i := range results {
		wg.Go(func() { results[i], _ = s.ApplySoftware(ctx, rec.Job, trust, body, sig) })
	}
	wg.Wait()
	if results[0].Created == results[1].Created {
		t.Fatal("expected one event", results)
	}
	if _, err := reader.CurrentSoftware(ctx, rec.Job, trust); err == nil {
		t.Fatal("pending treated as current")
	}
	process()
	e, err := s.ApplySoftware(ctx, rec.Job, trust, body, sig)
	must(err)
	if e.Created || e.Status != "partial" {
		t.Fatal("duplicate submission", e)
	}
	p, err := reader.CurrentSoftware(ctx, rec.Job, trust)
	must(err)
	if p.Totals.Gaps != 4 || len(p.Software.Notices) != 1 || p.Software.Notices[0].Change != "new_observation" || len(p.Software.Lifecycle) != 1 {
		t.Fatal(p.Software)
	}
	if _, err = other.CurrentSoftware(ctx, rec.Job, trust); err == nil {
		t.Fatal("cross tenant")
	}
	wrong := trust
	wrong.Pin = strings.Repeat("f", 64)
	if _, err = reader.CurrentSoftware(ctx, rec.Job, wrong); err == nil {
		t.Fatal("wrong reviewer")
	}
	before := p.Digest
	a.Previous = e.Job
	a.PreviousSHA = e.NextDigest
	a.Issued = now.Add(-30 * time.Second)
	a.Observations[0].Proposal = "demo=3"
	prevFeed := a.Feed
	a.Feed = strings.Repeat("e", 64)
	next, proof := sign(a)
	patch, err := s.ApplySoftware(ctx, rec.Job, trust, next, proof)
	must(err)
	if !patch.Created || len(patch.Changes) != 1 || patch.Changes[0].Change != "new_proposal" {
		t.Fatal(patch)
	}
	if _, err := reader.CurrentSoftware(ctx, rec.Job, trust); err == nil {
		t.Fatal("returned superseded assessment")
	}
	process()
	reject(s, body, sig)
	p, err = reader.CurrentSoftware(ctx, rec.Job, trust)
	must(err)
	if len(p.Campaigns) != 1 || p.History.Digest != before || p.Campaigns[0].Action != "demo=3" {
		t.Fatal("missing campaign or history")
	}
	a.Feed = prevFeed
	a.Previous = patch.Job
	a.PreviousSHA = patch.NextDigest
	a.Issued = now
	reused, oldSig := sign(a)
	reject(s, reused, oldSig)
	if _, err := reader.SoftwareContext(ctx, patch.Job); err == nil {
		t.Fatal("derived baseline accepted")
	}
	verifyFleet(t, s, reader, other, rec.Job, trust, next, proof, p, sign, process)
	must(worker.Drain(ctx))
}

func reviewSigner(t *testing.T) (SoftwareAuthority, func(report.SoftwareReview) ([]byte, []byte)) {
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(err)
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	must(err)
	hint := sha256.Sum256(der)
	trust := SoftwareAuthority{pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), fmt.Sprintf("%x", hint)}
	sign := func(a report.SoftwareReview) ([]byte, []byte) {
		raw, e := json.Marshal(a)
		must(e)
		h := sha256.Sum256(raw)
		sig, e := ecdsa.SignASN1(rand.Reader, key, h[:])
		must(e)
		type obj = map[string]any
		bundle, e := json.Marshal(obj{"mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json", "verificationMaterial": obj{"publicKey": obj{"hint": hint[:]}},
			"messageSignature": obj{"messageDigest": obj{"algorithm": "SHA2_256", "digest": h[:]}, "signature": sig}})
		must(e)
		return raw, bundle
	}
	return trust, sign
}
