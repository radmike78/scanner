package report

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"strings"
	"testing"
	"time"
)

type signedFixture struct {
	snapshot snapshot
	policy   coveragePolicy
	public   []byte
	private  ed25519.PrivateKey
	now      time.Time
}

func fixtureBytes(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func newSignedFixture(t *testing.T) signedFixture {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	f := signedFixture{private: priv, public: pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})}
	if err := json.Unmarshal(sample(t, "portfolio"), &f.snapshot); err != nil {
		t.Fatal(err)
	}
	f.now = f.snapshot.Captured.Add(20 * time.Minute)
	f.policy = coveragePolicy{Schema: "krino.coverage/v1", KeyDigest: fmt.Sprintf("%x", sha256.Sum256(der)), From: f.now.Add(-time.Hour), Expires: f.now.Add(time.Hour), MaxAge: 3600}
	for i := range f.snapshot.Assets {
		a := &f.snapshot.Assets[i]
		p := requiredAsset{ID: a.ID, Kind: a.Kind, App: a.App}
		for j, name := range a.Expected {
			if j >= len(a.Runs) {
				a.Runs = append(a.Runs, run{Engine: name})
			}
			r := &a.Runs[j]
			if r.Status != "complete" {
				r.Status, r.Version, r.Feed, r.Observations = "complete", "demo", "synthetic-4", []Observation{}
			}
			p.Engines = append(p.Engines, requiredEngine{Engine: name, Version: r.Version, Feed: r.Feed})
		}
		f.policy.Assets = append(f.policy.Assets, p)
	}
	return f
}

func (f signedFixture) verify(t *testing.T, app string) (*Portfolio, error) {
	t.Helper()
	raw := fixtureBytes(t, f.snapshot)
	return ReadVerifiedPortfolio(bytes.NewReader(raw), bytes.NewReader(ed25519.Sign(f.private, raw)), bytes.NewReader(f.public), bytes.NewReader(fixtureBytes(t, f.policy)), app, f.now)
}

func TestTrustedScope(t *testing.T) {
	f := newSignedFixture(t)
	p, err := f.verify(t, "")
	if err != nil {
		t.Fatal(err)
	}
	if p.Authentication.Gaps != 0 || p.Totals.Gaps != 0 || !p.Authentication.ValidUntil.Equal(f.snapshot.Captured.Add(time.Hour)) {
		t.Fatal(p.Authentication)
	}
	f.snapshot.Assets = f.snapshot.Assets[:1]
	f.snapshot.Assets[0].Runs = f.snapshot.Assets[0].Runs[:1]
	f.snapshot.Assets[0].Expected = []string{"krino"}
	f.snapshot.Assets[0].Runs[0].Observations = []Observation{}
	raw := fixtureBytes(t, f.snapshot)
	if readSample(t, raw, "").Totals.Gaps != 0 {
		t.Fatal("expected legacy declared-only fixture")
	}
	p, err = f.verify(t, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Coverage) != 7 || p.Authentication.Gaps != 6 || p.Totals.Gaps != 6 || p.Totals.Assets != 3 || p.Digest != fmt.Sprintf("%x", sha256.Sum256(raw)) {
		t.Fatal(p.Totals, p.Authentication)
	}
	for _, format := range []string{"html", "csv", "json"} {
		out := export(t, p, format)
		for _, want := range []string{"missing", "model-serving", p.Authentication.KeyDigest, p.Authentication.PolicyDigest} {
			if !strings.Contains(out, want) {
				t.Error(format, want)
			}
		}
	}
	p, err = f.verify(t, "Forecast")
	if err != nil || p.Authentication.Gaps != 6 || p.Totals.Gaps != 2 || strings.Contains(export(t, p, "json"), "billing-image") {
		t.Fatal(err)
	}
}

func TestSignedCoveragePreservesFailures(t *testing.T) {
	f := newSignedFixture(t)
	r := &f.snapshot.Assets[0].Runs[0]
	r.Status = "failed"
	f.policy.Expires = f.now.Add(time.Minute)
	p, err := f.verify(t, "")
	if err != nil {
		t.Fatal(err)
	}
	if p.Authentication.Gaps != 1 || p.Totals.Observations != 6 || p.Findings[0].Evidence[0].Status != "failed" || !p.Authentication.ValidUntil.Equal(f.policy.Expires) {
		t.Fatal(p.Totals)
	}
}

func TestRejectInvalidPolicyOrEvidence(t *testing.T) {
	for name, mutate := range map[string]func(*signedFixture){
		"future":            func(f *signedFixture) { f.snapshot.Captured = f.now.Add(time.Second) },
		"stale boundary":    func(f *signedFixture) { f.policy.MaxAge = 1200 },
		"age overflow":      func(f *signedFixture) { f.policy.MaxAge = 1 << 62 },
		"pre-policy":        func(f *signedFixture) { f.policy.From = f.now },
		"expired policy":    func(f *signedFixture) { f.policy.Expires = f.now },
		"wrong producer":    func(f *signedFixture) { f.policy.KeyDigest = "wrong" },
		"wrong schema":      func(f *signedFixture) { f.policy.Schema = "krino.coverage/v2" },
		"renamed app":       func(f *signedFixture) { f.snapshot.Assets[2].App = "private-sentinel" },
		"undeclared asset":  func(f *signedFixture) { f.policy.Assets = f.policy.Assets[:2] },
		"duplicate asset":   func(f *signedFixture) { f.policy.Assets = append(f.policy.Assets, f.policy.Assets[0]) },
		"unexpected engine": func(f *signedFixture) { f.policy.Assets[0].Engines = f.policy.Assets[0].Engines[:3] },
		"duplicate engine":  func(f *signedFixture) { f.policy.Assets[0].Engines[1] = f.policy.Assets[0].Engines[0] },
		"version":           func(f *signedFixture) { f.snapshot.Assets[2].Runs[0].Version = "private-sentinel" },
		"feed":              func(f *signedFixture) { f.snapshot.Assets[2].Runs[0].Feed = "private-sentinel" },
		"lineage":           func(f *signedFixture) { f.snapshot.Assets[2].Runs[0].Lineage = "private-sentinel" },
	} {
		t.Run(name, func(t *testing.T) {
			f := newSignedFixture(t)
			mutate(&f)
			if p, err := f.verify(t, "Billing"); err == nil || p != nil || strings.Contains(err.Error(), "private-sentinel") {
				t.Fatal("expected safe rejection")
			}
		})
	}
}

func TestAuthenticatedInputs(t *testing.T) {
	f := newSignedFixture(t)
	raw, policy := fixtureBytes(t, f.snapshot), fixtureBytes(t, f.policy)
	sig := ed25519.Sign(f.private, raw)
	reject := func(b, s, k, c []byte) {
		t.Helper()
		p, err := ReadVerifiedPortfolio(bytes.NewReader(b), bytes.NewReader(s), bytes.NewReader(k), bytes.NewReader(c), "", f.now)
		if err == nil || p != nil {
			t.Fatal("accepted invalid evidence")
		}
	}
	reject(append(bytes.Clone(raw), ' '), sig, f.public, policy)
	reject(raw, sig[:12], f.public, policy)
	reject(raw, sig, newSignedFixture(t).public, policy)
	reject(raw, sig, f.public, append(bytes.Clone(policy), '1'))
	reject(raw, sig, f.public, bytes.Replace(policy, []byte("{"), []byte(`{"schema":"duplicate",`), 1))
	reject(raw, sig, f.public, bytes.Replace(policy, []byte("{"), []byte(`{"extra":1,`), 1))
	reject(raw, sig, f.public, make([]byte, maxSnapshotBytes+1))
	reject(raw, sig, f.public, []byte(strings.Repeat("[", 33)))
	p, err := f.verify(t, "")
	if err != nil {
		t.Fatal(err)
	}
	doc := fixtureBytes(t, map[string]any{"schema": "krino.review/v1", "snapshot_sha256": p.Digest, "issued_at": f.now, "expires_at": f.now.Add(time.Hour), "reviewer": "QA", "decisions": []any{struct {
		Identity
		Decision
	}{p.Findings[0].Identity, Decision{"false_positive", "test", "ref"}}}})
	apply := func(s signedFixture) error {
		return p.ApplyReview(bytes.NewReader(doc), bytes.NewReader(ed25519.Sign(s.private, doc)), bytes.NewReader(s.public), f.now)
	}
	if err := apply(f); err == nil || p.Review != nil {
		t.Fatal("producer self-review accepted")
	}
	if err := apply(newSignedFixture(t)); err != nil {
		t.Fatal(err)
	}
}

func TestAuthenticatedComparison(t *testing.T) {
	f := newSignedFixture(t)
	p, err := f.verify(t, "")
	if err != nil {
		t.Fatal(err)
	}
	f.snapshot.Captured = f.snapshot.Captured.Add(-time.Minute)
	old, err := f.verify(t, "")
	if err != nil || p.Compare(old) != nil || p.History.PreviousAuthentication == nil {
		t.Fatal("expected verified history", err)
	}
	legacy := readSample(t, fixtureBytes(t, f.snapshot), "")
	if p.Compare(legacy) == nil {
		t.Fatal("accepted unsigned comparison")
	}
	f.policy.MaxAge++
	different, err := f.verify(t, "")
	if err != nil || p.Compare(different) == nil {
		t.Fatal("accepted different policy", err)
	}
}
