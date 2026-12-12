package report

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"strings"
	"testing"
	"time"
)

func TestSignedReview(t *testing.T) {
	p := readSample(t, sample(t, "portfolio"), "Billing")
	pub, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	key := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	now := p.Captured.Add(time.Hour)
	item := struct {
		Identity
		Decision
	}{p.Findings[1].Identity, Decision{"false_positive", "<reviewed>", "=fixture"}}
	doc := func(items ...any) []byte {
		raw, err := json.Marshal(map[string]any{"schema": "krino.review/v1", "snapshot_sha256": p.Digest, "reviewer": "QA", "issued_at": now, "expires_at": now.Add(time.Hour), "decisions": items})
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	raw := doc(item)
	apply := func(b, s, k []byte, at time.Time) error {
		return p.ApplyReview(bytes.NewReader(b), bytes.NewReader(s), bytes.NewReader(k), at)
	}
	before := export(t, p, "json")
	reject := func(b, s, k []byte, at time.Time) {
		t.Helper()
		if apply(b, s, k, at) == nil || export(t, p, "json") != before {
			t.Fatal("invalid review accepted or changed portfolio")
		}
	}
	sign := func(b []byte) []byte { return ed25519.Sign(private, b) }
	sig := sign(raw)
	reject(append(bytes.Clone(raw), ' '), sig, key, now)
	reject(raw, sig[:20], key, now)
	reject(raw, append(bytes.Clone(sig), 0), key, now)
	reject(raw, sig, append(bytes.Clone(key), key...), now)
	reject(raw, sig, key, now.Add(-time.Second))
	reject(raw, sig, key, now.Add(time.Hour))
	reject(make([]byte, (1<<20)+1), sig, key, now)
	other, _, _ := ed25519.GenerateKey(nil)
	d2, _ := x509.MarshalPKIXPublicKey(other)
	reject(raw, sig, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: d2}), now)
	bad := item
	bad.Asset = "another-asset"
	for _, b := range [][]byte{
		doc(item, item), doc(item, bad), doc(),
		bytes.Replace(raw, []byte(p.Digest), []byte("wrong"), 1),
		bytes.Replace(raw, []byte("false_positive"), []byte("accepted_risk"), 1),
		bytes.Replace(raw, []byte("=fixture"), nil, 1),
		bytes.Replace(raw, []byte(`"schema":`), []byte(`"schema":"duplicate","schema":`), 1),
		bytes.Replace(raw, []byte(`"schema":`), []byte(`"extra":1,"schema":`), 1),
	} {
		reject(b, sign(b), key, now)
	}
	if err := apply(raw, sig, key, now); err != nil {
		t.Fatal(err)
	}
	f := p.Findings[1]
	if f.Decision == nil || f.Proposal != "" || len(f.Evidence) != 1 || f.Evidence[0].Proposal == "" || p.Totals.Gaps != 1 || p.Actions[0].Instances != 2 || p.Review.Decisions != 1 || p.Totals.Instances != 4 {
		t.Fatal(f, p.Totals)
	}
	before = export(t, p, "json")
	reject(raw, sig, key, now)
	for _, format := range []string{"html", "csv", "json"} {
		out := export(t, p, format)
		if !strings.Contains(out, p.Review.KeyDigest) || !strings.Contains(out, p.Review.DocumentDigest) || (format == "html" && strings.Contains(out, "<reviewed>")) || (format == "csv" && !strings.Contains(out, "'=fixture")) {
			t.Error(format)
		}
	}
}
