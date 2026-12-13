package platform

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"strings"
	"testing"
	"time"
)

func verifyRenewals(t *testing.T, manager *Store) {
	t.Helper()
	ctx := t.Context()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	reader, other, worker := database(t, "read_a"), database(t, "app_b"), database(t, "work_a")
	pub, priv, err := ed25519.GenerateKey(nil)
	must(err)
	der, err := x509.MarshalPKIXPublicKey(pub)
	must(err)
	key := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	now := time.Now().UTC().Truncate(time.Second)
	stamp := func(offset int) string { return now.Add(time.Duration(offset) * time.Second).Format(time.RFC3339) }
	policy := func(offset int, feed string) []byte {
		return fmt.Appendf(nil, `{"schema":"krino.coverage/v1","producer_key_sha256":"%x","valid_from":"%s","expires_at":"%s","max_age_seconds":3600,"assets":[{"id":"api","kind":"container","application":"billing","engines":[{"engine":"native","version":"fixture","feed":"%s"}]}]}`, sha256.Sum256(der), stamp(offset), stamp(3600), feed)
	}
	snap := func(offset int, feed string) []byte {
		return []byte(strings.Replace(strings.Replace(complete, "2026-12-13T00:00:00Z", stamp(offset), 1), "demo", feed, 1))
	}
	p := policy(-120, "old")
	if reader.Track(ctx, "billing", p, 60) == nil || manager.Track(ctx, "billing", p, 0) == nil {
		t.Fatal("invalid schedule")
	}
	must(manager.Track(ctx, "billing", p, 60))
	must(manager.Track(ctx, "billing", p, 60))
	budget := Budget{CPU: 100, Memory: 128}
	w, err := worker.Register(ctx, budget)
	must(err)
	renew := func(policy, body []byte) (Renewal, error) {
		return manager.Renew(ctx, "billing", policy, key, ed25519.Sign(priv, body), Request{Source: body, Format: "snapshot", Need: budget, Timeout: 3600, Attempts: 2})
	}
	if _, err := renew(p, snap(-90, "old")); err == nil {
		t.Fatal("overdue")
	}
	body := snap(-25, "old")
	first, err := renew(p, body)
	must(err)
	again, err := renew(p, body)
	must(err)
	if !first.Created || again.Created || first.Job != again.Job {
		t.Fatal("duplicate refresh")
	}
	if _, err := reader.Current(ctx, "billing", p, key); err == nil {
		t.Fatal("pending considered ready")
	}
	state, err := w.Process(ctx)
	must(err)
	if state != "complete" {
		t.Fatal(state)
	}
	verified, err := reader.Current(ctx, "billing", p, key)
	must(err)
	if verified.Authentication == nil || !verified.Authentication.ValidUntil.Equal(now.Add(35*time.Second)) {
		t.Fatal("invalid validity")
	}
	if _, err := other.Current(ctx, "billing", p, key); err == nil {
		t.Fatal("tenant leak")
	}
	statuses, err := other.List(ctx, "streams", "", 0)
	must(err)
	if string(statuses) != "[]\n" {
		t.Fatal("cross-tenant streams")
	}
	if _, err := renew(p, snap(-30, "old")); err == nil {
		t.Fatal("older capture")
	}
	next := policy(-20, "new")
	// The updated policy remains in the database for the entire restore
	// drill. Keep its status stable while the separate worker-loss test
	// waits out real leases and the container is built and exercised.
	must(manager.Track(ctx, "billing", next, 3600))
	if manager.Track(ctx, "billing", p, 60) == nil {
		t.Fatal("policy rollback")
	}
	if _, err := reader.Current(ctx, "billing", p, key); err == nil {
		t.Fatal("stale feed")
	}
	if _, err := renew(next, snap(-10, "old")); err == nil {
		t.Fatal("feed drift")
	}
	if _, err := verifyRenewal(body, make([]byte, 64), key, p); err == nil {
		t.Fatal("invalid signature")
	}
	missing := bytes.Replace(next, []byte(`"engines":[`), []byte(`"engines":[{"engine":"other","version":"1","feed":"new"},`), 1)
	fresh := snap(-8, "new")
	if _, err := verifyRenewal(fresh, ed25519.Sign(priv, fresh), key, missing); err == nil {
		t.Fatal("lost coverage")
	}
	statuses, err = reader.List(ctx, "streams", "", 0)
	must(err)
	if !bytes.Contains(statuses, []byte("awaiting_evidence")) {
		t.Fatal("old feed current")
	}
	partial := bytes.Replace(fresh, []byte(`"status":"complete","feed":"new","version":"fixture","observations":[]`), []byte(`"status":"failed"`), 1)
	_, err = renew(next, partial)
	must(err)
	state, err = w.Process(ctx)
	must(err)
	if state != "partial" {
		t.Fatal(state)
	}
	if p, err := reader.Current(ctx, "billing", next, key); err != nil || p.Totals.Gaps != 1 {
		t.Fatal("partial assessment lost", err)
	}
	must(w.Drain(ctx))
}
