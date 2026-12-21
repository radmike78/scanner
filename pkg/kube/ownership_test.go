package kube

import (
	"crypto/ed25519"
	"strings"
	"testing"
	"time"
)

func TestReaderGitOwnership(t *testing.T) {
	_, key, _ := ed25519.GenerateKey(nil)
	now := time.Now().Unix()
	a := GitOwnership{Tenant: "local", Owner: "ledger", Repository: "west", Commit: strings.Repeat("a", 40), Path: "app/values.yaml", Source: strings.Repeat("b", 64), Issued: now - 60, Expires: now + 600}
	p := RelayPolicy{Seed: key.Seed(), Ownership: []GitOwnership{a}}
	relay, err := NewRuntimeRelay(p)
	if err != nil {
		t.Fatal(err)
	}
	query := connectReader(t, relay)
	q := FreshQuery("ownership", "west", a.fingerprint())
	res := query(q)
	if res.Ownership == nil || *res.Ownership != a || res.Trial != nil || res.Snapshot != nil {
		t.Fatal("missing attestation")
	}
	for _, mutate := range []func(*GitOwnership){
		func(x *GitOwnership) { x.Tenant = "prod" },
		func(x *GitOwnership) { x.Repository = "east" },
		func(x *GitOwnership) { x.Path = "app/other.yaml" },
		func(x *GitOwnership) { x.Commit = strings.Repeat("d", 40) },
		func(x *GitOwnership) { x.Source = strings.Repeat("c", 64) },
		func(x *GitOwnership) { x.Expires = now },
		func(x *GitOwnership) { x.Issued = now + 60 },
	} {
		changed := a
		mutate(&changed)
		reply, err := (ReaderReply{Query: q, Ownership: &changed}).sign(key)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := reply.Verify(q, relay.Pin()); err == nil {
			t.Fatal("attestation scope mismatch")
		}
	}
	if query(FreshQuery("ownership", "other", q.Identity)).Failure != "scope" {
		t.Fatal("cross-repository match")
	}
	for _, name := range []string{"../test", "app/.git/config", "app/COM3", "/values.yaml", "web/values.yaml."} {
		changed := a
		changed.Path = name
		if changed.valid() {
			t.Fatal("unsafe path")
		}
	}
	p.Ownership = append(p.Ownership, a)
	if _, err := NewRuntimeRelay(p); err == nil {
		t.Fatal("ambiguous claims")
	}
}
