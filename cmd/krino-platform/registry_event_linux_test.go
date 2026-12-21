package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json/v2"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/radmike78/scanner/pkg/registry"
)

func eventJSON(t *testing.T, v any) []byte {
	t.Helper()
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func stageEventFile(t *testing.T, name string, raw []byte) {
	t.Helper()
	if err := os.WriteFile(name, raw, 0600); err != nil {
		t.Fatal(err)
	}
}

func registryFixture(t *testing.T, sources []registry.Connection) (registryEventFiles, registryEventPolicy, registryEvent, ed25519.PrivateKey) {
	t.Helper()
	path := t.TempDir()
	ledger := filepath.Join(path, "ledger")
	if err := os.Mkdir(ledger, 0700); err != nil {
		t.Fatal(err)
	}
	key, sk, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c := sources[len(sources)-1]
	p := registryEventPolicy{Schema: "krino.registry-subscription/v1", Ledger: ledger, Key: base64.RawURLEncoding.EncodeToString(key),
		Scope: registrySubscription{Issuer: "ci", Tenant: c.Tenant, Registry: c.ID, Host: c.Host, Repository: c.Repositories[0], Tag: "release", Connections: fmt.Sprintf("%x", sha256.Sum256(eventJSON(t, sources)))}}
	now := time.Now().Unix()
	e := registryEvent{Schema: "krino.tag-changed/v1", ID: "delivery1", Scope: p.Scope, Issued: now, Expires: now + 300}
	f := registryEventFiles{filepath.Join(path, "subscription"), filepath.Join(path, "event"), filepath.Join(path, "signature")}
	stageEventFile(t, f.policy, eventJSON(t, p))
	f.sign(t, e, sk)
	return f, p, e, sk
}

func (f registryEventFiles) sign(t *testing.T, e registryEvent, sk ed25519.PrivateKey) {
	t.Helper()
	raw := eventJSON(t, e)
	stageEventFile(t, f.event, raw)
	stageEventFile(t, f.signature, ed25519.Sign(sk, raw))
}

func TestRegistryEvent(t *testing.T) {
	c := registry.Connection{Tenant: "blue", ID: "east", Host: "test.invalid", Repositories: []string{"payments/api"}, Rate: 5, Page: 20, Interval: 900}
	west := c
	west.ID = "west"
	west.Host = "west.invalid"
	sources := []registry.Connection{west, c}
	connections := eventJSON(t, sources)
	f, p, e, key := registryFixture(t, sources)
	ctx := t.Context()
	reject := func(t *testing.T) {
		t.Helper()
		if item, err := f.consume(ctx, connections, sources); err == nil || item.ID != "" {
			t.Fatal("untrusted event selected a poll")
		}
	}
	for name, change := range map[string]func(*registryEvent){
		"schema":    func(x *registryEvent) { x.Schema = "krino.push/v1" },
		"issuer":    func(x *registryEvent) { x.Scope.Issuer = "other" },
		"tenant":    func(x *registryEvent) { x.Scope.Tenant = "green" },
		"id":        func(x *registryEvent) { x.ID = "../escape" },
		"registry":  func(x *registryEvent) { x.Scope.Registry = "west" },
		"authority": func(x *registryEvent) { x.Scope.Host = "other.invalid" },
		"repo":      func(x *registryEvent) { x.Scope.Repository = "payments" },
		"tag":       func(x *registryEvent) { x.Scope.Tag = "Release" },
		"pin":       func(x *registryEvent) { x.Scope.Connections = "" },
		"future":    func(x *registryEvent) { x.Issued += 200 },
		"expired":   func(x *registryEvent) { x.Issued -= 100; x.Expires -= 300 },
		"long":      func(x *registryEvent) { x.Expires++ },
	} {
		t.Run(name, func(t *testing.T) {
			x := e
			change(&x)
			f.sign(t, x, key)
			reject(t)
		})
	}
	raw := eventJSON(t, e)
	for _, field := range []string{`"id":"delivery1"`, `"credential_file":"/tmp/key"`, `"scan":true`, `"digest":"untrusted"`} {
		body := bytes.Replace(raw, []byte("{"), []byte("{"+field+","), 1)
		stageEventFile(t, f.event, body)
		stageEventFile(t, f.signature, ed25519.Sign(key, body))
		reject(t)
	}
	_, foreign, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f.sign(t, e, foreign)
	reject(t)
	f.sign(t, e, key)
	stageEventFile(t, f.event, append(raw, '\n'))
	reject(t)
	f.sign(t, e, key)
	if _, err := f.consume(ctx, append(connections, ' '), sources); err == nil {
		t.Fatal("policy changed")
	}
	invalid := p
	invalid.Key = ""
	stageEventFile(t, f.policy, eventJSON(t, invalid))
	reject(t)
	stageEventFile(t, f.policy, eventJSON(t, p))
	if err := os.Chmod(p.Ledger, 0755); err != nil {
		t.Fatal(err)
	}
	reject(t)
	if err := os.Chmod(p.Ledger, 0700); err != nil {
		t.Fatal(err)
	}
	invalid = p
	invalid.Ledger += "-link"
	if err := os.Symlink(p.Ledger, invalid.Ledger); err != nil {
		t.Fatal(err)
	}
	stageEventFile(t, f.policy, eventJSON(t, invalid))
	reject(t)
	stageEventFile(t, f.policy, eventJSON(t, p))
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := f.consume(cancelled, connections, sources); err == nil {
		t.Fatal("cancelled")
	}
	if entries, err := os.ReadDir(p.Ledger); err != nil || len(entries) != 0 {
		t.Fatal("invalid input spent a delivery", err)
	}
	var wins atomic.Int32
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			if got, err := f.consume(ctx, connections, sources); err == nil {
				wins.Add(1)
				if got.ID != "east" || got.Host != c.Host || got.Interval != c.Interval {
					t.Error("wrong connection")
				}
			} else if err != eventReplay {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if wins.Load() != 1 {
		t.Fatal("expected one reservation", wins.Load())
	}
	// A different signature and expiry under a replacement key cannot reset
	// the delivery namespace.
	p.Key = base64.RawURLEncoding.EncodeToString(foreign.Public().(ed25519.PublicKey))
	stageEventFile(t, f.policy, eventJSON(t, p))
	e.Expires--
	f.sign(t, e, foreign)
	if _, err := f.consume(ctx, connections, sources); err != eventReplay {
		t.Fatal("reused ID", err)
	}
	e.ID = "delivery2"
	f.sign(t, e, foreign)
	if _, err := f.consume(ctx, connections, sources); err != nil {
		t.Fatal(err)
	}
}

func TestRegistryEventRequiresExactManualRepository(t *testing.T) {
	c := registry.Connection{Tenant: "blue", ID: "east", Host: "test.invalid", Repositories: []string{"payments"}, Rate: 5, Page: 20, Interval: 900}
	for _, catalog := range []bool{true, false} {
		c.Catalog = catalog
		sources := []registry.Connection{c}
		f, p, e, key := registryFixture(t, sources)
		if !catalog {
			p.Scope.Repository = "payments/api"
			e.Scope = p.Scope
			stageEventFile(t, f.policy, eventJSON(t, p))
			f.sign(t, e, key)
		}
		if _, err := f.consume(t.Context(), eventJSON(t, sources), sources); err == nil {
			t.Fatal("broadened discovery")
		}
	}
}
