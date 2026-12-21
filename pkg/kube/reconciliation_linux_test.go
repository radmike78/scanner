package kube

import (
	"bytes"
	"crypto/ed25519"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type runtimeServer struct {
	policy         http.HandlerFunc
	unresolved     atomic.Bool
	calls          atomic.Int32
	namespaceReads atomic.Int32
	empty          atomic.Bool
	replaced       atomic.Bool
	drift          atomic.Bool
}

func (s *runtimeServer) profile(t *testing.T, alias string) RuntimeReader {
	t.Helper()
	api := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.calls.Add(1)
		if r.Method != "GET" || r.Header.Get("Authorization") != "Bearer test-only" {
			t.Error("unexpected API authorization")
		}
		switch r.URL.Path {
		case "/api/v1/namespaces/kube-system", "/api/v1/namespaces/public":
			name := filepath.Base(r.URL.Path)
			uid := alias + "-" + name
			if name == "public" && s.namespaceReads.Add(1)%2 == 0 && s.drift.Load() {
				uid = "unexpected"
			}
			_, _ = fmt.Fprintf(w, `{"apiVersion":"v1","kind":"Namespace","metadata":{"name":%q,"uid":%q}}`, name, uid)
		case "/api/v1/namespaces/public/pods":
			if r.URL.Query().Get("limit") != "100" {
				t.Error("unexpected limit")
			}
			pod := podExample
			if s.replaced.Load() {
				pod = strings.ReplaceAll(strings.ReplaceAll(pod, "pod-uid", "replacement"), `"ready":true`, `"ready":false`)
			}
			if s.unresolved.Load() {
				pod = strings.Replace(pod, "docker-pullable://"+firstImage, "containerd://unresolved", 1)
			}
			if s.empty.Load() {
				pod = ""
			}
			_, _ = w.Write([]byte(`{"apiVersion":"v1","kind":"PodList","metadata":{"resourceVersion":"5"},"items":[` + pod + `]}`))
		default:
			if s.policy != nil {
				s.policy(w, r)
				return
			}
			t.Error("unexpected endpoint")
		}
	}))
	t.Cleanup(api.Close)
	return RuntimeReader{Alias: alias, Namespace: "public", Server: api.URL, Token: "test-only", CA: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: api.Certificate().Raw}), EverySeconds: 300, SystemUID: alias + "-kube-system", NamespaceUID: alias + "-public"}
}

func testReconciliationPolicy(t *testing.T, readers ...RuntimeReader) RelayPolicy {
	t.Helper()
	_, key, err := ed25519.GenerateKey(nil)
	dir := t.TempDir()
	if err != nil || os.Chmod(dir, 0700) != nil {
		t.Fatal("cannot provision test archive")
	}
	return RelayPolicy{Seed: key.Seed(), Archive: dir, RetainSeconds: 3600, Readers: readers}
}

func openReconciliation(t *testing.T, p RelayPolicy) *RuntimeRelay {
	t.Helper()
	r, err := NewRuntimeRelay(p)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(r.Close)
	return r
}

func TestRuntimeReconciliationAcrossRestart(t *testing.T) {
	var west, east runtimeServer
	p := testReconciliationPolicy(t, west.profile(t, "west"), east.profile(t, "east"))
	first := openReconciliation(t, p)
	if west.calls.Load()+east.calls.Load() != 0 {
		t.Fatal("inspection triggered collection")
	}
	if other, err := NewRuntimeRelay(p); err == nil {
		other.Close()
		t.Fatal("multiple writers admitted")
	}
	first.reconcile()
	if west.calls.Load() != 5 || east.calls.Load() != 5 {
		t.Fatal("incomplete collection")
	}
	first.Close()
	raw, err := os.ReadFile(filepath.Join(p.Archive, "west.state"))
	if err != nil || len(raw) == 0 || bytes.Contains(raw, []byte("public")) || bytes.Contains(raw, []byte("withheld")) {
		t.Fatal("invalid ciphertext", err)
	}
	r := openReconciliation(t, p)
	r.reconcile()
	if err := r.history.save(r.history.slots["west"]); err != nil {
		t.Fatal(err)
	}
	second, err := os.ReadFile(filepath.Join(p.Archive, "west.state"))
	n := r.history.cipher.NonceSize()
	if err != nil || len(second) < n || bytes.Equal(raw[:n], second[:n]) {
		t.Fatal("checkpoint reused a nonce")
	}
	query := connectReader(t, r)
	catalog := query(FreshQuery("catalog", "", ""))
	if len(catalog.Schedule) != 2 || catalog.Schedule[0].State != "saved" || !catalog.Schedule[1].Next.After(time.Now()) {
		t.Fatal(catalog.Schedule)
	}
	id := catalog.Scopes[0].Identity
	saved := func() ReaderReply { return query(FreshQuery("saved", "west", id)) }
	previous := saved()
	if previous.Snapshot == nil || previous.Snapshot.Delta != nil || previous.Until.Sub(previous.Snapshot.Captured) != time.Hour {
		t.Fatal("missing saved observation")
	}
	if west.calls.Load() != 5 || east.calls.Load() != 5 {
		t.Fatal("retrieval or restart made extra requests")
	}
	if query(FreshQuery("saved", "east", id)).Failure != "scope" {
		t.Fatal("cross-cluster retrieval")
	}
	west.replaced.Store(true)
	refresh := func() ReaderReply { return query(FreshQuery("refresh", "west", id)) }
	after := refresh()
	if after.Snapshot == nil || after.Snapshot.Delta == nil || after.Snapshot.Delta.Replaced != 3 || after.Snapshot.Delta.Health != 1 || after.Snapshot.Delta.Previous != checksum(previous.Snapshot.Inventory) {
		t.Fatal("replacement not reconciled", after.Failure)
	}
	west.empty.Store(true)
	none := refresh()
	if none.Snapshot == nil || none.Snapshot.Delta.Absent != 3 {
		t.Fatal("empty namespace did not reconcile")
	}
	if _, err := ReviewInventory("west", none.Snapshot.Inventory); err == nil {
		t.Fatal("empty file accepted")
	}
	west.drift.Store(true)
	if refresh().Failure != "collection" || saved().Failure != "missing" {
		t.Fatal("scope drift bypass")
	}
	r.Close()
	r = openReconciliation(t, p)
	if x := r.history.summary(r.scopes); x[0].State != "collection" || x[1].State != "saved" {
		t.Fatal(x)
	}
	r.history.expire(time.Now().Add(2 * time.Hour))
	if x := r.history.summary(r.scopes); x[1].State != "expired" || !x[1].Saved.IsZero() {
		t.Fatal(x)
	}
	r.Close()
	r = openReconciliation(t, p)
	if x, _ := r.history.snapshot(r.scopes[1]); x != nil {
		t.Fatal("expired at restart")
	}
	r.StartReconciliation()
	r.StartReconciliation()
	r.Close()
}

func TestRuntimeReconciliationRestrictions(t *testing.T) {
	var source runtimeServer
	p := testReconciliationPolicy(t, source.profile(t, "north"))
	reject := func(policy RelayPolicy) {
		t.Helper()
		if x, e := NewRuntimeRelay(policy); e == nil {
			x.Close()
			t.Fatal("unsafe policy accepted")
		}
	}
	for _, adjust := range []func(p *RelayPolicy){
		func(p *RelayPolicy) { p.RetainSeconds = 299 },
		func(p *RelayPolicy) { p.RetainSeconds = 604801 },
		func(p *RelayPolicy) { p.Archive = ""; p.RetainSeconds = 0 },
		func(p *RelayPolicy) { p.Readers[0].EverySeconds = 299 },
		func(p *RelayPolicy) { p.Readers[0].EverySeconds = 3601 },
		func(p *RelayPolicy) { p.Readers[0].SystemUID = "" },
		func(p *RelayPolicy) { p.Readers[0].NamespaceUID = "" },
	} {
		bad := p
		bad.Readers = append([]RuntimeReader{}, p.Readers...)
		adjust(&bad)
		reject(bad)
	}
	r := openReconciliation(t, p)
	r.reconcile()
	r.Close()
	bad := p
	bad.RetainSeconds++
	reject(bad)
	bad = p
	bad.Readers = append([]RuntimeReader{}, p.Readers...)
	bad.Readers[0].NamespaceUID = "new"
	reject(bad)
	file := filepath.Join(p.Archive, "north.state")
	raw, e := os.ReadFile(file)
	if e != nil {
		t.Fatal(e)
	}
	raw[len(raw)-1] ^= 1
	if e := os.WriteFile(file, raw, 0600); e != nil {
		t.Fatal(e)
	}
	reject(p)
}
