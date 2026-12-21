package kube

import (
	"bytes"
	"crypto/ed25519"
	"encoding/pem"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func connectReader(t *testing.T, r *RuntimeRelay) func(q ReaderQuery) ReaderReply {
	t.Helper()
	socket := filepath.Join(t.TempDir(), "r")
	l, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: r, ReadHeaderTimeout: time.Second}
	go func() { _ = server.Serve(l) }()
	t.Cleanup(func() { _ = server.Close(); r.Close() })
	q := FreshQuery("catalog", "", "")
	if _, _, err = RequestRuntime(t.Context(), socket, strings.Repeat("b", 64), q); err == nil {
		t.Fatal("untrusted reader accepted")
	}
	return func(q ReaderQuery) ReaderReply {
		t.Helper()
		answer, record, err := RequestRuntime(t.Context(), socket, r.Pin(), q)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := record.Verify(FreshQuery(q.Action, q.Alias, q.Identity), r.Pin()); err == nil {
			t.Fatal("replay accepted")
		}
		if bytes.Contains(record.Message, []byte("withheld")) || bytes.Contains(record.Message, []byte("test-only")) {
			t.Fatal("private data returned")
		}
		record.Message[0] ^= 1
		if _, err := record.Verify(q, r.Pin()); err == nil {
			t.Fatal("substitution accepted")
		}
		return answer
	}
}

func TestSignedRuntimeRelay(t *testing.T) {
	var calls atomic.Int32
	api := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Method != "GET" || r.Header.Get("Authorization") != "Bearer test-only" || r.URL.Query().Get("limit") != "100" {
			t.Error("bad read scope")
		}
		if r.URL.Path != "/api/v1/namespaces/public/pods" {
			if !strings.Contains(r.URL.Path, "/namespaces/public/") || r.URL.Path == "/api/v1/nodes" {
				t.Error("unexpected endpoint")
			}
			http.Error(w, "withheld", 403)
			return
		}
		if r.URL.Query().Get("continue") == "" {
			_, _ = w.Write([]byte(`{"apiVersion":"v1","kind":"PodList","metadata":{"resourceVersion":"5","continue":"one two"},"items":[]}`))
		} else {
			if r.URL.Query().Get("continue") != "one two" {
				t.Error("bad continuation")
			}
			_, _ = w.Write([]byte(`{"apiVersion":"v1","kind":"PodList","metadata":{"resourceVersion":"5"},"items":[` + podExample + `]}`))
		}
	}))
	defer api.Close()
	profile := RuntimeReader{Alias: "blue", Namespace: "public", Server: api.URL, Token: "test-only", CA: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: api.Certificate().Raw}), Controllers: true}
	_, priv, _ := ed25519.GenerateKey(nil)
	r, err := NewRuntimeRelay(RelayPolicy{Seed: priv.Seed(), Readers: []RuntimeReader{profile}})
	if err != nil {
		t.Fatal(err)
	}
	query := connectReader(t, r)
	catalog := query(FreshQuery("catalog", "", ""))
	if len(catalog.Scopes) != 1 || catalog.Scopes[0].Alias != "blue" {
		t.Fatal(catalog)
	}
	id := catalog.Scopes[0].Identity
	for _, q := range []ReaderQuery{FreshQuery("refresh", "blue", "wrong"), FreshQuery("refresh", "unknown", id), FreshQuery("dispatch", "blue", id)} {
		if query(q).Failure != "scope" {
			t.Error("invalid scope accepted")
		}
	}
	if calls.Load() != 0 {
		t.Fatal("catalog triggered network activity")
	}
	x := query(FreshQuery("refresh", "blue", id)).Snapshot
	if x == nil || len(x.Omitted) != 6 || calls.Load() != 8 {
		t.Fatal(x, calls.Load())
	}
	view, err := ReviewInventory("blue", x.Inventory)
	if err != nil || len(view.Rows) != 3 || view.Rows[0].Digest == "" {
		t.Fatal(view, err)
	}
	for _, bad := range []string{"http://example.org", "https://example.org/secrets", "https://x@y", "https://host?query"} {
		profile.Server = bad
		if _, _, err := profile.client(); err == nil {
			t.Error("bad URL", bad)
		}
	}
}

func TestReaderIncomplete(t *testing.T) {
	for _, mode := range []string{"namespace", "redirect", "revoked", "repeat", "changed"} {
		t.Run(mode, func(t *testing.T) {
			var calls atomic.Int32
			api := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				n := calls.Add(1)
				switch mode {
				case "redirect":
					http.Redirect(w, r, "/other", 307)
				case "revoked":
					http.Error(w, "withheld", 401)
				case "namespace":
					_, _ = w.Write([]byte(`{"apiVersion":"v1","kind":"PodList","metadata":{"resourceVersion":"5"},"items":[` + strings.Replace(podExample, "public", "private", 1) + `]}`))
				default:
					if n == 1 || mode == "repeat" {
						_, _ = w.Write([]byte(`{"apiVersion":"v1","kind":"PodList","metadata":{"resourceVersion":"5","continue":"loop"},"items":[]}`))
					} else {
						_, _ = w.Write([]byte(`{"apiVersion":"v1","kind":"PodList","metadata":{"resourceVersion":"6"},"items":[` + podExample + `]}`))
					}
				}
			}))
			defer api.Close()
			profile := RuntimeReader{Alias: "blue", Namespace: "public", Server: api.URL, Token: "test-only", CA: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: api.Certificate().Raw})}
			if _, err := profile.collect(t.Context()); err == nil || calls.Load() > 2 || mode == "redirect" && calls.Load() != 1 {
				t.Fatal("bad page accepted")
			}
		})
	}
}

func relayCanary(t *testing.T, cfg RolloutConfig, q RolloutRequest) []byte {
	t.Helper()
	_, priv, _ := ed25519.GenerateKey(nil)
	r, err := NewRuntimeRelay(RelayPolicy{Seed: priv.Seed(), Canary: &ApprovedCanary{Worker: cfg, Request: q}})
	if err != nil {
		t.Fatal(err)
	}
	read := connectReader(t, r)
	lookup := read(FreshQuery("trial", q.Review.ProposalSHA256, ""))
	if lookup.Trial == nil || lookup.Trial.State != "approved" {
		t.Fatal(lookup)
	}
	decision := lookup.Trial.Decision
	if read(FreshQuery("dispatch", q.Review.ProposalSHA256, "invalid")).Failure == "" {
		t.Fatal("wrong decision accepted")
	}
	start := FreshQuery("dispatch", q.Review.ProposalSHA256, decision)
	if read(start).Trial == nil || read(start).Failure == "" {
		t.Fatal("dispatch or replay check failed")
	}
	select {
	case <-r.done:
	case <-time.After(10 * time.Second):
		t.Fatal("canary did not complete")
	}
	state := read(FreshQuery("trial", q.Review.ProposalSHA256, decision)).Trial
	if state == nil || !state.Stored || len(state.Receipt) == 0 {
		t.Fatal(state)
	}
	restart, err := NewRuntimeRelay(r.policy)
	if err != nil {
		t.Fatal(err)
	}
	defer restart.Close()
	if restart.trial.State != state.State || !bytes.Equal(restart.trial.Receipt, state.Receipt) || restart.answer(t.Context(), start).Failure == "" {
		t.Fatal("journal lost during restart")
	}
	return state.Receipt
}
