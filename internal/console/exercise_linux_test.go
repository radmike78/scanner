package console

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json/v2"
	"encoding/pem"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestExerciseRollback(t *testing.T) {
	_, clients := fixture(t)
	cfg := clients["viewer"].Transport.(*http.Transport).TLSClientConfig
	pair := cfg.Certificates[0]
	pub, authority, err := ed25519.GenerateKey(nil)
	must(t, err)
	dir := t.TempDir()
	save := func(name string, b []byte) string {
		p := filepath.Join(dir, name)
		must(t, os.WriteFile(p, b, 0600))
		return p
	}
	key, err := x509.MarshalPKCS8PrivateKey(pair.PrivateKey)
	must(t, err)
	file := func(name, kind string, der []byte) string {
		return save(name, pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der}))
	}
	for _, mode := range []string{"success", "deny", "failure", "lost", "cancel", "rollback", "mismatch", "wrong-permit", "too-short", "future", "overlong", "expired", "false-restoration"} {
		t.Run(mode, func(t *testing.T) {
			order := TestOrder{members: map[string]principal{"member": {}}, Schema: "krino.test-order/v1", Tenant: "blue", Checkpoint: Checkpoint{2, hashHex([]byte("review"))}, Baseline: "sha256:" + hashHex([]byte("baseline")), Candidate: "sha256:" + hashHex([]byte("candidate")), Approved: time.Now().UTC().Add(-time.Hour), Expires: time.Now().UTC().Add(time.Hour)}
			invalidWindow := true
			switch mode {
			case "too-short":
				order.Expires = time.Now().UTC().Add(time.Minute)
			case "future":
				order.Approved = time.Now().UTC().Add(time.Minute)
			case "overlong":
				order.Expires = order.Approved.Add(25 * time.Hour)
			case "expired":
				order.Expires = time.Now().UTC().Add(-time.Minute)
			default:
				invalidWindow = false
			}
			raw, err := order.Bytes()
			must(t, err)
			permit := save("sig", ed25519.Sign(authority, raw))
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var mu sync.Mutex
			var ops, nonce string
			current := order.Baseline
			srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				defer mu.Unlock()
				op := strings.TrimPrefix(r.URL.Path, "/v1/lab/")
				ops += op + " "
				var req labRequest
				if r.Method != "POST" || len(r.TLS.VerifiedChains) == 0 || !bytes.Equal(r.TLS.PeerCertificates[0].Raw, pair.Certificate[0]) || json.UnmarshalRead(r.Body, &req, json.RejectUnknownMembers(true)) != nil || !ed25519.Verify(pub, raw, req.Permit) || req.Order.Candidate != order.Candidate || req.Trial == "" {
					t.Error("unauthorized request")
					w.WriteHeader(403)
					return
				}
				if op == "reserve" {
					nonce = req.Trial
				}
				if req.Trial != nonce {
					t.Error("changed nonce")
				}
				state := labState{Trial: nonce, Order: hashHex(raw), Phase: op, Healthy: true}
				switch op {
				case "reserve":
					if mode == "deny" {
						w.WriteHeader(403)
						return
					}
				case "test":
					current = order.Candidate
					if mode == "cancel" {
						cancel()
					}
					if mode == "lost" {
						w.WriteHeader(503)
						return
					}
					if mode == "failure" {
						state.Healthy = false
					}
				case "restore":
					if mode != "rollback" {
						current = order.Baseline
					}
				case "inspect":
					if mode == "false-restoration" {
						current = order.Candidate
					}
					if mode == "mismatch" {
						state.Trial = "other"
					}
				default:
					t.Error("unexpected operation")
				}
				state.Manifest = current
				w.Header().Set("Content-Type", "application/json")
				_ = json.MarshalWrite(w, state)
			}))
			srv.TLS = &tls.Config{ClientCAs: cfg.RootCAs, ClientAuth: tls.RequireAndVerifyClientCert, MinVersion: tls.VersionTLS13}
			srv.StartTLS()
			defer srv.Close()
			profile := labConfig{"krino.lab/v1", "blue", srv.Listener.Addr().(*net.TCPAddr).Port, file("ca", "CERTIFICATE", srv.Certificate().Raw), file("client", "CERTIFICATE", pair.Certificate[0]), file("key", "PRIVATE KEY", key), base64.RawURLEncoding.EncodeToString(pub)}
			b, err := json.Marshal(profile)
			must(t, err)
			if mode == "wrong-permit" {
				order.Candidate = "sha256:" + hashHex([]byte("unapproved"))
			}
			out, err := ExerciseTest(ctx, order, save("profile", b), permit)
			mu.Lock()
			defer mu.Unlock()
			if invalidWindow {
				if err != errTransition || out != nil || ops != "" {
					t.Fatal("reserved invalid window")
				}
				return
			}
			if mode == "wrong-permit" || mode == "deny" {
				if err == nil || out != nil || mode == "wrong-permit" && ops != "" || mode == "deny" && ops != "reserve " {
					t.Fatal("accepted invalid order")
				}
				return
			}
			if ops != "reserve test restore inspect " {
				t.Fatal(ops)
			}
			switch mode {
			case "success":
				if err != nil || !bytes.Contains(out, []byte(order.Baseline)) {
					t.Fatal(err)
				}
			case "rollback", "mismatch", "false-restoration":
				if err != ErrRollback || out != nil {
					t.Fatal("lost recovery warning")
				}
			default:
				if err != ErrTrial || out != nil || current != order.Baseline {
					t.Fatal("did not restore", err)
				}
			}
		})
	}
}
