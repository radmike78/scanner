package registry

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Distinct TLS endpoints ensure that a bearer can never stand in for the
// Basic identity, nor can the identity leak to a registry path.
func TestScopedService(t *testing.T) {
	var mode atomic.Value
	mode.Store("")
	var calls, reads atomic.Int32
	var denied atomic.Int32
	issuer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		q := r.URL.Query()
		scope := q.Get("scope")
		if r.Method != "GET" || r.URL.Path != "/service/token" || q.Get("service") != "lab-registry" ||
			len(q) != 2 || len(q["scope"]) != 1 || scope != "repository:demo/api:pull" && scope != "repository:demo/frontend:pull" {
			t.Error("unexpected token request")
			w.WriteHeader(400)
			return
		}
		u, p, ok := r.BasicAuth()
		if !ok || u != "robot" || p != "rotated" && mode.Load() == "revoke" {
			w.WriteHeader(401)
			return
		}
		switch mode.Load() {
		case "redirect":
			http.Redirect(w, r, "/other", 307)
		case "expired":
			fmt.Fprint(w, `{"token":"expired","issued_at":"2000-01-01T00:00:00Z","expires_in":60}`)
		case "conflict":
			fmt.Fprint(w, `{"token":"a","access_token":"b"}`)
		case "large":
			fmt.Fprint(w, strings.Repeat("x", 33000))
		case "invalid":
			fmt.Fprint(w, `{"token":"bad token"}`)
		case "forbid":
			w.WriteHeader(403)
		default:
			if scope == "repository:demo/api:pull" {
				fmt.Fprint(w, `{"access_token":"api-only","expires_in":600}`)
			} else {
				fmt.Fprint(w, `{"token":"frontend-only"}`)
			}
		}
	}))
	defer issuer.Close()
	encode := func(v any) []byte {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	sum := func(raw []byte) string { return fmt.Sprintf("%x", sha256.Sum256(raw)) }
	desc := func(media string, data []byte) transferBlob {
		return transferBlob{oci + media, "sha256:" + sum(data), int64(len(data))}
	}
	config := []byte(`{"os":"linux","architecture":"amd64"}`)
	layer := []byte("inert data")
	cfg, blob := desc("config.v1+json", config), desc("layer.v1.tar", layer)
	raw := encode(map[string]any{"schemaVersion": 2, "mediaType": oci + "manifest.v1+json", "config": cfg, "layers": []transferBlob{blob}})
	digest := "sha256:" + sum(raw)
	const prefix = "/v2/demo/api/"
	reg := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reads.Add(1)
		auth := r.Header.Get("Authorization")
		if r.URL.Path == "/v2/demo/frontend/tags/list" && auth == "Bearer frontend-only" {
			fmt.Fprint(w, `{"name":"demo/frontend","tags":[]}`)
			return
		}
		if auth != "Bearer api-only" || r.Method != "GET" {
			t.Error("wrong identity")
			w.WriteHeader(401)
			return
		}
		if r.URL.Path == prefix+"manifests/v1" && (mode.Load() == "reject-rest" || mode.Load() == "renew" && denied.Add(1) == 1) {
			w.Header().Set("WWW-Authenticate", `Bearer realm="https://untrusted.invalid/"`)
			w.WriteHeader(401)
			return
		}
		if mode.Load() == "challenge" {
			w.Header().Set("WWW-Authenticate", `Bearer realm="`+issuer.URL+`/other",service="x"`)
			w.WriteHeader(401)
			return
		}
		switch r.URL.Path {
		case prefix + "tags/list":
			fmt.Fprint(w, `{"name":"demo/api","tags":["v1"]}`)
		case prefix + "manifests/v1", prefix + "manifests/" + digest:
			w.Write(raw)
		case prefix + "blobs/" + cfg.Digest:
			w.Write(config)
		case prefix + "blobs/" + blob.Digest:
			w.Write(layer)
		default:
			t.Error("unexpected registry path")
			w.WriteHeader(400)
		}
	}))
	defer reg.Close()
	dir := t.TempDir()
	service := &TokenService{issuer.URL + "/service/token", "lab-registry"}
	c := Connection{TokenService: service, ID: "approved", Host: strings.TrimPrefix(reg.URL, "https://"), Tenant: "local", Credential: dir + "/login", CA: dir + "/ca", Page: 5, Rate: 50, Interval: 60, Repositories: []string{"demo/api", "demo/frontend"}}
	if err := os.WriteFile(c.CA, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: reg.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	rotate := func(password string, pin *TokenService) {
		if err := os.WriteFile(c.Credential, encode(credential{TokenService: pin, Host: c.Host, Username: "robot", Password: password}), 0600); err != nil {
			t.Fatal(err)
		}
	}
	rotate("first", service)
	result := c.Discover(t.Context())
	if result.State != "connected" || len(result.Repositories) != 2 || len(result.Repositories[0].Images) != 1 ||
		result.Repositories[0].Images[0].Digest != digest || calls.Load() != 2 || reads.Load() != 4 || bytes.Contains(encode(result), []byte("api-only")) {
		t.Fatal("discovery failed", result.State)
	}
	g := Grant{Origin: Origin{Registry: c.ID, Authority: c.Host, Repository: "demo/api"}, Digest: digest, Platform: "linux/amd64"}
	policy := TransferPolicy{Connections: []Connection{c}, Grants: []Grant{g}, Expires: time.Now().Add(time.Hour), AuditPin: sum(layer)}
	data := encode(policy)
	s, err := NewRelay(data, sum(data), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	run := func(status int) {
		w := httptest.NewRecorder()
		body := bytes.NewReader(encode(Transfer{policy.AuditPin, g}))
		s.ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), "POST", "/archive", body))
		if w.Code != status || (status == 200) != bytes.Contains(w.Body.Bytes(), layer) || bytes.Contains(w.Body.Bytes(), []byte("api-only")) {
			t.Fatal(w.Code)
		}
	}
	run(200)
	if calls.Load() != 3 || reads.Load() != 7 {
		t.Fatal("not reusing within transfer or scope crossed")
	}
	mode.Store("revoke")
	run(502)
	rotate("rotated", service)
	run(200)
	c.Repositories = c.Repositories[:1]
	for m, want := range map[string]string{"renew": "connected", "reject-rest": "authentication_failed"} {
		mode.Store(m)
		n := calls.Load()
		if got := c.Discover(t.Context()).State; got != want || calls.Load() != n+2 {
			t.Fatal(m, got, calls.Load()-n)
		}
	}
	for m, want := range map[string]string{"redirect": incomplete, "large": incomplete, "invalid": "authentication_failed", "expired": "authentication_failed", "conflict": "authentication_failed", "challenge": "authentication_failed", "forbid": "forbidden"} {
		mode.Store(m)
		n := calls.Load()
		if got := c.Discover(t.Context()).State; got != want || calls.Load() != n+1 {
			t.Fatal(m, got)
		}
	}
	n := calls.Load()
	rotate("rotated", &TokenService{issuer.URL + "/other", "lab-registry"})
	if c.Discover(t.Context()).State != "configuration_error" {
		t.Fatal("issuer mismatch")
	}
	rotate("rotated", nil)
	if c.Discover(t.Context()).State != "configuration_error" {
		t.Fatal("basic credential reused")
	}
	rotate("rotated", service)
	c.TokenService = nil
	if c.Discover(t.Context()).State != "configuration_error" || calls.Load() != n {
		t.Fatal("issuer credential leaked")
	}
}

func TestServicePolicy(t *testing.T) {
	c := Connection{ID: "lab", Tenant: "local", Host: "registry.example", Rate: 10, Page: 10, Repositories: []string{"team/orders"}, Interval: 60, Credential: "/private/login"}
	for _, bad := range []string{"http://issuer.test/token", "https://issuer.test/token?scope=extra", "https://issuer.test/../other", "https://issuer.test/%2F", "https://issuer.test:0/token", "https://user@issuer.test/token", "https://issuer.test/token#ref", "https://issuer.test/token//path"} {
		c.TokenService = &TokenService{bad, "test"}
		if c.Valid() {
			t.Fatal("invalid token service accepted")
		}
	}
	c.TokenService = &TokenService{"https://issuer.example/token", "registry.example"}
	if !c.Valid() {
		t.Fatal("valid issuer")
	}
	r := receiver{policy: c}
	for _, path := range []string{"/v2/_catalog", "/v2/team/orders/db/tags/list", "/v2/team/ordersx/tags/list", "/v2/team/orders/blobs/latest", "/v2/team/orders/push/tag"} {
		if r.pullScope(path) != "" {
			t.Fatal(path)
		}
	}
	c.Catalog = true
	if c.Valid() {
		t.Fatal("catalog scope")
	}
	c.Catalog = false
	c.Credential = ""
	if c.Valid() {
		t.Fatal("implicit credential")
	}
}
