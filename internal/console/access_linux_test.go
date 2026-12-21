package console

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json/v2"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/radmike78/scanner/internal/fileguard"
)

func TestDirectoryAccessReview(t *testing.T) {
	c, clients := fixture(t)
	f, key, claims := testIssuer(t, nil)
	alpha := &c.Tenants[0]
	alpha.Access = &accessPolicy{Requester: "viewer", Reviewer: "approver", Accounts: []string{"analyst"}}
	for i := range alpha.Members {
		m := &alpha.Members[i]
		switch m.ID {
		case "viewer", "approver":
			m.Role = "viewer"
		case "analyst":
			m.Role = "inactive"
		default:
			continue
		}
		m.Subject = "broker-" + m.ID
	}
	path := filepath.Join(t.TempDir(), "policy")
	raw := []byte(`{"schema":"krino.directory-revocations/v1","realm":"org","subjects":{"broker-viewer":{"state":"active","checked_after":1},"broker-approver":{"state":"active","checked_after":1},"broker-analyst":{"state":"active","checked_after":1}}}`)
	must(t, fileguard.Store(path, raw))
	f.Directory = []byte(fmt.Sprintf(`{"realm":"org","max_age_seconds":300,"required_groups":{"broker-viewer":"g","broker-approver":"g","broker-analyst":"g"},"revocations":{"path":%q,"sha256":%q}}`, path, hashHex(raw)))
	c.Federation = &f
	srv, err := configure(c)
	must(t, err)
	leaf := func(id string) *x509.Certificate {
		cert, err := x509.ParseCertificate(clients[id].Transport.(*http.Transport).TLSClientConfig.Certificates[0].Certificate[0])
		must(t, err)
		return cert
	}
	request := func(id, path string, change *accessChange, status int) string {
		t.Helper()
		method := "GET"
		var body []byte
		if change != nil {
			method = "POST"
			body, err = json.Marshal(change)
			must(t, err)
		}
		req := httptest.NewRequest(method, path, bytes.NewReader(body))
		req.Host = srv.Addr
		cert := leaf(id)
		req.TLS = &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{cert}}}
		if id != "other" {
			claims.Subject = "broker-" + id
			h := sha256.Sum256(cert.Raw)
			claims.Confirmation.Certificate = base64.RawURLEncoding.EncodeToString(h[:])
			claims.Directory, err = json.Marshal(directoryMembership{"org", "g", claims.Issued, claims.Expires})
			must(t, err)
			payload, err := json.Marshal(claims)
			must(t, err)
			req.Header.Set("Authorization", bearer(key, []byte(accessJOSE), payload))
		}
		req.Header.Set("Origin", "https://"+srv.Addr)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Krino-Intent", "access")
		rec := httptest.NewRecorder()
		srv.Handler.ServeHTTP(rec, req)
		if rec.Code != status || strings.Contains(rec.Body.String(), "broker-") {
			t.Fatalf("status %d want %d or leaked identity", rec.Code, status)
		}
		return rec.Body.String()
	}
	review := func() *accessReview {
		return srv.Handler.(*service).users[hashHex(leaf("viewer").RawSubjectPublicKeyInfo)].ws.access
	}
	request("other", "/access", nil, 403)
	request("analyst", "/health", nil, 403)
	page := request("viewer", "/access", nil, 200)
	if !strings.Contains(page, review().head) || !strings.Contains(page, accessScript) || !strings.Contains(page, accessStyle) {
		t.Fatal("missing access controls or invalid script hash")
	}
	change := accessChange{"analyst", "approver", "request", review().head}
	request("viewer", "/access", &change, 409)
	change.Role = "viewer"
	change.Account = "other"
	request("viewer", "/access", &change, 409)
	change.Account = "analyst"
	request("viewer", "/access", &change, 204)
	request("viewer", "/access", &change, 409)
	srv, err = configure(c)
	must(t, err)
	if !strings.Contains(request("approver", "/access", nil, 200), "Pending review") {
		t.Fatal("lost pending change")
	}
	change.Action = "approve"
	change.Head = review().head
	request("viewer", "/access", &change, 403)
	change.Role = "analyst"
	request("approver", "/access", &change, 409)
	change.Role = "viewer"
	request("approver", "/access", &change, 204)
	pin := review().head
	request("analyst", "/health", nil, 403)
	srv, err = configure(c)
	must(t, err)
	if !strings.Contains(request("approver", "/access", nil, 200), pin) {
		t.Fatal("approval digest missing")
	}
	request("analyst", "/health", nil, 403)
	alpha.Access.Approved = strings.Repeat("0", 64)
	if _, err = configure(c); err == nil {
		t.Fatal("wrong activation pin")
	}
	alpha.Access.Approved = pin
	srv, err = configure(c)
	must(t, err)
	request("analyst", "/health", nil, 204)
	request("analyst", "/access", nil, 403)
	change = accessChange{"analyst", "analyst", "request", review().head}
	request("viewer", "/access", &change, 204)
	change.Action = "approve"
	change.Head = review().head
	request("approver", "/access", &change, 204)
	alpha.Access.Approved = review().head
	srv, err = configure(c)
	must(t, err)
	candidate := srv.Handler.(*service).users[hashHex(leaf("analyst").RawSubjectPublicKeyInfo)]
	if candidate.Role != "analyst" || len(candidate.ws.analysts) != 1 {
		t.Fatal("role or assignment projection incorrect")
	}
	policy := alpha.Access
	alpha.Access = nil
	if _, err := configure(c); err == nil {
		t.Fatal("removed policy accepted with existing history")
	}
	alpha.Access = policy
	change = accessChange{"analyst", "inactive", "request", review().head}
	request("viewer", "/access", &change, 204)
	change.Action = "decline"
	change.Head = review().head
	request("approver", "/access", &change, 204)
	srv, err = configure(c)
	must(t, err)
	if review().roles["analyst"] != "analyst" || review().pending() != nil {
		t.Fatal("decline changed effective role or left request pending")
	}
	must(t, os.WriteFile(review().store.path, []byte("{}"), 0600))
	if _, err := configure(c); err == nil {
		t.Fatal("accepted corrupted access history")
	}
}
