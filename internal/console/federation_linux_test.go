package console

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json/v2"
	"io"
	"math/big"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

func testIssuer(t testing.TB, der []byte) (federation, ed25519.PrivateKey, accessToken) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f := federation{Issuer: "https://identity.example.test", Audience: "urn:test:krino", Client: "agent", Keys: map[string]string{"one": base64.RawURLEncoding.EncodeToString(pub)}}
	now := time.Now().Unix()
	claims := accessToken{Issuer: f.Issuer, Audience: f.Audience, Client: f.Client, ID: "demo", Subject: "subject-1", Scope: "krino", Issued: now - 1, Expires: now + 240}
	hash := sha256.Sum256(der)
	claims.Confirmation.Certificate = base64.RawURLEncoding.EncodeToString(hash[:])
	return f, key, claims
}

func bearer(key ed25519.PrivateKey, header, payload []byte) string {
	encode := base64.RawURLEncoding.EncodeToString
	data := encode(header) + "." + encode(payload)
	return "Bearer " + data + "." + encode(ed25519.Sign(key, []byte(data)))
}

const accessJOSE = `{"alg":"EdDSA","typ":"at+jwt","kid":"one"}`

func TestTokenScope(t *testing.T) {
	der := []byte("leaf")
	f, key, claims := testIssuer(t, der)
	v, err := newVerifier(f)
	must(t, err)
	data, err := json.Marshal(claims)
	must(t, err)
	now := time.Unix(claims.Issued+1, 0)
	token := bearer(key, []byte(accessJOSE), data)
	allows := func(when time.Time, tokens ...string) bool {
		return v.allows(http.Header{"Authorization": tokens}, claims.Subject, der, when)
	}
	if !allows(now, token) || allows(time.Unix(claims.Expires, 0), token) || allows(now, token, token) || allows(now, token+"a") || allows(now, strings.Repeat("a", 4097)) {
		t.Fatal("envelope or expiry")
	}
	for _, head := range []string{
		`{"alg":"none","kid":"one","typ":"at+jwt"}`,
		`{"alg":"EdDSA","kid":"one","typ":"JWT"}`,
		`{"alg":"EdDSA","kid":"other","typ":"at+jwt"}`,
		`{"alg":"EdDSA","kid":"one","typ":"at+jwt","jku":"https://example.test"}`,
		`{"alg":"EdDSA","kid":"one","kid":"one","typ":"at+jwt"}`,
	} {
		if allows(now, bearer(key, []byte(head), data)) {
			t.Fatal("accepted bad header")
		}
	}
	for _, mutate := range []func(*accessToken){
		func(c *accessToken) { c.Subject = "other" },
		func(c *accessToken) { c.Audience = "other" },
		func(c *accessToken) { c.Client = "other" },
		func(c *accessToken) { c.Issuer = "https://example.test" },
		func(c *accessToken) { c.Confirmation.Certificate = "other" },
		func(c *accessToken) { c.Scope = "other" },
		func(c *accessToken) { c.Issued += 2 },
		func(c *accessToken) { c.NotBefore = now.Unix() + 1 },
		func(c *accessToken) { c.Expires = c.Issued + 301 },
		func(c *accessToken) { c.ID = "" },
	} {
		changed := claims
		mutate(&changed)
		bad, err := json.Marshal(changed)
		must(t, err)
		if allows(now, bearer(key, []byte(accessJOSE), bad)) {
			t.Fatal("accepted invalid binding")
		}
	}
	if allows(now, bearer(key, []byte(accessJOSE), bytes.Replace(data, []byte("{"), []byte(`{"role":"admin",`), 1))) {
		t.Fatal("accepted additional role")
	}
}

func TestFederatedTLS(t *testing.T) {
	c, clients := fixtureWithRevocation(t, big.NewInt(3)) // revoke the viewer
	cert := clients["monitor"].Transport.(*http.Transport).TLSClientConfig.Certificates[0].Certificate[0]
	f, key, claims := testIssuer(t, cert)
	c.Federation = &f
	for i, m := range c.Tenants[0].Members {
		if m.ID == "monitor" {
			c.Tenants[0].Members[i].Subject = claims.Subject
		}
	}
	c.Tenants[0].RequireFederation = true
	if _, err := configure(c); err == nil {
		t.Fatal("missing subject")
	}
	c.Tenants[0].RequireFederation = false
	c.Tenants[1].Members[0].Subject = claims.Subject
	if _, err := configure(c); err == nil {
		t.Fatal("cross-tenant binding")
	}
	c.Tenants[1].Members[0].Subject = ""
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	must(t, err)
	defer ln.Close()
	c.Port = ln.Addr().(*net.TCPAddr).Port
	server, err := configure(c)
	must(t, err)
	done := make(chan error, 1)
	go func() { done <- server.ServeTLS(ln, "", "") }()
	defer func() {
		server.Close()
		if err := <-done; err != http.ErrServerClosed {
			t.Error(err)
		}
	}()
	data, err := json.Marshal(claims)
	must(t, err)
	token := bearer(key, []byte(accessJOSE), data)
	check := func(client, path, auth string, want int) {
		t.Helper()
		req, err := http.NewRequest("GET", "https://"+server.Addr+path, nil)
		must(t, err)
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		res, err := clients[client].Do(req)
		must(t, err)
		defer res.Body.Close()
		raw, err := io.ReadAll(res.Body)
		must(t, err)
		if res.StatusCode != want || bytes.Contains(raw, []byte(token)) || bytes.Contains(raw, []byte(claims.Subject)) {
			t.Fatal(res.StatusCode, want)
		}
	}
	check("viewer", "/health", "", 403)
	check("analyst", "/health", "", 204)
	check("monitor", "/metrics", "", 403)
	check("monitor", "/metrics", token, 200)
	check("monitor", "/metrics", "", 403)
	check("monitor", "/", token, 403)
	check("second-monitor", "/metrics", token, 403)
	check("second-monitor", "/metrics", "", 200)
}
func BenchmarkCertificateToken(b *testing.B) {
	cert := []byte("example")
	f, key, c := testIssuer(b, cert)
	v, err := newVerifier(f)
	if err != nil {
		b.Fatal(err)
	}
	data, _ := json.Marshal(c)
	h := http.Header{"Authorization": []string{bearer(key, []byte(accessJOSE), data)}}
	now := time.Now()
	for b.Loop() {
		if !v.allows(h, c.Subject, cert, now) {
			b.Fatal("rejected")
		}
	}
}

func TestBrokerBoundaries(t *testing.T) {
	der := []byte("client")
	f, key, c := testIssuer(t, der)
	f.SAML = &samlPolicy{"urn:idp", "urn:sp", "urn:class"}
	v, err := newVerifier(f)
	must(t, err)
	now := time.Unix(c.Issued+1, 0)
	allow := func(s *samlSession) bool {
		c.SAML = s
		raw, err := json.Marshal(c)
		must(t, err)
		return v.allows(http.Header{"Authorization": {bearer(key, []byte(accessJOSE), raw)}}, c.Subject, der, now)
	}
	good := samlSession{*f.SAML, c.Issued, c.Expires, hashHex(der)}
	if allow(nil) || !allow(&good) {
		t.Fatal("bad broker requirement")
	}
	for _, change := range []func(*samlSession){
		func(x *samlSession) { x.Entity = "other" }, func(x *samlSession) { x.Service = "other" }, func(x *samlSession) { x.Class = "other" },
		func(x *samlSession) { x.Authenticated -= 301 }, func(x *samlSession) { x.Authenticated++ }, func(x *samlSession) { x.Expires-- }, func(x *samlSession) { x.Assertion = "" }} {
		x := good
		change(&x)
		if allow(&x) {
			t.Fatal("invalid session")
		}
	}
}
