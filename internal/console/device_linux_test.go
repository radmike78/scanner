package console

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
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

func TestDeviceGrant(t *testing.T)          { testGrant(t, false, false) }
func TestBrokerGrant(t *testing.T)          { testGrant(t, true, false) }
func TestDirectoryBrokerGrant(t *testing.T) { testGrant(t, true, true) }
func testGrant(t *testing.T, broker, directory bool) {
	c, clients := fixture(t)
	client := clients["viewer"].Transport.(*http.Transport).TLSClientConfig
	pair := client.Certificates[0]
	f, key, access := testIssuer(t, pair.Certificate[0])
	if directory {
		f.Directory = []byte(directoryExample)
		claim, err := json.Marshal(directoryMembership{Realm: "test-tenant", Group: "group-01", Checked: access.Issued, Until: access.Expires})
		must(t, err)
		access.Directory = claim
	}
	if broker {
		f.SAML = &samlPolicy{"urn:test:idp", "urn:test:sp", "urn:oasis:names:tc:SAML:2.0:ac:classes:SmartcardPKI"}
		access.SAML = &samlSession{*f.SAML, access.Issued, access.Expires + 90, hashHex([]byte("inert-id"))}
	}
	var lock sync.Mutex
	var mode, nonce string
	var polls int
	encode := func(x any) []byte {
		raw, err := json.Marshal(x)
		if err != nil {
			t.Error("encode")
		}
		return raw
	}
	provider := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		lock.Lock()
		defer lock.Unlock()
		if r.Method != "POST" || r.Header.Get("Authorization") != "" || r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || !bytes.Equal(r.TLS.PeerCertificates[0].Raw, pair.Certificate[0]) || r.FormValue("client_id") != f.Client {
			t.Error("unbound client")
			w.WriteHeader(403)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/device":
			if mode == "redirect" {
				http.Redirect(w, r, "/secret", 307)
				return
			}
			if mode == "oversize" {
				w.Write(bytes.Repeat([]byte("x"), 16385))
				return
			}
			if mode != "replay" {
				nonce = r.FormValue("nonce")
			}
			if len(nonce) != 43 || r.FormValue("scope") != "openid krino" {
				t.Error("wrong challenge")
			}
			uri := f.Issuer + "/verify"
			if mode == "foreign" {
				uri = "https://other.invalid/"
			}
			w.Write(encode(deviceChallenge{"private-code", "ABCD-1234", uri, 30, 1}))
		case "/token":
			polls++
			if r.FormValue("device_code") != "private-code" || r.FormValue("grant_type") != "urn:ietf:params:oauth:grant-type:device_code" {
				t.Error("wrong poll")
			}
			if polls == 1 {
				w.WriteHeader(400)
				w.Write([]byte(`{"error":"authorization_pending"}`))
				return
			}
			now := time.Now().Unix()
			id := idClaims{access.SAML, f.Issuer, access.Subject, f.Client, nonce, now + 60, now}
			if mode == "splice" {
				other := *access.SAML
				other.Assertion = hashHex([]byte("different"))
				id.SAML = &other
			}
			token := func(header string, c any) string {
				return strings.TrimPrefix(bearer(key, []byte(header), encode(c)), "Bearer ")
			}
			access.Issuer = f.Issuer
			w.Write(encode(deviceTokens{token(accessJOSE, access), token(`{"alg":"EdDSA","typ":"JWT","kid":"one"}`, id), "Bearer", 60, "krino"}))
		default:
			t.Error("unexpected endpoint")
		}
	}))
	provider.TLS = &tls.Config{ClientCAs: client.RootCAs, ClientAuth: tls.RequireAndVerifyClientCert, MinVersion: tls.VersionTLS13}
	provider.StartTLS()
	defer provider.Close()
	f.Issuer = provider.URL
	c.Federation = &f
	m := &c.Tenants[0].Members[0]
	m.Subject = access.Subject
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	must(t, err)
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
	dir := t.TempDir()
	save := func(name string, data []byte) string {
		path := filepath.Join(dir, name)
		must(t, os.WriteFile(path, data, 0600))
		return path
	}
	cert := func(name string, der []byte) string {
		return save(name, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	}
	secret, err := x509.MarshalPKCS8PrivateKey(pair.PrivateKey)
	must(t, err)
	d := deviceConfig{Schema: "krino.device/v1", Federation: f, Subject: m.Subject, Device: f.Issuer + "/device", Verification: f.Issuer + "/verify", Token: f.Issuer + "/token", CA: cert("issuer", provider.Certificate().Raw), ConsoleCA: c.CA, Port: c.Port, Certificate: cert("client", pair.Certificate[0]), Key: save("key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: secret})), Snapshot: server.Handler.(*service).users[m.Key].ws.portfolio.Digest}
	path := save("profile", encode(d))
	cases := []string{"valid", "replay", "foreign", "redirect", "oversize", "cancel"}
	if broker {
		cases = []string{"valid", "splice"}
	}
	for _, scenario := range cases {
		lock.Lock()
		mode = scenario
		lock.Unlock()
		ctx, cancel := context.WithCancel(t.Context())
		prompted := false
		raw, err := DeviceAssessment(ctx, path, func(uri, code string) error {
			prompted = true
			if uri != d.Verification || code != "ABCD-1234" {
				t.Error("unsafe prompt")
			}
			if scenario == "cancel" {
				cancel()
			}
			return nil
		})
		cancel()
		if scenario == "valid" {
			if err != nil || !prompted || !bytes.Contains(raw, []byte(d.Snapshot)) || bytes.Contains(raw, []byte("private-code")) {
				t.Fatal("assessment unavailable", err)
			}
		} else if err == nil || raw != nil || prompted != (scenario == "replay" || scenario == "splice" || scenario == "cancel") {
			t.Fatal("unexpected result", scenario, err)
		}
	}
	for _, endpoint := range []string{"http://example.invalid/device", f.Issuer + "/../device", f.Issuer + "/device?other", "https://other.invalid/device"} {
		d.Device = endpoint
		if d.valid() {
			t.Fatal("unsafe endpoint")
		}
	}
}
