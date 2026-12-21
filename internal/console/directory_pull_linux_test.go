package console

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json/v2"
	"encoding/pem"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDirectoryPoll(t *testing.T) {
	c, clients := fixture(t)
	analyst := clients["analyst"].Transport.(*http.Transport).TLSClientConfig.Certificates[0]
	client := clients["unassigned"].Transport.(*http.Transport).TLSClientConfig
	reader := client.Certificates[0]
	der := analyst.Certificate[0]
	f, authKey, claims := testIssuer(t, der)
	f.Issuer = "https://example.com"
	claims.Issuer = f.Issuer
	now := time.Now().Unix()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	enc := base64.RawURLEncoding.EncodeToString
	doc := func(rev, after int64, active bool) []byte {
		entry := ""
		if active {
			entry = fmt.Sprintf(`"subject-1":{"group_id":"ops","checked_after":%d}`, after)
		}
		payload := []byte(fmt.Sprintf(`{"schema":"krino.directory-sync/v1","catalog":"alpha","realm":"org","revision":%d,"issued_at":%d,"expires_at":%d,"active":{%s}}`, rev, now, now+240, entry))
		return []byte(fmt.Sprintf(`{"payload":%q,"signature":%q}`, enc(payload), enc(ed25519.Sign(key, payload))))
	}
	save := func(name string, data []byte) string {
		p := filepath.Join(filepath.Dir(c.CA), name)
		must(t, os.WriteFile(p, data, 0600))
		return p
	}
	cert := func(name string, raw []byte) string {
		return save(name, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: raw}))
	}
	first := doc(1, now-180, true)
	static := []byte(`{"schema":"krino.directory-revocations/v1","realm":"org","subjects":{"subject-1":{"state":"active","checked_after":1}}}`)
	file := save("startup", static)
	f.Directory = []byte(fmt.Sprintf(`{"realm":"org","required_groups":{"subject-1":"ops"},"max_age_seconds":250,"revocations":{"path":%q,"sha256":%q}}`, file, hashHex(static)))
	c.Federation = &f
	for i, m := range c.Tenants[0].Members {
		if m.ID == "analyst" {
			c.Tenants[0].Members[i].Subject = claims.Subject
		}
	}
	replies := make(chan []byte, 1)
	provider := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.URL.RequestURI() != "/sync" || r.Header.Get("Cookie") != "" || r.Header.Get("Authorization") != "" || r.ContentLength != 0 ||
			!bytes.Equal(r.TLS.PeerCertificates[0].Raw, reader.Certificate[0]) {
			t.Error("unexpected broker request")
			http.Error(w, "", 403)
			return
		}
		select {
		case data := <-replies:
			if len(data) == 0 {
				http.Redirect(w, r, "https://example.com/unsafe", http.StatusTemporaryRedirect)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.Write(data)
		default:
			t.Error("unrequested connection")
			http.Error(w, "", 403)
		}
	}))
	provider.TLS = &tls.Config{ClientCAs: client.RootCAs, ClientAuth: tls.RequireAndVerifyClientCert, MinVersion: tls.VersionTLS13}
	provider.StartTLS()
	defer provider.Close()
	ca := cert("issuer", provider.Certificate().Raw)
	config := func(pair tls.Certificate, endpoint string, interval int64) []byte {
		private, err := x509.MarshalPKCS8PrivateKey(pair.PrivateKey)
		must(t, err)
		cfg := pollConfig{Signed: []byte(fmt.Sprintf(`{"catalog":"alpha","ed25519":%q}`, enc(pub))), Minimum: 1, Endpoint: endpoint, Period: interval, CA: ca, Cert: cert("reader.pem", pair.Certificate[0]), Key: save("reader.key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private}))}
		raw, err := json.Marshal(cfg)
		must(t, err)
		return raw
	}
	endpoint := f.Issuer + "/sync"
	for _, bad := range [][]byte{[]byte("null"), config(reader, f.Issuer+".invalid/sync", 5), config(reader, endpoint, 1), config(reader, endpoint, 61), config(reader, endpoint+"?a", 5)} {
		c.DirectoryPoll = bad
		if _, err := configure(c); err == nil {
			t.Fatal("unsafe poll configuration")
		}
	}
	c.DirectoryPoll = config(analyst, endpoint, 5)
	if _, err := configure(c); err == nil {
		t.Fatal("enrolled client as broker reader")
	}
	c.DirectoryPoll = config(reader, endpoint, 5)
	srv, err := configure(c)
	must(t, err)
	s := srv.Handler.(*service)
	p := s.verifier.directory
	d := p.poll
	tr := d.client.Transport.(*http.Transport)
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", provider.Listener.Addr().String())
	}
	defer tr.CloseIdleConnections()
	allows := func(before int64) bool {
		claims.Directory, err = json.Marshal(directoryMembership{Realm: "org", Group: "ops", Checked: now - before, Until: claims.Expires})
		must(t, err)
		raw, err := json.Marshal(claims)
		must(t, err)
		return s.verifier.allows(http.Header{"Authorization": {bearer(authKey, []byte(accessJOSE), raw)}}, claims.Subject, der, time.Now())
	}
	if allows(3) {
		t.Fatal("authorized without first refresh")
	}
	pull := func(body []byte, ok, active bool) {
		t.Helper()
		replies <- body
		if d.tick(t.Context(), p) != ok || allows(3) != active {
			t.Fatal("incorrect broker enforcement")
		}
	}
	pull(first, true, true)
	pull(nil, false, false)
	pull([]byte(strings.Repeat("x", 256*1024+1)), false, false)
	pull(append([]byte("bad"), first...), false, false)
	pull(doc(2, now-3, true), true, false)
	if !allows(2) {
		t.Fatal("fresh membership rejected")
	}
	pull(first, false, false)
	pull(doc(3, now-45, true), true, false)
	// Carry cutoff and revision through a restart, including a replay
	// of a previously valid revision and a conflicting same revision.
	c.RequireFloor = true
	restart := func() {
		srv, err = configure(c)
		must(t, err)
		s = srv.Handler.(*service)
		p = s.verifier.directory
		d = p.poll
		d.client.Transport.(*http.Transport).DialContext = tr.DialContext
		if allows(2) {
			t.Fatal("cached remote floor authorized before polling")
		}
	}
	restart()
	pull(first, false, false)
	pull(doc(3, now-60, true), false, false)
	pull(doc(3, now-45, true), true, false)
	if !allows(2) {
		t.Fatal("fresh membership denied after restart")
	}
	pull(doc(4, now-45, false), true, false)
	pull(doc(5, now-45, true), true, false)
	if allows(2) {
		t.Fatal("broker silently restored suspended account")
	}
	// A new listener receives no access until its first signed refresh.
	restart()
	pull(doc(6, now-45, true), true, false)
	if allows(2) {
		t.Fatal("restart restored suspended subject")
	}
	// Independent, empty state for the timer and local override exercise.
	c.State = t.TempDir()
	if _, err := configure(c); err == nil {
		t.Fatal("missing required floor")
	}
	c.RequireFloor = false
	restart()
	replies <- first
	stop := s.startPoll(t.Context())
	deadline := time.Now().Add(3 * time.Second)
	for !allows(3) && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if !allows(3) {
		stop()
		t.Fatal("timer did not refresh")
	}
	must(t, os.WriteFile(file, []byte(`{"schema":"krino.directory-revocations/v1","realm":"org","subjects":{"subject-1":{"state":"suspended"}}}`), 0600))
	if allows(3) {
		stop()
		t.Fatal("broker overrode local emergency suspension")
	}
	stop()
}
