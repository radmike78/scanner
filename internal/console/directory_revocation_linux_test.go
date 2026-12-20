package console

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json/v2"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/radmike78/scanner/internal/fileguard"
)

func directorySnapshot(first string) []byte {
	return []byte(`{"schema":"krino.directory-revocations/v1","realm":"test-tenant","subjects":{"subject-1":` + first + `}}`)
}
func activeDirectoryEntry(stamp int64) string {
	return fmt.Sprintf(`{"state":"active","checked_after":%d}`, stamp)
}

const suspension = `{"state":"suspended"}`

func directoryConfig(path string, pin []byte) []byte {
	return []byte(fmt.Sprintf(`{"realm":"test-tenant","max_age_seconds":300,"required_groups":{"subject-1":"group-01"},"revocations":{"path":%q,"sha256":%q}}`, path, hashHex(pin)))
}

func TestDirectoryRevocationBoundary(t *testing.T) {
	path := filepath.Join(t.TempDir(), "policy")
	der := []byte("leaf")
	f, key, c := testIssuer(t, der)
	now := time.Unix(c.Issued+1, 0)
	cutoff := c.Issued - 2
	old := directorySnapshot(activeDirectoryEntry(cutoff))
	must(t, fileguard.Store(path, old))
	f.Directory = directoryConfig(path, old)
	f.SAML = &samlPolicy{"urn:test:idp", "urn:test:sp", "urn:test:strong"}
	v, err := newVerifier(f)
	must(t, err)
	check := func(v *verifier, lookup, login int64, want bool) {
		t.Helper()
		c.Directory, err = json.Marshal(directoryMembership{"test-tenant", "group-01", lookup, c.Expires})
		must(t, err)
		c.SAML = &samlSession{*f.SAML, login, c.Expires, hashHex([]byte("assertion"))}
		raw, err := json.Marshal(c)
		must(t, err)
		got := v.allows(http.Header{"Authorization": {bearer(key, []byte(accessJOSE), raw)}}, c.Subject, der, now)
		if got != want {
			t.Fatal("wrong reauthorization result", want)
		}
	}
	check(v, cutoff+1, cutoff+1, true)
	check(v, cutoff, cutoff+1, false)
	check(v, cutoff+1, cutoff, false)
	next := directorySnapshot(activeDirectoryEntry(cutoff + 1))
	must(t, fileguard.Store(path, next))
	check(v, cutoff+1, cutoff+1, false)
	check(v, c.Issued, c.Issued, true)
	must(t, fileguard.Store(path, old))
	check(v, c.Issued, c.Issued, false)
	denied := directorySnapshot(suspension)
	must(t, fileguard.Store(path, denied))
	check(v, c.Issued, c.Issued, false)
	if _, err := newVerifier(f); err == nil {
		t.Fatal("restart accepted a changed file with its old pin")
	}
	// Neither a newer lookup nor file-only restoration lifts a suspension.
	must(t, fileguard.Store(path, next))
	check(v, c.Issued, c.Issued, false)
	f.Directory = directoryConfig(path, next)
	restored, err := newVerifier(f)
	must(t, err)
	check(restored, cutoff+1, cutoff+1, false)
	check(restored, c.Issued, c.Issued, true)
}

func TestDirectoryRevocationFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "grant")
	valid := directorySnapshot(activeDirectoryEntry(1))
	for _, state := range []string{
		`null`, `{}`, `{"state":"unknown"}`, `{"state":"active"}`, `{"state":"active","checked_after":-1}`,
		`{"state":"suspended","checked_after":1}`, `{"state":"suspended","role":"approver"}`,
		`{"state":"active","state":"suspended","checked_after":2}`, suspension + `,"unknown":` + suspension,
	} {
		raw := directorySnapshot(state)
		must(t, fileguard.Store(path, raw))
		if _, err := parseDirectory(directoryConfig(path, raw)); err != errConfig {
			t.Fatal("accepted invalid pinned state")
		}
	}
	for _, data := range []string{"null", "{}", `{"path":"relative","sha256":"invalid"}`} {
		cfg := strings.TrimSuffix(directoryExample, "}") + `,"revocations":` + data + "}"
		if _, err := parseDirectory([]byte(cfg)); err == nil {
			t.Fatal("ignored invalid profile")
		}
	}
	must(t, fileguard.Store(path, valid))
	p, err := parseDirectory(directoryConfig(path, valid))
	must(t, err)
	check := func(want bool) {
		t.Helper()
		if p.restrictions.allows(p, "subject-1", 2, nil) != want {
			t.Fatal("wrong file admission")
		}
	}
	check(true)
	for _, bad := range [][]byte{
		[]byte("{}"),
		bytes.Replace(valid, []byte("test-tenant"), []byte("other"), 1),
		bytes.Replace(valid, []byte("subject-1"), []byte("other"), 1),
		bytes.Repeat([]byte("x"), (256<<10)+1),
	} {
		must(t, fileguard.Store(path, bad))
		check(false)
	}
	must(t, fileguard.Store(path, valid))
	must(t, os.Chmod(path, 0644))
	check(false)
	must(t, os.Chmod(path, 0600))
	check(true)
	must(t, os.Rename(path, path+".moved"))
	check(false)
	must(t, os.Symlink(path+".moved", path))
	check(false)
}

func TestDirectoryRevocationIsolation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state")
	second := func(raw []byte) []byte {
		return bytes.Replace(raw, []byte(`"subject-1":`), []byte(`"subject-2":`+activeDirectoryEntry(1)+`,"subject-1":`), 1)
	}
	start := second(directorySnapshot(activeDirectoryEntry(1)))
	cfg := bytes.Replace(directoryConfig(path, start), []byte(`"subject-1":`), []byte(`"subject-2":"group-02","subject-1":`), 1)
	must(t, fileguard.Store(path, start))
	p, err := parseDirectory(cfg)
	must(t, err)
	must(t, fileguard.Store(path, second(directorySnapshot(suspension))))
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			if p.restrictions.allows(p, "subject-1", 2, nil) || !p.restrictions.allows(p, "subject-2", 2, nil) {
				t.Error("wrong subject restricted")
			}
		})
	}
	wg.Wait()
}

func TestDirectoryRevocationListener(t *testing.T) {
	cfg, clients := fixture(t)
	client := clients["analyst"]
	der := client.Transport.(*http.Transport).TLSClientConfig.Certificates[0].Certificate[0]
	f, key, c := testIssuer(t, der)
	path := filepath.Join(t.TempDir(), "restriction")
	start := directorySnapshot(activeDirectoryEntry(c.Issued - 1))
	must(t, fileguard.Store(path, start))
	f.Directory = directoryConfig(path, start)
	cfg.Federation = &f
	for i, m := range cfg.Tenants[0].Members {
		if m.Role == "analyst" {
			cfg.Tenants[0].Members[i].Subject = c.Subject
		}
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	must(t, err)
	cfg.Port = ln.Addr().(*net.TCPAddr).Port
	srv, err := configure(cfg)
	must(t, err)
	done := make(chan error, 1)
	go func() { done <- srv.ServeTLS(ln, "", "") }()
	defer func() {
		srv.Close()
		if err := <-done; err != http.ErrServerClosed {
			t.Error(err)
		}
	}()
	c.Directory, err = json.Marshal(directoryMembership{"test-tenant", "group-01", c.Issued, c.Expires})
	must(t, err)
	raw, err := json.Marshal(c)
	must(t, err)
	auth := bearer(key, []byte(accessJOSE), raw)
	check := func(want int, reuse bool) {
		t.Helper()
		req, err := http.NewRequest("GET", "https://"+srv.Addr+"/health", nil)
		must(t, err)
		req.Header.Set("Authorization", auth)
		var reused bool
		req = req.WithContext(httptrace.WithClientTrace(req.Context(), &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) { reused = info.Reused }}))
		res, err := client.Do(req)
		must(t, err)
		defer res.Body.Close()
		b, err := io.ReadAll(res.Body)
		must(t, err)
		if res.StatusCode != want || reuse != reused || bytes.Contains(b, []byte(c.Subject)) || bytes.Contains(b, []byte(path)) {
			t.Fatal("wrong console decision or disclosure", res.StatusCode)
		}
	}
	check(204, false)
	// Withdraw access while the decision body is being read. Use the
	// verified test chain so the second check is deterministic.
	leaf, err := x509.ParseCertificate(der)
	must(t, err)
	ca, err := os.ReadFile(cfg.CA)
	must(t, err)
	block, _ := pem.Decode(ca)
	issuer, err := x509.ParseCertificate(block.Bytes)
	must(t, err)
	ws := srv.Handler.(*service).users[hashHex(leaf.RawSubjectPublicKeyInfo)].ws
	n := 0
	d := decision{Index: &n, Revision: &n, Subject: subject(ws.portfolio.Findings[0]), Digest: ws.portfolio.Digest, Action: "request", Reason: "test"}
	body, err := json.Marshal(d)
	must(t, err)
	reader := &lateBody{Reader: bytes.NewReader(body), expire: func() { must(t, fileguard.Store(path, directorySnapshot(suspension))) }}
	req := httptest.NewRequest("POST", "/decision", reader)
	req.Host = srv.Addr
	req.TLS = &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{leaf, issuer}}}
	req.Header.Set("Authorization", auth)
	req.Header.Set("Origin", "https://"+srv.Addr)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Krino-Intent", "review")
	rec := httptest.NewRecorder()
	srv.Handler.ServeHTTP(rec, req)
	if rec.Code != 403 || reader.Len() != 0 || len(ws.events) != 0 {
		t.Fatal("late revocation not enforced")
	}
	check(403, true)
}
