package console

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json/v2"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/radmike78/scanner/pkg/report"
)

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func fixture(t *testing.T) (config, map[string]*http.Client) {
	t.Helper()
	return fixtureWithRevocation(t, nil)
}

func fixtureWithRevocation(t *testing.T, revoked *big.Int) (config, map[string]*http.Client) {
	t.Helper()
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	must(t, os.Mkdir(state, 0700))
	save := func(name string, b []byte) string {
		path := filepath.Join(dir, name)
		must(t, os.WriteFile(path, b, 0600))
		return path
	}
	copyData := func(name string) string {
		b, err := os.ReadFile("../../testdata/" + name)
		must(t, err)
		return save(name, b)
	}
	now := time.Now()
	root, key, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign}
	if revoked != nil {
		ca.KeyUsage |= x509.KeyUsageCRLSign
	}
	der, err := x509.CreateCertificate(rand.Reader, ca, ca, root, key)
	must(t, err)
	ca, err = x509.ParseCertificate(der)
	must(t, err)
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	pemBytes := func(name string, data []byte) []byte { return pem.EncodeToMemory(&pem.Block{Type: name, Bytes: data}) }
	clients := map[string]*http.Client{}
	client := func(id string, certs ...tls.Certificate) {
		h := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, Certificates: certs, MinVersion: tls.VersionTLS13}}}
		t.Cleanup(h.CloseIdleConnections)
		clients[id] = h
	}
	client("anonymous")
	c := config{Schema: "krino.console/v1", Port: 4443, CA: save("ca.pem", pemBytes("CERTIFICATE", der)), State: state,
		Tenants: []tenant{{ID: "alpha", Results: copyData("results.json")}, {ID: "beta", Snapshot: copyData("portfolio.json")}}}
	for i, id := range []string{"server", "viewer", "analyst", "approver", "custodian", "other", "unassigned", "expired", "monitor", "second-monitor"} {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		must(t, err)
		leaf := &x509.Certificate{SerialNumber: big.NewInt(int64(i + 2)), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
		if i == 0 {
			leaf.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
			leaf.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		}
		if id == "viewer" && revoked != nil {
			policy, err := x509.ParseOID("1.3.6.1.4.1.32473.1")
			must(t, err)
			leaf.Policies = []x509.OID{policy}
		}
		if id == "expired" {
			leaf.NotAfter = now.Add(-time.Minute)
		}
		der, err := x509.CreateCertificate(rand.Reader, leaf, ca, pub, key)
		must(t, err)
		if i == 0 {
			keyBytes, err := x509.MarshalPKCS8PrivateKey(priv)
			must(t, err)
			c.Certificate = save("server.pem", pemBytes("CERTIFICATE", der))
			c.Key = save("server.key", pemBytes("PRIVATE KEY", keyBytes))
			continue
		}
		client(id, tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv})
		if id == "unassigned" {
			continue
		}
		cert, err := x509.ParseCertificate(der)
		must(t, err)
		m := member{ID: id, Role: id, Key: hashHex(cert.RawSubjectPublicKeyInfo)}
		target := 0
		if id == "second-monitor" {
			target = 1
			m.Role = "monitor"
		}
		if id == "other" {
			target = 1
			m.Role = "custodian"
		}
		if id == "expired" {
			m.Role = "viewer"
		}
		c.Tenants[target].Members = append(c.Tenants[target].Members, m)
	}
	if revoked != nil {
		list := &x509.RevocationList{Number: big.NewInt(1), ThisUpdate: now.Add(-time.Minute), NextUpdate: now.Add(time.Hour), RevokedCertificateEntries: []x509.RevocationListEntry{{SerialNumber: revoked, RevocationTime: now.Add(-time.Minute)}}}
		raw, err := x509.CreateRevocationList(rand.Reader, list, ca, key)
		must(t, err)
		c.ClientCRL = &crlFile{Path: save("client.crl", raw), Digest: hashHex(raw)}
	}
	return c, clients
}

func TestConsoleTLS(t *testing.T) {
	c, clients := fixture(t)
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	must(t, err)
	c.Port = ln.Addr().(*net.TCPAddr).Port
	server, err := configure(c)
	must(t, err)
	var logBuffer bytes.Buffer
	svc := server.Handler.(*service)
	svc.logger = eventLog(&logBuffer)
	base := "https://" + server.Addr
	done := make(chan error, 1)
	go func() { done <- server.ServeTLS(ln, "", "") }()
	t.Cleanup(func() {
		server.Close()
		if err := <-done; err != http.ErrServerClosed {
			t.Error(err)
		}
	})
	for _, id := range []string{"anonymous", "expired"} {
		if res, err := clients[id].Get(base + "/"); err == nil {
			res.Body.Close()
			t.Fatal("unverified TLS accepted", id)
		}
	}
	request := func(who, path, body, origin string, status int) string {
		t.Helper()
		method := "GET"
		if body != "" {
			method = "POST"
		}
		req, err := http.NewRequest(method, base+path, strings.NewReader(body))
		must(t, err)
		if origin != "" {
			req.Header.Set("Origin", origin)
			req.Header.Set("X-Krino-Intent", "review")
			req.Header.Set("Content-Type", "application/json")
		}
		res, err := clients[who].Do(req)
		must(t, err)
		defer res.Body.Close()
		b, err := io.ReadAll(res.Body)
		must(t, err)
		if res.StatusCode != status || res.Header.Get("Cache-Control") != "no-store" ||
			res.Header.Get("X-Content-Type-Options") != "nosniff" || res.Header.Get("Referrer-Policy") != "no-referrer" ||
			res.Header.Get("Cross-Origin-Resource-Policy") != "same-origin" || res.Header.Get("Cross-Origin-Opener-Policy") != "same-origin" ||
			res.Header.Get("Access-Control-Allow-Origin") != "" || !strings.Contains(res.Header.Get("Content-Security-Policy"), "frame-ancestors 'none'") {
			t.Fatalf("%s %s got %d expected %d", who, path, res.StatusCode, status)
		}
		return string(b)
	}
	get := func(user, path string, status int) string { return request(user, path, "", "", status) }
	get("unassigned", "/ready", 403)
	get("viewer", "/metrics", 403)
	if !strings.Contains(get("monitor", "/metrics", 200), "krino_console_access_denials_total 1\n") ||
		!strings.Contains(get("second-monitor", "/metrics", 200), "krino_console_access_denials_total 0\n") {
		t.Fatal("authentication failure or another tenant contaminated access counters")
	}
	for _, path := range []string{"/", "/history.json", "/assessment.json", "/assessment.xlsx", "/assessment.csv", "/assessment.sarif", "/source/test", "/decision", "/metrics?tenant=beta"} {
		get("monitor", path, 403)
	}
	for _, actor := range []string{"analyst", "viewer", "custodian", "approver", "unassigned"} {
		get(actor, "/metrics", 403)
	}
	get("monitor", "/health", 204)
	get("monitor", "/ready", 204)
	request("monitor", "/metrics", "{}", base, 403)
	request("monitor", "/decision", "{}", base, 403)
	get("viewer", "/ready", 204)
	get("viewer", "/health", 204)
	get("viewer", "/?tenant=beta", 403)
	get("viewer", "/decision", 403)
	page := get("viewer", "/", 200)
	if !strings.Contains(page, "Demo checkout") || strings.Contains(page, "Forecast") || strings.Contains(page, "example.invalid") {
		t.Fatal("wrong workspace data")
	}
	for _, path := range []string{"/", "/assessment.json", "/assessment.csv", "/assessment.sarif"} {
		if data := get("other", path, 200); !strings.Contains(data, "Forecast") || strings.Contains(data, "Demo checkout") {
			t.Fatal("tenant leak")
		}
	}
	if !strings.HasPrefix(get("analyst", "/assessment.xlsx", 200), "PK") {
		t.Fatal("invalid Excel attachment")
	}
	ws, err := loadWorkspace(c.Tenants[0], c.State)
	must(t, err)
	if len(ws.sources) != 5 {
		t.Fatal("source count", len(ws.sources))
	}
	for k := range ws.sources {
		path := "/source/" + k
		if hashHex([]byte(get("custodian", path, 200))) != k {
			t.Fatal("source modified")
		}
		for _, id := range []string{"other", "viewer", "analyst", "approver"} {
			get(id, path, 404)
		}
	}
	command := func(idx, rev int, action string) string {
		d := decision{Index: &idx, Revision: &rev, Action: action, Digest: ws.portfolio.Digest, Reason: "Synthetic review", Subject: subject(ws.portfolio.Findings[idx])}
		b, err := json.Marshal(d)
		must(t, err)
		return string(b)
	}
	start := command(0, 0, "request")
	for _, id := range []string{"viewer", "custodian", "other"} {
		request(id, "/decision", start, base, 403)
	}
	for _, origin := range []string{"", "https://example.invalid"} {
		request("analyst", "/decision", start, origin, 403)
	}
	post := func(id, body string, status int) { request(id, "/decision", body, base, status) }
	post("analyst", strings.Repeat("x", 2049), 413)
	post("analyst", strings.Replace(start, "{", `{"actor":"approver",`, 1), 400)
	post("analyst", strings.Replace(start, "{", `{"index":0,`, 1), 400)
	post("analyst", strings.Replace(start, ws.portfolio.Digest, "other", 1), 409)
	post("approver", start, 409)
	post("analyst", command(1, 0, "request"), 409)
	post("analyst", start, 200)
	post("analyst", start, 409)
	post("analyst", command(0, 1, "approve"), 409)
	post("approver", command(0, 1, "reject"), 200)
	post("analyst", command(0, 2, "request"), 200)
	post("approver", command(0, 3, "approve"), 200)
	post("approver", command(0, 4, "approve"), 409)
	stats := get("monitor", "/metrics", 200)
	second := get("second-monitor", "/metrics", 200)
	if !strings.Contains(stats, "krino_console_review_events 4\n") || !strings.Contains(stats, "krino_console_committed_transitions_total 4\n") || !strings.Contains(second, "krino_console_review_events 0\n") || !strings.Contains(second, "krino_console_committed_transitions_total 0\n") {
		t.Fatal("unscoped metrics")
	}
	for _, event := range []string{"client_rejected", "client_authenticated", "access_denied"} {
		if !strings.Contains(logBuffer.String(), event) {
			t.Fatal("missing event", event)
		}
	}
	if strings.Count(logBuffer.String(), "review_committed") != 4 {
		t.Fatal("missing event logs")
	}
	for _, secret := range []string{"alpha", "beta", "Synthetic review", "Demo checkout", "analyst", ws.portfolio.Digest, c.Tenants[0].Members[1].Key} {
		if strings.Contains(stats+second+logBuffer.String(), secret) {
			t.Fatal("sensitive operation metadata")
		}
	}
	audit := get("viewer", "/history.json", 200)
	if !strings.Contains(audit, "Synthetic review") || strings.Contains(audit, c.Tenants[0].Members[1].Key) || strings.Contains(get("other", "/history.json", 200), "Synthetic review") {
		t.Fatal("unscoped history export")
	}
	if strings.Contains(get("other", "/", 200), "Synthetic review") {
		t.Fatal("foreign history")
	}
	restored, err := loadWorkspace(c.Tenants[0], c.State)
	must(t, err)
	if len(restored.events) != 4 || restored.last[0].Action != "approve" {
		t.Fatal("lost state")
	}
	info, err := os.Stat(ws.path)
	must(t, err)
	if info.Mode().Perm() != 0600 {
		t.Fatal("ledger permissions")
	}
	data, err := os.ReadFile(ws.path)
	must(t, err)
	must(t, os.WriteFile(ws.path, bytes.Replace(data, []byte("alpha"), []byte("beta"), 1), 0600))
	if _, err = configure(c); err == nil {
		t.Fatal("accepted wrong tenant ledger")
	}
}

func TestConsoleRecovery(t *testing.T) {
	c, _ := fixture(t)
	lock, err := lockState(c.State)
	must(t, err)
	if _, err = lockState(c.State); err == nil {
		t.Fatal("parallel state writer")
	}
	must(t, lock.Close())
	ws, err := loadWorkspace(c.Tenants[0], c.State)
	must(t, err)
	i := 0
	d := decision{Index: &i, Revision: &i, Digest: ws.portfolio.Digest, Subject: subject(ws.portfolio.Findings[0]), Action: "request", Reason: "Test request"}
	m := c.Tenants[0].Members[1]
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() { _, _ = ws.decide(m, d); _, _ = ws.history() })
	}
	wg.Wait()
	if len(ws.events) != 1 {
		t.Fatal("lost concurrency control")
	}
	rev := 1
	d.Action = "approve"
	d.Revision = &rev
	m.Role = "approver"
	if _, err := ws.decide(m, d); err == nil {
		t.Fatal("self approval")
	}
	m.ID = "renamed"
	if _, err := ws.decide(m, d); err == nil {
		t.Fatal("same key self approval")
	}
	must(t, os.WriteFile(ws.path, []byte("{"), 0600))
	if _, err := loadWorkspace(c.Tenants[0], c.State); err == nil {
		t.Fatal("reset corrupt history")
	}
}

func TestConfigRejection(t *testing.T) {
	c, _ := fixture(t)
	check := func(c config) {
		if _, err := configure(c); err == nil {
			t.Error("accepted unsafe configuration")
		}
	}
	c.Port = 80
	check(c)
	c.Port = 4443
	c.Tenants[1].Members[0].Key = c.Tenants[0].Members[0].Key
	check(c)
	c.Tenants = c.Tenants[:1]
	c.Tenants[0].Members[0].Role = "admin"
	check(c)
	c.Tenants[0].Members[0].Role = "viewer"
	must(t, os.Chmod(c.Key, 0644))
	check(c)
	b, err := json.Marshal(c)
	must(t, err)
	file := filepath.Join(c.State, "console.json")
	must(t, os.WriteFile(file, b, 0600))
	if Serve(context.Background(), file) == nil {
		t.Fatal("unsafe permissions")
	}
}

func TestReviewOrderAndEscaping(t *testing.T) {
	p := &report.Portfolio{Scope: "</template><script>example()</script>"}
	var b bytes.Buffer
	must(t, Render(&b, p, Session{}))
	if strings.Contains(b.String(), p.Scope) || !strings.Contains(b.String(), "connect-src 'none'") || strings.Contains(b.String(), "unsafe-inline") {
		t.Fatal("unsafe inline document")
	}
	for _, tc := range []struct {
		s     string
		epss  float64
		level string
	}{{"low", 0, "Routine"}, {"critical", 0, "Urgent"}, {"medium", .15, "High"}, {"low", .7, "Urgent"}, {"", 0, "Review"}} {
		f := report.Instance{Evidence: []report.Evidence{{Severity: tc.s, EPSS: &tc.epss}}}
		if got := report.Rank(f); got.Level != tc.level || len(got.Reasons) < 2 {
			t.Fatal(fmt.Sprint(got))
		}
	}
}

func BenchmarkReadyLedger(b *testing.B) {
	ws := workspace{events: make([]Event, maxEvents)}
	b.ReportAllocs()
	for b.Loop() {
		if n, ok := ws.probe(); !ok || n != maxEvents {
			b.Fatal("readiness")
		}
	}
}

// Direct state-machine tests supply their own principal outside HTTP.
func (ws *workspace) decide(m member, d decision) (Event, error) {
	return ws.commit(context.Background(), m, d, func() bool { return true })
}
