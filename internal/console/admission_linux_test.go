package console

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json/v2"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

func TestActorBudget(t *testing.T) {
	at := time.Now()
	var a allowance
	if !a.acquire(at, false) || !a.acquire(at, true) || a.acquire(at, false) {
		t.Fatal("concurrent admission")
	}
	a.release()
	a.release()
	for range 11 {
		if !a.acquire(at, true) {
			t.Fatal("lost budget")
		}
		a.release()
	}
	if a.acquire(at, true) || a.acquire(at.Add(-time.Hour), true) || !a.acquire(at, false) {
		t.Fatal("write limit")
	}
	a.release()
	if !a.acquire(at.Add(time.Second), true) {
		t.Fatal("no refill")
	}
	a.release()
}

func TestAuthenticatedAPIBoundaries(t *testing.T) {
	c, clients := fixture(t)
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	must(t, err)
	c.Port = ln.Addr().(*net.TCPAddr).Port
	// Rotation must not multiply the account's request budget.
	viewer := &c.Tenants[0].Members[0]
	other := clients["unassigned"].Transport.(*http.Transport).TLSClientConfig.Certificates[0].Certificate[0]
	viewer.Next = publicHash(t, other)
	viewer.Retire = time.Now().Add(time.Hour).Format(time.RFC3339)
	srv, err := configure(c)
	must(t, err)
	done := make(chan error, 1)
	go func() { done <- srv.ServeTLS(ln, "", "") }()
	defer func() {
		srv.Close()
		if err := <-done; err != http.ErrServerClosed {
			t.Error(err)
		}
	}()
	base := "https://" + srv.Addr
	send := func(id, method, path string, headers http.Header, want int) string {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), method, base+path, nil)
		must(t, err)
		if headers != nil {
			req.Header = headers
		}
		res, err := clients[id].Do(req)
		must(t, err)
		defer res.Body.Close()
		b, err := io.ReadAll(res.Body)
		must(t, err)
		if res.StatusCode != want || res.Header.Get("Cache-Control") != "no-store" || want == 429 && res.Header.Get("Retry-After") != "1" || want >= 400 && (bytes.Contains(b, []byte("checkout")) || bytes.Contains(b, []byte("Forecast"))) {
			t.Fatalf("unexpected %s response %d want %d", path, res.StatusCode, want)
		}
		return string(b)
	}
	for _, h := range []http.Header{
		{"Authorization": {"Bearer invalid", "Bearer duplicate"}},
		{"Origin": {base, base}},
		{"Sec-Fetch-Site": {"cross-site"}},
		{"Content-Encoding": {"gzip"}},
	} {
		send("viewer", "GET", "/assessment.json", h, 403)
	}
	send("viewer", "GET", "/assessment%2ejson", nil, 403)
	send("viewer", "GET", "/history.json?tenant=beta", nil, 403)
	send("viewer", "POST", "/assessment.json", nil, 405)
	for range 12 {
		send("analyst", "POST", "/decision", nil, 403)
	}
	send("analyst", "POST", "/decision", nil, 429)
	send("analyst", "GET", "/health", nil, 204)
	svc := srv.Handler.(*service)
	limit := svc.users[viewer.Key].limit
	if limit != svc.users[viewer.Next].limit {
		t.Fatal("rotation bypasses throttling")
	}
	if !limit.acquire(time.Now(), false) || !limit.acquire(time.Now(), false) {
		t.Fatal("missing permits")
	}
	send("unassigned", "GET", "/history.json", nil, 429)
	send("other", "GET", "/history.json", nil, 200)
	limit.release()
	limit.release()
	send("unassigned", "GET", "/history.json", nil, 200)
	if !strings.Contains(send("monitor", "GET", "/metrics", nil, 200), "krino_console_rate_limited_total 2\n") ||
		!strings.Contains(send("second-monitor", "GET", "/metrics", nil, 200), "krino_console_rate_limited_total 0\n") {
		t.Fatal("tenant rate telemetry")
	}
}

func publicHash(t *testing.T, der []byte) string {
	cert, err := x509.ParseCertificate(der)
	must(t, err)
	return hashHex(cert.RawSubjectPublicKeyInfo)
}

func TestLateDecisionAuthorization(t *testing.T) {
	c, clients := fixture(t)
	ca, err := os.ReadFile(c.CA)
	must(t, err)
	block, _ := pem.Decode(ca)
	issuer, err := x509.ParseCertificate(block.Bytes)
	must(t, err)
	leaf, err := x509.ParseCertificate(clients["analyst"].Transport.(*http.Transport).TLSClientConfig.Certificates[0].Certificate[0])
	must(t, err)
	srv, err := configure(c)
	must(t, err)
	svc := srv.Handler.(*service)
	actor := svc.users[hashHex(leaf.RawSubjectPublicKeyInfo)]
	ws := actor.ws
	n := 0
	d := decision{Index: &n, Revision: &n, Subject: subject(ws.portfolio.Findings[0]), Digest: ws.portfolio.Digest, Action: "request", Reason: "lab"}
	data, err := json.Marshal(d)
	must(t, err)
	body := &lateBody{Reader: bytes.NewReader(data), expire: func() { leaf.NotAfter = time.Now().Add(-time.Second) }}
	req := httptest.NewRequest("POST", "/decision", body)
	req.Host = srv.Addr
	req.TLS = &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{leaf, issuer}}}
	req.Header.Set("Origin", "https://"+srv.Addr)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Krino-Intent", "review")
	w := httptest.NewRecorder()
	srv.Handler.ServeHTTP(w, req)
	if w.Code != 403 || body.Len() != 0 {
		t.Fatal("late expiry ignored", w.Code)
	}
	calls := 0
	_, err = ws.commit(t.Context(), actor.member, d, func() bool { calls++; return calls == 1 })
	if err != errAuthorization || calls != 2 {
		t.Fatal("did not authorize file publication")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err = ws.commit(ctx, actor.member, d, func() bool { return true })
	if err != errAuthorization || len(ws.events) != 0 {
		t.Fatal("committed denied or cancelled request")
	}
	if _, err := os.Stat(ws.path); !os.IsNotExist(err) {
		t.Fatal("published unauthorized data")
	}
}

type lateBody struct {
	*bytes.Reader
	expire func()
}

func (b *lateBody) Read(p []byte) (int, error) { b.expire(); return b.Reader.Read(p) }
