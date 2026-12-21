package console

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json/v2"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestBrowserLogin(t *testing.T) {
	for _, code := range []string{"bad", "wrong-user", "ok"} {
		t.Run(code, func(t *testing.T) { browserExchange(t, code) })
	}
}

func browserExchange(t *testing.T, code string) {
	c, clients := fixture(t)
	client := clients["analyst"]
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	der := client.Transport.(*http.Transport).TLSClientConfig.Certificates[0].Certificate[0]
	f, key, claims := testIssuer(t, der)
	f.Issuer = "https://example.com"
	claims.Issuer = f.Issuer
	starts := make(chan url.Values, 1)
	issuer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var pending url.Values
		select {
		case pending = <-starts:
		default:
			t.Error("unsolicited exchange")
			return
		}
		if r.ParseForm() != nil {
			t.Error("bad form")
			return
		}
		hash := sha256.Sum256([]byte(r.Form.Get("code_verifier")))
		if r.Method != "POST" || r.URL.Path != "/token" || r.Form.Get("grant_type") != "authorization_code" || r.Form.Get("client_id") != f.Client || r.Form.Get("redirect_uri") != pending.Get("redirect_uri") || base64.RawURLEncoding.EncodeToString(hash[:]) != pending.Get("code_challenge") || r.Header.Get("Cookie") != "" || r.Header.Get("Authorization") != "" {
			t.Error("invalid PKCE exchange")
			return
		}
		at := claims
		at.Issued = time.Now().Unix()
		at.Expires = at.Issued + 90
		nonce := pending.Get("nonce")
		if r.Form.Get("code") == "bad" {
			nonce = "mismatch"
		}
		if r.Form.Get("code") == "wrong-user" {
			at.Subject = "someone-else"
		}
		access, _ := json.Marshal(at)
		id, _ := json.Marshal(idClaims{Issuer: f.Issuer, Subject: at.Subject, Audience: f.Client, Nonce: nonce, Expiry: at.Expires, Issued: at.Issued})
		out, _ := json.Marshal(deviceTokens{Type: "Bearer", Seconds: 90, Access: strings.TrimPrefix(bearer(key, []byte(accessJOSE), access), "Bearer "), ID: strings.TrimPrefix(bearer(key, []byte(`{"alg":"EdDSA","typ":"JWT","kid":"one"}`), id), "Bearer ")})
		w.Header().Set("Content-Type", "application/json")
		w.Write(out)
	}))
	defer issuer.Close()
	ca := filepath.Join(filepath.Dir(c.CA), "browser.pem")
	must(t, os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: issuer.Certificate().Raw}), 0600))
	c.Federation = &f
	for i, m := range c.Tenants[0].Members {
		if m.ID == "analyst" {
			c.Tenants[0].Members[i].Subject = claims.Subject
		}
	}
	c.Browser = &browserConfig{Authorize: f.Issuer + "/authorize", Token: "https://example.com.attacker.test/token", CA: ca}
	if _, err := configure(c); err == nil {
		t.Fatal("accepted different issuer")
	}
	c.Browser.Token = f.Issuer + "/token"
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	must(t, err)
	defer ln.Close()
	c.Port = ln.Addr().(*net.TCPAddr).Port
	server, err := configure(c)
	must(t, err)
	b := server.Handler.(*service).browser
	tr := b.client.Transport.(*http.Transport)
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", issuer.Listener.Addr().String())
	}
	defer tr.CloseIdleConnections()
	go server.ServeTLS(ln, "", "")
	defer server.Close()
	site := "https://" + server.Addr
	req := func(actor, method, path, origin, form string, cookie *http.Cookie, header string, want int) *http.Response {
		t.Helper()
		r, err := http.NewRequest(method, site+path, strings.NewReader(form))
		must(t, err)
		if origin != "" {
			r.Header.Set("Origin", origin)
		}
		if form != "" {
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		if cookie != nil {
			r.AddCookie(cookie)
		}
		if header != "" {
			r.Header.Set(header, "sign-out")
		}
		res, err := clients[actor].Do(r)
		must(t, err)
		defer res.Body.Close()
		raw, err := io.ReadAll(res.Body)
		must(t, err)
		if res.StatusCode != want || strings.Contains(string(raw), claims.Subject) || cookie != nil && strings.Contains(string(raw), cookie.Value) {
			t.Fatalf("%s %s returned %d, expected %d or secret in body", method, path, res.StatusCode, want)
		}
		return res
	}
	req("viewer", "GET", "/sign-in", "", "", nil, "", 403)
	req("analyst", "GET", "/sign-in", "", "", nil, "", 200)
	req("analyst", "POST", "/sign-in", "https://evil.example", "", nil, "", 403)
	req("analyst", "GET", "/assessment.json", "", "", nil, "", 403)
	var session *http.Cookie
	{
		start := req("analyst", "POST", "/sign-in", site, "", nil, "", 303)
		target, err := start.Location()
		must(t, err)
		q := target.Query()
		challenge := start.Cookies()[0]
		if target.Host != "example.com" || q.Get("code_challenge_method") != "S256" || q.Get("response_mode") != "form_post" || q.Get("redirect_uri") != site+"/oidc/return" || !challenge.Secure || !challenge.HttpOnly || challenge.SameSite != http.SameSiteStrictMode {
			t.Fatal("invalid challenge")
		}
		starts <- q
		form := url.Values{"state": {q.Get("state")}, "code": {code}}.Encode()
		if code == "bad" {
			req("analyst", "POST", "/oidc/return", site, form, challenge, "", 403)
			req("analyst", "POST", "/oidc/confirm", site, "", challenge, "", 403)
		}
		want := 403
		if code == "ok" {
			want = 303
		}
		callback := req("analyst", "POST", "/oidc/return", f.Issuer, form, nil, "", 200)
		if len(callback.Cookies()) != 0 {
			t.Fatal("cross-origin callback issued a session")
		}
		req("analyst", "POST", "/oidc/return", f.Issuer, form, nil, "", 403)
		req("analyst", "POST", "/oidc/confirm", site, "", nil, "", 403)
		req("analyst", "POST", "/oidc/confirm", f.Issuer, "", challenge, "", 403)
		finish := req("analyst", "POST", "/oidc/confirm", site, "", challenge, "", want)
		req("analyst", "POST", "/oidc/confirm", site, "", challenge, "", 403)
		if code == "ok" {
			session = finish.Cookies()[1]
			if session.Name != sessionCookie || !session.Secure || !session.HttpOnly || session.SameSite != http.SameSiteStrictMode || session.MaxAge > 90 {
				t.Fatal("session cookie")
			}
			req("analyst", "POST", "/oidc/return", f.Issuer, form, challenge, "", 403)
		}
	}
	if code != "ok" {
		return
	}
	req("analyst", "GET", "/assessment.json", "", "", session, "", 200)
	req("analyst", "GET", "/", "", "", session, "", 200)
	req("analyst", "GET", "/", "", "", session, "Authorization", 403)
	req("viewer", "GET", "/", "", "", session, "", 403)
	req("analyst", "POST", "/sign-out", site, "", session, "", 403)
	req("analyst", "POST", "/sign-out", site, "", session, "X-Krino-Intent", 204)
	req("analyst", "GET", "/assessment.json", "", "", session, "", 403)
}
