package console

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json/v2"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// Explicit opt-in for an authorization server that authenticates the user's
// mTLS certificate at the browser endpoint and binds it to the access grant.
// Cookies index a single local session. They never replace client certificates.
type browserConfig struct {
	Authorize string `json:"authorization_endpoint"`
	Token     string `json:"token_endpoint"`
	CA        string `json:"issuer_ca"`
}

const challengeCookie = "__Host-krino-challenge"
const sessionCookie = "__Host-krino-session"

type loginChallenge struct {
	secret, state, nonce, pkce, code string
	started                          time.Time
}
type signedSession struct {
	secret, access string
	until          time.Time
}
type browserLogin struct {
	mu               sync.Mutex
	config           browserConfig
	origin, callback string
	client           *http.Client
	pending          map[string]loginChallenge
	active           map[string]signedSession
}

func openBrowserLogin(cfg browserConfig, v *verifier, host string) (*browserLogin, error) {
	if v == nil {
		return nil, errConfig
	}
	issuer := v.config.Issuer
	if len(issuer) > 512 || !issuerURL.MatchString(issuer) || strings.Contains(issuer, "/.") || strings.HasSuffix(issuer, "/") || cfg.Authorize == cfg.Token {
		return nil, errConfig
	}
	for _, endpoint := range []string{cfg.Authorize, cfg.Token} {
		if len(endpoint) > 512 || !issuerURL.MatchString(endpoint) || strings.Contains(endpoint, "/.") || !strings.HasPrefix(endpoint, issuer+"/") {
			return nil, errConfig
		}
	}
	u, err := url.Parse(issuer)
	if err != nil || u.Hostname() == "127.0.0.1" {
		return nil, errConfig
	}
	client, err := deviceClient(cfg.CA, tls.Certificate{})
	if err != nil {
		return nil, errConfig
	}
	// Public PKCE client. The server must never send its own private key or
	// impersonate the client certificate from the incoming browser connection.
	client.Transport.(*http.Transport).TLSClientConfig.Certificates = nil
	return &browserLogin{config: cfg, origin: "https://" + u.Host, callback: "https://" + host + "/oidc/return", client: client, pending: map[string]loginChallenge{}, active: map[string]signedSession{}}, nil
}
func loginSecret() string {
	var raw [32]byte
	rand.Read(raw[:])
	return base64.RawURLEncoding.EncodeToString(raw[:])
}
func browserCookie(w http.ResponseWriter, name, secret string, lifetime int) {
	http.SetCookie(w, &http.Cookie{Name: name, Value: secret, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode, MaxAge: lifetime})
}

func (b *browserLogin) lookup(r *http.Request, now time.Time) (signedSession, bool) {
	if b == nil || len(r.Header.Values("Authorization")) != 0 {
		return signedSession{}, false
	}
	cookies := r.CookiesNamed(sessionCookie)
	if len(cookies) != 1 || len(cookies[0].Value) != 43 {
		return signedSession{}, false
	}
	cert := hashHex(r.TLS.VerifiedChains[0][0].Raw)
	b.mu.Lock()
	defer b.mu.Unlock()
	session, ok := b.active[cert]
	if !ok || !now.Before(session.until) {
		delete(b.active, cert)
		return signedSession{}, false
	}
	return session, session.secret == hashHex([]byte(cookies[0].Value))
}
func (b *browserLogin) expires(r *http.Request, now time.Time) string {
	if session, ok := b.lookup(r, now); ok {
		return session.until.UTC().Format(time.RFC3339)
	}
	return ""
}
func (b *browserLogin) begin(w http.ResponseWriter, cert, clientID string, now time.Time) bool {
	secret := loginSecret()
	attempt := loginChallenge{secret: hashHex([]byte(secret)), state: loginSecret(), nonce: loginSecret(), pkce: loginSecret(), started: now}
	b.mu.Lock()
	for key, challenge := range b.pending {
		if now.Sub(challenge.started) >= 2*time.Minute {
			delete(b.pending, key)
		}
	}
	for key, session := range b.active {
		if !now.Before(session.until) {
			delete(b.active, key)
		}
	}
	// Bound retained state independently of the number of reissued certificates.
	if len(b.pending) >= 2048 || len(b.active) >= 2048 {
		b.mu.Unlock()
		return false
	}
	b.pending[cert] = attempt
	b.mu.Unlock()
	digest := sha256.Sum256([]byte(attempt.pkce))
	q := url.Values{"response_type": {"code"}, "response_mode": {"form_post"}, "redirect_uri": {b.callback},
		"client_id": {clientID}, "scope": {"openid krino"}, "state": {attempt.state}, "nonce": {attempt.nonce},
		"code_challenge_method": {"S256"}, "code_challenge": {base64.RawURLEncoding.EncodeToString(digest[:])}}
	browserCookie(w, challengeCookie, secret, 120)
	w.Header().Set("Location", b.config.Authorize+"?"+q.Encode())
	w.WriteHeader(http.StatusSeeOther)
	return true
}

// Keep the cross-site form POST separate from the same-origin action.
// The issuer receives no browser cookie and cannot create a local session.
func (b *browserLogin) returned(w http.ResponseWriter, r *http.Request, cert string, now time.Time) bool {
	if len(r.Header.Values("Content-Type")) != 1 || r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" {
		return false
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if r.ParseForm() != nil || len(r.PostForm) != 2 || len(r.PostForm["state"]) != 1 || len(r.PostForm["code"]) != 1 {
		return false
	}
	code := r.PostForm.Get("code")
	if !identifier(code) {
		return false
	}
	b.mu.Lock()
	attempt, ok := b.pending[cert]
	if !ok || attempt.secret == "" || attempt.code != "" || attempt.state != r.PostForm.Get("state") || now.Before(attempt.started) || now.Sub(attempt.started) >= 2*time.Minute {
		b.mu.Unlock()
		return false
	}
	attempt.code = code
	b.pending[cert] = attempt
	b.mu.Unlock()
	return true
}

func (b *browserLogin) redeem(s *service, w http.ResponseWriter, r *http.Request, user principal, cert string, now time.Time) bool {
	cookies := r.CookiesNamed(challengeCookie)
	if len(cookies) != 1 || len(cookies[0].Value) != 43 {
		return false
	}
	b.mu.Lock()
	attempt, ok := b.pending[cert]
	if !ok || attempt.code == "" || attempt.secret != hashHex([]byte(cookies[0].Value)) || now.Before(attempt.started) || now.Sub(attempt.started) >= 2*time.Minute {
		b.mu.Unlock()
		return false
	}
	// Replace the challenge with a consumed marker before any network I/O.
	// A sign-out or newer login while we wait invalidates the in-flight attempt.
	b.pending[cert] = loginChallenge{state: attempt.state, started: attempt.started}
	b.mu.Unlock()
	browserCookie(w, challengeCookie, "", -1)
	v := s.verifier
	vals := url.Values{"grant_type": {"authorization_code"}, "code": {attempt.code}, "code_verifier": {attempt.pkce}, "client_id": {v.config.Client}, "redirect_uri": {b.callback}}
	raw, status, err := exchange(r.Context(), b.client, b.config.Token, vals, "")
	var tokens deviceTokens
	if err != nil || status != 200 || json.Unmarshal(raw, &tokens, json.RejectUnknownMembers(true)) != nil || tokens.Type != "Bearer" || tokens.Seconds <= 0 || tokens.Seconds > 300 || tokens.Scope != "" && tokens.Scope != "krino" {
		return false
	}
	now = time.Now()
	auth := "Bearer " + tokens.Access
	current, ok := s.certificatePrincipal(r, now)
	if !ok || current != user || !v.allows(http.Header{"Authorization": {auth}}, user.Subject, r.TLS.VerifiedChains[0][0].Raw, now) || !v.idToken(tokens.ID, user.Subject, attempt.nonce, tokens.Access, attempt.started, now) {
		return false
	}
	// Both JWS envelopes have been authenticated above. Cap local validity
	// at the earliest issuer deadline and the certificate expiry.
	access, _ := canonical(strings.Split(tokens.Access, ".")[1])
	id, _ := canonical(strings.Split(tokens.ID, ".")[1])
	var claims accessToken
	var identity idClaims
	if json.Unmarshal(access, &claims) != nil || json.Unmarshal(id, &identity) != nil || claims.Issued < attempt.started.Unix() {
		return false
	}
	until := min(claims.Expires, identity.Expiry, now.Unix()+int64(tokens.Seconds), r.TLS.VerifiedChains[0][0].NotAfter.Unix())
	if until <= now.Unix() {
		return false
	}
	secret := loginSecret()
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.active) >= 2048 || b.pending[cert].state != attempt.state || now.Sub(attempt.started) >= 2*time.Minute {
		return false
	}
	delete(b.pending, cert)
	b.active[cert] = signedSession{secret: hashHex([]byte(secret)), access: auth, until: time.Unix(until, 0)}
	browserCookie(w, sessionCookie, secret, int(until-now.Unix()))
	return true
}

func (s *service) handleLogin(w http.ResponseWriter, r *http.Request, now time.Time) int {
	user, ok := s.certificatePrincipal(r, now)
	b := s.browser
	if !ok || user.Subject == "" || user.Role == "monitor" || len(r.Header.Values("Authorization")) != 0 {
		return 403
	}
	if !user.limit.acquire(now, r.Method != "GET") {
		return 429
	}
	defer user.limit.release()
	select {
	case s.slots <- struct{}{}:
		defer func() { <-s.slots }()
	default:
		return 503
	}
	cert := hashHex(r.TLS.VerifiedChains[0][0].Raw)
	origin := "https://" + s.host
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	const style = `body{color-scheme:light dark;background:Canvas;color:CanvasText;font:1rem/1.5 system-ui}main{max-width:25rem;margin:15vh auto;padding:2rem;border:1px solid GrayText;border-radius:1rem}button,a{display:inline-block;font:inherit;background:#114aa2;color:white;border:0;border-radius:.5rem;padding:.8rem 1rem;cursor:pointer}`
	h.Set("Referrer-Policy", "same-origin")
	h.Set("Content-Security-Policy", "style-src 'sha256-"+hash(style)+"'; default-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self' "+b.origin)
	if r.Method == "GET" && r.URL.Path == "/sign-in" && r.ContentLength == 0 && len(r.TransferEncoding) == 0 {
		if _, err := io.WriteString(w, `<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Sign in · Krino</title><style>`+style+`</style><main><h1>Krino</h1><form action="/sign-in" method="post"><button>Sign in with your organization</button></form></main></html>`); err != nil {
			return 500
		}
		return 0
	}
	if r.Method != "POST" || len(r.Header.Values("Origin")) != 1 {
		return 403
	}
	if r.URL.Path == "/oidc/return" {
		if r.Header.Get("Origin") != b.origin || !b.returned(w, r, cert, now) {
			return 403
		}
		if _, err := io.WriteString(w, `<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Continue to Krino</title><style>`+style+`</style><main><h1>Krino</h1><form action="/oidc/confirm" method="post"><button>Continue to Krino</button></form></main></html>`); err != nil {
			return 500
		}
		return 0
	}
	if r.Header.Get("Origin") != origin || r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
		return 403
	}
	if r.URL.Path == "/oidc/confirm" {
		if !b.redeem(s, w, r, user, cert, now) {
			return 403
		}
		s.event("browser_signed_in")
		w.Header().Set("Location", "/")
		w.WriteHeader(http.StatusSeeOther)
		return 0
	}
	if r.URL.Path == "/sign-in" {
		if !b.begin(w, cert, s.verifier.config.Client, now) {
			return 503
		}
		return 0
	}
	if len(r.Header.Values("X-Krino-Intent")) != 1 || r.Header.Get("X-Krino-Intent") != "sign-out" {
		return 403
	}
	session, valid := b.lookup(r, now)
	if !valid {
		return 403
	}
	b.mu.Lock()
	if b.active[cert].secret == session.secret {
		delete(b.active, cert)
		delete(b.pending, cert)
	}
	b.mu.Unlock()
	browserCookie(w, sessionCookie, "", -1)
	browserCookie(w, challengeCookie, "", -1)
	s.event("browser_signed_out")
	w.WriteHeader(http.StatusNoContent)
	return 0
}
