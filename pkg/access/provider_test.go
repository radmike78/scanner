package access

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

// vouched is who a provider said signed in, with the roles its own rules
// give them, as the console works out afterwards.
type vouched struct {
	Identity
	Roles []Role
}

func roled(p Provider, id Identity, err error) (vouched, error) {
	if err != nil {
		return vouched{}, err
	}
	v := vouched{Identity: id, Roles: p.direct(id.Groups, id.Email)}
	if len(v.Roles) == 0 {
		return v, ErrNoRole
	}
	return v, nil
}

// provider is an identity provider for tests. It signs real tokens with
// real keys; what it puts in them is up to each test.
type provider struct {
	t      *testing.T
	srv    *httptest.Server
	rsa    *rsa.PrivateKey
	ec     *ecdsa.PrivateKey
	ed     ed25519.PrivateKey
	token  func(nonce string) string
	seen   url.Values // what the last trade of a code carried
	basic  [2]string
	nonces map[string]string // code -> nonce
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func newProvider(t *testing.T) *provider {
	t.Helper()
	p := &provider{t: t, nonces: map[string]string{}}
	var err error
	if p.rsa, err = rsa.GenerateKey(rand.Reader, 2048); err != nil {
		t.Fatal(err)
	}
	if p.ec, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
		t.Fatal(err)
	}
	if _, p.ed, err = ed25519.GenerateKey(rand.Reader); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	p.srv = httptest.NewServer(mux)
	t.Cleanup(p.srv.Close)
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"issuer": p.srv.URL, "authorization_endpoint": p.srv.URL + "/authorize",
			"token_endpoint": p.srv.URL + "/token", "jwks_uri": p.srv.URL + "/keys"})
	})
	mux.HandleFunc("/keys", func(w http.ResponseWriter, _ *http.Request) {
		ecBytes, _ := p.ec.PublicKey.Bytes()
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{
			{"kty": "RSA", "kid": "r1", "use": "sig", "n": b64(p.rsa.N.Bytes()), "e": "AQAB"},
			{"kty": "EC", "kid": "e1", "crv": "P-256", "x": b64(ecBytes[1:33]), "y": b64(ecBytes[33:])},
			{"kty": "OKP", "kid": "d1", "crv": "Ed25519", "x": b64(p.ed.Public().(ed25519.PublicKey))},
			{"kty": "RSA", "kid": "enc", "use": "enc", "n": b64(p.rsa.N.Bytes()), "e": "AQAB"},
		}})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		p.seen = r.PostForm
		u, pw, _ := r.BasicAuth()
		p.basic = [2]string{u, pw}
		nonce, ok := p.nonces[r.PostForm.Get("code")]
		if !ok {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid_grant", "error_description": "internal detail that must not reach a page"})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"id_token": p.token(nonce), "token_type": "Bearer", "access_token": "unused"})
	})
	return p
}

// sign makes a token. alg picks the key; "none" and "HS256" make the two
// kinds of token that must never be believed.
func (p *provider) sign(alg, kid string, claims map[string]any) string {
	head, _ := json.Marshal(map[string]string{"alg": alg, "kid": kid, "typ": "JWT"})
	body, _ := json.Marshal(claims)
	msg := b64(head) + "." + b64(body)
	sum := sha256.Sum256([]byte(msg))
	var sig []byte
	var err error
	switch alg {
	case "RS256":
		sig, err = rsa.SignPKCS1v15(rand.Reader, p.rsa, crypto.SHA256, sum[:])
	case "PS256":
		sig, err = rsa.SignPSS(rand.Reader, p.rsa, crypto.SHA256, sum[:], &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
	case "ES256":
		r, s, e := ecdsa.Sign(rand.Reader, p.ec, sum[:])
		err = e
		sig = make([]byte, 64)
		r.FillBytes(sig[:32])
		s.FillBytes(sig[32:])
	case "EdDSA":
		sig = ed25519.Sign(p.ed, []byte(msg))
	case "HS256":
		// The classic confusion: the public key used as a shared secret.
		m := hmac.New(sha256.New, p.rsa.N.Bytes())
		m.Write([]byte(msg))
		sig = m.Sum(nil)
	case "none":
	}
	if err != nil {
		p.t.Fatal(err)
	}
	return msg + "." + b64(sig)
}

func (p *provider) claims(nonce string) map[string]any {
	now := time.Now().Unix()
	return map[string]any{"iss": p.srv.URL, "aud": "krino", "sub": "u-123", "iat": now, "exp": now + 300, "nonce": nonce,
		"preferred_username": "Ada.L", "name": "Ada Lovelace", "email": "Ada@Example.com", "email_verified": true, "groups": []string{"staff", "platform"}}
}

func (p *provider) client(t *testing.T, cfg Provider) *OIDC {
	t.Helper()
	cfg.Name, cfg.Kind, cfg.Issuer, cfg.ClientID = "sso", KindOIDC, p.srv.URL, "krino"
	if err := cfg.check(func(r Role) bool { return r.BuiltIn() }); err != nil {
		t.Fatal(err)
	}
	s, err := NewOIDC(cfg, "https://krino.example.com/auth/provider/return")
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// through does what a browser and the provider do between Begin and Finish.
func (p *provider) through(t *testing.T, s *OIDC) (vouched, error) {
	t.Helper()
	addr, binding, err := s.Begin(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(addr)
	q := u.Query()
	if q.Get("response_type") != "code" || q.Get("client_id") != "krino" || q.Get("code_challenge_method") != "S256" ||
		q.Get("redirect_uri") != "https://krino.example.com/auth/provider/return" || !strings.Contains(q.Get("scope"), "openid") || len(q.Get("state")) < 40 {
		t.Fatalf("the request to the provider is incomplete: %v", q)
	}
	p.nonces["code-1"] = q.Get("nonce")
	got, err := s.Finish(context.Background(), q.Get("state"), "code-1", binding)
	id, err := roled(s.cfg, got, err)
	// The code is traded with the proof that this is who began it.
	sum := sha256.Sum256([]byte(p.seen.Get("code_verifier")))
	if b64(sum[:]) != q.Get("code_challenge") {
		t.Error("the code was traded without the matching proof key")
	}
	return id, err
}

func TestSigningInThroughTheProviderGivesTheMappedRole(t *testing.T) {
	p := newProvider(t)
	cfg := Provider{Groups: map[string]Role{"platform": Admin, "staff": User, "audit": Auditor}}
	for _, alg := range [][2]string{{"RS256", "r1"}, {"PS256", "r1"}, {"ES256", "e1"}, {"EdDSA", "d1"}} {
		p.token = func(nonce string) string { return p.sign(alg[0], alg[1], p.claims(nonce)) }
		id, err := p.through(t, p.client(t, cfg))
		if err != nil {
			t.Fatalf("%s: %v", alg[0], err)
		}
		// In two mapped groups: both roles are held.
		if len(id.Roles) != 2 || id.Roles[0] != User || id.Roles[1] != Admin || id.Name != "ada.l" || id.Display != "Ada Lovelace" || id.Email != "ada@example.com" || id.Subject != "u-123" {
			t.Errorf("%s: %+v", alg[0], id)
		}
	}

	// Somebody the provider vouches for, in no mapped group, gets nothing.
	p.token = func(nonce string) string {
		c := p.claims(nonce)
		c["groups"] = []string{"sales"}
		return p.sign("RS256", "r1", c)
	}
	id, err := p.through(t, p.client(t, cfg))
	if !errors.Is(err, ErrNoRole) || len(id.Roles) != 0 || id.Name != "ada.l" {
		t.Errorf("no mapped group: %+v %v", id, err)
	}

	// A person can be named by verified email where the provider sends no groups.
	byEmail := Provider{People: map[string]Role{"Ada@example.com": Auditor}}
	if id, err := p.through(t, p.client(t, byEmail)); err != nil || id.Roles[0] != Auditor {
		t.Errorf("by email: %+v %v", id, err)
	}
	p.token = func(nonce string) string {
		c := p.claims(nonce)
		c["groups"], c["email_verified"] = nil, false
		return p.sign("RS256", "r1", c)
	}
	if _, err := p.through(t, p.client(t, byEmail)); !errors.Is(err, ErrNoRole) {
		t.Errorf("an address the provider has not verified gave a role: %v", err)
	}

	// Everyone at a domain, and everyone the provider vouches for.
	p.token = func(nonce string) string { return p.sign("RS256", "r1", p.claims(nonce)) }
	if id, err := p.through(t, p.client(t, Provider{Domains: map[string]Role{"example.com": User}})); err != nil || len(id.Roles) != 1 || id.Roles[0] != User {
		t.Errorf("by domain: %+v %v", id, err)
	}
	if _, err := p.through(t, p.client(t, Provider{Domains: map[string]Role{"other.example": User}})); !errors.Is(err, ErrNoRole) {
		t.Errorf("another domain gave a role: %v", err)
	}
	if id, err := p.through(t, p.client(t, Provider{Everyone: Auditor})); err != nil || id.Roles[0] != Auditor {
		t.Errorf("everyone: %+v %v", id, err)
	}

	// Groups can be read from inside another claim.
	p.token = func(nonce string) string {
		c := p.claims(nonce)
		c["groups"] = nil
		c["realm_access"] = map[string]any{"roles": []string{"krino-audit"}}
		return p.sign("RS256", "r1", c)
	}
	nested := Provider{GroupsClaim: "realm_access.roles", Groups: map[string]Role{"krino-audit": Auditor}}
	if id, err := p.through(t, p.client(t, nested)); err != nil || id.Roles[0] != Auditor {
		t.Errorf("nested groups: %+v %v", id, err)
	}
}

func TestAStatementThatCannotBeTrustedSignsNobodyIn(t *testing.T) {
	p := newProvider(t)
	cfg := Provider{Groups: map[string]Role{"platform": Admin}}
	other, _ := rsa.GenerateKey(rand.Reader, 2048)
	ours := p.rsa
	change := func(k string, v any) func(string) string {
		return func(nonce string) string {
			c := p.claims(nonce)
			c[k] = v
			return p.sign("RS256", "r1", c)
		}
	}
	now := time.Now().Unix()
	cases := map[string]func(string) string{
		"not signed":                  func(n string) string { return p.sign("none", "r1", p.claims(n)) },
		"signed with a shared secret": func(n string) string { return p.sign("HS256", "r1", p.claims(n)) },
		"signed by somebody else": func(n string) string {
			p.rsa = other
			defer func() { p.rsa = ours }()
			return p.sign("RS256", "r1", p.claims(n))
		},
		"a key the provider lacks":    func(n string) string { return p.sign("RS256", "r9", p.claims(n)) },
		"a key not meant for signing": func(n string) string { return p.sign("RS256", "enc", p.claims(n)) },
		"algorithm and key disagree":  func(n string) string { return p.sign("ES256", "r1", p.claims(n)) },
		"issued by somebody else":     change("iss", "https://elsewhere.example.com"),
		"issued for another app":      change("aud", "billing"),
		"shared with another app":     change("aud", []string{"krino", "billing"}),
		"authorised party is another": change("azp", "billing"),
		"expired":                     change("exp", now-600),
		"issued long ago":             change("iat", now-3600),
		"issued in the future":        change("iat", now+3600),
		"answers a different sign-in": change("nonce", "somebody-elses"),
		"no nonce":                    change("nonce", ""),
		"nobody named":                change("sub", ""),
		"tampered after signing": func(n string) string {
			tok := p.sign("RS256", "r1", p.claims(n))
			parts := strings.Split(tok, ".")
			c := p.claims(n)
			c["groups"] = []string{"platform", "extra"}
			body, _ := json.Marshal(c)
			return parts[0] + "." + b64(body) + "." + parts[2]
		},
		"not a token": func(string) string { return "hello" },
	}
	for name, make := range cases {
		p.token = make
		id, err := p.through(t, p.client(t, cfg))
		if err == nil || errors.Is(err, ErrNoRole) || len(id.Roles) != 0 {
			t.Errorf("%s: signed in as %+v (%v)", name, id, err)
		}
	}
	// Two audiences are fine when the token says it is for this client.
	p.token = func(n string) string {
		c := p.claims(n)
		c["aud"], c["azp"] = []string{"krino", "billing"}, "krino"
		return p.sign("RS256", "r1", c)
	}
	if _, err := p.through(t, p.client(t, cfg)); err != nil {
		t.Errorf("a token for this client and another, authorised for this one: %v", err)
	}
}

func TestOnlyTheBrowserThatBeganASignInCanFinishIt(t *testing.T) {
	p := newProvider(t)
	p.token = func(nonce string) string { return p.sign("RS256", "r1", p.claims(nonce)) }
	s := p.client(t, Provider{Groups: map[string]Role{"platform": Admin}, ClientSecret: ""})
	ctx := context.Background()

	begin := func() (state, binding string) {
		addr, binding, err := s.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		u, _ := url.Parse(addr)
		p.nonces["c"] = u.Query().Get("nonce")
		return u.Query().Get("state"), binding
	}
	state, binding := begin()
	if _, err := s.Finish(ctx, state, "c", "another-browser"); err == nil {
		t.Error("a sign-in was finished by a browser that did not begin it")
	}
	// Trying once spends it, whoever tried.
	if _, err := s.Finish(ctx, state, "c", binding); err == nil {
		t.Error("a sign-in was finished twice")
	}
	state, binding = begin()
	if _, err := s.Finish(ctx, "made-up-state", "c", binding); err == nil {
		t.Error("a sign-in nobody began was finished")
	}
	if _, err := s.Finish(ctx, state, "wrong-code", binding); err == nil || strings.Contains(err.Error(), "internal detail") {
		t.Errorf("a code the provider refused: %v", err)
	}
	state, binding = begin()
	s.now = func() time.Time { return time.Now().Add(11 * time.Minute) }
	if _, err := s.Finish(ctx, state, "c", binding); err == nil {
		t.Error("a sign-in left for eleven minutes was finished")
	}
}

func TestTheClientSecretIsSentOnlyToTheProvider(t *testing.T) {
	p := newProvider(t)
	p.token = func(nonce string) string { return p.sign("RS256", "r1", p.claims(nonce)) }
	t.Setenv("KRINO_TEST_OIDC", "odd chars: a b+c/d&e=f")
	s := p.client(t, Provider{Groups: map[string]Role{"platform": Admin}, ClientSecret: "env:KRINO_TEST_OIDC"})
	if _, err := p.through(t, s); err != nil {
		t.Fatal(err)
	}
	if got, _ := url.QueryUnescape(p.basic[1]); p.basic[0] != "krino" || got != "odd chars: a b+c/d&e=f" || p.seen.Get("client_secret") != "" {
		t.Errorf("the secret was not sent as the provider expects: %q, form %q", p.basic, p.seen.Get("client_secret"))
	}
	addr, _, _ := s.Begin(context.Background())
	if strings.Contains(addr, "odd chars") {
		t.Error("the secret was put in an address the browser sees")
	}
	if _, err := NewOIDC(Provider{Name: "sso", Kind: KindOIDC, Issuer: p.srv.URL, ClientID: "krino", ClientSecret: "env:KRINO_UNSET_SECRET", Groups: map[string]Role{"a": User}}, "https://k.example.com/r"); err == nil {
		t.Error("a missing secret was not noticed at start")
	}
	if err := s.Check(context.Background()); err != nil {
		t.Errorf("checking a working provider: %v", err)
	}
	// A provider that answers for a different issuer is not the one configured.
	wrong, err := NewOIDC(Provider{Name: "sso", Kind: KindOIDC, Issuer: p.srv.URL + "/", ClientID: "krino", GroupsClaim: "groups", Groups: map[string]Role{"a": User}}, "https://k.example.com/r")
	if err != nil {
		t.Fatal(err)
	}
	if err := wrong.Check(context.Background()); err == nil {
		t.Error("a provider describing itself under another name was accepted")
	}
}
