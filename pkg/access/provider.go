package access

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/radmike78/scanner/internal/privatefile"
)

// Sign-in through an identity provider uses OpenID Connect's authorization
// code flow with PKCE, which Keycloak and Red Hat build of Keycloak,
// Microsoft Entra ID, Okta, Ping, Google and Dex all speak. Krino sends the
// browser to the provider, the provider sends it back with a one-time code,
// and Krino trades the code for a signed statement of who signed in. Krino
// never sees the person's password.
//
// The statement is believed only if it is signed by a key the provider
// publishes, was issued by that provider for this client, has not expired,
// and answers the request this browser began.

// ErrNoRole is returned when the provider vouches for someone who has not
// been given a role in Krino.
var ErrNoRole = errors.New("signed in at the provider, but not given a role in Krino")

// Identity is who the provider says signed in, and the role that gives them.
type Identity struct {
	Subject string
	Name    string
	Display string
	Email   string
	Groups  []string
	Role    Role
}

const (
	providerBody    = 1 << 20
	providerPending = 2000
	providerWait    = 10 * time.Minute
	clockSkew       = time.Minute
	maxToken        = 64 << 10
)

// loopback reports whether a URL names this machine, the one place plain
// HTTP to a provider is accepted, for trying things out.
func loopback(u *url.URL) bool {
	h := u.Hostname()
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

func endpoint(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.Fragment != "" {
		return nil, fmt.Errorf("%q is not a web address", raw)
	}
	if u.Scheme != "https" && (u.Scheme != "http" || !loopback(u)) {
		return nil, fmt.Errorf("%q must start with https://", raw)
	}
	return u, nil
}

func (p *Provider) check() error {
	p.Issuer = strings.TrimSpace(p.Issuer)
	u, err := endpoint(p.Issuer)
	if err != nil {
		return fmt.Errorf("the issuer %w", err)
	}
	if u.RawQuery != "" {
		return errors.New("the issuer is the provider's address without a question mark, as the provider documents it")
	}
	if strings.TrimSpace(p.ClientID) == "" || len(p.ClientID) > 256 {
		return errors.New("the client ID the provider gave for Krino is needed")
	}
	if p.ClientSecret != "" && !strings.HasPrefix(p.ClientSecret, "env:") && !strings.HasPrefix(p.ClientSecret, "file:") {
		return errors.New("the client secret is named by reference, env:NAME or file:/path, never given as a value")
	}
	if p.GroupsClaim == "" {
		p.GroupsClaim = "groups"
	}
	if len(p.Groups)+len(p.People) == 0 {
		return errors.New("map at least one group or one person to a role, or nobody could sign in through the provider")
	}
	for g, r := range p.Groups {
		if g == "" || !r.Valid() {
			return fmt.Errorf("group %q is mapped to %q, which is not a role: choose admin, user or auditor", g, r)
		}
	}
	people := map[string]Role{}
	for e, r := range p.People {
		if !strings.Contains(e, "@") || !r.Valid() {
			return fmt.Errorf("%q is mapped to %q: a person is named by email address and given the role admin, user or auditor", e, r)
		}
		people[strings.ToLower(e)] = r
	}
	if len(people) > 0 {
		p.People = people
	}
	for _, s := range p.Scopes {
		if s == "" || strings.ContainsAny(s, " \t\n\"\\") {
			return fmt.Errorf("%q is not a scope", s)
		}
	}
	if p.CAFile != "" && !strings.HasPrefix(p.CAFile, "/") {
		return errors.New("the CA file is named by its full path")
	}
	return nil
}

// secret resolves a reference to its value. A file must be private to
// whoever runs the console: a secret other accounts can read is not one.
func secret(ref string) (string, error) {
	switch {
	case ref == "":
		return "", nil
	case strings.HasPrefix(ref, "env:"):
		v := os.Getenv(strings.TrimPrefix(ref, "env:"))
		if v == "" {
			return "", fmt.Errorf("the environment variable %s is not set", strings.TrimPrefix(ref, "env:"))
		}
		return v, nil
	case strings.HasPrefix(ref, "file:"):
		raw, err := privatefile.Read(strings.TrimPrefix(ref, "file:"), 64<<10)
		if err != nil {
			return "", fmt.Errorf("%s must be a file, named by its full path, that only you can read", strings.TrimPrefix(ref, "file:"))
		}
		return strings.TrimSpace(string(raw)), nil
	}
	return "", errors.New("a secret is named by reference, env:NAME or file:/path")
}

type metadata struct {
	Issuer        string   `json:"issuer"`
	Authorization string   `json:"authorization_endpoint"`
	Token         string   `json:"token_endpoint"`
	Keys          string   `json:"jwks_uri"`
	AuthMethods   []string `json:"token_endpoint_auth_methods_supported"`
}

type pending struct {
	nonce, verifier string
	binding         [32]byte
	began           time.Time
}

// SignIn carries out sign-in through one provider.
type SignIn struct {
	cfg      Provider
	secret   string
	redirect string
	client   *http.Client
	now      func() time.Time

	mu      sync.Mutex
	meta    *metadata
	metaAt  time.Time
	keys    map[string]crypto.PublicKey
	keysAt  time.Time
	waiting map[string]pending
}

// NewSignIn prepares sign-in through a provider. redirect is the address
// the provider sends the browser back to, which must be registered there.
func NewSignIn(p Provider, redirect string) (*SignIn, error) {
	if err := p.check(); err != nil {
		return nil, err
	}
	if _, err := endpoint(redirect); err != nil {
		return nil, fmt.Errorf("the console's own address %w", err)
	}
	sec, err := secret(p.ClientSecret)
	if err != nil {
		return nil, err
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	if p.CAFile != "" {
		pem, err := os.ReadFile(p.CAFile)
		if err != nil {
			return nil, err
		}
		pool, err := x509.SystemCertPool()
		if err != nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("%s holds no PEM certificate", p.CAFile)
		}
		transport.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	}
	return &SignIn{cfg: p, secret: sec, redirect: redirect, now: time.Now, waiting: map[string]pending{}, keys: map[string]crypto.PublicKey{},
		client: &http.Client{Timeout: 20 * time.Second, Transport: transport,
			// The provider's own addresses are used as published. Being
			// sent somewhere else is not followed.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

// Label is what the sign-in button says.
func (s *SignIn) Label() string {
	if s.cfg.Label != "" {
		return s.cfg.Label
	}
	return "your organisation's sign-in"
}

func (s *SignIn) fetch(ctx context.Context, addr string, into any) error {
	u, err := endpoint(addr)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	res, err := s.client.Do(req)
	if err != nil {
		return fmt.Errorf("the identity provider could not be reached: %w", err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("the identity provider answered %s for %s", res.Status, u.Path)
	}
	return json.NewDecoder(io.LimitReader(res.Body, providerBody)).Decode(into)
}

// discover reads the provider's own description of itself, once an hour.
func (s *SignIn) discover(ctx context.Context) (*metadata, error) {
	s.mu.Lock()
	meta, at := s.meta, s.metaAt
	s.mu.Unlock()
	if meta != nil && s.now().Sub(at) < time.Hour {
		return meta, nil
	}
	var m metadata
	if err := s.fetch(ctx, strings.TrimSuffix(s.cfg.Issuer, "/")+"/.well-known/openid-configuration", &m); err != nil {
		return nil, err
	}
	// A provider that describes itself under another name is not the one
	// that was configured.
	if m.Issuer != s.cfg.Issuer {
		return nil, fmt.Errorf("the provider calls itself %q, not %q: set the issuer exactly as the provider gives it", m.Issuer, s.cfg.Issuer)
	}
	for _, e := range []string{m.Authorization, m.Token, m.Keys} {
		if _, err := endpoint(e); err != nil {
			return nil, fmt.Errorf("the provider's description is incomplete: %w", err)
		}
	}
	s.mu.Lock()
	s.meta, s.metaAt = &m, s.now()
	s.mu.Unlock()
	return &m, nil
}

// Check reaches the provider and reads its description and keys, to find a
// wrong setting before anybody tries to sign in.
func (s *SignIn) Check(ctx context.Context) error {
	m, err := s.discover(ctx)
	if err != nil {
		return err
	}
	return s.loadKeys(ctx, m, true)
}

func token() (string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

// Begin starts a sign-in. It returns the address at the provider to send
// the browser to, and a value to leave in that browser so that only it can
// finish what it began.
func (s *SignIn) Begin(ctx context.Context) (addr, binding string, err error) {
	m, err := s.discover(ctx)
	if err != nil {
		return "", "", err
	}
	var v [4]string
	for i := range v {
		if v[i], err = token(); err != nil {
			return "", "", err
		}
	}
	state, nonce, verifier, binding := v[0], v[1], v[2], v[3]
	now := s.now()
	s.mu.Lock()
	for k, p := range s.waiting {
		if now.Sub(p.began) > providerWait {
			delete(s.waiting, k)
		}
	}
	if len(s.waiting) >= providerPending {
		s.mu.Unlock()
		return "", "", errors.New("too many sign-ins are waiting on the provider; try again in a few minutes")
	}
	s.waiting[state] = pending{nonce: nonce, verifier: verifier, binding: sha256.Sum256([]byte(binding)), began: now}
	s.mu.Unlock()

	challenge := sha256.Sum256([]byte(verifier))
	u, _ := url.Parse(m.Authorization)
	q := u.Query()
	q.Set("response_type", "code")
	q.Set("client_id", s.cfg.ClientID)
	q.Set("redirect_uri", s.redirect)
	q.Set("scope", strings.Join(append([]string{"openid", "profile", "email"}, s.cfg.Scopes...), " "))
	q.Set("state", state)
	q.Set("nonce", nonce)
	q.Set("code_challenge", base64.RawURLEncoding.EncodeToString(challenge[:]))
	q.Set("code_challenge_method", "S256")
	u.RawQuery = q.Encode()
	return u.String(), binding, nil
}

// Finish completes a sign-in the provider has sent back, and returns who
// signed in. ErrNoRole comes with the identity, so it can be recorded.
func (s *SignIn) Finish(ctx context.Context, state, code, binding string) (Identity, error) {
	s.mu.Lock()
	p, ok := s.waiting[state]
	delete(s.waiting, state)
	s.mu.Unlock()
	got := sha256.Sum256([]byte(binding))
	if !ok || subtle.ConstantTimeCompare(got[:], p.binding[:]) != 1 || s.now().Sub(p.began) > providerWait {
		return Identity{}, errors.New("that sign-in was not started in this browser, or took too long. Start again")
	}
	if code == "" || len(code) > 4096 {
		return Identity{}, errors.New("the provider did not send a sign-in code")
	}
	m, err := s.discover(ctx)
	if err != nil {
		return Identity{}, err
	}
	form := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {s.redirect}, "code_verifier": {p.verifier}, "client_id": {s.cfg.ClientID}}
	basic := true
	if len(m.AuthMethods) > 0 {
		basic = false
		for _, a := range m.AuthMethods {
			basic = basic || a == "client_secret_basic"
		}
	}
	if s.secret != "" && !basic {
		form.Set("client_secret", s.secret)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, m.Token, strings.NewReader(form.Encode()))
	if err != nil {
		return Identity{}, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	if s.secret != "" && basic {
		req.SetBasicAuth(url.QueryEscape(s.cfg.ClientID), url.QueryEscape(s.secret))
	}
	res, err := s.client.Do(req)
	if err != nil {
		return Identity{}, fmt.Errorf("the identity provider could not be reached: %w", err)
	}
	defer res.Body.Close()
	var out struct {
		IDToken string `json:"id_token"`
		Error   string `json:"error"`
	}
	if err := json.NewDecoder(io.LimitReader(res.Body, providerBody)).Decode(&out); err != nil {
		return Identity{}, errors.New("the identity provider's answer could not be read")
	}
	if res.StatusCode != http.StatusOK || out.IDToken == "" {
		// The provider's own error text is not passed on: it can say
		// more than a sign-in page should.
		if out.Error == "invalid_client" || out.Error == "unauthorized_client" {
			return Identity{}, errors.New("the identity provider refused Krino's client ID or secret")
		}
		return Identity{}, errors.New("the identity provider did not accept the sign-in code")
	}
	return s.verify(ctx, m, out.IDToken, p.nonce)
}

type claims struct {
	Issuer   string          `json:"iss"`
	Subject  string          `json:"sub"`
	Audience json.RawMessage `json:"aud"`
	Party    string          `json:"azp"`
	Expires  float64         `json:"exp"`
	Issued   float64         `json:"iat"`
	NotYet   float64         `json:"nbf"`
	Nonce    string          `json:"nonce"`
	Username string          `json:"preferred_username"`
	Email    string          `json:"email"`
	Verified any             `json:"email_verified"`
	Name     string          `json:"name"`
}

func decode(part string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(strings.TrimRight(part, "="))
}

// verify believes a signed statement only after every check has passed.
func (s *SignIn) verify(ctx context.Context, m *metadata, raw, nonce string) (Identity, error) {
	bad := func(why string) (Identity, error) {
		return Identity{}, fmt.Errorf("the provider's statement of who signed in was not accepted: %s", why)
	}
	parts := strings.Split(raw, ".")
	if len(raw) > maxToken || len(parts) != 3 {
		return bad("it is not a signed token")
	}
	head, err1 := decode(parts[0])
	body, err2 := decode(parts[1])
	sig, err3 := decode(parts[2])
	if err1 != nil || err2 != nil || err3 != nil {
		return bad("it is not a signed token")
	}
	var h struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	if json.Unmarshal(head, &h) != nil {
		return bad("its header could not be read")
	}
	key, err := s.key(ctx, m, h.Kid, h.Alg)
	if err != nil {
		return bad(err.Error())
	}
	if !signed(key, h.Alg, []byte(parts[0]+"."+parts[1]), sig) {
		return bad("its signature does not match the provider's keys")
	}
	var c claims
	if json.Unmarshal(body, &c) != nil {
		return bad("its contents could not be read")
	}
	now := float64(s.now().Unix())
	skew := clockSkew.Seconds()
	var one string
	var many []string
	if json.Unmarshal(c.Audience, &one) == nil {
		many = []string{one}
	} else if json.Unmarshal(c.Audience, &many) != nil {
		return bad("it does not say who it is for")
	}
	forUs := false
	for _, a := range many {
		forUs = forUs || a == s.cfg.ClientID
	}
	switch {
	case c.Issuer != s.cfg.Issuer:
		return bad("it was issued by somebody else")
	case !forUs, len(many) > 1 && c.Party != s.cfg.ClientID, c.Party != "" && c.Party != s.cfg.ClientID:
		return bad("it was issued for a different application")
	case c.Expires == 0 || now > c.Expires+skew:
		return bad("it has expired")
	case c.Issued == 0 || c.Issued > now+skew || now-c.Issued > providerWait.Seconds()+skew:
		return bad("it was not issued just now; check this machine's clock")
	case c.NotYet > now+skew:
		return bad("it is not valid yet; check this machine's clock")
	case c.Nonce == "" || subtle.ConstantTimeCompare([]byte(c.Nonce), []byte(nonce)) != 1:
		return bad("it does not answer the sign-in this browser began")
	case c.Subject == "":
		return bad("it does not say who signed in")
	}

	var all map[string]any
	_ = json.Unmarshal(body, &all)
	id := Identity{Subject: c.Subject, Display: c.Name, Groups: groups(all, s.cfg.GroupsClaim)}
	verified := c.Verified == true || c.Verified == "true"
	if verified {
		id.Email = strings.ToLower(strings.TrimSpace(c.Email))
	}
	switch {
	case c.Username != "":
		id.Name = c.Username
	case id.Email != "":
		id.Name = id.Email
	default:
		id.Name = c.Subject
	}
	id.Name = clip(strings.ToLower(strings.TrimSpace(id.Name)))
	var roles []Role
	for _, g := range id.Groups {
		roles = append(roles, s.cfg.Groups[g])
	}
	if id.Email != "" {
		roles = append(roles, s.cfg.People[id.Email])
	}
	if id.Role = Highest(roles...); id.Role == "" {
		return id, ErrNoRole
	}
	return id, nil
}

// groups reads the claim that lists a person's groups. A dot in the name
// reaches into a nested claim.
func groups(all map[string]any, claim string) []string {
	var at any = all
	if _, whole := all[claim]; whole {
		at = all[claim]
	} else {
		for _, part := range strings.Split(claim, ".") {
			m, ok := at.(map[string]any)
			if !ok {
				return nil
			}
			at = m[part]
		}
	}
	var out []string
	switch v := at.(type) {
	case string:
		out = append(out, v)
	case []any:
		for _, x := range v {
			if g, ok := x.(string); ok && len(out) < 2000 {
				out = append(out, g)
			}
		}
	}
	return out
}

type jwk struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Use string `json:"use"`
	N   string `json:"n"`
	E   string `json:"e"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

func (k jwk) public() crypto.PublicKey {
	switch k.Kty {
	case "RSA":
		n, err1 := decode(k.N)
		e, err2 := decode(k.E)
		if err1 != nil || err2 != nil || len(n) < 256 || len(e) == 0 || len(e) > 4 {
			return nil // under 2048 bits is not accepted
		}
		exp := 0
		for _, b := range e {
			exp = exp<<8 | int(b)
		}
		return &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: exp}
	case "EC":
		var curve elliptic.Curve
		switch k.Crv {
		case "P-256":
			curve = elliptic.P256()
		case "P-384":
			curve = elliptic.P384()
		case "P-521":
			curve = elliptic.P521()
		default:
			return nil
		}
		x, err1 := decode(k.X)
		y, err2 := decode(k.Y)
		size := (curve.Params().BitSize + 7) / 8
		if err1 != nil || err2 != nil || len(x) > size || len(y) > size {
			return nil
		}
		point := make([]byte, 1+2*size)
		point[0] = 4
		copy(point[1+size-len(x):], x)
		copy(point[1+2*size-len(y):], y)
		pub, err := ecdsa.ParseUncompressedPublicKey(curve, point)
		if err != nil {
			return nil
		}
		return pub
	case "OKP":
		x, err := decode(k.X)
		if k.Crv != "Ed25519" || err != nil || len(x) != ed25519.PublicKeySize {
			return nil
		}
		return ed25519.PublicKey(x)
	}
	return nil
}

func (s *SignIn) loadKeys(ctx context.Context, m *metadata, must bool) error {
	var set struct {
		Keys []jwk `json:"keys"`
	}
	if err := s.fetch(ctx, m.Keys, &set); err != nil {
		return err
	}
	keys := map[string]crypto.PublicKey{}
	for i, k := range set.Keys {
		if k.Use != "" && k.Use != "sig" {
			continue
		}
		if pub := k.public(); pub != nil {
			id := k.Kid
			if id == "" {
				id = fmt.Sprintf("\x00%d", i)
			}
			keys[id] = pub
		}
	}
	if must && len(keys) == 0 {
		return errors.New("the provider publishes no signing key Krino can use")
	}
	s.mu.Lock()
	s.keys, s.keysAt = keys, s.now()
	s.mu.Unlock()
	return nil
}

// key finds the provider's key a statement says it was signed with. The
// keys are read again when an unknown one is named, since providers replace
// theirs, but no more than once a minute.
func (s *SignIn) key(ctx context.Context, m *metadata, kid, alg string) (crypto.PublicKey, error) {
	fits := func(k crypto.PublicKey) bool {
		switch k.(type) {
		case *rsa.PublicKey:
			return strings.HasPrefix(alg, "RS") || strings.HasPrefix(alg, "PS")
		case *ecdsa.PublicKey:
			return strings.HasPrefix(alg, "ES")
		case ed25519.PublicKey:
			return alg == "EdDSA"
		}
		return false
	}
	find := func() crypto.PublicKey {
		s.mu.Lock()
		defer s.mu.Unlock()
		if kid != "" {
			if k := s.keys[kid]; k != nil && fits(k) {
				return k
			}
			return nil
		}
		// No key named: acceptable only when exactly one could be meant.
		var only crypto.PublicKey
		n := 0
		for _, k := range s.keys {
			if fits(k) {
				only, n = k, n+1
			}
		}
		if n == 1 {
			return only
		}
		return nil
	}
	if k := find(); k != nil {
		return k, nil
	}
	s.mu.Lock()
	recent := !s.keysAt.IsZero() && s.now().Sub(s.keysAt) < time.Minute
	s.mu.Unlock()
	if !recent {
		if err := s.loadKeys(ctx, m, false); err != nil {
			return nil, err
		}
		if k := find(); k != nil {
			return k, nil
		}
	}
	return nil, errors.New("it is signed with a key the provider does not publish")
}

// signed checks a signature. Only signatures made with a private key are
// accepted: "none", and the shared-secret kinds, are not.
func signed(key crypto.PublicKey, alg string, message, sig []byte) bool {
	var hash crypto.Hash
	switch alg {
	case "RS256", "PS256", "ES256":
		hash = crypto.SHA256
	case "RS384", "PS384", "ES384":
		hash = crypto.SHA384
	case "RS512", "PS512", "ES512":
		hash = crypto.SHA512
	case "EdDSA":
		k, ok := key.(ed25519.PublicKey)
		return ok && ed25519.Verify(k, message, sig)
	default:
		return false
	}
	h := hash.New()
	h.Write(message)
	digest := h.Sum(nil)
	switch k := key.(type) {
	case *rsa.PublicKey:
		if strings.HasPrefix(alg, "RS") {
			return rsa.VerifyPKCS1v15(k, hash, digest, sig) == nil
		}
		if strings.HasPrefix(alg, "PS") {
			return rsa.VerifyPSS(k, hash, digest, sig, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash}) == nil
		}
	case *ecdsa.PublicKey:
		size := (k.Curve.Params().BitSize + 7) / 8
		want := map[string]int{"ES256": 32, "ES384": 48, "ES512": 66}[alg]
		if !strings.HasPrefix(alg, "ES") || size != want || len(sig) != 2*size {
			return false
		}
		return ecdsa.Verify(k, digest, new(big.Int).SetBytes(sig[:size]), new(big.Int).SetBytes(sig[size:]))
	}
	return false
}
