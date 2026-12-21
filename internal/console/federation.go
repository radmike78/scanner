package console

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode"
)

// A narrow offline OAuth resource server profile for managed API clients.
// Issuer keys are provisioned by the administrator. No token-controlled
// discovery, embedded key material or inbound identity headers are trusted.
// A trusted federation broker consumes and validates SAML assertions.
// Only a signed, short-lived authentication context is accepted here.
// No request header or IdP attribute can create a principal or grant a role.
type samlPolicy struct {
	Entity  string `json:"idp_entity_id"`
	Service string `json:"sp_entity_id"`
	Class   string `json:"authn_context"`
}
type samlSession struct {
	samlPolicy
	Authenticated int64  `json:"auth_time"`
	Expires       int64  `json:"valid_until"`
	Assertion     string `json:"assertion_sha256"`
}

func (v *verifier) acceptsSAML(s *samlSession, issued, expiry, now int64) bool {
	p := v.config.SAML
	if p == nil {
		return s == nil
	}
	return s != nil && s.samlPolicy == *p && s.Authenticated > 0 && s.Authenticated <= issued && now-s.Authenticated <= 300 && s.Expires >= expiry && s.Expires > now && keyPattern.MatchString(s.Assertion) && s.Assertion != strings.Repeat("0", 64)
}

type federation struct {
	Directory jsontext.Value    `json:"directory,omitempty"`
	SAML      *samlPolicy       `json:"saml_broker,omitempty"`
	Issuer    string            `json:"issuer"`
	Audience  string            `json:"audience"`
	Client    string            `json:"client_id"`
	Keys      map[string]string `json:"ed25519_keys"`
}
type verifier struct {
	directory *directoryPolicy
	config    federation
	keys      map[string]ed25519.PublicKey
}

func canonical(s string) ([]byte, bool) {
	data, err := base64.RawURLEncoding.Strict().DecodeString(s)
	return data, err == nil && base64.RawURLEncoding.EncodeToString(data) == s
}
func identifier(s string) bool {
	return len(s) > 0 && len(s) <= 256 && strings.IndexFunc(s, func(r rune) bool { return !unicode.IsPrint(r) || unicode.IsSpace(r) }) < 0
}
func newVerifier(f federation) (*verifier, error) {
	if s := f.SAML; s != nil && (!identifier(s.Entity) || !identifier(s.Service) || !identifier(s.Class) || s.Entity == s.Service || s.Class == "urn:oasis:names:tc:SAML:2.0:ac:classes:unspecified") {
		return nil, errConfig
	}
	issuer, err := url.Parse(f.Issuer)
	if err != nil || issuer.Scheme != "https" || issuer.Hostname() == "" || issuer.User != nil || issuer.ForceQuery || issuer.RawQuery != "" || issuer.Fragment != "" || !identifier(f.Issuer) || !identifier(f.Audience) || !identifier(f.Client) || len(f.Keys) == 0 || len(f.Keys) > 8 {
		return nil, errConfig
	}
	directory, err := parseDirectory(f.Directory)
	if err != nil {
		return nil, err
	}
	v := &verifier{config: f, directory: directory, keys: map[string]ed25519.PublicKey{}}
	for kid, encoded := range f.Keys {
		key, ok := canonical(encoded)
		if !ok || len(key) != ed25519.PublicKeySize || !identifier(kid) || bytes.Equal(key, make([]byte, ed25519.PublicKeySize)) {
			return nil, errConfig
		}
		if directory != nil && directory.restrictions != nil && directory.restrictions.sync != nil && bytes.Equal(key, directory.restrictions.sync.key) {
			return nil, errConfig
		}
		v.keys[kid] = key
	}
	return v, nil
}

type accessHeader struct {
	Alg  string `json:"alg"`
	Key  string `json:"kid"`
	Type string `json:"typ"`
}
type accessToken struct {
	Directory    jsontext.Value `json:"directory,omitempty"`
	SAML         *samlSession   `json:"saml,omitempty"`
	Issuer       string         `json:"iss"`
	Audience     string         `json:"aud"`
	Client       string         `json:"client_id"`
	Subject      string         `json:"sub"`
	ID           string         `json:"jti"`
	Scope        string         `json:"scope"`
	Issued       int64          `json:"iat"`
	NotBefore    int64          `json:"nbf,omitempty"`
	Expires      int64          `json:"exp"`
	Confirmation struct {
		Certificate string `json:"x5t#S256"`
	} `json:"cnf"`
}

// Called on every request, including over an already authenticated connection.
// The token only narrows a certificate principal. It never supplies a role.
func (v *verifier) allows(h http.Header, subject string, der []byte, at time.Time) bool {
	auth := h.Values("Authorization")
	if subject == "" {
		return len(auth) == 0
	}
	if v == nil || len(auth) != 1 || len(auth[0]) > 4096 || !strings.HasPrefix(auth[0], "Bearer ") {
		return false
	}
	token := strings.TrimPrefix(auth[0], "Bearer ")
	parts := strings.SplitN(token, ".", 4)
	if len(parts) != 3 {
		return false
	}
	header, ok := canonical(parts[0])
	var a accessHeader
	if !ok || json.Unmarshal(header, &a, json.RejectUnknownMembers(true)) != nil || a.Alg != "EdDSA" || a.Type != "at+jwt" || v.keys[a.Key] == nil {
		return false
	}
	sig, ok := canonical(parts[2])
	if !ok || !ed25519.Verify(v.keys[a.Key], []byte(parts[0]+"."+parts[1]), sig) {
		return false
	}
	raw, ok := canonical(parts[1])
	var c accessToken
	if !ok || json.Unmarshal(raw, &c, json.RejectUnknownMembers(true)) != nil {
		return false
	}
	now := at.Unix()
	if c.Issued <= 0 || c.Issued > now || c.NotBefore < 0 || c.NotBefore > now || c.Expires <= now || c.Expires-c.Issued > 300 {
		return false
	}
	digest := sha256.Sum256(der)
	// Rule out mistaken issuer, tenant or certificate binding before reading
	// any administrator-managed emergency restrictions.
	return c.Issuer == v.config.Issuer && c.Audience == v.config.Audience && c.Client == v.config.Client &&
		c.Subject == subject && identifier(c.ID) && c.Scope == "krino" &&
		c.Confirmation.Certificate == base64.RawURLEncoding.EncodeToString(digest[:]) &&
		v.acceptsSAML(c.SAML, c.Issued, c.Expires, now) && v.acceptsDirectory(c, subject, now)
}
